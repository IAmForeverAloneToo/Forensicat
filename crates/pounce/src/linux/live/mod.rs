//! Live data of a Linux host, in the format of `forensicat_core::live`
//! (docs/live-data-format.md), read by pounce itself from `/proc`, `/sys` and
//! the package and container files. A program on the host that was replaced to
//! hide something does not get to answer, and no library is loaded.
//!
//! What changes by the second is read into memory before anything else is
//! done; the rest when its target runs.

mod container;
mod files;
mod guard;
mod kernel;
mod net;
mod process;
mod service;
mod software;

use std::collections::BTreeSet;
use std::path::PathBuf;

use forensicat_core::live::{
    Account, BpfProgram, CollectedAs, Container, KernelModule, List, Module, OpenFile,
    PacketSocket, Process, Record, Socket, UnixSocket,
};

pub use container::{Home, Places};
use files::Files;
use kernel::Bpf;
use process::{Clock, Known, Wanted};

use crate::engine::{LiveData, LiveOutcome};
use crate::live::{Origin, Taken};
use crate::log::Log;
use crate::memory::{public, Proc};

pub struct Live {
    origin: Origin,
    files: Files,
    known: std::collections::BTreeMap<u32, Known>,
    /// Where container engines keep their files.
    pub places: Places,
    /// Read when first needed: `places` comes after the capture.
    containers: Option<Option<Taken<Container>>>,
    failed: Option<String>,
    processes: Option<Taken<Process>>,
    open_files: Option<Taken<OpenFile>>,
    modules: Option<Taken<Module>>,
    sockets: Option<Taken<Socket>>,
    unix_sockets: Option<Taken<UnixSocket>>,
    packet_sockets: Option<Taken<PacketSocket>>,
    kernel_modules: Option<Result<Option<Taken<KernelModule>>, String>>,
    bpf: Option<Bpf>,
    /// The processes, for the rules that pick which to dump.
    pub procs: Vec<Proc>,
}

/// The processes with what the memory rules look at.
fn procs(p: &process::Pass, sockets: &[Socket]) -> Vec<Proc> {
    let mut outside: std::collections::BTreeMap<u32, BTreeSet<String>> = Default::default();
    for s in sockets {
        if let Some(a) = s.remote_address.as_ref().filter(|a| public(a)) {
            for pid in s.pid.iter().chain(&s.other_pids) {
                outside.entry(*pid).or_default().insert(a.clone());
            }
        }
    }
    p.processes
        .rows
        .iter()
        .filter_map(|q| {
            Some(Proc {
                pid: q.pid,
                created: p.known.get(&q.pid)?.start_ticks,
                start_utc: q.start_utc.clone(),
                name: q.name.clone(),
                path: q.image_path.clone(),
                deleted: q.image_deleted == Some(true),
                path_denied: q.unread.contains_key("image_path"),
                sockets_denied: q.unread.contains_key("handles"),
                outside: outside
                    .remove(&q.pid)
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
            })
        })
        .collect()
}

/// The names of the processes that run now.
pub fn running() -> BTreeSet<String> {
    process::pids()
        .unwrap_or_default()
        .iter()
        .filter_map(|p| std::fs::read(format!("/proc/{p}/comm")).ok())
        .map(|b| String::from_utf8_lossy(&b).trim_end().to_string())
        .collect()
}

impl Live {
    /// Read what changes by the second, in the order it changes. `secrets`:
    /// keep the value of every environment variable. `memory`: what its rules
    /// look at is needed, even with no list wanted.
    pub fn capture(wanted: &BTreeSet<List>, memory: bool, secrets: bool, log: &mut Log) -> Live {
        let t0 = std::time::Instant::now();
        let ids = super::LinuxSource::new(PathBuf::from("/"), true, None).ids;
        let clock = Clock::now();
        let want = |l: List| wanted.contains(&l);
        let me = rustix::process::geteuid().as_raw();
        let session = std::fs::read_to_string("/proc/self/sessionid")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .filter(|s| *s != u32::MAX);
        let mut live = Live {
            origin: Origin {
                platform: "linux",
                host: super::host_name(),
                boot_utc: clock.boot_utc(),
                collected_as: CollectedAs {
                    user: Some(Account {
                        uid: Some(me),
                        name: ids.users.get(&me).cloned(),
                        sid: None,
                    }),
                    session_id: session,
                    elevated: me == 0,
                },
            },
            files: Files::new(ids.clone()),
            known: Default::default(),
            places: Places::default(),
            containers: None,
            failed: None,
            processes: None,
            open_files: None,
            modules: None,
            sockets: None,
            unix_sockets: None,
            packet_sockets: None,
            kernel_modules: None,
            bpf: None,
            procs: Vec::new(),
        };
        if wanted.is_empty() && !memory {
            return live;
        }
        let w = Wanted {
            modules: want(List::Module),
            secrets,
        };
        match process::read(&ids, clock, &w, &mut live.files) {
            Ok(mut p) => {
                let mut s = net::sockets(&mut p, &ids);
                net::owners(&p, &mut s);
                if memory {
                    live.procs = procs(&p, &s.inet.rows);
                }
                live.sockets = Some(s.inet);
                live.unix_sockets = Some(s.unix);
                live.packet_sockets = Some(s.packet);
                let mut bpf = kernel::bpf_programs(clock, &ids);
                if let Bpf::Programs(t) = &mut bpf {
                    for b in &mut t.rows {
                        b.pids = p
                            .bpf
                            .get(&b.id)
                            .map(|v| v.iter().copied().collect())
                            .unwrap_or_default();
                    }
                }
                live.bpf = Some(bpf);
                live.known = p.known;
                live.processes = Some(p.processes);
                live.open_files = Some(p.open_files);
                live.modules = Some(p.modules);
            }
            Err(e) => {
                log.warn(&format!("live data: {e}"));
                live.failed = Some(e);
            }
        }
        live.kernel_modules = Some(kernel::modules());
        let tables = t0.elapsed();
        // a program is read while its process most likely still runs: when
        // its file is gone, nothing else leads to it
        if want(List::Process) {
            live.hash_programs();
        }
        log.info(&format!(
            "live data: processes, open files, sockets, modules and BPF programs read in {:.1} s, the running programs hashed in {:.1} s",
            tables.as_secs_f64(),
            (t0.elapsed() - tables).as_secs_f64()
        ));
        live
    }

    fn hash_programs(&mut self) {
        let exes: std::collections::BTreeMap<u32, files::Place> =
            std::mem::take(&mut self.files.exes).into_iter().collect();
        for p in self.processes.iter_mut().flat_map(|t| &mut t.rows) {
            let Some(place) = exes.get(&p.pid) else {
                continue;
            };
            match self.files.sha256(place) {
                Ok(h) => p.image_sha256 = Some(h),
                Err(e) => {
                    p.unread.insert("image_sha256".into(), e);
                }
            }
            p.architecture = self.files.architecture(place).map(str::to_string);
        }
    }

    fn read_containers(&mut self) {
        if self.containers.is_none() {
            self.containers = Some(container::containers(&self.places, &self.known));
        }
    }

    fn give<R: Record>(&self, t: Option<Taken<R>>, method: &str) -> Result<LiveOutcome, String> {
        match t {
            Some(t) => self.origin.write(t, method),
            None => Err(self
                .failed
                .clone()
                .unwrap_or_else(|| "not read at the start of the run".into())),
        }
    }
}

fn absent(why: &str) -> Result<LiveOutcome, String> {
    Ok(LiveOutcome::Absent(why.into()))
}

impl LiveData for Live {
    fn list(&mut self, list: List) -> Result<LiveOutcome, String> {
        match list {
            List::Process => {
                let mut t = self.processes.take();
                self.read_containers();
                if let (Some(t), Some(Some(c))) = (&mut t, &self.containers) {
                    let host = process::own_space("mnt");
                    container::name_processes(&mut t.rows, &c.rows, host);
                }
                self.give(t, "/proc/<pid>, and each running program through /proc/<pid>/exe")
            }
            List::OpenFile => {
                let t = self.open_files.take();
                self.give(t, "/proc/<pid>/fd")
            }
            List::Module => {
                let t = self.modules.take();
                self.give(t, "/proc/<pid>/maps")
            }
            List::Socket => {
                let t = self.sockets.take();
                self.give(t, "/proc/<pid>/net/{tcp,udp,udplite,raw,icmp} for IPv4 and IPv6 in each network namespace, and /proc/<pid>/fd")
            }
            List::UnixSocket => {
                let t = self.unix_sockets.take();
                self.give(t, "/proc/<pid>/net/unix in each network namespace, and /proc/<pid>/fd")
            }
            List::PacketSocket => {
                let t = self.packet_sockets.take();
                self.give(t, "/proc/<pid>/net/packet in each network namespace, and /proc/<pid>/fd")
            }
            List::KernelModule => match self.kernel_modules.take() {
                Some(Ok(Some(mut t))) => {
                    kernel::module_paths(&mut t, &mut self.files);
                    self.give(Some(t), "/proc/modules, /sys/module and /lib/modules/<release>")
                }
                Some(Ok(None)) => absent("this kernel loads no modules"),
                Some(Err(e)) => Err(e),
                None => self.give::<KernelModule>(None, ""),
            },
            List::BpfProgram => match self.bpf.take() {
                Some(Bpf::Programs(t)) => self.give(
                    Some(t),
                    "the bpf system call (BPF_PROG_GET_NEXT_ID, BPF_OBJ_GET_INFO_BY_FD) and /proc/<pid>/fdinfo",
                ),
                Some(Bpf::None(why)) => absent(&why),
                Some(Bpf::Refused(e)) => Err(e),
                None => self.give::<BpfProgram>(None, ""),
            },
            List::Service => {
                let systemd = self.known.get(&1).is_some_and(|k| k.name == "systemd");
                match service::services(systemd, &mut self.files) {
                    Ok(t) => self.give(Some(t), "systemctl show"),
                    Err(Ok(why)) => absent(&why),
                    Err(Err(e)) => Err(e),
                }
            }
            List::Software => match software::software() {
                Some(t) => self.give(
                    Some(t),
                    "the package databases of dpkg, apk and pacman, and rpm -qa",
                ),
                None => absent("no package database of dpkg, RPM, apk or pacman"),
            },
            List::Container => {
                self.read_containers();
                match self.containers.take().flatten() {
                Some(t) => self.give(
                    Some(t),
                    "the files of Docker, Podman, CRI-O and containerd, and each process's control group",
                ),
                None => absent("no container engine has left files here, and no process is in a container"),
            }},
            List::File => {
                let ids = self.files.ids();
                let t = Taken {
                    rows: std::mem::replace(&mut self.files, Files::new(ids)).into_records(),
                    ..Taken::default()
                };
                self.give(Some(t), "each program file the other lists name, read once")
            }
            List::NamedPipe
            | List::WmiSubscription
            | List::Defender
            | List::Hotfix
            | List::ShadowCopy => absent("a list of Windows hosts"),
        }
    }
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(what: &str, b: &[u8]) {
    match what {
        "process" => process::fuzz(b),
        "net" => net::fuzz(b),
        "modules" => kernel::fuzz(b),
        "services" => service::fuzz(b),
        "software" => software::fuzz(b),
        "containers" => container::fuzz(b),
        _ => unreachable!("{what}"),
    }
}
