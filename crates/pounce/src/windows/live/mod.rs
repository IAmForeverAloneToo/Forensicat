//! Live data of a Windows host, in the format of
//! `forensicat_core::live` (docs/live-data-format.md).
//!
//! What changes by the second (processes, sockets, modules, pipes) is read
//! into memory before the snapshot is made, everything else when its target
//! runs. Nothing is started, injected or installed for it, and no file on
//! another machine is opened.

#[cfg(windows)]
mod cim;
#[cfg(windows)]
mod files;
#[cfg(any(windows, test))]
mod paths;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod socket;
#[cfg(windows)]
mod software;
#[cfg(windows)]
mod sys;
#[cfg(all(windows, test))]
mod tests;

#[cfg(windows)]
pub use imp::Live;

#[cfg(windows)]
use crate::live::Taken;

#[cfg(windows)]
mod imp {
    use std::collections::BTreeSet;

    use forensicat_core::live::{CollectedAs, List, Module, NamedPipe, Process, Record, Socket};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::files::Files;
    use super::paths::DeviceMap;
    use super::sys::{boot_utc, device_map, token_facts, Accounts};
    use super::{cim, process, service, socket, software, Taken};
    use crate::engine::{LiveData, LiveOutcome};
    use crate::live::Origin;
    use crate::log::{now_utc, Log};
    use crate::windows::api::{enable_privilege, is_elevated};

    /// The live lists of this run: the volatile ones, already read, and what
    /// is needed to read the others.
    pub struct Live {
        origin: Origin,
        devices: DeviceMap,
        accounts: Accounts,
        files: Files,
        /// The shadow copy this run made.
        pub own_shadow: Option<String>,
        processes: Option<Result<Taken<Process>, String>>,
        modules: Option<Result<Taken<Module>, String>>,
        sockets: Option<Result<Taken<Socket>, String>>,
        pipes: Option<Result<Taken<NamedPipe>, String>>,
    }

    impl Live {
        /// Read the volatile lists among `wanted`, in the order they change.
        pub fn capture(wanted: &BTreeSet<List>, log: &mut Log) -> Live {
            // for the processes of other accounts
            if let Err(e) = enable_privilege("SeDebugPrivilege") {
                log.warn(&format!(
                    "SeDebugPrivilege not enabled: {e}; live data on other accounts' processes will have gaps"
                ));
            }
            let t0 = std::time::Instant::now();
            let list = process::list();
            let list_utc = now_utc();
            let want = |l| wanted.contains(&l);
            let of = |r: &Result<Vec<process::Entry>, String>| match r {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(e.clone()),
            };
            // sockets are worth having even without the process list
            let sockets = want(List::Socket)
                .then(|| Ok(socket::sockets(list.as_deref().unwrap_or_default())));
            let mut accounts = Accounts::default();
            let devices = device_map();
            let processes = want(List::Process).then(|| {
                of(&list).map(|v| {
                    let mut t = process::details(&v, &devices, &mut accounts);
                    t.taken_utc = list_utc.clone();
                    t
                })
            });
            let modules =
                want(List::Module).then(|| of(&list).map(|v| process::modules(&v, &devices)));
            let pipes = want(List::NamedPipe).then(service::pipes);
            let me = token_facts(unsafe { GetCurrentProcess() }, &mut accounts).ok();
            log.info(&format!(
                "live data: processes, sockets, modules and pipes read in {:.1} s",
                t0.elapsed().as_secs_f64()
            ));
            Live {
                origin: Origin {
                    platform: "windows",
                    host: std::env::var("COMPUTERNAME").unwrap_or_default(),
                    boot_utc: boot_utc(),
                    collected_as: CollectedAs {
                        user: me.as_ref().and_then(|m| m.user.clone()),
                        session_id: me.as_ref().and_then(|m| m.session_id),
                        elevated: is_elevated(),
                    },
                },
                devices,
                accounts,
                files: Files::default(),
                own_shadow: None,
                processes,
                modules,
                sockets,
                pipes,
            }
        }

        fn write<R: Record>(&self, t: Taken<R>, method: &str) -> Result<LiveOutcome, String> {
            self.origin.write(t, method)
        }
    }

    const NOT_READ: &str = "not read before the snapshot";

    impl LiveData for Live {
        fn list(&mut self, list: List) -> Result<LiveOutcome, String> {
            match list {
                List::Process => {
                    let mut t = self.processes.take().ok_or(NOT_READ)??;
                    for p in &mut t.rows {
                        let Some(path) = &p.image_path else { continue };
                        match self.files.sha256(path, List::Process) {
                            Ok(h) => p.image_sha256 = Some(h),
                            Err(e) => {
                                p.unread.insert("image_sha256".into(), e);
                            }
                        }
                    }
                    self.write(t, "NtQuerySystemInformation(SystemProcessInformation), each process's handle and token, and its image file")
                }
                List::Module => {
                    let t = self.modules.take().ok_or(NOT_READ)??;
                    for m in &t.rows {
                        self.files.name(&m.path, List::Module);
                    }
                    self.write(t, "EnumProcessModulesEx and GetMappedFileName")
                }
                List::Socket => {
                    let t = self.sockets.take().ok_or(NOT_READ)??;
                    self.write(t, "GetExtendedTcpTable and GetExtendedUdpTable")
                }
                List::NamedPipe => {
                    let t = self.pipes.take().ok_or(NOT_READ)??;
                    self.write(t, r"the folder \\.\pipe\")
                }
                List::Service => {
                    let t = service::services(&self.devices, &mut self.files)?;
                    self.write(
                        t,
                        r"EnumServicesStatusEx, QueryServiceConfig and HKLM\SYSTEM\CurrentControlSet\Services",
                    )
                }
                List::KernelModule => {
                    let t = service::kernel_modules(&self.devices, &mut self.files)?;
                    self.write(t, "NtQuerySystemInformation(SystemModuleInformation)")
                }
                List::WmiSubscription => {
                    let t = cim::subscriptions(&mut self.accounts)?;
                    self.write(t, "WMI: __EventFilter, __EventConsumer and __FilterToConsumerBinding in every namespace")
                }
                List::Defender => match cim::defender()? {
                    Some(t) => self.write(t, r"WMI: ROOT\Microsoft\Windows\Defender"),
                    None => Ok(LiveOutcome::Absent(
                        "this Windows has no Microsoft Defender interface".into(),
                    )),
                },
                List::Software => {
                    let t = software::software(&mut self.accounts);
                    self.write(t, "the registry's Uninstall keys")
                }
                List::Hotfix => self.write(cim::hotfixes()?, "WMI: Win32_QuickFixEngineering"),
                List::ShadowCopy => {
                    let t = cim::shadow_copies(self.own_shadow.as_deref())?;
                    self.write(t, "WMI: Win32_ShadowCopy")
                }
                List::OpenFile
                | List::UnixSocket
                | List::PacketSocket
                | List::BpfProgram
                | List::Container => Ok(LiveOutcome::Absent("a list of Linux hosts".into())),
                List::File => {
                    let taken_utc = now_utc();
                    let t = Taken {
                        rows: std::mem::take(&mut self.files).into_records(),
                        taken_utc,
                        ..Default::default()
                    };
                    self.write(t, "each program file the other lists name, read once")
                }
            }
        }
    }
}
