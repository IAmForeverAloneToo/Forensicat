//! The memory targets, as more methods of the engine: the image of physical
//! memory, the process dumps, and the files Windows keeps memory in.

#[cfg(windows)]
mod dump;
#[cfg(windows)]
mod pmem;
#[cfg(windows)]
mod trust;

#[cfg(windows)]
pub use dump::cmd_dump_process;
#[cfg(windows)]
pub use pmem::remove_left;

use forensicat_core::targets::{expand, fill, Select, Target};

use crate::engine::{Acc, Engine, Fatal};
use crate::source::Source as _;

const NOT_LIVE: &str = "memory is taken from the running host only (this run reads --source)";

#[cfg_attr(not(windows), allow(dead_code))]
fn mib(n: u64) -> String {
    format!("{} MiB", n.div_ceil(1 << 20))
}

#[cfg_attr(not(windows), allow(dead_code))]
/// The page and swap files the registry lists, as (drive, path below it).
/// `listed` holds its entries: `\??\C:\pagefile.sys`.
fn paging_files(listed: &[String], select: Option<Select>) -> Vec<(String, String)> {
    let swap = |p: &str| {
        p.rsplit('/')
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("swapfile.sys"))
    };
    listed
        .iter()
        .filter_map(|l| {
            let p = l.strip_prefix(r"\??\").unwrap_or(l);
            let (drive, rest) = (p.get(..2)?, p.get(2..)?.strip_prefix('\\')?);
            (drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':'))
                .then(|| (drive.to_ascii_uppercase(), rest.replace('\\', "/")))
        })
        .filter(|(_, p)| match select {
            Some(Select::PageFiles) => !swap(p),
            Some(Select::SwapFiles) => swap(p),
            _ => false,
        })
        .collect()
}

impl Engine<'_> {
    pub(crate) fn t_memory_file(
        &mut self,
        t: &Target,
        acc: &mut Acc,
    ) -> Result<Option<String>, Fatal> {
        let volume = self.host.volume.clone();
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut list = vec![(volume.clone(), t.path.clone().unwrap_or_default())];
        #[cfg(windows)]
        if self.host.live {
            for f in paging_files(&super::api::paging_files(), t.select) {
                if !list
                    .iter()
                    .any(|(d, p)| *d == f.0 && p.eq_ignore_ascii_case(&f.1))
                {
                    list.push(f);
                }
            }
        }
        for (drive, path) in list {
            let host = format!("{drive}\\{}", path.replace('/', "\\"));
            let mut v = self.base_vars();
            v.insert("volume", drive.clone());
            v.insert("volume_letter", drive.trim_end_matches(':').into());
            v.insert("name", path.rsplit('/').next().unwrap_or(&path).into());
            let dest = fill(&t.dest, &v);
            let own = drive.eq_ignore_ascii_case(&volume);
            let raw = self.raw.filter(|_| own);
            if own && raw.is_none() && !self.host.live {
                // a copied tree: an ordinary file
                let hit = expand(&self.cache, "", &path, false).0.pop();
                if let Some(m) = hit {
                    acc.matched += 1;
                    if self.fits(t, &host, m.size, acc) {
                        self.store(self.src, &m.path, &dest, &t.id, "api", acc)?;
                    }
                } else {
                    acc.notes.push(format!("{host} is not there"));
                }
                continue;
            }
            // Windows holds these files open and keeps their content out of
            // a snapshot's reach, so the bytes come from the live volume. A
            // snapshot still says where they lie, which saves reading the
            // volume's whole index again.
            let opened;
            let parts: Vec<&str> = path.split('/').collect();
            let (ntfs, entry) = match raw.and_then(|r| r.find(&parts, None).map(|e| (r, e))) {
                Some(x) => x,
                None if self.host.live && raw.is_none_or(|r| r.origin() == "snapshot") => {
                    match super::open_raw(&format!(r"\\.\{drive}"), &drive, "live") {
                        Ok(n) => opened = n,
                        Err(e) => {
                            acc.failed += 1;
                            acc.notes.push(format!("{host}: cannot read {drive}: {e}"));
                            continue;
                        }
                    }
                    match opened.find(&parts, None) {
                        Some(e) => (&opened, e),
                        None => {
                            acc.notes.push(format!("{host} is not there"));
                            continue;
                        }
                    }
                }
                None => {
                    acc.notes.push(format!("{host} is not there"));
                    continue;
                }
            };
            acc.matched += 1;
            if !self.fits(t, &host, entry.size, acc) {
                continue;
            }
            let (origin, disk) = if ntfs.origin() == "snapshot" {
                match super::live_disk(&drive) {
                    Ok(d) => ("live", Some(d)),
                    Err(e) => {
                        acc.failed += 1;
                        acc.notes.push(format!("{host}: cannot read {drive}: {e}"));
                        continue;
                    }
                }
            } else {
                (ntfs.origin(), None)
            };
            let disk = std::cell::RefCell::new(disk);
            self.store_raw(
                &|c| match disk.borrow_mut().as_mut() {
                    Some(d) => ntfs.read_from(d, entry, c),
                    None => ntfs.read_entry(entry, c),
                },
                &dest,
                &host,
                origin,
                &t.id,
                acc,
            )?;
        }
        Ok(None)
    }

    /// Whether a file is within the target's limit and the disk's.
    fn fits(&mut self, t: &Target, host: &str, size: u64, acc: &mut Acc) -> bool {
        if let Some(max) = t.max_file_bytes.filter(|m| size > *m) {
            acc.notes.push(format!(
                "{host} not taken: {size} bytes, over the {max}-byte limit"
            ));
            return false;
        }
        if let Err(e) = self.reserve.room(size) {
            acc.failed += 1;
            acc.notes.push(format!("{host} not taken: {e}"));
            return false;
        }
        true
    }

    #[cfg(not(windows))]
    pub(crate) fn t_memory_image(
        &mut self,
        _: &Target,
        _: &mut Acc,
    ) -> Result<Option<String>, Fatal> {
        Ok(Some(NOT_LIVE.into()))
    }
    #[cfg(not(windows))]
    pub(crate) fn t_process_dump(
        &mut self,
        _: &Target,
        _: &mut Acc,
    ) -> Result<Option<String>, Fatal> {
        Ok(Some(NOT_LIVE.into()))
    }
}

#[cfg(windows)]
fn stored(s: forensicat_core::manifest::FileStatus) -> bool {
    s != forensicat_core::manifest::FileStatus::Failed
}

#[cfg(windows)]
pub(crate) use imp::Dll;

#[cfg(windows)]
mod imp {
    use std::ffi::CStr;
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use forensicat_core::manifest::FileStatus;
    use forensicat_core::status::{Made, MadeKind, MadeState};
    use forensicat_core::targets::{Select, Target};
    use forensicat_core::writer::{sha256_file, Codec};
    use serde_json::json;
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::pmem::{device_present, Device, Driver, DEVICE};
    use super::trust::Programs;
    use super::{mib, stored, NOT_LIVE};
    use crate::command::{self, show_arg, Outcome};
    use crate::engine::{Acc, Engine, Fatal};
    use crate::log::now_utc;
    use crate::memory::{pick, Image, Tool};
    use crate::windows::api::{background_mode, foreground_mode};
    use crate::windows::live::process::machines;
    use crate::windows::live::sys::{error_text, last_error, wide, Handle};

    /// The one go-winpmem release this was tested with: the only one whose
    /// driver Windows accepts, go-winpmem_amd64_1.0-rc2_signed.exe of
    /// github.com/Velocidex/WinPmem/releases/tag/v4.1.dev1.
    const TESTED_WINPMEM: &str = "86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4";

    /// A system library loaded when it is needed, from System32 and nowhere
    /// else.
    pub struct Dll(HMODULE);

    impl Dll {
        pub fn system(name: &str) -> Result<Dll, String> {
            let w = wide(name);
            let h = unsafe {
                LoadLibraryExW(
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if h.is_null() {
                return Err(format!("{name}: {}", error_text(last_error())));
            }
            Ok(Dll(h))
        }

        /// # Safety
        /// `F` is the function's own type.
        pub unsafe fn function<F: Copy>(&self, name: &CStr) -> Result<F, String> {
            const { assert!(std::mem::size_of::<F>() == std::mem::size_of::<usize>()) };
            let p = GetProcAddress(self.0, name.as_ptr().cast())
                .ok_or_else(|| format!("no function {}", name.to_string_lossy()))?;
            Ok(std::mem::transmute_copy(&p))
        }
    }

    fn physical_memory() -> u64 {
        let mut m = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
            return 0;
        }
        m.ullTotalPhys
    }

    /// Text a tool wrote, for a message.
    fn said(p: &Path) -> String {
        let b = std::fs::read(p).unwrap_or_default();
        let s = String::from_utf8_lossy(&b);
        let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if s.is_empty() {
            "it said nothing".into()
        } else {
            let cut: String = s.chars().take(600).collect();
            format!("it said: {cut}")
        }
    }

    fn safe_name(s: &str) -> String {
        s.chars()
            .map(|c| {
                if c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    impl Engine<'_> {
        pub(crate) fn t_memory_image(
            &mut self,
            t: &Target,
            acc: &mut Acc,
        ) -> Result<Option<String>, Fatal> {
            let Some(run) = self.memory.as_ref().filter(|_| self.host.live) else {
                return Ok(Some(NOT_LIVE.into()));
            };
            let expected = run.plan.sha256.clone();
            let Some(tool) = run.plan.tool.clone() else {
                acc.failed += 1;
                acc.notes.push(
                    "no memory tool: put go-winpmem beside pounce or name one with --memory-tool"
                        .into(),
                );
                return Ok(None);
            };
            if let Err(e) = self.image(t, &tool, expected, acc)? {
                acc.failed += 1;
                acc.notes.push(e);
            }
            Ok(None)
        }

        fn image(
            &mut self,
            t: &Target,
            tool: &Tool,
            expected: Option<String>,
            acc: &mut Acc,
        ) -> Result<Result<(), String>, Fatal> {
            let path = tool.path();
            let sha = match sha256_file(path) {
                Ok(h) => h,
                Err(e) => return Ok(Err(format!("{}: {e}", path.display()))),
            };
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            self.log.info(&format!(
                "memory tool {}, {size} bytes, sha256 {sha}",
                path.display()
            ));
            if expected.is_some_and(|e| e != sha) {
                return Ok(Err(format!(
                    "{} is not the tool --memory-tool-sha256 names (its SHA-256 is {sha}); not run",
                    path.display()
                )));
            }
            let ram = physical_memory();
            if let Err(e) = self.reserve.room(ram) {
                return Ok(Err(format!("no memory image: {e}")));
            }
            // whatever happens next, what is written so far is whole
            self.w.sync().map_err(Fatal)?;
            // xz at its best would take hours, while memory changes
            let before = self.w.codec();
            if matches!(before, Codec::Xz { .. }) {
                self.w
                    .set_codec(Codec::Xz {
                        preset: 0,
                        extreme: false,
                    })
                    .map_err(Fatal)?;
                acc.notes
                    .push("compressed at xz's fastest setting, to be done sooner".into());
            }
            let back = !self.priority
                && match foreground_mode() {
                    Ok(()) => true,
                    Err(e) => {
                        self.log
                            .warn(&format!("the image is read at background priority: {e}"));
                        false
                    }
                };
            let started = Instant::now();
            let r = match tool {
                Tool::WinPmem(p) => self.winpmem(t, p, &sha, acc),
                Tool::Own(p, args) => self.own_tool(t, p, args, &sha, ram, acc),
            };
            self.log.info(&format!(
                "memory image: finished after {:.0} s",
                started.elapsed().as_secs_f64()
            ));
            if back {
                if let Err(e) = background_mode() {
                    self.log
                        .warn(&format!("background priority not set again: {e}"));
                }
            }
            let r = r?;
            self.w.set_codec(before).map_err(Fatal)?;
            self.w.sync().map_err(Fatal)?;
            Ok(r)
        }

        fn winpmem(
            &mut self,
            t: &Target,
            tool: &Path,
            sha: &str,
            acc: &mut Acc,
        ) -> Result<Result<(), String>, Fatal> {
            const ARM64: u16 = 0xaa64;
            // the pseudo handle needs no closing, and closing it does nothing
            let me = Handle(unsafe { GetCurrentProcess() });
            if machines(&me).is_ok_and(|m| m.1 == ARM64) {
                return Ok(Err(
                    "WinPmem has no driver for Arm64 Windows; no memory image".into(),
                ));
            }
            if device_present() {
                return Ok(Err(format!(
                    "{DEVICE} is already there: a WinPmem driver that this run did not load; not touched"
                )));
            }
            if sha != TESTED_WINPMEM {
                self.log.warn(&format!(
                    "this go-winpmem is not the release pounce was tested with (sha256 {TESTED_WINPMEM})"
                ));
            }
            let risk = "loading WinPmem's driver to read physical memory: a small risk of a blue screen (CVE-2024-10972), and while it is loaded any administrator can misuse it (CVE-2024-12668)";
            self.log.warn(risk);
            self.warnings.push(risk.into());
            let pid = std::process::id();
            let service = format!("pounce_pmem_{pid}");
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            // on this host's own disk, wherever the collection goes, and where
            // only administrators can write: in Windows' Temp folder any user
            // could swap the file before it is loaded
            let file = PathBuf::from(format!(r"{root}\{service}.sys"));
            if let Some((st, p)) = &mut self.status {
                st.notes.push(format!(
                    "WinPmem's driver was loaded for this run as the service {service}; if the run is killed, remove it with pounce cleanup, or with: {}",
                    Driver::removal(&service, &file)
                ));
                st.made.push(Made {
                    kind: MadeKind::Driver,
                    state: MadeState::Making,
                    since_utc: now_utc(),
                    id: None,
                    volume: None,
                    service: Some(service.clone()),
                    file: Some(file.to_string_lossy().into_owned()),
                    before: Vec::new(),
                });
                let _ = crate::engine::write_status(st, p);
            }
            let said_at = self.spool_path();
            let out = match File::create(&said_at) {
                Ok(f) => f,
                Err(e) => return Ok(Err(format!("{}: {e}", said_at.display()))),
            };
            self.log.info(&format!(
                "running {} install --driver_path {} --service_name {service}",
                show_arg(&tool.to_string_lossy()),
                show_arg(&file.to_string_lossy())
            ));
            let mut driver = match Driver::load(tool, &service, &file, &out) {
                Ok(d) => d,
                Err(e) if !e.contains("NOT cleanly removed") => {
                    self.driver_is(MadeState::Removed);
                    return Ok(Err(format!("{e}; {}", said(&said_at))));
                }
                Err(e) => return Ok(Err(format!("{e}; {}", said(&said_at)))),
            };
            self.log.info(&format!(
                "driver loaded as the service {service}, from {}",
                file.display()
            ));
            self.driver_is(MadeState::Present);
            let r = self.read_device(t, tool, sha, acc);
            // unloaded before anything else, whether that worked or not
            match driver.unload() {
                Ok(()) => {
                    self.driver_is(MadeState::Removed);
                    self.log.info(&format!(
                        "driver unloaded; the service {service}, its file and {DEVICE} are gone"
                    ));
                }
                Err(e) => {
                    self.log.error(&e);
                    self.warnings.push(e.clone());
                    acc.partial += 1;
                    acc.notes.push(e);
                }
            }
            let r = r?;
            self.store_local(
                &said_at,
                &format!("{}/memory_tool_output.txt", t.dest),
                &tool.to_string_lossy(),
                &t.id,
                "command",
                acc,
            )?;
            Ok(r)
        }

        fn driver_is(&mut self, state: MadeState) {
            if let Some((st, p)) = &mut self.status {
                if let Some(m) = st
                    .made
                    .iter_mut()
                    .rev()
                    .find(|m| m.kind == MadeKind::Driver)
                {
                    m.state = state;
                }
                let _ = crate::engine::write_status(st, p);
            }
        }

        fn read_device(
            &mut self,
            t: &Target,
            tool: &Path,
            sha: &str,
            acc: &mut Acc,
        ) -> Result<Result<(), String>, Fatal> {
            let (mut dev, info) = match Device::open() {
                Ok(x) => x,
                Err(e) => return Ok(Err(e)),
            };
            let started = now_utc();
            let mut image = match Image::new(&mut dev, info.ranges.clone()) {
                Ok(i) => i,
                Err(e) => return Ok(Err(e)),
            };
            let (len, memory) = (image.len(), image.memory());
            self.log.info(&format!(
                "reading {} of memory in {} range(s)",
                mib(memory),
                info.ranges.len()
            ));
            let dest = format!("{}/physical_memory.raw", t.dest);
            self.store_reader(&mut image, len, &dest, DEVICE, &t.id, "winpmem", acc)?;
            let lost = image.unreadable_bytes();
            let ranges = |v: &[(u64, u64)]| {
                v.iter()
                    .map(|r| json!({"start": r.0, "length": r.1}))
                    .collect::<Vec<_>>()
            };
            const LISTED: usize = 20_000;
            let about = json!({
                "format": "forensicat.memory-image/1",
                "image": dest,
                "image_format": "raw: an offset in the file is a physical address; zeros where there is no memory and where it could not be read",
                "tool": {"path": tool.to_string_lossy(), "sha256": sha},
                "started_utc": started,
                "finished_utc": now_utc(),
                "size": len,
                "memory_bytes": memory,
                "ranges": ranges(&info.ranges),
                "cr3": format!("0x{:x}", info.cr3),
                "kernel_base": format!("0x{:x}", info.kernel_base),
                "nt_build": info.build & 0xffff,
                "unreadable_bytes": lost,
                "unreadable_ranges": image.unreadable.len(),
                "unreadable": ranges(&image.unreadable[..image.unreadable.len().min(LISTED)]),
            });
            let mut text = serde_json::to_vec_pretty(&about).unwrap_or_default();
            text.push(b'\n');
            self.store_made(
                &text,
                &format!("{}/physical_memory.json", t.dest),
                "what WinPmem's driver reports, and what could not be read",
                "live",
                &t.id,
                acc,
            )?;
            if lost == memory {
                return Ok(Err(
                    "the driver could read none of the memory; the image is all zeros".into(),
                ));
            }
            if lost > 0 {
                acc.notes.push(format!(
                    "{} of {} could not be read and are zeros in the image (physical_memory.json lists where)",
                    mib(lost),
                    mib(memory)
                ));
            }
            Ok(Ok(()))
        }

        /// The responder's own tool: run it, store every file it wrote.
        fn own_tool(
            &mut self,
            t: &Target,
            tool: &Path,
            args: &[String],
            sha: &str,
            ram: u64,
            acc: &mut Acc,
        ) -> Result<Result<(), String>, Fatal> {
            // the tool's file and the compressed copy of it, both
            if let Err(e) = self.reserve.room(ram.saturating_mul(2)) {
                return Ok(Err(format!("no memory image: {e}")));
            }
            let dir = self.work.join("memory");
            if let Err(e) = std::fs::create_dir(&dir) {
                return Ok(Err(format!("{}: {e}", dir.display())));
            }
            let base = dir.join("physical_memory");
            let args: Vec<String> = args
                .iter()
                .map(|a| a.replace("{out}", &base.to_string_lossy()))
                .collect();
            let line = std::iter::once(tool.to_string_lossy().into_owned())
                .chain(args.iter().cloned())
                .map(|a| show_arg(&a))
                .collect::<Vec<_>>()
                .join(" ");
            let note = format!("running the responder's memory tool, sha256 {sha}: {line}");
            self.log.warn(&note);
            self.warnings.push(note);
            let said_at = self.spool_path();
            let out = match File::create(&said_at) {
                Ok(f) => f,
                Err(e) => return Ok(Err(format!("{}: {e}", said_at.display()))),
            };
            let mut low = None;
            let r = command::run_while(
                tool,
                &args,
                &out,
                Duration::from_secs(4 * 3600),
                &mut || {
                    self.progress(None, Some(&t.id), false);
                    low = self.reserve.check().err();
                    low.is_none() && crate::stop::asked().is_none()
                },
            );
            drop(out);
            if let Some(e) = low {
                // half an image, in the way of everything still to come
                let _ = std::fs::remove_dir_all(&dir);
                return Ok(Err(format!("{line}: stopped: {e}")));
            }
            crate::stop::check().map_err(Fatal)?;
            let mut problem = match r {
                Ok(Outcome::Exited(0)) => None,
                Ok(Outcome::Exited(c)) => Some(format!("{line}: exit code {c}")),
                Ok(o) => Some(format!("{line}: {o:?}")),
                Err(e) => Some(format!("{line}: could not start: {e}")),
            };
            let mut wrote: Vec<PathBuf> = std::fs::read_dir(&dir)
                .map(|d| d.flatten().map(|e| e.path()).collect())
                .unwrap_or_default();
            wrote.sort();
            let mut any = false;
            for f in wrote.iter().filter(|f| f.is_file()) {
                let name = f.file_name().unwrap_or_default().to_string_lossy();
                any |= std::fs::metadata(f).is_ok_and(|m| m.len() > 0);
                let dest = format!("{}/{name}", t.dest);
                self.store_local(f, &dest, &line, &t.id, "memory_tool", acc)?;
                let _ = std::fs::remove_file(f);
            }
            self.store_local(
                &said_at,
                &format!("{}/memory_tool_output.txt", t.dest),
                &line,
                &t.id,
                "command",
                acc,
            )?;
            if !any && problem.is_none() {
                problem = Some(format!("{line}: it wrote no image to {}", dir.display()));
            }
            Ok(match problem {
                Some(p) => Err(format!("{p}; {}", said(&said_at))),
                None => Ok(()),
            })
        }

        pub(crate) fn t_process_dump(
            &mut self,
            t: &Target,
            acc: &mut Acc,
        ) -> Result<Option<String>, Fatal> {
            let Some(mut run) = self.memory.take().filter(|_| self.host.live) else {
                return Ok(Some(NOT_LIVE.into()));
            };
            let r = self.dumps(t, &mut run, acc);
            self.memory = Some(run);
            r.map(|()| None)
        }

        fn dumps(
            &mut self,
            t: &Target,
            run: &mut crate::memory::Run,
            acc: &mut Acc,
        ) -> Result<(), Fatal> {
            let lsass = self
                .host
                .windows
                .system32
                .as_ref()
                .map(|s| s.join("lsass.exe").to_string_lossy().into_owned())
                .unwrap_or_default();
            let procs = std::mem::take(&mut run.procs);
            let (chosen, notes) = pick(t, &procs, &lsass, &Programs::new());
            acc.notes.extend(notes);
            if chosen.is_empty() && acc.notes.is_empty() {
                acc.notes.push("no process matches".into());
            }
            if t.select == Some(Select::Lsass) && !chosen.is_empty() {
                let w = "--lsass: dumping lsass.exe, which holds passwords' hashes, tickets and keys of whoever is signed in; keep the collection accordingly";
                self.log.warn(w);
                self.warnings.push(w.into());
            }
            let mut count = 0;
            let mut left = t.cap_bytes.unwrap_or(u64::MAX);
            for (p, why) in chosen {
                acc.matched += 1;
                let who = format!("{} ({})", p.name, p.pid);
                if let Some(by) = run.dumped.get(&(p.pid, p.created)) {
                    acc.notes.push(format!("{who}: {why}; dumped by {by}"));
                    continue;
                }
                if t.max_count.is_some_and(|m| count >= m) || left == 0 {
                    acc.partial += 1;
                    acc.notes.push(format!(
                        "{who}: {why}; NOT dumped, this target's limit is reached"
                    ));
                    continue;
                }
                count += 1;
                let max = t.max_file_bytes.unwrap_or(u64::MAX).min(left);
                self.log.info(&format!("dumping {who}: {why}"));
                match self.dump(t, p, &lsass, max, acc)? {
                    Ok(n) => {
                        left = left.saturating_sub(n);
                        run.dumped.insert((p.pid, p.created), t.id.clone());
                        acc.notes.push(format!("{who}: {why}"));
                    }
                    Err(e) => {
                        acc.failed += 1;
                        acc.notes.push(format!("{who}: {why}; NOT dumped: {e}"));
                    }
                }
            }
            run.procs = procs;
            Ok(())
        }

        /// Dump one process to the work folder and store it. Returns the
        /// dump's size.
        fn dump(
            &mut self,
            t: &Target,
            p: &crate::memory::Proc,
            lsass: &str,
            max: u64,
            acc: &mut Acc,
        ) -> Result<Result<u64, String>, Fatal> {
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => return Ok(Err(e.to_string())),
            };
            let file = self.spool_path();
            let said_at = self.spool_path();
            let out = match File::create(&said_at) {
                Ok(f) => f,
                Err(e) => return Ok(Err(format!("{}: {e}", said_at.display()))),
            };
            let args = [
                "dump-process".to_string(),
                p.pid.to_string(),
                p.created.to_string(),
                file.to_string_lossy().into_owned(),
            ];
            let mut stopped = None;
            let r = command::run_while(&exe, &args, &out, Duration::from_secs(1800), &mut || {
                self.progress(None, Some(&t.id), false);
                let n = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
                // the stored copy of it needs as much again
                stopped = if n > max {
                    Some(format!("over the {max}-byte limit"))
                } else {
                    self.reserve.room(n).err()
                };
                stopped.is_none() && crate::stop::asked().is_none()
            });
            drop(out);
            let n = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
            let how = said(&said_at);
            let r = match (r, stopped) {
                (_, Some(why)) => Err(why),
                (Ok(Outcome::Exited(0)), None) if n > max => {
                    Err(format!("over the {max}-byte limit"))
                }
                (Ok(Outcome::Exited(0)), None) => Ok(()),
                (Ok(o), None) => Err(format!("{o:?}, {how}")),
                (Err(e), None) => Err(e.to_string()),
            };
            let r = match r {
                Ok(()) => {
                    let is_lsass = p
                        .path
                        .as_deref()
                        .unwrap_or_default()
                        .eq_ignore_ascii_case(lsass);
                    let dest = if is_lsass {
                        format!("{}/lsass.dmp", t.dest)
                    } else {
                        format!("{}/{}_{}.dmp", t.dest, safe_name(&p.name), p.pid)
                    };
                    let source = format!(
                        "process {} {}, started {}",
                        p.pid,
                        p.path.as_deref().unwrap_or(&p.name),
                        p.start_utc.as_deref().unwrap_or("at an unknown time")
                    );
                    if how.contains("held meanwhile") {
                        self.log.warn(&format!("{}: {how}", p.name));
                    }
                    let st: FileStatus =
                        self.store_local(&file, &dest, &source, &t.id, "minidump", acc)?;
                    if stored(st) {
                        Ok(n)
                    } else {
                        acc.failed -= 1;
                        Err("the dump could not be read back".into())
                    }
                }
                Err(e) => Err(e),
            };
            let _ = std::fs::remove_file(&file);
            let _ = std::fs::remove_file(&said_at);
            crate::stop::check().map_err(Fatal)?;
            Ok(r)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn system_libraries() {
            let d = Dll::system("kernel32.dll").unwrap();
            type F = unsafe extern "system" fn() -> u32;
            let f: F = unsafe { d.function(c"GetCurrentProcessId").unwrap() };
            assert_eq!(unsafe { f() }, std::process::id());
            assert!(unsafe { d.function::<F>(c"NoSuchFunction") }.is_err());
            assert!(Dll::system("no_such.dll").is_err());
            assert!(physical_memory() > 64 << 20);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_files_the_registry_lists() {
        let l: Vec<String> = [
            r"\??\C:\pagefile.sys",
            r"\??\d:\page files\big.sys",
            r"\??\C:\swapfile.sys",
            r"\Device\HarddiskVolume9\pagefile.sys",
            "",
            "C:",
        ]
        .map(String::from)
        .into();
        let f = |s| paging_files(&l, Some(s));
        let own = |d: &str, p: &str| (d.to_string(), p.to_string());
        assert_eq!(
            f(Select::PageFiles),
            [own("C:", "pagefile.sys"), own("D:", "page files/big.sys")]
        );
        assert_eq!(f(Select::SwapFiles), [own("C:", "swapfile.sys")]);
        assert!(paging_files(&l, None).is_empty());
    }
}
