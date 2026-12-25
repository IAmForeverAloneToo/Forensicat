//! The memory targets on Linux: the image of physical memory, and a core file
//! of each process a rule picks. pounce reads both itself.

mod core;
#[cfg(fuzzing)]
pub use core::fuzz;
mod image;

use std::path::Path;

use forensicat_core::manifest::FileStatus;
use forensicat_core::targets::Target;
use serde_json::json;

use crate::engine::{Acc, Engine, Fatal};
use crate::log::now_utc;
use crate::memory::take::{dump_source, listed, mib, safe_name, Tried};
use crate::memory::{Files, Proc};
use crate::windows::memory::NOT_LIVE;

/// The kernel's lockdown mode: `none`, `integrity` or `confidentiality`. None
/// when it has no lockdown or does not say.
fn lockdown() -> Option<String> {
    let s = std::fs::read_to_string("/sys/kernel/security/lockdown").ok()?;
    let at = s.find('[')?;
    Some(s[at + 1..].split(']').next()?.to_string())
}

const CAP_SYS_RAWIO: u32 = 17;
const CAP_SYS_PTRACE: u32 = 19;

/// Whether this process has a capability, or the kernel does not say.
fn capable(cap: u32) -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let eff = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
    eff.and_then(|x| u64::from_str_radix(x.trim(), 16).ok())
        .is_none_or(|x| x >> cap & 1 == 1)
}

/// What stands behind a refusal, where the system says so.
fn blocked_by() -> &'static str {
    if !crate::os::is_elevated() {
        "; reading physical memory needs root"
    } else if lockdown().as_deref() == Some("confidentiality") {
        "; the kernel is locked down (confidentiality), which keeps its memory from root as well until the next boot"
    } else if !capable(CAP_SYS_RAWIO) {
        "; this process has no CAP_SYS_RAWIO, as in most containers and some services"
    } else {
        ""
    }
}

struct Programs;

impl Files for Programs {
    /// A program whose file was replaced, as an update does, is not gone.
    fn exists(&self, p: &Proc) -> Option<bool> {
        let path = p.path.as_deref()?;
        // as the process sees it, which may be in a container
        let there = || std::fs::symlink_metadata(format!("/proc/{}/root{path}", p.pid)).is_ok();
        Some(!p.deleted || (path.starts_with('/') && there()))
    }
    fn signed(&self, _: &str) -> Result<bool, String> {
        Err("a program on Linux carries no signature".into())
    }
}

impl Engine<'_> {
    pub(crate) fn t_memory_image(
        &mut self,
        t: &Target,
        acc: &mut Acc,
    ) -> Result<Option<String>, Fatal> {
        if self.memory.is_none() || !self.host.live {
            return Ok(Some(NOT_LIVE.into()));
        }
        if let Err(e) = self.linux_image(t, acc)? {
            acc.failed += 1;
            acc.notes.push(e);
        }
        Ok(None)
    }

    fn linux_image(&mut self, t: &Target, acc: &mut Acc) -> Tried<()> {
        let blocked = |e: String| Ok(Err(format!("memory capture blocked: {e}{}", blocked_by())));
        let ranges = match image::ranges() {
            Ok(r) => r,
            Err(e) => return blocked(e),
        };
        let (source, refused) = image::choose(&ranges);
        let tried: Vec<String> = refused
            .iter()
            .map(|(s, why)| format!("{s}: {why}"))
            .collect();
        let Some(source) = source else {
            return blocked(tried.join("; "));
        };
        for r in &tried {
            self.log.info(&format!("not read from {r}"));
        }
        let ram = ranges.iter().map(|r| r.end - r.start).sum();
        self.imaging(ram, acc, &mut |e, acc| {
            let missing = image::missing(&source, &ranges);
            e.log.info(&format!(
                "reading {} of memory in {} range(s) from {source}, with AVML {}",
                mib(ram),
                ranges.len(),
                image::AVML
            ));
            let started = now_utc();
            let (mut lime, thread) = image::start(source.clone(), ranges.clone());
            let size = lime.len();
            let dest = format!("{}/physical_memory.lime", t.dest);
            let from = source.to_string();
            let st = e.store_reader(&mut lime, size, &dest, &from, &t.id, "avml", acc)?;
            drop(lime);
            let taken = thread.join().unwrap_or_else(|_| image::Taken {
                why: Some("AVML ended in a panic".into()),
                gave_up: true,
                ..Default::default()
            });
            let mut lost = taken.lost.clone();
            // what AVML gave up on can be what the source does not have
            lost.retain(|l| !missing.iter().any(|m| m.0 <= l.0 && l.0 + l.1 <= m.0 + m.1));
            let sum = |v: &[(u64, u64)]| v.iter().map(|r| r.1).sum::<u64>();
            let (lost_bytes, missing_bytes) = (sum(&lost), sum(&missing));
            let spans: Vec<(u64, u64)> = ranges.iter().map(|r| (r.start, r.end - r.start)).collect();
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
            let about = json!({
                "format": "forensicat.memory-image/1",
                "image": dest,
                "image_format": "LiME version 1, one record for each range; zeros where the memory could not be read",
                "tool": {"name": "AVML", "version": image::AVML, "built_in": true},
                "source": from,
                "refused": refused.iter().map(|(s, why)| json!({"source": s, "why": why})).collect::<Vec<_>>(),
                "started_utc": started,
                "finished_utc": now_utc(),
                "size": size,
                "memory_bytes": ram,
                "ranges": listed(&spans),
                "kernel_release": release.trim(),
                "lockdown": lockdown(),
                "not_in_source_bytes": missing_bytes,
                "not_in_source": listed(&missing),
                "unreadable_bytes": lost_bytes,
                "unreadable_ranges": lost.len(),
                "unreadable": listed(&lost),
                "unreadable_why": taken.why,
            });
            let mut text = serde_json::to_vec_pretty(&about).unwrap_or_default();
            text.push(b'\n');
            e.store_made(
                &text,
                &format!("{}/physical_memory.json", t.dest),
                "what the kernel lists as memory, and what could not be read",
                "live",
                &t.id,
                acc,
            )?;
            if lost_bytes + missing_bytes >= ram {
                return Ok(Err(format!(
                    "none of the memory could be read; the image is all zeros: {}",
                    taken.why.unwrap_or_default()
                )));
            }
            if missing_bytes > 0 {
                acc.notes.push(format!(
                    "{} of {} is not in {source} and is zeros in the image (physical_memory.json lists where)",
                    mib(missing_bytes),
                    mib(ram)
                ));
            }
            if lost_bytes > 0 {
                acc.notes.push(format!(
                    "{} of {} could not be read and are zeros in the image (physical_memory.json lists where): {}",
                    mib(lost_bytes),
                    mib(ram),
                    taken.why.clone().unwrap_or_default()
                ));
            }
            if taken.gave_up && lost_bytes > 0 && st == FileStatus::Complete {
                e.cut_short(&dest, "reading was given up before the end", acc);
            }
            e.kernel_files(t, release.trim(), acc)?;
            Ok(Ok(()))
        })
    }

    /// Call a stored file partial after all.
    fn cut_short(&mut self, dest: &str, why: &str, acc: &mut Acc) {
        if let Some(f) = self.files.iter_mut().rev().find(|f| f.path == dest) {
            f.status = FileStatus::Partial;
            f.error = Some(why.into());
            acc.partial += 1;
            self.log.warn(&format!("Partial {dest}: {why}"));
        }
    }

    /// The kernel's own description of itself, without which no tool finds
    /// its way in the image: its types, and where its symbols are.
    fn kernel_files(&mut self, t: &Target, release: &str, acc: &mut Acc) -> Result<(), Fatal> {
        for (path, name) in [
            ("sys/kernel/btf/vmlinux".to_string(), "btf_vmlinux"),
            ("proc/kallsyms".to_string(), "kallsyms"),
            (format!("boot/System.map-{release}"), "System.map"),
        ] {
            if Path::new("/").join(&path).exists() {
                let dest = format!("{}/kernel/{name}", t.dest);
                self.store(self.src, &path, &dest, &t.id, "api", acc)?;
            }
        }
        Ok(())
    }

    pub(crate) fn t_process_dump(
        &mut self,
        t: &Target,
        acc: &mut Acc,
    ) -> Result<Option<String>, Fatal> {
        let Some(mut run) = self.memory.take().filter(|_| self.host.live) else {
            return Ok(Some(NOT_LIVE.into()));
        };
        let r = self.dumps(t, &mut run, "", &Programs, acc, &mut |e, p, max, acc| {
            e.core(t, p, max, acc)
        });
        self.memory = Some(run);
        r.map(|()| None)
    }

    /// Store one process's memory. Returns the size of the file.
    fn core(&mut self, t: &Target, p: &Proc, max: u64, acc: &mut Acc) -> Tried<u64> {
        let mut core = match core::Core::open(p.pid, p.created) {
            Ok(c) => c,
            Err(e) => return Ok(Err(e)),
        };
        let size = core.len();
        if size > max {
            return Ok(Err(format!("{size} bytes, over the {max}-byte limit")));
        }
        if let Err(e) = self.reserve.room(size) {
            return Ok(Err(e));
        }
        let base = format!("{}/{}_{}", t.dest, safe_name(&p.name), p.pid);
        let (dest, source) = (format!("{base}.core"), dump_source(p));
        let st = self.store_reader(&mut core, size, &dest, &source, &t.id, "proc_mem", acc)?;
        let source = format!("/proc/{}/maps", p.pid);
        self.store_made(
            &core.maps,
            &format!("{base}.maps.txt"),
            &source,
            "live",
            &t.id,
            acc,
        )?;
        let (lost, all) = (core.lost_bytes(), core.memory());
        if lost > 0 {
            // a running process gives memory back all the time
            let ended = !core.there();
            acc.notes.push(format!(
                "{} ({}): {} of {} could not be read and are zeros in the dump{}",
                p.name,
                p.pid,
                mib(lost),
                mib(all),
                if ended {
                    ": the process ended meanwhile"
                } else {
                    ""
                }
            ));
            if lost == all {
                self.cut_short(&dest, "none of the process's memory could be read", acc);
            } else if (ended || lost > all / 100) && st == FileStatus::Complete {
                self.cut_short(&dest, "some of the process's memory could not be read", acc);
            }
        }
        Ok(Ok(size))
    }
}
