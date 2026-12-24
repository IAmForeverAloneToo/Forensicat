//! What taking memory is on both systems, around the part that reads it: the
//! limits, the pace, and the notes for the manifest.

use std::time::Instant;

use forensicat_core::targets::{Select, Target};
use forensicat_core::writer::Codec;
use serde_json::{json, Value};

use super::{pick, unjudged, Files, Proc, Run};
use crate::engine::{Acc, Engine, Fatal};
use crate::os::{background_mode, foreground_mode};

/// Done, or why not: neither ends the run.
pub type Tried<T> = Result<Result<T, String>, Fatal>;

pub fn mib(n: u64) -> String {
    if n < 1 << 20 {
        return format!("{} KiB", n.div_ceil(1 << 10));
    }
    format!("{} MiB", n.div_ceil(1 << 20))
}

/// Ranges as `physical_memory.json` lists them, and no more than it can hold.
pub fn listed(v: &[(u64, u64)]) -> Vec<Value> {
    const MOST: usize = 20_000;
    v.iter()
        .take(MOST)
        .map(|r| json!({"start": r.0, "length": r.1}))
        .collect()
}

/// A process's name as part of a file name.
pub fn safe_name(s: &str) -> String {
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

/// Where a dump came from, for the manifest.
pub fn dump_source(p: &Proc) -> String {
    format!(
        "process {} {}, started {}",
        p.pid,
        p.path.as_deref().unwrap_or(&p.name),
        p.start_utc.as_deref().unwrap_or("at an unknown time")
    )
}

impl Engine<'_> {
    /// Take an image of `ram` bytes of memory with `take`: only when it fits,
    /// at normal priority and with a fast compression, because memory changes
    /// for as long as it is read.
    pub(crate) fn imaging(
        &mut self,
        ram: u64,
        acc: &mut Acc,
        take: &mut dyn FnMut(&mut Self, &mut Acc) -> Tried<()>,
    ) -> Tried<()> {
        if let Err(e) = self.reserve.room(ram) {
            return Ok(Err(format!("no memory image: {e}")));
        }
        // whatever happens next, what is written so far is whole
        self.w.sync().map_err(Fatal)?;
        // xz at its best would take hours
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
        let r = take(self, acc);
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

    /// Dump the processes the target's rule picks, each with `dump`, which is
    /// given the most bytes it may take and returns how many it took.
    pub(crate) fn dumps(
        &mut self,
        t: &Target,
        run: &mut Run,
        lsass: &str,
        files: &dyn Files,
        acc: &mut Acc,
        dump: &mut dyn FnMut(&mut Self, &Proc, u64, &mut Acc) -> Tried<u64>,
    ) -> Result<(), Fatal> {
        let procs = std::mem::take(&mut run.procs);
        let (chosen, notes) = pick(t, &procs, lsass, files);
        acc.notes.extend(notes);
        let denied = unjudged(t, &procs);
        if denied > 0 {
            acc.failed += 1;
            acc.notes.push(format!(
                "{denied} process(es) could not be checked: their program or their open files could not be read"
            ));
        }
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
            match dump(self, p, max, acc)? {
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
}
