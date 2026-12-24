//! The drives besides the system one. Each is opened when its turn comes,
//! through a snapshot of its own where its file system can have one, read by
//! every target that wants it, and closed again before the next, so that at
//! most one snapshot exists besides the system drive's. User profiles that
//! were moved to another drive are read then too.

use std::cell::RefCell;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use forensicat_core::manifest::{Snapshot, TargetStatus};
use forensicat_core::targets::{Entry, Kind, Lister, Scope, Target};

use super::{Host, Opened, Reading, User};
use crate::engine::{csv, decide, Acc, Decision, Engine, Fatal, HostCtx, Selection};
use crate::log::Log;
use crate::source::{Consume, Source};

/// A drive letter and what is behind it.
#[derive(Debug, Clone, Default)]
pub struct Drive {
    /// `D:`
    pub letter: String,
    /// As Windows names it (`NTFS`, `ReFS`, `exFAT`); empty when not known.
    pub filesystem: String,
    pub label: String,
    pub total: Option<u64>,
    pub free: Option<u64>,
    /// Why it cannot be read: locked by BitLocker, or no file system.
    pub problem: Option<String>,
    /// `--source-volume`: the folder or image that stands for it.
    pub given: Option<PathBuf>,
}

/// A drive with what a target needs to know of the host while it is read.
pub struct Volume {
    pub drive: Drive,
    pub host: HostCtx,
}

/// What `Source` says of whichever drive is open.
#[derive(Default)]
pub struct View {
    now: RefCell<Option<Rc<Opened>>>,
}

impl View {
    pub fn now(&self) -> Option<Rc<Opened>> {
        self.now.borrow().clone()
    }

    fn with<T>(&self, f: impl FnOnce(&dyn Source) -> io::Result<T>) -> io::Result<T> {
        match self.now().as_deref().and_then(Opened::source) {
            Some(s) => f(s),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "no drive is open")),
        }
    }
}

impl Lister for View {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        self.with(|s| s.list(dir))
    }
    fn links(&self, dir: &str) -> Vec<Entry> {
        self.with(|s| Ok(s.links(dir))).unwrap_or_default()
    }
}

impl Source for View {
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()> {
        self.with(|s| s.read(path, consume))
    }
    fn host_path(&self, path: &str) -> String {
        self.with(|s| Ok(s.host_path(path)))
            .unwrap_or_else(|_| path.into())
    }
    fn origin(&self) -> &'static str {
        self.with(|s| Ok(s.origin())).unwrap_or("live")
    }
    fn owner_sid(&self, path: &str) -> Option<String> {
        self.with(|s| Ok(s.owner_sid(path))).ok().flatten()
    }
}

/// The other drives of the host, and what has become of them.
#[derive(Default)]
pub struct Others {
    pub volumes: Vec<Volume>,
    pub view: View,
    pub no_vss: bool,
    /// For the manifest.
    pub snapshots: RefCell<Vec<Snapshot>>,
    /// The snapshot that exists now, for whoever ends the run.
    pub shadow: RefCell<Option<String>>,
    /// The drives that were read.
    pub read: RefCell<Vec<String>>,
}

/// The drives this run can read besides `system`: the host's fixed drives,
/// or those given with `--source-volume`.
pub fn drives(live: bool, system: &str, given: &[(String, PathBuf)], log: &mut Log) -> Vec<Drive> {
    if !live {
        return given
            .iter()
            .map(|(letter, path)| Drive {
                letter: letter.clone(),
                // an image that opens is NTFS; of a folder nothing is known
                filesystem: if path.is_dir() { "" } else { "NTFS" }.into(),
                given: Some(path.clone()),
                ..Drive::default()
            })
            .collect();
    }
    #[cfg(windows)]
    let all = super::host::drives(system, log);
    #[cfg(not(windows))]
    let all: Vec<Drive> = Vec::new();
    let _ = (system, &log);
    all
}

/// Put the profiles that lie on each drive with it.
pub fn volumes(drives: Vec<Drive>, main: &HostCtx, no_vss: bool, log: &mut Log) -> Others {
    let away = &main.windows.away;
    for (letter, u) in away {
        if !drives.iter().any(|d| d.letter == *letter) {
            log.warn(&format!(
                "the profile {letter}\\{} is not on a drive this run reads; not collected",
                u.rel.replace('/', "\\")
            ));
        }
    }
    let volumes = drives
        .into_iter()
        .map(|drive| {
            let (here, there): (Vec<_>, Vec<_>) =
                away.iter().cloned().partition(|(l, _)| *l == drive.letter);
            let system = main.users.iter().map(|u| (main.volume.clone(), u.clone()));
            Volume {
                host: HostCtx {
                    live: main.live,
                    volume: drive.letter.clone(),
                    users: here.into_iter().map(|(_, u)| u).collect::<Vec<User>>(),
                    windows: Host {
                        windir: main.windows.windir.clone(),
                        system32: main.windows.system32.clone(),
                        away: there.into_iter().chain(system).collect(),
                        ..Host::default()
                    },
                },
                drive,
            }
        })
        .collect();
    Others {
        volumes,
        no_vss,
        ..Others::default()
    }
}

/// A target of the drives, what it has so far, and the drives it could say
/// nothing about.
struct Going<'t> {
    t: &'t Target,
    acc: Acc,
    skipped: Vec<String>,
    /// How many drives it was run on.
    on: usize,
}

const PHASE: &str = "other_volumes";

impl<'a> Engine<'a> {
    /// Run the `other_volume` targets on each drive, and on the profiles
    /// that lie there the user targets already run for the system drive's.
    pub(crate) fn other_volumes(&mut self, list: &[Target], sel: &Selection) -> Result<(), Fatal> {
        let mut going = Vec::new();
        for t in list.iter().filter(|t| t.scope == Scope::OtherVolume) {
            match decide(t, sel) {
                Decision::Skip(why) => self.skipped(t, why),
                Decision::Run | Decision::Record => going.push(Going {
                    t,
                    acc: Acc::default(),
                    skipped: Vec::new(),
                    on: 0,
                }),
            }
        }
        let Some(others) = self.others else {
            for g in going {
                self.skipped(g.t, "this source has no other drives".into());
            }
            return Ok(());
        };
        let users: Vec<&Target> = list
            .iter()
            .filter(|t| self.waiting.contains_key(&t.id))
            .collect();
        let wanted = |v: &&Volume| !going.is_empty() || !v.host.users.is_empty();
        let volumes: Vec<&Volume> = others.volumes.iter().filter(wanted).collect();
        if going.is_empty() && volumes.is_empty() {
            return Ok(());
        }
        let phase = self.phase_start(PHASE);
        let (src, host) = (self.src, self.host);
        let mut unread = Vec::new();
        for v in volumes {
            let letter = &v.drive.letter;
            crate::stop::check().map_err(Fatal)?;
            let opened = match &v.drive.problem {
                Some(p) => Err(p.clone()),
                None => self.open_other(others, &v.drive),
            };
            if let Err(e) = opened {
                let w = format!("{letter} could not be read, so nothing was taken from it: {e}");
                self.log.warn(&w);
                self.warnings.push(w);
                unread.push(letter.as_str());
                continue;
            }
            others.read.borrow_mut().push(letter.clone());
            self.progress(Some(PHASE), None, true);
            self.look_at(&others.view, &v.host);
            self.on_other = true;
            let result = self.one_volume(v, &mut going, &users);
            self.on_other = false;
            self.look_at(src, host);
            // what is left open here is closed by whoever ends the run
            result?;
            self.close_other(others);
        }
        for g in going {
            let Going {
                t,
                mut acc,
                mut skipped,
                on,
            } = g;
            skipped.dedup();
            let mut why = None;
            if on == 0 && acc.is_empty() {
                acc.notes.push(if !unread.is_empty() {
                    format!("{} could not be read", unread.join(" and "))
                } else if others.volumes.is_empty() {
                    format!("{} is the only drive", self.host.volume)
                } else {
                    format!("no other drive has {}", t.filesystems.join(" or "))
                });
            } else if skipped.len() == on && acc.is_empty() {
                why = Some(skipped.join("; "));
            } else {
                acc.notes.extend(skipped);
            }
            let r = self.result_of(t, acc, why);
            self.targets.push(r);
        }
        self.phase_end(phase)
    }

    fn skipped(&mut self, t: &Target, why: String) {
        let mut r = self.blank(t, TargetStatus::Skipped);
        r.notes.push(why);
        self.targets.push(r);
    }

    fn one_volume(
        &mut self,
        v: &Volume,
        going: &mut [Going<'_>],
        users: &[&Target],
    ) -> Result<(), Fatal> {
        let d = &v.drive;
        for g in going {
            let fits = g.t.filesystems.is_empty()
                || d.filesystem.is_empty()
                || g.t
                    .filesystems
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(&d.filesystem));
            if !fits {
                continue;
            }
            g.on += 1;
            self.progress(None, Some(&g.t.id), false);
            if let Err(e) = self.reserve.check() {
                g.acc.failed += 1;
                g.acc.notes.push(format!("{} not taken: {e}", d.letter));
                continue;
            }
            let why = if g.t.kind == Kind::VolumeInfo {
                self.volume_info(g.t, d, &mut g.acc)?;
                None
            } else {
                self.visit(g.t, &mut g.acc)?
            };
            g.skipped.extend(why);
        }
        if v.host.users.is_empty() {
            return Ok(());
        }
        let mut there = Vec::new();
        for u in &v.host.users {
            if self.dir_exists(&u.rel) {
                there.push(u.name.as_str());
            } else {
                self.log.warn(&format!(
                    "profile path not present: {}",
                    self.src.host_path(&u.rel)
                ));
            }
        }
        self.log.info(&format!(
            "{} user profile(s) on {}: {}",
            there.len(),
            d.letter,
            there.join(", ")
        ));
        for t in users {
            let Some((mut acc, why)) = self.waiting.remove(&t.id) else {
                continue;
            };
            self.progress(None, Some(&t.id), false);
            match self.reserve.check() {
                Ok(()) => {
                    self.visit(t, &mut acc)?;
                }
                Err(e) => {
                    acc.failed += 1;
                    acc.notes.push(format!("{} not taken: {e}", d.letter));
                }
            }
            // in place of what it said after the system drive
            let r = self.result_of(t, acc.clone(), why.clone());
            if let Some(slot) = self.targets.iter_mut().find(|x| x.id == t.id) {
                *slot = r;
            }
            self.waiting.insert(t.id.clone(), (acc, why));
        }
        Ok(())
    }

    fn open_other(&mut self, others: &Others, d: &Drive) -> Result<(), String> {
        let opened = if let Some(p) = &d.given {
            super::open_given(p, &d.letter, self.log)
                .map_err(|e| format!("{}: {e}", p.display()))?
        } else {
            let how = Reading {
                // the only two of Windows' file systems that can have one
                // (learn.microsoft.com/en-us/windows-server/storage/refs/refs-overview)
                no_snapshot: if others.no_vss {
                    Some("--no-vss".into())
                } else if d.is(&["NTFS", "ReFS"]) {
                    None
                } else {
                    Some(format!("{} has no snapshots", d.filesystem))
                },
                raw: if d.is(&["NTFS"]) {
                    None
                } else {
                    Some(format!("{} has no $MFT", d.filesystem))
                },
            };
            let (mut st, path) = self.status.take().expect("a live run has its status");
            let o = super::open_live(how, &d.letter, &mut st, &path, self.log);
            self.status = Some((st, path));
            o
        };
        others
            .snapshots
            .borrow_mut()
            .extend(opened.snapshots.iter().cloned());
        *others.shadow.borrow_mut() = opened.shadow_id.clone();
        *others.view.now.borrow_mut() = Some(Rc::new(opened));
        // a drive that answers but does not list has nothing to give
        others.view.list("").map(|_| ()).map_err(|e| {
            self.close_other(others);
            e.to_string()
        })
    }

    fn close_other(&mut self, others: &Others) {
        if let Some((mut st, path)) = self.status.take() {
            others.close(&mut st, self.log);
            let _ = crate::engine::write_status(&st, &path);
            self.status = Some((st, path));
        }
    }

    fn volume_info(&mut self, t: &Target, d: &Drive, acc: &mut Acc) -> Result<(), Fatal> {
        let mb = |n: Option<u64>| n.map(|n| (n >> 20).to_string()).unwrap_or_default();
        let bytes = csv(
            &["Volume", "Label", "FileSystem", "TotalMB", "FreeMB"],
            &[vec![
                d.letter.clone(),
                d.label.clone(),
                d.filesystem.clone(),
                mb(d.total),
                mb(d.free),
            ]],
        );
        let dest = forensicat_core::targets::fill(&t.dest, &self.base_vars());
        self.store_bytes(
            &bytes,
            &dest,
            &format!("description of {} generated by pounce", d.letter),
            &t.id,
            acc,
        )
    }
}

impl Drive {
    fn is(&self, names: &[&str]) -> bool {
        names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&self.filesystem))
    }
}

impl Others {
    /// Close the drive that is open, and remove its snapshot.
    pub fn close(&self, st: &mut forensicat_core::status::Status, log: &mut Log) {
        self.view.now.borrow_mut().take();
        super::remove_snapshot(
            &mut self.shadow.borrow_mut().take(),
            &mut self.snapshots.borrow_mut(),
            st,
            log,
        );
    }
}
