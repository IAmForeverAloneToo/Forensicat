//! What the live lists of Windows and Linux have in common: records as they
//! were read, and the file they are written to (docs/live-data-format.md).

use forensicat_core::live::{CollectedAs, CollectorRef, Header, Record, Writer, FORMAT};
use serde_json::{Map, Value};

use crate::engine::{LiveFile, LiveOutcome};
use crate::log::now_utc;

/// Records of one list, as read from the system.
pub struct Taken<T> {
    pub taken_utc: String,
    pub rows: Vec<T>,
    /// What could not be read: what it concerns, and why.
    pub problems: Vec<(Map<String, Value>, String)>,
    /// How many of them the system never allows (a protected process), or
    /// are over before they can be read (a process that ended).
    pub expected: usize,
}

impl<T> Default for Taken<T> {
    fn default() -> Self {
        Taken {
            taken_utc: now_utc(),
            rows: Vec::new(),
            problems: Vec::new(),
            expected: 0,
        }
    }
}

impl<T> Taken<T> {
    pub fn problem(&mut self, about: Value, message: &str) {
        let about = match about {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        self.problems.push((about, message.into()));
    }
}

/// What every list of a run says in its header.
pub struct Origin {
    pub platform: &'static str,
    pub host: String,
    pub boot_utc: Option<String>,
    pub collected_as: CollectedAs,
}

impl Origin {
    pub fn write<R: Record>(&self, t: Taken<R>, method: &str) -> Result<LiveOutcome, String> {
        let h = Header {
            format: FORMAT.into(),
            list: R::LIST,
            platform: self.platform.into(),
            host: self.host.clone(),
            taken_utc: t.taken_utc,
            boot_utc: self.boot_utc.clone(),
            collector: CollectorRef {
                name: "pounce".into(),
                version: crate::VERSION.into(),
                pid: std::process::id(),
            },
            collected_as: self.collected_as.clone(),
            method: method.into(),
        };
        let io = |e: std::io::Error| e.to_string();
        let mut w = Writer::new(Vec::new(), &h).map_err(io)?;
        for r in &t.rows {
            w.add(r).map_err(io)?;
        }
        let gaps = t.rows.iter().filter(|r| !r.unread().is_empty()).count();
        let problems = t.problems.len();
        for (about, m) in t.problems {
            w.problem(about, &m).map_err(io)?;
        }
        let (bytes, end) = w.finish(&now_utc()).map_err(io)?;
        Ok(LiveOutcome::File(LiveFile {
            bytes,
            records: end.records,
            gaps: gaps as u64,
            method: method.into(),
            expected_problems: t.expected as u64,
            problems: (problems - t.expected) as u64,
        }))
    }
}
