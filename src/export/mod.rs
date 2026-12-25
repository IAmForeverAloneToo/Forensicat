//! Exports derived from the finished `timeline.jsonl`: Plaso `l2tcsv` (for
//! CSV timeline viewers such as Timeline Explorer; checked against Plaso
//! itself, not against any viewer) and, on request, a TSK body file. Both are written in
//! one streaming pass over `timeline.jsonl` as it is on disk, so they hold
//! exactly its events, in its order, and memory does not grow with the
//! timeline. Every core works on that pass ([`crate::lines`]); what is written
//! does not depend on how many there are. Both are then read back and reconciled with `timeline.jsonl` and
//! the manifest's per-file counts. See docs/exports.md.
//!
//! `timeline.jsonl` stays the authoritative output: these formats cannot hold
//! every value exactly (see each module for what they force).

pub mod bodyfile;
pub mod l2tcsv;
pub mod row;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::lines::{self, Batch, Head, LineReader};
use crate::output::{OutFile, Written};
use crate::run::FileEntry;

pub const L2TCSV_FILE: &str = "timeline.l2t.csv";
pub const BODYFILE_FILE: &str = "timeline.body";

/// Where the format definitions come from (docs/exports.md).
pub const L2TCSV_REFERENCE: &str = "Plaso l2tcsv output module (plaso/output/l2t_csv.py, shared_dsv.py), log2timeline/plaso @ 34d63daad1beee52006f93de75ff17934700e3af";
pub const BODYFILE_REFERENCE: &str = "The Sleuth Kit body file format 3.x (MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime), as read by TSK mactime and Plaso's bodyfile parser";

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub l2tcsv: bool,
    pub bodyfile: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            l2tcsv: true,
            bodyfile: false,
        }
    }
}

/// One export as written.
#[derive(Debug, Clone, Serialize)]
pub struct Exported {
    pub file: &'static str,
    pub format: &'static str,
    pub reference: &'static str,
    /// Data rows (the l2tcsv header line is not counted).
    pub rows: u64,
    pub header_lines: u64,
    /// Events with no line, by reason (body file only).
    pub skipped: BTreeMap<&'static str, u64>,
    /// Rows and skipped events per source ID.
    #[serde(skip)]
    pub per_source: BTreeMap<String, (u64, u64)>,
    #[serde(flatten)]
    pub written: Written,
}

struct Writer {
    f: OutFile,
    ex: Exported,
}

fn io_err(name: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{name}: {e}")
}

/// What one batch of the timeline adds to one export.
#[derive(Default)]
struct Part {
    bytes: Vec<u8>,
    rows: u64,
    skipped: BTreeMap<&'static str, u64>,
    per_source: BTreeMap<String, (u64, u64)>,
}

impl Part {
    fn source(&mut self, id: &str) -> &mut (u64, u64) {
        if !self.per_source.contains_key(id) {
            self.per_source.insert(id.to_string(), (0, 0));
        }
        self.per_source.get_mut(id).unwrap()
    }

    fn row(&mut self, id: &str, line: &str) -> Result<(), String> {
        lines::push_line(&mut self.bytes, line.as_bytes())?;
        self.rows += 1;
        self.source(id).0 += 1;
        Ok(())
    }

    fn skip(&mut self, id: &str, why: &'static str) {
        self.source(id).1 += 1;
        *self.skipped.entry(why).or_default() += 1;
    }
}

impl Writer {
    fn add(&mut self, p: Part) -> Result<(), String> {
        self.f.write_all(&p.bytes).map_err(io_err(self.ex.file))?;
        self.ex.rows += p.rows;
        for (why, n) in p.skipped {
            *self.ex.skipped.entry(why).or_default() += n;
        }
        for (id, (rows, skipped)) in p.per_source {
            let c = self.ex.per_source.entry(id).or_default();
            c.0 += rows;
            c.1 += skipped;
        }
        Ok(())
    }
}

/// The rows one batch of the timeline gives in each export.
fn parts(b: &Batch, opts: Options) -> ([Part; 2], Option<String>) {
    let [mut l2t, mut body] = [Part::default(), Part::default()];
    let error = b.each(|n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("exports: timeline.jsonl line {n}: {e}"))?;
        let r =
            row::from_event(&v).map_err(|e| format!("exports: timeline.jsonl line {n}: {e}"))?;
        // A local time Forensicat could not convert to UTC has no place in a UTC
        // export: it is counted as skipped in both formats.
        if r.time.status == "local" {
            l2t.skip(&r.source_id, SKIP_LOCAL_TIME);
            body.skip(&r.source_id, SKIP_LOCAL_TIME);
            return Ok(());
        }
        if opts.l2tcsv {
            l2t.row(&r.source_id, &l2tcsv::line(&r))
                .map_err(|e| format!("{L2TCSV_FILE}: {e}"))?;
        }
        if opts.bodyfile {
            match bodyfile::line(&r) {
                Ok(l) => body
                    .row(&r.source_id, &l)
                    .map_err(|e| format!("{BODYFILE_FILE}: {e}"))?,
                Err(why) => body.skip(&r.source_id, why),
            }
        }
        Ok(())
    });
    ([l2t, body], error)
}

/// Write the requested exports from `out/timeline.jsonl`. `timeline` is what
/// was written to it; the pass also checks the file still matches. The rows
/// are made by `workers` threads and written in the timeline's order.
pub fn write(
    out: &Path,
    timeline: &Written,
    opts: Options,
    workers: usize,
) -> Result<Vec<Exported>, String> {
    let mut l2t = if opts.l2tcsv {
        let mut f = OutFile::create(out, L2TCSV_FILE).map_err(io_err(L2TCSV_FILE))?;
        f.line(l2tcsv::header().as_bytes())
            .map_err(io_err(L2TCSV_FILE))?;
        Some(Writer {
            f,
            ex: exported(L2TCSV_FILE, "l2tcsv", L2TCSV_REFERENCE, 1),
        })
    } else {
        None
    };
    let mut body = if opts.bodyfile {
        Some(Writer {
            f: OutFile::create(out, BODYFILE_FILE).map_err(io_err(BODYFILE_FILE))?,
            ex: exported(BODYFILE_FILE, "bodyfile", BODYFILE_REFERENCE, 0),
        })
    } else {
        None
    };
    if l2t.is_none() && body.is_none() {
        return Ok(Vec::new());
    }
    let read = lines::for_batches(
        &out.join("timeline.jsonl"),
        workers,
        |b| parts(&b, opts),
        |[for_l2t, for_body]| {
            for (w, part) in [(l2t.as_mut(), for_l2t), (body.as_mut(), for_body)] {
                if let Some(w) = w {
                    w.add(part)?;
                }
            }
            Ok(())
        },
    )?;
    if read.lines != timeline.lines || read.sha256 != timeline.sha256 {
        return Err("exports: timeline.jsonl changed after it was written".into());
    }
    let mut done = Vec::new();
    for w in [l2t, body].into_iter().flatten() {
        let mut ex = w.ex;
        ex.written = w.f.finish().map_err(io_err(ex.file))?;
        done.push(ex);
    }
    Ok(done)
}

fn exported(
    file: &'static str,
    format: &'static str,
    reference: &'static str,
    header_lines: u64,
) -> Exported {
    let mut skipped = BTreeMap::new();
    if format == "bodyfile" {
        skipped.insert(bodyfile::SKIP_NO_VALID_TIME, 0);
        skipped.insert(bodyfile::SKIP_UNIX_SECOND_ZERO, 0);
        skipped.insert(bodyfile::SKIP_BEFORE_1970, 0);
    }
    Exported {
        file,
        format,
        reference,
        rows: 0,
        header_lines,
        skipped,
        per_source: BTreeMap::new(),
        written: Written {
            lines: 0,
            bytes: 0,
            sha256: String::new(),
        },
    }
}

/// Why an event has no row in either export: a local time not converted to UTC.
pub const SKIP_LOCAL_TIME: &str = "local_time_not_converted";

/// What a reader expects for one timeline event, taken from the JSON text
/// (not from the code that wrote the exports).
struct Expect {
    /// The line of `timeline.jsonl`.
    n: u64,
    source_id: String,
    /// `time.value` when the time is valid.
    value: Option<String>,
    row: ExpectRow,
}

enum ExpectRow {
    /// No row: a local time not converted to UTC, or no time a body file holds.
    None,
    L2t {
        date: String,
        time: String,
        timezone: &'static str,
        filename: String,
    },
    Body {
        seconds: i64,
        /// Text the name must hold.
        path: String,
    },
}

fn expect(n: u64, line: &[u8], is_l2t: bool) -> Result<Expect, String> {
    let v = Head::of(line).map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
    let sid = v.source["source_id"].as_str();
    let rel = v.source["relative_path"].as_str();
    let (Some(sid), Some(rel)) = (sid, rel) else {
        return Err(format!("timeline.jsonl line {n}: no source"));
    };
    let value = match (v.time["status"].as_str(), v.time["value"].as_str()) {
        (Some("valid"), Some(t)) => Some(t.to_string()),
        _ => None,
    };
    let local = v.time["status"].as_str() == Some("local");
    let seconds = value.as_deref().and_then(unix_seconds_of);
    let row = if local {
        ExpectRow::None
    } else if is_l2t {
        let (date, time, timezone) = match &value {
            Some(t) if t.len() >= 19 => (
                format!("{}/{}/{}", &t[5..7], &t[8..10], &t[0..4]),
                t[11..19].to_string(),
                l2tcsv::TIME_ZONE,
            ),
            _ => (l2tcsv::NO_DATE.into(), l2tcsv::NO_TIME.into(), "-"),
        };
        ExpectRow::L2t {
            date,
            time,
            timezone,
            filename: l2tcsv::sanitize(rel),
        }
    } else {
        match seconds {
            Some(seconds) if seconds > 0 => ExpectRow::Body {
                seconds,
                path: format!(
                    "relative_path={}; ",
                    bodyfile::controls_to_caret(rel).replace('\\', "/")
                ),
            },
            _ => ExpectRow::None,
        }
    };
    Ok(Expect {
        n,
        source_id: sid.to_string(),
        value,
        row,
    })
}

/// One line of an export as read back. The fields of an `l2tcsv` row are
/// places in the batch it was read with.
enum Back {
    Header,
    L2t {
        date: Range<usize>,
        time: Range<usize>,
        timezone: Range<usize>,
        filename: Range<usize>,
        source_id: Range<usize>,
    },
    Body(bodyfile::ReadLine),
}

/// The rows of a batch of an export: each parsed, or why it could not be.
struct BackRows {
    b: Batch,
    rows: std::vec::IntoIter<Result<Back, String>>,
}

fn read_back(b: Batch, is_l2t: bool) -> BackRows {
    let start = b.bytes().as_ptr() as usize;
    let place = |s: &str| {
        let at = s.as_ptr() as usize - start;
        at..at + s.len()
    };
    let rows: Vec<Result<Back, String>> = b
        .iter()
        .map(|(n, l)| {
            let l = std::str::from_utf8(l).map_err(|e| format!("not UTF-8: {e}"))?;
            if is_l2t && n == 1 {
                return if l == l2tcsv::header() {
                    Ok(Back::Header)
                } else {
                    Err(format!("header is {l:?}"))
                };
            }
            if !is_l2t {
                return bodyfile::parse(l).map(Back::Body);
            }
            let r = l2tcsv::parse(l)?;
            Ok(Back::L2t {
                date: place(r.date),
                time: place(r.time),
                timezone: place(r.timezone),
                filename: place(r.filename),
                source_id: place(r.source_id),
            })
        })
        .collect();
    BackRows {
        rows: rows.into_iter(),
        b,
    }
}

/// Whether a row says what its event says.
fn compare(want: &Expect, got: &Back, b: &Batch) -> Result<(), String> {
    let text = |r: &Range<usize>| std::str::from_utf8(&b.bytes()[r.clone()]).unwrap_or("");
    match (&want.row, got) {
        (
            ExpectRow::L2t {
                date,
                time,
                timezone,
                filename,
            },
            Back::L2t {
                date: d,
                time: t,
                timezone: z,
                filename: f,
                source_id,
            },
        ) => {
            if (text(d), text(t), text(z)) != (date.as_str(), time.as_str(), *timezone) {
                return Err(format!(
                    "date/time/timezone {},{},{} but the event's time is {:?}",
                    text(d),
                    text(t),
                    text(z),
                    want.value
                ));
            }
            if text(source_id) != want.source_id {
                return Err("source_id differs from timeline.jsonl".into());
            }
            if text(f) != filename {
                return Err("filename differs from the relative path".into());
            }
        }
        (ExpectRow::Body { seconds, path }, Back::Body(r)) => {
            if r.source_id != want.source_id {
                return Err("source_id differs from timeline.jsonl".into());
            }
            if r.times.iter().any(|&t| t != 0 && t != *seconds) || r.times.iter().all(|&t| t == 0) {
                return Err(format!(
                    "times {:?} but the event's time is {:?} ({seconds})",
                    r.times, want.value
                ));
            }
            if !r.name.contains(path) {
                return Err("name lacks the relative path".into());
            }
        }
        _ => return Err("not a row of this format".into()),
    }
    Ok(())
}

/// Whole seconds since 1970 for a canonical Forensicat UTC text, rounded toward the
/// past. Parsed from the text, independently of the writer's tick arithmetic.
fn unix_seconds_of(text: &str) -> Option<i64> {
    let ts: jiff::Timestamp = text.parse().ok()?;
    Some(ts.as_second() - i64::from(ts.subsec_nanosecond() < 0))
}

/// Read every export back from disk and reconcile it line by line with
/// `timeline.jsonl` and with the manifest's per-file event counts. Returns
/// the problems found; none means the exports are complete and consistent.
pub fn reconcile(
    out: &Path,
    files: &[FileEntry],
    exported: &[Exported],
    workers: usize,
) -> Vec<String> {
    let mut problems = Vec::new();
    for ex in exported {
        if let Err(e) = reconcile_one(out, files, ex, workers) {
            problems.push(format!("{}: {e}", ex.file));
        }
    }
    problems
}

fn reconcile_one(
    out: &Path,
    files: &[FileEntry],
    ex: &Exported,
    workers: usize,
) -> Result<(), String> {
    let is_l2t = ex.format == "l2tcsv";
    let timeline = LineReader::open(&out.join("timeline.jsonl"))?;
    let export = LineReader::open(&out.join(ex.file))?;
    // reading a row back costs much less than reading an event
    let for_rows = workers.div_ceil(4);
    let (counts, w) = std::thread::scope(|s| {
        let mut events = lines::ordered(s, (workers - for_rows).max(1), timeline, |b: Batch| {
            let mut want = Vec::new();
            let error = b.each(|n, line| {
                want.push(expect(n, line, is_l2t)?);
                Ok(())
            });
            (want, error)
        });
        let mut rows = lines::ordered(s, for_rows, export, |b| read_back(b, is_l2t));
        let counts = in_step(&mut events, &mut rows, ex)?;
        events.finish().finish()?;
        Ok::<_, String>((counts, rows.finish().finish()?))
    })?;
    let rows: u64 = counts.values().map(|c| c.0).sum();
    if w.lines != ex.written.lines || w.sha256 != ex.written.sha256 {
        return Err("on disk differs from what was written".into());
    }
    if w.lines != rows + ex.header_lines {
        return Err(format!(
            "{} lines, expected {}",
            w.lines,
            rows + ex.header_lines
        ));
    }
    for f in files {
        let (r, s) = counts.get(&f.source_id).copied().unwrap_or((0, 0));
        if r + s != f.events {
            return Err(format!(
                "{}: {r} row(s) and {s} skipped event(s), manifest says {} event(s)",
                f.relative_path, f.events
            ));
        }
        if ex.per_source.get(&f.source_id).copied().unwrap_or((0, 0)) != (r, s) {
            return Err(format!(
                "{}: per-file counts read back differ from those written",
                f.relative_path
            ));
        }
    }
    if counts.len() > files.iter().filter(|f| f.events > 0).count() {
        return Err("rows for a source the manifest does not list".into());
    }
    Ok(())
}

/// Goes through the timeline and an export side by side. Gives the rows and
/// the skipped events of each source.
fn in_step(
    events: impl Iterator<Item = (Vec<Expect>, Option<String>)>,
    mut back: impl Iterator<Item = BackRows>,
    ex: &Exported,
) -> Result<BTreeMap<String, (u64, u64)>, String> {
    // the batch of the export being compared, and its next row
    let mut batch: Option<BackRows> = None;
    let mut next = |batch: &mut Option<BackRows>| loop {
        if let Some(r) = batch.as_mut().and_then(|b| b.rows.next()) {
            return Some(r);
        }
        *batch = Some(back.next()?);
    };
    if ex.header_lines > 0 {
        match next(&mut batch) {
            Some(Ok(Back::Header)) => {}
            Some(Err(e)) => return Err(e),
            _ => return Err("header is None".into()),
        }
    }
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let (mut rows, mut skipped) = (0u64, 0u64);
    for (want, error) in events {
        for e in want {
            if !counts.contains_key(&e.source_id) {
                counts.insert(e.source_id.clone(), (0, 0));
            }
            let c = counts.get_mut(&e.source_id).unwrap();
            if matches!(e.row, ExpectRow::None) {
                c.1 += 1;
                skipped += 1;
                continue;
            }
            let (Some(got), Some(b)) = (next(&mut batch), &batch) else {
                return Err(format!("ends before timeline.jsonl line {}", e.n));
            };
            c.0 += 1;
            rows += 1;
            got.and_then(|g| compare(&e, &g, &b.b)).map_err(|m| {
                format!(
                    "line {} (timeline.jsonl line {}): {m}",
                    ex.header_lines + rows,
                    e.n
                )
            })?;
        }
        if let Some(e) = error {
            return Err(e);
        }
    }
    if next(&mut batch).is_some() {
        return Err("has more lines than timeline.jsonl events".into());
    }
    if rows != ex.rows {
        return Err(format!("{rows} rows read back, {} written", ex.rows));
    }
    if ex.skipped.values().sum::<u64>() != skipped {
        return Err(format!(
            "{skipped} events without a line read back, {} recorded",
            ex.skipped.values().sum::<u64>()
        ));
    }
    Ok(counts)
}

/// The manifest's `exports` object.
pub fn manifest(exported: &[Exported], files: &[FileEntry]) -> Value {
    let mut m = serde_json::Map::new();
    for ex in exported {
        let mut v = serde_json::to_value(ex).unwrap_or(Value::Null);
        if ex.format == "l2tcsv" {
            v["timezone"] = "UTC".into();
            v["time_precision"] = "date and time columns are whole seconds (truncated); extra holds time_utc at full 100 ns precision".into();
            v["no_valid_time"] = "as Plaso writes it: date 00/00/0000, time '--:--:--, timezone -, MACB ...., type Not a time; notes say why".into();
        } else {
            v["time_base"] = "seconds since 1970-01-01 UTC (truncated toward the past); name holds time_utc at full 100 ns precision".into();
            let by: serde_json::Map<String, Value> = files
                .iter()
                .filter_map(|f| {
                    let s = ex.per_source.get(&f.source_id)?.1;
                    (s > 0).then(|| (f.source_id.clone(), Value::from(s)))
                })
                .collect();
            v["skipped_by_source"] = Value::Object(by);
        }
        v["evidence_time_zone_applied"] = false.into();
        v["local_times"] = "times a source wrote in local time are converted to UTC in timeline.jsonl with the input's time zone (time.local on the event); those that could not be converted have no row (local_time_not_converted)".into();
        m.insert(ex.file.to_string(), v);
    }
    Value::Object(m)
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The "Exports" section of `report.md`.
pub fn report_section(exported: &[Exported]) -> String {
    let mut o = String::new();
    if exported.is_empty() {
        return o;
    }
    let _ = writeln!(o, "## Exports\n");
    let _ = writeln!(
        o,
        "Derived from `timeline.jsonl`, which stays the authoritative output. Times are UTC; the exports never apply a time zone themselves. Times a source wrote in local time were converted to UTC in `timeline.jsonl` with the input's time zone, and those that could not be converted have no row (`local_time_not_converted`). Both formats hold whole seconds only (truncated); every row keeps the full 100 ns UTC time and its source ID, relative path and locator. Read back and reconciled with `timeline.jsonl` and every file's event count.\n"
    );
    let _ = writeln!(o, "| File | Format | Rows | Events without a row |");
    let _ = writeln!(o, "|---|---|---:|---|");
    for ex in exported {
        let skipped = if ex.skipped.is_empty() {
            "none".to_string()
        } else {
            ex.skipped
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            o,
            "| `{}` | {} | {} | {} |",
            ex.file,
            ex.format,
            ex.rows,
            md(&skipped)
        );
    }
    let _ = writeln!(o);
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::Disposition;
    use std::fs;
    use std::path::PathBuf;

    const SID: &str = "forensicat-src-0123456789abcdef";

    fn entry(events: u64) -> FileEntry {
        FileEntry {
            source_id: SID.into(),
            relative_path: "C/$MFT".into(),
            evidence_instance: "case".into(),
            size: None,
            sha256: None,
            artifact: Some("mft"),
            disposition: Disposition::ParsedWithEvents,
            reason: String::new(),
            events,
            errors: 0,
            warnings: 0,
            first_event_time: None,
            last_event_time: None,
            evtx: None,
            mft: None,
            usn: None,
            registry: None,
            details: None,
            path_not_unicode: false,
        }
    }

    /// A directory holding a three-event timeline.jsonl (one invalid time).
    fn setup(name: &str) -> (PathBuf, Written) {
        let d =
            std::env::temp_dir().join(format!("forensicat-export-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let ev = |t: Value, off: u64| {
            serde_json::json!({"forensicat_schema":"forensicat.timeline.event/1","time":t,
                "source":{"source_id":SID,"relative_path":"C/$MFT","evidence_instance":"case","artifact":"mft"},
                "locator":{"file_offset":off,"mft_entry":off/1024,"mft_sequence":1},
                "event":{"attribute":"$STANDARD_INFORMATION","macb":"MACB","path":"\\a, b|c%d.txt","in_use":true}})
        };
        let valid = |ft: i64, v: &str| serde_json::json!({"status":"valid","value":v,"filetime":ft,"field":"$STANDARD_INFORMATION"});
        let mut f = OutFile::create(&d, "timeline.jsonl").unwrap();
        for e in [
            ev(
                valid(131124751716816408, "2016-07-08T18:12:51.6816408Z"),
                1024,
            ),
            ev(
                valid(131124751726816408, "2016-07-08T18:12:52.6816408Z"),
                2048,
            ),
            ev(
                serde_json::json!({"status":"invalid","value":null,"filetime":null,"raw":"0","reason":"FILETIME is zero (unset)","field":"$STANDARD_INFORMATION"}),
                3072,
            ),
        ] {
            f.line(&serde_json::to_vec(&e).unwrap()).unwrap();
        }
        let w = f.finish().unwrap();
        (d, w)
    }

    const BOTH: Options = Options {
        l2tcsv: true,
        bodyfile: true,
    };

    #[test]
    fn writes_and_reconciles() {
        let (d, w) = setup("ok");
        let ex = write(&d, &w, BOTH, 2).unwrap();
        assert_eq!(ex.len(), 2);
        assert_eq!((ex[0].rows, ex[1].rows), (3, 2));
        assert_eq!(ex[1].skipped[bodyfile::SKIP_NO_VALID_TIME], 1);
        assert!(reconcile(&d, &[entry(3)], &ex, 2).is_empty());
        // a manifest that counts differently is caught
        let p = reconcile(&d, &[entry(4)], &ex, 2);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("manifest says 4 event(s)"), "{p:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tampered_exports_are_caught() {
        let (d, w) = setup("tamper");
        let ex = write(&d, &w, BOTH, 2).unwrap();
        let l2t = d.join(L2TCSV_FILE);
        let good = fs::read_to_string(&l2t).unwrap();
        // a wrong date
        fs::write(
            &l2t,
            good.replacen("07/08/2016,18:12:52", "07/08/2016,18:12:53", 1),
        )
        .unwrap();
        let p = reconcile(&d, &[entry(3)], &ex, 2);
        assert!(p.iter().any(|x| x.contains("date/time/timezone")), "{p:?}");
        // a missing last row
        let cut: Vec<&str> = good.lines().collect();
        fs::write(&l2t, cut[..cut.len() - 1].join("\n") + "\n").unwrap();
        let p = reconcile(&d, &[entry(3)], &ex, 2);
        assert!(p.iter().any(|x| x.contains("ends before")), "{p:?}");
        // an extra row
        fs::write(&l2t, format!("{good}{}\n", cut[1])).unwrap();
        let p = reconcile(&d, &[entry(3)], &ex, 2);
        assert!(p.iter().any(|x| x.contains("more lines")), "{p:?}");
        // a body file line whose time moved
        let body = d.join(BODYFILE_FILE);
        let b = fs::read_to_string(&body).unwrap();
        fs::write(&body, b.replace("|1468001572|", "|1468001573|")).unwrap();
        let p = reconcile(&d, &[entry(3)], &ex, 2);
        assert!(
            p.iter()
                .any(|x| x.contains("timeline.body") && x.contains("times")),
            "{p:?}"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn write_failures_are_errors() {
        // the export cannot be created (a leftover temporary file is in the way)
        let (d, w) = setup("fail-create");
        fs::write(d.join(format!("{BODYFILE_FILE}.partial")), b"").unwrap();
        let e = write(&d, &w, BOTH, 2).unwrap_err();
        assert!(e.contains(BODYFILE_FILE), "{e}");
        assert!(!d.join(BODYFILE_FILE).exists() && !d.join(L2TCSV_FILE).exists());
        fs::remove_dir_all(&d).unwrap();
        // timeline.jsonl is not what was written
        let (d, mut w) = setup("fail-changed");
        w.sha256 = "0".repeat(64);
        let e = write(&d, &w, BOTH, 2).unwrap_err();
        assert!(e.contains("changed"), "{e}");
        assert!(!d.join(L2TCSV_FILE).exists());
        fs::remove_dir_all(&d).unwrap();
        // timeline.jsonl cannot be read
        let (d, w) = setup("fail-read");
        fs::remove_file(d.join("timeline.jsonl")).unwrap();
        assert!(write(&d, &w, BOTH, 2).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn delimiters_in_values_cannot_shift_fields() {
        let (d, w) = setup("delims");
        let ex = write(&d, &w, BOTH, 2).unwrap();
        let l2t = fs::read_to_string(d.join(L2TCSV_FILE)).unwrap();
        assert!(l2t.lines().all(|l| l.split(',').count() == 17));
        assert!(
            l2t.contains("/a  b|c%d.txt") || l2t.contains("\\a  b|c%d.txt"),
            "{l2t}"
        );
        let body = fs::read_to_string(d.join(BODYFILE_FILE)).unwrap();
        assert!(body.lines().all(|l| l.split('|').count() == 11));
        assert!(body.contains("/a, b%7Cc%25d.txt (forensicat: "), "{body}");
        assert!(reconcile(&d, &[entry(3)], &ex, 2).is_empty());
        fs::remove_dir_all(&d).unwrap();
    }
}
