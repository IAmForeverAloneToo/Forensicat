//! Analyst pivots: six filtered views of `timeline.jsonl` (execution,
//! logon/authentication, persistence, lateral movement, PowerShell, network),
//! written as `pivots/<name>.jsonl` once the timeline is on disk and verified.
//!
//! A pivot row points back at its timeline line by number and SHA-256, and
//! carries the event's time, source and record locator unchanged, the IDs of
//! the rules that matched it, and a few fields named by the rules. Rules are
//! data (`rules.json`), each citing public references; see `docs/pivots.md`.
//!
//! Every core works on it, and memory stays bounded: the timeline is read in
//! batches of lines ([`crate::lines`]), and the rows of each batch are written
//! in timeline order as soon as they are found, so nothing is sorted or kept
//! beyond the few batches being worked on. Afterwards every pivot file is read back and
//! reconciled line by line against the timeline (see [`reconcile`]).

pub mod rules;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::Path;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::discover::hex;
use crate::lines::{self, Batch, Head, Row, RowReader};
use crate::output::{OutFile, Written};
use rules::{field_label, field_values, EventView, RuleSet, Verdict, PIVOT_NAMES};

pub const PIVOT_SCHEMA: &str = "forensicat.pivot/1";
pub const DIR: &str = "pivots";

/// Counts for one rule.
#[derive(Debug, Clone, Default, serde::Serialize, PartialEq, Eq)]
pub struct RuleCount {
    /// Timeline events the rule matched.
    pub matches: u64,
    /// Timeline events from the rule's artifact type and log (provider and
    /// channel), matched or not: 0 means the source was not in the timeline.
    pub candidates: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PivotResult {
    pub rows: u64,
    pub by_rule: BTreeMap<String, RuleCount>,
    /// Rows per source ID.
    pub by_source: BTreeMap<String, u64>,
    pub written: Option<Written>,
}

pub struct Pivots {
    pub rules: RuleSet,
    pub timeline_lines: u64,
    /// In `PIVOT_NAMES` order.
    pub pivots: Vec<(&'static str, PivotResult)>,
}

impl Pivots {
    pub fn file_name(p: &str) -> String {
        format!("{DIR}/{p}.jsonl")
    }

    /// The manifest's `pivots` block.
    pub fn manifest(&self) -> Value {
        let mut ps = Map::new();
        for (name, r) in &self.pivots {
            ps.insert(
                name.to_string(),
                serde_json::json!({
                    "file": Pivots::file_name(name),
                    "rows": r.rows,
                    "rules": r.by_rule,
                    "rows_by_source": r.by_source,
                }),
            );
        }
        serde_json::json!({
            "note": "Each pivot is a filtered view of timeline.jsonl. A row is a lead for review, not a detection or verdict. A rule with 0 candidates had no event from its log or artifact in the timeline, so its 0 matches say nothing about activity.",
            "ruleset": {
                "schema": rules::RULES_SCHEMA,
                "version": self.rules.version,
                "sha256": self.rules.sha256,
                "rules": self.rules.rules.len(),
                "documentation": "docs/pivots.md",
            },
            "timeline_lines_read": self.timeline_lines,
            "pivots": ps,
        })
    }

    /// Output entries (`pivots/<name>.jsonl` -> lines, bytes, SHA-256).
    pub fn outputs(&self) -> Vec<(String, Written)> {
        self.pivots
            .iter()
            .filter_map(|(n, r)| r.written.clone().map(|w| (Pivots::file_name(n), w)))
            .collect()
    }
}

/// Rule IDs that matched one event, per pivot (index into `PIVOT_NAMES`).
/// `counts` has an entry for each rule, in rule order.
pub fn classify(rs: &RuleSet, line: &Value, counts: Option<&mut [RuleCount]>) -> [Vec<usize>; 6] {
    let view = EventView::new(line);
    let mut hits: [Vec<usize>; 6] = Default::default();
    let mut counts = counts;
    for (i, r) in rs.rules.iter().enumerate() {
        let v = r.evaluate(&view);
        let p = PIVOT_NAMES.iter().position(|n| *n == r.pivot).unwrap_or(0);
        if let Some(c) = counts.as_deref_mut() {
            if v != Verdict::NotCandidate {
                c[i].candidates += 1;
            }
            if v == Verdict::Match {
                c[i].matches += 1;
            }
        }
        if v == Verdict::Match {
            hits[p].push(i);
        }
    }
    hits
}

/// The fields a row shows: each rule's fields, in rule order, without repeats.
/// A field with one value is a string, with several an array; a field with
/// no value is left out.
fn row_fields(rs: &RuleSet, rule_idx: &[usize], line: &Value) -> Map<String, Value> {
    let mut m = Map::new();
    for &i in rule_idx {
        for f in &rs.rules[i].fields {
            let label = field_label(f);
            if m.contains_key(label) {
                continue;
            }
            let mut vals = field_values(line, f);
            match vals.len() {
                0 => {}
                1 => {
                    m.insert(label.to_string(), Value::String(vals.remove(0)));
                }
                _ => {
                    m.insert(
                        label.to_string(),
                        Value::Array(vals.into_iter().map(Value::String).collect()),
                    );
                }
            }
        }
    }
    m
}

/// The row for one timeline line in one pivot.
pub fn make_row(
    rs: &RuleSet,
    pivot: &str,
    rule_idx: &[usize],
    line_no: u64,
    line_sha: &str,
    line: &Value,
) -> Value {
    let mut row = Map::new();
    row.insert("forensicat_schema".into(), PIVOT_SCHEMA.into());
    row.insert("pivot".into(), pivot.into());
    row.insert(
        "rules".into(),
        Value::Array(
            rule_idx
                .iter()
                .map(|&i| rs.rules[i].id.clone().into())
                .collect(),
        ),
    );
    row.insert("timeline_line".into(), line_no.into());
    row.insert("timeline_line_sha256".into(), line_sha.into());
    for k in ["time", "source", "locator"] {
        row.insert(k.into(), line[k].clone());
    }
    if line["source"]["artifact"] == "evtx" {
        let e = &line["event"];
        let mut s = Map::new();
        for k in [
            "provider",
            "channel",
            "event_id",
            "event_record_id",
            "computer",
        ] {
            s.insert(k.into(), e[k].clone());
        }
        row.insert("summary".into(), Value::Object(s));
    }
    row.insert(
        "fields".into(),
        Value::Object(row_fields(rs, rule_idx, line)),
    );
    Value::Object(row)
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// What one batch of the timeline adds to the pivots.
struct Part {
    by_rule: Vec<RuleCount>,
    pivots: [PivotPart; 6],
}

#[derive(Default)]
struct PivotPart {
    bytes: Vec<u8>,
    rows: u64,
    by_source: BTreeMap<String, u64>,
}

fn part(rs: &RuleSet, b: &Batch) -> (Part, Option<String>) {
    let mut out = Part {
        by_rule: vec![RuleCount::default(); rs.rules.len()],
        pivots: Default::default(),
    };
    let error = b.each(|n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
        let hits = classify(rs, &v, Some(&mut out.by_rule));
        if hits.iter().all(Vec::is_empty) {
            return Ok(());
        }
        let sha = sha_hex(line);
        let sid = v["source"]["source_id"].as_str().unwrap_or("");
        for (p, idx) in hits.iter().enumerate() {
            if idx.is_empty() {
                continue;
            }
            let row = make_row(rs, PIVOT_NAMES[p], idx, n, &sha, &v);
            let bytes = serde_json::to_vec(&row).map_err(|e| e.to_string())?;
            let to = &mut out.pivots[p];
            lines::push_line(&mut to.bytes, &bytes)
                .map_err(|e| format!("{}: {e}", Pivots::file_name(PIVOT_NAMES[p])))?;
            to.rows += 1;
            *to.by_source.entry(sid.to_string()).or_default() += 1;
        }
        Ok(())
    });
    (out, error)
}

/// Read `timeline.jsonl` back from disk and write the six pivot files, with
/// `workers` threads finding and making the rows. `expected` is what the
/// timeline writer recorded; the bytes pivoted must hash to it, so the pivots
/// derive from the verified timeline.
pub fn build(out: &Path, expected: &Written, workers: usize) -> Result<Pivots, String> {
    let rs = RuleSet::builtin()?;
    let dir = out.join(DIR);
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut writers = Vec::new();
    let mut results: Vec<PivotResult> = Vec::new();
    for p in PIVOT_NAMES {
        writers.push(
            OutFile::create(&dir, &format!("{p}.jsonl"))
                .map_err(|e| format!("{}: {e}", Pivots::file_name(p)))?,
        );
        results.push(PivotResult::default());
    }
    let mut by_rule = vec![RuleCount::default(); rs.rules.len()];
    let mut write_err: Option<String> = None;
    let read = lines::for_batches(
        &out.join("timeline.jsonl"),
        workers,
        |b| part(&rs, &b),
        |part| {
            for (sum, c) in by_rule.iter_mut().zip(part.by_rule) {
                sum.matches += c.matches;
                sum.candidates += c.candidates;
            }
            for (p, found) in part.pivots.into_iter().enumerate() {
                if let Err(e) = writers[p].write_all(&found.bytes) {
                    let e = format!("{}: {e}", Pivots::file_name(PIVOT_NAMES[p]));
                    write_err = Some(e.clone());
                    return Err(e);
                }
                results[p].rows += found.rows;
                for (sid, n) in found.by_source {
                    *results[p].by_source.entry(sid).or_default() += n;
                }
            }
            Ok(())
        },
    );
    if let Some(e) = write_err {
        return Err(e);
    }
    let read = read.map_err(|e| format!("reading timeline.jsonl for pivots: {e}"))?;
    if read.sha256 != expected.sha256 || read.lines != expected.lines {
        return Err(
            "timeline.jsonl changed between writing and pivoting (SHA-256 or line count differs)"
                .into(),
        );
    }
    for (k, (w, r)) in writers.into_iter().zip(results.iter_mut()).enumerate() {
        let w = w
            .finish()
            .map_err(|e| format!("{}: {e}", Pivots::file_name(PIVOT_NAMES[k])))?;
        r.written = Some(w);
        r.by_rule = std::iter::zip(&rs.rules, &by_rule)
            .filter(|(rule, _)| rule.pivot == PIVOT_NAMES[k])
            .map(|(rule, c)| (rule.id.clone(), c.clone()))
            .collect();
    }
    Ok(Pivots {
        rules: rs,
        timeline_lines: read.lines,
        pivots: PIVOT_NAMES.iter().copied().zip(results).collect(),
    })
}

/// What reading back the rows of one pivot file gave, for one batch.
#[derive(Default)]
struct Seen {
    rows: u64,
    by_rule: HashMap<String, u64>,
    by_source: HashMap<String, u64>,
    /// The first thing wrong; nothing after it counts.
    problem: Option<String>,
}

/// Check one row on its own and against the timeline line it names, which is
/// `line` when it is in the batch the row came with.
fn check_row(
    pv: &Pivots,
    r: &Row,
    line: Option<&TimelineLine>,
    seen: &mut Seen,
) -> Result<(), String> {
    let (name, want) = &pv.pivots[r.file];
    let fname = Pivots::file_name(name);
    let bad = |m: String| Err(format!("{fname} line {}: {m}", r.n));
    let v: Value = match serde_json::from_slice(&r.bytes) {
        Ok(v) => v,
        Err(e) => return bad(format!("not JSON: {e}")),
    };
    if v["forensicat_schema"] != PIVOT_SCHEMA || v["pivot"] != *name {
        return bad("wrong schema or pivot name".into());
    }
    let ids = v["rules"].as_array().map_or(&[][..], |a| a);
    if ids.is_empty() {
        return bad("no rule IDs".into());
    }
    for id in ids {
        let id = id.as_str().unwrap_or("");
        if !want.by_rule.contains_key(id) {
            return bad(format!("rule {id:?} is not a rule of this pivot"));
        }
        *seen.by_rule.entry(id.to_string()).or_default() += 1;
    }
    let n = v["timeline_line"].as_u64().unwrap_or(0);
    if n == 0 || n != r.names || n <= r.before {
        return bad("timeline_line missing or not increasing".into());
    }
    let sid = v["source"]["source_id"].as_str().unwrap_or("");
    seen.rows += 1;
    *seen.by_source.entry(sid.to_string()).or_default() += 1;
    let Some(line) = line else {
        return Err(format!(
            "{fname}: row names timeline line {n} which does not exist"
        ));
    };
    if v["timeline_line_sha256"].as_str() != Some(line.sha.as_str()) {
        return Err(format!(
            "{fname}: row for timeline line {n} has a different line SHA-256"
        ));
    }
    let t = &line.head;
    if v["time"] != t.time || v["source"] != t.source || v["locator"] != t.locator {
        return Err(format!(
            "{fname}: row for timeline line {n} differs in time, source or locator"
        ));
    }
    Ok(())
}

/// A line of the timeline that rows name.
struct TimelineLine {
    sha: String,
    head: Head,
}

/// Check the rows that came with a batch of the timeline.
fn check_rows(pv: &Pivots, b: &Batch, rows: Vec<Row>) -> (Vec<Seen>, Option<String>) {
    let mut seen: Vec<Seen> = pv.pivots.iter().map(|_| Seen::default()).collect();
    let mut named: HashMap<u64, Option<TimelineLine>> =
        rows.iter().map(|r| (r.names, None)).collect();
    if !rows.is_empty() {
        for (n, l) in b.iter() {
            let Some(to) = named.get_mut(&n) else {
                continue;
            };
            let head = match Head::of(l) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        seen,
                        Some(format!("timeline.jsonl line {n}: not JSON: {e}")),
                    )
                }
            };
            *to = Some(TimelineLine {
                sha: sha_hex(l),
                head,
            });
        }
    }
    for r in &rows {
        let s = &mut seen[r.file];
        if s.problem.is_none() {
            let line = named.get(&r.names).and_then(Option::as_ref);
            s.problem = check_row(pv, r, line, s).err();
        }
    }
    (seen, None)
}

/// Read every pivot file back from disk, independently of the writer, and
/// reconcile it with the timeline and with the recorded counts:
/// - each row is valid JSON with the pivot schema, this pivot's name, and
///   known rule IDs of this pivot;
/// - rows are in strictly increasing timeline line order, and each names a
///   timeline line that exists, whose SHA-256 is the row's
///   `timeline_line_sha256`, and whose time, source and locator equal the row's;
/// - rows per rule, per source and in total equal the recorded counts, and
///   each file's line count and SHA-256 equal what was written.
///
/// Returns the problems found (empty when everything reconciles).
pub fn reconcile(out: &Path, pv: &Pivots, workers: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let mut files = Vec::new();
    for (name, _) in &pv.pivots {
        match File::open(out.join(Pivots::file_name(name))) {
            Ok(f) => files.push(f),
            Err(e) => problems.push(format!("{}: {e}", Pivots::file_name(name))),
        }
    }
    if !problems.is_empty() {
        return problems;
    }
    let mut seen: Vec<Seen> = pv.pivots.iter().map(|_| Seen::default()).collect();
    let read = RowReader::open(&out.join("timeline.jsonl"), files).and_then(|r| {
        std::thread::scope(|s| {
            let mut batches = lines::ordered(s, workers, r, |(b, rows): (Batch, Vec<Row>)| {
                check_rows(pv, &b, rows)
            });
            for (part, error) in batches.by_ref() {
                for (sum, p) in seen.iter_mut().zip(part) {
                    if sum.problem.is_some() {
                        continue;
                    }
                    sum.rows += p.rows;
                    for (id, n) in p.by_rule {
                        *sum.by_rule.entry(id).or_default() += n;
                    }
                    for (id, n) in p.by_source {
                        *sum.by_source.entry(id).or_default() += n;
                    }
                    sum.problem = p.problem;
                }
                if let Some(e) = error {
                    return Err(e);
                }
            }
            let (timeline, files) = batches.finish().finish();
            timeline.map(|_| files)
        })
    });
    let files = match read {
        Ok(f) => f,
        Err(e) => return vec![format!("pivot reconciliation: timeline.jsonl: {e}")],
    };
    for (((name, want), s), file) in pv.pivots.iter().zip(seen).zip(files) {
        let fname = Pivots::file_name(name);
        if let Some(e) = s.problem {
            problems.push(e);
            continue;
        }
        let got = match file {
            Ok(w) => w,
            Err(e) => {
                problems.push(format!("{fname}: {e}"));
                continue;
            }
        };
        match &want.written {
            Some(w) if (w.lines, w.bytes, &w.sha256) == (got.lines, got.bytes, &got.sha256) => {}
            _ => problems.push(format!(
                "{fname}: file on disk differs from what was written"
            )),
        }
        if s.rows != want.rows {
            problems.push(format!("{fname}: {} rows, recorded {}", s.rows, want.rows));
        }
        if s.by_source != want.by_source.clone().into_iter().collect() {
            problems.push(format!(
                "{fname}: rows per source differ from the recorded counts"
            ));
        }
        for (id, c) in &want.by_rule {
            let got = s.by_rule.get(id).copied().unwrap_or(0);
            if got != c.matches {
                problems.push(format!(
                    "{fname}: rule {id}: {got} row(s) name it, recorded {} match(es)",
                    c.matches
                ));
            }
        }
    }
    problems
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The report section (Markdown). No run metadata.
pub fn report_section(pv: &Pivots) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "## Analyst pivots\n");
    let _ = writeln!(
        o,
        "Six filtered views of `timeline.jsonl`, one file each under `pivots/`. Rules are Forensicat's own, defined from public references (Microsoft documentation, JPCERT/CC's lateral-movement research, MITRE ATT&CK and public DFIR write-ups) and listed with their sources in `docs/pivots.md`; rule set version {}, SHA-256 `{}`. They are not, and do not claim to be, compatible with any other tool's filters.\n",
        pv.rules.version, pv.rules.sha256
    );
    let _ = writeln!(
        o,
        "A row is a lead for review, not a detection or a verdict. Each row names its timeline line and carries the event's time, source ID, relative path and record locator. *Candidates* are timeline events from the rule's log (or artifact type), matched or not: a rule with 0 candidates had nothing to look at, so its 0 matches say nothing about whether the activity happened.\n"
    );
    let _ = writeln!(o, "| Pivot | Rows | File | Rules with candidates |");
    let _ = writeln!(o, "|---|---:|---|---:|");
    for (name, r) in &pv.pivots {
        let with = r.by_rule.values().filter(|c| c.candidates > 0).count();
        let _ = writeln!(
            o,
            "| {} | {} | `{}` | {} of {} |",
            name,
            r.rows,
            Pivots::file_name(name),
            with,
            r.by_rule.len()
        );
    }
    let _ = writeln!(o);
    for (name, r) in &pv.pivots {
        let title = pv
            .rules
            .pivots
            .iter()
            .find(|p| p.name == *name)
            .map(|p| p.title.as_str())
            .unwrap_or(name);
        let _ = writeln!(o, "### {title} (`{name}`)\n");
        let _ = writeln!(o, "| Rule | What it selects | Matches | Candidates |");
        let _ = writeln!(o, "|---|---|---:|---:|");
        for rule in pv.rules.rules.iter().filter(|x| x.pivot == *name) {
            let c = r.by_rule.get(&rule.id).cloned().unwrap_or_default();
            let _ = writeln!(
                o,
                "| `{}` | {} | {} | {} |",
                rule.id,
                md(&rule.title),
                c.matches,
                if c.candidates == 0 {
                    "0 (source not in timeline)".to_string()
                } else {
                    c.candidates.to_string()
                }
            );
        }
        let _ = writeln!(o);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_counts_candidates_and_matches() {
        let rs = RuleSet::builtin().unwrap();
        let line: Value = serde_json::from_str(
            r#"{"source":{"artifact":"evtx","source_id":"s"},"event":{"provider":"Microsoft-Windows-Security-Auditing","channel":"Security","event_id":"4624",
               "payload":[{"path":"EventData/Data","name":"LogonType","value":"10"}]}}"#,
        )
        .unwrap();
        let mut res = vec![RuleCount::default(); rs.rules.len()];
        let hits = classify(&rs, &line, Some(&mut res));
        let count = |id: &str| res[rs.rules.iter().position(|r| r.id == id).unwrap()].clone();
        let ids =
            |p: usize| -> Vec<&str> { hits[p].iter().map(|&i| rs.rules[i].id.as_str()).collect() };
        assert_eq!(ids(1), ["logon.success"]);
        assert_eq!(ids(3), ["lateral_movement.rdp_logon"]);
        assert!(ids(0).is_empty());
        assert_eq!(
            count("lateral_movement.network_logon"),
            RuleCount {
                matches: 0,
                candidates: 1
            }
        );
        assert_eq!(
            count("lateral_movement.rdp_logon"),
            RuleCount {
                matches: 1,
                candidates: 1
            }
        );
        // a Sysmon rule does not count a Security event as a candidate
        assert_eq!(
            count("execution.process_created_sysmon"),
            RuleCount::default()
        );
    }
}
