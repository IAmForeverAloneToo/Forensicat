//! `MpCmdRun.log`: what Defender's command line tool wrote, one part per run.
//!
//! Each run starts with a line of dashes, `MpCmdRun: Command Line: ...` and
//! `Start Time: Wed Mar 01 2023 09:07:58`, and usually ends with
//! `MpCmdRun: End Time: ...`. The times are local, with the day and month in
//! the words or numbers of the machine's language. There is one event for
//! each start and end.

use std::io;

use serde_json::json;

use super::{body, locator, without_marks};
use crate::artifacts::text::{civil_ticks, local_text, Text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::timefmt::TimeField;

const COMMAND: &str = "MpCmdRun: Command Line: ";
const START: &str = "Start Time: ";
const END: &str = "MpCmdRun: End Time: ";

pub fn head_fits(lines: &[&str]) -> bool {
    lines
        .iter()
        .take(200)
        .any(|l| l.starts_with(COMMAND) || l.starts_with(END))
}

/// `Wed Mar 01 2023 09:07:58`, or with the month as a number.
fn time(s: &str) -> Result<i64, String> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let bad = || {
        Err::<i64, String>(
            "not in the form weekday, month, day, year, time with an English or numeric month"
                .into(),
        )
    };
    let w: Vec<&str> = s.split_whitespace().collect();
    let [_, month, day, year, clock] = w[..] else {
        return bad();
    };
    let month = match month.parse::<i64>() {
        Ok(n) => n,
        Err(_) => {
            let m = month.to_lowercase();
            match MONTHS.iter().position(|x| *x == m) {
                Some(i) => i as i64 + 1,
                None => return bad(),
            }
        }
    };
    let hms: Vec<i64> = clock.split(':').filter_map(|p| p.parse().ok()).collect();
    match (day.parse(), year.parse(), &hms[..]) {
        (Ok(d), Ok(y), [h, mi, s]) => civil_ticks(y, month, d, *h, *mi, *s, 0),
        _ => bad(),
    }
}

pub fn decode<S: Sink>(
    t: &Text,
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    em.stats.format = "Defender command line tool log".into();
    let lines = &t.lines;
    let mut command: Option<String> = None;
    let mut i = 0;
    while i < lines.len() {
        let s = lines[i].text.trim();
        if let Some(c) = s.strip_prefix(COMMAND) {
            command = Some(c.to_string());
            let mut n = 1;
            let mut at = None;
            if let Some(l) = lines.get(i + 1) {
                if let Some(x) = l.text.trim().strip_prefix(START) {
                    at = Some(without_marks(x));
                    n = 2;
                }
            }
            // what the run printed, up to its end or the next run
            let mut out = Vec::new();
            for l in &lines[i + n..] {
                let s = l.text.trim_end();
                if s.trim_start().starts_with("MpCmdRun: ") {
                    break;
                }
                n += 1;
                if !s.is_empty() && !s.bytes().all(|b| b == b'-') {
                    out.push(s.to_string());
                }
            }
            const FIELD: &str = "mpcmdrun.start_time";
            let time = match &at {
                Some(a) => local_text(time(a), a, FIELD, zone),
                None => TimeField::missing("the log has no start time for this run", FIELD),
            };
            em.stats.records += 1;
            em.event(
                time,
                locator(&lines[i], n as u64),
                "mpcmdrun_started",
                body(json!({
                    "kind": "mpcmdrun_started",
                    "command_line": command,
                    "output": (!out.is_empty()).then_some(out),
                })),
                vec![],
            )?;
            i += n;
            continue;
        }
        if let Some(e) = s.strip_prefix(END) {
            let e = without_marks(e);
            em.stats.records += 1;
            em.event(
                local_text(time(&e), &e, "mpcmdrun.end_time", zone),
                locator(&lines[i], 1),
                "mpcmdrun_ended",
                body(json!({"kind": "mpcmdrun_ended", "command_line": command.take()})),
                vec![],
            )?;
        } else if s.starts_with("MpCmdRun: ") {
            em.stats.records += 1;
            em.event(
                TimeField::missing("the line has no time", "mpcmdrun.time"),
                locator(&lines[i], 1),
                "message",
                body(json!({"kind": "message", "command_line": command, "text": s})),
                vec![],
            )?;
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::time;
    use crate::timefmt::format_ticks;

    #[test]
    fn times() {
        let f = |s| time(s).ok().and_then(format_ticks);
        assert_eq!(
            f("Wed Mar 01 2023 09:07:58").as_deref(),
            Some("2023-03-01T09:07:58.0000000Z")
        );
        // a Japanese system
        assert_eq!(
            f("\u{65e5} 2 16 2014 17:15:32").as_deref(),
            Some("2014-02-16T17:15:32.0000000Z")
        );
        assert_eq!(f("Mi Mrz 01 2023 09:07:58"), None);
        assert_eq!(f("Thu Feb 30 2023 09:07:58"), None);
    }
}
