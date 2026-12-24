//! The year of a log line that has none.
//!
//! The traditional syslog and yum times are `Nov  5 10:11:12`. The year is
//! filled in only from evidence in the input, never from today's date or from
//! a file date on the analysis machine:
//!
//! - an absolute time inside the log: a line written in ISO format, a kernel
//!   audit message (`audit(1700000000.123:45)`) or the kernel's `setting
//!   system clock to` line, when it agrees with its own line's date;
//! - else when the file was last written: the modification time a collection
//!   records for it, the time in a gzip header, or the date logrotate put in
//!   the file's name.
//!
//! From there the years are counted along the file: each step back of more
//! than a day from one line to the next is a new year. A gap of a year or
//! more between two lines cannot be seen, so every such time names what its
//! year came from. With no evidence the time stays without a year.

use std::sync::LazyLock;

use regex::Regex;

use crate::artifacts::text::civil_ticks;
use crate::timefmt::format_ticks;

const DAY: i64 = 86_400 * 10_000_000;
/// How far a line's own local date may be from an absolute time in UTC: the
/// widest zones are UTC-12 and UTC+14.
const ZONE_SLACK: i64 = 14 * 3600 * 10_000_000;

/// Month, day and time of day, without a year.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthDay {
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    /// Fraction of the second, in 100 ns.
    pub sub: i64,
}

impl MonthDay {
    pub fn in_year(&self, year: i64) -> Result<i64, String> {
        civil_ticks(
            year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.sub,
        )
    }

    /// Position in a leap year, in ticks; for ordering only.
    fn of_year(&self) -> i64 {
        let before = [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335];
        let d = before
            .get((self.month - 1).clamp(0, 11) as usize)
            .copied()
            .unwrap_or(0)
            + self.day;
        (((d * 24 + self.hour) * 60 + self.minute) * 60 + self.second) * 10_000_000
    }

    /// `--11-05T10:11:12`: ISO 8601's form of a date without its year.
    pub fn text(&self) -> String {
        format!(
            "--{:02}-{:02}T{:02}:{:02}:{:02}",
            self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// The year in which this is within a zone's offset of `utc` (ticks).
    fn year_near(&self, utc: i64) -> Option<i64> {
        let y: i64 = format_ticks(utc)?.get(..4)?.parse().ok()?;
        [y - 1, y, y + 1].into_iter().find(|&y| {
            self.in_year(y)
                .is_ok_and(|t| (t - utc).abs() <= ZONE_SLACK + 600 * 10_000_000)
        })
    }

    /// The last year in which this is not after `utc` (ticks), allowing for
    /// the zone and a day.
    fn last_year_before(&self, utc: i64) -> Option<i64> {
        let y: i64 = format_ticks(utc)?.get(..4)?.parse().ok()?;
        // 29 February exists in one year of four (of eight around 1900, 2100)
        (y - 8..=y + 1)
            .rev()
            .find(|&y| self.in_year(y).is_ok_and(|t| t <= utc + ZONE_SLACK + DAY))
    }
}

/// When the file was last written, from evidence outside its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastWritten {
    /// UTC ticks.
    pub at: i64,
    /// What says so, for the note on each event.
    pub from: String,
}

/// Collects what the lines say about their years, in file order.
#[derive(Debug, Default)]
pub struct Years {
    lines: u64,
    prev: Option<i64>,
    last: Option<MonthDay>,
    /// Lines at which a new year starts.
    turns: Vec<u64>,
    /// (line, its year) from an absolute time.
    anchors: Vec<(u64, i64)>,
    /// Dated lines one after the other up to the last line.
    run: u64,
    base: Option<(u64, i64, String)>,
}

static ABSOLUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"audit\((\d{9,10})\.\d{3}:\d+\)|setting system clock to \S+ (?:\S+ )?UTC \((\d{9,10})\)",
    )
    .expect("pattern")
});

impl Years {
    fn step(&mut self, m: &MonthDay) -> u64 {
        let i = self.lines;
        self.lines += 1;
        let at = m.of_year();
        if self.prev.is_some_and(|p| p - at > DAY) {
            self.turns.push(i);
        }
        self.prev = Some(at);
        self.last = Some(*m);
        i
    }

    /// A line without a year; `message` may hold an absolute time.
    pub fn line(&mut self, m: &MonthDay, message: &str) {
        let i = self.step(m);
        self.run = 0;
        if !message.contains("audit(") && !message.contains("system clock") {
            return;
        }
        let at = ABSOLUTE
            .captures(message)
            .and_then(|c| c.get(1).or_else(|| c.get(2)))
            .and_then(|x| x.as_str().parse::<i64>().ok())
            .and_then(crate::artifacts::ticks_from_unix_seconds);
        if let Some(y) = at.and_then(|t| m.year_near(t)) {
            self.anchors.push((i, y));
        }
    }

    /// A line whose own time has its year.
    pub fn dated_line(&mut self, m: &MonthDay, year: i64) {
        let i = self.step(m);
        self.run += 1;
        if self.run > 2 {
            // only the ends of a run of dated lines are ever looked up
            self.anchors.pop();
        }
        self.anchors.push((i, year));
    }

    /// All lines were seen: settle on the evidence.
    pub fn finish(&mut self, written: Option<&LastWritten>) {
        if self.anchors.is_empty() {
            if let (Some(w), Some(m)) = (written, self.last) {
                if let Some(y) = m.last_year_before(w.at) {
                    self.base = Some((self.lines - 1, y, w.from.clone()));
                }
            }
        }
    }

    pub fn is_known(&self) -> bool {
        self.base.is_some() || !self.anchors.is_empty()
    }

    pub fn turns(&self) -> usize {
        self.turns.len()
    }

    fn turns_to(&self, i: u64) -> i64 {
        self.turns.partition_point(|&t| t <= i) as i64
    }

    /// The year of the `i`th dated line (from 0) and where it comes from.
    pub fn year(&self, i: u64) -> Option<(i64, String)> {
        let count = |from: u64, y: i64| y + self.turns_to(i) - self.turns_to(from);
        let k = self.anchors.partition_point(|a| a.0 < i);
        if let Some(&(at, y)) = self.anchors.get(k).or_else(|| self.anchors.last()) {
            return Some((
                count(at, y),
                if at == i {
                    "an absolute time in the same line".into()
                } else {
                    "an absolute time in another line of this log".into()
                },
            ));
        }
        let (at, y, from) = self.base.as_ref()?;
        Some((count(*at, *y), from.clone()))
    }
}

/// The date logrotate's `dateext` puts in a name: `messages-20231105`,
/// `syslog-20231105.gz`, `x.log-20231105-1699142400`.
pub fn date_in_name(name: &str) -> Option<(i64, i64, i64)> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"[-.](20\d{2})-?([01]\d)-?([0-3]\d)(?:[-.]\d{1,10})?(?:\.(?:log|gz|xz|zst|bz2))*$",
        )
        .expect("pattern")
    });
    let c = RE.captures(name)?;
    let n = |i: usize| c[i].parse::<i64>().ok();
    let (y, m, d) = (n(1)?, n(2)?, n(3)?);
    civil_ticks(y, m, d, 0, 0, 0, 0).ok()?;
    Some((y, m, d))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md(month: i64, day: i64) -> MonthDay {
        MonthDay {
            month,
            day,
            hour: 12,
            minute: 0,
            second: 0,
            sub: 0,
        }
    }

    fn written(y: i64, m: i64, d: i64) -> LastWritten {
        LastWritten {
            at: civil_ticks(y, m, d, 12, 0, 1, 0).unwrap(),
            from: "test".into(),
        }
    }

    fn years(lines: &[(i64, i64)], w: Option<LastWritten>) -> Vec<Option<i64>> {
        let mut y = Years::default();
        for (m, d) in lines {
            y.line(&md(*m, *d), "");
        }
        y.finish(w.as_ref());
        (0..lines.len() as u64)
            .map(|i| y.year(i).map(|x| x.0))
            .collect()
    }

    #[test]
    fn counted_back_over_new_year() {
        let l = [(11, 30), (12, 31), (1, 1), (6, 1), (2, 3), (2, 2), (3, 1)];
        // the step from 3 to 2 February is exactly one day: not a new year
        assert_eq!(
            years(&l, Some(written(2024, 3, 1))),
            [2022, 2022, 2023, 2023, 2024, 2024, 2024].map(Some)
        );
        assert_eq!(years(&l, None), [None; 7]);
    }

    #[test]
    fn last_line_before_the_file_was_written() {
        // written on 2 January, last line from December: the year before
        assert_eq!(years(&[(12, 30)], Some(written(2024, 1, 2))), [Some(2023)]);
        // a local date a few hours ahead of UTC is still this year
        assert_eq!(years(&[(1, 1)], Some(written(2023, 12, 31))), [Some(2024)]);
        assert_eq!(years(&[(2, 29)], Some(written(2024, 3, 1))), [Some(2024)]);
        assert_eq!(years(&[(2, 29)], Some(written(2023, 3, 1))), [Some(2020)]);
    }

    #[test]
    fn absolute_times_in_the_log_win() {
        let mut y = Years::default();
        y.line(&md(12, 31), "");
        y.line(&md(1, 1), "");
        // 2022-05-04T12:00:00Z
        y.line(
            &md(5, 4),
            "kernel: audit: type=1400 audit(1651665600.123:4): x",
        );
        y.line(&md(1, 2), "");
        y.finish(Some(&written(2030, 1, 1)));
        let got: Vec<i64> = (0..4).map(|i| y.year(i).unwrap().0).collect();
        assert_eq!(got, [2021, 2022, 2022, 2023]);
        // one that does not agree with its own line is not evidence
        let mut y = Years::default();
        y.line(&md(9, 9), "audit(1651665600.123:4)");
        y.finish(None);
        assert!(!y.is_known());
    }

    #[test]
    fn dated_lines_date_their_neighbours() {
        let mut y = Years::default();
        y.line(&md(12, 30), "");
        for _ in 0..5 {
            y.dated_line(&md(1, 2), 2021);
        }
        y.line(&md(1, 3), "");
        y.finish(None);
        assert_eq!(y.anchors.len(), 2);
        assert_eq!(y.year(0).unwrap().0, 2020);
        assert_eq!(y.year(6).unwrap().0, 2021);
    }

    #[test]
    fn names() {
        assert_eq!(date_in_name("messages-20231105"), Some((2023, 11, 5)));
        assert_eq!(date_in_name("syslog-20231105.gz"), Some((2023, 11, 5)));
        assert_eq!(date_in_name("a.log-2023-11-05.xz"), Some((2023, 11, 5)));
        assert_eq!(date_in_name("a-20231105-1699142400"), Some((2023, 11, 5)));
        assert_eq!(date_in_name("messages-20231355"), None);
        assert_eq!(date_in_name("messages.1"), None);
    }
}
