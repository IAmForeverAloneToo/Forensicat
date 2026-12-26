//! Login records glibc keeps as fixed-size structures: `wtmp` (logins,
//! logouts, boots, shutdowns), `btmp` (failed logins), `utmp` (who is logged
//! in now) and `lastlog` (each account's last login, indexed by user ID).
//!
//! The structure's size depends on the machine that wrote it (glibc's
//! `bits/utmp.h`): 384 bytes where the times are kept 32-bit for
//! compatibility (x86, x86-64, 32-bit ARM, RISC-V, POWER), 400 where they
//! are 64-bit (AArch64, s390x), in the machine's byte order. The layout is
//! chosen by reading the records under each and keeping the one they fit.
//! Times are seconds and microseconds since 1970 in UTC, so no time zone is
//! needed.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{json, Map, Value};

use super::source::{fill, Source};
use super::zone::System;
use crate::artifacts::{ticks_from_unix_seconds, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::{format_ticks, TimeField};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    Wtmp,
    Btmp,
    Utmp,
}

impl File {
    pub fn name(self) -> &'static str {
        match self {
            File::Wtmp => "wtmp",
            File::Btmp => "btmp",
            File::Utmp => "utmp",
        }
    }
}

/// How the structures are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// 64-bit session, seconds and microseconds.
    pub wide: bool,
    pub big_endian: bool,
}

pub const LAYOUTS: [Layout; 4] = [
    Layout {
        wide: false,
        big_endian: false,
    },
    Layout {
        wide: true,
        big_endian: false,
    },
    Layout {
        wide: false,
        big_endian: true,
    },
    Layout {
        wide: true,
        big_endian: true,
    },
];

impl Layout {
    pub fn record_size(self) -> usize {
        if self.wide {
            400
        } else {
            384
        }
    }

    pub fn lastlog_size(self) -> usize {
        if self.wide {
            296
        } else {
            292
        }
    }

    fn text(self, size: usize) -> String {
        format!(
            "{size}-byte records, {}-bit times, {}-endian",
            if self.wide { 64 } else { 32 },
            if self.big_endian { "big" } else { "little" }
        )
    }

    fn u16(self, b: &[u8], at: usize) -> u16 {
        let x = [b[at], b[at + 1]];
        if self.big_endian {
            u16::from_be_bytes(x)
        } else {
            u16::from_le_bytes(x)
        }
    }

    fn u32(self, b: &[u8], at: usize) -> u32 {
        let x = [b[at], b[at + 1], b[at + 2], b[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(x)
        } else {
            u32::from_le_bytes(x)
        }
    }

    fn i64(self, b: &[u8], at: usize) -> i64 {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[at..at + 8]);
        if self.big_endian {
            i64::from_be_bytes(x)
        } else {
            i64::from_le_bytes(x)
        }
    }
}

pub const TYPE_NAMES: [&str; 10] = [
    "EMPTY",
    "RUN_LVL",
    "BOOT_TIME",
    "NEW_TIME",
    "OLD_TIME",
    "INIT_PROCESS",
    "LOGIN_PROCESS",
    "USER_PROCESS",
    "DEAD_PROCESS",
    "ACCOUNTING",
];

/// One `struct utmp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub ut_type: i16,
    pub pid: i32,
    pub line: String,
    pub id: String,
    pub user: String,
    pub host: String,
    pub termination: i16,
    pub exit: i16,
    pub session: i64,
    pub seconds: i64,
    pub microseconds: i64,
    pub address: Option<IpAddr>,
}

/// A character array: up to its first NUL, or all of it.
fn chars(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Text a login record can hold: no control characters before the NUL.
fn plain(b: &[u8]) -> bool {
    b.iter()
        .take_while(|&&c| c != 0)
        .all(|&c| c >= 0x20 && c != 0x7f)
}

impl Record {
    /// Offsets from glibc's structure: ut_type 0, ut_pid 4, ut_line 8 (32),
    /// ut_id 40 (4), ut_user 44 (32), ut_host 76 (256), ut_exit 332, then
    /// ut_session, ut_tv and ut_addr_v6 (16) at the width's own offsets.
    pub fn parse(l: Layout, b: &[u8]) -> Record {
        let (session, seconds, microseconds, addr) = if l.wide {
            (l.i64(b, 336), l.i64(b, 344), l.i64(b, 352), 360)
        } else {
            (
                i64::from(l.u32(b, 336) as i32),
                // unsigned in current glibc, so it lasts until 2106
                i64::from(l.u32(b, 340)),
                i64::from(l.u32(b, 344) as i32),
                348,
            )
        };
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[addr..addr + 16]);
        // An IPv4 address is in the first word, the others zero.
        let address = if a == [0; 16] {
            None
        } else if a[4..] == [0; 12] {
            Some(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])))
        } else {
            Some(IpAddr::V6(Ipv6Addr::from(a)).to_canonical())
        };
        Record {
            ut_type: l.u16(b, 0) as i16,
            pid: l.u32(b, 4) as i32,
            line: chars(&b[8..40]),
            id: chars(&b[40..44]),
            user: chars(&b[44..76]),
            host: chars(&b[76..332]),
            termination: l.u16(b, 332) as i16,
            exit: l.u16(b, 334) as i16,
            session,
            seconds,
            microseconds,
            address,
        }
    }

    /// Whether the bytes make sense as a record of this layout.
    fn plausible(l: Layout, b: &[u8]) -> bool {
        let r = Record::parse(l, b);
        (0..=9).contains(&r.ut_type)
            && (0..1_000_000).contains(&r.microseconds)
            && (0..=253_402_300_799).contains(&r.seconds)
            && !r.is_debris()
            && [&b[8..40], &b[40..44], &b[44..76], &b[76..332]]
                .iter()
                .all(|s| plain(s))
            && b[l.record_size() - 20..].iter().all(|&x| x == 0)
    }

    /// Type 0 with bytes in it and a time before 1980: not a record anyone
    /// wrote, but what is left when records are out of step.
    fn is_debris(&self) -> bool {
        self.ut_type == 0 && self.seconds < 315_532_800
    }

    /// The type `last` works with: old programs leave `ut_type` wrong
    /// (util-linux `login-utils/last.c`).
    fn effective(&self) -> Effective {
        if self.line.starts_with('~') {
            if self.user.starts_with("shutdown") {
                return Effective::Shutdown;
            }
            if self.user.starts_with("reboot") {
                return Effective::Boot;
            }
        } else {
            if self.user.starts_with("date") {
                return Effective::Other;
            }
            if self.user.is_empty() {
                return Effective::Logout;
            }
            if self.ut_type != 8 && !self.line.is_empty() && !self.user.starts_with("LOGIN") {
                return Effective::Login;
            }
        }
        match self.ut_type {
            1 if matches!((self.pid & 255) as u8, b'0' | b'6') => Effective::Shutdown,
            2 => Effective::Boot,
            7 => Effective::Login,
            8 => Effective::Logout,
            _ => Effective::Other,
        }
    }

    pub fn time(&self, field: &'static str) -> TimeField {
        unix_time(self.seconds, self.microseconds, field)
    }

    fn ticks(&self) -> Option<i64> {
        ticks_from_unix_seconds(self.seconds)?.checked_add(self.microseconds.checked_mul(10)?)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effective {
    Login,
    Logout,
    Boot,
    Shutdown,
    Other,
}

/// Seconds and microseconds since 1970; 0 is "not set".
fn unix_time(seconds: i64, micros: i64, field: &'static str) -> TimeField {
    if seconds == 0 {
        return TimeField::missing("the record's time is 0 (not set)", field);
    }
    let micros_ok = (0..1_000_000).contains(&micros);
    let ticks = ticks_from_unix_seconds(seconds)
        .and_then(|t| t.checked_add(if micros_ok { micros * 10 } else { 0 }));
    let mut f = match ticks {
        Some(t) => TimeField::from_ticks(t, field),
        None => TimeField::from_ticks(i64::MIN, field),
    };
    if !micros_ok || f.value.is_none() {
        f.raw = Some(format!("{seconds} s, {micros} us"));
    }
    f
}

/// The layout the records of `head` fit, if one does: at least half of the
/// records that are not all zero must make sense.
pub fn layout_of(head: &[u8]) -> Option<Layout> {
    let mut best: Option<(usize, usize, Layout)> = None;
    for l in LAYOUTS {
        let (mut good, mut seen) = (0, 0);
        for b in head.chunks_exact(l.record_size()).take(64) {
            if b.iter().all(|&x| x == 0) {
                continue;
            }
            seen += 1;
            good += usize::from(Record::plausible(l, b));
        }
        if seen > 0
            && good * 2 >= seen
            && best
                .is_none_or(|(g, s, _)| good * s > g * seen || (good * s == g * seen && good > g))
        {
            best = Some((good, seen, l));
        }
    }
    best.map(|(_, _, l)| l)
}

/// Whether bytes under any other name are login records: every record is
/// sound, one names a user or a boot, and none has type 0.
pub fn looks_like_records(head: &[u8], size: Option<u64>) -> bool {
    layout_of(head).is_some_and(|l| {
        let n = l.record_size();
        let records = || head.chunks_exact(n).take(64);
        size.is_none_or(|s| s % n as u64 == 0)
            // a terminal in every record, a user or a boot in one
            && records().all(|b| Record::plausible(l, b) && l.u16(b, 0) != 0 && b[8] != 0)
            && records().any(|b| b[44] != 0)
    })
}

/// How a login ended, as `last` pairs it: the next record that frees the
/// same terminal, or the shutdown or boot that came first.
#[derive(Clone, Copy)]
struct End {
    how: &'static str,
    ticks: Option<i64>,
    record: u64,
}

fn session_ends(src: &Source, l: Layout) -> HashMap<u64, End> {
    let mut ends = HashMap::new();
    let mut open: HashMap<String, u64> = HashMap::new();
    let Ok(mut r) = src.open() else { return ends };
    let mut buf = vec![0u8; l.record_size()];
    let mut n = 0u64;
    while matches!(fill(&mut r, &mut buf), Ok(k) if k == buf.len()) {
        let rec = Record::parse(l, &buf);
        let end = |how| End {
            how,
            ticks: rec.ticks().filter(|_| rec.seconds != 0),
            record: n,
        };
        match rec.effective() {
            k @ (Effective::Boot | Effective::Shutdown) => {
                let how = if k == Effective::Boot {
                    "reboot"
                } else {
                    "shutdown"
                };
                for (_, i) in open.drain() {
                    ends.insert(i, end(how));
                }
            }
            k @ (Effective::Login | Effective::Logout) if !rec.line.is_empty() => {
                if let Some(i) = open.remove(&rec.line) {
                    ends.insert(
                        i,
                        end(if k == Effective::Login {
                            "next_login_on_terminal"
                        } else {
                            "logout"
                        }),
                    );
                }
                if k == Effective::Login {
                    open.insert(rec.line, n);
                }
            }
            _ => {}
        }
        n += 1;
    }
    ends
}

fn kind_of(file: File, r: &Record) -> &'static str {
    if file == File::Btmp {
        return "failed_login";
    }
    if r.ut_type == 0 && r.effective() != Effective::Login {
        return "empty";
    }
    match (r.effective(), r.ut_type) {
        (Effective::Boot, _) => "boot",
        (Effective::Shutdown, _) => "shutdown",
        (Effective::Login, _) => "login",
        (_, 1) => "runlevel",
        (_, 3) => "clock_new_time",
        (_, 4) => "clock_old_time",
        (_, 5) => "init_process",
        (_, 6) => "login_process",
        (Effective::Logout, _) => "logout",
        (_, 9) => "accounting",
        _ => "record",
    }
}

/// Every event kind these files give.
pub const KINDS: [&str; 14] = [
    "failed_login",
    "empty",
    "boot",
    "shutdown",
    "login",
    "runlevel",
    "clock_new_time",
    "clock_old_time",
    "init_process",
    "login_process",
    "logout",
    "accounting",
    "record",
    "last_login",
];

fn or_null(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_string())
    }
}

pub fn decode<S: Sink>(
    file: File,
    src: &Source,
    layout: Layout,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let size = layout.record_size();
    em.stats.format = format!("{}, {}", file.name(), layout.text(size));
    let ends = if file == File::Wtmp {
        session_ends(src, layout)
    } else {
        HashMap::new()
    };
    let mut r = src.open()?;
    let mut buf = vec![0u8; size];
    let mut n = 0u64;
    // all-zero records: those since the last record that was not, and those
    // before it, each as how many and where the first is
    let mut zero_run: Option<(u64, u64)> = None;
    let mut zeroed = (0u64, 0u64);
    let mut unknown = 0u64;
    loop {
        let offset = n * size as u64;
        let got = match fill(&mut r, &mut buf) {
            Ok(k) => k,
            Err(e) => {
                super::read_error(em, &e, offset)?;
                break;
            }
        };
        if got == 0 {
            break;
        }
        if got < size {
            em.error(
                Severity::Error,
                "decode",
                "utmp.partial_record",
                format!(
                    "the last {got} bytes are not a whole {size}-byte record; no event for them"
                ),
                Some(offset),
            )?;
            break;
        }
        let index = n;
        n += 1;
        em.stats.records += 1;
        if buf.iter().all(|&x| x == 0) {
            zero_run = Some(zero_run.map_or((1, offset), |(c, o)| (c + 1, o)));
            continue;
        }
        if let Some((c, o)) = zero_run.take() {
            if zeroed.0 == 0 {
                zeroed.1 = o;
            }
            zeroed.0 += c;
        }
        let rec = Record::parse(layout, &buf);
        if !(0..=9).contains(&rec.ut_type) || rec.is_debris() {
            unknown += 1;
            if unknown <= super::MAX_LINE_ERRORS {
                em.error(
                    Severity::Error,
                    "decode",
                    "utmp.unknown_type",
                    if rec.ut_type == 0 {
                        format!("record {index}: ut_type 0 (empty) but not blank, and no real time: damage, or bytes missing or added before it; no event")
                    } else {
                        format!(
                            "record {index}: ut_type {} is not one glibc defines (0 to 9); no event",
                            rec.ut_type
                        )
                    },
                    Some(offset),
                )?;
            }
            continue;
        }
        let kind = kind_of(file, &rec);
        let mut body = Map::new();
        body.insert("kind".into(), kind.into());
        body.insert("file".into(), file.name().into());
        body.insert("type".into(), rec.ut_type.into());
        body.insert("type_name".into(), TYPE_NAMES[rec.ut_type as usize].into());
        body.insert("user".into(), or_null(&rec.user));
        body.insert("terminal".into(), or_null(&rec.line));
        body.insert("terminal_id".into(), or_null(&rec.id));
        body.insert("host".into(), or_null(&rec.host));
        body.insert(
            "address".into(),
            rec.address.map_or(Value::Null, |a| a.to_string().into()),
        );
        body.insert("pid".into(), rec.pid.into());
        body.insert("session".into(), rec.session.into());
        body.insert(
            "exit".into(),
            json!({"termination": rec.termination, "exit": rec.exit}),
        );
        if kind == "runlevel" || (kind == "shutdown" && rec.ut_type == 1) {
            // sysvinit packs the new and the previous runlevel in ut_pid
            let level = |b: i32| {
                let c = (b & 255) as u8;
                c.is_ascii_graphic().then(|| (c as char).to_string())
            };
            body.insert("runlevel".into(), json!(level(rec.pid)));
            body.insert("previous_runlevel".into(), json!(level(rec.pid >> 8)));
        }
        if file == File::Wtmp && kind == "login" {
            body.insert(
                "session_end".into(),
                match ends.get(&index) {
                    Some(e) => json!({
                        "how": e.how,
                        "time": e.ticks.and_then(format_ticks),
                        "record": e.record,
                    }),
                    None => json!({"how": "none_recorded"}),
                },
            );
        }
        let mut loc = Map::new();
        loc.insert("record".into(), index.into());
        loc.insert(src.offset_key().into(), offset.into());
        let mut notes = Vec::new();
        if !(0..1_000_000).contains(&rec.microseconds) {
            notes.push(format!(
                "ut_tv.tv_usec is {}, not 0 to 999999: the time is the whole second",
                rec.microseconds
            ));
        }
        em.event(
            rec.time("utmp.ut_tv"),
            loc,
            kind,
            Value::Object(body),
            notes,
        )?;
    }
    if unknown > super::MAX_LINE_ERRORS {
        em.error(
            Severity::Error,
            "decode",
            "utmp.unknown_type",
            format!(
                "{} more records with an unknown ut_type or with no real type and time; no events for them",
                unknown - super::MAX_LINE_ERRORS
            ),
            None,
        )?;
    }
    let tail = zero_run.map_or(0, |(c, _)| c);
    if zeroed.0 == 0 {
        zeroed.1 = zero_run.map_or(0, |(_, o)| o);
    }
    if zeroed.0 + tail > 0 && file != File::Utmp {
        em.error(
            Severity::Warning,
            "decode",
            "utmp.zeroed_records",
            format!(
                "{} record(s) are all zero bytes, {tail} of them at the end: nothing glibc writes, but what a crash or a tool that blanks login records leaves",
                zeroed.0 + tail
            ),
            Some(zeroed.1),
        )?;
    }
    Ok(())
}

/// Whether a lastlog record makes sense: a time from 1990 to 2106, a device
/// name (ASCII) and plain text.
fn lastlog_plausible(l: Layout, b: &[u8]) -> bool {
    let (t, at) = lastlog_time(l, b);
    (631_152_000..=4_294_967_295).contains(&t)
        && plain(&b[at..at + 32])
        && b[at..at + 32].is_ascii()
        && plain(&b[at + 32..])
}

fn lastlog_time(l: Layout, b: &[u8]) -> (i64, usize) {
    if l.wide {
        (l.i64(b, 0), 8)
    } else {
        (i64::from(l.u32(b, 0)), 4)
    }
}

/// The layout of a file whose records are all zeros, which only its length
/// can tell: the first one whose records fill it to the end. Container images
/// for ARM have such a `lastlog`.
pub fn layout_of_zeros(len: Option<u64>, size: fn(Layout) -> usize) -> Layout {
    LAYOUTS
        .into_iter()
        .find(|&l| len.is_some_and(|n| n % size(l) as u64 == 0))
        .unwrap_or(LAYOUTS[0])
}

/// The layout of a lastlog: the one most of its first 64 used records fit.
pub fn lastlog_layout(src: &Source) -> Option<Layout> {
    let mut score = [(0usize, 0usize); 4];
    for (i, l) in LAYOUTS.iter().enumerate() {
        let mut buf = vec![0u8; l.lastlog_size()];
        let Ok(mut r) = src.records(buf.len()) else {
            return None;
        };
        while score[i].1 < 64 && matches!(r.next(&mut buf), Ok(Some(p)) if p.len == buf.len()) {
            if buf.iter().any(|&x| x != 0) {
                score[i].1 += 1;
                score[i].0 += usize::from(lastlog_plausible(*l, &buf));
            }
        }
    }
    (0..4)
        .filter(|&i| score[i].0 > 0 && score[i].0 * 2 >= score[i].1)
        .max_by_key(|&i| (score[i].0 * 1000 / score[i].1, std::cmp::Reverse(i)))
        .map(|i| LAYOUTS[i])
}

/// `lastlog`: one record per user ID, at the ID times the record size.
pub fn decode_lastlog<S: Sink>(
    src: &Source,
    layout: Layout,
    system: Option<&System>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let size = layout.lastlog_size();
    em.stats.format = format!("lastlog, {}", layout.text(size));
    if let Some(m) = &src.sparse {
        em.stats.format.push_str(&format!(
            ", stored as its data only ({} bytes with its holes)",
            m.logical_size
        ));
    }
    let mut r = src.records(size)?;
    let mut buf = vec![0u8; size];
    let mut read = 0;
    loop {
        let p = match r.next(&mut buf) {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(e) => {
                super::read_error(em, &e, read)?;
                break;
            }
        };
        if p.len < size {
            em.error(
                Severity::Error,
                "decode",
                "lastlog.partial_record",
                format!(
                    "the last {} bytes are not a whole {size}-byte record; no event for them",
                    p.len
                ),
                Some(p.stored),
            )?;
            break;
        }
        read = p.stored + size as u64;
        let id = p.index;
        if buf.iter().all(|&x| x == 0) {
            continue;
        }
        em.stats.records += 1;
        let (t, at) = lastlog_time(layout, &buf);
        let user = u32::try_from(id)
            .ok()
            .and_then(|u| system.and_then(|s| s.users.get(&u)));
        let mut loc = Map::new();
        loc.insert("uid".into(), id.into());
        loc.insert(src.offset_key().into(), p.stored.into());
        if src.sparse.is_some() {
            loc.insert("original_offset".into(), p.original.into());
        }
        em.event(
            unix_time(t, 0, "lastlog.ll_time"),
            loc,
            "last_login",
            json!({
                "kind": "last_login",
                "file": "lastlog",
                "uid": id,
                "user": user,
                "terminal": or_null(&chars(&buf[at..at + 32])),
                "host": or_null(&chars(&buf[at + 32..])),
            }),
            vec![],
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A record's bytes in a layout.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn bytes(
        l: Layout,
        t: i16,
        pid: i32,
        line: &str,
        user: &str,
        host: &str,
        sec: i64,
        addr: [u8; 16],
    ) -> Vec<u8> {
        let mut b = vec![0u8; l.record_size()];
        let put = |b: &mut Vec<u8>, at: usize, le: &[u8]| {
            let mut v = le.to_vec();
            if l.big_endian {
                v.reverse();
            }
            b[at..at + v.len()].copy_from_slice(&v);
        };
        put(&mut b, 0, &t.to_le_bytes());
        put(&mut b, 4, &pid.to_le_bytes());
        b[8..8 + line.len()].copy_from_slice(line.as_bytes());
        b[44..44 + user.len()].copy_from_slice(user.as_bytes());
        b[76..76 + host.len()].copy_from_slice(host.as_bytes());
        if l.wide {
            put(&mut b, 344, &sec.to_le_bytes());
            put(&mut b, 352, &5i64.to_le_bytes());
            b[360..376].copy_from_slice(&addr);
        } else {
            put(&mut b, 340, &(sec as u32).to_le_bytes());
            put(&mut b, 344, &5i32.to_le_bytes());
            b[348..364].copy_from_slice(&addr);
        }
        b
    }

    #[test]
    fn every_layout_is_recognised_and_read_the_same() {
        let mut a = [0u8; 16];
        a[..4].copy_from_slice(&[10, 0, 0, 5]);
        for l in LAYOUTS {
            let mut d = bytes(l, 7, 300, "pts/0", "alice", "10.0.0.5", 1_700_000_000, a);
            d.extend(bytes(l, 8, 300, "pts/0", "", "", 1_700_000_100, [0; 16]));
            assert_eq!(layout_of(&d), Some(l), "{l:?}");
            assert!(looks_like_records(&d, Some(d.len() as u64)));
            let r = Record::parse(l, &d);
            assert_eq!(
                (r.ut_type, r.pid, r.seconds, r.microseconds),
                (7, 300, 1_700_000_000, 5)
            );
            assert_eq!(r.address, Some("10.0.0.5".parse().unwrap()));
            assert_eq!(r.user, "alice");
        }
    }

    #[test]
    fn zeros_are_laid_out_as_their_length_says() {
        // the lengths in the images centos:7 and ubuntu:22.04, x86-64 and ARM
        for (len, wide) in [
            (23_944, false),
            (24_272, true),
            (29_492, false),
            (29_896, true),
        ] {
            let l = layout_of_zeros(Some(len), Layout::lastlog_size);
            assert_eq!((l.wide, l.big_endian), (wide, false), "{len}");
        }
        assert!(layout_of_zeros(Some(800), Layout::record_size).wide);
        assert!(!layout_of_zeros(Some(768), Layout::record_size).wide);
        // no layout fits, or the length is not known
        assert_eq!(layout_of_zeros(Some(7), Layout::record_size), LAYOUTS[0]);
        assert_eq!(layout_of_zeros(None, Layout::record_size), LAYOUTS[0]);
    }

    #[test]
    fn addresses() {
        let l = LAYOUTS[0];
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let r = Record::parse(l, &bytes(l, 7, 1, "p", "u", "", 1, v6.octets()));
        assert_eq!(r.address.unwrap().to_string(), "2001:db8::1");
        let mapped = Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped();
        let r = Record::parse(l, &bytes(l, 7, 1, "p", "u", "", 1, mapped.octets()));
        assert_eq!(r.address.unwrap().to_string(), "192.0.2.7");
    }

    #[test]
    fn text_and_noise_are_not_records() {
        assert_eq!(layout_of(&[b'a'; 2000]), None);
        assert_eq!(layout_of(&[0u8; 2000]), None);
        assert!(!looks_like_records(&[0u8; 768], Some(768)));
        assert!(!looks_like_records(b"short", None));
    }

    #[test]
    fn times() {
        assert_eq!(
            unix_time(1_386_945_909, 688_666, "t").value.unwrap(),
            "2013-12-13T14:45:09.6886660Z"
        );
        assert_eq!(
            unix_time(0, 0, "t").status,
            crate::timefmt::TimeStatus::Missing
        );
        assert_eq!(
            unix_time(i64::MAX, 0, "t").status,
            crate::timefmt::TimeStatus::Invalid
        );
    }
}
