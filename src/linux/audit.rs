//! The Linux audit log (`/var/log/audit/audit.log`): one line per record,
//! `type=T msg=audit(SECONDS.MILLIS:SERIAL): fields`, where records with the
//! same time and serial number describe one event. Each event is written
//! once, with its records, a summary of the fields an analyst looks for, and
//! the values auditd writes in hex turned back into text.
//!
//! Times are seconds since 1970 in UTC, so no time zone is needed. The field
//! encodings are auparse's (`auparse/typetab.h`, `auparse/interpret.c` in
//! audit-userspace); docs/linux-logs.md has the details.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use serde_json::{json, Map, Value};

use super::source::{head_lines, Lines, Source};
use super::zone::System;
use crate::artifacts::{ticks_from_unix_seconds, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

/// Fields auditd writes in hex when they hold anything but plain characters
/// (auparse's `AUPARSE_TYPE_ESCAPED`), and `proctitle` and `data`.
const ESCAPED: [&str; 36] = [
    "path",
    "comm",
    "exe",
    "file",
    "name",
    "watch",
    "cwd",
    "cmd",
    "acct",
    "dir",
    "key",
    "vm",
    "old-chardev",
    "new-chardev",
    "old-disk",
    "new-disk",
    "old-fs",
    "new-fs",
    "old-net",
    "new-net",
    "device",
    "cgroup",
    "apparmor",
    "operation",
    "denied_mask",
    "info",
    "profile",
    "requested_mask",
    "ocomm",
    "grp",
    "new_group",
    "invalid_context",
    "sw",
    "root_dir",
    "proctitle",
    "data",
];

/// `(architecture value, name)`: the audit `AUDIT_ARCH_*` values.
const ARCHES: [(&str, &str); 9] = [
    ("c000003e", "x86_64"),
    ("40000003", "i386"),
    ("c00000b7", "aarch64"),
    ("40000028", "arm"),
    ("80000016", "s390x"),
    ("c0000015", "ppc64le"),
    ("80000015", "ppc64"),
    ("c00000f3", "riscv64"),
    ("40000012", "sh"),
];

static SYSCALLS: LazyLock<HashMap<(&'static str, u32), &'static str>> = LazyLock::new(|| {
    include_str!("syscalls.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut p = l.split('\t');
            Some(((p.next()?, p.next()?.parse().ok()?), p.next()?))
        })
        .collect()
});

pub fn syscall_name(arch: &str, number: u32) -> Option<&'static str> {
    // riscv64 uses the generic table AArch64 does; big-endian POWER the same
    // numbers as little-endian
    let arch = match arch {
        "riscv64" => "aarch64",
        "ppc64" => "ppc64le",
        a => a,
    };
    SYSCALLS.get(&(arch, number)).copied()
}

/// A record's own line: node, type, time, serial and the rest.
#[derive(Debug, PartialEq, Eq)]
pub struct Line<'a> {
    pub node: Option<&'a str>,
    pub rtype: &'a str,
    pub seconds: i64,
    pub millis: i64,
    pub serial: u64,
    pub rest: &'a str,
}

/// Split a line; the reason when it is not a whole audit record.
pub fn split(line: &str) -> Result<Line<'_>, &'static str> {
    let mut s = line.trim_end();
    let mut node = None;
    if let Some(r) = s.strip_prefix("node=") {
        let (n, r) = r.split_once(' ').ok_or("nothing after node=")?;
        node = Some(n);
        s = r;
    }
    let r = s.strip_prefix("type=").ok_or("no type= at the start")?;
    let (rtype, r) = r.split_once(' ').ok_or("nothing after type=")?;
    if rtype.is_empty() {
        return Err("type= is empty");
    }
    let r = r
        .trim_start()
        .strip_prefix("msg=audit(")
        .ok_or("no msg=audit( after the type")?;
    let (stamp, rest) = r.split_once(')').ok_or("the msg=audit( is not closed")?;
    let (time, serial) = stamp
        .split_once(':')
        .ok_or("the time has no serial number")?;
    let (sec, ms) = time.split_once('.').ok_or("the time has no milliseconds")?;
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(sec) || !digits(ms) || ms.len() > 3 || !digits(serial) {
        return Err("the time or serial number is not a number");
    }
    Ok(Line {
        node,
        rtype,
        seconds: sec.parse().map_err(|_| "the time is out of range")?,
        millis: ms.parse().map_err(|_| "the time is out of range")?,
        serial: serial
            .parse()
            .map_err(|_| "the serial number is out of range")?,
        rest: rest.strip_prefix(':').unwrap_or(rest).trim_start(),
    })
}

pub fn head_fits(head: &[u8]) -> bool {
    head_lines(head, 40)
        .into_iter()
        .filter(|l| !l.is_empty())
        .take(20)
        .any(|l| split(&String::from_utf8_lossy(l)).is_ok())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| {
            let d = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'A'..=b'F' => Some(b - b'A' + 10),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            Some(d(c[0])? << 4 | d(c[1])?)
        })
        .collect()
}

/// One field's value as auditd wrote it, and whether it was in quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Raw {
    text: String,
    quoted: bool,
}

/// `key=value` pairs, in order; words that belong to no pair go to `text`.
fn fields(s: &str) -> (Vec<(String, Raw)>, Vec<String>) {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut at = 0;
    while at < b.len() {
        if b[at] == b' ' || b[at] == b',' {
            at += 1;
            continue;
        }
        let end = b[at..]
            .iter()
            .position(|&c| c == b' ' || c == b'=')
            .map_or(b.len(), |p| at + p);
        if end >= b.len() || b[end] == b' ' {
            words.push(s[at..end].to_string());
            at = end;
            continue;
        }
        let mut key = s[at..end].to_string();
        // `old auid=0 new auid=500`, as kernels before 3.x wrote LOGIN
        if words.last().is_some_and(|w| w == "old" || w == "new") {
            key = format!("{}-{key}", words.pop().unwrap_or_default());
        }
        at = end + 1;
        let (text, quoted, next) = match b.get(at) {
            Some(q @ (b'"' | b'\'')) => match b[at + 1..].iter().position(|c| c == q) {
                Some(p) => (&s[at + 1..at + 1 + p], true, at + p + 2),
                None => (&s[at + 1..], true, b.len()),
            },
            _ => {
                let e = b[at.min(b.len())..]
                    .iter()
                    .position(|&c| c == b' ')
                    .map_or(b.len(), |p| at + p);
                (&s[at..e], false, e)
            }
        };
        out.push((
            key,
            Raw {
                text: text.to_string(),
                quoted,
            },
        ));
        at = next;
    }
    (out, words)
}

/// Whether auditd may write this field of a record in hex.
fn is_escaped(rtype: &str, key: &str) -> bool {
    ESCAPED.contains(&key)
        || (rtype == "EXECVE"
            && key.len() > 1
            && key.starts_with('a')
            && key[1..]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'[' || b == b']'))
}

/// A field's value for the reader: hex turned back into text, `(null)` and
/// `(none)` as null.
fn value(rtype: &str, key: &str, r: &Raw) -> Value {
    if r.quoted {
        return Value::String(r.text.clone());
    }
    if r.text == "(null)" || r.text == "(none)" || r.text == "?" {
        return Value::Null;
    }
    if is_escaped(rtype, key) {
        if let Some(b) = unhex(&r.text) {
            let mut b = b;
            // proctitle joins the arguments with zero bytes
            while b.last() == Some(&0) {
                b.pop();
            }
            for c in b.iter_mut().filter(|c| **c == 0) {
                *c = b' ';
            }
            return Value::String(String::from_utf8_lossy(&b).into_owned());
        }
    }
    Value::String(r.text.clone())
}

/// A `saddr` socket address (`struct sockaddr`, in hex).
fn sockaddr(hex: &str) -> Option<Value> {
    let b = unhex(hex)?;
    let family = u16::from_le_bytes([*b.first()?, *b.get(1)?]);
    let port = |b: &[u8]| u16::from_be_bytes([b[2], b[3]]);
    Some(match family {
        1 => {
            let p = &b[2..];
            let abstract_name = p.first() == Some(&0);
            let p = if abstract_name { &p[1..] } else { p };
            let end = p.iter().position(|&c| c == 0).unwrap_or(p.len());
            let name = String::from_utf8_lossy(&p[..end]).into_owned();
            json!({"family": "unix", "path": if abstract_name { format!("@{name}") } else { name }})
        }
        2 if b.len() >= 8 => {
            json!({"family": "inet", "address": Ipv4Addr::new(b[4], b[5], b[6], b[7]).to_string(), "port": port(&b)})
        }
        10 if b.len() >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[8..24]);
            let ip = IpAddr::V6(Ipv6Addr::from(a)).to_canonical();
            json!({"family": "inet6", "address": ip.to_string(), "port": port(&b)})
        }
        16 => json!({"family": "netlink"}),
        17 => json!({"family": "packet"}),
        f => json!({"family": f}),
    })
}

struct Record {
    rtype: String,
    line: u64,
    offset: u64,
    fields: Map<String, Value>,
    msg: Map<String, Value>,
    enriched: Map<String, Value>,
    text: String,
}

impl Record {
    fn parse(l: &Line<'_>, number: u64, offset: u64) -> Record {
        // `log_format = ENRICHED` adds names after a 0x1D byte
        let (rest, extra) = l.rest.split_once('\u{1d}').unwrap_or((l.rest, ""));
        let (own, words) = fields(rest);
        let mut r = Record {
            rtype: l.rtype.to_string(),
            line: number,
            offset,
            fields: Map::new(),
            msg: Map::new(),
            enriched: Map::new(),
            text: words.join(" "),
        };
        for (k, v) in own {
            if k == "msg" && v.quoted {
                let (inner, words) = fields(&v.text);
                for (k, v) in inner {
                    let x = value(l.rtype, &k, &v);
                    insert(&mut r.msg, k, x);
                }
                if !words.is_empty() {
                    insert(&mut r.msg, "text".into(), words.join(" ").into());
                }
                continue;
            }
            let x = if k == "saddr" {
                r.fields
                    .insert("saddr_raw".into(), Value::String(v.text.clone()));
                sockaddr(&v.text).unwrap_or(Value::Null)
            } else {
                value(l.rtype, &k, &v)
            };
            insert(&mut r.fields, k, x);
        }
        for (k, v) in fields(extra).0 {
            insert(&mut r.enriched, k, Value::String(v.text));
        }
        r
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), self.rtype.clone().into());
        m.insert("line".into(), self.line.into());
        m.insert("fields".into(), Value::Object(self.fields.clone()));
        if !self.msg.is_empty() {
            m.insert("msg".into(), Value::Object(self.msg.clone()));
        }
        if !self.enriched.is_empty() {
            m.insert("enriched".into(), Value::Object(self.enriched.clone()));
        }
        if !self.text.is_empty() {
            m.insert("text".into(), self.text.clone().into());
        }
        Value::Object(m)
    }
}

/// A second value for the same key gets a number, so none is lost.
fn insert(m: &mut Map<String, Value>, k: String, v: Value) {
    if !m.contains_key(&k) {
        m.insert(k, v);
        return;
    }
    let mut n = 2;
    while m.contains_key(&format!("{k}#{n}")) {
        n += 1;
    }
    m.insert(format!("{k}#{n}"), v);
}

type Key = (Option<String>, i64, i64, u64);

/// What an event's records say together.
struct Event {
    key: Key,
    records: Vec<Record>,
}

/// Unset user and session IDs are 4294967295, that is -1.
const UNSET: u32 = u32::MAX;

/// (event kind, record types), most telling first: an event takes the first
/// line it has a record for.
const KINDS_BY_TYPE: [(&str, &[&str]); 22] = [
    ("program_executed", &["EXECVE"]),
    ("sudo_command", &["USER_CMD"]),
    ("login", &["USER_LOGIN"]),
    ("logout", &["USER_LOGOUT"]),
    ("authentication", &["USER_AUTH"]),
    ("session_started", &["USER_START"]),
    ("session_ended", &["USER_END"]),
    ("login_session", &["LOGIN"]),
    (
        "account_change",
        &[
            "ADD_USER",
            "DEL_USER",
            "ADD_GROUP",
            "DEL_GROUP",
            "USER_MGMT",
            "GRP_MGMT",
            "USER_CHAUTHTOK",
            "GRP_CHAUTHTOK",
            "ACCT_LOCK",
            "ACCT_UNLOCK",
            "ROLE_ASSIGN",
            "ROLE_REMOVE",
        ],
    ),
    (
        "account_check",
        &[
            "USER_ACCT",
            "CRED_ACQ",
            "CRED_DISP",
            "CRED_REFR",
            "USER_ERR",
            "USER_ROLE_CHANGE",
            "USER_SELINUX_ERR",
        ],
    ),
    (
        "access_control",
        &[
            "AVC",
            "USER_AVC",
            "SELINUX_ERR",
            "APPARMOR_DENIED",
            "APPARMOR_ALLOWED",
            "APPARMOR_AUDIT",
            "APPARMOR_STATUS",
            "FANOTIFY",
            "SECCOMP",
            "MAC_STATUS",
            "MAC_POLICY_LOAD",
            "MAC_CONFIG_CHANGE",
        ],
    ),
    ("anomaly", &[]),
    ("boot", &["SYSTEM_BOOT"]),
    ("shutdown", &["SYSTEM_SHUTDOWN"]),
    ("runlevel", &["SYSTEM_RUNLEVEL"]),
    ("service_started", &["SERVICE_START"]),
    ("service_stopped", &["SERVICE_STOP"]),
    (
        "audit_configuration",
        &[
            "CONFIG_CHANGE",
            "DAEMON_START",
            "DAEMON_END",
            "DAEMON_ABORT",
            "DAEMON_CONFIG",
            "DAEMON_ROTATE",
            "DAEMON_RESUME",
            "DAEMON_ERR",
            "FEATURE_CHANGE",
        ],
    ),
    ("kernel_module", &["KERN_MODULE"]),
    (
        "firewall_configuration",
        &["NETFILTER_CFG", "NETFILTER_PKT"],
    ),
    ("system_call", &["SYSCALL"]),
    ("record", &[]),
];

/// Every event kind the audit log gives.
pub fn kinds() -> Vec<&'static str> {
    KINDS_BY_TYPE.iter().map(|k| k.0).collect()
}

impl Event {
    fn kind(&self) -> &'static str {
        let has = |t: &str| self.records.iter().any(|r| r.rtype == t);
        for (kind, types) in KINDS_BY_TYPE {
            if types.iter().any(|t| has(t)) {
                return kind;
            }
            if kind == "anomaly" && self.records.iter().any(|r| r.rtype.starts_with("ANOM_")) {
                return kind;
            }
        }
        "record"
    }

    /// The first value of a field, looked up in the message a program sent
    /// first when `inner` is set (its `acct`, `exe` and `addr` are about the
    /// account, not about the program that logged it).
    fn get(&self, k: &str, inner: bool) -> Option<&Value> {
        let pick = |own: bool| {
            self.records
                .iter()
                .filter_map(|r| if own { r.fields.get(k) } else { r.msg.get(k) })
                .find(|v| !v.is_null())
        };
        pick(!inner).or_else(|| pick(inner))
    }

    fn text(&self, k: &str, inner: bool) -> Option<&str> {
        self.get(k, inner).and_then(Value::as_str)
    }

    /// The name the enriched log gives an ID, else the account file's.
    fn user(&self, k: &str, id: u32, system: Option<&System>) -> Option<String> {
        if id == UNSET {
            return None;
        }
        let up = k.to_ascii_uppercase();
        self.records
            .iter()
            .find_map(|r| {
                r.enriched
                    .get(&up)
                    .and_then(Value::as_str)
                    .filter(|n| !n.starts_with("unknown("))
                    .map(str::to_string)
            })
            .or_else(|| system.and_then(|s| s.users.get(&id)).cloned())
    }

    fn argv(&self) -> Option<Vec<String>> {
        let r: Vec<&Record> = self
            .records
            .iter()
            .filter(|r| r.rtype == "EXECVE")
            .collect();
        if r.is_empty() {
            return None;
        }
        // a long argument comes in parts: a1_len=9000 a1[0]=... a1[1]=...
        let mut args: BTreeMap<u32, BTreeMap<u32, String>> = BTreeMap::new();
        for rec in r {
            for (k, v) in &rec.fields {
                let Some(n) = k.strip_prefix('a') else {
                    continue;
                };
                let (n, part) = match n.strip_suffix(']').and_then(|x| x.split_once('[')) {
                    Some((n, p)) => (n, p.parse().ok()),
                    None => (n, Some(0)),
                };
                if let (Ok(n), Some(p)) = (n.parse::<u32>(), part) {
                    args.entry(n)
                        .or_default()
                        .insert(p, v.as_str().unwrap_or("").to_string());
                }
            }
        }
        Some(
            args.into_values()
                .map(|p| p.into_values().collect::<String>())
                .collect(),
        )
    }

    fn body(&self, system: Option<&System>) -> (&'static str, Value) {
        let kind = self.kind();
        let mut b = Map::new();
        b.insert("kind".into(), kind.into());
        b.insert("serial".into(), self.key.3.into());
        if let Some(n) = &self.key.0 {
            b.insert("node".into(), n.clone().into());
        }
        let types: Vec<&str> = self.records.iter().map(|r| r.rtype.as_str()).collect();
        b.insert("types".into(), json!(types));
        for (k, name) in [
            ("auid", "login_user"),
            ("uid", "user"),
            ("euid", "effective_user"),
        ] {
            let Some(id) = self.text(k, false).and_then(|t| t.parse::<u32>().ok()) else {
                continue;
            };
            b.insert(
                k.into(),
                if id == UNSET {
                    "unset".into()
                } else {
                    id.into()
                },
            );
            if let Some(u) = self.user(k, id, system) {
                b.insert(name.into(), u.into());
            }
        }
        let mut num = |to: &str, k: &str| {
            if let Some(n) = self.text(k, false).and_then(|t| t.parse::<i64>().ok()) {
                b.insert(
                    to.into(),
                    if n == i64::from(UNSET) {
                        "unset".into()
                    } else {
                        n.into()
                    },
                );
            }
        };
        num("pid", "pid");
        num("ppid", "ppid");
        num("session", "ses");
        let mut put = |to: &str, k: &str, inner: bool| {
            if let Some(v) = self.get(k, inner) {
                b.insert(to.into(), v.clone());
            }
        };
        put("account", "acct", true);
        put("operation", "op", true);
        put("result", "res", true);
        put("success", "success", false);
        put("exit", "exit", false);
        put("exe", "exe", true);
        put("comm", "comm", false);
        put("cwd", "cwd", true);
        put("terminal", "terminal", true);
        put("tty", "tty", false);
        put("host", "hostname", true);
        put("address", "addr", true);
        // a rule can carry several keys, which the kernel joins with 0x01
        let keys: Vec<&str> = self
            .text("key", false)
            .map(|k| k.split('\u{1}').collect())
            .unwrap_or_default();
        put("unit", "unit", true);
        put("socket_address", "saddr", false);
        put("proctitle", "proctitle", false);
        if !keys.is_empty() {
            b.insert("keys".into(), json!(keys));
        }
        if let Some(a) = self.argv() {
            b.insert("command".into(), a.join(" ").into());
            b.insert("argv".into(), json!(a));
        } else if let Some(c) = self.text("cmd", true) {
            b.insert("command".into(), c.into());
        }
        if let Some(a) = self.text("arch", false) {
            let arch = ARCHES.iter().find(|x| x.0 == a).map(|x| x.1);
            b.insert("arch".into(), arch.unwrap_or(a).into());
            if let Some(n) = self
                .text("syscall", false)
                .and_then(|t| t.parse::<u32>().ok())
            {
                b.insert("syscall".into(), n.into());
                b.insert(
                    "syscall_name".into(),
                    json!(arch.and_then(|a| syscall_name(a, n))),
                );
            }
        }
        for r in &self.records {
            // `avc:  denied  { read write } for  pid=...`
            let Some(rest) = r.text.strip_prefix("avc: ") else {
                continue;
            };
            let mut w = rest.split(' ').filter(|x| !x.is_empty());
            b.insert("decision".into(), json!(w.next()));
            let perms: Vec<&str> = w
                .skip_while(|x| *x != "{")
                .skip(1)
                .take_while(|x| *x != "}")
                .collect();
            b.insert("permissions".into(), json!(perms));
            for k in ["scontext", "tcontext", "tclass", "permissive"] {
                if let Some(v) = r.fields.get(k) {
                    b.insert(k.into(), v.clone());
                }
            }
            break;
        }
        let paths: Vec<Value> = self
            .records
            .iter()
            .filter(|r| r.rtype == "PATH")
            .map(|r| {
                let mut p = Map::new();
                for k in ["name", "nametype", "inode", "dev", "mode", "ouid", "ogid"] {
                    if let Some(v) = r.fields.get(k) {
                        p.insert(k.into(), v.clone());
                    }
                }
                Value::Object(p)
            })
            .collect();
        if !paths.is_empty() {
            b.insert("paths".into(), paths.into());
        }
        b.insert(
            "records".into(),
            self.records
                .iter()
                .map(Record::to_json)
                .collect::<Vec<_>>()
                .into(),
        );
        (kind, Value::Object(b))
    }
}

/// An event is complete when a record this much later (or earlier) comes:
/// the kernel and auditd mix records of events only moments apart. ausearch
/// waits two seconds.
const COMPLETE_AFTER_SECONDS: i64 = 5;

pub fn decode<S: Sink>(
    src: &Source,
    system: Option<&System>,
    em: &mut Emitter<'_, S>,
) -> io::Result<Value> {
    em.stats.format = "Linux audit log".into();
    let mut lines = Lines::new(src.open()?);
    // events still open, oldest first
    let mut open: Vec<Event> = Vec::new();
    let mut by_type: BTreeMap<String, u64> = BTreeMap::new();
    let mut bad = 0u64;
    let mut enriched = false;
    let key_name = src.offset_key();
    let flush = |e: Event, em: &mut Emitter<'_, S>| -> io::Result<()> {
        let (kind, body) = e.body(system);
        let mut loc = Map::new();
        loc.insert("serial".into(), e.key.3.into());
        loc.insert("line".into(), e.records[0].line.into());
        loc.insert(key_name.into(), e.records[0].offset.into());
        let time = ticks_from_unix_seconds(e.key.1)
            .map(|t| t + e.key.2 * 10_000)
            .map_or_else(
                || TimeField::missing("out of range", "audit.msg"),
                |t| TimeField::from_ticks(t, "audit.msg"),
            );
        em.event(time, loc, kind, body, vec![])
    };
    loop {
        let l = match lines.next_line() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                super::read_error(em, &e, 0)?;
                break;
            }
        };
        let text = String::from_utf8_lossy(l.bytes);
        if text.trim_matches(['\0', ' ']).is_empty() {
            continue;
        }
        let rec = match split(text.trim_start_matches('\0')) {
            Ok(r) => r,
            Err(why) => {
                bad += 1;
                if bad <= super::MAX_LINE_ERRORS {
                    em.error(
                        Severity::Error,
                        "decode",
                        "audit.malformed_line",
                        format!("line {}: {why}; no event", l.number),
                        Some(l.offset),
                    )?;
                }
                continue;
            }
        };
        em.stats.records += 1;
        *by_type.entry(rec.rtype.to_string()).or_default() += 1;
        enriched |= rec.rest.contains('\u{1d}');
        let key: Key = (
            rec.node.map(str::to_string),
            rec.seconds,
            rec.millis,
            rec.serial,
        );
        let mut i = 0;
        while i < open.len() {
            if (open[i].key.1 - rec.seconds).abs() > COMPLETE_AFTER_SECONDS {
                let e = open.remove(i);
                flush(e, em)?;
            } else {
                i += 1;
            }
        }
        let done = rec.rtype == "EOE";
        let r = Record::parse(&rec, l.number, l.offset);
        let at = open.iter().rposition(|e| e.key == key);
        match at {
            Some(i) => {
                // the end-of-event mark holds nothing else
                if !done {
                    open[i].records.push(r);
                }
            }
            None => open.push(Event {
                key,
                records: vec![r],
            }),
        }
    }
    for e in open {
        flush(e, em)?;
    }
    if bad > super::MAX_LINE_ERRORS {
        em.error(
            Severity::Error,
            "decode",
            "audit.malformed_line",
            format!(
                "{} more lines are not audit records; no events for them",
                bad - super::MAX_LINE_ERRORS
            ),
            None,
        )?;
    }
    Ok(json!({"record_types": by_type, "enriched": enriched}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(lines: &[&str]) -> Value {
        let recs: Vec<Record> = lines
            .iter()
            .enumerate()
            .map(|(i, l)| Record::parse(&split(l).unwrap(), i as u64 + 1, 0))
            .collect();
        Event {
            key: (None, 1, 0, 1),
            records: recs,
        }
        .body(None)
        .1
    }

    #[test]
    fn lines() {
        let l = split("node=h type=CWD msg=audit(1364481363.243:24287):  cwd=\"/\"").unwrap();
        assert_eq!(
            (l.node, l.rtype, l.seconds, l.millis, l.serial, l.rest),
            (Some("h"), "CWD", 1364481363, 243, 24287, "cwd=\"/\"")
        );
        for bad in [
            "type=X msg=audit(1337845201): m",
            "type=X msg=audit(): m",
            "type= msg=audit(1.174:9): m",
            "msg=audit(1.174:9): m",
            "",
        ] {
            assert!(split(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_program_run() {
        let e = event(&[
            "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=3867 pid=3922 auid=1000 uid=0 euid=0 tty=(none) ses=17 comm=\"cat\" exe=\"/bin/cat\" key=(null)\u{1d}ARCH=x86_64 SYSCALL=execve AUID=\"ubuntu\" UID=\"root\"",
            "type=EXECVE msg=audit(1.0:1): argc=3 a0=\"/bin/cat\" a1=2F746D702F6D79207265706F72742E747874 a2_len=4 a2[0]=\"ab\" a2[1]=\"cd\"",
            "type=PATH msg=audit(1.0:1): item=0 name=\"/bin/cat\" inode=5 mode=0100755 ouid=0 ogid=0 nametype=NORMAL",
            "type=PROCTITLE msg=audit(1.0:1): proctitle=2F62696E2F636174002F746D702F",
        ]);
        assert_eq!(e["kind"], "program_executed");
        assert_eq!(e["command"], "/bin/cat /tmp/my report.txt abcd");
        assert_eq!(e["argv"][1], "/tmp/my report.txt");
        assert_eq!(e["syscall_name"], "execve");
        assert_eq!(e["login_user"], "ubuntu");
        assert_eq!(e["proctitle"], "/bin/cat /tmp/");
        assert_eq!(e["paths"][0]["name"], "/bin/cat");
        assert!(e.get("keys").is_none());
        assert_eq!(e["records"][0]["enriched"]["SYSCALL"], "execve");
    }

    #[test]
    fn a_failed_login() {
        let e = event(&["type=USER_AUTH msg=audit(1.0:1): pid=2124 uid=0 auid=4294967295 ses=4294967295 subj=x msg='op=pubkey acct=\"root\" exe=\"/usr/sbin/sshd\" hostname=? addr=172.23.112.1 terminal=ssh res=failed'"]);
        assert_eq!(e["kind"], "authentication");
        assert_eq!(
            (&e["account"], &e["result"], &e["address"]),
            (&json!("root"), &json!("failed"), &json!("172.23.112.1"))
        );
        assert_eq!(
            (&e["auid"], &e["session"]),
            (&json!("unset"), &json!("unset"))
        );
        assert!(e.get("host").is_none());
    }

    #[test]
    fn denials_old_logins_and_sockets() {
        let e = event(&["type=AVC msg=audit(1.0:1): avc:  denied  { read write } for  pid=1 comm=\"rpm\" scontext=a tcontext=b tclass=file permissive=0"]);
        assert_eq!(
            (&e["decision"], &e["permissions"]),
            (&json!("denied"), &json!(["read", "write"]))
        );
        assert_eq!(e["tclass"], "file");
        let e = event(&["type=LOGIN msg=audit(1.0:1): pid=25443 uid=0 old auid=4294967295 new auid=0 old ses=4294967295 new ses=1165"]);
        assert_eq!(e["records"][0]["fields"]["new-ses"], "1165");
        assert_eq!(e["kind"], "login_session");
        assert_eq!(
            sockaddr("020001BB010203040000000000000000").unwrap(),
            json!({"family": "inet", "address": "1.2.3.4", "port": 443})
        );
        assert_eq!(
            sockaddr("01002F72756E2F78").unwrap(),
            json!({"family": "unix", "path": "/run/x"})
        );
        assert_eq!(sockaddr("0A00").unwrap(), json!({"family": 10}));
    }

    #[test]
    fn values_that_are_not_hex_stay_as_they_are() {
        let e = event(&["type=PROCTITLE msg=audit(1.0:1): proctitle=2F62696E2F6361F"]);
        assert_eq!(e["proctitle"], "2F62696E2F6361F");
        // an unclosed quote runs to the end of the line
        let e = event(&["type=CWD msg=audit(1.0:1): cwd=\"/tmp/x"]);
        assert_eq!(e["cwd"], "/tmp/x");
    }

    #[test]
    fn syscalls() {
        assert_eq!(syscall_name("x86_64", 59), Some("execve"));
        assert_eq!(syscall_name("i386", 11), Some("execve"));
        assert_eq!(syscall_name("riscv64", 221), Some("execve"));
        assert_eq!(syscall_name("x86_64", 99999), None);
    }
}
