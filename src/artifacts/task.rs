//! Scheduled tasks: the task XML files of Windows Vista and later
//! (`%SystemRoot%\System32\Tasks\...`, no extension, UTF-16) and the older
//! binary `.job` files (`%SystemRoot%\Tasks\*.job`). See
//! docs/tasks-bits.md.
//!
//! Formats: [MS-TSCH] 2.5 (XML task definition) and 2.4 (.JOB file format).
//!
//! Both write the artifact `scheduled_task`. The first event of a file
//! carries the whole task: `registered` for XML, at the task's
//! `RegistrationInfo/Date`, and `last_run` for a .job file, at the last run
//! time of its fixed section. Each is written without a time when the file
//! records none, so every task is on the timeline. Every trigger start and
//! end the file records gives one more event with that trigger and a short
//! description of the task.
//!
//! A time with no zone is local time on the computer the task belongs to:
//! it is converted with the input's time zone, or kept local.

use std::io;

use serde_json::{json, Map, Value};

use super::text::{self, civil_ticks};
use super::{hex32, Emitter};
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const NAMESPACE: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";
/// Windows writes task files of a few KiB. The tree of a larger one is not
/// built past these limits.
const MAX_XML_BYTES: usize = 32 << 20;
const MAX_NODES: usize = 200_000;
const MAX_DEPTH: usize = 100;
/// Actions repeated in the short description of a trigger event. Windows
/// allows 32 actions in a task.
const MAX_SUMMARY: usize = 32;

const FIELD_DATE: &str = "Task RegistrationInfo/Date";
const FIELD_START: &str = "Task trigger StartBoundary";
const FIELD_END: &str = "Task trigger EndBoundary";
const FIELD_JOB_RUN: &str = "Task .job last run time";
const FIELD_JOB_START: &str = "Task .job trigger start";
const FIELD_JOB_END: &str = "Task .job trigger end date";

/// Every event kind this module writes.
pub const EVENT_KINDS: [&str; 4] = ["registered", "last_run", "trigger_start", "trigger_end"];

// ------------------------------------------------------------- detection --

fn head_text(head: &[u8]) -> String {
    match head {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes).0,
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes).0,
        _ if text::looks_utf16le(head) => utf16(head, u16::from_le_bytes).0,
        _ => String::from_utf8_lossy(head).into_owned(),
    }
}

/// Whether `head` starts a task XML document: XML text that names the task
/// schema's namespace.
pub fn xml_head_fits(head: &[u8]) -> bool {
    let t = head_text(head);
    t.trim_start_matches('\u{FEFF}')
        .trim_start()
        .starts_with('<')
        && t.contains(NAMESPACE)
}

/// The .job product versions Windows has written ([MS-TSCH] 2.4.1, note 11).
const PRODUCTS: [(u16, &str); 8] = [
    (0x0400, "Windows NT 4.0"),
    (0x0500, "Windows 2000"),
    (0x0501, "Windows XP"),
    (0x0600, "Windows Vista"),
    (0x0601, "Windows 7"),
    (0x0602, "Windows 8"),
    (0x0603, "Windows 8.1"),
    (0x0A00, "Windows 10"),
];
const JOB_FIXED: usize = 68;
const JOB_TRIGGER: usize = 48;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    super::u32_at(b, at)
}

/// Whether `head` is the fixed section of a .job file: file version 1 and
/// the application name right after the fixed section and the instance
/// count, at offset 70.
pub fn job_head_fits(head: &[u8]) -> bool {
    head.len() >= JOB_FIXED + 2 && u16_at(head, 2) == Some(1) && u16_at(head, 20) == Some(70)
}

/// As [`job_head_fits`], and the product version is one Windows has written:
/// enough to recognise a .job file under another name.
pub fn job_head_known(head: &[u8]) -> bool {
    job_head_fits(head) && u16_at(head, 0).is_some_and(|v| PRODUCTS.iter().any(|p| p.0 == v))
}

/// Whether the file sits in a folder Windows or a collector keeps task
/// definitions in.
pub fn in_task_folder(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    let dirs: Vec<&str> = l.split('/').collect();
    let dirs = &dirs[..dirs.len().saturating_sub(1)];
    dirs.contains(&"scheduledtasks")
        || dirs
            .windows(2)
            .any(|w| w[1] == "tasks" && matches!(w[0], "system32" | "syswow64"))
}

// ------------------------------------------------------------------- XML --

fn utf16(b: &[u8], unit: fn([u8; 2]) -> u16) -> (String, u64) {
    let mut bad = u64::from(b.len() % 2 == 1);
    let s = char::decode_utf16(b.chunks_exact(2).map(|c| unit([c[0], c[1]])))
        .map(|c| {
            c.unwrap_or_else(|_| {
                bad += 1;
                '\u{FFFD}'
            })
        })
        .collect();
    (s, bad)
}

/// A file's text, the encoding's name, and how many characters were not
/// valid in it.
pub(crate) fn decode_text(data: &[u8]) -> (String, &'static str, u64) {
    match data {
        [0xFF, 0xFE, rest @ ..] => {
            let (s, bad) = utf16(rest, u16::from_le_bytes);
            (s, "UTF-16LE", bad)
        }
        [0xFE, 0xFF, rest @ ..] => {
            let (s, bad) = utf16(rest, u16::from_be_bytes);
            (s, "UTF-16BE", bad)
        }
        _ if text::looks_utf16le(data) => {
            let (s, bad) = utf16(data, u16::from_le_bytes);
            (s, "UTF-16LE without byte order mark", bad)
        }
        _ => {
            let body = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
            match std::str::from_utf8(body) {
                Ok(s) => (s.to_string(), "UTF-8", 0),
                Err(_) => {
                    let s = String::from_utf8_lossy(body).into_owned();
                    let bad = s.chars().filter(|&c| c == '\u{FFFD}').count() as u64;
                    (s, "UTF-8", bad)
                }
            }
        }
    }
}

/// An XML element. Names are without their namespace prefix.
#[derive(Debug, Default, Clone)]
pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) text: String,
    pub(crate) children: Vec<Node>,
}

impl Node {
    pub(crate) fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The text of a child element, when it has any.
    pub(crate) fn value(&self, name: &str) -> Option<String> {
        self.child(name)
            .map(|c| c.text.clone())
            .filter(|t| !t.is_empty())
    }

    /// An `xs:boolean` child, or `default` when it is not there.
    fn flag(&self, name: &str, default: bool) -> bool {
        match self.child(name).map(|c| c.text.trim()) {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            _ => default,
        }
    }

    /// The element as JSON: its text when it holds only text, otherwise an
    /// object of its attributes (`@name`) and children, a repeated child as
    /// an array.
    pub(crate) fn json(&self) -> Value {
        if self.children.is_empty() && self.attrs.is_empty() {
            return json!(self.text);
        }
        Value::Object(self.members())
    }

    fn members(&self) -> Map<String, Value> {
        let mut m = Map::new();
        for (k, v) in &self.attrs {
            m.insert(format!("@{k}"), json!(v));
        }
        for c in &self.children {
            let v = c.json();
            match m.get_mut(&c.name) {
                None => {
                    m.insert(c.name.clone(), v);
                }
                Some(Value::Array(a)) => a.push(v),
                Some(first) => {
                    let f = first.take();
                    *first = json!([f, v]);
                }
            }
        }
        if !self.text.trim().is_empty() {
            m.insert("#text".into(), json!(self.text));
        }
        m
    }

    /// As [`Node::json`], with the element's own name as `type` first.
    fn typed_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!(self.name));
        m.extend(self.members());
        if self.children.is_empty() && !self.text.trim().is_empty() {
            m.insert("#text".into(), json!(self.text));
        }
        Value::Object(m)
    }
}

/// XML 1.0 section 2.11: a reader passes a CR LF pair, or a CR alone, on as
/// one line feed.
fn line_ends(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// The document's tree as far as it could be read, and why it stopped
/// before the end, if it did.
pub(crate) fn parse_xml(xml: &str) -> (Option<Node>, Option<String>, Vec<String>) {
    use quick_xml::events::{BytesStart, Event};
    let mut r = quick_xml::Reader::from_str(xml);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut entities: Vec<String> = Vec::new();
    let mut nodes = 0usize;
    let local = |b: &[u8]| {
        let s = String::from_utf8_lossy(b);
        s.rsplit(':').next().unwrap_or("").to_string()
    };
    let open = |e: &BytesStart| -> Result<Node, String> {
        let mut n = Node {
            name: local(e.name().as_ref()),
            ..Default::default()
        };
        for a in e.attributes() {
            let a = a.map_err(|x| format!("an attribute of <{}>: {x}", n.name))?;
            let key = a.key.as_ref();
            if key == b"xmlns" || key.starts_with(b"xmlns:") {
                continue;
            }
            // XML 1.0 section 3.3.3: line ends and tabs in a value are spaces
            let raw = quick_xml::events::attributes::Attribute {
                key: a.key,
                value: line_ends(&String::from_utf8_lossy(&a.value))
                    .replace(['\n', '\t'], " ")
                    .into_bytes()
                    .into(),
            };
            let v = raw.unescape_value().map_or_else(
                |_| String::from_utf8_lossy(&raw.value).into_owned(),
                |v| v.into(),
            );
            n.attrs.push((local(key), v));
        }
        Ok(n)
    };
    let close = |stack: &mut Vec<Node>, root: &mut Option<Node>| {
        if let Some(mut n) = stack.pop() {
            // indentation between child elements is not content
            if !n.children.is_empty() && n.text.trim().is_empty() {
                n.text.clear();
            }
            match stack.last_mut() {
                Some(p) => p.children.push(n),
                None if root.is_none() => *root = Some(n),
                None => {}
            }
        }
    };
    let mut stopped: Option<String> = None;
    loop {
        let at = r.buffer_position();
        let ev = match r.read_event() {
            Ok(e) => e,
            Err(e) => {
                stopped = Some(format!(
                    "the XML is not well formed near character {at}: {e}"
                ));
                break;
            }
        };
        match ev {
            Event::Start(e) => {
                nodes += 1;
                if nodes > MAX_NODES || stack.len() >= MAX_DEPTH {
                    stopped = Some(format!(
                        "more than {MAX_NODES} elements, or elements nested more than {MAX_DEPTH} deep"
                    ));
                    break;
                }
                match open(&e) {
                    Ok(n) => stack.push(n),
                    Err(why) => {
                        stopped = Some(why);
                        break;
                    }
                }
            }
            Event::Empty(e) => {
                nodes += 1;
                if nodes > MAX_NODES {
                    stopped = Some(format!("more than {MAX_NODES} elements"));
                    break;
                }
                match open(&e) {
                    Ok(n) => {
                        stack.push(n);
                        close(&mut stack, &mut root);
                    }
                    Err(why) => {
                        stopped = Some(why);
                        break;
                    }
                }
            }
            Event::End(_) => close(&mut stack, &mut root),
            Event::Text(t) => {
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&line_ends(&String::from_utf8_lossy(&t)));
                }
            }
            Event::CData(t) => {
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&line_ends(&String::from_utf8_lossy(&t)));
                }
            }
            Event::GeneralRef(g) => {
                let name = String::from_utf8_lossy(&g).into_owned();
                let c = match name.as_str() {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => g.resolve_char_ref().ok().flatten(),
                };
                if let Some(n) = stack.last_mut() {
                    match c {
                        Some(c) => n.text.push(c),
                        None => {
                            n.text.push_str(&format!("&{name};"));
                            if entities.len() < 10 && !entities.contains(&name) {
                                entities.push(name);
                            }
                        }
                    }
                }
            }
            Event::Eof => {
                if let Some(n) = stack.last() {
                    stopped = Some(format!("the file ends inside <{}>", n.name));
                } else if root.is_none() {
                    stopped = Some("the file holds no XML element".into());
                }
                break;
            }
            Event::Decl(_) | Event::PI(_) | Event::DocType(_) | Event::Comment(_) => {}
        }
    }
    while !stack.is_empty() {
        close(&mut stack, &mut root);
    }
    (root, stopped, entities)
}

/// A time written as `xs:dateTime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XsdTime {
    Utc(i64),
    /// No zone given: ticks of the wall clock as if it were UTC.
    Local(i64),
}

/// `YYYY-MM-DDThh:mm:ss[.f...][Z|+hh:mm|-hh:mm]`. Digits of the fraction
/// past 100 ns are cut.
pub fn parse_xsd_time(s: &str) -> Result<XsdTime, String> {
    const FORM: &str = "not in the form YYYY-MM-DDThh:mm:ss with an optional fraction and zone";
    let s = s.trim();
    let b = s.as_bytes();
    let d = |at, n| text::digits(s, at, n).ok_or(FORM);
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(FORM.into());
    }
    let (y, mo, da, h, mi, se) = (
        d(0, 4)?,
        d(5, 2)?,
        d(8, 2)?,
        d(11, 2)?,
        d(14, 2)?,
        d(17, 2)?,
    );
    let mut rest = s.get(19..).ok_or(FORM)?;
    let mut sub = 0i64;
    if let Some(f) = rest.strip_prefix('.') {
        let n = f.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return Err(FORM.into());
        }
        for i in 0..7 {
            sub = sub * 10
                + f.as_bytes()
                    .get(i)
                    .filter(|_| i < n)
                    .map_or(0, |c| i64::from(c - b'0'));
        }
        rest = &f[n..];
    }
    let ticks = civil_ticks(y, mo, da, h, mi, se, sub)?;
    match rest {
        "" => Ok(XsdTime::Local(ticks)),
        "Z" => Ok(XsdTime::Utc(ticks)),
        _ => {
            let z = rest.as_bytes();
            let sign = match z.first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return Err(FORM.into()),
            };
            if z.len() != 6 || z[3] != b':' {
                return Err(FORM.into());
            }
            let (oh, om) = (
                text::digits(rest, 1, 2).ok_or(FORM)?,
                text::digits(rest, 4, 2).ok_or(FORM)?,
            );
            if oh > 14 || om > 59 {
                return Err(format!("{rest} is not an offset from UTC"));
            }
            Ok(XsdTime::Utc(ticks - sign * (oh * 60 + om) * 600_000_000))
        }
    }
}

fn xsd_field(raw: &str, field: &'static str, zone: &Result<Zone, String>) -> TimeField {
    match parse_xsd_time(raw) {
        Ok(XsdTime::Utc(t)) => text::utc_text(Ok(t), raw, field),
        Ok(XsdTime::Local(t)) => text::local_text(Ok(t), raw, field, zone),
        Err(why) => text::invalid_text(raw, why, field),
    }
}

/// What an action runs, in one line.
fn action_text(a: &Node) -> String {
    let v = |n: &str| a.value(n).unwrap_or_default();
    match a.name.as_str() {
        "Exec" => format!("{} {}", v("Command"), v("Arguments"))
            .trim()
            .to_string(),
        "ComHandler" => format!("COM handler {} {}", v("ClassId"), v("Data"))
            .trim()
            .to_string(),
        "SendEmail" => format!("Send email to {}: {}", v("To"), v("Subject")),
        "ShowMessage" => format!("Show message {}: {}", v("Title"), v("Body")),
        other => other.to_string(),
    }
}

pub fn decode_xml<S: Sink>(
    data: &[u8],
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    if data.len() > MAX_XML_BYTES {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "read",
            "read.too_large",
            format!(
                "{} bytes: larger than the {MAX_XML_BYTES}-byte limit for a task definition; not read",
                data.len()
            ),
            None,
        );
    }
    let (xml, encoding, replaced) = decode_text(data);
    em.stats.format = format!("task XML, {encoding}");
    if replaced > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "text.invalid_encoding",
            format!("{replaced} characters are not valid {encoding} and were replaced with U+FFFD"),
            None,
        )?;
    }
    let (root, stopped, entities) = parse_xml(xml.trim_end_matches('\0'));
    if let Some(why) = &stopped {
        em.error(
            Severity::Error,
            "decode",
            "scheduled_task.damaged",
            format!("{why}; what comes before that point is read"),
            None,
        )?;
    }
    if !entities.is_empty() {
        em.error(
            Severity::Warning,
            "decode",
            "scheduled_task.undefined_entity",
            format!(
                "XML entities Forensicat does not expand are kept as written: {}",
                entities.join(", ")
            ),
            None,
        )?;
    }
    let Some(task) = root.filter(|n| n.name == "Task") else {
        em.stats.unreadable = true;
        if stopped.is_none() {
            em.error(
                Severity::Error,
                "decode",
                "scheduled_task.damaged",
                "the document's root element is not <Task>".into(),
                None,
            )?;
        }
        return Ok(());
    };
    let none = Node::default();
    let reg = task.child("RegistrationInfo").unwrap_or(&none);
    let triggers = task.child("Triggers").unwrap_or(&none);
    let settings = task.child("Settings").unwrap_or(&none);
    let principals = task.child("Principals").unwrap_or(&none);
    let actions = task.child("Actions").unwrap_or(&none);
    // An action runs as the principal its Actions element names.
    let run_as: Vec<String> = principals
        .children
        .iter()
        .filter(|p| match actions.attr("Context") {
            Some(c) => p.attr("id") == Some(c) || principals.children.len() == 1,
            None => true,
        })
        .filter_map(|p| p.value("UserId").or_else(|| p.value("GroupId")))
        .take(MAX_SUMMARY)
        .collect();
    let commands: Vec<String> = actions
        .children
        .iter()
        .take(MAX_SUMMARY)
        .map(action_text)
        .collect();
    let enabled = settings.flag("Enabled", true);
    let summary = |kind: &str| {
        let mut b = Map::new();
        b.insert("kind".into(), json!(kind));
        b.insert("format".into(), json!("xml"));
        b.insert("uri".into(), json!(reg.value("URI")));
        b.insert("author".into(), json!(reg.value("Author")));
        b.insert("commands".into(), json!(commands));
        b.insert("run_as".into(), json!(run_as));
        b.insert("enabled".into(), json!(enabled));
        b
    };
    let mut b = summary("registered");
    b.insert("hidden".into(), json!(settings.flag("Hidden", false)));
    b.insert("version".into(), json!(task.attr("version")));
    b.insert("description".into(), json!(reg.value("Description")));
    b.insert("registration_info".into(), Value::Object(reg.members()));
    b.insert(
        "actions".into(),
        Value::Array(actions.children.iter().map(Node::typed_json).collect()),
    );
    b.insert("actions_context".into(), json!(actions.attr("Context")));
    b.insert(
        "triggers".into(),
        Value::Array(triggers.children.iter().map(Node::typed_json).collect()),
    );
    b.insert(
        "principals".into(),
        Value::Array(principals.children.iter().map(Node::json).collect()),
    );
    b.insert("settings".into(), Value::Object(settings.members()));
    if let Some(d) = task.child("Data") {
        b.insert("data".into(), d.json());
    }
    let date = reg.child("Date").map(|d| d.text.trim().to_string());
    let time = match date.as_deref() {
        None | Some("") => TimeField::missing("the task records no registration date", FIELD_DATE),
        Some(raw) => xsd_field(raw, FIELD_DATE, zone),
    };
    let mut loc = Map::new();
    loc.insert("element".into(), json!("RegistrationInfo/Date"));
    em.stats.records = 1 + triggers.children.len() as u64;
    em.event(time, loc, "registered", Value::Object(b), vec![])?;
    let mut seen = std::collections::BTreeMap::new();
    for t in &triggers.children {
        let n: &mut u64 = seen.entry(t.name.as_str()).or_default();
        *n += 1;
        for (kind, element, field) in [
            ("trigger_start", "StartBoundary", FIELD_START),
            ("trigger_end", "EndBoundary", FIELD_END),
        ] {
            let Some(raw) = t.value(element) else {
                continue;
            };
            let mut b = summary(kind);
            b.insert("trigger".into(), t.typed_json());
            let mut loc = Map::new();
            loc.insert(
                "element".into(),
                json!(format!("Triggers/{}[{n}]/{element}", t.name)),
            );
            em.event(
                xsd_field(raw.trim(), field, zone),
                loc,
                kind,
                Value::Object(b),
                vec![],
            )?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ .job --

/// [MS-TSCH] 2.3.7.
const JOB_FLAGS: [(u32, &str); 14] = [
    (0x1, "interactive"),
    (0x2, "delete_when_done"),
    (0x4, "disabled"),
    (0x10, "start_only_if_idle"),
    (0x20, "kill_on_idle_end"),
    (0x40, "dont_start_if_on_batteries"),
    (0x80, "kill_if_going_on_batteries"),
    (0x100, "run_only_if_docked"),
    (0x200, "hidden"),
    (0x400, "run_if_connected_to_internet"),
    (0x800, "restart_on_idle_resume"),
    (0x1000, "system_required"),
    (0x2000, "run_only_if_logged_on"),
    (0x0100_0000, "application_name"),
];

/// [MS-TSCH] 2.4.2.11.
const TRIGGER_FLAGS: [(u32, &str); 3] = [
    (0x1, "has_end_date"),
    (0x2, "kill_at_duration_end"),
    (0x4, "disabled"),
];

fn flag_names(v: u32, names: &[(u32, &str)]) -> Vec<String> {
    let mut out: Vec<String> = names
        .iter()
        .filter(|(bit, _)| v & bit != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let rest = names.iter().fold(v, |v, (bit, _)| v & !bit);
    if rest != 0 {
        out.push(format!("0x{rest:X}"));
    }
    out
}

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn bits(v: u16, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .enumerate()
        .filter(|(i, _)| v >> i & 1 == 1)
        .map(|(_, n)| n.to_string())
        .collect()
}

/// Reads the variable-length section, keeping the position.
struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len());
        let Some(end) = end else {
            return Err(format!(
                "the file ends inside the {what} (offset {}, {n} bytes needed, {} left)",
                self.at,
                self.b.len().saturating_sub(self.at)
            ));
        };
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn u16(&mut self, what: &str) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2, what)?.try_into().unwrap()))
    }

    /// [MS-TSCH] 2.4.2.1: a count of characters, then the text with its NUL.
    fn string(&mut self, what: &str) -> Result<Option<String>, String> {
        let n = self.u16(what)? as usize;
        if n == 0 {
            return Ok(None);
        }
        let raw = self.take(2 * n, what)?;
        let s = utf16(raw, u16::from_le_bytes).0;
        let s = s.trim_end_matches('\0');
        Ok((!s.is_empty()).then(|| s.to_string()))
    }
}

struct JobTrigger {
    offset: usize,
    begin: [u16; 3],
    end: [u16; 3],
    start: [u16; 2],
    flags: u32,
    body: Value,
}

fn job_trigger(t: &[u8], offset: usize) -> JobTrigger {
    let w = |i: usize| u16_at(t, i).unwrap_or(0);
    let d = |i: usize| u32_at(t, i).unwrap_or(0);
    let flags = d(28);
    let kind = d(32);
    let (a, b, c) = (w(36), w(38), w(40));
    let name = match kind {
        0 => "once",
        1 => "daily",
        2 => "weekly",
        3 => "monthly_date",
        4 => "monthly_day_of_week",
        5 => "on_idle",
        6 => "at_system_start",
        7 => "at_logon",
        _ => "unknown",
    };
    let (begin, end, start) = ([w(4), w(6), w(8)], [w(10), w(12), w(14)], [w(16), w(18)]);
    let date = |v: [u16; 3]| format!("{:04}-{:02}-{:02}", v[0], v[1], v[2]);
    let mut m = Map::new();
    m.insert("type".into(), json!(name));
    m.insert("type_value".into(), json!(kind));
    m.insert("begin_date".into(), json!(date(begin)));
    m.insert(
        "end_date".into(),
        json!((flags & 1 != 0).then(|| date(end))),
    );
    m.insert(
        "start_time".into(),
        json!(format!("{:02}:{:02}", start[0], start[1])),
    );
    m.insert("duration_minutes".into(), json!(d(20)));
    m.insert("interval_minutes".into(), json!(d(24)));
    m.insert("flags".into(), json!(flag_names(flags, &TRIGGER_FLAGS)));
    match kind {
        1 => {
            m.insert("days_interval".into(), json!(a));
        }
        2 => {
            m.insert("weeks_interval".into(), json!(a));
            m.insert("days_of_week".into(), json!(bits(b, &DAYS)));
        }
        3 => {
            let days = u32::from(a) | u32::from(b) << 16;
            let list: Vec<u32> = (0..31)
                .filter(|i| days >> i & 1 == 1)
                .map(|i| i + 1)
                .collect();
            m.insert("days_of_month".into(), json!(list));
            m.insert("months".into(), json!(bits(c, &MONTHS)));
        }
        4 => {
            m.insert("week_of_month".into(), json!(a));
            m.insert("days_of_week".into(), json!(bits(b, &DAYS)));
            m.insert("months".into(), json!(bits(c, &MONTHS)));
        }
        _ => {}
    }
    JobTrigger {
        offset,
        begin,
        end,
        start,
        flags,
        body: Value::Object(m),
    }
}

/// The uuid's text form (Data1 to Data3 little-endian).
fn uuid(b: &[u8]) -> String {
    crate::srum::guid_text(b.try_into().unwrap()).to_lowercase()
}

pub fn decode_job<S: Sink>(
    data: &[u8],
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    if data.len() < JOB_FIXED {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "decode",
            "scheduled_task.damaged",
            format!(
                "{} bytes: shorter than the {JOB_FIXED}-byte fixed section of a .job file",
                data.len()
            ),
            None,
        );
    }
    let w = |i: usize| u16_at(data, i).unwrap();
    let d = |i: usize| u32_at(data, i).unwrap();
    let product = w(0);
    let product_name = PRODUCTS.iter().find(|p| p.0 == product).map(|p| p.1);
    em.stats.format = format!(".job file version {}, product 0x{product:04X}", w(2));
    let mut problems: Vec<(String, usize)> = Vec::new();

    // ---- the variable-length section ----
    let mut c = Cur {
        b: data,
        at: JOB_FIXED,
    };
    let mut names: [Option<String>; 5] = Default::default();
    let mut instances = None;
    let mut user_data = 0usize;
    let mut start_error = None;
    let mut read = || -> Result<(), String> {
        instances = Some(c.u16("running instance count")?);
        for (slot, what) in names.iter_mut().zip([
            "application name",
            "parameters",
            "working directory",
            "author",
            "comment",
        ]) {
            *slot = c.string(what)?;
        }
        user_data = c.u16("user data size")? as usize;
        c.take(user_data, "user data")?;
        let n = c.u16("reserved data size")? as usize;
        let r = c.take(n, "reserved data")?;
        start_error = u32_at(r, 0);
        Ok(())
    };
    let whole = read();
    if let Err(why) = &whole {
        problems.push((why.clone(), data.len()));
    }
    // ---- the triggers ----
    let mut triggers = Vec::new();
    let at = w(22) as usize;
    if whole.is_ok() && at != c.at {
        problems.push((
            format!(
                "the header puts the triggers at offset {at} but the section before them ends at {}; read from there",
                c.at
            ),
            22,
        ));
    }
    if whole.is_ok() {
        match c.u16("trigger count") {
            Err(why) => problems.push((why, data.len())),
            Ok(count) => {
                for i in 0..count {
                    let off = c.at;
                    match c.take(JOB_TRIGGER, &format!("trigger {} of {count}", i + 1)) {
                        Ok(t) => triggers.push(job_trigger(t, off)),
                        Err(why) => {
                            problems.push((why, off));
                            break;
                        }
                    }
                }
            }
        }
    }
    // SignatureVersion and MinClientVersion, both 1, and 64 bytes
    let signature = data
        .get(c.at..)
        .filter(|s| whole.is_ok() && s.len() >= 68 && s[..4] == [1, 0, 1, 0]);
    for (why, off) in &problems {
        em.error(
            Severity::Error,
            "decode",
            "scheduled_task.damaged",
            why.clone(),
            Some(*off as u64),
        )?;
    }

    let [application, parameters, working_directory, author, comment] = names;
    let command = format!(
        "{} {}",
        application.as_deref().unwrap_or(""),
        parameters.as_deref().unwrap_or("")
    )
    .trim()
    .to_string();
    let flags = d(48);
    let summary = |kind: &str| {
        let mut b = Map::new();
        b.insert("kind".into(), json!(kind));
        b.insert("format".into(), json!("job"));
        b.insert("uri".into(), Value::Null);
        b.insert("author".into(), json!(author));
        b.insert(
            "commands".into(),
            if command.is_empty() {
                json!([])
            } else {
                json!([command])
            },
        );
        b.insert("run_as".into(), json!([]));
        b.insert("enabled".into(), json!(flags & 0x4 == 0));
        b
    };
    let mut b = summary("last_run");
    b.insert("hidden".into(), json!(flags & 0x200 != 0));
    b.insert("job_id".into(), json!(uuid(&data[4..20])));
    b.insert("product_version".into(), json!(format!("0x{product:04X}")));
    b.insert("product".into(), json!(product_name));
    b.insert("application".into(), json!(application));
    b.insert("parameters".into(), json!(parameters));
    b.insert("working_directory".into(), json!(working_directory));
    b.insert("description".into(), json!(comment));
    b.insert(
        "status".into(),
        json!(match d(44) {
            0x0004_1300 => "ready".to_string(),
            0x0004_1301 => "running".to_string(),
            0x0004_1303 => "has_not_run".to_string(),
            0x0004_1305 => "not_scheduled".to_string(),
            other => hex32(other),
        }),
    );
    b.insert("exit_code".into(), json!(d(40)));
    b.insert("flags".into(), json!(flag_names(flags, &JOB_FLAGS)));
    b.insert("running_instances".into(), json!(instances));
    b.insert("error_retry_count".into(), json!(w(24)));
    b.insert("error_retry_interval_minutes".into(), json!(w(26)));
    b.insert("idle_deadline_minutes".into(), json!(w(28)));
    b.insert("idle_wait_minutes".into(), json!(w(30)));
    b.insert("priority".into(), json!(hex32(d(32))));
    b.insert("max_run_time_ms".into(), json!(d(36)));
    b.insert("start_error".into(), json!(start_error.map(hex32)));
    b.insert("user_data_bytes".into(), json!(user_data));
    b.insert("signed".into(), json!(signature.is_some()));
    b.insert(
        "triggers".into(),
        Value::Array(triggers.iter().map(|t| t.body.clone()).collect()),
    );
    let st: Vec<u16> = (0..8).map(|i| w(52 + 2 * i)).collect();
    let run = if st.iter().all(|&x| x == 0) {
        TimeField::missing("the file records no run", FIELD_JOB_RUN)
    } else {
        // SYSTEMTIME: year, month, weekday, day, hour, minute, second, ms
        let raw = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
            st[0], st[1], st[3], st[4], st[5], st[6], st[7]
        );
        let i = |k: usize| i64::from(st[k]);
        let t = civil_ticks(i(0), i(1), i(3), i(4), i(5), i(6), i(7) * 10_000);
        text::local_text(t, &raw, FIELD_JOB_RUN, zone)
    };
    let loc = |off: usize| Map::from_iter([("file_offset".to_string(), json!(off))]);
    em.stats.records = 1 + triggers.len() as u64;
    em.event(run, loc(52), "last_run", Value::Object(b), vec![])?;
    for t in &triggers {
        let v = |d: [u16; 3], h: u16, m: u16| {
            civil_ticks(
                i64::from(d[0]),
                i64::from(d[1]),
                i64::from(d[2]),
                i64::from(h),
                i64::from(m),
                0,
                0,
            )
        };
        let mut b = summary("trigger_start");
        b.insert("trigger".into(), t.body.clone());
        let raw = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}",
            t.begin[0], t.begin[1], t.begin[2], t.start[0], t.start[1]
        );
        em.event(
            text::local_text(
                v(t.begin, t.start[0], t.start[1]),
                &raw,
                FIELD_JOB_START,
                zone,
            ),
            loc(t.offset),
            "trigger_start",
            Value::Object(b),
            vec![],
        )?;
        if t.flags & 1 != 0 {
            let mut b = summary("trigger_end");
            b.insert("trigger".into(), t.body.clone());
            let raw = format!("{:04}-{:02}-{:02}", t.end[0], t.end[1], t.end[2]);
            em.event(
                text::local_text(v(t.end, 0, 0), &raw, FIELD_JOB_END, zone),
                loc(t.offset + 10),
                "trigger_end",
                Value::Object(b),
                vec!["the file records a date with no time of day; midnight is shown".into()],
            )?;
        }
    }
    Ok(())
}
