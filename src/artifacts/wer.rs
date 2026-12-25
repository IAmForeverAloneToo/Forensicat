//! Windows Error Reporting's reports: `Report.wer`, one per crash, hang or
//! other fault, under `%ProgramData%\Microsoft\Windows\WER` and each user's
//! `%LocalAppData%\Microsoft\Windows\WER` (`ReportArchive`, `ReportQueue`).
//!
//! A report is UTF-16LE text, with a byte order mark or (Windows 7) without,
//! of `name=value` lines. Lists are numbered: `Sig[0].Name=` and
//! `Sig[0].Value=`, `State[0].Key=`, `LoadedModule[0]=`. `EventTime` and
//! `UploadTime` are FILETIMEs. The format is undocumented; the names here are
//! those of the public samples in docs/windows-app-activity.md. Every line is in
//! the event: the known ones under their own names, the rest in `fields`.
//!
//! `TargetAppId` names the program as Amcache does, with its SHA-1, which is
//! how a report ties a crash to a file that is gone.

use std::io;

use serde_json::{json, Map, Value};

use super::text;
use super::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "windows_error_report";
pub const KINDS: [&str; 2] = ["error_report", "error_report_sent"];

/// The lines with a name of their own in the event.
const NAMED: [(&str, &str); 18] = [
    ("EventType", "event_type"),
    ("FriendlyEventName", "event_name"),
    ("ReportDescription", "description"),
    ("ReportIdentifier", "report_id"),
    ("IntegratorReportIdentifier", "integrator_report_id"),
    ("AppName", "app_name"),
    ("AppPath", "app_path"),
    ("OriginalFilename", "original_file_name"),
    ("NsAppName", "app_file_name"),
    ("NsPartner", "partner"),
    ("NsGroup", "group"),
    ("TargetAppId", "target_app_id"),
    ("TargetAppVer", "target_app_version"),
    ("AppSessionGuid", "app_session_guid"),
    ("BootId", "boot_id"),
    ("Consent", "consent"),
    ("ReportStatus", "report_status"),
    ("ReportType", "report_type"),
];

/// Whether `head` starts a report: `Version=` and then `EventType=`.
pub fn head_fits(head: &[u8]) -> bool {
    let (enc, bom) = text::sniff(head);
    if matches!(enc, text::Encoding::Utf8) || head.len() < bom + 8 {
        return false;
    }
    let l = text::head_lines(head, 2);
    l.len() == 2 && l[0].starts_with("Version=") && l[1].starts_with("EventType=")
}

/// `Name[3].Rest`: (name, number, rest).
fn numbered(name: &str) -> Option<(&str, u32, &str)> {
    let (list, rest) = name.split_once('[')?;
    let (n, rest) = rest.split_once(']')?;
    Some((
        list,
        n.parse().ok()?,
        rest.strip_prefix('.').unwrap_or(rest),
    ))
}

/// Pairs of `X[n].Name` (or `.Key`) and `X[n].Value`, in the order written.
#[derive(Default)]
struct Pairs(Vec<(u32, String, Option<String>)>);

impl Pairs {
    /// Whether the line was one half of a pair.
    fn put(&mut self, n: u32, part: &str, value: &str) -> bool {
        match part {
            "Name" | "Key" => {
                self.0.push((n, value.to_string(), None));
                true
            }
            "Value" => match self.0.last_mut() {
                Some((m, _, v @ None)) if *m == n => {
                    *v = Some(value.to_string());
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }
    fn json(self) -> Value {
        self.0
            .into_iter()
            .map(|(_, k, v)| json!({"name": k, "value": v}))
            .collect()
    }
}

pub fn decode<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let t = text::decode(data);
    em.stats.format = format!("Windows Error Reporting report, {}", t.encoding.name());
    if t.replaced > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "text.invalid_encoding",
            format!(
                "{} characters are not valid {} and were replaced with U+FFFD",
                t.replaced,
                t.encoding.name()
            ),
            None,
        )?;
    }
    let mut body = Map::new();
    let mut fields: Vec<Value> = Vec::new();
    let mut lists: [(&str, &str, Pairs); 4] = [
        ("Sig", "signature", Pairs::default()),
        ("DynamicSig", "dynamic_signature", Pairs::default()),
        ("State", "state", Pairs::default()),
        ("OsInfo", "os_info", Pairs::default()),
    ];
    let mut modules: Vec<&str> = Vec::new();
    let mut ui: Vec<&str> = Vec::new();
    let mut event_time: Option<(&str, u64)> = None;
    let mut sent_time: Option<(&str, u64)> = None;
    let mut odd = 0u64;
    'lines: for l in &t.lines {
        if l.text.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = l.text.split_once('=') else {
            odd += 1;
            fields.push(json!({"name": null, "value": l.text}));
            continue;
        };
        match name {
            "EventTime" if event_time.is_none() => {
                event_time = Some((value, l.offset));
                continue;
            }
            "UploadTime" if sent_time.is_none() => {
                sent_time = Some((value, l.offset));
                continue;
            }
            _ => {}
        }
        if let Some((_, key)) = NAMED.iter().find(|(n, _)| *n == name) {
            if !body.contains_key(*key) {
                body.insert((*key).into(), json!(value));
                continue;
            }
        }
        if let Some((list, n, part)) = numbered(name) {
            match (list, part) {
                ("LoadedModule", "") => {
                    modules.push(value);
                    continue;
                }
                ("UI", "") => {
                    ui.push(value);
                    continue;
                }
                _ => {}
            }
            for (known, _, pairs) in &mut lists {
                if *known == list && pairs.put(n, part, value) {
                    continue 'lines;
                }
            }
        }
        fields.push(json!({"name": name, "value": value}));
    }
    if let Some(target) = body
        .get("target_app_id")
        .and_then(Value::as_str)
        .and_then(crate::browser::winapps::app_id)
    {
        body.insert("target".into(), target);
    }
    for (_, key, pairs) in lists {
        if !pairs.0.is_empty() {
            body.insert(key.into(), pairs.json());
        }
    }
    for (key, list) in [("loaded_modules", modules), ("ui_text", ui)] {
        if !list.is_empty() {
            body.insert(key.into(), json!(list));
        }
    }
    if !fields.is_empty() {
        body.insert("fields".into(), json!(fields));
    }
    // reports of one program are kept per user when the program ran as one
    let user = crate::browser::windows::user_hint(&em.src.relative_path)["user"].clone();
    body.insert("user".into(), user.clone());
    if user.is_null() {
        let parts: Vec<&str> = em.src.relative_path.split('/').collect();
        if let Some(i) = parts
            .windows(2)
            .position(|w| w[0].eq_ignore_ascii_case("WER") && w[1].eq_ignore_ascii_case("Users"))
        {
            if parts.len() > i + 3 {
                body.insert("user".into(), json!(parts[i + 2]));
            }
        }
    }
    let mut notes = Vec::new();
    if odd > 0 {
        notes.push(format!(
            "{odd} lines have no '='; they are in fields with no name"
        ));
    }
    em.stats.records += 1;
    let time = |raw: Option<(&str, u64)>, field: &'static str| match raw {
        None => TimeField::missing("the report has no such line", field),
        Some((v, _)) => match v.trim().parse::<u64>() {
            Ok(0) => TimeField::missing("the report's time is 0", field),
            Ok(n) => TimeField::from_filetime(n, field),
            Err(_) => text::invalid_text(v, "not a FILETIME number".into(), field),
        },
    };
    let at = |raw: Option<(&str, u64)>| {
        let mut m = Map::new();
        m.insert("file_offset".into(), json!(raw.map_or(0, |r| r.1)));
        m
    };
    let mut first = body.clone();
    first.insert("kind".into(), json!(KINDS[0]));
    em.event(
        time(event_time, "wer.EventTime"),
        at(event_time),
        KINDS[0],
        Value::Object(first),
        notes,
    )?;
    if sent_time.is_some_and(|(v, _)| v.trim() != "0") {
        // the details are in the event above
        let mut sent = Map::new();
        sent.insert("kind".into(), json!(KINDS[1]));
        for k in [
            "event_type",
            "event_name",
            "report_id",
            "app_name",
            "app_path",
            "target_app_id",
            "target",
            "user",
        ] {
            if let Some(v) = body.get(k) {
                sent.insert(k.into(), v.clone());
            }
        }
        em.event(
            time(sent_time, "wer.UploadTime"),
            at(sent_time),
            KINDS[1],
            Value::Object(sent),
            vec![],
        )?;
    }
    Ok(())
}

/// As an export row; Forensicat's own (Plaso has no reader for these files).
pub fn row(b: &Value, row: &mut crate::export::row::Row) {
    use crate::export::row::{flatten, text_of, DESC_RECORDED, DESC_SENT};
    row.source_short = "LOG";
    row.source_long = "Windows Error Reporting".into();
    let sent = b["kind"] == KINDS[1];
    row.descriptions = vec![if sent { DESC_SENT } else { DESC_RECORDED }.into()];
    row.user = text_of(&b["user"]);
    let program = [
        "app_path",
        "app_name",
        "original_file_name",
        "target_app_id",
    ]
    .iter()
    .find_map(|k| text_of(&b[*k]))
    .unwrap_or_default();
    row.short = format!("{}: {program}", b["event_type"].as_str().unwrap_or(""));
    row.desc = crate::browser::winapps::labelled(
        b,
        &[
            ("Event", "event_type"),
            ("Name", "event_name"),
            ("Program", "app_path"),
            ("Application", "app_name"),
            ("Target", "target_app_id"),
            ("Report", "report_id"),
        ],
    );
    if sent {
        row.desc = format!("Report sent. {}", row.desc);
    }
    row.label = row.short.clone();
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str, bom: bool) -> Vec<u8> {
        let mut b = if bom { vec![0xff, 0xfe] } else { vec![] };
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b
    }

    #[test]
    fn heads() {
        let r = "Version=1\r\nEventType=APPCRASH\r\n";
        assert!(head_fits(&utf16(r, true)));
        assert!(head_fits(&utf16(r, false)));
        assert!(!head_fits(r.as_bytes()));
        assert!(!head_fits(&utf16("Version=1\r\nOther=2\r\n", true)));
    }

    #[test]
    fn names() {
        assert_eq!(numbered("Sig[12].Name"), Some(("Sig", 12, "Name")));
        assert_eq!(
            numbered("File[0].Original.Path"),
            Some(("File", 0, "Original.Path"))
        );
        assert_eq!(numbered("LoadedModule[3]"), Some(("LoadedModule", 3, "")));
        assert_eq!(numbered("Response.type"), None);
        assert_eq!(numbered("x[y]"), None);
    }
}
