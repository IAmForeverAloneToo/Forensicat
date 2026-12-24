//! ScreenConnect (ConnectWise Control): the server's account list
//! (`App_Data\User.xml`), a client's `user.config`, and the names of the
//! values in the server's session database.
//!
//! There is no public sample of any of these. The names come from the
//! sources docs/app-logs.md lists, and the readers take what a file holds
//! under its own names instead of requiring a fixed set.
//!
//! Password hashes, salts and keys are left out; the event names them.

use std::io;

use serde_json::{json, Map, Value};

use super::{body, Kind};
use crate::artifacts::task::{parse_xml, parse_xsd_time, Node, XsdTime};
use crate::artifacts::text::{utc_text, Text};
use crate::artifacts::Emitter;
use crate::browser::windows::all_columns;
use crate::browser::{col, has, Db, Enc, Query, Schema, Q};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

/// Element and setting names whose value is not written out.
fn secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "password",
        "hash",
        "salt",
        "secret",
        "token",
        "privatekey",
        "encryptionkey",
    ]
    .iter()
    .any(|w| n.contains(w))
}

pub fn detect(rel: &str, name: &str, lines: &[&str]) -> Option<Kind> {
    let head: String = lines
        .iter()
        .take(40)
        .flat_map(|l| [l.trim(), " "])
        .collect::<String>()
        .chars()
        .take(20_000)
        .collect();
    let head = head.trim_start();
    if !head.starts_with('<') {
        return None;
    }
    let ours =
        || rel.to_ascii_lowercase().contains("screenconnect") || head.contains("ScreenConnect");
    if name == "user.xml"
        && head.contains("<Users")
        && (head.contains("<User>") || head.contains("<User ") || ours())
    {
        return Some(Kind::ScreenConnectUsers);
    }
    if name == "user.config" && head.contains("<configuration") && ours() {
        return Some(Kind::ScreenConnectSettings);
    }
    None
}

fn tree<S: Sink>(t: &Text, em: &mut Emitter<'_, S>) -> io::Result<Option<Node>> {
    let xml = t
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let (root, stopped, _) = parse_xml(&xml);
    if let Some(why) = stopped {
        em.error(Severity::Error, "decode", "screenconnect.xml", why, None)?;
    }
    if root.is_none() {
        em.stats.unreadable = true;
    }
    Ok(root)
}

/// An element's own names and values, one level at a time, without secrets.
fn plain(n: &Node, left_out: &mut Vec<String>) -> Value {
    if n.children.is_empty() && n.attrs.is_empty() {
        return json!(n.text.trim());
    }
    let mut m = Map::new();
    for (k, v) in &n.attrs {
        if secret(k) {
            left_out.push(k.clone());
        } else {
            m.insert(format!("@{k}"), json!(v));
        }
    }
    for c in &n.children {
        if secret(&c.name) {
            if !left_out.contains(&c.name) {
                left_out.push(c.name.clone());
            }
            continue;
        }
        let v = plain(c, left_out);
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
    if !n.text.trim().is_empty() {
        m.insert("#text".into(), json!(n.text.trim()));
    }
    Value::Object(m)
}

/// `CreationDate` as `creation_date`.
fn snake(s: &str) -> String {
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            o.push('_');
        }
        o.push(c.to_ascii_lowercase());
    }
    o
}

/// The event kinds of the dates a .NET membership user has.
fn date_kind(element: &str) -> &'static str {
    match snake(element).as_str() {
        "creation_date" | "created_date" => "account_created",
        "last_login_date" => "account_last_login",
        "last_activity_date" => "account_last_active",
        "last_password_changed_date" | "last_password_change_date" => "account_password_changed",
        "last_lockout_date" => "account_locked_out",
        _ => "account_date",
    }
}

pub fn decode_users<S: Sink>(t: &Text, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "ScreenConnect account list (User.xml)".into();
    let Some(root) = tree(t, em)? else {
        return Ok(());
    };
    for (i, u) in root
        .children
        .iter()
        .filter(|c| c.name == "User")
        .enumerate()
    {
        em.stats.records += 1;
        let mut left_out = Vec::new();
        let record = plain(u, &mut left_out);
        let name = u.value("Name").or_else(|| u.value("UserName"));
        let base = json!({
            "user": name,
            "display_name": u.value("DisplayName"),
            "email": u.value("Email"),
            "record": record,
            "left_out": (!left_out.is_empty()).then_some(left_out),
        });
        let mut locator = Map::new();
        locator.insert("element".into(), json!("User"));
        locator.insert("index".into(), json!(i));
        let mut n = 0;
        for c in &u.children {
            let raw = c.text.trim();
            let Ok(at) = parse_xsd_time(raw) else {
                continue;
            };
            // .NET's empty date
            if raw.starts_with("0001-01-01") {
                continue;
            }
            let kind = date_kind(&c.name);
            let mut b = base.clone();
            b["kind"] = json!(kind);
            b["date_element"] = json!(c.name);
            let mut notes = Vec::new();
            let ticks = match at {
                XsdTime::Utc(x) => x,
                XsdTime::Local(x) => {
                    notes.push(
                        "the date names no zone; read as UTC, which .NET's membership data is kept in"
                            .into(),
                    );
                    x
                }
            };
            em.event(
                utc_text(Ok(ticks), raw, "screenconnect.user_date"),
                locator.clone(),
                kind,
                body(b),
                notes,
            )?;
            n += 1;
        }
        if n == 0 {
            let mut b = base;
            b["kind"] = json!("account");
            em.event(
                TimeField::missing("the account has no date", "screenconnect.user_date"),
                locator,
                "account",
                body(b),
                vec![],
            )?;
        }
    }
    Ok(())
}

pub fn decode_settings<S: Sink>(t: &Text, rel: &str, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "ScreenConnect client settings (user.config)".into();
    let Some(root) = tree(t, em)? else {
        return Ok(());
    };
    let mut settings = Map::new();
    let mut left_out = Vec::new();
    collect(&root, "", &mut settings, &mut left_out);
    if settings.is_empty() && left_out.is_empty() {
        return Ok(());
    }
    // `ScreenConnect Client (<fingerprint of the server's key>)`
    let client = rel
        .split('/')
        .find(|p| p.starts_with("ScreenConnect Client"));
    em.stats.records += 1;
    let mut locator = Map::new();
    locator.insert("element".into(), json!(root.name));
    em.event(
        TimeField::missing("the settings have no time", "screenconnect.none"),
        locator,
        "settings",
        body(json!({
            "kind": "settings",
            "client": client,
            "settings": settings,
            "left_out": (!left_out.is_empty()).then_some(left_out),
        })),
        vec![],
    )
}

/// `<setting name="X"><value>Y</value></setting>` anywhere, and
/// `<add key="X" value="Y"/>`, under the name of its section.
fn collect(n: &Node, section: &str, out: &mut Map<String, Value>, left_out: &mut Vec<String>) {
    for c in &n.children {
        let (key, value) = match c.name.as_str() {
            "setting" => (c.attr("name"), c.child("value").map(|v| plain(v, left_out))),
            "add" => (c.attr("key"), c.attr("value").map(|v| json!(v))),
            _ => {
                collect(c, &c.name, out, left_out);
                continue;
            }
        };
        let Some(key) = key else { continue };
        let name = if section.is_empty() {
            key.to_string()
        } else {
            format!("{section}/{key}")
        };
        if secret(key) {
            left_out.push(name);
        } else {
            out.insert(name, value.unwrap_or(Value::Null));
        }
    }
}

// ---- Session.db ----

/// The session database, by the columns its events cannot do without.
pub fn identify(s: &Schema) -> Option<Db> {
    (has(s, "Session", &["SessionID", "Name"])
        && has(s, "SessionEvent", &["SessionID", "EventType", "Time"]))
    .then_some(Db::ScreenConnect)
}

/// One query for each table with times, with every column the table has and
/// the session's name.
pub fn queries(s: &Schema) -> Vec<Query> {
    let mut out = Vec::new();
    for (record, table) in [
        ("session_event", "SessionEvent"),
        ("connection_event", "SessionConnectionEvent"),
        ("connection", "SessionConnection"),
        ("session", "Session"),
    ] {
        if !s.contains_key(table) {
            continue;
        }
        let mut q = all_columns(Q::new(record, table, table), s, table);
        if table != "Session" && col(s, table, "SessionID") {
            q = q.c(
                &format!("(SELECT s.Name FROM Session AS s WHERE s.SessionID = {table}.SessionID)"),
                "session_name",
            );
        }
        if table != "SessionConnection"
            && col(s, table, "ConnectionID")
            && has(s, "SessionConnection", &["ConnectionID", "ParticipantName"])
        {
            q = q.c(
                &format!(
                    "(SELECT c.ParticipantName FROM SessionConnection AS c WHERE c.ConnectionID = {table}.ConnectionID)"
                ),
                "participant",
            );
        }
        for (c, kind, field) in [
            ("Time", "session_event", "ScreenConnect Time"),
            (
                "CreatedTime",
                "session_created",
                "ScreenConnect CreatedTime",
            ),
            ("ConnectedTime", "connected", "ScreenConnect ConnectedTime"),
            (
                "DisconnectedTime",
                "disconnected",
                "ScreenConnect DisconnectedTime",
            ),
        ] {
            if col(s, table, c) {
                q = q.t(c, Enc::DotNetTicks, kind, field);
            }
        }
        if q.q.times.is_empty() {
            // the table's rows are still named by the joins above
            continue;
        }
        out.push(q.q);
    }
    out
}

/// `SessionEventType`, as python-screenconnect lists it (MIT).
fn event_type(n: i64) -> Option<&'static str> {
    Some(match n {
        0 => "None",
        10 => "Connected",
        11 => "Disconnected",
        20 => "CreatedSession",
        21 => "EndedSession",
        30 => "InitiatedJoin",
        31 => "InvitedGuest",
        32 => "AddedNote",
        40 => "QueuedReinstall",
        41 => "QueuedUninstall",
        42 => "QueuedInvalidateLicense",
        43 => "QueuedWake",
        44 => "QueuedCommand",
        45 => "QueuedMessage",
        46 => "QueuedGuestInfoUpdate",
        47 => "QueuedTool",
        48 => "QueuedForceDisconnect",
        49 => "QueuedInstallAccess",
        60 => "ModifiedName",
        61 => "ModifiedIsPublic",
        62 => "ModifiedCode",
        63 => "ModifiedHost",
        64 => "ModifiedCustomProperty",
        70 => "RanCommand",
        71 => "SentMessage",
        80 => "SentPrintJob",
        81 => "ReceivedPrintJob",
        82 => "CopiedText",
        83 => "CopiedFiles",
        84 => "DraggedFiles",
        85 => "RanFiles",
        86 => "SentFiles",
        100 => "QueuedUninstallAndEnd",
        101 => "QueuedElevatedTool",
        _ => return None,
    })
}

pub fn enrich(record: &str, b: &mut Map<String, Value>) {
    let int = |b: &Map<String, Value>, k: &str| b.get(k).and_then(Value::as_i64);
    if let Some(n) = int(b, "EventType") {
        b.insert("event_type_name".into(), json!(event_type(n)));
    }
    if record == "session" {
        if let Some(n) = int(b, "SessionType") {
            let name = match n {
                0 => Some("Support"),
                1 => Some("Meeting"),
                2 => Some("Access"),
                _ => None,
            };
            b.insert("session_type_name".into(), json!(name));
        }
    }
    if let Some(n) = int(b, "ProcessType") {
        let name = match n {
            1 => Some("Host"),
            2 => Some("Guest"),
            _ => None,
        };
        b.insert("process_type_name".into(), json!(name));
    }
}

/// The event kind of a row: the ones that say someone did something on the
/// machine have their own.
pub fn kind(b: &Map<String, Value>, kind: &'static str) -> &'static str {
    if kind != "session_event" {
        return kind;
    }
    match b.get("EventType").and_then(Value::as_i64) {
        Some(10) => "connected",
        Some(11) => "disconnected",
        Some(20) => "session_created",
        Some(21) => "session_ended",
        Some(44) => "command_queued",
        Some(70) => "command_run",
        Some(82..=84 | 86) => "files_copied",
        Some(85) => "files_run",
        Some(47 | 101) => "tool_queued",
        _ => kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_named_not_shown() {
        let (root, _, _) = parse_xml(
            "<User><Name>a</Name><PasswordHash>zz</PasswordHash><Salt>yy</Salt><Roles><string>r</string></Roles></User>",
        );
        let mut left = Vec::new();
        let v = plain(&root.unwrap(), &mut left);
        assert_eq!(left, ["PasswordHash", "Salt"]);
        assert!(!v.to_string().contains("zz") && !v.to_string().contains("yy"));
        assert_eq!(v["Name"], "a");
    }

    #[test]
    fn names_of_values() {
        assert_eq!(event_type(70), Some("RanCommand"));
        assert_eq!(event_type(55), None);
        assert_eq!(date_kind("CreationDate"), "account_created");
    }
}
