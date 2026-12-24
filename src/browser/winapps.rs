//! Three more Windows databases kept in SQLite, read with the browser
//! databases' reader (docs/windows-app-activity.md):
//!
//! - `EventTranscript.db`, the diagnostic events Windows keeps for its
//!   Diagnostic Data Viewer when a person turned that on;
//! - `CapabilityAccessManager.db`, which program used the camera, the
//!   microphone, the location and so on, and when (Windows 11);
//! - Windows Recall's `ukg.db`, the windows Recall saw and took a picture of.

use serde_json::{json, Map, Value};

use super::{col, has, Db, Enc, Query, Schema, Q};
use crate::export::row::{flatten, text_of, Row, DESC_END, DESC_RECORDED, DESC_START};

pub const EVENT_TRANSCRIPT: &str = "windows_event_transcript";
pub const APP_PERMISSIONS: &str = "windows_app_permissions";
pub const RECALL: &str = "windows_recall";

pub fn identify(s: &Schema) -> Option<Db> {
    // the columns Plaso's `windows_eventtranscript` plugin requires
    if has(
        s,
        "events_persisted",
        &[
            "sid",
            "timestamp",
            "payload",
            "full_event_name",
            "full_event_name_hash",
            "logging_binary_name",
            "provider_group_id",
            "producer_id",
        ],
    ) {
        return Some(Db::EventTranscript);
    }
    if has(
        s,
        "NonPackagedUsageHistory",
        &["LastUsedTimeStart", "LastUsedTimeStop", "Capability"],
    ) && has(s, "Capabilities", &["ID", "StringValue"])
    {
        return Some(Db::AppPermissions);
    }
    if has(
        s,
        "WindowCapture",
        &["Id", "Name", "WindowTitle", "TimeStamp", "ImageToken"],
    ) && has(s, "App", &["Id", "Name", "Path"])
    {
        return Some(Db::Recall);
    }
    None
}

/// The columns of the CapabilityAccessManager tables that hold the ID of a
/// row in a table of texts: (column, table of texts, name in the event).
const CAM_TEXTS: [(&str, &str, &str); 9] = [
    ("Capability", "Capabilities", "capability"),
    ("BinaryFullPath", "BinaryFullPaths", "path"),
    ("AppName", "AppNames", "app_name"),
    (
        "PackageFamilyName",
        "PackageFamilyNames",
        "package_family_name",
    ),
    ("ServiceName", "ServiceNames", "service_name"),
    ("UserSid", "Users", "user_sid"),
    ("FileID", "FileIDs", "file_id"),
    ("ProgramID", "ProgramIDs", "program_id"),
    ("AccessGUID", "AccessGUIDs", "access_guid"),
];

type CamTable = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str, &'static str)],
);
const CAM_TABLES: [CamTable; 4] = [
    (
        "NonPackagedUsageHistory",
        "usage",
        &[
            (
                "LastUsedTimeStart",
                "permission_use_started",
                "CapabilityAccessManager NonPackagedUsageHistory LastUsedTimeStart",
            ),
            (
                "LastUsedTimeStop",
                "permission_use_stopped",
                "CapabilityAccessManager NonPackagedUsageHistory LastUsedTimeStop",
            ),
        ],
    ),
    (
        "PackagedUsageHistory",
        "usage",
        &[
            (
                "LastUsedTimeStart",
                "permission_use_started",
                "CapabilityAccessManager PackagedUsageHistory LastUsedTimeStart",
            ),
            (
                "LastUsedTimeStop",
                "permission_use_stopped",
                "CapabilityAccessManager PackagedUsageHistory LastUsedTimeStop",
            ),
        ],
    ),
    (
        "NonPackagedIdentityRelationship",
        "program",
        &[(
            "LastObservedTime",
            "program_last_observed",
            "CapabilityAccessManager NonPackagedIdentityRelationship LastObservedTime",
        )],
    ),
    (
        "NonPackagedGlobalPromptHistory",
        "prompt",
        &[(
            "ShownTime",
            "permission_prompt_shown",
            "CapabilityAccessManager NonPackagedGlobalPromptHistory ShownTime",
        )],
    ),
];

/// Every event kind these databases give.
pub fn event_kinds() -> Vec<&'static str> {
    let mut v = vec![
        "diagnostic_event",
        "window_event",
        "app_dwell_time",
        "web_domain_dwell_time",
    ];
    for (_, _, times) in CAM_TABLES {
        for t in times {
            if !v.contains(&t.1) {
                v.push(t.1);
            }
        }
    }
    v
}

pub fn queries(db: Db, s: &Schema) -> Vec<Query> {
    match db {
        Db::EventTranscript => event_transcript(s),
        Db::AppPermissions => app_permissions(s),
        _ => recall(s),
    }
}

fn event_transcript(s: &Schema) -> Vec<Query> {
    const T: &str = "events_persisted";
    let mut from = T.to_string();
    let mut q = Q::new("diagnostic_event", T, "")
        .c("events_persisted.full_event_name", "event_name")
        .c("NULLIF(events_persisted.sid, '')", "user_sid")
        .c("events_persisted.logging_binary_name", "logging_binary");
    for (c, a) in [
        (
            "friendly_logging_binary_name",
            "logging_binary_friendly_name",
        ),
        ("full_event_name_hash", "event_name_hash"),
        ("event_keywords", "event_keywords"),
        ("is_core", "is_core"),
        ("compressed_payload_size", "compressed_payload_size"),
        ("provider_group_id", "provider_group_id"),
        ("producer_id", "producer_id"),
        ("extra1", "extra1"),
        ("extra2", "extra2"),
        ("extra3", "extra3"),
    ] {
        q = q.opt(s, T, c, a);
    }
    if has(s, "provider_groups", &["group_id", "group_guid"]) {
        from.push_str(
            " LEFT JOIN provider_groups ON provider_groups.group_id = events_persisted.provider_group_id",
        );
        q = q.c("provider_groups.group_guid", "provider_group_guid");
    }
    if has(s, "producers", &["producer_id", "producer_id_text"]) {
        from.push_str(
            " LEFT JOIN producers ON producers.producer_id = events_persisted.producer_id",
        );
        q = q.c("producers.producer_id_text", "producer");
    }
    if has(s, "event_tags", &["full_event_name_hash", "tag_id"])
        && has(s, "tag_descriptions", &["tag_id", "tag_name"])
    {
        q = q.lookup(
            "CREATE TEMP TABLE forensicat_tags (h INTEGER PRIMARY KEY, names TEXT); \
             INSERT INTO forensicat_tags SELECT t.h, json_group_array(t.n) FROM \
             (SELECT DISTINCT event_tags.full_event_name_hash AS h, tag_descriptions.tag_name AS n \
             FROM event_tags JOIN tag_descriptions ON tag_descriptions.tag_id = event_tags.tag_id \
             WHERE event_tags.full_event_name_hash IN (SELECT full_event_name_hash FROM events_persisted) \
             ORDER BY 1, 2) AS t GROUP BY t.h",
        );
        from.push_str(
            " LEFT JOIN forensicat_tags ON forensicat_tags.h = events_persisted.full_event_name_hash",
        );
        q = q.c("forensicat_tags.names", "tags");
    }
    q = q
        .c("events_persisted.payload", "payload")
        .c("events_persisted.timestamp", "timestamp")
        .t(
            "timestamp",
            Enc::Filetime,
            "diagnostic_event",
            "EventTranscript timestamp",
        );
    q.q.from = from;
    vec![q.q]
}

fn app_permissions(s: &Schema) -> Vec<Query> {
    let mut out = Vec::new();
    for (table, record, times) in CAM_TABLES {
        if !times.iter().all(|t| col(s, table, t.0)) {
            continue;
        }
        let mut from = table.to_string();
        let mut q = Q::new(record, table, "");
        q = q.c(
            if table.starts_with("NonPackaged") {
                "'desktop program'"
            } else {
                "'packaged app'"
            },
            "app_type",
        );
        for (c, texts, name) in CAM_TEXTS {
            if !col(s, table, c) {
                continue;
            }
            if has(s, texts, &["ID", "StringValue"]) {
                from.push_str(&format!(" LEFT JOIN {texts} ON {texts}.ID = {table}.{c}"));
                // 0 names no row; an ID whose text is gone is shown as one
                q = q.c(
                    &format!("CASE WHEN {table}.{c} = 0 THEN NULL ELSE COALESCE({texts}.StringValue, 'ID ' || {table}.{c}) END"),
                    name,
                );
            } else {
                q = q.c(&format!("{table}.{c}"), name);
            }
        }
        q = q
            .opt(s, table, "AccessBlocked", "access_blocked")
            .opt(s, table, "Label", "label");
        for (c, kind, field) in times {
            q = q
                .c(&format!("{table}.{c}"), c)
                .t(c, Enc::Filetime, kind, field);
        }
        q.q.from = from;
        out.push(q.q);
    }
    out
}

fn recall(s: &Schema) -> Vec<Query> {
    const T: &str = "WindowCapture";
    let mut out = Vec::new();
    let mut q = Q::new("window_event", T, T)
        .c("WindowCapture.Id", "id")
        .c("WindowCapture.Name", "event")
        .c("WindowCapture.WindowTitle", "window_title");
    // An event names its program itself (its row of the relation), or other
    // events of the same window do (as Velociraptor's AllWindowEvents joins
    // them); Windows can give a closed window's number to another program, so
    // that is used only when they all name one program
    if has(s, "WindowCaptureAppRelation", &["WindowCaptureId", "AppId"]) {
        for (c, a) in [
            ("Name", "app_name"),
            ("Path", "app_path"),
            ("WindowsAppId", "app_id"),
        ] {
            if col(s, "App", c) {
                q = q.c(
                    &format!("(SELECT a.\"{c}\" FROM WindowCaptureAppRelation AS r JOIN App AS a ON a.Id = r.AppId WHERE r.WindowCaptureId = WindowCapture.Id ORDER BY a.Id LIMIT 1)"),
                    a,
                );
            }
        }
        if col(s, T, "WindowId") {
            q = q
                .lookup(
                    "CREATE TEMP TABLE forensicat_window_app (window INTEGER PRIMARY KEY, app INTEGER); \
                     INSERT INTO forensicat_window_app SELECT w.WindowId, min(r.AppId) \
                     FROM WindowCapture AS w JOIN WindowCaptureAppRelation AS r ON r.WindowCaptureId = w.Id \
                     WHERE typeof(w.WindowId) = 'integer' GROUP BY w.WindowId HAVING count(DISTINCT r.AppId) = 1",
                )
                .c(
                    "CASE WHEN EXISTS (SELECT 1 FROM WindowCaptureAppRelation AS r WHERE r.WindowCaptureId = WindowCapture.Id) THEN NULL ELSE (SELECT a.Path FROM forensicat_window_app AS w JOIN App AS a ON a.Id = w.app WHERE w.window = WindowCapture.WindowId) END",
                    "window_app_path",
                );
        }
    }
    if has(s, "WindowCaptureWebRelation", &["WindowCaptureId", "WebId"])
        && has(s, "Web", &["Id", "Uri"])
    {
        q = q.c(
            "(SELECT json_group_array(b.Uri ORDER BY b.Id) FROM WindowCaptureWebRelation AS r JOIN Web AS b ON b.Id = r.WebId WHERE r.WindowCaptureId = WindowCapture.Id)",
            "urls",
        );
    }
    if has(
        s,
        "WindowCaptureFileRelation",
        &["WindowCaptureId", "FileId"],
    ) && has(s, "File", &["Id", "Path"])
    {
        q = q.c(
            "(SELECT json_group_array(f.Path ORDER BY f.Id) FROM WindowCaptureFileRelation AS r JOIN File AS f ON f.Id = r.FileId WHERE r.WindowCaptureId = WindowCapture.Id)",
            "files",
        );
    }
    // the index itself needs Recall's own tokenizer; the table under it holds
    // the text as it was: c0 the event's Id, c1 the title, c2 the text read
    // from the picture
    if has(s, "WindowCaptureTextIndex_content", &["c0", "c2"]) {
        q = q
            .lookup(
                "CREATE TEMP TABLE forensicat_text (capture INTEGER, at INTEGER, PRIMARY KEY (capture, at)) WITHOUT ROWID; \
                 INSERT OR IGNORE INTO forensicat_text SELECT c0, rowid FROM WindowCaptureTextIndex_content \
                 WHERE typeof(c0) = 'integer'",
            )
            .c(
                "(SELECT group_concat(x.c2, char(10) ORDER BY t.at) FROM forensicat_text AS t JOIN WindowCaptureTextIndex_content AS x ON x.rowid = t.at WHERE t.capture = WindowCapture.Id)",
                "ocr_text",
            );
    }
    for (c, a) in [
        ("ImageToken", "image"),
        ("IsForeground", "is_foreground"),
        ("WindowId", "window_id"),
        ("WindowBounds", "window_bounds"),
        ("ActivationUri", "activation_uri"),
        ("FallbackUri", "fallback_uri"),
        ("ActivityId", "activity_id"),
        ("IsProcessed", "is_processed"),
        ("Properties", "properties"),
        ("TimeStamp", "TimeStamp"),
    ] {
        q = q.opt(s, T, c, a);
    }
    out.push(
        q.utf8("properties")
            .t(
                "TimeStamp",
                Enc::UnixMillis,
                "window_event",
                "Recall TimeStamp",
            )
            .q,
    );
    for (table, key, name, record, field) in [
        (
            "AppDwellTime",
            "WindowsAppId",
            "app_id",
            "app_dwell_time",
            "Recall app HourStartTimestamp",
        ),
        (
            "WebDomainDwellTime",
            "Domain",
            "domain",
            "web_domain_dwell_time",
            "Recall web domain HourStartTimestamp",
        ),
    ] {
        if has(s, table, &[key, "HourStartTimestamp", "DwellTime"]) {
            out.push(
                Q::new(record, table, table)
                    .c(&format!("{table}.{key}"), name)
                    .opt(s, table, "HourOfDay", "hour_of_day")
                    .opt(s, table, "DayOfWeek", "day_of_week")
                    .c(&format!("{table}.DwellTime"), "dwell_time")
                    .c(&format!("{table}.HourStartTimestamp"), "HourStartTimestamp")
                    .t("HourStartTimestamp", Enc::UnixMillis, record, field)
                    .q,
            );
        }
    }
    out
}

/// A list the query wrote as a JSON array: the array, or nothing when empty.
fn unpack_list(body: &mut Map<String, Value>, key: &str) {
    if let Some(Value::String(t)) = body.get(key) {
        if let Ok(Value::Array(a)) = serde_json::from_str::<Value>(t) {
            let v = if a.is_empty() {
                Value::Null
            } else {
                Value::Array(a)
            };
            body.insert(key.into(), v);
        }
    }
}

/// The SHA-1 in a program inventory file ID: `0000` and 40 hex digits, as in
/// Amcache.
pub fn file_id_sha1(id: &str) -> Option<String> {
    let h = id.strip_prefix("0000")?;
    (h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
}

/// The program an `AppId` of a diagnostic event names:
/// `W:<program id>!<file id>!<file name>` for a desktop program,
/// `U:<package>!<app>` for a packaged one.
pub fn app_id(id: &str) -> Option<Value> {
    if let Some(rest) = id.strip_prefix("W:") {
        let mut p = rest.splitn(3, '!');
        let (program, file, name) = (p.next()?, p.next()?, p.next()?);
        return Some(json!({"file_name": name, "sha1": file_id_sha1(file), "program_id": program}));
    }
    id.strip_prefix("U:").map(|p| json!({"package": p}))
}

pub fn enrich(db: Db, record: &str, body: &mut Map<String, Value>) {
    match (db, record) {
        (Db::EventTranscript, _) => {
            unpack_list(body, "tags");
            let Some(Value::String(p)) = body.get("payload") else {
                return;
            };
            match serde_json::from_str::<Value>(p) {
                Ok(v @ Value::Object(_)) => {
                    if let Some(app) = v["data"]["AppId"].as_str().and_then(app_id) {
                        body.insert("application".into(), app);
                    }
                    body.insert("payload".into(), v);
                }
                _ => {
                    body.insert("payload_not_json".into(), json!(true));
                }
            }
        }
        (Db::AppPermissions, _) => {
            if let Some(h) = body
                .get("file_id")
                .and_then(Value::as_str)
                .and_then(file_id_sha1)
            {
                body.insert("sha1".into(), json!(h));
            }
            if let Some(b) = body.get("access_blocked").and_then(Value::as_i64) {
                body.insert("access_blocked".into(), json!(b != 0));
            }
        }
        (Db::Recall, "window_event") => {
            unpack_list(body, "urls");
            unpack_list(body, "files");
        }
        _ => {}
    }
}

// --------------------------------------------------------------- export --

pub(crate) fn labelled(b: &Value, parts: &[(&str, &str)]) -> String {
    parts
        .iter()
        .filter_map(|(l, k)| text_of(&b[*k]).map(|t| format!("{l}: {t}")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// As export rows. Plaso reads EventTranscript only
/// (`windows:diagnosis:eventtranscript`, "Recorded Time"); the others are
/// Forensicat's own.
pub fn row(artifact: &str, b: &Value, row: &mut Row) {
    let kind = b["kind"].as_str().unwrap_or("");
    row.source_short = match artifact {
        EVENT_TRANSCRIPT => "EventTranscript",
        _ => "LOG",
    };
    match artifact {
        EVENT_TRANSCRIPT => {
            row.source_long = "Windows EventTranscript".into();
            row.descriptions = vec![DESC_RECORDED.into()];
            row.user = text_of(&b["user_sid"]);
            row.short = labelled(b, &[("Event", "event_name"), ("Binary", "logging_binary")]);
            row.desc = format!(
                "{} {}",
                row.short,
                labelled(
                    &b["payload"],
                    &[
                        ("version", "ver"),
                        ("name", "name"),
                        ("time", "time"),
                        ("iKey", "iKey"),
                        ("data", "data")
                    ]
                )
            );
        }
        APP_PERMISSIONS => {
            row.source_long = "Windows App Permissions".into();
            row.descriptions = vec![match kind {
                "permission_use_started" => DESC_START.into(),
                "permission_use_stopped" => DESC_END.into(),
                "program_last_observed" => "Last Seen Time".into(),
                _ => DESC_RECORDED.into(),
            }];
            row.user = text_of(&b["user_sid"]);
            let app = ["path", "package_family_name", "app_name", "file_id"]
                .iter()
                .find_map(|k| text_of(&b[*k]))
                .unwrap_or_default();
            row.short = match text_of(&b["capability"]) {
                Some(c) => format!("{app} used {c}"),
                None => app,
            };
            if kind == "permission_prompt_shown" {
                row.short = row.short.replacen(" used ", " asked for ", 1);
            }
            row.desc = labelled(
                b,
                &[
                    ("Permission", "capability"),
                    ("Program", "path"),
                    ("Package", "package_family_name"),
                    ("Name", "app_name"),
                    ("Service", "service_name"),
                    ("SHA-1", "sha1"),
                    ("Blocked", "access_blocked"),
                ],
            );
        }
        _ => {
            row.source_long = "Windows Recall".into();
            row.descriptions = vec![DESC_RECORDED.into()];
            row.user = text_of(&b["profile"]["user"]);
            row.short = labelled(
                b,
                &[
                    ("Event", "event"),
                    ("Window", "window_title"),
                    ("Program", "app_path"),
                    ("App", "app_id"),
                    ("Domain", "domain"),
                    ("Dwell time", "dwell_time"),
                ],
            );
            row.desc = format!(
                "{} {}",
                row.short,
                labelled(
                    b,
                    &[
                        ("Image", "image"),
                        ("URLs", "urls"),
                        ("Files", "files"),
                        ("Text", "ocr_text")
                    ]
                )
            )
            .trim_end()
            .to_string();
        }
    }
    row.label = row.short.clone();
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_ids() {
        let a = app_id("W:0000f519feec486de87ed73cb92d3cac802400000000!0000da39a3ee5e6b4b0d3255bfef95601890afd80709!explorer.exe").unwrap();
        assert_eq!(a["file_name"], "explorer.exe");
        assert_eq!(a["sha1"], "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            app_id("U:Microsoft.X_8wekyb3d8bbwe!App").unwrap()["package"],
            "Microsoft.X_8wekyb3d8bbwe!App"
        );
        assert!(app_id("explorer.exe").is_none());
        assert!(file_id_sha1("0000da39").is_none());
    }
}
