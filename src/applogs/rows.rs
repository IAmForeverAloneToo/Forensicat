//! These logs as export rows (`crate::export::row`). TeamViewer's and
//! CMTrace's have the source types of Plaso's `teamviewer:*` and
//! `sccm_log:entry` events (docs/exports.md); Plaso reads none of the others.

use serde_json::Value;

use crate::export::row::{
    flatten, text_of, Row, DESC_ADDED, DESC_END, DESC_MODIFICATION, DESC_RECORDED, DESC_START,
};

fn labelled(v: &Value, fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .filter_map(|(label, k)| text_of(&v[*k]).map(|t| format!("{label}: {t}")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn extra(v: &Value, skip: &[&str], row: &mut Row) {
    if let Some(o) = v.as_object() {
        flatten("", o, skip, &mut row.extra);
    }
}

fn kind(p: &Value) -> String {
    p["kind"].as_str().unwrap_or("").replace('_', " ")
}

/// The first line of a text of several.
fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

pub fn defender(p: &Value, row: &mut Row) {
    let k = kind(p);
    row.source_short = "LOG";
    row.source_long = "Microsoft Defender support log".into();
    row.descriptions = vec![DESC_RECORDED.into()];
    let what = labelled(
        p,
        &[
            ("Threat", "threat"),
            ("Process", "process"),
            ("Path", "path"),
            ("Image", "image_path"),
            ("Target", "target_file_name"),
            ("Resource", "resource"),
            ("Command line", "command_line"),
            ("Result", "result"),
        ],
    );
    let text = p["text"].as_str().unwrap_or("");
    row.short = if what.is_empty() {
        format!("{k} {}", first_line(text))
    } else {
        format!("{k} {what}")
    }
    .trim_end()
    .to_string();
    row.desc = if text.is_empty() {
        row.short.clone()
    } else {
        text.to_string()
    };
    // a detection's resources are a list
    for key in ["resources", "scanned", "found", "threats"] {
        if text.is_empty() && !p[key].is_null() {
            row.desc = format!("{} {key}: {}", row.desc, p[key]);
        }
    }
    row.label = format!("Defender {k}");
    extra(p, &["text"], row);
}

pub fn anydesk(p: &Value, row: &mut Row) {
    let k = kind(p);
    row.source_short = "LOG";
    row.source_long = "AnyDesk log".into();
    row.descriptions = vec![match p["kind"].as_str() {
        Some("incoming_session" | "outgoing_session" | "transfer_started") => DESC_START,
        Some("transfer_finished") => DESC_END,
        _ => DESC_RECORDED,
    }
    .into()];
    row.user = text_of(&p["user"]);
    let text = p["message"]
        .as_str()
        .or_else(|| p["text"].as_str())
        .unwrap_or("");
    row.short = format!("{k} {}", first_line(text)).trim_end().to_string();
    row.desc = match p["module"].as_str() {
        Some(m) => format!("[{m}] {text}"),
        None => text.replace('\t', " "),
    };
    row.label = format!("AnyDesk {k}");
    extra(p, &["message", "text"], row);
}

pub fn teamviewer(p: &Value, row: &mut Row) {
    row.source_short = "LOG";
    row.user = text_of(&p["user"]);
    if let Some(direction) = p["direction"].as_str() {
        let incoming = direction == "incoming";
        row.source_long = format!("TeamViewer {direction} connections log");
        row.descriptions = vec![if p["kind"] == "session_ended" {
            DESC_END
        } else {
            DESC_START
        }
        .into()];
        let id = if incoming {
            "Source TeamViewer identifier"
        } else {
            "Destination TeamViewer identifier"
        };
        row.desc = labelled(
            p,
            &[
                (id, "partner_id"),
                ("Connection identifier", "connection_id"),
                ("Connection display name", "partner_name"),
                ("Activity type", "connection_type"),
                ("Local account", "user"),
            ],
        );
        row.short = [
            "partner_id",
            "connection_id",
            "partner_name",
            "connection_type",
            "user",
        ]
        .iter()
        .filter_map(|k| text_of(&p[*k]))
        .collect::<Vec<_>>()
        .join(" ");
        row.label = format!("TeamViewer {direction} {}", kind(p));
        extra(p, &[], row);
        return;
    }
    row.source_long = "TeamViewer application log".into();
    row.descriptions = vec![DESC_RECORDED.into()];
    let m = p["message"].as_str().unwrap_or("");
    let pid = text_of(&p["pid"]).map_or(String::new(), |x| format!("[pid: {x}] "));
    row.desc = format!("{pid}{m}");
    row.short = m.to_string();
    row.label = format!("TeamViewer {}", kind(p));
    extra(p, &["message"], row);
}

pub fn screenconnect(p: &Value, row: &mut Row) {
    let k = kind(p);
    row.source_short = "LOG";
    row.source_long = "ScreenConnect".into();
    row.descriptions = vec![match p["kind"].as_str() {
        Some("account_created" | "session_created") => DESC_ADDED,
        Some("account_password_changed") => DESC_MODIFICATION,
        Some("connected") => DESC_START,
        Some("disconnected" | "session_ended") => DESC_END,
        _ => DESC_RECORDED,
    }
    .into()];
    row.user = text_of(&p["user"]);
    row.short = format!(
        "{k} {}",
        labelled(
            p,
            &[
                ("User", "user"),
                ("Session", "session_name"),
                ("Session", "Name"),
                ("Participant", "participant"),
                ("Participant", "ParticipantName"),
                ("Event", "event_type_name"),
                ("Data", "Data"),
                ("Client", "client"),
            ],
        )
    )
    .trim_end()
    .to_string();
    row.desc = row.short.clone();
    row.label = format!("ScreenConnect {k}");
    extra(p, &[], row);
}

pub fn history(p: &Value, row: &mut Row) {
    row.source_short = "LOG";
    row.source_long = "PowerShell command history".into();
    row.descriptions = vec![DESC_ADDED.into()];
    row.user = text_of(&p["user"]);
    let c = p["command"].as_str().unwrap_or("");
    row.short = c.to_string();
    row.desc = format!("Command: {c}");
    row.label = "PowerShell command".into();
    extra(p, &["command"], row);
}

pub fn cmtrace(p: &Value, row: &mut Row) {
    row.source_short = "LOG";
    row.source_long = "SCCM Log".into();
    row.descriptions = vec![DESC_MODIFICATION.into()];
    let m = p["message"].as_str().unwrap_or("");
    row.desc = match p["component"].as_str() {
        Some(c) => format!("{c} {m}"),
        None => m.to_string(),
    };
    row.short = m.to_string();
    row.label = format!("CMTrace {}", p["component"].as_str().unwrap_or("log"));
    extra(p, &["message"], row);
}
