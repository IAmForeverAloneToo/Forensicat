//! The Linux artifacts as export rows (`crate::export::row`), in Plaso's
//! vocabulary: source, source type and the meaning of the time are the ones
//! of Plaso's `linux:utmp:event`, `syslog:line`, `selinux:line`,
//! `bash:history:entry`, `shell:zsh:history`, `linux:dpkg_log:entry` and
//! `linux:apt_history_log:entry` (docs/exports.md).

use serde_json::Value;

use crate::export::row::{
    flatten, text_of, Row, DESC_ADDED, DESC_END, DESC_LAST_CONNECTED, DESC_MODIFICATION, DESC_START,
};

/// `Label: value` for each field that has one.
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

fn words(kind: &str) -> String {
    kind.replace('_', " ")
}

pub fn logins(p: &Value, row: &mut Row) {
    let kind = p["kind"].as_str().unwrap_or("");
    row.source_short = "LOG";
    row.source_long = if kind == "last_login" {
        "Last login".into()
    } else {
        "UTMP session".into()
    };
    row.descriptions = vec![match kind {
        "last_login" => DESC_LAST_CONNECTED,
        _ => DESC_MODIFICATION,
    }
    .into()];
    row.user = text_of(&p["user"]);
    row.short = format!(
        "{} {}",
        words(kind),
        labelled(
            p,
            &[("User", "user"), ("Host", "host"), ("Terminal", "terminal")]
        )
    )
    .trim_end()
    .to_string();
    row.desc = format!(
        "{} {}",
        words(kind),
        labelled(
            p,
            &[
                ("User", "user"),
                ("User ID", "uid"),
                ("Hostname", "host"),
                ("Terminal", "terminal"),
                ("PID", "pid"),
                ("Terminal identifier", "terminal_id"),
                ("Status", "type_name"),
                ("IP Address", "address"),
                ("Service", "service"),
            ]
        )
    )
    .trim_end()
    .to_string();
    row.label = format!("{} {}", p["file"].as_str().unwrap_or("login"), words(kind));
    extra(p, &[], row);
}

pub fn syslog(p: &Value, row: &mut Row) {
    let program = p["program"].as_str().unwrap_or("");
    let q = &p["parsed"];
    row.source_short = "LOG";
    // Plaso's source types for the programs it knows
    row.source_long = match program.rsplit('/').next().unwrap_or("") {
        x if x.starts_with("sshd") => "SSH Log",
        "sudo" => "sudo log",
        "CRON" | "cron" | "crond" | "CROND" | "crontab" | "anacron" | "run-parts" => "Cron log",
        _ => "Log File",
    }
    .into();
    row.descriptions = vec![DESC_MODIFICATION.into()];
    row.user = text_of(&q["user"]);
    row.host = text_of(&p["host"]);
    let m = p["message"].as_str().unwrap_or("");
    let pid = text_of(&p["pid"]).map_or(String::new(), |x| format!(", pid: {x}"));
    row.desc = if program.is_empty() {
        m.to_string()
    } else {
        format!("[{program}{pid}] {m}")
    };
    row.short = m.to_string();
    row.label = format!("syslog {program}").trim_end().to_string();
    extra(p, &["message"], row);
}

pub fn audit(p: &Value, row: &mut Row) {
    let kind = p["kind"].as_str().unwrap_or("");
    row.source_short = "LOG";
    row.source_long = "Audit Log".into();
    row.descriptions = vec![DESC_MODIFICATION.into()];
    row.user = ["account", "login_user", "user"]
        .iter()
        .find_map(|k| text_of(&p[*k]));
    row.host = text_of(&p["node"]);
    let what = labelled(
        p,
        &[
            ("Account", "account"),
            ("Operation", "operation"),
            ("Result", "result"),
            ("Command", "command"),
            ("Address", "address"),
            ("Unit", "unit"),
            ("Program", "exe"),
        ],
    );
    row.short = format!("{} {what}", words(kind)).trim_end().to_string();
    row.desc = format!(
        "{} {}",
        row.short,
        labelled(
            p,
            &[
                ("PID", "pid"),
                ("Login user", "login_user"),
                ("User", "user"),
                ("System call", "syscall_name"),
                ("Success", "success"),
                ("Decision", "decision"),
            ]
        )
    )
    .trim_end()
    .to_string();
    if let Some(k) = p["keys"].as_array() {
        let k: Vec<&str> = k.iter().filter_map(Value::as_str).collect();
        row.desc.push_str(&format!(" Keys: {}", k.join(", ")));
    }
    row.label = format!("audit {}", words(kind));
    extra(p, &["records"], row);
}

pub fn history(p: &Value, row: &mut Row) {
    let shell = p["shell"].as_str().unwrap_or("");
    row.source_short = "LOG";
    row.source_long = match shell {
        "bash" => "Bash History".into(),
        s => format!("{s} history"),
    };
    row.descriptions = vec![DESC_MODIFICATION.into()];
    row.user = text_of(&p["user"]);
    row.short = p["command"].as_str().unwrap_or("").to_string();
    row.desc = format!("Command executed: {}", row.short);
    row.label = format!("{shell} history");
    extra(p, &["command"], row);
}

pub fn packages(p: &Value, row: &mut Row) {
    let kind = p["kind"].as_str().unwrap_or("");
    let manager = p["manager"].as_str().unwrap_or("");
    row.source_short = "LOG";
    row.source_long = match manager {
        "apt" => "APT History Log".into(),
        "dpkg" => "dpkg log file".into(),
        m => format!("{m} log"),
    };
    row.descriptions = vec![match kind {
        "package_transaction_started" => DESC_START,
        "package_transaction_ended" => DESC_END,
        _ => DESC_ADDED,
    }
    .into()];
    row.user = text_of(&p["requested_by"]);
    let names = |k: &str| {
        let l: Vec<&str> = p[k]
            .as_array()?
            .iter()
            .filter_map(|x| x["package"].as_str())
            .collect();
        (!l.is_empty()).then(|| format!("{k}: {}", l.join(", ")))
    };
    let mut parts = vec![words(kind)];
    let one = labelled(
        p,
        &[
            ("Package", "package"),
            ("Version", "version"),
            ("Old version", "old_version"),
            ("Command", "command"),
            ("Repository", "repository"),
        ],
    );
    if one.is_empty() {
        parts.extend(text_of(&p["message"]));
    } else {
        parts.push(one);
    }
    row.short = parts.join(" ");
    parts.extend(
        [
            "install",
            "reinstall",
            "upgrade",
            "downgrade",
            "remove",
            "purge",
        ]
        .into_iter()
        .filter_map(names),
    );
    row.desc = parts.join(" ");
    row.label = format!("{manager} {}", words(kind));
    extra(p, &[], row);
}
