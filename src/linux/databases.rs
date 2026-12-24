//! The two SQLite databases that replace `wtmp` and `lastlog` on
//! distributions preparing for 2038, read with the browser databases' reader
//! (the same file and write-ahead-log views and record locator):
//!
//! - `lastlog2.db` (util-linux `liblastlog2`, `/var/lib/lastlog/`): table
//!   `Lastlog2`, one row per account, its time in seconds since 1970 UTC;
//! - `wtmp.db` (wtmpdb, `/var/lib/wtmpdb/`): table `wtmp`, one row per
//!   login or boot with its start and end in microseconds since 1970 UTC.
//!
//! Both are recognised by their table and columns.

use serde_json::{json, Map, Value};

use crate::browser::{has, Db, Enc, Query, Schema, Q};

pub fn identify(s: &Schema) -> Option<Db> {
    if has(
        s,
        "Lastlog2",
        &["Name", "Time", "TTY", "RemoteHost", "Service"],
    ) {
        return Some(Db::Lastlog2);
    }
    if has(
        s,
        "wtmp",
        &[
            "ID",
            "Type",
            "User",
            "Login",
            "Logout",
            "TTY",
            "RemoteHost",
            "Service",
        ],
    ) {
        return Some(Db::Wtmpdb);
    }
    None
}

pub fn queries(db: Db) -> Vec<Query> {
    match db {
        Db::Lastlog2 => vec![
            Q::new("last_login", "Lastlog2", "Lastlog2")
                .c("Name", "user")
                .c("Time", "Time")
                .c("TTY", "terminal")
                .c("RemoteHost", "host")
                .c("Service", "service")
                .t("Time", Enc::UnixSeconds, "last_login", "Lastlog2.Time")
                .q,
        ],
        _ => vec![
            Q::new("session", "wtmp", "wtmp")
                .c("Type", "type")
                .c("User", "user")
                .c("Login", "Login")
                .c("Logout", "Logout")
                .c("TTY", "terminal")
                .c("RemoteHost", "host")
                .c("Service", "service")
                .t("Login", Enc::UnixMicros, "session_started", "wtmp.Login")
                .t("Logout", Enc::UnixMicros, "session_ended", "wtmp.Logout")
                .q,
        ],
    }
}

/// The names wtmpdb gives its `Type` values (`include/wtmpdb.h`).
const WTMPDB_TYPES: [&str; 4] = ["EMPTY", "BOOT_TIME", "RUNLEVEL", "USER_PROCESS"];

pub fn enrich(db: Db, body: &mut Map<String, Value>) {
    body.insert(
        "file".into(),
        if db == Db::Lastlog2 {
            "lastlog2.db"
        } else {
            "wtmp.db"
        }
        .into(),
    );
    if db == Db::Wtmpdb {
        let name = body
            .get("type")
            .and_then(Value::as_u64)
            .and_then(|t| WTMPDB_TYPES.get(usize::try_from(t).ok()?));
        body.insert("type_name".into(), json!(name));
    }
}

/// The event kind of a wtmpdb row's time: a boot's start and end are the
/// boot and the shutdown.
pub fn kind(body: &Map<String, Value>, kind: &'static str) -> &'static str {
    let boot = body.get("type").and_then(Value::as_u64) == Some(1);
    match (kind, boot) {
        ("session_started", true) => "boot",
        ("session_ended", true) => "shutdown",
        ("session_started", false) => "login",
        ("session_ended", false) => "logout",
        _ => kind,
    }
}
