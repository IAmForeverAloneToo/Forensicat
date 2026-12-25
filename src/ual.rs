//! Windows Server's User Access Logging (UAL): `Windows\System32\LogFiles\Sum\`,
//! where a server keeps, per role, which account reached it from which address,
//! how often and on which days (Microsoft: up to two years). `Current.mdb` holds the
//! current year, `{GUID}.mdb` each earlier one (and a copy of the current one),
//! `SystemIdentity.mdb` the server's own details and the names of the roles.
//! See docs/server-access-logs.md for the tables, the times Forensicat places
//! on the timeline and how it was checked against Plaso and dissect.
//!
//! The databases are ESE, read as SRUM is (`crate::srum`): as collected,
//! without replaying their ESE logs. Their `DateTime` columns do not hold the
//! OLE dates ESE documents for that type but FILETIMEs in the same 8 bytes, as
//! Plaso (`user_access_logging.py`) and dissect.database (`ual.py`) read them.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::export::row::{flatten, text_of, Row, DESC_ACCESS, DESC_CREATION, DESC_START};
use crate::model::Severity;
use crate::srum::{guid_text, json_value};
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "user_access_logging";
const MAX_PROBLEMS_PER_TABLE: usize = 100;

const CLIENTS: &str = "CLIENTS";
const ROLE_ACCESS: &str = "ROLE_ACCESS";
const ROLE_IDS: &str = "ROLE_IDS";
const CHAINED: &str = "CHAINED_DATABASES";
const IDENTITY: &str = "SYSTEM_IDENTITY";
const LAST_BOOT: &str = "OSLastBootUpTime";

/// (column, event kind, time field) of a table's time columns.
type Times = &'static [(&'static str, &'static str, &'static str)];

/// (table, record, its times). Tables and columns: Plaso's
/// `esedb_plugins/user_access_logging.py`, dissect.database's `ual.py` and the
/// samples' own catalogs.
const TABLES: [(&str, &str, Times); 5] = [
    (
        CLIENTS,
        "client",
        &[
            (
                "InsertDate",
                "client_first_access",
                "UAL CLIENTS InsertDate",
            ),
            ("LastAccess", "client_last_access", "UAL CLIENTS LastAccess"),
        ],
    ),
    (
        ROLE_ACCESS,
        "role",
        &[
            ("FirstSeen", "role_first_seen", "UAL ROLE_ACCESS FirstSeen"),
            ("LastSeen", "role_last_seen", "UAL ROLE_ACCESS LastSeen"),
        ],
    ),
    (
        "DNS",
        "dns",
        &[("LastSeen", "dns_last_seen", "UAL DNS LastSeen")],
    ),
    (
        "VIRTUALMACHINES",
        "virtual_machine",
        &[
            (
                "CreationTime",
                "virtual_machine_created",
                "UAL VIRTUALMACHINES CreationTime",
            ),
            (
                "LastSeenActive",
                "virtual_machine_last_active",
                "UAL VIRTUALMACHINES LastSeenActive",
            ),
        ],
    ),
    (
        IDENTITY,
        "system_identity",
        &[(
            "CreationTime",
            "system_identity_recorded",
            "UAL SYSTEM_IDENTITY CreationTime",
        )],
    ),
];

const BOOT_KIND: &str = "system_boot";
const BOOT_FIELD: &str = "UAL SYSTEM_IDENTITY OSLastBootUpTime";

/// Every event kind this module writes.
pub fn event_kinds() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = TABLES
        .iter()
        .flat_map(|(_, record, times)| std::iter::once(*record).chain(times.iter().map(|t| t.1)))
        .collect();
    v.push(BOOT_KIND);
    v
}

// ---------------------------------------------------------------- names --

fn base_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn is_guid_in_braces(s: &str) -> bool {
    let Some(g) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = g.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts
            .iter()
            .all(|p| p.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn has_database_stem(stem: &str) -> bool {
    matches!(stem, "current" | "systemidentity") || is_guid_in_braces(stem)
}

/// Named like a UAL database: `Current.mdb`, `SystemIdentity.mdb`,
/// `{GUID}.mdb`.
pub fn is_database_name(rel: &str) -> bool {
    base_name(rel)
        .to_ascii_lowercase()
        .strip_suffix(".mdb")
        .is_some_and(has_database_stem)
}

fn is_identity_name(rel: &str) -> bool {
    base_name(rel).eq_ignore_ascii_case("SystemIdentity.mdb")
}

/// What an ESE file of the UAL service's instance (base name `Svc`) is, from
/// its name, as for SRUM (`crate::srum::sidecar_kind`), and the databases'
/// flush maps (`Current.jfm`).
pub fn sidecar_kind(rel: &str) -> Option<&'static str> {
    let name = base_name(rel).to_ascii_lowercase();
    let (stem, ext) = name.rsplit_once('.')?;
    if ext == "jfm" {
        return has_database_stem(stem).then_some("ESE flush map");
    }
    let rest = stem.strip_prefix("svc")?;
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    match ext {
        "chk" | "jcp" if rest.is_empty() => Some("ESE checkpoint file"),
        "log" | "jtx" if rest.is_empty() => Some("ESE transaction log"),
        "log" | "jtx" if rest == "tmp" => Some("ESE temporary transaction log"),
        "log" | "jtx" if (rest.len() == 5 || rest.len() == 8) && hex(rest) => {
            Some("ESE transaction log")
        }
        "jrs"
            if rest
                .strip_prefix("res")
                .is_some_and(|n| n.len() == 5 && hex(n)) =>
        {
            Some("ESE reserved transaction log")
        }
        _ => None,
    }
}

/// The UAL databases of the input and the ESE files beside them, as one group
/// (as for SRUM), so that each can use the role names of the
/// `SystemIdentity.mdb` beside it.
pub fn pair(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    crate::srum::pair_named(found, is_database_name, |rel| sidecar_kind(rel).is_some())
}

fn has_columns(db: &ese::Database, table: &str, columns: &[&str]) -> bool {
    db.table(table)
        .is_some_and(|t| columns.iter().all(|c| t.column_index(c).is_some()))
}

/// A UAL database: a year's `CLIENTS` and `ROLE_ACCESS` tables, or the
/// identity database's `ROLE_IDS` and `SYSTEM_IDENTITY`.
pub fn is_ual(db: &ese::Database) -> bool {
    has_columns(db, CLIENTS, &["RoleGuid", "InsertDate", "LastAccess"])
        && has_columns(db, ROLE_ACCESS, &["RoleGuid", "FirstSeen", "LastSeen"])
        || has_columns(db, ROLE_IDS, &["RoleGuid", "RoleName"])
            && has_columns(db, IDENTITY, &["CreationTime"])
}

// ---------------------------------------------------------------- roles --

/// Role names by GUID (upper case), and the file they were read from.
#[derive(Debug, Clone, Default)]
pub struct Roles {
    pub from: String,
    pub names: BTreeMap<String, String>,
}

fn role_names(db: &ese::Database) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let (Some(t), Ok(rows)) = (db.table(ROLE_IDS), db.rows(ROLE_IDS)) else {
        return out;
    };
    for row in rows {
        if let (Some(ese::Value::Guid(g)), Some(ese::Value::Text(n))) =
            (row.get(t, "RoleGuid"), row.get(t, "RoleName"))
        {
            out.insert(guid_text(g), n.clone());
        }
    }
    out
}

/// The role names of the `SystemIdentity.mdb` among `dbs` (relative path,
/// path to read) that is in the same folder as `rel`.
pub fn roles_beside(rel: &str, dbs: &[(&str, &Path)]) -> Option<Roles> {
    use crate::srum::parent;
    let (from, abs) = dbs
        .iter()
        .find(|(r, _)| is_identity_name(r) && parent(r).eq_ignore_ascii_case(parent(rel)))?;
    let data = crate::artifacts::read_limited(abs).ok()?.ok()?;
    let db = ese::Database::open(&data).ok()?;
    let names = role_names(&db);
    (!names.is_empty()).then(|| Roles {
        from: from.to_string(),
        names,
    })
}

// --------------------------------------------------------------- values --

/// The FILETIME in a `DateTime` (or `LongLong`) column.
fn filetime(v: Option<&ese::Value>) -> Option<u64> {
    match v {
        Some(ese::Value::DateTime(x)) => Some(x.to_bits()),
        Some(ese::Value::I64(x)) => Some(*x as u64),
        _ => None,
    }
}

/// `CLIENTS.Address`: 4 bytes of an IPv4 address or 16 of an IPv6 one, in
/// network order.
fn address_text(b: &[u8]) -> Option<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(b) {
        return Some(std::net::Ipv4Addr::from(v4).to_string());
    }
    let v6 = <[u8; 16]>::try_from(b).ok()?;
    Some(std::net::Ipv6Addr::from(v6).to_string())
}

fn year_of(filetime: u64) -> Option<i16> {
    let ts = crate::timefmt::timestamp_from_ticks(i64::try_from(filetime).ok()?)?;
    Some(ts.to_zoned(jiff::tz::TimeZone::UTC).year())
}

/// `Day1` to `Day366`: the accesses on each day of the row's year that had
/// any, with the day's date when the row's first and last access give one
/// year.
fn days(t: &ese::Table, row: &ese::Row, year: Option<i16>) -> Vec<Value> {
    let mut out: Vec<(i32, u64)> = t
        .columns
        .iter()
        .zip(&row.values)
        .filter_map(|(c, v)| {
            let n: i32 = c.name.strip_prefix("Day")?.parse().ok()?;
            let count = v.as_i64().filter(|n| *n > 0)?;
            Some((n, count as u64))
        })
        .collect();
    out.sort_unstable();
    out.into_iter()
        .map(|(n, count)| {
            let date = year.and_then(|y| {
                let first = jiff::civil::Date::new(y, 1, 1).ok()?;
                let d = first.checked_add(jiff::Span::new().days(n - 1)).ok()?;
                (n >= 1 && d.year() == y).then(|| d.to_string())
            });
            json!({"day": n, "date": date, "accesses": count})
        })
        .collect()
}

/// A CIM_DATETIME with its UTC offset in minutes
/// (`20211105072036.500000-420`) as FILETIME ticks.
fn cim_ticks(s: &str) -> Option<i64> {
    let i = s.find(['+', '-'])?;
    let (at, sign, offset) = (&s[..i], &s[i..=i], &s[i + 1..]);
    let (whole, micros) = at.split_once('.')?;
    let digits = |x: &str| x.bytes().all(|c| c.is_ascii_digit());
    if whole.len() != 14 || micros.len() != 6 || offset.len() != 3 {
        return None;
    }
    if !digits(whole) || !digits(micros) || !digits(offset) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| whole[r].parse::<i8>().ok();
    let d = jiff::civil::DateTime::new(
        whole[..4].parse().ok()?,
        n(4..6)?,
        n(6..8)?,
        n(8..10)?,
        n(10..12)?,
        n(12..14)?,
        0,
    )
    .ok()?;
    let ts = d.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
    let minutes: i64 = offset.parse().ok()?;
    let minutes = if sign == "-" { -minutes } else { minutes };
    Some(
        crate::timefmt::ticks_from_timestamp(ts) + micros.parse::<i64>().ok()? * 10
            - minutes * 600_000_000,
    )
}

// -------------------------------------------------------------- decoding --

fn is_state_problem(p: &str) -> bool {
    p.starts_with("dirty shutdown: ") || p.starts_with("database state ")
}

fn damage<S: Sink>(em: &mut Emitter<'_, S>, what: &str, problems: &[String]) -> io::Result<u64> {
    let mut listed: Vec<String> = problems
        .iter()
        .take(MAX_PROBLEMS_PER_TABLE)
        .map(|p| format!("{what}: {p}"))
        .collect();
    if problems.len() > MAX_PROBLEMS_PER_TABLE {
        listed.push(format!(
            "{what}: {} more problem(s) of the same kind not listed",
            problems.len() - MAX_PROBLEMS_PER_TABLE
        ));
    }
    for m in listed {
        em.error(Severity::Error, "decode", "ual.damaged", m, None)?;
    }
    Ok(problems.len() as u64)
}

/// Read one UAL database (checked with [`is_ual`]). `beside` are the role
/// names of the `SystemIdentity.mdb` in its folder.
pub fn decode<S: Sink>(
    db: &ese::Database,
    sidecars: &[String],
    beside: Option<&Roles>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let h = &db.header;
    em.stats.format = format!(
        "ESE database, format 0x{:x} revision 0x{:x}, {} KiB pages",
        h.format_version,
        h.format_revision,
        h.page_size / 1024
    );
    if h.state != ese::DatabaseState::CleanShutdown {
        let logs = if sidecars.is_empty() {
            "no ESE log file was collected beside it".to_string()
        } else {
            format!(
                "{} ESE file(s) collected beside it, not read: {}",
                sidecars.len(),
                sidecars.join(", ")
            )
        };
        em.error(
            Severity::Warning,
            "read",
            "ual.dirty_database",
            format!(
                "database state {:?}: changes still only in its transaction logs are missing, because Forensicat reads the database as collected and does not replay ESE logs; {logs}",
                h.state
            ),
            None,
        )?;
    }
    let header_problems: Vec<String> = db
        .problems
        .iter()
        .filter(|p| !is_state_problem(p))
        .cloned()
        .collect();
    let mut damaged = damage(em, "database", &header_problems)?;

    let own = role_names(db);
    let roles = if own.is_empty() {
        beside.map(|r| &r.names)
    } else {
        Some(&own)
    };
    let role_name = |g: &str| roles.and_then(|r| r.get(g)).cloned();
    let mut chained = Vec::new();
    let mut tables = Vec::new();
    for t in &db.tables {
        if t.name.starts_with("MSys") {
            continue;
        }
        let mut rows = db
            .rows(&t.name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let Some((_, record, times)) = TABLES.iter().find(|x| x.0 == t.name) else {
            let mut n = 0u64;
            for row in &mut rows {
                n += 1;
                if t.name == CHAINED {
                    let v = |c: &str| row.get(t, c).map_or(Value::Null, json_value);
                    chained.push(json!({"year": v("Year"), "file": v("FileName")}));
                }
            }
            damaged += damage(em, &format!("table {}", t.name), rows.problems())?;
            tables.push(json!({
                "name": t.name, "rows": n, "timelined": false,
                "reason": match t.name.as_str() {
                    ROLE_IDS => "the names of the roles; it records no time",
                    CHAINED => "which file holds which year (chained_databases); it records no time",
                    _ => "not a UAL table Forensicat knows",
                },
            }));
            continue;
        };
        let (mut n_rows, mut n_events) = (0u64, 0u64);
        // pages the reader found damaged: rows still read from them carry a note
        let (mut seen, mut bad_pages) = (0usize, std::collections::BTreeSet::new());
        while let Some(row) = rows.next() {
            for p in &rows.problems()[seen..] {
                bad_pages.extend(crate::webcache::pages_named(p));
            }
            seen = rows.problems().len();
            let notes: Vec<String> = if bad_pages.contains(&row.page) {
                vec![format!(
                    "page {} of this table is damaged (see errors.jsonl); values read from it may be wrong",
                    row.page
                )]
            } else {
                Vec::new()
            };
            let ordinal = n_rows;
            n_rows += 1;
            let mut b = Map::new();
            b.insert("record".into(), json!(record));
            b.insert("event".into(), Value::Null);
            let mut cols = Map::new();
            for (c, v) in t.columns.iter().zip(&row.values) {
                let is_day = c
                    .name
                    .strip_prefix("Day")
                    .is_some_and(|d| d.parse::<u32>().is_ok());
                if t.name == CLIENTS && is_day {
                    continue;
                }
                if c.column_type == ese::ColumnType::DateTime {
                    let n = filetime(Some(v));
                    cols.insert(c.name.clone(), json!(n));
                    cols.insert(
                        format!("{}_utc", c.name),
                        json!(n.and_then(|n| TimeField::from_filetime(n, "").value)),
                    );
                } else {
                    cols.insert(c.name.clone(), json_value(v));
                }
            }
            if let Some(ese::Value::Guid(g)) = row.get(t, "RoleGuid") {
                let g = guid_text(g);
                b.insert("role".into(), json!(role_name(&g)));
                b.insert("role_guid".into(), json!(g));
            }
            if t.name == CLIENTS {
                let text = |c: &str| row.get(t, c).map_or(Value::Null, json_value);
                b.insert("user".into(), text("AuthenticatedUserName"));
                b.insert("client_name".into(), text("ClientName"));
                let address = match row.get(t, "Address") {
                    Some(ese::Value::Binary(a)) => address_text(a),
                    _ => None,
                };
                b.insert("address".into(), json!(address));
                b.insert("total_accesses".into(), text("TotalAccesses"));
                let year = |c: &str| {
                    filetime(row.get(t, c))
                        .filter(|n| *n != 0)
                        .and_then(year_of)
                };
                let (first, last) = (year("InsertDate"), year("LastAccess"));
                b.insert(
                    "days".into(),
                    json!(days(t, &row, last.filter(|_| first == last))),
                );
            }
            let mut set: Vec<(TimeField, &str, &'static str)> = times
                .iter()
                .filter_map(|&(col, kind, field)| {
                    let n = filetime(row.get(t, col)).filter(|n| *n != 0)?;
                    Some((TimeField::from_filetime(n, field), col, kind))
                })
                .collect();
            if let Some(ese::Value::Text(s)) = row.get(t, LAST_BOOT) {
                if t.name == IDENTITY {
                    if let Some(n) = cim_ticks(s) {
                        let mut f = TimeField::from_ticks(n, BOOT_FIELD);
                        f.raw = Some(s.clone());
                        set.push((f, LAST_BOOT, BOOT_KIND));
                    }
                }
            }
            b.insert("table".into(), json!(t.name));
            b.insert("columns".into(), Value::Object(cols));
            let mut loc = Map::new();
            loc.insert("table".into(), json!(t.name));
            loc.insert("row".into(), json!(ordinal));
            loc.insert("page".into(), json!(row.page));
            if set.is_empty() {
                let f = TimeField::missing("no time column of this row is set", times[0].2);
                set.push((f, "", record));
            }
            for (time, col, kind) in set {
                let mut body = b.clone();
                if !col.is_empty() {
                    body["event"] = json!(kind);
                }
                em.event(time, loc.clone(), kind, Value::Object(body), notes.clone())?;
                n_events += 1;
            }
        }
        em.stats.records += n_rows;
        let p = damage(em, &format!("table {}", t.name), rows.problems())?;
        damaged += p;
        tables.push(json!({
            "name": t.name, "rows": n_rows, "events": n_events, "timelined": true,
            "damage_reports": p,
        }));
    }
    em.stats.ual = Some(Box::new(json!({
        "decoder": crate::srum::DECODER,
        "ese": {
            "format_version": format!("0x{:x}", h.format_version),
            "format_revision": format!("0x{:x}", h.format_revision),
            "page_size": h.page_size,
            "pages": db.page_count(),
            "state": format!("{:?}", h.state),
            "header_from_shadow_copy": h.from_shadow,
        },
        "ese_files_beside_it": sidecars,
        "log_replay": "not done: the database is read as collected",
        "role_names": match (own.is_empty(), beside) {
            (false, _) => json!({"from": "this database", "roles": own.len()}),
            (true, Some(r)) => json!({"from": r.from, "roles": r.names.len()}),
            (true, None) => json!({"from": null, "reason": "no SystemIdentity.mdb with role names beside it, so roles are named by their GUIDs only"}),
        },
        "chained_databases": chained,
        "tables": tables,
        "damage_reports": damaged,
    })));
    Ok(())
}

// --------------------------------------------------------------- export --

/// As an export row: Plaso's `windows:user_access_logging:*` (source "UAL",
/// sourcetype "User Access Logging <table> record", types from
/// timeliner.yaml).
pub fn row(b: &Value, row: &mut Row) {
    let c = &b["columns"];
    let t = |v: &Value| text_of(v).unwrap_or_default();
    row.source_short = "UAL";
    row.source_long = format!(
        "User Access Logging {} record",
        b["table"].as_str().unwrap_or("")
    );
    row.descriptions = vec![match b["event"].as_str().unwrap_or("") {
        "client_first_access" => "First Access Time",
        "client_last_access" => DESC_ACCESS,
        "role_first_seen" => "First Seen Time",
        "role_last_seen" | "dns_last_seen" => "Last Seen Time",
        "virtual_machine_last_active" => "Last Active Time",
        BOOT_KIND => DESC_START,
        _ => DESC_CREATION,
    }
    .into()];
    let role = text_of(&b["role"]).unwrap_or_else(|| t(&b["role_guid"]));
    let parts: Vec<(&str, String)> = match b["record"].as_str().unwrap_or("") {
        "client" => {
            row.user = text_of(&b["user"]);
            row.short = format!("{} Accessed: {role}", t(&b["user"]));
            vec![
                ("Account", t(&b["user"])),
                ("Source IP address", t(&b["address"])),
                ("Service identifier", t(&b["role_guid"])),
                ("Service name", t(&b["role"])),
                ("Total accesses", t(&b["total_accesses"])),
                ("Client name", t(&b["client_name"])),
                ("Tenant identifier", t(&c["TenantId"])),
            ]
        }
        "role" => {
            row.short = format!("Role name: {role}");
            vec![
                ("Role name", t(&b["role"])),
                ("Role identifier", t(&b["role_guid"])),
            ]
        }
        "dns" => vec![
            ("IP address", t(&c["Address"])),
            ("Hostname", t(&c["HostName"])),
        ],
        "virtual_machine" => {
            row.short = format!("VM identifier: {}", t(&c["VmGuid"]));
            vec![
                ("BIOS identifier", t(&c["BIOSGuid"])),
                ("Serial number", t(&c["SerialNumber"])),
                ("VM identifier", t(&c["VmGuid"])),
            ]
        }
        _ => {
            row.host = text_of(&c["SystemDNSHostName"]);
            row.short = format!(
                "{} {}",
                t(&c["SystemDomainName"]),
                t(&c["SystemDNSHostName"])
            );
            vec![
                ("Operating system build", t(&c["OSBuildNumber"])),
                ("System domain name", t(&c["SystemDomainName"])),
                ("System DNS hostname", t(&c["SystemDNSHostName"])),
            ]
        }
    };
    row.desc = parts
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(l, v)| format!("{l}: {v}"))
        .collect::<Vec<_>>()
        .join(" ");
    if row.short.is_empty() {
        row.short = row.desc.clone();
    }
    row.label = format!("UAL {} {}", t(&b["record"]), row.short);
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in [
            "a/Current.mdb",
            "SYSTEMIDENTITY.MDB",
            "x/{8FA5CCA3-2D3D-446F-95F7-984E0701F416}.mdb",
        ] {
            assert!(is_database_name(n), "{n}");
        }
        for n in ["a/other.mdb", "{8FA5CCA3}.mdb", "Current.dat"] {
            assert!(!is_database_name(n), "{n}");
        }
        assert_eq!(sidecar_kind("a/Svc.log"), Some("ESE transaction log"));
        assert_eq!(sidecar_kind("a/Svc0001A.log"), Some("ESE transaction log"));
        assert_eq!(
            sidecar_kind("Svcres00001.jrs"),
            Some("ESE reserved transaction log")
        );
        assert_eq!(sidecar_kind("Svc.chk"), Some("ESE checkpoint file"));
        assert_eq!(sidecar_kind("Current.jfm"), Some("ESE flush map"));
        assert_eq!(sidecar_kind("svchost.log"), None);
        assert_eq!(sidecar_kind("qmgr.jfm"), None);
    }

    #[test]
    fn addresses() {
        assert_eq!(address_text(&[10, 0, 0, 5]).as_deref(), Some("10.0.0.5"));
        let mut six = [0u8; 16];
        six[15] = 1;
        assert_eq!(address_text(&six).as_deref(), Some("::1"));
        assert_eq!(address_text(&[1, 2]), None);
    }

    #[test]
    fn boot_times() {
        let t = |s: &str| cim_ticks(s).and_then(crate::timefmt::format_ticks);
        assert_eq!(
            t("20211105072036.500000-420").as_deref(),
            Some("2021-11-05T14:20:36.5000000Z")
        );
        assert_eq!(
            t("20180723091500.000000+060").as_deref(),
            Some("2018-07-23T08:15:00.0000000Z")
        );
        for bad in [
            "",
            "20211105072036.500000",
            "2021110507203x.500000-420",
            "20211399072036.500000-420",
        ] {
            assert_eq!(t(bad), None, "{bad}");
        }
    }
}
