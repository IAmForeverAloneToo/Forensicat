//! What browsers keep in JSON files: Chromium's `Preferences` and `Secure
//! Preferences` (extensions, permissions given to sites, the profile's own
//! settings) and `Bookmarks`, Firefox's `logins.json` and `extensions.json`.
//!
//! The meaning of each name and the unit of each time are from the browsers'
//! sources, listed in docs/browser-profile.md. No password is written.

use std::io;

use rusqlite::types::Value as SqlValue;
use serde_json::{json, Map, Value};

use super::{path_hint, time_of, Enc};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::{TimeField, TimeStatus};

pub const PREFERENCES: &str = "chromium_preferences";
pub const BOOKMARKS: &str = "chromium_bookmarks";
pub const FIREFOX_LOGINS: &str = "firefox_logins";
pub const FIREFOX_ADDONS: &str = "firefox_addons";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFile {
    Preferences,
    Bookmarks,
    FirefoxLogins,
    FirefoxAddons,
    /// `Session_<time>`, `Current Session`, `Last Session`.
    Session,
    /// `Tabs_<time>`, `Current Tabs`, `Last Tabs`.
    ClosedTabs,
    FirefoxSession,
    CacheIndex,
    SimpleCacheEntry,
    FirefoxCacheEntry,
}

impl BrowserFile {
    pub fn artifact(self) -> &'static str {
        match self {
            BrowserFile::Preferences => PREFERENCES,
            BrowserFile::Bookmarks => BOOKMARKS,
            BrowserFile::FirefoxLogins => FIREFOX_LOGINS,
            BrowserFile::FirefoxAddons => FIREFOX_ADDONS,
            BrowserFile::Session | BrowserFile::ClosedTabs => super::sessions::CHROMIUM_SESSIONS,
            BrowserFile::FirefoxSession => super::sessions::FIREFOX_SESSION,
            BrowserFile::CacheIndex | BrowserFile::SimpleCacheEntry => super::cache::CHROMIUM_CACHE,
            BrowserFile::FirefoxCacheEntry => super::cache::FIREFOX_CACHE,
        }
    }
}

/// The JSON files, by name and by names their content must have (a name such
/// as `extensions.json` is used by other programs too).
const JSON_FILES: [(&str, BrowserFile, &[&str]); 9] = [
    ("preferences", BrowserFile::Preferences, &["\"profile\""]),
    (
        "secure preferences",
        BrowserFile::Preferences,
        &["\"protection\""],
    ),
    (
        "secure preferences",
        BrowserFile::Preferences,
        &["\"extensions\""],
    ),
    (
        "bookmarks",
        BrowserFile::Bookmarks,
        &["\"roots\"", "\"bookmark_bar\""],
    ),
    (
        "bookmarks.bak",
        BrowserFile::Bookmarks,
        &["\"roots\"", "\"bookmark_bar\""],
    ),
    (
        "accountbookmarks",
        BrowserFile::Bookmarks,
        &["\"roots\"", "\"bookmark_bar\""],
    ),
    (
        "logins.json",
        BrowserFile::FirefoxLogins,
        &["\"logins\"", "\"nextId\""],
    ),
    (
        "logins-backup.json",
        BrowserFile::FirefoxLogins,
        &["\"logins\"", "\"nextId\""],
    ),
    (
        "extensions.json",
        BrowserFile::FirefoxAddons,
        &["\"schemaVersion\"", "\"addons\""],
    ),
];

/// Whether a file with this name may be one of the JSON files.
pub fn is_json_name(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    JSON_FILES.iter().any(|(n, _, _)| *n == name)
}

pub fn json_kind(rel: &str, data: &[u8]) -> Option<BrowserFile> {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    let text = String::from_utf8_lossy(data);
    if !text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('{')
    {
        return None;
    }
    JSON_FILES
        .iter()
        .find(|(n, _, words)| *n == name && words.iter().all(|w| text.contains(w)))
        .map(|(_, k, _)| *k)
}

pub(super) fn time(v: i64, enc: Enc, field: &'static str) -> TimeField {
    time_of(&SqlValue::Integer(v), enc, field)
}

pub(super) fn profile_body(src: &SourceRef) -> Value {
    path_hint(&src.relative_path)
}

/// One event per time that is set; one event with a missing time when none
/// is, as for the databases.
pub(super) fn emit_times<S: Sink>(
    em: &mut Emitter<'_, S>,
    loc: Map<String, Value>,
    body: Map<String, Value>,
    times: Vec<(TimeField, &'static str)>,
) -> io::Result<()> {
    let missing = times.iter().all(|(t, _)| t.status == TimeStatus::Missing);
    let notes = if missing {
        vec!["the record has no time set".to_string()]
    } else {
        Vec::new()
    };
    let n = if missing { 1 } else { times.len() };
    for (t, kind) in times.into_iter().take(n) {
        if t.status == TimeStatus::Missing && !missing {
            continue;
        }
        let mut b = body.clone();
        b.insert("kind".into(), json!(kind));
        em.event(t, loc.clone(), kind, Value::Object(b), notes.clone())?;
    }
    Ok(())
}

/// A number, or a number written as text (Chromium writes 64-bit numbers so).
fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite() && f.abs() < 9e18)
                .map(|f| f as i64)
        }),
        _ => None,
    }
}

/// `a.b.c` of an object.
fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(v, |v, k| &v[k])
}

fn webkit(v: &Value, field: &'static str) -> TimeField {
    match int_of(v) {
        Some(n) => time(n, Enc::WebKit, field),
        None if v.is_null() => TimeField::missing("not in the file", field),
        None => time_of(&SqlValue::Text(v.to_string()), Enc::WebKit, field),
    }
}

fn millis(v: &Value, field: &'static str) -> TimeField {
    match int_of(v) {
        Some(n) => time(n, Enc::UnixMillis, field),
        None => TimeField::missing("not in the file", field),
    }
}

/// `last_used` was once seconds since 1970 as a floating-point number; since
/// then it is text, microseconds since 1601.
fn last_used(v: &Value) -> TimeField {
    const FIELD: &str = "content setting last_used";
    match v {
        Value::Number(n) if !n.is_i64() || n.as_i64().is_some_and(|i| i < 100_000_000_000) => {
            let us = n.as_f64().map(|f| (f * 1e6).round() as i64).unwrap_or(0);
            time(us, Enc::UnixMicros, FIELD)
        }
        _ => webkit(v, FIELD),
    }
}

fn copy(from: &Value, to: &mut Map<String, Value>, names: &[(&str, &str)]) {
    for (name, key) in names {
        let v = at(from, name);
        if !v.is_null() {
            to.insert((*key).into(), v.clone());
        }
    }
}

struct Out<'e, 'a, S: Sink> {
    em: &'e mut Emitter<'a, S>,
    profile: Value,
}

impl<S: Sink> Out<'_, '_, S> {
    fn put(
        &mut self,
        record: &'static str,
        path: String,
        mut body: Map<String, Value>,
        times: Vec<(TimeField, &'static str)>,
    ) -> io::Result<()> {
        self.em.stats.records += 1;
        body.insert("record".into(), json!(record));
        body.insert("profile".into(), self.profile.clone());
        let mut loc = Map::new();
        loc.insert("json_path".into(), json!(path));
        emit_times(self.em, loc, body, times)
    }
}

/// One of the JSON files.
pub fn decode_json<S: Sink>(
    kind: BrowserFile,
    data: &[u8],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    em.stats.format = match kind {
        BrowserFile::Preferences => "Chromium preferences (JSON)",
        BrowserFile::Bookmarks => "Chromium bookmarks (JSON)",
        BrowserFile::FirefoxLogins => "Firefox logins (JSON)",
        _ => "Firefox add-ons (JSON)",
    }
    .into();
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let v: Value = match serde_json::from_slice(data) {
        Ok(v) => v,
        Err(e) => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "browser.json",
                format!("the file is not complete JSON, so nothing in it is read: {e}"),
                None,
            );
        }
    };
    let mut out = Out {
        profile: profile_body(em.src),
        em,
    };
    match kind {
        BrowserFile::Preferences => preferences(&v, &mut out),
        BrowserFile::Bookmarks => bookmarks(&v, &mut out),
        BrowserFile::FirefoxLogins => logins(&v, &mut out),
        _ => addons(&v, &mut out),
    }
}

/// Single times in `Preferences`: the name, the event, what it says.
const TIMES: [(&str, &str, &str); 7] = [
    (
        "browser.last_clear_browsing_data_time",
        "browsing_data_cleared",
        "Browsing data was cleared",
    ),
    (
        "extensions.autoupdate.last_check",
        "extension_update_check",
        "Extensions were checked for updates",
    ),
    (
        "extensions.autoupdate.next_check",
        "extension_update_check",
        "Extensions are to be checked for updates again",
    ),
    (
        "profile.last_engagement_time",
        "profile_last_used",
        "The person last used a page in this profile",
    ),
    (
        "download.last_complete_time",
        "download_completed",
        "The last download finished",
    ),
    (
        "browser.time_of_last_normal_window_close",
        "browser_closed",
        "The last window was closed",
    ),
    (
        "signin.signedin_time",
        "browser_signed_in",
        "The browser was signed in to an account",
    ),
];

/// Opera keeps its own extensions under `opsettings`.
const EXTENSION_LISTS: [&str; 2] = ["settings", "opsettings"];

/// An extension that is only on the browser's blocklist, not in the profile:
/// Opera writes hundreds of them. They are counted, not put on the timeline.
fn blocked_only(e: &Value) -> bool {
    e.as_object().is_some_and(|m| {
        !m.is_empty()
            && m.keys()
                .all(|k| k == "blacklist_state" || k == "blocklist_state")
    })
}

/// `extensions/common/mojom/manifest.mojom` ManifestLocation.
const LOCATIONS: [&str; 11] = [
    "invalid",
    "internal",
    "external_preferences",
    "external_registry",
    "unpacked",
    "component",
    "external_preferences_download",
    "external_policy_download",
    "command_line",
    "external_policy",
    "external_component",
];

/// `chrome/browser/sessions/session_service_log.h` SessionServiceEventLogType.
const SESSION_EVENTS: [&str; 6] = [
    "started",
    "restored",
    "exited",
    "write_error",
    "restore_cancelled",
    "restore_started",
];

/// `components/content_settings/core/common/content_settings.h`.
const CONTENT_SETTINGS: [&str; 5] = ["default", "allow", "block", "ask", "session_only"];

fn preferences<S: Sink>(v: &Value, out: &mut Out<'_, '_, S>) -> io::Result<()> {
    // the profile itself
    let mut b = Map::new();
    copy(
        v,
        &mut b,
        &[
            ("profile.name", "profile_name"),
            ("profile.created_by_version", "created_by_version"),
            ("extensions.last_chrome_version", "last_browser_version"),
            ("profile.exit_type", "exit_type"),
            ("homepage", "home_page"),
            ("homepage_is_newtabpage", "home_page_is_new_tab"),
            ("session.startup_urls", "startup_urls"),
            ("session.restore_on_startup", "restore_on_startup"),
            ("download.default_directory", "download_folder"),
            ("savefile.default_directory", "save_folder"),
            ("selectfile.last_directory", "last_selected_folder"),
            ("proxy", "proxy"),
            (
                "default_search_provider_data.template_url_data.url",
                "search_url",
            ),
        ],
    );
    if let Some(a) = v["account_info"].as_array() {
        let l: Vec<Value> = a
            .iter()
            .map(|a| {
                let mut m = Map::new();
                copy(
                    a,
                    &mut m,
                    &[
                        ("email", "email"),
                        ("full_name", "name"),
                        ("gaia", "account_id"),
                        ("hd", "organization"),
                    ],
                );
                Value::Object(m)
            })
            .collect();
        if !l.is_empty() {
            b.insert("accounts".into(), json!(l));
        }
    }
    let blocked = EXTENSION_LISTS
        .iter()
        .flat_map(|l| object(&v["extensions"][*l]))
        .filter(|(_, e)| blocked_only(e))
        .count();
    if blocked > 0 {
        b.insert("extension_blocklist_entries".into(), json!(blocked));
    }
    if !b.is_empty() {
        let t = webkit(at(v, "profile.creation_time"), "profile.creation_time");
        out.put(
            "browser_profile",
            "profile".into(),
            b,
            vec![(t, "profile_created")],
        )?;
    }
    for (path, kind, message) in TIMES {
        let t = at(v, path);
        if !t.is_null() {
            let mut b = Map::new();
            b.insert("setting".into(), json!(path));
            b.insert("message".into(), json!(message));
            let t = webkit(t, path);
            // 0 and empty: it never happened
            if t.status != TimeStatus::Missing {
                out.put("browser_event", path.into(), b, vec![(t, kind)])?;
            }
        }
    }
    for (i, e) in array(at(v, "sessions.event_log")).iter().enumerate() {
        let mut b = Map::new();
        let name = e["type"]
            .as_u64()
            .and_then(|n| SESSION_EVENTS.get(n as usize));
        b.insert(
            "message".into(),
            json!(match name {
                Some(n) => format!("Browser session {}", n.replace('_', " ")),
                None => format!("Browser session event {}", e["type"]),
            }),
        );
        b.insert("session_event".into(), json!(name));
        copy(
            e,
            &mut b,
            &[
                ("type", "type"),
                ("crashed", "previous_session_crashed"),
                ("window_count", "windows"),
                ("tab_count", "tabs"),
                ("error_count", "errors"),
            ],
        );
        let t = webkit(&e["time"], "sessions.event_log time");
        out.put(
            "browser_session",
            format!("sessions.event_log[{i}]"),
            b,
            vec![(t, "browser_session")],
        )?;
    }
    for list in EXTENSION_LISTS {
        for (id, e) in object(&v["extensions"][list]) {
            if !blocked_only(e) {
                extension(list, id, e, out)?;
            }
        }
    }
    for (permission, sites) in object(at(v, "profile.content_settings.exceptions")) {
        for (pattern, e) in object(sites) {
            if e.is_object() {
                site_setting(permission, pattern, e, out)?;
            }
        }
    }
    Ok(())
}

fn array(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn object(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}

fn extension<S: Sink>(list: &str, id: &str, e: &Value, out: &mut Out<'_, '_, S>) -> io::Result<()> {
    let mut b = Map::new();
    b.insert("extension_id".into(), json!(id));
    copy(
        e,
        &mut b,
        &[
            ("manifest.name", "extension_name"),
            ("manifest.version", "version"),
            ("manifest.description", "description"),
            ("manifest.update_url", "update_url"),
            ("path", "path"),
            ("from_webstore", "from_web_store"),
            ("was_installed_by_default", "installed_by_default"),
            ("was_installed_by_oem", "installed_by_oem"),
            ("state", "state"),
            ("disable_reasons", "disable_reasons"),
            ("active_permissions.api", "permissions"),
            ("active_permissions.explicit_host", "host_permissions"),
            ("active_permissions.scriptable_host", "script_hosts"),
        ],
    );
    if let Some(n) = e["location"].as_u64() {
        b.insert("location".into(), json!(n));
        b.insert(
            "location_name".into(),
            json!(LOCATIONS.get(n as usize).copied()),
        );
    }
    let mut times = Vec::new();
    for (name, field, kind) in [
        (
            "first_install_time",
            "extension first_install_time",
            "extension_installed",
        ),
        (
            "install_time",
            "extension install_time",
            "extension_installed",
        ),
        (
            "last_update_time",
            "extension last_update_time",
            "extension_updated",
        ),
    ] {
        if !e[name].is_null() {
            times.push((webkit(&e[name], field), kind));
        }
    }
    if times.is_empty() {
        times.push((
            TimeField::missing("not in the file", "extension install_time"),
            "extension_installed",
        ));
    }
    out.put("extension", format!("extensions.{list}.{id}"), b, times)
}

fn site_setting<S: Sink>(
    permission: &str,
    pattern: &str,
    e: &Value,
    out: &mut Out<'_, '_, S>,
) -> io::Result<()> {
    let mut b = Map::new();
    b.insert("permission".into(), json!(permission));
    // the site, and the site it is shown in
    let (site, inside) = pattern.split_once(',').unwrap_or((pattern, ""));
    b.insert("site".into(), json!(site));
    if !matches!(inside, "" | "*") {
        b.insert("inside_site".into(), json!(inside));
    }
    let s = &e["setting"];
    b.insert("setting".into(), s.clone());
    if let Some(n) = s.as_u64() {
        b.insert(
            "setting_name".into(),
            json!(CONTENT_SETTINGS.get(n as usize)),
        );
    }
    copy(
        e,
        &mut b,
        &[
            ("last_visit", "last_visit"),
            ("expiration", "expiration"),
            ("model", "model"),
        ],
    );
    let mut times = Vec::new();
    if !e["last_used"].is_null() {
        times.push((last_used(&e["last_used"]), "site_permission_used"));
    }
    if !e["last_modified"].is_null() {
        times.push((
            webkit(&e["last_modified"], "content setting last_modified"),
            "site_permission_set",
        ));
    }
    for (name, field, kind) in [
        (
            "lastEngagementTime",
            "site_engagement lastEngagementTime",
            "site_used",
        ),
        (
            "lastMediaPlaybackTime",
            "media_engagement lastMediaPlaybackTime",
            "media_played",
        ),
    ] {
        if !s[name].is_null() {
            times.push((webkit(&s[name], field), kind));
        }
    }
    if times.is_empty() {
        times.push((
            TimeField::missing("not in the file", "content setting last_modified"),
            "site_permission_set",
        ));
    }
    out.put(
        "site_setting",
        format!("profile.content_settings.exceptions.{permission}[{pattern}]"),
        b,
        times,
    )
}

fn bookmarks<S: Sink>(v: &Value, out: &mut Out<'_, '_, S>) -> io::Result<()> {
    for (root, node) in object(&v["roots"]) {
        if node.is_object() {
            // the three top folders are made with the profile
            for (i, c) in array(&node["children"]).iter().enumerate() {
                let folder = node["name"].as_str().unwrap_or(root).to_string();
                bookmark(c, folder, format!("roots.{root}.children[{i}]"), out)?;
            }
        }
    }
    Ok(())
}

fn bookmark<S: Sink>(
    n: &Value,
    folder: String,
    path: String,
    out: &mut Out<'_, '_, S>,
) -> io::Result<()> {
    let mut b = Map::new();
    copy(
        n,
        &mut b,
        &[
            ("name", "title"),
            ("url", "url"),
            ("type", "type"),
            ("guid", "guid"),
            ("meta_info", "meta_info"),
        ],
    );
    b.insert("folder".into(), json!(folder));
    let is_folder = n["type"] == "folder";
    let times = if is_folder {
        vec![
            (
                webkit(&n["date_added"], "bookmark date_added"),
                "bookmark_added",
            ),
            (
                webkit(&n["date_modified"], "bookmark date_modified"),
                "bookmark_folder_modified",
            ),
        ]
    } else {
        vec![
            (
                webkit(&n["date_added"], "bookmark date_added"),
                "bookmark_added",
            ),
            (
                webkit(&n["date_last_used"], "bookmark date_last_used"),
                "bookmark_used",
            ),
        ]
    };
    let record = if is_folder {
        "bookmark_folder"
    } else {
        "bookmark"
    };
    out.put(record, path.clone(), b, times)?;
    let below = format!("{folder}/{}", n["name"].as_str().unwrap_or(""));
    for (i, c) in array(&n["children"]).iter().enumerate() {
        bookmark(c, below.clone(), format!("{path}.children[{i}]"), out)?;
    }
    Ok(())
}

fn logins<S: Sink>(v: &Value, out: &mut Out<'_, '_, S>) -> io::Result<()> {
    for (i, l) in array(&v["logins"]).iter().enumerate() {
        let mut b = Map::new();
        copy(
            l,
            &mut b,
            &[
                ("hostname", "origin"),
                ("httpRealm", "httpRealm"),
                ("formSubmitURL", "formActionOrigin"),
                ("usernameField", "usernameField"),
                ("passwordField", "passwordField"),
                ("timesUsed", "timesUsed"),
                ("guid", "guid"),
                ("encType", "encType"),
                ("deleted", "is_deleted"),
            ],
        );
        let times = vec![
            (
                millis(&l["timeCreated"], "logins timeCreated"),
                "login_saved",
            ),
            (
                millis(&l["timeLastUsed"], "logins timeLastUsed"),
                "login_used",
            ),
            (
                millis(&l["timePasswordChanged"], "logins timePasswordChanged"),
                "login_password_changed",
            ),
        ];
        out.put("login", format!("logins[{i}]"), b, times)?;
    }
    Ok(())
}

fn addons<S: Sink>(v: &Value, out: &mut Out<'_, '_, S>) -> io::Result<()> {
    for (i, a) in array(&v["addons"]).iter().enumerate() {
        let mut b = Map::new();
        copy(
            a,
            &mut b,
            &[
                ("id", "extension_id"),
                ("defaultLocale.name", "extension_name"),
                ("defaultLocale.description", "description"),
                ("defaultLocale.creator", "creator"),
                ("version", "version"),
                ("type", "type"),
                ("location", "location"),
                ("path", "path"),
                ("sourceURI", "source_url"),
                ("active", "active"),
                ("userDisabled", "disabled_by_user"),
                ("foreignInstall", "installed_from_outside"),
                ("signedState", "signed_state"),
                ("userPermissions.permissions", "permissions"),
                ("userPermissions.origins", "host_permissions"),
            ],
        );
        let times = vec![
            (
                millis(&a["installDate"], "extensions.json installDate"),
                "extension_installed",
            ),
            (
                millis(&a["updateDate"], "extensions.json updateDate"),
                "extension_updated",
            ),
        ];
        out.put("extension", format!("addons[{i}]"), b, times)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_content() {
        let j = br#"{"schemaVersion":35,"addons":[]}"#;
        assert_eq!(
            json_kind("p/extensions.json", j),
            Some(BrowserFile::FirefoxAddons)
        );
        // another program's file of the same name
        assert_eq!(json_kind("p/extensions.json", b"[{\"addons\":1}]"), None);
        assert_eq!(json_kind("p/other.json", j), None);
        assert_eq!(
            json_kind("Default/Preferences", b"{\"profile\":{}}"),
            Some(BrowserFile::Preferences)
        );
        assert_eq!(json_kind("etc/Preferences", b"<xml/>"), None);
    }

    #[test]
    fn both_forms_of_last_used() {
        let old = last_used(&json!(1479132770.588974));
        assert_eq!(old.value.as_deref(), Some("2016-11-14T14:12:50.5889740Z"));
        let new = last_used(&json!("13123606370588974"));
        assert_eq!(new.value.as_deref(), Some("2016-11-14T14:12:50.5889740Z"));
        assert_eq!(last_used(&json!("0")).status, TimeStatus::Missing);
    }

    #[test]
    fn numbers() {
        assert_eq!(int_of(&json!("13326281017746673")), Some(13326281017746673));
        assert_eq!(
            int_of(&json!(1.3442623498600758e16)),
            Some(13442623498600758)
        );
        assert_eq!(int_of(&json!("x")), None);
        assert_eq!(int_of(&json!(true)), None);
    }
}
