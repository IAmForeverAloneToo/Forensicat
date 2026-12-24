//! The other SQLite databases of a browser profile: Chromium's `Login Data`,
//! `Top Sites`, `Shortcuts`, `Favicons`, `Media History`, `Network Action
//! Predictor`, `DIPS` and the SQL form of its disk cache (`sqldb0` and so
//! on), Edge's Collections, and Firefox's `formhistory.sqlite`,
//! `permissions.sqlite`, `favicons.sqlite`, `content-prefs.sqlite` and
//! `logins.db`.
//!
//! Queries, views and events are those of [`crate::browser`]; the sources of
//! each column's meaning are in docs/browser-profile.md. No password is
//! written: a login has the length of its stored value only.

use serde_json::{json, Map, Value};

use crate::browser::winapps::labelled;
use crate::browser::{col, has, Enc, Query, Schema, Q};
use crate::export::row::{self, flatten, text_of, Row};
use crate::timefmt::TimeField;

pub const LOGINS: &str = "chromium_logins";
pub const TOP_SITES: &str = "chromium_top_sites";
pub const SHORTCUTS: &str = "chromium_shortcuts";
pub const FAVICONS: &str = "chromium_favicons";
pub const MEDIA_HISTORY: &str = "chromium_media_history";
pub const ACTION_PREDICTOR: &str = "chromium_action_predictor";
pub const SITE_INTERACTIONS: &str = "chromium_site_interactions";
pub const EDGE_COLLECTIONS: &str = "edge_collections";
pub const FORM_HISTORY: &str = "firefox_form_history";
pub const PERMISSIONS: &str = "firefox_permissions";
pub const FIREFOX_FAVICONS: &str = "firefox_favicons";
pub const CONTENT_PREFS: &str = "firefox_content_prefs";

/// The databases of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileDb {
    Logins,
    TopSites,
    Shortcuts,
    Favicons,
    MediaHistory,
    ActionPredictor,
    SiteInteractions,
    Collections,
    /// `Cache_Data/sqldb<N>`: the disk cache as a database.
    Cache,
    FormHistory,
    Permissions,
    FirefoxFavicons,
    ContentPrefs,
    /// `logins.db`, which newer versions of Firefox write.
    FirefoxLogins,
}

impl ProfileDb {
    pub fn artifact(self) -> &'static str {
        match self {
            ProfileDb::Logins => LOGINS,
            ProfileDb::TopSites => TOP_SITES,
            ProfileDb::Shortcuts => SHORTCUTS,
            ProfileDb::Favicons => FAVICONS,
            ProfileDb::MediaHistory => MEDIA_HISTORY,
            ProfileDb::ActionPredictor => ACTION_PREDICTOR,
            ProfileDb::SiteInteractions => SITE_INTERACTIONS,
            ProfileDb::Collections => EDGE_COLLECTIONS,
            ProfileDb::Cache => super::cache::CHROMIUM_CACHE,
            ProfileDb::FormHistory => FORM_HISTORY,
            ProfileDb::Permissions => PERMISSIONS,
            ProfileDb::FirefoxFavicons => FIREFOX_FAVICONS,
            ProfileDb::ContentPrefs => CONTENT_PREFS,
            ProfileDb::FirefoxLogins => super::files::FIREFOX_LOGINS,
        }
    }
}

pub fn identify(s: &Schema) -> Option<ProfileDb> {
    let t = |table: &str, cols: &[&str]| has(s, table, cols);
    if t(
        "logins",
        &[
            "origin_url",
            "username_value",
            "signon_realm",
            "date_created",
        ],
    ) {
        return Some(ProfileDb::Logins);
    }
    if t("top_sites", &["url", "url_rank", "title"])
        || t("thumbnails", &["url", "url_rank", "title", "last_updated"])
    {
        return Some(ProfileDb::TopSites);
    }
    if t(
        "omni_box_shortcuts",
        &["id", "text", "url", "last_access_time", "number_of_hits"],
    ) {
        return Some(ProfileDb::Shortcuts);
    }
    if t("icon_mapping", &["id", "page_url", "icon_id"])
        && t("favicons", &["id", "url"])
        && t("favicon_bitmaps", &["icon_id", "last_updated"])
    {
        return Some(ProfileDb::Favicons);
    }
    if t(
        "playback",
        &["id", "url", "watch_time_s", "last_updated_time_s"],
    ) {
        return Some(ProfileDb::MediaHistory);
    }
    if t(
        "network_action_predictor",
        &["user_text", "url", "number_of_hits", "number_of_misses"],
    ) {
        return Some(ProfileDb::ActionPredictor);
    }
    if t(
        "bounces",
        &["site", "first_bounce_time", "last_bounce_time"],
    ) {
        return Some(ProfileDb::SiteInteractions);
    }
    if t(
        "collections",
        &["id", "title", "date_created", "date_modified"],
    ) && t("items", &["id", "title", "date_created", "date_modified"])
    {
        return Some(ProfileDb::Collections);
    }
    if t(
        "resources",
        &[
            "res_id",
            "last_used",
            "cache_key",
            "head",
            "body_end",
            "doomed",
        ],
    ) && t("blobs", &["res_id", "blob"])
    {
        return Some(ProfileDb::Cache);
    }
    if t("moz_formhistory", &["id", "fieldname", "value"]) {
        return Some(ProfileDb::FormHistory);
    }
    if t("moz_perms", &["id", "origin", "type", "permission"])
        || t("moz_hosts", &["id", "host", "type", "permission"])
    {
        return Some(ProfileDb::Permissions);
    }
    if t("moz_icons", &["id", "icon_url", "expire_ms"])
        && t("moz_pages_w_icons", &["id", "page_url"])
        && t("moz_icons_to_pages", &["page_id", "icon_id"])
    {
        return Some(ProfileDb::FirefoxFavicons);
    }
    if t(
        "prefs",
        &["id", "groupID", "settingID", "value", "timestamp"],
    ) && t("groups", &["id", "name"])
        && t("settings", &["id", "name"])
    {
        return Some(ProfileDb::ContentPrefs);
    }
    if t(
        "loginsL",
        &["id", "origin", "timeCreated", "timePasswordChanged", "guid"],
    ) {
        return Some(ProfileDb::FirefoxLogins);
    }
    None
}

/// The bounce database's time columns (dips_database.cc over the years).
const SITE_TIMES: [(&str, &str); 12] = [
    ("first_user_interaction_time", "site_used"),
    ("last_user_interaction_time", "site_used"),
    ("first_user_activation_time", "site_used"),
    ("last_user_activation_time", "site_used"),
    ("first_web_authn_assertion_time", "site_signed_in"),
    ("last_web_authn_assertion_time", "site_signed_in"),
    ("first_site_storage_time", "site_stored_data"),
    ("last_site_storage_time", "site_stored_data"),
    ("first_stateful_bounce_time", "site_redirected"),
    ("last_stateful_bounce_time", "site_redirected"),
    ("first_bounce_time", "site_redirected"),
    ("last_bounce_time", "site_redirected"),
];

/// Every column of `table` in `names`, as it is called.
fn cols(mut q: Q, s: &Schema, table: &str, names: &[&str]) -> Q {
    for n in names {
        q = q.opt(s, table, n, n);
    }
    q
}

fn firefox_login(s: &Schema, table: &'static str) -> Query {
    cols(
        Q::new("login", table, table),
        s,
        table,
        &[
            "origin",
            "httpRealm",
            "formActionOrigin",
            "usernameField",
            "passwordField",
            "timesUsed",
            "timeCreated",
            "timeLastUsed",
            "timePasswordChanged",
            "guid",
            "is_deleted",
            "local_modified",
        ],
    )
    .t(
        "timeCreated",
        Enc::UnixMillis,
        "login_saved",
        "logins timeCreated",
    )
    .t(
        "timeLastUsed",
        Enc::UnixMillis,
        "login_used",
        "logins timeLastUsed",
    )
    .t(
        "timePasswordChanged",
        Enc::UnixMillis,
        "login_password_changed",
        "logins timePasswordChanged",
    )
    .q
}

pub fn queries(db: ProfileDb, s: &Schema) -> Vec<Query> {
    match db {
        ProfileDb::Logins => {
            let l = "logins";
            let mut q = cols(
                Q::new("login", l, l),
                s,
                l,
                &[
                    "origin_url",
                    "action_url",
                    "signon_realm",
                    "username_element",
                    "username_value",
                    "display_name",
                    "blacklisted_by_user",
                    "times_used",
                    "scheme",
                    "federation_url",
                    "sender_email",
                    "sender_name",
                    "date_created",
                    "date_last_used",
                    "date_password_modified",
                    "date_last_filled",
                    "date_received",
                ],
            );
            if col(s, l, "password_value") {
                q = q.c("length(logins.password_value)", "password_value_bytes");
            }
            q = q.t(
                "date_created",
                Enc::WebKit,
                "login_saved",
                "logins date_created",
            );
            for (c, kind, field) in [
                ("date_last_used", "login_used", "logins date_last_used"),
                (
                    "date_password_modified",
                    "login_password_changed",
                    "logins date_password_modified",
                ),
                (
                    "date_last_filled",
                    "login_filled_in",
                    "logins date_last_filled",
                ),
                ("date_received", "login_received", "logins date_received"),
            ] {
                if col(s, l, c) {
                    q = q.t(c, Enc::WebKit, kind, field);
                }
            }
            let mut out = vec![q.q];
            if has(
                s,
                "stats",
                &[
                    "origin_domain",
                    "username_value",
                    "dismissal_count",
                    "update_time",
                ],
            ) {
                out.push(
                    cols(
                        Q::new("save_offer_dismissed", "stats", "stats"),
                        s,
                        "stats",
                        &[
                            "origin_domain",
                            "username_value",
                            "dismissal_count",
                            "update_time",
                        ],
                    )
                    .t(
                        "update_time",
                        Enc::WebKit,
                        "login_save_dismissed",
                        "stats update_time",
                    )
                    .q,
                );
            }
            out
        }
        ProfileDb::TopSites if has(s, "top_sites", &["url"]) => vec![
            cols(
                Q::new("top_site", "top_sites", "top_sites"),
                s,
                "top_sites",
                &["url", "title", "url_rank", "redirects"],
            )
            .t("", Enc::WebKit, "top_site", "top_sites: no time")
            .q,
        ],
        ProfileDb::TopSites => {
            let mut q = cols(
                Q::new("top_site", "thumbnails", "thumbnails"),
                s,
                "thumbnails",
                &[
                    "url",
                    "title",
                    "url_rank",
                    "redirects",
                    "last_updated",
                    "last_forced",
                ],
            )
            .t(
                "last_updated",
                Enc::WebKit,
                "top_site_updated",
                "thumbnails last_updated",
            );
            if col(s, "thumbnails", "last_forced") {
                q = q.t(
                    "last_forced",
                    Enc::WebKit,
                    "top_site_updated",
                    "thumbnails last_forced",
                );
            }
            vec![q.q]
        }
        ProfileDb::Shortcuts => vec![
            cols(
                Q::new("shortcut", "omni_box_shortcuts", "omni_box_shortcuts"),
                s,
                "omni_box_shortcuts",
                &[
                    "text",
                    "fill_into_edit",
                    "url",
                    "contents",
                    "description",
                    "keyword",
                    "transition",
                    "type",
                    "document_type",
                    "number_of_hits",
                    "last_access_time",
                ],
            )
            .t(
                "last_access_time",
                Enc::WebKit,
                "address_bar_choice",
                "omni_box_shortcuts last_access_time",
            )
            .q,
        ],
        ProfileDb::Favicons => {
            let requested = col(s, "favicon_bitmaps", "last_requested");
            let times = |mut q: Q, icon: &str| {
                q = q.c(
                    &format!("(SELECT max(b.last_updated) FROM favicon_bitmaps AS b WHERE b.icon_id = {icon})"),
                    "last_updated",
                );
                if requested {
                    q = q.c(
                        &format!("(SELECT max(b.last_requested) FROM favicon_bitmaps AS b WHERE b.icon_id = {icon})"),
                        "last_requested",
                    );
                }
                q = q.t(
                    "last_updated",
                    Enc::WebKit,
                    "page_icon_updated",
                    "favicon_bitmaps last_updated",
                );
                if requested {
                    q = q.t(
                        "last_requested",
                        Enc::WebKit,
                        "page_icon_requested",
                        "favicon_bitmaps last_requested",
                    );
                }
                q.q
            };
            vec![
                times(
                    Q::new(
                        "page_icon",
                        "icon_mapping",
                        "icon_mapping LEFT JOIN favicons ON favicons.id = icon_mapping.icon_id",
                    )
                    .c("icon_mapping.page_url", "page_url")
                    .c("favicons.url", "icon_url"),
                    "icon_mapping.icon_id",
                ),
                times(
                    Q::new(
                        "icon_without_page",
                        "favicons",
                        "favicons JOIN (SELECT id AS lone FROM favicons EXCEPT \
                         SELECT icon_id FROM icon_mapping) AS l ON l.lone = favicons.id",
                    )
                    .c("favicons.url", "icon_url"),
                    "favicons.id",
                ),
            ]
        }
        ProfileDb::MediaHistory => {
            let p = "playback";
            let mut out = vec![
                cols(
                    Q::new("media_playback", p, p),
                    s,
                    p,
                    &[
                        "url",
                        "watch_time_s",
                        "has_video",
                        "has_audio",
                        "last_updated_time_s",
                    ],
                )
                .t(
                    "last_updated_time_s",
                    Enc::WebKitSeconds,
                    "media_played",
                    "playback last_updated_time_s",
                )
                .q,
            ];
            let p = "playbackSession";
            if has(s, p, &["url", "last_updated_time_s"]) {
                out.push(
                    cols(
                        Q::new("media_session", p, p),
                        s,
                        p,
                        &[
                            "url",
                            "title",
                            "artist",
                            "album",
                            "source_title",
                            "duration_ms",
                            "position_ms",
                            "last_updated_time_s",
                        ],
                    )
                    .t(
                        "last_updated_time_s",
                        Enc::WebKitSeconds,
                        "media_played",
                        "playbackSession last_updated_time_s",
                    )
                    .q,
                );
            }
            out
        }
        ProfileDb::ActionPredictor => vec![
            cols(
                Q::new(
                    "typed_text",
                    "network_action_predictor",
                    "network_action_predictor",
                ),
                s,
                "network_action_predictor",
                &["user_text", "url", "number_of_hits", "number_of_misses"],
            )
            .t(
                "",
                Enc::WebKit,
                "address_bar_text",
                "network_action_predictor: no time",
            )
            .q,
        ],
        ProfileDb::SiteInteractions => {
            let mut q = Q::new("site", "bounces", "bounces").c("bounces.site", "site");
            for (c, kind) in SITE_TIMES {
                if col(s, "bounces", c) {
                    q = q.opt(s, "bounces", c, c).t(c, Enc::WebKit, kind, c);
                }
            }
            let mut out = vec![q.q];
            if has(
                s,
                "popups",
                &["opener_site", "popup_site", "last_popup_time"],
            ) {
                out.push(
                    cols(
                        Q::new("popup", "popups", "popups"),
                        s,
                        "popups",
                        &[
                            "opener_site",
                            "popup_site",
                            "is_authentication_interaction",
                            "last_popup_time",
                        ],
                    )
                    .t(
                        "last_popup_time",
                        Enc::WebKit,
                        "site_opened_popup",
                        "popups last_popup_time",
                    )
                    .q,
                );
            }
            out
        }
        ProfileDb::Collections => {
            // An item that is a web page has its creation in seconds, the
            // others in milliseconds (SQLECmd's map of this database)
            let ms = |c: &str| {
                format!("CAST(CASE WHEN abs({c}) < 100000000000 THEN {c} * 1000 ELSE {c} END AS INTEGER)")
            };
            let make = |record, table: &'static str, names: &[&str], from: &str, parent: bool| {
                let mut q = cols(Q::new(record, table, from), s, table, names);
                if parent {
                    q = q.c("collections.title", "collection");
                }
                q.c(&ms(&format!("{table}.date_created")), "date_created_ms")
                    .c(&ms(&format!("{table}.date_modified")), "date_modified_ms")
            };
            let linked = has(
                s,
                "collections_items_relationship",
                &["item_id", "parent_id"],
            );
            vec![
                make(
                    "collection",
                    "collections",
                    &["title", "suggestion_url", "tag", "is_marked_for_deletion"],
                    "collections",
                    false,
                )
                .t("date_created_ms", Enc::UnixMillis, "collection_created", "collections date_created")
                .t("date_modified_ms", Enc::UnixMillis, "collection_modified", "collections date_modified")
                .q,
                make(
                    "collection_item",
                    "items",
                    &["title", "type", "source", "text_content", "tag", "favicon_url", "is_marked_for_deletion"],
                    if linked {
                        "items LEFT JOIN collections_items_relationship ON collections_items_relationship.item_id = items.id \
                         LEFT JOIN collections ON collections.id = collections_items_relationship.parent_id"
                    } else {
                        "items"
                    },
                    linked,
                )
                .utf8("source")
                .t("date_created_ms", Enc::UnixMillis, "collection_item_added", "items date_created")
                .t("date_modified_ms", Enc::UnixMillis, "collection_item_modified", "items date_modified")
                .q,
            ]
        }
        ProfileDb::Cache => vec![
            cols(
                Q::new("cache_entry", "resources", "resources"),
                s,
                "resources",
                &["cache_key", "last_used", "doomed", "bytes_usage"],
            )
            .c("resources.body_end", "body_bytes")
            .c("resources.head", "head")
            .hex("head")
            .t(
                "last_used",
                Enc::WebKit,
                "cache_entry_used",
                "resources last_used",
            )
            .q,
        ],
        ProfileDb::FormHistory => {
            let f = "moz_formhistory";
            let q = cols(
                Q::new("form_entry", f, f),
                s,
                f,
                &[
                    "fieldname",
                    "value",
                    "timesUsed",
                    "firstUsed",
                    "lastUsed",
                    "guid",
                ],
            );
            let mut out = vec![if col(s, f, "firstUsed") && col(s, f, "lastUsed") {
                q.t(
                    "firstUsed",
                    Enc::UnixMicros,
                    "form_text_first_used",
                    "moz_formhistory firstUsed",
                )
                .t(
                    "lastUsed",
                    Enc::UnixMicros,
                    "form_text_last_used",
                    "moz_formhistory lastUsed",
                )
                .q
            } else {
                q.t("", Enc::UnixMicros, "form_text", "moz_formhistory: no time")
                    .q
            }];
            let d = "moz_deleted_formhistory";
            if has(s, d, &["id", "timeDeleted", "guid"]) {
                out.push(
                    cols(
                        Q::new("deleted_form_entry", d, d),
                        s,
                        d,
                        &["guid", "timeDeleted"],
                    )
                    .t(
                        "timeDeleted",
                        Enc::UnixMicros,
                        "form_text_deleted",
                        "moz_deleted_formhistory timeDeleted",
                    )
                    .q,
                );
            }
            out
        }
        ProfileDb::Permissions => {
            let mut out = Vec::new();
            for (t, name) in [("moz_perms", "origin"), ("moz_hosts", "host")] {
                if !has(s, t, &["id", name, "type", "permission"]) {
                    continue;
                }
                let q = cols(
                    Q::new("site_permission", t, t),
                    s,
                    t,
                    &[
                        name,
                        "type",
                        "permission",
                        "expireType",
                        "expireTime",
                        "modificationTime",
                    ],
                );
                out.push(if col(s, t, "modificationTime") {
                    q.t(
                        "modificationTime",
                        Enc::UnixMillis,
                        "site_permission_set",
                        "permissions modificationTime",
                    )
                    .q
                } else {
                    q.t("", Enc::UnixMillis, "site_permission", "moz_hosts: no time")
                        .q
                });
            }
            let t = "moz_origin_interactions";
            if has(s, t, &["origin", "lastInteractionTime"]) {
                out.push(
                    cols(
                        Q::new("site_use", t, t),
                        s,
                        t,
                        &["origin", "lastInteractionTime"],
                    )
                    .t(
                        "lastInteractionTime",
                        Enc::UnixMillis,
                        "site_used",
                        "moz_origin_interactions lastInteractionTime",
                    )
                    .q,
                );
            }
            out
        }
        ProfileDb::FirefoxFavicons => {
            let of_page = "FROM moz_icons_to_pages AS m JOIN moz_icons AS i ON i.id = m.icon_id \
                           WHERE m.page_id = moz_pages_w_icons.id";
            vec![
                Q::new("page_icon", "moz_pages_w_icons", "moz_pages_w_icons")
                    .c("moz_pages_w_icons.page_url", "page_url")
                    .c(
                        &format!("(SELECT json_group_array(i.icon_url) {of_page})"),
                        "icon_urls",
                    )
                    .c(&format!("(SELECT max(i.expire_ms) {of_page})"), "expire_ms")
                    .t(
                        "expire_ms",
                        Enc::UnixMillis,
                        "page_icon_expires",
                        "moz_icons expire_ms",
                    )
                    .q,
                Q::new(
                    "icon_without_page",
                    "moz_icons",
                    "moz_icons JOIN (SELECT id AS lone FROM moz_icons EXCEPT \
                     SELECT icon_id FROM moz_icons_to_pages) AS l ON l.lone = moz_icons.id",
                )
                .c("moz_icons.icon_url", "icon_url")
                .c("moz_icons.expire_ms", "expire_ms")
                .t(
                    "expire_ms",
                    Enc::UnixMillis,
                    "page_icon_expires",
                    "moz_icons expire_ms",
                )
                .q,
            ]
        }
        ProfileDb::ContentPrefs => vec![
            Q::new(
                "site_preference",
                "prefs",
                "prefs LEFT JOIN groups ON groups.id = prefs.groupID \
             LEFT JOIN settings ON settings.id = prefs.settingID",
            )
            .c("groups.name", "site")
            .c("settings.name", "setting")
            .c("prefs.value", "value")
            .c("CAST(prefs.timestamp * 1000 AS INTEGER)", "timestamp_ms")
            .t(
                "timestamp_ms",
                Enc::UnixMillis,
                "site_preference_set",
                "prefs timestamp",
            )
            .q,
        ],
        ProfileDb::FirefoxLogins => {
            let mut out = vec![firefox_login(s, "loginsL")];
            if has(
                s,
                "loginsM",
                &["id", "origin", "timeCreated", "timePasswordChanged", "guid"],
            ) {
                out.push(firefox_login(s, "loginsM"));
            }
            out
        }
    }
}

/// `nsIPermissionManager.idl`, and 8 from `nsICookiePermission.idl`.
const PERMISSION_VALUES: [(i64, &str); 4] = [
    (1, "allow"),
    (2, "deny"),
    (3, "prompt"),
    (8, "allow for the session"),
];
const PERMISSION_EXPIRY: [&str; 5] = [
    "never",
    "session end",
    "at expireTime",
    "policy",
    "session end or tab closed",
];

pub fn enrich(db: ProfileDb, record: &str, body: &mut Map<String, Value>) {
    match (db, record) {
        (ProfileDb::Cache, _) => super::cache::sql_entry(body),
        (ProfileDb::Logins, "login") => {
            let never = body.get("blacklisted_by_user").and_then(Value::as_i64) == Some(1);
            body.insert("never_save".into(), json!(never));
        }
        (ProfileDb::Permissions, "site_permission") => {
            if let Some(v) = body.get("permission").and_then(Value::as_i64) {
                let n = PERMISSION_VALUES
                    .iter()
                    .find(|(k, _)| *k == v)
                    .map(|(_, n)| *n);
                body.insert("permission_name".into(), json!(n));
            }
            if let Some(v) = body.get("expireType").and_then(Value::as_u64) {
                body.insert(
                    "expiry_name".into(),
                    json!(PERMISSION_EXPIRY.get(v as usize)),
                );
            }
        }
        (ProfileDb::FirefoxFavicons, "page_icon") => {
            if let Some(Value::String(t)) = body.get("icon_urls") {
                if let Ok(a) = serde_json::from_str::<Value>(t) {
                    body.insert("icon_urls".into(), a);
                }
            }
        }
        _ => {}
    }
}

/// Times a record holds inside a column rather than in one of its own.
pub fn extra_times(db: ProfileDb, body: &Map<String, Value>) -> Vec<(TimeField, &'static str)> {
    match db {
        ProfileDb::Cache => super::cache::response_times(body),
        _ => Vec::new(),
    }
}

/// A `never save` choice is not a saved login.
pub fn kind(body: &Map<String, Value>, kind: &'static str) -> &'static str {
    if kind == "login_saved" && body.get("never_save") == Some(&json!(true)) {
        return "login_never_save";
    }
    kind
}

/// Whether [`row`] writes this artifact.
pub fn has_row(artifact: &str) -> bool {
    super::FILE_ARTIFACTS.contains(&artifact)
        || [
            LOGINS,
            TOP_SITES,
            SHORTCUTS,
            FAVICONS,
            MEDIA_HISTORY,
            ACTION_PREDICTOR,
            SITE_INTERACTIONS,
            EDGE_COLLECTIONS,
            FORM_HISTORY,
            PERMISSIONS,
            FIREFOX_FAVICONS,
            CONTENT_PREFS,
        ]
        .contains(&artifact)
}

/// l2tcsv's `sourcetype` and `type` for this module's artifacts and those of
/// [`super::files`], [`super::cache`] and [`super::sessions`].
pub fn row(artifact: &str, b: &Value, row: &mut Row) {
    let kind = b["kind"].as_str().unwrap_or("");
    row.source_short = "WEBHIST";
    row.source_long = match artifact {
        LOGINS => "Chrome Login Data",
        TOP_SITES => "Chrome Top Sites",
        SHORTCUTS => "Chrome Shortcuts",
        FAVICONS => "Chrome Favicons",
        MEDIA_HISTORY => "Chrome Media History",
        ACTION_PREDICTOR => "Chrome Network Action Predictor",
        SITE_INTERACTIONS => "Chrome Site Interactions",
        EDGE_COLLECTIONS => "Edge Collections",
        FORM_HISTORY => "Firefox Form History",
        PERMISSIONS => "Firefox Permissions",
        FIREFOX_FAVICONS => "Firefox Favicons",
        CONTENT_PREFS => "Firefox Site Preferences",
        super::cache::CHROMIUM_CACHE => "Chrome Cache",
        super::cache::FIREFOX_CACHE => "Firefox Cache",
        super::files::PREFERENCES => {
            row.source_short = "LOG";
            "Chrome Preferences"
        }
        super::files::BOOKMARKS => "Chrome Bookmarks",
        super::files::FIREFOX_LOGINS => "Firefox Logins",
        super::files::FIREFOX_ADDONS => "Firefox Add-ons",
        super::sessions::CHROMIUM_SESSIONS => "Chrome Session",
        _ => "Firefox Session",
    }
    .into();
    let d = match kind {
        "login_saved" | "login_never_save" | "collection_created" | "cache_entry_created" => {
            row::DESC_CREATION
        }
        "login_used"
        | "form_text_last_used"
        | "address_bar_choice"
        | "cache_entry_used"
        | "bookmark_used" => row::DESC_LAST_USED,
        "form_text_first_used" => "First Used Time",
        "login_password_changed"
        | "collection_modified"
        | "collection_item_modified"
        | "site_permission_set"
        | "site_preference_set"
        | "bookmark_folder_modified"
        | "cache_entry_modified" => row::DESC_MODIFICATION,
        "collection_item_added" | "bookmark_added" => row::DESC_ADDED,
        "form_text_deleted" => row::DESC_DELETED,
        "page_icon_expires" | "cache_entry_expires" => row::DESC_EXPIRATION,
        "page_icon_updated" | "top_site_updated" | "extension_updated" => row::DESC_LAST_UPDATED,
        "extension_installed" => "Time of installation",
        "site_permission_used" | "page_opened" | "tab_active" | "cache_entry_fetched" => {
            row::DESC_LAST_VISITED
        }
        _ => row::DESC_RECORDED,
    };
    row.descriptions = vec![d.into()];
    row.user = text_of(&b["profile"]["user"]);
    let what = [
        "page_url",
        "url",
        "origin_url",
        "origin",
        "host",
        "site",
        "opener_site",
        "origin_domain",
        "icon_url",
        "extension_name",
        "title",
        "fieldname",
        "message",
        "cache_key",
    ]
    .iter()
    .find_map(|k| text_of(&b[*k]).filter(|x| !x.is_empty()))
    .unwrap_or_default();
    row.short = format!("{}: {what}", kind.replace('_', " "));
    row.desc = format!(
        "{} {}",
        row.short,
        labelled(
            b,
            &[
                ("Title", "title"),
                ("User", "username_value"),
                ("Text", "text"),
                ("Typed", "user_text"),
                ("Field", "fieldname"),
                ("Value", "value"),
                ("Extension", "extension_id"),
                ("Path", "path"),
                ("Permission", "permission"),
                ("Type", "type"),
                ("Setting", "permission_name"),
                ("Folder", "folder"),
                ("Collection", "collection"),
                ("Status", "status"),
                ("Content type", "content_type"),
                ("Size", "body_bytes"),
                ("Tab", "tab_id"),
            ],
        )
    )
    .trim_end()
    .to_string();
    row.label = row.short.clone();
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}
