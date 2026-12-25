# The other files of a browser profile

Besides history, downloads, cookies and autofill ([browser.md](browser.md)), a browser's profile says
which tabs were open, what was typed into forms and the address bar, which sites have a saved login or
may use the camera, which extensions were installed, and what the page cache holds. Forensicat reads
these files of Chromium-family browsers (Chrome, Edge, Brave, Vivaldi, Opera, Chromium) and Firefox:

| Artifact | File | What it says |
|---|---|---|
| `chromium_logins` | `Login Data`, `Login Data For Account` | saved logins, and sites where the offer to save was refused |
| `chromium_preferences` | `Preferences`, `Secure Preferences` | the profile and its accounts, extensions, what sites were allowed, when the browser started and closed |
| `chromium_bookmarks` | `Bookmarks`, `Bookmarks.bak`, `AccountBookmarks` | bookmarks and folders, when added and last used |
| `chromium_sessions` | `Sessions\Session_*`, `Sessions\Tabs_*`; before that `Current` and `Last Session` and `Tabs` | pages of open tabs, tabs and windows closed |
| `chromium_cache` | `Cache\Cache_Data` | each address in the page cache, when it was fetched, and the response's headers |
| `chromium_shortcuts` | `Shortcuts` | text typed in the address bar and the suggestion chosen |
| `chromium_action_predictor` | `Network Action Predictor` | text typed in the address bar, by address (no time) |
| `chromium_top_sites` | `Top Sites` | the most visited sites (a time only in old versions) |
| `chromium_favicons` | `Favicons` | pages whose icon was stored |
| `chromium_media_history` | `Media History` (older versions) | video and audio played, with title and artist |
| `chromium_site_interactions` | `DIPS` | sites a person used, or that only redirected them |
| `edge_collections` | `Collections\collectionsSQLite` | Edge's collections and their items |
| `firefox_logins` | `logins.json`, `logins-backup.json`, `logins.db` | saved logins |
| `firefox_addons` | `extensions.json` | extensions |
| `firefox_session` | `sessionstore.jsonlz4`, `sessionstore-backups` | open and closed tabs, and when Firefox started |
| `firefox_cache` | `cache2\entries` | the same as `chromium_cache` |
| `firefox_form_history` | `formhistory.sqlite` | text typed into forms and the search bar |
| `firefox_permissions` | `permissions.sqlite` | what sites were allowed, and the sites a person used |
| `firefox_favicons` | `favicons.sqlite` | pages whose icon was stored |
| `firefox_content_prefs` | `content-prefs.sqlite` | per-site choices, such as zoom and the last upload folder |

The databases are recognised by their tables, whatever the file is called, and read like those in
[browser.md](browser.md): the file alone, and with its `-wal` or `-journal` applied on a copy, with
`sqlite_view` saying which of the two a row is from. The JSON files are recognised by name and content, and
the caches and session files by their signatures. The samples are in
[samples.md](samples.md#samples-of-the-other-browser-files).

Caches are taken only by pounce's full profile or with `--include browser_cache`; the rest by the standard
profile too.

## What is never written

No password, encrypted or not. A Chromium login has the length of its stored password
(`password_value_bytes`); a Firefox login leaves out both encrypted values. User names are written
where the browser keeps them readable, which Chromium does and Firefox does not. The content of cached
pages is not read, only its size.

## Times

One event per time a record has. Units are the browser's own: Chromium counts microseconds since 1601,
Firefox milliseconds or microseconds since 1970, and the caches of Firefox seconds.

| Artifact | `kind`: field | Source |
|---|---|---|
| `chromium_logins` | `login_saved` (`login_never_save` when the person chose "never"): `date_created`; `login_used`: `date_last_used`; `login_password_changed`: `date_password_modified`; `login_filled_in`: `date_last_filled`; `login_received`: `date_received` | [password_form.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/password_manager/core/browser/password_form.h) |
| | `login_save_dismissed`: `stats.update_time` | [statistics_table.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/password_manager/core/browser/password_store/statistics_table.cc) |
| `chromium_preferences` | `profile_created`: `profile.creation_time`; `browsing_data_cleared`, `browser_closed`, `profile_last_used`, `download_completed`, `browser_signed_in`, `extension_update_check`: the one setting named in `setting` | the setting's name |
| | `extension_installed`: `first_install_time`, or `install_time` before that; `extension_updated`: `last_update_time` | [extension_prefs.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/extensions/browser/extension_prefs.cc) |
| | `site_permission_set`: `last_modified`; `site_permission_used`: `last_used` | [content_settings_pref.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/content_settings/core/browser/content_settings_pref.cc) |
| | `site_used`: `lastEngagementTime`; `media_played`: `lastMediaPlaybackTime` | [site_engagement_score.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/site_engagement/content/site_engagement_score.cc), [media_engagement_score.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/chrome/browser/media/media_engagement_score.cc) |
| | `browser_session`: `sessions.event_log`, the last starts, exits and crashes | [session_service_log.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/chrome/browser/sessions/session_service_log.cc) |
| `chromium_bookmarks` | `bookmark_added`: `date_added`; `bookmark_used`: `date_last_used`; `bookmark_folder_modified`: `date_modified` | [bookmark_codec.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/bookmarks/browser/bookmark_codec.cc) |
| `chromium_sessions` | `page_opened`: the navigation's timestamp | [serialized_navigation_entry.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/sessions/core/serialized_navigation_entry.cc) |
| | `tab_closed`, `window_closed`, `tab_active` | [session_service_commands.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/sessions/core/session_service_commands.cc), [tab_restore_service_impl.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/sessions/core/tab_restore_service_impl.cc) |
| `chromium_cache` | `cache_response`: when the response came; `cache_entry_created`, `cache_entry_used`: the entry's own times, which only the block files and (the second) the SQL form have | [http_response_info.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/http/http_response_info.cc), [disk_format.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/disk_cache/blockfile/disk_format.h), [sql_persistent_store_queries.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/disk_cache/sql/sql_persistent_store_queries.h) |
| `chromium_shortcuts` | `address_bar_choice`: `last_access_time` | [shortcuts_database.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/omnibox/browser/shortcuts_database.cc) |
| `chromium_action_predictor` | none | [autocomplete_action_predictor_table.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/chrome/browser/predictors/autocomplete_action_predictor_table.cc) |
| `chromium_top_sites` | none now; `top_site_updated` from the older `thumbnails` table | [top_sites_database.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/history/core/browser/top_sites_database.cc) |
| `chromium_favicons` | `page_icon_updated`: `last_updated`; `page_icon_requested`: `last_requested`; the newest of the icon's sizes | [favicon_database.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/favicon/core/favicon_database.cc) |
| `chromium_site_interactions` | `site_used`, `site_signed_in`, `site_stored_data`, `site_redirected`, `site_opened_popup`: the first and the last of each, as columns of `bounces` and `popups` | [btm_database.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/content/browser/btm/btm_database.cc) |
| `chromium_media_history` | `media_played`: `last_updated_time_s`, seconds since 1601 | [media_history_playback_table.cc](https://chromium.googlesource.com/chromium/src/+/refs/tags/100.0.4896.60/chrome/browser/media/history/media_history_playback_table.cc) (removed since) |
| `edge_collections` | `collection_created`, `collection_modified`, `collection_item_added`, `collection_item_modified`; an item that is a page has its creation in seconds, the rest are milliseconds | [SQLECmd's map](https://github.com/EricZimmerman/SQLECmd/blob/f6898cfb1ea7ed5c747ffaddceac93b9b9126400/SQLMap/Maps/Windows_EdgeBrowser_Collections.smap); Edge's source is not public |
| `firefox_logins` | `login_saved`: `timeCreated`; `login_used`: `timeLastUsed`; `login_password_changed`: `timePasswordChanged` | [nsILoginMetaInfo.idl](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/components/passwordmgr/nsILoginMetaInfo.idl), [storage-rust.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/components/passwordmgr/storage-rust.sys.mjs) |
| `firefox_addons` | `extension_installed`: `installDate`; `extension_updated`: `updateDate` | [XPIDatabase.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/mozapps/extensions/internal/XPIDatabase.sys.mjs) |
| `firefox_session` | `tab_active`: `lastAccessed`; `tab_closed`, `window_closed`: `closedAt`; `browser_started`: `session.startTime`; `session_saved`: `session.lastUpdate` | [SessionStore.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/browser/components/sessionstore/SessionStore.sys.mjs) |
| `firefox_cache` | `cache_entry_fetched`, `cache_entry_modified`, `cache_entry_expires` | [CacheFileMetadata.cpp](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/netwerk/cache2/CacheFileMetadata.cpp) |
| `firefox_form_history` | `form_text_first_used`, `form_text_last_used`; `form_text_deleted`: what was deleted is gone, only when is kept | [FormHistory.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/components/satchel/FormHistory.sys.mjs) |
| `firefox_permissions` | `site_permission_set`: `modificationTime`; `site_used`: `lastInteractionTime` | [PermissionManager.cpp](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/extensions/permissions/PermissionManager.cpp) |
| `firefox_favicons` | `page_icon_expires`: `expire_ms`, a time ahead of the visit, not the visit | [nsPlacesTables.h](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/components/places/nsPlacesTables.h) |
| `firefox_content_prefs` | `site_preference_set`: `timestamp` | [ContentPrefService2.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/toolkit/components/contentprefs/ContentPrefService2.sys.mjs) |

Some of these need care when read as what a person did:

- A site's page icon or cache entry says that the browser loaded something from it, not that a person
  opened it: a page loads parts from many other sites.
- `site_redirected` is a site the browser passed through. The columns named `user_activation` and
  `user_interaction` are the ones about a person.
- Chromium keeps two extension lists. In `Secure Preferences` on Windows, in `Preferences` elsewhere; Opera's
  own are under `opsettings`, where hundreds of entries are its blocklist: those are counted in
  `extension_blocklist_entries`, not put on the timeline.
- Extensions with `location_name` `component` or `external_component` come with the browser.
- A tab's `tab_active` in some Chromium versions is a tick count from an unstated start. It is then written
  as `active_ticks_us`, without a time.
- Text in `chromium_shortcuts` and `chromium_action_predictor` is what was typed, often cut short, before the
  browser completed it.

## Sessions

A Chromium session file (`SNSS`) is a list of commands: a page opened, a tab moved, a tab closed. It
grows while the browser runs, so it holds pages the tab has left since. Forensicat writes one event per
page and time, the last written, with the tab's window, whether it was the page shown, the referrer and how
it was opened. Versions 1 and 3 are read. Version 5 is encrypted with a key the operating system keeps
([command_storage_backend.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/sessions/core/command_storage_backend.cc)), and is reported as `unsupported` with that reason.

Firefox writes its whole state as JSON, compressed with LZ4 behind `mozLz40` ([SessionFile.sys.mjs](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/browser/components/sessionstore/SessionFile.sys.mjs), [IOUtils.h](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/xpcom/ioutils/IOUtils.h)). The same tab
stands in several files (`recovery`, `previous`, `upgrade`), each with its own events. Firefox 162 can
encrypt these files, which then start with `mozEnc`, but does not unless
`browser.sessionstore.encryption.enabled` is set ([firefox.js](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/browser/app/profile/firefox.js)); an encrypted one is `unsupported` with that
reason.

## Caches

Chromium has three forms and picks one when it starts ([network_session_configurator.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/network_session_configurator/browser/network_session_configurator.cc)):

- **Block files** (`index`, `data_0` to `data_3`), the default on Windows. Entries are found through the index;
  the `data` files are then listed as read with it ([disk_format.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/disk_cache/blockfile/disk_format.h)).
- **Simple cache** (`<hash>_0`, [simple_entry_format.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/disk_cache/simple/simple_entry_format.h)), the default on Linux, macOS and Android.
- **SQL** (`sqldb0` and up, [sql_persistent_store_queries.h](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/net/disk_cache/sql/sql_persistent_store_queries.h)), behind a switch in the source; the Chrome 159 we ran on Linux used it.

Firefox's is `cache2`, one file per entry, its metadata at the end ([CacheFileMetadata.cpp](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/netwerk/cache2/CacheFileMetadata.cpp)). An expiration time of
4294967295 means none ([nsICacheEntry.idl](https://github.com/mozilla-firefox/firefox/blob/e23cd165345170b3e6c355b50937a8b0247c94d6/netwerk/cache2/nsICacheEntry.idl)) and gives no event. An entry encrypted by a newer Firefox is `unsupported`
with that reason.

## Verification

Run by `tools/browser-eval/run_profile.sh` on the 38 pinned public files and on profiles made up by
`tools/browser-eval/make_profile.py` (71 events in 17 files, for the formats no public sample was found of).
Every event of either side is in exactly one counted category; the ones that are not "same" are explained in
`tests/fixtures/browser-files-expected.json`.

| Against | What | Result |
|---|---|---|
| Plaso 20261027 | extensions, site settings and events of `Preferences`, both caches | 252 events the same; 2 cache keys Plaso leaves empty; 3 cache2 entries it cannot open or skips by name; 2 "never expires" it writes as a date in 2106 |
| Hindsight 2026.11 at commit `94245ad` (2026-12-23) | all it reads: 323 events of the public files, 38 of the made-up ones | the same; Hindsight has a row per icon where Forensicat has one per page, and does not read Firefox's old `moz_hosts` table |
| dissect.target 3.25.1 | logins and Firefox add-ons | 40 the same. It stops with an error at these Chromium extension lists, so those are compared with Hindsight |
| SQLECmd's published queries | page icons, Edge's collections | 12 the same |

Hindsight's release of 2026-12-07, which [browser.md](browser.md) is checked with, does not read session files
yet; the newer commit does.

- **Real browsers**: `tools/browser-eval/live_profile.py` starts a web server on the computer itself, drives a
  browser through it (pages, a form, a closed tab, audio), and writes down each step.
  `live_check.py` then wants every step on the timeline at its time. Run locally with Chrome 159 and
  Firefox 162 on Linux, and in CI with the runner's Chrome, Edge and Firefox on Windows, where the cache
  is in block files.
- **Independent read-back**: `tools/verify_output.py` finds each event's row, JSON value or file offset again with
  Python alone and compares the time; `tools/verify_exports.py` checks the exports.
- **Rust tests**: `tests/browser_files.rs` has every kind of file whole, cut short and with random bytes changed,
  and looks for a saved password in every output. `tests/browser_files_samples.rs` has exact counts for each
  public file.

## Not verified and not read

- Edge's collections have only been read from made-up databases. No public sample was found, and the format
  is known from SQLECmd's map alone.
- `Media History`, `Bookmarks`, `Shortcuts`, `Top Sites`, `Favicons`, `DIPS` and the simple cache have no public
  sample either. Chromium's own test databases and a real Chrome stand in where they have the file.
- Bookmarks in Chromium's encrypted form (`EncryptedBookmarks2`). Chrome 159 writes that beside the readable
  file, and has a later stage that deletes the readable one ([bookmark_features.cc](https://chromium.googlesource.com/chromium/src/+/320e043c27115e490236803d38a3bac84239eff5/components/bookmarks/common/bookmark_features.cc)). pounce collects both.
- Firefox's cache from before version 32 (`_CACHE_001_`), whose files are reported with that reason; Plaso
  reads it.
- The simple cache's index, further files of its entries (`<hash>_1`, `<hash>_s`), and block files without their
  index.
- `Local Storage`, `Session Storage`, `IndexedDB` and the other LevelDB stores; `DownloadMetadata`; Firefox's
  `bookmarkbackups`, `prefs.js`, `addons.json` and `webappsstore.sqlite`. All are collected and reported as
  `unsupported`.
- Times in `Preferences` that are only the browser's own housekeeping, such as its last update of a list.
- Deleted rows left in free pages.
