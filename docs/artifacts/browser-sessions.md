# Tabs that were open, and closed

<!-- covers: chromium_sessions firefox_session -->

Browsers save the open tabs and windows, to bring them back after a crash or a restart.

## What it tells you

- Which pages were open, in which window and tab, and which were closed shortly before.
- The pages each tab had before.

Read with care:

- Version 5 of the Chromium files is encrypted. Forensicat reports such files as `unsupported`, with that reason.
- Firefox keeps the same tab in several files, and each of them has its own events.

## Where it comes from

<!-- targets: windows:browser.chromium_dirs[Sessions]; windows:browser.firefox_files[sessionstore.jsonlz4, sessionstore-backups/recovery.jsonlz4, sessionstore-backups/previous.jsonlz4]; linux:browser.chromium_profiles[Sessions/*]; linux:browser.firefox[sessionstore.jsonlz4, sessionstore-backups/*.*lz4*] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Sessions` | `06_Browser/<user>/Chrome/<profile>/Sessions` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\sessionstore.jsonlz4` | `06_Browser/<user>/Firefox/<profile>/sessionstore.jsonlz4` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\sessionstore-backups\recovery.jsonlz4` | `06_Browser/<user>/Firefox/<profile>/sessionstore-backups/recovery.jsonlz4` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\sessionstore-backups\previous.jsonlz4` | `06_Browser/<user>/Firefox/<profile>/sessionstore-backups/previous.jsonlz4` | standard, full |
| `~/.config/google-chrome/<profile>/Sessions/*` | `rootfs/home/<user>/.config/google-chrome/<profile>/Sessions/*` | standard, full |
| `~/.mozilla/firefox/<profile>/sessionstore.jsonlz4` | `rootfs/home/<user>/.mozilla/firefox/<profile>/sessionstore.jsonlz4` | standard, full |
| `~/.mozilla/firefox/<profile>/sessionstore-backups/*.*lz4*` | `rootfs/home/<user>/.mozilla/firefox/<profile>/sessionstore-backups/*.*lz4*` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

`source.artifact` is `chromium_sessions` or `firefox_session`.

| `kind` | When |
|---|---|
| `page_opened` | a page was opened in a tab |
| `tab_active` | the tab was last in front |
| `tab_closed`, `window_closed` | it was closed |
| `browser_started`, `session_saved` | Firefox was started, and wrote this file |

## Example

From a made-up profile:

<!-- example: madebrowser -->
```sh
jq -r '.time.value as $time | .chromium_sessions | objects
  | [$time, .kind, .title, .url] | join("  ")' out/timeline.jsonl | sed -n 2,6p
```

```text
2026-03-06T01:00:00.0000000Z  page_opened  Wiki  https://intranet.example/wiki
2026-03-06T02:00:00.0000000Z  page_opened  Bank  https://bank.example/
2026-03-06T02:00:00.0000000Z  tab_active  Bank  https://bank.example/
2026-03-06T03:00:00.0000000Z  tab_closed  Bank  https://bank.example/
2026-03-06T04:00:00.0000000Z  window_closed
```

More: [browser-profile.md](../browser-profile.md#sessions).
