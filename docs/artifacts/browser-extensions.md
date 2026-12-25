# Browser extensions

<!-- covers: chromium_extension_activity firefox_addons -->

An extension can read and change every page a user opens, so a bad one can take passwords and sessions.

## What it tells you

- Which extensions were installed, when, in which version and from where, and what they may do.
- Seldom, in a Chromium profile with the activity log turned on, each call an extension made.

Read with care: extensions with `location_name` `component` or `external_component` come with the browser.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Preferences, Secure Preferences]; windows:browser.firefox_files[extensions.json]; linux:browser.chromium_profiles[Preferences, Secure Preferences]; linux:browser.firefox[extensions.json] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Preferences` | `06_Browser/<user>/Chrome/<profile>/Preferences` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Secure Preferences` | `06_Browser/<user>/Chrome/<profile>/Secure Preferences` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\extensions.json` | `06_Browser/<user>/Firefox/<profile>/extensions.json` | standard, full |
| `~/.config/google-chrome/<profile>/Preferences` | `rootfs/home/<user>/.config/google-chrome/<profile>/Preferences` | standard, full |
| `~/.config/google-chrome/<profile>/Secure Preferences` | `rootfs/home/<user>/.config/google-chrome/<profile>/Secure Preferences` | standard, full |
| `~/.mozilla/firefox/<profile>/extensions.json` | `rootfs/home/<user>/.mozilla/firefox/<profile>/extensions.json` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike. In Chromium browsers the list of extensions is a part of
the [preferences](browser-preferences.md). pounce does not take the activity log.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_preferences` | `extension_installed`, `extension_updated` | an extension was installed or updated |
| `firefox_addons` | `extension_installed`, `extension_updated` | the same |
| `chromium_extension_activity` | `extension_activity` | an extension did something |

## Example

<!-- example: bf -->
```sh
jq -r 'select(.chromium_preferences.kind? == "extension_installed" and .time.value)
  | .time.value as $time | .chromium_preferences | select(.location_name == "internal")
  | [$time, .extension_name, .version, .from_web_store] | join("  ")
  ' out/timeline.jsonl | tail -4
```

```text
2026-03-17T09:25:29.0718090Z  opera-startpage-special  0.1.68  true
2026-03-17T09:25:29.3335550Z  Opera AI  9.23.0.3  true
2026-03-17T10:26:51.9633120Z  Google Keep Chrome Extension  4.26111.988.1  true
2026-03-17T12:57:46.8988130Z  NewTab. Search  2.0.0.0  true
```

More: [browser-profile.md](../browser-profile.md).
