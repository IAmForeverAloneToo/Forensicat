# What sites were allowed, and what a browser's settings say

<!-- covers: chromium_preferences chromium_site_interactions firefox_permissions firefox_content_prefs -->

The settings of a browser profile have many times in them.

## What it tells you

- Which sites may show notifications or use the camera, the microphone or the location, and since when. Notifications that a
  user allowed are often where fake warnings come from.
- When the profile was made, the browser was last closed, and **the browsing data was cleared**.
- Which account the browser was signed in to.
- Sites the user did something on, as opposed to those the browser only passed through.

Read with care: `site_redirected` is a site that only sent the browser on.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Preferences, Secure Preferences, DIPS]; windows:browser.firefox_files[permissions.sqlite, content-prefs.sqlite]; linux:browser.chromium_profiles[Preferences, Secure Preferences, DIPS]; linux:browser.firefox[permissions.sqlite, content-prefs.sqlite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Preferences` | `06_Browser/<user>/Chrome/<profile>/Preferences` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Secure Preferences` | `06_Browser/<user>/Chrome/<profile>/Secure Preferences` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\DIPS` | `06_Browser/<user>/Chrome/<profile>/DIPS` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\permissions.sqlite` | `06_Browser/<user>/Firefox/<profile>/permissions.sqlite` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\content-prefs.sqlite` | `06_Browser/<user>/Firefox/<profile>/content-prefs.sqlite` | standard, full |
| `~/.config/google-chrome/<profile>/Preferences` | `rootfs/home/<user>/.config/google-chrome/<profile>/Preferences` | standard, full |
| `~/.config/google-chrome/<profile>/Secure Preferences` | `rootfs/home/<user>/.config/google-chrome/<profile>/Secure Preferences` | standard, full |
| `~/.config/google-chrome/<profile>/DIPS` | `rootfs/home/<user>/.config/google-chrome/<profile>/DIPS` | standard, full |
| `~/.mozilla/firefox/<profile>/permissions.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/permissions.sqlite` | standard, full |
| `~/.mozilla/firefox/<profile>/content-prefs.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/content-prefs.sqlite` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_preferences` | `profile_created`, `profile_last_used`, `browser_session`, `browser_closed`, `browser_signed_in` | the profile and the browser |
| | `browsing_data_cleared` | the user cleared the history, the cache or other data |
| | `site_permission_set`, `site_permission_used`, `site_used` | what a site was allowed, and that the user used it |
| | `download_completed` | the last download ended |
| | `extension_installed`, `extension_updated`, `extension_update_check` | [extensions](browser-extensions.md) |
| `chromium_site_interactions` | `site_used`, `site_signed_in`, `site_opened_popup`, `site_stored_data`, `site_redirected` | the first and the last time of each |
| `firefox_permissions` | `site_permission_set`, `site_used` | what a site was allowed |
| `firefox_content_prefs` | `site_preference_set` | a choice for one site, such as the zoom or the folder of the last upload |

## Example

<!-- example: bf -->
```sh
jq -r '.time.value as $time | .chromium_preferences | objects
  | select($time and (.kind | IN("profile_created", "browsing_data_cleared", "site_permission_set")))
  | [$time, .kind, .site // .setting, .permission] | join("  ")
  ' out/timeline.jsonl | head -5
```

```text
2016-06-08T16:17:47.4537660Z  browsing_data_cleared  browser.last_clear_browsing_data_time
2021-01-15T10:54:26.7509090Z  profile_created
2022-11-24T15:17:22.4735110Z  site_permission_set  https://www.google-analytics.com:443  trackers_data
2022-11-24T15:17:22.5259880Z  site_permission_set  https://region1.google-analytics.com:443  trackers_data
2022-11-24T15:17:22.5406140Z  site_permission_set  https://ad.doubleclick.net:443  trackers_data
```

More: [browser-profile.md](../browser-profile.md).
