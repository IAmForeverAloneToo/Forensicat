# Logins saved in a browser

<!-- covers: chromium_logins firefox_logins -->

Browsers offer to save the user's logins.

## What it tells you

- For which sites a login is saved, since when, and when it was last used or changed. Whoever got into the account of the
  user could have taken these logins.
- Sites for which the user chose never to save one.

Forensicat **never writes a password**, encrypted or not. For Chromium browsers it writes the size of the stored password
(`password_value_bytes`) and the user name; Firefox encrypts the user name too, and it is left out.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Login Data, Login Data For Account]; windows:browser.firefox_files[logins.json, logins-backup.json, logins.db]; linux:browser.chromium_profiles[Login Data, Login Data For Account]; linux:browser.firefox[logins.json, logins-backup.json, logins.db] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Login Data` | `06_Browser/<user>/Chrome/<profile>/Login Data` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Login Data For Account` | `06_Browser/<user>/Chrome/<profile>/Login Data For Account` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\logins.json` | `06_Browser/<user>/Firefox/<profile>/logins.json` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\logins-backup.json` | `06_Browser/<user>/Firefox/<profile>/logins-backup.json` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\logins.db` | `06_Browser/<user>/Firefox/<profile>/logins.db` | standard, full |
| `~/.config/google-chrome/<profile>/Login Data` | `rootfs/home/<user>/.config/google-chrome/<profile>/Login Data` | standard, full |
| `~/.config/google-chrome/<profile>/Login Data For Account` | `rootfs/home/<user>/.config/google-chrome/<profile>/Login Data For Account` | standard, full |
| `~/.mozilla/firefox/<profile>/logins.json` | `rootfs/home/<user>/.mozilla/firefox/<profile>/logins.json` | standard, full |
| `~/.mozilla/firefox/<profile>/logins-backup.json` | `rootfs/home/<user>/.mozilla/firefox/<profile>/logins-backup.json` | standard, full |
| `~/.mozilla/firefox/<profile>/logins.db` | `rootfs/home/<user>/.mozilla/firefox/<profile>/logins.db` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike. The collection holds the files as they are, with the
encrypted passwords, so keep it safe.

## On the timeline

`source.artifact` is `chromium_logins` or `firefox_logins`.

| `kind` | When |
|---|---|
| `login_saved` | the login was saved |
| `login_never_save`, `login_save_dismissed` | the user did not want it saved |
| `login_used`, `login_filled_in` | it was used |
| `login_password_changed` | the saved password was changed |
| `login_received` | another person shared it |

## Example

<!-- example: bf -->
```sh
jq -r 'select(.chromium_logins)
  | [.time.value, .chromium_logins.kind, .chromium_logins.origin_url, .chromium_logins.username_value]
  | join("  ")' out/timeline.jsonl | head -4
```

```text
2023-07-19T10:52:57.2466650Z  login_saved  https://test.com/  username
2023-07-19T10:52:57.2466650Z  login_password_changed  https://test.com/  username
2023-07-19T12:46:01.4266990Z  login_saved  https://example.com/  username
2023-07-19T12:46:01.4266990Z  login_password_changed  https://example.com/  username
```

More: [browser-profile.md](../browser-profile.md).
