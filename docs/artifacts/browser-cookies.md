# Cookies

<!-- covers: chromium_cookies firefox_cookies -->

A cookie is a small text a web site leaves in the browser to know it again.

## What it tells you

- That the browser had contact with a site, first and last, also when the history was cleared.
- With which sites a user was probably signed in, from the names of the cookies.

Read with care:

- Pages load parts from other sites, which leave cookies too. A cookie is no proof that the user opened the site.
- Chromium browsers encrypt the values. Forensicat writes only their size. **Firefox's values are readable and are in the
  timeline**, and one of an open session can let someone in. Treat the output like the evidence.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Network/Cookies, Cookies]; windows:browser.firefox_files[cookies.sqlite]; linux:browser.chromium_profiles[Network/Cookies, Cookies]; linux:browser.firefox[cookies.sqlite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Network\Cookies` | `06_Browser/<user>/Chrome/<profile>/Network/Cookies` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Cookies` | `06_Browser/<user>/Chrome/<profile>/Cookies` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\cookies.sqlite` | `06_Browser/<user>/Firefox/<profile>/cookies.sqlite` | standard, full |
| `~/.config/google-chrome/<profile>/Network/Cookies` | `rootfs/home/<user>/.config/google-chrome/<profile>/Network/Cookies` | standard, full |
| `~/.config/google-chrome/<profile>/Cookies` | `rootfs/home/<user>/.config/google-chrome/<profile>/Cookies` | standard, full |
| `~/.mozilla/firefox/<profile>/cookies.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/cookies.sqlite` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

`source.artifact` is `chromium_cookies` or `firefox_cookies`.

| `kind` | When |
|---|---|
| `cookie_created` | the site set the cookie |
| `cookie_last_accessed` | it was last sent |
| `cookie_expires` | it runs out, a time ahead |
| `cookie_last_updated` | it was last changed, in newer versions |

## Example

<!-- example: browser -->
```sh
jq -r 'select(.chromium_cookies.kind? == "cookie_created")
  | [.time.value, .chromium_cookies.host_key, .chromium_cookies.name] | join("  ")
  ' out/timeline.jsonl | tail -4
```

```text
2018-08-14T15:06:20.5849290Z  .twitter.com  guest_id
2018-08-14T15:06:30.0747400Z  .twitter.com  dnt
2018-08-17T19:26:28.2995310Z  projects.fivethirtyeight.com  repeatUser
2018-08-20T17:19:53.1342910Z  .fbi.gov  __cfduid
```

More: [browser.md](../browser.md).
