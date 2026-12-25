# Text typed into web forms

<!-- covers: chromium_autofill firefox_form_history -->

Browsers remember what was typed into the fields of web pages, to offer it the next time.

## What it tells you

- Names, addresses, search words and account names that were typed, how often, and when first and last.

Read with care: the name of the field is there, but not the page it was on.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Web Data]; windows:browser.firefox_files[formhistory.sqlite]; linux:browser.chromium_profiles[Web Data]; linux:browser.firefox[formhistory.sqlite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Web Data` | `06_Browser/<user>/Chrome/<profile>/Web Data` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\formhistory.sqlite` | `06_Browser/<user>/Firefox/<profile>/formhistory.sqlite` | standard, full |
| `~/.config/google-chrome/<profile>/Web Data` | `rootfs/home/<user>/.config/google-chrome/<profile>/Web Data` | standard, full |
| `~/.mozilla/firefox/<profile>/formhistory.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/formhistory.sqlite` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_autofill` | `autofill_created`, `autofill_last_used` | the text was typed first and last |
| `firefox_form_history` | `form_text_first_used`, `form_text_last_used` | the same |
| | `form_text_deleted` | an entry was deleted; what it was is gone |

## Example

<!-- example: browser -->
```sh
jq -r 'select(.chromium_autofill.kind? == "autofill_last_used")
  | [.time.value, .chromium_autofill.name, .chromium_autofill.value, .chromium_autofill.count]
  | join("  ")' out/timeline.jsonl | head -4
```

```text
2018-08-14T20:21:34.0000000Z  identifier  name@example.com  2
2018-08-17T19:35:51.0000000Z  repo  log2timeline/plaso  1
2018-08-20T21:38:08.0000000Z  q  timesketch  1
```

More: [browser.md](../browser.md), [browser-profile.md](../browser-profile.md).
