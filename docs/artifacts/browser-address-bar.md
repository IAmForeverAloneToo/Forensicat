# Text typed in the address bar

<!-- covers: chromium_shortcuts chromium_action_predictor chromium_top_sites -->

Chromium browsers learn from what is typed in the address bar, to complete it the next time.

## What it tells you

- What the user typed, often only its beginning, and which address they then chose.
- The most visited sites.

Read with care: these files are not cleared or filled together with the history, so they can name pages that the history no
longer has.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Shortcuts, Network Action Predictor, Top Sites]; linux:browser.chromium_profiles[Shortcuts, Network Action Predictor, Top Sites] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Shortcuts` | `06_Browser/<user>/Chrome/<profile>/Shortcuts` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Network Action Predictor` | `06_Browser/<user>/Chrome/<profile>/Network Action Predictor` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Top Sites` | `06_Browser/<user>/Chrome/<profile>/Top Sites` | standard, full |
| `~/.config/google-chrome/<profile>/Shortcuts` | `rootfs/home/<user>/.config/google-chrome/<profile>/Shortcuts` | standard, full |
| `~/.config/google-chrome/<profile>/Network Action Predictor` | `rootfs/home/<user>/.config/google-chrome/<profile>/Network Action Predictor` | standard, full |
| `~/.config/google-chrome/<profile>/Top Sites` | `rootfs/home/<user>/.config/google-chrome/<profile>/Top Sites` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_shortcuts` | `address_bar_choice` | the suggestion was last chosen |
| `chromium_action_predictor` | `address_bar_text` | no time |
| `chromium_top_sites` | `top_site` | no time; older versions have one (`top_site_updated`) |

## Example

From a made-up profile:

<!-- example: madebrowser -->
```sh
jq -r '.time.value as $time
  | (.chromium_shortcuts, .chromium_action_predictor) | objects
  | [$time // "no time", .kind, (.text // .user_text), .url] | join("  ")' out/timeline.jsonl
```

```text
2013-09-20T23:43:21.8061790Z  address_bar_choice  sha  http://shacknews.com/
2013-09-21T00:28:21.4135410Z  address_bar_choice  shacknews.com  http://shacknews.com/
2013-09-24T00:38:36.6133680Z  address_bar_choice  shacknews  http://shacknews.com/
2013-10-04T23:05:59.1339980Z  address_bar_choice  echo echo  chrome-extension://cedabbhfglmiikkmdgcpjdkocfcmbkee/?q=echo
2013-10-05T02:23:43.8017690Z  address_bar_choice  echo  chrome-extension://cedabbhfglmiikkmdgcpjdkocfcmbkee/?q=frobber
2014-02-11T06:08:55.6142550Z  address_bar_choice  yahoo.com other keyword  http://search.yahoo.com/search?ei=UTF-8&fr=crmas&p=other+keyword
2014-02-11T06:37:09.9664190Z  address_bar_choice  rdt  http://www.reddit.com/
2026-03-01T09:00:00.1234560Z  address_bar_choice  fcat  https://intranet.example/wiki
no time  address_bar_text  in  https://intranet.example/
no time  address_bar_text  int  https://intranet.example/
```

More: [browser-profile.md](../browser-profile.md).
