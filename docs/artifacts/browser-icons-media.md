# Page icons, and video and sound that was played

<!-- covers: chromium_favicons firefox_favicons chromium_media_history -->

## What it tells you

- Pages whose icon the browser stored. The icons can outlast a cleared history.
- In older Chromium versions, the video and sound a user played, with title, artist and how far.

Read with care: that an icon was stored says that the browser loaded it, not that the user opened the page. Firefox has only the time
at which the icon runs out, which is after the visit.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Favicons, Media History]; windows:browser.firefox_files[favicons.sqlite]; linux:browser.chromium_profiles[Favicons, Media History]; linux:browser.firefox[favicons.sqlite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Favicons` | `06_Browser/<user>/Chrome/<profile>/Favicons` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Media History` | `06_Browser/<user>/Chrome/<profile>/Media History` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\favicons.sqlite` | `06_Browser/<user>/Firefox/<profile>/favicons.sqlite` | standard, full |
| `~/.config/google-chrome/<profile>/Favicons` | `rootfs/home/<user>/.config/google-chrome/<profile>/Favicons` | standard, full |
| `~/.config/google-chrome/<profile>/Media History` | `rootfs/home/<user>/.config/google-chrome/<profile>/Media History` | standard, full |
| `~/.mozilla/firefox/<profile>/favicons.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/favicons.sqlite` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_favicons` | `page_icon_updated`, `page_icon_requested` | the icon was stored, and last asked for |
| `firefox_favicons` | `page_icon_expires` | the icon runs out, a time ahead |
| `chromium_media_history` | `media_played` | video or sound was played |

## Example

From a made-up profile:

<!-- example: madebrowser -->
```sh
jq -r '.time.value as $time | (.chromium_favicons, .chromium_media_history) | objects
  | [$time, .kind, .page_url // .url, .title] | join("  ")' out/timeline.jsonl | head -4
```

```text
2026-03-01T11:00:00.0000000Z  page_icon_updated  http://google.com/
2026-03-01T11:00:00.0000000Z  page_icon_updated  http://www.google.com/
2026-03-01T12:00:00.0000000Z  page_icon_updated  http://www.google.com/
2026-03-01T13:00:00.0000000Z  page_icon_updated  http://yahoo.com/
```

More: [browser-profile.md](../browser-profile.md).
