# Web pages visited and files downloaded

<!-- covers: chromium_history firefox_places firefox_downloads -->

Browsers keep the pages a user visited and the files they downloaded in a database: `History` in Chrome, Edge, Brave,
Vivaldi and Opera, `places.sqlite` in Firefox.

## What it tells you

- Each visit with its time, address, title, and the page it came from.
- How the user got there: `transition` says whether the address was typed, a link was followed, or the page came by
  itself.
- Each download: from where, to which file, when, and whether the browser warned about it.
- In Firefox also bookmarks.

Read with care:

- Private windows leave nothing here, and a user can clear the history. When that was is in the
  [preferences](browser-preferences.md) of Chromium browsers.
- With synchronisation, visits made on the user's other devices can be in the history too (`visit_source`).

## Where it comes from

The rows show Chrome's folder. Edge, Brave, Vivaldi and Chromium are alike, each under its own name, and Opera has targets of
its own.

<!-- targets: windows:browser.chromium_files[History]; windows:browser.firefox_files[places.sqlite]; linux:browser.chromium_profiles[History]; linux:browser.firefox[places.sqlite, downloads.sqlite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\History` | `06_Browser/<user>/Chrome/<profile>/History` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Mozilla\Firefox\Profiles\<profile>\places.sqlite` | `06_Browser/<user>/Firefox/<profile>/places.sqlite` | standard, full |
| `~/.config/google-chrome/<profile>/History` | `rootfs/home/<user>/.config/google-chrome/<profile>/History` | standard, full |
| `~/.mozilla/firefox/<profile>/places.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/places.sqlite` | standard, full |
| `~/.mozilla/firefox/<profile>/downloads.sqlite` | `rootfs/home/<user>/.mozilla/firefox/<profile>/downloads.sqlite` | standard, full |
<!-- /targets -->

pounce takes the write-ahead log (`-wal`) with each database. Forensicat reads the database alone and with the log,
and `sqlite_view` says which of the two a row is from.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_history`, `firefox_places` | `page_visited` | a page was visited |
| | `download_started`, `download_finished` | a file was downloaded |
| `firefox_places` | `bookmark_added`, `bookmark_modified`, `bookmark_annotation_added`, `bookmark_annotation_modified` | bookmarks and notes on them |
| `firefox_downloads` | `download_started`, `download_finished` | the same, in Firefox 25 and earlier |

## Example

<!-- example: browser -->
```sh
jq -r 'select(.chromium_history.kind? == "page_visited" and .chromium_history.title != "")
  | [.time.value, .chromium_history.title, .chromium_history.url] | join("  ") | .[:120]
  ' out/timeline.jsonl | uniq | tail -4
```

```text
2017-08-05T22:09:35.9404410Z  twitter colbert - Google Search  https://www.google.com/search?q=twitter+colbert&oq=twitte
2017-08-05T22:09:40.8613820Z  Stephen Colbert (@StephenAtHome) | Twitter  https://twitter.com/StephenAtHome?ref_src=twsr
2017-08-05T22:09:42.4253680Z  Stephen Colbert (@StephenAtHome) | Twitter  https://twitter.com/StephenAtHome?ref_src=twsr
2017-08-05T22:09:59.6740340Z  Stephen Colbert (@StephenAtHome) | Twitter  https://twitter.com/StephenAtHome?ref_src=twsr
```

<!-- example: browser -->
```sh
jq -r 'select(.chromium_history.kind? == "download_started")
  | [.time.value, .chromium_history.full_path // .chromium_history.target_path] | join("  ")
  ' out/timeline.jsonl | tail -4
```

```text
2018-01-21T14:08:51.8111230Z  /home/ubuntu/Downloads/plaso-20171231.1.win32.msi
2018-01-21T14:08:51.8111230Z  /home/ubuntu/Downloads/plaso-20171231.1.win32.msi
2018-01-21T14:09:27.2003980Z  /home/ubuntu/Downloads/plaso-20171231.1.win32.msi
2018-01-21T14:09:53.9003990Z  /home/ubuntu/Downloads/plaso-20171231.1.win32.msi
```

More: [browser.md](../browser.md).
