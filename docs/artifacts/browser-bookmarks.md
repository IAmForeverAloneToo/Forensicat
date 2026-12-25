# Bookmarks and Edge's collections

<!-- covers: chromium_bookmarks edge_collections -->

## What it tells you

- Pages the user saved, when, and when they last opened them from there.
- In Edge also collections: pages, notes and pictures put together by the user.

## Where it comes from

<!-- targets: windows:browser.chromium_files[Bookmarks, Bookmarks.bak, AccountBookmarks, Collections/collectionsSQLite]; linux:browser.chromium_profiles[Bookmarks, Bookmarks.bak, AccountBookmarks, Collections/collectionsSQLite] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Bookmarks` | `06_Browser/<user>/Chrome/<profile>/Bookmarks` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Bookmarks.bak` | `06_Browser/<user>/Chrome/<profile>/Bookmarks.bak` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\AccountBookmarks` | `06_Browser/<user>/Chrome/<profile>/AccountBookmarks` | standard, full |
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Collections\collectionsSQLite` | `06_Browser/<user>/Chrome/<profile>/Collections/collectionsSQLite` | standard, full |
| `~/.config/google-chrome/<profile>/Bookmarks` | `rootfs/home/<user>/.config/google-chrome/<profile>/Bookmarks` | standard, full |
| `~/.config/google-chrome/<profile>/Bookmarks.bak` | `rootfs/home/<user>/.config/google-chrome/<profile>/Bookmarks.bak` | standard, full |
| `~/.config/google-chrome/<profile>/AccountBookmarks` | `rootfs/home/<user>/.config/google-chrome/<profile>/AccountBookmarks` | standard, full |
| `~/.config/google-chrome/<profile>/Collections/collectionsSQLite` | `rootfs/home/<user>/.config/google-chrome/<profile>/Collections/collectionsSQLite` | standard, full |
<!-- /targets -->

The rows show Chrome's folder; the other Chromium browsers are alike. Firefox's bookmarks are in its
[history database](browser-history.md).

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_bookmarks` | `bookmark_added`, `bookmark_used` | a bookmark was made, and last opened |
| | `bookmark_folder_modified` | a folder of bookmarks was changed |
| `edge_collections` | `collection_created`, `collection_modified` | a collection was made or changed |
| | `collection_item_added`, `collection_item_modified` | an item was added or changed |

## Example

From a made-up profile:

<!-- example: madebrowser -->
```sh
jq -r 'select(.chromium_bookmarks) | .time.value as $time | .chromium_bookmarks
  | [$time, .kind, .title, .url] | join("  ")' out/timeline.jsonl | tail -4
```

```text
2026-03-04T02:15:00.2500000Z  bookmark_folder_modified  Bank
2026-03-04T02:15:00.2500000Z  bookmark_added  Log in  https://bank.example/
2026-03-04T03:15:00.2500000Z  bookmark_added  News  https://news.example/
2026-03-04T04:15:00.2500000Z  bookmark_used  News  https://news.example/
```

More: [browser-profile.md](../browser-profile.md).
