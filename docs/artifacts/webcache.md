# Internet Explorer, old Edge and Explorer: WebCache

<!-- covers: webcache -->

`WebCacheV01.dat` holds the history, cache, cookies and downloads of Internet Explorer and the old
Edge, and of other programs that use Windows' own web functions.

## What it tells you

- Web pages opened with these browsers.
- **Local files too**: Explorer writes files the user opened as `file:///` addresses into the history.
- Addresses that other programs fetched through Windows, malware among them.

Read with care: the containers `Content` and `Cookies` are what was loaded, which includes parts of pages the user
never chose to open. The container `History` is about visits.

## Where it comes from

<!-- targets: windows:browser.webcache -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\WebCache` | `06_Browser/<user>/WebCache` | standard, full |
<!-- /targets -->

The database is in use while the user is signed in. Its newest entries are in the transaction logs beside it, which
Forensicat applies on a copy ([ese-logs.md](../ese-logs.md)).

## On the timeline

`source.artifact` is `webcache`. `record` says from which table a row is, `container_name` from which
container, and `event` which of its times it is.

| `event` | When |
|---|---|
| `AccessedTime`, `LastAccessTime`, `AccessTime`, `LastTimeUsed` | last used |
| `CreationTime`, `ModifiedTime`, `LastModified` | the entry was made, or its content changed |
| `SyncTime`, `LastScavengeTime` | upkeep by Windows |
| `ExpiryTime`, `Expires` | when the entry runs out, a time ahead |

## Example

<!-- example: winactdt -->
```sh
jq -r '.time.value as $time | .webcache | objects
  | select(.container_name == "History" and .event == "AccessedTime")
  | [$time, .columns.Url] | join("  ") | .[:110]' out/timeline.jsonl | head -5
```

```text
2023-02-24T13:26:13.0846786Z  Visited: John@file:///C:/Windows/system32/oobe/FirstLogonAnim.html
2023-02-24T13:33:47.0503413Z  Visited: John@https://login.live.com/oauth20_logout.srf?client_id=00000000480728
2023-02-24T13:33:47.0964929Z  Visited: John@https://login.live.com/oauth20_desktop.srf?lc=1043
2023-02-24T13:33:47.4786433Z  Visited: John@https://login.live.com/oauth20_authorize.srf?client_id=00000000480
2023-02-24T13:34:17.2254951Z  Visited: John@https://go.microsoft.com/fwlink/p/?LinkId=255141
```

More: [webcache.md](../webcache.md).
