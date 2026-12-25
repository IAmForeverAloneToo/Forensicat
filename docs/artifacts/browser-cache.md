# Pages and pictures kept for the next time: the browser cache

<!-- covers: chromium_cache firefox_cache -->

Browsers keep what they loaded, so that they need not fetch it again.

## What it tells you

- Each address the browser loaded, when, and what the server answered (its headers).

Read with care:

- A page loads parts from many other sites. **An entry is no proof that the user opened the address.**
- The content itself is not written, only its size.

## Where it comes from

<!-- targets: windows:browser.chromium_cache[Cache/Cache_Data]; windows:browser.firefox_cache2 -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\<profile>\Cache\Cache_Data` | `06_Browser/<user>/Chrome/<profile>/Cache/Cache_Data` | full, or `--include browser_cache` |
| `C:\Users\<user>\AppData\Local\Mozilla\Firefox\Profiles\<profile>\cache2` | `06_Browser/<user>/Firefox/<profile>/cache2` | full, or `--include browser_cache` |
<!-- /targets -->

Caches are large, so only the `full` profile takes them. pounce does not take them on Linux. The rows show Chrome's folder; the
other Chromium browsers are alike.

## On the timeline

| `source.artifact` | `kind` | When |
|---|---|---|
| `chromium_cache` | `cache_response` | the server's answer came |
| | `cache_entry_created`, `cache_entry_used` | the entry was made, and last used |
| `firefox_cache` | `cache_entry_fetched` | the entry was last loaded or used |
| | `cache_entry_modified` | its content was last changed |
| | `cache_entry_expires` | it runs out, a time ahead |

## Example

<!-- example: bf -->
```sh
jq -r 'select(.chromium_cache.kind? == "cache_response")
  | [.time.value, .chromium_cache.status_line, .chromium_cache.url] | join("  ") | .[:110]
  ' out/timeline.jsonl | head -4
```

```text
2014-04-30T16:44:33.2941600Z  HTTP/1.1 301 Moved Permanently  http://tools.google.com/chrome/intl/en/welcome.h
2014-04-30T16:44:33.6112430Z  HTTP/1.1 200 OK  https://www.google.com/intl/en/chrome/browser/welcome.html
2014-04-30T16:44:33.7506340Z  HTTP/1.1 200 OK  https://www.google.com/intl/en/chrome/assets/common/css/chrome.
2014-04-30T16:44:33.7959840Z  HTTP/1.1 200 OK  https://www.google.com/js/gweb/analytics/autotrack.js
```

More: [browser-profile.md](../browser-profile.md#caches).
