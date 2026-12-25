# Linux logins: wtmp, btmp, utmp and lastlog

<!-- covers: linux_login_records linux_login_database -->

Linux writes logins and logouts to `wtmp`, failed ones to `btmp`, those of the moment to `utmp`, and each account's last one to
`lastlog`. Newer distributions replace them with the databases `wtmp.db` and `lastlog2.db`.

## What it tells you

- Who signed in, from which address, on which terminal, and until when (`session_end`).
- Failed logins, and when the computer started and shut down.

Read with care:

- These files are easy to change. Records overwritten with zeros, as some tools for covering tracks leave them, are reported as
  `utmp.zeroed_records` in `errors.jsonl`.
- `clock_old_time` and `clock_new_time` say that the clock was set.

## Where it comes from

<!-- targets: linux:logs.login_records -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `/var/log/{wtmp,btmp}*` | `rootfs/var/log/{wtmp,btmp}*` | quick, standard, full |
| `/var/log/lastlog` | `rootfs/var/log/lastlog` | quick, standard, full |
| `/run/utmp` | `rootfs/run/utmp` | quick, standard, full |
| `/var/run/utmp` | `rootfs/var/run/utmp` | quick, standard, full |
| `/var/lib/lastlog/lastlog2.db` | `rootfs/var/lib/lastlog/lastlog2.db` | quick, standard, full |
| `/var/lib/wtmpdb/wtmp.db` | `rootfs/var/lib/wtmpdb/wtmp.db` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `linux_login_records` or `linux_login_database`. The times are UTC.

| `kind` | What it is |
|---|---|
| `login`, `logout`, `failed_login`, `last_login` | of an account |
| `boot`, `shutdown`, `runlevel` | of the computer |
| `login_process`, `init_process` | a terminal waits for a login |
| `clock_old_time`, `clock_new_time` | the clock was set |
| `empty` | an unused record |

## Example

<!-- example: linux -->
```sh
jq -r 'select(.linux_login_records.kind? == "login") | .time.value as $time | .linux_login_records
  | [$time, .file, .user, .terminal, .address] | join("  ")' out/timeline.jsonl | head -4
```

```text
2011-12-01T17:36:38.4329350Z  wtmp  userA  pts/32  10.10.122.1
2013-12-13T14:45:56.9078910Z  utmp  moxilo  tty7
2013-12-13T14:46:04.7057510Z  utmp  moxilo  pts/0
2013-12-14T11:22:54.6246640Z  utmp  moxilo  pts/2
```

More: [linux-logs.md](../linux-logs.md).
