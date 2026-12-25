# Linux system logs: the systemd journal

<!-- covers: systemd_journal -->

systemd keeps messages in binary files under `/var/log/journal`. On Debian 12 and Amazon Linux 2023, among others, this is the
only system log there is by default.

## What it tells you

- The same as [syslog](syslog.md), and with each message the process, its program, its user and its service.

Read with care:

- Any user can write a message under any name. The fields that start with an underscore (`_UID`, `_EXE`, `_PID`) are added by
  journald itself and cannot be made up by the sender: an "Accepted publickey" whose `_UID` is 1000 did not come from the
  system's SSH server.
- `linked` is `false` for an entry that `journalctl` would not show. Forensicat finds those by going through the whole file.

## Where it comes from

<!-- targets: linux:logs.var_log; linux:logs.volatile_journal -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `/var/log` | `rootfs/var/log` | standard, full |
| `/run/log/journal` | `rootfs/run/log/journal` | quick, standard, full |
<!-- /targets -->

The `quick` profile does not take the journal under `/var/log`.

## On the timeline

`source.artifact` is `systemd_journal` and `kind` is `entry`. `fields` has every field of the entry, and `parsed` what a known message
says, as for syslog.

## Example

<!-- example: journal -->
```sh
jq -r 'select(.systemd_journal.parsed) | .time.value as $time | .systemd_journal
  | [$time, .fields._UID, .fields.SYSLOG_IDENTIFIER, .fields.MESSAGE] | join("  ") | .[:120]
  ' out/timeline.jsonl | tail -4
```

```text
2017-02-06T16:24:42.1404700Z  0  sudo  pam_unix(sudo:session): session opened for user root by test(uid=0)
2018-07-03T15:00:36.4666480Z  1000  pkexec  pam_unix(polkit-1:session): session opened for user root by (uid=1000)
2018-07-03T15:03:23.6898870Z  1000  pkexec  pam_unix(polkit-1:session): session opened for user root by (uid=1000)
2018-07-03T15:06:22.3617850Z  1000  pkexec  pam_unix(polkit-1:session): session opened for user root by (uid=1000)
```

More: [journal.md](../journal.md).
