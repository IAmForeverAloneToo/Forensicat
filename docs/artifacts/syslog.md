# Linux system logs: syslog

<!-- covers: linux_syslog -->

`auth.log` or `secure`, `syslog` or `messages`, `cron` and others: text files with one message per line.

## What it tells you

- Logins over SSH, accepted and refused, with address and user.
- Commands run with `sudo`, cron jobs, new accounts, USB devices, firewall messages.

Read with care:

- The older form of a line has no year and no time zone. Forensicat takes the zone from the same collection's `etc/localtime` and
  the year only from evidence, such as the time the collection records for the file. Where there is none, the time has the status
  `local` and only `time.local.wall_clock`.
- Whoever can write to syslog can write any line under any name.

## Where it comes from

<!-- targets: linux:logs.quick_text_logs[var/log/{auth.log,secure,syslog,messages,cron,user.log,daemon.log,kern.log,sudo.log}*]; linux:logs.var_log -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `/var/log/{auth.log,secure,syslog,messages,cron,user.log,daemon.log,kern.log,sudo.log}*` | `rootfs/var/log/{auth.log,secure,syslog,messages,cron,user.log,daemon.log,kern.log,sudo.log}*` | quick |
| `/var/log` | `rootfs/var/log` | standard, full |
<!-- /targets -->

Rotated and compressed files (gzip, xz, zstd) are read too.

## On the timeline

`source.artifact` is `linux_syslog`. When Forensicat knows a message, `kind` says what happened and `parsed` has its parts.

| `kind` | What it is |
|---|---|
| `ssh_login_accepted`, `ssh_login_failed`, `ssh_invalid_user`, `ssh_connection`, `ssh_connection_closed`, `ssh_disconnected` | SSH |
| `session_opened`, `session_closed`, `authentication_failure` | logins of any kind |
| `sudo_command`, `sudo_command_continued`, `sudo_denied` | `sudo` |
| `cron_command`, `crontab_edited`, `crontab_replaced`, `crontab_listed`, `crontab_deleted`, `anacron_job_started`, `anacron_job_ended` | jobs at set times |
| `message` | any other line |

Messages about accounts, `su` and the firewall have kinds of their own as well.

## Example

<!-- example: linux -->
```sh
jq -r 'select(.linux_syslog.kind? == "sudo_command" and .time.value) | .time.value as $time | .linux_syslog
  | [$time, .host, .parsed.user, .parsed.target_user, .parsed.command]
  | join("  ") | .[:110]' out/timeline.jsonl | head -4
```

```text
2026-07-26T13:03:25.6820070Z  ubuntu  ubuntu  root  /usr/sbin/auditctl -D
2026-07-26T13:04:05.1511910Z  ubuntu  ubuntu  root  /usr/bin/systemctl is-active auditd
2026-07-26T13:04:05.2000930Z  ubuntu  ubuntu  root  /usr/bin/tail -2 /var/log/audit/audit.log
2026-07-26T18:39:27.0440510Z  ubuntu  ubuntu  root  /usr/bin/growpart /dev/sda 2
```

More: [linux-logs.md](../linux-logs.md).
