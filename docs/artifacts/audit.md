# Linux audit log

<!-- covers: linux_audit -->

The kernel's audit system writes logins, changes of accounts and whatever its rules ask for to `/var/log/audit/audit.log`.

## What it tells you

- Which program ran, with its arguments, folder and result, when a rule asks for it.
- Who did it: `login_user` or its number stays the account that signed in, also after `sudo` or `su`.
- Use of `sudo`, logins, service starts, and what SELinux or AppArmor refused.

Read with care: what is in the log depends on the rules. Without one for it, no program start is recorded.

## Where it comes from

<!-- targets: linux:logs.quick_text_logs[var/log/audit/audit.log*]; linux:logs.var_log -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `/var/log/audit/audit.log*` | `rootfs/var/log/audit/audit.log*` | quick |
| `/var/log` | `rootfs/var/log` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `linux_audit`. The records of one event are one event here.

| `kind` | What it is |
|---|---|
| `program_executed` | a program was started |
| `system_call` | any other system call a rule asked for |
| `sudo_command` | a command run with `sudo` |
| `authentication`, `account_check`, `login_session`, `session_started` | logins |
| `account_change` | an account was made, changed or deleted |
| `service_started` | systemd started a service |
| `access_control` | SELinux or AppArmor refused something |
| `record` | any other record |

## Example

<!-- example: linux -->
```sh
jq -r '.time.value as $time | .linux_audit | objects
  | select(.kind == "account_change" or .kind == "program_executed")
  | [$time, .kind, .uid, .exe, .command] | join("  ")' out/timeline.jsonl | tail -4
```

```text
2026-07-08T02:49:34.7850000Z  program_executed  0  /usr/lib/cargo/bin/coreutils/echo  /bin/echo hello world from specimen
2026-07-08T02:49:34.8070000Z  account_change  0  /usr/sbin/userdel
2026-07-08T02:49:34.8710000Z  account_change  0  /usr/sbin/useradd
2026-07-08T02:49:34.9420000Z  program_executed  0  /usr/bin/su  su - specimenuser -c id
```

More: [linux-logs.md](../linux-logs.md).
