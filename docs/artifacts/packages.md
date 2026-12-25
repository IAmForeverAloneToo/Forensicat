# Packages installed and removed on Linux

<!-- covers: package_log -->

The package managers of the distributions log what they do: dpkg and apt, yum and DNF, zypper, pacman.

## What it tells you

- Which packages were installed, upgraded or removed, when, with which command, and often by whom.

Read with care: software that was not installed as a package is not in it. dpkg, apt, yum and zypper write local time, which
Forensicat converts with the collection's `etc/localtime`; without it the time has the status `local`.

## Where it comes from

<!-- targets: linux:logs.quick_text_logs[var/log/apt/{history,term}.log*, var/log/{dpkg.log,dnf.log,dnf.rpm.log,yum.log,zypper.log,pacman.log}*, var/log/zypp/history*]; linux:logs.var_log -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `/var/log/apt/{history,term}.log*` | `rootfs/var/log/apt/{history,term}.log*` | quick |
| `/var/log/{dpkg.log,dnf.log,dnf.rpm.log,yum.log,zypper.log,pacman.log}*` | `rootfs/var/log/{dpkg.log,dnf.log,dnf.rpm.log,yum.log,zypper.log,pacman.log}*` | quick |
| `/var/log/zypp/history*` | `rootfs/var/log/zypp/history*` | quick |
| `/var/log` | `rootfs/var/log` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `package_log`.

| `kind` | What it is |
|---|---|
| `package_installed`, `package_upgraded`, `package_removed` | one package |
| `package_transaction_started`, `package_transaction_ended`, `package_command` | one run of the package manager |
| `package_status`, `package_log` | steps on the way, and any other line |

## Example

The sample has no `etc/localtime`, so its times stay local:

<!-- example: linux -->
```sh
jq -r 'select(.package_log.kind? == "package_transaction_started") | .time.local.wall_clock as $time
  | [$time, .package_log.manager, .package_log.command] | join("  ") | .[:110]
  ' out/timeline.jsonl | tail -4
```

```text
2019-07-12T04:12:20.0000000  apt  apt-get remove volatility
2019-07-12T04:12:51.0000000  apt  apt-get purge python-pytest
2019-07-12T04:16:39.0000000  apt  apt-get build-dep icedtea-netx
2019-07-12T04:19:26.0000000  apt  apt-get autoremove
```

More: [linux-logs.md](../linux-logs.md).
