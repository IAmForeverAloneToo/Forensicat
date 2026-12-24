# Linux login records and text logs

Forensicat reads what a Linux host says about its logins, commands and packages: `wtmp`, `btmp`,
`utmp` and `lastlog`, the databases that replace them, syslog files, the audit log, shell histories
and package manager logs. The systemd journal is not one of them. The samples are listed in
[samples.md](samples.md#linux-samples).

Two rules hold for all of them: **a local time is converted only with the time zone of the system
the file came from, and a year is filled in only from evidence**. Where the input does not say, the
time is `local`, with what the log wrote and the reason it was not converted.

## What Forensicat recognises

Files are recognised by content as well as by name, so a renamed copy, a rotated log
(`auth.log.2.gz`, `wtmp-20231105`) and a copy without its folder are read too. A file that only has
the name of one is `unsupported` with the reason. gzip, xz and zstd files are decompressed while they
are read; bzip2 is not read, and the file says so. Login records and `lastlog` need their
layout to make sense: 32-bit and 64-bit times and both byte orders are tried.

| Artifact | Files | Time |
|---|---|---|
| `linux_login_records` | `wtmp`, `btmp`, `utmp` (384-byte records, 400 on s390x and aarch64) and `lastlog` (292 or 296), as [utmp(5)](https://man7.org/linux/man-pages/man5/utmp.5.html) and [lastlog(8)](https://man7.org/linux/man-pages/man8/lastlog.8.html) describe them | UTC |
| `linux_login_database` | [`lastlog2.db`](https://github.com/util-linux/util-linux/blob/v2.41/liblastlog2/README.md) and [wtmpdb's `wtmp.db`](https://github.com/thkukuk/wtmpdb/blob/v0.73.0/README.md), SQLite, recognised by their tables; read like the [browser databases](browser.md), with a `-wal` or `-journal` beside them | UTC |
| `linux_syslog` | any text file whose lines are syslog lines: traditional ([RFC 3164](https://www.rfc-editor.org/rfc/rfc3164)), with an [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) time (rsyslog's default file format), ChromeOS's form of it, and [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424); mixed in one file if need be | traditional: local, no year; the others carry their offset |
| `linux_audit` | the audit log, with or without `node=` and what `log_format = ENRICHED` adds | UTC |
| `shell_history` | bash, zsh, fish, ksh, csh and tcsh, and the plain histories of other shells | UTC, where the shell wrote one |
| `package_log` | `dpkg.log`, `apt/history.log`, `yum.log`, `dnf.log`, `dnf.rpm.log`, `dnf5.log`, `hawkey.log`, `pacman.log`, `zypp/history` | local for dpkg, apt, yum, zypper and older pacman (yum's without a year); DNF and newer pacman write the offset |

`etc/localtime`, `etc/timezone`, `etc/sysconfig/clock` and `etc/passwd` are read for the time zone and
the account names. They give no events and are `parsed_no_events` with the reason.

## Whose time zone

A *system* is a folder that holds `etc/`; the files under it are that system's. An input can hold
several, each with its own zone. In this order:

1. the content of `etc/localtime` ([TZif](https://www.rfc-editor.org/rfc/rfc9636)): the rules the
   system itself used;
2. the zone the `etc/localtime` link names;
3. the name in `etc/timezone`;
4. `ZONE=` or `TIMEZONE=` in `etc/sysconfig/clock`.

Names are looked up in the IANA database compiled into Forensicat. The analysis machine's zone and
zone files are never used. When the sources disagree, the first is used and the system's notes in
`manifest.json` (`linux_systems`) and `report.md` say so. A time in the hour that a clock change
repeats takes the first of the two; one in the hour it skips is converted with the offset after the change.
Both have a note.

## Which year

A traditional syslog line and a yum line have no year. It is counted along the file from the first of
these that is there, and each event names the one it used:

- an absolute time inside the log that agrees with its own line's date: a line in ISO format, a
  kernel audit message, or the kernel's `setting system clock to` line;
- the modification time a [collection](collection-format.md) records for the file;
- the time in the gzip header;
- the date logrotate put in the file's name.

A step back of more than a day from one line to the next is a new year. A gap of a year or more
between two lines cannot be seen. The modification time of a file in a folder or ZIP is **not** used:
it is often the time of the copy. With no evidence, `time.local.wall_clock` is `--11-05T10:11:12`.
Times with no year or no zone are not in the l2tcsv and body file exports, which say UTC on every row;
the manifest counts them.

## Events

Every event has a body under the artifact's name with a `kind`, and a locator: the record or line
number, and `file_offset`, or `decompressed_offset` in a compressed file.

| Artifact | `kind` | Body |
|---|---|---|
| `linux_login_records` | `login`, `logout`, `failed_login` (every login in `btmp`), `boot`, `shutdown`, `runlevel`, `login_process`, `init_process`, `clock_old_time`, `clock_new_time`, `empty`, `last_login` (`lastlog`) | user, terminal, host, address, process and session ID, exit values. A login has `session_end`: how and when it ended, paired as [`last`](https://github.com/util-linux/util-linux/blob/v2.41/login-utils/last.1.adoc) pairs it, and the record that ended it |
| `linux_login_database` | `login`, `logout`, `boot`, `shutdown`, `last_login` | the row's columns |
| `linux_syslog` | what the message says (below), else `message` | host, program, process ID, the message, `parsed`, and the RFC 5424 fields |
| `linux_audit` | `login`, `authentication`, `program_executed`, `sudo_command`, `account_change`, `service_started`, `access_control`, `system_call` and others | one event for all records with the same time and serial number: a summary (user, login user, program, command, address, result, rule keys) and every record's fields, with values auditd wrote in hex turned back into text and system calls named |
| `shell_history` | `command` | the command, its number, shell and user (from the path and `etc/passwd`), zsh's duration, fish's paths |
| `package_log` | `package_installed`, `package_removed`, `package_upgraded`, `package_command`, `package_transaction_started` and others | manager, package, versions, architecture, repository, command and who asked for it |

### Messages with a meaning

For these programs `parsed` holds an `action` and its fields. Each pattern follows the program's own
source, or its output in the samples: sshd ([auth.c](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c)),
sudo ([sudoers(5)](https://github.com/sudo-project/sudo/blob/SUDO_1_9_16p2/docs/sudoers.man.in)), pkexec
([pkexec.c](https://github.com/polkit-org/polkit/blob/d19a62d5f94add1beb325fe29e5fba4fb5e9f126/src/programs/pkexec.c)), su,
PAM sessions ([pam_unix](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_unix/pam_unix_sess.c)),
systemd-logind, cron ([cronie](https://github.com/cronie-crond/cronie/blob/cronie-1.7.2/src/do_command.c)),
the account tools ([useradd](https://github.com/shadow-maint/shadow/blob/4.17.4/src/useradd.c),
[usermod](https://github.com/shadow-maint/shadow/blob/4.17.4/src/usermod.c)), and the kernel's
firewall, USB and boot lines. Any other message is kept whole with no `parsed`. The messages in
systemd journals are read by the same code ([journal.md](journal.md)).

The user name in an sshd line is whatever the other side sent, so it can hold text such as
` from 10.0.0.1 port 22`. The address and port are taken from the end of the message, which sshd
wrote itself.

## Damage

- `utmp.zeroed_records`: records of zero bytes. A cleaned-up `wtmp` looks like this, so they are
  counted and placed; the records after them are read.
- `utmp.partial_record`, `lastlog.partial_record`, `utmp.unknown_type`: the file is `partial`. The
  last is also for a record of type 0 that is not blank and has no real time, which is what records
  look like after bytes went missing before them.
- `linux.read_stopped`: a cut or damaged compressed file. What was read before that stands. A gzip
  checksum is only seen to be wrong at the end, so lines already read can be wrong too, and the error
  says so.
- `syslog.zero_bytes`, `syslog.lines_without_a_time`, `text.invalid_encoding`, `audit.malformed_line`:
  the rest of the file is read. Of errors about single lines, 50 of a kind are written, then their count.
- What `journalctl` writes about its own listing (`-- Logs begin at ... --`, `-- Reboot --`) is not a
  message and gives no event. Red Hat's installer leaves such a file in `/var/log/anaconda`.
- A line over 4 MiB is cut, with a note. No file is held whole in memory.

A `lastlog` is as long as its highest user ID says, so with directory accounts it can be terabytes of
holes. A [collection](collection-format.md) can hold its data only, with a map; each record's user ID
then comes from the map, and `original_offset` is its place in the file on the host.

## Verification

`tools/linux-eval/run.sh` runs these comparisons, and `.github/workflows/linux-logs.yml` runs that
for every change. The programs that own the formats write the inputs, and the programs that read them
are the reference: `last`, `lastb`, `lastlog`, `lastlog2`, `wtmpdb`, `utmpdump`, `ausearch`, and bash,
zsh and fish themselves. Two systems are made, in New York and Tokyo time, across clock changes and a
new year.

| Reference | Compared | Result |
|---|---|---|
| `last` | 272 sessions: user, terminal, host, start, end and how it ended | all the same |
| `lastb` | 300 failed logins | all the same |
| `utmpdump` | every field of 815 made records, and the public x86-64 samples | all the same |
| `lastlog`, `lastlog2`, `wtmpdb` | 2 accounts, 2 accounts, 175 sessions | all the same |
| `ausearch -i` | 1,014 made records with 5,336 values; 86 public records with 394 values | all the same |
| bash, zsh, fish | the commands and times each shell lists from its own file: 9, 5 and 9 | all the same |
| rsyslogd | 2,200 lines written twice by one rsyslogd: with no year or zone, and with both | the same time for each, one of them in the hour a clock change repeats, where the log cannot say which |
| Plaso 20261027 | every event of its `utmp`, `syslog`, `bash_history`, `zsh_extended_history`, `fish_history`, `dpkg`, `apt_history` and `selinux` parsers on the public and the made files | every difference is in a counted category (`tests/fixtures/linux-plaso-expected.json`); a new one fails |

Where Plaso differs:

- it fills a missing year from the file's time in the folder it reads, or guesses; Forensicat does not;
- it takes local times as UTC unless `--timezone` is given;
- it takes the first word of a message with no program as the program, and doubles backslashes in zsh
  and fish commands, which the shells themselves do not list;
- it writes a record of zeros as an event in 1970;
- it has no parser for `lastlog`, `lastlog2.db`, `wtmp.db` and enriched audit logs.

`tools/verify_output.py` reads every record, line and row again with code of its own and compares the
time and the main fields. `tests/linux.rs` covers zones, years, damage, ZIPs and collections;
`tests/linux_samples.rs` has the exact counts for the public samples.

## Not verified

- **yum, DNF, pacman and zypper logs**: not compared with a public sample or another program. They
  rest on unit tests written from each program's format.
- **ksh, csh and tcsh histories**: unit tests only.
- **s390x and aarch64 login records**: compared with Plaso only; the tools here read their own
  machine's layout.
- **Messages in languages other than English**: the patterns are for the English text; any other
  message stays `message`, whole.
