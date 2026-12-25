# Server access logs (User Access Logging)

Windows Server counts who used which of its roles: per role, account and address, the first and the
last access of the year, the number of accesses and on which days they were. The databases are in
`Windows\System32\LogFiles\Sum\`. [pounce](pounce.md) collects the folder to `04_Execution/UAL`.

| File | Content |
|---|---|
| `Current.mdb` | the current year |
| `{GUID}.mdb` | a copy of it, made every 24 hours, and the earlier years. Microsoft: UAL "retains up to two years' worth of history" ([Manage User Access Logging](https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/manage-user-access-logging)) |
| `SystemIdentity.mdb` | the server itself, and the names of the role GUIDs |

They are ESE databases, recognised by their `CLIENTS` and `ROLE_ACCESS` tables, or for
`SystemIdentity.mdb` by `ROLE_IDS` and `SYSTEM_IDENTITY`, whatever the file is called. The reader is
`src/ual.rs`, on the ESE reader that also reads [SRUM](srum.md).

## Events

The artifact is `user_access_logging`. Each time gives one event, with every column of its row under
`columns` (a time also as text, in `<column>_utc`).

| Table | `event` | Column | Also in the body |
|---|---|---|---|
| `CLIENTS` | `client_first_access`, `client_last_access` | `InsertDate`, `LastAccess` | `user`, `address`, `client_name`, `role`, `total_accesses`, and `days`: each day with accesses, and their number |
| `ROLE_ACCESS` | `role_first_seen`, `role_last_seen` | `FirstSeen`, `LastSeen` | `role` |
| `DNS` | `dns_last_seen` | `LastSeen` | address and host name, in `columns` |
| `VIRTUALMACHINES` | `virtual_machine_created`, `virtual_machine_last_active` | `CreationTime`, `LastSeenActive` | the machine's identifiers, in `columns` |
| `SYSTEM_IDENTITY` | `system_identity_recorded`, `system_boot` | `CreationTime`, `OSLastBootUpTime` | Windows' build, the server's name, domain, maker and serial number, in `columns` |

- **Times are UTC.** The columns have ESE's date type, but hold FILETIMEs, as Plaso and
  dissect.database read them. `OSLastBootUpTime` is text with its own UTC offset
  (`20211105072036.500000-420` is 14:20:36.5 UTC); `raw` keeps it.
- **A first access is the first of that year.** Each year's database starts again.
- **`days`** comes from the columns `Day1` to `Day366`. A date is given only when the row's first and
  last access are in the same year; otherwise there is the day's number alone.
- **Role names** come from the `SystemIdentity.mdb` in the same folder. Without one, or when it does
  not name the role, there is the GUID alone.
- The same access is in `Current.mdb` and in its daily copy. Both are written, each with its file.

The pivot `logon.user_access` lists the `CLIENTS` rows, one per last access.

## Transaction logs

Like the other ESE databases, these are read as collected: the ESE logs (`Svc*.log`) are not
replayed. A database whose header says it was not closed cleanly gives the warning
`ual.dirty_database`, which names the logs collected beside it. What is only in the logs is missing
from the timeline. The logs themselves are `unsupported`, with that reason.

A table that cannot be read to its end is an error, `ual.damaged`, and the file is `partial`.

## l2tcsv

`source` is `UAL` and `sourcetype` is `User Access Logging <table> record`, as in Plaso. `type` is
Plaso's: `First Access Time`, `Last Access Time` (`.A..`), `First Seen Time`, `Last Seen Time`, `Creation
Time` (`...B`), and `Last Active Time`. The last start, which Plaso does not read, is `Start Time` (`.A..`).

## Verification

`tools/windb-eval/run.sh` (the `windb` workflow) on the 11 databases of
[samples.md](samples.md#windows-database-samples), from Windows Server 2012 R2, 2016, 2019 and two others:

- **Plaso** 20261027: its 79 events equal Forensicat's in the time, to 100 ns, and in every value
  Plaso keeps. It does not read the last start of the machine (11 events), nor a
  `SystemIdentity.mdb` without another database beside it (2 events).
- **dissect.target** 3.25.1: all 139 of its records equal Forensicat's rows, one per account, address,
  role and day, with the day's number of accesses, and every column of the server's identity.
- **Plaso is run once per server on purpose.** It keeps the role names of the first `SystemIdentity.mdb`
  it reads and uses them for every server after that.
- `tools/verify_output.py` checks each event against its file and its own columns.

## Not verified

- No sample has a row in `VIRTUALMACHINES`. Its columns are read as Plaso and dissect name them.
- Nothing is recovered from deleted rows or from the ESE logs.

## References

- Microsoft, [Manage User Access Logging](https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/manage-user-access-logging)
- Plaso, [`user_access_logging.py`](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/esedb_plugins/user_access_logging.py)
- dissect.target, [`ual.py`](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/dissect/target/plugins/os/windows/ual.py)
- CrowdStrike, [User Access Logging (UAL) Overview](https://www.crowdstrike.com/en-us/blog/user-access-logging-ual-overview/)
