# Who used a Windows server: User Access Logging

<!-- covers: user_access_logging -->

Windows Server counts which account used which of its roles, such as file sharing, from which address.

## What it tells you

- Every account and address that used the server, with the first and the last time in a year, the number of
  accesses, and on which days. The records go back up to two years, longer than most event logs.

Read with care:

- The first access is the first **of that year**. Each year's database starts again.
- The same access can be in `Current.mdb` and in its daily copy. Both are on the timeline.

## Where it comes from

<!-- targets: windows:execution.ual -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\LogFiles\Sum` | `04_Execution/UAL` | quick, standard, full |
<!-- /targets -->

Only Windows Server has this folder.

## On the timeline

`source.artifact` is `user_access_logging`.

| `event` | When |
|---|---|
| `client_first_access`, `client_last_access` | an account's accesses from an address |
| `role_first_seen`, `role_last_seen` | a role of the server was used |
| `dns_last_seen` | the server saw this name for this address |
| `system_boot`, `system_identity_recorded` | the server's last start, and when its details were written |

## Example

Columns: account, address, role, number of accesses in the year.

<!-- example: windb -->
```sh
jq -r 'select(.user_access_logging.event? == "client_last_access" and .user_access_logging.role)
  | .time.value as $time | .user_access_logging
  | [$time, .user, .address, .role, .total_accesses] | join("  ")' out/timeline.jsonl | tail -4
```

```text
2021-10-27T13:30:23.2554961Z  blackclover\administrator  10.10.10.121  File Server  7
2021-11-05T11:41:02.2452958Z  \  10.199.5.144  File Server  20
2021-11-12T16:01:27.8225710Z  blackclover\administrator  fe80::8804:fd0e:88a:abe  File Server  19
2021-11-12T16:23:58.3376133Z  blackclover\blackclover-dc$  fe80::8804:fd0e:88a:abe  File Server  879
```

More: [server-access-logs.md](../server-access-logs.md).
