# Connections in the Windows Firewall log

<!-- covers: firewall_log -->

The Windows Firewall can write each connection it allowed or dropped to `pfirewall.log`.

## What it tells you

- Which address talked to which, on which port, and whether it was let through.

Read with care:

- Windows writes this log only when someone turned it on.
- The log is in local time and is converted like the [SetupAPI log](setupapi.md).

## Where it comes from

<!-- targets: windows:network.firewall_log -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\LogFiles\Firewall` | `08_Network/FirewallLog` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `firewall_log` and `kind` is `connection`. `action` says what the firewall did, and `record`
has every column of the line.

## Example

<!-- example: logs -->
```sh
jq -r 'select(.firewall_log) | .time.value as $time | .firewall_log.record
  | [$time, .action, .protocol, .["src-ip"] // .src_ip, .["dst-ip"] // .dst_ip, .["dst-port"] // .dst_port]
  | join("  ")' out/timeline.jsonl | head -4
```

```text
2005-04-11T12:05:57.0000000Z  DROP  UDP  123.45.78.90  123.156.78.255  137
2005-04-11T12:05:57.0000000Z  DROP  UDP  123.45.78.90  255.255.255.255  2234
2005-04-11T12:05:58.0000000Z  OPEN  UDP  123.45.78.90  123.156.78.90  500
2005-04-11T12:05:58.0000000Z  DROP  UDP  123.45.78.90  123.156.78.255  138
```

More: [text-logs.md](../text-logs.md).
