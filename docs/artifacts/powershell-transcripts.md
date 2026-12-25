# What was done in PowerShell: transcripts

<!-- covers: powershell_transcript -->

With `Start-Transcript`, or when a policy turns it on for everyone, PowerShell writes what is typed and what it
answers to a text file.

## What it tells you

- Who used PowerShell when, on which computer, with which program (`host_application`, which includes the
  command line).
- The commands typed at the prompt.

Read with care: transcripts are in local time and are converted like the [SetupAPI log](setupapi.md).

## Where it comes from

<!-- targets: windows:userdata.ps_transcripts -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\Documents\PowerShell_transcript*.txt` | `05_UserData/<user>/PowerShellTranscripts/<name>` | standard, full |
<!-- /targets -->

A policy can send transcripts to another folder. Copy that folder yourself and give it to Forensicat, which
recognises transcripts by their content.

## On the timeline

`source.artifact` is `powershell_transcript`.

| `kind` | When |
|---|---|
| `transcript_start`, `transcript_end` | the session began and ended |
| `command_start` | a command was entered (only in transcripts that record it) |

The commands are in `output.prompt_lines`, 200 at most. For the output of a command open the file at the line that
`locator` gives.

## Example

<!-- example: logs -->
```sh
jq -r 'select(.powershell_transcript.kind? == "command_start")
  | [.time.value, .powershell_transcript.username, .powershell_transcript.output.prompt_lines[]]
  | join("  ")' out/timeline.jsonl
```

```text
2022-08-24T16:31:14.0000000Z  DE\User  PS C:\Users\User\Documents> ping 127.0.0.1 -n 5
2022-08-24T16:42:37.0000000Z  DE\User  PS C:\Users\User> rm .\filename
```

More: [text-logs.md](../text-logs.md).
