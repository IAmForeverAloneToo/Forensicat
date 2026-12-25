# Commands typed in PowerShell: the PSReadLine history

<!-- covers: powershell_history -->

PowerShell saves each user's commands to `ConsoleHost_history.txt`, so that the arrow keys bring them back.

## What it tells you

- The commands this user typed, in order.

Read with care:

- **The file has no times.** The events have a `missing` time and are at the end of the timeline. The file's own
  last change is in the [`$MFT`](mft.md): the last command came no later.
- It has what was typed at the prompt, whether it worked or not. Commands inside a script are not in it.
- PSReadLine leaves out lines it takes for sensitive, for example with `password` in them.

## Where it comes from

<!-- targets: windows:userdata.psreadline; windows:userdata.psreadline_systemprofile -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt` | `05_UserData/<user>/PSReadLine/<name>` | standard, full |
| `C:\Windows\{System32,SysWOW64}\config\systemprofile\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt` | `05_UserData/systemprofile_<folder>/PSReadLine/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `powershell_history` and `kind` is `command`. `number` is the command's place in the file.

## Example

<!-- example: applog -->
```sh
jq -r '.powershell_history | objects | [.user, .number, .command] | join("  ") | .[:110]
  ' out/timeline.jsonl | head -5
```

```text
ctf  1  Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol =
ctf  2  choco install poshgit
ctf  3  nano .\Drivers\etc\hosts
ctf  4  nano .\drivers\etc\hosts
ctf  5  vim
```

More: [app-logs.md](../app-logs.md).
