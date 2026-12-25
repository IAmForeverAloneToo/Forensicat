# Commands typed in a Linux shell

<!-- covers: shell_history -->

bash, zsh, fish and other shells save the user's commands to a file in the home folder.

## What it tells you

- The commands a user typed, in order.

Read with care:

- **bash writes no times** unless `HISTTIMEFORMAT` is set. Such commands have a `missing` time and are at the end of the
  timeline. zsh writes times with its extended history, and fish always does.
- The file is written when the shell ends, and it is easy to change or to turn off.

## Where it comes from

<!-- targets: linux:execution.shell_histories; linux:execution.fish_history -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `~/{.bash_history,.zsh_history,.sh_history,.history,.ksh_history,.ash_history,.python_history,.mysql_history,.psql_history,.rediscli_history,.sqlite_history,.node_repl_history,.irb_history,.lesshst,.viminfo,.wget-hsts}` | `rootfs/home/<user>/{.bash_history,.zsh_history,.sh_history,.history,.ksh_history,.ash_history,.python_history,.mysql_history,.psql_history,.rediscli_history,.sqlite_history,.node_repl_history,.irb_history,.lesshst,.viminfo,.wget-hsts}` | quick, standard, full |
| `~/.local/share/fish` | `rootfs/home/<user>/.local/share/fish` | quick, standard, full |
<!-- /targets -->

On Windows pounce takes the histories of Git Bash and others from the user's folder (`*_history`).

## On the timeline

`source.artifact` is `shell_history` and `kind` is `command`. `number` is the command's place in the file.

## Example

<!-- example: linux -->
```sh
jq -r 'select(.shell_history) | [.time.value, .shell_history.shell, (.shell_history.command | @json)]
  | join("  ")' out/timeline.jsonl | grep "  zsh  \|  fish  " | head -5
```

```text
2016-03-12T08:26:50.0000000Z  zsh  "cd plaso"
2016-03-12T08:26:52.0000000Z  zsh  "ls"
2016-03-26T11:54:53.0000000Z  zsh  "echo dfgdfg \\\n& touch /tmp/afile"
2016-03-26T11:54:57.0000000Z  zsh  "PYTHONPATH=. ./runtests.py"
2021-04-29T22:53:00.0000000Z  fish  "ll"
```

More: [linux-logs.md](../linux-logs.md).
