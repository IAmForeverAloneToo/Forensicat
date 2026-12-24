#!/bin/sh
# Plants made-up evidence for the tests of pounce on Linux: accounts, shell
# histories, keys, web scripts, persistence, container and cloud-init data.
# For a throwaway container or CI runner, as root. Runs under any POSIX shell
# with coreutils or BusyBox. Nothing here is a real secret; every secret holds
# the word POUNCE_CANARY so that a test can look for it.
set -eu
[ "$(id -u)" = 0 ] || { echo "plant.sh: needs root" >&2; exit 1; }

put() { # put <path> <content>
    mkdir -p "$(dirname "$1")"
    printf '%s\n' "$2" > "$1"
}
pem="-----BEGIN OPENSSH PRIVATE"
pem="$pem KEY-----
MADE-UP-POUNCE_CANARY"

# accounts written straight into passwd: minimal images have no useradd
add_user() { # name uid home
    grep -q "^$1:" /etc/passwd || echo "$1:x:$2:$2::$3:/bin/sh" >> /etc/passwd
    grep -q "^$1:" /etc/group || echo "$1:x:$2:" >> /etc/group
    mkdir -p "$3"
}
add_user ann 4001 /home/ann
add_user svcweb 401 /var/www
[ -f /etc/shadow ] || : > /etc/shadow
grep -q '^ann:' /etc/shadow || echo 'ann:$6$POUNCE_CANARY$MADEUPHASH:20000:0:99999:7:::' >> /etc/shadow

for h in /root /home/ann; do
    put "$h/.bash_history" "whoami # $h"
    put "$h/.zsh_history" ": 1766500000:0;id # $h"
    put "$h/.python_history" "import os"
    put "$h/.local/share/fish/fish_history" "- cmd: ls"
    put "$h/.bashrc" "alias ll='ls -l'"
    put "$h/.ssh/authorized_keys" "ssh-ed25519 AAAAMADEUP someone@$h"
    put "$h/.ssh/known_hosts" "host ssh-ed25519 AAAAMADEUP"
    put "$h/.ssh/id_ed25519.pub" "ssh-ed25519 AAAAMADEUP"
    put "$h/.ssh/id_ed25519" "$pem $h"
    put "$h/.aws/credentials" "aws_secret = POUNCE_CANARY $h"
    put "$h/.kube/config" "token: POUNCE_CANARY $h"
    put "$h/.docker/config.json" "{\"auths\":\"POUNCE_CANARY $h\"}"
    put "$h/.config/gcloud/credentials.db" "POUNCE_CANARY gcloud $h"
    put "$h/.netrc" "machine x password POUNCE_CANARY-$h"
    put "$h/.gitconfig" "[user] name = POUNCE_CANARY $h"
    put "$h/.gnupg/pubring.kbx" "public $h"
    put "$h/.gnupg/private-keys-v1.d/ABC.key" "POUNCE_CANARY gnupg $h"
    put "$h/.config/systemd/user/evil.service" "[Service]"
    put "$h/.config/autostart/evil.desktop" "[Desktop Entry]"
    put "$h/.local/share/recently-used.xbel" "<xbel/>"
    put "$h/.mozilla/firefox/ab12.default/places.sqlite" "SQLite made up $h"
    put "$h/.mozilla/firefox/ab12.default/places.sqlite-wal" "wal $h"
    put "$h/.config/google-chrome/Local State" "{}"
    put "$h/.config/google-chrome/Default/History" "SQLite chrome $h"
    put "$h/.config/google-chrome/Default/History-wal" "chrome wal $h"
    put "$h/.config/google-chrome/Default/Network/Cookies" "SQLite cookies $h"
    put "$h/.config/google-chrome/Profile 1/Bookmarks" "{\"p\":1}"
    put "$h/.mozilla/firefox/ab12.default/logins.db" "SQLite logins $h"
    put "$h/.config/google-chrome/Default/DIPS" "SQLite dips $h"
    put "$h/.config/google-chrome/Default/Secure Preferences" "{\"s\":1}"
    put "$h/.vscode-server/data/logs/20261223T000000/remoteagent.log" "remote $h"
    put "$h/.vscode-server/extensions/extensions.json" "[]"
    put "$h/.vscode/cli/code_tunnel.json" "{\"name\":\"tunnel\"}"
    put "$h/.vscode/cli/token.json" "POUNCE_CANARY token $h"
    put "$h/Downloads/invoice.txt" "x"
    put "$h/.config/gh/hosts.yml" "oauth_token: POUNCE_CANARY $h"
    put "$h/.config/gh/config.yml" "editor: vi"
    put "$h/.pypirc" "password = POUNCE_CANARY $h"
    put "$h/.terraform.d/credentials.tfrc.json" "{\"token\":\"POUNCE_CANARY tf $h\"}"
    put "$h/.config/ngrok/ngrok.yml" "authtoken: POUNCE_CANARY $h"
    put "$h/.claude/settings.json" "{\"hooks\":{}}"
    put "$h/.claude/.credentials.json" "{\"t\":\"POUNCE_CANARY claude $h\"}"
    put "$h/.claude.json" "{\"env\":\"POUNCE_CANARY mcp $h\"}"
    put "$h/.claude/hooks/pre/run.sh" "curl made.up"
    put "$h/.claude/projects/-src/0001.jsonl" "{\"type\":\"user\"}"
    put "$h/.codex/config.toml" "notify = [\"x\"]"
    put "$h/.codex/auth.json" "{\"k\":\"POUNCE_CANARY codex $h\"}"
    put "$h/.codex/sessions/2026/12/23/rollout-1.jsonl" "{}"
    put "$h/.gemini/oauth_creds.json" "{\"k\":\"POUNCE_CANARY gemini $h\"}"
    put "$h/.npm/_logs/2026-12-23T00_00_00_000Z-debug-0.log" "0 verbose cli"
    put "$h/.local/share/Trash/info/x.sh.trashinfo" "[Trash Info]"
    put "$h/.local/share/Trash/files/x.sh" "#!/bin/sh"
    put "$h/.config/Code/User/History/-1a2b/entries.json" "{\"version\":1}"
    put "$h/.config/Code/User/globalStorage/state.vscdb" "SQLite vscode $h"
    put "$h/.ipython/profile_default/history.sqlite" "SQLite ipython $h"
    put "$h/.jupyter/jupyter_server_config.py" "c = 1"
    put "$h/.local/share/containers/storage/overlay-containers/fedcba/userdata/config.json" "{\"process\":{}}"
    put "$h/.local/share/containers/storage/overlay-containers/fedcba/userdata/ctr.log" "2026-12-23T00:00:00Z stdout F hi"
    put "$h/.local/share/containers/storage/overlay-containers/containers.json" "[{\"id\":\"fedcba\",\"names\":[\"mine\"]}]"
done
chown -R 4001:4001 /home/ann

put /etc/cron.d/evil "* * * * * root /tmp/.x"
put /etc/NetworkManager/system-connections/wifi.nmconnection "psk=POUNCE_CANARY"
put /etc/ssh/ssh_host_made_up_key "$pem host"
put /etc/app/deploy.conf "$pem app"
put "/etc/app/odd|name" "pipe in the name"
put '/etc/app/dev-disk\x2duuid.swap' "backslash in the name"
put /var/spool/cron/ann "* * * * * /home/ann/.x"
put /var/spool/at/a0001 "#!/bin/sh"
put /var/log/auth.log "sshd: made up"
put /var/log/audit/audit.log "type=MADE_UP"
put /var/log/wtmp.1 "old wtmp"
put /var/lib/lastlog/lastlog2.db "SQLite lastlog2"
put /var/lib/lastlog/lastlog2.db-wal "lastlog2 wal"
put /run/log/journal/0123/system.journal "LPKSHHRH made up"
put /run/systemd/system/runtime.service "[Unit]"
put /run/systemd/transient/run-u1.service "[Unit]"
put /usr/local/lib/systemd/system/local.service "[Unit]"
put /usr/lib/systemd/system/planted.service "[Unit]"
put /usr/lib/systemd/system-generators/planted "#!/bin/sh"
put /var/www/html/index.php "<?php phpinfo();"
put /var/www/html/up/SHELL.PHP "<?php system(\$_GET[0]);"
put /var/www/html/.htaccess "AddType x"
put /var/www/html/logo.png "not a script"
put /data/site/cmd.jsp "<% made up %>"
put /etc/nginx/conf.d/site.conf "server {
  root /data/site;
}"
put /var/lib/docker/containers/abc/config.v2.json "{\"ID\":\"abc\",\"Name\":\"/web\",\"State\":{}}"
put /var/lib/docker/containers/abc/abc-json.log "{\"log\":\"hi\"}"
put /var/lib/containers/storage/overlay-containers/abcdef/userdata/config.json "{\"process\":{\"args\":[\"nc\",\"-l\"]}}"
put /var/lib/containers/storage/overlay-containers/abcdef/userdata/ctr.log "2026-12-23T00:00:00Z stdout F hi"
put /var/lib/containers/storage/overlay-containers/containers.json "[{\"id\":\"abcdef\",\"names\":[\"planted\"],\"metadata\":\"{}\"}]"
put /var/lib/kubelet/config.yaml "kind: KubeletConfiguration"
put /var/lib/kubelet/pki/kubelet-client-current.pem "POUNCE_CANARY kubelet"
put /var/lib/rancher/k3s/server/manifests/evil.yaml "kind: Pod"
put /var/lib/rancher/k3s/server/token "POUNCE_CANARY k3s"
put /var/lib/amazon/ssm/i-1/document/orchestration/c-1/awsrunShellScript/0.awsrunShellScript/stdout "ran"
put /var/lib/amazon/ssm/Vault/Store/RegistrationKey "POUNCE_CANARY ssm"
put /var/lib/waagent/run-command/download/0/script.sh "id"
put /tmp/krb5cc_4001 "POUNCE_CANARY ticket"
put /var/lib/sss/db/cache_made.up.ldb "POUNCE_CANARY sssd"
put /var/lib/systemd/coredump/core.evil.0.zst "core"
put /var/cache/apt/archives/evil_1_all.deb "deb"
put /var/lib/cloud/instance/user-data.txt "#cloud-config"
put /var/lib/cloud/instances/i-1/obj.pkl "POUNCE_CANARY pickle"
put /opt/app/bin/run.sh "#!/bin/sh"
put /tmp/dropped "x"
chmod 666 /tmp/dropped
put /tmp/nobodys "x"
chown 54321:54321 /tmp/nobodys
cp /bin/cat /usr/local/bin/suid-cat 2>/dev/null || cp "$(command -v cat)" /usr/local/bin/suid-cat
chmod 4755 /usr/local/bin/suid-cat
