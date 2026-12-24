#!/usr/bin/env bash
# Makes real journals with the systemd-journald of six distributions, each run
# by itself in a throwaway container, and exports each with the same
# container's journalctl. Everything logged is written by this script.
#
#   OUT/<distribution>/var/log/journal/<machine id>/*.journal[~]   the input
#   EXPORTS/<same path>.export                    journalctl -o export --all
#
# Per distribution: syslog, native and stdout messages, every priority, fields
# given twice, multi-line, non-UTF-8 and binary values, values around the
# compression thresholds and over 64 KiB, a user journal, two rotated files,
# one journald was killed on and set aside (`.journal~`), and two it still had
# open. Debian also seals (Forward Secure Sealing).
#
# usage: make_journals.sh OUT EXPORTS [distribution...]
# DOCKER_RUN_ARGS is added to `docker run` and BEFORE is run first inside each
# container (for a proxy or a package mirror).
set -euo pipefail
out=$(realpath -m "$1"); exports=$(realpath -m "$2"); shift 2
declare -A image=(
  [debian12]=debian:12
  [ubuntu2204]=ubuntu:22.04
  [amazon2023]=amazonlinux:2023
  [rocky8]=rockylinux:8
  [centos7]=centos:7
  [fedora]=fedora:latest
)
[ $# -gt 0 ] || set -- "${!image[@]}"

inside() {
  set -eu
  exec 2>&1
  eval "${BEFORE:-}"
  # what the base images leave out
  if command -v apt-get > /dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update > /dev/null
    apt-get -qq install -y --no-install-recommends systemd bsdutils bsdextrautils perl-base > /dev/null
  elif [ ! -e /usr/lib/systemd/systemd-journald ] || ! command -v logger > /dev/null || ! command -v perl > /dev/null; then
    if [ -e /etc/yum.repos.d/CentOS-Base.repo ]; then # CentOS 7 is archived
      sed -i 's/^mirrorlist/#&/; s|^#baseurl=http://mirror|baseurl=https://vault|' /etc/yum.repos.d/CentOS-*.repo
    fi
    $(command -v dnf || command -v yum) -q -y install systemd util-linux perl-interpreter > /dev/null 2>&1 ||
      $(command -v dnf || command -v yum) -q -y install systemd util-linux perl > /dev/null
  fi
  journald=$(ls /usr/lib/systemd/systemd-journald /lib/systemd/systemd-journald 2> /dev/null | head -1)
  echo "$(. /etc/os-release; echo "$PRETTY_NAME"): $(journalctl --version | head -1)"

  # systemd 219 looks up its own cgroup in the "name=systemd" hierarchy and
  # stops without a word when there is none, as on every cgroup v2 host
  if [ "$NAME" = centos7 ] && ! grep -q :name=systemd: /proc/1/cgroup; then
    echo "1:name=systemd:/" > /run/cgroup
    mount --bind /run/cgroup /proc/1/cgroup
  fi

  id=$(tr -dc 0-9a-f < /dev/urandom | head -c 32) || true
  echo "$id" > /etc/machine-id
  dir=/var/log/journal/$id
  mkdir -p "$dir" /run/systemd/journal /run/log
  chmod 755 "$dir"
  touch /run/systemd/journal/flushed # write to /var at once
  mkdir -p /etc/systemd
  printf '[Journal]\nStorage=persistent\nSplitMode=uid\nRateLimitInterval=0\nRateLimitBurst=0\nRateLimitIntervalSec=0\nForwardToSyslog=no\nForwardToWall=no\nReadKMsg=no\nAudit=no\n' > /etc/systemd/journald.conf
  if [ "${SEAL:-}" = 1 ]; then
    journalctl --setup-keys --interval=1s > /dev/null || echo "no sealing here"
  fi

  start() {
    # sockets of a journald that was killed: without this the wait below ends at
    # once, and /dev/log can lead nowhere for a moment while they are made anew
    rm -f /run/systemd/journal/stdout /run/systemd/journal/socket /run/systemd/journal/dev-log /dev/log
    "$journald" &
    pid=$!
    for _ in $(seq 100); do [ -S /run/systemd/journal/stdout ] && { [ -S /run/systemd/journal/dev-log ] || [ -S /dev/log ]; } && break; sleep 0.1; done
    [ -e /dev/log ] || ln -s /run/systemd/journal/dev-log /dev/log # systemd 219 makes /dev/log itself
    sleep 0.5
    kill -0 $pid || { wait $pid || echo "journald stopped with status $?"; exit 1; }
  }
  synced() { # until the last message is in the files
    logger -t forensicat-test "sync $1"
    for _ in $(seq 100); do
      journalctl -D "$dir" -q -o cat -t forensicat-test 2> /dev/null | grep -qx "sync $1" && return
      sleep 0.1
    done
    echo "journald never wrote message $1"; exit 1
  }
  messages() {
    for p in emerg alert crit err warning notice info debug; do
      logger -p "daemon.$p" -t "prio-$p" "a $p message, round $1"
    done
    logger -p authpriv.info -t 'sshd[4242]' "Accepted publickey for root from 192.0.2.7 port 50022 ssh2"
    logger -t umlaut "Grüße aus Köln, 日本語, 🐈 ($1)"
    printf 'Latin-1: caf\351 (%s)' "$1" | logger -t latin1
    logger -t odd "=equals= tab	and trailing space "
    echo "from stdout, round $1" | systemd-cat -t stdout-test -p warning || true
    # the native protocol, with every kind of value
    perl -MSocket -e '
      my $round = shift;
      socket(my $s, PF_UNIX, SOCK_DGRAM, 0) or die;
      setsockopt($s, SOL_SOCKET, SO_SNDBUF, 1 << 20);
      sub entry {
        my $b = "";
        while (my ($n, $v) = splice(@_, 0, 2)) {
          $b .= $v =~ /\n/ ? "$n\n" . pack("Q<", length $v) . "$v\n" : "$n=$v\n";
        }
        send($s, $b, 0, sockaddr_un("/run/systemd/journal/socket")) or die "send: $!";
      }
      entry(MESSAGE => "native $round", PRIORITY => 5, SYSLOG_IDENTIFIER => "native", EMPTY => "", SPACES => "  ");
      entry(MESSAGE => "twice", TAG => "one", TAG => "two", TAG => "one", SAME => "x", SAME => "x");
      entry(MESSAGE => "line one\nline two\n\nline four\n", BINARY => join("", map chr, 0..255) . "\n");
      entry(MESSAGE => "no equals sign", VALUE => "a=b=c", QUOTES => "\"\x27\\");
      for my $n (7, 8, 62, 63, 64, 500, 511, 512, 513, 4096, 65535, 65536, 65537, 150000) {
        entry(MESSAGE => "value of $n", BLOB => "v" x $n, NOISE => join("", map chr(33 + int rand 90), 1..($n > 70000 ? 9 : $n)));
      }
      entry(NOTE => "no message in this one", COREDUMP => "\x7fELF" . "\0" x 3000 . "\n");
      entry(map(("FIELD_$_", "value $_"), 1..300));
    ' "$1"
    chmod 666 /run/systemd/journal/socket /dev/log
    perl -e '$( = $) = "1000 1000"; $< = $> = 1000; exec @ARGV' logger -t usertest "from uid 1000, round $1"
    for i in $(seq 60); do echo "burst $i of round $1"; done | logger -t burst
  }

  start
  for round in 1 2; do
    messages $round; synced "$round"
    kill -USR2 $pid; sleep 1.2 # rotate: archived files
  done
  messages 3; synced 3
  kill -9 $pid; wait $pid || true # the next journald sets this one aside
  start
  messages 4; synced 4
  kill -9 $pid; wait $pid || true # left as they were, open

  cd /
  for f in ".$dir"/*; do
    case $f in *.journal | *.journal~) ;; *) continue ;; esac
    mkdir -p "/exports/$NAME/$(dirname "$f")"
    journalctl --file "$f" -o export --all -q --no-pager > "/exports/$NAME/$f.export"
    mkdir -p "/out/$NAME/$(dirname "$f")"
    cp --sparse=always "$f" "/out/$NAME/$f"
  done
  chmod -R a+rX "/out/$NAME" "/exports/$NAME"
  [ -z "${OWNER:-}" ] || chown -R "$OWNER" "/out/$NAME" "/exports/$NAME"
  ls "/out/$NAME$dir" | sed "s/^/  /"
}

mkdir -p "$out" "$exports"
status=0
pids=()
for name in "$@"; do
  [ ! -e "$out/$name" ] || { echo "$out/$name exists"; exit 1; }
  [ "$name" != centos7 ] || mount_right="--cap-add SYS_ADMIN --security-opt apparmor=unconfined"
  # shellcheck disable=SC2086
  docker run --rm -i --hostname "test-$name" -e NAME="$name" -e BEFORE -e OWNER="$(id -u):$(id -g)" \
    -e SEAL="$([ "$name" = debian12 ] && echo 1)" ${mount_right:-} ${DOCKER_RUN_ARGS:-} \
    -v "$out:/out" -v "$exports:/exports" "${image[$name]}" \
    bash -c "$(declare -f inside); inside" > "$exports/$name.log" 2>&1 &
  pids+=($!)
  mount_right=
done
for p in "${pids[@]}"; do wait "$p" || status=1; done
for name in "$@"; do cat "$exports/$name.log"; done
exit $status
