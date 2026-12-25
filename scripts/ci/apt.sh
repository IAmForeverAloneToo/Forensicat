#!/usr/bin/env bash
# Install Ubuntu packages on a runner with a time limit, and try again when the mirror
# stalls (an apt step here once hung for 38 minutes).
#   scripts/ci/apt.sh <package...>
#   scripts/ci/apt.sh --pinned     libfsntfs-utils (a second independent USN reader) and
#                                  pst-utils (libpst's lspst, the second Outlook PST
#                                  reference), test-only, pinned by version and by the
#                                  SHA-256 of their .deb files (Ubuntu noble universe)
set -euo pipefail
opts=(-q -o Acquire::Retries=3 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=60)
# fetch <directory> <command...>: runs a command that downloads into the directory. It is stopped
# only when less than 1 MB arrived in 30 s, so a slow mirror gets the time it needs, and is then
# tried again (apt goes on with what it has) from Ubuntu's own mirror instead of the runner's.
fetch() {
  local dir="$1" n pid before now quiet; shift
  for n in 1 2 3 4; do
    "$@" & pid=$!
    before=$(size "$dir"); quiet=0
    while sleep 2; kill -0 "$pid" 2>/dev/null; do
      now=$(size "$dir"); quiet=$((quiet + 2))
      if [ $((now - before)) -ge 1000000 ] || [ "$now" -lt "$before" ]; then before=$now; quiet=0; fi
      if [ "$quiet" -ge "${APT_QUIET:-30}" ]; then
        echo "attempt $n: under 1 MB in $quiet s, stopped: $*" >&2
        sudo pkill -TERM -P "$pid" || true; sudo kill -TERM "$pid" || true
        sleep 5
        sudo pkill -KILL -P "$pid" || true; sudo kill -KILL "$pid" 2>/dev/null || true
      fi
    done
    if wait "$pid"; then return 0; fi
    echo "attempt $n failed: $*" >&2
    if [ -f "$mirrors" ]; then # lines of "<url> priority:<n>", the lowest first
      sudo sed -i -E '/azure/s/priority:[0-9]+/priority:9/' "$mirrors"
    fi
  done
  return 1
}
# apt moves its files while du looks: du then complains about the one that went and exits 1,
# but still gives the total
size() { { sudo du -sb "$1" 2>/dev/null || true; } | awk '{ n = $1 } END { print n + 0 }'; }
mirrors=/etc/apt/apt-mirrors.txt
get() {
  fetch /var/cache/apt/archives sudo apt-get "${opts[@]}" install -y --download-only "$@"
  # nothing is left to download here
  timeout -k 10 600 sudo apt-get "${opts[@]}" install -y "$@"
}
fetch /var/lib/apt/lists sudo apt-get "${opts[@]}" update
if [ "${1:-}" = --pinned ]; then
  d="$(mktemp -d)"; cd "$d"
  fetch "$d" apt-get "${opts[@]}" download libfsntfs-utils=20200921-2.1build1 libfsntfs1t64=20200921-2.1build1 \
    pst-utils=0.6.76-1.1build1 libpst4t64=0.6.76-1.1build1
  printf '%s  %s\n' \
    14b37e7b7992edb3f3b004338395fd8ea59b61a9ff9d265bcc23d5aa6cbfb87c libfsntfs-utils_20200921-2.1build1_amd64.deb \
    691837f160c4f7b0366879322aa17dae2c01606a4f02109e73aa4c6a9742998c libfsntfs1t64_20200921-2.1build1_amd64.deb \
    aadfc35b93b4aa3a0659a016191f83821d9eee5fc3aa8a9887833a212332b7b5 pst-utils_0.6.76-1.1build1_amd64.deb \
    e29e17dc3a7d7944e48c26a14f25991dcb3b668cc4e4f19f506d102b7797c075 libpst4t64_0.6.76-1.1build1_amd64.deb \
    | sha256sum -c -
  get ./*.deb
else
  get "$@"
fi
