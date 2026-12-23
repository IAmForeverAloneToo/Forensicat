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
again() { # <seconds> <command...>: tries again with twice, then four times the seconds
  local limit="$1" n; shift
  for n in 1 2 3; do
    if timeout -k 10 "$limit" "$@"; then return 0; fi
    echo "attempt $n failed or took over $limit s: $*" >&2
    limit=$((limit * 2))
    sleep 3
  done
  return 1
}
# The mirror is what stalls, so the packages are downloaded with a short limit first and
# installed, with nothing left to download, afterwards.
get() {
  again 45 sudo apt-get "${opts[@]}" install -y --download-only "$@"
  again 300 sudo apt-get "${opts[@]}" install -y "$@"
}
again 45 sudo apt-get "${opts[@]}" update
if [ "${1:-}" = --pinned ]; then
  d="$(mktemp -d)"; cd "$d"
  again 45 apt-get "${opts[@]}" download libfsntfs-utils=20200921-2.1build1 libfsntfs1t64=20200921-2.1build1 \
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
