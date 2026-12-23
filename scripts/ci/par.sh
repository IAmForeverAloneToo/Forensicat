# shellcheck shell=bash
# Run independent checks of one CI step at the same time (sourced by the workflows).
#
#   source scripts/ci/par.sh
#   par "name" command args...     start a check (a command or a shell function)
#   par_wait                       print every check's output and exit status, and
#                                  fail when any of them failed
#
# Each check runs in its own subshell under `set -euo pipefail`, so it stops at its
# first failing command just as a step does. PAR_JOBS checks run at once (default: one
# per CPU). A check that starts others itself is not supported.
PAR_JOBS="${PAR_JOBS:-$(nproc)}"
PAR_DIR="$(mktemp -d)"
PAR_NAMES=()
exec {PAR_OUT}>&1   # where the start and end of each check is shown as it happens

par() {
  local name="$1" i="${#PAR_NAMES[@]}"; shift
  PAR_NAMES+=("$name")
  while [ "$(jobs -rp | wc -l)" -ge "$PAR_JOBS" ]; do wait -n || true; done
  (
    t=$SECONDS
    trap 'rc=$?; echo "$rc" > "$PAR_DIR/$i.rc"; echo "[$(date +%T)] exit status $rc after $((SECONDS - t)) s: $name" >&$PAR_OUT' EXIT
    echo "[$(date +%T)] start: $name" >&$PAR_OUT
    set -euo pipefail
    "$@"
  ) > "$PAR_DIR/$i.log" 2>&1 &
}

par_wait() {
  wait || true
  local i rc failed=()
  for i in "${!PAR_NAMES[@]}"; do
    rc="$(cat "$PAR_DIR/$i.rc" 2>/dev/null || echo "none: the check was killed")"
    echo "::group::${PAR_NAMES[$i]}: exit status $rc"
    cat "$PAR_DIR/$i.log"
    echo "::endgroup::"
    [ "$rc" = 0 ] || failed+=("${PAR_NAMES[$i]} (exit status $rc)")
  done
  local n="${#PAR_NAMES[@]}"
  PAR_NAMES=(); rm -rf "$PAR_DIR"; PAR_DIR="$(mktemp -d)"
  if [ "$n" -eq 0 ]; then echo "::error::par_wait: no check was started"; return 1; fi
  if [ "${#failed[@]}" -gt 0 ]; then
    printf '::error::failed: %s\n' "${failed[@]}"
    return 1
  fi
  echo "all $n checks passed"
}
