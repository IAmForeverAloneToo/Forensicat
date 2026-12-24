#!/bin/sh
# minimal.sh <pounce> <results folder>: run pounce where there is nothing else:
# no shell, no library, no /etc, no passwd file. Then again with a read-only
# root and no capabilities at all.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
pounce=$(realpath "$1"); res=$(realpath "$2")/minimal
[ ! -e "$res" ] || { echo "$res exists already" >&2; exit 1; }
mkdir -p "$res/a" "$res/b" "$res/image"
chmod 777 "$res/a" "$res/b"
cp "$pounce" "$res/image/pounce"
printf 'FROM scratch\nCOPY pounce /pounce\n' > "$res/image/Dockerfile"
docker build -q -t pounce-minimal "$res/image" > /dev/null
rm -r "$res/image"
trap 'docker rmi -f pounce-minimal > /dev/null' EXIT
me=$(id -u):$(id -g)
for run in a b; do
    case $run in
        a) what="root"; set -- ;;
        b) what="user 4001, read-only, no capabilities"; set -- --user 4001:4001 --read-only --cap-drop ALL ;;
    esac
    code=0
    docker run --rm "$@" -v "$res/$run:/out" pounce-minimal /pounce --foreground --out /out > "$res/$run.txt" 2>&1 || code=$?
    docker run --rm -v "$res/$run:/out" busybox chown -R "$me" /out
    echo "== nothing but pounce, as $what: exit $code"
    tail -4 "$res/$run.txt"
    # nothing here is out of an ordinary user's reach but the kernel's list of BPF programs
    case $run in
        a) test $code = 0; python3 "$here/check.py" "$res/$run" ;;
        b) test $code = 3; python3 "$here/check.py" "$res/$run" --partial-ok
           grep -E "WARN +(Partial|Failed)" "$res"/b/*.log | grep -v "Failed    live.bpf_programs" && exit 1 ;;
    esac
done
grep -q "not run as root" "$res"/b/*.log
