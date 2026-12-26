#!/bin/sh
# distro.sh <image> <pounce> <forensicat> <results folder>: plant evidence in a
# container of the image, work out what is there with the container's own tools,
# collect it with pounce as root (with the timeline, made in the container too)
# and as an ordinary user, and check both.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image="$1"; pounce=$(realpath "$2"); forensicat=$(realpath "$3"); res=$(realpath "$4")/$(printf %s "$image" | tr '/:' '__')
[ ! -e "$res" ] || { echo "$res exists already" >&2; exit 1; }
mkdir -p "$res"; chmod 755 "$res"
# a registry may not answer for a while. Only fetching the image is tried again, never what follows
n=1
until docker image inspect "$image" >/dev/null 2>&1 || timeout 120 docker pull -q "$image" >/dev/null; do
    [ "$n" -lt 4 ] || { echo "$image could not be fetched" >&2; exit 1; }
    sleep $((n * 15)); n=$((n + 1))
done
# with SYS_PTRACE: where the host has Yama, as Ubuntu does, a container's root may not read the
# memory of another process without it, and the dump below would rightly fail
c=$(docker run -d --cap-add SYS_PTRACE -v "$here:/t:ro" -v "$pounce:/pounce:ro" -v "$forensicat:/forensicat:ro" -v "$res:/out" "$image" sleep 600)
trap 'docker rm -f "$c" >/dev/null' EXIT
docker exec "$c" sh -c '
set -eu
command -v find >/dev/null || (dnf -y -q install findutils || yum -y -q install findutils || zypper -n -q install findutils) >/dev/null 2>&1
sh /t/plant.sh
sh /t/reference.sh /out/reference
# a program whose file goes away while it runs. The name lets BusyBox, where
# every program is one file that looks at its own name, still work
sh=$(readlink -f "$(command -v sh)")
cp "$sh" /tmp/busybox-gone
if [ "$sh" = /bin/busybox ]; then /tmp/busybox-gone sh -c "sleep 300; :" & else /tmp/busybox-gone -c "sleep 300; :" & fi
sleep 1
rm /tmp/busybox-gone
# the processes that will still be there, as the kernel tells it. This shell and
# its children hold all of this text in their command line
for p in /proc/[0-9]*; do
    printf "%s %s\n" "${p#/proc/}" "$(tr "\000\n" "  " < "$p/cmdline" 2>/dev/null)"
done | grep "slee[p]" | grep -v "set -eu" > /out/reference/processes
mkdir -p /out/root /out/user
chmod 777 /out/user'
code=0
docker exec "$c" /pounce --foreground --out /out/root --profile full --memory targeted --parse > "$res/root.txt" 2>&1 || code=$?
echo "$code" > "$res/root.rc"
# ann has no rights over most of it
code=0
docker exec -u 4001:4001 "$c" /pounce --foreground --out /out/user > "$res/user.txt" 2>&1 || code=$?
echo "$code" > "$res/user.rc"
docker exec "$c" sh -c "chown -R $(id -u):$(id -g) /out && chmod -R u+rwX,go+rX /out"
echo "== $image as root"
python3 "$here/check.py" "$res/root" --reference "$res/reference" --planted \
    --allow-change /etc/mtab
test "$(cat "$res/root.rc")" = 0
tar --zstd -xOf "$res"/root/*.tar.zst 09_LiveData/live/processes.jsonl > "$res/processes.jsonl"
python3 - "$res" <<'PY'
import glob, json, sys
root = json.load(open(glob.glob(sys.argv[1] + "/root/*.manifest.json")[0]))
gone = [f for f in root["files"] if f["target"] == "live.deleted_programs"]
print("deleted programs:", [(f["source"], f["link_target"]) for f in gone])
assert any(f["link_target"] == "/tmp/busybox-gone (deleted)" for f in gone), "deleted program missed"
live = [json.loads(l) for l in open(sys.argv[1] + "/processes.jsonl")]
held = [p for p in live if p.get("image_path") == "/tmp/busybox-gone"]
assert len(held) == 1 and held[0]["image_deleted"] and held[0]["image_sha256"] == gone[0]["sha256"], held
cores = [f for f in root["files"] if f["method"] == "proc_mem" and "busybox-gone" in f["path"]]
assert len(cores) == 1 and cores[0]["status"] == "complete" and cores[0]["size"] > 100_000, cores
user = json.load(open(glob.glob(sys.argv[1] + "/user/*.manifest.json")[0]))
assert any("not run as root" in w for w in user["warnings"])
own = {f["source"] for f in user["files"] if f["status"] == "complete"}
assert "/home/ann/.bash_history" in own and "/etc/passwd" in own
assert "/root/.bash_history" not in own
PY
echo "== $image: the timeline"
python3 - "$res"/root/*.timeline "$(basename "$res"/root/*.status.json)" <<'PY'
import collections, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
parse = json.loads((out.parent / sys.argv[2]).read_text())["parse"]
print(parse)
# 3: the planted journal is a signature and nothing else. That file, and no other, is an error
assert parse["state"] == "complete_with_problems" and parse["exit_code"] == 3
lines = [json.loads(l) for l in (out / "errors.jsonl").read_text().splitlines()]
errors = [(l["code"], (l["source"] or {}).get("relative_path")) for l in lines if l["severity"] == "error"]
assert errors == [("journal.not_a_journal", "rootfs/run/log/journal/0123/system.journal")], errors
print("warnings:", collections.Counter(l["code"] for l in lines if l["severity"] == "warning"))
seen = collections.Counter(json.loads(l)["source"]["artifact"] for l in (out / "timeline.jsonl").open(encoding="utf-8"))
print("events:", dict(seen))
want = json.loads((out / "manifest.json").read_text())["outputs"]["timeline.jsonl"]["lines"]
assert want == sum(seen.values()) and seen["live_data"] and seen["shell_history"], seen
PY
python3 "$here/../verify_live.py" "$res"/root/*.timeline
python3 "$here/../verify_programs.py" "$res"/root/*.timeline
echo "== $image as an ordinary user"
python3 "$here/check.py" "$res/user" --partial-ok
test "$(cat "$res/user.rc")" = 3
