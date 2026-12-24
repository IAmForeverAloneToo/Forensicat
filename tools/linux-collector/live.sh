#!/bin/sh
# live.sh <pounce> <forensicat> <results folder>: plant evidence on this very
# system, collect it as root, as an ordinary user, detached, without statx and with
# a mount that refuses root, and check all of them. For a CI runner or another machine that is thrown away afterwards.
# Needs root, python3, GNU tar, zstd, getcap, setpriv, strace and bindfs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
pounce=$(realpath "$1"); forensicat=$(realpath "$2"); res=$(realpath "$3")/live
[ ! -e "$res" ] || { echo "$res exists already" >&2; exit 1; }
mkdir -p "$res/user"
# an ordinary user has to reach the program
install -m 755 "$pounce" /usr/local/bin/pounce
pounce=/usr/local/bin/pounce

sh "$here/plant.sh"
cp /bin/cat /usr/local/bin/cap-cat
setcap cap_net_raw,cap_dac_read_search+ep /usr/local/bin/cap-cat
cp "$(readlink -f "$(command -v sh)")" /tmp/gone
/tmp/gone -c "sleep 1800; :" > /dev/null 2>&1 &
gone=$!
until [ "$(readlink /proc/$gone/exe)" = /tmp/gone ]; do sleep 0.1; done
rm /tmp/gone
python3 "$here/joins.py" plant "$res/joins.json"
sh "$here/reference.sh" "$res/reference"

echo "== as root"
code=0
"$pounce" --foreground --out "$res/root" --profile full > "$res/root.txt" 2>&1 || code=$?
tail -4 "$res/root.txt"
kill $gone
python3 "$here/joins.py" stop "$res/joins.json"
# a running system moves: ask it again. Logs, and what the cloud provider's agent
# keeps, can come and go in between
sh "$here/reference.sh" "$res/after"
python3 "$here/check.py" "$res/root" --reference "$res/reference" --after "$res/after" --planted \
    --allow-change /etc/mtab --allow-change /var/log --allow-change /var/lib/waagent --allow-change "$res"
test $code = 0
col=$(ls "$res"/root/*.tar.zst)
getcap -r /usr /opt /home /root 2>/dev/null > "$res/getcap.txt"
tar --zstd -xOf "$col" 01_FileSystem/capabilities.csv > "$res/capabilities.csv"
python3 - "$res" "$(ls "$res"/root/*.manifest.json)" $gone <<'PY'
import csv, json, re, sys
res, manifest, pid = sys.argv[1:]
want = {}
for l in open(res + "/getcap.txt"):
    path, caps = l.rstrip("\n").replace(" = ", " ").rsplit(" ", 1)
    want[path] = set(re.split("[=+]", caps)[0].split(","))
got = {r["FullName"]: set(re.split("[ ,]", r["Permitted"].lower())) for r in
       csv.DictReader(open(res + "/capabilities.csv", encoding="utf-8-sig", newline=""))
       if r["FullName"].startswith(("/usr/", "/opt/", "/home/", "/root/"))}
print(f"file capabilities: getcap {len(want)}, pounce {len(got)}")
assert want == got and "/usr/local/bin/cap-cat" in got, sorted(set(want) ^ set(got)) or (want, got)
m = json.load(open(manifest))
assert any(f["source"] == f"/proc/{pid}/exe" and f["status"] == "complete" for f in m["files"]), "deleted program missed"
PY

echo "== as on a kernel before 4.11, which has no statx"
code=0
strace -f -qq -o "$res/strace.txt" -e trace=statx -e inject=statx:error=ENOSYS \
    "$pounce" --foreground --out "$res/no-statx" --profile quick > "$res/no-statx.txt" 2>&1 || code=$?
grep -q INJECTED "$res/strace.txt"
test $code = 0
python3 - "$(ls "$res"/root/*.manifest.json)" "$(ls "$res"/no-statx/*.manifest.json)" <<'PY'
import json, sys
a, b = ({f["source"]: f for f in json.load(open(p))["files"] if f["source"].startswith("/etc/") and f["method"] == "api"} for p in sys.argv[1:])
keys = ("sha256", "size", "modified_utc", "unix")
bad = [p for p in b if p not in a or any(a[p][k] != b[p][k] for k in keys)]
print(f"{len(b)} files under /etc: {len(b) - len(bad)} with the same content, times, owner and mode as before")
assert len(b) > 100 and not bad and not any(f["created_utc"] for f in b.values()), bad[:10]
PY

echo "== with a user's own FUSE mount, which refuses even root"
mkdir -p /home/ann/mnt "$res/refused"
chown 4001:4001 /home/ann/mnt
setpriv --reuid 4001 --regid 4001 --clear-groups bindfs --no-allow-other /home/ann/Downloads /home/ann/mnt
code=0
"$pounce" --foreground --out "$res/refused" --profile quick > "$res/refused.txt" 2>&1 || code=$?
setpriv --reuid 4001 --regid 4001 --clear-groups fusermount -u /home/ann/mnt
test $code = 3
python3 - "$(ls "$res"/refused/*.manifest.json)" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
bad = {t["id"]: t["notes"] for t in m["targets"] if t["status"] in ("partial", "failed")}
print("partial or failed:", bad)
assert list(bad) == ["filesystem.home_listings"] and "/home/ann/mnt" in str(bad)
assert any(f["path"] == "05_UserData/ann/home_listing.csv" and f["size"] > 1000 for f in m["files"])
PY

echo "== as an ordinary user"
chmod 777 "$res/user"
code=0
setpriv --reuid 4001 --regid 4001 --clear-groups "$pounce" --foreground --out "$res/user" > "$res/user.txt" 2>&1 || code=$?
tail -4 "$res/user.txt"
test $code = 3
python3 "$here/check.py" "$res/user" --partial-ok
grep -q "not run as root" "$res"/user/*.log

echo "== detached, from a session that ends"
setsid sh -c "'$pounce' --out '$res/detached' --profile quick" > "$res/detached.txt"
code=5
for i in $(seq 60); do
    code=0; "$pounce" status "$res/detached" > "$res/status.json" || code=$?
    [ $code = 5 ] || break
    sleep 1
done
test $code = 0
grep -q "own session" "$res/status.json"
python3 "$here/check.py" "$res/detached"

echo "== forensicat reads it"
"$forensicat" verify "$col" > "$res/verify.json"
# the planted journal is a signature and nothing else: that one file, and no other, is an error
code=0
"$forensicat" timeline "$col" --out "$res/timeline" || code=$?
python3 - "$res/timeline/errors.jsonl" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
for l in lines:
    print(l["severity"], l["code"], l["source"]["relative_path"], l["message"])
errors = [(l["code"], l["source"]["relative_path"]) for l in lines if l["severity"] == "error"]
assert errors == [("journal.not_a_journal", "rootfs/run/log/journal/0123/system.journal")], errors
PY
test $code = 3
echo "== the running processes and their log lines"
python3 "$here/../verify_live.py" "$res/timeline" --require 50
python3 "$here/joins.py" check "$res/joins.json" "$res/timeline"
