#!/bin/sh
# What pounce ought to find, worked out by find, sha256sum and readlink:
# reference.sh <output folder>. Run it before pounce. Writes, each with NUL
# after every record so that any name survives:
#   files  "<sha256>  <path>"   regular files under the folders taken whole
#   links  "<path>"             symbolic links under them
#   names  "<path>"             every name on the local file systems
#   real   "<path>" "<path>"    where a planted file is stored that is under a linked folder
#   mountinfo  what is mounted, a line each
#   packages   "<name>=<version>" of each installed package, a line each
set -eu
out="$1"
mkdir -p "$out"
: > "$out/files"; : > "$out/links"

# real folders only: /lib and /var/run are links on most systems
for d in /etc /var/log /run/log/journal /var/spool/cron /var/spool/at \
         /run/systemd/system /run/systemd/transient /run/systemd/generator \
         /usr/lib/systemd/system /usr/lib/systemd/user /usr/lib/systemd/system-generators \
         /usr/local/lib/systemd/system /var/lib/cloud \
         /root/.ssh /home/ann/.ssh /root/.gnupg /home/ann/.gnupg \
         /root/.config/systemd/user /home/ann/.config/systemd/user; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    find "$d" -type l -print0 2>/dev/null >> "$out/links" || :
    # many files to a sha256sum; one at a time where a name holds a backslash, which it would escape
    find "$d" -type f ! -path '*\\*' -exec sha256sum {} + 2>/dev/null | tr '\n' '\000' >> "$out/files" || :
    find "$d" -type f -path '*\\*' -print 2>/dev/null > "$out/.list" || :
    while IFS= read -r f; do
        ! s=$(sha256sum < "$f" 2>/dev/null) || printf '%s  %s\000' "${s%% *}" "$f" >> "$out/files"
    done < "$out/.list"
done
rm -f "$out/.list"
if command -v dpkg-query > /dev/null; then
    dpkg-query -W -f '${Package}=${Version}\n' > "$out/packages"
elif command -v rpm > /dev/null; then
    rpm -qa --qf '%{NAME}=%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' > "$out/packages"
elif command -v apk > /dev/null; then
    apk list -I 2>/dev/null | sed -n 's/^\(.*\)-\([^-]*-r[0-9]*\) .*/\1=\2/p' > "$out/packages"
fi
find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /var/run \
    -o -path /var/lock -o -path "$out" \) -prune -o -print0 2>/dev/null > "$out/names" || :
for f in /var/lib/cloud/instance/user-data.txt; do
    [ ! -e "$f" ] || printf '%s\000%s\000' "$f" "$(readlink -f "$f")"
done > "$out/real"
# after find, which can make systemd mount something
cat /proc/self/mountinfo > "$out/mountinfo"
