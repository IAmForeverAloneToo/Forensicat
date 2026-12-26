#!/bin/sh
# guest.sh <step> ...: what vm.py runs as root inside a virtual machine. Only for
# a machine that is thrown away: it plants made-up evidence and mounts two disks.
#   prepare <pounce> <public key>   disks, program, evidence; prints what this system is
#   reference                       what find, sha256sum, stat and getcap say is there
#   root | service | user           collect as root, as a systemd service, as an ordinary user
#   finish                          wait for the detached run, look at what is left
#   memory <pounce> <marker>        the memory steps; also alone, on a machine without the others.
#                                   The last one: the kernel's lockdown cannot be undone
# Results go to /out.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tools=$here/../linux-collector
PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin
step=$1; shift

files_atime() { find /data /home/ann -type f -printf '%A@ %p\n' | sort -k 2; }

service() { # <name> <command>: run it as a systemd service, and write how that ended to /out/<name>.txt
    name=$1; shift
    printf '[Service]\nExecStart=%s\nRemainAfterExit=yes\n%b' "$*" "${LIMITS:-}" > "/run/systemd/system/$name.service"
    systemctl daemon-reload
    systemctl start "$name" || :
    sleep 1
    while systemctl show -p SubState "$name" | grep -qE 'running|start'; do sleep 1; done
    systemctl show -p SubState -p Result -p ExecMainStatus "$name" > "/out/$name.txt"
    systemctl stop "$name" || :
}

settled() {
    # let the first boot finish, so that it does not write while we compare
    if command -v cloud-init > /dev/null; then timeout 900 cloud-init status --wait > /dev/null 2>&1 || :; fi
    # and the services that boot started: Rocky's kdump builds an initramfs in /var/tmp, whose
    # folders were gone again while pounce listed them
    for _ in $(seq 300); do
        case $(systemctl is-system-running 2>/dev/null) in
        initializing | starting) sleep 1 ;;
        *) break ;;
        esac
    done
}

refusals() { # what SELinux or AppArmor refused, to pounce or because of it
    { cat /var/log/audit/audit.log 2>/dev/null; journalctl -b --no-pager 2>/dev/null; dmesg; } |
        grep -aiE '(avc: +denied|apparmor="DENIED")' || :
}

# only the memory steps: what else is collected has its own run
image() { pounce --foreground --out "/out/$1" --profile quick --memory full \
    --skip filesystem_walk --skip commands --skip containers > "/out/$1.txt" 2>&1 && c=0 || c=$?; echo $c > "/out/$1.rc"; }

case $step in
prepare)
    settled
    systemctl list-jobs --no-legend 2>/dev/null || :
    # timers that would install, index or rotate in the middle of the test
    for t in $(systemctl list-timers --all --no-legend 2>/dev/null | grep -o '[^ ]*\.timer'); do systemctl stop "$t" || :; done
    systemctl stop unattended-upgrades packagekit 2>/dev/null || :
    # and cron, which would run the planted table of ann each minute: on the newest systems that starts
    # the user's systemd, which reads the planted autostart entry and moves its access time
    for s in crond cron atd; do systemctl stop "$s" 2>/dev/null || :; done
    mkdir -p /out /data /home/ann
    # strictatime: every read that is not asked to leave the access time alone shows
    mount -o strictatime LABEL=data /data
    homes=none
    if modprobe btrfs 2>/dev/null || grep -qw btrfs /proc/filesystems; then
        mount -o strictatime LABEL=homes /home/ann
        homes=btrfs
    fi
    install -m 755 "$1" /usr/local/bin/pounce
    # plant.sh writes over these; where the system keeps real ones, put them back
    real="/var/log/audit/audit.log /var/log/auth.log /var/lib/lastlog/lastlog2.db"
    mkdir /out/keep
    for f in $real; do [ ! -s "$f" ] || cp "$f" "/out/keep/$(basename "$f")"; done
    sh "$tools/plant.sh"
    for f in $real; do
        k=/out/keep/$(basename "$f")
        [ ! -f "$k" ] || cat "$k" > "$f"
    done
    rm -f /var/lib/lastlog/lastlog2.db-wal # made up; SQLite would use it, then remove it
    rm -r /out/keep
    # a real login for ann
    printf '%s\n' "$2" >> /home/ann/.ssh/authorized_keys
    chown 4001:4001 /home/ann /home/ann/.ssh /home/ann/.ssh/authorized_keys
    chmod 700 /home/ann /home/ann/.ssh; chmod 600 /home/ann/.ssh/authorized_keys
    if command -v setcap > /dev/null; then
        cp /bin/cat /usr/local/bin/cap-cat
        setcap cap_net_raw,cap_dac_read_search+ep /usr/local/bin/cap-cat
    fi
    # 512 MiB with three bits of data in it
    truncate -s 512M /var/log/sparse.bin
    for at in 0 100 511; do echo "data at $at" | dd of=/var/log/sparse.bin bs=1M seek=$at conv=notrunc 2>/dev/null; done
    if command -v restorecon > /dev/null; then restorecon -RF /home/ann /usr/local/bin /etc /var/log /root > /dev/null 2>&1 || :; fi
    printf '{"kernel":"%s","root_fs":"%s","root_device":"%s","homes":"%s","selinux":"%s","apparmor":"%s","lockdown":"%s","systemd":"%s","auditd":"%s","machine_id":"%s"}\n' \
        "$(uname -r)" "$(findmnt -no FSTYPE /)" "$(findmnt -no SOURCE /)" "$homes" \
        "$(getenforce 2>/dev/null || echo none)" "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo none)" \
        "$(cat /sys/kernel/security/lockdown 2>/dev/null || echo none)" \
        "$(systemctl --version | sed -n '1s/systemd \([0-9]*\).*/\1/p')" "$(systemctl is-active auditd 2>/dev/null || :)" \
        "$(cat /etc/machine-id)"
    ;;
reference)
    cp "$(readlink -f "$(command -v sh)")" /tmp/gone
    setsid /tmp/gone -c "sleep 86400; :" > /dev/null 2>&1 < /dev/null &
    gone=$!
    until [ "$(readlink /proc/$gone/exe)" = /tmp/gone ]; do sleep 0.2; done
    rm /tmp/gone
    echo $gone > /out/gone.pid
    sh "$tools/reference.sh" /out/reference
    ! command -v getcap > /dev/null || getcap -r /usr /opt /home /root 2>/dev/null > /out/getcap.txt
    # who logged in, as this system tells it
    { last -w ann 2>/dev/null || last ann 2>/dev/null || :; } > /out/last.txt
    # birth times, where this system's stat can tell
    find /etc /data /home/ann -type f -exec stat -c '%W %n' {} + > /out/birth.txt
    sleep 1
    files_atime > /out/atime-before.txt
    ;;
root)
    code=0
    pounce --foreground --out /out/root --profile full --memory targeted > /out/root.txt 2>&1 || code=$?
    echo $code > /out/root.rc
    files_atime > /out/atime-after.txt
    # and that this would have shown: read one file the ordinary way
    sleep 1; cat /data/site/cmd.jsp > /dev/null
    files_atime > /out/atime-cat.txt
    sh "$tools/reference.sh" /out/after
    ;;
service)
    # started by systemd, as an agent or a scheduled job would be: another SELinux domain
    service pounce-test /usr/local/bin/pounce --foreground --out /out/service --profile quick
    # from /tmp, where SELinux lets no service start a program: its refusal has to show below
    cp /usr/local/bin/pounce /tmp/refused-copy
    service refused-test /tmp/refused-copy --version
    if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
        chcon -t bin_t /tmp/refused-copy
        service labelled-test /tmp/refused-copy --version
    fi
    rm /tmp/refused-copy
    ;;
user)
    mkdir -m 777 /out/user
    # disks that systemd mounts on first use (/efi on Rocky Linux 9), not in use now
    findmnt -rn -t autofs -o TARGET | grep -v '^/proc/' | sort -u > /out/autofs.txt || :
    while read -r at; do umount "$at" 2>/dev/null || :; done < /out/autofs.txt
    code=0
    # rpm -Va looks at packaged files on /boot/efi, which mounts it; the run as root had it
    su ann -s /bin/sh -c 'pounce --foreground --skip package_checks --out /out/user' > /out/user.txt 2>&1 || code=$?
    echo $code > /out/user.rc
    while read -r at; do findmnt -rn -o TARGET,FSTYPE "$at" | grep -v ' autofs$' || :; done < /out/autofs.txt > /out/automounted.txt
    ;;
finish)
    code=5
    while [ $code = 5 ]; do
        code=0; pounce status /out/detached > /out/detached.json || code=$?
        sleep 1
    done
    echo $code > /out/detached.rc
    kill "$(cat /out/gone.pid)"
    pgrep -l pounce > /out/left.txt || :
    refusals > /out/denied.txt
    # who made systemd mount a disk that it mounts on first use
    journalctl -b --no-pager 2>/dev/null | grep -a 'Got automount request' > /out/automount-requests.txt || :
    ;;
memory)
    settled
    mkdir -p /out/planted
    install -m 755 "$1" /usr/local/bin/pounce
    # the kernel moves even locked pages to make room for large ones: 1,499 of 2,048 on Fedora
    # while the image was taken. Such a page proves nothing, so ask it not to
    [ ! -e /proc/sys/vm/compact_unevictable_allowed ] || echo 0 > /proc/sys/vm/compact_unevictable_allowed || :
    # three processes, one for each rule that picks processes to dump
    install -m 755 "$2" /var/tmp/vm-marker
    setsid /var/tmp/vm-marker 2048 /out/planted/marker > /dev/null 2>&1 < /dev/null &
    marker=$!
    install -m 755 "$2" /tmp/vm-gone
    setsid /tmp/vm-gone 64 /out/planted/gone > /dev/null 2>&1 < /dev/null &
    gone=$!
    # a UDP socket "connected" to a public address sends nothing
    setsid bash -c 'exec 3<> /dev/udp/8.8.8.8/53; sleep 86400; :' > /dev/null 2>&1 < /dev/null &
    outside=$!
    for f in marker gone; do until [ -e /out/planted/$f.1 ]; do sleep 0.2; done; done
    rm /tmp/vm-gone
    echo $marker > /out/planted/marker.pid; echo $gone > /out/planted/gone.pid; echo $outside > /out/planted/outside.pid
    cat /proc/iomem > /out/planted/iomem.txt
    uname -r > /out/planted/kernel.txt
    image memory
    kill -USR1 $marker
    until [ -e /out/planted/marker.2 ]; do sleep 0.2; done
    # as a service that may neither read physical memory nor use devices
    LIMITS='CapabilityBoundingSet=~CAP_SYS_RAWIO\nDevicePolicy=closed\n' service memory-refused \
        /usr/local/bin/pounce --foreground --out /out/refused --profile quick --memory full \
        --skip filesystem_walk --skip commands --skip containers
    lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo none)
    secure=$(od -An -tu1 -j4 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ' || :)
    # and with the kernel locked down as far as it goes
    case $lockdown in *confidentiality*)
        echo confidentiality > /sys/kernel/security/lockdown
        image locked
        ;;
    esac
    kill $marker $gone $outside
    refusals | grep pounce > /out/memory-denied.txt || :
    printf '{"kernel":"%s","secure_boot":"%s","lockdown":"%s"}\n' "$(uname -r)" "${secure:-none}" "$lockdown"
    ;;
esac
