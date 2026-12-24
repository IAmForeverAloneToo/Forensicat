#!/usr/bin/env python3
"""Writes COUNT made-up entries in the journal export format to stdout, for a
large journal:

  make_big.py 100000 | /usr/lib/systemd/systemd-journal-remote -o DIR/big.journal -

systemd-journal-remote (its own package) turns them into journal files and
rotates them by size. The same COUNT always gives the same entries.
"""
import random
import sys

r = random.Random(5)
realtime, monotonic = 1700000000000000, 10**7
out = sys.stdout.buffer
for i in range(int(sys.argv[1])):
    realtime += r.randrange(1, 5000000)
    monotonic += r.randrange(1, 5000)
    unit = r.choice(["sshd", "cron", "kernel", "nginx", "systemd", "dockerd"])
    address = f"10.{r.randrange(256)}.{r.randrange(256)}.{r.randrange(256)}"
    out.write(
        f"""__REALTIME_TIMESTAMP={realtime}
__MONOTONIC_TIMESTAMP={monotonic}
_BOOT_ID=0123456789abcdef0123456789abcdef
_MACHINE_ID=fedcba9876543210fedcba9876543210
_HOSTNAME=bighost
PRIORITY={r.randrange(8)}
SYSLOG_IDENTIFIER={unit}
_COMM={unit}
_PID={r.randrange(1, 30000)}
_UID={r.choice([0, 0, 33, 1000])}
_TRANSPORT=syslog
_SOURCE_REALTIME_TIMESTAMP={realtime - r.randrange(900)}
MESSAGE=request {i} from {address} took {r.random():.6f} s {"x" * r.choice([0, 0, 0, 900])}

""".encode()
    )
