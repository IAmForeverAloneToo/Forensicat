"""Compare Forensicat's $LogFile events with the log records dfir_ntfs reads.
Test tooling only: Forensicat never runs or links dfir_ntfs.

usage: python -I tools/ntfs-eval/logfile_check.py <dfir_ntfs checkout> <output-dir> <input-dir>

For every file the manifest lists with artifact "ntfs_log", dfir_ntfs (an
independent implementation by M. Suhanov) finds the log records and gives
their operations, targets and redo and undo data. This script then works out
by itself, from those bytes, what each transaction did, by the rules in
docs/ntfs-deep.md, and compares the result with timeline.jsonl:

  - one event per change, with the same log sequence numbers, file record,
    names and folders before and after, and $STANDARD_INFORMATION times
  - the event's time, or that there is none
  - sequence numbers, where the log itself gives them
  - the USN records found in the log, and that those left out are in the $J

Exit status 1 on any difference that is not listed with --expected.
"""
import argparse
import collections
import json
import os
import struct
import sys

ap = argparse.ArgumentParser()
ap.add_argument("dfir_ntfs")
ap.add_argument("out")
ap.add_argument("input")
ap.add_argument("--expected", help="JSON: {file: {kind of difference: count}}")
args = ap.parse_args()
sys.path.insert(0, args.dfir_ntfs)
from dfir_ntfs import MFT, USN, Attributes, LogFile as L  # noqa: E402

EPOCH = 116444736000000000
NS = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32AndDos"}
KEYS = ("created", "modified", "entry_modified", "accessed")
CHECKPOINT = {L.OpenAttributeTableDump, L.AttributeNamesDump, L.DirtyPageTableDump, L.TransactionTableDump}


def iso(ft):
    if not ft or ft > 0x7FFFFFFFFFFFFFFF:
        return None
    import datetime
    try:
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=ft // 10**7)
    except OverflowError:
        return None
    return f"{t:%Y-%m-%dT%H:%M:%S}.{ft % 10**7:07d}Z"


def ref(raw):
    return raw & 0xFFFFFFFFFFFF, raw >> 48


def file_name(value):
    """(parent, name, namespace, the four times) of a $FILE_NAME value."""
    if len(value) < 66 or len(value) < 66 + 2 * value[64]:
        return None
    a = Attributes.FileName(value)
    return ref(a.get_parent_directory()), a.get_file_name(), NS.get(a.get_flags()), struct.unpack("<4Q", value[8:40])


def attribute(buf):
    """The $FILE_NAME in an attribute record, if it is one."""
    if len(buf) < 24 or struct.unpack_from("<I", buf)[0] != 0x30 or buf[8]:
        return None
    n, at = struct.unpack_from("<IH", buf, 16)
    return file_name(buf[at:at + n])


def index_entry(buf):
    """(file, name) of an index entry with a $FILE_NAME key."""
    if len(buf) < 16:
        return None
    key = Attributes.IndexEntry(buf).get_attribute()
    if key is None or len(key) <= 66:
        return None
    n = file_name(key)
    return n and (ref(struct.unpack_from("<Q", buf)[0]), n)


def record(buf, size):
    """(sequence, $STANDARD_INFORMATION times, names) of a file record. Where
    the end of the record is lost, of the attributes that are there whole."""
    si, names = None, []
    try:
        frs = MFT.FileRecordSegment(buf + bytes(max(0, size - len(buf))), False)
    except MFT.MasterFileTableException:
        return None
    try:
        for a in frs.attributes():
            if type(a) is MFT.AttributeRecordNonresident or a.value not in buf:
                continue
            if a.type_code == 0x10:
                si = struct.unpack("<4Q", a.value[:32])
            elif a.type_code == 0x30:
                names.append(file_name(a.value))
    except MFT.MasterFileTableException:
        pass
    return struct.unpack_from("<H", buf, 16)[0], si, [n for n in names if n]


def si_update(rec):
    """Old and new times of an update inside $STANDARD_INFORMATION, by position."""
    size = rec.get_target_block_size() * 512 or 1024
    # the attribute is the first of a record: its value follows the record's
    # header (0x38 bytes, or 0x48 in a 4096-byte record) and its own (0x18)
    at = rec.calculate_offset_in_target() - (0x38 if size == 1024 else 0x48) - 0x18
    if rec.get_record_offset() != (0x38 if size == 1024 else 0x48):
        return None

    def times(buf):
        t = {}
        for i, k in enumerate(KEYS):
            o = 8 * i - at
            # up to two low bytes of the first time can be left out
            if -2 <= o < 0 and o + 8 <= len(buf):
                t[k] = int.from_bytes(bytes(-o) + buf[:o + 8], "little")
            if o >= 0 and o + 8 <= len(buf):
                t[k] = struct.unpack_from("<Q", buf, o)[0]
        return t
    new, old = times(rec.get_redo_data()), times(rec.get_undo_data())
    return (old, new) if new else None


def usn_records(rec):
    """The USN records an update writes to $J: data that is nothing else. The
    target is not asked: the table that names it may be of another pass."""
    buf, out = rec.get_redo_data(), []
    while len(buf) >= 60:
        n = struct.unpack_from("<I", buf)[0]
        if n < 60 or n % 8 or n > len(buf):
            return []
        try:
            u = USN.GetUsnRecord(buf[:n])
            if type(u) is USN.USN_RECORD_V2_OR_V3:
                out.append((u.get_usn(), ref(u.get_file_reference_number()), ref(u.get_parent_file_reference_number()),
                            u.get_file_name(), struct.unpack_from("<Q", buf, 32 if buf[4] == 2 else 48)[0], u.get_reason()))
        except (ValueError, NotImplementedError):
            return []
        buf = buf[n:]
    return out


def same(a, b):
    return a[:3] == b[:3]


def cancel(add, rem):
    keep = []
    for a in add:
        hit = next((i for i, r in enumerate(rem) if same(a, r)), None)
        if hit is None:
            keep.append(a)
        else:
            del rem[hit]
    return keep, rem


ENDS = (L.Noop, L.EndTopLevelAction, L.PrepareTransaction, L.CommitTransaction, L.ForgetTransaction)


class Change:
    def __init__(self):
        self.seq, self.created, self.deleted, self.si = None, False, False, None
        self.add, self.rem, self.iadd, self.irem, self.times, self.lsns, self.imoved = [], [], [], [], [], [], []


def transaction(recs):
    """What a transaction did, as comparable tuples."""
    by_file, owners, usns, allocated = {}, [], [], set()
    decoded = []
    for r in recs:
        redo, undo = r.get_redo_operation(), r.get_undo_operation()
        add = index_entry(r.get_redo_data()) if redo in (L.AddIndexEntryRoot, L.AddIndexEntryAllocation) else None
        rem = index_entry(r.get_undo_data()) if undo in (L.AddIndexEntryRoot, L.AddIndexEntryAllocation) else None
        decoded.append((r, redo, add, rem))
        owners += [x for x in (add, rem) if x]
        if redo == L.UpdateNonresidentValue:
            usns += usn_records(r)

    def of(entry, lsn, seq=None):
        c = by_file.setdefault(entry, Change())
        if seq is not None:
            c.seq = seq
        if lsn not in c.lsns:
            c.lsns.append(lsn)
        return c

    def owner(name, entry):
        hits = [f for f, n in owners if same(n, name)]
        return next((f for f in hits if f[0] == entry), hits[0] if hits else (entry, None))

    for r, redo, add, rem in decoded:
        entry, undo = r.calculate_mft_target_number(), r.get_undo_operation()
        if redo == L.InitializeFileRecordSegment:
            x = record(r.get_redo_data(), r.get_target_block_size() * 512 or 1024)
            if x and x[2]:
                c = of(entry, r.lsn, x[0])
                c.created, c.si = True, x[1]
                c.add += x[2]
        elif redo == L.DeallocateFileRecordSegment:
            of(entry, r.lsn).deleted = True
        elif redo in (L.CreateAttribute, L.DeleteAttribute):
            n = attribute(r.get_redo_data() if redo == L.CreateAttribute else r.get_undo_data())
            if n:
                e, s = owner(n, entry)
                (of(e, r.lsn, s).add if redo == L.CreateAttribute else of(e, r.lsn, s).rem).append(n)
        elif redo == L.UpdateResidentValue:
            t = si_update(r)
            if t:
                of(entry, r.lsn).times.append((r.lsn,) + t)
        elif redo == L.Noop and undo == L.DeallocateFileRecordSegment:
            allocated.add(entry)
        if add:
            # an entry with a block below it (flag 1): moved up by a split, not new
            c = of(add[0][0], r.lsn, add[0][1])
            (c.imoved if r.get_redo_data()[12] & 1 else c.iadd).append(add[1])
        if rem and redo in (L.DeleteIndexEntryRoot, L.DeleteIndexEntryAllocation):
            of(rem[0][0], r.lsn, rem[0][1]).irem.append(rem[1])

    # compensation records that do more than end the transaction
    undone = any(r.get_undo_operation() == L.CompensationLogRecord and redo not in ENDS for r, redo, _, _ in decoded)

    def usn_time(entry, reason):
        mine = [u for u in usns if u[1][0] == entry]
        best = [u for u in mine if u[5] & reason] or mine
        return best[0][4] if best else None

    out = []
    for entry, c in by_file.items():
        written = next((t[2]["entry_modified"] for t in reversed(c.times) if t[2].get("entry_modified")), None)

        def op(kind, new, old, time, times=None, lsns=None):
            out.append((kind, entry, c.seq, tuple(lsns or c.lsns), names(new), names(old), iso(time), times))
        c.iadd, c.irem = cancel(c.iadd, c.irem)
        c.imoved, c.irem = cancel(c.imoved, c.irem)
        if c.created:
            op("file_created", c.add, [], usn_time(entry, 0x100) or (c.si and c.si[2]),
               ({}, dict(zip(KEYS, map(iso, c.si)))) if c.si else None)
        if c.deleted:
            # giving back a file record that the transaction itself took is no deletion, and the
            # index entry added before that is taken back with it: nothing has changed
            if not (undone and (c.created or entry in allocated)):
                op("file_deleted", c.irem + [r for r in c.rem if not any(same(r, i) for i in c.irem)], [],
                   usn_time(entry, 0x200))
        elif not c.created:
            c.add, c.rem = cancel(c.add, c.rem)
            new, old = (c.add, c.rem) if c.add or c.rem else (c.iadd, c.irem)
            own = bool(c.add or c.rem)
            kind = {(True, True): "file_renamed", (True, False): "name_added" if own else "index_entry_added",
                    (False, True): "name_removed" if own else "index_entry_removed"}.get((bool(new), bool(old)))
            if kind:
                reason = 0x2000 if kind == "file_renamed" else 0x10000 if own else 0
                op(kind, new, old, usn_time(entry, reason) or written)
            elif c.imoved:
                op("index_entry_moved", c.imoved, [], usn_time(entry, 0) or written)
        for lsn, old, new in c.times:
            if old == new:
                continue
            changed = {k: v for k, v in new.items() if old.get(k) != v}
            op("times_changed", [], [], usn_time(entry, 0x8000) or changed.get("entry_modified") or changed.get("accessed"),
               ({k: iso(v) for k, v in old.items()}, {k: iso(v) for k, v in new.items()}), [lsn])
    return out, usns


def names(n):
    return tuple(sorted((x[1], x[2]) for x in n))


def others(log, path, known):
    """The records dfir_ntfs can decode but does not list: it follows the
    records of the current pass over the log, and pages of earlier passes
    stay in the buffer pages. A record's number says where in the log its
    page belongs, so a number that matches its place in the page is one.
    Also the listed records that go on in the next page, from the version of
    that page written after them: dfir_ntfs takes the page in its place,
    which may be older or newer (`known`: number to record)."""
    size, pages, out = log.log_page_size, collections.defaultdict(list), {}
    data = open(path, "rb").read()
    first = log.get_wrapped_log_record_page_number()
    for n in range(2, len(data) // size):
        try:
            p = L.LogRecordPage(data[n * size:(n + 1) * size], n, log.log_page_data_offset)
        except (L.LogFileException, NotImplementedError):
            continue
        # a copy in a buffer page belongs where its header says
        at = n * size if n >= first else p.get_file_offset_2x() if log.log_version[0] >= 2 else p.get_file_offset_11()
        pages[at // size].append(p)

    def data_of(lsn, p, page, at, length):
        """A record's data, from the pages that follow where it is longer."""
        buf = bytes(p.buf[at:at + length])
        while len(buf) < length:
            page, reach = page + 1, (length + 4 * size) // 8
            if page not in pages and page * size >= log.file_size:
                # around the end of the log: the numbers go on in the next pass
                page, reach = first, 1 << 64 - log.sequence_number_bits
            # a version of the page written after the record, not much later
            later = [q for q in pages[page] if 0 <= q.get_last_end_lsn() - lsn < reach]
            if not later:
                break
            q = min(later, key=lambda q: q.get_last_end_lsn())
            buf += bytes(q.buf[log.log_page_data_offset:][:length - len(buf)])
        return buf
    for page, copies in list(pages.items()):
        for p in copies:
            at = log.log_page_data_offset
            while at + log.record_header_length <= size:
                h = p.get_log_record_at_offset(at, log.record_header_length)
                lsn, n = h.get_this_lsn(), h.get_client_data_length()
                if not lsn or log.lsn_to_offset(lsn) != (page, at) or h.get_record_type() not in (1, 2):
                    at += 8
                    continue
                start = at + log.record_header_length
                at = start + (n + 7 & ~7)
                if lsn in out or lsn in known and start + n <= size:
                    continue
                buf = data_of(lsn, p, page, start, n)
                try:
                    r = L.ClientData(buf, h.get_record_type(), lsn, h.get_transaction_id(), log.cluster_size).data_decoded()
                except L.ClientException:
                    continue
                r.oat, r.oat_dump, r.an_dump = getattr(known.get(lsn), "oat", None), None, None
                r.previous = h.get_client_previous_lsn()
                out[lsn] = r
    return out


class Log(L.LogFileParser):
    """dfir_ntfs stops at a record of which less than the 32 bytes that every
    record starts with are left, because it goes on in a page overwritten
    since. Here such a record is passed over, as one of an unknown type is."""

    def __init__(self, f):
        super().__init__(f)
        self.cut = {}

    def get_client_data(self, lsn):
        r = super().get_client_data(lsn)
        if r.record_type == L.LfsClientRecord and len(r.buf) < 32:
            page, at = self.lsn_to_offset(lsn)
            n = self.get_log_record_page_by_number(page).get_log_record_at_offset(
                at, self.record_header_length).get_client_data_length()
            if n > len(r.buf):
                self.cut[lsn] = f"{len(r.buf)} of {n} bytes left"
                r.record_type = None
        return r


def expected(path):
    with open(path, "rb") as f:
        log = Log(f)
        records = {}
        for r in log.parse_ntfs_records():
            page, at = log.lsn_to_offset(r.lsn)
            r.previous = log.get_log_record_page_by_number(page).get_log_record_at_offset(
                at, log.record_header_length).get_client_previous_lsn()
            records[r.lsn] = r
        more = others(log, path, records)
    if log.cut:
        print(f"  records dfir_ntfs cannot read: {log.cut}")
    print(f"  {len(records)} log records listed by dfir_ntfs, {len(more.keys() - records.keys())} more found by their numbers")
    open_, done = {}, []
    for r in sorted({**records, **more}.values(), key=lambda r: r.lsn):
        if type(r) is not L.NTFSLogRecord or r.get_redo_operation() in CHECKPOINT:
            continue
        t = open_.get(r.transaction_id)
        if t and t[-1].lsn != r.previous:
            done.append(open_.pop(r.transaction_id))
        t = open_.setdefault(r.transaction_id, [])
        t.append(r)
        if r.get_redo_operation() == L.ForgetTransaction:
            done.append(open_.pop(r.transaction_id))
    done += open_.values()
    ops, usns = [], []
    for t in done:
        o, u = transaction(t)
        ops += o
        usns += u
    return ops, usns


def got(events):
    ops, usns = [], []
    for e in events:
        x = e["ntfs_log"]
        time = e["time"].get("value")
        f = x["file"]
        if x["operation"] == "usn_record":
            usns.append((x["usn"], (f["entry"], f["sequence"]), (x["parent"]["entry"], x["parent"]["sequence"]), x["name"], time))
            continue
        n = {k: tuple(sorted((y["name"], y["namespace"]) for y in x.get(k, []))) for k in ("names", "old_names")}
        times = (x.get("old_times", {}), x["times"]) if "times" in x else None
        ops.append((x["operation"], f["entry"], f.get("sequence"), tuple(x["lsns"]), n["names"], n["old_names"], time, times))
    return ops, usns


bad = 0
want = json.load(open(args.expected)) if args.expected else {}
manifest = json.load(open(os.path.join(args.out, "manifest.json"), encoding="utf-8"))
events = collections.defaultdict(list)
with open(os.path.join(args.out, "timeline.jsonl"), encoding="utf-8") as f:
    for line in f:
        if '"artifact":"ntfs_log"' in line:
            e = json.loads(line)
            events[e["source"]["relative_path"]].append(e)
checked = 0
for f in manifest["files"]:
    if f["artifact"] != "ntfs_log" or f["disposition"] == "failed":
        continue
    rel = f["relative_path"]
    if not f["details"]["records"]:
        continue
    ref_ops, ref_usns = expected(os.path.join(args.input, rel))
    ops, usns = got(events[rel])
    checked += 1
    diff = collections.Counter()

    def report(kind, *what):
        diff[kind] += 1
        if diff[kind] <= 5:
            print(f"  {rel}: {kind}:", *what)

    # by operation and first record; the sequence number is compared only
    # where the reference finds one in the transaction itself
    def index(ops):
        d = collections.defaultdict(list)
        for o in ops:
            d[o[0], o[1], o[3][0]].append(o)
        return d
    a, b = index(ref_ops), index(ops)
    for k in sorted(set(a) | set(b), key=lambda k: (k[2], k)):
        if len(a[k]) != len(b[k]):
            report("only in dfir_ntfs" if len(a[k]) > len(b[k]) else "only in Forensicat", (a[k] or b[k])[0])
            continue
        for x, y in zip(a[k], b[k]):
            for i, what in ((2, "sequence"), (3, "lsns"), (4, "names"), (5, "old names"), (6, "time"), (7, "times")):
                if x[i] != y[i] and not (i == 2 and x[i] is None):
                    report(f"{what} differs", x, y)
    s = f["details"]["ntfs"]
    want_usn = {(u[0], u[1], u[2], u[3], iso(u[4])) for u in ref_usns}
    if s["usn_records"] != len(ref_usns):
        report("number of USN records differs", len(ref_usns), s["usn_records"], collections.Counter(ref_usns).most_common(3))
    for u in set(usns) - want_usn:
        report("USN record only in Forensicat", u)
    left = want_usn - set(usns)
    if len(left) != s["usn_records_also_in_journal"]:
        report("USN records left out do not add up", len(left), s["usn_records_also_in_journal"])
    if left:
        j = os.path.join(args.input, s["journal"]["relative_path"])
        if not os.path.exists(j):  # a file as extract.py names it
            j = os.path.join(args.input, rel.split("/")[0], "$UsnJrnl_$J")
        data = open(j, "rb").read()
        for u in left:
            # version 2 and 3 records: the USN, right behind the parent reference
            if struct.pack("<Q", u[2][0] | u[2][1] << 48) + struct.pack("<Q", u[0]) not in data and \
                    struct.pack("<QQQ", u[2][0] | u[2][1] << 48, 0, u[0]) not in data:
                report("USN record is not in the $J", u)
    kinds = collections.Counter(o[0] for o in ops)
    print(f"{rel}: {len(ref_ops)} changes and {len(ref_usns)} USN records with dfir_ntfs; {dict(kinds)}")
    if dict(diff) != want.get(rel, {}):
        print(f"  UNEXPECTED: {dict(diff)}, listed as explained: {want.get(rel, {})}")
        bad += 1
if not checked:
    sys.exit("no $LogFile in the output")
sys.exit(1 if bad else 0)
