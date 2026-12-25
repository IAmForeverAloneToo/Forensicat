"""Make ESE databases that were in use, with Windows' own ESE.

    python make_dirty.py FOLDER COUNT [FIRST SEED]

For each seed a process of its own makes a database through esent.dll, does
random work on it (tables, indexes, long values, updates, deletions, additions
to counters, transactions that are taken back, online defragmentation, two
sessions at once) and then ends itself at a random moment, as a crash would.
What it leaves is copied to FOLDER/<seed>/dirty. `esentutl /r` then recovers
the original, which goes to FOLDER/<seed>/recovered.

The same seed gives the same work, but not the same files: ESE writes its
pages when it wants to.
"""
import ctypes as c
import glob
import json
import os
import random
import shutil
import subprocess
import sys
import threading

PTR = c.c_size_t
LONG = c.c_uint32
LAZY = 1
APPEND, OVERWRITE, SIZE_LV, SEPARATE = 1, 4, 8, 0x40
UNCOMPRESSED, COMPRESSED = 0x10000, 0x20000


class ColumnDef(c.Structure):
    _fields_ = [("cbStruct", LONG), ("columnid", LONG), ("coltyp", LONG), ("wCountry", c.c_uint16),
                ("langid", c.c_uint16), ("cp", c.c_uint16), ("wCollate", c.c_uint16), ("cbMax", LONG),
                ("grbit", LONG)]


class SetInfo(c.Structure):
    _fields_ = [("cbStruct", LONG), ("ibLongValue", LONG), ("itagSequence", LONG)]


class RecPos(c.Structure):
    _fields_ = [("cbStruct", LONG), ("centriesLT", LONG), ("centriesInRange", LONG), ("centriesTotal", LONG)]


class JetError(Exception):
    def __init__(self, name, err):
        super().__init__("%s: %d" % (name, err))
        self.err = err


def call(name, *args, ok=()):
    err = getattr(ESENT, name)(*args)
    if err < 0 and err not in ok:
        raise JetError(name, err)
    return err


class Table:
    COLUMNS = [  # name, type, code page, longest, flags
        ("Id", 4, 0, 0, 0x10),  # counts up by itself
        ("Number", 15, 0, 0, 0),
        ("Name", 10, 1200, 200, 0),
        ("Raw", 9, 0, 100, 0),
        ("Tag", 12, 1200, 0, 0x2),
        ("Blob", 11, 0, 0, 0x2),
        ("Packed", 12, 1200, 0, 0x2 | 0x80000),
        ("Count", 4, 0, 0, 0x800),  # changed by additions, not by updates
    ]

    def __init__(self, sesid, dbid, name, rng):
        self.sesid, self.dbid, self.rng, self.name = sesid, dbid, rng, name
        self.id = PTR()
        call("JetCreateTableW", sesid, dbid, name, 1, rng.choice((60, 80, 100)), c.byref(self.id))
        self.col = {}
        for n, t, cp, longest, flags in self.COLUMNS:
            d = ColumnDef(c.sizeof(ColumnDef), 0, t, 0, 0, cp, 0, longest, flags)
            out = LONG()
            zero = LONG(0)
            call("JetAddColumnW", sesid, self.id, n, c.byref(d), c.byref(zero) if flags & 0x800 else None,
                 4 if flags & 0x800 else 0, c.byref(out))
            self.col[n] = out.value
        self.index("primary", "+Id\0\0", 3)
        self.index("by_name", "+Name\0\0", 0)
        if rng.random() < 0.7:
            self.index("by_number", "-Number\0+Raw\0\0", 0)
        # who creates a table has it alone until it is closed
        call("JetCloseTable", sesid, self.id)
        self.open()

    def index(self, name, key, flags):
        # a buffer of its own: a C string would end at the first zero
        buf = c.create_unicode_buffer(key, len(key))
        call("JetCreateIndexW", self.sesid, self.id, name, flags, buf, 2 * len(key), 80)

    def open(self):
        self.id = PTR()
        call("JetOpenTableW", self.sesid, self.dbid, self.name, None, 0, 0, c.byref(self.id))

    def open_from(self, sesid, dbid):
        t = object.__new__(Table)
        t.sesid, t.dbid, t.rng, t.name, t.col = sesid, dbid, self.rng, self.name, self.col
        t.open()
        return t

    def set(self, column, data, flags=0, at=None):
        info = None
        if at is not None:
            info = c.byref(SetInfo(c.sizeof(SetInfo), at, 1))
        buf = c.create_string_buffer(data, len(data)) if data else None
        call("JetSetColumn", self.sesid, self.id, self.col[column], buf, len(data), flags, info)

    def text(self, longest):
        words = ("system", "Überwachung", "ログ", "network usage", "0", "container")
        out = " ".join(self.rng.choice(words) + str(self.rng.randrange(1000)) for _ in range(self.rng.randrange(1, 40)))
        return out[:self.rng.randrange(1, longest)].encode("utf-16-le")

    def blob(self):
        n = self.rng.choice((0, 5, 300, 1500, 5000, 20000, 70000))
        n = self.rng.randrange(n + 1)
        return self.rng.randbytes(n) if self.rng.random() < 0.5 else bytes([self.rng.randrange(256)]) * n

    def fill(self, chance):
        r = self.rng.random
        if r() < chance:
            self.set("Number", self.rng.randrange(-2**40, 2**40).to_bytes(8, "little", signed=True))
        if r() < chance:
            self.set("Name", self.text(100))
        if r() < chance:
            self.set("Raw", self.rng.randbytes(self.rng.randrange(1, 100)))
        if r() < chance / 2:
            self.set("Tag", self.text(400))
        if r() < chance / 2:
            self.set("Packed", self.text(3000) * self.rng.randrange(1, 9), self.rng.choice((0, COMPRESSED, UNCOMPRESSED)))
        if r() < chance / 3:
            self.set("Blob", self.blob(), self.rng.choice((0, 0, SEPARATE)))

    def insert(self):
        call("JetPrepareUpdate", self.sesid, self.id, 0)
        self.fill(0.8)
        call("JetUpdate", self.sesid, self.id, None, 0, None)

    def go(self):
        """To a record somewhere in the table; false when there is none."""
        pos = RecPos(c.sizeof(RecPos), self.rng.randrange(1000), 1, 1000)
        if call("JetGotoPosition", self.sesid, self.id, c.byref(pos), ok=(-1601, -1603)) < 0:
            return False
        return True

    # -1601 record not found, -1603 no current record, -1017 record deleted, -1102 the other
    # session has changed the record and its transaction is still open
    MISSED = (-1601, -1603, -1102, -1017)

    def update(self):
        if not self.go() or call("JetPrepareUpdate", self.sesid, self.id, 2, ok=self.MISSED) < 0:
            return
        try:
            self.change()
        except JetError as e:
            if e.err not in self.MISSED:
                raise
            call("JetPrepareUpdate", self.sesid, self.id, 3)  # give the update up

    def change(self):
        if self.rng.random() < 0.3:
            how = self.rng.randrange(3)
            if how == 0:
                self.set("Blob", self.blob(), APPEND)
            elif how == 1:
                self.set("Blob", self.rng.randbytes(50), OVERWRITE, at=0)
            else:
                call("JetSetColumn", self.sesid, self.id, self.col["Blob"], None, self.rng.randrange(1, 9000), SIZE_LV, None)
        else:
            self.fill(0.4)
        call("JetUpdate", self.sesid, self.id, None, 0, None)

    def delete(self):
        """One record, or a run of them, which empties pages."""
        if not self.go():
            return
        for _ in range(self.rng.choice((1, 1, 1, 5, 40))):
            if call("JetDelete", self.sesid, self.id, ok=self.MISSED) < 0:
                return
            if call("JetMove", self.sesid, self.id, 1, 0, ok=self.MISSED) < 0:
                return

    def add(self):
        if self.go():
            d = c.c_int32(self.rng.randrange(-5, 50))
            call("JetEscrowUpdate", self.sesid, self.id, self.col["Count"], c.byref(d), 4, None, 0, None, 0, ok=self.MISSED)

    def work(self):
        self.rng.choices((self.insert, self.update, self.delete, self.add), (6, 4, 2, 2))[0]()


def end(why):
    """End this process at once, as a crash would."""
    if why:
        print(why)
    sys.stdout.flush()
    c.WinDLL("kernel32.dll").TerminateProcess(c.c_void_p(-1), 77)


def crash(folder, seed):
    """Work on a new database, and end without closing it."""
    global ESENT
    ESENT = c.WinDLL("esent.dll")
    rng = random.Random(seed)
    os.chdir(folder)
    page = (4096, 8192, 16384, 32768)[seed % 4]
    log_kb = rng.choice((64, 128, 512, 1024) if page < 16384 else (512, 1024, 5120))
    circular = rng.random() < 0.5
    cache = rng.choice((32, 64, 200, 2000))
    how_long = int(10 ** rng.uniform(1, 3.7))
    # a crash at a random time: at the end of the work, or before it when that takes long
    longest = rng.uniform(40, 120)
    clock = threading.Timer(longest, end, ["seed %d: ended after %d seconds" % (seed, longest)])
    clock.daemon = True
    clock.start()
    print(json.dumps({"seed": seed, "page": page, "log_kb": log_kb, "circular": circular, "cache": cache,
                      "transactions": how_long}), flush=True)
    here = os.getcwd() + "\\"
    call("JetSetSystemParameterW", None, 0, 64, page, None)
    call("JetSetSystemParameterW", None, 0, 60, 8, None)
    call("JetSetSystemParameterW", None, 0, 23, cache, None)
    inst = PTR()
    call("JetCreateInstanceW", c.byref(inst), "eval")
    for param, value, text in ((0, 0, here), (1, 0, here + "tmp.edb"), (2, 0, here), (3, 0, "edb"), (11, log_kb, None),
                               (17, int(circular), None), (24, rng.choice((1, 4, 20)) * 1024 * 1024, None),
                               (34, 0, "On"), (50, 1, None), (9, 2048, None)):
        call("JetSetSystemParameterW", c.byref(inst), 0, param, value, text)
    call("JetInit", c.byref(inst))
    ses, other = PTR(), PTR()
    call("JetBeginSessionW", inst, c.byref(ses), None, None)
    call("JetBeginSessionW", inst, c.byref(other), None, None)
    db, db2 = LONG(), LONG()
    call("JetCreateDatabaseW", ses, "test.edb", None, c.byref(db), 0)
    call("JetOpenDatabaseW", other, "test.edb", None, c.byref(db2), 0)
    tables = [Table(ses, db, "Table_%d" % i, rng) for i in range(rng.randrange(1, 4))]
    second = [t.open_from(other, db2) for t in tables]
    made = len(tables)
    open_since = None
    for n in range(how_long):
        call("JetBeginTransaction", ses)
        for _ in range(rng.choice((1, 3, 10, 40))):
            rng.choice(tables).work()
        if rng.random() < 0.2:
            # a transaction in the transaction
            call("JetBeginTransaction", ses)
            for _ in range(rng.randrange(8)):
                rng.choice(tables).work()
            call("JetRollback" if rng.random() < 0.5 else "JetCommitTransaction", ses, 0)
        if rng.random() < 0.12:
            call("JetRollback", ses, 0)
        else:
            call("JetCommitTransaction", ses, rng.choice((0, LAZY)))
        # a second session with transactions that stay open for a while
        x = rng.random()
        if open_since is None and x < 0.2:
            call("JetBeginTransaction", other)
            open_since = n
        if open_since is not None:
            for _ in range(rng.randrange(6)):
                rng.choice(second).work()
            if x > 0.85:
                call("JetRollback" if rng.random() < 0.3 else "JetCommitTransaction", other, 0)
                open_since = None
        # not while the second session has a transaction open: ESE would wait for it for ever
        if rng.random() < 0.01 and open_since is None:
            t = Table(ses, db, "Table_%d" % made, rng)
            made += 1
            tables.append(t)
            second.append(t.open_from(other, db2))
        if rng.random() < 0.01:
            passes, seconds = LONG(1), LONG(5)
            call("JetDefragmentW", ses, db, None, c.byref(passes), c.byref(seconds), 1, ok=(-2100, -2101, 2102))
        if rng.random() < 0.005 and len(tables) > 1 and open_since is None:
            t = tables.pop()
            s = [x for x in second if x.name == t.name]
            second = [x for x in second if x.name != t.name]
            for x in s:
                call("JetCloseTable", other, x.id)
            call("JetCloseTable", ses, t.id)
            call("JetDeleteTableW", ses, db, t.name, ok=(-1302, -1304))
    if rng.random() < 0.8:
        # so that the log ends behind the work and not before it
        call("JetBeginTransaction", ses)
        tables[0].insert()
        call("JetCommitTransaction", ses, 0)
    end("")


def main(folder, count, first):
    script = os.path.abspath(__file__)
    todo = list(range(first, first + count))
    running, failed = {}, []
    while todo or running:
        while todo and len(running) < 4:
            seed = todo.pop(0)
            work = os.path.join(folder, str(seed), "recovered")
            os.makedirs(work)
            running[seed] = subprocess.Popen([sys.executable, "-X", "utf8", "-I", script, "--crash", work, str(seed)],
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        seed, p = next(iter(running.items()))
        try:
            out = p.communicate(timeout=600)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0] + b"\nstopped after 600 seconds"
        out = out.decode("utf-8", "replace").strip()
        del running[seed]
        print(out, flush=True)
        if p.returncode != 77:
            failed.append("seed %d: the work ended with %s" % (seed, p.returncode))
            continue
        work = os.path.join(folder, str(seed), "recovered")
        shutil.copytree(work, os.path.join(folder, str(seed), "dirty"), ignore=lambda d, n: [x for x in n if x.startswith("tmp.")])
        r = subprocess.run(["esentutl", "/r", "edb"], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            failed.append("seed %d: esentutl /r ended with %d\n%s" % (seed, r.returncode, r.stdout.decode("utf-8", "replace")))
        for f in glob.glob(os.path.join(work, "*")):
            if not f.lower().endswith("test.edb"):
                os.remove(f)
    for f in failed:
        print("FAILED", f)
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1] == "--crash":
        crash(sys.argv[2], int(sys.argv[3]))
    else:
        sys.exit(main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 1))
