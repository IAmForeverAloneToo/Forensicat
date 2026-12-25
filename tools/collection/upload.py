#!/usr/bin/env python3
"""upload.py <pounce> <results folder> [--live]: `pounce --upload` and `pounce send`
against storage servers that others wrote, over a line that is cut (docs/upload.md).

  azure     Azurite, Microsoft's emulator of Azure Storage: a link for a container
  google    storage-testbench, which Google tests its own clients against: started
            resumable uploads, one for each file. It knows no signed links
  s3-form   Garage, which speaks S3's protocol: one signed form for all the parts
  s3-put    Garage: one signed link for each part
  https     nginx taking PUT, over TLS with a certificate authority made here, and
            through a proxy (--proxy)

Each: the line is cut three times on the way, and then stays dead: pounce gives up
with exit code 7. `pounce send` finishes it over a line that is cut once more, without
sending again what had arrived. What the server then has is fetched, is the same as here,
and verifies. The secret part of the links is in nothing that pounce said or wrote, the
collection's own files included. The links are signed here from the
services' documentation, and the servers check them (testbench has nothing to check).

  refused   wrong signatures, a server nobody vouches for: exit code 7, and said
  live      with --live only, as root: this very machine collected with the quick
            profile, detached, the link from standard input; and the link is not in the
            process lists that were collected

None of this shows how the real services behave, only that programs which stand in
for them are content. Linux x86-64 with Docker, zstd and openssl. Python standard library only.
"""
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import itertools
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request

AZURITE = "mcr.microsoft.com/azure-storage/azurite@sha256:c26024d62bf4a5b88a40968afd217234c00e1fc9a4790dc6105d1ca7979f6eec"
TESTBENCH = "gcr.io/cloud-devrel-public-resources/storage-testbench@sha256:06729d407e8bba055798707dccfffd1f792ea818937954c56a776811116ede5c"
GARAGE = "dxflrs/garage@sha256:4c9b34c113e61358466e83fd6e7d66e6d18657ede14b776eb78a93ee8da7cf6a"
NGINX = "nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
MIB = 1 << 20
PIECE = 4 * MIB  # of a file that can be sent in pieces (upload/send.rs)

pounce = pathlib.Path(sys.argv[1]).resolve()
base = pathlib.Path(sys.argv[2]).resolve() / "upload"
base.mkdir(parents=True)
src = base / "src"
# nothing here goes through the proxy of the machine this runs on
ENV = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
now = datetime.datetime.now(datetime.timezone.utc)
later = now + datetime.timedelta(hours=2)
quote = urllib.parse.quote
running, count = [], itertools.count()


# ---------------------------------------------------------------- the line
class Line:
    """Passes bytes on to a server, and breaks when it is told to. As a proxy it takes
    CONNECT first."""

    def __init__(self, port, proxy=False):
        self.port_there, self.proxy = port, proxy
        self.sent, self.cuts, self.dead_at, self.done = 0, [], None, 0
        self.lock = threading.Lock()
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def breaks(self, cuts, dead_at=None):
        """Cut after so many more bytes, and from dead_at more on for good."""
        with self.lock:
            self.cuts = [self.sent + c for c in cuts]
            self.dead_at = None if dead_at is None else self.sent + dead_at
            self.done = 0

    def accept(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def dead(self):
        return self.dead_at is not None and self.sent >= self.dead_at

    def serve(self, c):
        if self.dead():
            return c.close()
        if self.proxy:
            head = b""
            while not head.endswith(b"\r\n\r\n"):
                b = c.recv(1)
                if not b:
                    return c.close()
                head += b
            assert head.startswith(b"CONNECT localhost:%d HTTP/1.1\r\n" % self.port_there), head
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        there = socket.create_connection(("127.0.0.1", self.port_there))

        def cut():
            for s in (c, there):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                # A socket that is only shut down says nothing to a sender it had no more
                # room for, and pounce then waits as it does for a line gone silent.
                s.close()

        def back():
            try:
                while b := there.recv(65536):
                    c.sendall(b)
            except OSError:
                pass
            cut()

        threading.Thread(target=back, daemon=True).start()
        try:
            while b := c.recv(65536):
                with self.lock:
                    self.sent += len(b)
                    if self.cuts and self.sent >= self.cuts[0]:
                        self.cuts.pop(0)
                        self.done += 1
                        break
                    if self.dead():
                        break
                there.sendall(b)
        except OSError:
            pass
        cut()


# ------------------------------------------------------------- the servers
def container(name, port, image, *args, before=()):
    name = f"pounce-upload-{os.getpid()}-{next(count)}-{name}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1::{port}", *before, image, *args],
                   check=True, stdout=subprocess.DEVNULL)
    running.append(name)
    out = subprocess.run(["docker", "port", name, str(port)], check=True, capture_output=True, text=True).stdout
    return name, int(out.split()[0].rsplit(":", 1)[1])


def ask(url, method="GET", data=None, headers=None, context=None):
    o = direct
    if context:
        o = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with o.open(r, timeout=30) as a:
        return a.read(), a.headers


def ready(what):
    end = time.time() + 60
    while True:
        try:
            return what()
        except (OSError, subprocess.CalledProcessError):
            if time.time() > end:
                raise
            time.sleep(0.3)


class Azure:
    """https://learn.microsoft.com/rest/api/storageservices/create-service-sas; the account
    and its key are the ones Azurite's documentation gives for everybody."""
    account = "devstoreaccount1"
    key = base64.b64decode("Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==")
    slack = PIECE

    def __init__(self):
        _, self.port = container("azurite", 10000, AZURITE, "azurite-blob", "--blobHost", "0.0.0.0", "--inMemoryPersistence")
        self.line = Line(self.port)
        u = f"http://127.0.0.1:{self.port}/{self.account}/box?restype=container&" + self.sas("c", "cw", True)
        ready(lambda: ask(u, "PUT", b""))

    def sas(self, resource, allows, account=False):
        t = {"sv": "2022-11-02", "sp": allows, "se": later.strftime("%Y-%m-%dT%H:%M:%SZ")}
        if account:
            t |= {"ss": "b", "srt": "sco"}
            to_sign = [self.account, t["sp"], t["ss"], t["srt"], "", t["se"], "", "", t["sv"], "", ""]
        else:
            t |= {"sr": resource}
            to_sign = [t["sp"], "", t["se"], f"/blob/{self.account}/box", "", "", "", t["sv"], resource, "", "", "", "", "", "", ""]
        t["sig"] = base64.b64encode(hmac.new(self.key, "\n".join(to_sign).encode(), "sha256").digest()).decode()
        if account:
            return urllib.parse.urlencode(t)
        if allows != "r":
            self.secrets = [t["sig"], quote(t["sig"], safe="")]
        return urllib.parse.urlencode(t)

    def link(self, sizes):
        return f"http://127.0.0.1:{self.line.port}/{self.account}/box?{self.sas('c', 'cw')}"

    def get(self, name):
        return ask(f"http://127.0.0.1:{self.port}/{self.account}/box/{name}?{self.sas('c', 'r')}")[0]


class Google:
    """https://docs.cloud.google.com/storage/docs/performing-resumable-uploads#initiate-session"""
    slack = 256 << 10

    def __init__(self):
        _, self.port = container("testbench", 9000, TESTBENCH)
        self.line = Line(self.port)
        u = f"http://127.0.0.1:{self.port}/storage/v1/b?project=test"
        ready(lambda: ask(u, "POST", b'{"name": "box"}', {"Content-Type": "application/json"}))

    def link(self, sizes):
        self.secrets, self.names, lines = [], [], []
        for i in range(sizes + 1):  # the first is for the manifest
            _, h = ask(f"http://127.0.0.1:{self.port}/upload/storage/v1/b/box/o?uploadType=resumable&name=file-{i}", "POST",
                       b"{}", {"Content-Type": "application/json", "Host": f"127.0.0.1:{self.line.port}"})
            u = h["Location"]
            assert u.startswith(f"http://127.0.0.1:{self.line.port}/"), u
            self.secrets.append(urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)["upload_id"][0])
            lines.append(u)
        return "\n".join(lines)

    def get(self, name):
        n = 0 if name.endswith(".manifest.json") else int(name[-4:]) if name[-4:].isdigit() else 1
        return ask(f"http://127.0.0.1:{self.port}/box/file-{n}")[0]


class Amazon:
    """https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html and
    sigv4-post-example.html"""
    made = None
    guard = threading.Lock()

    def __init__(self):
        with Amazon.guard:
            Amazon.made = Amazon.made or self.garage()
        self.port, self.id, self.key = Amazon.made
        self.line = Line(self.port)
        self.secrets = []
        self.day = now.strftime("%Y%m%d")
        self.scope = f"{self.day}/garage/s3/aws4_request"

    @staticmethod
    def garage():
        conf = base / "garage.toml"
        conf.write_text(f"""metadata_dir = "/meta"
data_dir = "/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_secret = "{secrets.token_hex(32)}"
[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
""")
        name, port = container("garage", 3900, GARAGE, before=("--tmpfs", "/meta", "--tmpfs", "/data",
                                                                "-v", f"{conf}:/etc/garage.toml:ro"))

        def g(*a):
            return subprocess.run(["docker", "exec", name, "/garage", *a], check=True, capture_output=True, text=True).stdout

        node = ready(lambda: re.search(r"^[0-9a-f]{16}", g("status"), re.M)[0])
        g("layout", "assign", "-z", "here", "-c", "1G", node)
        g("layout", "apply", "--version", "1")
        ready(lambda: g("bucket", "create", "box"))
        k = g("key", "create", "test")
        g("bucket", "allow", "--read", "--write", "box", "--key", "test")
        return port, re.search(r"Key ID:\s*(\S+)", k)[1], re.search(r"Secret key:\s*(\S+)", k)[1]

    def sign(self, text):
        k = b"AWS4" + self.key.encode()
        for part in (self.day, "garage", "s3", "aws4_request", text):
            k = hmac.new(k, part.encode(), "sha256").digest()
        self.secrets.append(k.hex())
        return k.hex()

    def one(self, method, name, port):
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        q = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{self.id}/{self.scope}", "X-Amz-Date": stamp,
             "X-Amz-Expires": "7200", "X-Amz-SignedHeaders": "host"}
        query = urllib.parse.urlencode(sorted(q.items()), quote_via=quote, safe="")
        asked = "\n".join([method, f"/box/{name}", query, f"host:127.0.0.1:{port}\n", "host", "UNSIGNED-PAYLOAD"])
        s = self.sign("\n".join(["AWS4-HMAC-SHA256", stamp, self.scope, hashlib.sha256(asked.encode()).hexdigest()]))
        return f"http://127.0.0.1:{port}/box/{name}?{query}&X-Amz-Signature={s}"


class Form(Amazon):
    slack = 4 * MIB

    def link(self, sizes):
        f = {"key": "case-7/${filename}", "x-amz-algorithm": "AWS4-HMAC-SHA256", "x-amz-credential": f"{self.id}/{self.scope}",
             "x-amz-date": now.strftime("%Y%m%dT%H%M%SZ"),
             "bucket": "box"}  # Garage wants it; Amazon takes it from the address
        policy = {"expiration": later.strftime("%Y-%m-%dT%H:%M:%SZ"), "conditions": [
            ["starts-with", "$key", "case-7/"], ["content-length-range", 1, 5_000_000_000],
            *({k: v} for k, v in f.items() if k != "key")]}
        f["policy"] = base64.b64encode(json.dumps(policy).encode()).decode()
        f["x-amz-signature"] = self.sign(f["policy"])
        return json.dumps({"url": f"http://127.0.0.1:{self.line.port}/box", "fields": f}, indent=1)

    def get(self, name):
        return ask(self.one("GET", f"case-7/{name}", self.port))[0]


class Put(Amazon):
    slack = 4 * MIB

    def link(self, sizes):
        return "\n".join(self.one("PUT", f"one-{i}", self.line.port) for i in range(sizes + 1))

    def get(self, name):
        return ask(self.one("GET", f"one-{0 if name.endswith('.manifest.json') else int(name[-4:])}", self.port))[0]


class Https:
    slack = 4 * MIB

    def __init__(self):
        d = self.conf = pathlib.Path(tempfile.mkdtemp(prefix="nginx-", dir=base))

        def openssl(*a):
            subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)

        ca = ("-x509", "-addext", "keyUsage=critical,keyCertSign")
        for name, more in (("ca", ca), ("other", ca), ("key", ())):
            openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.pem", "-out",
                    f"{name}.crt", "-subj", f"/CN=pounce test {name}", *more)
        (d / "ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
        openssl("x509", "-req", "-in", "key.crt", "-CA", "ca.crt", "-CAkey", "ca.pem", "-CAcreateserial", "-days", "2",
                "-extfile", "ext", "-out", "server.crt")
        token = secrets.token_hex(16)
        self.secrets = [token]
        (d / "nginx.conf").write_text("""user root; events {} http { server { listen 443 ssl;
ssl_certificate /etc/nginx/server.crt; ssl_certificate_key /etc/nginx/key.pem; ssl_protocols TLSv1.2 TLSv1.3;
client_max_body_size 0; client_body_temp_path /data/tmp;
location /in/ { root /data; dav_methods PUT; create_full_put_path on; if ($arg_token != "%s") { return 403; } } } }""" % token)
        _, self.port = container(d.name, 443, NGINX, before=(
            "--tmpfs", "/data", *(x for f in ("nginx.conf", "server.crt", "key.pem") for x in ("-v", f"{d / f}:/etc/nginx/{f}:ro"))))
        self.line = Line(self.port, proxy=True)
        self.more = ["--proxy", f"127.0.0.1:{self.line.port}"]
        self.env = {"SSL_CERT_FILE": str(d / "ca.crt")}
        self.context = ssl.create_default_context(cafile=d / "ca.crt")

    def link(self, sizes):
        return f"https://localhost:{self.port}/in/?token={self.secrets[0]}"

    def get(self, name):
        return ask(f"https://localhost:{self.port}/in/{name}?token={self.secrets[0]}", context=self.context)[0]


# ------------------------------------------------------------------ pounce
class Run:
    def __init__(self, name, server):
        self.dir = base / name
        self.dir.mkdir()
        self.server, self.said = server, ""
        self.t0 = time.monotonic()
        self.env = ENV | getattr(server, "env", {})
        self.more = getattr(server, "more", [])

    def pounce(self, *args, code, **more):
        p = subprocess.run([str(pounce), *map(str, args)], capture_output=True, text=True, env=more.pop("env", self.env),
                           timeout=300, cwd=self.dir, **more)
        self.said += p.stdout + p.stderr
        assert p.returncode in (code if isinstance(code, tuple) else (code,)), \
            f"{self.dir.name}: {args[:2]}: exit {p.returncode}, not {code}\n{p.stdout}{p.stderr}\n{self.status().get('upload')}"
        return p.stdout + p.stderr

    def status(self):
        v = list(self.dir.glob("out/*.status.json"))
        return json.loads(v[0].read_text()) if v else {}

    def took(self):
        """How long it took; and when that is long, where the time went, by pounce's own log."""
        n = time.monotonic() - self.t0
        if n > 60:
            log = "".join(f.read_text() for f in self.dir.glob("out/*.log"))
            say = [x[:250] for x in log.splitlines() if re.search(r"upload|sealed|phase|pounce \d", x)]
            print(f"--- {self.dir.name} took {n:.0f} s:", *say, sep="\n  ", flush=True)
        return f"{n:.0f} s"

    def files(self):
        st = self.status()
        return [p["file_name"] for p in st["parts"]] + [f"{st['collection']}.manifest.json"]

    def quiet(self):
        """The links' secrets are nowhere, in the collected files neither."""
        hidden = [s.encode() for s in self.server.secrets]
        assert hidden and all(len(s) > 15 for s in hidden)
        assert not any(s in self.said.encode() for s in hidden), self.said
        parts = b""
        for f in sorted(self.dir.glob("out/*")):
            b = f.read_bytes()
            assert not any(s in b for s in hidden), f
            parts += b if ".tar.zst" in f.name else b""
        tar = subprocess.run(["zstd", "-dc"], input=parts, check=True, capture_output=True).stdout
        assert len(tar) > MIB and not any(s in tar for s in hidden), "in the collection"
        assert not list(self.dir.glob("out/*.upload")), "a started upload's address is left"

    def there(self):
        """The server's copy is this one, and verifies on its own."""
        copy = self.dir / "copy"
        copy.mkdir()
        names = self.files()
        for n in names:
            b = self.server.get(n)
            assert b == (self.dir / "out" / n).read_bytes(), f"{n} is not the same at the server"
            (copy / n).write_bytes(b)
        up = self.status()["upload"]
        assert up["state"] == "complete" and all(f["complete"] and f["sent"] == f["size"] for f in up["files"]), up
        self.pounce("verify", copy / names[0], code=self.status()["exit_code"])
        shutil.rmtree(copy)
        return up


def cut_and_resumed(name, make, part):
    s = make()
    r = Run(name, s)
    link = r.dir / "link"
    link.write_text(s.link(1 + 24 * MIB // part))
    size = ["--part-size", str(part)] if part < 24 * MIB else []
    s.line.breaks([3 * MIB, 9 * MIB + 5, 15 * MIB], dead_at=19 * MIB)
    r.pounce("--source", src, "--foreground", "--out", r.dir / "out", *size, "--upload", link, "--upload-patience", 6, *r.more, code=7)
    assert s.line.done == 3, s.line.done
    st = r.status()
    assert st["state"] == "complete" and st["exit_code"] in (0, 7), st
    up = st["upload"]
    total = sum((r.dir / "out" / n).stat().st_size for n in r.files())
    have = sum(f["sent"] for f in up["files"])
    assert up["state"] == "failed" and MIB < have < total, up
    assert "pounce send" in r.pounce("status", r.dir / "out", code=7)
    first = s.line.sent
    s.line.breaks([MIB])
    r.pounce("send", r.dir / "out" / r.files()[0], "--foreground", "--upload", link, *r.more, code=0)
    assert s.line.done == 1
    again = s.line.sent - first
    # what was still missing, and the one piece that the cut cost
    assert again <= total - have + s.slack + MIB, (again, total, have)
    up = r.there()
    r.pounce("status", r.dir / "out", code=0)
    r.quiet()
    how = sorted({f.get("confirmed_by") or "size" for f in up["files"]})
    return (f"{name}: {len(up['files'])} files, {total} bytes; {have} had arrived when the line went dead, {again} bytes "
            f"were sent to finish; confirmed by {', '.join(how)}; {r.took()}")


def refused():
    s = Https()
    r = Run("refused", s)
    link = r.dir / "link"
    go = ["--source", src, "--foreground", "--upload", link, "--upload-patience", 2, *r.more]
    link.write_text(s.link(0))
    # another authority than the one that signed the server's certificate
    t = r.pounce(*go, "--out", r.dir / "out", code=7, env=ENV | {"SSL_CERT_FILE": str(s.conf / "other.crt")})
    assert "certificate" in t.lower(), t
    # and with a link that is not right
    good = s.secrets[0]
    s.secrets.append(secrets.token_hex(16))
    link.write_text(s.link(0).replace(good, s.secrets[1]))
    c = r.dir / "out" / r.files()[0]
    t = r.pounce("send", c, "--foreground", "--upload", link, "--upload-patience", 2, *r.more, code=7)
    assert "403" in t, t
    r.quiet()
    # a form is refused when its fields were read, and by then the file is on its way
    s = Form()
    r = Run("refused-form", s)
    link = r.dir / "link"
    form = json.loads(s.link(0))
    form["fields"]["x-amz-signature"] = secrets.token_hex(32)
    s.secrets.append(form["fields"]["x-amz-signature"])
    link.write_text(json.dumps(form))
    t = r.pounce("--source", src, "--foreground", "--upload", link, "--upload-patience", 6, "--out", r.dir / "out", code=7)
    assert "403" in t and "AccessDenied" in t, t
    r.quiet()
    return "refused, and said why: an unknown certificate authority, a wrong token, a wrong signature on a form"


def live():
    s = Azure()
    s.line.breaks([MIB])
    r = Run("live", s)
    r.pounce("--profile", "quick", "--out", r.dir / "out", "--upload", "-", code=0, input=s.link(0))
    end = time.time() + 600
    while (st := r.status()).get("state") in (None, "running", "starting") or (st.get("upload") or {}).get("state") in ("waiting", "running"):
        assert time.time() < end, st
        time.sleep(0.5)
    assert st["exit_code"] in (0, 3), st
    up = r.there()
    r.quiet()
    return f"live: this machine, {sum(f['size'] for f in up['files'])} bytes while it was collected; {r.took()}"


log = src / "Windows/System32/LogFiles/Firewall/pfirewall.log"
log.parent.mkdir(parents=True)
log.write_bytes(os.urandom(24 * MIB))  # does not get smaller
try:
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        jobs = [pool.submit(cut_and_resumed, "azure", Azure, 24 * MIB), pool.submit(cut_and_resumed, "google", Google, 24 * MIB),
                pool.submit(cut_and_resumed, "s3-form", Form, 4 * MIB), pool.submit(cut_and_resumed, "s3-put", Put, 4 * MIB),
                pool.submit(cut_and_resumed, "https", Https, 4 * MIB)]
        for j in jobs:
            if e := j.exception():  # all of them, and not only the first
                traceback.print_exception(e)
            else:
                print(j.result(), flush=True)
    if any(j.exception() for j in jobs):
        sys.exit("not all arrived")
    for more in [refused] + ([live] if "--live" in sys.argv else []):
        print(more(), flush=True)
finally:
    if running:
        subprocess.run(["docker", "rm", "-f", *running], stdout=subprocess.DEVNULL)
print("every upload arrived whole, and no link was shown")
