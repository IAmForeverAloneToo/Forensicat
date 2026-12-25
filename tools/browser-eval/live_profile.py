"""Makes a browser profile with the browser itself: starts a web server on this computer, drives
Chrome, Edge, Chromium or Firefox through it with Selenium, closes the browser, copies the profile
as pounce lays it out and writes down what was done (truth.json).

  live_profile.py <chrome|edge|firefox> <new output folder> [--binary P] [--driver P]

Nothing outside this computer is visited. Used by tools/browser-eval/live_check.py."""

import argparse
import http.server
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import wave
import zlib
from pathlib import Path

USER = "fcatuser"


def png(rgb):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    raw = b"".join(b"\0" + bytes(rgb) * 32 for _ in range(32))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 32, 32, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def tone(seconds):
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(1)
        w.setframerate(8000)
        w.writeframes(bytes(128 + (40 if (i // 10) % 2 else -40) for i in range(8000 * seconds)))
    return out.getvalue()


def page(title, body=""):
    return (f"<!doctype html><html><head><meta charset=utf-8><title>{title}</title>"
            f"<link rel=icon type=image/png href=/icon.png></head><body><h1>{title}</h1>{body}</body></html>").encode()


BIG = bytes((i * 7 + i // 251) % 256 for i in range(200_000))
CACHED = "public, max-age=86400"
PAGES = {
    "/": ("text/html; charset=utf-8", page("Forensicat start", '<a id=next href=/article>next</a><script src=/small.js></script><img src=/big.png>'), None),
    "/article": ("text/html; charset=utf-8", page("Forensicat article ä€", "<p style='height:4000px'>text</p>"), CACHED),
    "/form": ("text/html; charset=utf-8", page("Forensicat form", '<form action=/done method=get><input name=fcat_field id=f type=text><input type=submit id=go></form>'), None),
    "/done": ("text/html; charset=utf-8", page("Forensicat done"), None),
    "/media": ("text/html; charset=utf-8", page("Forensicat media", "<audio id=a src=/tone.wav></audio><script>navigator.mediaSession&&(navigator.mediaSession.metadata=new MediaMetadata({title:'Forensicat tone',artist:'Forensicat'}))</script>"), None),
    "/closed": ("text/html; charset=utf-8", page("Forensicat closed tab"), None),
    "/last": ("text/html; charset=utf-8", page("Forensicat last tab"), None),
    "/small.js": ("text/javascript", b"var forensicat = 1;\n" * 20, CACHED),
    "/big.png": ("image/png", png((200, 80, 20)) + BIG, CACHED),
    "/icon.png": ("image/png", png((20, 120, 200)), CACHED),
    "/tone.wav": ("audio/wav", tone(12), CACHED),
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log = []

    def do_GET(self):
        path = self.path.split("?")[0]
        kind, body, cache = PAGES.get(path, ("text/plain", b"not here", None))
        status = 200 if path in PAGES else 404
        start = 0
        rng = self.headers.get("Range")
        if status == 200 and rng and rng.startswith("bytes=") and path == "/tone.wav":
            start = int(rng[6:].split("-")[0] or 0)
            status = 206
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body) - start))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{len(body) - 1}/{len(body)}")
        if path == "/tone.wav":
            self.send_header("Accept-Ranges", "bytes")
        if cache:
            self.send_header("Cache-Control", cache)
            self.send_header("ETag", f'"fcat{zlib.crc32(body):08x}"')
        self.end_headers()
        self.wfile.write(body[start:])
        Handler.log.append({"path": path, "status": status, "time": time.time()})

    def log_message(self, *a):
        pass


def driver_for(a, profile):
    from selenium import webdriver
    if a.browser == "firefox":
        o = webdriver.FirefoxOptions()
        o.add_argument("-headless")
        o.add_argument("-profile")
        o.add_argument(str(profile))
        for k, v in {"browser.sessionstore.resume_from_crash": True, "browser.startup.page": 3,
                     "browser.cache.disk.enable": True, "media.autoplay.default": 0,
                     "browser.formfill.enable": True, "places.history.enabled": True,
                     "browser.sessionstore.interval": 1000, "browser.sessionstore.interval.idle": 1000,
                     "browser.shell.checkDefaultBrowser": False}.items():
            o.set_preference(k, v)
        if a.binary:
            o.binary_location = a.binary
        s = webdriver.FirefoxService(executable_path=a.driver) if a.driver else webdriver.FirefoxService()
        return webdriver.Firefox(options=o, service=s)
    edge = a.browser == "edge"
    o = webdriver.EdgeOptions() if edge else webdriver.ChromeOptions()
    for x in (f"--user-data-dir={profile}", "--headless=new", "--no-first-run", "--no-sandbox",
              "--autoplay-policy=no-user-gesture-required", "--mute-audio", "--window-size=1200,900",
              "--disable-background-networking"):
        o.add_argument(x)
    if a.binary:
        o.binary_location = a.binary
    S = webdriver.EdgeService if edge else webdriver.ChromeService
    s = S(executable_path=a.driver) if a.driver else S()
    return (webdriver.Edge if edge else webdriver.Chrome)(options=o, service=s)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("browser", choices=["chrome", "edge", "firefox"])
    p.add_argument("out", type=Path)
    p.add_argument("--binary")
    p.add_argument("--driver")
    a = p.parse_args()
    if a.out.exists():
        sys.exit(f"{a.out} exists")
    a.out.mkdir(parents=True)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    work = Path(tempfile.mkdtemp(prefix="fcat-profile-"))
    from selenium.webdriver.common.by import By
    t0 = time.time()
    steps = []
    began = [t0]

    # a page is opened somewhere between the call for it and the step written down after it: the
    # first one of a browser that has just started can take many seconds to load
    def step(what, **k):
        steps.append({"what": what, "began": began[0], "time": time.time(), **k})

    def begin():
        began[0] = time.time()

    d = driver_for(a, work)
    version = d.capabilities.get("browserVersion")
    try:
        for path in ("/", "/article", "/form"):
            begin()
            d.get(base + path)
            step("visit", url=base + path, title=d.title)
            time.sleep(1.2)
        d.find_element(By.ID, "f").send_keys("forensicat typed this")
        begin()
        d.find_element(By.ID, "go").click()
        time.sleep(1.5)
        step("visit", url=d.current_url, title=d.title)
        begin()
        d.get(base + "/media")
        d.execute_script("document.getElementById('a').play()")
        step("visit", url=base + "/media", title=d.title)
        time.sleep(11)
        step("played", url=base + "/media")
        d.switch_to.new_window("tab")
        begin()
        d.get(base + "/closed")
        time.sleep(1.5)
        step("visit", url=base + "/closed", title=d.title)
        begin()
        d.close()
        step("closed_tab", url=base + "/closed")
        d.switch_to.window(d.window_handles[0])
        d.switch_to.new_window("tab")
        begin()
        d.get(base + "/last")
        step("visit", url=base + "/last", title=d.title)
        time.sleep(4)
    finally:
        d.quit()
    time.sleep(2)
    t1 = time.time()
    if a.browser == "firefox":
        dest = a.out / "06_Browser" / USER / "Firefox" / "fcat.default-release"
        skip = shutil.ignore_patterns("lock", ".parentlock", "parent.lock")
        shutil.copytree(work, dest, ignore=skip)
    else:
        name = {"chrome": "Chrome", "edge": "Edge"}[a.browser]
        dest = a.out / "06_Browser" / USER / name / "Default"
        shutil.copytree(work / "Default", dest, ignore=shutil.ignore_patterns("LOCK"))
    shutil.rmtree(work, ignore_errors=True)
    truth = {"browser": a.browser, "version": version, "platform": sys.platform, "base": base,
             "from": t0, "to": t1, "steps": steps, "requests": Handler.log,
             "bodies": {k: len(v[1]) for k, v in PAGES.items()}}
    (a.out / "truth.json").write_text(json.dumps(truth, indent=1))
    print(f"{a.browser} {version}: {len(steps)} steps, {len(Handler.log)} requests, profile in {dest}")


main()
