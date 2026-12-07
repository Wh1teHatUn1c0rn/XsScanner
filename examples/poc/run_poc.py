#!/usr/bin/env python3
"""XsScanner proof of concept: scan a planted shop, then let a real browser check the verdicts.

acme-shop (target.py) reflects input on seven pages in seven different ways, and each one has a
"-safe" twin doing the same job correctly, plus a JSON API that echoes input as-is. The scanner
crawls it with the quick payload set and with the 421-payload list.

Then every finding is replayed in a headless Chrome or Edge with alert() hooked: CONFIRMED has to
mean the payload runs in a browser, not just that it came back. For the one "reflected" verdict,
the hand-made follow-up a tester would try next is replayed too.

    python examples/poc/run_poc.py                  # scans, plus the browser check if one is found
    python examples/poc/run_poc.py --no-browser     # scans only
    python examples/poc/run_poc.py --browser PATH   # use this Chrome, Chromium or Edge

Everything runs on 127.0.0.1. The exit code is 0 only when every claim holds.
"""
import argparse
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlencode, urlparse

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)

import xsscanner  # noqa: E402
import target  # noqa: E402

BROWSERS = ["chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge",
            "microsoft-edge", r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]

# Prepended to each replayed page: alert() leaves a mark in the DOM instead of opening a dialog,
# and javascript: links are clicked once the page has loaded, as a visitor would.
HOOK = ("<script>window.alert=function(m){document.documentElement.setAttribute('data-fired',String(m))};"
        "addEventListener('load',function(){document.querySelectorAll('a[href]').forEach(function(a){"
        "if(/^\\s*javascript:/i.test(a.getAttribute('href')))a.click()})})</script>")


class RecordingScanner(xsscanner.Scanner):
    """The real scanner, keeping the response behind each finding so a browser can replay it."""

    def report(self, finding, resp=None):
        if resp is not None:
            finding["_response"] = (resp.headers.get("Content-Type", ""), resp.text)
        super().report(finding, resp)


def find_browser():
    for name in BROWSERS:
        path = shutil.which(name) or (name if os.path.isfile(name) else None)
        if path:
            return path
    return None


def scan(start, payloads=None):
    args = SimpleNamespace(crawl=30, payloads=payloads, all=False, delay=0.0, timeout=10.0, output=None)
    scanner = RecordingScanner(args)
    with contextlib.redirect_stdout(io.StringIO()):
        scanner.run(start)
    return scanner


class Replayer:
    """Serves captured responses unchanged (plus HOOK) and asks a headless browser what ran."""

    def __init__(self, browser):
        self.browser, self.pages = browser, []
        pages = self.pages

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                index = self.path.strip("/")
                if not index.isdigit() or int(index) >= len(pages):
                    self.send_response(404)
                    self.end_headers()
                    return
                kind, body = pages[int(index)]
                data = ((HOOK + body) if xsscanner.renders_as_html(kind) else body).encode()
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.profile = tempfile.TemporaryDirectory(prefix="xsscanner-poc-", ignore_cleanup_errors=True)

    def fired(self, content_type, body):
        """The value alert() was called with when a browser loaded this response, or None."""
        self.pages.append((content_type, body))
        url = f"http://127.0.0.1:{self.server.server_address[1]}/{len(self.pages) - 1}"
        argv = [self.browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                f"--user-data-dir={self.profile.name}", "--virtual-time-budget=3000", "--dump-dom", url]
        if sys.platform.startswith("linux"):
            argv.insert(1, "--no-sandbox")   # CI containers; the page is our own replay, on 127.0.0.1
        out = subprocess.run(argv, capture_output=True, text=True, timeout=90).stdout
        match = re.search(r'data-fired="([^"]*)"', out)
        return match.group(1) if match else None

    def close(self):
        self.server.shutdown()
        self.profile.cleanup()


def run(browser=None):
    """Scan the shop, replay what was found, and return everything the table and checks need."""
    shop = target.make_server(0)
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{shop.server_address[1]}"
    try:
        quick = scan(base + "/")
        full = scan(base + "/", payloads="full")
        api = scan(base + "/api/echo?q=mug")
        follow_ups = {}
        for path, (param, payload, marker) in target.FOLLOW_UP.items():
            resp = requests.get(base + path + "?" + urlencode({param: payload}), timeout=10)
            follow_ups[path] = (payload, marker, (resp.headers.get("Content-Type", ""), resp.text))
    finally:
        shop.shutdown()

    def by_path(findings):
        return {urlparse(f["url"]).path: f for f in findings}

    result = {"quick": by_path(quick.findings), "full": by_path(full.findings), "api": api.findings,
              "requests": quick.requests_made + full.requests_made + api.requests_made,
              "browser": browser, "fired": {}, "follow_up": {}}
    if browser:
        replay = Replayer(browser)
        try:
            for path, finding in result["quick"].items():
                result["fired"][path] = replay.fired(*finding["_response"])
            for path, (payload, marker, response) in follow_ups.items():
                result["follow_up"][path] = (payload, replay.fired(*response) == marker)
        finally:
            replay.close()
    return result


def page_path(entry):
    return urlparse(entry[0]).path


def check(result):
    """Every claim the proof of concept makes, as (held, claim)."""
    quick, full = result["quick"], result["full"]
    vulnerable = [page_path(p) for p in target.PAGES if p[2]]
    safe = [page_path(p) for p in target.PAGES if not p[2]]
    checks = [(path in quick, f"quick set reports {path}") for path in vulnerable]
    checks.append((not [p for p in safe if p in quick], "quick set reports none of the safe pages"))
    checks.append((not [p for p in safe if p in full], "421-payload list reports none of the safe pages"))
    checks.append((not result["api"], "pointed straight at the JSON API, it reports nothing"))
    if result["browser"]:
        for path, finding in sorted(quick.items()):
            if finding["status"] == "confirmed":
                checks.append((result["fired"].get(path) == finding["payload"].split("alert(")[1].split(")")[0],
                               f"browser runs the confirmed payload on {path}"))
        for path, finding in sorted(quick.items()):
            if finding["status"] == "reflected":
                checks.append((result["fired"].get(path) is None,
                               f"browser does not run the reflected-only payload on {path}"))
        for path, (_, fired) in sorted(result["follow_up"].items()):
            checks.append((fired, f"the hand-made follow-up on {path} runs in the browser"))
    return checks


def table(result):
    rows = [("Page", "Reflects input in", "Planted", "Quick set", "421 payloads", "Browser")]
    for entry in target.PAGES:
        path, what, exploitable = page_path(entry), entry[1], entry[2]
        quick, full = result["quick"].get(path), result["full"].get(path)
        if not quick:
            browser = "-"
        elif not result["browser"]:
            browser = "not run"
        elif result["fired"].get(path):
            browser = "fired on click" if quick["payload"].startswith("javascript:") else "fired"
        elif path in result["follow_up"]:
            browser = "follow-up fired" if result["follow_up"][path][1] else "did not fire"
        else:
            browser = "did not fire"
        rows.append((path, what, "XSS" if exploitable else "safe",
                     quick["status"] if quick else "clean", full["status"] if full else "clean", browser))
    width = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, width)).rstrip() for r in rows]
    lines.insert(1, "  ".join("-" * w for w in width))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--browser", help="Chrome, Chromium or Edge executable (default: look for one)")
    parser.add_argument("--no-browser", action="store_true", help="skip the browser check")
    args = parser.parse_args(argv)

    browser = None if args.no_browser else (args.browser or find_browser())
    result = run(browser)
    print(table(result))
    print(f"\n{result['requests']} requests to acme-shop. Browser: "
          f"{os.path.basename(browser) if browser else 'not run (none found, or --no-browser)'}\n")
    checks = check(result)
    for held, claim in checks:
        print(f"  {'PASS' if held else 'FAIL'}  {claim}")
    failed = sum(not held for held, _ in checks)
    print(f"\n{len(checks) - failed}/{len(checks)} claims hold.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
