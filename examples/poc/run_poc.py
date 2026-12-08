#!/usr/bin/env python3
"""XsScanner proof of concept: scan a planted shop, then let a real browser check the verdicts.

acme-shop (target.py) reflects input on seven pages in seven different ways, and each one has a
"-safe" twin doing the same job correctly, plus a JSON API that echoes input as-is. The scanner
crawls it with the quick payload set and with the 421-payload list.

Then every finding is replayed in a headless Chrome or Edge with alert() hooked: CONFIRMED has to
mean the payload runs in a browser, not just that it came back. For the one "reflected" verdict,
the hand-made follow-up a tester would try next is replayed too.

With --show, each finding is then sent to the shop again from a visible browser window, one page
at a time, so the alert can be seen (and recorded).

    python examples/poc/run_poc.py                  # scans, plus the browser check if one is found
    python examples/poc/run_poc.py --no-browser     # scans only
    python examples/poc/run_poc.py --browser PATH   # use this Chrome, Chromium or Edge
    python examples/poc/run_poc.py --show           # then open each finding in a browser window

Everything runs on 127.0.0.1. The exit code is 0 only when every claim holds.
"""
import argparse
import contextlib
import html
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlencode, urlparse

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
# A hidden headless window can also miss what a visible one would do (this varies on Windows):
# Chrome runs autofocus while drawing a frame, which a window it thinks is covered may never do,
# and it holds back focus events while the window lacks keyboard focus. So once the page has
# loaded, the first autofocus element is focused if nothing is yet. That does nothing to an element
# a browser cannot focus. Held-back focus events are then delivered. data-why records what the
# page saw, for the report when a payload does not run.
HOOK = ("<script>var frames=0;requestAnimationFrame(function(){frames=1});"
        "window.alert=function(m){document.documentElement.setAttribute('data-fired',String(m))};"
        "addEventListener('load',function(){document.querySelectorAll('a[href]').forEach(function(a){"
        "if(/^\\s*javascript:/i.test(a.getAttribute('href')))a.click()});"
        "setTimeout(function(){var d=document,e=d.activeElement,was=e?e.tagName.toLowerCase():'none';"
        "if(!e||e===d.body){var c=d.querySelector('[autofocus]');if(c){c.focus();e=d.activeElement}}"
        "if(e&&e!==d.body&&!d.hasFocus()){e.dispatchEvent(new FocusEvent('focus'));"
        "e.dispatchEvent(new FocusEvent('focusin',{bubbles:true}))}"
        "d.documentElement.setAttribute('data-why','window focused: '+d.hasFocus()+', frame drawn: '+"
        "(frames?'yes':'no')+', focused element at load: '+was)},100)})</script>")


def say(text=""):
    print(text, flush=True)


class RecordingScanner(xsscanner.Scanner):
    """The real scanner, keeping the request and response behind each finding, so a browser can
    replay the response and --show can send the request again."""

    def report(self, finding, resp=None):
        if resp is not None:
            finding["_response"] = (resp.headers.get("Content-Type", ""), resp.text)
            sent = resp.request
            body = sent.body.decode() if isinstance(sent.body, bytes) else sent.body
            finding["_request"] = (sent.method, sent.url, dict(parse_qsl(body, keep_blank_values=True)) if body else None)
        super().report(finding, resp)


def find_browser():
    for name in BROWSERS:
        path = shutil.which(name) or (name if os.path.isfile(name) else None)
        if path:
            return path
    return None


@contextlib.contextmanager
def running_shop(port=0):
    """acme-shop in a background thread; yields its base URL. Takes any free port if port is busy."""
    try:
        shop = target.make_server(port)
    except OSError:
        shop = target.make_server(0)
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{shop.server_address[1]}"
    finally:
        shop.shutdown()
        shop.server_close()


def scan(start, payloads=None):
    args = SimpleNamespace(crawl=30, payloads=payloads, all=False, delay=0.0, timeout=10.0, output=None)
    scanner = RecordingScanner(args)
    with contextlib.redirect_stdout(io.StringIO()):
        scanner.run(start)
    return scanner


class PageServer:
    """Serves pages from memory on 127.0.0.1, one per path: /0, /1, ..."""

    def __init__(self):
        self.pages = []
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
                kind, data = pages[int(index)]
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, content_type, body):
        """Serve body; returns its URL."""
        self.pages.append((content_type, body.encode()))
        return f"http://127.0.0.1:{self.server.server_address[1]}/{len(self.pages) - 1}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Replayer:
    """Serves captured responses unchanged (plus HOOK) and asks a headless browser what ran."""

    def __init__(self, browser):
        self.browser, self.pages, self.why = browser, PageServer(), None
        self.profile = tempfile.TemporaryDirectory(prefix="xsscanner-poc-", ignore_cleanup_errors=True)

    def fired(self, content_type, body):
        """The value alert() was called with when a browser loaded this response, or None.
        Afterwards, self.why says what the page saw: focus, drawing, the focused element."""
        url = self.pages.add(content_type, (HOOK + body) if xsscanner.renders_as_html(content_type) else body)
        # The last three switches keep a hidden window drawing and running as a visible one would.
        argv = [self.browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                f"--user-data-dir={self.profile.name}", "--virtual-time-budget=3000",
                "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
                "--disable-features=CalculateNativeWinOcclusion", "--dump-dom", url]
        if sys.platform.startswith("linux"):
            argv.insert(1, "--no-sandbox")   # CI containers; the page is our own replay, on 127.0.0.1
        out = subprocess.run(argv, capture_output=True, text=True, timeout=90).stdout
        why = re.search(r'data-why="([^"]*)"', out)
        self.why = why.group(1) if why else "the page never finished loading"
        match = re.search(r'data-fired="([^"]*)"', out)
        return match.group(1) if match else None

    def close(self):
        self.pages.close()
        self.profile.cleanup()


def run(browser=None, base=None):
    """Scan the shop, replay what was found, and return everything the table and checks need.
    base is the address of a running shop; without it, one is started for the run."""
    if base is None:
        with running_shop() as base:
            return run(browser, base)

    say(f"Scanning acme-shop at {base}/")
    quick = scan(base + "/")
    say(f"  quick payload set: {len(quick.findings)} findings, {quick.requests_made:,} requests")
    full = scan(base + "/", payloads="full")
    say(f"  421-payload list:  {len(full.findings)} findings, {full.requests_made:,} requests")
    api = scan(base + "/api/echo?q=mug")
    say(f"  JSON API, scanned directly: {len(api.findings)} findings")
    follow_ups = {}
    for path, (param, payload, marker) in target.FOLLOW_UP.items():
        resp = requests.get(base + path + "?" + urlencode({param: payload}), timeout=10)
        follow_ups[path] = (payload, marker, (resp.headers.get("Content-Type", ""), resp.text))

    def by_path(findings):
        return {urlparse(f["url"]).path: f for f in findings}

    result = {"quick": by_path(quick.findings), "full": by_path(full.findings), "api": api.findings,
              "requests": quick.requests_made + full.requests_made + api.requests_made,
              "base": base, "browser": browser, "fired": {}, "why": {}, "follow_up": {}}
    if browser:
        say(f"Replaying each finding in headless {os.path.basename(browser)}")
        replay = Replayer(browser)
        try:
            for path in [page_path(p) for p in target.PAGES if page_path(p) in result["quick"]]:
                fired = result["fired"][path] = replay.fired(*result["quick"][path]["_response"])
                result["why"][path] = replay.why
                say(f"  {path}: {f'alert({fired}) ran' if fired else f'nothing ran ({replay.why})'}")
            for path, (payload, marker, response) in follow_ups.items():
                fired = replay.fired(*response) == marker
                result["follow_up"][path] = (payload, fired)
                say(f"  {path}, hand-made follow-up: {f'alert({marker}) ran' if fired else 'nothing ran'}")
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
                held = result["fired"].get(path) == finding["payload"].split("alert(")[1].split(")")[0]
                why = "" if held else f" (it did not: {result['why'].get(path)})"
                checks.append((held, f"browser runs the confirmed payload on {path}{why}"))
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


# ---------------------------------------------------------------- --show: the visible tour

def tour_stops(result):
    """The requests --show sends from a visible browser, in table order. Each is a dict: path,
    method, url, fields (POST only), payload, expect, click. The first confirmed page is followed by
    its safe twin with the same payload, and a reflected-only page by the hand-made follow-up."""
    stops, twin_shown = [], False
    for entry in target.PAGES:
        path = page_path(entry)
        finding = result["quick"].get(path)
        if not finding:
            continue
        method, url, fields = finding["_request"]
        stop = {"path": path, "method": method, "url": url, "fields": fields, "payload": finding["payload"],
                "click": finding["payload"].startswith("javascript:")}
        if finding["status"] == "confirmed":
            stops.append(dict(stop, expect="runs when Continue is clicked" if stop["click"] else "runs"))
            twin = path + "-safe"
            if not twin_shown and twin in [page_path(p) for p in target.PAGES]:
                twin_url = urlparse(url)._replace(path=twin).geturl()
                stops.append(dict(stop, path=twin, url=twin_url, expect="same payload, shown as text", click=False))
                twin_shown = True
        else:
            stops.append(dict(stop, expect="reflected, but does not run"))
            if path in target.FOLLOW_UP:
                param, payload, _ = target.FOLLOW_UP[path]
                stops.append({"path": path, "method": "GET", "url": result["base"] + path + "?" + urlencode({param: payload}),
                              "fields": None, "payload": payload, "expect": "the hand-made follow-up runs", "click": False})
    return stops


def autosubmit(action, fields):
    """A page that sends a POST form as soon as it loads, the way a visitor pressing Send would."""
    inputs = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in fields.items())
    return (f'<!doctype html><title>Sending the form</title><form method="post" action="{html.escape(action)}">'
            f"{inputs}</form><script>document.forms[0].submit()</script>")


def window_geometry():
    """On Windows, the right 55% of the main screen, so the terminal on the left stays in shot."""
    if os.name != "nt":
        return []
    import ctypes
    width, height = ctypes.windll.user32.GetSystemMetrics(0), ctypes.windll.user32.GetSystemMetrics(1)
    left = int(width * 0.45)
    return [f"--window-position={left},0", f"--window-size={width - left},{height - 40}"]


def close_window(window):
    """Close the window and its child processes. An open alert() blocks a polite close on Windows,
    and the profile is thrown away anyway, so there is nothing to save."""
    if window.poll() is None:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(window.pid), "/T", "/F"], capture_output=True)
        else:
            window.terminate()
    try:
        window.wait(5)
    except subprocess.TimeoutExpired:
        window.kill()
        window.wait()


def remove_profile(path):
    """A browser that was just killed can hold its files for a moment, so retry briefly."""
    for _ in range(20):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.exists(path):
            return
        time.sleep(0.25)


def show(browser, stops, pause):
    """Send each stop from a visible guest window, one at a time, each on a throwaway profile."""
    launcher = PageServer()
    say(f"\nOpening each finding in {os.path.basename(browser)}, {pause:g} s apiece. Ctrl+C stops.")
    try:
        for number, stop in enumerate(stops, 1):
            url = stop["url"]
            if stop["method"] == "POST":
                url = launcher.add("text/html; charset=utf-8", autosubmit(stop["url"], stop["fields"]))
            payload = stop["payload"] if len(stop["payload"]) <= 40 else stop["payload"][:37] + "..."
            say(f"  {number}/{len(stops)}  {stop['method']:<4} {stop['path']:<12}  {payload:<40}  {stop['expect']}")
            profile = tempfile.mkdtemp(prefix="xsscanner-show-")
            try:
                # A guest window: a new profile alone can sign itself in with the computer's account
                # (Edge does on Windows), which would put the account's address on screen.
                argv = [browser, f"--user-data-dir={profile}", "--guest", "--no-first-run",
                        "--no-default-browser-check", *window_geometry(), url]
                window = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(pause * 2 if stop["click"] else pause)
                finally:
                    close_window(window)
            finally:
                remove_profile(profile)
    except KeyboardInterrupt:
        say("  stopped")
    finally:
        launcher.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--browser", help="Chrome, Chromium or Edge executable (default: look for one)")
    parser.add_argument("--no-browser", action="store_true", help="skip the browser check")
    parser.add_argument("--show", action="store_true",
                        help="afterwards, send each finding again from a visible browser window, one at a time")
    parser.add_argument("--pause", type=float, default=5.0, metavar="SECONDS",
                        help="how long --show keeps each window open (default 5; twice that for a link to click)")
    args = parser.parse_args(argv)

    browser = None if args.no_browser else (args.browser or find_browser())
    if args.show and not browser:
        parser.error("--show needs Chrome, Chromium or Edge, and none was found (or --no-browser was given)")
    with running_shop(target.PORT if args.show else 0) as base:
        result = run(browser, base)
        say("\n" + table(result))
        say(f"\n{result['requests']:,} requests to acme-shop. Browser: "
            f"{os.path.basename(browser) if browser else 'not run (none found, or --no-browser)'}\n")
        checks = check(result)
        for held, claim in checks:
            say(f"  {'PASS' if held else 'FAIL'}  {claim}")
        failed = sum(not held for held, _ in checks)
        say(f"\n{len(checks) - failed}/{len(checks)} claims hold.")
        if args.show:
            show(browser, tour_stops(result), args.pause)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
