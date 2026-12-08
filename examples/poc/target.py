"""acme-shop: a fictional shop with planted reflected XSS, for XsScanner's proof of concept.

Every page reflects one parameter. Each vulnerable page has a "-safe" twin doing the same job
correctly, so a finding on a twin is a false positive. Binds to 127.0.0.1 only.

    python examples/poc/target.py [port]    ->  http://127.0.0.1:8602/
"""
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8602

PAGE = "<!doctype html><html><head><title>Acme Shop</title></head><body>{}</body></html>"

# (path, how it reflects, exploitable in a browser?)
PAGES = [
    ("/search?q=mug", "search results, written into the page as-is", True),
    ("/search-safe?q=mug", "the same, HTML-escaped", False),
    ("/contact", "a POST form whose message is echoed as-is", True),
    ("/contact-safe", "the same, HTML-escaped", False),
    ("/profile?name=Ann", 'an input value, < and > escaped but not quotes', True),
    ("/profile-safe?name=Ann", "the same, quotes escaped too", False),
    ("/track?id=A100", "a JavaScript string, < and > escaped but not quotes", True),
    ("/track-safe?id=A100", "the same, written with json.dumps", False),
    ("/review", "a POST form that refills a textarea as-is", True),
    ("/review-safe", "the same, HTML-escaped", False),
    ("/go?next=/cart", "a link target, escaped but any scheme allowed", True),
    ("/go-safe?next=/cart", "the same, only http, https and site paths", False),
    ("/debug?q=mug", "an HTML comment, as-is", True),
    ("/api/echo?q=mug", "a JSON API answer, as-is", False),
]

# What a person tries after a "reflected" verdict on the comment page: close the comment first.
FOLLOW_UP = {"/debug": ("q", "--><img src=x onerror=alert(424242)>", "424242")}


def form(action, field, kind="input", value=""):
    box = (f'<textarea name="{field}">{value}</textarea>' if kind == "textarea"
           else f'<input type="text" name="{field}" value="">')
    return f'<form method="post" action="{action}">{box}<input type="submit" value="Send"></form>'


def js_string(text):
    """json.dumps, plus </ escaped so the string cannot close the script block."""
    return json.dumps(text).replace("<", "\\u003c")


def safe_url(url):
    scheme = urlparse(url).scheme.lower()
    return url if scheme in ("", "http", "https") and not url.startswith("//") else "/"


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, body, kind="text/html; charset=utf-8", code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def page(self, body):
        self.send(PAGE.format(body))

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/":
            return self.page("".join(f'<p><a href="{html.escape(p)}">{html.escape(p)}</a></p>' for p, _, _ in PAGES))
        if path == "/search":
            return self.page(f"<h1>Results for {q.get('q', '')}</h1>")
        if path == "/search-safe":
            return self.page(f"<h1>Results for {html.escape(q.get('q', ''))}</h1>")
        if path in ("/contact", "/contact-safe"):
            return self.page(form(path, "message"))
        if path == "/profile":
            return self.page(f'<input name="display" value="{html.escape(q.get("name", ""), quote=False)}">')
        if path == "/profile-safe":
            return self.page(f'<input name="display" value="{html.escape(q.get("name", ""))}">')
        if path == "/track":
            return self.page(f"<script>var order = '{html.escape(q.get('id', ''), quote=False)}';</script>")
        if path == "/track-safe":
            return self.page(f"<script>var order = {js_string(q.get('id', ''))};</script>")
        if path in ("/review", "/review-safe"):
            return self.page(form(path, "text", kind="textarea", value="Great mug"))
        if path == "/go":
            return self.page(f'<a href="{html.escape(q.get("next", "/"))}">Continue</a>')
        if path == "/go-safe":
            return self.page(f'<a href="{html.escape(safe_url(q.get("next", "/")))}">Continue</a>')
        if path == "/debug":
            return self.page(f"<p>ok</p><!-- query: {q.get('q', '')} -->")
        if path == "/api/echo":
            return self.send(json.dumps({"q": q.get("q", "")}, ensure_ascii=False), kind="application/json")
        self.send("not found", kind="text/plain", code=404)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        q = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if self.path == "/contact":
            return self.page(f"<p>Thanks, we got: {q.get('message', '')}</p>")
        if self.path == "/contact-safe":
            return self.page(f"<p>Thanks, we got: {html.escape(q.get('message', ''))}</p>")
        if self.path == "/review":
            return self.page(form("/review", "text", kind="textarea", value=q.get("text", "")))
        if self.path == "/review-safe":
            return self.page(form("/review-safe", "text", kind="textarea", value=html.escape(q.get("text", ""))))
        self.send("not found", kind="text/plain", code=404)


def make_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Shop)


if __name__ == "__main__":
    srv = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else PORT)
    print(f"acme-shop on http://127.0.0.1:{srv.server_address[1]}/  (Ctrl+C stops it)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("acme-shop stopped")
