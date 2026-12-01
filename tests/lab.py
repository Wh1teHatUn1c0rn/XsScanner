"""A deliberately vulnerable mini site for XsScanner's tests (127.0.0.1 only). Run it to practise:
python tests/lab.py [port]  ->  start at /lab

  /xss            POST form; field q reflected unescaped          (vulnerable)
  /safe           same form, reflection HTML-escaped              (safe)
  /search?q=      GET parameter reflected unescaped               (vulnerable)
  /js?name=       reflected inside a JS string, < > encoded only  (vulnerable: quote breakout)
  /plain?msg=     reflected fully encoded                         (safe)
"""
import html
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

FORM = '<form method="post" action="{action}"><input type="text" name="q" value=""><input type="submit" value="go"></form>'


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        q = parse_qs(query)
        if path == "/lab":
            return self.send(200, '<a href="/xss">post form</a> <a href="/safe">escaped form</a> '
                                  '<a href="/search?q=hello">search</a> <a href="/js?name=bob">js</a> '
                                  '<a href="/plain?msg=hi">encoded</a>')
        if path in ("/xss", "/safe"):
            return self.send(200, FORM.format(action=path))
        if path == "/search":
            return self.send(200, "Results for " + q.get("q", [""])[0])
        if path == "/js":
            name = html.escape(q.get("name", [""])[0], quote=False)
            return self.send(200, "<script>var name = '" + name + "';</script>")
        if path == "/plain":
            return self.send(200, html.escape(q.get("msg", [""])[0]))
        self.send(404, "not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        q = parse_qs(raw).get("q", [""])[0]
        self.send(200, "You searched for: " + (q if self.path == "/xss" else html.escape(q)))


def make_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Lab)


if __name__ == "__main__":
    srv = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 8601)
    print(f"XSS lab on http://127.0.0.1:{srv.server_address[1]}/lab")
    srv.serve_forever()
