import json
import os
import sys
import threading
from types import SimpleNamespace

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import xsscanner  # noqa: E402
import lab  # noqa: E402


# ---------------------------------------------------------------- context detection

@pytest.mark.parametrize("page,payload,executes", [
    ("<script>var a = '';alert(111111)//';</script>", "';alert(111111)//", True),
    ("<script>var a = \"';alert(111111)//\";</script>", "';alert(111111)//", False),        # still inside the string
    ("<script>// alert(111111)\n</script>", "alert(111111)", False),                         # in a comment
    ("<script>var n = '' autofocus onfocus=alert(111111) x='';</script>", "' autofocus onfocus=alert(111111) x='", False),
    ("<p>hi <script>alert(111111)</script></p>", "<script>alert(111111)</script>", True),
    ("<script>var n = '&lt;script&gt;alert(111111)&lt;/script&gt;';</script>", "<script>alert(111111)</script>", False),
    ("<a href='javascript:alert(111111)'>x</a>", "javascript:alert(111111)", True),
    ("<p>javascript:alert(111111)</p>", "javascript:alert(111111)", False),
    ("<input value=\"\" autofocus onfocus=alert(111111) x=\"\">", "\" autofocus onfocus=alert(111111) x=\"", True),
    # markup inside textarea and title is plain text to a browser, until the element is closed
    ("<textarea><script>alert(111111)</script></textarea>", "<script>alert(111111)</script>", False),
    ("<title><script>alert(111111)</script></title>", "<script>alert(111111)</script>", False),
    ("<textarea></textarea><script>alert(111111)</script></textarea>",
     "</textarea><script>alert(111111)</script>", True),
    ("<!-- <script>alert(111111)</script> -->", "<script>alert(111111)</script>", False),
    # only handlers that fire with no click, hover or keypress count
    ("<input value=\"\" onload=alert(111111)>", "\" onload=alert(111111)", False),
    ("<p onmouseover=alert(111111)>x</p>", "<p onmouseover=alert(111111)>", False),
    ("<details ontoggle=alert(111111)>", "<details ontoggle=alert(111111)>", False),
    ("<details open ontoggle=alert(111111)>", "<details open ontoggle=alert(111111)>", True),
    ("<img src=x onerror=alert(111111)>", "<img src=x onerror=alert(111111)>", True),
    ("<svg onload=alert(111111)>", "<svg onload=alert(111111)>", True),
])
def test_confirm_execution(page, payload, executes):
    assert bool(xsscanner.confirm_execution(page, "111111", payload)) is executes


def response(text, kind="text/html; charset=utf-8"):
    return SimpleNamespace(text=text, headers={"Content-Type": kind})


def test_responses_a_browser_does_not_render_are_never_findings():
    payload = "<script>alert(111111)</script>"
    assert xsscanner.Scanner.verdict(response(payload), payload, "111111")[0] == "confirmed"
    for kind in ("application/json", "text/plain; charset=utf-8"):
        assert xsscanner.Scanner.verdict(response(payload, kind), payload, "111111") is None


def test_a_payload_stuck_inside_a_javascript_string_is_not_a_reflection():
    payload = "{{constructor('alert(1)')()}}"
    assert not xsscanner.meaningful_reflection(payload, f'<script>var a = "{payload}";</script>')
    assert xsscanner.meaningful_reflection(payload, f"<script>var a = '{payload}';</script>")
    assert xsscanner.meaningful_reflection(payload, f"<p>{payload}</p>")


def test_a_reflected_hit_does_not_stop_the_search_for_a_confirmed_one():
    # The first quick payload comes back raw but inert inside the textarea; the textarea
    # breakout later in the list is the one that runs, and it is what gets reported.
    s = xsscanner.Scanner(SimpleNamespace(payloads=None, all=False, delay=0.0, timeout=5.0))
    s.try_payloads(lambda p: response(f"<textarea>{p}</textarea>"),
                   {"url": "http://x.test/r", "method": "post", "param": "text", "found_on": "http://x.test/r"})
    assert [(f["status"], f["payload"][:11]) for f in s.findings] == [("confirmed", "</textarea>")]


def test_forms_are_parsed_with_action_method_and_defaults():
    page = ('<form action="/go" method="POST"><input name="q"><input type="hidden" name="csrf" value="t0k">'
            '<input type="submit" name="s" value="Go"><select name="c"><option value="rs">RS</option></select>'
            '<textarea name="msg"></textarea><input type="password" name="pw"></form>')
    form = xsscanner.Scanner.forms_on("http://x.test/page", page)[0]
    assert form["action"] == "http://x.test/go" and form["method"] == "post"
    assert form["injectable"] == ["q", "csrf", "msg"]                   # submit, select and password are not
    assert form["fields"]["csrf"] == "t0k" and form["fields"]["c"] == "rs"


def test_bundled_payload_list():
    payloads = xsscanner.load_payloads("full")
    assert len(payloads) == 421 and payloads[0].startswith("<script>")


# ---------------------------------------------------------------- against the lab

@pytest.fixture(scope="module")
def site():
    server = lab.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def scan(url, **overrides):
    args = SimpleNamespace(crawl=10, payloads=None, all=False, delay=0.0, timeout=5.0, output=None)
    for k, v in overrides.items():
        setattr(args, k, v)
    s = xsscanner.Scanner(args)
    s.run(url)
    return s


def test_lab_scan_finds_exactly_the_vulnerable_spots(site):
    s = scan(f"{site}/lab")
    found = {(f["method"], f["url"].replace(site, ""), f["param"], f["status"]) for f in s.findings}
    assert found == {
        ("post", "/xss", "q", "confirmed"),
        ("get", "/search", "q", "confirmed"),
        ("get", "/js", "name", "confirmed"),
    }


def test_js_finding_uses_a_payload_that_breaks_out_of_the_string(site):
    finding = next(f for f in scan(f"{site}/js?name=bob", crawl=1).findings if f["param"] == "name")
    assert finding["payload"].startswith(("';", "\";"))


def test_safe_pages_are_clean_even_with_the_full_list(site):
    s = scan(f"{site}/safe", crawl=1, payloads="full", all=True)
    assert s.findings == [] and s.requests_made > 400


def test_cli_writes_json_and_sets_exit_code(site, tmp_path):
    out = tmp_path / "findings.json"
    assert xsscanner.main([f"{site}/search?q=hi", "-o", str(out)]) == 1
    assert json.loads(out.read_text())[0]["status"] == "confirmed"
    assert xsscanner.main([f"{site}/plain?msg=hi"]) == 0


def test_cli_rejects_non_http_urls():
    with pytest.raises(SystemExit):
        xsscanner.main(["file:///etc/passwd"])
