# Proof of concept

One command starts **acme-shop**, a fictional shop that reflects input on seven pages in seven
different ways. Each page has a `-safe` twin doing the same job correctly, and a JSON API echoes
input as-is. XsScanner crawls the shop, then a real browser replays every finding: CONFIRMED has
to mean the payload runs, not just that it came back.

```bash
python examples/poc/run_poc.py                  # scans, plus the browser check if Chrome or Edge is found
python examples/poc/run_poc.py --no-browser     # scans only
python examples/poc/run_poc.py --browser PATH   # a specific Chrome, Chromium or Edge
python examples/poc/run_poc.py --show           # then opens each finding in a visible browser window
```

Needs the scanner's requirements. The browser check runs a local Chrome, Chromium or Edge headless,
with `alert()` hooked. Everything stays on 127.0.0.1, and the script exits 0 only when every claim
holds. [`tests/test_poc.py`](../../tests/test_poc.py) runs it in CI, browser check included (GitHub's
runners have Chrome).

`--show` is for watching it, or recording it. After the checks, each finding is sent to the shop
again from a visible browser window, one page at a time, and the real alert box opens. The windows
are guest windows on throwaway profiles. [RECORDING.md](RECORDING.md) is the shot list for the demo
video.

## Result

Headless Edge, 3,492 requests, 18 of 18 claims hold.

| Page | Reflects input in | Planted | Quick set | Payload that ran | 421 payloads | Browser |
|---|---|---|---|---|---|---|
| `/search` | the page body, as-is | XSS | **confirmed** | `<script>alert(N)</script>` | reflected | fired |
| `/search-safe` | the same, HTML-escaped | safe | clean | | clean | |
| `/contact` | a POST form's reply, as-is | XSS | **confirmed** | `<script>alert(N)</script>` | reflected | fired |
| `/contact-safe` | the same, HTML-escaped | safe | clean | | clean | |
| `/profile` | an input value, `<` `>` escaped but not quotes | XSS | **confirmed** | `" autofocus onfocus=alert(N) x="` | reflected | fired |
| `/profile-safe` | the same, quotes escaped too | safe | clean | | clean | |
| `/track` | a JavaScript string, `<` `>` escaped but not quotes | XSS | **confirmed** | `';alert(N)//` | reflected | fired |
| `/track-safe` | the same, written with `json.dumps` | safe | clean | | clean | |
| `/review` | a POST form that refills a textarea, as-is | XSS | **confirmed** | `</textarea><script>alert(N)</script>` | reflected | fired |
| `/review-safe` | the same, HTML-escaped | safe | clean | | clean | |
| `/go` | a link target, escaped but any scheme allowed | XSS | **confirmed** | `javascript:alert(N)` | clean | fired on click |
| `/go-safe` | the same, only http, https and site paths | safe | clean | | clean | |
| `/debug` | an HTML comment, as-is | XSS | **reflected** | | reflected | follow-up fired |
| `/api/echo` | a JSON answer, as-is | safe | clean | | clean | |

- **Quick set:** all seven planted flaws found, no safe twin flagged, and nothing from the JSON API,
  even when the scanner is pointed straight at it. A browser never renders JSON as a page.
- **Browser:** all six CONFIRMED payloads ran. `/debug` was only *reflected*: the payload stays
  inside the comment and does not run. The follow-up a tester would try next, `--><img src=x
  onerror=alert(N)>`, does, which is why *reflected* means "check by hand", not "safe".
- **421-payload list:** no safe twin flagged. Its payloads carry no traceable marker, so it can only
  say *reflected*, and it misses the `javascript:` link, whose payloads have no HTML characters to
  spot. Use the quick set for verdicts.

## What it caught

Its first run found four wrong verdicts: three CONFIRMED payloads the browser did not run, and one
safe twin flagged by the 421 list. The scanner was fixed in the same change:

| Page | What the scanner did | Now |
|---|---|---|
| `/api/echo` | parsed a JSON answer as HTML and called it confirmed | only responses a browser renders as a document are judged |
| `/review` | took `<script>` inside a `<textarea>` for a real script | textarea, title and similar contents are read as plain text, as a browser does |
| `/profile` | counted an `onload` attribute on an `<input>`, which never fires | only handlers that fire with no click, hover or keypress count |
| `/track-safe` | flagged a 421-list payload sitting inside a JavaScript string it could not close | such a copy is not a reflection |

`/review` and `/profile` really are vulnerable, so the scanner no longer stops at an inert reflection.
It keeps trying payloads and reports the one that runs.
