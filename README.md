# XsScanner

[![test](https://github.com/Wh1teHatUn1c0rn/XsScanner/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/XsScanner/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/XsScanner)](https://github.com/Wh1teHatUn1c0rn/XsScanner/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/XsScanner)](LICENSE)

A reflected XSS scanner for HTML forms and URL parameters, in Python. Only test applications you own
or are authorized to test.

![XsScanner crawling the bundled practice lab: three confirmed XSS findings, safe pages clean](docs/demo.svg)

## Architecture

![XsScanner architecture: crawl, extract inputs, inject payloads, then check where each marker landed](docs/architecture.drawio.svg)

The SVG carries its draw.io source, so it opens for editing in [draw.io](https://app.diagrams.net).

## How it works

Loads the start URL (and, with `--crawl`, same-site pages), collects every form field and
query parameter, and submits payloads one field at a time. Each response is classified:

- **Confirmed** — the payload landed where a browser would run it (an event handler that fires on its own, a `javascript:` URL, or a `<script>` block outside any string).
- **Reflected** — it came back unescaped but the context is unconfirmed; check by hand.

Responses a browser does not render as a page, such as JSON or plain text, are never findings.

Every payload carries a random marker, so a hit traces to the exact request. The quick set is
built in; `--payloads full` uses the 421 [PortSwigger cheat-sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet)
payloads, or pass your own file. Stored and DOM XSS are out of scope.

## Proof of concept

`python examples/poc/run_poc.py` scans a fictional shop with seven planted XSS flaws, each next to a
safe twin, then replays every finding in headless Chrome or Edge. All seven are found, no safe page
is flagged, and every CONFIRMED payload runs in the browser. Building it caught four wrong verdicts,
now fixed. Add `--show` to watch each finding run in a visible browser window. Details:
[examples/poc](examples/poc/README.md).

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/XsScanner.git
```

From a clone: `pip install -r requirements.txt && python3 -m xsscanner`. Releases also carry a wheel.

## Usage

```bash
xsscanner https://target.example/contact                              # one page and its forms
xsscanner "https://target.example/search?q=test" --crawl 20           # params + 20 pages
xsscanner https://target.example/ --crawl 10 --payloads full -o out.json
```

Exit code 1 when anything is found, so it can gate CI. A deliberately vulnerable practice lab is in
[`tests/lab.py`](tests/lab.py) (`http://127.0.0.1:8601/lab`).

## Tests & releases

```bash
pip install -r requirements.txt pytest && pytest
```

Tests cover context detection, form parsing, a crawl of the practice lab that must find exactly its
three flaws while the safe pages stay clean under all 421 payloads, and the proof of concept. CI
runs on Python 3.10–3.14, Linux and Windows. Release provenance:
`gh attestation verify xsscanner-*.whl --repo Wh1teHatUn1c0rn/XsScanner`.

## License

MIT, see [LICENSE](LICENSE).
