# XsScanner

[![test](https://github.com/Wh1teHatUn1c0rn/XsScanner/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/XsScanner/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/XsScanner)](https://github.com/Wh1teHatUn1c0rn/XsScanner/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/XsScanner)](LICENSE)

A reflected XSS scanner for HTML forms and URL parameters, written in Python.

Only test applications you own or are authorized to test.

![XsScanner crawling the bundled practice lab: three confirmed XSS findings, safe pages clean](docs/demo.svg)

## How it works

1. Loads the start URL and, with `--crawl`, other pages on the same site.
2. Collects every form (text, search, hidden and textarea fields) and every URL with query parameters.
3. Submits payloads one field at a time, keeping the other fields at their defaults, using each form's own action and method.
4. Checks each response:
   - **Confirmed:** the payload landed where a browser would run it: an event handler attribute, a `javascript:` URL, or a `<script>` block outside any string.
   - **Reflected:** the payload came back unescaped, but the context could not be confirmed. Check these by hand.

The built-in quick set uses a random marker in every payload, so a hit is traced to the exact request that caused it. `--payloads full` uses the 421 payloads from the [PortSwigger XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet) that ship with the tool. You can also give the path to your own file.

Stored and DOM-based XSS are out of scope: this tool only reads the server's immediate response.

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/XsScanner.git     # puts `xsscanner` on your PATH
```

From a clone instead: `pip install -r requirements.txt`, then `python3 xssvulnscanner.py` (or `python3 -m xsscanner`). Each [release](https://github.com/Wh1teHatUn1c0rn/XsScanner/releases) also carries a wheel.

## Usage

```bash
# one page and its forms
xsscanner https://target.example/contact

# a URL with parameters, plus up to 20 pages of the same site
xsscanner "https://target.example/search?q=test" --crawl 20

# the full PortSwigger payload list, every hit per parameter, results saved as JSON
xsscanner https://target.example/ --crawl 10 --payloads full --all -o findings.json

# slow down for fragile or rate-limited targets
xsscanner https://target.example/ --crawl 10 --delay 0.5
```

The exit code is 1 when anything is found and 0 when nothing is, so the scanner can gate a CI job.

## Practice lab

`python3 tests/lab.py` starts a small vulnerable site on http://127.0.0.1:8601/lab. It has a reflected form, a reflected URL parameter, and a reflection inside a JavaScript string, plus two pages that escape correctly. The demo above is a real scan of it.

## Tests

```bash
pip install -r requirements.txt pytest
pytest
```

- **Context detection:** nine cases, from string breakouts and comments to escaped payloads and `javascript:` URLs.
- **Form parsing:** actions, methods, defaults, and which fields are injectable.
- **Payload list:** the bundled list loads in full.
- **Lab scans:**
  - A crawl of the practice lab must produce exactly its three findings.
  - The JavaScript finding must use a payload that really breaks out of the string.
  - The safe pages must stay clean under all 421 payloads.

GitHub Actions runs the suite on Python 3.10 to 3.14 on Linux, plus Windows, and checks that the built package installs and runs.

## Verifying a download

Release files are built by GitHub Actions, which signs a record of how each one was built.
To check that a file you downloaded came from this repository's CI, use the GitHub CLI:

```bash
gh attestation verify xsscanner-2.0.0-py3-none-any.whl --repo Wh1teHatUn1c0rn/XsScanner
```

## License

MIT, see [LICENSE](LICENSE).
