# XsScanner

Finds reflected XSS in HTML forms and URL parameters. Only test applications you own or have
permission to test.

![XsScanner scanning the practice lab: three confirmed XSS findings](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/XsScanner.git
```

Or from a clone: `pip install -r requirements.txt && python3 -m xsscanner`.

## Usage

```bash
xsscanner https://target.example/contact                              # one page and its forms
xsscanner "https://target.example/search?q=test" --crawl 20           # URL params, plus 20 pages
xsscanner https://target.example/ --crawl 10 --payloads full -o out.json
```

Exit code 1 when something is found.

## How it works

It collects every form field and URL parameter (with `--crawl`, from other pages on the same site
too) and sends payloads one field at a time. Each result is one of two kinds:

- **Confirmed**: the payload landed where a browser would run it.
- **Reflected**: it came back unescaped, but the context is unclear. Check it by hand.

The built-in payloads carry a random marker, so a hit points to the exact request. `--payloads full`
uses the 421 payloads from the [PortSwigger cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet),
or you can pass your own file. Stored and DOM XSS are not covered.

![XsScanner architecture](docs/architecture.drawio.svg)

## Example

`python examples/poc/run_poc.py` scans a test shop with seven planted XSS flaws, each next to a
fixed copy, then replays every finding in headless Chrome or Edge. Add `--show` to watch each one
run in a browser window. Details: [examples/poc](examples/poc/README.md).

A small vulnerable practice site is in [`tests/lab.py`](tests/lab.py).

## Tests

```bash
pip install -r requirements.txt pytest && pytest
```

## License

MIT, see [LICENSE](LICENSE).
