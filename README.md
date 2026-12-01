# XsScanner

A reflected XSS scanner for HTML forms and URL parameters, written in Python.

Only test applications you own or are authorized to test.

## How it works

1. Loads the start URL and, with `--crawl`, other pages on the same site.
2. Collects every form (text, search, hidden and textarea fields) and every URL with query parameters.
3. Submits payloads one field at a time, keeping the other fields at their defaults, using each form's own action and method.
4. Checks each response:
   - **Confirmed:** the payload landed where a browser would run it: an event handler attribute, a `javascript:` URL, or a `<script>` block outside any string.
   - **Reflected:** the payload came back unescaped, but the context could not be confirmed. Check these by hand.

The built-in quick set uses a random marker in every payload, so a hit is traced to the exact request that caused it. `payloads.txt` holds 421 payloads from the [PortSwigger XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet) for deeper testing.

Stored and DOM-based XSS are out of scope: this tool only reads the server's immediate response.

## Install

```bash
git clone https://github.com/Wh1teHatUn1c0rn/XsScanner.git
cd XsScanner
pip install -r requirements.txt
```

## Usage

```bash
# one page and its forms
python3 xssvulnscanner.py https://target.example/contact

# a URL with parameters, plus up to 20 pages of the same site
python3 xssvulnscanner.py "https://target.example/search?q=test" --crawl 20

# the full PortSwigger payload list, every hit per parameter, results saved as JSON
python3 xssvulnscanner.py https://target.example/ --crawl 10 --payloads payloads.txt --all -o findings.json

# slow down for fragile or rate-limited targets
python3 xssvulnscanner.py https://target.example/ --crawl 10 --delay 0.5
```

The exit code is 1 when anything is found and 0 when nothing is, so the scanner can gate a CI job.

## License

MIT, see [LICENSE](LICENSE).
