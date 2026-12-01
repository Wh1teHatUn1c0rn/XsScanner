# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/XsScanner/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (`xsscanner --version`), what you ran, and what happened.

## What counts

- A crafted page that makes XsScanner run code or write a file other than its `-o` output.
- Following a link to a different host while crawling: the crawl stays on the start URL's host.
- TLS certificate verification being switched off. XsScanner never does this.

## What does not

- `tests/lab.py` is a deliberately vulnerable practice site. It binds to 127.0.0.1 and exists to be attacked.
- Sending XSS payloads is what XsScanner is for.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
