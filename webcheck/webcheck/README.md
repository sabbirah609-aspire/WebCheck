# WebCheck

A passive website security configuration checker written in Python, with a
command line interface and a local web interface. No third-party packages.

![Web interface](docs/screenshot.png)

## What it checks

- HTTPS, TLS version, certificate validity and expiry
- HTTP to HTTPS redirect
- HSTS, Content-Security-Policy, clickjacking protection
- X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Cookie flags: Secure, HttpOnly, SameSite
- Software version disclosure in response headers

## Usage

Requires Python 3.8 or newer (tested on 3.13). On Windows use `python` instead of `python3`.

```bash
# web interface, then open http://127.0.0.1:8000
python3 -m webcheck --serve

# command line
python3 -m webcheck https://your-site.com
python3 -m webcheck https://your-site.com --html report.html --json report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

## Project structure

| File | Job |
|---|---|
| `webcheck/fetch.py` | URL validation, requests, redirects, TLS details |
| `webcheck/checks.py` | Security checks and scoring |
| `webcheck/scanner.py` | Runs a full scan |
| `webcheck/report.py` | HTML report |
| `webcheck/web.py` | Local web interface |
| `webcheck/__main__.py` | Command line |

## Limitations

This is a configuration check, not a full vulnerability scanner. It does not
test for SQL injection, XSS or other application flaws, and it only looks at
one page. The score is a simple learning aid, so a high grade does not prove
that a site is secure.

The web interface is meant for local use only. Do not expose it to a network.

## Legal notice

Check only websites you own or have permission to test.

## License

MIT
