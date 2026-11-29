"""Command line interface: python -m webcheck"""

import argparse
import json
import sys

from .fetch import FetchError
from .report import html_report
from .scanner import scan
from .web import serve


def clean(text):
    """Remove control characters so a website cannot disturb the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="webcheck", description="Check a website's security configuration.")
    parser.add_argument("url", nargs="?", help="website you are allowed to test")
    parser.add_argument("--html", help="save an HTML report to this file")
    parser.add_argument("--json", help="save a JSON report to this file")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--serve", action="store_true", help="start the web interface")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.timeout <= 0:
        parser.error("timeout must be greater than 0")
    if args.serve:
        try:
            serve(args.port)
        except OSError as error:
            print(f"Error: could not start server: {error}", file=sys.stderr)
            return 1
        return 0
    if not args.url:
        parser.error("give a URL or use --serve")

    try:
        result = scan(args.url, args.timeout)
    except FetchError as error:
        print(f"Error: {clean(str(error))}", file=sys.stderr)
        return 1

    print(f"\n{clean(result.url)}")
    print(f"Grade {result.grade}  ({result.score}/100)\n")
    for f in result.findings:
        mark = "PASS" if f.passed else f.severity.upper()
        print(f"[{mark:^6}] {clean(f.title)}: {clean(f.detail)}")
        if f.fix:
            print(f"         Fix: {f.fix}")

    try:
        if args.html:
            with open(args.html, "w", encoding="utf-8", errors="replace") as file:
                file.write(html_report(result))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as file:
                json.dump(result.to_dict(), file, indent=2)
    except OSError as error:
        print(f"Error: could not save report: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
