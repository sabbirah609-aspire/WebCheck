"""A small web interface that listens on this computer only."""

import secrets
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .fetch import FetchError
from .report import page, result_section
from .scanner import scan

TOKEN = secrets.token_urlsafe(32)  # blocks other websites from submitting the form


def form(value=""):
    return (
        '<p class="muted">Check the security settings of a website you own '
        "or have permission to test.</p>"
        '<form method="post" action="/scan">'
        f'<input type="hidden" name="token" value="{TOKEN}">'
        '<input type="text" name="url" required placeholder="https://your-site.com" '
        f'aria-label="Website URL" value="{escape(value)}">'
        "<button>Scan</button></form>")


class Handler(BaseHTTPRequestHandler):
    def allowed_host(self):
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def send_page(self, body, status=200):
        data = page(body).encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; "
                         "form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.allowed_host():
            self.send_page("<p>Forbidden</p>", 403)
        elif self.path == "/":
            self.send_page(form())
        else:
            self.send_page("<p>Not found</p>", 404)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not self.allowed_host() or self.path != "/scan" or not 0 <= length <= 4096:
            self.send_page("<p>Forbidden</p>", 403)
            return
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        token = data.get("token", [""])[0]
        if not secrets.compare_digest(token.encode(), TOKEN.encode()):
            self.send_page("<p>Session expired. <a href='/'>Reload</a></p>", 403)
            return
        url = data.get("url", [""])[0]
        try:
            self.send_page(form(url) + result_section(scan(url)))
        except FetchError as error:
            self.send_page(form(url) + f'<div class="card high">{escape(str(error))}</div>')


def serve(port=8000):
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"WebCheck is running at http://127.0.0.1:{port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
