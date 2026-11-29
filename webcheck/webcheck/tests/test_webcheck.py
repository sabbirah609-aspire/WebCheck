import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

from webcheck.checks import analyze, score
from webcheck.fetch import FetchError, Response, normalize_url
from webcheck.report import html_report
from webcheck.scanner import scan
from webcheck.web import Handler

GOOD = [
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Set-Cookie", "id=secret; Secure; HttpOnly; SameSite=Lax"),
]


def failed(headers):
    response = Response("https://example.test/", 200, headers, "TLSv1.3", 90)
    return {f.title for f in analyze(response) if not f.passed}


class CheckTests(unittest.TestCase):
    def test_good_site_passes_everything(self):
        self.assertEqual(failed(GOOD), set())

    def test_missing_headers_are_reported(self):
        titles = failed([])
        self.assertIn("Content-Security-Policy", titles)
        self.assertIn("Strict-Transport-Security", titles)
        self.assertIn("Clickjacking protection", titles)

    def test_cookie_flags_and_hidden_value(self):
        response = Response("https://example.test/", 200,
                            [("Set-Cookie", "session=TOPSECRET; Path=/")])
        cookie = [f for f in analyze(response) if f.title == "Cookie: session"][0]
        self.assertFalse(cookie.passed)
        self.assertNotIn("TOPSECRET", str(cookie))

    def test_version_disclosure(self):
        self.assertIn("Software disclosure", failed(GOOD + [("Server", "nginx/1.2")]))

    def test_unsafe_csp(self):
        headers = [("Content-Security-Policy", "script-src 'unsafe-inline'")]
        self.assertIn("CSP script rules", failed(headers))

    def test_score_limits(self):
        findings = analyze(Response("http://example.test/", 200, []))
        points, grade = score(findings)
        self.assertTrue(0 <= points <= 100)
        self.assertIn(grade, "DF")


class UrlTests(unittest.TestCase):
    def test_adds_https(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")

    def test_rejects_bad_urls(self):
        for bad in ("ftp://x.com", "", "http://user:pw@x.com", "http://x.com:99999"):
            with self.assertRaises(FetchError, msg=bad):
                normalize_url(bad)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Handler.log_message = lambda *args: None
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_scan_local_server(self):
        result = scan(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(result.status, 200)
        self.assertIn("<strong>HTTPS</strong>", html_report(result))

    def test_form_requires_token(self):
        conn = HTTPConnection("127.0.0.1", self.port)
        conn.request("POST", "/scan", body="url=example.com")
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

    def test_rejects_foreign_host_header(self):
        conn = HTTPConnection("127.0.0.1", self.port)
        conn.request("GET", "/", headers={"Host": "evil.test"})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()


class EscapeTests(unittest.TestCase):
    def test_report_escapes_website_text(self):
        response = Response("http://example.test/", 200,
                            [("X-Powered-By", "<script>alert(1)</script>")])
        from webcheck.scanner import Result
        result = Result(response.url, 200, 0, "F", "now", analyze(response))
        self.assertNotIn("<script>", html_report(result))


if __name__ == "__main__":
    unittest.main()
