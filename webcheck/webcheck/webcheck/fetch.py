"""Network code: send ordinary GET requests and collect what comes back."""

import http.client
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from . import __version__

REDIRECT_CODES = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """The website could not be checked."""


class CertificateError(FetchError):
    """The TLS certificate could not be verified."""


@dataclass
class Response:
    url: str
    status: int
    headers: list = field(default_factory=list)  # (name, value) pairs
    tls_version: str = ""
    cert_days_left: int = None

    def get_all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def get(self, name):
        return ", ".join(self.get_all(name))


def normalize_url(text):
    """Validate user input and return a full http(s) URL."""
    text = text.strip()
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        port = parts.port  # raises ValueError if the port is invalid
    except ValueError as error:
        raise FetchError(f"Invalid URL: {error}") from error
    if parts.scheme not in ("http", "https"):
        raise FetchError("Only http and https URLs are supported")
    if not parts.hostname or any(c.isspace() for c in parts.netloc):
        raise FetchError("The URL has no valid host name")
    if parts.username is not None or parts.password is not None:
        raise FetchError("URLs containing a username or password are not allowed")
    if port == 0:
        raise FetchError("Invalid URL: port 0")
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="=&%:@/?!$'()*+,;-._~")
    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def fetch(url, timeout=10):
    """Send one GET request. Redirects are not followed."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout,
            context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    try:
        conn.connect()
        tls_version, days_left = "", None
        if parts.scheme == "https":
            tls_version = conn.sock.version()
            expires = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"])
            days_left = int((expires - time.time()) // 86400)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        conn.request("GET", target, headers={
            "User-Agent": f"WebCheck/{__version__}",
            "Accept": "text/html,*/*",
        })
        reply = conn.getresponse()  # the body is never read
        return Response(url, reply.status, reply.getheaders(), tls_version, days_left)
    except ssl.SSLCertVerificationError as error:
        raise CertificateError(
            f"Certificate verification failed: {error.verify_message}") from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise FetchError(f"Could not connect to {url}: {error}") from error
    finally:
        conn.close()


def fetch_following_redirects(url, timeout=10, limit=5):
    """Follow up to `limit` redirects and return the final response."""
    for _ in range(limit + 1):
        response = fetch(url, timeout)
        location = response.get_all("location")
        if response.status not in REDIRECT_CODES or not location:
            return response
        url = normalize_url(urljoin(url, location[0]))
    raise FetchError("Too many redirects")
