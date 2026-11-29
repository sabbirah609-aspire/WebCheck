"""Combine fetching and checking into one scan."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .checks import Finding, analyze, check, score
from .fetch import (REDIRECT_CODES, CertificateError, FetchError, fetch,
                    fetch_following_redirects, normalize_url)


@dataclass
class Result:
    url: str
    status: int
    score: int
    grade: str
    scanned_at: str
    findings: list

    def to_dict(self):
        return asdict(self)


def check_http_redirect(url, timeout):
    """For a standard HTTPS site, see whether plain HTTP redirects to HTTPS."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.port not in (None, 443):
        return []
    host = parts.netloc.rsplit(":", 1)[0] if parts.port else parts.netloc
    try:
        reply = fetch(f"http://{host}/", timeout)
    except FetchError:
        return []  # port 80 is unreachable, so there is nothing to judge
    good = (reply.status in REDIRECT_CODES
            and reply.get("location").lower().startswith("https://"))
    return [check("HTTP to HTTPS redirect", good, "medium",
                  f"http://{host}/ answered with status {reply.status}.",
                  "Redirect every HTTP request to HTTPS.")]


def scan(target, timeout=10):
    url = normalize_url(target)
    status = 0
    try:
        response = fetch_following_redirects(url, timeout)
    except CertificateError as error:
        findings = [Finding("TLS certificate", False, "high", str(error),
                            "Install a valid certificate from a trusted authority.")]
        points, grade = 0, "F"
    else:
        url, status = response.url, response.status
        findings = analyze(response) + check_http_redirect(url, timeout)
        points, grade = score(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return Result(url, status, points, grade, now, findings)
