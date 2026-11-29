"""Pure functions that turn a response into findings (no network access here)."""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

PENALTY = {"high": 30, "medium": 15, "low": 5}
SIX_MONTHS = 15552000


@dataclass
class Finding:
    title: str
    passed: bool
    severity: str  # "high", "medium" or "low": how much a failure matters
    detail: str
    fix: str = ""


def check(title, passed, severity, detail, fix):
    return Finding(title, bool(passed), severity, detail, "" if passed else fix)


def csp_directives(value):
    directives = {}
    for part in value.split(";"):
        words = part.strip().lower().split()
        if words:
            directives.setdefault(words[0], words[1:])
    return directives


def check_transport(response):
    secure = urlsplit(response.url).scheme == "https"
    findings = [check(
        "HTTPS", secure, "high",
        "The final page uses HTTPS." if secure else "The final page uses plain HTTP.",
        "Serve the whole site over HTTPS.")]
    if not secure:
        return findings

    if response.tls_version:
        findings.append(check(
            "TLS version", response.tls_version in ("TLSv1.2", "TLSv1.3"), "high",
            f"Negotiated {response.tls_version}.",
            "Enable TLS 1.2 or 1.3 and disable older versions."))
    if response.cert_days_left is not None:
        findings.append(check(
            "Certificate expiry", response.cert_days_left >= 14, "medium",
            f"Expires in {response.cert_days_left} day(s).",
            "Renew the certificate and automate renewal."))

    hsts = response.get_all("strict-transport-security")
    match = re.search(r'max-age\s*=\s*"?(\d+)', hsts[0], re.I) if hsts else None
    age = int(match.group(1)) if match else 0
    findings.append(check(
        "Strict-Transport-Security", age >= SIX_MONTHS, "medium",
        f"max-age={age}" if match else "Header missing or has no max-age.",
        "Add: Strict-Transport-Security: max-age=31536000"))
    return findings


def check_headers(response):
    csp = response.get_all("content-security-policy")
    directives = csp_directives(csp[0]) if csp else {}
    findings = [check(
        "Content-Security-Policy", csp, "medium",
        "Header present." if csp else "Header missing.",
        "Add a policy, for example: default-src 'self'")]

    if csp:
        scripts = directives.get("script-src", directives.get("default-src"))
        strict = scripts is not None and "'unsafe-eval'" not in scripts
        if strict and "'unsafe-inline'" in scripts:
            # Browsers ignore 'unsafe-inline' when a nonce or hash is present
            strict = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
        if strict and "*" in scripts:
            strict = False
        findings.append(check(
            "CSP script rules", strict, "low",
            "Basic script rules look restrictive." if strict
            else "Scripts are unrestricted or allow unsafe sources.",
            "Restrict script-src and avoid 'unsafe-inline', 'unsafe-eval' and *."))

    frame = response.get("x-frame-options").strip().upper()
    ancestors = directives.get("frame-ancestors")
    if ancestors is not None:
        protected = "*" not in ancestors
    else:
        protected = frame in ("DENY", "SAMEORIGIN")
    findings.append(check(
        "Clickjacking protection", protected, "medium",
        "Framing is restricted." if protected else "Other sites may frame this page.",
        "Add CSP frame-ancestors 'none' or X-Frame-Options: DENY"))

    nosniff = response.get("x-content-type-options").lower().startswith("nosniff")
    findings.append(check(
        "X-Content-Type-Options", nosniff, "low",
        "Set to nosniff." if nosniff else "nosniff is not set.",
        "Add: X-Content-Type-Options: nosniff"))

    policy = response.get("referrer-policy")
    last = policy.split(",")[-1].strip().lower()
    good = bool(last) and last != "unsafe-url"
    findings.append(check(
        "Referrer-Policy", good, "low",
        policy or "Header missing.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin"))

    permissions = response.get("permissions-policy")
    findings.append(check(
        "Permissions-Policy", permissions, "low",
        "Header present." if permissions else "Header missing.",
        "Disable unused features, e.g. camera=(), microphone=()"))

    leaks = [f"{name}: {value}" for name in ("server", "x-powered-by")
             for value in response.get_all(name)
             if name == "x-powered-by" or re.search(r"\d", value)]
    findings.append(check(
        "Software disclosure", not leaks, "low",
        "; ".join(leaks) if leaks else "No version details found in headers.",
        "Remove X-Powered-By and version numbers from Server."))
    return findings


def check_cookies(response):
    findings = []
    for raw in response.get_all("set-cookie"):
        first, *attributes = raw.split(";")
        name = first.split("=", 1)[0].strip()  # the value is never reported
        flags = {}
        for attribute in attributes:
            key, _, value = attribute.strip().partition("=")
            flags[key.lower()] = value.lower()
        missing = [label for label in ("Secure", "HttpOnly")
                   if label.lower() not in flags]
        if flags.get("samesite") not in ("lax", "strict", "none"):
            missing.append("SameSite")
        findings.append(check(
            f"Cookie: {name}", not missing, "low",
            "Missing: " + ", ".join(missing) if missing else "Flags are set.",
            "Add the missing flags (skip HttpOnly only if scripts must read it)."))
    return findings


def analyze(response):
    return check_transport(response) + check_headers(response) + check_cookies(response)


def score(findings):
    """Return (score from 0 to 100, letter grade)."""
    points = max(0, 100 - sum(PENALTY[f.severity] for f in findings if not f.passed))
    for limit, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if points >= limit:
            return points, grade
    return points, "F"
