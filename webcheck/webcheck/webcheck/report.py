"""HTML output. Everything that comes from a website is escaped."""

from html import escape

STYLE = """
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--text:#e6edf3;--muted:#9da7b3;
--ok:#3fb950;--high:#ff7b72;--medium:#e3a008;--low:#79c0ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.5 system-ui,sans-serif}
main{max-width:760px;margin:auto;padding:32px 16px}
h1{margin:0 0 4px}.muted{color:var(--muted)}
form{display:flex;gap:8px;flex-wrap:wrap;margin:24px 0}
input[type=url],input[type=text]{flex:1;min-width:200px;padding:12px;border-radius:8px;
border:1px solid var(--line);background:var(--card);color:var(--text);font:inherit}
button{padding:12px 24px;border:0;border-radius:8px;background:#238636;color:#fff;
font:inherit;font-weight:600;cursor:pointer}
.card{background:var(--card);border:1px solid var(--line);border-left-width:5px;
border-radius:8px;padding:12px 16px;margin:10px 0;overflow-wrap:anywhere}
.pass{border-left-color:var(--ok)}.high{border-left-color:var(--high)}
.medium{border-left-color:var(--medium)}.low{border-left-color:var(--low)}
.tag{float:right;font-size:12px;text-transform:uppercase;color:var(--muted)}
.score{display:flex;gap:20px;align-items:center}
.grade{font-size:56px;font-weight:800}
"""


def page(body):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>WebCheck</title><style>{STYLE}</style></head>"
            f"<body><main><h1>WebCheck</h1>{body}</main></body></html>")


def result_section(result):
    failed = sum(not f.passed for f in result.findings)
    parts = [
        '<div class="card score">',
        f'<div class="grade">{escape(result.grade)}</div><div>',
        f"<strong>{result.score}/100</strong> · {failed} issue(s)<br>",
        f"{escape(result.url)}<br>",
        f'<span class="muted">HTTP {result.status or "n/a"} · '
        f"{escape(result.scanned_at)}</span></div></div>",
    ]
    order = {"high": 0, "medium": 1, "low": 2}
    for f in sorted(result.findings, key=lambda f: (f.passed, order[f.severity])):
        kind = "pass" if f.passed else f.severity
        parts.append(
            f'<div class="card {kind}"><span class="tag">{kind}</span>'
            f"<strong>{escape(f.title)}</strong><br>{escape(f.detail)}")
        if f.fix:
            parts.append(f'<br><span class="muted">Fix: {escape(f.fix)}</span>')
        parts.append("</div>")
    return "".join(parts)


def html_report(result):
    return page(result_section(result))
