import html
import json
from pathlib import Path


def write(scans, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(scans, indent=2), encoding="utf-8")
    parts = ["<!doctype html><meta charset=utf-8><title>Password reset test</title>"
             "<style>body{font-family:sans-serif;max-width:1100px;margin:2em auto}td,th{border:1px solid #ccc;padding:4px}table{border-collapse:collapse}.v{background:#fdd}</style>"
             "<h1>Password Reset Flow Test (localhost lab)</h1>"]
    for name, s in scans.items():
        rows = "".join(
            f"<tr class={'v' if r['vulnerable'] else 'ok'}><td>{r['id']}</td><td>{html.escape(r['title'])}</td>"
            f"<td>{'VULN' if r['vulnerable'] else 'ok'}</td><td>{html.escape(r['owasp'])}</td>"
            f"<td>{html.escape(r['evidence'])}</td><td>{html.escape(r['fix'])}</td></tr>" for r in s["results"])
        parts.append(f"<h2>{name}: risk {s['risk']}/100, grade {s['grade']}</h2><table><tr><th>ID</th><th>Check</th><th>Result</th><th>OWASP</th><th>Evidence</th><th>Fix</th></tr>{rows}</table>")
    (out / "report.html").write_text("".join(parts), encoding="utf-8")
