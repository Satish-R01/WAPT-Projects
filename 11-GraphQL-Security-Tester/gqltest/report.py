import html
import json
from pathlib import Path


def write(scans, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(scans, indent=2), encoding="utf-8")
    parts = ["<!doctype html><meta charset=utf-8><title>GraphQL test</title><style>body{font-family:sans-serif;max-width:900px;margin:2em auto}td,th{border:1px solid #ccc;padding:4px}.v{color:#b00}.ok{color:#080}</style><h1>GraphQL Security Report</h1>"]
    for name, s in scans.items():
        parts.append(f"<h2>{html.escape(name)} {html.escape(s['path'])} - risk {s['risk']} grade {s['grade']}</h2><table><tr><th>ID<th>Check<th>OWASP API<th>Severity<th>Result<th>Evidence</tr>")
        for r in s["results"]:
            cls, txt = ("v", "VULNERABLE") if r["vulnerable"] else ("ok", "ok")
            parts.append(f"<tr><td>{r['id']}<td>{html.escape(r['title'])}<td>{html.escape(r['owasp'])} ({r['cwe']})<td>{r['severity']}<td class={cls}>{txt}<td>{html.escape(r['evidence'])}</tr>")
        parts.append("</table>")
    (out / "report.html").write_text("\n".join(parts), encoding="utf-8")
