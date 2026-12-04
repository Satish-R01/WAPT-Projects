import html
import json
import os


def write_all(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    body = []
    for r in results:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s / %s / WSTG-%s</td><td>%s</td><td>%s</td></tr>" % (
            f["severity"], html.escape(f["title"]), f["owasp"], f["cwe"], f["wstg"],
            html.escape(f["evidence"]), html.escape(f["fix"])) for f in r["findings"])
        body.append("<h2>%s - grade %s (risk %d/100)</h2><table><tr><th>Sev</th><th>Finding</th><th>Mapping</th>"
                    "<th>Evidence</th><th>Fix</th></tr>%s</table>" % (html.escape(r["target"]), r["grade"], r["risk_score"], rows))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Auth Test Report</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>Broken Authentication Report (lab)</h1>" + "".join(body))
