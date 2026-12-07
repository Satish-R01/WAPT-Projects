import csv
import html
import json
import os


def write_all(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(outdir, "findings.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "severity", "title", "endpoint", "technique", "owasp", "cwe", "payload"])
        for r in results:
            for x in r["findings"]:
                w.writerow([r["target"], x["severity"], x["title"], x["endpoint"], x["technique"], x["owasp"], x["cwe"], x["payload"]])
    body = []
    for r in results:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s / %s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            f["severity"], html.escape(f["title"]), f["owasp"], f["cwe"], html.escape(f["payload"]),
            html.escape(f["evidence"]), html.escape(f["fix"])) for f in r["findings"])
        body.append("<h2>%s - grade %s (risk %d/100)</h2><table><tr><th>Sev</th><th>Finding</th><th>Mapping</th><th>Payload</th>"
                    "<th>Evidence</th><th>Fix</th></tr>%s</table>" % (html.escape(r["target"]), r["grade"], r["risk_score"], rows))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Path Traversal Report</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>Path Traversal and LFI Report (lab)</h1>" + "".join(body))
