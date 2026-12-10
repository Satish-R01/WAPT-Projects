import html
import json
import os


def write(result, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    rows = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % html.escape(x) for x in (
        f["severity"], f["endpoint"], f["probe"], f["description"] + " Evidence: " + f["evidence"], f["owasp"] + " / " + f["cwe"], f["fix"])) for f in result["findings"])
    doc = ("<!doctype html><meta charset=utf-8><title>OAuth Flow Tester</title><body style='font-family:sans-serif'>"
           "<h1>OAuth Flow Security Report</h1><p>Target %s (local lab). %d requests, risk score %d/100.</p>"
           "<table border=1 cellpadding=4><tr><th>Severity</th><th>Endpoint</th><th>Probe</th><th>Finding</th><th>Mapping</th><th>Fix</th></tr>%s</table></body>" % (
               html.escape(result["target"]), result["requests"], result["risk_score"], rows))
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(doc)
