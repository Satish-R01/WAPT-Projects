"""JSON and HTML pentest report."""
import html
import json
from collections import Counter

TESTER = "Satish R (github.com/Satish-R01)"
COLORS = {"Critical": "#b71c1c", "High": "#e65100", "Medium": "#f9a825", "Low": "#2e7d32", "Info": "#546e7a"}


def write_json(result, target, path):
    with open(path, "w") as f:
        json.dump({"target": target, "tester": TESTER, **result}, f, indent=2)


def summary(result):
    return Counter(f["severity"] for f in result["findings"])


def write_html(result, target, path):
    s = summary(result)
    badges = "".join('<span class="b" style="background:%s">%s: %d</span>' % (COLORS[k], k, s[k])
                     for k in COLORS if s[k])
    rows = ""
    for i, f in enumerate(result["findings"], 1):
        rows += """<div class="f"><h3>%d. %s <span class="b" style="background:%s">%s</span></h3>
<p class="m">%s %s | role: %s | status: %s | %s | %s</p>
<p><b>Evidence:</b> <code>%s</code></p><p><b>Impact:</b> %s</p><p><b>Fix:</b> %s</p></div>""" % (
            i, html.escape(f["type"].replace("_", " ").title()), COLORS[f["severity"]], f["severity"],
            f["method"], html.escape(f["path"]), f["role"], f["status"], f["owasp"], f["wstg"],
            html.escape(f["evidence"]), html.escape(f["impact"]), html.escape(f["fix"]))
    doc = """<!doctype html><html><head><meta charset="utf-8"><title>Access Control Report</title>
<style>body{font-family:DejaVu Sans,Arial,sans-serif;margin:28px;color:#222;font-size:13px}
h1{margin:0 0 4px;font-size:22px}.hd{border-bottom:3px solid #1a237e;padding-bottom:8px;margin-bottom:12px}
.b{color:#fff;padding:2px 8px;border-radius:3px;font-size:11px;margin-right:4px}
.f{border:1px solid #ccc;border-left:5px solid #1a237e;padding:6px 12px;margin:8px 0}
.f h3{margin:4px 0;font-size:14px}.m{color:#555;font-size:11px;margin:2px 0}code{background:#eee;padding:1px 3px;font-size:11px}
p{margin:4px 0}.ft{margin-top:14px;color:#1a237e;font-size:11px}</style></head><body>
<div class="hd"><h1>Access Control Matrix Report</h1>
<div>Target: %s (local lab)</div><div>Tester: %s</div>
<div>Roles tested: %s | Endpoints: %d | Requests: %d</div></div>
<p>%s</p>%s<div class="ft">Satish R | github.com/Satish-R01</div></body></html>""" % (
        html.escape(target), TESTER, ", ".join(["anonymous"] + result["tokens_roles"]),
        result["endpoints_tested"], result["requests"], badges, rows)
    with open(path, "w") as f:
        f.write(doc)
