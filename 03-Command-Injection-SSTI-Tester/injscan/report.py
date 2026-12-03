"""Terminal, JSON and HTML output."""
import html
import json

COLORS = {"Critical": "#b00020", "High": "#e65100", "Medium": "#f9a825", "Low": "#1565c0", "Info": "#607d8b"}


def to_json(result):
    return json.dumps(result, indent=2)


def text(result):
    c = result["counts"]
    lines = ["Target: %s   points: %d   requests: %d   risk score: %d/100" % (
        result["target"], len(result["points"]), result["requests_sent"], result["risk_score"]),
        "Findings: %d Critical, %d High, %d Medium, %d Low, %d Info" % (c["Critical"], c["High"], c["Medium"], c["Low"], c["Info"]), ""]
    lines.append("%-9s %-5s %-22s %-7s %-15s %s" % ("SEVERITY", "METH", "PATH", "PARAM", "TYPE", "EVIDENCE"))
    for f in result["findings"]:
        lines.append("%-9s %-5s %-22s %-7s %-15s %s" % (f["severity"], f["method"], f["path"], f["param"], f["type"],
                                                       f["evidence"][:70]))
    return "\n".join(lines)


def to_html(result):
    e = html.escape
    rows = "".join(
        "<tr><td><span class='sev' style='background:%s'>%s</span></td><td>%s</td><td><code>%s %s</code><br>param <b>%s</b></td>"
        "<td>%s<br><small>%s · %s · %s</small></td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            COLORS[f["severity"]], e(f["severity"]), e(f["title"]), e(f["method"]), e(f["path"]), e(f["param"]),
            e(f["confidence"]), e(f["owasp"]), e(f["cwe"]), e(f["wstg"]), e(repr(f["payload"])[1:-1]), e(f["evidence"]),
            e(f["fix"])) for f in result["findings"])
    c = result["counts"]
    cards = "".join("<div class='card'><b style='color:%s'>%d</b>%s</div>" % (COLORS[k], v, k) for k, v in c.items())
    return """<!doctype html><html><head><meta charset="utf-8"><title>Injection test report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:30px;color:#222}table{border-collapse:collapse;width:100%%}
td,th{border:1px solid #ddd;padding:7px;vertical-align:top;font-size:14px}th{background:#f3f3f3}
.sev{color:#fff;padding:2px 8px;border-radius:5px;font-weight:bold}.cards{display:flex;gap:12px;margin:14px 0}
.card{border:1px solid #ddd;border-radius:8px;padding:10px 18px;text-align:center}.card b{display:block;font-size:24px}
code{word-break:break-all}</style></head><body><h1>Command Injection and SSTI Report</h1>
<p>Target <code>%s</code> &middot; %d injection points &middot; %d requests &middot; risk score <b>%d/100</b></p>
<div class="cards">%s</div><table><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Mapping</th><th>Payload</th>
<th>Evidence</th><th>Fix</th></tr>%s</table><p><small>Lab use only. Do not test systems without written permission.</small></p>
</body></html>""" % (e(result["target"]), len(result["points"]), result["requests_sent"], result["risk_score"], cards, rows)
