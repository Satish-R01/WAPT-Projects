"""One check per endpoint: send every Origin probe, read ACAO/ACAC, test the preflight, test Vary."""
from . import payloads

OWASP = "A05:2021 Security Misconfiguration"
CWE = "CWE-942"


def _probe(client, ep, origin, cfg):
    r = client.send("GET", ep["path"], {"Origin": origin, "Cookie": cfg["session_cookie"]})
    acao = r.headers.get("access-control-allow-origin")
    acac = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    leaked = cfg["marker"] in r.body
    return {"status": r.status, "acao": acao, "acac": acac, "leaked": leaked, "vary": "origin" in r.headers.get("vary", "").lower()}


def _preflight(client, ep, origin):
    r = client.send("OPTIONS", ep["path"], {"Origin": origin, "Access-Control-Request-Method": "DELETE"})
    methods = r.headers.get("access-control-allow-methods", "")
    ok = r.headers.get("access-control-allow-origin") == origin and "DELETE" in methods.upper()
    return ok


def check_endpoint(client, ep, cfg):
    findings = []
    for name, origin, why in payloads.probes(cfg):
        if name == "trusted":
            continue
        res = _probe(client, ep, origin, cfg)
        allowed = res["acao"] == origin
        if allowed and res["acac"]:
            sev = "critical" if res["leaked"] else "high"
            f = _finding(ep, name, origin, sev, "Origin %s accepted WITH credentials: %s%s" % (
                origin, why, "; private data readable" if res["leaked"] else ""))
            if not res["vary"]:
                f["notes"] = "no Vary: Origin, caches may serve this to other origins"
            if _preflight(client, ep, origin):
                f["notes"] = (f.get("notes", "") + "; preflight also allows DELETE").strip("; ")
            findings.append(f)
        elif allowed:
            findings.append(_finding(ep, name, origin, "medium", "Origin %s accepted without credentials: %s" % (origin, why)))
        elif res["acao"] == "*":
            findings.append(_finding(ep, "wildcard", "*", "low" if not res["leaked"] else "high",
                                     "Wildcard Access-Control-Allow-Origin" + ("; private data in body" if res["leaked"] else " on public data")))
            break
    return findings


def _finding(ep, name, origin, sev, desc):
    return {"endpoint": ep["path"], "probe": name, "origin": origin, "severity": sev, "description": desc,
            "owasp": OWASP, "cwe": CWE, "notes": ""}


def control_ok(client, ep, cfg):
    """The real front end must still work, otherwise the fix broke the app."""
    res = _probe(client, ep, cfg["trusted_origin"], cfg)
    return res["acao"] == cfg["trusted_origin"]
