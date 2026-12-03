"""The workflow: crawl, baseline, run checks on every point, score, sort."""
from . import checks, crawler

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def enrich(f, cfg):
    meta = cfg["findings"][f["type"]]
    f.update({k: meta[k] for k in ("title", "severity", "cwe", "owasp", "wstg", "fix")})
    return f


def risk_score(findings, cfg):
    total = sum(cfg["weights"][f["severity"]] * cfg["confidence_factor"][f["confidence"]] for f in findings)
    return min(100, round(total))


def run(client, cfg, only=None, time_based=None):
    points, pages = crawler.crawl(client, max_pages=cfg.get("max_pages", 40))
    use_time = cfg["time_based"]["enabled"] if time_based is None else time_based
    findings = []
    for pt in points:
        base = checks.baseline(client, pt)
        got = []
        if not only or "cmdi" in only:
            refl, blocked = checks.cmd_reflected(client, pt, base)
            got += refl
            if not refl and use_time:
                got += checks.cmd_time(client, pt, base, cfg)
            if blocked:
                vuln = any(f["type"].startswith("cmdi") for f in got)
                got.append(checks._finding("filter_seen", pt, "", "blocked separators: %s%s" % (
                    ", ".join(blocked), " (bypassed)" if vuln else ""), confidence="Certain"))
        if not only or "ssti" in only:
            got += checks.ssti(client, pt, base)
        findings += [enrich(f, cfg) for f in got]
    findings.sort(key=lambda f: (SEV_ORDER.index(f["severity"]), f["path"], f["param"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    return {
        "target": client.base,
        "pages": pages,
        "points": [{"method": p["method"], "path": p["path"], "param": p["param"]} for p in points],
        "findings": findings,
        "counts": counts,
        "risk_score": risk_score(findings, cfg),
        "requests_sent": client.requests_sent,
    }
