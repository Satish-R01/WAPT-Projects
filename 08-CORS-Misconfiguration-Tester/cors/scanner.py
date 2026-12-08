from . import checks
from .client import Client

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def scan(cfg, prefix=""):
    client = Client(cfg["base"], prefix)
    findings, controls = [], {}
    for ep in cfg["endpoints"]:
        findings.extend(checks.check_endpoint(client, ep, cfg))
        controls[ep["path"]] = checks.control_ok(client, ep, cfg)
    findings.sort(key=lambda f: (ORDER[f["severity"]], f["endpoint"]))
    pts = cfg["severity_points"]
    risk = min(100, sum(pts[f["severity"]] for f in findings))
    return {"target": cfg["base"] + prefix, "requests": client.requests, "risk_score": risk,
            "findings": findings, "front_end_allowed": controls}
