from . import checks


def run(client, cfg, label=""):
    findings = []
    for chk in checks.ALL:
        findings.extend(chk(client, cfg))
    w = cfg["severity_weight"]
    score = min(100, sum(w[f["severity"]] for f in findings))
    grade = "A" if score == 0 else "B" if score < 20 else "C" if score < 50 else "D" if score < 80 else "F"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    techniques = sorted({f["technique"] for f in findings})
    return {"target": label, "requests": client.requests, "endpoints_tested": len(cfg["endpoints"]) + 1,
            "findings": findings, "risk_score": score, "grade": grade, "techniques_that_worked": techniques}
