from .checks import OWASP, FIX, Lab, run_check


def scan(client, path, cfg):
    lab = Lab(client, path, cfg)
    results, risk = [], 0
    for rid in OWASP:
        vuln, ev = run_check(rid, lab)
        results.append({"id": rid, "title": OWASP[rid][0], "owasp": OWASP[rid][1], "vulnerable": vuln, "evidence": ev, "fix": FIX[rid]})
        if vuln:
            risk += cfg["weights"][rid]
    risk = min(100, risk)
    grade = "A" if risk == 0 else "B" if risk < 25 else "C" if risk < 50 else "D" if risk < 75 else "F"
    return {"risk": risk, "grade": grade, "results": results}
