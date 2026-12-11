from .checks import CHECKS

WEIGHT = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 12, "LOW": 5}


def scan(client, path, cfg):
    results = [c(client, path, cfg) for c in CHECKS]
    risk = min(100, sum(WEIGHT[r["severity"]] for r in results if r["vulnerable"]))
    grade = "A" if risk == 0 else "B" if risk < 20 else "C" if risk < 50 else "D" if risk < 80 else "F"
    return {"path": path, "results": results, "risk": risk, "grade": grade}
