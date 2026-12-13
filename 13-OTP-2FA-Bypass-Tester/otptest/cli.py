import argparse
from . import config, report
from .client import Client, OutOfScope
from .scanner import scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="otptest", description="OTP / 2FA bypass tester (localhost lab only)")
    ap.add_argument("-c", "--config")
    ap.add_argument("-b", "--base", help="override base URL (must be loopback)")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    if a.base:
        cfg["base"] = a.base
    try:
        cl = Client(cfg["base"])
    except OutOfScope as e:
        print("REFUSED:", e)
        return 3
    try:
        scans = {name: scan(cl, p, cfg) for name, p in cfg["paths"].items()}
    except OSError as e:
        print("Cannot reach the lab (run: python lab/app.py):", e)
        return 4
    findings = []
    for name, s in scans.items():
        for r in s["results"]:
            if r["vulnerable"]:
                findings.append({"rule": r["id"], "name": r["title"], "object": name, "score": min(100, cfg["weights"][r["id"]] * 3),
                                 "ref": "OWASP " + r["owasp"], "detail": r["evidence"], "fix": r["fix"]})
    report.write(findings, {"vulnerable_grade": scans["vulnerable"]["grade"], "fixed_grade": scans["fixed"]["grade"],
                            "vulnerable_risk": scans["vulnerable"]["risk"], "fixed_risk": scans["fixed"]["risk"]}, a.output)
    for name, s in scans.items():
        print(f"{name:10} risk={s['risk']:3} grade={s['grade']}")
        for r in s["results"]:
            print(f"   {r['id']} {'VULN' if r['vulnerable'] else 'ok  '} {r['title']} - {r['evidence']}")
    return 1 if scans["vulnerable"]["risk"] and not scans["fixed"]["risk"] else (2 if scans["fixed"]["risk"] else 0)
