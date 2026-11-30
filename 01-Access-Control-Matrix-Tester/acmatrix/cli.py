import argparse
import sys

from . import policy as pol, report, scanner
from .client import Client


def parse_creds(items):
    creds = {}
    for it in items:
        role, rest = it.split("=", 1)
        user, pw = rest.split(":", 1)
        creds[role] = (user, pw)
    return creds


def main(argv=None):
    p = argparse.ArgumentParser(prog="acmatrix",
                                description="Access control matrix tester. Use only on targets you have permission to test.")
    p.add_argument("--target", required=True, help="base URL, e.g. http://127.0.0.1:5001")
    p.add_argument("--policy", required=True, help="policy JSON file")
    p.add_argument("--cred", action="append", required=True, help="role=user:password (repeat for each role)")
    p.add_argument("--scope", default="/", help="comma separated path prefixes to test")
    p.add_argument("--delay", type=float, default=0.0, help="seconds between requests")
    p.add_argument("--json", help="write JSON report here")
    p.add_argument("--html", help="write HTML report here")
    a = p.parse_args(argv)
    host = a.target.split("//")[-1].split(":")[0].split("/")[0]
    if host not in ("127.0.0.1", "localhost"):
        print("Refusing: this tool only runs against localhost labs.")
        return 2
    client = Client(a.target, scope=a.scope.split(","), delay=a.delay)
    result = scanner.run(client, pol.load(a.policy), parse_creds(a.cred))
    print("Target: %s | endpoints tested: %d | requests: %d" % (a.target, result["endpoints_tested"], result["requests"]))
    print("%-9s %-16s %-6s %-22s %s" % ("SEVERITY", "TYPE", "ROLE", "ENDPOINT", "WSTG"))
    for f in result["findings"]:
        print("%-9s %-16s %-6s %-22s %s" % (f["severity"], f["type"], f["role"][:6],
                                            (f["method"] + " " + f["path"])[:22], f["wstg"]))
    s = report.summary(result)
    print("Total: %d findings (%s)" % (len(result["findings"]), ", ".join("%s %d" % kv for kv in s.items())))
    if a.json:
        report.write_json(result, a.target, a.json)
    if a.html:
        report.write_html(result, a.target, a.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
