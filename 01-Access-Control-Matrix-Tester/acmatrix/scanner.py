"""Workflow: login each role, crawl, test every endpoint, verify, return findings."""
from . import checks, crawler, policy as pol


def run(client, policy, creds):
    tokens = {}
    for role, (user, pw) in creds.items():
        t = client.login(user, pw)
        if not t:
            raise RuntimeError("login failed for role " + role)
        tokens[role] = t
    findings = []
    entries = [e for e in policy["endpoints"] if client.in_scope(e["path"])]
    # 1. crawl as the highest role to find endpoints the policy does not know
    admin_token = tokens.get("admin") or next(iter(tokens.values()))
    known = pol.known_paths(policy)
    for path in crawler.crawl(client, admin_token):
        if any(rx.match(path) for rx in known) or path == "/":
            continue
        entry = pol.inferred_entry(path)
        resp = client.request("GET", path, token=admin_token)
        findings.append(checks.finding("UNDOCUMENTED", "admin", "GET", path, resp))
        if entry:
            entries.append(entry)
    # 2. matrix, object and method checks
    for e in entries:
        findings += checks.matrix_check(client, tokens, e)
        if e.get("owners"):
            findings += checks.object_check(client, tokens, e)
        if e["method"] != "GET" or e["roles"] != ["anonymous"]:
            findings += checks.method_check(client, tokens, e)
    # drop duplicates
    seen, uniq = set(), []
    for f in findings:
        k = (f["type"], f["role"], f["method"], f["path"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    uniq.sort(key=lambda f: order[f["severity"]])
    return {"tokens_roles": list(tokens), "endpoints_tested": len(entries),
            "requests": client.requests_sent, "findings": uniq}
