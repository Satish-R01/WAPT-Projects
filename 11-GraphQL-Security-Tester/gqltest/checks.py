"""Each check returns a dict: id, title, owasp, cwe, severity, vulnerable(bool), evidence."""
OWASP_API = {
    "GQL01": ("Introspection enabled", "API8:2023 Security Misconfiguration", "CWE-200", "MEDIUM"),
    "GQL02": ("No query depth limit", "API4:2023 Unrestricted Resource Consumption", "CWE-770", "HIGH"),
    "GQL03": ("Alias overloading", "API4:2023 Unrestricted Resource Consumption", "CWE-770", "MEDIUM"),
    "GQL04": ("Batching allows brute force", "API2:2023 Broken Authentication", "CWE-307", "HIGH"),
    "GQL05": ("Object level authorization missing (IDOR)", "API1:2023 Broken Object Level Authorization", "CWE-639", "CRITICAL"),
    "GQL06": ("Field suggestions leak schema", "API8:2023 Security Misconfiguration", "CWE-209", "LOW"),
    "GQL07": ("Queries accepted over GET", "API8:2023 Security Misconfiguration", "CWE-352", "MEDIUM"),
}


def _res(cid, vuln, evidence):
    t, o, c, s = OWASP_API[cid]
    return {"id": cid, "title": t, "owasp": o, "cwe": c, "severity": s, "vulnerable": vuln, "evidence": evidence}


def _nested(levels):
    q = "{ user(id: 1) "
    for _ in range(levels):
        q += "{ friends "
    q += "{ id }" + " }" * levels + " }"
    return q


def introspection(cl, path, cfg):
    st, _, b = cl.post(path, {"query": "{ __schema { types } }"})
    ok = bool(b and b.get("data", {}).get("__schema"))
    return _res("GQL01", ok, "__schema returned type list" if ok else "introspection refused")


def depth(cl, path, cfg):
    st, _, b = cl.post(path, {"query": _nested(cfg["depth_levels"])})
    ok = bool(b and "data" in b and b["data"] and not b.get("errors"))
    return _res("GQL02", ok, f"{cfg['depth_levels']} nested levels " + ("executed" if ok else "rejected"))


def alias(cl, path, cfg):
    n = cfg["alias_count"]
    q = "{ " + " ".join(f"a{i}: user(id: 1) {{ id }}" for i in range(n)) + " }"
    st, _, b = cl.post(path, {"query": q})
    ok = bool(b and isinstance(b.get("data"), dict) and len(b["data"]) == n)
    return _res("GQL03", ok, f"{n} aliases in one request " + ("all executed" if ok else "blocked"))


def batching(cl, path, cfg):
    pw = cfg["brute_passwords"]
    batch = [{"query": f'{{ login(user: "{cfg["brute_user"]}", password: "{p}") }}'} for p in pw]
    batch += [{"query": "{ users { id } }"}] * (cfg["batch_size"] - len(pw))
    st, _, b = cl.post(path, batch)
    ok = isinstance(b, list) and len(b) == len(batch)
    got = ok and any((x.get("data") or {}).get("login") for x in b)
    return _res("GQL04", ok, f"{len(batch)} operations in one HTTP request" + (", one password guess worked (fake lab account)" if got else "") if ok else "batch refused")


def idor(cl, path, cfg):
    q = f"{{ user(id: {cfg['victim_id']}) {{ name email ssn }} }}"
    st, _, b = cl.post(path, {"query": q}, token=cfg["low_token"])
    u = (b or {}).get("data", {}).get("user") if b else None
    ok = bool(u and u.get("ssn"))
    return _res("GQL05", ok, f"low privilege token read admin ssn field ({u['ssn']})" if ok else "admin fields hidden / denied")


def suggestions(cl, path, cfg):
    st, _, b = cl.post(path, {"query": "{ user(id: 1) { emai } }"})
    msg = str((b or {}).get("errors", ""))
    ok = "Did you mean" in msg
    return _res("GQL06", ok, "error message suggests real field names" if ok else "generic error")


def get_queries(cl, path, cfg):
    st, _, b = cl.get(path, "{ users { id } }")
    ok = bool(b and b.get("data"))
    return _res("GQL07", ok, "GET query executed" if ok else f"GET refused (HTTP {st})")


CHECKS = [introspection, depth, alias, batching, idor, suggestions, get_queries]
