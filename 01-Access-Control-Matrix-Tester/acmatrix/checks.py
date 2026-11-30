"""Checks. Each one sends requests as different roles and compares with the policy."""
import re

# OWASP Top 10 2021 + WSTG ids for each finding type
MAP = {
    "MISSING_AUTH": ("Critical", "A01:2021 Broken Access Control", "WSTG-ATHZ-02",
                     "Anyone without a login can use this endpoint.",
                     "Check the session on the server for every request and return 401 when there is none."),
    "VERTICAL": ("High", "A01:2021 Broken Access Control", "WSTG-ATHZ-03",
                 "A low privilege user can use a higher privilege function.",
                 "Check the user's role on the server for this endpoint. Deny by default."),
    "HORIZONTAL": ("High", "A01:2021 Broken Access Control", "WSTG-ATHZ-04",
                   "A user can read or change another user's data by changing the ID.",
                   "Check that the object belongs to the logged in user before returning it."),
    "METHOD_TAMPERING": ("Medium", "A01:2021 Broken Access Control", "WSTG-CONF-06",
                         "The role check only covers some HTTP methods, another method skips it.",
                         "Apply the same check to every method on the route and reject unknown methods."),
    "UNDOCUMENTED": ("Info", "A05:2021 Security Misconfiguration", "WSTG-INFO-06",
                     "The crawler found an endpoint that is not in the policy file.",
                     "Add it to the policy or remove it."),
}


def fill(path, entry):
    return re.sub(r"\{\w+\}", str(entry.get("sample_id", 1)), path)


def finding(kind, role, method, path, resp, extra=""):
    sev, owasp, wstg, impact, fix = MAP[kind]
    return {"type": kind, "severity": sev, "owasp": owasp, "wstg": wstg, "role": role,
            "method": method, "path": path, "status": resp.status if resp else None,
            "evidence": ((resp.body[:120].replace("\n", " ")) if resp else "") + extra,
            "impact": impact, "fix": fix, "verified": True}


def verify(client, method, path, token, data=None):
    """Repeat the request. Only a repeated 2xx counts as confirmed."""
    a = client.request(method, path, token=token, data=data)
    b = client.request(method, path, token=token, data=data)
    return (a, a.ok and b.ok)


def matrix_check(client, tokens, entry):
    """Vertical escalation and missing auth for one endpoint."""
    out = []
    method, path = entry["method"], fill(entry["path"], entry)
    allowed = set(entry["roles"])
    for role in ["anonymous"] + list(tokens):
        if role in allowed:
            continue
        token = tokens.get(role)
        resp, ok = verify(client, method, path, token, entry.get("body"))
        if ok:
            kind = "MISSING_AUTH" if role == "anonymous" else "VERTICAL"
            out.append(finding(kind, role, method, path, resp))
    return out


def object_check(client, tokens, entry):
    """Horizontal access: user A asks for objects that belong to user B."""
    out = []
    owners = entry.get("owners", {})
    for role, mine in owners.items():
        for other, theirs in owners.items():
            if other == role:
                continue
            for oid in theirs:
                path = re.sub(r"\{\w+\}", str(oid), entry["path"])
                resp, ok = verify(client, entry["method"], path, tokens[role])
                if ok:
                    out.append(finding("HORIZONTAL", role, entry["method"], path, resp,
                                       " (object belongs to %s)" % other))
    return out


def method_check(client, tokens, entry):
    """Try other methods with the lowest privilege role that is not allowed."""
    out = []
    path = fill(entry["path"], entry)
    allowed = set(entry["roles"])
    low = [r for r in tokens if r not in allowed]
    if not low:
        return out
    role = low[0]
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"]:
        if method == entry["method"]:
            continue
        resp, ok = verify(client, method, path, tokens[role], {})
        if ok:
            out.append(finding("METHOD_TAMPERING", role, method, path, resp,
                               " (policy method is %s)" % entry["method"]))
    return out
