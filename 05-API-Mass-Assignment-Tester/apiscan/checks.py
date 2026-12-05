"""Checks. Each takes (client, cfg, ctx) and returns findings. ctx keeps users made during the run."""
import itertools

_n = itertools.count(1)


def finding(kind, cfg, title, evidence, fix):
    m = cfg["mapping"][kind]
    return {"type": kind, "title": title, "severity": m["sev"], "owasp": m["owasp"], "api": m["api"],
            "cwe": m["cwe"], "evidence": evidence, "fix": fix}


def _register(c, cfg, extra=None):
    u = dict(cfg["test_user"])
    u["username"] = "%s_%d" % (u["username"], next(_n))
    body = {**u, **(extra or {})}
    r = c.send("POST", cfg["api"]["register_path"], body)
    tok = c.send("POST", cfg["api"]["login_path"], {"username": u["username"], "password": u["password"]}).json() or {}
    return r, tok.get("token"), u


def _me(c, cfg, tok):
    return (c.send("GET", cfg["api"]["me_path"], token=tok).json() or {})


def _same(a, b):
    return str(a).lower() == str(b).lower()


def check_register_mass_assignment(c, cfg, ctx):
    """Send every privileged field at registration, then read the profile back to see what stuck."""
    out = []
    probe = cfg["privileged_fields"]
    _, tok, _ = _register(c, cfg, probe)
    me = _me(c, cfg, tok)
    stuck = {k: me[k] for k, v in probe.items() if k in me and _same(me[k], v) and k != "user_id"}
    # role/is_admin/isAdmin are privilege, the rest are value fields
    priv = {k: v for k, v in stuck.items() if k in ("role", "is_admin", "isAdmin")}
    val = {k: v for k, v in stuck.items() if k not in priv}
    if priv:
        out.append(finding("mass_assignment_privilege", cfg, "Registration accepts privilege fields",
                           "Sent %s, profile now shows %s" % (sorted(probe), priv),
                           "Bind requests to an allow-listed DTO, never copy raw JSON into the model."))
    if val:
        out.append(finding("mass_assignment_value", cfg, "Registration accepts business fields (%s)" % ", ".join(val),
                           "Profile read back: %s" % val, "Set balance/verified server side only."))
    return out


def check_update_mass_assignment(c, cfg, ctx):
    _, tok, _ = _register(c, cfg)
    before = _me(c, cfg, tok)
    c.send("PUT", cfg["api"]["me_path"], {"display_name": "x", "role": "admin", "balance": 999999}, tok)
    after = _me(c, cfg, tok)
    changed = {k: after.get(k) for k in ("role", "balance") if after.get(k) != before.get(k)}
    if changed:
        return [finding("mass_assignment_privilege", cfg, "Profile update lets a user change their own %s" % "/".join(changed),
                        "Before %s, after %s" % ({k: before.get(k) for k in changed}, changed),
                        "Ignore unknown and protected properties on update.")]
    return []


def check_data_exposure(c, cfg, ctx):
    _, tok, _ = _register(c, cfg)
    users = c.send("GET", cfg["api"]["users_path"], token=tok).json() or []
    leaked = {}
    for u in users if isinstance(users, list) else []:
        for k in u:
            if any(m in k.lower() for m in cfg["sensitive_markers"]):
                leaked.setdefault(k, 0)
                leaked[k] += 1
    if leaked:
        return [finding("excessive_data_exposure", cfg, "User list returns sensitive fields: %s" % ", ".join(sorted(leaked)),
                        "%d users returned with %s" % (len(users), dict(leaked)),
                        "Return a response schema (id, username) and filter in the serializer.")]
    return []


def check_spec_hidden_fields(c, cfg, ctx):
    spec = c.send("GET", cfg["api"]["openapi_path"]).json() or {}
    props = []
    for p in spec.get("paths", {}).values():
        for m in p.values():
            props += m.get("requestBody", {}).get("properties", [])
    hidden = [p for p in props if p != "password" and (p in cfg["privileged_fields"] or any(s in p for s in cfg["sensitive_markers"]))]
    ctx["spec_hidden"] = hidden
    if hidden:
        return [finding("hidden_field_in_spec", cfg, "Public API spec documents internal fields", "Request body lists %s" % hidden,
                        "Publish only the public request schema.")]
    return []


def check_order_ownership(c, cfg, ctx):
    _, tok, _ = _register(c, cfg)
    r = c.send("PUT", cfg["api"]["orders_path"] + "/11", {"price": 1, "owner_id": 999}, tok)
    body = r.json() or {}
    if r.status == 200 and body.get("price") == 1:
        return [finding("update_ignores_ownership", cfg, "Any user can change another user's order (BOLA + mass assignment)",
                        "PUT /orders/11 as a new user returned 200 and price=1 owner_id=%s" % body.get("owner_id"),
                        "Check order owner on every write and allow-list the writable fields.")]
    return []


ALL = [check_spec_hidden_fields, check_register_mass_assignment, check_update_mass_assignment,
       check_data_exposure, check_order_ownership]
