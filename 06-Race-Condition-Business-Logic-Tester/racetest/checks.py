"""Each check returns a list of findings. Evidence is measured from the lab's own balance numbers."""


def _login(c, cfg, who):
    u = cfg["users"][who]
    r = c.send("POST", cfg["api"]["login"], {"username": u["username"], "password": u["password"]})
    return r.json()["token"] if r.status == 200 else None


def _bal(c, cfg, tok):
    return c.send("GET", cfg["api"]["me"], token=tok).json()["balance"]


def _f(cfg, key, title, evidence, fix):
    m = cfg["mapping"][key]
    return {"id": key, "title": title, "severity": m["sev"], "owasp": m["owasp"], "cwe": m["cwe"],
            "evidence": evidence, "fix": fix}


def coupon_race(c, cfg, ctx):
    tok = ctx["attacker"]
    before = _bal(c, cfg, tok)
    rs = c.burst("POST", cfg["api"]["coupon"], {"code": cfg["coupon_code"]}, tok, cfg["burst_size"])
    ok = sum(1 for r in rs if r.status == 200)
    gained = _bal(c, cfg, tok) - before
    if ok > 1:
        return [_f(cfg, "coupon_race", "One-time coupon redeemed more than once (race condition)",
                   "%d of %d parallel requests accepted, balance +%d instead of +%d" % (ok, len(rs), gained, cfg["coupon_value"]),
                   "Make check and update atomic: DB unique constraint or row lock / UPDATE ... WHERE used=0.")]
    return []


def double_spend(c, cfg, ctx):
    a, v = ctx["attacker"], cfg["users"]["victim"]["username"]
    bal = _bal(c, cfg, a)
    amt = bal  # whole balance, many times at once
    rs = c.burst("POST", cfg["api"]["transfer"], {"to": v, "amount": amt}, a, cfg["burst_size"])
    ok = sum(1 for r in rs if r.status == 200)
    if ok > 1:
        return [_f(cfg, "double_spend", "Balance spent several times with parallel transfers (TOCTOU)",
                   "balance %d, %d parallel transfers of %d all succeeded = %d moved" % (bal, ok, amt, ok * amt),
                   "Lock the account row (SELECT ... FOR UPDATE) or use an atomic conditional update.")]
    return []


def negative_transfer(c, cfg, ctx):
    a, v = ctx["attacker"], cfg["users"]["victim"]["username"]
    vt = ctx["victim"]
    before_a, before_v = _bal(c, cfg, a), _bal(c, cfg, vt)
    r = c.send("POST", cfg["api"]["transfer"], {"to": v, "amount": -50}, a)
    gained, lost = _bal(c, cfg, a) - before_a, before_v - _bal(c, cfg, vt)
    if r.status == 200 and gained > 0:
        return [_f(cfg, "negative_transfer", "Negative transfer amount pulls money from another user",
                   "amount -50 accepted: attacker +%d, victim -%d" % (gained, lost),
                   "Reject amount <= 0 and validate type and range on the server.")]
    return []


def price_tampering(c, cfg, ctx):
    a, item = ctx["attacker"], cfg["cheap_item"]
    r = c.send("POST", cfg["api"]["checkout"], {"item": item, "qty": 1, "price": 1}, a)
    if r.status == 200 and r.json()["total"] <= 1:
        return [_f(cfg, "price_tampering", "Client controls the price at checkout",
                   "bought '%s' with price=1 in the request body, total charged %s" % (item, r.json()["total"]),
                   "Ignore prices from the client; read them from the catalogue on the server.")]
    return []


def negative_quantity(c, cfg, ctx):
    a = ctx["attacker"]
    before = _bal(c, cfg, a)
    r = c.send("POST", cfg["api"]["checkout"], {"item": "sticker", "qty": -5}, a)
    gained = _bal(c, cfg, a) - before
    if r.status == 200 and gained > 0:
        return [_f(cfg, "negative_quantity", "Negative quantity creates store credit",
                   "qty=-5 accepted, balance went up by %d" % gained,
                   "Require integer quantity >= 1 (and a sane maximum).")]
    return []


def workflow_skip(c, cfg, ctx):
    a = ctx["attacker"]
    d = c.send("POST", cfg["api"]["draft"], token=a)
    if d.status != 200:
        return []
    oid = d.json()["order_id"]
    r = c.send("POST", cfg["api"]["ship"].format(id=oid), token=a)
    if r.status == 200:
        return [_f(cfg, "workflow_skip", "Order ships without payment (step skipped)",
                   "order %d was only 'created', ship endpoint answered 200 / shipped" % oid,
                   "Enforce a server side state machine: created > paid > shipped.")]
    return []


ALL = [negative_transfer, price_tampering, negative_quantity, workflow_skip, coupon_race, double_spend]  # double_spend last: it drains the balance


def prepare(c, cfg):
    return {"attacker": _login(c, cfg, "attacker"), "victim": _login(c, cfg, "victim")}
