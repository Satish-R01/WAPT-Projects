import hashlib

OWASP = {
    "RST01": ("User enumeration via reset form", "A07:2021 Identification and Authentication Failures (CWE-204)"),
    "RST02": ("Reset token leaked in HTTP response", "A04:2021 Insecure Design (CWE-640)"),
    "RST03": ("Predictable / non-random reset token", "A02:2021 Cryptographic Failures (CWE-330)"),
    "RST04": ("Reset token never expires", "A07:2021 Identification and Authentication Failures (CWE-613)"),
    "RST05": ("Reset token can be reused", "A07:2021 Identification and Authentication Failures (CWE-640)"),
    "RST06": ("No rate limit on reset requests", "A04:2021 Insecure Design (CWE-307)"),
    "RST07": ("Weak password accepted on reset", "A07:2021 Identification and Authentication Failures (CWE-521)"),
    "RST08": ("Old sessions survive a password reset", "A07:2021 Identification and Authentication Failures (CWE-613)"),
    "RST09": ("Token not bound to the account (account takeover)", "A01:2021 Broken Access Control (CWE-639)"),
}
FIX = {
    "RST01": "Return the same status and message for known and unknown emails.",
    "RST02": "Never put the token in the response, only in the email.",
    "RST03": "Use secrets.token_urlsafe(32) (CSPRNG), store only a hash, never derive from user data.",
    "RST04": "Expire tokens in 15 minutes server side.",
    "RST05": "Mark the token used on first successful reset.",
    "RST06": "Rate limit per account and per IP, add captcha after a few tries.",
    "RST07": "Apply the same password policy as signup.",
    "RST08": "Revoke every session and refresh token on password change.",
    "RST09": "Take the account only from the token record, ignore any email in the request.",
}


class Lab:
    def __init__(self, cl, p, cfg):
        self.cl, self.p, self.cfg = cl, p, cfg

    def reset_lab(self):
        self.cl.post("/lab/reset")

    def forgot(self, email):
        return self.cl.post(self.p + "/forgot", {"email": email})

    def token(self, email):
        st, body = self.cl.get(f"/lab/outbox/{email}")
        mails = body.get("mails", [])
        return mails[-1] if mails else None

    def reset(self, token, pw, **kw):
        return self.cl.post(self.p + "/reset", {"token": token, "new_password": pw, **kw})


def run_check(rid, lab):
    c = lab.cfg
    lab.reset_lab()
    u, o = c["known_user"], c["other_user"]
    if rid == "RST01":
        a, b = lab.forgot(u), lab.forgot(c["unknown_user"])
        vuln = a[0] != b[0] or a[1] != b[1]
        return vuln, f"known={a[0]} unknown={b[0]} {'responses differ' if vuln else 'identical responses'}"
    if rid == "RST02":
        st, body = lab.forgot(u)
        tok = lab.token(u)
        vuln = bool(tok) and tok in str(body)
        return vuln, "token value found in the HTTP response" if vuln else "response carries no token"
    if rid == "RST03":
        toks = []
        for _ in range(3):
            lab.forgot(u)
            toks.append(lab.token(u))
        derived = [n for n, f in (("md5", hashlib.md5), ("sha1", hashlib.sha1), ("sha256", hashlib.sha256))
                   if toks[0] and toks[0] == f(u.encode()).hexdigest()[:len(toks[0])]]
        reasons = []
        if len(set(toks)) == 1:
            reasons.append("same token on every request")
        if toks[0] and len(toks[0]) < 16:
            reasons.append(f"only {len(toks[0])} chars")
        if derived:
            reasons.append(f"equals {derived[0]}(email) prefix")
        return bool(reasons), "; ".join(reasons) or f"3 different {len(toks[0])}-char tokens"
    if rid == "RST04":
        lab.forgot(u)
        tok = lab.token(u)
        lab.cl.post("/lab/clock", {"advance": c["expiry_advance_seconds"]})
        st, _ = lab.reset(tok, c["new_password"])
        return st == 200, f"token accepted after {c['expiry_advance_seconds'] // 86400} days (HTTP {st})" if st == 200 else f"old token rejected (HTTP {st})"
    if rid == "RST05":
        lab.forgot(u)
        tok = lab.token(u)
        s1, _ = lab.reset(tok, c["new_password"])
        s2, _ = lab.reset(tok, c["new_password"] + "x")
        return s1 == 200 and s2 == 200, f"first={s1} second={s2}"
    if rid == "RST06":
        codes = [lab.forgot(u)[0] for _ in range(c["rate_limit_attempts"])]
        return 429 not in codes, f"{len(codes)} requests, throttled={429 in codes}"
    if rid == "RST07":
        lab.forgot(u)
        st, _ = lab.reset(lab.token(u), c["weak_password"])
        return st == 200, f"password '{c['weak_password']}' -> HTTP {st}"
    if rid == "RST08":
        _, body = lab.cl.post(lab.p + "/login", {"email": u, "password": "Passw0rd!lab"})
        sid = body.get("session")
        lab.forgot(u)
        lab.reset(lab.token(u), c["new_password"])
        st, _ = lab.cl.get(lab.p + "/me", {"X-Session": sid or "none"})
        return st == 200, f"old session still returns HTTP {st} after reset"
    if rid == "RST09":
        lab.forgot(u)
        tok = lab.token(u)
        st, _ = lab.reset(tok, c["new_password"], email=o)
        st2, _ = lab.cl.post(lab.p + "/login", {"email": o, "password": c["new_password"]})
        return st == 200 and st2 == 200, f"token of {u} reset password of {o} (login with new password: HTTP {st2})" if st2 == 200 else f"other account unchanged (reset HTTP {st}, login with new password HTTP {st2})"
    raise KeyError(rid)
