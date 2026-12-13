OWASP = {
    "OTP01": ("OTP leaked in the login response", "A04 Insecure Design, A07 Identification and Authentication Failures"),
    "OTP02": ("No limit on OTP guesses", "A07 Identification and Authentication Failures"),
    "OTP03": ("OTP can be used more than once", "A07 Identification and Authentication Failures"),
    "OTP04": ("OTP never expires", "A07 Identification and Authentication Failures"),
    "OTP05": ("2FA step skipped: session issued after password only", "A01 Broken Access Control, A07"),
    "OTP06": ("Response manipulation: session returned on a wrong OTP", "A04 Insecure Design"),
    "OTP07": ("Weak OTP: short or sequential", "A02 Cryptographic Failures"),
    "OTP08": ("OTP not bound to the user (cross-account OTP accepted)", "A01 Broken Access Control"),
}
FIX = {
    "OTP01": "Never return the OTP to the client. Send it only through the out-of-band channel.",
    "OTP02": "Lock the pending login after 5 wrong tries and add backoff per account and IP.",
    "OTP03": "Mark the OTP used on first success and delete the pending record.",
    "OTP04": "Expire OTPs after 5 minutes server side.",
    "OTP05": "Issue the session only after the second factor is verified. Pending tokens must never open /me.",
    "OTP06": "Return a session only on success, and fail closed. Do not depend on a client side success flag.",
    "OTP07": "Use 6+ digits from a CSPRNG (secrets), not counters or time based guesses.",
    "OTP08": "Look the OTP up only in the record of the pending token that started the login.",
}


class Lab:
    def __init__(self, client, path, cfg):
        self.c, self.p, self.cfg = client, path, cfg

    def reset(self):
        self.c.post("/lab/reset")

    def login(self, who="user"):
        pw = self.cfg["password"] if who == "user" else self.cfg["other_password"]
        name = self.cfg["user"] if who == "user" else self.cfg["other_user"]
        return self.c.post(self.p + "/login", {"user": name, "password": pw})

    def verify(self, pending, otp):
        return self.c.post(self.p + "/verify", {"pending": pending, "otp": otp})

    def me(self, sid):
        return self.c.call("GET", self.p + "/me", None, {"X-Session": sid})

    def outbox(self, who="user"):
        name = self.cfg["user"] if who == "user" else self.cfg["other_user"]
        return self.c.call("GET", "/lab/outbox/" + name)[1].get("codes", [])


def _otp01(lab):
    lab.reset()
    st, b = lab.login()
    leaked = [k for k, v in b.items() if k != "pending" and str(v) in lab.outbox()]
    return bool(leaked), f"login response field(s) {leaked} equal the mailed OTP" if leaked else "OTP only in the mail sink"


def _otp02(lab):
    lab.reset()
    st, b = lab.login()
    codes = []
    for i in range(lab.cfg["attempts"]):
        codes.append(lab.verify(b["pending"], lab.cfg["wrong_otp"])[0])
    s2, b2 = lab.verify(b["pending"], lab.outbox()[-1])
    locked = 429 in codes or s2 == 429
    return (not locked), f"{len(codes)} wrong tries -> statuses {sorted(set(codes))}; correct OTP afterwards HTTP {s2}"


def _otp03(lab):
    lab.reset()
    st, b = lab.login()
    code = lab.outbox()[-1]
    s1, r1 = lab.verify(b["pending"], code)
    s2, r2 = lab.verify(b["pending"], code)
    reuse = r1.get("success") is True and r2.get("success") is True
    return reuse, f"first use success={r1.get('success')}, second use success={r2.get('success')} (HTTP {s2})"


def _otp04(lab):
    lab.reset()
    st, b = lab.login()
    code = lab.outbox()[-1]
    lab.c.post("/lab/clock", {"advance": lab.cfg["expiry_advance_seconds"]})
    s, r = lab.verify(b["pending"], code)
    ok = r.get("success") is True
    return ok, f"OTP {lab.cfg['expiry_advance_seconds']}s old -> success={r.get('success')} (HTTP {s})"


def _otp05(lab):
    lab.reset()
    st, b = lab.login()
    sids = [str(v) for k, v in b.items() if k != "pending" and v and k != "otp_hint"]
    for sid in sids + [b.get("pending", "")]:
        s, r = lab.me(sid)
        if s == 200:
            return True, f"/me returned HTTP 200 for user {r.get('user')} using a token from the password step only"
    return False, "no usable session before OTP verification"


def _otp06(lab):
    lab.reset()
    st, b = lab.login()
    s, r = lab.verify(b["pending"], lab.cfg["wrong_otp"])
    sid = r.get("session")
    if sid:
        s2, r2 = lab.me(sid)
        if s2 == 200:
            return True, f"wrong OTP -> HTTP {s} success={r.get('success')} but session works (/me HTTP 200)"
    return False, f"wrong OTP -> HTTP {s} with no session"


def _otp07(lab):
    lab.reset()
    seen = []
    for _ in range(4):
        lab.login()
        seen.append(lab.outbox()[-1])
    short = all(len(c) < lab.cfg["min_otp_digits"] for c in seen)
    seq = all(seen[i + 1].isdigit() and int(seen[i + 1]) - int(seen[i]) == 1 for i in range(len(seen) - 1)) if all(c.isdigit() for c in seen) else False
    return (short or seq), f"OTPs {seen}: length {len(seen[0])}, sequential={seq}"


def _otp08(lab):
    lab.reset()
    st, a = lab.login("user")
    st, bo = lab.login("other")
    bob_code = lab.outbox("other")[-1]
    s, r = lab.verify(a["pending"], bob_code)
    ok = r.get("success") is True
    return ok, f"alice's pending token + bob's OTP -> success={r.get('success')} (HTTP {s})"


CHECKS = {"OTP01": _otp01, "OTP02": _otp02, "OTP03": _otp03, "OTP04": _otp04, "OTP05": _otp05, "OTP06": _otp06, "OTP07": _otp07, "OTP08": _otp08}


def run_check(rid, lab):
    return CHECKS[rid](lab)
