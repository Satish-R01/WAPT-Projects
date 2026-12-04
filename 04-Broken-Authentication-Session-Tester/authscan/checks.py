"""One function per weakness. Each returns a list of findings (empty = nothing found)."""
import base64
import binascii
import math
import re
from collections import Counter


def finding(kind, cfg, title, evidence, fix):
    m = cfg["mapping"][kind]
    return {"type": kind, "title": title, "severity": m["sev"], "owasp": m["owasp"], "cwe": m["cwe"],
            "wstg": m["wstg"], "evidence": evidence, "fix": fix}


def _login(c, cfg, user, pw, cookies=None):
    L = cfg["login"]
    return c.send("POST", L["path"], {L["user_field"]: user, L["pass_field"]: pw}, cookies)


def _good(c, cfg, cookies=None):
    return _login(c, cfg, cfg["valid_user"], cfg["valid_password"], cookies)


def entropy_bits(samples):
    """Rough strength of a set of ids: length * log2(distinct symbols), reduced when ids share a prefix
    and differ in few positions."""
    if not samples:
        return 0.0
    n = min(len(s) for s in samples)
    bits = 0.0
    for i in range(n):
        col = Counter(s[i] for s in samples)
        p = [v / len(samples) for v in col.values()]
        bits += -sum(x * math.log2(x) for x in p)
    return round(bits * (len(samples) / max(1, len(samples) - 1)) if len(samples) > 1 else 0.0, 1)


def check_user_enumeration(c, cfg):
    a = _login(c, cfg, cfg["unknown_user"], cfg["wrong_password"])
    b = _login(c, cfg, cfg["valid_user"], cfg["wrong_password"])
    ma, mb = a.json().get("error", a.body), b.json().get("error", b.body)
    if a.status != b.status or ma != mb:
        return [finding("user_enumeration", cfg, "Login tells valid and invalid usernames apart",
                        "unknown user -> %d '%s'; valid user, wrong password -> %d '%s'" % (a.status, ma, b.status, mb),
                        "Return one generic message and status for both cases and keep response time similar.")]
    return []


def check_cookie_flags(c, cfg):
    r = _good(c, cfg)
    name = cfg["login"]["cookie_name"]
    raw = next((x for x in r.set_cookies if x.startswith(name + "=")), None)
    if raw is None:
        return []
    low = raw.lower()
    missing = [f for f, ok in (("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
    if missing:
        return [finding("weak_cookie_flags", cfg, "Session cookie missing " + ", ".join(missing),
                        "Set-Cookie: " + raw, "Set HttpOnly, SameSite=Strict or Lax, and Secure when served over HTTPS.")]
    return []


def _decoded_hint(sid):
    m = re.search(r"(\d+)$", sid)
    return int(m.group(1)) if m else None


def check_session_ids(c, cfg):
    ids = []
    for _ in range(cfg["session_samples"]):
        v = _good(c, cfg).cookie(cfg["login"]["cookie_name"])
        if v:
            ids.append(v)
    if len(ids) < 3:
        return []
    nums = [_decoded_hint(s) for s in ids]
    seq = all(n is not None for n in nums) and all(b - a == 1 for a, b in zip(nums, nums[1:]))
    bits = entropy_bits(ids)
    if seq:
        return [finding("predictable_session", cfg, "Session ids are sequential numbers",
                        "last %d ids: %s (each +1); an attacker can guess the next one" % (len(ids), ", ".join(ids[-3:])),
                        "Use a CSPRNG token of at least 128 bits (secrets.token_urlsafe(32)).")]
    if bits < cfg["min_session_entropy_bits"]:
        return [finding("predictable_session", cfg, "Session ids have low entropy",
                        "estimated %.1f bits over %d samples (< %d)" % (bits, len(ids), cfg["min_session_entropy_bits"]),
                        "Use a CSPRNG token of at least 128 bits.")]
    return []


def check_fixation(c, cfg):
    L = cfg["login"]
    planted = "attacker-chosen-%s" % "f1x"
    r = _good(c, cfg, {L["cookie_name"]: planted})
    prof = c.send("GET", L["profile_path"], cookies={L["cookie_name"]: planted})
    if prof.status == 200 and prof.json().get("user"):
        return [finding("session_fixation", cfg, "Server accepts a session id chosen before login",
                        "sent %s=%s, logged in, and /profile worked with the same id" % (L["cookie_name"], planted),
                        "Issue a new session id on login and ignore client supplied ids.")]
    return []


def check_logout(c, cfg):
    L = cfg["login"]
    sid = _good(c, cfg).cookie(L["cookie_name"])
    if not sid:
        return []
    ck = {L["cookie_name"]: sid}
    c.send("POST", L["logout_path"], cookies=ck)
    after = c.send("GET", L["profile_path"], cookies=ck)
    if after.status == 200:
        return [finding("logout_not_invalidated", cfg, "Session still works after logout",
                        "old id %s returned 200 on %s after logout" % (sid[:16], L["profile_path"]),
                        "Delete the session on the server at logout and give sessions an expiry.")]
    return []


def check_lockout(c, cfg):
    codes = []
    for _ in range(cfg["lockout_attempts"]):
        codes.append(_login(c, cfg, cfg["valid_user"], cfg["wrong_password"]).status)
    blocked = any(s in (423, 429) for s in codes)
    good = _good(c, cfg)
    if not blocked and good.status == 200:
        return [finding("no_lockout", cfg, "No lockout or rate limit after %d wrong passwords" % len(codes),
                        "statuses: %s; the right password still worked" % sorted(set(codes)),
                        "Add per account lockout or backoff, per IP rate limits and alerting.")]
    return []


def check_reset_token(c, cfg):
    L = cfg["login"]
    toks = []
    for _ in range(cfg["reset_samples"]):
        r = c.send("POST", L["reset_path"], {L["user_field"]: cfg["valid_user"]})
        t = r.json().get("token")
        if t:
            toks.append(t)
    if len(toks) < 2:
        return []
    decoded = []
    for t in toks:
        try:
            decoded.append(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).decode())
        except (binascii.Error, UnicodeDecodeError):
            return [] if entropy_bits(toks) >= cfg["min_session_entropy_bits"] else [
                finding("predictable_reset_token", cfg, "Reset tokens have low entropy",
                        "%.1f bits" % entropy_bits(toks), "Use a random 128 bit single use token with expiry.")]
    if all(cfg["valid_user"] in d for d in decoded):
        return [finding("predictable_reset_token", cfg, "Reset token is just the username and a counter",
                        "decoded tokens: %s" % ", ".join(decoded[:3]),
                        "Use a random 128 bit single use token that expires in minutes.")]
    return []


ALL = [check_user_enumeration, check_cookie_flags, check_session_ids, check_fixation, check_logout,
       check_lockout, check_reset_token]
