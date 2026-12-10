"""OAuth flow probes. Each finding carries OWASP/CWE mapping, evidence and a fix."""
import base64
import hashlib
import secrets
import urllib.parse

from .client import Client

MAP = {
    "redirect_bypass": ("A01:2021 Broken Access Control", "CWE-601", "critical", "redirect_uri is not matched exactly, so the code can be sent to an attacker site.", "Register full redirect URIs and compare them exactly (no prefix, wildcard or subdomain match)."),
    "no_state": ("A07:2021 Identification and Authentication Failures", "CWE-352", "high", "Authorization request works without state, so login CSRF / code injection is possible.", "Require an unguessable state and check it on return."),
    "no_pkce": ("A02:2021 Cryptographic Failures", "CWE-345", "high", "Code can be exchanged without a code_verifier, so a stolen code is enough.", "Require PKCE (S256) for public clients and verify it at /token."),
    "code_reuse": ("A07:2021 Identification and Authentication Failures", "CWE-294", "high", "Same authorization code gave a token twice.", "Make codes single-use and revoke tokens when a code is replayed."),
    "ru_not_bound": ("A01:2021 Broken Access Control", "CWE-345", "high", "Token endpoint accepted a different redirect_uri than the one used at /authorize.", "Bind the code to the redirect_uri and compare at /token."),
    "implicit": ("A04:2021 Insecure Design", "CWE-598", "medium", "response_type=token is enabled, so tokens travel in the URL fragment.", "Disable the implicit flow, use code + PKCE."),
    "scope_escalation": ("A01:2021 Broken Access Control", "CWE-269", "high", "Client asked for a scope it is not registered for and got it.", "Limit scope to what the client is registered for."),
    "token_cache": ("A05:2021 Security Misconfiguration", "CWE-525", "low", "Token response has no Cache-Control: no-store.", "Send Cache-Control: no-store and Pragma: no-cache on token responses."),
}


def _pkce():
    v = secrets.token_urlsafe(32)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


class Scan:
    def __init__(self, cfg, prefix):
        self.cfg, self.c, self.findings = cfg, Client(cfg["base"], prefix), []
        self.ru = cfg["registered_redirect"]

    def add(self, kind, probe, evidence):
        o, cwe, sev, desc, fix = MAP[kind]
        self.findings.append({"kind": kind, "endpoint": "/authorize" if kind in ("redirect_bypass", "no_state", "implicit", "scope_escalation") else "/token", "probe": probe,
                              "severity": sev, "owasp": o, "cwe": cwe, "description": desc, "evidence": evidence, "fix": fix})

    def auth(self, **over):
        p = {"client_id": self.cfg["client_id"], "redirect_uri": self.ru, "response_type": "code", "state": "s-" + secrets.token_hex(4)}
        p.update(over)
        return self.c.send("GET", "/authorize", params={k: v for k, v in p.items() if v is not None})

    def run(self):
        reg = urllib.parse.urlparse(self.ru)
        evil = self.cfg["evil_domain"]
        variants = {
            "prefix match (registered host + .evil)": "%s://%s.%s/callback" % (reg.scheme, reg.netloc, evil),
            "different path on same host": "%s://%s/other" % (reg.scheme, reg.netloc),
            "subdomain of evil with registered userinfo": "%s://%s@%s/callback" % (reg.scheme, reg.netloc, evil),
            "plain evil host": "https://%s/callback" % evil,
            "path traversal": self.ru + "/../../x",
        }
        base_ok = self.auth()
        for name, ru in variants.items():
            r = self.auth(redirect_uri=ru)
            if r.status == 302 and r.location.startswith(ru.split("?")[0]) and name != "different path on same host":
                self.add("redirect_bypass", name, "302 Location: " + r.location[:90])
            elif r.status == 302 and name == "different path on same host":
                self.add("redirect_bypass", name, "302 Location: " + r.location[:90])
        if self.auth(state=None).status == 302:
            self.add("no_state", "request without state", "302 returned a code with no state")
        if self.auth(response_type="token").status == 302:
            self.add("implicit", "response_type=token", "token issued in fragment")
        r = self.auth(scope=self.cfg["escalated_scope"])
        if r.status == 302 and "code" in r.location_params():
            tr = self.c.send("POST", "/token", form={"code": r.location_params()["code"], "redirect_uri": self.ru})
            if tr.json() and tr.json().get("scope") == self.cfg["escalated_scope"]:
                self.add("scope_escalation", "scope=%s" % self.cfg["escalated_scope"], "token scope: %s" % tr.json()["scope"])
        self._token_probes()

    def _token_probes(self):
        v, ch = _pkce()
        r = self.auth(code_challenge=ch, code_challenge_method="S256")
        code = r.location_params().get("code")
        if not code:
            return
        # no verifier at all
        r2 = self.auth()
        c2 = r2.location_params().get("code")
        if c2:
            t = self.c.send("POST", "/token", form={"code": c2, "redirect_uri": self.ru})
            if t.status == 200 and "access_token" in t.json():
                self.add("no_pkce", "exchange without code_verifier", "200 with access_token, no PKCE needed")
        # redirect_uri binding
        r3 = self.auth(code_challenge=ch, code_challenge_method="S256")
        c3 = r3.location_params().get("code")
        if c3:
            t = self.c.send("POST", "/token", form={"code": c3, "redirect_uri": "https://%s/cb" % self.cfg["evil_domain"], "code_verifier": v})
            if t.status == 200:
                self.add("ru_not_bound", "different redirect_uri at /token", "200 with token")
        # reuse + cache headers
        t1 = self.c.send("POST", "/token", form={"code": code, "redirect_uri": self.ru, "code_verifier": v})
        if t1.status == 200:
            if "no-store" not in t1.headers.get("cache-control", ""):
                self.add("token_cache", "token response headers", "Cache-Control: %s" % (t1.headers.get("cache-control") or "missing"))
            t2 = self.c.send("POST", "/token", form={"code": code, "redirect_uri": self.ru, "code_verifier": v})
            if t2.status == 200:
                self.add("code_reuse", "replay same code", "second exchange returned 200")


def scan(cfg, prefix=""):
    s = Scan(cfg, prefix)
    s.run()
    pts = cfg["severity_points"]
    score = min(100, sum(pts[f["severity"]] for f in s.findings))
    return {"target": cfg["base"] + prefix, "requests": s.c.requests, "risk_score": score, "findings": s.findings}
