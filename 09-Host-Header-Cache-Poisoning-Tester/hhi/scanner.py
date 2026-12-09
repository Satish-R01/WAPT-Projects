"""Probes. Every probe uses a unique canary domain so a hit proves the header was trusted."""
import uuid

from .client import Client

MAP = {
    "reset": ("A07:2021 Identification and Authentication Failures", "CWE-640", "critical",
              "Password reset link built from an attacker-controlled host. Victim clicks mail link, attacker gets the token.",
              "Build links from a configured canonical host, never from Host or X-Forwarded-Host."),
    "cache": ("A05:2021 Security Misconfiguration", "CWE-444", "critical",
              "Cache stored a page containing the attacker host. Every later visitor gets the poisoned page.",
              "Ignore forwarding headers, or include them in the cache key. Add Vary and strip unkeyed headers at the edge."),
    "reflect": ("A05:2021 Security Misconfiguration", "CWE-644", "high",
                "Host override header is reflected into the page (not cached here, but exploitable behind a cache).",
                "Do not trust X-Forwarded-* headers unless set by your own proxy."),
    "redirect": ("A01:2021 Broken Access Control", "CWE-601", "medium",
                 "Redirect Location is built from the Host header.",
                 "Use relative redirects or a configured canonical host."),
    "vhost": ("A01:2021 Broken Access Control", "CWE-284", "high",
              "Internal-only page opened just by sending an internal Host name.",
              "Do not use Host for access control. Use network rules and authentication."),
}


def _canary(cfg):
    return "c%s.%s" % (uuid.uuid4().hex[:8], cfg["evil_domain"])


def _find(kind, probe, endpoint, evidence):
    owasp, cwe, sev, desc, fix = MAP[kind]
    return {"kind": kind, "severity": sev, "endpoint": endpoint, "probe": probe, "description": desc,
            "evidence": evidence, "owasp": owasp, "cwe": cwe, "fix": fix}


def probe_reset(cl, cfg, pfx):
    out = []
    variants = [("Host", {"Host": None}), ] + [(h, {h: None}) for h in cfg["override_headers"][:3]]
    for name, hd in variants:
        can = _canary(cfg)
        headers = {"Content-Type": "application/json"}
        if name == "Host":
            headers["Host"] = can
        else:
            headers[name] = can
        cl.send("POST", "/reset-password", headers, '{"email":"victim@lab.test"}')
        r = cl.send("GET", "/outbox")
        link = (r.json() or {}).get("link", "")
        if can in link:
            out.append(_find("reset", name + " header", pfx + "/reset-password", "reset link: " + link))
    return out


def probe_cache(cl, cfg):
    can = _canary(cfg)
    buster = "/home?cb=" + uuid.uuid4().hex[:8]
    poison = cl.send("GET", buster, {"X-Forwarded-Host": can})
    clean = cl.send("GET", buster)
    reflected = can in poison.body
    if reflected and can in clean.body and clean.headers.get("x-cache") == "HIT":
        return [_find("cache", "X-Forwarded-Host + cache buster", "/home", "clean request got %s with canary, X-Cache: HIT" % clean.status)]
    return []


def probe_reflect(cl, cfg):
    out = []
    for h in cfg["override_headers"]:
        can = _canary(cfg)
        r = cl.send("GET", "/home?cb=" + uuid.uuid4().hex[:8], {h: can})
        if can in r.body:
            out.append(_find("reflect", h, "/home", "canary %s found in body" % can))
    return out


def probe_redirect(cl, cfg):
    can = _canary(cfg)
    r = cl.send("GET", "/old", {"Host": can})
    loc = r.headers.get("location", "")
    return [_find("redirect", "Host header", "/old", "Location: " + loc)] if can in loc else []


def probe_vhost(cl, cfg):
    base = cl.send("GET", "/admin")
    r = cl.send("GET", "/admin", {"Host": cfg["internal_host"]})
    if base.status in (401, 403) and r.status == 200:
        return [_find("vhost", "Host: " + cfg["internal_host"], "/admin", "403 became 200: " + r.body.strip()[:60])]
    return []


def scan(cfg, prefix=""):
    cl = Client(cfg["base"], prefix)
    findings = []
    findings += probe_reset(cl, cfg, prefix)
    cache = probe_cache(cl, cfg)
    findings += cache
    refl = probe_reflect(cl, cfg)
    if cache:  # same root cause, keep only the extra headers
        refl = [f for f in refl if f["probe"] != "X-Forwarded-Host"]
    findings += refl
    findings += probe_redirect(cl, cfg)
    findings += probe_vhost(cl, cfg)
    pts = cfg["severity_points"]
    score = min(100, sum(pts[f["severity"]] for f in findings))
    return {"target": cfg["base"] + prefix, "requests": cl.requests, "risk_score": score, "findings": findings}
