"""Origin probes built from the trusted origin. Each is (name, origin, why it matters)."""


def probes(cfg):
    t, evil = cfg["trusted_origin"], cfg["evil_domain"]
    host = t.split("://", 1)[1]
    return [
        ("arbitrary", "http://%s" % evil, "any attacker site is trusted (reflection)"),
        ("null", "null", "sandboxed iframe or file:// page is trusted"),
        ("prefix", "%s.%s" % (t, evil), "check only looks at the start of the string"),
        ("suffix", "http://evil%s" % host, "check only looks at the end of the string"),
        ("subdomain-http", "http://x.%s" % host, "any subdomain, even over plain http, is trusted"),
        ("trusted", t, "control: the real front end must be allowed"),
    ]
