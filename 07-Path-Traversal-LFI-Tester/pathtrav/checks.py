from . import payloads


def baseline_ok(client, ep):
    r = client.get_param(ep["path"], ep["param"], ep["sample"])
    return r.status == 200


def fix_text(tech):
    return {
        "plain": "Resolve the path, then check it still starts with the allowed folder.",
        "nested": "Never strip ../ yourself; resolve the path and compare with the base folder.",
        "encoded": "Decode once, then resolve and compare with the base folder.",
        "double": "Decode exactly once; do not decode again after your filter.",
        "absolute": "Reject absolute paths; do not os.path.join untrusted input.",
        "nullbyte": "Reject NUL bytes and validate the final resolved file name, not the string end.",
        "zip_slip": "Resolve every archive entry name against the extract folder and reject entries that leave it.",
    }[tech]


def traversal(client, cfg):
    findings = []
    for ep in cfg["endpoints"]:
        if not baseline_ok(client, ep):
            continue
        for tgt in cfg["targets"]:
            for tech, depth, raw in payloads.ladder(cfg, tgt["file"]):
                r = client.get_param(ep["path"], ep["param"], raw)
                if r.status == 200 and tgt["marker"] in r.body:
                    m = cfg["mapping"][tech]
                    findings.append({
                        "id": "%s:%s" % (ep["name"], tgt["file"]), "endpoint": ep["path"], "param": ep["param"],
                        "technique": tech, "depth": depth, "payload": raw, "file": tgt["file"],
                        "title": "%s on %s" % (m["title"], ep["path"]),
                        "severity": "critical" if tgt["sensitive"] else "high",
                        "owasp": m["owasp"], "cwe": m["cwe"],
                        "evidence": "%s?%s=%s returned %r" % (ep["path"], ep["param"], raw, tgt["marker"]),
                        "fix": fix_text(tech)})
                    break
    return findings


def zip_slip(client, cfg):
    z = cfg["zip_slip"]
    r = client.send("POST", z["endpoint"], {"entries": [{"name": z["entry_name"], "content": z["content"]}]})
    if r.status != 200:
        return []
    back = client.send("GET", z["read_back"].format(name=z["read_name"]))
    if back.status == 200 and z["content"] in back.body:
        m = cfg["mapping"]["zip_slip"]
        return [{"id": "zip_slip", "endpoint": z["endpoint"], "param": "entries[].name", "technique": "zip_slip", "depth": 1,
                 "payload": z["entry_name"], "file": z["read_name"], "title": m["title"], "severity": "critical",
                 "owasp": m["owasp"], "cwe": m["cwe"],
                 "evidence": "entry %r landed in the public folder and was readable at %s" % (z["entry_name"], z["read_back"].format(name=z["read_name"])),
                 "fix": fix_text("zip_slip")}]
    return []


ALL = [traversal, zip_slip]
