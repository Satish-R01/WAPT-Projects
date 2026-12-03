"""The tests for one injection point. Each returns a list of finding dicts."""
from . import payloads


def _send(client, point, value):
    params = dict(point["defaults"])
    params[point["param"]] = value
    return client.request(point["method"], point["path"], params)


def _base_value(point):
    return point["defaults"].get(point["param"]) or "test"


def baseline(client, point, tries=2):
    rs = [_send(client, point, _base_value(point)) for _ in range(tries)]
    return {"status": rs[0].status, "body": rs[0].body, "time": max(r.elapsed for r in rs)}


def _finding(kind, point, payload, evidence, confidence="Certain", **extra):
    f = {"type": kind, "method": point["method"], "path": point["path"], "param": point["param"],
         "payload": payload, "evidence": evidence, "confidence": confidence}
    f.update(extra)
    return f


def cmd_reflected(client, point, base):
    blocked = []
    for p in payloads.echo_payloads(_base_value(point)):
        r = _send(client, point, p["value"])
        if r.status >= 400 and base["status"] < 400:
            blocked.append(p["name"])
            continue
        if p["expect"] in r.body and p["literal"] not in r.body and p["expect"] not in base["body"]:
            pos = r.body.find(p["expect"])
            snippet = r.body[max(0, pos - 25): pos + len(p["expect"]) + 5]
            return [_finding("cmdi_reflected", point, p["value"], "echo output '%s' found: ...%s..." %
                             (p["expect"], " ".join(snippet.split())), separator=p["name"])], blocked
    return [], blocked


def cmd_time(client, point, base, cfg):
    tb = cfg["time_based"]
    secs, need = tb["sleep_seconds"], tb["min_extra"]
    for p in payloads.sleep_payloads(_base_value(point), secs):
        r = _send(client, point, p["value"])
        if r.status >= 400 and base["status"] < 400:
            continue
        extra = r.elapsed - base["time"]
        if extra < need:
            continue
        if tb.get("confirm", True):
            r0 = _send(client, point, p["zero"])
            r2 = _send(client, point, p["value"])
            if r0.elapsed - base["time"] >= need or r2.elapsed - base["time"] < need:
                continue  # just a slow server, not our sleep
            ev = "sleep %s: %.2fs, sleep 0: %.2fs, baseline %.2fs (checked twice)" % (secs, r2.elapsed, r0.elapsed, base["time"])
            return [_finding("cmdi_blind", point, p["value"], ev, separator=p["name"])]
        return [_finding("cmdi_blind", point, p["value"], "response %.2fs slower than baseline" % extra,
                         confidence="Firm", separator=p["name"])]
    return []


def ssti(client, point, base):
    found = []
    bv = _base_value(point)
    for engine, tpl, _ in payloads.SSTI_PROBES:
        a, b = payloads.numbers()
        expr = tpl % (a, b)
        want = str(a * b)
        r = _send(client, point, bv + expr)
        if want in r.body and want not in base["body"]:
            fp = engine
            if expr.startswith("{{"):
                for probe, out, name in payloads.FINGERPRINT:
                    rr = _send(client, point, bv + probe)
                    if out in rr.body and out not in base["body"]:
                        fp = name
                        break
            found.append(_finding("ssti", point, bv + expr, "%s evaluated to %s, engine looks like %s" % (expr, want, fp),
                                  engine=fp))
            break
    r = _send(client, point, bv + payloads.POLYGLOT)
    if r.status >= 500 or r.status != base["status"]:
        low = r.body.lower()
        names = sorted({v for k, v in payloads.ENGINE_ERRORS.items() if k.lower() in low})
        if names:
            found.append(_finding("template_error", point, bv + payloads.POLYGLOT,
                                  "HTTP %d and error text names %s" % (r.status, ", ".join(names)), engine=names[0]))
    return found
