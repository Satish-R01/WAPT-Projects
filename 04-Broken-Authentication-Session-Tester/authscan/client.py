"""Tiny HTTP client. Loopback only. Keeps raw Set-Cookie headers so flags can be checked."""
import http.client
import ipaddress
import time
import urllib.parse


class OutOfScope(Exception):
    pass


def _is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Response:
    def __init__(self, status, body, headers, elapsed):
        self.status, self.body, self.elapsed = status, body, elapsed
        self.set_cookies = [v for k, v in headers if k.lower() == "set-cookie"]

    def json(self):
        import json
        try:
            return json.loads(self.body)
        except ValueError:
            return {}

    def cookie(self, name):
        for c in self.set_cookies:
            first = c.split(";")[0]
            if first.startswith(name + "="):
                return first.split("=", 1)[1]
        return None


class Client:
    def __init__(self, base, prefix=""):
        u = urllib.parse.urlparse(base)
        if u.scheme != "http" or not _is_loopback(u.hostname or ""):
            raise OutOfScope("refusing non-loopback target: %s" % base)
        self.host, self.port, self.prefix = u.hostname, u.port or 80, prefix
        self.requests = 0

    def send(self, method, path, data=None, cookies=None):
        body = urllib.parse.urlencode(data) if data else None
        h = {"Content-Type": "application/x-www-form-urlencoded"} if data else {}
        if cookies:
            h["Cookie"] = "; ".join("%s=%s" % kv for kv in cookies.items())
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        t = time.perf_counter()
        conn.request(method, self.prefix + path, body, h)
        r = conn.getresponse()
        raw = r.read().decode("utf-8", "replace")
        el = time.perf_counter() - t
        hdrs = r.getheaders()
        conn.close()
        self.requests += 1
        return Response(r.status, raw, hdrs, el)
