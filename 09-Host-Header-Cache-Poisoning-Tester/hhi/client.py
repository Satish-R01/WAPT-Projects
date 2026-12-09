"""Tiny HTTP client. Loopback only. A custom Host header is allowed because that is the test."""
import http.client
import ipaddress
import json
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
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Client:
    def __init__(self, base, prefix=""):
        u = urllib.parse.urlparse(base)
        if u.scheme != "http" or not _is_loopback(u.hostname or ""):
            raise OutOfScope("refusing non-loopback target: %s" % base)
        self.host, self.port, self.prefix, self.requests = u.hostname, u.port or 80, prefix, 0

    def send(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            conn.request(method, self.prefix + path, body=body, headers=headers or {})
            r = conn.getresponse()
            body = r.read().decode("utf-8", "replace")
            self.requests += 1
            return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, body)
        finally:
            conn.close()
