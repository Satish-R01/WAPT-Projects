"""Tiny HTTP client. Loopback only. Never follows redirects, because the Location header is the evidence."""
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

    @property
    def location(self):
        return self.headers.get("location", "")

    def location_params(self):
        u = urllib.parse.urlparse(self.location)
        return {k: v[0] for k, v in urllib.parse.parse_qs(u.query or u.fragment).items()}


class Client:
    def __init__(self, base, prefix=""):
        u = urllib.parse.urlparse(base)
        if u.scheme != "http" or not _is_loopback(u.hostname or ""):
            raise OutOfScope("refusing non-loopback target: %s" % base)
        self.host, self.port, self.prefix, self.requests = u.hostname, u.port or 80, prefix, 0

    def send(self, method, path, params=None, form=None, headers=None):
        url = self.prefix + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        body = urllib.parse.urlencode(form) if form is not None else None
        h = dict(headers or {})
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            conn.request(method, url, body=body, headers=h)
            r = conn.getresponse()
            data = r.read().decode("utf-8", "replace")
            self.requests += 1
            return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, data)
        finally:
            conn.close()
