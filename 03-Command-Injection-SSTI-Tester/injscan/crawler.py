"""Follows links inside the app and collects injection points: query parameters and form fields."""
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self._form = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "fields": {}}
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if a.get("type", "text") not in ("submit", "button", "file"):
                self._form["fields"][a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def crawl(client, start="/", max_pages=40):
    """Returns (points, pages). A point is {method, path, param, defaults}."""
    seen, queue, points, keys = set(), [start], [], set()

    def add(method, path, params):
        for name in params:
            key = (method, path, name)
            if key not in keys:
                keys.add(key)
                points.append({"method": method, "path": path, "param": name, "defaults": dict(params)})

    while queue and len(seen) < max_pages:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        u = urlparse(path)
        if u.query:
            add("GET", u.path, dict(parse_qsl(u.query, keep_blank_values=True)))
        r = client.request("GET", u.path, dict(parse_qsl(u.query)) or None)
        if "html" not in r.headers.get("content-type", "html"):
            continue
        p = _Page()
        p.feed(r.body)
        for href in p.links:
            full = urlparse(urljoin(client.base + u.path, href))
            if full.netloc == urlparse(client.base).netloc:
                nxt = full.path + ("?" + full.query if full.query else "")
                if nxt not in seen:
                    queue.append(nxt)
        for f in p.forms:
            action = urlparse(urljoin(client.base + u.path, f["action"] or u.path)).path
            add(f["method"], action, f["fields"])
    return points, sorted(seen)
