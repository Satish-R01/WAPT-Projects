"""Crawl links as a logged in user to find endpoints that are not in the policy."""
import re

LINK = re.compile(r'href="(/[^"#?]*)"')


def crawl(client, token, start="/", limit=50):
    seen, queue, found = set(), [start], set()
    while queue and len(seen) < limit:
        path = queue.pop(0)
        if path in seen or not client.in_scope(path):
            continue
        seen.add(path)
        r = client.request("GET", path, token=token)
        if not r.ok:
            continue
        found.add(path)
        for link in LINK.findall(r.body):
            if link not in seen:
                queue.append(link)
    return sorted(found)
