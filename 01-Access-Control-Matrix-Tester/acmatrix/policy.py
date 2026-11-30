"""Policy = what SHOULD be allowed. The tester compares the app against it."""
import json
import re

DEFAULT_RULES = [("/admin", ["admin"])]  # unknown /admin pages are admin only


def load(path):
    with open(path) as f:
        data = json.load(f)
    return data


def to_regex(template):
    return re.compile("^" + re.sub(r"\{\w+\}", r"[^/]+", re.escape(template).replace(r"\{", "{").replace(r"\}", "}")) + "$")


def known_paths(policy):
    return [to_regex(e["path"]) for e in policy["endpoints"]]


def inferred_entry(path):
    for prefix, roles in DEFAULT_RULES:
        if path.startswith(prefix):
            return {"method": "GET", "path": path, "roles": roles, "inferred": True}
    return None
