"""The part of the settings that the site can change, for one computer.

The site keeps the document. Each computer fetches its own, checks it against what was approved there, and keeps a copy.
"""
import re

from .config import KINDS, check_home, is_full, norm

START_HIDE = ["*backup*", "*rollback*", "*-old", "archive"]
EMPTY = {"roots": [], "hide": START_HIDE, "leave_out": [], "private_packages": [], "homes": {}}


class BadSettings(ValueError):
    """The text is shown to the owner."""


def words(v, what, limit=500):
    if not isinstance(v, str) or not v.strip() or len(v) > limit or re.search(r"[\x00-\x1f\x7f]", v):
        raise BadSettings(f"{what} is empty, too long, or has control characters.")
    return v.strip()


def full_path(v):
    v = words(v, "The folder path", 1000).strip('"')
    if not is_full(v) or re.search(r"(^|[\\/])\.\.([\\/]|$)", v):
        raise BadSettings("Give the whole folder path, such as C:\\Projects or /home/me/projects.")
    return v if len(v) <= 3 else v.rstrip("\\/") or "/"


def pattern(v):
    v = words(v, "The name pattern", 200)
    if "/" in v or "\\" in v:
        raise BadSettings("A pattern matches a folder's name, not its path. Use Leave out a folder for a path.")
    if not v.strip("*?"):
        raise BadSettings("That pattern would leave out every folder.")
    return v


def web_link(v):
    v = (v or "").strip()
    if v and not re.fullmatch(r"https?://[A-Za-z0-9\[][^\s\"'<>\\@]{0,500}", v):
        raise BadSettings("The web address must start with http:// or https:// and hold no password.")
    return v.rstrip("/")


def home(key, h):
    try:
        url = check_home(key, words(h.get("url"), "The address"))
    except BadSettings:
        raise
    except ValueError:
        raise BadSettings("The address must look like ssh://git@server:2222/name or https://server/name, with no password.") from None
    trust = h.get("trust") or ""
    if not isinstance(trust, str) or trust and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", trust):
        raise BadSettings("The server key is not in the form this app expects.")
    return {"label": words(h.get("label") or key, "The label", 60), "url": url, "web": web_link(h.get("web")),
            "creates_repos": bool(h.get("creates_repos")), "trust": trust}


def rows(raw, key, limit, kind=list):
    v = raw.get(key, kind())
    if not isinstance(v, kind) or len(v) > limit:
        raise BadSettings(f"The list called {key} is wrong or too long.")
    return v


def clean(raw):
    """Rebuild the document from known fields only."""
    if not isinstance(raw, dict):
        raise BadSettings("These are not settings.")
    roots, seen = [], set()
    for r in rows(raw, "roots", 200):
        if not isinstance(r, dict) or r.get("kind") not in KINDS:
            raise BadSettings("Say whether the folder is one app or holds many.")
        path = full_path(r.get("path"))
        if norm(path) not in seen:
            seen.add(norm(path))
            roots.append({"path": path, "kind": r["kind"]})
    homes = rows(raw, "homes", 20, dict)
    if not all(isinstance(h, dict) for h in homes.values()):
        raise BadSettings("A code home is wrong.")
    return {"roots": roots, "hide": list(dict.fromkeys(pattern(x) for x in rows(raw, "hide", 500))),
            "leave_out": list({norm(p): p for p in map(full_path, rows(raw, "leave_out", 5000))}.values()),
            "private_packages": list(dict.fromkeys(words(x, "The package name", 200) for x in rows(raw, "private_packages", 500))),
            "homes": {k: home(k, h) for k, h in homes.items()}}


def home_key(label, taken):
    base = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:24] or "home"
    key, n = base, 2
    while key in taken:
        key, n = f"{base}-{n}", n + 1
    return key


def left_out(doc, path):
    return norm(path) in {norm(p) for p in doc["leave_out"]}
