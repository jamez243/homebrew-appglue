"""Version ordering, just enough to choose fixed versions. OSV itself decides what is affected."""
import re

_PEP = re.compile(
    r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)[-_.]?(?:(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$", re.I)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _release(text):
    nums = [int(n) for n in text.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def key(ecosystem, version):
    """Sortable key, or None when the version cannot be understood."""
    v = version.strip()
    if ecosystem == "PyPI":
        m = _PEP.match(v)
        if not m:
            return None
        epoch, rel, pre, pre_n, post_a, post, post_n, dev, dev_n = m.groups()
        has_post = bool(post or post_a)
        if pre:
            pre_key = (_PRE[pre.lower()], int(pre_n or 0))
        elif dev and not has_post:
            pre_key = (-1, 0)
        else:
            pre_key = (9, 0)
        return (int(epoch or 0), _release(rel), pre_key,
                int(post_a or post_n or 0) + 1 if has_post else 0,
                int(dev_n or 0) if dev else float("inf"))
    m = re.match(r"v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$", v)
    if not m:
        return None
    rel, pre = m.groups()
    if pre is None:
        return (_release(rel), (1,))
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (_release(rel), (0, parts))


def is_prerelease(ecosystem, version):
    k = key(ecosystem, version)
    if k is None:
        return False
    if ecosystem == "PyPI":
        return k[2][0] != 9 or k[4] != float("inf")
    return k[1][0] == 0


def major(version):
    m = re.match(r"v?(?:\d+!)?(\d+)", version)
    return int(m[1]) if m else None


def in_range(ecosystem, version, events):
    """Is version inside an OSV range? None when it cannot be decided."""
    cur = key(ecosystem, version)
    points = []
    for e in events:
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in e:
                k = key(ecosystem, e[kind]) if e[kind] != "0" else None
                if k is None and e[kind] != "0":
                    return None
                points.append((kind, k))
    if cur is None:
        return None
    # At equal versions "last_affected" must act after "introduced".
    order = {"fixed": 0, "introduced": 1, "last_affected": 2}
    points.sort(key=lambda p: (p[1] is not None, p[1] if p[1] is not None else (), order[p[0]]))
    inside = False
    for kind, k in points:
        if kind == "introduced" and (k is None or cur >= k):
            inside = True
        elif kind == "fixed" and k is not None and cur >= k:
            inside = False
        elif kind == "last_affected" and k is not None and cur > k:
            inside = False
    return inside
