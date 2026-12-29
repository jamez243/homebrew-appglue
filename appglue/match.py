"""Match a stored inventory against public vulnerability data, and rank what comes back.

Works from the inventory alone, so it can run where the apps are not.
Only public package names and versions leave the machine.
"""
import json
import math
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import versions

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss?cve="
RANKS = ["act", "soon", "plan", "low"]
SEVERITIES = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"]


class LookupFailed(Exception):
    pass


def http_json(url, body=None, tries=4):
    data = json.dumps(body).encode() if body is not None else None
    for n in range(tries):
        try:
            req = urllib.request.Request(url, data, {"Content-Type": "application/json",
                                                     "User-Agent": "Mozilla/5.0 (dependency-checker)"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429:
                raise LookupFailed(f"{url.split('?')[0]}: HTTP {e.code}") from e
            err = e
        except (OSError, ValueError) as e:
            err = e
        if n < tries - 1:
            time.sleep(2 ** n)
    raise LookupFailed(f"{url.split('?')[0]}: {err}")


def query_version(ecosystem, version):
    """Python local builds such as 2.5.1+cu121 are published under 2.5.1."""
    return version.split("+")[0] if ecosystem == "PyPI" else version


def query(keys, fetch):
    """{(ecosystem, name, version): {advisory id: modified}}"""
    out = {k: {} for k in keys}
    todo = [(k, None) for k in out]
    while todo:
        chunk, todo = todo[:500], todo[500:]
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": query_version(e, v),
                             **({"page_token": t} if t else {})} for (e, n, v), t in chunk]}
        results = fetch(f"{OSV}/querybatch", body).get("results", [])
        if len(results) != len(chunk):
            raise LookupFailed("OSV returned an incomplete answer")
        for (k, _), r in zip(chunk, results):
            for v in r.get("vulns") or []:
                out[k][v["id"]] = v.get("modified", "")
            if r.get("next_page_token"):
                todo.append((k, r["next_page_token"]))
    return out


class Advisories:
    """Full advisory records, cached on disk until OSV changes them."""

    def __init__(self, folder, fetch):
        self.folder, self.fetch, self.mem = Path(folder), fetch, {}
        self.folder.mkdir(parents=True, exist_ok=True)

    def load(self, wanted):
        todo = {i: m for i, m in wanted.items() if i not in self.mem}
        with ThreadPoolExecutor(8) as pool:
            for i, rec in zip(todo, pool.map(lambda x: self._one(*x), todo.items())):
                self.mem[i] = rec

    def _one(self, vid, modified):
        if not re.fullmatch(r"[A-Za-z0-9._:-]+", vid):
            raise LookupFailed(f"unexpected advisory id {vid!r}")
        file = self.folder / (vid.replace(":", "_") + ".json")
        try:
            rec = json.loads(file.read_text("utf-8"))
            if modified and rec.get("modified") == modified:
                return rec
        except (OSError, ValueError):
            pass
        rec = self.fetch(f"{OSV}/vulns/{vid}")
        file.write_text(json.dumps(rec), "utf-8")
        return rec


def cvss3(vector):
    """CVSS v3 base score, from the published formula."""
    m = dict(x.split(":") for x in vector.split("/")[1:] if ":" in x)
    try:
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        cia = [{"H": .56, "L": .22, "N": 0}[m[k]] for k in "CIA"]
        ease = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * pr \
            * {"N": .85, "R": .62}[m["UI"]]
    except KeyError:
        return None
    iss = 1 - math.prod(1 - x for x in cia)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    return math.ceil(round(min((impact + ease) * (1.08 if changed else 1), 10) * 10, 5)) / 10


def severity(rec):
    label = str((rec.get("database_specific") or {}).get("severity", "")).upper().replace("MEDIUM", "MODERATE")
    if label in SEVERITIES[:4]:
        return label
    for s in rec.get("severity") or []:
        score = cvss3(s.get("score", "")) if s.get("type") == "CVSS_V3" else None
        if score is not None:
            return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MODERATE" if score >= 4 else "LOW"
    return "UNKNOWN"


def same_package(ecosystem, a, b):
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", a).lower() == re.sub(r"[-_.]+", "-", b).lower()
    return a.lower() == b.lower() if ecosystem in ("NuGet", "crates.io") else a == b


def entries(rec, ecosystem, name):
    return [a for a in rec.get("affected", []) if (p := a.get("package") or {}).get("ecosystem") == ecosystem
            and same_package(ecosystem, p.get("name", ""), name)]


def fixes(rec, ecosystem, name):
    return {e["fixed"] for a in entries(rec, ecosystem, name) for r in a.get("ranges", []) if r.get("type") != "GIT"
            for e in r.get("events", []) if "fixed" in e}


def affects(rec, ecosystem, name, version):
    """Does the advisory cover this version? Unclear counts as yes."""
    if version in {v for a in entries(rec, ecosystem, name) for v in a.get("versions", [])}:
        return True
    ranges = [r for a in entries(rec, ecosystem, name) for r in a.get("ranges", []) if r.get("type") != "GIT"]
    return any(versions.in_range(ecosystem, version, r.get("events", [])) is not False for r in ranges)


def next_fix(recs, ecosystem, name, version):
    """Lowest released version above the current one that every known advisory leaves alone."""
    cur = versions.key(ecosystem, version)
    if cur is None:
        return None
    allow_pre = versions.is_prerelease(ecosystem, version)
    found = {f for r in recs for f in fixes(r, ecosystem, name)}
    options = sorted((k, f) for f in found if (k := versions.key(ecosystem, f)) and k > cur
                     and (allow_pre or not versions.is_prerelease(ecosystem, f)))
    return next((f for _, f in options if not any(affects(r, ecosystem, name, f) for r in recs)), None)


def partial_fix(recs, ecosystem, name, version):
    """When nothing is clean: the version that leaves the fewest known flaws, and how many remain."""
    cur, flaws = versions.key(ecosystem, version), [members for _, members in group(recs)]
    if cur is None:
        return None
    best = None
    for f in {f for r in recs for f in fixes(r, ecosystem, name)}:
        k = versions.key(ecosystem, f)
        if not k or k <= cur or (versions.is_prerelease(ecosystem, f) and not versions.is_prerelease(ecosystem, version)):
            continue
        left = sum(any(affects(r, ecosystem, name, f) for r in members) for members in flaws)
        if left < len(flaws) and (best is None or (left, k) < best[:2]):
            best = (left, k, f)
    return {"version": best[2], "flaws_left": best[0]} if best else None


def upgrades(hits, advisories, fetch):
    """Pick a version to move to, then ask OSV whether that version is clean too."""
    known = {k: set(ids) for k, ids in hits.items()}
    out, todo = {k: None for k in hits}, set(hits)
    for _ in range(6):
        picks = {k: next_fix([advisories.mem[i] for i in known[k]], *k) for k in todo}
        picks = {k: v for k, v in picks.items() if v}
        if not picks:
            break
        answer = query({(k[0], k[1], v) for k, v in picks.items()}, fetch)
        advisories.load({i: m for ids in answer.values() for i, m in ids.items()})
        todo = set()
        for k, v in picks.items():
            new = {i for i in answer[(k[0], k[1], v)] if not advisories.mem[i].get("withdrawn")}
            if not new:
                out[k] = v
            elif new - known[k]:
                known[k] |= new
                todo.add(k)
    return out


def group(recs):
    """Join records that describe the same flaw (GHSA, PYSEC and CVE share aliases)."""
    groups = []
    for r in recs:
        ids, members = {r["id"], *r.get("aliases", [])}, [r]
        rest = []
        for g_ids, g_members in groups:
            if g_ids & ids:
                ids |= g_ids
                members = g_members + members
            else:
                rest.append((g_ids, g_members))
        groups = [*rest, (ids, members)]
    return groups


def rank(f, ships, exposure):
    if f["malicious"] or f["exploited"]:
        return "act"
    if not ships or f["severity"] == "LOW":
        return "low"
    serious = f["severity"] in ("CRITICAL", "HIGH")
    raised = exposure == "internet" or (f["epss"] or 0) >= 0.1
    return "soon" if (serious or raised) and f["fixed_in"] else "plan"


def app_status(affected, app):
    """Worst rank left, or an honest statement of what is not known."""
    if affected:
        return min((r["rank"] for r in affected), key=RANKS.index)
    if not app["packages"] and not app["gaps"]:
        return "no packages"
    return "clear" if app["looked_up"] and not app["gaps"] else "incomplete"


def check(inventory, data_dir, fetch=http_json, progress=lambda text: None):
    """Raises LookupFailed if OSV cannot answer: no answer must never look like 'clean'."""
    keys = {(p["ecosystem"], p["name"], p["version"]) for a in inventory["apps"] for p in a["packages"] if p["public"]}
    progress(f"asking OSV about {len(keys)} package versions")
    hits = {k: ids for k, ids in query(sorted(keys), fetch).items() if ids}
    adv = Advisories(Path(data_dir) / "advisories", fetch)
    adv.load({i: m for ids in hits.values() for i, m in ids.items()})
    hits = {k: live for k, ids in hits.items() if (live := [i for i in ids if not adv.mem[i].get("withdrawn")])}
    progress(f"finding safe versions for {len(hits)} packages")
    upgrade = upgrades(hits, adv, fetch)

    warnings = []
    cves = sorted({c for ids in hits.values() for i in ids for c in [i, *adv.mem[i].get("aliases", [])]
                   if re.fullmatch(r"CVE-\d{4}-\d{4,}", c)})
    kev, epss = set(), {}
    try:
        kev = {v["cveID"] for v in fetch(KEV)["vulnerabilities"]}
    except (LookupFailed, KeyError) as e:
        warnings.append(f"CISA exploited list unavailable, so active attacks are NOT ranked first in this run: {e}")
    try:
        for i in range(0, len(cves), 80):
            epss |= {d["cve"]: float(d["epss"]) for d in fetch(EPSS + ",".join(cves[i:i + 80]))["data"]}
    except (LookupFailed, KeyError, ValueError) as e:
        warnings.append(f"EPSS likelihood scores are missing or incomplete in this run: {e}")

    flaws = {}
    for k, ids in hits.items():
        flaws[k] = []
        for all_ids, recs in group([adv.mem[i] for i in ids]):
            mine = sorted(c for c in all_ids if c.startswith("CVE-"))
            best = min(recs, key=lambda r: (SEVERITIES.index(severity(r)), not r["id"].startswith("GHSA")))
            flaws[k].append({
                "id": best["id"], "cves": mine, "severity": severity(best),
                "summary": best.get("summary") or (best.get("details") or "").strip().split("\n")[0][:200],
                "malicious": any(r["id"].startswith("MAL-") for r in recs), "exploited": bool(kev & set(mine)),
                "epss": max((epss[c] for c in mine if c in epss), default=None),
                "cwes": sorted({c for r in recs for c in (r.get("database_specific") or {}).get("cwe_ids") or []}),
                "fixed_in": next_fix(recs, *k), "url": f"https://osv.dev/vulnerability/{best['id']}"})

    apps = []
    for a in inventory["apps"]:
        rows = []
        for p in a["packages"]:
            k = (p["ecosystem"], p["name"], p["version"])
            if not p["public"] or k not in flaws:
                continue
            fs = sorted(({**f, "rank": rank(f, p["ships"], a["exposure"])} for f in flaws[k]),
                        key=lambda f: (RANKS.index(f["rank"]), SEVERITIES.index(f["severity"]), -(f["epss"] or 0)))
            rows.append({**{x: p[x] for x in ("component", "ecosystem", "name", "version", "ships", "direct", "via",
                                              "found_in")},
                         "rank": fs[0]["rank"], "upgrade_to": upgrade[k],
                         "partial_fix": None if upgrade[k] else partial_fix([adv.mem[i] for i in hits[k]], *k),
                         "major_jump": bool(upgrade[k]) and versions.major(upgrade[k]) != versions.major(p["version"]),
                         "flaws": fs})
        rows.sort(key=lambda r: (RANKS.index(r["rank"]), -len(r["flaws"]), r["name"]))
        looked_up = sum(p["public"] for p in a["packages"])
        apps.append({"name": a["name"], "path": a["path"], "agents": a["agents"], "status": app_status(rows, {
                         "packages": len(a["packages"]), "looked_up": looked_up, "gaps": a["gaps"]}),
                     "packages": len(a["packages"]), "looked_up": looked_up, "affected": rows, "gaps": a["gaps"],
                     "hidden_folders": a.get("hidden_folders", [])})
    order = [*RANKS, "incomplete", "clear", "no packages"]
    apps.sort(key=lambda a: (order.index(a["status"]), a["name"].lower()))
    return {"format": 1, "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "inventory_from": inventory["scanned_at"], "warnings": warnings, "apps": apps}
