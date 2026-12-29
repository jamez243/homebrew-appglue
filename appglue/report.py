"""Plain-text reports and CycloneDX export."""
import uuid
from urllib.parse import quote

LABEL = {"act": "ACT NOW", "soon": "FIX SOON", "plan": "PLAN", "low": "LOW", "clear": "clear",
         "incomplete": "INCOMPLETE", "no packages": "no packages"}
PURL = {"npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "Go": "golang", "NuGet": "nuget"}


def summary(findings):
    out = [f"Checked {findings['checked_at']}, using the scan from {findings['inventory_from']}"]
    out += [f"WARNING: {w}" for w in findings["warnings"]]
    out += ["", f"{'Status':<12}{'App':<34}{'Packages':>9}{'Affected':>10}{'Now':>5}{'Soon':>6}{'Gaps':>6}  Built with"]
    for a in findings["apps"]:
        ranks = [f["rank"] for r in a["affected"] for f in r["flaws"]]
        out.append(f"{LABEL[a['status']]:<12}{a['name'][:33]:<34}{a['packages']:>9}{len(a['affected']):>10}"
                   f"{ranks.count('act'):>5}{ranks.count('soon'):>6}{len(a['gaps']):>6}  {', '.join(a['agents']) or '?'}")
    out += ["", "Packages, Affected and Gaps count items; Now and Soon count flaws. A match means the version is listed as",
            "vulnerable, not that the app can be attacked through it. Gaps are things AppGlue could not check."]
    return "\n".join(out)


def detail(app, show_low=False):
    out = [f"{app['name']}  [{LABEL[app['status']]}]", app["path"],
           "Built with: " + ("; ".join(f"{a} ({', '.join(w)})" for a, w in app["agents"].items()) or "unknown"),
           f"{app['looked_up']} of {app['packages']} packages looked up", ""]
    low = 0
    for r in app["affected"]:
        if r["rank"] == "low" and not show_low:
            low += 1
            continue
        fix = f"upgrade to {r['upgrade_to']}" + (" (major version jump)" if r["major_jump"] else "") \
            if r["upgrade_to"] else "no clean version found" + (
                "; {version} is the best step, leaving {flaws_left} known flaw(s)".format(**r["partial_fix"])
                if r["partial_fix"] else "")
        out.append(f"{LABEL[r['rank']]:<9} {r['name']} {r['version']}  ->  {fix}")
        where = "its own choice" if r["direct"] else "pulled in by " + " > ".join(r["via"]) if r["via"] else "origin unclear"
        out.append(f"          in {r['component']} ({'/'.join(sorted({f['kind'] for f in r['found_in']}))}), {where}"
                   + ("" if r["ships"] else ", build tool only"))
        for f in r["flaws"]:
            marks = [m for m, on in (("MALICIOUS", f["malicious"]), ("EXPLOITED NOW", f["exploited"])) if on]
            if f["epss"] is not None and f["epss"] >= 0.01:
                marks.append(f"{f['epss']:.0%} odds of attacks somewhere in 30 days")
            out.append(f"          - {f['severity']:<8} {f['id']}: {f['summary'][:110]}" + (f" [{', '.join(marks)}]" if marks else ""))
    if low:
        out.append(f"{low} low-priority package(s) not shown; add --all to see them")
    if app.get("hidden_folders"):
        out.append(f"{len(app['hidden_folders'])} folder(s) left out by your hide patterns: " + ", ".join(app["hidden_folders"][:5]))
    if app["gaps"]:
        out += ["", "Not covered:"] + [f"  - {g}" for g in app["gaps"]]
    return "\n".join(out)


def who_uses(inventory, name):
    rows = [(a["name"], p) for a in inventory["apps"] for p in a["packages"] if name.lower() in p["name"].lower()]
    exact = [r for r in rows if r[1]["name"].lower() == name.lower()]
    similar = sorted({p["name"] for _, p in rows} - {p["name"] for _, p in exact})
    rows = sorted(exact or rows, key=lambda r: (r[1]["name"], r[0]))
    if not rows:
        return f"No app in the last scan ({inventory['scanned_at']}) has a package matching '{name}'. Gaps may hide one."
    return "\n".join(f"{p['name']} {p['version']}  {a}  ({p['component']}, {p['ecosystem']})" for a, p in rows) + (
        f"\nSimilar names: {', '.join(similar[:15])}" if exact and similar else "")


def cyclonedx(app, scanned_at):
    parts = {}
    for p in app["packages"]:
        name = "/".join(quote(s, safe="") for s in p["name"].split("/"))
        purl = f"pkg:{PURL[p['ecosystem']]}/{name}@{quote(p['version'], safe='')}"
        parts[purl] = {"type": "library", "bom-ref": purl, "name": p["name"], "version": p["version"], "purl": purl,
                       "scope": "required" if p["ships"] else "excluded"}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": scanned_at, "component": {"type": "application", "bom-ref": "app", "name": app["name"]}},
            "components": list(parts.values())}
