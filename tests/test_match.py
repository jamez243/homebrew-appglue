import tempfile
import unittest
from unittest import mock

from appglue import match, report, versions


def advisory(vid, name="lib", ranges=(("0", "2.0.0"),), severity="HIGH", eco="npm", **kw):
    return {"id": vid, "modified": "m", "summary": "s", "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": a}, *([{"fixed": b}] if b else [])]} for a, b in ranges]}], **kw}


class Net:
    """A stand-in for OSV, CISA and EPSS."""

    def __init__(self, *advisories, kev=(), epss=None, broken=()):
        self.adv, self.kev, self.epss = {a["id"]: a for a in advisories}, kev, epss or {}
        self.broken, self.asked = broken, []

    def __call__(self, url, body=None):
        if any(b in url for b in self.broken):
            raise match.LookupFailed(url)
        if url.endswith("/querybatch"):
            out = []
            for q in body["queries"]:
                p = q["package"]
                self.asked.append((p["name"], q["version"]))
                out.append({"vulns": [{"id": a["id"], "modified": "m"} for a in self.adv.values()
                                      if match.affects(a, p["ecosystem"], p["name"], q["version"])]})
            return {"results": out}
        if "/vulns/" in url:
            return self.adv[url.rsplit("/", 1)[1]]
        if url == match.KEV:
            return {"vulnerabilities": [{"cveID": c} for c in self.kev]}
        return {"data": [{"cve": c, "epss": str(self.epss[c])} for c in url.split("=")[1].split(",") if c in self.epss]}


def inventory(*packages, exposure="unknown", gaps=()):
    base = {"ecosystem": "npm", "name": "lib", "version": "1.0.0", "component": ".", "ships": True, "direct": True, "via": [],
            "public": True, "found_in": [{"kind": "lockfile", "path": "p"}]}
    return {"scanned_at": "t", "apps": [{"name": "a", "path": "p", "agents": {}, "exposure": exposure, "gaps": list(gaps),
                                         "packages": [{**base, **p} for p in packages]}]}


class Check(unittest.TestCase):
    def check(self, inv, net):
        with tempfile.TemporaryDirectory() as d:
            return match.check(inv, d, net)

    def app(self, inv, net):
        return self.check(inv, net)["apps"][0]

    def test_private_packages_are_never_sent(self):
        net = Net()
        self.check(inventory({"name": "secret", "public": False}, {}), net)
        self.assertEqual(net.asked, [("lib", "1.0.0")])

    def test_osv_failure_is_an_error_not_a_clean_result(self):
        with self.assertRaises(match.LookupFailed):
            self.check(inventory({}), Net(broken=["osv.dev"]))

    def test_short_answer_is_an_error(self):
        with self.assertRaises(match.LookupFailed):
            match.query([("npm", "a", "1")], lambda *a: {"results": []})

    def test_paging(self):
        pages = [{"results": [{"vulns": [{"id": "A"}], "next_page_token": "t"}]}, {"results": [{"vulns": [{"id": "B"}]}]}]
        got = match.query([("npm", "a", "1")], lambda *a: pages.pop(0))
        self.assertEqual(set(got[("npm", "a", "1")]), {"A", "B"})

    def test_ranking(self):
        cve = {"aliases": ["CVE-2026-0001"]}
        cases = [("act", {"ships": False}, advisory("MAL-1"), {}), ("soon", {}, advisory("G"), {}),
                 ("low", {"ships": False}, advisory("G"), {}), ("plan", {}, advisory("G", severity="MODERATE"), {}),
                 ("plan", {}, advisory("G", ranges=(("0", None),)), {}), ("low", {}, advisory("G", severity="LOW"), {}),
                 ("plan", {}, advisory("G", severity=""), {}),
                 ("act", {"ships": False}, advisory("G", severity="LOW", **cve), {"kev": ["CVE-2026-0001"]}),
                 ("soon", {}, advisory("G", severity="MODERATE", **cve), {"epss": {"CVE-2026-0001": .5}})]
        for want, package, adv, net in cases:
            with self.subTest(want=want, adv=adv["id"], net=net):
                self.assertEqual(self.app(inventory(package), Net(adv, **net))["status"], want)

    def test_clear_needs_no_gaps(self):
        self.assertEqual(self.app(inventory({}), Net())["status"], "clear")
        self.assertEqual(self.app(inventory({}, gaps=["x"]), Net())["status"], "incomplete")
        self.assertEqual(self.app(inventory({"public": False}), Net())["status"], "incomplete")

    def test_missing_exploit_list_is_a_warning(self):
        f = self.check(inventory({}), Net(advisory("G", aliases=["CVE-2026-0001"]), broken=["cisa.gov"]))
        self.assertIn("NOT ranked first", f["warnings"][0])

    def test_withdrawn_advisories_are_ignored(self):
        self.assertEqual(self.app(inventory({}), Net(advisory("G", withdrawn="2026-01-01")))["status"], "clear")

    def test_same_flaw_from_two_databases_counts_once(self):
        net = Net(advisory("PYSEC-1", severity="", aliases=["CVE-2026-0001"]), advisory("GHSA-1", aliases=["CVE-2026-0001"]))
        flaws = self.app(inventory({}), net)["affected"][0]["flaws"]
        self.assertEqual([(f["id"], f["severity"]) for f in flaws], [("GHSA-1", "HIGH")])

    def test_upgrade_skips_versions_hit_by_other_flaws(self):
        net = Net(advisory("A", ranges=(("0", "1.5.0"),)), advisory("B", ranges=(("1.4.0", "3.0.0"),)))
        row = self.app(inventory({}), net)["affected"][0]
        self.assertEqual((row["upgrade_to"], row["major_jump"]), ("3.0.0", True))

    def test_upgrade_ignores_prereleases(self):
        net = Net(advisory("A", ranges=(("0", "2.0.0-beta.1"),)), advisory("B", ranges=(("0", "2.0.0"),)))
        self.assertEqual(self.app(inventory({}), net)["affected"][0]["upgrade_to"], "2.0.0")

    def test_partial_fix_when_nothing_is_clean(self):
        net = Net(advisory("A"), advisory("B", ranges=(("0", None),)))
        row = self.app(inventory({}), net)["affected"][0]
        self.assertIsNone(row["upgrade_to"])
        self.assertEqual(row["partial_fix"], {"version": "2.0.0", "flaws_left": 1})
        self.assertIn("leaving 1 known", report.detail(self.app(inventory({}), net)))

    def test_local_build_is_looked_up_by_public_version(self):
        net = Net()
        self.check(inventory({"ecosystem": "PyPI", "name": "torch", "version": "2.5.1+cu121"}), net)
        self.assertEqual(net.asked, [("torch", "2.5.1")])

    def test_cache_refreshes_when_the_advisory_changes(self):
        with tempfile.TemporaryDirectory() as d:
            fetch = mock.Mock(return_value={"id": "G", "modified": "2"})
            for modified, calls in (("2", 1), ("2", 1), ("3", 2)):
                match.Advisories(d, fetch).load({"G": modified})
                self.assertEqual(fetch.call_count, calls)

    def test_cvss(self):
        self.assertEqual(match.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(match.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(match.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_who_uses_and_export(self):
        inv = inventory({"name": "@s/lib"}, {"name": "@s/lib-extra"})
        text = report.who_uses(inv, "@s/lib")
        self.assertEqual(len(text.splitlines()), 2)
        self.assertEqual(report.cyclonedx(inv["apps"][0], "t")["components"][0]["purl"], "pkg:npm/%40s/lib@1.0.0")


class Versions(unittest.TestCase):
    def test_order(self):
        for eco, items in (("npm", ["1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-beta", "1.0.0", "1.0.1", "1.10.0"]),
                           ("PyPI", ["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.1"])):
            keys = [versions.key(eco, v) for v in items]
            self.assertEqual(keys, sorted(keys))
            self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(versions.key("PyPI", "1.0"), versions.key("PyPI", "1.0.0"))

    def test_ranges(self):
        def inside(v, *events):
            return versions.in_range("npm", v, events)
        gap = ({"introduced": "0"}, {"fixed": "1.0.0"}, {"introduced": "2.0.0"}, {"fixed": "2.5.0"})
        self.assertEqual([inside(v, *gap) for v in ("0.9.0", "1.0.0", "1.5.0", "2.0.0", "2.5.0")],
                         [True, False, False, True, False])
        self.assertTrue(inside("1.0.0", {"introduced": "0"}, {"last_affected": "1.0.0"}))
        self.assertFalse(inside("1.0.1", {"introduced": "0"}, {"last_affected": "1.0.0"}))
        self.assertIsNone(inside("weird", {"introduced": "0"}))
