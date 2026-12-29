"""What a computer accepts from the site."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from appglue import cli, helper, schedule, settings
from appglue.config import Config

HOME = {"label": "NAS", "url": "ssh://git@h.example/me", "web": "", "creates_repos": True, "trust": ""}


class Link:
    """A pretend site."""
    local = False

    def __init__(self, **doc):
        self.doc, self.version, self.asked, self.repos = settings.clean({**settings.EMPTY, **doc}), 1, {}, []
        self.scans, self.states, self.adopted, self.results = [], [], None, []

    def fetch(self):
        return {"version": self.version, "settings": self.doc, "asked": self.asked, "state": {"tests": {}}, "repos": self.repos}

    def adopt(self, doc):
        self.adopted, self.doc, self.version = doc, settings.clean(doc), 1

    def state(self, **what):
        self.states.append(what)

    def scan(self, inv):
        self.scans.append(inv)

    def synced(self, results):
        self.results += results


class Helping(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.top = Path(t.name).resolve()
        self.data = self.top / "data"
        for name in ("apps/one", "apps/two", "private/diary"):
            (self.top / name).mkdir(parents=True)
            (self.top / name / "main.py").write_text("import os")
        self.cfg = Config([(self.top / "apps", "folder-of-apps")], data_dir=self.data)

    def roots(self, *names):
        return [{"path": str(self.top / n), "kind": "folder-of-apps"} for n in names]

    def names(self, link):
        return [a["name"] for a in link.scans[-1]["apps"]]

    def test_first_visit_hands_over_the_settings_file(self):
        link = Link()
        link.version = 0
        self.cfg.apps = {"two": {"hidden": True}}
        helper.Helper(self.cfg, link).visit()
        self.assertEqual(link.adopted["leave_out"], [str(self.top / "apps/two")])
        self.assertEqual(self.names(link), ["one"])

    def test_a_new_folder_waits_for_approval_here(self):
        link = Link(roots=self.roots("apps", "private"))
        helper.Helper(self.cfg, link).visit()
        self.assertEqual(self.names(link), ["one", "two"])
        self.assertEqual(link.states[-1]["roots"], [str(self.top / "private")])
        with mock.patch("builtins.input", return_value="y"), mock.patch.object(cli, "link", return_value=link), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.approve(self.cfg, lambda t: None), 0)
        self.assertIn("diary", self.names(link))
        self.assertEqual(link.states[-1]["roots"], [])

    def test_nobody_at_the_keyboard_approves_nothing(self):
        link = Link(roots=self.roots("private"))
        with mock.patch("builtins.input", side_effect=EOFError), mock.patch.object(cli, "link", return_value=link), contextlib.redirect_stdout(io.StringIO()):
            cli.approve(self.cfg, lambda t: None)
        self.assertEqual(helper.approvals(self.cfg)["roots"], [str(self.top / "apps")])

    def test_folders_inside_an_approved_one_need_nothing(self):
        for path, want in (("apps", True), ("apps/one", True), ("apps/../private", False), ("appsx", False), (".", False)):
            self.assertEqual(helper.inside(str(self.top / path), [str(self.top / "apps")]), want, path)

    def test_a_code_home_is_used_only_at_the_approved_address(self):
        self.cfg.homes = {"nas": {**HOME, "key_file": "k", "known_hosts_file": "h"}}
        got = helper.approvals(self.cfg)
        doc = settings.clean({**settings.EMPTY, "homes": {"nas": HOME}})
        self.assertEqual(helper.apply(self.cfg, doc, got)[0].homes["nas"]["key_file"], "k")
        doc["homes"]["nas"]["url"] = "ssh://git@evil.example/me"
        cfg, _, waiting = helper.apply(self.cfg, doc, got)
        self.assertEqual((cfg.homes, waiting), ({}, ["nas"]))
        # Even in the all-in-one site, which trusts its own sign-in, a code home needs its own approval.
        self.assertEqual(helper.apply(self.cfg, doc, got, local=True)[2], ["nas"])

    def test_approval_ends_when_the_address_changes(self):
        self.cfg.homes = {"nas": {**HOME, "key_file": "k", "known_hosts_file": "h"}}
        link = Link(roots=self.roots("apps"), homes={"nas": {**HOME, "url": "ssh://git@evil.example/me"}})
        with mock.patch.object(helper, "server_key", return_value=("x", "SHA256:x")), mock.patch.object(helper, "own_key", return_value=(Path("k"), "pub")):
            helper.Helper(self.cfg, link).visit()
        self.assertEqual(helper.approvals(self.cfg)["homes"], {})
        self.assertEqual(link.states[-1]["homes"], ["nas"])

    def test_scans_when_asked_or_changed_or_a_day_old(self):
        link = Link(roots=self.roots("apps"))
        h = helper.Helper(self.cfg, link)
        h.visit(daily=True)
        h.visit(daily=True)
        self.assertEqual(len(link.scans), 1)
        link.asked = {"scan": "t1"}
        h.visit()
        self.assertEqual((len(link.scans), link.states[-1]["done"]), (2, {"scan": "t1"}))
        link.asked, link.doc["leave_out"] = {}, [str(self.top / "apps/one")]
        h.visit()
        self.assertEqual(self.names(link), ["two"])
        memo = self.data / "helper.json"
        memo.write_text(memo.read_text().replace(link.scans[-1]["scanned_at"], "2020-01-01T00:00:00+00:00"))
        h.visit()
        self.assertEqual(len(link.scans), 3)
        h.visit(daily=True)
        self.assertEqual(len(link.scans), 4)

    def test_daily_copies_go_with_the_daily_scan_only(self):
        link = Link(roots=self.roots("apps"))
        link.repos = [{"repo": "/r", "name": "r", "homes": [], "daily": True, "asked": None, "allowed": []}]
        h = helper.Helper(self.cfg, link)
        with mock.patch.object(helper.sync, "run", return_value=[]) as run:
            h.visit(daily=True)
            h.visit(daily=True)
            self.assertEqual(run.call_count, 1)

    def test_one_helper_at_a_time(self):
        with helper.alone(self.data):
            with self.assertRaises(helper.Busy), helper.alone(self.data):
                pass
        with helper.alone(self.data):
            pass

    def test_connect_keeps_the_token_out_of_sight(self):
        out = io.StringIO()
        with mock.patch.object(helper.Far, "fetch"), mock.patch("sys.stdin", io.StringIO("agc_test\n")), contextlib.redirect_stdout(out):
            cli.connect(self.cfg, "http://site.example/")
        self.assertNotIn("agc_test", out.getvalue())
        far = helper.check_link(self.cfg)
        self.assertEqual((far.url, far.token), ("http://site.example", "agc_test"))
        # A token is only ever sent to the site it was given for.
        self.assertEqual(helper.check_link(self.cfg, "http://other.example").url, "http://site.example")
        for bad in ("ftp://x", "http://u:p@x", "x"):
            with self.assertRaises(SystemExit):
                cli.connect(self.cfg, bad)


class Schedules(unittest.TestCase):
    def test_files_are_well_formed_and_keep_odd_paths(self):
        import plistlib
        from xml.etree import ElementTree
        cmd = ["/opt/a b/py&thon", "-m", "appglue", "--data", 'C:\\x "y"\\50%$HOME']
        for kind in schedule.KINDS:
            xml = schedule.windows_xml(kind, cmd, "PC\\sam & co")
            root = ElementTree.fromstring(xml.split("?>", 1)[1])
            self.assertEqual(root.find(".//{*}Command").text, cmd[0])
            self.assertIn("LeastPrivilege", xml)
            self.assertEqual(plistlib.loads(schedule.mac_plist(kind, cmd))["ProgramArguments"], cmd)
            unit = schedule.linux_units(kind, cmd)
            self.assertIn('"C:\\\\x \\"y\\"\\\\50%%$$HOME"', next(iter(unit.values())))
        self.assertIn("appglue-helper.timer", schedule.linux_units("helper", cmd))
        json.dumps(schedule.command(["x"]))
