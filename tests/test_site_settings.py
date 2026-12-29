"""Settings kept on the site, several computers, and moving an old database over."""
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as e:
    raise unittest.SkipTest(f"portal libraries are not installed: {e}")

from appglue import helper, match
from appglue.config import Config
from appglue.portal import forgejo, views, web
from appglue.portal.store import Store, clean_inventory
from appglue.portal.web import make_app

from .test_match import Net
from .test_portal import BASE, FORM, PASSWORD, Base, scan

HOME = {"what": "add", "label": "Forgejo", "url": "ssh://git@h.example:2222/me", "web": "http://h.example/me", "creates_repos": "1"}


class Sites(Base):
    def setUp(self):
        super().setUp()
        self.sign_in()
        self.token = self.store.new_token("Laptop")
        self.auth = {"authorization": f"Bearer {self.token}"}
        self.pc = self.store.computers()[0]["id"]

    def call(self, body=None):
        r = self.web.get("/api/helper", headers=self.auth) if body is None else self.web.post("/api/helper", json=body, headers=self.auth)
        return r

    def adopt(self, **kw):
        doc = {"roots": [{"path": "/w", "kind": "folder-of-apps"}], "hide": ["*-old"], "leave_out": [], "private_packages": [], "homes": {}, **kw}
        self.assertEqual(self.call({"adopt": doc}).status_code, 202)
        self.call({"state": {"version": 1}})

    def folders(self, what, value, **kw):
        return self.web.post("/folders", data={"computer": self.pc, "what": what, "value": value, **kw}, headers=FORM).status_code

    def settings(self):
        return self.store.computer(self.pc)["settings"]

    def test_first_contact_hands_over_then_the_site_is_in_charge(self):
        self.adopt()
        self.assertEqual(self.call().json()["version"], 1)
        self.assertEqual(self.call({"adopt": {"roots": []}}).json(), {"adopted": False})
        self.assertEqual(self.settings()["roots"][0]["path"], "/w")

    def test_folders_page(self):
        self.assertEqual(self.folders("add", "/x"), 400)  # it has not connected, so its own settings would be lost
        self.adopt()
        for what, value in (("add", "C:\\Apps\\"), ("hide", "tmp*"), ("leave", "/w/secret"), ("private", "@me/*")):
            self.assertEqual(self.folders(what, value), 303, what)
        page = self.web.get("/folders").text
        for want in ("C:\\Apps", "tmp*", "/w/secret", "@me/*", "Waiting for this computer to pick up"):
            self.assertIn(want, page)
        for bad in (("add", "relative/x"), ("add", "/a/../b"), ("hide", "*"), ("hide", "a/b"), ("leave", ""), ("nonsense", "x"), ("add", "/x\ny")):
            self.assertEqual(self.folders(*bad), 400, bad)
        self.assertEqual(self.folders("add", "/y", kind="odd"), 400)
        for what, value in (("remove", "c:/apps"), ("unhide", "tmp*"), ("bring", "/w/secret"), ("unprivate", "@me/*")):
            self.assertEqual(self.folders(what, value), 303, what)
        self.assertEqual(self.settings(), {"roots": [{"path": "/w", "kind": "folder-of-apps"}], "hide": ["*-old"], "leave_out": [],
                                           "private_packages": [], "homes": {}})

    def test_leaving_an_app_out_and_bringing_it_back(self):
        self.adopt()
        inv = scan({})
        inv["apps"][0]["path"] = "/w/app"
        self.load(clean_inventory(inv), self.pc)
        self.assertIn("Leave this app out", self.web.get("/app/team/my app").text)
        r = self.web.post("/folders", data={"computer": self.pc, "what": "leave", "value": "/w/app", "back": "apps"}, headers=FORM)
        self.assertEqual(r.headers["location"], "/")
        self.assertNotIn("My app", self.web.get("/").text)
        self.assertEqual(self.web.get("/app/team/my app").status_code, 404)
        self.folders("bring", "/w/app")
        self.assertIn("My app", self.web.get("/").text)

    def test_two_computers_with_the_same_app(self):
        self.load(clean_inventory(scan({})), self.pc)
        self.store.new_token("Desk")
        other = next(c["id"] for c in self.store.computers() if c["name"] == "Desk")
        self.load(clean_inventory(scan({"version": "3.0.0"})), other)
        with self.store.db() as db:  # the older computer keeps the plain name
            db.execute("UPDATE computers SET created = '2020-01-01' WHERE id = ?", (self.pc,))
        names = [a["name"] for a in self.store.latest("inventory")["apps"]]
        self.assertEqual(names, ["team/my app", "team/my app (Desk)"])
        f = match.check(self.store.latest("inventory"), self.dir, self.net)
        self.store.add("findings", f["checked_at"], f)
        self.web.post("/label", data={"app_name": "team/my app (Desk)", "title": "Second"}, headers=FORM)
        self.assertEqual(list(self.store.labels()), [(other, self.store.latest("inventory")["apps"][1]["path"])])
        self.assertIn("Second", self.web.get("/").text)
        self.web.post("/computers", data={"what": "remove", "computer": other}, headers=FORM)
        self.settle()
        self.assertNotIn("Second", self.web.get("/").text)
        self.assertEqual([c["id"] for c in self.store.computers()], [self.pc])

    def test_a_token_sees_only_its_own_computer(self):
        self.adopt(homes={"nas": {"label": "NAS", "url": "ssh://git@h/me"}})
        other = {"authorization": "Bearer " + self.store.new_token("Desk")}
        got = self.web.get("/api/helper", headers=other).json()
        self.assertEqual((got["version"], got["settings"]["homes"], got["repos"]), (0, {}, []))
        self.assertEqual(self.web.get("/api/helper").status_code, 401)
        old, _ = self.auth, self.web.post("/computers", data={"what": "token", "computer": self.pc}, headers=FORM)
        self.assertEqual(self.web.get("/api/helper", headers=old).status_code, 401)

    def test_bad_reports_are_refused(self):
        for bad in ({}, {"adopt": 3}, {"adopt": {"roots": [{"path": "x", "kind": "app"}]}}, {"state": {"version": "1"}}, {"state": {"tests": {"a": {}}}},
                    {"state": {"error": "x" * 700}}, {"adopt": {"homes": {"a": {"label": "x", "url": "ext::sh -c id"}}}}):
            self.assertEqual(self.call(bad).status_code, 400, bad)

    def homes(self, **kw):
        return self.web.post("/homes", data={"computer": self.pc, **HOME, **kw}, headers=FORM).status_code

    def test_code_homes(self):
        self.adopt()
        self.assertEqual(self.homes(), 303)
        self.assertEqual(self.homes(), 400)  # the same address twice
        for bad in ("file:///etc", "ssh://git:pw@h/me", "ext::sh", "http://h/me", "ssh://-oProxyCommand=x/me"):
            self.assertEqual(self.homes(url=bad), 400, bad)
        self.assertEqual(self.homes(what="test", key="forgejo"), 303)
        self.assertIn("test:forgejo", self.call().json()["asked"])
        good = "SHA256:" + "a" * 43
        self.assertEqual(self.homes(what="trust", key="forgejo", trust=good), 303)
        self.assertEqual(self.homes(what="trust", key="forgejo", trust="x"), 400)
        self.homes(what="save", key="forgejo", url="ssh://git@evil.example/me")  # a new address is a new server
        self.assertEqual(self.settings()["homes"]["forgejo"]["trust"], "")
        self.store.set_sync(self.pc, "/w/app", "app", ["forgejo"], True)
        self.assertEqual(self.homes(what="remove", key="forgejo"), 303)
        self.assertEqual((self.settings()["homes"], self.store.sync_plan()), ({}, {}))

    def test_approval_notice_and_key(self):
        self.adopt(homes={"nas": {"label": "NAS", "url": "ssh://git@h/me"}})
        self.call({"state": {"homes": ["nas"], "roots": ["/z"], "key": "ssh-ed25519 AAAA appglue", "tests": {
            "nas": {"ok": False, "text": "Add the key below to your account there.", "at": "2026-01-01T00:00:00+00:00", "url": "ssh://git@h/me"}}}})
        self.load(clean_inventory(scan({})), self.pc)
        self.assertIn("2 changes wait for approval on Laptop", self.web.get("/").text)
        page = self.web.get("/settings").text
        self.assertIn("ssh-ed25519 AAAA appglue", page)
        self.assertNotIn("trust it</button>", page)  # only a site that syncs by itself may trust from the browser

    def test_alert_settings_never_show_the_address(self):
        ok = {"url": "http://ha.example/hook-secret", "check_at": "07:30", "stale_days": "5"}
        self.assertEqual(self.web.post("/alerts/save", data=ok, headers=FORM).status_code, 303)
        page = self.web.get("/settings").text
        self.assertIn("Sends to ha.example", page)
        self.assertNotIn("hook-secret", page)
        self.assertEqual(self.app.state.watcher.url, ok["url"])
        self.web.post("/alerts/save", data={**ok, "url": ""}, headers=FORM)
        self.assertEqual(self.app.state.watcher.url, ok["url"])
        for bad in ({"url": "file:///x"}, {"check_at": "25:00"}, {"stale_days": "0"}):
            self.assertEqual(self.web.post("/alerts/save", data={**ok, **bad}, headers=FORM).status_code, 400, bad)
        self.web.post("/alerts/save", data={**ok, "off": "1"}, headers=FORM)
        self.assertEqual(self.app.state.watcher.url, "")

    def test_host_names(self):
        def status(host):
            return self.web.get("/", headers={"host": host}).status_code
        self.assertEqual((status("evil.example"), status("192.168.1.9:8787"), status("[::1]:8787")), (400, 200, 200))
        self.web.post("/address", data={"url": "https://glue.example"}, headers=FORM)
        self.assertEqual((status("glue.example"), status("evil.example"), status("")), (200, 400, 400))
        self.assertEqual(self.web.post("/address", data={"url": "javascript:alert(1)"}, headers=FORM).status_code, 400)

    def test_forgejo_file(self):
        good = {"host": "nas.example", "web": "3000", "ssh": "2222", "folder": "/srv/git", "user": "sam"}
        with mock.patch.object(forgejo, "latest", return_value="17.0.5"):
            page = self.web.post("/forgejo", data=good, headers=FORM).text
        for want in ("forgejo:17-rootless", "- &#34;3000:3000&#34;", "source: &#34;/srv/git&#34;", "ssh://git@nas.example:2222/sam", "--random-password"):
            self.assertIn(want, page)
        for bad in ({"host": "a b"}, {"host": 'x"\n'}, {"web": "80"}, {"web": "2222"}, {"folder": "/a/$HOME"}, {"folder": "/a/../b"},
                    {"folder": "rel"}, {"user": "a;b"}, {"user": "admin"}, {"folder": "/a\nb"}, {"user": "sam\n"}):
            f = {**good, **bad}
            self.assertTrue(forgejo.problem(f["host"], f["web"], f["ssh"], f["folder"], f["user"]), bad)
        self.assertNotIn("create_host_path", forgejo.compose("h", "3000", "2222", ""))
        self.assertIn('"127.0.0.1:3000:3000"', forgejo.compose("127.0.0.1", "3000", "2222", ""))
        self.assertIn("forgejo:15-rootless", forgejo.compose("h", "3000", "2222", ""))  # the lookup failed

    def test_a_site_without_its_own_computer_cannot_install(self):
        self.assertNotIn("/forgejo/install", self.web.get("/forgejo").text)
        self.assertEqual(self.web.post("/forgejo/install", data={"host": "127.0.0.1", "web": "3000", "ssh": "2222", "user": "sam"}, headers=FORM).status_code, 400)

    def test_github(self):
        self.adopt()
        send = lambda user: self.web.post("/github", data={"computer": self.pc, "user": user}, headers=FORM).status_code
        for bad in ("", "a/b", "-x", "x-", "https://github.com/me", "a" * 40):
            self.assertEqual(send(bad), 400, bad)
        self.assertEqual(send("octocat"), 303)
        home = self.settings()["homes"]["github"]
        self.assertEqual((home["url"], home["creates_repos"], home["trust"]), ("ssh://git@github.com/octocat", False, web.GITHUB_KEY))
        self.homes(url="ssh://git@github.com.evil.example/me", label="Evil")
        self.assertEqual(self.settings()["homes"]["evil"]["trust"], "")

    def test_pages_open_with_and_without_data(self):
        for path in ("/folders", "/welcome", "/settings", "/forgejo", "/code", "/"):
            self.assertEqual(self.web.get(path).status_code, 200, path)
        self.adopt()
        inv = scan({})
        inv["passed_over"] = [{"path": "/w/x-old", "reason": "matches a name pattern"}]
        self.load(clean_inventory(inv), self.pc)
        for path in ("/folders", "/settings", "/code", "/"):
            self.assertEqual(self.web.get(path).status_code, 200, path)
        self.assertIn("leaves out 1: /w/x-old", self.web.get("/folders").text)
        self.assertIn("Set up git first", self.web.get("/code").text)


class AllInOne(unittest.TestCase):
    """The site scans its own computer."""

    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.dir, self.code = Path(t.name) / "data", Path(t.name) / "code"
        (self.code / "one").mkdir(parents=True)
        (self.code / "one" / "main.py").write_text("import os")
        self.app = make_app(self.dir, check=lambda inv, d: match.check(inv, d, Net()),
                            cfg=Config([], data_dir=self.dir))
        self.store, self.runner = self.app.state.store, self.app.state.runner
        self.web = TestClient(self.app, base_url=BASE, follow_redirects=False)

    def test_start_to_first_scan(self):
        r = self.web.post("/setup", data={"code": self.app.state.setup_code, "password": PASSWORD, "again": PASSWORD}, headers=FORM)
        self.assertEqual(r.headers["location"], "/welcome")
        self.assertIn("Set up AppGlue", self.web.get("/welcome").text)
        self.runner.once()
        self.assertIsNone(self.store.latest("inventory"))  # nothing is scanned before a folder is chosen
        add = {"computer": "local", "what": "add", "kind": "folder-of-apps", "back": "welcome"}
        self.assertEqual(self.web.post("/folders", data={**add, "value": str(self.code / "none")}, headers=FORM).status_code, 400)
        self.assertEqual(self.web.post("/folders", data={**add, "value": str(self.code)}, headers=FORM).headers["location"], "/welcome")
        self.assertTrue(self.runner.wake.is_set())
        self.runner.once()
        self.assertEqual([a["name"] for a in self.store.latest("inventory")["apps"]], ["one"])
        self.assertEqual(views.helper_state(self.store.computer("local"))[0], "clear")
        for path in ("/", "/folders", "/settings"):
            self.assertEqual(self.web.get(path).status_code, 200, path)
        first = self.store.latest("inventory")["scanned_at"]
        self.runner.once()
        self.assertEqual(self.store.latest("inventory")["scanned_at"], first)  # nothing changed, so no new scan

    def test_install_forgejo(self):
        self.web.post("/setup", data={"code": self.app.state.setup_code, "password": PASSWORD, "again": PASSWORD}, headers=FORM)
        near, ran, form = self.app.state.installer, [], {"host": "127.0.0.1", "web": "3000", "ssh": "2222", "user": "sam"}
        fails = ""

        def docker(args, cwd=None, timeout=60):
            ran.append(args)
            out = "linux\n" if args[0] == "version" else "generated random password is 'pw-Once-123'\n" if "create" in args else ""
            return subprocess.CompletedProcess(args, int(fails in args), out, "port is already allocated")

        def install(**kw):
            r = self.web.post("/forgejo/install", data={**form, **kw}, headers=FORM)
            for t in threading.enumerate():
                if t.name == "forgejo":
                    t.join(20)
            return r.status_code, self.web.get("/forgejo").text
        self.assertIn("Install the latest Forgejo here", self.web.get("/forgejo").text)
        tool = mock.patch.object(helper, "tool", return_value="ssh")
        tool.start()
        self.addCleanup(tool.stop)
        with mock.patch.object(forgejo.shutil, "which", return_value=None):
            self.assertIn("Docker is not on this computer", install()[1])
        with mock.patch.object(forgejo.shutil, "which", return_value="docker"), mock.patch.object(forgejo, "docker", docker), \
                mock.patch.object(forgejo, "latest", return_value="17.0.5"), mock.patch.object(forgejo.DIRECT, "open") as sent, \
                mock.patch.object(helper, "server_key", return_value=("h ssh-ed25519 AAAA\n", "SHA256:" + "a" * 43)), \
                mock.patch.object(helper, "own_key", return_value=(self.dir / "id", "ssh-ed25519 PUB")):
            self.assertEqual(install(user="a;b")[0], 400)
            self.assertEqual(ran, [])
            fails = "up"
            self.assertIn("port is already allocated", install()[1])
            self.assertIsNone(near.installed())
            fails = ""
            self.assertIn("pw-Once-123", install()[1])
            self.assertIn(b"ssh-ed25519 PUB", sent.call_args[0][0].data)
            before = len(ran)
            install()  # a second press does nothing
            self.assertEqual(len(ran), before)
        file = (self.dir / "forgejo/compose.yaml").read_text("utf-8")
        for want in ("name: appglue-forgejo", "forgejo:17-rootless", '"127.0.0.1:3000:3000"'):
            self.assertIn(want, file)
        home = self.store.computer("local")["settings"]["homes"]["forgejo"]
        self.assertEqual((home["url"], home["trust"]), ("ssh://git@127.0.0.1:2222/sam", "SHA256:" + "a" * 43))
        self.assertFalse([f for f in self.dir.rglob("*") if f.is_file() and b"pw-Once-123" in f.read_bytes()])
        self.web.post("/forgejo/saved", headers=FORM)
        self.assertNotIn("pw-Once-123", self.web.get("/forgejo").text)

    def test_a_failed_round_is_shown_and_does_not_stop_the_loop(self):
        with mock.patch.object(helper.Helper, "visit", side_effect=RuntimeError("disk gone")):
            self.runner.once()
        self.assertIn("disk gone", self.store.computer("local")["state"]["error"])
        self.runner.once()
        self.assertEqual(self.store.computer("local")["state"]["error"], "")

    def test_a_server_key_must_be_trusted_on_the_site(self):
        good = "SHA256:" + "a" * 43
        self.store.change("local", lambda d: {**d, "homes": {"nas": {"label": "NAS", "url": "ssh://git@h/me"}}})
        with mock.patch.object(helper, "server_key", return_value=("h ssh-ed25519 AAAA\n", good)), \
                mock.patch.object(helper, "own_key", return_value=(self.dir / "ssh/id", "ssh-ed25519 PUB")), \
                mock.patch.object(helper, "try_home", return_value=(True, "Connected")) as tried:
            (self.dir / "ssh").mkdir(parents=True)
            self.runner.once()
            tried.assert_not_called()
            self.assertEqual(self.store.computer("local")["state"]["tests"]["nas"]["trust"], good)

            def trust(d, key):
                d["homes"]["nas"]["trust"] = key
                return d
            self.store.change("local", lambda d: trust(d, "SHA256:" + "b" * 43))
            self.runner.once()
            tried.assert_not_called()  # the server shows another key than the trusted one
            self.store.change("local", lambda d: trust(d, good))
            self.runner.once()
            tried.assert_called_once()
        self.assertTrue(self.store.computer("local")["state"]["tests"]["nas"]["ok"])


OLD = """
CREATE TABLE docs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, stamp TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE sessions (hash TEXT PRIMARY KEY, expires TEXT NOT NULL);
CREATE TABLE tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL, last_used TEXT);
CREATE TABLE dismissals (id INTEGER PRIMARY KEY, app TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL, ids TEXT NOT NULL,
    reason TEXT NOT NULL, expires TEXT NOT NULL, created TEXT NOT NULL, was_exploited INTEGER NOT NULL);
CREATE TABLE sync (repo TEXT PRIMARY KEY, name TEXT NOT NULL, homes TEXT NOT NULL, daily INTEGER NOT NULL, asked TEXT, allowed TEXT NOT NULL DEFAULT '[]');
CREATE TABLE sync_results (repo TEXT NOT NULL, home TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (repo, home));
CREATE TABLE labels (path TEXT PRIMARY KEY, title TEXT NOT NULL, agents TEXT NOT NULL);
"""


class MoveOver(unittest.TestCase):
    def test_everything_goes_to_the_computer_that_sent_it(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as t:
            file = Path(t) / "portal.db"
            con = sqlite3.connect(file)
            con.executescript(OLD)
            inv = clean_inventory(scan({}))
            from appglue.portal.store import digest
            con.execute("INSERT INTO docs (kind, stamp, body) VALUES ('inventory', ?, ?)", (inv["scanned_at"], json.dumps(inv)))
            con.execute("INSERT INTO docs (kind, stamp, body) VALUES ('findings', 'x', '{\"apps\": []}')")
            con.execute("INSERT INTO tokens (name, hash, created, last_used) VALUES ('unused', 'zz', '2026-01-01', NULL)")
            con.execute("INSERT INTO tokens (name, hash, created, last_used) VALUES ('PC', ?, '2026-01-01', '2026-02-01')", (digest("secret"),))
            con.execute("INSERT INTO labels VALUES ('/w/a', 'Jo', '[]')")
            con.execute("INSERT INTO sync VALUES ('/w/a', 'a', '[\"nas\"]', 0, NULL, '[\"k\"]')")
            con.execute("INSERT INTO sync_results VALUES ('/w/a', 'nas', '{\"ok\": true}')")
            con.execute("INSERT INTO dismissals VALUES (1, 'a', 'npm', 'lib', '[\"X\"]', 'r', '2027-01-01', '2026-01-01', 0)")
            con.execute("INSERT INTO settings VALUES ('password', 'p')")
            con.commit()
            con.close()
            for _ in range(2):  # opening it again changes nothing
                s = Store(file)
                pc = s.token_ok("secret")
                self.assertEqual(s.computer(pc)["name"], "PC")
                self.assertEqual(s.latest("inventory")["apps"][0]["computer"], pc)
                self.assertEqual(s.latest("findings"), {"apps": []})
                self.assertEqual(s.labels(), {(pc, "/w/a"): {"title": "Jo", "agents": []}})
                plan = s.sync_plan()[(pc, "/w/a")]
                self.assertEqual((plan["daily"], plan["allowed"], plan["results"]), (False, ["k"], {"nas": {"ok": True}}))
                self.assertEqual((s.dismissals()[0]["computer"], s.get("password")), (pc, "p"))
            self.assertTrue(file.with_name("portal.db.before-v2").is_file())


class Defaults(unittest.TestCase):
    def test_no_settings_file_is_needed(self):
        from appglue import config
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, APPGLUE_DATA=t, APPGLUE_URL="https://g.example"):
            here = os.getcwd()
            os.chdir(t)  # a settings file in the folder the tests run from must not count
            try:
                cfg = config.load(None)
            finally:
                os.chdir(here)
            self.assertEqual((cfg.roots, cfg.data_dir, cfg.portal["url"]), ([], Path(t), "https://g.example"))
