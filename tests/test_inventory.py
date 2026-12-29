import json
from pathlib import Path

from appglue import inventory
from appglue.config import Config, load

from .test_readers import NPM, Files


class Inventory(Files):
    def build(self, **kw):
        kw.setdefault("roots", [(self.dir / "apps", "folder-of-apps")])
        inv = inventory.build(Config(**kw), home=self.dir / "home")
        return inv, {a["name"]: a for a in inv["apps"]}

    def test_apps_hidden_folders_and_empty_folders(self):
        self.write("apps/one/main.js", "x")
        self.write("apps/one-backup/main.js", "x")
        self.write("apps/photos/a.png", "x")
        self.write("apps/one/old-backup/requirements.txt", "flask==1.0")
        inv, apps = self.build(hide=["*backup*"])
        self.assertEqual(list(apps), ["one"])
        self.assertEqual(apps["one"]["packages"], [])
        self.assertEqual(len(apps["one"]["hidden_folders"]), 1)
        self.assertEqual({Path(p["path"]).name: p["reason"] for p in inv["passed_over"]},
                         {"one-backup": "matches a name pattern", "photos": "no code found"})

    def test_installed_version_beats_loose_manifest(self):
        self.write("apps/a/requirements.txt", "Flask>=2\nghost\n")
        self.write("apps/a/.venv/pyvenv.cfg", "")
        self.write("apps/a/.venv/Lib/site-packages/flask-3.0.0.dist-info/METADATA",
                   "Name: Flask\nVersion: 3.0.0\nRequires-Dist: werkzeug\n\n")
        self.write("apps/a/.venv/Lib/site-packages/werkzeug-3.1.dist-info/METADATA", "Name: Werkzeug\nVersion: 3.1\n\n")
        a = self.build()[1]["a"]
        got = {p["name"]: p for p in a["packages"]}
        self.assertTrue(got["flask"]["direct"])
        self.assertEqual(got["werkzeug"]["via"], ["flask"])
        self.assertEqual(len(a["gaps"]), 1)
        self.assertIn("ghost", a["gaps"][0])

    def test_private_in_one_place_is_private_everywhere(self):
        lock = {"packages": {"": {}, "node_modules/x": {"version": "1.0.0", "resolved": NPM}}}
        self.write("apps/a/package-lock.json", lock)
        lock["packages"]["node_modules/x"] = {"version": "2.0.0", "resolved": "https://corp.example/x.tgz"}
        self.write("apps/a/sub/package-lock.json", lock)
        self.assertEqual({p["public"] for p in self.build()[1]["a"]["packages"]}, {False})

    def test_broken_file_is_a_gap_not_a_crash(self):
        self.write("apps/a/package-lock.json", "{broken")
        self.write("apps/a/requirements.txt", "flask==3.0.0")
        a = self.build()[1]["a"]
        self.assertEqual(len(a["packages"]), 1)
        self.assertIn("could not read package-lock.json", a["gaps"][0])

    def test_undeclared_imports_are_reported(self):
        self.write("apps/a/main.py", "import os, requests\nfrom helper import x\nfrom . import y\n")
        self.write("apps/a/helper.py", "")
        self.assertEqual(self.build()[1]["a"]["gaps"], ["Python code uses 1 package(s) that no file declares: requests"])

    def test_shared_python_gives_only_what_the_app_needs(self):
        sp = "py/Lib/site-packages/"
        for name, needs, files in (("Pillow", "", "PIL/Image.py,,\n"), ("requests", "Requires-Dist: idna\n", "requests/__init__.py,,\n"),
                                   ("idna", "", "idna/core.py,,\n"), ("django", "", "django/__init__.py,,\n../../Scripts/requests.exe,,\n")):
            self.write(f"{sp}{name}-1.0.dist-info/METADATA", f"Name: {name}\nVersion: 1.0\n{needs}\n")
            self.write(f"{sp}{name}-1.0.dist-info/RECORD", files)
        self.write("apps/a/main.py", "import requests, PIL, nowhere, ghost\n")
        self.write("apps/a/requirements.txt", "ghost\n")
        a = self.build(apps={"a": {"shared_python": str(self.dir / "py")}})[1]["a"]
        got = {p["name"]: p for p in a["packages"]}
        self.assertEqual(sorted(got), ["idna", "pillow", "requests"])
        self.assertEqual((got["pillow"]["direct"], got["idna"]["via"]), (True, ["requests"]))
        self.assertEqual(len(a["gaps"]), 2, a["gaps"])  # what is missing is never silent
        self.assertIn("does not have: nowhere", a["gaps"][0])
        self.assertIn("ghost", a["gaps"][1])
        gone = self.build(apps={"a": {"shared_python": str(self.dir / "gone")}})[1]["a"]
        self.assertTrue(any("no readable packages" in g for g in gone["gaps"]), gone["gaps"])

    def test_the_app_itself_is_not_a_part(self):
        sp = "apps/a/.venv/Lib/site-packages/"
        self.write("apps/a/.venv/pyvenv.cfg", "")
        self.write("apps/a/main.py", "import flask")
        for name, needs, url in (("a", "Requires-Dist: flask\n", self.dir / "apps/a"), ("other", "", self.dir / "elsewhere")):
            self.write(f"{sp}{name}-1.0.dist-info/METADATA", f"Name: {name}\nVersion: 1.0\n{needs}\n")
            self.write(f"{sp}{name}-1.0.dist-info/direct_url.json", {"url": url.as_uri()})
        self.write(sp + "flask-3.0.dist-info/METADATA", "Name: flask\nVersion: 3.0\n\n")
        a = self.build()[1]["a"]
        got = {p["name"]: p for p in a["packages"]}
        self.assertEqual(sorted(got), ["flask", "other"])
        self.assertTrue(got["flask"]["direct"])
        self.assertFalse(got["other"]["public"])
        self.assertTrue(all("other" in g for g in a["gaps"]) and a["gaps"], a["gaps"])

    def test_built_files_are_a_gap_unless_written_by_hand(self):
        self.write("apps/a/dist/index.html", "x")
        (self.dir / "apps/a/.git").mkdir()
        self.assertTrue(any("built files" in g for g in self.build()[1]["a"]["gaps"]))
        self.assertFalse(any("built files" in g for g in self.build(apps={"a": {"hand_written": True}})[1]["a"]["gaps"]))

    def test_env_files_are_never_read(self):
        self.write("apps/a/main.js", "x")
        self.write("apps/a/.env", "TOKEN=hunter2")
        self.assertNotIn("hunter2", json.dumps(self.build()[0]))

    def test_nested_root_is_not_scanned_twice(self):
        self.write("apps/inner/tool/requirements.txt", "flask==1.0")
        self.write("apps/other/main.js", "x")
        _, apps = self.build(roots=[(self.dir / "apps", "folder-of-apps"), (self.dir / "apps/inner", "folder-of-apps")])
        self.assertEqual(sorted(apps), ["other", "tool"])

    def test_missing_root_and_unknown_setting_are_reported(self):
        inv, _ = self.build(roots=[(self.dir / "gone", "app")], apps={"typo": {}})
        self.assertEqual(inv["passed_over"][0]["reason"], "root folder not found")
        self.assertEqual(len(inv["config_warnings"]), 1)

    def test_agents_from_files_logs_and_settings(self):
        self.write("apps/a/main.js", "x")
        self.write("apps/a/CLAUDE.md", "x")
        self.write("home/.codex/sessions/s.jsonl", json.dumps({"cwd": str(self.dir / "apps" / "a")}, separators=(",", ":")))
        a = self.build(apps={"a": {"agents": ["Kiro"]}})[1]["a"]
        self.assertEqual(a["agents"], {"Claude": ["project files"], "Codex": ["session log"], "Kiro": ["set by you"]})

    def test_example_config_loads(self):
        cfg = load(Path(__file__).parent.parent / "appglue.example.toml")
        self.assertEqual(len(cfg.roots), 2)
