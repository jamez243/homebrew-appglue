"""The files a new user installs from."""
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Install(unittest.TestCase):
    def test_docker_gets_the_locked_versions(self):
        locked = {p["name"]: p["version"] for p in tomllib.loads((ROOT / "uv.lock").read_text("utf-8"))["package"]}
        wanted = dict(re.findall(r"^([a-z0-9-]+)==([^\s;]+)", (ROOT / "requirements.txt").read_text("utf-8"), re.M))
        self.assertGreater(len(wanted), 4)
        self.assertEqual(wanted, {n: locked[n] for n in wanted})
        for name in re.findall(r'"([a-z0-9-]+)>=', re.search(r"^portal = .*$", (ROOT / "pyproject.toml").read_text("utf-8"), re.M)[0]):
            self.assertIn(name, wanted)

    def test_no_personal_addresses(self):
        for f in [*ROOT.glob("*.y*ml"), *ROOT.glob("*.example.toml"), ROOT / "README.md", ROOT / "AGENTS.md", *(ROOT / "deploy").iterdir(),
                  *(ROOT / "appglue").rglob("*.py"), *(ROOT / "appglue").rglob("*.html"), *(ROOT / "tests").glob("*.py")]:
            self.assertIsNone(re.search(r"\b10\.\d+\.\d+\.\d+", f.read_text("utf-8")), f.name)
