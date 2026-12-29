import json
import tempfile
import unittest
from pathlib import Path

from appglue import readers

NPM = "https://registry.npmjs.org/x.tgz"


class Files(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def write(self, name, text, encoding="utf-8"):
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text), encoding)
        return p


def by_name(res):
    return {p["name"]: p for p in res.packages}


class Npm(Files):
    def lock(self, packages):
        return by_name(readers.npm_lock(self.write("package-lock.json", {"lockfileVersion": 3, "packages": packages})))

    def test_electron_ships_even_when_marked_dev(self):
        got = self.lock({"": {"devDependencies": {"electron": "1", "eslint": "1"}},
                         "node_modules/electron": {"version": "33.4.11", "resolved": NPM, "dev": True},
                         "node_modules/eslint": {"version": "9.0.0", "resolved": NPM, "dev": True}})
        self.assertTrue(got["electron"]["ships"])
        self.assertFalse(got["eslint"]["ships"])

    def test_chain_uses_nearest_copy(self):
        res = readers.npm_lock(self.write("package-lock.json", {"packages": {
            "": {"dependencies": {"a": "1", "c": "1"}},
            "node_modules/a": {"version": "1.0.0", "resolved": NPM, "dependencies": {"c": "2"}},
            "node_modules/a/node_modules/c": {"version": "2.0.0", "resolved": NPM},
            "node_modules/c": {"version": "1.0.0", "resolved": NPM}}}))
        c = {p["version"]: p for p in res.packages if p["name"] == "c"}
        self.assertEqual((c["2.0.0"]["via"], c["2.0.0"]["direct"]), (["a"], False))
        self.assertTrue(c["1.0.0"]["direct"])

    def test_private_registry_and_links_are_not_public(self):
        got = self.lock({"": {}, "node_modules/secret": {"version": "1.0.0", "resolved": "https://npm.corp.example/s.tgz"},
                         "node_modules/unknown": {"version": "1.0.0"}, "node_modules/mine": {"link": True, "resolved": "mine"},
                         "node_modules/pub": {"version": "1.0.0", "resolved": NPM},
                         "node_modules/pub/node_modules/packed": {"version": "2.0.0", "inBundle": True}})
        self.assertEqual({n: p["public"] for n, p in got.items()},
                         {"secret": False, "unknown": False, "pub": True, "packed": True})

    def test_alias_uses_real_name(self):
        got = self.lock({"": {}, "node_modules/nick": {"name": "@real/pkg", "version": "1.0.0", "resolved": NPM}})
        self.assertIn("@real/pkg", got)

    def test_version_1_lockfile(self):
        got = by_name(readers.npm_lock(self.write("package-lock.json", {"dependencies": {
            "a": {"version": "1.0.0", "resolved": NPM, "dependencies": {"b": {"version": "2.0.0", "resolved": NPM}}}}})))
        self.assertEqual(got["b"]["version"], "2.0.0")


class Python(Files):
    def test_requirements(self):
        self.write("more.txt", "Other_Pkg==2.0\n")
        res = readers.requirements(self.write("requirements.txt", "\n".join([
            "Flask==3.0.0  # web", "requests>=2", "torch==2.5.1+cu121", "pywin32; sys_platform=='win32'", "-r more.txt",
            "-e ./local", "tool @ https://example.com/t.zip", "wild==1.*"])), self.dir)
        self.assertEqual({p["name"]: p["version"] for p in res.packages},
                         {"flask": "3.0.0", "torch": "2.5.1+cu121", "other-pkg": "2.0"})
        self.assertEqual({d[1] for d in res.declared}, {"requests", "pywin32", "wild"})
        self.assertEqual(len(res.gaps), 2)

    def test_powershell_utf16_file(self):
        res = readers.requirements(self.write("requirements.txt", "flask==3.0.0\r\n", "utf-16"))
        self.assertEqual(res.packages[0]["name"], "flask")

    def test_private_index_is_never_public(self):
        res = readers.requirements(self.write("requirements.txt", "--extra-index-url https://pip.corp.example/x\ncorp==1.0\n"))
        self.assertFalse(res.packages[0]["public"])

    def test_include_cannot_leave_the_app(self):
        self.write("outside.txt", "nope==1.0")
        res = readers.requirements(self.write("app/requirements.txt", "-r ../outside.txt"), self.dir / "app")
        self.assertEqual(res.packages, [])
        self.assertEqual(len(res.gaps), 1)

    def test_installed_environment(self):
        sp = "env/Lib/site-packages/"
        self.write(sp + "Flask-3.0.0.dist-info/METADATA",
                   "Metadata-Version: 2.1\nName: Flask\nVersion: 3.0.0\nRequires-Dist: Werkzeug>=3\n"
                   "Requires-Dist: asgiref; extra == 'async'\n\nName: decoy\n")
        self.write(sp + "mine-1.0.dist-info/METADATA", "Name: mine\nVersion: 1.0\n\n")
        self.write(sp + "mine-1.0.dist-info/direct_url.json", {"url": "file:///C:/mine"})
        got = by_name(readers.python_env(self.dir / "env"))
        self.assertEqual(got["flask"]["requires"], ["werkzeug"])
        self.assertFalse(got["mine"]["public"])

    def test_uv_lock(self):
        res = readers.python_lock(self.write("uv.lock", """
[[package]]
name = "app"
version = "0.1"
source = { editable = "." }
dependencies = [{ name = "a" }]
[[package]]
name = "a"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "b" }]
[[package]]
name = "b"
version = "2.0"
source = { git = "https://github.com/me/b" }
"""))
        got = by_name(res)
        self.assertNotIn("app", got)
        self.assertEqual((got["a"]["direct"], got["b"]["via"], got["b"]["public"]), (True, ["a"], False))


class Others(Files):
    def test_go_mod(self):
        got = by_name(readers.go_mod(self.write("go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.2.3\n"
                                                "\tgit.corp.example/s v1.0.0 // indirect\n)\nrequire golang.org/x/net v0.1.0\n")))
        self.assertEqual(got["github.com/a/b"]["version"], "1.2.3")
        self.assertFalse(got["git.corp.example/s"]["public"])
        self.assertIn("golang.org/x/net", got)

    def test_cargo_and_csproj(self):
        got = by_name(readers.cargo_lock(self.write("Cargo.lock", '[[package]]\nname="me"\nversion="0.1.0"\n[[package]]\n'
            'name="serde"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\n')))
        self.assertEqual(list(got), ["serde"])
        res = readers.csproj(self.write("a.csproj", '<Project><ItemGroup><PackageReference Include="N.J" Version="13.0.1"/>'
                                        '<PackageReference Include="F" Version="1.*"/></ItemGroup></Project>'))
        self.assertEqual((res.packages[0]["version"], res.declared[0][1]), ("13.0.1", "F"))
