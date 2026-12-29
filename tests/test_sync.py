import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from appglue import sync
from appglue.config import Config, load

KEY = "ghp_" + "a1B2" * 10  # built here so that no scanner takes this file for a leak


def sh(cwd, *args):
    r = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", *args],
                       cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stderr)
    return r.stdout.strip()


class Sync(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.repo, self.there = self.dir / "work", self.dir / "there"
        self.repo.mkdir()
        sh(self.repo, "init", "-q", "-b", "main")
        self.home = {"label": "Home", "url": self.there.as_uri(), "web": ""}
        self.new_remote("app")

    def new_remote(self, name):
        sh(self.dir, "init", "-q", "--bare", "-b", "main", str(self.there / f"{name}.git"))

    def commit(self, files, message="c"):
        for name, text in files.items():
            f = self.repo / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(text.encode())
        sh(self.repo, "add", "-Af")
        sh(self.repo, "commit", "-q", "--allow-empty", "--no-verify", "-m", message)
        return sh(self.repo, "rev-parse", "HEAD")

    def go(self, **kw):
        return sync.sync_one(self.repo, self.home, "app", **kw)

    def far(self, *args):
        return sh(self.there / "app.git", *args)

    def test_copies_all_branches_and_tags_then_does_nothing(self):
        self.commit({"a.txt": "1"})
        sh(self.repo, "branch", "side")
        tip = self.commit({"b.txt": "2"})
        sh(self.repo, "tag", "-a", "v1", "-m", "v1")
        (self.repo / "loose.txt").write_text("not committed")
        before = sh(self.repo, "status", "--porcelain") + (self.repo / ".git/config").read_text()
        r = self.go()
        self.assertEqual((r["ok"], r["text"], r["head"]), (True, "Sent 2 commits", tip))
        self.assertEqual(self.far("rev-parse", "main"), tip)
        self.assertEqual(len(self.far("for-each-ref").splitlines()), 3)
        self.assertNotIn("loose.txt", self.far("ls-tree", "-r", "--name-only", "main"))
        self.assertEqual(self.go()["text"], "Already up to date")
        self.assertEqual(before, sh(self.repo, "status", "--porcelain") + (self.repo / ".git/config").read_text())

    def test_a_new_forgejo_repo_gets_a_second_try(self):
        self.commit({"a.txt": "1"})
        real, tries = sync.git, []

        def flaky(args, **kw):
            if args[0] == "push":
                tries.append(1)
                if len(tries) == 1:
                    return subprocess.CompletedProcess(args, 128, "", "Forgejo: Unable to access repository path")
            return real(args, **kw)
        with mock.patch.object(sync, "git", flaky), mock.patch.object(sync.time, "sleep"):
            self.assertFalse(self.go()["ok"])  # only for a home that makes repos
            tries.clear()
            self.home["creates_repos"] = True
            self.assertTrue(self.go()["ok"])
        self.assertEqual(len(tries), 2)

    def test_repo_hooks_and_settings_cannot_run_or_redirect(self):
        tip = self.commit({"a.txt": "1"})
        mark = self.dir / "ran"
        for hook in ("pre-push", "reference-transaction", "post-checkout"):
            f = self.repo / ".git/hooks" / hook
            f.parent.mkdir(exist_ok=True)
            f.write_bytes(f"#!/bin/sh\necho x > '{mark.as_posix()}'\n".encode())
            os.chmod(f, 0o755)
        self.new_remote("evil")
        sh(self.repo, "config", f"url.{self.there.as_uri()}/evil.git.insteadOf", f"{self.there.as_uri()}/app.git")
        sh(self.repo, "config", "core.sshCommand", f"touch '{mark.as_posix()}'")
        self.assertTrue(self.go()["ok"])
        self.assertFalse(mark.exists())
        self.assertEqual(self.far("rev-parse", "main"), tip)
        self.assertEqual(sh(self.there / "evil.git", "for-each-ref"), "")

    def test_never_overwrites_work_that_is_only_there(self):
        self.commit({"a.txt": "1"})
        self.go()
        other = self.dir / "other"
        sh(self.dir, "clone", "-q", f"{self.there.as_uri()}/app.git", str(other))
        (other / "x").write_text("x")
        sh(other, "add", ".")
        sh(other, "commit", "-qm", "theirs")
        sh(other, "push", "-q", "origin", "main")
        theirs = self.far("rev-parse", "main")
        self.commit({"b.txt": "2"})
        sh(self.repo, "branch", "extra")
        r = self.go()
        self.assertFalse(r["ok"])
        self.assertIn("Nothing was overwritten", r["text"])
        self.assertEqual(self.far("rev-parse", "main"), theirs)
        self.assertEqual(self.far("branch", "--list", "extra"), "")  # all or nothing

    def test_a_secret_stops_the_push_and_is_never_repeated(self):
        self.commit({"ok.py": "x = 1\n"})
        bad = self.commit({"dir/my file.py": f"a\nb\nkey = '{KEY}'\n"})
        self.commit({"dir/my file.py": "a\nb\n"})  # deleted later, still in the history
        r = self.go()
        self.assertFalse(r["ok"])
        self.assertEqual(r["findings"], [{"commit": bad[:12], "path": "dir/my file.py", "line": 3, "kind": "GitHub token"}])
        self.assertNotIn(KEY, str(r))
        self.assertEqual(self.far("for-each-ref"), "")
        self.assertTrue(self.go(allowed=[sync.place(f) for f in r["findings"]])["ok"])
        self.commit({"new.py": f"key = '{KEY}'\n"})  # allowing one place does not allow the next
        self.assertEqual([f["path"] for f in self.go()["findings"]], ["new.py"])

    def test_what_counts_as_a_secret(self):
        self.commit({".env": "A=1", "web/.env.local": "A=1", ".env.example": "A=", "id_ed25519": "x", "cert.pem": "x",
                     "a.txt": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
                     "b.py": "password = 'correcthorse9'",
                     "c.py": "password = 'changeme-now'\ntoken = os.environ['TOKEN_NAME_X']\nprint('password: ', x)\n",
                     "d.txt": "postgres://bob:" + "hunter22@db/x\nhttps://example.com/a:b@c\n",
                     "e.txt": "++ b/fake.txt\n" + KEY, "f.md": "tokenizer = 'something-long'\n"})
        got = {(f["path"], f["line"]) for f in self.go()["findings"]}
        self.assertEqual(got, {(".env", 0), ("web/.env.local", 0), ("id_ed25519", 0), ("cert.pem", 0), ("a.txt", 1),
                               ("b.py", 1), ("d.txt", 1), ("e.txt", 2)})

    def test_secret_added_in_a_merge_is_seen(self):
        self.commit({"a": "1"})
        sh(self.repo, "checkout", "-qb", "side")
        self.commit({"b": "1"})
        sh(self.repo, "checkout", "-q", "main")
        self.commit({"c": "1"})
        sh(self.repo, "merge", "-q", "--no-commit", "side")
        self.commit({"m.txt": KEY})
        self.assertEqual([f["path"] for f in self.go()["findings"]], ["m.txt"])

    def test_clear_words_for_repos_that_cannot_be_copied(self):
        self.assertIn("no commits yet", self.go()["text"])
        self.commit({"a": "1"})
        self.assertIn("Create an empty private one", sync.sync_one(self.repo, self.home, "missing")["text"])
        self.commit({"sub/.gitattributes": "*.bin filter=lfs\n"})
        self.assertIn("Git LFS", self.go()["text"])
        self.assertFalse(sync.sync_one(self.dir / "nowhere", self.home, "app")["ok"])

    def test_worktree_copies_the_whole_repo(self):
        self.commit({"a": "1"})
        sh(self.repo, "worktree", "add", "-q", "-b", "tree", str(self.dir / "tree"))
        self.assertTrue(sync.sync_one(self.dir / "tree", self.home, "app")["ok"])
        self.assertEqual(len(self.far("branch").splitlines()), 2)

    def test_portal_can_only_ask_for_known_repos_homes_and_plain_names(self):
        self.commit({"a": "1"})
        cfg = Config([], homes={"home": self.home})
        inv = {"apps": [{"repos": [{"path": str(self.repo)}]}]}
        job = {"repo": str(self.repo), "name": "app", "homes": ["home"], "asked": "t"}
        for change in ({"repo": str(self.there)}, {"homes": ["https://evil.example"]}, {"name": "../x"}, {"name": "--upload-pack=x"},
                       {"name": "a/b"}, {"name": None}, {"name": "x.git"}):
            self.assertFalse(sync.run(cfg, inv, [{**job, **change}])[0]["ok"], change)
        self.assertEqual(self.far("for-each-ref"), "")
        r = sync.run(cfg, inv, [job])[0]
        self.assertEqual((r["ok"], r["asked"]), (True, "t"))

    def test_config_refuses_unsafe_homes(self):
        f = self.dir / "c.toml"
        for url in ("http://x/y", "file:///x", "https://me:pw@x/y", "ext::sh", "-x"):
            f.write_text(f'[homes.a]\nurl = "{url}"\n')
            with self.assertRaises(ValueError, msg=url):
                load(f)
        f.write_text('[homes.a]\nurl = "ssh://git@host:2222/me/"\n')
        self.assertEqual(load(f).homes["a"]["url"], "ssh://git@host:2222/me")
