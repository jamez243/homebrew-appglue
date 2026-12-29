"""The part that runs where the code is: fetch settings from the site, scan, and copy commits.

The site can ask for a new folder or a new code home, but on another computer nothing happens until it is approved there.
When the site runs on this same computer, signing in is the approval.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, inventory, settings, sync
from .config import Config, norm

EVERY = timedelta(hours=23)  # a scan once a day, whenever the computer is on
NOT_HERE = "Waiting for approval on that computer. Run: appglue approve"


def save(path, data):
    """Write whole or not at all, so a crash cannot leave half a file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.touch(mode=0o600)  # some of these hold a token
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False), "utf-8")
    os.replace(tmp, path)


def read(path, default):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except FileNotFoundError:
        return default


class Busy(Exception):
    pass


@contextlib.contextmanager
def alone(data_dir, wait=0):
    """One helper at a time. The lock goes away with the program that holds it."""
    data_dir.mkdir(parents=True, exist_ok=True)
    with open(data_dir / "helper.lock", "a+b") as f:
        end = time.monotonic() + wait
        while True:
            try:
                if sys.platform == "win32":
                    import msvcrt
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= end:
                    raise Busy("Another AppGlue scan or sync is running.") from None
                time.sleep(1)
        yield  # closing the file lets go of the lock


# ---- approval, kept only on this computer

def approvals(cfg):
    """The first time, everything in this computer's own appglue.toml counts as approved."""
    file = cfg.data_dir / "approved.json"
    got = read(file, None)
    if got is None:
        got = {"roots": [str(p) for p, _ in cfg.roots],
               "homes": {k: {x: str(h[x]) for x in ("url", "key_file", "known_hosts_file") if h.get(x)} for k, h in cfg.homes.items()}}
        save(file, got)
    return got


def inside(path, roots):
    """Is path one of the approved folders, or in one? Links are followed first, so a link cannot lead out."""
    try:
        here = Path(path).resolve()
        return any(here == r or r in here.parents for r in (Path(x).resolve() for x in roots))
    except OSError:
        return False


def apply(cfg, doc, approved, local=False):
    """The settings this computer will act on, and what still waits for approval."""
    roots, waiting = [], []
    for r in doc["roots"]:
        if local or inside(r["path"], approved["roots"]):
            roots.append((Path(r["path"]), r["kind"]))
        else:
            waiting.append(r["path"])
    homes, homes_waiting = {}, []
    for key, h in doc["homes"].items():
        ok = approved["homes"].get(key)
        if ok and ok["url"] == h["url"]:
            homes[key] = {**h, **ok}
        else:
            homes_waiting.append(key)
    apps = {n: {k: v for k, v in a.items() if k != "hidden"} for n, a in cfg.apps.items()}  # now under "left out"
    return (Config(roots, doc["hide"], [*cfg.private_packages, *doc["private_packages"]], {n: a for n, a in apps.items() if a}, cfg.data_dir,
                   cfg.portal, homes, doc["leave_out"], waiting), waiting, homes_waiting)


def first_settings(cfg):
    """What appglue.toml says, in the form the site keeps."""
    hidden = [str(t[0]) for n, t in inventory.named(inventory.discover(cfg)[0]) if cfg.apps.get(n, {}).get("hidden")]
    return settings.clean({
        "roots": [{"path": os.path.abspath(p), "kind": k} for p, k in cfg.roots], "hide": [x for x in cfg.hide if not re.search(r"[\\/]", x)], "leave_out": hidden,
        "private_packages": cfg.private_packages,
        "homes": {k: {"label": h["label"], "url": h["url"], "web": h["web"], "creates_repos": h.get("creates_repos", False)} for k, h in cfg.homes.items()}})


def saved(cfg):
    """The last settings from the site, or appglue.toml if there never were any."""
    doc = read(cfg.data_dir / "settings.json", None)
    if not doc:
        return cfg
    return apply(cfg, settings.clean(doc["settings"]), approvals(cfg), doc.get("local", False))[0]


# ---- signing in to Git servers

def tool(name):
    """ssh-keygen and ssh-keyscan come with OpenSSH, and with Git for Windows."""
    if found := shutil.which(name):
        return found
    if git := shutil.which("git"):
        for up in Path(git).resolve().parents:
            if (up / "usr/bin" / f"{name}.exe").is_file():
                return str(up / "usr/bin" / f"{name}.exe")
    raise sync.Problem(f"{name} is missing. Install OpenSSH or Git.")


def own_key(data_dir):
    """This computer's key for code homes. Returns (private key file, public text)."""
    file = data_dir / "ssh" / "id_ed25519"
    if not file.is_file():
        file.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            file.parent.chmod(0o700)
        r = subprocess.run([tool("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "appglue", "-f", str(file)], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60, creationflags=inventory.NO_WINDOW)
        if r.returncode:
            raise sync.Problem(f"Could not make a key: {sync.safe_text(r.stderr)}")
    return file, file.with_name("id_ed25519.pub").read_text("utf-8").strip()


def server_key(url):
    """Ask an ssh server for its key. Returns (known_hosts line, fingerprint)."""
    at = urlsplit(url)
    r = subprocess.run([tool("ssh-keyscan"), "-T", "8", "-p", str(at.port or 22), "--", at.hostname] if sys.platform != "win32" else
                       [tool("ssh-keyscan"), "-T", "8", "-p", str(at.port or 22), at.hostname],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=40, creationflags=inventory.NO_WINDOW)
    keys = {}
    for line in r.stdout.splitlines():
        m = re.fullmatch(r"\S+ (ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) ([A-Za-z0-9+/=]+)", line.strip())
        if m:
            keys[m[1]] = m[2]
    for kind in ("ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"):
        if kind in keys:
            host = at.hostname if (at.port or 22) == 22 else f"[{at.hostname}]:{at.port}"
            print_ = base64.b64encode(hashlib.sha256(base64.b64decode(keys[kind])).digest()).decode().rstrip("=")
            return f"{host} {kind} {keys[kind]}\n", f"SHA256:{print_}"
    raise sync.Problem("The server did not answer. Check the address and the port.")


def approve_home(cfg, key, h, line=None):
    """Record that this computer may send code to this address."""
    ok = {"url": h["url"]}
    if h["url"].startswith("ssh:"):
        hosts = cfg.data_dir / "ssh" / f"known_hosts_{key}"
        ok.update(key_file=str(own_key(cfg.data_dir)[0]), known_hosts_file=str(hosts))
        hosts.write_text(line, "utf-8", newline="\n")
    got = approvals(cfg)
    got["homes"][key] = ok
    save(cfg.data_dir / "approved.json", got)


def try_home(home):
    """Can this computer sign in there? Reads only; nothing is sent."""
    r = sync.git(["ls-remote", "--heads", f"{home['url']}/appglue-connection-test.git"], home=home, timeout=60)
    if r.returncode == 0:
        return True, "Connected"
    if re.search(r"(?i)permission denied", r.stderr):
        return False, "The server does not know this computer's key yet. Add the key below to your account there."
    if re.search(r"(?i)host key verification failed|identification has changed", r.stderr):
        return False, "The server shows a different key than the one you trusted. If you changed the server, remove this code home and add it again."
    if re.search(r"(?i)could not read username|authentication failed|terminal prompts disabled", r.stderr):
        return False, "Git has no sign-in for this address on that computer. Sign in there once with git, or use an ssh:// address."
    if re.search(sync.NO_REPO, r.stderr) and not re.search(r"(?i)hostname|resolve|command", r.stderr):
        return True, "Connected"  # it let us in far enough to say that the made-up repo is not there
    return False, f"Could not connect: {sync.safe_text(r.stderr)}"


# ---- the site, near or far

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None  # a redirect would carry the token to another address


NO_REDIRECT = urllib.request.build_opener(NoRedirect)


class Far:
    """A site on another computer, by token."""
    local = False

    def __init__(self, url, token):
        self.url, self.token = url, token

    def call(self, path, body=None):
        req = urllib.request.Request(self.url + path, None if body is None else json.dumps(body).encode(), headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        try:
            with NO_REDIRECT.open(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                said = e.read(300).decode(errors="replace")
            except OSError:  # the portal hung up on the rest of the upload
                said = e.reason
            raise OSError(f"{self.url} answered {e.code}: {said}") from None

    def fetch(self):
        return self.call("/api/helper")

    def adopt(self, doc):
        self.call("/api/helper", {"adopt": doc})

    def state(self, **what):
        self.call("/api/helper", {"state": {"app": __version__, **what}})

    def scan(self, inv):
        return self.call("/api/inventory", inv)

    def synced(self, results):
        self.call("/api/sync", {"results": results})


def check_link(cfg, url=None):
    """The site's address and this computer's token."""
    url = (url or cfg.portal.get("url", "")).rstrip("/")
    token = os.environ.get("APPGLUE_TOKEN", "").strip()
    file = cfg.portal.get("token_file")
    if not token and file and Path(file).is_file():
        token = Path(file).read_text("utf-8-sig").strip()
    if not cfg.portal.get("token_file") and not token:
        got = read(cfg.data_dir / "link.json", {})
        url, token = url if url == got.get("url") else got.get("url", url), got.get("token", "")
    return Far(url, token) if url and token else None


class Helper:
    def __init__(self, cfg, link, say=lambda t: None):
        self.cfg, self.link, self.say = cfg, link, say

    def get(self):
        """Fetch the settings, handing over appglue.toml the first time. Returns (settings to act on, what the site said)."""
        got = self.link.fetch()
        before = read(self.cfg.data_dir / "settings.json", None)
        if not got["version"] and (before or self.cfg.roots):
            self.link.adopt(before["settings"] if before else first_settings(self.cfg))
            self.say("Handed this computer's settings to the site. Change them there from now on.")
            got = self.link.fetch()
        doc = settings.clean(got["settings"])
        if got["version"]:
            save(self.cfg.data_dir / "settings.json", {"version": got["version"], "local": self.link.local, "settings": doc})
        approved = approvals(self.cfg)
        # An approval ends when its code home is removed or gets another address.
        keep = {k: a for k, a in approved["homes"].items() if doc["homes"].get(k, {}).get("url") == a["url"]}
        if got["version"] and keep != approved["homes"]:
            approved["homes"] = keep
            save(self.cfg.data_dir / "approved.json", approved)
        return doc, got

    def look_at_homes(self, doc, got):
        """Learn server keys, trust them where that is allowed, and run the tests that were asked for."""
        tests, done, asked = {}, {}, got["asked"]
        old = got["state"].get("tests", {})
        for key, h in doc["homes"].items():
            want = asked.get(f"test:{key}")
            ok = approvals(self.cfg)["homes"].get(key)
            fresh = old.get(key, {}).get("url") != h["url"]
            settled = ok and old.get(key, {}).get("text") == NOT_HERE or self.link.local and not ok and h["trust"]
            if not (want or fresh or settled):
                tests[key] = old[key]
                continue
            result = {"ok": False, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "url": h["url"], "trust": ""}
            try:
                if not ok:
                    line = ""
                    if h["url"].startswith("ssh:"):
                        line, result["trust"] = server_key(h["url"])
                    if self.link.local and result["trust"] == h["trust"]:
                        approve_home(self.cfg, key, h, line)
                        ok = approvals(self.cfg)["homes"][key]
                    elif self.link.local:
                        result["text"] = "Check that this is your server's key, then trust it."
                    else:
                        result["text"] = NOT_HERE
                if ok:
                    result["trust"] = ""
                    result["ok"], result["text"] = try_home({**h, **ok})
            except (sync.Problem, OSError, subprocess.SubprocessError) as e:
                result["text"] = sync.safe_text(str(e)) or "The test did not work."
            tests[key] = result
            if want:
                done[f"test:{key}"] = want
        return tests, done

    def visit(self, scan=False, daily=False):
        """One round: settings, homes, a scan if one is due, then the copies. Returns an exit code."""
        doc, got = self.get()
        tests, done = self.look_at_homes(doc, got)
        cfg, roots, homes = apply(self.cfg, doc, approvals(self.cfg), self.link.local)
        key = ""
        if any(h["url"].startswith("ssh:") for h in doc["homes"].values()):
            with contextlib.suppress(sync.Problem, OSError, subprocess.SubprocessError):
                key = own_key(self.cfg.data_dir)[1]
        # The scan depends on these and on nothing else, so a new code home does not start one.
        shape = hashlib.sha256(json.dumps([[str(p), k] for p, k in cfg.roots] + [cfg.hide, cfg.leave_out, cfg.private_packages, roots]).encode()).hexdigest()
        memo_file = self.cfg.data_dir / "helper.json"
        memo = read(memo_file, {})
        last = memo.get("scanned_at")
        old = not last or datetime.now(timezone.utc) - datetime.fromisoformat(last) > EVERY
        want = got["asked"].get("scan")
        state = {"roots": roots, "homes": homes, "tests": tests, "key": key, "done": done}
        inv_file = self.cfg.data_dir / "inventory.json"
        if got["version"] and (scan or want or memo.get("shape") != shape or daily and old):
            self.link.state(**state, busy="Scanning", error="")
            try:
                inv = inventory.build(cfg, self.say)
                if not self.link.local:
                    save(inv_file, inv)
                self.link.scan(inv)
            except Exception as e:
                self.link.state(busy="", error=f"The last scan failed: {type(e).__name__}: {e}"[:500])
                raise
            self.say(f"Sent {len(inv['apps'])} apps.")
            memo = {"shape": shape, "scanned_at": inv["scanned_at"]}
            save(memo_file, memo)
            if want:
                done["scan"] = want
            daily = daily or scan or old
        else:
            inv = None
            daily = False
        self.link.state(**state, busy="", error="", version=got["version"])
        jobs = [j for j in got["repos"] if j["asked"] or (daily and j["daily"])]
        if not jobs:
            return 0
        inv = inv or self.link.last_scan() if self.link.local else inv or read(inv_file, {"apps": []})
        results = sync.run(cfg, inv, jobs, self.say)
        self.link.synced(results)
        return 0 if all(r["ok"] for r in results) else 3
