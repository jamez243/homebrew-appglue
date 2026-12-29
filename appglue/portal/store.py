"""SQLite storage. Scans and results are kept whole; the newest of each is what the pages show.

Each computer has its own settings, its own scans and its own token. Pages see all computers joined together.
"""
import hashlib
import hmac
import json
import re
import secrets
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import settings
from ..report import PURL
from ..sync import MOST, place

KEEP = 30
LOCAL = "local"  # the computer the portal itself runs on
SESSION_DAYS = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, stamp TEXT NOT NULL, body TEXT NOT NULL,
    computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS computers (id TEXT PRIMARY KEY, name TEXT NOT NULL, created TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0,
    settings TEXT, state TEXT NOT NULL DEFAULT '{}', asked TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
    created TEXT NOT NULL, last_used TEXT, computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS dismissals (id INTEGER PRIMARY KEY, app TEXT NOT NULL, ecosystem TEXT NOT NULL,
    package TEXT NOT NULL, ids TEXT NOT NULL, reason TEXT NOT NULL, expires TEXT NOT NULL, created TEXT NOT NULL,
    was_exploited INTEGER NOT NULL, computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sync (computer TEXT NOT NULL, repo TEXT NOT NULL, name TEXT NOT NULL, homes TEXT NOT NULL, daily INTEGER NOT NULL,
    asked TEXT, allowed TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (computer, repo));
CREATE TABLE IF NOT EXISTS sync_results (computer TEXT NOT NULL, repo TEXT NOT NULL, home TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (computer, repo, home));
CREATE TABLE IF NOT EXISTS labels (computer TEXT NOT NULL, path TEXT NOT NULL, title TEXT NOT NULL, agents TEXT NOT NULL,
    PRIMARY KEY (computer, path));
CREATE TABLE IF NOT EXISTS notes (computer TEXT NOT NULL, path TEXT NOT NULL, does TEXT NOT NULL, touches TEXT NOT NULL,
    PRIMARY KEY (computer, path));
CREATE TABLE IF NOT EXISTS reach (computer TEXT NOT NULL, path TEXT NOT NULL, exposure TEXT NOT NULL, PRIMARY KEY (computer, path));
"""
VERSION = 2


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def _scrypt(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._cache, self._lock = {}, threading.Lock()
        with self.db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            old = db.execute("SELECT 1 FROM sqlite_master WHERE name = 'docs'").fetchone() and db.execute("PRAGMA user_version").fetchone()[0] < 2
        if old:
            self._to_version_2()
        with self.db() as db:
            db.executescript(SCHEMA)
            db.execute(f"PRAGMA user_version = {VERSION}")

    def _to_version_2(self):
        """Version 1 knew one computer. Give everything in it to the one that sent the last scan."""
        with self.db() as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shutil.copy2(self.path, self.path.with_name(self.path.name + ".before-v2"))
        con = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        con.row_factory = sqlite3.Row
        try:
            con.execute("BEGIN IMMEDIATE")  # all of it or none of it
            have = {r["name"] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            moved = [t for t in ("sync", "sync_results", "labels") if t in have]
            for t in moved:
                con.execute(f"ALTER TABLE {t} RENAME TO old_{t}")
            for t in ("docs", "tokens", "dismissals"):
                con.execute(f"ALTER TABLE {t} ADD COLUMN computer TEXT NOT NULL DEFAULT ''")
            for statement in SCHEMA.split(";"):
                con.execute(statement)
            tokens = con.execute("SELECT id, name, created FROM tokens ORDER BY COALESCE(last_used, '') DESC, id").fetchall()
            for t in tokens:
                con.execute("INSERT INTO computers (id, name, created) VALUES (?, ?, ?)", (f"c{t['id']}", t["name"], t["created"]))
                con.execute("UPDATE tokens SET computer = ? WHERE id = ?", (f"c{t['id']}", t["id"]))
            owner = f"c{tokens[0]['id']}" if tokens else LOCAL
            if not tokens:
                con.execute("INSERT INTO computers (id, name, created) VALUES (?, 'This computer', ?)", (LOCAL, now()))
            con.execute("UPDATE docs SET computer = ? WHERE kind = 'inventory'", (owner,))
            con.execute("UPDATE dismissals SET computer = ?", (owner,))
            for t, columns in (("sync", "repo, name, homes, daily, asked, allowed"), ("sync_results", "repo, home, body"), ("labels", "path, title, agents")):
                if t in moved:
                    con.execute(f"INSERT INTO {t} (computer, {columns}) SELECT ?, {columns} FROM old_{t}", (owner,))
                    con.execute(f"DROP TABLE old_{t}")
            con.execute("PRAGMA user_version = 2")
            con.execute("COMMIT")
        finally:
            con.close()

    @contextmanager
    def db(self):
        con = sqlite3.connect(self.path, timeout=15)
        con.row_factory = sqlite3.Row
        try:
            with con:
                yield con
        finally:
            con.close()

    # ---- scans ("inventory") and results ("findings")

    def add(self, kind, stamp, body, computer=LOCAL):
        computer = computer if kind == "inventory" else ""
        with self.db() as db:
            db.execute("INSERT INTO docs (kind, stamp, body, computer) VALUES (?, ?, ?, ?)", (kind, stamp, json.dumps(body), computer))
            db.execute("DELETE FROM docs WHERE kind = ? AND computer = ? AND id NOT IN "
                       "(SELECT id FROM docs WHERE kind = ? AND computer = ? ORDER BY id DESC LIMIT ?)", (kind, computer, kind, computer, KEEP))
        if computer == LOCAL:
            self.local()

    def _doc(self, db, kind, computer):
        """The newest document, read once. The caller holds the lock."""
        row = db.execute("SELECT id FROM docs WHERE kind = ? AND computer = ? ORDER BY id DESC LIMIT 1", (kind, computer)).fetchone()
        if not row:
            return None, None
        if self._cache.get((kind, computer), (None,))[0] != row["id"]:
            body = db.execute("SELECT body FROM docs WHERE id = ?", (row["id"],)).fetchone()["body"]
            self._cache[(kind, computer)] = (row["id"], json.loads(body))
        return self._cache[(kind, computer)]

    def latest(self, kind, computer=None):
        """The newest scan or result. Without a computer, the scans of all of them are joined."""
        with self.db() as db, self._lock:
            if kind != "inventory" or computer:
                return self._doc(db, kind, computer or "")[1]
            known = db.execute("SELECT id, name, version, settings FROM computers ORDER BY created, id").fetchall()
            docs = [(c, *self._doc(db, kind, c["id"])) for c in known]
            docs = [(c, n, doc) for c, n, doc in docs if doc]
            if not docs:
                return None
            stamp = [(c["id"], c["name"], c["version"], n) for c, n, _ in docs]
            if self._cache.get("joined", (None,))[0] != stamp:
                self._cache["joined"] = (stamp, join([(c["id"], c["name"], json.loads(c["settings"]) if c["settings"] else None, doc) for c, _, doc in docs]))
            return self._cache["joined"][1]

    def results(self):
        """The joined scan and the last check, without apps the owner has just left out or removed."""
        inventory, findings = self.latest("inventory"), self.latest("findings")
        if inventory and findings:
            gone, here = {a["name"] for a in inventory["left_out"]}, {a["name"]: a for a in inventory["apps"]}
            findings = {**findings, "apps": [{**a, **{k: here[a["name"]][k] for k in ("computer", "own", "computer_name") if a["name"] in here}}
                                             for a in findings["apps"] if a["name"] not in gone]}
        return inventory, findings

    # ---- computers and their settings

    def local(self, name="This computer"):
        with self.db() as db:
            db.execute("INSERT OR IGNORE INTO computers (id, name, created) VALUES (?, ?, ?)", (LOCAL, name, now()))
        return LOCAL

    def computers(self):
        with self.db() as db:
            rows = db.execute("SELECT c.*, (SELECT MAX(last_used) FROM tokens t WHERE t.computer = c.id) AS seen, "
                              "(SELECT COUNT(*) FROM tokens t WHERE t.computer = c.id) AS tokens FROM computers c ORDER BY created, id").fetchall()
        return [{**dict(r), "settings": json.loads(r["settings"]) if r["settings"] else None, "state": json.loads(r["state"]),
                 "asked": json.loads(r["asked"]), "local": r["id"] == LOCAL} for r in rows]

    def computer(self, cid):
        return next((c for c in self.computers() if c["id"] == cid), None)

    def for_helper(self, cid):
        """Everything a computer needs to do its work, and nothing about the others."""
        c = self.computer(cid)
        return {"version": c["version"], "settings": c["settings"] or settings.EMPTY, "asked": c["asked"], "state": {"tests": c["state"].get("tests", {})},
                "repos": [{k: p[k] for k in ("repo", "name", "homes", "daily", "asked", "allowed")} for p in self.sync_plan(cid).values()]}

    def change(self, cid, edit, first=False):
        """Apply edit(settings) and store the result as a new version. With first, only if there are none yet."""
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")  # two changes at once must not lose one
            row = db.execute("SELECT version, settings FROM computers WHERE id = ?", (cid,)).fetchone()
            if not row or first and row["version"]:
                return False
            old = json.loads(row["settings"]) if row["settings"] else json.loads(json.dumps(settings.EMPTY))
            new = settings.clean(edit(json.loads(json.dumps(old))))
            if first or new != old or not row["version"]:
                db.execute("UPDATE computers SET settings = ?, version = version + 1 WHERE id = ?", (json.dumps(new), cid))
        return True

    def ask(self, cid, what, value=None):
        """Ask a computer to do something at its next visit: 'scan', or 'test:<home>'."""
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT asked FROM computers WHERE id = ?", (cid,)).fetchone()
            if row:
                asked = {**json.loads(row["asked"]), what: value or datetime.now(timezone.utc).isoformat()}
                db.execute("UPDATE computers SET asked = ? WHERE id = ?", (json.dumps(asked), cid))

    def add_state(self, cid, state):
        """What a computer says about itself. Requests it has answered are cleared, unless pressed again since."""
        done = state.pop("done")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state, asked FROM computers WHERE id = ?", (cid,)).fetchone()
            if row:
                asked = {k: v for k, v in json.loads(row["asked"]).items() if done.get(k) != v}
                db.execute("UPDATE computers SET state = ?, asked = ? WHERE id = ?",
                           (json.dumps({**json.loads(row["state"]), **state, "at": now()}), json.dumps(asked), cid))

    def remove_computer(self, cid):
        with self.db() as db:
            for table in ("docs", "tokens", "dismissals", "sync", "sync_results", "labels", "notes", "reach"):
                db.execute(f"DELETE FROM {table} WHERE computer = ?", (cid,))
            db.execute("DELETE FROM computers WHERE id = ?", (cid,))

    def rename_computer(self, cid, name):
        with self.db() as db:
            db.execute("UPDATE computers SET name = ? WHERE id = ?", (name, cid))

    def import_local(self, folder):
        """Pick up newer files written by 'appglue run' on this machine."""
        for kind, field in (("inventory", "scanned_at"), ("findings", "checked_at")):
            file = Path(folder) / f"{kind}.json"
            try:
                mtime = str(file.stat().st_mtime_ns)
                if self.get(f"mtime:{kind}") == mtime:
                    continue
                body = json.loads(file.read_text("utf-8"))
                old = self.latest(kind, LOCAL if kind == "inventory" else None)
                if not old or parse(body[field]) > parse(old[field]):
                    self.add(kind, body[field], body)
                self.set(f"mtime:{kind}", mtime)
            except (OSError, ValueError, KeyError):
                continue

    # ---- small settings

    def get(self, key):
        with self.db() as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set(self, key, value):
        with self.db() as db:
            if value is None:
                db.execute("DELETE FROM settings WHERE key = ?", (key,))
            else:
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (key, value))

    # ---- sign-in

    def has_password(self):
        return self.get("password") is not None

    def set_password(self, password):
        salt = secrets.token_bytes(16)
        self.set("password", f"{salt.hex()}:{_scrypt(password, salt)}")
        with self.db() as db:
            db.execute("DELETE FROM sessions")

    def clear_password(self):
        self.set("password", None)
        with self.db() as db:
            db.execute("DELETE FROM sessions")

    def password_ok(self, password):
        salt, _, want = (self.get("password") or ":").partition(":")
        got = _scrypt(password, bytes.fromhex(salt) or b"none")
        return bool(want) and hmac.compare_digest(got, want)

    def new_session(self):
        secret = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).isoformat(timespec="seconds")
        with self.db() as db:
            db.execute("DELETE FROM sessions WHERE expires < ?", (now(),))
            db.execute("INSERT INTO sessions VALUES (?, ?)", (digest(secret), expires))
        return secret

    def session_ok(self, secret):
        if not secret:
            return False
        with self.db() as db:
            return db.execute("SELECT 1 FROM sessions WHERE hash = ? AND expires > ?",
                              (digest(secret), now())).fetchone() is not None

    def end_session(self, secret):
        with self.db() as db:
            db.execute("DELETE FROM sessions WHERE hash = ?", (digest(secret),))

    # ---- collector tokens: they can send a scan, read what to sync, and report how it went

    def new_token(self, name, computer=None):
        """A token for a new computer, or a fresh one for a computer that lost its own. The old one stops working."""
        secret = "agc_" + secrets.token_urlsafe(32)
        with self.db() as db:
            if computer:
                db.execute("DELETE FROM tokens WHERE computer = ?", (computer,))
            else:
                computer = "c" + secrets.token_hex(6)
                db.execute("INSERT INTO computers (id, name, created) VALUES (?, ?, ?)", (computer, name, now()))
            db.execute("INSERT INTO tokens (name, hash, created, computer) VALUES (?, ?, ?, ?)", (name, digest(secret), now(), computer))
        return secret

    def token_ok(self, secret):
        """The computer this token belongs to, or None."""
        with self.db() as db:
            db.execute("UPDATE tokens SET last_used = ? WHERE hash = ?", (now(), digest(secret)))
            row = db.execute("SELECT computer FROM tokens WHERE hash = ?", (digest(secret),)).fetchone()
        return row["computer"] if row else None

    # ---- code homes: what to sync, and how it went

    def sync_plan(self, computer=None):
        """(computer, repo) -> what to copy where."""
        with self.db() as db:
            plan = {(r["computer"], r["repo"]): {**dict(r), "homes": json.loads(r["homes"]), "allowed": json.loads(r["allowed"]),
                                "daily": bool(r["daily"]), "results": {}} for r in db.execute("SELECT * FROM sync") if computer in (None, r["computer"])}
            for r in db.execute("SELECT * FROM sync_results"):
                k = (r["computer"], r["repo"])
                if k in plan and r["home"] in plan[k]["homes"]:
                    plan[k]["results"][r["home"]] = json.loads(r["body"])
        return plan

    def set_sync(self, computer, repo, name, homes, daily):
        at = (computer, repo)
        with self.db() as db:
            old = db.execute("SELECT name FROM sync WHERE computer = ? AND repo = ?", at).fetchone()
            if old and old["name"] != name or not homes:
                db.execute("DELETE FROM sync_results WHERE computer = ? AND repo = ?", at)  # they describe another copy
            if homes:
                db.execute("INSERT INTO sync (computer, repo, name, homes, daily) VALUES (?, ?, ?, ?, ?) ON CONFLICT (computer, repo) DO UPDATE SET "
                           "name = excluded.name, homes = excluded.homes, daily = excluded.daily", (*at, name, json.dumps(homes), int(daily)))
            else:
                db.execute("DELETE FROM sync WHERE computer = ? AND repo = ?", at)

    def ask_sync(self, computer, repo):
        with self.db() as db:
            db.execute("UPDATE sync SET asked = ? WHERE computer = ? AND repo = ?", (datetime.now(timezone.utc).isoformat(), computer, repo))

    def allow_findings(self, computer, repo, home, at):
        """Accept the findings the owner has just looked at, and no others."""
        with self.db() as db:
            row = db.execute("SELECT allowed FROM sync WHERE computer = ? AND repo = ?", (computer, repo)).fetchone()
            got = db.execute("SELECT body FROM sync_results WHERE computer = ? AND repo = ? AND home = ?", (computer, repo, home)).fetchone()
            if not row or not got or json.loads(got["body"])["at"] != at:
                return False
            allowed = sorted({*json.loads(row["allowed"]), *(place(f) for f in json.loads(got["body"])["findings"])})
            db.execute("UPDATE sync SET allowed = ? WHERE computer = ? AND repo = ?", (json.dumps(allowed), computer, repo))
        return True

    def add_sync_results(self, computer, results):
        with self.db() as db:
            for r in results:
                at = (computer, r["repo"])
                if db.execute("SELECT 1 FROM sync WHERE computer = ? AND repo = ?", at).fetchone():
                    db.execute("INSERT OR REPLACE INTO sync_results VALUES (?, ?, ?, ?)", (*at, r["home"], json.dumps(r)))
                    # A press of "Sync now" while this one ran stays open.
                    db.execute("UPDATE sync SET asked = NULL WHERE computer = ? AND repo = ? AND asked = ?", (*at, r["asked"]))

    def forget_home(self, computer, key):
        """A removed code home must not come back to life if another one later gets its name."""
        for (_, repo), p in self.sync_plan(computer).items():
            if key in p["homes"]:
                self.set_sync(computer, repo, p["name"], [h for h in p["homes"] if h != key], p["daily"])
        with self.db() as db:
            db.execute("DELETE FROM sync_results WHERE computer = ? AND home = ?", (computer, key))

    # ---- the owner's own words for an app, kept by folder because a scan may rename an app

    def labels(self):
        with self.db() as db:
            return {(r["computer"], r["path"]): {"title": r["title"], "agents": json.loads(r["agents"])} for r in db.execute("SELECT * FROM labels")}

    def set_label(self, computer, path, title, agents):
        """An empty title or list means: use what the scan found."""
        with self.db() as db:
            if title or agents:
                db.execute("INSERT OR REPLACE INTO labels VALUES (?, ?, ?, ?)", (computer, path, title, json.dumps(agents)))
            else:
                db.execute("DELETE FROM labels WHERE computer = ? AND path = ?", (computer, path))

    def notes(self):
        with self.db() as db:
            return {(r["computer"], r["path"]): {"does": r["does"], "touches": r["touches"]} for r in db.execute("SELECT * FROM notes")}

    def reach(self):
        with self.db() as db:
            return {(r["computer"], r["path"]): r["exposure"] for r in db.execute("SELECT * FROM reach")}

    def set_reach(self, computer, path, exposure):
        """Empty means: use what the scan says."""
        with self.db() as db:
            db.execute("DELETE FROM reach WHERE computer = ? AND path = ?", (computer, path))
            if exposure:
                db.execute("INSERT INTO reach VALUES (?, ?, ?)", (computer, path, exposure))

    def set_notes(self, computer, path, does, touches):
        with self.db() as db:
            if does or touches:
                db.execute("INSERT OR REPLACE INTO notes VALUES (?, ?, ?, ?)", (computer, path, does, touches))
            else:
                db.execute("DELETE FROM notes WHERE computer = ? AND path = ?", (computer, path))

    # ---- "not affected" marks

    def dismiss(self, computer, app, ecosystem, package, ids, reason, expires, was_exploited):
        """app is the name that computer gave it, which stays the same when another computer has an app of that name."""
        with self.db() as db:
            db.execute("INSERT INTO dismissals (computer, app, ecosystem, package, ids, reason, expires, created, was_exploited) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (computer, app, ecosystem, package, json.dumps(ids), reason, expires, now(), int(was_exploited)))

    def undismiss(self, dismissal_id):
        with self.db() as db:
            db.execute("DELETE FROM dismissals WHERE id = ?", (dismissal_id,))

    def dismissals(self):
        with self.db() as db:
            return [{**dict(r), "ids": json.loads(r["ids"])} for r in db.execute("SELECT * FROM dismissals ORDER BY id")]


def join(scans):
    """One list of apps from every computer: [(id, name, settings, scan)]. Later computers give way when names clash."""
    apps, gone, passed, homes, taken = [], [], [], {}, set()
    for cid, called, doc, scan in scans:
        for a in scan["apps"]:
            name = a["name"]
            if name.lower() in taken:
                name = f"{name} ({called})"
            while name.lower() in taken:
                name += " *"
            taken.add(name.lower())
            a = {**a, "name": name, "own": a["name"], "computer": cid, "computer_name": called, "scanned_at": scan["scanned_at"]}
            (gone if doc and settings.left_out(doc, a["path"]) else apps).append(a)
        passed += [{**p, "computer": cid} for p in scan["passed_over"]]
        homes[cid] = [{"key": k, **h} for k, h in doc["homes"].items()] if doc else scan.get("homes", [])
    return {"format": 1, "scanned_at": max((s["scanned_at"] for *_, s in scans), key=parse), "apps": apps, "left_out": gone, "homes": homes,
            "passed_over": passed, "computers": [{"id": c, "name": n, "scanned_at": s["scanned_at"]} for c, n, _, s in scans]}


def parse(stamp):
    t = datetime.fromisoformat(stamp)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


class BadScan(ValueError):
    pass


def text(v, limit=2000, blank=True):
    if not isinstance(v, str) or len(v) > limit or (not blank and not v.strip()) or re.search(r"[\x00-\x08\x0b-\x1f]", v):
        raise BadScan("a text field is missing, too long, or has control characters")
    return v


def many(v, limit, kind=list):
    if not isinstance(v, kind) or len(v) > limit:
        raise BadScan("a list is missing or too long")
    return v


def flag(v):
    if not isinstance(v, bool):
        raise BadScan("a yes/no field is wrong")
    return v


def web_link(v):
    v = text(v)
    return v if re.match(r"https?://[^\s]+$", v) else ""


def clean_state(raw):
    """Rebuild what a computer says about itself from known fields only. Missing parts keep their old value."""
    def test(t):
        many(t, 10, dict)
        return {"ok": flag(t.get("ok")), "text": text(t.get("text"), 600), "at": parse(text(t.get("at"), 60)).isoformat(),
                "trust": text(t.get("trust", ""), 60), "url": text(t.get("url", ""), 500)}

    many(raw, 20, dict)
    out = {"done": {text(k, 60): text(v, 60) for k, v in many(raw.get("done", {}), 50, dict).items()}}
    if "version" in raw:
        if not isinstance(raw["version"], int) or isinstance(raw["version"], bool):
            raise BadScan("a version is wrong")
        out["version"] = raw["version"]
    if "roots" in raw:
        out["roots"] = [text(p) for p in many(raw["roots"], 200)]
    if "homes" in raw:
        out["homes"] = [text(k, 30) for k in many(raw["homes"], 50)]
    if "tests" in raw:
        out["tests"] = {text(k, 30): test(t) for k, t in many(raw["tests"], 50, dict).items()}
    for key, limit in (("key", 1000), ("busy", 60), ("error", 600), ("app", 30)):
        if key in raw:
            out[key] = text(raw[key], limit)
    return out


def clean_results(raw):
    """Rebuild a sync report from known fields only."""
    def finding(f):
        many(f, 10, dict)
        if not isinstance(f.get("line"), int) or isinstance(f["line"], bool):
            raise BadScan("a line number is wrong")
        return {"commit": text(f.get("commit"), 40), "path": text(f.get("path"), 500), "line": f["line"], "kind": text(f.get("kind"), 60)}

    out = []
    for r in many(many(raw, 5, dict).get("results"), 5000):
        many(r, 20, dict)
        parse(text(r.get("at"), 60, False))
        out.append({"repo": text(r.get("repo")), "home": text(r.get("home"), 30), "ok": flag(r.get("ok")), "text": text(r.get("text"), 600),
                    "at": r["at"], "head": text(r["head"], 80) if r.get("head") else None,
                    "asked": text(r["asked"], 60) if r.get("asked") else None,
                    "findings": [finding(f) for f in many(r.get("findings"), MOST)]})
    return out


def clean_inventory(raw):
    """Rebuild an uploaded scan from known fields only. Anything odd rejects the whole upload."""

    def package(p):
        many(p, 40, dict)
        if p.get("ecosystem") not in PURL:
            raise BadScan("unknown package type")
        name, version = text(p.get("name"), 300, False), text(p.get("version"), 200, False)
        if re.search(r"\s", name + version):
            raise BadScan("a package name or version has spaces")
        return {"ecosystem": p["ecosystem"], "name": name, "version": version, "component": text(p.get("component")),
                "public": flag(p.get("public")), "ships": flag(p.get("ships")), "direct": flag(p.get("direct")),
                "via": [text(x, 300) for x in many(p.get("via"), 200)],
                "found_in": [{"kind": text(f.get("kind"), 40), "path": text(f.get("path"))}
                             for f in (many(x, 10, dict) for x in many(p.get("found_in"), 500))]}

    def repo(r):
        many(r, 40, dict)
        n = r.get("uncommitted")
        if n is not None and (not isinstance(n, int) or isinstance(n, bool)):
            raise BadScan("a count is wrong")
        return {"path": text(r.get("path")), "shared": text(r.get("shared", "")), "remote": text(r["remote"]) if r.get("remote") else None, "uncommitted": n,
                "last_commit": text(r["last_commit"], 60) if r.get("last_commit") else None,
                "head": text(r["head"], 80) if r.get("head") else None}

    def one(a):
        many(a, 60, dict)
        return {"name": text(a.get("name"), 200, False), "path": text(a.get("path")), "notes": text(a.get("notes", "")),
                "exposure": text(a.get("exposure", "unknown"), 20),
                "agents": {text(k, 60): [text(w, 60) for w in many(v, 20)]
                           for k, v in many(a.get("agents"), 30, dict).items()},
                "repos": [repo(r) for r in many(a.get("repos"), 200)],
                "hidden_folders": [text(x) for x in many(a.get("hidden_folders"), 5000)],
                "packages": [package(p) for p in many(a.get("packages"), 50000)],
                "gaps": [text(g, 20000) for g in many(a.get("gaps"), 5000)]}

    many(raw, 40, dict)
    try:
        when = parse(text(raw.get("scanned_at"), 60, False))
    except ValueError as e:
        raise BadScan("the scan date is wrong") from e
    if raw.get("format") != 1 or when > datetime.now(timezone.utc) + timedelta(hours=1):
        raise BadScan("unknown format, or a scan date in the future")
    apps = [one(a) for a in many(raw.get("apps"), 2000)]
    if len({a["name"] for a in apps}) != len(apps):
        raise BadScan("two apps share a name")
    homes = [{"key": text(h.get("key"), 30, False), "label": text(h.get("label"), 60, False), "url": text(h.get("url")),
              "web": web_link(h.get("web", ""))} for h in (many(x, 10, dict) for x in many(raw.get("homes", []), 50))]
    return {"format": 1, "scanned_at": raw["scanned_at"], "apps": apps, "homes": homes, "passed_over": [
        {"path": text(p.get("path")), "reason": text(p.get("reason"), 200)}
        for p in (many(x, 10, dict) for x in many(raw.get("passed_over", []), 5000))]}
