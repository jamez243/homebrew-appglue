"""Daily recheck and phone alerts. Decides what is worth a message; Home Assistant or another webhook delivers it.

A flaw is alerted once, and again only if it becomes urgent. It is recorded as told after the message is accepted,
so a failed send is tried again on the next tick.
"""
import json
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import views
from .store import now, parse

LEVEL = {"act": 2, "soon": 1}
TICK = 60
RETRY = timedelta(hours=1)
FORGET = timedelta(days=30)
LINES = 5


def post(url, message):
    """The address holds a secret, so no error may repeat it."""
    req = urllib.request.Request(url, json.dumps(message).encode(), method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20):
            pass
    except (OSError, ValueError) as e:
        raise OSError(f"The alert address did not accept the message ({getattr(e, 'code', None) or type(e).__name__})") from None


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def flaws(apps):
    """Every flaw worth an alert: key -> (level, app, row, flaw)."""
    out = {}
    for a in apps:
        for r in a["affected"]:
            for f in r["flaws"]:
                level = LEVEL.get(f["rank"], 0)
                key = "|".join((a["name"], r["ecosystem"], r["name"], f["id"]))
                if level and level > out.get(key, (0,))[0]:
                    out[key] = (level, a, r, f)
    return out


def lines(news):
    """One line per package version, worst first, naming the apps, the risk and the way out."""
    groups = {}
    for level, a, r, f in sorted(news, key=lambda x: -x[0]):
        g = groups.setdefault((r["ecosystem"], r["name"], r["version"]), {"level": level, "row": r, "flaw": f, "apps": []})
        if a["title"] not in g["apps"]:
            g["apps"].append(a["title"])
    out = []
    for g in groups.values():
        r, f = g["row"], g["flaw"]
        apps = ", ".join(g["apps"][:3]) + (f" and {len(g['apps']) - 3} more" if len(g["apps"]) > 3 else "")
        danger = "" if f["malicious"] else "Under attack now. " if f["exploited"] else ""
        what = f["risk"] or views.one_line(f["summary"], 120).rstrip(".") + "."
        fix = ("" if f["malicious"] else f"Upgrade to {r['upgrade_to']}." if r["upgrade_to"] else
               f"Best step so far: {r['partial_fix']['version']}." if r.get("partial_fix") else "No fix yet.")
        out.append(f"{r['name']} {r['version']} in {apps}: {danger}{what} {fix}".strip())
    return out


def totals(apps):
    n = {k: sum(a["status"] == k for a in apps) for k in LEVEL}
    return f"{plural(n['act'], 'app')} to fix now, {n['soon']} to fix soon, {len(apps)} watched."


class Watcher:
    """Rechecks once a day and sends alerts. Runs only on the always-on portal."""

    def __init__(self, store, checker, settings, send=post, clock=lambda: datetime.now().astimezone()):
        self.store, self.checker, self.send, self.clock = store, checker, send, clock
        self.settings, self.lock, self.tried = settings, threading.Lock(), None
        self.fixed = bool(settings.get("alert_url"))  # set in appglue.toml, so not on the site
        self.reload()

    def reload(self):
        """appglue.toml comes first, then what was set on the site."""
        def pick(key, default=""):
            return self.settings.get(key) or self.store.get(key) or default
        self.url, self.link = pick("alert_url"), pick("url")
        self.stale_days, self.check_at = int(pick("stale_days", 3)), pick("check_at", self.settings.get("default_check_at", ""))
        self.hour, self.minute = map(int, self.check_at.split(":")) if self.check_at else (0, 0)

    def start(self):
        def loop():
            while True:
                try:
                    self.tick()
                except Exception as e:  # the loop must outlive any one failure; Settings shows it
                    self.store.set("alert_error", json.dumps({"at": now(), "text": f"{type(e).__name__}: {e}"[:300]}))
                pause.wait(TICK)
        pause = threading.Event()
        threading.Thread(target=loop, daemon=True, name="watcher").start()

    def slot(self):
        """The latest moment a daily check was due."""
        t = self.clock()
        due = t.replace(hour=self.hour, minute=self.minute, second=0, microsecond=0)
        return due if due <= t else due - timedelta(days=1)

    def tick(self):
        with self.lock:
            inventory, found = self.store.results()
            if not inventory:
                return
            if self.check_at and not self.checker.busy and (not found or parse(found["checked_at"]) < self.slot()) \
                    and (not self.tried or self.clock() - self.tried >= RETRY):
                self.tried = self.clock()
                self.checker.start()
                return
            if self.url and found and not self.checker.busy:
                self.tell(inventory, found)

    def deliver(self, kind, title, message, level="normal"):
        try:
            self.send(self.url, {"type": kind, "title": title, "message": message, "level": level, "url": self.link})
        except OSError as e:
            self.store.set("alert_error", json.dumps({"at": now(), "text": str(e)}))
            return False
        self.store.set("alert_error", None)
        self.store.set("alert_sent", json.dumps({"at": now(), "title": title}))
        return True

    def tell(self, inventory, found):
        apps = views.build(inventory, found, self.store.dismissals(), labels=self.store.labels(), reach=self.store.reach())
        self.tell_flaws(apps)
        self.tell_trouble(inventory, found)
        self.tell_sync()
        self.tell_week(apps, inventory, found)

    def tell_flaws(self, apps):
        current = flaws(apps)
        told = self.store.get("alerted")
        stamp = now()
        if told is None:  # the first run: one message, not hundreds
            if self.deliver("summary", "AppGlue is watching your apps", totals(apps) + " From now on you hear only about changes."):
                self.store.set("alerted", json.dumps({k: [v[0], stamp] for k, v in current.items()}))
            return
        told = json.loads(told)
        news = {k: v for k, v in current.items() if v[0] > told.get(k, (0,))[0]}
        if news:
            text = lines(news.values())
            urgent = any(v[0] == 2 for v in news.values())
            title = ("Act now: " if urgent else "Fix soon: ") + plural(len(text), "unsafe package")
            more = [f"And {len(text) - LINES} more."] if len(text) > LINES else []
            if not self.deliver("flaw", title, "\n".join(text[:LINES] + more), "urgent" if urgent else "normal"):
                return
        # A flaw keeps its highest level while it is present, and is forgotten once it has been gone a while.
        cutoff = datetime.now(timezone.utc) - FORGET
        keep = {k: v for k, v in told.items() if k not in current and parse(v[1]) > cutoff}
        keep |= {k: [max(v[0], told.get(k, (0,))[0]), stamp[:10]] for k, v in current.items()}
        if keep != told:
            self.store.set("alerted", json.dumps(keep))

    def once(self, key, value, *message):
        """Send a message once for each distinct value."""
        if self.store.get(key) != value and self.deliver(*message):
            self.store.set(key, value)

    def tell_trouble(self, inventory, found):
        for c in inventory["computers"]:
            old = views.days_old(c["scanned_at"])
            if old >= self.stale_days:
                self.once(f"told_stale:{c['id']}", c["scanned_at"], "trouble", "AppGlue scan is out of date",
                          f"The last scan of {c['name']} arrived {plural(old, 'day')} ago. New or changed apps there are not being checked. "
                          "Is it on, and is its daily scan working?")
        old = views.days_old(found["checked_at"])
        if self.check_at and old >= 2:
            self.once("told_unchecked", found["checked_at"], "trouble", "AppGlue cannot check for flaws",
                      f"The last good check was {plural(old, 'day')} ago. New flaws may be missed. Open the portal to see why.")

    def tell_sync(self):
        """Once for each copy that starts to fail; again only after it has worked in between."""
        bad = {f"{computer}|{repo}|{home}": (p["name"], r) for (computer, repo), p in self.store.sync_plan().items()
               for home, r in p["results"].items() if not r["ok"]}
        told = json.loads(self.store.get("told_sync") or "[]")
        news = [v for k, v in sorted(bad.items()) if k not in told]
        if news and not self.deliver("trouble", f"Code sync stopped for {plural(len(news), 'repo')}", "\n".join(
                f"{name}: {views.one_line(r['text'], 160)}" for name, r in news[:LINES])):
            return
        if sorted(bad) != told:
            self.store.set("told_sync", json.dumps(sorted(bad)))

    def tell_week(self, apps, inventory, found):
        """Every Monday. If it does not come, something is broken."""
        slot = self.slot()
        week = "{}-{}".format(*slot.isocalendar()[:2])
        if not self.check_at or parse(found["checked_at"]) < slot:
            return
        if self.store.get("told_week") is None:
            self.store.set("told_week", week)  # the first message has just been sent
            return
        self.once("told_week", week, "summary", "AppGlue weekly summary",
                  f"{totals(apps)} Scanned {views.ago(inventory['scanned_at'])}, checked {views.ago(found['checked_at'])}.")

    def test(self):
        return self.deliver("test", "AppGlue test", "Phone alerts work.")

    def state(self):
        return {"on": bool(self.url), "fixed": self.fixed, "to": urlsplit(self.url).hostname or "" if self.url else "", "check_at": self.check_at, "stale_days": self.stale_days,
                "sent": json.loads(self.store.get("alert_sent") or "null"),
                "error": json.loads(self.store.get("alert_error") or "null")}
