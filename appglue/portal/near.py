"""Runs the helper inside the portal, for apps on this same computer."""
import json
import threading

from .. import helper
from .store import LOCAL, clean_inventory, clean_results, clean_state, now

EVERY = 300  # seconds between looks; a press on the site wakes it at once


class Near:
    local = True

    def __init__(self, store, checker):
        self.store, self.checker = store, checker

    def fetch(self):
        return self.store.for_helper(LOCAL)

    def adopt(self, doc):
        self.store.change(LOCAL, lambda _: doc, first=True)

    def state(self, **what):
        self.store.add_state(LOCAL, clean_state(json.loads(json.dumps(what))))

    def scan(self, inv):
        inv = clean_inventory(json.loads(json.dumps(inv)))
        self.store.add("inventory", inv["scanned_at"], inv)
        self.checker.start()

    def synced(self, results):
        self.store.add_sync_results(LOCAL, clean_results({"results": results}))

    def last_scan(self):
        return self.store.latest("inventory", LOCAL) or {"apps": []}


class Runner:
    def __init__(self, cfg, store, checker):
        self.cfg, self.store = cfg, store
        self.helper = helper.Helper(cfg, Near(store, checker))
        self.wake = threading.Event()

    def once(self):
        try:
            with helper.alone(self.cfg.data_dir):
                self.helper.visit(daily=True)
        except helper.Busy:
            pass
        except Exception as e:  # shown on the site; the loop must outlive any one failure
            self.store.add_state(LOCAL, {"done": {}, "busy": "", "error": f"{type(e).__name__}: {e}"[:500], "failed": now()})

    def start(self):
        def loop():
            while True:
                self.wake.clear()
                self.once()
                self.wake.wait(EVERY)
        threading.Thread(target=loop, daemon=True, name="helper").start()
