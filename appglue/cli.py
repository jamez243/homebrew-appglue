import argparse
import contextlib
import getpass
import json
import os
import re
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

from . import config, helper, inventory, match, report, schedule
from .helper import save


def load(path, hint):
    if not path.is_file():
        raise SystemExit(f"{path} is missing. Run '{hint}' first.")
    return json.loads(path.read_text("utf-8"))


def pick(apps, name):
    hits = [a for a in apps if a["name"].lower() == name.lower()] or [a for a in apps if name.lower() in a["name"].lower()]
    if len(hits) != 1:
        raise SystemExit(f"'{name}' matches {', '.join(a['name'] for a in hits) or 'no app'}")
    return hits[0]


NO_LINK = "Connect this computer to a site first: appglue helper connect https://your-site"


def link(cfg, url=None):
    far = helper.check_link(cfg, url)
    if not far:
        raise SystemExit(NO_LINK)
    return far


def visit(cfg, say, **how):
    """One round with the site. Returns an exit code."""
    try:
        with helper.alone(cfg.data_dir, wait=how.pop("wait", 0)):
            return helper.Helper(cfg, link(cfg), say).visit(**how)
    except helper.Busy as e:
        print(e)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"FAILED: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


def logged(cfg, name, work):
    """For scheduled runs: no window is open, so everything goes to a log."""
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    with open(cfg.data_dir / name, "w", encoding="utf-8", buffering=1) as log, \
            contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        print(datetime.now().astimezone().isoformat(timespec="seconds"))
        try:
            return work()
        except (Exception, SystemExit):
            traceback.print_exc()
            return 1


def collect(cfg, say):
    """A scan now, whatever the time of the last one. Tries again for a while: the network may not be up yet."""
    for wait in (30, 120, 300, 0):
        code = visit(cfg, say, scan=True, wait=600)
        if code != 2 or not wait:
            return code
        time.sleep(wait)


def push(cfg, url, inv):
    far = link(cfg, url)
    try:
        far.scan(inv)
    except OSError as e:
        print(f"PUSH FAILED: {e}", file=sys.stderr)
        return 2
    print(f"Sent {len(inv['apps'])} apps to {far.url}.")
    return 0


def yes(question):
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:  # nobody is at the keyboard
        return False


def approve(cfg, say):
    """The owner, sitting at this computer, allows what the site asked for."""
    far = link(cfg)
    with helper.alone(cfg.data_dir, wait=60):
        h = helper.Helper(cfg, far, say)
        doc, _ = h.get()
        _, roots, homes = helper.apply(cfg, doc, helper.approvals(cfg))
        if not roots and not homes:
            print("Nothing is waiting for approval.")
        for path in roots:
            if yes(f"\nThe site asks to scan this folder:\n  {path}\nIt will learn package names and folder paths there, not your code. Allow it?"):
                got = helper.approvals(cfg)
                got["roots"].append(path)
                save(cfg.data_dir / "approved.json", got)
        for key in homes:
            home, line = doc["homes"][key], None
            print(f"\nThe site asks to send code from this computer to {home['label']}:\n  {home['url']}")
            if home["url"].startswith("ssh:"):
                try:
                    line, seen = helper.server_key(home["url"])
                except helper.sync.Problem as e:
                    print(f"  Skipped. {e}")
                    continue
                print(f"  The server's key is {seen}")
            if yes("Is this your own server, and may your code go there?"):
                helper.approve_home(cfg, key, home, line)
        if any(x["url"].startswith("ssh:") and k in helper.approvals(cfg)["homes"] for k, x in doc["homes"].items() if k in homes):
            print(f"\nAdd this key to your account on that server, then press Test on the site:\n{helper.own_key(cfg.data_dir)[1]}")
        return h.visit() if roots or homes else 0


def connect(cfg, url):
    """Remember the site's address and this computer's token."""
    if not re.fullmatch(r"https?://[^\s/@]+(/[^\s@]*)?", url):
        raise SystemExit("Give the address of the site, such as https://appglue.example.lan")
    token = (getpass.getpass("Paste the token from the site (it stays hidden): ") if sys.stdin.isatty() else sys.stdin.readline()).strip()
    far = helper.Far(url.rstrip("/"), token)
    try:
        far.fetch()
    except (OSError, ValueError) as e:
        raise SystemExit(f"That did not work: {e}") from None
    file = cfg.data_dir / "link.json"
    save(file, {"url": far.url, "token": token})
    if sys.platform != "win32":
        file.chmod(0o600)
    print(f"Connected to {far.url}.")
    return 0


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="appglue", description="What are my apps made of, and is any of it unsafe?")
    ap.add_argument("--config", help="settings file; default: appglue.toml here or in the data folder, if there is one")
    ap.add_argument("--data", help="data folder; default: the usual place for app data on this system")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="scan, then check")
    sub.add_parser("scan", help="list what the apps are made of (offline)")
    sub.add_parser("check", help="match the last scan against vulnerability data")
    sub.add_parser("summary", help="show the last results")
    p = sub.add_parser("show", help="show one app in detail")
    p.add_argument("app")
    p.add_argument("--all", action="store_true", help="include low-priority packages")
    p = sub.add_parser("who-uses", help="which apps contain a package?")
    p.add_argument("package")
    p = sub.add_parser("export", help="write a CycloneDX file for one app")
    p.add_argument("app")
    p.add_argument("file", type=Path)
    p = sub.add_parser("push", help="send the last scan to a portal")
    p.add_argument("--url", help="portal address; default comes from [portal] in the config")
    sub.add_parser("collect", help="scan now, send it and run the daily syncs, writing to collect.log in the data folder")
    sub.add_parser("sync", help="fetch settings from the site and do what it asks; scans only if the settings changed")
    sub.add_parser("approve", help="allow new folders and code homes that the site asks for")
    p = sub.add_parser("helper", help="connect this computer to a site on another one")
    helpers = p.add_subparsers(dest="what", required=True)
    helpers.add_parser("connect", help="save the site's address and a token").add_argument("url")
    helpers.add_parser("install", help=f"visit the site every {schedule.MINUTES} minutes and scan once a day")
    helpers.add_parser("remove", help="stop doing that")
    helpers.add_parser("run", help="one visit, as the schedule does it; writes to helper.log")
    p = sub.add_parser("new-token", help="on the portal's computer: create a collector token and print it")
    p.add_argument("name")
    for name, what in (("start", "run the site, and scan the apps on this computer"), ("portal", "run only the site; other computers send their scans")):
        p = sub.add_parser(name, help=what)
        p.add_argument("--host", default="127.0.0.1", help="0.0.0.0 lets other computers in; do that only behind https or on a network you trust")
        p.add_argument("--port", type=int, default=8787)
        p.add_argument("--reset-password", action="store_true", help="forget the password and sign everyone out")
        if name == "start":
            p.add_argument("--at-login", choices=("on", "off"), help="start by itself when you sign in to this computer, or stop doing so")
    args = ap.parse_args(argv)

    if args.data:
        os.environ["APPGLUE_DATA"] = os.path.abspath(args.data)
    try:
        file = config.find(args.config)
        cfg = config.load(file)
    except (OSError, ValueError, KeyError) as e:
        raise SystemExit(f"Cannot use {args.config or 'appglue.toml'}: {e!r}. See appglue.example.toml.") from e
    same = ["--data", str(cfg.data_dir.resolve()), *(["--config", str(file.resolve())] if file else [])]  # for the scheduled command
    inv_file, find_file = cfg.data_dir / "inventory.json", cfg.data_dir / "findings.json"

    def say(text):
        print("  " + text, file=sys.stderr)

    if args.cmd == "collect":
        return logged(cfg, "collect.log", lambda: collect(cfg, say))
    if args.cmd == "sync":
        return visit(cfg, say)
    if args.cmd == "approve":
        return approve(cfg, say)
    if args.cmd == "helper":
        if args.what == "connect":
            return connect(cfg, args.url)
        if args.what == "run":
            return logged(cfg, "helper.log", lambda: visit(cfg, say, daily=True))
        if args.what == "install":
            link(cfg)
            print(f"The helper now runs every {schedule.MINUTES} minutes. Set up in {schedule.install('helper', [*same, 'helper', 'run'])}.")
        else:
            schedule.remove("helper")
            print("The helper no longer runs by itself.")
        return 0
    if args.cmd in ("scan", "run"):
        cfg = helper.saved(cfg)
        if not cfg.roots:
            raise SystemExit("No folders to scan. Add them on the site, or as [[roots]] in appglue.toml.")
    if args.cmd == "new-token":
        from .portal.store import Store
        print(Store(cfg.data_dir / "portal.db").new_token(args.name))
        return 0
    if args.cmd == "start" and args.at_login:
        if args.at_login == "off":
            schedule.remove("start")
            print("AppGlue no longer starts by itself.")
        else:
            from .portal.store import Store
            if not Store(cfg.data_dir / "portal.db").has_password():
                raise SystemExit("Run 'appglue start' once by hand first, and choose a password with the link it prints.")
            where = schedule.install("start", [*same, "start", "--host", args.host, "--port", str(args.port)])
            print(f"AppGlue now runs whenever you are signed in. Set up in {where}.")
        return 0
    if args.cmd in ("start", "portal"):
        try:
            from .portal import web
        except ModuleNotFoundError as e:
            raise SystemExit(f"The portal needs {e.name}. Run: uv sync --extra portal") from e
        if sys.stdout is None or sys.stderr is None:  # started by itself, without a window
            cfg.data_dir.mkdir(parents=True, exist_ok=True)
            sys.stdout = sys.stderr = open(cfg.data_dir / "start.log", "w", encoding="utf-8", buffering=1)
        return web.serve(cfg, args.host, args.port, args.reset_password, near=args.cmd == "start")
    if args.cmd == "push":
        return push(cfg, args.url, load(inv_file, "appglue scan"))
    if args.cmd in ("scan", "run"):
        inv = inventory.build(cfg, say)
        save(inv_file, inv)
        print(f"Found {len(inv['apps'])} apps and {sum(len(a['packages']) for a in inv['apps'])} package entries; "
              f"passed over {len(inv['passed_over'])} folders (listed in {inv_file}).")
        for w in inv["config_warnings"]:
            print("WARNING: " + w)
        for x in inv["passed_over"]:
            if x["reason"] == "root folder not found":
                print(f"WARNING: {x['path']}: {x['reason']}")
    if args.cmd in ("check", "run"):
        try:
            found = match.check(load(inv_file, "appglue scan"), cfg.data_dir, progress=say)
        except match.LookupFailed as e:
            print(f"CHECK FAILED, nothing was updated: {e}", file=sys.stderr)
            return 2
        save(find_file, found)
    if args.cmd in ("check", "run", "summary"):
        print(report.summary(load(find_file, "appglue run")))
    elif args.cmd == "show":
        print(report.detail(pick(load(find_file, "appglue run")["apps"], args.app), args.all))
    elif args.cmd == "who-uses":
        print(report.who_uses(load(inv_file, "appglue scan"), args.package))
    elif args.cmd == "export":
        inv = load(inv_file, "appglue scan")
        save(args.file, report.cyclonedx(pick(inv["apps"], args.app), inv["scanned_at"]))
        print(f"Wrote {args.file}")
    return 0
