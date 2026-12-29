"""The web app. Every page needs a sign-in unless it is listed in OPEN."""
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import threading
import time
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import match
from .. import settings as doc
from ..config import EXPOSURES
from ..inventory import LEFT_OUT, PATTERN, WAITING, hidden
from ..sync import NAME
from . import forgejo, views
from .alerts import Watcher
from .near import Runner
from .store import LOCAL, BadScan, Store, clean_inventory, clean_results, clean_state, now

HERE = Path(__file__).parent
GITHUB_KEY = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"  # published at docs.github.com, "GitHub's SSH key fingerprints"
OPEN = {"/login", "/setup", "/healthz"}
COOKIE = "appglue_session"
AGENTS = ("Claude", "Codex", "Cursor", "Gemini", "Copilot", "Grok", "By hand")  # suggestions only; any name is allowed
API = {"/api/inventory": ("POST",), "/api/sync": ("GET", "POST"), "/api/helper": ("GET", "POST")}  # for collectors, by token
FORM_LIMIT, UPLOAD_LIMIT = 64 * 1024, 40 * 1024 * 1024
HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
                                      "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Cache-Control": "no-store"}


class Checker:
    """Runs one check at a time in the background."""

    def __init__(self, store, data_dir, run=match.check):
        self.store, self.data_dir, self.run = store, data_dir, run
        self.lock, self.busy, self.again = threading.Lock(), False, False

    def start(self):
        with self.lock:
            if self.busy:
                self.again = True  # a newer scan arrived while checking the old one
                return
            self.busy = True
        threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        while True:
            try:
                inventory = self.store.latest("inventory")
                if inventory:
                    found = self.run(inventory, self.data_dir)
                    self.store.add("findings", found["checked_at"], found)
                    self.store.set("check_error", None)
            except Exception as e:  # shown on the page: a failed check must not pass for a clean one
                self.store.set("check_error", json.dumps({"at": now(), "text": f"{type(e).__name__}: {e}"[:500]}))
            with self.lock:
                if not self.again:
                    self.busy = False
                    return
                self.again = False


class Throttle:
    """Slows down password guessing."""

    def __init__(self):
        self.fails, self.until, self.lock = 0, 0.0, threading.Lock()

    def wait(self):
        return max(0, int(self.until - time.monotonic() + .99))

    def fail(self):
        with self.lock:
            self.fails += 1
            if self.fails >= 5:
                self.until = time.monotonic() + min(300, 5 * 2 ** (self.fails - 5))

    def clear(self):
        self.fails, self.until = 0, 0.0


def is_address(name):
    """A plain IP address cannot be a website posing as this one: that trick needs a name."""
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def likely_folders():
    """Folders on this computer that often hold apps, for the first page."""
    home = Path.home()
    spots = [Path("/code"), *(home / n for n in ("Projects", "projects", "Code", "code", "dev", "src", "repos", "git", "source/repos", "Documents/GitHub"))]
    out = {}
    for p in spots:
        try:
            if p.is_dir():
                out.setdefault(str(p.resolve()).lower(), str(p.resolve()))
        except OSError:
            continue
    return list(out.values())


def make_app(data_dir, hosts=(), local_files=True, check=match.check, settings=None, cfg=None):
    """With cfg, the portal also scans and syncs the apps on its own computer."""
    data_dir = Path(data_dir)
    store = Store(data_dir / "portal.db")
    app = FastAPI(title="HomeBrew AppGlue", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.state.settings = settings
    app.state.checker = checker = Checker(store, data_dir, check)
    app.state.setup_code = secrets.token_urlsafe(18)
    throttle = app.state.throttle = Throttle()
    app.state.watcher = watcher = Watcher(store, checker, settings or {})
    app.state.runner = runner = Runner(cfg, store, checker) if cfg else None
    # In a container there is no Docker to ask, and there must not be: see forgejo.py.
    app.state.installer = installer = forgejo.Installer(cfg, store, runner.wake) if runner and not os.environ.get("APPGLUE_DOCKER") else None
    if runner:
        store.local("This container" if os.environ.get("APPGLUE_DOCKER") else platform.node() or "This computer")
    allowed = {"127.0.0.1", "localhost", *(h.lower() for h in hosts)}

    def allowed_host(name):
        return name in allowed or is_address(name) or name == (urlsplit(watcher.link).hostname or "").lower() and name
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    pages = Jinja2Templates(directory=HERE / "templates")
    pages.env.globals.update(LABEL=views.LABEL, MEANING=views.MEANING, strip=views.strip, ago=views.ago,
                             app_url=lambda n: "/app/" + quote(n, safe=""),
                             pkg_url=lambda r: f"/package/{quote(r['ecosystem'])}/{quote(r['name'], safe='')}?version="
                                               + quote(r["version"], safe=""))

    def refuse(code, text):
        return PlainTextResponse(text, code, headers=HEADERS)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        # An unknown host name means a proxy we were not told about, or a website posing as this one.
        if not allowed_host((urlsplit("//" + request.headers.get("host", "")).hostname or "").lower()):
            return refuse(400, "This site does not know that host name. Open it by IP address, or on its own computer as localhost, and set the name "
                               "under Settings, Address. APPGLUE_URL or hosts in appglue.toml also work.")
        if request.method not in ("GET", "HEAD", "POST"):
            return refuse(405, "Not allowed.")
        if request.method == "POST":
            size = request.headers.get("content-length", "")
            if not size.isdigit():
                return refuse(411, "Send a Content-Length.")
            if int(size) > (UPLOAD_LIMIT if path in API else FORM_LIMIT):
                return refuse(413, "Too large.")
            if path not in API and urlsplit(request.headers.get("origin", "")).netloc != request.headers.get("host"):
                return refuse(403, "This form must be sent from the portal itself.")
        if path in API:
            kind, _, token = request.headers.get("authorization", "").partition(" ")
            request.state.computer = store.token_ok(token.strip()) if kind.lower() == "bearer" else None
            if request.method not in API[path] or not request.state.computer:
                return refuse(401, "A valid collector token is needed.")
        elif path not in OPEN and not path.startswith("/static/") and not store.session_ok(request.cookies.get(COOKIE)):
            return RedirectResponse("/login" if store.has_password() else "/setup", 303, headers=HEADERS)
        response = await call_next(request)
        for k, v in HEADERS.items():
            response.headers[k] = v
        return response

    def page(request, name, status=200, **more):
        known = {a["name"]: a for d in reversed(store.results()) for a in (d or {}).get("apps", [])}
        called = views.titles(known.values(), store.labels()) if more.get("signed_in", True) else {}
        return pages.TemplateResponse(request, name, {"signed_in": True, "friendly": lambda n: called.get(n, n), **more}, status_code=status)

    def current():
        if local_files:
            store.import_local(data_dir)
        inventory, findings = store.results()
        return inventory, findings, views.build(inventory, findings, store.dismissals(), labels=store.labels(), notes=store.notes(), reach=store.reach())

    def notices(inventory, findings):
        out = []
        error = json.loads(store.get("check_error") or "null")
        if error:
            out.append(f"The last check failed {views.ago(error['at'])}, so newer flaws may be missing. {error['text']}")
        if findings:
            if views.days_old(findings["checked_at"]) >= 2:
                out.append(f"These results are {views.days_old(findings['checked_at'])} days old. Check again to see newer flaws.")
            if inventory and inventory["scanned_at"] != findings["inventory_from"] and not checker.busy:
                out.append("A newer scan has arrived but has not been checked yet.")
            out += findings["warnings"]
        for c in (inventory or {}).get("computers", []):
            if views.days_old(c["scanned_at"]) >= watcher.stale_days:
                out.append(f"The apps on {c['name']} were last scanned {views.days_old(c['scanned_at'])} days ago. Changes since then are not shown.")
        for c in store.computers():
            waits = len(c["state"].get("roots", [])) + (0 if c["local"] else len(c["state"].get("homes", [])))
            if waits:
                out.append(f"{waits} change{'s' if waits != 1 else ''} wait{'' if waits != 1 else 's'} for approval on {c['name']}. Run there: appglue approve")
        return out

    # ---- sign-in

    def enter(request, to="/"):
        home_url = urlsplit(watcher.link)
        r = RedirectResponse(to, 303)
        r.set_cookie(COOKIE, store.new_session(), max_age=30 * 86400, httponly=True, samesite="lax",
                     # Behind an https proxy the request itself arrives as http, so go by the address we were given.
                     secure=request.url.scheme == "https"
                     or home_url.scheme == "https" and home_url.netloc == request.headers.get("host"))
        return r

    @app.get("/healthz")
    def healthz():
        return PlainTextResponse("ok")

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request, code: str = ""):
        if store.has_password():
            return RedirectResponse("/login", 303)
        good = hmac.compare_digest(code.encode(), app.state.setup_code.encode())
        return page(request, "setup.html", signed_in=False, code=code if good else "", error="")

    @app.post("/setup", response_class=HTMLResponse)
    def setup(request: Request, code: str = Form(""), password: str = Form(""), again: str = Form("")):
        if store.has_password():
            return RedirectResponse("/login", 303)
        if not hmac.compare_digest(code.encode(), app.state.setup_code.encode()):
            return page(request, "setup.html", 403, signed_in=False, code="", error="")
        error = "Use at least 12 characters." if len(password) < 12 else "The two passwords differ." if password != again else ""
        if error:
            return page(request, "setup.html", 400, signed_in=False, code=code, error=error)
        store.set_password(password)
        app.state.setup_code = secrets.token_urlsafe(18)
        return enter(request, "/" if store.latest("inventory") else "/welcome")

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        if not store.has_password():
            return RedirectResponse("/setup", 303)
        return page(request, "login.html", signed_in=False, error="")

    @app.post("/login", response_class=HTMLResponse)
    def login(request: Request, password: str = Form("")):
        if throttle.wait():
            return page(request, "login.html", 429, signed_in=False,
                        error=f"Too many wrong passwords. Try again in {throttle.wait()} seconds.")
        if not store.password_ok(password):
            throttle.fail()
            return page(request, "login.html", 401, signed_in=False, error="That password is wrong.")
        throttle.clear()
        return enter(request)

    @app.post("/logout")
    def logout(request: Request):
        store.end_session(request.cookies.get(COOKIE, ""))
        r = RedirectResponse("/login", 303)
        r.delete_cookie(COOKIE)
        return r

    # ---- pages

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        inventory, findings, apps = current()
        return page(request, "apps.html", apps=apps, inventory=inventory, findings=findings, urgent=views.urgent(apps),
                    notices=notices(inventory, findings), busy=checker.busy or not findings and scanning(), started=bool(set_up()))

    def set_up():
        """Computers that have folders to scan."""
        return [c for c in store.computers() if c["settings"] and c["settings"]["roots"]]

    def scanning():
        return any(c["state"].get("version") != c["version"] and (c["local"] or c["seen"]) and not c["state"].get("error") for c in set_up())

    @app.get("/app/{name:path}", response_class=HTMLResponse)
    def app_page(request: Request, name: str):
        inventory, findings, apps = current()
        a = next((x for x in apps if x["name"] == name), None)
        if not a:
            return page(request, "missing.html", 404, what=f"No app called {name} is in the last results.")
        todo = [r for r in a["affected"] if r["rank"] in ("act", "soon")]
        repos = views.code(inventory, store.sync_plan()).get(name, [])
        return page(request, "app.html", a=a, repos=repos, homes=homes_of(inventory, a.get("computer")), tree=views.tree(a), todo=todo, findings=findings,
                    prompt=views.fix_prompt(a, todo) if todo else "", plain=views.plain_title(a.get("own", name)), agents=AGENTS,
                    many=len((inventory or {}).get("computers", [])) > 1, can_leave=bool((store.computer(a.get("computer")) or {}).get("version")),
                    git_prompt=views.git_prompt({"own": name, **a}) if not repos else "")

    def homes_of(inventory, cid):
        """The code homes of one computer, each with what is wrong with it, if anything."""
        c = store.computer(cid) or {"state": {}}
        tests = c["state"].get("tests", {})
        return [{**h, "test": tests.get(h["key"])} for h in ((inventory or {}).get("homes") or {}).get(cid, [])]

    @app.get("/package/{ecosystem}/{name:path}", response_class=HTMLResponse)
    def package_page(request: Request, ecosystem: str, name: str, version: str = ""):
        inventory, findings, apps = current()
        p = views.package_view(inventory, apps, ecosystem, name, version)
        if not p:
            return page(request, "missing.html", 404, what=f"No app in the last scan has {name} {version}.")
        by_name = {a["name"]: a for a in apps}
        for u in p["users"]:
            u["prompt"] = views.fix_prompt(by_name[u["app"]], [u["row"]]) if u["row"] else ""
        return page(request, "package.html", p=p, soonest=date.today() + timedelta(days=1),
                    default=date.today() + timedelta(days=90), latest=date.today() + timedelta(days=365))

    @app.get("/code", response_class=HTMLResponse)
    def code_page(request: Request):
        inventory, _, _ = current()
        return page(request, "code.html", code=views.code(inventory, store.sync_plan()), inventory=inventory,
                    where={a["name"]: a for a in (inventory or {}).get("apps", [])},
                    homes={c["id"]: homes_of(inventory, c["id"]) for c in (inventory or {}).get("computers", [])}, prompt=views.git_prompt)

    @app.get("/search", response_class=HTMLResponse)
    def search_page(request: Request, q: str = ""):
        inventory, _, apps = current()
        return page(request, "search.html", q=q, hits=views.search(inventory, apps, q[:200]),
                    gaps=sum(bool(a["gaps"]) for a in apps))

    def settings_page(request, **more):
        inventory, _, _ = current()
        names = {(a["computer"], a["own"]): a["name"] for a in (inventory or {}).get("apps", [])}
        marks = [{**m, "app": names.get((m["computer"], m["app"]), m["app"])} for m in store.dismissals()]
        here = f"{request.url.scheme}://{request.headers.get('host')}"
        return page(request, "settings.html", **{"computers": computers(), "fresh": "", "marks": marks, "tested": None, "said": "", "alerts": watcher.state(),
                                                 "link": watcher.link, "link_fixed": bool((app.state.settings or {}).get("url")), "here": watcher.link or here,
                                                 "today": date.today().isoformat(), **more})

    def computers():
        inventory = store.results()[0]
        out = []
        for c in store.computers():
            old = [] if c["version"] else ((inventory or {}).get("homes") or {}).get(c["id"], [])
            homes = [{"key": k, **h} for k, h in c["settings"]["homes"].items()] if c["version"] else old
            out.append({**c, "mark": views.helper_state(c), "homes": [{**h, "test": c["state"].get("tests", {}).get(h["key"])} for h in homes]})
        return out

    def about(c, inventory):
        """What each rule of a computer hides, for the Folders page."""
        passed = [p for p in (inventory or {}).get("passed_over", []) if p["computer"] == c["id"]]
        rules = []
        for x in (c["settings"] or doc.EMPTY)["hide"]:
            rules.append({"text": x, "hides": [p["path"] for p in passed if p["reason"] == PATTERN and hidden(re.split(r"[\\/]", p["path"].rstrip("\\/"))[-1], [x])]})
        settled = {doc.norm(p) for p in (c["settings"] or {}).get("leave_out", [])}
        return {"rules": rules, "waiting": {doc.norm(p) for p in c["state"].get("roots", [])},
                "missing": {doc.norm(p["path"]): p["reason"] for p in passed if p["reason"] in ("root folder not found", "could not open this folder")},
                "others": [p for p in passed if p["reason"] not in (LEFT_OUT, WAITING, "root folder not found") and doc.norm(p["path"]) not in settled]}

    @app.get("/folders", response_class=HTMLResponse)
    def folders(request: Request):
        inventory, _, _ = current()
        return page(request, "folders.html", computers=[{**c, **about(c, inventory)} for c in computers()], norm=doc.norm, near=bool(runner))

    @app.get("/welcome", response_class=HTMLResponse)
    def welcome(request: Request):
        near = next((c for c in computers() if c["local"]), None) if runner else None
        have = {doc.norm(r["path"]) for r in ((near or {}).get("settings") or doc.EMPTY)["roots"]}
        return page(request, "welcome.html", near=near, likely=[p for p in likely_folders() if doc.norm(p) not in have], docker=bool(os.environ.get("APPGLUE_DOCKER")),
                    alerts=watcher.state())

    @app.get("/settings", response_class=HTMLResponse)
    def settings(request: Request):
        return settings_page(request)

    # ---- actions

    @app.post("/check")
    def check_now():
        checker.start()
        return RedirectResponse("/", 303)

    def back_to(app_name, page_name=""):
        return RedirectResponse("/code" if page_name == "code" else pages.env.globals["app_url"](app_name) + "#code", 303)

    def go(spot):
        """Back to a page, waking the built-in helper so that it acts at once."""
        if runner:
            runner.wake.set()
        return RedirectResponse(spot, 303)

    def wrong(request, text):
        return page(request, "missing.html", 400, what=text, back=True)

    @app.post("/folders", response_class=HTMLResponse)
    def edit_folders(request: Request, computer: str = Form(""), what: str = Form(""), value: str = Form(""), kind: str = Form("folder-of-apps"),
                     back: str = Form("")):
        c = store.computer(computer)
        value = value.strip().strip('"') if what in ("add", "leave") else value
        if not c:
            return wrong(request, "That computer is not known here.")
        if not c["version"] and not c["local"] and c["state"].get("at") is None:
            return wrong(request, "That computer has not handed over its settings yet. Update AppGlue there and let it connect once.")

        def edit(d):
            def drop(key):
                d[key] = [x for x in d[key] if doc.norm(x) != doc.norm(value)] if key == "leave_out" else [x for x in d[key] if x != value]
            if what == "add":
                full = doc.full_path(value)
                if c["local"] and runner and not Path(full).is_dir():
                    raise doc.BadSettings(f"{full} is not a folder on this computer." + (
                        " This is a container, so mount the folder first: see volumes in compose.yaml." if os.environ.get("APPGLUE_DOCKER") else ""))
                d["roots"] = [r for r in d["roots"] if doc.norm(r["path"]) != doc.norm(full)] + [{"path": full, "kind": kind}]
                d["leave_out"] = [x for x in d["leave_out"] if doc.norm(x) != doc.norm(full)]
            elif what == "remove":
                d["roots"] = [r for r in d["roots"] if doc.norm(r["path"]) != doc.norm(value)]
            elif what == "hide":
                d["hide"].append(value)
            elif what == "unhide":
                drop("hide")
            elif what == "leave":
                d["leave_out"].append(value)
            elif what == "bring":
                drop("leave_out")
            elif what == "private":
                d["private_packages"].append(value)
            elif what == "unprivate":
                drop("private_packages")
            else:
                raise doc.BadSettings("That is not something this page can do.")
            return d
        try:
            store.change(computer, edit)
        except doc.BadSettings as e:
            return wrong(request, str(e))
        return go({"welcome": "/welcome", "apps": "/"}.get(back, f"/folders#{computer}"))

    @app.post("/scan")
    def scan_now(computer: str = Form(""), back: str = Form("")):
        store.ask(computer, "scan")
        return go("/" if back == "apps" else f"/folders#{computer}")

    @app.post("/homes", response_class=HTMLResponse)
    def edit_homes(request: Request, computer: str = Form(""), what: str = Form(""), key: str = Form(""), label: str = Form(""), url: str = Form(""),
                   web: str = Form(""), creates_repos: str = Form(""), trust: str = Form("")):
        c = store.computer(computer)
        if not c or not c["version"] and not c["local"] and c["state"].get("at") is None:
            return wrong(request, "That computer has not handed over its settings yet. Update AppGlue there and let it connect once.")
        if what != "add" and key not in (c["settings"] or doc.EMPTY)["homes"]:
            return wrong(request, "That code home is gone.")

        def edit(d):
            old = d["homes"].get(key, {})
            if what == "remove":
                del d["homes"][key]
            elif what == "trust":
                old["trust"] = trust
            elif what in ("add", "save"):
                new = doc.home(key or "home", {"label": label, "url": url, "web": web, "creates_repos": bool(creates_repos)})
                if any(k != key and h["url"] == new["url"] for k, h in d["homes"].items()):
                    raise doc.BadSettings("There is already a code home with that address.")
                new["trust"] = (old.get("trust", "") if old.get("url") == new["url"] else
                                GITHUB_KEY if new["url"].startswith("ssh://git@github.com/") else "")
                d["homes"][key if what == "save" else doc.home_key(new["label"], d["homes"])] = new
            return d
        try:
            if what == "test":
                store.ask(computer, f"test:{key}")
            elif what in ("add", "save", "remove", "trust"):
                store.change(computer, edit)
                if what == "trust":
                    store.ask(computer, f"test:{key}")
                if what == "remove":
                    store.forget_home(computer, key)
            else:
                return wrong(request, "That is not something this page can do.")
        except doc.BadSettings as e:
            return wrong(request, str(e))
        return go("/settings#homes")

    @app.get("/forgejo", response_class=HTMLResponse)
    def forgejo_form(request: Request):
        return forgejo_page(request)

    def forgejo_page(request, status=200, **more):
        return page(request, "forgejo.html", status, **{"ready": False, "computers": computers(), "error": "", "f": {"web": "3000", "ssh": "2222"},
                                                        "near": installer, "have": installer and installer.installed(), "docker": bool(os.environ.get("APPGLUE_DOCKER")),
                                                        "busy": bool(installer and installer.step), **more})

    @app.post("/forgejo/install", response_class=HTMLResponse)
    def forgejo_install(request: Request, host: str = Form(""), web: str = Form(""), ssh: str = Form(""), user: str = Form("")):
        if not installer:
            return wrong(request, "AppGlue can install Forgejo only when it runs directly on that computer.")
        f = {"host": host.strip(), "web": web.strip(), "ssh": ssh.strip(), "user": user.strip()}
        error = forgejo.problem(f["host"], f["web"], f["ssh"], "", f["user"])
        if error:
            return forgejo_page(request, 400, error=error, f=f)
        installer.start(**f)
        return RedirectResponse("/forgejo", 303)

    @app.post("/forgejo/saved")
    def forgejo_saved():
        if installer:
            installer.password = ""
        return RedirectResponse("/forgejo", 303)

    @app.post("/github", response_class=HTMLResponse)
    def github(request: Request, computer: str = Form(""), user: str = Form("")):
        user = user.strip()
        if not re.fullmatch(r"[A-Za-z0-9](-?[A-Za-z0-9]){0,38}", user):
            return wrong(request, "Give your GitHub user name only, such as octocat.")
        return edit_homes(request, computer, "add", "", "GitHub", f"ssh://git@github.com/{user}", f"https://github.com/{user}", "", "")

    @app.post("/forgejo", response_class=HTMLResponse)
    def forgejo_file(request: Request, host: str = Form(""), web: str = Form(""), ssh: str = Form(""), folder: str = Form(""), user: str = Form("")):
        f = {"host": host.strip(), "web": web.strip(), "ssh": ssh.strip(), "folder": folder.strip().rstrip("/"), "user": user.strip()}
        error = forgejo.problem(f["host"], f["web"], f["ssh"], f["folder"], f["user"])
        return forgejo_page(request, 400 if error else 200, ready=not error, f=f, error=error,
                            file="" if error else forgejo.compose(f["host"], f["web"], f["ssh"], f["folder"], forgejo.latest()),
                            commands="" if error else forgejo.commands(f["folder"], f["user"]))

    @app.post("/label", response_class=HTMLResponse)
    def save_label(request: Request, app_name: str = Form(""), title: str = Form(""), agents: str = Form(""),
                   does: str = Form(""), touches: str = Form(""), exposure: str = Form("")):
        _, _, apps = current()
        a = next((x for x in apps if x["name"] == app_name), None)
        does, touches = " ".join(does.split()), " ".join(touches.split())
        title, built = " ".join(title.split()), list(dict.fromkeys(" ".join(x.split()) for x in agents.split(",") if x.strip()))
        problem = ("That app is not in the last results." if not a else
                   "Keep the name under 80 characters." if len(title) > 80 else
                   "List up to 10 tools of up to 40 characters each." if len(built) > 10 or any(len(x) > 40 for x in built) else
                   "Choose where the app can be reached from the list." if exposure not in ("", *EXPOSURES) else
                   "Keep each note under 500 characters." if max(len(does), len(touches)) > 500 else
                   "Names and notes cannot hold control characters." if re.search(r"[\x00-\x1f\x7f]", title + "".join(built) + does + touches) else "")
        if problem:
            return page(request, "missing.html", 400, what=problem, back=True)
        # Saving what the scan already says is not a change, so later scans can still update it.
        store.set_label(a.get("computer", ""), a["path"], "" if title == views.plain_title(a.get("own", app_name)) else title, [] if set(built) == set(a["agents"]) else built)
        store.set_notes(a.get("computer", ""), a["path"], does, touches)
        store.set_reach(a.get("computer", ""), a["path"], exposure)
        return RedirectResponse(pages.env.globals["app_url"](app_name), 303)

    @app.post("/sync/save", response_class=HTMLResponse)
    def save_sync(request: Request, app_name: str = Form(""), repo: str = Form(""), name: str = Form(""),
                  homes: list[str] = Form([]), daily: str = Form(""), back: str = Form("")):
        a = in_scan(app_name)
        known = {h["key"] for h in homes_of(store.latest("inventory"), a["computer"])} if a else set()
        name, homes = name.strip(), sorted(set(homes))
        # Two computers may both sync a repo of the same name only to different places.
        clash = a and any((c, r) != (a["computer"], repo) and p["name"].lower() == name.lower() and places(c, p["homes"]) & places(a["computer"], homes)
                          for (c, r), p in store.sync_plan().items())
        problem = ("That repo is not in the last scan." if not a or repo not in {r["path"] for r in a["repos"]} else
                   "That code home is not set up for this computer." if not set(homes) <= known else
                   "Use letters, digits, dots, dashes and underscores for the repo name." if homes and not NAME.fullmatch(name) else
                   f"Another repo already syncs as {name}. Pick a different name." if clash else "")
        if problem:
            return wrong(request, problem)
        store.set_sync(a["computer"], repo, name, homes, bool(daily))
        return back_to(app_name, back)

    def in_scan(app_name):
        return next((x for x in (store.latest("inventory") or {}).get("apps", []) if x["name"] == app_name), None)

    def places(cid, keys):
        return {h["url"] for h in homes_of(store.latest("inventory"), cid) if h["key"] in keys}

    @app.post("/sync/now")
    def sync_now(app_name: str = Form(""), repo: str = Form(""), back: str = Form("")):
        a = in_scan(app_name)
        if a:
            store.ask_sync(a["computer"], repo)
        if runner:
            runner.wake.set()
        return back_to(app_name, back)

    @app.post("/sync/allow", response_class=HTMLResponse)
    def allow(request: Request, app_name: str = Form(""), repo: str = Form(""), home: str = Form(""), at: str = Form("")):
        a = in_scan(app_name)
        if not a or not store.allow_findings(a["computer"], repo, home, at):
            return page(request, "missing.html", 409, what="A newer sync has changed that list. Look at it again.")
        return sync_now(app_name, repo, "")

    @app.post("/dismiss", response_class=HTMLResponse)
    def dismiss(request: Request, app_name: str = Form(""), ecosystem: str = Form(""), package: str = Form(""),
                version: str = Form(""), flaw: str = Form(""), reason: str = Form(""), expires: str = Form("")):
        inventory, _, apps = current()
        p = views.package_view(inventory, apps, ecosystem, package, version)
        f = next((x for x in (p or {}).get("flaws", []) if x["id"] == flaw and app_name in x["apps"]), None)
        try:
            until = date.fromisoformat(expires)
        except ValueError:
            until = None
        problem = ("That flaw is no longer in the results." if not f else
                   "A package reported as malicious cannot be marked as not affected." if f["malicious"] else
                   "Give a reason, so you can judge it again later." if not reason.strip() else
                   "Pick an end date within the next year."
                   if not until or not date.today() < until <= date.today() + timedelta(days=366) else "")
        if problem:
            return page(request, "missing.html", 400, what=problem, back=True)
        a = next(x for x in apps if x["name"] == app_name)
        store.dismiss(a.get("computer", ""), a.get("own", app_name), ecosystem, package, sorted(views.names(f)), reason.strip()[:1000], until.isoformat(), f["exploited"])
        return RedirectResponse(pages.env.globals["pkg_url"](p), 303)

    @app.post("/undismiss")
    def undismiss(mark: int = Form(...)):
        store.undismiss(mark)
        return RedirectResponse("/settings#marks", 303)

    @app.post("/computers", response_class=HTMLResponse)
    def edit_computers(request: Request, what: str = Form(""), computer: str = Form(""), name: str = Form("")):
        name, c = " ".join(name.split())[:60], store.computer(computer)
        if re.search(r"[\x00-\x1f\x7f]", name) or what in ("add", "rename") and not name:
            return wrong(request, "Give the computer a name.")
        if what == "add":
            return settings_page(request, fresh=store.new_token(name))
        if not c or what == "token" and c["local"]:
            return wrong(request, "That computer is not known here.")
        if what == "token":
            return settings_page(request, fresh=store.new_token(c["name"], c["id"]))
        if what == "rename":
            store.rename_computer(c["id"], name)
        elif what == "remove" and not (c["local"] and runner):
            findings = store.results()[1]
            store.remove_computer(c["id"])
            if findings:  # its results go too, even when no other computer is left to check
                store.add("findings", findings["checked_at"], {**findings, "apps": [a for a in findings["apps"] if a.get("computer") != c["id"]]})
            checker.start()
        return RedirectResponse("/settings#computers", 303)

    @app.post("/address", response_class=HTMLResponse)
    def save_address(request: Request, url: str = Form("")):
        try:
            url = doc.web_link(url)
        except doc.BadSettings as e:
            return wrong(request, str(e))
        store.set("url", url or None)
        watcher.reload()
        return RedirectResponse("/settings#address", 303)

    @app.post("/alerts/save", response_class=HTMLResponse)
    def save_alerts(request: Request, url: str = Form(""), check_at: str = Form(""), stale_days: str = Form(""), off: str = Form("")):
        url = url.strip()
        problem = ("The alert address must start with http:// or https://." if url and not re.fullmatch(r"https?://[A-Za-z0-9\[][^\s\"<>]{1,1000}", url) else
                   "Give the time of the daily check as hours and minutes." if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", check_at) else
                   "Warn after 1 to 60 days without a scan." if not re.fullmatch(r"[1-9]\d?", stale_days) or int(stale_days) > 60 else "")
        if problem:
            return wrong(request, problem)
        if off:
            store.set("alert_url", None)
        elif url:  # left empty means: keep the one there is, which the page does not show
            store.set("alert_url", url)
        store.set("check_at", check_at)
        store.set("stale_days", stale_days)
        watcher.reload()
        return RedirectResponse("/settings#alerts", 303)

    @app.post("/alerts/test", response_class=HTMLResponse)
    def test_alert(request: Request):
        return settings_page(request, tested=watcher.test() if watcher.url else False)

    @app.post("/api/inventory")
    async def upload(request: Request):
        try:
            inventory = clean_inventory(json.loads(await request.body()))
        except BadScan as e:
            return JSONResponse({"error": str(e)}, 400)
        except (ValueError, RecursionError, AttributeError, TypeError):
            return JSONResponse({"error": "this is not a scan"}, 400)
        cid = request.state.computer
        old = store.latest("inventory", cid)
        if old and views.parse(inventory["scanned_at"]) < views.parse(old["scanned_at"]):
            return JSONResponse({"error": "a newer scan is already stored"}, 409)
        store.add("inventory", inventory["scanned_at"], inventory, cid)
        checker.start()
        return JSONResponse({"apps": len(inventory["apps"])}, 202)

    @app.get("/api/sync")
    def sync_jobs(request: Request):  # for helpers from before version 0.3
        return JSONResponse({"repos": store.for_helper(request.state.computer)["repos"]})

    @app.get("/api/helper")
    def helper_jobs(request: Request):
        return JSONResponse(store.for_helper(request.state.computer))

    @app.post("/api/helper")
    async def helper_report(request: Request):
        cid = request.state.computer
        try:
            body = json.loads(await request.body())
            if "adopt" in body:
                new = doc.clean(body["adopt"])
                return JSONResponse({"adopted": store.change(cid, lambda _: new, first=True)}, 202)
            store.add_state(cid, clean_state(body["state"]))
        except (ValueError, KeyError, RecursionError, AttributeError, TypeError) as e:
            return JSONResponse({"error": str(e) if isinstance(e, (BadScan, doc.BadSettings)) else "this is not a report"}, 400)
        return JSONResponse({}, 202)

    @app.post("/api/sync")
    async def sync_report(request: Request):
        try:
            results = clean_results(json.loads(await request.body()))
        except (ValueError, RecursionError, AttributeError, TypeError) as e:
            return JSONResponse({"error": str(e) if isinstance(e, BadScan) else "this is not a sync report"}, 400)
        store.add_sync_results(request.state.computer, results)
        return JSONResponse({"results": len(results)}, 202)

    return app


def serve(cfg, host, port, reset_password=False, near=False):
    import uvicorn
    settings = dict(cfg.portal)
    if settings.get("alert_url_file"):
        settings["alert_url"] = Path(settings["alert_url_file"]).read_text("utf-8-sig").strip()
    if near:
        settings["default_check_at"] = "08:00"
    app = make_app(cfg.data_dir, cfg.portal.get("hosts", []), settings=settings, cfg=cfg if near else None)
    # On a PC that sends scans elsewhere, "url" is the other portal's address, not this one's.
    here = f"http://127.0.0.1:{port}" if host == "127.0.0.1" else cfg.portal.get("url", f"http://localhost:{port}").rstrip("/")
    if reset_password:
        app.state.store.clear_password()
    if not app.state.store.has_password():
        print(f"Create your password here: {here}/setup?code={app.state.setup_code}", flush=True)
        if host != "127.0.0.1" and not cfg.portal.get("url"):
            print("From another computer, put this one's IP address in place of localhost.", flush=True)
    print(f"Portal: {here}/", flush=True)
    app.state.watcher.start()
    if near:
        app.state.runner.start()
    # No access log: the setup code is in an address.
    uvicorn.run(app, host=host, port=port, access_log=False, server_header=False, proxy_headers=False, log_level="warning")
    return 0
