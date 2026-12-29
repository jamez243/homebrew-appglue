"""Setting up a private Forgejo server.

When AppGlue runs directly on a computer, its owner can press a button and Installer starts Forgejo there with that computer's own Docker.
In every other case AppGlue only writes the file and the owner runs it: a container that could start containers would need the Docker
socket, and with it anyone who got into this site would own the server.
"""
import base64
import json
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

from .. import helper, settings
from ..inventory import NO_WINDOW
from ..sync import Problem, safe_text
from .store import LOCAL

HOST = "data.forgejo.org"  # the project's own copy of its releases and images
LTS = "15"  # used when the newest release cannot be looked up
NEAR = ("127.0.0.1", "localhost")
PROJECT = "appglue-forgejo"  # its own name, so it can never replace a Forgejo that was already there
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # this computer is never behind a proxy


def latest():
    """The newest stable release, such as 17.0.5, or "" if the lookup fails."""
    try:
        with urllib.request.urlopen(f"https://{HOST}/api/v1/repos/forgejo/forgejo/releases/latest", timeout=10) as r:
            tag = json.load(r)["tag_name"]
        return tag[1:] if re.fullmatch(r"v\d{1,3}\.\d{1,3}\.\d{1,3}", tag) else ""
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def image(version):
    return f"{HOST}/forgejo/forgejo:{(version or LTS).split('.')[0]}-rootless"


def problem(host, web, ssh, folder, user):
    ports = [int(p) if re.fullmatch(r"\d{1,5}", p) else 0 for p in (web, ssh)]
    return ("Give the server's name or address only, such as 192.168.1.20." if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,200}", host) else
            "Ports go from 1024 to 65535, and the two must differ." if not all(1024 <= p <= 65535 for p in ports) or ports[0] == ports[1] else
            "The storage folder must be a full Linux path such as /srv/forgejo, in plain letters, digits, dots, dashes and underscores."
            if folder and (not re.fullmatch(r"(/[A-Za-z0-9._-]+)+", folder) or "/.." in folder) else
            "Start the user name with a letter, and use only letters, digits, dots, dashes and underscores."
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,38}[A-Za-z0-9]", user) or user.lower() in ("admin", "user", "api", "git", "org", "repo") else "")


def compose(host, web, ssh, folder, version="", name="forgejo"):
    q, only = json.dumps, "127.0.0.1:" if host in NEAR else ""
    if folder:
        # Repos may sit on a network share, but the database may not: SQLite is unreliable there. So it gets its own volume.
        volumes = ["      - data:/var/lib/gitea", "      - config:/etc/gitea", "      - type: bind", f"        source: {q(folder)}", "        target: /repos",
                   "        bind:", "          create_host_path: false   # refuse to start if the disk or share is missing"]
        root = "/repos"
    else:
        volumes, root = ["      - data:/var/lib/gitea", "      - config:/etc/gitea"], "/var/lib/gitea/repos"
    env = {"FORGEJO__server__ROOT_URL": f"http://{host}:{web}/", "FORGEJO__server__DOMAIN": host, "FORGEJO__server__SSH_DOMAIN": host,
           "FORGEJO__server__SSH_PORT": ssh, "FORGEJO__server__SSH_LISTEN_PORT": "2222", "FORGEJO__database__DB_TYPE": "sqlite3",
           "FORGEJO__repository__ROOT": f"{root}/repositories", "FORGEJO__lfs__PATH": f"{root}/lfs",
           "FORGEJO__repository__FORCE_PRIVATE": "true", "FORGEJO__repository__ENABLE_PUSH_CREATE_USER": "true",
           "FORGEJO__service__DISABLE_REGISTRATION": "true", "FORGEJO__service__REQUIRE_SIGNIN_VIEW": "true", "FORGEJO__security__INSTALL_LOCK": "true"}
    return "\n".join([
        "# Forgejo: a private Git server. Keep it on your home network, or put it behind https.", f"name: {name}", "services:", "  forgejo:",
        f"    image: {image(version)}", "    restart: unless-stopped", "    ports:", f'      - "{only}{web}:3000"', f'      - "{only}{ssh}:2222"',
        "    environment:", *(f"      {k}: {q(v)}" for k, v in env.items()), "    volumes:", *volumes,
        '    healthcheck:', '      test: ["CMD", "curl", "-fsS", "-o", "/dev/null", "http://127.0.0.1:3000/api/healthz"]', "      interval: 10s", "      retries: 12",
        "    cap_drop: [ALL]", '    security_opt: ["no-new-privileges:true"]', "volumes:", "  data:", "  config:", ""])


def commands(folder, user):
    first = [f"sudo mkdir -p {folder} && sudo chown 1000:1000 {folder}"] if folder else []
    return "\n".join([*first, "docker compose up -d --wait",
                      f"docker compose exec forgejo forgejo admin user create --admin --username {user} --email {user}@example.invalid --random-password"])


def docker(args, cwd=None, timeout=60):
    try:
        return subprocess.run(["docker", *args], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
                              timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise Problem(f"Docker did not finish within {timeout // 60} minutes. Check your connection, then try again.") from None


class Installer:
    """Installs Forgejo on this computer, once, when the owner asks for it."""

    def __init__(self, cfg, store, wake):
        self.cfg, self.store, self.wake = cfg, store, wake
        self.dir = cfg.data_dir / "forgejo"
        self.lock = threading.Lock()
        self.step = self.error = self.password = ""  # the password is kept in memory only, until the owner has saved it

    def installed(self):
        return helper.read(self.dir / "installed.json", None)

    def start(self, host, web, ssh, user):
        with self.lock:
            if self.step or self.installed():
                return
            self.step, self.error = "Looking for Docker", ""
        threading.Thread(target=self.work, args=(host, web, ssh, user), daemon=True, name="forgejo").start()

    def work(self, host, web, ssh, user):
        try:
            self.install(host, web, ssh, user)
        except Exception as e:  # shown on the page
            self.error = safe_text(str(e)) or type(e).__name__
        finally:
            self.step = ""
            self.wake.set()

    def install(self, host, web, ssh, user):
        for name in ("ssh-keygen", "ssh-keyscan"):  # needed at the end, so find out before anything is downloaded
            helper.tool(name)
        if not shutil.which("docker"):
            raise Problem("Docker is not on this computer. Install it from docs.docker.com/get-docker, start it, then try again.")
        r = docker(["version", "--format", "{{.Server.Os}}"])
        if r.returncode:
            raise Problem(f"Docker did not answer. Start it, then try again. {safe_text(r.stderr)}")
        if r.stdout.strip() != "linux":
            raise Problem("Docker is set to Windows containers. Switch it to Linux containers, then try again.")
        if docker(["compose", "version"]).returncode:
            raise Problem("Docker Compose is missing. Install it, then try again.")
        self.step = "Looking up the newest Forgejo"
        version = latest()
        if not version:
            raise Problem(f"Could not look up the newest Forgejo at {HOST}. Check your connection, then try again.")
        self.step = f"Downloading and starting Forgejo {version}"
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "compose.yaml").write_text(compose(host, web, ssh, "", version, PROJECT), "utf-8", newline="\n")
        r = docker(["compose", "up", "-d", "--wait", "--pull", "always"], self.dir, 1200)
        if r.returncode:
            raise Problem(f"Forgejo did not start: {safe_text(r.stderr)}")
        self.step = "Making your account"
        r = docker(["compose", "exec", "-T", "forgejo", "forgejo", "admin", "user", "create", "--admin", "--username", user, "--email", f"{user}@example.invalid",
                    "--random-password", "--random-password-length", "24", "--must-change-password=false"], self.dir)
        made = re.search(r"generated random password is '([^'\s]+)'", r.stdout)
        if r.returncode or not made:
            raise Problem(f"Forgejo runs, but the account was not made: {safe_text(r.stderr or 'no password came back')}")
        self.password = made[1]
        helper.save(self.dir / "installed.json", {"host": host, "web": web, "ssh": ssh, "user": user, "version": version})
        self.step = "Connecting AppGlue to it"
        try:
            self.connect(host, web, ssh, user)
        except (Problem, OSError, ValueError, subprocess.SubprocessError) as e:
            raise Problem(f"Forgejo is installed, but AppGlue is not connected to it yet. Finish that under Settings, Code homes. {e}") from None

    def connect(self, host, web, ssh, user):
        """Give Forgejo this computer's key, and add it as a code home. AppGlue started this server itself, so it can trust the key it shows."""
        url = f"ssh://git@{host}:{ssh}/{user}"

        def edit(d):
            key = next((k for k, h in d["homes"].items() if h["url"] == url), None) or settings.home_key("Forgejo", d["homes"])
            d["homes"][key] = {"label": "Forgejo", "url": url, "web": f"http://{host}:{web}/{user}", "creates_repos": True, "trust": trust}
            return d
        trust = ""
        try:
            trust = helper.server_key(url)[1]
            req = urllib.request.Request(f"http://127.0.0.1:{web}/api/v1/user/keys", json.dumps({"title": "AppGlue", "key": helper.own_key(self.cfg.data_dir)[1]}).encode(), {
                "Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"{user}:{self.password}".encode()).decode()})
            try:
                DIRECT.open(req, timeout=30).close()
            except urllib.error.HTTPError as e:
                raise Problem(f"Forgejo refused the key with error {e.code}.") from None
        finally:
            self.store.change(LOCAL, edit)
