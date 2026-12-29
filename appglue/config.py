"""Settings. They start in appglue.toml or on the site; no path or host is built into the code."""
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath

KINDS = ("app", "folder-of-apps")
EXPOSURES = ("local", "lan", "internet")
HOME_KEY = re.compile(r"[a-z0-9-]{1,30}")
HOME_URL = re.compile(r"(?:https|ssh)://(?:[A-Za-z0-9._~-]+@)?(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?(?:/[A-Za-z0-9._~%/+-]*)?")


@dataclass
class Config:
    roots: list                       # [(Path, kind)]
    hide: list = field(default_factory=list)
    private_packages: list = field(default_factory=list)
    apps: dict = field(default_factory=dict)
    data_dir: Path = Path("data")
    portal: dict = field(default_factory=dict)
    homes: dict = field(default_factory=dict)   # where code may be sent
    leave_out: list = field(default_factory=list)   # folders, by path
    waiting: list = field(default_factory=list)     # folders the site asked for that nobody approved here


def is_windows(path):
    return bool(re.match(r"[A-Za-z]:|\\\\", path))


def is_full(path):
    return PureWindowsPath(path).is_absolute() if is_windows(path) else path.startswith("/")


def norm(path):
    """One spelling per folder. Works on any computer, because the site compares paths from other computers."""
    path = str(path)
    return str(PureWindowsPath(path)).lower() if is_windows(path) else str(PurePosixPath(path))


def check_home(key, url):
    if not HOME_KEY.fullmatch(key):
        raise ValueError(f"home {key}: use small letters, digits and dashes")
    if not HOME_URL.fullmatch(url) or "/.." in url:
        raise ValueError(f"home {key}: url must start with https:// or ssh:// and hold no password")
    return url.rstrip("/")


def default_data():
    """Where to keep results when there is no appglue.toml."""
    if os.environ.get("APPGLUE_DATA"):
        return Path(os.environ["APPGLUE_DATA"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "AppGlue"
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/AppGlue"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "appglue"


def find(path=None):
    """The settings file to use, or None. A file named on purpose must exist."""
    if path or os.environ.get("APPGLUE_CONFIG"):
        return Path(path or os.environ["APPGLUE_CONFIG"])
    for p in (Path("appglue.toml"), default_data() / "appglue.toml", Path("/config/appglue.toml")):
        if p.is_file():
            return p
    return None


def load(path=None):
    path = find(path)
    raw = tomllib.loads(path.read_text("utf-8-sig")) if path else {}
    roots = []
    for r in raw.get("roots", []):
        kind = r.get("kind", "folder-of-apps")
        if kind not in KINDS:
            raise ValueError(f"root {r.get('path')}: kind must be one of {KINDS}")
        roots.append((Path(r["path"]), kind))
    for name, a in raw.get("apps", {}).items():
        if a.get("exposure", "local") not in EXPOSURES:
            raise ValueError(f"app {name}: exposure must be one of {EXPOSURES}")
    homes = {}
    for key, h in raw.get("homes", {}).items():
        url = check_home(key, str(h.get("url", "")))
        if bool(h.get("key_file")) != bool(h.get("known_hosts_file")):
            raise ValueError(f"home {key}: give both key_file and known_hosts_file, or neither")
        homes[key] = {"label": key, "web": "", **h, "url": url}
    data = default_data()
    if path and not os.environ.get("APPGLUE_DATA") and ("data_dir" in raw or path.resolve().parent != data.resolve()):
        data = path.resolve().parent / raw.get("data_dir", "data")  # an absolute data_dir replaces the whole path
    portal = dict(raw.get("portal", {}))
    if os.environ.get("APPGLUE_URL"):
        portal["url"] = os.environ["APPGLUE_URL"]
    if os.environ.get("APPGLUE_HOSTS"):
        portal["hosts"] = [*portal.get("hosts", []), *re.split(r"[\s,]+", os.environ["APPGLUE_HOSTS"].strip())]
    return Config(roots, raw.get("hide", []), raw.get("private_packages", []), raw.get("apps", {}), data, portal, homes)
