"""Find apps, read what they are made of, and note where they live and who built them."""
import ast
import json
import os
import re
import subprocess
import sys
import warnings
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from . import readers
from .config import norm

SKIP = {"node_modules", ".git", "__pycache__", "site-packages", ".cache", ".npm-cache", "uv-cache", ".tox", ".mypy_cache",
        ".pytest_cache", ".ruff_cache", "dist", "build", "target", "appdata"}
CODE = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".vbs", ".go",
        ".rs", ".cs", ".java", ".kt", ".swift", ".c", ".cpp", ".php", ".rb", ".lua", ".html", ".css", ".ahk"}
AGENT_TRAILERS = {"claude": "Claude", "codex": "Codex", "openai": "Codex", "copilot": "Copilot", "cursor": "Cursor",
                  "gemini": "Gemini", "jules": "Gemini", "aider": "Aider", "kiro": "Kiro", "devin": "Devin"}
AGENT_FILES = {"claude.md": "Claude", ".claude": "Claude", ".codex": "Codex", ".cursor": "Cursor", ".cursorrules": "Cursor",
               ".kiro": "Kiro", "gemini.md": "Gemini", ".aider.conf.yml": "Aider"}

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # the scheduled scan has no console to share


def hidden(name, patterns):
    return any(fnmatch(name.lower(), p.lower()) for p in patterns)


def is_link(entry):
    return entry.is_symlink() or getattr(entry, "is_junction", lambda: False)()


def walk(root, hide, recurse=True, stop=(), leave=frozenset()):
    """Collect what matters under root. Never follows links."""
    found = {"manifests": [], "envs": [], "repos": [], "docker": [], "unsupported": [], "node_dirs": [], "hidden": [],
             "code": 0, "agents": set(), "unreadable": [], "python": [], "built": []}
    stack = [Path(root)]
    while stack:
        here = stack.pop()
        try:
            entries = sorted(os.scandir(here), key=lambda e: e.name.lower())
        except OSError:
            found["unreadable"].append(str(here))
            continue
        names = {e.name for e in entries}
        for e in entries:
            low, path = e.name.lower(), Path(e.path)
            if is_link(e):
                continue
            if low in AGENT_FILES and here == Path(root):
                found["agents"].add(AGENT_FILES[low])
            if e.is_dir(follow_symlinks=False):
                if low == ".git":
                    found["repos"].append(here)
                if low == "node_modules":
                    found["node_dirs"].append(path)
                if not recurse and not (path / "pyvenv.cfg").is_file():
                    continue
                if (path / "pyvenv.cfg").is_file():
                    found["envs"].append(path)
                elif low in SKIP or path in stop:
                    if low in ("dist", "build"):
                        found["built"].append(path)
                elif hidden(e.name, hide) or norm(path) in leave:
                    found["hidden"].append(str(path))
                else:
                    stack.append(path)
                continue
            if low == ".git":  # worktrees and submodules use a file
                found["repos"].append(here)
            if Path(low).suffix in CODE:
                found["code"] += 1
                if low.endswith((".py", ".pyw")):
                    found["python"].append(path)
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                found["docker"].append(path)
            if e.name in readers.UNSUPPORTED:
                found["unsupported"].append(path)
            if e.name == "package.json" and ("package-lock.json" in names or "npm-shrinkwrap.json" in names):
                continue  # the lockfile says it better
            if readers.reader_for(e.name):
                found["manifests"].append(path)
    return found


def git(repo, *args):
    # fsmonitor off: a repo's own config must not be able to start programs here.
    try:
        r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60,
                           creationflags=NO_WINDOW, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def repo_info(repo):
    status = git(repo, "status", "--porcelain")
    remote = git(repo, "remote", "get-url", "origin")
    log = git(repo, "log", "-n", "500", "--format=%an <%ae>%n%b") or ""
    agents = set()
    for ln in log.splitlines():
        if re.match(r"(co-authored-by:|generated (with|by)|🤖)", ln.strip(), re.I) or re.match(r".+ <.+@.+>$", ln):
            agents |= {label for word, label in AGENT_TRAILERS.items() if re.search(rf"\b{word}\b", ln, re.I)}
    # Working folders (git worktrees) of one repo share this folder, so the site can show them as one.
    shared = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
    return {"path": str(repo), "shared": shared or "", "remote": re.sub(r"//[^/@]*@", "//", remote) if remote else None,
            "last_commit": git(repo, "log", "-1", "--format=%cI"), "head": git(repo, "rev-parse", "-q", "--verify", "HEAD"),
            "uncommitted": len(status.splitlines()) if status is not None else None, "agents": sorted(agents)}


def session_agents(home=None):
    """Folders where coding agents have run, from the agents' own session logs."""
    home = Path(home or Path.home())
    claude = {p.name.lower() for p in (home / ".claude" / "projects").glob("*") if p.is_dir()}
    codex = set()
    for folder in ("sessions", "archived_sessions"):
        for f in (home / ".codex" / folder).rglob("*.jsonl"):
            try:
                with f.open(encoding="utf-8", errors="ignore") as fh:
                    m = re.search(r'"cwd":"((?:[^"\\]|\\.)*)"', fh.readline())
                if m:
                    codex.add(Path(json.loads(f'"{m[1]}"')))
            except (OSError, ValueError):
                continue
    return claude, codex


def agents_for(path, found, repos, sessions):
    claude, codex = sessions
    out = {a: ["project files"] for a in found["agents"]}
    for r in repos:
        for a in r["agents"]:
            out.setdefault(a, []).append("git history")
    if re.sub(r"[^A-Za-z0-9]", "-", str(path)).lower() in claude:
        out.setdefault("Claude", []).append("session log")
    if any(c == path or path in c.parents for c in codex):
        out.setdefault("Codex", []).append("session log")
    return {a: sorted(set(why)) for a, why in sorted(out.items())}


def scan_app(path, name, cfg, sessions, recurse=True, stop=()):
    found = walk(path, cfg.hide, recurse, stop, {norm(p) for p in cfg.leave_out})
    over = cfg.apps.get(name, {})
    if over.get("python_env"):
        found["envs"].append(Path(over["python_env"]))
    merged, declared, gaps = {}, [], []

    def rel(p):
        p = Path(p)
        return p.relative_to(path).as_posix() if p.is_relative_to(path) else str(p)

    def take(result, component, origin):
        for p in result.packages:
            k = (component, p["ecosystem"], p["name"], p["version"])
            old = merged.setdefault(k, {**p, "component": component, "found_in": []})
            old["found_in"].append({"kind": p["source"], "path": rel(origin)})
            old["ships"] = old["ships"] or p["ships"]
            old["direct"] = old["direct"] or p["direct"]
            old["via"] = old["via"] or p["via"]
            old["public"] = old["public"] and p["public"]
            old.setdefault("requires", p.get("requires", []))
        declared.extend((component, rel(origin), *d) for d in result.declared)
        gaps.extend(result.gaps)

    def attempt(fn, component, origin, *args):
        try:
            take(fn(origin, *args), component, origin)
        except Exception as e:  # one broken file must not hide the rest of the app
            gaps.append(f"could not read {rel(origin)} ({type(e).__name__})")

    for m in found["manifests"]:
        fn = readers.reader_for(m.name)
        attempt(fn, rel(m.parent), m, *([path] if fn is readers.requirements else []))
    for nd in found["node_dirs"]:
        if (nd / ".package-lock.json").is_file():
            attempt(lambda f: readers.npm_lock(f, "installed"), rel(nd.parent), nd / ".package-lock.json")
        elif not any((nd.parent / n).is_file() for n in ("package-lock.json", "npm-shrinkwrap.json")):
            gaps.append(f"{rel(nd)} was not installed by npm, so its contents were not read")
    for env in found["envs"]:
        attempt(readers.python_env, rel(env.parent), env, path)
    absent = None
    if over.get("shared_python"):
        def shared(env):
            nonlocal absent
            got, absent = readers.shared_python(env, {d[3] for d in declared if d[2] == "PyPI"}, undeclared_imports(found["python"], path))
            return got
        attempt(shared, ".", Path(over["shared_python"]))
        # Packages the app declares but that Python lacks are listed below, by their package name.
        absent = [m for m in absent or [] if readers.py_name(m) not in {d[3] for d in declared}]
        if absent:
            gaps.append(f"Python code uses {len(absent)} module(s) that the Python you named does not have: " + ", ".join(absent))

    packages = list(merged.values())
    have = {}
    for p in packages:
        have.setdefault((p["ecosystem"], p["name"]), []).append(p)
    env_parts = {rel(e.parent) for e in found["envs"]}
    unknown = {}
    for component, origin, eco, pname, spec, optional in declared:
        if (eco, pname) in have:
            for p in have[(eco, pname)]:
                p["direct"] = True
        elif not (optional and (eco != "PyPI" or component in env_parts)):
            unknown.setdefault(origin, set()).add(f"{pname} {spec}".strip())
    for origin, wanted in unknown.items():
        gaps.append(f"{origin} names {len(wanted)} package(s) whose version in use is unknown: " + ", ".join(sorted(wanted)))
    if absent is None and not any(eco == "PyPI" for eco, _ in have) and not any(d[2] == "PyPI" for d in declared):
        if names := undeclared_imports(found["python"], path):
            gaps.append(f"Python code uses {len(names)} package(s) that no file declares: " + ", ".join(names))
    if not found["code"] and found["built"] and not over.get("hand_written"):
        gaps.append("only built files were found; what went into them is unknown")
    _python_chains(packages)

    blocked = {(p["ecosystem"], p["name"]) for p in packages
               if not p["public"] or hidden(p["name"], cfg.private_packages)}
    for p in packages:
        p["public"] = (p["ecosystem"], p["name"]) not in blocked
        p.pop("requires", None)
        p.pop("source", None)
    if blocked:
        gaps.append(f"{len(blocked)} package(s) have no proof of a public source, so they are not looked up: "
                    + ", ".join(sorted(n for _, n in blocked)[:8]))
    gaps += [f"{rel(p)}: this file type is not supported yet" for p in found["unsupported"]]
    gaps += [f"{rel(p)}: container image contents are not scanned yet" for p in found["docker"]]
    gaps += [f"could not open folder {rel(p)}" for p in found["unreadable"]]

    repos = [repo_info(r) for r in sorted(set(found["repos"]))]
    if not repos and (top := git(path, "rev-parse", "--show-toplevel")):
        repos = [repo_info(top)]
    gaps += [f"git could not read the repo at {rel(r['path'])}" for r in repos if r["uncommitted"] is None]
    agents = agents_for(path, found, repos, sessions)
    for a in over.get("agents", []):
        agents[a] = ["set by you"]
    return {"name": name, "path": str(path), "exposure": over.get("exposure", "unknown"), "notes": over.get("notes", ""),
            "agents": agents, "repos": repos, "has_own_repo": bool(found["repos"]), "code_files": found["code"], "hidden_folders": found["hidden"],
            "packages": sorted(packages, key=lambda p: (p["component"], p["ecosystem"], p["name"], p["version"])),
            "gaps": sorted(set(gaps))}


def undeclared_imports(files, app_path):
    """Third-party modules that scripts import. Files are parsed, never run."""
    local = {f.stem for f in files} | {part for f in files for part in f.relative_to(app_path).parts[:-1]}
    names = set()
    for f in files:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(f.read_bytes())
        except (OSError, SyntaxError, ValueError, RecursionError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names.add(node.module.split(".")[0])
    beside = {n for n in names if (app_path.parent / n).is_dir() or (app_path.parent / f"{n}.py").is_file()}
    return sorted(names - local - beside - set(sys.stdlib_module_names))


def _python_chains(packages):
    """Work out what pulled in each installed Python package."""
    parts = {}
    for p in packages:
        if p["ecosystem"] == "PyPI" and p.get("requires") is not None:
            parts.setdefault(p["component"], {})[p["name"]] = p
    for group in parts.values():
        how = readers.chains([n for n, p in group.items() if p["direct"]], {n: p["requires"] for n, p in group.items()})
        for n, p in group.items():
            if not p["via"] and not p["direct"]:
                p["via"] = how.get(n, [])


LEFT_OUT, PATTERN, WAITING = "left out by you", "matches a name pattern", "waiting for approval on this computer"


def discover(cfg):
    """Yield (path, recurse, folders to leave alone). Also returns folders passed over, with the reason."""
    apps, passed = [], [(p, WAITING) for p in cfg.waiting]
    roots, leave = {p for p, _ in cfg.roots}, {norm(p) for p in cfg.leave_out}
    for root, kind in cfg.roots:
        if not root.is_dir():
            passed.append((str(root), "root folder not found"))
            continue
        if norm(root) in leave:
            passed.append((str(root), LEFT_OUT))
        else:
            apps.append((root, True, roots - {root}) if kind == "app" else (root, False, ()))
        if kind == "app":
            continue
        try:
            inside = sorted(os.scandir(root), key=lambda e: e.name.lower())
        except OSError:
            passed.append((str(root), "could not open this folder"))
            continue
        for e in inside:
            p = Path(e.path)
            if is_link(e) or not e.is_dir(follow_symlinks=False) or p in roots or e.name.lower() in SKIP:
                continue
            if (p / "pyvenv.cfg").is_file():
                continue  # belongs to the loose files of the root
            if norm(p) in leave:
                passed.append((str(p), LEFT_OUT))
            elif hidden(e.name, cfg.hide):
                passed.append((str(p), PATTERN))
            else:
                apps.append((p, True, roots))
    return apps, passed


def named(targets):
    """Yield (name, target). Apps that share a folder name also get their parent's name."""
    names = {}
    for path, recurse, _ in targets:
        names.setdefault(((path.name or str(path)) if recurse else f"{path.name or path} (loose files)").lower(), []).append(path)
    for path, recurse, stop in targets:
        name = (path.name or str(path)) if recurse else f"{path.name or path} (loose files)"
        if len(names[name.lower()]) > 1:
            name = f"{path.parent.name}/{name}"
        yield name, (path, recurse, stop)


def build(cfg, progress=lambda text: None, home=None):
    targets, passed = discover(cfg)
    sessions = session_agents(home)
    apps = []
    for name, (path, recurse, stop) in named(targets):
        if cfg.apps.get(name, {}).get("hidden"):
            passed.append((str(path), "hidden by you"))
            continue
        progress(name)
        app = scan_app(path, name, cfg, sessions, recurse, stop)
        if not app["code_files"] and not app["packages"] and not app["gaps"] and not app["has_own_repo"]:
            if recurse:
                passed.append((str(path), "no code found"))
            continue
        apps.append(app)
    unknown = set(cfg.apps) - {a["name"] for a in apps} - {n for n, o in cfg.apps.items() if o.get("hidden")}
    return {"format": 1, "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "apps": apps,
            "passed_over": [{"path": p, "reason": r} for p, r in passed],
            "homes": [{"key": k, "label": h["label"], "url": re.sub(r"//[^/@]*@", "//", h["url"]), "web": h["web"]} for k, h in cfg.homes.items()],
            "config_warnings": [f'settings for "{n}" match no app' for n in sorted(unknown)]}
