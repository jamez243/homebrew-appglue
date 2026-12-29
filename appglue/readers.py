"""Read package lists from lockfiles, manifests and installed environments.

Every reader returns a Result. `public` is True only when there is evidence the
package comes from a public registry; nothing else is ever sent to a lookup service.
"""
import csv
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urlsplit
from urllib.request import url2pathname

# npm marks these "dev", but they are packed into the finished app.
BUNDLED_RUNTIMES = {"electron", "electron-nightly", "nw"}
PYTHON_TOOLS = {"pip", "setuptools", "wheel"}
PUBLIC_PY_HOSTS = {"pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org",
                   "repo.radeon.com"}
UNSUPPORTED = {"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "Pipfile.lock", "pdm.lock", "Gemfile.lock",
               "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "packages.config",
               "environment.yml", "pubspec.lock", "mix.lock"}


@dataclass
class Result:
    packages: list = field(default_factory=list)
    declared: list = field(default_factory=list)  # wanted, but version unknown: [(ecosystem, name, spec, optional)]
    gaps: list = field(default_factory=list)      # things not covered, in plain words


def pkg(ecosystem, name, version, source, public=True, dev=False, via=None, direct=False):
    return {"ecosystem": ecosystem, "name": name, "version": version, "source": source, "public": public,
            "ships": not dev or name in BUNDLED_RUNTIMES, "direct": direct, "via": via or []}


def read_text(path):
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")  # PowerShell's "pip freeze > file"
    return raw.decode("utf-8-sig", errors="replace")


def py_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def host(url):
    return (urlparse(url).hostname or "").lower()


def chains(roots, edges):
    """Shortest path from the app to every package: 'what pulled it in'."""
    seen = {r: [] for r in roots}
    queue = deque(roots)
    while queue:
        node = queue.popleft()
        for child in edges.get(node, ()):
            if child not in seen:
                seen[child] = seen[node] + [node]
                queue.append(child)
    return seen


# ---------------------------------------------------------------- npm

def npm_lock(path, source="lockfile"):
    data = json.loads(read_text(path))
    if "packages" not in data:
        return _npm_v1(data, source)
    entries, res = data["packages"], Result()
    tops = [p for p in entries if "node_modules/" not in "/" + p]

    def label(p):
        return entries[p].get("name") or p.split("node_modules/")[-1]

    def public(p):
        e = entries[p]
        if host(e.get("resolved", "")) == "registry.npmjs.org":
            return True
        parent = p.rpartition("/node_modules/")[0]
        return bool(e.get("inBundle") and "node_modules/" in parent and parent in entries and public(parent))

    def resolve(frm, name):
        base = frm
        while True:
            cand = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
            if cand in entries:
                return cand
            if not base:
                return None
            base = base.rpartition("/node_modules/")[0] if "/node_modules/" in base else ""

    edges = {}
    for p, e in entries.items():
        wanted = [*e.get("dependencies", {}), *e.get("optionalDependencies", {}), *e.get("peerDependencies", {})]
        if p in tops:
            wanted += e.get("devDependencies", {})
        edges[p] = [t for t in (resolve(p, n) for n in wanted) if t]
    how = chains(tops, edges)
    for p, e in entries.items():
        if p in tops or e.get("link") or not e.get("version"):
            continue
        path_to = [label(x) for x in how.get(p, []) if x not in tops]
        res.packages.append(pkg("npm", label(p), e["version"], source, public(p), bool(e.get("dev")), path_to,
                                direct=p in how and not path_to))
    return res


def _npm_v1(data, source):
    res = Result()

    def walk(deps):
        for name, e in deps.items():
            v = str(e.get("version", ""))
            alias = re.match(r"npm:(.+)@([^@]+)$", v)
            if alias:
                name, v = alias.groups()
            if re.match(r"\d", v):
                res.packages.append(pkg("npm", name, v, source, host(e.get("resolved", "")) == "registry.npmjs.org",
                                        bool(e.get("dev"))))
            walk(e.get("dependencies", {}))
    walk(data.get("dependencies", {}))
    return res


def package_json(path):
    data = json.loads(read_text(path))
    res = Result()
    for group, optional in (("dependencies", False), ("devDependencies", False), ("optionalDependencies", True)):
        for name, spec in (data.get(group) or {}).items():
            res.declared.append(("npm", name, str(spec), optional))
    return res


# ---------------------------------------------------------------- Python

_REQ = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _requirement(line, res, public=True, dev=False):
    """One PEP 508 requirement string."""
    body, _, marker = line.partition(";")
    m = _REQ.match(body.strip())
    if not m:
        res.gaps.append("could not read a requirement line")
        return
    name, spec = py_name(m[1]), m[3].strip().strip("()")
    if spec.startswith("@"):
        res.gaps.append(f"{name} is installed from a URL or path, so it cannot be looked up")
        return
    exact = re.fullmatch(r"={2,3}\s*([^\s,*]+)", spec)
    if exact:
        res.packages.append(pkg("PyPI", name, exact[1], "manifest", public, dev, direct=True))
    else:
        res.declared.append(("PyPI", name, spec, bool(marker.strip())))


def requirements(path, app_root=None, _seen=None):
    path = Path(path).resolve()
    seen = _seen if _seen is not None else set()
    res = Result()
    if path in seen:
        return res
    seen.add(path)
    text = re.sub(r"\\\r?\n", " ", read_text(path))
    lines = [re.sub(r"(^|\s)#.*$", "", ln).strip() for ln in text.splitlines()]
    indexes = [m[1] for ln in lines if (m := re.match(r"(?:-i|--index-url|--extra-index-url)[=\s]+(\S+)", ln))]
    public = all(host(u) in PUBLIC_PY_HOSTS for u in indexes)
    if not public:
        res.gaps.append(f"{path.name} uses a private package index, so its packages are not looked up")
    for ln in lines:
        inc = re.match(r"(?:-r|--requirement)[=\s]*(\S+)", ln)
        if inc:
            target = (path.parent / inc[1]).resolve()
            if (app_root is None or target.is_relative_to(Path(app_root).resolve())) and target.is_file():
                sub = requirements(target, app_root, seen)
                if not public:
                    for p in sub.packages:
                        p["public"] = False
                res.packages += sub.packages
                res.declared += sub.declared
                res.gaps += sub.gaps
            else:
                res.gaps.append(f"{path.name} includes a file that was not read: {inc[1]}")
        elif re.match(r"(-e|--editable)\b|[a-z+]+://|git\+|\.{0,2}[\\/]", ln):
            res.gaps.append(f"{path.name} installs something from a URL or path, which cannot be looked up")
        elif ln and not ln.startswith("-"):
            _requirement(re.sub(r"\s--(hash|config-settings|global-option).*$", "", ln), res, public)
    return res


def pyproject(path):
    data = tomllib.loads(read_text(path))
    res = Result()
    for r in data.get("project", {}).get("dependencies", []):
        _requirement(r, res)
    for group in data.get("dependency-groups", {}).values():
        for r in group:
            if isinstance(r, str):
                _requirement(r, res, dev=True)
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, spec in poetry.items():
        if name.lower() != "python":
            res.declared.append(("PyPI", py_name(name), str(spec), False))
    return res


def python_lock(path):
    """uv.lock and poetry.lock."""
    path = Path(path)
    data = tomllib.loads(read_text(path))
    res, edges, tops = Result(), {}, []
    is_uv = path.name == "uv.lock"
    for p in data.get("package", []):
        name = py_name(p["name"])
        src = p.get("source", {})
        deps = p.get("dependencies", [])
        names = [d["name"] for d in deps] if isinstance(deps, list) else list(deps)
        if is_uv and any(k in src for k in ("editable", "virtual")):
            tops.append(name)
            for group in p.get("dev-dependencies", {}).values():
                names += [d["name"] for d in group]
        edges[name] = [py_name(n) for n in names]
    how = chains(tops, edges)
    for p in data.get("package", []):
        name = py_name(p["name"])
        src = p.get("source", {})
        if name in tops or not p.get("version"):
            continue
        public = host(src.get("registry", "")) in PUBLIC_PY_HOSTS if is_uv else not src
        if is_uv and "registry" not in src:
            res.gaps.append(f"{name} comes from a URL, git or path, so it cannot be looked up")
        via = [x for x in how.get(name, []) if x not in tops]
        res.packages.append(pkg("PyPI", name, p["version"], "lockfile", public, via=via,
                                direct=name in how and not via))
    return res


def site_packages(env):
    env = Path(env)
    return [d for d in [env / "Lib" / "site-packages", *env.glob("lib/python*/site-packages")] if d.is_dir()]


def _requires(head):
    return [py_name(m[1]) for m in re.finditer(r"^Requires-Dist: *([A-Za-z0-9._-]+)(.*)$", head, re.M) if "extra ==" not in m[2]]


def own_folder(url, app_root):
    """True if a package was installed from inside the app itself: then it is the app, not a part of it."""
    if not app_root or not url.startswith("file:"):
        return False
    try:
        return Path(url2pathname(urlsplit(url).path)).resolve().is_relative_to(Path(app_root).resolve())
    except (OSError, ValueError):
        return False


def modules_of(dist_info):
    """Names a program can import from this installed package."""
    try:
        with (dist_info / "RECORD").open(encoding="utf-8", errors="replace", newline="") as f:
            files = [row[0] for row in csv.reader(f) if row]
    except (OSError, csv.Error):
        return set()
    out = set()
    for f in files:
        top, _, rest = f.partition("/")
        if rest and not top.endswith((".dist-info", ".data")) and top not in ("..", "__pycache__"):
            out.add(top)
        elif not rest and top.endswith((".py", ".pyd", ".so")):
            out.add(top.split(".")[0])
    return out


def shared_python(env, wanted, modules):
    """The part of a Python used by several apps that this one needs: what it names or imports, and what those bring.
    Also returns the modules that this Python does not have."""
    res, homes = python_env(env), {}
    for sp in site_packages(env):
        for info in sp.glob("*.dist-info"):
            for m in modules_of(info) & set(modules):
                homes.setdefault(m, set()).add(py_name(info.name[:-len(".dist-info")].rsplit("-", 1)[0]))
    by_name = {p["name"]: p for p in res.packages}
    first = (set(wanted) | {n for names in homes.values() for n in names}) & set(by_name)
    keep, todo = set(), list(first)
    while todo:
        n = todo.pop()
        if n not in keep and n in by_name:
            keep.add(n)
            todo += by_name[n]["requires"]
    for n in first:
        by_name[n]["direct"] = True
    res.packages = [p for p in res.packages if p["name"] in keep]
    res.gaps = [g for g in res.gaps if g.startswith("Python environment") or g.split(" ")[0] in keep]
    return res, sorted(set(modules) - set(homes))


def python_env(env, app_root=None):
    """Installed packages, from their own metadata. Nothing is imported or run."""
    res, seen, top = Result(), set(), set()
    found = [f for sp in site_packages(env) for pat in ("*.dist-info/METADATA", "*.egg-info/PKG-INFO")
             for f in sorted(sp.glob(pat))]
    if not found:
        res.gaps.append(f"Python environment {Path(env).name} has no readable packages")
    for meta in found:
        head = read_text(meta).replace("\r\n", "\n").split("\n\n", 1)[0]
        name, version = (re.search(rf"^{k}: *(\S+)", head, re.M) for k in ("Name", "Version"))
        if not name or not version:
            res.gaps.append(f"unreadable package metadata: {meta.parent.name}")
            continue
        name, version = py_name(name[1]), version[1]
        if (name, version) in seen:
            continue
        seen.add((name, version))
        public, origin = True, meta.parent / "direct_url.json"
        if origin.is_file():
            try:
                url = str(json.loads(read_text(origin)).get("url", ""))
                if own_folder(url, app_root):
                    top.update(_requires(head))
                    continue
                public = host(url) in PUBLIC_PY_HOSTS
            except (ValueError, AttributeError):
                public = False
            if not public:
                res.gaps.append(f"{name} was installed from a URL, git or path, so it is not looked up")
        p = pkg("PyPI", name, version, "installed", public, dev=name in PYTHON_TOOLS)
        p["requires"] = _requires(head)
        res.packages.append(p)
    for p in res.packages:
        p["direct"] = p["direct"] or p["name"] in top
    return res


# ---------------------------------------------------------------- others

def cargo_lock(path):
    res = Result()
    for p in tomllib.loads(read_text(path)).get("package", []):
        src = p.get("source", "")
        if src:
            public = "github.com/rust-lang/crates.io-index" in src or "index.crates.io" in src
            res.packages.append(pkg("crates.io", p["name"], p["version"], "lockfile", public))
    return res


def go_mod(path):
    text = re.sub(r"(?m)//(?!\s*indirect).*$", "", read_text(path))
    res = Result()
    lines = [ln for block in re.findall(r"(?ms)^require\s*\((.*?)^\)", text) for ln in block.splitlines()]
    lines += re.findall(r"(?m)^require\s+([^(\s].*)$", text)
    for ln in lines:
        m = re.match(r"\s*(\S+)\s+v(\S+)(.*)$", ln)
        if m:
            # Only well-known public hosts: a module path can name a private server.
            public = m[1].split("/")[0] in {"github.com", "golang.org", "google.golang.org", "gopkg.in", "go.uber.org",
                                            "k8s.io", "gitlab.com", "cloud.google.com", "go.opentelemetry.io"}
            res.packages.append(pkg("Go", m[1], m[2], "lockfile", public, direct="indirect" not in m[3]))
    if re.search(r"(?m)^replace\b", text):
        res.gaps.append("go.mod has replace lines; the replacements are not checked")
    return res


def csproj(path):
    res = Result()
    for el in ET.fromstring(read_text(path)).iter():
        if el.tag.rpartition("}")[2] != "PackageReference" or not el.get("Include"):
            continue
        version = el.get("Version") or next((c.text for c in el if c.tag.rpartition("}")[2] == "Version"), None)
        exact = re.fullmatch(r"\[?(\d[^\s,*\]]*)\]?", (version or "").strip())
        if exact:
            res.packages.append(pkg("NuGet", el.get("Include"), exact[1], "manifest", direct=True))
        else:
            res.declared.append(("NuGet", el.get("Include"), version or "", False))
    if res.packages or res.declared:
        res.gaps.append(f"{Path(path).name} lists direct packages only; what they pull in is unknown")
    return res


def nuget_lock(path):
    res = Result()
    for deps in json.loads(read_text(path)).get("dependencies", {}).values():
        for name, e in deps.items():
            if e.get("resolved") and e.get("type") != "Project":
                res.packages.append(pkg("NuGet", name, e["resolved"], "lockfile", direct=e.get("type") == "Direct"))
    return res


def reader_for(name):
    low = name.lower()
    if low in ("package-lock.json", "npm-shrinkwrap.json"):
        return npm_lock
    if low == "package.json":
        return package_json
    if low in ("uv.lock", "poetry.lock"):
        return python_lock
    if low == "pyproject.toml":
        return pyproject
    if re.fullmatch(r"requirements.*\.(txt|in)", low):
        return requirements
    if low == "cargo.lock":
        return cargo_lock
    if low == "go.mod":
        return go_mod
    if low.endswith((".csproj", ".fsproj", ".vbproj")):
        return csproj
    if low == "packages.lock.json":
        return nuget_lock
    return None
