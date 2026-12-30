//! Read package lists from lockfiles, manifests and installed environments.
//!
//! `public` is true only when there is evidence that the package comes from a public registry;
//! nothing else is ever sent to a lookup service.
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::types::{Package, Seen};
use crate::util::{self, Res, fail, rx};

/// npm marks these "dev", but they are packed into the finished app.
const BUNDLED_RUNTIMES: [&str; 3] = ["electron", "electron-nightly", "nw"];
const PYTHON_TOOLS: [&str; 3] = ["pip", "setuptools", "wheel"];
const PUBLIC_PY_HOSTS: [&str; 5] = ["pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org", "repo.radeon.com"];
const PUBLIC_GO_HOSTS: [&str; 9] = [
    "github.com", "golang.org", "google.golang.org", "gopkg.in", "go.uber.org", "k8s.io", "gitlab.com", "cloud.google.com", "go.opentelemetry.io",
];
pub const UNSUPPORTED: [&str; 16] = [
    "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "Pipfile.lock", "pdm.lock", "Gemfile.lock", "composer.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "gradle.lockfile", "packages.config", "environment.yml", "pubspec.lock", "mix.lock",
];

/// Wanted, but the version is unknown.
#[derive(Debug, Clone)]
pub struct Declared {
    pub ecosystem: &'static str,
    pub name: String,
    pub spec: String,
    pub optional: bool,
}

#[derive(Debug, Default)]
pub struct Found {
    pub packages: Vec<Package>, // found_in holds the kind of source, without a path yet
    pub declared: Vec<Declared>,
    pub gaps: Vec<String>, // things not covered, in plain words
}

impl Found {
    fn declare(&mut self, ecosystem: &'static str, name: impl Into<String>, spec: impl Into<String>, optional: bool) {
        self.declared.push(Declared { ecosystem, name: name.into(), spec: spec.into(), optional });
    }
}

fn package(ecosystem: &str, name: &str, version: &str, source: &str, public: bool, dev: bool) -> Package {
    Package {
        ecosystem: ecosystem.into(),
        name: name.into(),
        version: version.into(),
        public,
        ships: !dev || BUNDLED_RUNTIMES.contains(&name),
        found_in: vec![Seen { kind: source.into(), path: String::new() }],
        ..Package::default()
    }
}

pub fn read_text(path: &Path) -> Res<String> {
    let raw = std::fs::read(path)?;
    let wide = |f: fn([u8; 2]) -> u16| -> Res<String> {
        let units: Vec<u16> = raw[2..].chunks_exact(2).map(|b| f([b[0], b[1]])).collect();
        String::from_utf16(&units).or_else(|_| fail("the text is broken"))
    };
    match raw.get(..2) {
        Some([0xff, 0xfe]) => wide(u16::from_le_bytes), // PowerShell's "pip freeze > file"
        Some([0xfe, 0xff]) => wide(u16::from_be_bytes),
        _ => Ok(String::from_utf8_lossy(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw)).into_owned()),
    }
}

fn read_json(path: &Path) -> Res<Value> {
    serde_json::from_str(&read_text(path)?).or_else(|_| fail("not valid JSON"))
}

fn read_toml(path: &Path) -> Res<toml::Table> {
    read_text(path)?.parse().or_else(|_| fail("not valid TOML"))
}

pub fn py_name(name: &str) -> String {
    rx!(r"[-_.]+").replace_all(name, "-").to_lowercase()
}

/// The server name in an address, in small letters, or "".
pub fn host(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else { return String::new() };
    let at = rest.split(['/', '?', '#']).next().unwrap_or("");
    let at = at.rsplit_once('@').map_or(at, |x| x.1);
    if let Some(v6) = at.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_lowercase();
    }
    at.split(':').next().unwrap_or("").to_lowercase()
}

/// Shortest path from the app to every package: what pulled it in.
pub fn chains(roots: &[String], edges: &HashMap<String, Vec<String>>) -> HashMap<String, Vec<String>> {
    let mut seen: HashMap<String, Vec<String>> = roots.iter().map(|r| (r.clone(), vec![])).collect();
    let mut queue: VecDeque<String> = roots.iter().cloned().collect();
    while let Some(node) = queue.pop_front() {
        for child in edges.get(&node).into_iter().flatten() {
            if !seen.contains_key(child) {
                let mut way = seen[&node].clone();
                way.push(node.clone());
                seen.insert(child.clone(), way);
                queue.push_back(child.clone());
            }
        }
    }
    seen
}

// ---------------------------------------------------------------- npm

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn truth(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub fn npm_lock(path: &Path, source: &str) -> Res<Found> {
    let data = read_json(path)?;
    let mut res = Found::default();
    let Some(entries) = data.get("packages") else {
        if let Some(d) = data.get("dependencies").and_then(Value::as_object) {
            npm_v1(d, source, &mut res);
        }
        return Ok(res);
    };
    let Some(entries) = entries.as_object() else { return fail("not a lockfile") };
    let is_top = |p: &str| !format!("/{p}").contains("node_modules/");
    let label = |p: &str| match text(&entries[p], "name") {
        "" => p.rsplit("node_modules/").next().unwrap_or(p).to_string(),
        n => n.to_string(),
    };
    fn public(entries: &Map<String, Value>, p: &str) -> bool {
        let e = &entries[p];
        if host(text(e, "resolved")) == "registry.npmjs.org" {
            return true;
        }
        let parent = p.rsplit_once("/node_modules/").map_or("", |x| x.0);
        truth(e, "inBundle") && parent.contains("node_modules/") && entries.contains_key(parent) && public(entries, parent)
    }
    let resolve = |from: &str, name: &str| -> Option<String> {
        let mut base = from;
        loop {
            let c = if base.is_empty() { format!("node_modules/{name}") } else { format!("{base}/node_modules/{name}") };
            if entries.contains_key(&c) {
                return Some(c);
            }
            if base.is_empty() {
                return None;
            }
            base = base.rsplit_once("/node_modules/").map_or("", |x| x.0);
        }
    };
    let mut edges = HashMap::new();
    for (p, e) in entries {
        let mut groups = vec!["dependencies", "optionalDependencies", "peerDependencies"];
        if is_top(p) {
            groups.push("devDependencies");
        }
        let names = groups.iter().filter_map(|g| e.get(*g).and_then(Value::as_object)).flat_map(|o| o.keys());
        edges.insert(p.clone(), names.filter_map(|n| resolve(p, n)).collect());
    }
    let tops: Vec<String> = entries.keys().filter(|p| is_top(p)).cloned().collect();
    let how = chains(&tops, &edges);
    for (p, e) in entries {
        if is_top(p) || truth(e, "link") || text(e, "version").is_empty() {
            continue;
        }
        let way = how.get(p);
        let via: Vec<String> = way.into_iter().flatten().filter(|x| !is_top(x)).map(|x| label(x)).collect();
        let mut k = package("npm", &label(p), text(e, "version"), source, public(entries, p), truth(e, "dev"));
        k.direct = way.is_some() && via.is_empty();
        k.via = via;
        res.packages.push(k);
    }
    Ok(res)
}

fn npm_v1(deps: &Map<String, Value>, source: &str, res: &mut Found) {
    for (name, e) in deps {
        let (mut name, mut v) = (name.as_str(), text(e, "version"));
        if let Some(m) = rx!(r"^npm:(.+)@([^@]+)$").captures(v) {
            (name, v) = (m.get(1).unwrap().as_str(), m.get(2).unwrap().as_str());
        }
        if v.starts_with(|c: char| c.is_ascii_digit()) {
            res.packages.push(package("npm", name, v, source, host(text(e, "resolved")) == "registry.npmjs.org", truth(e, "dev")));
        }
        if let Some(d) = e.get("dependencies").and_then(Value::as_object) {
            npm_v1(d, source, res);
        }
    }
}

fn package_json(path: &Path) -> Res<Found> {
    let data = read_json(path)?;
    if !data.is_object() {
        return fail("not a package list");
    }
    let mut res = Found::default();
    for (group, optional) in [("dependencies", false), ("devDependencies", false), ("optionalDependencies", true)] {
        for (name, spec) in data.get(group).and_then(Value::as_object).into_iter().flatten() {
            res.declare("npm", name, spec.as_str().map_or_else(|| spec.to_string(), str::to_string), optional);
        }
    }
    Ok(res)
}

// ---------------------------------------------------------------- Python

/// One PEP 508 requirement string.
fn requirement(line: &str, res: &mut Found, public: bool, dev: bool) {
    let (body, marker) = line.split_once(';').unwrap_or((line, ""));
    let Some(m) = rx!(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$").captures(body.trim()) else {
        res.gaps.push("could not read a requirement line".into());
        return;
    };
    let (name, spec) = (py_name(&m[1]), m[3].trim().trim_matches(['(', ')']).to_string());
    if spec.starts_with('@') {
        res.gaps.push(format!("{name} is installed from a URL or path, so it cannot be looked up"));
    } else if let Some(v) = rx!(r"^={2,3}\s*([^\s,*]+)$").captures(&spec) {
        let mut p = package("PyPI", &name, &v[1], "manifest", public, dev);
        p.direct = true;
        res.packages.push(p);
    } else {
        res.declare("PyPI", name, spec, !marker.trim().is_empty());
    }
}

fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'])
}

pub fn requirements(path: &Path, app_root: Option<&Path>) -> Res<Found> {
    requirements_in(path, app_root, &mut HashSet::new())
}

fn requirements_in(path: &Path, app_root: Option<&Path>, seen: &mut HashSet<PathBuf>) -> Res<Found> {
    let path = util::resolve(path);
    let mut res = Found::default();
    if !seen.insert(path.clone()) {
        return Ok(res);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let text = read_text(&path)?;
    let text = rx!(r"\\\r?\n").replace_all(&text, " ");
    let lines: Vec<String> = split_lines(&text).map(|l| rx!(r"(^|\s)#.*$").replace(l, "").trim().to_string()).collect();
    let public = lines
        .iter()
        .filter_map(|l| rx!(r"^(?:-i|--index-url|--extra-index-url)[=\s]+(\S+)").captures(l))
        .all(|m| PUBLIC_PY_HOSTS.contains(&host(&m[1]).as_str()));
    if !public {
        res.gaps.push(format!("{name} uses a private package index, so its packages are not looked up"));
    }
    for l in &lines {
        if let Some(m) = rx!(r"^(?:-r|--requirement)[=\s]*(\S+)").captures(l) {
            let target = util::resolve(&path.parent().unwrap_or(Path::new("")).join(&m[1]));
            if app_root.is_none_or(|r| target.starts_with(util::resolve(r))) && target.is_file() {
                let mut sub = requirements_in(&target, app_root, seen)?;
                if !public {
                    sub.packages.iter_mut().for_each(|p| p.public = false);
                }
                res.packages.append(&mut sub.packages);
                res.declared.append(&mut sub.declared);
                res.gaps.append(&mut sub.gaps);
            } else {
                res.gaps.push(format!("{name} includes a file that was not read: {}", &m[1]));
            }
        } else if rx!(r"^(?:(?:-e|--editable)\b|[a-z+]+://|git\+|\.{0,2}[\\/])").is_match(l) {
            res.gaps.push(format!("{name} installs something from a URL or path, which cannot be looked up"));
        } else if !l.is_empty() && !l.starts_with('-') {
            requirement(&rx!(r"\s--(hash|config-settings|global-option).*$").replace(l, ""), &mut res, public, false);
        }
    }
    Ok(res)
}

fn inner<'a>(t: &'a toml::Table, keys: &[&str]) -> Option<&'a toml::Table> {
    keys.iter().try_fold(t, |t, k| t.get(*k)?.as_table())
}

fn strings(v: Option<&toml::Value>) -> impl Iterator<Item = &str> {
    v.and_then(toml::Value::as_array).into_iter().flatten().filter_map(toml::Value::as_str)
}

fn pyproject(path: &Path) -> Res<Found> {
    let data = read_toml(path)?;
    let mut res = Found::default();
    for r in strings(inner(&data, &["project"]).and_then(|p| p.get("dependencies"))) {
        requirement(r, &mut res, true, false);
    }
    for (_, group) in inner(&data, &["dependency-groups"]).into_iter().flatten() {
        for r in strings(Some(group)) {
            requirement(r, &mut res, true, true);
        }
    }
    for (name, spec) in inner(&data, &["tool", "poetry", "dependencies"]).into_iter().flatten() {
        if name.to_lowercase() != "python" {
            let spec = spec.as_str().or_else(|| spec.get("version").and_then(toml::Value::as_str)).unwrap_or("");
            res.declare("PyPI", py_name(name), spec, false);
        }
    }
    Ok(res)
}

/// uv.lock and poetry.lock.
fn python_lock(path: &Path) -> Res<Found> {
    let data = read_toml(path)?;
    let is_uv = path.file_name().is_some_and(|n| n == "uv.lock");
    let none = vec![];
    let list: Vec<&toml::Table> = data.get("package").and_then(toml::Value::as_array).unwrap_or(&none).iter().filter_map(toml::Value::as_table).collect();
    let named = |p: &toml::Table| py_name(p.get("name").and_then(toml::Value::as_str).unwrap_or(""));
    let wanted = |v: Option<&toml::Value>| -> Vec<String> {
        match v {
            Some(toml::Value::Array(a)) => a.iter().filter_map(|d| d.get("name")?.as_str()).map(py_name).collect(),
            Some(toml::Value::Table(t)) => t.keys().map(|k| py_name(k)).collect(),
            _ => vec![],
        }
    };
    let empty = toml::Table::new();
    let source = |p: &toml::Table| p.get("source").and_then(toml::Value::as_table).cloned().unwrap_or_else(|| empty.clone());
    let (mut res, mut edges, mut tops) = (Found::default(), HashMap::new(), vec![]);
    for p in &list {
        let (name, src) = (named(p), source(p));
        let mut names = wanted(p.get("dependencies"));
        if is_uv && (src.contains_key("editable") || src.contains_key("virtual")) {
            tops.push(name.clone());
            for (_, group) in inner(p, &["dev-dependencies"]).into_iter().flatten() {
                names.append(&mut wanted(Some(group)));
            }
        }
        edges.insert(name, names);
    }
    let how = chains(&tops, &edges);
    for p in &list {
        let (name, src) = (named(p), source(p));
        let version = p.get("version").and_then(toml::Value::as_str).unwrap_or("");
        if tops.contains(&name) || version.is_empty() {
            continue;
        }
        let registry = src.get("registry").and_then(toml::Value::as_str);
        let public = if is_uv { PUBLIC_PY_HOSTS.contains(&host(registry.unwrap_or("")).as_str()) } else { src.is_empty() };
        if is_uv && registry.is_none() {
            res.gaps.push(format!("{name} comes from a URL, git or path, so it cannot be looked up"));
        }
        let mut k = package("PyPI", &name, version, "lockfile", public, false);
        k.via = how.get(&name).into_iter().flatten().filter(|x| !tops.contains(x)).cloned().collect();
        k.direct = how.contains_key(&name) && k.via.is_empty();
        res.packages.push(k);
    }
    Ok(res)
}

/// The entries of a folder, sorted by path. Empty if it cannot be read.
fn listing(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    v.sort();
    v
}

fn ends_with(p: &Path, end: &str) -> bool {
    p.file_name().is_some_and(|n| n.to_string_lossy().ends_with(end))
}

fn site_packages(env: &Path) -> Vec<PathBuf> {
    let mut out = vec![env.join("Lib").join("site-packages")];
    out.extend(listing(&env.join("lib")).into_iter().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("python"))).map(|p| p.join("site-packages")));
    out.retain(|p| p.is_dir());
    out
}

fn requires(head: &str) -> Vec<String> {
    rx!(r"(?m)^Requires-Dist: *([A-Za-z0-9._-]+)(.*)$").captures_iter(head).filter(|m| !m[2].contains("extra ==")).map(|m| py_name(&m[1])).collect()
}

/// True if a package was installed from inside the app itself: then it is the app, not a part of it.
fn own_folder(url: &str, app_root: Option<&Path>) -> bool {
    let (Some(root), Some(rest)) = (app_root, url.strip_prefix("file:")) else { return false };
    let path = rest.strip_prefix("//").map_or(rest, |r| &r[r.find('/').unwrap_or(r.len())..]);
    let path = percent_encoding::percent_decode_str(path.split(['?', '#']).next().unwrap_or("")).decode_utf8_lossy().into_owned();
    let path = if cfg!(windows) { path.trim_start_matches('/') } else { &path };
    util::resolve(Path::new(path)).starts_with(util::resolve(root))
}

/// Names a program can import from this installed package.
fn modules_of(dist_info: &Path) -> HashSet<String> {
    let Ok(raw) = std::fs::read(dist_info.join("RECORD")) else { return HashSet::new() };
    let raw = String::from_utf8_lossy(&raw);
    raw.lines()
        .filter_map(|l| match l.strip_prefix('"') {
            Some(q) => q.split('"').next(),
            None => l.split(',').next(),
        })
        .filter_map(|f| match f.split_once('/') {
            Some((top, rest)) if !rest.is_empty() => {
                (!top.ends_with(".dist-info") && !top.ends_with(".data") && top != ".." && top != "__pycache__").then(|| top.to_string())
            }
            Some(_) => None,
            None => [".py", ".pyd", ".so"].iter().any(|e| f.ends_with(e)).then(|| f.split('.').next().unwrap_or("").to_string()),
        })
        .collect()
}

/// The part of a Python used by several apps that this one needs: what it names or imports, and what those bring.
/// Also returns the modules that this Python does not have.
pub fn shared_python(env: &Path, wanted: &HashSet<String>, modules: &BTreeSet<String>) -> Res<(Found, Vec<String>)> {
    let mut res = python_env(env, None)?;
    let mut homes: HashMap<String, HashSet<String>> = HashMap::new();
    for info in site_packages(env).iter().flat_map(|sp| listing(sp)).filter(|p| ends_with(p, ".dist-info")) {
        let name = info.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let name = name.trim_end_matches(".dist-info");
        let name = py_name(name.rsplit_once('-').map_or(name, |x| x.0));
        for m in modules_of(&info).into_iter().filter(|m| modules.contains(m)) {
            homes.entry(m).or_default().insert(name.clone());
        }
    }
    let needs: HashMap<String, Vec<String>> = res.packages.iter().map(|p| (p.name.clone(), p.requires.clone())).collect();
    let first: HashSet<String> = wanted.iter().chain(homes.values().flatten()).filter(|n| needs.contains_key(*n)).cloned().collect();
    let (mut keep, mut todo) = (HashSet::new(), first.iter().cloned().collect::<Vec<_>>());
    while let Some(n) = todo.pop() {
        if needs.contains_key(&n) && keep.insert(n.clone()) {
            todo.extend(needs[&n].iter().cloned());
        }
    }
    res.packages.retain(|p| keep.contains(&p.name));
    for p in &mut res.packages {
        p.direct |= first.contains(&p.name);
    }
    res.gaps.retain(|g| g.starts_with("Python environment") || keep.contains(g.split(' ').next().unwrap_or("")));
    let absent = modules.iter().filter(|m| !homes.contains_key(*m)).cloned().collect();
    Ok((res, absent))
}

/// Installed packages, from their own metadata. Nothing is imported or run.
pub fn python_env(env: &Path, app_root: Option<&Path>) -> Res<Found> {
    let (mut res, mut seen, mut top) = (Found::default(), HashSet::new(), HashSet::new());
    let mut found = vec![];
    for sp in site_packages(env) {
        let inside = listing(&sp);
        for (end, file) in [(".dist-info", "METADATA"), (".egg-info", "PKG-INFO")] {
            found.extend(inside.iter().filter(|p| ends_with(p, end)).map(|p| p.join(file)).filter(|p| p.exists()));
        }
    }
    if found.is_empty() {
        res.gaps.push(format!("Python environment {} has no readable packages", env.file_name().unwrap_or_default().to_string_lossy()));
    }
    for meta in found {
        let text = read_text(&meta)?.replace("\r\n", "\n");
        let head = text.split("\n\n").next().unwrap_or("");
        let folder = meta.parent().unwrap_or(Path::new(""));
        let (Some(name), Some(version)) = (rx!(r"(?m)^Name: *(\S+)").captures(head), rx!(r"(?m)^Version: *(\S+)").captures(head)) else {
            res.gaps.push(format!("unreadable package metadata: {}", folder.file_name().unwrap_or_default().to_string_lossy()));
            continue;
        };
        let (name, version) = (py_name(&name[1]), version[1].to_string());
        if !seen.insert((name.clone(), version.clone())) {
            continue;
        }
        let (mut public, origin) = (true, folder.join("direct_url.json"));
        if origin.is_file() {
            let url = read_json(&origin).ok().filter(Value::is_object).map(|v| text_of(&v, "url"));
            if own_folder(url.as_deref().unwrap_or(""), app_root) {
                top.extend(requires(head));
                continue;
            }
            public = url.is_some_and(|u| PUBLIC_PY_HOSTS.contains(&host(&u).as_str()));
            if !public {
                res.gaps.push(format!("{name} was installed from a URL, git or path, so it is not looked up"));
            }
        }
        let mut p = package("PyPI", &name, &version, "installed", public, PYTHON_TOOLS.contains(&name.as_str()));
        p.requires = requires(head);
        res.packages.push(p);
    }
    for p in &mut res.packages {
        p.direct |= top.contains(&p.name);
    }
    Ok(res)
}

fn text_of(v: &Value, key: &str) -> String {
    text(v, key).to_string()
}

// ---------------------------------------------------------------- others

fn cargo_lock(path: &Path) -> Res<Found> {
    let data = read_toml(path)?;
    let mut res = Found::default();
    for p in data.get("package").and_then(toml::Value::as_array).into_iter().flatten() {
        let at = |k: &str| p.get(k).and_then(toml::Value::as_str).unwrap_or("");
        let src = at("source");
        if !src.is_empty() {
            let public = src.contains("github.com/rust-lang/crates.io-index") || src.contains("index.crates.io");
            res.packages.push(package("crates.io", at("name"), at("version"), "lockfile", public, false));
        }
    }
    Ok(res)
}

fn go_mod(path: &Path) -> Res<Found> {
    // Comments go, except "// indirect", which means something here.
    let text: String = read_text(path)?
        .split('\n')
        .map(|l| {
            let end = l.match_indices("//").find(|(i, _)| !l[i + 2..].trim_start().starts_with("indirect")).map_or(l.len(), |x| x.0);
            format!("{}\n", &l[..end])
        })
        .collect();
    let mut res = Found::default();
    let mut lines: Vec<&str> = rx!(r"(?ms)^require\s*\((.*?)^\)").captures_iter(&text).flat_map(|m| m.get(1).unwrap().as_str().lines()).collect();
    lines.extend(rx!(r"(?m)^require\s+([^(\s].*)$").captures_iter(&text).map(|m| m.get(1).unwrap().as_str()));
    for l in lines {
        if let Some(m) = rx!(r"^\s*(\S+)\s+v(\S+)(.*)$").captures(l) {
            // Only well-known public hosts: a module path can name a private server.
            let public = PUBLIC_GO_HOSTS.contains(&m[1].split('/').next().unwrap_or(""));
            let mut p = package("Go", &m[1], &m[2], "lockfile", public, false);
            p.direct = !m[3].contains("indirect");
            res.packages.push(p);
        }
    }
    if rx!(r"(?m)^replace\b").is_match(&text) {
        res.gaps.push("go.mod has replace lines; the replacements are not checked".into());
    }
    Ok(res)
}

fn csproj(path: &Path) -> Res<Found> {
    let text = read_text(path)?;
    let xml = roxmltree::Document::parse(&text).or_else(|_| fail("not valid XML"))?;
    let mut res = Found::default();
    for el in xml.descendants().filter(|n| n.tag_name().name() == "PackageReference") {
        let Some(name) = el.attribute("Include").filter(|n| !n.is_empty()) else { continue };
        let version = el
            .attribute("Version")
            .filter(|v| !v.is_empty())
            .or_else(|| el.children().find(|c| c.tag_name().name() == "Version").and_then(|c| c.text()))
            .unwrap_or("");
        if let Some(v) = rx!(r"^\[?(\d[^\s,*\]]*)\]?$").captures(version.trim()) {
            let mut p = package("NuGet", name, &v[1], "manifest", true, false);
            p.direct = true;
            res.packages.push(p);
        } else {
            res.declare("NuGet", name, version, false);
        }
    }
    if !res.packages.is_empty() || !res.declared.is_empty() {
        res.gaps.push(format!("{} lists direct packages only; what they pull in is unknown", path.file_name().unwrap_or_default().to_string_lossy()));
    }
    Ok(res)
}

fn nuget_lock(path: &Path) -> Res<Found> {
    let data = read_json(path)?;
    let mut res = Found::default();
    for (_, deps) in data.get("dependencies").and_then(Value::as_object).into_iter().flatten() {
        for (name, e) in deps.as_object().into_iter().flatten() {
            if !text(e, "resolved").is_empty() && text(e, "type") != "Project" {
                let mut p = package("NuGet", name, text(e, "resolved"), "lockfile", true, false);
                p.direct = text(e, "type") == "Direct";
                res.packages.push(p);
            }
        }
    }
    Ok(res)
}

/// Does AppGlue read files of this name?
pub fn is_manifest(name: &str) -> bool {
    kind(name).is_some()
}

fn kind(name: &str) -> Option<&'static str> {
    let low = name.to_lowercase();
    Some(match low.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" => "npm_lock",
        "package.json" => "package_json",
        "uv.lock" | "poetry.lock" => "python_lock",
        "pyproject.toml" => "pyproject",
        "cargo.lock" => "cargo_lock",
        "go.mod" => "go_mod",
        "packages.lock.json" => "nuget_lock",
        l if l.starts_with("requirements") && (l.ends_with(".txt") || l.ends_with(".in")) => "requirements",
        l if [".csproj", ".fsproj", ".vbproj"].iter().any(|e| l.ends_with(e)) => "csproj",
        _ => return None,
    })
}

pub fn read_manifest(path: &Path, app_root: &Path) -> Res<Found> {
    match kind(&path.file_name().unwrap_or_default().to_string_lossy()) {
        Some("npm_lock") => npm_lock(path, "lockfile"),
        Some("package_json") => package_json(path),
        Some("python_lock") => python_lock(path),
        Some("pyproject") => pyproject(path),
        Some("cargo_lock") => cargo_lock(path),
        Some("go_mod") => go_mod(path),
        Some("nuget_lock") => nuget_lock(path),
        Some("requirements") => requirements(path, Some(app_root)),
        Some("csproj") => csproj(path),
        _ => fail("no reader for this file"),
    }
}

/// Which packages pulled in each installed Python package, for those where nothing says so yet.
pub fn python_chains(packages: &mut IndexMap<(String, String, String, String), Package>) {
    let mut parts: IndexMap<String, Vec<usize>> = IndexMap::new();
    for (i, p) in packages.values().enumerate().filter(|(_, p)| p.ecosystem == "PyPI") {
        parts.entry(p.component.clone()).or_default().push(i);
    }
    for group in parts.values() {
        // Of two versions of one package, the last one speaks for it.
        let by_name: IndexMap<String, usize> = group.iter().map(|&i| (packages[i].name.clone(), i)).collect();
        let tops: Vec<String> = by_name.iter().filter(|(_, i)| packages[**i].direct).map(|(n, _)| n.clone()).collect();
        let edges = by_name.iter().map(|(n, i)| (n.clone(), packages[*i].requires.clone())).collect();
        let how = chains(&tops, &edges);
        for (n, &i) in &by_name {
            let p = &mut packages[i];
            if p.via.is_empty() && !p.direct {
                p.via = how.get(n).cloned().unwrap_or_default();
            }
        }
    }
}
