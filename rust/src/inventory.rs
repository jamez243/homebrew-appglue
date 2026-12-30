//! Find apps, read what they are made of, and note where they live and who built them.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use indexmap::IndexMap;
use ruff_python_ast::Stmt;
use ruff_python_ast::statement_visitor::{StatementVisitor, walk_stmt};

use crate::config::{Config, Facts, norm};
use crate::readers::{self, Declared, Found, py_name};
use crate::types::{App, Inventory, Package, Passed, Repo, ScanHome, Seen};
use crate::util::{self, Res, hidden, now, rx};

const SKIP: [&str; 15] = [
    "node_modules", ".git", "__pycache__", "site-packages", ".cache", ".npm-cache", "uv-cache", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", "target", "appdata",
];
const CODE: [&str; 27] = [
    "py", "pyw", "js", "mjs", "cjs", "ts", "tsx", "jsx", "ps1", "psm1", "bat", "cmd", "sh", "vbs", "go", "rs", "cs", "java", "kt", "swift", "c", "cpp",
    "php", "rb", "lua", "html", "css",
];
/// Words in a commit that tell which coding agent took part.
const AGENT_TRAILERS: [(&str, &str); 10] = [
    ("claude", "Claude"), ("codex", "Codex"), ("openai", "Codex"), ("copilot", "Copilot"), ("cursor", "Cursor"), ("gemini", "Gemini"), ("jules", "Gemini"),
    ("aider", "Aider"), ("kiro", "Kiro"), ("devin", "Devin"),
];
const AGENT_FILES: [(&str, &str); 8] = [
    ("claude.md", "Claude"), (".claude", "Claude"), (".codex", "Codex"), (".cursor", "Cursor"), (".cursorrules", "Cursor"), (".kiro", "Kiro"),
    ("gemini.md", "Gemini"), (".aider.conf.yml", "Aider"),
];

pub const LEFT_OUT: &str = "left out by you";
pub const PATTERN: &str = "matches a name pattern";
pub const WAITING: &str = "waiting for approval on this computer";
pub const NO_ROOT: &str = "root folder not found";
pub const CLOSED: &str = "could not open this folder";

struct Entry {
    name: String,
    low: String,
    path: PathBuf,
    dir: bool,
}

/// What is in a folder, sorted by name. Links are left out: following one could lead anywhere.
fn entries(dir: &Path) -> std::io::Result<Vec<Entry>> {
    let mut v = vec![];
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let Ok(kind) = e.file_type() else { continue };
        if !kind.is_symlink() {
            let name = e.file_name().to_string_lossy().into_owned();
            v.push(Entry { low: name.to_lowercase(), name, path: e.path(), dir: kind.is_dir() });
        }
    }
    v.sort_by(|a, b| a.low.cmp(&b.low));
    Ok(v)
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn norm_path(p: &Path) -> String {
    norm(&p.to_string_lossy())
}

#[derive(Default)]
struct Walk {
    manifests: Vec<PathBuf>,
    envs: Vec<PathBuf>,
    repos: Vec<PathBuf>,
    docker: Vec<PathBuf>,
    unsupported: Vec<PathBuf>,
    node_dirs: Vec<PathBuf>,
    hidden: Vec<String>,
    code: usize,
    agents: BTreeSet<&'static str>,
    unreadable: Vec<PathBuf>,
    python: Vec<PathBuf>,
    built: bool,
}

/// Collect what matters under root. Never follows links.
fn walk(root: &Path, hide: &[String], recurse: bool, stop: &HashSet<String>, leave: &HashSet<String>) -> Walk {
    let mut found = Walk::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(here) = stack.pop() {
        let Ok(inside) = entries(&here) else {
            found.unreadable.push(here);
            continue;
        };
        let locked = inside.iter().any(|e| e.name == "package-lock.json" || e.name == "npm-shrinkwrap.json");
        for e in inside {
            let low = e.low.as_str();
            if here == root {
                found.agents.extend(AGENT_FILES.iter().filter(|a| a.0 == low).map(|a| a.1));
            }
            if e.dir {
                let env = e.path.join("pyvenv.cfg").is_file();
                if low == ".git" {
                    found.repos.push(here.clone());
                }
                if low == "node_modules" {
                    found.node_dirs.push(e.path.clone());
                }
                if env {
                    found.envs.push(e.path);
                } else if !recurse {
                } else if SKIP.contains(&low) || stop.contains(&norm_path(&e.path)) {
                    found.built |= low == "dist" || low == "build";
                } else if hidden(&e.name, hide) || leave.contains(&norm_path(&e.path)) {
                    found.hidden.push(text(&e.path));
                } else {
                    stack.push(e.path);
                }
                continue;
            }
            if low == ".git" {
                found.repos.push(here.clone()); // worktrees and submodules use a file
            }
            let end = Path::new(low).extension().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            if CODE.contains(&end.as_str()) || end == "ahk" {
                found.code += 1;
                if end == "py" || end == "pyw" {
                    found.python.push(e.path.clone());
                }
            }
            if low == "dockerfile" || low.starts_with("dockerfile.") || low.ends_with(".dockerfile") {
                found.docker.push(e.path.clone());
            }
            if readers::UNSUPPORTED.contains(&e.name.as_str()) {
                found.unsupported.push(e.path.clone());
            }
            if e.name == "package.json" && locked {
                continue; // the lockfile says it better
            }
            if readers::is_manifest(&e.name) {
                found.manifests.push(e.path);
            }
        }
    }
    found
}

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    // fsmonitor off: a repo's own config must not be able to start programs here.
    let mut c = Command::new("git");
    c.args(["-c", "core.fsmonitor=false", "-C"]).arg(repo).args(args).env("GIT_OPTIONAL_LOCKS", "0");
    util::run(&mut c, None, Duration::from_secs(60)).ok().filter(util::Ran::ok).map(|r| r.out.trim().to_string())
}

fn repo_info(repo: &Path) -> Repo {
    let status = git(repo, &["status", "--porcelain"]);
    let log = git(repo, &["log", "-n", "500", "--format=%an <%ae>%n%b"]).unwrap_or_default();
    let mut agents = BTreeSet::new();
    for l in log.lines() {
        if rx!(r"(?i)^(co-authored-by:|generated (with|by)|🤖)").is_match(l.trim()) || rx!(r"^.+ <.+@.+>$").is_match(l) {
            let words: HashSet<String> = rx!(r"\w+").find_iter(l).map(|m| m.as_str().to_lowercase()).collect();
            agents.extend(AGENT_TRAILERS.iter().filter(|a| words.contains(a.0)).map(|a| a.1.to_string()));
        }
    }
    Repo {
        path: text(repo),
        // Working folders (git worktrees) of one repo share this folder, so the site can show them as one.
        shared: git(repo, &["rev-parse", "--path-format=absolute", "--git-common-dir"]).unwrap_or_default(),
        remote: git(repo, &["remote", "get-url", "origin"]).filter(|r| !r.is_empty()).map(|r| without_sign_in(&r)),
        last_commit: git(repo, &["log", "-1", "--format=%cI"]),
        head: git(repo, &["rev-parse", "-q", "--verify", "HEAD"]),
        uncommitted: status.map(|s| s.lines().count() as i64),
        agents: agents.into_iter().collect(),
    }
}

fn without_sign_in(url: &str) -> String {
    rx!(r"//[^/@]*@").replace_all(url, "//").into_owned()
}

/// Folders where coding agents have run, from the agents' own session logs.
pub struct Sessions {
    claude: HashSet<String>,
    codex: HashSet<String>,
}

pub fn session_agents(home: &Path) -> Sessions {
    let folders = std::fs::read_dir(home.join(".claude").join("projects")).into_iter().flatten().flatten();
    let claude = folders.filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().to_lowercase()).collect();
    let mut codex = HashSet::new();
    let mut stack = vec![home.join(".codex").join("sessions"), home.join(".codex").join("archived_sessions")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "jsonl") {
                codex.extend(first_line(&path).and_then(|l| {
                    let m = rx!(r#""cwd":"((?:[^"\\]|\\.)*)""#).captures(&l)?;
                    serde_json::from_str::<String>(&format!("\"{}\"", &m[1])).ok().map(|p| norm(&p))
                }));
            }
        }
    }
    Sessions { claude, codex }
}

fn first_line(path: &Path) -> Option<String> {
    use std::io::{BufRead, BufReader, Read};
    let mut b = vec![];
    BufReader::new(std::fs::File::open(path).ok()?).take(4 << 20).read_until(b'\n', &mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

fn agents_for(path: &Path, found: &Walk, repos: &[Repo], sessions: &Sessions) -> IndexMap<String, Vec<String>> {
    let mut out: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut add = |agent: &str, why| {
        out.entry(agent.to_string()).or_default().insert(why);
    };
    found.agents.iter().for_each(|a| add(a, "project files"));
    repos.iter().flat_map(|r| &r.agents).for_each(|a| add(a, "git history"));
    let flat: String = text(path).chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    if sessions.claude.contains(&flat) {
        add("Claude", "session log");
    }
    let me = norm_path(path);
    if sessions.codex.iter().any(|c| c.strip_prefix(&me).is_some_and(|r| r.is_empty() || r.starts_with(['/', '\\']))) {
        add("Codex", "session log");
    }
    out.into_iter().map(|(a, why)| (a, why.into_iter().map(str::to_string).collect())).collect()
}

type Merged = IndexMap<(String, String, String, String), Package>;

/// Everything learned about one app so far.
struct Making<'a> {
    root: &'a Path,
    merged: Merged,
    declared: Vec<(String, String, Declared)>, // component, file, what it wants
    gaps: BTreeSet<String>,
}

impl Making<'_> {
    fn rel(&self, p: &Path) -> String {
        match p.strip_prefix(self.root) {
            Ok(r) if r.as_os_str().is_empty() => ".".into(),
            Ok(r) if cfg!(windows) => text(r).replace('\\', "/"),
            Ok(r) => text(r),
            Err(_) => text(p),
        }
    }

    fn part(&self, p: &Path) -> String {
        self.rel(p.parent().unwrap_or(p))
    }

    fn take(&mut self, found: Res<Found>, component: &str, origin: &Path) {
        let from = self.rel(origin);
        let found = match found {
            Ok(f) => f,
            Err(e) => {
                // One broken file must not hide the rest of the app.
                self.gaps.insert(format!("could not read {from} ({e})"));
                return;
            }
        };
        for p in found.packages {
            let seen = Seen { kind: p.found_in[0].kind.clone(), path: from.clone() };
            let k = (component.to_string(), p.ecosystem.clone(), p.name.clone(), p.version.clone());
            match self.merged.entry(k) {
                indexmap::map::Entry::Vacant(e) => {
                    e.insert(Package { component: component.into(), found_in: vec![seen], ..p });
                }
                indexmap::map::Entry::Occupied(mut e) => {
                    let old = e.get_mut();
                    old.found_in.push(seen);
                    old.ships |= p.ships;
                    old.direct |= p.direct;
                    old.public &= p.public;
                    if old.via.is_empty() {
                        old.via = p.via;
                    }
                }
            }
        }
        self.declared.extend(found.declared.into_iter().map(|d| (component.to_string(), from.clone(), d)));
        self.gaps.extend(found.gaps);
    }
}

fn scan_app(path: &Path, name: &str, cfg: &Config, sessions: &Sessions, recurse: bool, stop: &HashSet<String>) -> App {
    let leave = cfg.leave_out.iter().map(|p| norm(p)).collect();
    let mut found = walk(path, &cfg.hide, recurse, stop, &leave);
    let none = Facts::default();
    let over = cfg.apps.get(name).unwrap_or(&none);
    found.envs.extend(over.python_env.as_ref().map(PathBuf::from));
    let mut m = Making { root: path, merged: IndexMap::new(), declared: vec![], gaps: BTreeSet::new() };

    for f in &found.manifests {
        m.take(readers::read_manifest(f, path), &m.part(f), f);
    }
    for nd in &found.node_dirs {
        let lock = nd.join(".package-lock.json");
        let up = nd.parent().unwrap_or(nd);
        if lock.is_file() {
            m.take(readers::npm_lock(&lock, "installed"), &m.rel(up), &lock);
        } else if !["package-lock.json", "npm-shrinkwrap.json"].iter().any(|n| up.join(n).is_file()) {
            m.gaps.insert(format!("{} was not installed by npm, so its contents were not read", m.rel(nd)));
        }
    }
    for env in &found.envs {
        m.take(readers::python_env(env, Some(path)), &m.part(env), env);
    }
    let mut shared = false;
    if let Some(env) = over.shared_python.as_ref().map(PathBuf::from) {
        let wanted: HashSet<String> = m.declared.iter().filter(|d| d.2.ecosystem == "PyPI").map(|d| d.2.name.clone()).collect();
        let got = readers::shared_python(&env, &wanted, &undeclared_imports(&found.python, path));
        let absent = got.as_ref().map(|g| g.1.clone()).unwrap_or_default();
        m.take(got.map(|g| g.0), ".", &env);
        shared = true;
        // Packages the app declares but that Python lacks are listed below, by their package name.
        let absent: Vec<String> = absent.into_iter().filter(|a| !m.declared.iter().any(|d| d.2.name == py_name(a))).collect();
        if !absent.is_empty() {
            m.gaps.insert(format!("Python code uses {} module(s) that the Python you named does not have: {}", absent.len(), absent.join(", ")));
        }
    }

    let mut have: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, p) in m.merged.values().enumerate() {
        have.entry((p.ecosystem.clone(), p.name.clone())).or_default().push(i);
    }
    let env_parts: HashSet<String> = found.envs.iter().map(|e| m.part(e)).collect();
    let mut unknown: IndexMap<&str, BTreeSet<String>> = IndexMap::new();
    for (component, origin, d) in &m.declared {
        if let Some(rows) = have.get(&(d.ecosystem.to_string(), d.name.clone())) {
            rows.iter().for_each(|&i| m.merged[i].direct = true);
        } else if !(d.optional && (d.ecosystem != "PyPI" || env_parts.contains(component))) {
            unknown.entry(origin).or_default().insert(format!("{} {}", d.name, d.spec).trim().to_string());
        }
    }
    for (origin, wanted) in unknown {
        let list = wanted.iter().cloned().collect::<Vec<_>>().join(", ");
        m.gaps.insert(format!("{origin} names {} package(s) whose version in use is unknown: {list}", wanted.len()));
    }
    if !shared && !have.keys().any(|k| k.0 == "PyPI") && !m.declared.iter().any(|d| d.2.ecosystem == "PyPI") {
        let names: Vec<String> = undeclared_imports(&found.python, path).into_iter().collect();
        if !names.is_empty() {
            m.gaps.insert(format!("Python code uses {} package(s) that no file declares: {}", names.len(), names.join(", ")));
        }
    }
    if found.code == 0 && found.built && !over.hand_written {
        m.gaps.insert("only built files were found; what went into them is unknown".into());
    }
    readers::python_chains(&mut m.merged);

    let blocked: BTreeSet<(String, String)> = (m.merged.values())
        .filter(|p| !p.public || hidden(&p.name, &cfg.private_packages))
        .map(|p| (p.name.clone(), p.ecosystem.clone()))
        .collect();
    for p in m.merged.values_mut() {
        p.public = !blocked.contains(&(p.name.clone(), p.ecosystem.clone()));
    }
    if !blocked.is_empty() {
        let some: Vec<&str> = blocked.iter().map(|b| b.0.as_str()).take(8).collect();
        m.gaps.insert(format!("{} package(s) have no proof of a public source, so they are not looked up: {}", blocked.len(), some.join(", ")));
    }
    for (list, what) in [(&found.unsupported, "this file type is not supported yet"), (&found.docker, "container image contents are not scanned yet")] {
        for p in list {
            m.gaps.insert(format!("{}: {what}", m.rel(p)));
        }
    }
    for p in &found.unreadable {
        m.gaps.insert(format!("could not open folder {}", m.rel(p)));
    }

    let mut own: Vec<PathBuf> = found.repos.clone();
    own.sort();
    own.dedup();
    let mut repos: Vec<Repo> = own.iter().map(|r| repo_info(r)).collect();
    if repos.is_empty()
        && let Some(top) = git(path, &["rev-parse", "--show-toplevel"]).filter(|t| !t.is_empty())
    {
        repos.push(Repo { path: top.clone(), ..repo_info(Path::new(&top)) });
    }
    for r in repos.iter().filter(|r| r.uncommitted.is_none()) {
        m.gaps.insert(format!("git could not read the repo at {}", m.rel(Path::new(&r.path))));
    }
    let mut agents = agents_for(path, &found, &repos, sessions);
    agents.extend(over.agents.iter().map(|a| (a.clone(), vec!["set by you".to_string()])));
    let mut packages: Vec<Package> = m.merged.into_values().collect();
    packages.sort_by(|a, b| (&a.component, &a.ecosystem, &a.name, &a.version).cmp(&(&b.component, &b.ecosystem, &b.name, &b.version)));
    App {
        name: name.into(),
        path: text(path),
        exposure: over.exposure.clone().unwrap_or_else(|| "unknown".into()),
        notes: over.notes.clone().unwrap_or_default(),
        agents,
        repos,
        has_own_repo: !found.repos.is_empty(),
        code_files: found.code,
        hidden_folders: found.hidden,
        packages,
        gaps: m.gaps.into_iter().collect(),
        ..App::default()
    }
}

#[derive(Default)]
struct Imports(HashSet<String>);

impl StatementVisitor<'_> for Imports {
    fn visit_stmt(&mut self, s: &Stmt) {
        let mut add = |name: &str| {
            self.0.insert(name.split('.').next().unwrap_or("").to_string());
        };
        match s {
            Stmt::Import(i) => i.names.iter().for_each(|a| add(a.name.as_str())),
            Stmt::ImportFrom(i) if i.level == 0 => i.module.iter().for_each(|m| add(m.as_str())),
            _ => {}
        }
        walk_stmt(self, s);
    }
}

/// Python source as text. Files that say they use another alphabet than UTF-8 are read as Latin, which is enough to find imports.
fn python_text(path: &Path) -> Option<String> {
    let raw = std::fs::read(path).ok().filter(|r| !r.contains(&0))?;
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw).to_vec();
    String::from_utf8(raw).map_or_else(
        |e| {
            let raw = e.into_bytes();
            let head: String = raw.split(|&b| b == b'\n').take(2).flatten().map(|&b| b as char).collect();
            rx!(r"coding[:=]").is_match(&head).then(|| raw.iter().map(|&b| b as char).collect())
        },
        Some,
    )
}

/// Third-party modules that scripts import. Files are parsed, never run.
fn undeclared_imports(files: &[PathBuf], app_path: &Path) -> BTreeSet<String> {
    static STANDARD: &str = include_str!("stdlib.txt");
    let mut local: HashSet<String> = STANDARD.lines().map(str::to_string).collect();
    for f in files {
        local.extend(f.file_stem().map(|s| s.to_string_lossy().into_owned()));
        let up = f.parent().and_then(|p| p.strip_prefix(app_path).ok());
        local.extend(up.into_iter().flat_map(Path::components).map(|c| c.as_os_str().to_string_lossy().into_owned()));
    }
    let mut names = Imports::default();
    for source in files.iter().filter_map(|f| python_text(f)) {
        if let Ok(tree) = ruff_python_parser::parse_module(&source) {
            names.visit_body(&tree.syntax().body);
        }
    }
    let up = app_path.parent().unwrap_or(app_path);
    names.0.into_iter().filter(|n| !local.contains(n) && !up.join(n).is_dir() && !up.join(format!("{n}.py")).is_file()).collect()
}

/// A folder to scan as one app.
pub struct Target {
    pub path: PathBuf,
    pub recurse: bool,
    pub stop: HashSet<String>, // folders to leave alone, because they are apps of their own
}

/// The apps to scan, and the folders passed over with the reason.
pub fn discover(cfg: &Config) -> (Vec<Target>, Vec<Passed>) {
    let pass = |path: String, reason: &str| Passed { path, reason: reason.into(), computer: String::new() };
    let mut apps = vec![];
    let mut passed: Vec<Passed> = cfg.waiting.iter().map(|p| pass(p.clone(), WAITING)).collect();
    let roots: HashSet<String> = cfg.roots.iter().map(|r| norm_path(&r.0)).collect();
    let leave: HashSet<String> = cfg.leave_out.iter().map(|p| norm(p)).collect();
    for (root, kind) in &cfg.roots {
        let me = norm_path(root);
        if !root.is_dir() {
            passed.push(pass(text(root), NO_ROOT));
            continue;
        }
        if leave.contains(&me) {
            passed.push(pass(text(root), LEFT_OUT));
        } else if kind == "app" {
            apps.push(Target { path: root.clone(), recurse: true, stop: roots.iter().filter(|r| **r != me).cloned().collect() });
        } else {
            apps.push(Target { path: root.clone(), recurse: false, stop: HashSet::new() });
        }
        if kind == "app" {
            continue;
        }
        let Ok(inside) = entries(root) else {
            passed.push(pass(text(root), CLOSED));
            continue;
        };
        for e in inside {
            let at = norm_path(&e.path);
            if !e.dir || roots.contains(&at) || SKIP.contains(&e.low.as_str()) || e.path.join("pyvenv.cfg").is_file() {
                continue; // an environment here belongs to the loose files of the root
            }
            if leave.contains(&at) {
                passed.push(pass(text(&e.path), LEFT_OUT));
            } else if hidden(&e.name, &cfg.hide) {
                passed.push(pass(text(&e.path), PATTERN));
            } else {
                apps.push(Target { path: e.path, recurse: true, stop: roots.clone() });
            }
        }
    }
    (apps, passed)
}

/// Give each app a name. Apps that share a folder name also get their parent's name.
pub fn named(targets: Vec<Target>) -> Vec<(String, Target)> {
    let short = |t: &Target| {
        let n = t.path.file_name().map_or_else(|| text(&t.path), |n| n.to_string_lossy().into_owned());
        if t.recurse { n } else { format!("{n} (loose files)") }
    };
    let mut count: HashMap<String, usize> = HashMap::new();
    for t in &targets {
        *count.entry(short(t).to_lowercase()).or_default() += 1;
    }
    let full = |t: Target| {
        let mut name = short(&t);
        if count[&name.to_lowercase()] > 1 {
            name = format!("{}/{name}", t.path.parent().and_then(Path::file_name).unwrap_or_default().to_string_lossy());
        }
        (name, t)
    };
    targets.into_iter().map(full).collect()
}

pub fn build(cfg: &Config, say: &dyn Fn(&str), home: Option<&Path>) -> Inventory {
    let (targets, mut passed) = discover(cfg);
    let sessions = session_agents(home.unwrap_or(&util::home()));
    let mut apps: Vec<App> = vec![];
    for (name, t) in named(targets) {
        let mut pass = |reason: &str| passed.push(Passed { path: text(&t.path), reason: reason.into(), computer: String::new() });
        if cfg.apps.get(&name).is_some_and(|f| f.hidden) {
            pass("hidden by you");
            continue;
        }
        say(&name);
        let app = scan_app(&t.path, &name, cfg, &sessions, t.recurse, &t.stop);
        if app.code_files == 0 && app.packages.is_empty() && app.gaps.is_empty() && !app.has_own_repo {
            if t.recurse {
                pass("no code found");
            }
            continue;
        }
        apps.push(app);
    }
    let known: HashSet<&String> = apps.iter().map(|a| &a.name).collect();
    let mut unknown: Vec<&String> = cfg.apps.iter().filter(|(n, f)| !f.hidden && !known.contains(n)).map(|x| x.0).collect();
    unknown.sort();
    let config_warnings = unknown.iter().map(|n| format!("settings for \"{n}\" match no app")).collect();
    Inventory {
        format: 1,
        scanned_at: now(),
        apps,
        passed_over: passed,
        homes: cfg.homes.iter().map(|(k, h)| ScanHome { key: k.clone(), label: h.label.clone(), url: without_sign_in(&h.url), web: h.web.clone() }).collect(),
        config_warnings,
    }
}
