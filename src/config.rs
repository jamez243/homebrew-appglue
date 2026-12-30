//! Settings that start in appglue.toml. No path or host is built into the code.
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::util::{self, Problem, Res, env, fail, rx};

pub const KINDS: [&str; 2] = ["app", "folder-of-apps"];
pub const EXPOSURES: [&str; 3] = ["local", "lan", "internet"];

/// A place that code may be sent to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Home {
    pub label: String,
    pub url: String,
    pub web: String,
    pub creates_repos: bool,
    pub trust: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_hosts_file: Option<String>,
}

/// Facts about one app that AppGlue cannot find by itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    pub agents: Vec<String>,
    pub exposure: Option<String>,
    pub notes: Option<String>,
    pub python_env: Option<String>,
    pub shared_python: Option<String>,
    pub hand_written: bool,
    pub hidden: bool,
}

/// The [portal] part of appglue.toml.
#[derive(Debug, Clone, Default)]
pub struct Portal {
    pub url: String,
    pub hosts: Vec<String>,
    pub check_at: Option<String>,
    pub stale_days: Option<i64>,
    pub alert_url: String,
    pub token_file: Option<String>,
}

/// Where flaws are looked up. Change these only to use a mirror of your own.
#[derive(Debug, Clone)]
pub struct Lookup {
    pub osv: String,
    pub kev: String,
    pub epss: String,
}

impl Default for Lookup {
    fn default() -> Self {
        Lookup {
            osv: "https://api.osv.dev/v1".into(),
            kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".into(),
            epss: "https://api.first.org/data/v1/epss".into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub roots: Vec<(PathBuf, String)>,
    pub hide: Vec<String>,
    pub private_packages: Vec<String>,
    pub apps: IndexMap<String, Facts>,
    pub data_dir: PathBuf,
    pub portal: Portal,
    pub homes: IndexMap<String, Home>,
    pub leave_out: Vec<String>, // folders, by path
    pub waiting: Vec<String>,   // folders the site asked for that nobody approved here
    pub lookup: Lookup,
}

pub fn is_windows(path: &str) -> bool {
    rx!(r"^(?:[A-Za-z]:|\\\\)").is_match(path)
}

pub fn is_full(path: &str) -> bool {
    if is_windows(path) { rx!(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)").is_match(path) } else { path.starts_with('/') }
}

/// One spelling per folder. Works on any computer, because the site compares paths from other computers.
pub fn norm(path: &str) -> String {
    fn parts(t: &str) -> Vec<&str> {
        t.split(['\\', '/']).filter(|p| !p.is_empty() && *p != ".").collect()
    }
    if !is_windows(path) {
        let start = if path.starts_with("//") && !path.starts_with("///") { "//" } else if path.starts_with('/') { "/" } else { "" };
        let p: Vec<_> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        return if p.is_empty() && start.is_empty() { ".".into() } else { format!("{start}{}", p.join("/")) };
    }
    let out = if let Some(rest) = path.strip_prefix(r"\\") {
        let p = parts(rest);
        if p.len() <= 2 { format!(r"\\{}\", p.join("\\")) } else { format!(r"\\{}", p.join("\\")) }
    } else {
        let root = if path[2..].starts_with(['\\', '/']) { "\\" } else { "" };
        format!("{}{root}{}", &path[..2], parts(&path[2..]).join("\\"))
    };
    out.to_lowercase()
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    norm(&a.to_string_lossy()) == norm(&b.to_string_lossy())
}

pub fn check_home(key: &str, url: &str) -> Res<String> {
    if !rx!(r"^[a-z0-9-]{1,30}\z").is_match(key) {
        return fail(format!("home {key}: use small letters, digits and dashes"));
    }
    let good = rx!(r"^(?:https|ssh)://(?:[A-Za-z0-9._~-]+@)?(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?(?:/[A-Za-z0-9._~%/+-]*)?\z");
    if !good.is_match(url) || url.contains("/..") {
        return fail(format!("home {key}: url must start with https:// or ssh:// and hold no password"));
    }
    Ok(url.trim_end_matches('/').to_string())
}

/// Where to keep results when there is no appglue.toml.
pub fn default_data() -> PathBuf {
    if let Some(d) = env("APPGLUE_DATA") {
        return d.into();
    }
    if cfg!(windows) {
        return env("LOCALAPPDATA").map_or_else(|| util::home().join("AppData/Local"), PathBuf::from).join("AppGlue");
    }
    if cfg!(target_os = "macos") {
        return util::home().join("Library/Application Support/AppGlue");
    }
    env("XDG_DATA_HOME").map_or_else(|| util::home().join(".local/share"), PathBuf::from).join("appglue")
}

/// The settings file to use, or None. A file named on purpose must exist.
pub fn find(path: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = path.map(str::to_string).or_else(|| env("APPGLUE_CONFIG")) {
        return Some(p.into());
    }
    [PathBuf::from("appglue.toml"), default_data().join("appglue.toml"), "/config/appglue.toml".into()].into_iter().find(|p| p.is_file())
}

fn words(t: &Table, key: &str) -> Res<Vec<String>> {
    match t.get(key) {
        None => Ok(vec![]),
        Some(Value::Array(a)) if a.iter().all(Value::is_str) => Ok(a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()),
        _ => fail(format!("{key} must be a list of words in quotes")),
    }
}

fn word(t: &Table, key: &str) -> Res<Option<String>> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => fail(format!("{key} must be text in quotes")),
    }
}

fn yes(t: &Table, key: &str) -> Res<bool> {
    match t.get(key) {
        None => Ok(false),
        Some(Value::Boolean(b)) => Ok(*b),
        _ => fail(format!("{key} must be true or false")),
    }
}

fn table<'a>(t: &'a Table, key: &str) -> Res<Vec<(&'a String, &'a Table)>> {
    match t.get(key) {
        None => Ok(vec![]),
        Some(Value::Table(x)) => x.iter().map(|(k, v)| v.as_table().map(|v| (k, v)).ok_or(Problem(format!("{key}.{k} is wrong")))).collect(),
        _ => fail(format!("{key} is wrong")),
    }
}

pub fn load(path: Option<&Path>) -> Res<Config> {
    let raw: Table = match path {
        Some(p) => std::fs::read_to_string(p)?.trim_start_matches('\u{feff}').parse().map_err(|e: toml::de::Error| Problem(e.to_string()))?,
        None => Table::new(),
    };
    let mut c = Config { hide: words(&raw, "hide")?, private_packages: words(&raw, "private_packages")?, ..Config::default() };
    let none = vec![];
    for r in raw.get("roots").map_or(Some(&none), Value::as_array).ok_or(Problem("roots must be written as [[roots]]".into()))? {
        let r = r.as_table().ok_or(Problem("roots must be written as [[roots]]".into()))?;
        let path = word(r, "path")?.ok_or(Problem("a root has no path".into()))?;
        let kind = word(r, "kind")?.unwrap_or_else(|| "folder-of-apps".into());
        if !KINDS.contains(&kind.as_str()) {
            return fail(format!("root {path}: kind must be one of {}", KINDS.join(", ")));
        }
        c.roots.push((util::tidy(Path::new(&path)), kind));
    }
    for (name, a) in table(&raw, "apps")? {
        let f = Facts {
            agents: words(a, "agents")?,
            exposure: word(a, "exposure")?,
            notes: word(a, "notes")?,
            python_env: word(a, "python_env")?,
            shared_python: word(a, "shared_python")?,
            hand_written: yes(a, "hand_written")?,
            hidden: yes(a, "hidden")?,
        };
        if f.exposure.as_ref().is_some_and(|e| !EXPOSURES.contains(&e.as_str())) {
            return fail(format!("app {name}: exposure must be one of {}", EXPOSURES.join(", ")));
        }
        c.apps.insert(name.clone(), f);
    }
    for (key, h) in table(&raw, "homes")? {
        let home = Home {
            label: word(h, "label")?.unwrap_or_else(|| key.clone()),
            url: check_home(key, &word(h, "url")?.unwrap_or_default())?,
            web: word(h, "web")?.unwrap_or_default(),
            creates_repos: yes(h, "creates_repos")?,
            trust: String::new(),
            key_file: word(h, "key_file")?,
            known_hosts_file: word(h, "known_hosts_file")?,
        };
        if home.key_file.is_some() != home.known_hosts_file.is_some() {
            return fail(format!("home {key}: give both key_file and known_hosts_file, or neither"));
        }
        c.homes.insert(key.clone(), home);
    }
    c.data_dir = default_data();
    if let Some(p) = path {
        let here = util::resolve(p).parent().map(Path::to_path_buf).unwrap_or_default();
        if env("APPGLUE_DATA").is_none() && (raw.contains_key("data_dir") || here != util::resolve(&c.data_dir)) {
            c.data_dir = here.join(word(&raw, "data_dir")?.unwrap_or_else(|| "data".into())); // a full data_dir replaces the whole path
        }
    }
    let empty = Table::new();
    let p = raw.get("portal").and_then(Value::as_table).unwrap_or(&empty);
    c.portal = Portal {
        url: env("APPGLUE_URL").or(word(p, "url")?).unwrap_or_default(),
        hosts: words(p, "hosts")?,
        check_at: word(p, "check_at")?,
        stale_days: p.get("stale_days").and_then(Value::as_integer),
        alert_url: match word(p, "alert_url_file")? {
            // Only the site needs it, so a file that is missing matters there and not on the command line.
            Some(f) => format!("file:{f}"),
            None => word(p, "alert_url")?.unwrap_or_default(),
        },
        token_file: word(p, "token_file")?,
    };
    if let Some(h) = env("APPGLUE_HOSTS") {
        c.portal.hosts.extend(h.split([' ', ',', '\t']).filter(|x| !x.is_empty()).map(str::to_string));
    }
    if let Some(l) = raw.get("lookup").and_then(Value::as_table) {
        for (key, at) in [("osv", &mut c.lookup.osv), ("kev", &mut c.lookup.kev), ("epss", &mut c.lookup.epss)] {
            if let Some(u) = word(l, key)? {
                if !u.starts_with("https://") && !u.starts_with("http://") {
                    return fail(format!("lookup {key} must start with http:// or https://"));
                }
                *at = u.trim_end_matches('/').to_string();
            }
        }
    }
    Ok(c)
}
