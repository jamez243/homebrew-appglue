//! The part of the settings that the site can change, for one computer.
//!
//! The site keeps the document. Each computer fetches its own, checks it against what was approved there, and keeps a copy.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Home, KINDS, check_home, is_full, norm};
use crate::util::{Problem, Res, chars, dedupe, fail, has_controls, rx};

pub const START_HIDE: [&str; 4] = ["*backup*", "*rollback*", "*-old", "archive"];
pub const SCAN_HOURS: i64 = 24;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Root {
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Doc {
    pub roots: Vec<Root>,
    pub hide: Vec<String>,
    pub leave_out: Vec<String>,
    pub private_packages: Vec<String>,
    pub homes: IndexMap<String, Home>,
    #[serde(default = "scan_hours")]
    pub scan_hours: i64,
}

fn scan_hours() -> i64 {
    SCAN_HOURS
}

impl Default for Doc {
    /// What a new computer starts with.
    fn default() -> Self {
        Doc { roots: vec![], hide: START_HIDE.map(str::to_string).to_vec(), leave_out: vec![], private_packages: vec![], homes: IndexMap::new(), scan_hours: SCAN_HOURS }
    }
}

pub fn words(v: &str, what: &str, limit: usize) -> Res<String> {
    if v.trim().is_empty() || chars(v) > limit || has_controls(v) {
        return fail(format!("{what} is empty, too long, or has control characters."));
    }
    Ok(v.trim().to_string())
}

pub fn full_path(v: &str) -> Res<String> {
    let v = words(v, "The folder path", 1000)?;
    let v = v.trim_matches('"');
    if !is_full(v) || v.split(['\\', '/']).any(|p| p == "..") {
        return fail("Give the whole folder path, such as C:\\Projects or /home/me/projects.");
    }
    if chars(v) <= 3 {
        return Ok(v.into());
    }
    let short = v.trim_end_matches(['\\', '/']);
    Ok(if short.is_empty() { "/".into() } else { short.into() })
}

pub fn pattern(v: &str) -> Res<String> {
    let v = words(v, "The name pattern", 200)?;
    if v.contains(['/', '\\']) {
        return fail("A pattern matches a folder's name, not its path. Use Leave out a folder for a path.");
    }
    if v.trim_matches(['*', '?']).is_empty() {
        return fail("That pattern would leave out every folder.");
    }
    Ok(v)
}

pub fn web_link(v: &str) -> Res<String> {
    let v = v.trim();
    if !v.is_empty() && !rx!(r#"^https?://[A-Za-z0-9\[][^\s"'<>\\@]{0,500}\z"#).is_match(v) {
        return fail("The web address must start with http:// or https:// and hold no password.");
    }
    Ok(v.trim_end_matches('/').to_string())
}

/// Check a code home and put it in the form the site keeps.
pub fn home(key: &str, h: &Home) -> Res<Home> {
    let url = check_home(key, &words(&h.url, "The address", 500)?)
        .map_err(|_| Problem("The address must look like ssh://git@server:2222/name or https://server/name, with no password.".into()))?;
    if !h.trust.is_empty() && !rx!(r"^SHA256:[A-Za-z0-9+/]{43}\z").is_match(&h.trust) {
        return fail("The server key is not in the form this app expects.");
    }
    Ok(Home {
        label: words(if h.label.is_empty() { key } else { &h.label }, "The label", 60)?,
        url,
        web: web_link(&h.web)?,
        creates_repos: h.creates_repos,
        trust: h.trust.clone(),
        key_file: None,
        known_hosts_file: None,
    })
}

impl Doc {
    /// Read settings that came from elsewhere. Unknown fields are dropped.
    pub fn read(raw: &Value) -> Res<Doc> {
        if !raw.is_object() {
            return fail("These are not settings.");
        }
        let list = |key: &str| -> Res<Vec<String>> {
            match raw.get(key) {
                None => Ok(vec![]),
                Some(v) => serde_json::from_value(v.clone()).map_err(|_| Problem(format!("The list called {key} is wrong or too long."))),
            }
        };
        let roots = match raw.get("roots") {
            None => vec![],
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| Problem("Say whether the folder is one app or holds many.".into()))?,
        };
        let homes = match raw.get("homes") {
            None => IndexMap::new(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| Problem("A code home is wrong.".into()))?,
        };
        Doc {
            roots,
            hide: list("hide")?,
            leave_out: list("leave_out")?,
            private_packages: list("private_packages")?,
            homes,
            scan_hours: raw.get("scan_hours").and_then(Value::as_i64).unwrap_or(SCAN_HOURS),
        }
        .clean()
    }

    /// Check every part, and drop what is there twice.
    pub fn clean(self) -> Res<Doc> {
        for (key, n, most) in [
            ("roots", self.roots.len(), 200),
            ("hide", self.hide.len(), 500),
            ("leave_out", self.leave_out.len(), 5000),
            ("private_packages", self.private_packages.len(), 500),
            ("homes", self.homes.len(), 20),
        ] {
            if n > most {
                return fail(format!("The list called {key} is wrong or too long."));
            }
        }
        if !(1..=720).contains(&self.scan_hours) {
            return fail("Scan at least once in 30 days, and at most once an hour.");
        }
        let mut roots: IndexMap<String, Root> = IndexMap::new();
        for r in self.roots {
            if !KINDS.contains(&r.kind.as_str()) {
                return fail("Say whether the folder is one app or holds many.");
            }
            let path = full_path(&r.path)?;
            roots.entry(norm(&path)).or_insert(Root { path, kind: r.kind });
        }
        let mut leave: IndexMap<String, String> = IndexMap::new();
        for p in &self.leave_out {
            let p = full_path(p)?;
            leave.insert(norm(&p), p);
        }
        Ok(Doc {
            roots: roots.into_values().collect(),
            hide: dedupe(self.hide.iter().map(|x| pattern(x)).collect::<Res<Vec<_>>>()?),
            leave_out: leave.into_values().collect(),
            private_packages: dedupe(self.private_packages.iter().map(|x| words(x, "The package name", 200)).collect::<Res<Vec<_>>>()?),
            homes: self.homes.iter().map(|(k, h)| Ok((k.clone(), home(k, h)?))).collect::<Res<_>>()?,
            scan_hours: self.scan_hours,
        })
    }

    pub fn left_out(&self, path: &str) -> bool {
        let want = norm(path);
        self.leave_out.iter().any(|p| norm(p) == want)
    }
}

pub fn home_key(label: &str, taken: &IndexMap<String, Home>) -> String {
    let low = label.to_lowercase();
    let base = rx!(r"[^a-z0-9]+").replace_all(&low, "-");
    let base = base.trim_matches('-');
    let base = if base.is_empty() { "home" } else { &base[..base.len().min(24)] };
    (1..).map(|n| if n == 1 { base.to_string() } else { format!("{base}-{n}") }).find(|k| !taken.contains_key(k)).unwrap()
}
