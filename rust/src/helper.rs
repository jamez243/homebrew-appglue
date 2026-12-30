//! The part that runs where the code is: fetch settings from the site, scan, and copy commits.
//!
//! The site can ask for a new folder or a new code home, but on another computer nothing happens until it is approved there.
//! When the site runs on this same computer, signing in is the approval.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{Config, Facts, Home, norm};
use crate::doc::{Doc, Root};
use crate::types::{Brief, Copied, Inventory, Tested};
use crate::util::{self, Problem, Res, RunError, address, cut, digest, fail, now, parse_stamp, rx, safe_text, save};
use crate::{inventory, sync};

const NOT_HERE: &str = "Waiting for approval on that computer. Run: appglue approve";

/// One helper at a time. The lock goes away with the program that holds it. None means that another one is at work.
pub fn alone(data_dir: &Path, wait: u64) -> Res<Option<std::fs::File>> {
    util::private_folder(data_dir)?;
    let f = std::fs::OpenOptions::new().create(true).append(true).read(true).open(data_dir.join("helper.lock"))?;
    let end = Instant::now() + Duration::from_secs(wait);
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Some(f)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            Err(_) if Instant::now() >= end => return Ok(None),
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

// ---- approval, kept only on this computer

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_file: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Approved {
    pub roots: Vec<String>,
    pub homes: IndexMap<String, Approval>,
}

impl Approved {
    /// The first time, everything in this computer's own appglue.toml counts as approved.
    pub fn load(cfg: &Config) -> Res<Approved> {
        if let Some(got) = util::read(&cfg.data_dir.join("approved.json"))? {
            return Ok(got);
        }
        let home = |h: &Home| Approval { url: h.url.clone(), key_file: h.key_file.clone(), known_hosts_file: h.known_hosts_file.clone() };
        let got = Approved {
            roots: cfg.roots.iter().map(|r| r.0.to_string_lossy().into_owned()).collect(),
            homes: cfg.homes.iter().map(|(k, h)| (k.clone(), home(h))).collect(),
        };
        got.save(cfg)?;
        Ok(got)
    }

    pub fn save(&self, cfg: &Config) -> Res<()> {
        save(&cfg.data_dir.join("approved.json"), self)
    }
}

/// Is path one of the approved folders, or in one? Links are followed first, so a link cannot lead out.
pub fn inside(path: &str, roots: &[String]) -> bool {
    let real = |p: &str| PathBuf::from(norm(&util::resolve(Path::new(p)).to_string_lossy()));
    let here = real(path);
    roots.iter().any(|r| here.starts_with(real(r)))
}

/// The settings this computer will act on, and the folders and code homes that still wait for approval.
pub fn apply(cfg: &Config, doc: &Doc, approved: &Approved, local: bool) -> (Config, Vec<String>, Vec<String>) {
    let (mut roots, mut waiting) = (vec![], vec![]);
    for r in &doc.roots {
        if local || inside(&r.path, &approved.roots) {
            roots.push((util::tidy(Path::new(&r.path)), r.kind.clone()));
        } else {
            waiting.push(r.path.clone());
        }
    }
    let (mut homes, mut homes_waiting) = (IndexMap::new(), vec![]);
    for (key, h) in &doc.homes {
        match approved.homes.get(key).filter(|ok| ok.url == h.url) {
            Some(ok) => {
                homes.insert(key.clone(), Home { key_file: ok.key_file.clone(), known_hosts_file: ok.known_hosts_file.clone(), ..h.clone() });
            }
            None => homes_waiting.push(key.clone()),
        }
    }
    // Apps hidden in appglue.toml are now under "left out".
    let apps = cfg.apps.iter().map(|(n, a)| (n.clone(), Facts { hidden: false, ..a.clone() })).filter(|x| x.1 != Facts::default()).collect();
    let cfg = Config {
        roots,
        hide: doc.hide.clone(),
        private_packages: [&cfg.private_packages[..], &doc.private_packages].concat(),
        apps,
        homes,
        leave_out: doc.leave_out.clone(),
        waiting: waiting.clone(),
        ..cfg.clone()
    };
    (cfg, waiting, homes_waiting)
}

/// What appglue.toml says, in the form the site keeps.
pub fn first_settings(cfg: &Config) -> Res<Doc> {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let hidden = |n: &String| cfg.apps.get(n).is_some_and(|f| f.hidden);
    let named = inventory::named(inventory::discover(cfg).0);
    Doc {
        roots: cfg.roots.iter().map(|(p, k)| Ok(Root { path: text(&std::path::absolute(p)?), kind: k.clone() })).collect::<Res<_>>()?,
        hide: cfg.hide.iter().filter(|x| !x.contains(['/', '\\'])).cloned().collect(),
        leave_out: named.iter().filter(|x| hidden(&x.0)).map(|x| text(&x.1.path)).collect(),
        private_packages: cfg.private_packages.clone(),
        homes: cfg.homes.clone(),
        ..Doc::default()
    }
    .clean()
}

/// The last settings from the site.
#[derive(Serialize, Deserialize)]
struct Kept {
    #[serde(default)]
    version: i64,
    #[serde(default)]
    local: bool,
    settings: Value,
}

/// The last settings from the site, or appglue.toml if there never were any.
pub fn saved(cfg: Config) -> Res<Config> {
    match util::read::<Kept>(&cfg.data_dir.join("settings.json"))? {
        Some(k) => Ok(apply(&cfg, &Doc::read(&k.settings)?, &Approved::load(&cfg)?, k.local).0),
        None => Ok(cfg),
    }
}

// ---- signing in to Git servers

/// ssh-keygen and ssh-keyscan come with OpenSSH, and with Git for Windows.
pub fn tool(name: &str) -> Res<PathBuf> {
    let beside_git = || {
        let git = util::resolve(&util::which("git")?);
        git.ancestors().skip(1).map(|up| up.join("usr/bin").join(format!("{name}.exe"))).find(|p| p.is_file())
    };
    util::which(name).or_else(beside_git).ok_or(Problem(format!("{name} is missing. Install OpenSSH or Git.")))
}

fn run_tool(cmd: &mut Command, seconds: u64) -> Res<util::Ran> {
    util::run(cmd, None, Duration::from_secs(seconds)).map_err(|e| {
        Problem(match e {
            RunError::Slow => "That took too long and was stopped.".into(),
            RunError::NotStarted(e) => format!("Could not start {}: {e}", cmd.get_program().to_string_lossy()),
        })
    })
}

/// This computer's key for code homes: the private key file, and the public text.
pub fn own_key(data_dir: &Path) -> Res<(PathBuf, String)> {
    let file = data_dir.join("ssh").join("id_ed25519");
    if !file.is_file() {
        util::private_folder(&data_dir.join("ssh"))?;
        let r = run_tool(Command::new(tool("ssh-keygen")?).args(["-q", "-t", "ed25519", "-N", "", "-C", "appglue", "-f"]).arg(&file), 60)?;
        if !r.ok() {
            return fail(format!("Could not make a key: {}", safe_text(&r.err)));
        }
    }
    let public = util::read_line_file(&file.with_extension("pub"))?;
    Ok((file, public))
}

/// Ask an ssh server for its key. Returns a line for known_hosts, and the fingerprint.
pub fn server_key(url: &str) -> Res<(String, String)> {
    let at = address(url);
    let port = at.port.unwrap_or(22);
    let mut c = Command::new(tool("ssh-keyscan")?);
    c.args(["-T", "8", "-p", &port.to_string()]);
    if !cfg!(windows) {
        c.arg("--");
    }
    let said = run_tool(c.arg(&at.host), 40)?.out;
    for kind in ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"] {
        for line in said.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let [_, k, key] = parts[..] else { continue };
            if k != kind {
                continue;
            }
            if let Ok(raw) = STANDARD.decode(key) {
                use sha2::Digest;
                let print = STANDARD.encode(sha2::Sha256::digest(&raw));
                let host = if port == 22 { at.host.clone() } else { format!("[{}]:{port}", at.host) };
                return Ok((format!("{host} {kind} {key}\n"), format!("SHA256:{}", print.trim_end_matches('='))));
            }
        }
    }
    fail("The server did not answer. Check the address and the port.")
}

/// Record that this computer may send code to this address.
pub fn approve_home(cfg: &Config, key: &str, h: &Home, line: &str) -> Res<Approval> {
    let mut ok = Approval { url: h.url.clone(), ..Approval::default() };
    if h.url.starts_with("ssh:") {
        let hosts = cfg.data_dir.join("ssh").join(format!("known_hosts_{key}"));
        ok.key_file = Some(own_key(&cfg.data_dir)?.0.to_string_lossy().into_owned());
        ok.known_hosts_file = Some(hosts.to_string_lossy().into_owned());
        std::fs::write(&hosts, line)?;
    }
    let mut got = Approved::load(cfg)?;
    got.homes.insert(key.into(), ok.clone());
    got.save(cfg)?;
    Ok(ok)
}

/// Can this computer sign in there? Reads only; nothing is sent.
fn try_home(home: &Home) -> Res<(bool, String)> {
    let url = format!("{}/appglue-connection-test.git", home.url);
    let r = sync::Git { home: Some(home), seconds: 60, ..sync::Git::default() }.run(&["ls-remote", "--heads", &url])?;
    let said = &r.err;
    Ok(if r.ok() {
        (true, "Connected".into())
    } else if rx!(r"(?i)permission denied").is_match(said) {
        (false, "The server does not know this computer's key yet. Add the key below to your account there.".into())
    } else if rx!(r"(?i)host key verification failed|identification has changed").is_match(said) {
        (false, "The server shows a different key than the one you trusted. If you changed the server, remove this code home and add it again.".into())
    } else if rx!(r"(?i)could not read username|authentication failed|terminal prompts disabled").is_match(said) {
        (false, "Git has no sign-in for this address on that computer. Sign in there once with git, or use an ssh:// address.".into())
    } else if sync::no_repo(said) && !rx!(r"(?i)hostname|resolve|command").is_match(said) {
        (true, "Connected".into()) // it let us in far enough to say that the made-up repo is not there
    } else {
        (false, format!("Could not connect: {}", safe_text(said)))
    })
}

// ---- the site, near or far

pub trait Site {
    /// Does the site run on this same computer?
    fn local(&self) -> bool {
        false
    }
    fn fetch(&self) -> Res<Brief>;
    fn adopt(&self, doc: &Doc) -> Res<()>;
    /// Only the parts that are given change.
    fn state(&self, what: Value) -> Res<()>;
    fn scan(&self, inv: &Inventory) -> Res<()>;
    fn synced(&self, results: &[Copied]) -> Res<()>;
    /// The last scan of this computer, if the site keeps it here.
    fn last_scan(&self) -> Res<Option<Inventory>> {
        Ok(None)
    }
}

/// A site on another computer, by token.
#[derive(Debug, Clone)]
pub struct Far {
    pub url: String,
    pub token: String,
}

impl Far {
    fn call(&self, path: &str, body: Option<&Value>) -> Res<Value> {
        // Redirects are not followed: one would carry the token to another address.
        let (url, key) = (format!("{}{path}", self.url), format!("Bearer {}", self.token));
        let got = match body {
            Some(b) => util::WEB.post(&url).header("Authorization", &key).send_json(b),
            None => util::WEB.get(&url).header("Authorization", &key).call(),
        };
        let mut r = got.map_err(|e| Problem(format!("{} did not answer: {}", self.url, util::web_error(&e))))?;
        let body = r.body_mut().with_config().limit(200 << 20).read_to_string();
        if !r.status().is_success() {
            // The site may hang up on the rest of an upload.
            return fail(format!("{} answered {}: {}", self.url, r.status().as_u16(), cut(&body.unwrap_or_default(), 300)));
        }
        serde_json::from_str(&body.unwrap_or_default()).map_err(|_| Problem(format!("{} gave an answer that is not from AppGlue.", self.url)))
    }
}

impl Site for Far {
    fn fetch(&self) -> Res<Brief> {
        serde_json::from_value(self.call("/api/helper", None)?).map_err(|_| Problem(format!("{} gave an answer that is not from AppGlue.", self.url)))
    }

    fn adopt(&self, doc: &Doc) -> Res<()> {
        self.call("/api/helper", Some(&json!({"adopt": doc}))).map(drop)
    }

    fn state(&self, mut what: Value) -> Res<()> {
        what["app"] = json!(env!("CARGO_PKG_VERSION"));
        self.call("/api/helper", Some(&json!({"state": what}))).map(drop)
    }

    fn scan(&self, inv: &Inventory) -> Res<()> {
        self.call("/api/inventory", Some(&serde_json::to_value(inv)?)).map(drop)
    }

    fn synced(&self, results: &[Copied]) -> Res<()> {
        self.call("/api/sync", Some(&json!({"results": results}))).map(drop)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub url: String,
    pub token: String,
}

/// The site's address and this computer's token.
pub fn check_link(cfg: &Config, url: Option<&str>) -> Res<Option<Far>> {
    let mut url = url.unwrap_or(&cfg.portal.url).trim_end_matches('/').to_string();
    let mut token = util::env("APPGLUE_TOKEN").unwrap_or_default();
    if let Some(file) = cfg.portal.token_file.as_ref().map(Path::new) {
        if token.is_empty() && file.is_file() {
            token = util::read_line_file(file)?;
        }
    } else if token.is_empty() {
        let got: Link = util::read(&cfg.data_dir.join("link.json"))?.unwrap_or_default();
        if !got.url.is_empty() {
            url = got.url;
        }
        token = got.token;
    }
    Ok((!url.is_empty() && !token.is_empty()).then_some(Far { url, token }))
}

/// What this computer remembers between visits.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Memo {
    shape: String,
    scanned_at: String,
}

pub struct Helper<'a> {
    pub cfg: &'a Config,
    pub site: &'a dyn Site,
    pub say: &'a dyn Fn(&str),
    /// Minutes between visits, to tell the site when to expect the next one.
    pub every: Option<i64>,
}

type TestResults = (IndexMap<String, Tested>, IndexMap<String, String>);

impl Helper<'_> {
    /// Fetch the settings, handing over appglue.toml the first time. Returns the settings to act on, and what the site said.
    pub fn get(&self) -> Res<(Doc, Brief)> {
        let file = self.cfg.data_dir.join("settings.json");
        let mut got = self.site.fetch()?;
        let before: Option<Kept> = util::read(&file)?;
        if got.version == 0 && (before.is_some() || !self.cfg.roots.is_empty()) {
            self.site.adopt(&before.map_or_else(|| first_settings(self.cfg), |b| Doc::read(&b.settings))?)?;
            (self.say)("Handed this computer's settings to the site. Change them there from now on.");
            got = self.site.fetch()?;
        }
        let doc = Doc::read(&got.settings)?;
        if got.version != 0 {
            save(&file, &Kept { version: got.version, local: self.site.local(), settings: serde_json::to_value(&doc)? })?;
            // An approval ends when its code home is removed or gets another address.
            let mut approved = Approved::load(self.cfg)?;
            let before = approved.homes.len();
            approved.homes.retain(|k, a| doc.homes.get(k).is_some_and(|h| h.url == a.url));
            if approved.homes.len() != before {
                approved.save(self.cfg)?;
            }
        }
        Ok((doc, got))
    }

    /// Learn server keys, trust them where that is allowed, and run the tests that were asked for.
    fn look_at_homes(&self, doc: &Doc, got: &Brief) -> Res<TestResults> {
        let (mut tests, mut done) = (IndexMap::new(), IndexMap::new());
        for (key, h) in &doc.homes {
            let request = format!("test:{key}");
            let want = got.asked.get(&request);
            let ok = Approved::load(self.cfg)?.homes.shift_remove(key);
            let old = got.state.tests.get(key).filter(|t| t.url == h.url);
            let settled = ok.is_some() && old.is_some_and(|t| t.text == NOT_HERE) || self.site.local() && ok.is_none() && !h.trust.is_empty();
            if let (None, Some(old), false) = (want, old, settled) {
                tests.insert(key.clone(), old.clone());
                continue;
            }
            let mut t = Tested { at: now(), url: h.url.clone(), ..Tested::default() };
            if let Err(e) = self.test_home(key, h, ok, &mut t) {
                t.text = safe_text(&e.0);
                if t.text.is_empty() {
                    t.text = "The test did not work.".into();
                }
            }
            tests.insert(key.clone(), t);
            if let Some(w) = want {
                done.insert(request, w.clone());
            }
        }
        Ok((tests, done))
    }

    fn test_home(&self, key: &str, h: &Home, mut ok: Option<Approval>, t: &mut Tested) -> Res<()> {
        if ok.is_none() {
            let mut line = String::new();
            if h.url.starts_with("ssh:") {
                (line, t.trust) = server_key(&h.url)?;
            }
            if !self.site.local() {
                t.text = NOT_HERE.into();
            } else if t.trust == h.trust {
                ok = Some(approve_home(self.cfg, key, h, &line)?);
            } else {
                t.text = "Check that this is your server's key, then trust it.".into();
            }
        }
        if let Some(ok) = ok {
            t.trust = String::new();
            (t.ok, t.text) = try_home(&Home { key_file: ok.key_file, known_hosts_file: ok.known_hosts_file, ..h.clone() })?;
        }
        Ok(())
    }

    /// One round: settings, homes, a scan if one is due, then the copies. With scan, look now, whatever the time of the last one;
    /// with daily, only when that is long enough ago. Returns an exit code.
    pub fn visit(&self, scan: bool, daily: bool) -> Res<i32> {
        let (doc, got) = self.get()?;
        let (tests, mut done) = self.look_at_homes(&doc, &got)?;
        let (cfg, roots, homes) = apply(self.cfg, &doc, &Approved::load(self.cfg)?, self.site.local());
        let ssh = doc.homes.values().any(|h| h.url.starts_with("ssh:"));
        let key = if ssh { own_key(&self.cfg.data_dir).map(|k| k.1).unwrap_or_default() } else { String::new() };
        // The scan depends on these and on nothing else, so a new code home does not start one.
        let shape = digest(&json!([cfg.roots, cfg.hide, cfg.leave_out, cfg.private_packages, roots]).to_string());
        let memo_file = self.cfg.data_dir.join("helper.json");
        let memo: Memo = util::read(&memo_file)?.unwrap_or_default();
        // A little early, so that a computer that is on at the same hours each day does not skip one.
        let due = chrono::Duration::seconds(doc.scan_hours * 3450);
        let old = parse_stamp(&memo.scanned_at).map_or(true, |t| Utc::now() - t > due);
        let want = got.asked.get("scan");
        let state = |done: &IndexMap<String, String>, busy: &str| {
            json!({"roots": roots, "homes": homes, "tests": tests, "key": key, "done": done, "busy": busy, "error": "", "every": self.every})
        };
        let inv_file = self.cfg.data_dir.join("inventory.json");
        let mut inv = None;
        let mut copy_all = false;
        if got.version != 0 && (scan || want.is_some() || memo.shape != shape || daily && old) {
            self.site.state(state(&done, "Scanning"))?;
            let new = inventory::build(&cfg, self.say, None);
            let sent = if self.site.local() { Ok(()) } else { save(&inv_file, &new) }.and_then(|()| self.site.scan(&new));
            if let Err(e) = sent {
                let _ = self.site.state(json!({"busy": "", "error": cut(&format!("The last scan failed: {e}"), 500)}));
                return Err(e);
            }
            (self.say)(&format!("Sent {} apps.", new.apps.len()));
            save(&memo_file, &Memo { shape, scanned_at: new.scanned_at.clone() })?;
            if let Some(w) = want {
                done.insert("scan".into(), w.clone());
            }
            copy_all = daily || scan || old;
            inv = Some(new);
        }
        let mut last = state(&done, "");
        last["version"] = json!(got.version);
        self.site.state(last)?;
        let jobs: Vec<_> = got.repos.iter().filter(|j| j.asked.is_some() || copy_all && j.daily).collect();
        if jobs.is_empty() {
            return Ok(0);
        }
        let inv = match inv {
            Some(i) => i,
            None if self.site.local() => self.site.last_scan()?.unwrap_or_default(),
            None => util::read(&inv_file)?.unwrap_or_default(),
        };
        let results = sync::run(&cfg, &inv, &jobs, self.say);
        self.site.synced(&results)?;
        Ok(if results.iter().all(|r| r.ok) { 0 } else { 3 })
    }
}
