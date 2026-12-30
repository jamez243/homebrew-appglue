//! The web app. Every page needs a sign-in unless it is listed in OPEN.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{Days, Local, NaiveDate};
use minijinja::Value as Data;
use serde_json::{Value, json};

use crate::alerts::{Checker, Look, Watcher};
use crate::config::{Config, EXPOSURES, Home, norm};
use crate::doc::{self, Doc, Root};
use crate::forgejo::{self, Installer};
use crate::inventory::{CLOSED, LEFT_OUT, NO_ROOT, PATTERN, WAITING};
use crate::near::{Near, Runner, Wake};
use crate::notify::{self, Channel, Setup, Told, WANTS};
use crate::names;
use crate::pages::{self, app_url, package_url};
use crate::prefs::{COLORS, DAYS, Prefs, SERIOUS, THEMES};
use crate::store::{Computer, Label, Mark, Note, Store};
use crate::types::{App, Findings, Joined};
use crate::util::{self, Problem, Res, address, ago, chars, cut, days_old, dedupe, fail, has_controls, hidden, plural, rx, same, squeeze};
use crate::views::{self, View, Words, older};
use crate::{clean, sync};

/// Published at docs.github.com, "GitHub's SSH key fingerprints".
const GITHUB_KEY: &str = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";
const OPEN: [&str; 3] = ["/login", "/setup", "/healthz"];
const COOKIE: &str = "appglue_session";
/// For computers, by token.
const API: [(&str, &[&str]); 3] = [("/api/inventory", &["POST"]), ("/api/sync", &["GET", "POST"]), ("/api/helper", &["GET", "POST"])];
const FORM_LIMIT: usize = 64 * 1024;
const UPLOAD_LIMIT: usize = 40 * 1024 * 1024;
const HEADERS: [(&str, &str); 4] = [
    ("content-security-policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "same-origin"),
    ("cache-control", "no-store"),
];
const NO_SUCH: &str = "That is not something this page can do.";
const NOT_YET: &str = "That computer has not handed over its settings yet. Update AppGlue there and let it connect once.";

// ---- requests and answers

#[derive(Debug, Clone, Default)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Names in small letters.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    fn session(&self) -> &str {
        self.header("cookie").split(';').filter_map(|c| c.trim().split_once('=')).find(|c| c.0 == COOKIE).map_or("", |c| c.1)
    }

    fn api(&self) -> Option<&'static [&'static str]> {
        API.iter().find(|a| a.0 == self.path).map(|a| a.1)
    }

    /// The most bytes this address takes.
    pub fn limit(&self) -> usize {
        if self.api().is_some() { UPLOAD_LIMIT } else { FORM_LIMIT }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    fn new(status: u16, kind: &str, body: impl Into<Vec<u8>>) -> Resp {
        Resp { status, headers: vec![("content-type", kind.into())], body: body.into() }
    }

    fn text(status: u16, body: &str) -> Resp {
        Resp::new(status, "text/plain; charset=utf-8", body)
    }

    fn json(status: u16, body: &Value) -> Resp {
        Resp::new(status, "application/json", body.to_string())
    }

    fn go(to: &str) -> Resp {
        Resp { status: 303, headers: vec![("location", to.into())], body: vec![] }
    }

    fn with(mut self, name: &'static str, value: String) -> Resp {
        self.headers.push((name, value));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
}

/// Fields that were sent, as they were typed.
struct Form(Vec<(String, String)>);

impl Form {
    fn read(text: &[u8]) -> Form {
        Form(form_urlencoded::parse(text).into_owned().collect())
    }

    fn get(&self, name: &str) -> &str {
        self.0.iter().rev().find(|f| f.0 == name).map_or("", |f| &f.1)
    }

    fn trimmed(&self, name: &str) -> String {
        self.get(name).trim().into()
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.0.iter().filter(|f| f.0 == name).map(|f| f.1.clone()).collect()
    }

    fn has(&self, name: &str) -> bool {
        !self.get(name).is_empty()
    }

    fn number(&self, name: &str, what: &str) -> Res<i64> {
        self.get(name).trim().parse().map_err(|_| Problem(format!("{what} must be a whole number.")))
    }
}

/// Slows down password guessing.
#[derive(Default)]
struct Throttle {
    fails: u32,
    until: Option<Instant>,
}

impl Throttle {
    fn wait(&self) -> u64 {
        self.until.map_or(0, |u| u.saturating_duration_since(Instant::now()).as_secs_f64().ceil() as u64)
    }

    fn fail(&mut self) {
        self.fails += 1;
        if self.fails >= 5 {
            self.until = Some(Instant::now() + Duration::from_secs((5_u64 << (self.fails - 5).min(6)).min(300)));
        }
    }
}

/// Folders on this computer that often hold apps, for the first page.
fn likely_folders() -> Vec<String> {
    let home = util::home();
    let names = ["Projects", "projects", "Code", "code", "dev", "src", "repos", "git", "source/repos", "Documents/GitHub"];
    let spots = [PathBuf::from("/code")].into_iter().chain(names.map(|n| home.join(n)));
    let found = spots.filter(|p| p.is_dir()).map(|p| util::resolve(&p).to_string_lossy().into_owned());
    let mut seen = HashSet::new();
    found.filter(|p| seen.insert(p.to_lowercase())).collect()
}

fn choices(list: &[(&str, &str)]) -> Data {
    pages::value(list)
}

// ---- the site

/// Everything the pages need.
struct Now {
    inventory: Option<Arc<Joined>>,
    findings: Option<Findings>,
    words: Words,
    prefs: Prefs,
}

impl Now {
    fn apps(&self) -> Vec<View<'_>> {
        views::build(self.inventory.as_deref(), self.findings.as_ref(), &self.words, &self.prefs.rules())
    }
}

pub struct Site {
    pub store: Arc<Store>,
    pub checker: Arc<Checker>,
    pub watcher: Arc<Watcher>,
    pub runner: Option<Arc<Runner>>,
    pub installer: Option<Arc<Installer>>,
    pub setup_code: Mutex<String>,
    /// Finds the chat that wrote to a Telegram bot.
    pub find_chat: fn(&str) -> Res<(String, String)>,
    throttle: Mutex<Throttle>,
    data_dir: PathBuf,
    hosts: HashSet<String>,
}

impl Site {
    /// With near, the site also scans and syncs the apps on its own computer.
    pub fn new(cfg: &Config, near: bool, look: Box<Look>) -> Res<Site> {
        let store = Arc::new(Store::open(&cfg.data_dir.join("portal.db"))?);
        let checker = Checker::new(store.clone(), look);
        let watcher = Arc::new(Watcher::new(store.clone(), checker.clone(), cfg.portal.clone(), if near { "08:00" } else { "" })?);
        let runner = near.then(|| {
            let near = Near { store: store.clone(), checker: checker.clone() };
            Arc::new(Runner { cfg: cfg.clone(), near, wake: Arc::new(Wake::default()) })
        });
        if near {
            let name = if cfg!(windows) { util::env("COMPUTERNAME") } else { std::fs::read_to_string("/etc/hostname").ok().map(|n| n.trim().to_string()) };
            let name = name.filter(|n| !n.is_empty()).unwrap_or_else(|| "This computer".into());
            store.local(if util::in_docker() { "This container" } else { &name })?;
        }
        // In a container there is no Docker to ask, and there must not be: see forgejo.rs.
        let installer = runner.as_ref().filter(|_| !util::in_docker()).map(|r| Installer::new(cfg, store.clone(), r.wake.clone()));
        let hosts = cfg.portal.hosts.iter().map(|h| h.to_lowercase()).chain(["127.0.0.1".into(), "localhost".into()]).collect();
        Ok(Site {
            store, checker, watcher, runner, installer, hosts,
            setup_code: Mutex::new(util::token(18)),
            find_chat: notify::find_telegram_chat,
            throttle: Mutex::default(),
            data_dir: cfg.data_dir.clone(),
        })
    }

    /// A plain IP address cannot be a website posing as this one: that trick needs a name.
    fn knows_host(&self, host: &str) -> bool {
        let name = address(&format!("http://{host}")).host;
        !name.is_empty() && (self.hosts.contains(&name) || name.parse::<IpAddr>().is_ok() || name == address(&self.watcher.times().link).host)
    }

    /// Look at a request before its body is read. Gives the computer that sent it, for those that come with a token.
    pub fn before(&self, r: &Req) -> Result<Option<String>, Resp> {
        let refuse = |code, text: &str| Err(finish(Resp::text(code, text)));
        // An unknown host name means a proxy we were not told about, or a website posing as this one.
        if !self.knows_host(r.header("host")) {
            return refuse(400, "This site does not know that host name. Open it by IP address, or on its own computer as localhost, and set the name \
                                under Settings, Address. APPGLUE_URL or hosts in appglue.toml also work.");
        }
        if !["GET", "HEAD", "POST"].contains(&r.method.as_str()) {
            return refuse(405, "Not allowed.");
        }
        if r.method == "POST" {
            match r.header("content-length").parse::<usize>() {
                Err(_) => return refuse(411, "Send a Content-Length."),
                Ok(n) if n > r.limit() => return refuse(413, "Too large."),
                _ => {}
            }
            let origin = r.header("origin");
            if r.api().is_none() && (origin.is_empty() || address(origin).place != r.header("host")) {
                return refuse(403, "This form must be sent from the portal itself.");
            }
        }
        if let Some(methods) = r.api() {
            let token = r.header("authorization").split_once(' ').filter(|a| a.0.eq_ignore_ascii_case("bearer")).map(|a| a.1.trim());
            let computer = token.and_then(|t| self.store.token_ok(t));
            if computer.is_none() || !methods.contains(&r.method.as_str()) {
                return refuse(401, "A valid collector token is needed.");
            }
            return Ok(computer);
        }
        if !OPEN.contains(&r.path.as_str()) && !r.path.starts_with("/static/") && !self.store.session_ok(r.session()) {
            return Err(finish(Resp::go(if self.store.has_password() { "/login" } else { "/setup" })));
        }
        Ok(None)
    }

    /// Answer a request that got past before().
    pub fn answer(&self, r: &Req, computer: Option<&str>) -> Resp {
        let got = match (computer, r.method.as_str()) {
            (Some(c), _) => Ok(self.api(r, c)),
            (_, "POST") => self.post(r).or_else(|e| self.wrong(&e.0)),
            _ => self.get(r),
        };
        let mut a = got.unwrap_or_else(|e| Resp::text(500, &format!("AppGlue could not make this page: {e}")));
        if r.method == "HEAD" {
            a.body.clear();
        }
        finish(a)
    }

    /// The whole way, for tests.
    pub fn handle(&self, r: &Req) -> Resp {
        match self.before(r) {
            Ok(c) => self.answer(r, c.as_deref()),
            Err(a) => a,
        }
    }

    fn page(&self, status: u16, name: &str, more: Data) -> Res<Resp> {
        self.page_for(true, status, name, more)
    }

    fn page_for(&self, signed_in: bool, status: u16, name: &str, more: Data) -> Res<Resp> {
        let mut called = HashMap::new();
        if signed_in {
            let (inventory, findings) = self.store.results()?;
            let mut spots = HashMap::new();
            spots.extend(findings.iter().flat_map(|f| &f.apps).map(|a| (&a.name, (a.computer.clone(), a.path.clone()))));
            spots.extend(inventory.iter().flat_map(|i| &i.apps).map(|a| (&a.name, (a.computer.clone(), a.path.clone()))));
            called = views::titles(spots.into_iter(), &self.store.labels()?);
        }
        let prefs = self.store.prefs();
        let base = names! { signed_in, site => prefs.site_name, theme => prefs.theme, color => prefs.color };
        Ok(Resp::new(status, "text/html; charset=utf-8", pages::render(name, called, names! { ..more, ..base })?))
    }

    fn missing(&self, what: &str) -> Res<Resp> {
        self.page(404, "missing.html", names! { what })
    }

    fn wrong(&self, what: &str) -> Res<Resp> {
        self.page(400, "missing.html", names! { what, back => true })
    }

    fn now(&self) -> Res<Now> {
        self.store.import_local(&self.data_dir);
        let (inventory, findings) = self.store.results()?;
        let words = Words { marks: self.store.dismissals()?, labels: self.store.labels()?, notes: self.store.notes()?, reach: self.store.reach()? };
        Ok(Now { inventory, findings, words, prefs: self.store.prefs() })
    }

    // ---- sign-in

    fn enter(&self, r: &Req, to: &str) -> Res<Resp> {
        // Behind an https proxy the request itself arrives as http, so go by the address we were given.
        let link = address(&self.watcher.times().link);
        let secure = if link.scheme == "https" && link.place == r.header("host") { "; Secure" } else { "" };
        let age = self.store.prefs().session_days * 86400;
        let cookie = format!("{COOKIE}={}; HttpOnly; Max-Age={age}; Path=/; SameSite=lax{secure}", self.store.new_session()?);
        Ok(Resp::go(to).with("set-cookie", cookie))
    }

    fn setup_form(&self, r: &Req) -> Res<Resp> {
        if self.store.has_password() {
            return Ok(Resp::go("/login"));
        }
        let given = Form::read(r.query.as_bytes());
        let code = if same(given.get("code"), &self.setup_code.lock().unwrap()) { given.get("code") } else { "" };
        self.page_for(false, 200, "setup.html", names! { code })
    }

    fn setup(&self, r: &Req, f: &Form) -> Res<Resp> {
        if self.store.has_password() {
            return Ok(Resp::go("/login"));
        }
        // Held to the end, so that two people cannot both set a password.
        let mut right = self.setup_code.lock().unwrap();
        if !same(f.get("code"), &right) {
            return self.page_for(false, 403, "setup.html", names! { code => "" });
        }
        let error = if chars(f.get("password")) < 12 { "Use at least 12 characters." } else { "The two passwords differ." };
        if chars(f.get("password")) < 12 || f.get("password") != f.get("again") {
            return self.page_for(false, 400, "setup.html", names! { code => f.get("code"), error });
        }
        self.store.set_password(f.get("password"))?;
        *right = util::token(18);
        self.enter(r, if self.store.scans()?.is_some() { "/" } else { "/welcome" })
    }

    fn login(&self, r: &Req, f: &Form) -> Res<Resp> {
        // Held while the password is checked, so guesses cannot run side by side.
        let mut t = self.throttle.lock().unwrap();
        if t.wait() > 0 {
            let error = format!("Too many wrong passwords. Try again in {} seconds.", t.wait());
            return self.page_for(false, 429, "login.html", names! { error });
        }
        if !self.store.password_ok(f.get("password")) {
            t.fail();
            return self.page_for(false, 401, "login.html", names! { error => "That password is wrong." });
        }
        *t = Throttle::default();
        drop(t);
        self.enter(r, "/")
    }

    // ---- pages

    fn get(&self, r: &Req) -> Res<Resp> {
        let q = Form::read(r.query.as_bytes());
        match r.path.as_str() {
            "/healthz" => Ok(Resp::text(200, "ok")),
            "/setup" => self.setup_form(r),
            "/login" if self.store.has_password() => self.page_for(false, 200, "login.html", names! {}),
            "/login" => Ok(Resp::go("/setup")),
            "/" => self.home(),
            "/code" => self.code(),
            "/search" => {
                let now = self.now()?;
                let (apps, q) = (now.apps(), q.get("q"));
                let hits = views::search(now.inventory.as_deref(), &apps, cut(q, 200));
                self.page(200, "search.html", names! { q, hits, gaps => apps.iter().filter(|a| !a.a.gaps.is_empty()).count() })
            }
            "/folders" => self.folders(),
            "/welcome" => self.welcome(),
            "/settings" => self.settings(r, names! {}),
            "/forgejo" => self.forgejo(200, names! {}),
            path => {
                if let Some(name) = path.strip_prefix("/static/") {
                    let file = pages::STATIC.iter().find(|s| s.0 == name);
                    return Ok(file.map_or_else(|| Resp::text(404, "Not found."), |s| Resp::new(200, s.1, s.2)));
                }
                if let Some(name) = path.strip_prefix("/app/") {
                    return self.app(name);
                }
                if let Some((ecosystem, name)) = path.strip_prefix("/package/").and_then(|p| p.split_once('/')) {
                    return self.package(ecosystem, name, q.get("version"));
                }
                self.missing("There is no such page.")
            }
        }
    }

    fn home(&self) -> Res<Resp> {
        let now = self.now()?;
        let apps = now.apps();
        let set_up: Vec<Computer> = self.store.computers()?.into_iter().filter(|c| c.settings.as_ref().is_some_and(|s| !s.roots.is_empty())).collect();
        let scanning = set_up.iter().any(|c| c.state.version != Some(c.version) && (c.local || c.seen.is_some()) && c.state.error.is_empty());
        self.page(200, "apps.html", names! {
            apps => apps, urgent => views::urgent(&apps), notices => self.notices(&now)?, started => !set_up.is_empty(),
            inventory => now.inventory.as_ref().map(|i| names! { scanned_at => i.scanned_at, count => i.apps.len() }),
            findings => now.findings.as_ref().map(|f| names! { checked_at => f.checked_at }),
            busy => self.checker.busy() || now.findings.is_none() && scanning,
        })
    }

    /// Everything the owner should know before trusting the page.
    fn notices(&self, now: &Now) -> Res<Vec<String>> {
        let mut out = vec![];
        if let Some(e) = self.store.event("check_error") {
            out.push(format!("The last check failed {}, so newer flaws may be missing. {}", ago(&e.at), e.text));
        }
        if let Some(f) = &now.findings {
            if older(&f.checked_at, now.prefs.unchecked_days) {
                out.push(format!("These results are {} old. Check again to see newer flaws.", plural(days_old(&f.checked_at), "day")));
            }
            if now.inventory.as_ref().is_some_and(|i| i.scanned_at != f.inventory_from) && !self.checker.busy() {
                out.push("A newer scan has arrived but has not been checked yet.".into());
            }
            out.extend(f.warnings.iter().cloned());
        }
        for s in now.inventory.iter().flat_map(|i| &i.computers).filter(|s| older(&s.scanned_at, self.watcher.times().stale_days)) {
            out.push(format!("The apps on {} were last scanned {} ago. Changes since then are not shown.", s.name, plural(days_old(&s.scanned_at), "day")));
        }
        for c in self.store.computers()? {
            let waits = c.state.roots.len() + if c.local { 0 } else { c.state.homes.len() };
            if waits > 0 {
                out.push(format!("{waits} change{} for approval on {}. Run there: appglue approve", if waits == 1 { " waits" } else { "s wait" }, c.name));
            }
        }
        for c in self.store.channels()?.into_iter().filter(|c| c.active) {
            if let Some(e) = c.error {
                out.push(format!("Messages to {} do not get through. {}", c.name, e.text));
            }
        }
        Ok(out)
    }

    /// The code homes of one computer, each with how its last test went.
    fn homes_of(&self, inventory: Option<&Joined>, computer: &str) -> Res<Vec<Value>> {
        let tests = self.store.computer(computer)?.map(|c| c.state.tests).unwrap_or_default();
        inventory.and_then(|i| i.homes.get(computer)).into_iter().flatten().map(|h| with(h, json!({"test": tests.get(&h.key)}))).collect()
    }

    fn app(&self, name: &str) -> Res<Resp> {
        let now = self.now()?;
        let apps = now.apps();
        let Some(a) = apps.iter().find(|a| a.a.name == name) else {
            return self.missing(&format!("No app called {name} is in the last results."));
        };
        let inventory = now.inventory.as_deref();
        let todo: Vec<_> = a.a.affected.iter().filter(|r| r.rank == "act" || r.rank == "soon").collect();
        let repos = views::code(inventory, &self.store.sync_plan()?).shift_remove(name).unwrap_or_default();
        let git_prompt = if repos.is_empty() { views::git_prompt(a.own(), &a.a.path) } else { String::new() };
        self.page(200, "app.html", names! {
            a => a, repos, git_prompt, todo => todo.len(), tree => views::tree(a),
            homes => self.homes_of(inventory, &a.a.computer)?,
            prompt => if todo.is_empty() { String::new() } else { views::fix_prompt(a, &todo) },
            plain => views::plain_title(a.own()), agents => now.prefs.agents,
            many => inventory.is_some_and(|i| i.computers.len() > 1),
            can_leave => self.store.computer(&a.a.computer)?.is_some_and(|c| c.version > 0),
        })
    }

    fn package(&self, ecosystem: &str, name: &str, version: &str) -> Res<Resp> {
        let now = self.now()?;
        let apps = now.apps();
        let Some(p) = views::package_view(now.inventory.as_deref(), &apps, ecosystem, name, version) else {
            return self.missing(&format!("No app in the last scan has {name} {version}."));
        };
        let day = |n: i64| (Local::now().date_naive() + Days::new(n as u64)).to_string();
        self.page(200, "package.html", names! { p, soonest => day(1), default => day(now.prefs.mark_days), latest => day(365) })
    }

    fn code(&self) -> Res<Resp> {
        let now = self.now()?;
        let inventory = now.inventory.as_deref();
        let plan = self.store.sync_plan()?;
        let code = views::code(inventory, &plan);
        let can = views::can_sync(inventory, &plan);
        let (waiting, ready, asked) = (can.iter().filter(|c| c.2).count(), can.len(), plan.values().filter(|p| p.job.asked.is_some()).count());
        let place = |a: &App| {
            let prompt = if a.repos.is_empty() { views::git_prompt(&a.own, &a.path) } else { String::new() };
            (a.name.clone(), names! { computer => a.computer, prompt })
        };
        let places: HashMap<String, Data> = inventory.iter().flat_map(|i| &i.apps).map(place).collect();
        let homes: HashMap<&String, Vec<Value>> = inventory.iter().flat_map(|i| &i.computers).map(|c| Ok((&c.id, self.homes_of(inventory, &c.id)?))).collect::<Res<_>>()?;
        self.page(200, "code.html", names! { code, homes, waiting, ready, asked, where => places, inventory => inventory.is_some() })
    }

    /// Every computer, with its mark and its code homes.
    fn computers(&self) -> Res<Vec<Value>> {
        let inventory = self.store.scans()?;
        let one = |c: Computer| {
            let homes: Vec<Value> = match &c.settings {
                Some(s) if c.version > 0 => s.homes.iter().map(|(k, h)| with(h, json!({"key": k, "test": c.state.tests.get(k)}))).collect::<Res<_>>()?,
                _ => self.homes_of(inventory.as_deref(), &c.id)?,
            };
            let mark = views::helper_state(&c);
            let mut v = with(&c, json!({"mark": mark, "homes": homes}))?;
            v["settings"] = serde_json::to_value(c.settings.clone().unwrap_or_default())?;
            Ok(v)
        };
        self.store.computers()?.into_iter().map(one).collect()
    }

    fn folders(&self) -> Res<Resp> {
        let now = self.now()?;
        let mut out = vec![];
        for c in self.computers()? {
            let id = c["id"].as_str().unwrap_or("");
            let list = |v: &Value, k: &str| -> Vec<String> { serde_json::from_value(v[k].clone()).unwrap_or_default() };
            let passed: Vec<_> = now.inventory.iter().flat_map(|i| &i.passed_over).filter(|p| p.computer == id).collect();
            let last = |p: &str| p.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or("").to_string();
            // What each rule leaves out.
            let rules: Vec<Value> = list(&c["settings"], "hide").into_iter().map(|x| {
                let hits: Vec<&String> = passed.iter().filter(|p| p.reason == PATTERN && hidden(&last(&p.path), std::slice::from_ref(&x))).map(|p| &p.path).collect();
                json!({"text": x, "hides": hits})
            }).collect();
            let settled: HashSet<String> = list(&c["settings"], "leave_out").iter().map(|p| norm(p)).collect();
            let missing: HashMap<String, &String> = passed.iter().filter(|p| [NO_ROOT, CLOSED].contains(&p.reason.as_str())).map(|p| (norm(&p.path), &p.reason)).collect();
            let others: Vec<_> = passed.iter().filter(|p| ![LEFT_OUT, WAITING, NO_ROOT].contains(&p.reason.as_str()) && !settled.contains(&norm(&p.path))).collect();
            let waiting: Vec<String> = list(&c["state"], "roots").iter().map(|p| norm(p)).collect();
            out.push(with(&c, json!({"rules": rules, "waiting": waiting, "missing": missing, "others": others}))?);
        }
        let hours = [(1, "Every hour"), (3, "Every 3 hours"), (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Every day"), (72, "Every 3 days"), (168, "Every week")];
        self.page(200, "folders.html", names! { computers => out, norm => Data::from_function(|p: String| norm(&p)), hours => pages::value(hours) })
    }

    fn welcome(&self) -> Res<Resp> {
        let near = self.computers()?.into_iter().find(|c| self.runner.is_some() && c["local"] == json!(true));
        let roots: Vec<Root> = near.as_ref().and_then(|c| serde_json::from_value(c["settings"]["roots"].clone()).ok()).unwrap_or_default();
        let have: HashSet<String> = roots.iter().map(|r| norm(&r.path)).collect();
        let likely: Vec<String> = likely_folders().into_iter().filter(|p| !have.contains(&norm(p))).collect();
        self.page(200, "welcome.html", names! { near, likely, docker => util::in_docker(), alerts => !self.store.channels()?.is_empty() })
    }

    fn settings(&self, r: &Req, more: Data) -> Res<Resp> {
        let now = self.now()?;
        let names: HashMap<(&str, &str), &String> = now.inventory.iter().flat_map(|i| &i.apps).map(|a| ((a.computer.as_str(), a.own.as_str()), &a.name)).collect();
        let marks: Vec<Mark> = now.words.marks.iter().map(|m| {
            let app = names.get(&(m.computer.as_str(), m.app.as_str())).map_or(&m.app, |n| n).to_string();
            Mark { app, ..m.clone() }
        }).collect();
        let channels: Vec<Data> = self.store.channels()?.iter().map(|c| names! {
            id => c.id, name => c.name, active => c.active, wants => c.wants, kind => c.setup.kind(), label => c.setup.label(),
            to => c.setup.to(), shown => c.setup.shown(), sent => c.sent, error => c.error,
        }).collect();
        let times = self.watcher.times();
        let here = if times.link.is_empty() { format!("http://{}", r.header("host")) } else { times.link.clone() };
        self.page(200, "settings.html", names! { ..more, ..names! {
            computers => self.computers()?, marks, channels, here, prefs => now.prefs, trouble => self.store.event("watch_error"),
            wants => choices(&WANTS), kinds => choices(&notify::KINDS), days => DAYS.to_vec(), themes => choices(&THEMES), colors => choices(&COLORS), serious => choices(&SERIOUS),
            link => times.link, link_fixed => times.link_fixed, check_at => times.check_at, stale_days => times.stale_days,
            today => Local::now().date_naive().to_string(),
        }})
    }

    fn forgejo(&self, status: u16, more: Data) -> Res<Resp> {
        let near = self.installer.as_ref().map(|i| {
            let at = i.progress();
            names! { step => at.step, error => at.error, password => at.password, dir => i.dir.to_string_lossy() }
        });
        let have = self.installer.as_ref().and_then(|i| i.installed());
        let busy = self.installer.as_ref().is_some_and(|i| !i.progress().step.is_empty());
        self.page(status, "forgejo.html", names! { ..more, ..names! {
            computers => self.computers()?, f => forgejo::Plan { web: "3000".into(), ssh: "2222".into(), ..forgejo::Plan::default() }, near, have, busy, docker => util::in_docker(),
        }})
    }

    // ---- actions

    /// Back to a page, waking the built-in helper so that it acts at once.
    fn go(&self, to: &str) -> Res<Resp> {
        if let Some(r) = &self.runner {
            r.wake.set();
        }
        Ok(Resp::go(to))
    }

    /// Any problem becomes a page that tells the owner what to correct.
    fn post(&self, r: &Req) -> Res<Resp> {
        let f = Form::read(&r.body);
        match r.path.as_str() {
            "/setup" => self.setup(r, &f),
            "/login" => self.login(r, &f),
            "/logout" => {
                self.store.end_session(r.session())?;
                Ok(Resp::go("/login").with("set-cookie", format!("{COOKIE}=\"\"; Max-Age=0; Path=/; SameSite=lax")))
            }
            "/check" => {
                self.checker.start();
                Ok(Resp::go("/"))
            }
            "/folders" => self.edit_folders(&f),
            "/scan" => {
                self.store.ask(f.get("computer"), "scan")?;
                self.go(&if f.get("back") == "apps" { "/".into() } else { format!("/folders#{}", f.get("computer")) })
            }
            "/homes" => {
                let h = Home { label: f.get("label").into(), url: f.get("url").into(), web: f.get("web").into(), creates_repos: f.has("creates_repos"), ..Home::default() };
                self.edit_homes(f.get("computer"), f.get("what"), f.get("key"), h, f.get("trust"))
            }
            "/github" => {
                let user = f.trimmed("user");
                if user.len() > 39 || !rx!(r"^[A-Za-z0-9](-?[A-Za-z0-9])*\z").is_match(&user) {
                    return fail("Give your GitHub user name only, such as octocat.");
                }
                let h = Home { label: "GitHub".into(), url: format!("ssh://git@github.com/{user}"), web: format!("https://github.com/{user}"), ..Home::default() };
                self.edit_homes(f.get("computer"), "add", "", h, "")
            }
            "/forgejo" | "/forgejo/install" => self.make_forgejo(&f, r.path == "/forgejo/install"),
            "/forgejo/saved" => {
                if let Some(i) = &self.installer {
                    i.forget_password();
                }
                Ok(Resp::go("/forgejo"))
            }
            "/label" => self.save_label(&f),
            "/sync/save" => self.save_sync(&f),
            "/sync/now" => self.sync_now(&f, f.get("back")),
            "/sync/all" => {
                let now = self.now()?;
                for (computer, repo, _) in views::can_sync(now.inventory.as_deref(), &self.store.sync_plan()?).into_iter().filter(|c| c.2 || f.get("which") != "waiting") {
                    self.store.ask_sync(&computer, &repo)?;
                }
                self.go("/code")
            }
            "/sync/allow" => {
                let done = match self.in_scan(f.get("app_name"))? {
                    Some(a) => self.store.allow_findings(&a.computer, f.get("repo"), f.get("home"), f.get("at"))?,
                    None => false,
                };
                if done { self.sync_now(&f, "") } else { self.page(409, "missing.html", names! { what => "A newer sync has changed that list. Look at it again." }) }
            }
            "/dismiss" => self.dismiss(&f),
            "/undismiss" => {
                self.store.undismiss(f.number("mark", "The mark")?)?;
                Ok(Resp::go("/settings#marks"))
            }
            "/computers" => self.edit_computers(r, &f),
            "/address" => {
                let url = doc::web_link(f.get("url"))?;
                self.store.set("url", Some(url.as_str()).filter(|u| !u.is_empty()))?;
                self.watcher.reload();
                Ok(Resp::go("/settings#address"))
            }
            "/channels" => self.edit_channels(r, &f),
            "/prefs" => self.save_prefs(&f),
            _ => self.missing("There is no such page."),
        }
    }

    /// A computer whose settings can be changed from here.
    fn ready(&self, id: &str) -> Res<Computer> {
        let c = self.store.computer(id)?.ok_or(Problem("That computer is not known here.".into()))?;
        if c.version == 0 && !c.local && c.state.at.is_empty() { fail(NOT_YET) } else { Ok(c) }
    }

    fn edit_folders(&self, f: &Form) -> Res<Resp> {
        let c = self.ready(f.get("computer"))?;
        let (what, value) = (f.get("what"), f.get("value"));
        let path = value.trim().trim_matches('"');
        let other = |x: &str| norm(x) != norm(path);
        self.store.change(&c.id, false, |mut d: Doc| {
            match what {
                "add" => {
                    let full = doc::full_path(path)?;
                    if c.local && self.runner.is_some() && !Path::new(&full).is_dir() {
                        let more = if util::in_docker() { " This is a container, so mount the folder first: see volumes in compose.yaml." } else { "" };
                        return fail(format!("{full} is not a folder on this computer.{more}"));
                    }
                    d.roots.retain(|r| norm(&r.path) != norm(&full));
                    d.leave_out.retain(|x| norm(x) != norm(&full));
                    d.roots.push(Root { path: full, kind: if f.has("kind") { f.get("kind").into() } else { "folder-of-apps".into() } });
                }
                "remove" => d.roots.retain(|r| other(&r.path)),
                "hide" => d.hide.push(value.into()),
                "unhide" => d.hide.retain(|x| x != value),
                "leave" => d.leave_out.push(path.into()),
                "bring" => d.leave_out.retain(|x| other(x)),
                "private" => d.private_packages.push(value.into()),
                "unprivate" => d.private_packages.retain(|x| x != value),
                "hours" => d.scan_hours = f.number("value", "The hours between scans")?,
                _ => return fail(NO_SUCH),
            }
            Ok(d)
        })?;
        self.go(&match f.get("back") {
            "welcome" => "/welcome".into(),
            "apps" => "/".into(),
            _ => format!("/folders#{}", c.id),
        })
    }

    fn edit_homes(&self, computer: &str, what: &str, key: &str, new: Home, trust: &str) -> Res<Resp> {
        let c = self.ready(computer)?;
        if what != "add" && !c.settings.as_ref().is_some_and(|s| s.homes.contains_key(key)) {
            return fail("That code home is gone.");
        }
        if !["add", "save", "remove", "trust", "test"].contains(&what) {
            return fail(NO_SUCH);
        }
        if what != "test" {
            self.store.change(&c.id, false, |mut d: Doc| {
                match what {
                    "remove" => drop(d.homes.shift_remove(key)),
                    "trust" => d.homes.get_mut(key).ok_or(Problem("That code home is gone.".into()))?.trust = trust.into(),
                    _ => {
                        let mut new = doc::home(if key.is_empty() { "home" } else { key }, &new)?;
                        if d.homes.iter().any(|(k, h)| k != key && h.url == new.url) {
                            return fail("There is already a code home with that address.");
                        }
                        let old = d.homes.get(key).filter(|h| h.url == new.url).map(|h| h.trust.clone());
                        new.trust = old.unwrap_or_else(|| if new.url.starts_with("ssh://git@github.com/") { GITHUB_KEY.into() } else { String::new() });
                        d.homes.insert(if what == "save" { key.into() } else { doc::home_key(&new.label, &d.homes) }, new);
                    }
                }
                Ok(d)
            })?;
        }
        if what == "test" || what == "trust" {
            self.store.ask(&c.id, &format!("test:{key}"))?;
        }
        if what == "remove" {
            self.store.forget_home(&c.id, key)?;
        }
        self.go("/settings#homes")
    }

    fn make_forgejo(&self, form: &Form, install: bool) -> Res<Resp> {
        let folder = if install { String::new() } else { form.trimmed("folder").trim_end_matches('/').into() };
        let mut f = forgejo::Plan { host: form.trimmed("host"), web: form.trimmed("web"), ssh: form.trimmed("ssh"), user: form.trimmed("user"), folder, version: String::new() };
        if install && self.installer.is_none() {
            return fail("AppGlue can install Forgejo only when it runs directly on that computer.");
        }
        if let Some(error) = f.problem() {
            return self.forgejo(400, names! { error, f, by_hand => !install });
        }
        if let (true, Some(i)) = (install, &self.installer) {
            i.start(f);
            return Ok(Resp::go("/forgejo"));
        }
        f.version = forgejo::latest().unwrap_or_default();
        self.forgejo(200, names! { ready => true, by_hand => true, file => f.compose("forgejo"), commands => f.commands(), f })
    }

    fn save_label(&self, f: &Form) -> Res<Resp> {
        let now = self.now()?;
        let apps = now.apps();
        let a = apps.iter().find(|a| a.a.name == f.get("app_name")).ok_or(Problem("That app is not in the last results.".into()))?;
        let (does, touches, title) = (squeeze(f.get("does")), squeeze(f.get("touches")), squeeze(f.get("title")));
        let built = dedupe(f.get("agents").split(',').map(squeeze).filter(|x| !x.is_empty()));
        let exposure = f.get("exposure");
        if chars(&title) > 80 {
            return fail("Keep the name under 80 characters.");
        }
        if built.len() > 10 || built.iter().any(|b| chars(b) > 40) {
            return fail("List up to 10 tools of up to 40 characters each.");
        }
        if !exposure.is_empty() && !EXPOSURES.contains(&exposure) {
            return fail("Choose where the app can be reached from the list.");
        }
        if chars(&does).max(chars(&touches)) > 500 {
            return fail("Keep each note under 500 characters.");
        }
        if [&title, &does, &touches].into_iter().chain(&built).any(|t| has_controls(t)) {
            return fail("Names and notes cannot hold control characters.");
        }
        // Saving what the scan already says is not a change, so later scans can still update it.
        let as_found = built.len() == a.a.agents.len() && built.iter().all(|b| a.a.agents.contains_key(b));
        let label = Label { title: if title == views::plain_title(a.own()) { String::new() } else { title }, agents: if as_found { vec![] } else { built } };
        self.store.describe((&a.a.computer, &a.a.path), &label, &Note { does, touches }, exposure)?;
        Ok(Resp::go(&app_url(&a.a.name)))
    }

    fn in_scan(&self, name: &str) -> Res<Option<App>> {
        Ok(self.store.scans()?.and_then(|i| i.apps.iter().find(|a| a.name == name).cloned()))
    }

    fn save_sync(&self, f: &Form) -> Res<Resp> {
        let (repo, name) = (f.get("repo"), f.trimmed("name"));
        let mut homes = f.all("homes");
        homes.sort();
        homes.dedup();
        let inventory = self.store.scans()?;
        let a = self.in_scan(f.get("app_name"))?.filter(|a| a.repos.iter().any(|r| r.path == repo)).ok_or(Problem("That repo is not in the last scan.".into()))?;
        let places = |computer: &str, keys: &[String]| -> HashSet<String> {
            let all = inventory.as_ref().and_then(|i| i.homes.get(computer)).into_iter().flatten();
            all.filter(|h| keys.contains(&h.key)).map(|h| h.url.clone()).collect()
        };
        let known: HashSet<&String> = inventory.as_ref().and_then(|i| i.homes.get(&a.computer)).into_iter().flatten().map(|h| &h.key).collect();
        if !homes.iter().all(|h| known.contains(h)) {
            return fail("That code home is not set up for this computer.");
        }
        if !homes.is_empty() && !sync::good_name(&name) {
            return fail("Use letters, digits, dots, dashes and underscores for the repo name.");
        }
        // Two computers may both sync a repo of the same name only to different places.
        let mine = places(&a.computer, &homes);
        let clash = self.store.sync_plan()?.iter().any(|((c, r), p)| {
            (c != &a.computer || r != repo) && p.job.name.to_lowercase() == name.to_lowercase() && !places(c, &p.job.homes).is_disjoint(&mine)
        });
        if clash {
            return fail(format!("Another repo already syncs as {name}. Pick a different name."));
        }
        self.store.set_sync(&a.computer, repo, &name, &homes, f.has("daily"))?;
        Ok(Resp::go(&back_to(f)))
    }

    fn sync_now(&self, f: &Form, back: &str) -> Res<Resp> {
        if let Some(a) = self.in_scan(f.get("app_name"))? {
            self.store.ask_sync(&a.computer, f.get("repo"))?;
        }
        self.go(&if back == "code" { "/code".into() } else { app_url(f.get("app_name")) + "#code" })
    }

    fn dismiss(&self, f: &Form) -> Res<Resp> {
        let now = self.now()?;
        let apps = now.apps();
        let (app, ecosystem, package, version) = (f.get("app_name"), f.get("ecosystem"), f.get("package"), f.get("version"));
        let p = views::package_view(now.inventory.as_deref(), &apps, ecosystem, package, version);
        let flaw = p.iter().flat_map(|p| &p.flaws).find(|x| x.f.id == f.get("flaw") && x.apps.iter().any(|a| a == app));
        let flaw = &flaw.ok_or(Problem("That flaw is no longer in the results.".into()))?.f;
        if flaw.malicious {
            return fail("A package reported as malicious cannot be marked as not affected.");
        }
        let reason = f.trimmed("reason");
        if reason.is_empty() {
            return fail("Give a reason, so you can judge it again later.");
        }
        let today = Local::now().date_naive();
        let until = NaiveDate::parse_from_str(f.get("expires"), "%Y-%m-%d").ok().filter(|d| *d > today && *d <= today + Days::new(366));
        let until = until.ok_or(Problem("Pick an end date within the next year.".into()))?;
        let a = apps.iter().find(|a| a.a.name == app).ok_or(Problem("That app is not in the last results.".into()))?;
        self.store.dismiss(&Mark {
            id: 0,
            computer: a.a.computer.clone(),
            app: a.own().into(),
            ecosystem: ecosystem.into(),
            package: package.into(),
            ids: views::names(flaw).into_iter().collect(),
            reason: cut(&reason, 1000).into(),
            expires: until.to_string(),
            was_exploited: flaw.exploited,
        })?;
        Ok(Resp::go(&package_url(ecosystem, package, version)))
    }

    fn edit_computers(&self, r: &Req, f: &Form) -> Res<Resp> {
        let (what, name) = (f.get("what"), cut(&squeeze(f.get("name")), 60).to_string());
        if has_controls(&name) || ["add", "rename"].contains(&what) && name.is_empty() {
            return fail("Give the computer a name.");
        }
        if what == "add" {
            return self.settings(r, names! { fresh => self.store.new_token(&name, None)? });
        }
        let c = self.store.computer(f.get("computer"))?.ok_or(Problem("That computer is not known here.".into()))?;
        match what {
            "token" if !c.local => return self.settings(r, names! { fresh => self.store.new_token(&c.name, Some(&c.id))? }),
            "rename" => self.store.rename_computer(&c.id, &name)?,
            "remove" if !(c.local && self.runner.is_some()) => {
                let found = self.store.results()?.1;
                self.store.remove_computer(&c.id)?;
                if let Some(mut found) = found {
                    // Its results go too, even when no other computer is left to check.
                    found.apps.retain(|a| a.computer != c.id);
                    self.store.add_findings(&found)?;
                }
                self.checker.start();
            }
            _ => return fail(NO_SUCH),
        }
        Ok(Resp::go("/settings#computers"))
    }

    fn edit_channels(&self, r: &Req, f: &Form) -> Res<Resp> {
        let what = f.get("what");
        let old = if what == "add" { None } else { Some(self.store.channel(f.number("id", "The place")?)?.ok_or(Problem("That place is gone.".into()))?) };
        match (what, old) {
            ("add" | "save", old) => {
                let field = |k: &str| f.get(k).to_string();
                let kind = old.as_ref().map_or(f.get("kind"), |o| o.setup.kind());
                let mut setup = Setup::read(kind, &field, old.as_ref().map(|o| &o.setup))?;
                if let Setup::Telegram { token, chat, called, .. } = &mut setup
                    && chat.is_empty()
                {
                    (*chat, *called) = (self.find_chat)(token)?;
                }
                let name = squeeze(f.get("name"));
                let name = if name.is_empty() { if kind == "webhook" { "Webhook".into() } else { setup.label().to_string() } } else { name };
                if chars(&name) > 60 || has_controls(&name) {
                    return fail("Keep the name under 60 characters.");
                }
                let wants: Vec<String> = WANTS.iter().map(|w| w.0.to_string()).filter(|w| f.all("wants").contains(w)).collect();
                if wants.is_empty() {
                    return fail("Pick at least one kind of message. To stop them for a while, use Pause.");
                }
                if old.is_none() && self.store.channels()?.len() >= 30 {
                    return fail("That is enough places. Remove one first.");
                }
                let base = old.unwrap_or(Channel { id: 0, name: String::new(), active: true, wants: vec![], setup: setup.clone(), told: Told::default(), sent: None, error: None });
                let id = self.store.save_channel(&Channel { name, wants, setup, ..base.clone() })?;
                // Try the new setup soon, even if the old one was waiting after a failure.
                self.store.save_told(id, &Told { fails: 0, again: String::new(), ..base.told })?;
            }
            ("pause" | "resume", Some(c)) => drop(self.store.save_channel(&Channel { active: what == "resume", ..c })?),
            ("remove", Some(c)) => self.store.remove_channel(c.id)?,
            ("test", Some(c)) => {
                let ok = self.watcher.test(&c);
                return self.settings(r, names! { tested => names! { name => c.name, ok } });
            }
            _ => return fail(NO_SUCH),
        }
        Ok(Resp::go("/settings#messages"))
    }

    fn save_prefs(&self, f: &Form) -> Res<Resp> {
        let mut p = self.store.prefs();
        let part = f.get("part");
        match part {
            "checks" => {
                let (at, stale) = (f.trimmed("check_at"), f.number("stale_days", "The days without a scan")?);
                if !at.is_empty() && !rx!(r"^([01]\d|2[0-3]):[0-5]\d\z").is_match(&at) {
                    return fail("Give the time of the daily check as hours and minutes.");
                }
                if !(1..=60).contains(&stale) {
                    return fail("Warn after 1 to 60 days without a scan.");
                }
                p.unchecked_days = f.number("unchecked_days", "The days without a check")?;
                p.odds = f.number("odds", "The odds")?;
                p.serious = f.get("serious").into();
                p.week_day = f.get("week_day").into();
                p.lines = f.number("lines", "The lines in a message")?;
                self.store.set_prefs(p)?;
                self.store.set("check_at", Some(&at))?;
                self.store.set("stale_days", Some(&stale.to_string()))?;
                self.watcher.reload();
            }
            "look" => {
                p.site_name = f.get("site_name").into();
                p.theme = f.get("theme").into();
                p.color = f.get("color").into();
                self.store.set_prefs(p)?;
            }
            "start" => {
                p.agents = f.get("agents").split(',').map(str::to_string).collect();
                p.mark_days = f.number("mark_days", "The days a mark lasts")?;
                p.session_days = f.number("session_days", "The days a sign-in lasts")?;
                p.keep = f.number("keep", "The scans to keep")?;
                self.store.set_prefs(p)?;
            }
            _ => return fail(NO_SUCH),
        }
        Ok(Resp::go(&format!("/settings#{part}")))
    }

    // ---- for computers, by token

    fn api(&self, r: &Req, computer: &str) -> Resp {
        let got = self.api_answer(r, computer);
        got.unwrap_or_else(|e| Resp::json(400, &json!({"error": e.0})))
    }

    fn api_answer(&self, r: &Req, computer: &str) -> Res<Resp> {
        let body = |what: &str| serde_json::from_slice::<Value>(&r.body).map_err(|_| Problem(format!("this is not {what}")));
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/helper") => Ok(Resp::json(200, &serde_json::to_value(self.store.for_helper(computer)?)?)),
            // For helpers from before version 0.3.
            ("GET", _) => Ok(Resp::json(200, &json!({"repos": self.store.for_helper(computer)?.repos}))),
            (_, "/api/inventory") => {
                let inv = clean::inventory(&body("a scan")?)?;
                let old = self.store.scan_of(computer)?;
                if old.is_some_and(|o| util::parse_stamp(&inv.scanned_at).ok() < util::parse_stamp(&o.scanned_at).ok()) {
                    return Ok(Resp::json(409, &json!({"error": "a newer scan is already stored"})));
                }
                self.store.add_scan(&inv, computer)?;
                self.checker.start();
                Ok(Resp::json(202, &json!({"apps": inv.apps.len()})))
            }
            (_, "/api/sync") => {
                let results = clean::results(&body("a sync report")?)?;
                self.store.add_sync_results(computer, &results)?;
                Ok(Resp::json(202, &json!({"results": results.len()})))
            }
            _ => {
                let body = body("a report")?;
                if let Some(settings) = body.get("adopt") {
                    let new = Doc::read(settings)?;
                    return Ok(Resp::json(202, &json!({"adopted": self.store.change(computer, true, |_| Ok(new))?})));
                }
                let (state, done) = clean::state(body.get("state").ok_or(Problem("this is not a report".into()))?)?;
                self.store.add_state(computer, state, &done)?;
                Ok(Resp::json(202, &json!({})))
            }
        }
    }
}

/// Add fields to something that is an object in JSON.
fn with<T: serde::Serialize>(v: &T, more: Value) -> Res<Value> {
    let mut v = serde_json::to_value(v)?;
    if let (Some(o), Value::Object(m)) = (v.as_object_mut(), more) {
        o.extend(m);
    }
    Ok(v)
}

fn back_to(f: &Form) -> String {
    if f.get("back") == "code" { "/code".into() } else { app_url(f.get("app_name")) + "#code" }
}

fn finish(mut a: Resp) -> Resp {
    a.headers.extend(HEADERS.map(|(k, v)| (k, v.to_string())));
    a
}

// ---- the network

async fn serve_one(site: Arc<Site>, request: axum::extract::Request) -> axum::response::Response {
    let (head, body) = request.into_parts();
    let path = percent_encoding::percent_decode_str(head.uri.path()).decode_utf8_lossy().into_owned();
    let headers = head.headers.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let mut r = Req { method: head.method.as_str().into(), path, query: head.uri.query().unwrap_or("").into(), headers, body: vec![] };
    let handle = tokio::runtime::Handle::current();
    let work = move || {
        let computer = match site.before(&r) {
            Ok(c) => c,
            Err(a) => return a,
        };
        if r.method == "POST" {
            let all = async { tokio::time::timeout(Duration::from_secs(120), axum::body::to_bytes(body, r.limit())).await };
            match handle.block_on(all) {
                Ok(Ok(b)) => r.body = b.to_vec(),
                _ => return finish(Resp::text(400, "The request did not arrive whole.")),
            }
        }
        site.answer(&r, computer.as_deref())
    };
    let a = tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| finish(Resp::text(500, "AppGlue could not make this page.")));
    let mut out = axum::response::Response::builder().status(a.status);
    for (k, v) in &a.headers {
        out = out.header(*k, v);
    }
    out.body(axum::body::Body::from(a.body)).unwrap_or_default()
}

/// Serve until the program is stopped.
pub fn serve(cfg: &Config, host: &str, port: u16, reset_password: bool, near: bool) -> Res<()> {
    let (data_dir, at) = (cfg.data_dir.clone(), cfg.lookup.clone());
    let kept = Arc::new(std::sync::OnceLock::<Arc<Store>>::new());
    let prefs = kept.clone();
    let look = move |apps: &[App], scanned_at: &str| {
        let rules = prefs.get().map(|s| s.prefs().rules()).unwrap_or_default();
        crate::lookup::Check { data_dir: &data_dir, at: &at, rules, fetch: &crate::lookup::http_json, say: &|_| {} }.run(apps, scanned_at)
    };
    let site = Arc::new(Site::new(cfg, near, Box::new(look))?);
    let _ = kept.set(site.store.clone());
    // On a PC that sends scans elsewhere, "url" is the other site's address, not this one's.
    let named = !cfg.portal.url.is_empty();
    let here = if host == "127.0.0.1" || !named { format!("http://{}:{port}", if host == "127.0.0.1" { host } else { "localhost" }) } else { cfg.portal.url.trim_end_matches('/').into() };
    let listener = std::net::TcpListener::bind(if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") })
        .map_err(|e| Problem(format!("Cannot use {host} port {port}: {e}. Is AppGlue already running? Pick another with --port.")))?;
    listener.set_nonblocking(true)?;
    if reset_password {
        site.store.clear_password()?;
    }
    if !site.store.has_password() {
        util::say(&format!("Create your password here: {here}/setup?code={}", site.setup_code.lock().unwrap()));
        if host != "127.0.0.1" && !named {
            util::say("From another computer, put this one's IP address in place of localhost.");
        }
    }
    util::say(&format!("Portal: {here}/"));
    site.watcher.clone().start();
    if let Some(r) = &site.runner {
        r.clone().start();
    }
    // No access log: the setup code is in an address.
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async move {
        let app = axum::Router::new().fallback(move |r: axum::extract::Request| serve_one(site.clone(), r));
        axum::serve(tokio::net::TcpListener::from_std(listener)?, app).await?;
        Ok(())
    })
}
