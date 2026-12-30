//! Daily recheck and messages. Decides what is worth a message; the places in notify.rs deliver it.
//!
//! Each place hears of a flaw once, and again only if it becomes urgent. A flaw counts as told after the message is accepted,
//! so a failed send is tried again: after a minute at first, then less and less often, at most an hour apart.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Datelike, Days, FixedOffset, Local, NaiveTime, Utc, Weekday};
use indexmap::IndexMap;

use crate::config::Portal;
use crate::notify::{Channel, Message, Setup, Told, WANTS};
use crate::prefs::{NAME, Prefs};
use crate::store::Store;
use crate::types::{App, Findings, Flaw, Joined, Row};
use crate::util::{self, Res, ago, days_old, now, parse_stamp, plural, stamp};
use crate::views::{self, View, Words, one_line, older};

const TICK: Duration = Duration::from_secs(60);

/// Checks a list of apps that were scanned at some time.
pub type Look = dyn Fn(&[App], &str) -> Res<Findings> + Send + Sync;

/// Runs one check at a time in the background.
pub struct Checker {
    store: Arc<Store>,
    look: Box<Look>,
    /// Busy, and whether a newer scan arrived while checking the old one.
    at: Mutex<(bool, bool)>,
}

impl Checker {
    pub fn new(store: Arc<Store>, look: Box<Look>) -> Arc<Self> {
        Arc::new(Checker { store, look, at: Mutex::default() })
    }

    pub fn busy(&self) -> bool {
        self.at.lock().unwrap().0
    }

    pub fn start(self: &Arc<Self>) {
        let mut at = self.at.lock().unwrap();
        if at.0 {
            at.1 = true;
            return;
        }
        at.0 = true;
        let me = self.clone();
        std::thread::spawn(move || loop {
            // A failed check must not pass for a clean one, so the pages show it.
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| me.once())).unwrap_or_else(|_| util::fail("The check stopped by itself."));
            match got {
                Ok(()) => drop(me.store.set("check_error", None)),
                Err(e) => me.store.set_event("check_error", util::cut(&e.0, 500)),
            }
            let mut at = me.at.lock().unwrap();
            if !at.1 {
                at.0 = false;
                return;
            }
            at.1 = false;
        });
    }

    fn once(&self) -> Res<()> {
        if let Some(inv) = self.store.scans()? {
            self.store.add_findings(&(self.look)(&inv.apps, &inv.scanned_at)?)?;
        }
        Ok(())
    }
}

/// A flaw worth a message, in one app.
struct News<'a> {
    level: u8,
    title: &'a str,
    row: &'a Row,
    flaw: &'a Flaw,
}

fn flaws<'a>(apps: &'a [View]) -> BTreeMap<String, News<'a>> {
    let mut out: BTreeMap<String, News> = BTreeMap::new();
    for a in apps {
        for row in &a.a.affected {
            for flaw in &row.flaws {
                let level = match flaw.rank.as_str() { "act" => 2, "soon" => 1, _ => continue };
                let key = [&a.a.name, &row.ecosystem, &row.name, &flaw.id].map(String::as_str).join("|");
                if out.get(&key).is_none_or(|n| level > n.level) {
                    out.insert(key, News { level, title: &a.title, row, flaw });
                }
            }
        }
    }
    out
}

/// One line per package version, worst first, naming the apps, the risk and the way out.
fn lines(mut news: Vec<&News>) -> Vec<String> {
    news.sort_by_key(|n| std::cmp::Reverse(n.level));
    let mut groups: IndexMap<(&str, &str, &str), (&News, Vec<&str>)> = IndexMap::new();
    for n in news {
        let g = groups.entry((&n.row.ecosystem, &n.row.name, &n.row.version)).or_insert((n, vec![]));
        if !g.1.contains(&n.title) {
            g.1.push(n.title);
        }
    }
    let one = |(n, apps): (&News, Vec<&str>)| {
        let (r, f) = (n.row, n.flaw);
        let more = if apps.len() > 3 { format!(" and {} more", apps.len() - 3) } else { String::new() };
        let danger = if f.exploited && !f.malicious { "Under attack now. " } else { "" };
        let what = f.risk.clone().unwrap_or_else(|| one_line(&f.summary, 120).trim_end_matches('.').to_string() + ".");
        let fix = match (&r.upgrade_to, &r.partial_fix) {
            _ if f.malicious => String::new(),
            (Some(v), _) => format!("Upgrade to {v}."),
            (_, Some(p)) => format!("Best step so far: {}.", p.version),
            _ => "No fix yet.".into(),
        };
        format!("{} {} in {}{more}: {danger}{what} {fix}", r.name, r.version, apps[..apps.len().min(3)].join(", ")).trim().to_string()
    };
    groups.into_values().map(one).collect()
}

fn totals(apps: &[View]) -> String {
    let n = |k: &str| apps.iter().filter(|a| a.a.status == k).count();
    format!("{} to fix now, {} to fix soon, {} watched.", plural(n("act") as i64, "app"), n("soon"), apps.len())
}

/// The last time the weekly day came round, as a date.
fn week(slot: DateTime<FixedOffset>, day: &str) -> Option<String> {
    let day: Weekday = day.parse().ok()?;
    let back = slot.weekday().days_since(day);
    Some(slot.date_naive().checked_sub_days(Days::new(back.into()))?.to_string())
}

/// What is known now, the same for every place.
struct Facts<'a> {
    apps: &'a [View<'a>],
    inventory: &'a Joined,
    found: &'a Findings,
    prefs: &'a Prefs,
    name: &'a str,
    /// Copies that do not work: key, repo name, reason.
    broken: BTreeMap<String, (String, String)>,
}

/// Settings that decide when to look.
#[derive(Debug, Clone, Default)]
pub struct Times {
    /// The site's own address, for links in messages.
    pub link: String,
    pub link_fixed: bool,
    pub stale_days: i64,
    /// Hours and minutes of the daily check, or "" for none.
    pub check_at: String,
}

type Send_ = dyn Fn(&Setup, &Message) -> Res<()> + Send + Sync;
type Clock = dyn Fn() -> DateTime<FixedOffset> + Send + Sync;

/// Rechecks once a day and sends messages. Runs only on the always-on site.
pub struct Watcher {
    store: Arc<Store>,
    checker: Arc<Checker>,
    /// appglue.toml, which gives the starting values.
    portal: Portal,
    first_check_at: &'static str,
    times: RwLock<Times>,
    pub send: Box<Send_>,
    pub clock: Box<Clock>,
    tried: Mutex<Option<DateTime<FixedOffset>>>,
}

impl Watcher {
    pub fn new(store: Arc<Store>, checker: Arc<Checker>, portal: Portal, first_check_at: &'static str) -> Res<Self> {
        let w = Watcher {
            store, checker, portal, first_check_at,
            times: RwLock::default(),
            send: Box::new(|to, m| to.send(m)),
            clock: Box::new(|| Local::now().fixed_offset()),
            tried: Mutex::new(None),
        };
        w.adopt()?;
        w.reload();
        Ok(w)
    }

    pub fn times(&self) -> Times {
        self.times.read().unwrap().clone()
    }

    pub fn reload(&self) {
        let link = Some(self.portal.url.trim_end_matches('/').to_string()).filter(|u| !u.is_empty());
        *self.times.write().unwrap() = Times {
            link_fixed: link.is_some(),
            link: link.or_else(|| self.store.get("url")).unwrap_or_default(),
            stale_days: self.store.get("stale_days").and_then(|d| d.parse().ok()).or(self.portal.stale_days).unwrap_or(3).max(1),
            check_at: self.store.get("check_at").or(self.portal.check_at.clone()).unwrap_or(self.first_check_at.into()),
        };
    }

    /// Before version 0.5 there was one address for messages. It becomes the first place, and keeps what it was told.
    fn adopt(&self) -> Res<()> {
        let url = match self.portal.alert_url.strip_prefix("file:") {
            Some(f) => util::read_line_file(f.as_ref())?,
            None => self.portal.alert_url.clone(),
        };
        let Some(url) = Some(url).filter(|u| !u.is_empty()).or_else(|| self.store.get("alert_url")) else { return Ok(()) };
        let mark = util::digest(&url);
        let before = self.store.get("alert_adopted").unwrap_or_default();
        let (id, old) = before.split_once(':').unwrap_or(("", ""));
        if old == mark {
            return Ok(());
        }
        let setup = if util::address(&url).path.contains("/api/webhook/") {
            Setup::HomeAssistant { url }
        } else {
            Setup::Webhook { url, header: String::new(), value: String::new(), body: String::new() }
        };
        let id = match id.parse().ok().map(|id| self.store.channel(id)).transpose()?.flatten() {
            Some(c) => self.store.save_channel(&Channel { setup, ..c })?, // the address in appglue.toml has changed
            None => {
                let list = |key| self.store.get(key).and_then(|t| serde_json::from_str(&t).ok());
                let told = Told {
                    alerted: self.store.get("alerted").and_then(|t| serde_json::from_str(&t).ok()),
                    stale: self.store.old_marks("told_stale:")?,
                    unchecked: self.store.get("told_unchecked").unwrap_or_default(),
                    sync: list("told_sync").unwrap_or_default(),
                    ..Told::default()
                };
                let wants = WANTS.map(|w| w.0.to_string()).to_vec();
                let name = setup.label().replace("Another webhook", "Webhook");
                self.store.save_channel(&Channel { id: 0, name, active: true, wants, setup, told, sent: None, error: None })?
            }
        };
        self.store.set("alert_adopted", Some(&format!("{id}:{mark}")))
    }

    pub fn start(self: Arc<Self>) {
        std::thread::spawn(move || loop {
            // The loop must outlive any one failure; Settings shows it.
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.tick())) {
                Ok(Ok(())) if self.store.get("watch_error").is_some() => drop(self.store.set("watch_error", None)),
                Ok(Ok(())) => {}
                Ok(Err(e)) => self.store.set_event("watch_error", util::cut(&e.0, 300)),
                Err(_) => self.store.set_event("watch_error", "The daily work stopped by itself."),
            }
            std::thread::sleep(TICK);
        });
    }

    /// The latest moment a daily check was due.
    fn slot(&self, check_at: &str) -> DateTime<FixedOffset> {
        let t = (self.clock)();
        let at = NaiveTime::parse_from_str(check_at, "%H:%M").unwrap_or_default();
        let due = t.with_time(at).single().unwrap_or(t);
        if due <= t { due } else { due - chrono::Duration::days(1) }
    }

    pub fn tick(&self) -> Res<()> {
        let (inventory, found) = self.store.results()?;
        let Some(inventory) = inventory else { return Ok(()) };
        if self.checker.busy() {
            return Ok(());
        }
        let times = self.times();
        let slot = self.slot(&times.check_at);
        let done = found.as_ref().and_then(|f| parse_stamp(&f.checked_at).ok()).is_some_and(|t| t >= slot);
        if !times.check_at.is_empty() && !done {
            let mut tried = self.tried.lock().unwrap();
            let t = (self.clock)();
            if tried.is_none_or(|last| t - last >= chrono::Duration::hours(1)) {
                *tried = Some(t);
                self.checker.start();
                return Ok(());
            }
        }
        match found {
            Some(f) => self.tell(&inventory, &f, &times, slot),
            None => Ok(()),
        }
    }

    fn tell(&self, inventory: &Joined, found: &Findings, times: &Times, slot: DateTime<FixedOffset>) -> Res<()> {
        let channels: Vec<Channel> = self.store.channels()?.into_iter().filter(|c| c.active && c.told.again <= now()).collect();
        if channels.is_empty() {
            return Ok(());
        }
        let prefs = self.store.prefs();
        let words = Words { marks: self.store.dismissals()?, labels: self.store.labels()?, reach: self.store.reach()?, notes: HashMap::new() };
        let apps = views::build(Some(inventory), Some(found), &words, &prefs.rules());
        let mut broken = BTreeMap::new();
        for ((computer, repo), p) in self.store.sync_plan()? {
            for (home, r) in p.results.iter().filter(|r| !r.1.ok) {
                broken.insert(format!("{computer}|{repo}|{home}"), (p.job.name.clone(), r.text.clone()));
            }
        }
        let name = short(&prefs);
        let facts = Facts { apps: &apps, inventory, found, prefs: &prefs, name, broken };
        for c in channels {
            let mut told = c.told.clone();
            self.tell_one(&c, &mut told, &facts, times, slot);
            if told != c.told {
                self.store.save_told(c.id, &told)?;
            }
        }
        Ok(())
    }

    /// Send one message, and note how it went.
    fn deliver(&self, c: &Channel, told: &mut Told, m: Message) -> bool {
        let sent = (self.send)(&c.setup, &m);
        let _ = self.store.save_delivery(c.id, &m.title, sent.as_ref().err().map(|e| e.0.as_str()));
        if sent.is_ok() {
            (told.fails, told.again) = (0, String::new());
            return true;
        }
        told.fails += 1;
        // A little short of whole minutes, because the clock ticks once a minute.
        let wait = 60 * (1_i64 << (told.fails - 1).min(6)).min(60) - 5;
        told.again = stamp(Utc::now() + chrono::Duration::seconds(wait));
        false
    }

    /// Everything one place should hear now. Stops at the first message that does not get through.
    fn tell_one(&self, c: &Channel, told: &mut Told, f: &Facts, times: &Times, slot: DateTime<FixedOffset>) -> Option<()> {
        let wants = |kind: &str| c.wants.iter().any(|w| w == kind);
        let link = || times.link.clone();
        let send = |told: &mut Told, kind, title: String, text: String, urgent| self.deliver(c, told, Message { kind, title, text, urgent, link: link() }).then_some(());

        let current = flaws(f.apps);
        let Some(before) = told.alerted.clone() else {
            // The first time: one message, not hundreds.
            let text = format!("{} From now on you hear only about changes.", totals(f.apps));
            send(told, "summary", format!("{} is watching your apps", f.name), text, false)?;
            told.alerted = Some(current.into_iter().map(|(k, n)| (k, (n.level, now()))).collect());
            told.week = week(slot, &f.prefs.week_day);
            return Some(());
        };
        let level = |k: &String| before.get(k).map_or(0, |b| b.0);
        let news: Vec<&News> = current.iter().filter(|(k, n)| n.level > level(k) && wants(if n.level == 2 { "urgent" } else { "soon" })).map(|x| x.1).collect();
        if !news.is_empty() {
            let urgent = news.iter().any(|n| n.level == 2);
            let mut text = lines(news);
            let title = format!("{}: {}", if urgent { "Act now" } else { "Fix soon" }, plural(text.len() as i64, "unsafe package"));
            let most = f.prefs.lines as usize;
            if text.len() > most {
                let more = text.len() - most;
                text.truncate(most);
                text.push(format!("And {more} more."));
            }
            send(told, "flaw", title, text.join("\n"), urgent)?;
        }
        // A flaw keeps its highest level while it is present, and is forgotten once it has been gone a while.
        let cutoff = Utc::now() - chrono::Duration::days(30);
        let mut keep: BTreeMap<_, _> = before.iter().filter(|(k, v)| !current.contains_key(*k) && parse_stamp(&v.1).is_ok_and(|t| t > cutoff)).map(|(k, v)| (k.clone(), v.clone())).collect();
        keep.extend(current.iter().map(|(k, n)| (k.clone(), (n.level.max(level(k)), now()[..10].to_string()))));
        told.alerted = Some(keep);

        for s in &f.inventory.computers {
            if older(&s.scanned_at, times.stale_days) && told.stale.get(&s.id) != Some(&s.scanned_at) {
                if wants("trouble") {
                    let text = format!(
                        "The last scan of {} arrived {} ago. New or changed apps there are not being checked. Is it on, and is its daily scan working?",
                        s.name, plural(days_old(&s.scanned_at), "day")
                    );
                    send(told, "trouble", format!("{} scan is out of date", f.name), text, false)?;
                }
                told.stale.insert(s.id.clone(), s.scanned_at.clone());
            }
        }
        if !times.check_at.is_empty() && older(&f.found.checked_at, f.prefs.unchecked_days) && told.unchecked != f.found.checked_at {
            if wants("trouble") {
                let text = format!("The last good check was {} ago. New flaws may be missed. Open the site to see why.", plural(days_old(&f.found.checked_at), "day"));
                send(told, "trouble", format!("{} cannot check for flaws", f.name), text, false)?;
            }
            told.unchecked = f.found.checked_at.clone();
        }

        // Once for each copy that starts to fail; again only after it has worked in between.
        let new: Vec<_> = f.broken.iter().filter(|(k, _)| !told.sync.contains(k)).map(|x| x.1).collect();
        if !new.is_empty() && wants("trouble") {
            let text: Vec<String> = new.iter().take(f.prefs.lines as usize).map(|(name, why)| format!("{name}: {}", one_line(why, 160))).collect();
            send(told, "trouble", format!("Code sync stopped for {}", plural(new.len() as i64, "repo")), text.join("\n"), false)?;
        }
        told.sync = f.broken.keys().cloned().collect();

        // Once a week. If it does not come, something is broken.
        let Some(this) = week(slot, &f.prefs.week_day) else {
            told.week = None; // so that turning it on again does not bring one at once
            return Some(());
        };
        if times.check_at.is_empty() || parse_stamp(&f.found.checked_at).is_ok_and(|t| t < slot) {
            return Some(());
        }
        if told.week.as_ref().is_some_and(|w| *w < this) && wants("week") {
            let text = format!("{} Scanned {}, checked {}.", totals(f.apps), ago(&f.inventory.scanned_at), ago(&f.found.checked_at));
            send(told, "summary", format!("{} weekly summary", f.name), text, false)?;
        }
        if told.week.as_ref().is_none_or(|w| *w < this) {
            told.week = Some(this);
        }
        Some(())
    }

    /// Send a test message now. Returns whether it was taken.
    pub fn test(&self, c: &Channel) -> bool {
        let (name, prefs) = (&c.name, self.store.prefs());
        let m = Message { kind: "test", title: format!("{} test", short(&prefs)), text: format!("Messages to {name} arrive."), urgent: false, link: self.times().link };
        let mut told = c.told.clone();
        let ok = self.deliver(c, &mut told, m);
        if ok && told != c.told {
            let _ = self.store.save_told(c.id, &told); // it works again, so do not wait for the next try
        }
        ok
    }
}

fn short(p: &Prefs) -> &str {
    if p.site_name == NAME { "AppGlue" } else { &p.site_name }
}
