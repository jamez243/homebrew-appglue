//! SQLite storage. Scans and results are kept whole; the newest of each is what the pages show.
//!
//! Each computer has its own settings, its own scans and its own token. Pages see all computers joined together.
//! The tables are those of the Python version 0.4, so either program can open the file.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use indexmap::IndexMap;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::doc::Doc;
use crate::notify::{Channel, Setup, Told};
use crate::prefs::Prefs;
use crate::types::{App, Brief, Copied, Findings, Inventory, Job, Joined, Passed, ScanHome, Scanned, State, Tests};
use crate::util::{self, Problem, Res, digest, hex, moment, now, parse_stamp, token, unhex};

/// The computer the site itself runs on.
pub const LOCAL: &str = "local";
const VERSION: i64 = 2;
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS docs (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, stamp TEXT NOT NULL, body TEXT NOT NULL,
    computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS computers (id TEXT PRIMARY KEY, name TEXT NOT NULL, created TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0,
    settings TEXT, state TEXT NOT NULL DEFAULT '{}', asked TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
    created TEXT NOT NULL, last_used TEXT, computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS dismissals (id INTEGER PRIMARY KEY, app TEXT NOT NULL, ecosystem TEXT NOT NULL,
    package TEXT NOT NULL, ids TEXT NOT NULL, reason TEXT NOT NULL, expires TEXT NOT NULL, created TEXT NOT NULL,
    was_exploited INTEGER NOT NULL, computer TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sync (computer TEXT NOT NULL, repo TEXT NOT NULL, name TEXT NOT NULL, homes TEXT NOT NULL, daily INTEGER NOT NULL,
    asked TEXT, allowed TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (computer, repo));
CREATE TABLE IF NOT EXISTS sync_results (computer TEXT NOT NULL, repo TEXT NOT NULL, home TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (computer, repo, home));
CREATE TABLE IF NOT EXISTS labels (computer TEXT NOT NULL, path TEXT NOT NULL, title TEXT NOT NULL, agents TEXT NOT NULL,
    PRIMARY KEY (computer, path));
CREATE TABLE IF NOT EXISTS notes (computer TEXT NOT NULL, path TEXT NOT NULL, does TEXT NOT NULL, touches TEXT NOT NULL,
    PRIMARY KEY (computer, path));
CREATE TABLE IF NOT EXISTS reach (computer TEXT NOT NULL, path TEXT NOT NULL, exposure TEXT NOT NULL, PRIMARY KEY (computer, path));
CREATE TABLE IF NOT EXISTS channels (id INTEGER PRIMARY KEY, name TEXT NOT NULL, active INTEGER NOT NULL, wants TEXT NOT NULL,
    setup TEXT NOT NULL, told TEXT NOT NULL DEFAULT '{}', sent TEXT, error TEXT, created TEXT NOT NULL);
";

#[derive(Debug, Clone, Serialize)]
pub struct Computer {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub settings: Option<Doc>,
    pub state: State,
    pub asked: IndexMap<String, String>,
    /// When its token was last used.
    pub seen: Option<String>,
    pub local: bool,
}

/// What to copy where, and how it went.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    #[serde(flatten)]
    pub job: Job,
    #[serde(skip)]
    pub results: IndexMap<String, Copied>,
}

/// A computer, and a folder on it.
pub type Spot = (String, String);

#[derive(Debug, Clone, Default, Serialize)]
pub struct Label {
    pub title: String,
    pub agents: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Note {
    pub does: String,
    pub touches: String,
}

/// A "not affected" mark.
#[derive(Debug, Clone, Serialize)]
pub struct Mark {
    pub id: i64,
    pub app: String,
    pub ecosystem: String,
    pub package: String,
    pub ids: Vec<String>,
    pub reason: String,
    pub expires: String,
    pub was_exploited: bool,
    pub computer: String,
}

/// When something happened, and what.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub at: String,
    #[serde(alias = "title")]
    pub text: String,
}

#[derive(Default)]
struct Cache {
    scans: HashMap<String, (i64, Arc<Inventory>)>,
    findings: Option<(i64, Arc<Findings>)>,
    joined: Option<(Vec<(String, String, i64, i64)>, Arc<Joined>)>,
}

pub struct Store {
    con: Mutex<Connection>,
    cache: Mutex<Cache>,
}

fn json_text<T: Serialize + ?Sized>(v: &T) -> Res<String> {
    Ok(serde_json::to_string(v)?)
}

fn unjson<T: DeserializeOwned + Default>(text: &str) -> T {
    serde_json::from_str(text).unwrap_or_default()
}

/// Ids and other text that a program made for itself.
fn latest_id(con: &Connection, kind: &str, computer: &str) -> Res<Option<i64>> {
    Ok(con.query_row("SELECT id FROM docs WHERE kind = ? AND computer = ? ORDER BY id DESC LIMIT 1", [kind, computer], |r| r.get(0)).optional()?)
}

fn body<T: DeserializeOwned>(con: &Connection, id: i64) -> Res<Arc<T>> {
    let text: String = con.query_row("SELECT body FROM docs WHERE id = ?", [id], |r| r.get(0))?;
    Ok(Arc::new(serde_json::from_str(&text)?))
}

impl Store {
    pub fn open(path: &Path) -> Res<Store> {
        if let Some(up) = path.parent() {
            util::private_folder(up)?;
        }
        let con = Connection::open(path)?;
        con.busy_timeout(Duration::from_secs(15))?;
        con.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        let has_docs = con.query_row("SELECT 1 FROM sqlite_master WHERE name = 'docs'", [], |_| Ok(())).optional()?.is_some();
        let version: i64 = con.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let mut store = Store { con: Mutex::new(con), cache: Mutex::default() };
        if has_docs && version < 2 {
            to_version_2(store.con.get_mut().unwrap(), path)?;
        }
        let con = store.con.get_mut().unwrap();
        con.execute_batch(SCHEMA)?;
        if version < VERSION {
            con.execute_batch(&format!("PRAGMA user_version = {VERSION}"))?;
        }
        Ok(store)
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.con.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Do all of it or none of it.
    fn change_all<T>(&self, work: impl FnOnce(&Transaction) -> Res<T>) -> Res<T> {
        let mut con = self.db();
        let t = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = work(&t)?;
        t.commit()?;
        Ok(out)
    }

    // ---- scans ("inventory") and results ("findings")

    fn add(&self, kind: &str, stamp: &str, text: &str, computer: &str) -> Res<()> {
        let keep = self.prefs().keep;
        self.change_all(|t| {
            t.execute("INSERT INTO docs (kind, stamp, body, computer) VALUES (?, ?, ?, ?)", [kind, stamp, text, computer])?;
            t.execute(
                "DELETE FROM docs WHERE kind = ?1 AND computer = ?2 AND id NOT IN (SELECT id FROM docs WHERE kind = ?1 AND computer = ?2 ORDER BY id DESC LIMIT ?3)",
                params![kind, computer, keep],
            )?;
            Ok(())
        })
    }

    pub fn add_scan(&self, inv: &Inventory, computer: &str) -> Res<()> {
        self.add("inventory", &inv.scanned_at, &json_text(inv)?, computer)?;
        if computer == LOCAL { self.local("This computer") } else { Ok(()) }
    }

    pub fn add_findings(&self, found: &Findings) -> Res<()> {
        self.add("findings", &found.checked_at, &json_text(found)?, "")
    }

    /// The newest scan of one computer.
    pub fn scan_of(&self, computer: &str) -> Res<Option<Arc<Inventory>>> {
        self.scan_with(&self.db(), &mut self.cache.lock().unwrap(), computer).map(|x| x.map(|x| x.1))
    }

    fn scan_with(&self, con: &Connection, cache: &mut Cache, computer: &str) -> Res<Option<(i64, Arc<Inventory>)>> {
        let Some(id) = latest_id(con, "inventory", computer)? else { return Ok(None) };
        if cache.scans.get(computer).is_none_or(|c| c.0 != id) {
            cache.scans.insert(computer.into(), (id, body(con, id)?));
        }
        Ok(cache.scans.get(computer).cloned())
    }

    /// The newest scans of all computers, joined.
    pub fn scans(&self) -> Res<Option<Arc<Joined>>> {
        let computers = self.computers()?;
        let (con, mut cache) = (self.db(), self.cache.lock().unwrap());
        let mut scans = vec![];
        for c in &computers {
            if let Some((id, scan)) = self.scan_with(&con, &mut cache, &c.id)? {
                scans.push((c, id, scan));
            }
        }
        if scans.is_empty() {
            return Ok(None);
        }
        let mark: Vec<_> = scans.iter().map(|(c, id, _)| (c.id.clone(), c.name.clone(), c.version, *id)).collect();
        if cache.joined.as_ref().is_none_or(|j| j.0 != mark) {
            cache.joined = Some((mark, Arc::new(join(&scans.iter().map(|(c, _, s)| (*c, &**s)).collect::<Vec<_>>()))));
        }
        Ok(cache.joined.as_ref().map(|j| j.1.clone()))
    }

    pub fn findings(&self) -> Res<Option<Arc<Findings>>> {
        let (con, mut cache) = (self.db(), self.cache.lock().unwrap());
        let Some(id) = latest_id(&con, "findings", "")? else { return Ok(None) };
        if cache.findings.as_ref().is_none_or(|f| f.0 != id) {
            cache.findings = Some((id, body(&con, id)?));
        }
        Ok(cache.findings.as_ref().map(|f| f.1.clone()))
    }

    /// The joined scan and the last check, without apps the owner has just left out or removed.
    pub fn results(&self) -> Res<(Option<Arc<Joined>>, Option<Findings>)> {
        let (inventory, found) = (self.scans()?, self.findings()?);
        let mut found = found.map(|f| (*f).clone());
        if let (Some(inv), Some(f)) = (&inventory, &mut found) {
            let gone: HashSet<&String> = inv.left_out.iter().map(|a| &a.name).collect();
            let here: HashMap<&String, &App> = inv.apps.iter().map(|a| (&a.name, a)).collect();
            f.apps.retain(|a| !gone.contains(&a.name));
            for a in &mut f.apps {
                if let Some(h) = here.get(&a.name) {
                    (a.computer, a.own, a.computer_name) = (h.computer.clone(), h.own.clone(), h.computer_name.clone());
                }
            }
        }
        Ok((inventory, found))
    }

    // ---- computers and their settings

    pub fn local(&self, name: &str) -> Res<()> {
        self.db().execute("INSERT OR IGNORE INTO computers (id, name, created) VALUES (?, ?, ?)", [LOCAL, name, &now()])?;
        Ok(())
    }

    pub fn computers(&self) -> Res<Vec<Computer>> {
        let con = self.db();
        let mut q = con.prepare(
            "SELECT id, name, version, settings, state, asked, (SELECT MAX(last_used) FROM tokens t WHERE t.computer = c.id) FROM computers c ORDER BY created, id",
        )?;
        let rows = q.query_map([], |r| {
            let id: String = r.get(0)?;
            Ok(Computer {
                local: id == LOCAL,
                id,
                name: r.get(1)?,
                version: r.get(2)?,
                settings: r.get::<_, Option<String>>(3)?.and_then(|s| serde_json::from_str(&s).ok()),
                state: unjson(&r.get::<_, String>(4)?),
                asked: unjson(&r.get::<_, String>(5)?),
                seen: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn computer(&self, id: &str) -> Res<Option<Computer>> {
        Ok(self.computers()?.into_iter().find(|c| c.id == id))
    }

    /// Everything a computer needs to do its work, and nothing about the others.
    pub fn for_helper(&self, id: &str) -> Res<Brief> {
        let c = self.computer(id)?.ok_or(Problem("That computer is not known here.".into()))?;
        Ok(Brief {
            version: c.version,
            settings: serde_json::to_value(c.settings.unwrap_or_default())?,
            asked: c.asked,
            state: Tests { tests: c.state.tests },
            repos: self.sync_plan()?.into_iter().filter(|(k, _)| k.0 == id).map(|(_, p)| p.job).collect(),
        })
    }

    /// Change the settings of a computer and store them as a new version. With first, only if there are none yet.
    pub fn change(&self, id: &str, first: bool, edit: impl FnOnce(Doc) -> Res<Doc>) -> Res<bool> {
        self.change_all(|t| {
            let row = t.query_row("SELECT version, settings FROM computers WHERE id = ?", [id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)));
            let Some((version, settings)) = row.optional()?.filter(|r| !first || r.0 == 0) else { return Ok(false) };
            let old: Doc = settings.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
            let new = edit(old.clone())?.clean()?;
            if first || new != old || version == 0 {
                t.execute("UPDATE computers SET settings = ?, version = version + 1 WHERE id = ?", [&json_text(&new)?, id])?;
            }
            Ok(true)
        })
    }

    /// Ask a computer to do something at its next visit: "scan", or "test:" and a code home.
    pub fn ask(&self, id: &str, what: &str) -> Res<()> {
        self.change_all(|t| {
            if let Some(old) = t.query_row("SELECT asked FROM computers WHERE id = ?", [id], |r| r.get::<_, String>(0)).optional()? {
                let mut asked: Map<String, Value> = unjson(&old);
                asked.insert(what.into(), json!(moment()));
                t.execute("UPDATE computers SET asked = ? WHERE id = ?", [&json_text(&asked)?, id])?;
            }
            Ok(())
        })
    }

    /// What a computer says about itself. Requests it has answered are cleared, unless pressed again since.
    pub fn add_state(&self, id: &str, state: Map<String, Value>, done: &Map<String, Value>) -> Res<()> {
        self.change_all(|t| {
            let row = t.query_row("SELECT state, asked FROM computers WHERE id = ?", [id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)));
            if let Some((old, asked)) = row.optional()? {
                let (mut old, mut asked): (Map<String, Value>, Map<String, Value>) = (unjson(&old), unjson(&asked));
                old.extend(state);
                old.insert("at".into(), json!(now()));
                asked.retain(|k, v| done.get(k) != Some(v));
                t.execute("UPDATE computers SET state = ?, asked = ? WHERE id = ?", [&json_text(&old)?, &json_text(&asked)?, id])?;
            }
            Ok(())
        })
    }

    pub fn remove_computer(&self, id: &str) -> Res<()> {
        self.change_all(|t| {
            for table in ["docs", "tokens", "dismissals", "sync", "sync_results", "labels", "notes", "reach"] {
                t.execute(&format!("DELETE FROM {table} WHERE computer = ?"), [id])?;
            }
            t.execute("DELETE FROM computers WHERE id = ?", [id])?;
            Ok(())
        })
    }

    pub fn rename_computer(&self, id: &str, name: &str) -> Res<()> {
        self.db().execute("UPDATE computers SET name = ? WHERE id = ?", [name, id])?;
        Ok(())
    }

    /// Pick up newer files written by "appglue run" on this machine.
    pub fn import_local(&self, folder: &Path) {
        let newer = |new: &str, old: Option<String>| old.is_none_or(|o| parse_stamp(new).ok() > parse_stamp(&o).ok());
        let _ = self.import_file(&folder.join("inventory.json"), "mtime:inventory", |t| {
            let inv: Inventory = serde_json::from_str(t)?;
            parse_stamp(&inv.scanned_at)?;
            if newer(&inv.scanned_at, self.scan_of(LOCAL)?.map(|o| o.scanned_at.clone())) { self.add_scan(&inv, LOCAL) } else { Ok(()) }
        });
        let _ = self.import_file(&folder.join("findings.json"), "mtime:findings", |t| {
            let found: Findings = serde_json::from_str(t)?;
            parse_stamp(&found.checked_at)?;
            if newer(&found.checked_at, self.findings()?.map(|o| o.checked_at.clone())) { self.add_findings(&found) } else { Ok(()) }
        });
    }

    fn import_file(&self, file: &Path, key: &str, add: impl FnOnce(&str) -> Res<()>) -> Res<()> {
        let mtime = std::fs::metadata(file)?.modified()?.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos().to_string();
        if self.get(key).as_ref() == Some(&mtime) {
            return Ok(());
        }
        add(&std::fs::read_to_string(file)?)?;
        self.set(key, Some(&mtime))
    }

    // ---- small settings

    pub fn get(&self, key: &str) -> Option<String> {
        self.db().query_row("SELECT value FROM settings WHERE key = ?", [key], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set(&self, key: &str, value: Option<&str>) -> Res<()> {
        match value {
            Some(v) => self.db().execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", [key, v])?,
            None => self.db().execute("DELETE FROM settings WHERE key = ?", [key])?,
        };
        Ok(())
    }

    pub fn prefs(&self) -> Prefs {
        self.get("prefs").and_then(|t| serde_json::from_str::<Prefs>(&t).ok()).and_then(|p| p.clean().ok()).unwrap_or_default()
    }

    pub fn set_prefs(&self, p: Prefs) -> Res<()> {
        self.set("prefs", Some(&json_text(&p.clean()?)?))
    }

    pub fn event(&self, key: &str) -> Option<Event> {
        serde_json::from_str(&self.get(key)?).ok()
    }

    pub fn set_event(&self, key: &str, text: &str) {
        let _ = json_text(&Event { at: now(), text: text.into() }).and_then(|t| self.set(key, Some(&t)));
    }

    // ---- sign-in

    pub fn has_password(&self) -> bool {
        self.get("password").is_some()
    }

    pub fn set_password(&self, password: &str) -> Res<()> {
        let salt = util::random(16);
        self.set("password", Some(&format!("{}:{}", hex(&salt), hex(&scrypt(password, &salt)))))?;
        self.end_sessions()
    }

    pub fn clear_password(&self) -> Res<()> {
        self.set("password", None)?;
        self.end_sessions()
    }

    fn end_sessions(&self) -> Res<()> {
        self.db().execute("DELETE FROM sessions", [])?;
        Ok(())
    }

    pub fn password_ok(&self, password: &str) -> bool {
        let kept = self.get("password").unwrap_or_default();
        let (salt, want) = kept.split_once(':').unwrap_or(("", ""));
        let got = scrypt(password, &unhex(salt).filter(|s| !s.is_empty()).unwrap_or(b"none".to_vec()));
        !want.is_empty() && util::same(&hex(&got), want)
    }

    pub fn new_session(&self) -> Res<String> {
        let secret = token(32);
        let expires = util::stamp(chrono::Utc::now() + chrono::Duration::days(self.prefs().session_days));
        let con = self.db();
        con.execute("DELETE FROM sessions WHERE expires < ?", [now()])?;
        con.execute("INSERT INTO sessions VALUES (?, ?)", [digest(&secret), expires])?;
        Ok(secret)
    }

    pub fn session_ok(&self, secret: &str) -> bool {
        let found = |con: &Connection| con.query_row("SELECT 1 FROM sessions WHERE hash = ? AND expires > ?", [digest(secret), now()], |_| Ok(())).optional();
        !secret.is_empty() && matches!(found(&self.db()), Ok(Some(())))
    }

    pub fn end_session(&self, secret: &str) -> Res<()> {
        self.db().execute("DELETE FROM sessions WHERE hash = ?", [digest(secret)])?;
        Ok(())
    }

    // ---- collector tokens: they can send a scan, read what to sync, and report how it went

    /// A token for a new computer, or a fresh one for a computer that lost its own. The old one stops working.
    pub fn new_token(&self, name: &str, computer: Option<&str>) -> Res<String> {
        let secret = format!("agc_{}", token(32));
        self.change_all(|t| {
            let id = match computer {
                Some(c) => {
                    t.execute("DELETE FROM tokens WHERE computer = ?", [c])?;
                    c.to_string()
                }
                None => {
                    let id = format!("c{}", hex(&util::random(6)));
                    t.execute("INSERT INTO computers (id, name, created) VALUES (?, ?, ?)", [&id, name, &now()])?;
                    id
                }
            };
            t.execute("INSERT INTO tokens (name, hash, created, computer) VALUES (?, ?, ?, ?)", [name, &digest(&secret), &now(), &id])?;
            Ok(())
        })?;
        Ok(secret)
    }

    /// The computer this token belongs to.
    pub fn token_ok(&self, secret: &str) -> Option<String> {
        let con = self.db();
        con.execute("UPDATE tokens SET last_used = ? WHERE hash = ?", [now(), digest(secret)]).ok()?;
        con.query_row("SELECT computer FROM tokens WHERE hash = ?", [digest(secret)], |r| r.get(0)).optional().ok()?
    }

    // ---- code homes: what to sync, and how it went

    pub fn sync_plan(&self) -> Res<IndexMap<Spot, Plan>> {
        let con = self.db();
        let mut q = con.prepare("SELECT computer, repo, name, homes, daily, asked, allowed FROM sync")?;
        let rows = q.query_map([], |r| {
            let job = Job {
                repo: r.get(1)?,
                name: r.get(2)?,
                homes: unjson(&r.get::<_, String>(3)?),
                daily: r.get(4)?,
                asked: r.get(5)?,
                allowed: unjson(&r.get::<_, String>(6)?),
            };
            Ok(((r.get(0)?, job.repo.clone()), Plan { job, results: IndexMap::new() }))
        })?;
        let mut plan: IndexMap<Spot, Plan> = rows.collect::<Result<_, _>>()?;
        let mut q = con.prepare("SELECT computer, repo, home, body FROM sync_results")?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let home: String = r.get(2)?;
            if let Some(p) = plan.get_mut(&(r.get(0)?, r.get(1)?)).filter(|p| p.job.homes.contains(&home)) {
                p.results.insert(home, serde_json::from_str(&r.get::<_, String>(3)?)?);
            }
        }
        Ok(plan)
    }

    pub fn set_sync(&self, computer: &str, repo: &str, name: &str, homes: &[String], daily: bool) -> Res<()> {
        self.change_all(|t| {
            let old: Option<String> = t.query_row("SELECT name FROM sync WHERE computer = ? AND repo = ?", [computer, repo], |r| r.get(0)).optional()?;
            if old.is_some_and(|o| o != name) || homes.is_empty() {
                t.execute("DELETE FROM sync_results WHERE computer = ? AND repo = ?", [computer, repo])?; // they describe another copy
            }
            if homes.is_empty() {
                t.execute("DELETE FROM sync WHERE computer = ? AND repo = ?", [computer, repo])?;
            } else {
                t.execute(
                    "INSERT INTO sync (computer, repo, name, homes, daily) VALUES (?, ?, ?, ?, ?) ON CONFLICT (computer, repo) DO UPDATE SET \
                     name = excluded.name, homes = excluded.homes, daily = excluded.daily",
                    params![computer, repo, name, json_text(homes)?, daily],
                )?;
            }
            Ok(())
        })
    }

    pub fn ask_sync(&self, computer: &str, repo: &str) -> Res<()> {
        self.db().execute("UPDATE sync SET asked = ? WHERE computer = ? AND repo = ?", [&moment(), computer, repo])?;
        Ok(())
    }

    /// Accept the findings the owner has just looked at, and no others.
    pub fn allow_findings(&self, computer: &str, repo: &str, home: &str, at: &str) -> Res<bool> {
        self.change_all(|t| {
            let allowed: Option<String> = t.query_row("SELECT allowed FROM sync WHERE computer = ? AND repo = ?", [computer, repo], |r| r.get(0)).optional()?;
            let got: Option<String> =
                t.query_row("SELECT body FROM sync_results WHERE computer = ? AND repo = ? AND home = ?", [computer, repo, home], |r| r.get(0)).optional()?;
            let (Some(allowed), Some(got)) = (allowed, got.and_then(|g| serde_json::from_str::<Copied>(&g).ok()).filter(|g| g.at == at)) else {
                return Ok(false);
            };
            let mut all: BTreeSet<String> = unjson(&allowed);
            all.extend(got.findings.iter().map(|f| f.place()));
            t.execute("UPDATE sync SET allowed = ? WHERE computer = ? AND repo = ?", [&json_text(&all)?, computer, repo])?;
            Ok(true)
        })
    }

    pub fn add_sync_results(&self, computer: &str, results: &[Copied]) -> Res<()> {
        self.change_all(|t| {
            for r in results {
                if t.query_row("SELECT 1 FROM sync WHERE computer = ? AND repo = ?", [computer, &r.repo], |_| Ok(())).optional()?.is_some() {
                    t.execute("INSERT OR REPLACE INTO sync_results VALUES (?, ?, ?, ?)", [computer, &r.repo, &r.home, &json_text(r)?])?;
                    // A press of "Sync now" while this one ran stays open.
                    t.execute("UPDATE sync SET asked = NULL WHERE computer = ? AND repo = ? AND asked = ?", params![computer, r.repo, r.asked])?;
                }
            }
            Ok(())
        })
    }

    /// A removed code home must not come back to life if another one later gets its name.
    pub fn forget_home(&self, computer: &str, key: &str) -> Res<()> {
        for ((c, repo), p) in self.sync_plan()? {
            if c == computer && p.job.homes.iter().any(|h| h == key) {
                let left: Vec<String> = p.job.homes.into_iter().filter(|h| h != key).collect();
                self.set_sync(computer, &repo, &p.job.name, &left, p.job.daily)?;
            }
        }
        self.db().execute("DELETE FROM sync_results WHERE computer = ? AND home = ?", [computer, key])?;
        Ok(())
    }

    // ---- the owner's own words for an app, kept by folder because a scan may rename an app

    fn by_spot<T>(&self, sql: &str, read: impl Fn(&rusqlite::Row) -> rusqlite::Result<T>) -> Res<HashMap<Spot, T>> {
        let con = self.db();
        let mut q = con.prepare(sql)?;
        let rows = q.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), read(r)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn labels(&self) -> Res<HashMap<Spot, Label>> {
        self.by_spot("SELECT computer, path, title, agents FROM labels", |r| Ok(Label { title: r.get(2)?, agents: unjson(&r.get::<_, String>(3)?) }))
    }

    pub fn notes(&self) -> Res<HashMap<Spot, Note>> {
        self.by_spot("SELECT computer, path, does, touches FROM notes", |r| Ok(Note { does: r.get(2)?, touches: r.get(3)? }))
    }

    pub fn reach(&self) -> Res<HashMap<Spot, String>> {
        self.by_spot("SELECT computer, path, exposure FROM reach", |r| r.get(2))
    }

    /// Empty words mean: use what the scan found.
    pub fn describe(&self, (computer, path): (&str, &str), label: &Label, note: &Note, exposure: &str) -> Res<()> {
        self.change_all(|t| {
            for table in ["labels", "notes", "reach"] {
                t.execute(&format!("DELETE FROM {table} WHERE computer = ? AND path = ?"), [computer, path])?;
            }
            if !label.title.is_empty() || !label.agents.is_empty() {
                t.execute("INSERT INTO labels VALUES (?, ?, ?, ?)", [computer, path, &label.title, &json_text(&label.agents)?])?;
            }
            if !note.does.is_empty() || !note.touches.is_empty() {
                t.execute("INSERT INTO notes VALUES (?, ?, ?, ?)", [computer, path, &note.does, &note.touches])?;
            }
            if !exposure.is_empty() {
                t.execute("INSERT INTO reach VALUES (?, ?, ?)", [computer, path, exposure])?;
            }
            Ok(())
        })
    }

    // ---- "not affected" marks

    /// The app goes by the name its computer gave it, which stays the same when another computer has an app of that name.
    pub fn dismiss(&self, m: &Mark) -> Res<()> {
        self.db().execute(
            "INSERT INTO dismissals (computer, app, ecosystem, package, ids, reason, expires, created, was_exploited) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![m.computer, m.app, m.ecosystem, m.package, json_text(&m.ids)?, m.reason, m.expires, now(), m.was_exploited],
        )?;
        Ok(())
    }

    pub fn undismiss(&self, id: i64) -> Res<()> {
        self.db().execute("DELETE FROM dismissals WHERE id = ?", [id])?;
        Ok(())
    }

    pub fn dismissals(&self) -> Res<Vec<Mark>> {
        let con = self.db();
        let mut q = con.prepare("SELECT id, app, ecosystem, package, ids, reason, expires, was_exploited, computer FROM dismissals ORDER BY id")?;
        let rows = q.query_map([], |r| {
            Ok(Mark {
                id: r.get(0)?,
                app: r.get(1)?,
                ecosystem: r.get(2)?,
                package: r.get(3)?,
                ids: unjson(&r.get::<_, String>(4)?),
                reason: r.get(5)?,
                expires: r.get(6)?,
                was_exploited: r.get(7)?,
                computer: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ---- where messages go

    pub fn channels(&self) -> Res<Vec<Channel>> {
        let con = self.db();
        let mut q = con.prepare("SELECT id, name, active, wants, setup, told, sent, error FROM channels ORDER BY id")?;
        let rows = q.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?, r.get::<_, Option<String>>(6)?, r.get::<_, Option<String>>(7)?))
        })?;
        let mut out = vec![];
        for row in rows {
            let (id, name, active, wants, setup, told, sent, error) = row?;
            let event = |t: Option<String>| t.and_then(|t| serde_json::from_str(&t).ok());
            // A kind that a newer version added is left alone.
            if let Ok(setup) = serde_json::from_str::<Setup>(&setup) {
                out.push(Channel { id, name, active, wants: unjson(&wants), setup, told: unjson(&told), sent: event(sent), error: event(error) });
            }
        }
        Ok(out)
    }

    pub fn channel(&self, id: i64) -> Res<Option<Channel>> {
        Ok(self.channels()?.into_iter().find(|c| c.id == id))
    }

    /// Store a new channel (id 0) or the owner's changes to one. What it was told stays as it is.
    pub fn save_channel(&self, c: &Channel) -> Res<i64> {
        let (wants, setup) = (json_text(&c.wants)?, json_text(&c.setup)?);
        let con = self.db();
        if c.id == 0 {
            con.execute(
                "INSERT INTO channels (name, active, wants, setup, told, created) VALUES (?, ?, ?, ?, ?, ?)",
                params![c.name, c.active, wants, setup, json_text(&c.told)?, now()],
            )?;
            return Ok(con.last_insert_rowid());
        }
        con.execute("UPDATE channels SET name = ?, active = ?, wants = ?, setup = ? WHERE id = ?", params![c.name, c.active, wants, setup, c.id])?;
        Ok(c.id)
    }

    pub fn save_told(&self, id: i64, told: &Told) -> Res<()> {
        self.db().execute("UPDATE channels SET told = ? WHERE id = ?", params![json_text(told)?, id])?;
        Ok(())
    }

    /// How the last message went. A good one clears the old problem.
    pub fn save_delivery(&self, id: i64, title: &str, problem: Option<&str>) -> Res<()> {
        let event = json_text(&Event { at: now(), text: problem.unwrap_or(title).into() })?;
        match problem {
            Some(_) => self.db().execute("UPDATE channels SET error = ? WHERE id = ?", params![event, id])?,
            None => self.db().execute("UPDATE channels SET sent = ?, error = NULL WHERE id = ?", params![event, id])?,
        };
        Ok(())
    }

    pub fn remove_channel(&self, id: i64) -> Res<()> {
        self.db().execute("DELETE FROM channels WHERE id = ?", [id])?;
        Ok(())
    }

    /// Old told-marks by computer, from when there was one address for messages.
    pub fn old_marks(&self, prefix: &str) -> Res<IndexMap<String, String>> {
        let con = self.db();
        let mut q = con.prepare("SELECT key, value FROM settings WHERE substr(key, 1, ?) = ?")?;
        let rows = q.query_map(params![prefix.len() as i64, prefix], |r| Ok((r.get::<_, String>(0)?[prefix.len()..].to_string(), r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn scrypt(password: &str, salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 64];
    scrypt::scrypt(password.as_bytes(), salt, &scrypt::Params::new(15, 8, 1).expect("valid numbers"), &mut out).expect("a valid length");
    out
}

/// Version 1 knew one computer. Give everything in it to the one that sent the last scan.
fn to_version_2(con: &mut Connection, path: &Path) -> Res<()> {
    con.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    let mut copy = path.as_os_str().to_owned();
    copy.push(".before-v2");
    std::fs::copy(path, PathBuf::from(copy))?;
    let t = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let have: HashSet<String> = t.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let moved: Vec<(&str, &str)> =
        [("sync", "repo, name, homes, daily, asked, allowed"), ("sync_results", "repo, home, body"), ("labels", "path, title, agents")].into_iter().filter(|m| have.contains(m.0)).collect();
    for (table, _) in &moved {
        t.execute_batch(&format!("ALTER TABLE {table} RENAME TO old_{table}"))?;
    }
    for table in ["docs", "tokens", "dismissals"] {
        t.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN computer TEXT NOT NULL DEFAULT ''"))?;
    }
    t.execute_batch(SCHEMA)?;
    let tokens: Vec<(i64, String, String)> = (t.prepare("SELECT id, name, created FROM tokens ORDER BY COALESCE(last_used, '') DESC, id")?)
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, name, created) in &tokens {
        t.execute("INSERT INTO computers (id, name, created) VALUES (?, ?, ?)", [&format!("c{id}"), name, created])?;
        t.execute("UPDATE tokens SET computer = ? WHERE id = ?", params![format!("c{id}"), id])?;
    }
    let owner = tokens.first().map_or(LOCAL.to_string(), |x| format!("c{}", x.0));
    if tokens.is_empty() {
        t.execute("INSERT INTO computers (id, name, created) VALUES (?, 'This computer', ?)", [LOCAL, &now()])?;
    }
    t.execute("UPDATE docs SET computer = ? WHERE kind = 'inventory'", [&owner])?;
    t.execute("UPDATE dismissals SET computer = ?", [&owner])?;
    for (table, columns) in moved {
        t.execute(&format!("INSERT INTO {table} (computer, {columns}) SELECT ?, {columns} FROM old_{table}"), [&owner])?;
        t.execute_batch(&format!("DROP TABLE old_{table}"))?;
    }
    t.execute_batch("PRAGMA user_version = 2")?;
    t.commit()?;
    Ok(())
}

/// One list of apps from every computer. Later computers give way when names clash.
fn join(scans: &[(&Computer, &Inventory)]) -> Joined {
    let mut out = Joined::default();
    let mut taken = HashSet::new();
    for (c, scan) in scans {
        for a in &scan.apps {
            let mut name = a.name.clone();
            if taken.contains(&name.to_lowercase()) {
                name = format!("{name} ({})", c.name);
            }
            while !taken.insert(name.to_lowercase()) {
                name += " *";
            }
            let own = App {
                name,
                own: a.name.clone(),
                computer: c.id.clone(),
                computer_name: c.name.clone(),
                scanned_at: scan.scanned_at.clone(),
                ..a.clone()
            };
            let gone = c.settings.as_ref().is_some_and(|d| d.left_out(&a.path));
            if gone { &mut out.left_out } else { &mut out.apps }.push(own);
        }
        out.passed_over.extend(scan.passed_over.iter().map(|p| Passed { computer: c.id.clone(), ..p.clone() }));
        let homes = match &c.settings {
            Some(d) => d.homes.iter().map(|(k, h)| ScanHome { key: k.clone(), label: h.label.clone(), url: h.url.clone(), web: h.web.clone() }).collect(),
            None => scan.homes.clone(),
        };
        out.homes.insert(c.id.clone(), homes);
        out.computers.push(Scanned { id: c.id.clone(), name: c.name.clone(), scanned_at: scan.scanned_at.clone() });
    }
    out.scanned_at = out.computers.iter().max_by_key(|s| parse_stamp(&s.scanned_at).ok()).map(|s| s.scanned_at.clone()).unwrap_or_default();
    out
}
