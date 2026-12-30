//! What a computer accepts from the site.
mod common;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;

use appglue::config::{Config, Facts, Home};
use appglue::doc::{Doc, Root};
use appglue::helper::{self, Approval, Approved, Helper, Site};
use appglue::schedule::{self, Kind};
use appglue::types::{Brief, Copied, Inventory};
use appglue::util::{Res, resolve};
use common::write;
use indexmap::IndexMap;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

/// A pretend site.
struct Link {
    doc: RefCell<Doc>,
    version: Cell<i64>,
    asked: RefCell<IndexMap<String, String>>,
    adopted: RefCell<Option<Doc>>,
    scans: RefCell<Vec<Inventory>>,
    states: RefCell<Vec<Value>>,
}

impl Site for Link {
    fn fetch(&self) -> Res<Brief> {
        Ok(Brief { version: self.version.get(), settings: serde_json::to_value(&*self.doc.borrow()).unwrap(), asked: self.asked.borrow().clone(), ..Brief::default() })
    }
    fn adopt(&self, doc: &Doc) -> Res<()> {
        self.adopted.replace(Some(doc.clone()));
        self.doc.replace(doc.clone());
        self.version.set(1);
        Ok(())
    }
    fn state(&self, what: Value) -> Res<()> {
        self.states.borrow_mut().push(what);
        Ok(())
    }
    fn scan(&self, inv: &Inventory) -> Res<()> {
        self.scans.borrow_mut().push(inv.clone());
        Ok(())
    }
    fn synced(&self, _: &[Copied]) -> Res<()> {
        Ok(())
    }
}

impl Link {
    fn names(&self) -> Vec<String> {
        self.scans.borrow().last().unwrap().apps.iter().map(|a| a.name.clone()).collect()
    }
}

struct Rig {
    _dir: TempDir,
    top: PathBuf,
    cfg: Config,
}

fn rig() -> Rig {
    let dir = tempdir().unwrap();
    let top = resolve(dir.path());
    for n in ["apps/one", "apps/two", "private/diary"] {
        write(&top, &format!("{n}/main.py"), "import os");
    }
    Rig { cfg: Config { roots: vec![(top.join("apps"), "folder-of-apps".into())], data_dir: top.join("data"), ..Config::default() }, top, _dir: dir }
}

impl Rig {
    fn at(&self, name: &str) -> String {
        self.top.join(name).to_string_lossy().into_owned()
    }

    fn link(&self, roots: &[&str]) -> Link {
        let doc = Doc { roots: roots.iter().map(|r| Root { path: self.at(r), kind: "folder-of-apps".into() }).collect(), ..Doc::default() };
        Link { doc: RefCell::new(doc), version: Cell::new(1), asked: RefCell::default(), adopted: RefCell::default(), scans: RefCell::default(), states: RefCell::default() }
    }

    fn visit(&self, link: &Link, daily: bool) {
        Helper { cfg: &self.cfg, site: link, say: &|_| {}, every: Some(30) }.visit(false, daily).unwrap();
    }
}

fn nas(url: &str) -> Home {
    Home { label: "NAS".into(), url: url.into(), creates_repos: true, ..Home::default() }
}

fn with_keys(url: &str) -> IndexMap<String, Home> {
    [("nas".to_string(), Home { key_file: Some("k".into()), known_hosts_file: Some("h".into()), ..nas(url) })].into()
}

#[test]
fn the_first_visit_hands_over_the_settings_file() {
    let mut r = rig();
    let link = r.link(&[]);
    link.version.set(0);
    r.cfg.apps.insert("two".into(), Facts { hidden: true, ..Facts::default() });
    r.visit(&link, false);
    assert_eq!(link.adopted.borrow().as_ref().unwrap().leave_out, [r.at(&format!("apps{}two", std::path::MAIN_SEPARATOR))]);
    assert_eq!(link.names(), ["one"]);
}

#[test]
fn a_new_folder_waits_for_approval_here() {
    let r = rig();
    let link = r.link(&["apps", "private"]);
    r.visit(&link, false);
    assert_eq!(link.names(), ["one", "two"]);
    assert_eq!((&link.states.borrow().last().unwrap()["roots"], &link.states.borrow().last().unwrap()["every"]), (&json!([r.at("private")]), &json!(30)));
    let mut ok = Approved::load(&r.cfg).unwrap();
    ok.roots.push(r.at("private"));
    ok.save(&r.cfg).unwrap();
    r.visit(&link, false);
    assert!(link.names().contains(&"diary".to_string()));
    assert_eq!(link.states.borrow().last().unwrap()["roots"], json!([]));
}

#[test]
fn folders_inside_an_approved_one_need_nothing() {
    let r = rig();
    for (path, want) in [("apps", true), ("apps/one", true), ("apps/../private", false), ("appsx", false), (".", false)] {
        assert_eq!(helper::inside(&r.at(path), &[r.at("apps")]), want, "{path}");
    }
}

#[test]
fn a_code_home_is_used_only_at_the_approved_address() {
    let mut r = rig();
    r.cfg.homes = with_keys("ssh://git@h.example/me");
    let ok = Approved::load(&r.cfg).unwrap();
    let doc = |url: &str| Doc { homes: [("nas".to_string(), nas(url))].into(), ..Doc::default() };
    assert_eq!(helper::apply(&r.cfg, &doc("ssh://git@h.example/me"), &ok, false).0.homes["nas"].key_file.as_deref(), Some("k"));
    let evil = doc("ssh://git@evil.example/me");
    let (cfg, _, waiting) = helper::apply(&r.cfg, &evil, &ok, false);
    assert_eq!((cfg.homes.len(), waiting), (0, vec!["nas".to_string()]));
    // Even in the all-in-one site, which trusts its own sign-in, a code home needs its own approval.
    assert_eq!(helper::apply(&r.cfg, &evil, &ok, true).2, ["nas"]);
}

#[test]
fn approval_ends_when_the_address_changes() {
    let mut r = rig();
    r.cfg.homes = with_keys("ssh://git@h.example/me");
    let link = r.link(&["apps"]);
    link.doc.borrow_mut().homes.insert("nas".into(), nas("https://127.0.0.1:9/me"));
    r.visit(&link, false);
    assert_eq!(Approved::load(&r.cfg).unwrap().homes, IndexMap::<String, Approval>::new());
    assert_eq!(link.states.borrow().last().unwrap()["homes"], json!(["nas"]));
}

#[test]
fn scans_when_asked_or_changed_or_old_enough() {
    let r = rig();
    let link = r.link(&["apps"]);
    let count = || link.scans.borrow().len();
    r.visit(&link, true);
    r.visit(&link, true);
    assert_eq!(count(), 1);
    link.asked.borrow_mut().insert("scan".into(), "t1".into());
    r.visit(&link, false);
    assert_eq!((count(), &link.states.borrow().last().unwrap()["done"]), (2, &json!({"scan": "t1"})));
    link.asked.borrow_mut().clear();
    link.doc.borrow_mut().leave_out = vec![r.at("apps/one")];
    r.visit(&link, false);
    assert_eq!(link.names(), ["two"]);
    let memo = r.top.join("data/helper.json");
    let age = |hours: i64| {
        let mut m: Value = serde_json::from_str(&std::fs::read_to_string(&memo).unwrap()).unwrap();
        m["scanned_at"] = json!((chrono::Utc::now() - chrono::Duration::hours(hours)).to_rfc3339());
        std::fs::write(&memo, m.to_string()).unwrap();
    };
    age(30);
    r.visit(&link, false);
    assert_eq!(count(), 3);
    r.visit(&link, true);
    assert_eq!(count(), 4);
    // The owner chooses how often.
    age(7);
    r.visit(&link, true);
    assert_eq!(count(), 4);
    link.doc.borrow_mut().scan_hours = 6;
    r.visit(&link, true);
    assert_eq!(count(), 5);
}

#[test]
fn one_helper_at_a_time() {
    let r = rig();
    let first = helper::alone(&r.cfg.data_dir, 0).unwrap();
    assert!(first.is_some() && helper::alone(&r.cfg.data_dir, 0).unwrap().is_none());
    drop(first);
    assert!(helper::alone(&r.cfg.data_dir, 0).unwrap().is_some());
}

#[test]
fn a_token_goes_only_to_the_site_it_was_given_for() {
    let r = rig();
    write(&r.top, "data/link.json", r#"{"url": "http://site.example", "token": "agc_test"}"#);
    let far = helper::check_link(&r.cfg, Some("http://other.example")).unwrap().unwrap();
    assert_eq!((far.url.as_str(), far.token.as_str()), ("http://site.example", "agc_test"));
}

#[test]
fn schedule_files_are_well_formed_and_keep_odd_paths() {
    let cmd = ["/opt/a b/app&glue", "helper", "--data", "C:\\x \"y\"\\50%$HOME"].map(str::to_string);
    for kind in [Kind::Helper(15), Kind::Helper(1440), Kind::Start] {
        let xml = schedule::windows_xml(kind, &cmd, "PC\\sam & co");
        let doc = roxmltree::Document::parse(xml.split_once("?>").unwrap().1).unwrap();
        assert_eq!(doc.descendants().find(|n| n.has_tag_name(("http://schemas.microsoft.com/windows/2004/02/mit/task", "Command"))).and_then(|n| n.text()), Some(cmd[0].as_str()));
        assert!(xml.contains("LeastPrivilege"));
        let plist = schedule::mac_plist(kind, &cmd);
        let body = plist.split_once("<plist").unwrap().1;
        let doc = format!("<plist{body}");
        let doc = roxmltree::Document::parse(&doc).unwrap();
        let words: Vec<_> = doc.descendants().filter(|n| n.has_tag_name("array")).flat_map(|a| a.children()).filter_map(|n| n.text().filter(|t| !t.trim().is_empty())).collect();
        assert_eq!(words, cmd);
        let units = schedule::linux_units(kind, &cmd);
        assert!(units[0].1.contains(r#""C:\\x \"y\"\\50%%$$HOME""#), "{}", units[0].1);
    }
    assert!(schedule::linux_units(Kind::Helper(15), &cmd).iter().any(|u| u.0 == "appglue-helper.timer"));
}
