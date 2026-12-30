//! Rebuild what a computer sends from known fields only. Anything odd rejects the whole upload.
use std::collections::HashSet;

use chrono::Utc;
use serde_json::{Map, Value, json};

use crate::sync::MOST;
use crate::types::{App, Copied, ECOSYSTEMS, Finding, Inventory, Package, Passed, Repo, ScanHome, Seen};
use crate::util::{Problem, Res, chars, fail, parse_stamp, rx, stamp};

type Object = Map<String, Value>;

fn check(v: &str, limit: usize) -> Res<String> {
    if chars(v) > limit || v.chars().any(|c| c < ' ' && c != '\t' && c != '\n') {
        return fail("a text field is missing, too long, or has control characters");
    }
    Ok(v.into())
}

fn text(o: &Object, key: &str, limit: usize) -> Res<String> {
    match o.get(key) {
        Some(Value::String(s)) => check(s, limit),
        _ => fail("a text field is missing, too long, or has control characters"),
    }
}

/// Text that may be absent.
fn maybe(o: &Object, key: &str, limit: usize) -> Res<String> {
    if o.contains_key(key) { text(o, key, limit) } else { Ok(String::new()) }
}

/// Text that may be absent or empty, both of which mean "none".
fn some(o: &Object, key: &str, limit: usize) -> Res<Option<String>> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        _ => Ok(Some(text(o, key, limit)?).filter(|t| !t.is_empty())),
    }
}

fn full(o: &Object, key: &str, limit: usize) -> Res<String> {
    let t = text(o, key, limit)?;
    if t.trim().is_empty() { fail("a text field is missing, too long, or has control characters") } else { Ok(t) }
}

fn list<'a>(o: &'a Object, key: &str, limit: usize) -> Res<&'a [Value]> {
    match o.get(key) {
        Some(Value::Array(a)) if a.len() <= limit => Ok(a),
        _ => fail("a list is missing or too long"),
    }
}

fn maybe_list<'a>(o: &'a Object, key: &str, limit: usize) -> Res<&'a [Value]> {
    if o.contains_key(key) { list(o, key, limit) } else { Ok(&[]) }
}

fn object(v: &Value) -> Res<&Object> {
    v.as_object().filter(|o| o.len() <= 60).ok_or(Problem("a list is missing or too long".into()))
}

fn inner<'a>(o: &'a Object, key: &str, limit: usize) -> Res<&'a Object> {
    o.get(key).and_then(Value::as_object).filter(|o| o.len() <= limit).ok_or(Problem("a list is missing or too long".into()))
}

fn words(items: &[Value], limit: usize) -> Res<Vec<String>> {
    items.iter().map(|v| v.as_str().ok_or(Problem("a text field is missing, too long, or has control characters".into())).and_then(|s| check(s, limit))).collect()
}

fn flag(o: &Object, key: &str) -> Res<bool> {
    o.get(key).and_then(Value::as_bool).ok_or(Problem("a yes/no field is wrong".into()))
}

/// What a computer says about itself, and the requests it has answered. Parts it leaves out keep their old value.
pub fn state(raw: &Value) -> Res<(Object, Object)> {
    let raw = object(raw)?;
    let mut out = Object::new();
    let mut done = Object::new();
    if raw.contains_key("done") {
        for k in inner(raw, "done", 50)?.keys() {
            done.insert(check(k, 60)?, json!(text(inner(raw, "done", 50)?, k, 60)?));
        }
    }
    for key in ["version", "every"] {
        if let Some(v) = raw.get(key).filter(|v| !v.is_null() || key == "version") {
            out.insert(key.into(), json!(v.as_i64().ok_or(Problem("a version is wrong".into()))?));
        }
    }
    for (key, most, limit) in [("roots", 200, 2000), ("homes", 50, 30)] {
        if raw.contains_key(key) {
            out.insert(key.into(), json!(words(list(raw, key, most)?, limit)?));
        }
    }
    if raw.contains_key("tests") {
        let mut tests = Object::new();
        for (k, t) in inner(raw, "tests", 50)? {
            let t = object(t)?;
            let at = stamp(parse_stamp(&text(t, "at", 60)?)?);
            let one = json!({"ok": flag(t, "ok")?, "text": text(t, "text", 600)?, "at": at, "trust": maybe(t, "trust", 60)?, "url": maybe(t, "url", 500)?});
            tests.insert(check(k, 30)?, one);
        }
        out.insert("tests".into(), tests.into());
    }
    for (key, limit) in [("key", 1000), ("busy", 60), ("error", 600), ("app", 30)] {
        if raw.contains_key(key) {
            out.insert(key.into(), json!(text(raw, key, limit)?));
        }
    }
    Ok((out, done))
}

/// A report of how the copies went.
pub fn results(raw: &Value) -> Res<Vec<Copied>> {
    let finding = |f: &Value| {
        let f = object(f)?;
        let line = f.get("line").and_then(Value::as_i64).ok_or(Problem("a line number is wrong".into()))?;
        Ok(Finding { commit: text(f, "commit", 40)?, path: text(f, "path", 500)?, line, kind: text(f, "kind", 60)? })
    };
    let one = |r: &Value| {
        let r = object(r)?;
        parse_stamp(&full(r, "at", 60)?)?;
        Ok(Copied {
            repo: text(r, "repo", 2000)?,
            home: text(r, "home", 30)?,
            ok: flag(r, "ok")?,
            text: text(r, "text", 600)?,
            at: text(r, "at", 60)?,
            head: some(r, "head", 80)?,
            asked: some(r, "asked", 60)?,
            findings: list(r, "findings", MOST)?.iter().map(finding).collect::<Res<_>>()?,
        })
    };
    list(object(raw)?, "results", 5000)?.iter().map(one).collect()
}

fn package(p: &Value) -> Res<Package> {
    let p = object(p)?;
    let ecosystem = p.get("ecosystem").and_then(Value::as_str).unwrap_or("");
    if !ECOSYSTEMS.iter().any(|e| e.0 == ecosystem) {
        return fail("unknown package type");
    }
    let (name, version) = (full(p, "name", 300)?, full(p, "version", 200)?);
    if name.contains(char::is_whitespace) || version.contains(char::is_whitespace) {
        return fail("a package name or version has spaces");
    }
    let seen = |f: &Value| {
        let f = object(f)?;
        Ok(Seen { kind: text(f, "kind", 40)?, path: text(f, "path", 2000)? })
    };
    Ok(Package {
        ecosystem: ecosystem.into(),
        name,
        version,
        component: text(p, "component", 2000)?,
        public: flag(p, "public")?,
        ships: flag(p, "ships")?,
        direct: flag(p, "direct")?,
        via: words(list(p, "via", 200)?, 300)?,
        found_in: list(p, "found_in", 500)?.iter().map(seen).collect::<Res<_>>()?,
        requires: vec![],
    })
}

fn repo(r: &Value) -> Res<Repo> {
    let r = object(r)?;
    let uncommitted = match r.get("uncommitted") {
        None | Some(Value::Null) => None,
        Some(n) => Some(n.as_i64().ok_or(Problem("a count is wrong".into()))?),
    };
    Ok(Repo {
        path: text(r, "path", 2000)?,
        shared: maybe(r, "shared", 2000)?,
        remote: some(r, "remote", 2000)?,
        last_commit: some(r, "last_commit", 60)?,
        head: some(r, "head", 80)?,
        uncommitted,
        agents: vec![],
    })
}

fn app(a: &Value) -> Res<App> {
    let a = object(a)?;
    let agent = |(k, v): (&String, &Value)| {
        let why = v.as_array().filter(|v| v.len() <= 20).ok_or(Problem("a list is missing or too long".into()))?;
        Ok((check(k, 60)?, words(why, 60)?))
    };
    Ok(App {
        name: full(a, "name", 200)?,
        path: text(a, "path", 2000)?,
        notes: maybe(a, "notes", 2000)?,
        exposure: if a.contains_key("exposure") { text(a, "exposure", 20)? } else { "unknown".into() },
        agents: inner(a, "agents", 30)?.iter().map(agent).collect::<Res<_>>()?,
        repos: list(a, "repos", 200)?.iter().map(repo).collect::<Res<_>>()?,
        hidden_folders: words(list(a, "hidden_folders", 5000)?, 2000)?,
        packages: list(a, "packages", 50000)?.iter().map(package).collect::<Res<_>>()?,
        gaps: words(list(a, "gaps", 5000)?, 20000)?,
        ..App::default()
    })
}

fn web_link(link: String) -> String {
    if rx!(r"^https?://[^\s]+\z").is_match(&link) { link } else { String::new() }
}

/// An uploaded scan.
pub fn inventory(raw: &Value) -> Res<Inventory> {
    let raw = object(raw)?;
    let scanned_at = full(raw, "scanned_at", 60)?;
    let when = parse_stamp(&scanned_at).map_err(|_| Problem("the scan date is wrong".into()))?;
    if raw.get("format") != Some(&json!(1)) || when > Utc::now() + chrono::Duration::hours(1) {
        return fail("unknown format, or a scan date in the future");
    }
    let apps: Vec<App> = list(raw, "apps", 2000)?.iter().map(app).collect::<Res<_>>()?;
    if apps.iter().map(|a| &a.name).collect::<HashSet<_>>().len() != apps.len() {
        return fail("two apps share a name");
    }
    let home = |h: &Value| {
        let h = object(h)?;
        Ok(ScanHome { key: full(h, "key", 30)?, label: full(h, "label", 60)?, url: text(h, "url", 2000)?, web: web_link(maybe(h, "web", 2000)?) })
    };
    let passed = |p: &Value| {
        let p = object(p)?;
        Ok(Passed { path: text(p, "path", 2000)?, reason: text(p, "reason", 200)?, computer: String::new() })
    };
    Ok(Inventory {
        format: 1,
        scanned_at,
        apps,
        homes: maybe_list(raw, "homes", 50)?.iter().map(home).collect::<Res<_>>()?,
        passed_over: maybe_list(raw, "passed_over", 5000)?.iter().map(passed).collect::<Res<_>>()?,
        config_warnings: vec![],
    })
}
