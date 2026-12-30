#![allow(dead_code)]
//! Things that several tests need.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use appglue::lookup::{Check, Rules, affects};
use appglue::types::{App, Findings, Inventory};
use appglue::util::{Res, fail};
use serde_json::{Value, json};

pub fn write(top: &Path, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
    let p = top.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
    p
}

/// An advisory for npm's "lib", unless it is changed afterwards.
pub fn advisory(id: &str, ranges: &[(&str, &str)], severity: &str, more: Value) -> Value {
    let one = |(a, b): &(&str, &str)| {
        let mut e = vec![json!({"introduced": a})];
        if !b.is_empty() {
            e.push(json!({"fixed": b}));
        }
        json!({"type": "SEMVER", "events": e})
    };
    let mut v = json!({"id": id, "modified": "m", "summary": "s", "database_specific": {"severity": severity},
        "affected": [{"package": {"ecosystem": "npm", "name": "lib"}, "ranges": ranges.iter().map(one).collect::<Vec<_>>()}]});
    v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    v
}

pub fn flaw(id: &str) -> Value {
    advisory(id, &[("0", "2.0.0")], "HIGH", json!({}))
}

/// A stand-in for OSV, CISA and EPSS.
#[derive(Default)]
pub struct Net {
    pub advisories: Mutex<Vec<Value>>,
    pub kev: Vec<&'static str>,
    pub epss: HashMap<&'static str, f64>,
    pub broken: Mutex<Vec<&'static str>>,
    pub asked: Mutex<Vec<(String, String)>>,
}

impl Net {
    pub fn new(list: Vec<Value>) -> Arc<Net> {
        Arc::new(Net { advisories: Mutex::new(list), ..Net::default() })
    }

    pub fn fetch(&self, url: &str, body: Option<&Value>) -> Res<Value> {
        if self.broken.lock().unwrap().iter().any(|b| url.contains(b)) {
            return fail(format!("{url} did not answer"));
        }
        let all = self.advisories.lock().unwrap();
        if url.ends_with("/querybatch") {
            let one = |q: &Value| {
                let (e, n, v) = (q["package"]["ecosystem"].as_str().unwrap(), q["package"]["name"].as_str().unwrap(), q["version"].as_str().unwrap());
                self.asked.lock().unwrap().push((n.into(), v.into()));
                json!({"vulns": all.iter().filter(|a| affects(a, e, n, v)).map(|a| json!({"id": a["id"], "modified": "m"})).collect::<Vec<_>>()})
            };
            return Ok(json!({"results": body.unwrap()["queries"].as_array().unwrap().iter().map(one).collect::<Vec<_>>()}));
        }
        if let Some((_, id)) = url.split_once("/vulns/") {
            return Ok(all.iter().find(|a| a["id"] == id).unwrap().clone());
        }
        if url.contains("cisa.gov") {
            return Ok(json!({"vulnerabilities": self.kev.iter().map(|c| json!({"cveID": c})).collect::<Vec<_>>()}));
        }
        Ok(json!({"data": self.epss.iter().filter(|e| url.contains(e.0)).map(|(c, p)| json!({"cve": c, "epss": p.to_string()})).collect::<Vec<_>>()}))
    }

    pub fn check(&self, apps: &[App], at: &str, dir: &Path) -> Res<Findings> {
        Check { data_dir: dir, at: &Default::default(), rules: Rules::default(), fetch: &|u, b| self.fetch(u, b), say: &|_| {} }.run(apps, at)
    }
}

/// One app with these packages. Each is npm's lib 1.0.0 with the given changes.
pub fn inventory(packages: &[Value]) -> Inventory {
    let base = json!({"ecosystem": "npm", "name": "lib", "version": "1.0.0", "component": ".", "ships": true, "direct": true, "via": [],
        "public": true, "found_in": [{"kind": "lockfile", "path": "p"}]});
    let one = |p: &Value| {
        let mut b = base.clone();
        b.as_object_mut().unwrap().extend(p.as_object().unwrap().clone());
        b
    };
    serde_json::from_value(json!({"format": 1, "scanned_at": appglue::util::now(), "apps": [{"name": "team/my app", "path": "/w/my app",
        "exposure": "unknown", "code_files": 1, "packages": packages.iter().map(one).collect::<Vec<_>>()}]}))
    .unwrap()
}
