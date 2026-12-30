//! Match a stored inventory against public vulnerability data, and rank what comes back.
//!
//! Works from the inventory alone, so it can run where the apps are not. Only public package names and versions leave the machine.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use indexmap::{IndexMap, IndexSet};
use serde_json::{Value, json};

use crate::config::Lookup;
use crate::types::{App, Checked, Findings, Flaw, PackageKey, Partial, Row};
use crate::util::{self, Problem, Res, cut, fail, now, rx};
use crate::versions;

pub const RANKS: [&str; 4] = ["act", "soon", "plan", "low"];
pub const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"];
const STATUSES: [&str; 7] = ["act", "soon", "plan", "low", "incomplete", "clear", "no packages"];

/// Asks an address, with a JSON body or without, and gives back JSON.
pub type Fetch<'a> = dyn Fn(&str, Option<&Value>) -> Res<Value> + Sync + 'a;

/// What the owner may choose about the order of flaws.
#[derive(Debug, Clone, PartialEq)]
pub struct Rules {
    /// Odds of an attack, from 0 to 1, that make a flaw urgent enough to fix soon.
    pub odds: f64,
    /// The mildest severity that counts as serious.
    pub serious: String,
}

impl Default for Rules {
    fn default() -> Self {
        Rules { odds: 0.1, serious: "HIGH".into() }
    }
}

fn place(list: &[&str], item: &str) -> usize {
    list.iter().position(|x| *x == item).unwrap_or(list.len())
}

pub fn rank_place(rank: &str) -> usize {
    place(&RANKS, rank)
}

pub fn severity_place(severity: &str) -> usize {
    place(&SEVERITIES, severity)
}

pub fn status_place(status: &str) -> usize {
    place(&STATUSES, status)
}

/// Ask over the network, and try again when the far side is busy.
pub fn http_json(url: &str, body: Option<&Value>) -> Res<Value> {
    let name = url.split('?').next().unwrap_or(url);
    let mut last = String::new();
    for n in 0..4 {
        if n > 0 {
            std::thread::sleep(Duration::from_secs(1 << (n - 1)));
        }
        let got = match body {
            Some(b) => util::WEB.post(url).send_json(b),
            None => util::WEB.get(url).call(),
        };
        match got {
            Ok(mut r) if r.status().is_success() => match r.body_mut().with_config().limit(200 << 20).read_json() {
                Ok(v) => return Ok(v),
                Err(_) => last = "the answer could not be read".into(),
            },
            Ok(r) => {
                last = format!("HTTP {}", r.status().as_u16());
                if r.status().as_u16() < 500 && r.status().as_u16() != 429 {
                    break;
                }
            }
            Err(e) => last = util::web_error(&e).into(),
        }
    }
    fail(format!("{name}: {last}"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn word<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn withdrawn(rec: &Value) -> bool {
    !word(rec, "withdrawn").is_empty()
}

/// Python local builds such as 2.5.1+cu121 are published under 2.5.1.
fn query_version<'a>(ecosystem: &str, version: &'a str) -> &'a str {
    if ecosystem == "PyPI" { version.split('+').next().unwrap_or(version) } else { version }
}

/// Advisory ids, each with the time it last changed.
type Ids = IndexMap<String, String>;

pub fn query(osv: &str, keys: &[PackageKey], fetch: &Fetch) -> Res<IndexMap<PackageKey, Ids>> {
    let mut out: IndexMap<PackageKey, Ids> = keys.iter().map(|k| (k.clone(), Ids::new())).collect();
    let mut todo: Vec<(PackageKey, Option<String>)> = out.keys().map(|k| (k.clone(), None)).collect();
    while !todo.is_empty() {
        let rest = todo.split_off(todo.len().min(500));
        let chunk = std::mem::replace(&mut todo, rest);
        let ask = |((e, n, v), page): &(PackageKey, Option<String>)| {
            let mut q = json!({"package": {"ecosystem": e, "name": n}, "version": query_version(e, v)});
            if let Some(p) = page {
                q["page_token"] = json!(p);
            }
            q
        };
        let body = json!({"queries": chunk.iter().map(ask).collect::<Vec<_>>()});
        let answer = fetch(&format!("{osv}/querybatch"), Some(&body))?;
        let results = list(&answer, "results");
        if results.len() != chunk.len() {
            return fail("OSV returned an incomplete answer");
        }
        for ((k, _), r) in chunk.into_iter().zip(results) {
            for v in list(r, "vulns") {
                out[&k].insert(word(v, "id").into(), word(v, "modified").into());
            }
            if !word(r, "next_page_token").is_empty() {
                todo.push((k, Some(word(r, "next_page_token").into())));
            }
        }
    }
    Ok(out)
}

/// Full advisory records, cached on disk until OSV changes them.
pub struct Advisories<'a> {
    folder: PathBuf,
    osv: String,
    fetch: &'a Fetch<'a>,
    mem: HashMap<String, Value>,
}

impl<'a> Advisories<'a> {
    pub fn new(folder: PathBuf, osv: &str, fetch: &'a Fetch<'a>) -> Res<Self> {
        util::private_folder(&folder)?;
        Ok(Advisories { folder, osv: osv.into(), fetch, mem: HashMap::new() })
    }

    pub fn load(&mut self, wanted: &Ids) -> Res<()> {
        let todo: Vec<(&String, &String)> = wanted.iter().filter(|x| !self.mem.contains_key(x.0)).collect();
        let (next, got) = (AtomicUsize::new(0), Mutex::new(vec![]));
        let me = &*self;
        std::thread::scope(|s| {
            for _ in 0..todo.len().min(8) {
                s.spawn(|| {
                    while let Some((id, modified)) = todo.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let one = me.one(id, modified);
                        if one.is_err() {
                            next.store(todo.len(), Ordering::Relaxed); // no use asking for the rest
                        }
                        got.lock().unwrap().push(one.map(|r| (id.to_string(), r)));
                    }
                });
            }
        });
        for one in got.into_inner().unwrap() {
            let (id, rec) = one?;
            self.mem.insert(id, rec);
        }
        Ok(())
    }

    fn one(&self, id: &str, modified: &str) -> Res<Value> {
        if !rx!(r"^[A-Za-z0-9._:-]+\z").is_match(id) {
            return fail(format!("unexpected advisory id {id:?}"));
        }
        let file = self.folder.join(format!("{}.json", id.replace(':', "_")));
        let kept: Option<Value> = std::fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str(&t).ok());
        if let Some(rec) = kept.filter(|r| !modified.is_empty() && word(r, "modified") == modified) {
            return Ok(rec);
        }
        let rec = (self.fetch)(&format!("{}/vulns/{id}", self.osv), None)?;
        std::fs::write(&file, rec.to_string())?;
        Ok(rec)
    }

    fn all<'b>(&'b self, ids: impl IntoIterator<Item = &'b String>) -> Vec<&'b Value> {
        ids.into_iter().filter_map(|i| self.mem.get(i)).collect()
    }
}

/// CVSS v3 base score, from the published formula.
pub fn cvss3(vector: &str) -> Option<f64> {
    let m: HashMap<&str, &str> = vector.split('/').skip(1).filter_map(|x| x.split_once(':')).collect();
    let pick = |key: &str, of: &[(&str, f64)]| of.iter().find(|x| Some(&x.0) == m.get(key)).map(|x| x.1);
    let changed = *m.get("S")? == "C";
    let pr = pick("PR", &[("N", 0.85), ("L", if changed { 0.68 } else { 0.62 }), ("H", if changed { 0.5 } else { 0.27 })])?;
    let harm = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let left = (1.0 - pick("C", &harm)?) * (1.0 - pick("I", &harm)?) * (1.0 - pick("A", &harm)?);
    let ease = 8.22
        * pick("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?
        * pick("AC", &[("L", 0.77), ("H", 0.44)])?
        * pr
        * pick("UI", &[("N", 0.85), ("R", 0.62)])?;
    let iss = 1.0 - left;
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let score = ((impact + ease) * if changed { 1.08 } else { 1.0 }).min(10.0);
    Some(((score * 10.0 * 1e5).round() / 1e5).ceil() / 10.0)
}

fn severity(rec: &Value) -> &'static str {
    let label = rec.get("database_specific").map_or("", |d| word(d, "severity")).to_uppercase().replace("MEDIUM", "MODERATE");
    if let Some(s) = SEVERITIES[..4].iter().find(|s| **s == label) {
        return s;
    }
    let score = list(rec, "severity").iter().filter(|s| word(s, "type") == "CVSS_V3").find_map(|s| cvss3(word(s, "score")));
    match score {
        Some(s) if s >= 9.0 => "CRITICAL",
        Some(s) if s >= 7.0 => "HIGH",
        Some(s) if s >= 4.0 => "MODERATE",
        Some(_) => "LOW",
        None => "UNKNOWN",
    }
}

fn same_package(ecosystem: &str, a: &str, b: &str) -> bool {
    match ecosystem {
        "PyPI" => crate::readers::py_name(a) == crate::readers::py_name(b),
        "NuGet" | "crates.io" => a.to_lowercase() == b.to_lowercase(),
        _ => a == b,
    }
}

fn affected<'a>(rec: &'a Value, ecosystem: &str, name: &str) -> impl Iterator<Item = &'a Value> {
    list(rec, "affected").iter().filter(move |a| {
        a.get("package").is_some_and(|p| word(p, "ecosystem") == ecosystem && same_package(ecosystem, word(p, "name"), name))
    })
}

fn ranges<'a>(rec: &'a Value, ecosystem: &str, name: &str) -> impl Iterator<Item = &'a [Value]> {
    affected(rec, ecosystem, name).flat_map(|a| list(a, "ranges")).filter(|r| word(r, "type") != "GIT").map(|r| list(r, "events"))
}

fn fixes<'a>(recs: &[&'a Value], ecosystem: &str, name: &str) -> BTreeSet<&'a str> {
    recs.iter().flat_map(|r| ranges(r, ecosystem, name)).flatten().filter_map(|e| e.get("fixed")?.as_str()).collect()
}

/// Does the advisory cover this version? Unclear counts as yes.
pub fn affects(rec: &Value, ecosystem: &str, name: &str, version: &str) -> bool {
    affected(rec, ecosystem, name).any(|a| list(a, "versions").iter().any(|v| v == version))
        || ranges(rec, ecosystem, name).any(|events| versions::in_range(ecosystem, version, events) != Some(false))
}

/// Released versions above the current one that some advisory calls fixed, lowest first.
fn steps<'a>(recs: &[&'a Value], (ecosystem, name, version): &PackageKey) -> Vec<(versions::Key, &'a str)> {
    let Some(cur) = versions::key(ecosystem, version) else { return vec![] };
    let early = versions::is_prerelease(ecosystem, version);
    let mut out: Vec<_> = fixes(recs, ecosystem, name)
        .into_iter()
        .filter(|f| early || !versions::is_prerelease(ecosystem, f))
        .filter_map(|f| Some((versions::key(ecosystem, f).filter(|k| *k > cur)?, f)))
        .collect();
    out.sort();
    out
}

/// Lowest released version above the current one that every known advisory leaves alone.
fn next_fix(recs: &[&Value], k: &PackageKey) -> Option<String> {
    steps(recs, k).into_iter().map(|s| s.1).find(|f| !recs.iter().any(|r| affects(r, &k.0, &k.1, f))).map(str::to_string)
}

/// When nothing is clean: the version that leaves the fewest known flaws, and how many remain.
fn partial_fix(recs: &[&Value], k: &PackageKey) -> Option<Partial> {
    let flaws = group(recs);
    let left = |f: &str| flaws.iter().filter(|(_, m)| m.iter().any(|r| affects(r, &k.0, &k.1, f))).count();
    let options = steps(recs, k).into_iter().map(|(_, f)| Partial { version: f.into(), flaws_left: left(f) });
    options.filter(|p| p.flaws_left < flaws.len()).min_by_key(|p| p.flaws_left)
}

/// Pick a version to move to, then ask OSV whether that version is clean too.
fn upgrades(osv: &str, hits: &IndexMap<PackageKey, Vec<String>>, adv: &mut Advisories, fetch: &Fetch) -> Res<HashMap<PackageKey, String>> {
    let mut known: HashMap<&PackageKey, IndexSet<String>> = hits.iter().map(|(k, ids)| (k, ids.iter().cloned().collect())).collect();
    let mut out = HashMap::new();
    let mut todo: Vec<&PackageKey> = hits.keys().collect();
    for _ in 0..6 {
        let picks: Vec<(&PackageKey, PackageKey)> =
            todo.iter().filter_map(|&k| Some((k, (k.0.clone(), k.1.clone(), next_fix(&adv.all(&known[k]), k)?)))).collect();
        if picks.is_empty() {
            break;
        }
        let ask: BTreeSet<PackageKey> = picks.iter().map(|p| p.1.clone()).collect();
        let answer = query(osv, &ask.into_iter().collect::<Vec<_>>(), fetch)?;
        adv.load(&answer.values().flatten().map(|(i, m)| (i.clone(), m.clone())).collect())?;
        todo.clear();
        for (k, pick) in picks {
            let fresh: Vec<&String> = answer[&pick].keys().filter(|i| !withdrawn(&adv.mem[*i])).collect();
            if fresh.is_empty() {
                out.insert(k.clone(), pick.2);
            } else {
                let mine = known.get_mut(k).unwrap();
                let before = mine.len();
                mine.extend(fresh.into_iter().cloned());
                if mine.len() > before {
                    todo.push(k);
                }
            }
        }
    }
    Ok(out)
}

/// Join records that describe the same flaw (GHSA, PYSEC and CVE share aliases).
fn group<'a>(recs: &[&'a Value]) -> Vec<(BTreeSet<&'a str>, Vec<&'a Value>)> {
    let mut groups: Vec<(BTreeSet<&str>, Vec<&Value>)> = vec![];
    for &r in recs {
        let mut ids: BTreeSet<&str> = list(r, "aliases").iter().filter_map(Value::as_str).chain([word(r, "id")]).collect();
        let mut members = vec![r];
        let mut rest = vec![];
        for (g_ids, g_members) in groups {
            if g_ids.is_disjoint(&ids) {
                rest.push((g_ids, g_members));
            } else {
                ids.extend(g_ids);
                members.splice(0..0, g_members);
            }
        }
        rest.push((ids, members));
        groups = rest;
    }
    groups
}

pub fn rank(f: &Flaw, ships: bool, exposure: &str, rules: &Rules) -> &'static str {
    if f.malicious || f.exploited {
        return "act";
    }
    if !ships || f.severity == "LOW" {
        return "low";
    }
    let serious = severity_place(&f.severity) <= severity_place(&rules.serious);
    let raised = exposure == "internet" || f.epss.unwrap_or(0.0) >= rules.odds;
    if (serious || raised) && f.fixed_in.is_some() { "soon" } else { "plan" }
}

/// Worst rank left, or an honest statement of what is not known.
pub fn app_status<'a>(ranks: impl Iterator<Item = &'a str>, packages: usize, looked_up: usize, gaps: bool) -> &'static str {
    if let Some(worst) = ranks.map(rank_place).min() {
        return RANKS.get(worst).copied().unwrap_or("low");
    }
    match (packages, looked_up, gaps) {
        (0, _, false) => "no packages",
        (_, 1.., false) => "clear",
        _ => "incomplete",
    }
}

/// Which CVEs are attacked now, and the odds for the rest. What cannot be had becomes a warning.
fn attacks(cves: &[&str], at: &Lookup, fetch: &Fetch) -> (HashSet<String>, HashMap<String, f64>, Vec<String>) {
    let mut warnings = vec![];
    let wrong = || Problem("the answer could not be read".into());
    let kev = || -> Res<HashSet<String>> {
        let got = fetch(&at.kev, None)?;
        got["vulnerabilities"].as_array().ok_or_else(wrong)?.iter().map(|v| v["cveID"].as_str().map(str::to_string).ok_or_else(wrong)).collect()
    };
    let kev = kev().unwrap_or_else(|e| {
        warnings.push(format!("CISA exploited list unavailable, so active attacks are NOT ranked first in this run: {e}"));
        HashSet::new()
    });
    let mut epss = HashMap::new();
    let mut odds = || -> Res<()> {
        for some in cves.chunks(80) {
            let got = fetch(&format!("{}?cve={}", at.epss, some.join(",")), None)?;
            for d in got["data"].as_array().ok_or_else(wrong)? {
                let n = d["epss"].as_str().and_then(|x| x.parse().ok()).or(d["epss"].as_f64()).ok_or_else(wrong)?;
                epss.insert(d["cve"].as_str().ok_or_else(wrong)?.to_string(), n);
            }
        }
        Ok(())
    };
    if let Err(e) = odds() {
        warnings.push(format!("EPSS likelihood scores are missing or incomplete in this run: {e}"));
    }
    (kev, epss, warnings)
}

/// One flaw per group of records, with everything known about it.
fn describe(recs: &[&Value], k: &PackageKey, kev: &HashSet<String>, epss: &HashMap<String, f64>) -> Vec<Flaw> {
    let one = |(ids, recs): (BTreeSet<&str>, Vec<&Value>)| {
        let cves: Vec<String> = ids.iter().filter(|c| c.starts_with("CVE-")).map(|c| c.to_string()).collect();
        let best = recs.iter().min_by_key(|r| (severity_place(severity(r)), !word(r, "id").starts_with("GHSA"))).unwrap();
        let id = word(best, "id").to_string();
        let mut summary = word(best, "summary");
        if summary.is_empty() {
            summary = cut(word(best, "details").trim().lines().next().unwrap_or(""), 200);
        }
        let cwes: BTreeSet<String> = (recs.iter().filter_map(|r| r.get("database_specific")))
            .flat_map(|d| list(d, "cwe_ids")).filter_map(|c| c.as_str().map(str::to_string)).collect();
        Flaw {
            severity: severity(best).into(),
            summary: summary.into(),
            malicious: recs.iter().any(|r| word(r, "id").starts_with("MAL-")),
            exploited: cves.iter().any(|c| kev.contains(c)),
            epss: cves.iter().filter_map(|c| epss.get(c).copied()).reduce(f64::max),
            cwes: cwes.into_iter().collect(),
            fixed_in: next_fix(&recs, k),
            url: format!("https://osv.dev/vulnerability/{id}"),
            id,
            cves,
            ..Flaw::default()
        }
    };
    group(recs).into_iter().map(one).collect()
}

pub struct Check<'a> {
    pub data_dir: &'a Path,
    pub at: &'a Lookup,
    pub rules: Rules,
    pub fetch: &'a Fetch<'a>,
    pub say: &'a dyn Fn(&str),
}

impl Check<'_> {
    /// Fails if OSV cannot answer: no answer must never look like "clean".
    pub fn run(&self, all: &[App], scanned_at: &str) -> Res<Findings> {
        let keys: BTreeSet<PackageKey> = all.iter().flat_map(|a| &a.packages).filter(|p| p.public).map(|p| p.key()).collect();
        (self.say)(&format!("asking OSV about {} package versions", keys.len()));
        let mut found = query(&self.at.osv, &keys.into_iter().collect::<Vec<_>>(), self.fetch)?;
        found.retain(|_, ids| !ids.is_empty());
        let mut adv = Advisories::new(self.data_dir.join("advisories"), &self.at.osv, self.fetch)?;
        adv.load(&found.values().flatten().map(|(i, m)| (i.clone(), m.clone())).collect())?;
        let live = |ids: Ids| ids.into_keys().filter(|i| !withdrawn(&adv.mem[i])).collect::<Vec<_>>();
        let hits: IndexMap<PackageKey, Vec<String>> = found.into_iter().map(|(k, ids)| (k, live(ids))).filter(|x| !x.1.is_empty()).collect();
        (self.say)(&format!("finding safe versions for {} packages", hits.len()));
        let upgrade = upgrades(&self.at.osv, &hits, &mut adv, self.fetch)?;

        let names = hits.values().flatten().flat_map(|i| list(&adv.mem[i], "aliases").iter().filter_map(Value::as_str).chain([i.as_str()]));
        let cves: BTreeSet<&str> = names.filter(|c| rx!(r"^CVE-\d{4}-\d{4,}\z").is_match(c)).collect();
        let (kev, epss, warnings) = attacks(&cves.into_iter().collect::<Vec<_>>(), self.at, self.fetch);
        let flaws: HashMap<&PackageKey, Vec<Flaw>> = hits.iter().map(|(k, ids)| (k, describe(&adv.all(ids), k, &kev, &epss))).collect();

        let mut apps = vec![];
        for a in all {
            let mut rows = vec![];
            for p in a.packages.iter().filter(|p| p.public) {
                let k = p.key();
                let Some(known) = flaws.get(&k) else { continue };
                let mut fs = known.clone();
                fs.iter_mut().for_each(|f| f.rank = rank(f, p.ships, &a.exposure, &self.rules).into());
                fs.sort_by(|x, y| {
                    let k = |f: &Flaw| (rank_place(&f.rank), severity_place(&f.severity));
                    k(x).cmp(&k(y)).then(y.epss.unwrap_or(0.0).total_cmp(&x.epss.unwrap_or(0.0)))
                });
                let up = upgrade.get(&k).cloned();
                rows.push(Row {
                    component: p.component.clone(),
                    ecosystem: k.0.clone(),
                    name: k.1.clone(),
                    version: k.2.clone(),
                    ships: p.ships,
                    direct: p.direct,
                    via: p.via.clone(),
                    found_in: p.found_in.clone(),
                    rank: fs[0].rank.clone(),
                    partial_fix: if up.is_some() { None } else { partial_fix(&adv.all(&hits[&k]), &k) },
                    major_jump: up.as_ref().is_some_and(|u| versions::major(u) != versions::major(&p.version)),
                    upgrade_to: up,
                    flaws: fs,
                });
            }
            rows.sort_by(|x, y| (rank_place(&x.rank), y.flaws.len(), &x.name).cmp(&(rank_place(&y.rank), x.flaws.len(), &y.name)));
            let looked_up = a.packages.iter().filter(|p| p.public).count();
            apps.push(Checked {
                name: a.name.clone(),
                path: a.path.clone(),
                agents: a.agents.clone(),
                status: app_status(rows.iter().map(|r| r.rank.as_str()), a.packages.len(), looked_up, !a.gaps.is_empty()).into(),
                packages: a.packages.len(),
                looked_up,
                affected: rows,
                gaps: a.gaps.clone(),
                hidden_folders: a.hidden_folders.clone(),
                ..Checked::default()
            });
        }
        apps.sort_by_cached_key(|a| (status_place(&a.status), a.name.to_lowercase()));
        Ok(Findings { format: 1, checked_at: now(), inventory_from: scanned_at.into(), warnings, apps })
    }
}
