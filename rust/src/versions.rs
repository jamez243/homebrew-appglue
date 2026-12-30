//! Version ordering, just enough to choose fixed versions. OSV itself decides what is affected.
use serde_json::Value;

use crate::util::rx;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    Number(u128),
    Word(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// Epoch, release, pre-release kind and number, post-release, dev-release.
    Python(u128, Vec<u128>, (i8, u128), u128, u128),
    /// Release, then whether it is final, then the pre-release parts.
    Semver(Vec<u128>, bool, Vec<Part>),
}

fn number(text: &str) -> u128 {
    if text.is_empty() { 0 } else { text.parse().unwrap_or(u128::MAX) }
}

fn release(text: &str) -> Vec<u128> {
    let mut n: Vec<u128> = text.split('.').map(number).collect();
    while n.last() == Some(&0) {
        n.pop();
    }
    n
}

/// Something that can be sorted, or None when the version cannot be understood.
pub fn key(ecosystem: &str, version: &str) -> Option<Key> {
    let v = version.trim();
    if ecosystem == "PyPI" {
        let m = rx!(r"(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)[-_.]?(?:(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$")
            .captures(v)?;
        let at = |i: usize| m.get(i).map(|x| x.as_str());
        let post = at(5).is_some() || at(6).is_some();
        let dev = at(8).is_some();
        let pre = match at(3).map(str::to_lowercase).as_deref() {
            Some("a" | "alpha") => (0, number(at(4).unwrap_or(""))),
            Some("b" | "beta") => (1, number(at(4).unwrap_or(""))),
            Some(_) => (2, number(at(4).unwrap_or(""))),
            None if dev && !post => (-1, 0),
            None => (9, 0),
        };
        let post_n = if post { number(at(5).or(at(7)).unwrap_or("")).saturating_add(1) } else { 0 };
        let dev_n = if dev { number(at(9).unwrap_or("")) } else { u128::MAX };
        return Some(Key::Python(number(at(1).unwrap_or("")), release(&m[2]), pre, post_n, dev_n));
    }
    let m = rx!(r"^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$").captures(v)?;
    let parts = m.get(2).map(|p| {
        let one = |x: &str| if !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()) { Part::Number(number(x)) } else { Part::Word(x.into()) };
        p.as_str().split('.').map(one).collect()
    });
    Some(Key::Semver(release(&m[1]), parts.is_none(), parts.unwrap_or_default()))
}

pub fn is_prerelease(ecosystem: &str, version: &str) -> bool {
    match key(ecosystem, version) {
        Some(Key::Python(_, _, pre, _, dev)) => pre.0 != 9 || dev != u128::MAX,
        Some(Key::Semver(_, last, _)) => !last,
        None => false,
    }
}

pub fn major(version: &str) -> Option<u128> {
    rx!(r"^v?(?:\d+!)?(\d+)").captures(version).map(|m| number(&m[1]))
}

/// Is version inside an OSV range? None when it cannot be decided.
pub fn in_range(ecosystem: &str, version: &str, events: &[Value]) -> Option<bool> {
    // At equal versions "last_affected" must act after "introduced".
    let mut points: Vec<(Option<Key>, u8)> = vec![];
    for e in events {
        for (kind, order) in [("introduced", 1), ("fixed", 0), ("last_affected", 2)] {
            if let Some(v) = e.get(kind).and_then(Value::as_str) {
                points.push((if v == "0" { None } else { Some(key(ecosystem, v)?) }, order));
            }
        }
    }
    let cur = key(ecosystem, version)?;
    points.sort();
    let mut inside = false;
    for (k, kind) in &points {
        match (kind, k) {
            (1, None) => inside = true,
            (1, Some(k)) if cur >= *k => inside = true,
            (0, Some(k)) if cur >= *k => inside = false,
            (2, Some(k)) if cur > *k => inside = false,
            _ => {}
        }
    }
    Some(inside)
}
