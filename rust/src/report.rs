//! Plain-text reports and CycloneDX export.
use std::collections::BTreeSet;

use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::types::{App, Checked, ECOSYSTEMS, Findings, Inventory, Row};
use crate::util::{cut, hex, quote, random};

pub fn label(status: &str) -> &str {
    match status {
        "act" => "ACT NOW",
        "soon" => "FIX SOON",
        "plan" => "PLAN",
        "low" => "LOW",
        "incomplete" => "INCOMPLETE",
        other => other,
    }
}

pub fn summary(f: &Findings) -> String {
    let mut out = vec![format!("Checked {}, using the scan from {}", f.checked_at, f.inventory_from)];
    out.extend(f.warnings.iter().map(|w| format!("WARNING: {w}")));
    out.push(String::new());
    out.push(format!("{:<12}{:<34}{:>9}{:>10}{:>5}{:>6}{:>6}  Built with", "Status", "App", "Packages", "Affected", "Now", "Soon", "Gaps"));
    for a in &f.apps {
        let count = |rank: &str| a.affected.iter().flat_map(|r| &r.flaws).filter(|f| f.rank == rank).count();
        let agents: Vec<&str> = a.agents.keys().map(String::as_str).collect();
        let agents = if agents.is_empty() { "?".into() } else { agents.join(", ") };
        out.push(format!(
            "{:<12}{:<34}{:>9}{:>10}{:>5}{:>6}{:>6}  {agents}",
            label(&a.status), cut(&a.name, 33), a.packages, a.affected.len(), count("act"), count("soon"), a.gaps.len()
        ));
    }
    out.push(String::new());
    out.push("Packages, Affected and Gaps count items; Now and Soon count flaws. A match means the version is listed as".into());
    out.push("vulnerable, not that the app can be attacked through it. Gaps are things AppGlue could not check.".into());
    out.join("\n")
}

fn fix(r: &Row) -> String {
    match (&r.upgrade_to, &r.partial_fix) {
        (Some(v), _) => format!("upgrade to {v}{}", if r.major_jump { " (major version jump)" } else { "" }),
        (None, Some(p)) => format!("no clean version found; {} is the best step, leaving {} known flaw(s)", p.version, p.flaws_left),
        (None, None) => "no clean version found".into(),
    }
}

pub fn detail(app: &Checked, show_low: bool) -> String {
    let agents: Vec<String> = app.agents.iter().map(|(a, why)| format!("{a} ({})", why.join(", "))).collect();
    let mut out = vec![
        format!("{}  [{}]", app.name, label(&app.status)),
        app.path.clone(),
        format!("Built with: {}", if agents.is_empty() { "unknown".into() } else { agents.join("; ") }),
        format!("{} of {} packages looked up", app.looked_up, app.packages),
        String::new(),
    ];
    let mut low = 0;
    for r in &app.affected {
        if r.rank == "low" && !show_low {
            low += 1;
            continue;
        }
        out.push(format!("{:<9} {} {}  ->  {}", label(&r.rank), r.name, r.version, fix(r)));
        let origin = if r.direct {
            "its own choice".into()
        } else if r.via.is_empty() {
            "origin unclear".into()
        } else {
            format!("pulled in by {}", r.via.join(" > "))
        };
        let kinds: BTreeSet<&str> = r.found_in.iter().map(|f| f.kind.as_str()).collect();
        let kinds = kinds.into_iter().collect::<Vec<_>>().join("/");
        out.push(format!("          in {} ({kinds}), {origin}{}", r.component, if r.ships { "" } else { ", build tool only" }));
        for f in &r.flaws {
            let mut marks = vec![];
            marks.extend(f.malicious.then(|| "MALICIOUS".to_string()));
            marks.extend(f.exploited.then(|| "EXPLOITED NOW".to_string()));
            marks.extend(f.epss.filter(|e| *e >= 0.01).map(|e| format!("{:.0}% odds of attacks somewhere in 30 days", e * 100.0)));
            let marks = if marks.is_empty() { String::new() } else { format!(" [{}]", marks.join(", ")) };
            out.push(format!("          - {:<8} {}: {}{marks}", f.severity, f.id, cut(&f.summary, 110)));
        }
    }
    if low > 0 {
        out.push(format!("{low} low-priority package(s) not shown; add --all to see them"));
    }
    if !app.hidden_folders.is_empty() {
        let some: Vec<&str> = app.hidden_folders.iter().take(5).map(String::as_str).collect();
        out.push(format!("{} folder(s) left out by your hide patterns: {}", app.hidden_folders.len(), some.join(", ")));
    }
    if !app.gaps.is_empty() {
        out.extend([String::new(), "Not covered:".into()]);
        out.extend(app.gaps.iter().map(|g| format!("  - {g}")));
    }
    out.join("\n")
}

pub fn who_uses(inv: &Inventory, name: &str) -> String {
    let want = name.to_lowercase();
    let mut rows: Vec<_> = inv.apps.iter().flat_map(|a| a.packages.iter().map(move |p| (&p.name, &a.name, p))).filter(|r| r.0.to_lowercase().contains(&want)).collect();
    if rows.is_empty() {
        return format!("No app in the last scan ({}) has a package matching '{name}'. Gaps may hide one.", inv.scanned_at);
    }
    let mut similar = BTreeSet::new();
    if rows.iter().any(|r| r.0.to_lowercase() == want) {
        similar = rows.iter().filter(|r| r.0.to_lowercase() != want).map(|r| r.0.as_str()).collect();
        rows.retain(|r| r.0.to_lowercase() == want);
    }
    rows.sort_by_key(|r| (r.0, r.1));
    let mut out: Vec<String> = rows.iter().map(|(n, a, p)| format!("{n} {}  {a}  ({}, {})", p.version, p.component, p.ecosystem)).collect();
    if !similar.is_empty() {
        out.push(format!("Similar names: {}", similar.into_iter().take(15).collect::<Vec<_>>().join(", ")));
    }
    out.join("\n")
}

fn uuid() -> String {
    let mut b = random(16);
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let h = hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

pub fn cyclonedx(app: &App, scanned_at: &str) -> Value {
    let mut parts: IndexMap<String, Value> = IndexMap::new();
    for p in &app.packages {
        let kind = ECOSYSTEMS.iter().find(|e| e.0 == p.ecosystem).map_or("generic", |e| e.1);
        let name = p.name.split('/').map(quote).collect::<Vec<_>>().join("/");
        let purl = format!("pkg:{kind}/{name}@{}", quote(&p.version));
        let part = json!({"type": "library", "bom-ref": purl, "name": p.name, "version": p.version, "purl": purl,
                          "scope": if p.ships { "required" } else { "excluded" }});
        parts.insert(purl, part);
    }
    json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": format!("urn:uuid:{}", uuid()), "version": 1,
           "metadata": {"timestamp": scanned_at, "component": {"type": "application", "bom-ref": "app", "name": app.name}},
           "components": parts.into_values().collect::<Vec<_>>()})
}
