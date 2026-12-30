//! What the scanner finds, and what the check makes of it.
mod common;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;

use appglue::config::{self, Config, Facts};
use appglue::readers::{self, Found};
use appglue::types::{App, Checked, Inventory, Package};
use appglue::{inventory, lookup, report, versions};
use common::{Net, advisory, flaw, write};
use indexmap::IndexMap;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const NPM: &str = "https://registry.npmjs.org/x.tgz";

fn by_name(f: &Found) -> BTreeMap<&str, &Package> {
    f.packages.iter().map(|p| (p.name.as_str(), p)).collect()
}

fn npm(packages: Value) -> Found {
    let d = tempdir().unwrap();
    readers::npm_lock(&write(d.path(), "package-lock.json", json!({"lockfileVersion": 3, "packages": packages}).to_string()), "lockfile").unwrap()
}

#[test]
fn npm_electron_ships_even_when_marked_dev() {
    let f = npm(json!({"": {"devDependencies": {"electron": "1", "eslint": "1"}},
        "node_modules/electron": {"version": "33.4.11", "resolved": NPM, "dev": true}, "node_modules/eslint": {"version": "9.0.0", "resolved": NPM, "dev": true}}));
    let got = by_name(&f);
    assert!(got["electron"].ships && !got["eslint"].ships);
}

#[test]
fn npm_chain_uses_the_nearest_copy() {
    let f = npm(json!({"": {"dependencies": {"a": "1", "c": "1"}}, "node_modules/a": {"version": "1.0.0", "resolved": NPM, "dependencies": {"c": "2"}},
        "node_modules/a/node_modules/c": {"version": "2.0.0", "resolved": NPM}, "node_modules/c": {"version": "1.0.0", "resolved": NPM}}));
    let c = |v: &str| f.packages.iter().find(|p| p.name == "c" && p.version == v).unwrap();
    assert_eq!((c("2.0.0").via.clone(), c("2.0.0").direct, c("1.0.0").direct), (vec!["a".to_string()], false, true));
}

#[test]
fn npm_private_registry_links_and_aliases() {
    let f = npm(json!({"": {}, "node_modules/secret": {"version": "1.0.0", "resolved": "https://npm.corp.example/s.tgz"},
        "node_modules/unknown": {"version": "1.0.0"}, "node_modules/mine": {"link": true, "resolved": "mine"}, "node_modules/pub": {"version": "1.0.0", "resolved": NPM},
        "node_modules/pub/node_modules/packed": {"version": "2.0.0", "inBundle": true}, "node_modules/nick": {"name": "@real/pkg", "version": "1.0.0", "resolved": NPM}}));
    let got: Vec<_> = by_name(&f).into_iter().map(|(n, p)| (n, p.public)).collect();
    assert_eq!(got, [("@real/pkg", true), ("packed", true), ("pub", true), ("secret", false), ("unknown", false)]);
}

#[test]
fn npm_version_1_lockfile() {
    let d = tempdir().unwrap();
    let text = json!({"dependencies": {"a": {"version": "1.0.0", "resolved": NPM, "dependencies": {"b": {"version": "2.0.0", "resolved": NPM}}}}}).to_string();
    let f = readers::npm_lock(&write(d.path(), "package-lock.json", text), "lockfile").unwrap();
    assert_eq!(by_name(&f)["b"].version, "2.0.0");
}

#[test]
fn python_requirements() {
    let d = tempdir().unwrap();
    write(d.path(), "more.txt", "Other_Pkg==2.0\n");
    let text = "Flask==3.0.0  # web\nrequests>=2\ntorch==2.5.1+cu121\npywin32; sys_platform=='win32'\n-r more.txt\n-e ./local\ntool @ https://example.com/t.zip\nwild==1.*";
    let f = readers::requirements(&write(d.path(), "requirements.txt", text), Some(d.path())).unwrap();
    let got: Vec<_> = by_name(&f).into_iter().map(|(n, p)| (n, p.version.as_str())).collect();
    assert_eq!(got, [("flask", "3.0.0"), ("other-pkg", "2.0"), ("torch", "2.5.1+cu121")]);
    let mut names: Vec<_> = f.declared.iter().map(|x| x.name.as_str()).collect();
    names.sort();
    assert_eq!((names, f.gaps.len()), (vec!["pywin32", "requests", "wild"], 2));

    let wide: Vec<u8> = "\u{feff}flask==3.0.0\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(readers::requirements(&write(d.path(), "w.txt", wide), None).unwrap().packages[0].name, "flask");
    let f = readers::requirements(&write(d.path(), "p.txt", "--extra-index-url https://pip.corp.example/x\ncorp==1.0\n"), None).unwrap();
    assert!(!f.packages[0].public);
    write(d.path(), "outside.txt", "nope==1.0");
    let f = readers::requirements(&write(d.path(), "app/requirements.txt", "-r ../outside.txt"), Some(&d.path().join("app"))).unwrap();
    assert_eq!((f.packages.len(), f.gaps.len()), (0, 1));
}

#[test]
fn python_installed_environment() {
    let d = tempdir().unwrap();
    let sp = "env/Lib/site-packages/";
    write(d.path(), &format!("{sp}Flask-3.0.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: Flask\nVersion: 3.0.0\nRequires-Dist: Werkzeug>=3\nRequires-Dist: asgiref; extra == 'async'\n\nName: decoy\n");
    write(d.path(), &format!("{sp}mine-1.0.dist-info/METADATA"), "Name: mine\nVersion: 1.0\n\n");
    write(d.path(), &format!("{sp}mine-1.0.dist-info/direct_url.json"), r#"{"url": "file:///C:/mine"}"#);
    let f = readers::python_env(&d.path().join("env"), None).unwrap();
    let got = by_name(&f);
    assert_eq!((got["flask"].requires.clone(), got["mine"].public), (vec!["werkzeug".to_string()], false));
}

#[test]
fn locks_of_uv_go_cargo_and_dotnet() {
    let d = tempdir().unwrap();
    let read = |name: &str, text: &str| readers::read_manifest(&write(d.path(), name, text), d.path()).unwrap();
    let f = read("uv.lock", "[[package]]\nname = \"app\"\nversion = \"0.1\"\nsource = { editable = \".\" }\ndependencies = [{ name = \"a\" }]\n[[package]]\nname = \"a\"\nversion = \"1.0\"\n\
        source = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"b\" }]\n[[package]]\nname = \"b\"\nversion = \"2.0\"\nsource = { git = \"https://github.com/me/b\" }\n");
    let got = by_name(&f);
    assert!(!got.contains_key("app"));
    assert_eq!((got["a"].direct, got["b"].via.clone(), got["b"].public), (true, vec!["a".to_string()], false));
    let f = read("go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgit.corp.example/s v1.0.0 // indirect\n)\nrequire golang.org/x/net v0.1.0\n");
    let got = by_name(&f);
    assert_eq!((got["github.com/a/b"].version.as_str(), got["git.corp.example/s"].public, got.contains_key("golang.org/x/net")), ("1.2.3", false, true));
    let f = read("Cargo.lock", "[[package]]\nname=\"me\"\nversion=\"0.1.0\"\n[[package]]\nname=\"serde\"\nversion=\"1.0.0\"\nsource=\"registry+https://github.com/rust-lang/crates.io-index\"\n");
    assert_eq!(by_name(&f).into_keys().collect::<Vec<_>>(), ["serde"]);
    let f = read("a.csproj", "<Project><ItemGroup><PackageReference Include=\"N.J\" Version=\"13.0.1\"/><PackageReference Include=\"F\" Version=\"1.*\"/></ItemGroup></Project>");
    assert_eq!((f.packages[0].version.as_str(), f.declared[0].name.as_str()), ("13.0.1", "F"));
}

// ---- whole scans

struct Apps(TempDir);

impl Apps {
    fn new(files: &[(&str, &str)]) -> Apps {
        let d = tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("apps")).unwrap();
        for (n, t) in files {
            write(d.path(), n, t);
        }
        Apps(d)
    }

    fn dir(&self) -> &Path {
        self.0.path()
    }

    fn scan(&self, cfg: Config) -> Inventory {
        let roots = if cfg.roots.is_empty() { vec![(self.dir().join("apps"), "folder-of-apps".into())] } else { cfg.roots.clone() };
        inventory::build(&Config { roots, ..cfg }, &|_| {}, Some(&self.dir().join("home")))
    }

    fn one(&self, facts: Facts) -> App {
        let apps = IndexMap::from([("a".to_string(), facts)]);
        self.scan(Config { apps, ..Config::default() }).apps.into_iter().find(|a| a.name == "a").unwrap()
    }
}

fn names(i: &Inventory) -> Vec<&str> {
    i.apps.iter().map(|a| a.name.as_str()).collect()
}

fn packages(a: &App) -> BTreeMap<&str, &Package> {
    a.packages.iter().map(|p| (p.name.as_str(), p)).collect()
}

#[test]
fn apps_hidden_folders_and_empty_folders() {
    let t = Apps::new(&[("apps/one/main.js", "x"), ("apps/one-backup/main.js", "x"), ("apps/photos/a.png", "x"), ("apps/one/old-backup/requirements.txt", "flask==1.0")]);
    let i = t.scan(Config { hide: vec!["*backup*".into()], ..Config::default() });
    assert_eq!((names(&i), i.apps[0].packages.len(), i.apps[0].hidden_folders.len()), (vec!["one"], 0, 1));
    let mut passed: Vec<_> = i.passed_over.iter().map(|p| p.reason.as_str()).collect();
    passed.sort();
    assert_eq!(passed, ["matches a name pattern", "no code found"]);
}

#[test]
fn installed_version_beats_a_loose_manifest() {
    let sp = "apps/a/.venv/Lib/site-packages";
    let t = Apps::new(&[("apps/a/requirements.txt", "Flask>=2\nghost\n"), ("apps/a/.venv/pyvenv.cfg", ""),
        (&format!("{sp}/flask-3.0.0.dist-info/METADATA"), "Name: Flask\nVersion: 3.0.0\nRequires-Dist: werkzeug\n\n"),
        (&format!("{sp}/werkzeug-3.1.dist-info/METADATA"), "Name: Werkzeug\nVersion: 3.1\n\n")]);
    let a = t.one(Facts::default());
    let got = packages(&a);
    assert_eq!((got["flask"].direct, got["werkzeug"].via.clone()), (true, vec!["flask".to_string()]));
    assert!(a.gaps.len() == 1 && a.gaps[0].contains("ghost"), "{:?}", a.gaps);
}

#[test]
fn private_in_one_place_is_private_everywhere() {
    let lock = |v: &str, from: &str| json!({"packages": {"": {}, "node_modules/x": {"version": v, "resolved": from}}}).to_string();
    let t = Apps::new(&[("apps/a/package-lock.json", &lock("1.0.0", NPM)), ("apps/a/sub/package-lock.json", &lock("2.0.0", "https://corp.example/x.tgz"))]);
    assert!(t.one(Facts::default()).packages.iter().all(|p| !p.public));
}

#[test]
fn a_broken_file_is_a_gap_not_a_crash() {
    let t = Apps::new(&[("apps/a/package-lock.json", "{broken"), ("apps/a/requirements.txt", "flask==3.0.0")]);
    let a = t.one(Facts::default());
    assert!(a.packages.len() == 1 && a.gaps[0].contains("could not read package-lock.json"), "{:?}", a.gaps);
}

#[test]
fn undeclared_imports_are_reported() {
    let t = Apps::new(&[("apps/a/main.py", "import os, requests\nfrom helper import x\nfrom . import y\n"), ("apps/a/helper.py", "")]);
    assert_eq!(t.one(Facts::default()).gaps, ["Python code uses 1 package(s) that no file declares: requests"]);
}

#[test]
fn a_shared_python_gives_only_what_the_app_needs() {
    let t = Apps::new(&[("apps/a/main.py", "import requests, PIL, nowhere, ghost\n"), ("apps/a/requirements.txt", "ghost\n")]);
    for (n, needs, files) in [("Pillow", "", "PIL/Image.py,,\n"), ("requests", "Requires-Dist: idna\n", "requests/__init__.py,,\n"), ("idna", "", "idna/core.py,,\n"),
        ("django", "", "django/__init__.py,,\n../../Scripts/requests.exe,,\n")] {
        write(t.dir(), &format!("py/Lib/site-packages/{n}-1.0.dist-info/METADATA"), format!("Name: {n}\nVersion: 1.0\n{needs}\n"));
        write(t.dir(), &format!("py/Lib/site-packages/{n}-1.0.dist-info/RECORD"), files);
    }
    let at = |p: &str| Facts { shared_python: Some(t.dir().join(p).to_string_lossy().into_owned()), ..Facts::default() };
    let a = t.one(at("py"));
    let got = packages(&a);
    assert_eq!(got.keys().copied().collect::<Vec<_>>(), ["idna", "pillow", "requests"]);
    assert_eq!((got["pillow"].direct, got["idna"].via.clone()), (true, vec!["requests".to_string()]));
    // What is missing is never silent.
    assert!(a.gaps.len() == 2 && a.gaps[0].contains("does not have: nowhere") && a.gaps[1].contains("ghost"), "{:?}", a.gaps);
    assert!(t.one(at("gone")).gaps.iter().any(|g| g.contains("no readable packages")));
}

#[test]
fn the_app_itself_is_not_a_part() {
    let t = Apps::new(&[("apps/a/.venv/pyvenv.cfg", ""), ("apps/a/main.py", "import flask")]);
    let sp = "apps/a/.venv/Lib/site-packages";
    for (n, needs, at) in [("a", "Requires-Dist: flask\n", "apps/a"), ("other", "", "elsewhere")] {
        write(t.dir(), &format!("{sp}/{n}-1.0.dist-info/METADATA"), format!("Name: {n}\nVersion: 1.0\n{needs}\n"));
        let full = t.dir().join(at).to_string_lossy().replace('\\', "/");
        write(t.dir(), &format!("{sp}/{n}-1.0.dist-info/direct_url.json"), json!({"url": format!("file:///{}", full.trim_start_matches('/'))}).to_string());
    }
    write(t.dir(), &format!("{sp}/flask-3.0.dist-info/METADATA"), "Name: flask\nVersion: 3.0\n\n");
    let a = t.one(Facts::default());
    let got = packages(&a);
    assert_eq!(got.keys().copied().collect::<Vec<_>>(), ["flask", "other"]);
    assert!(got["flask"].direct && !got["other"].public);
    assert!(!a.gaps.is_empty() && a.gaps.iter().all(|g| g.contains("other")), "{:?}", a.gaps);
}

#[test]
fn built_files_are_a_gap_unless_written_by_hand() {
    let t = Apps::new(&[("apps/a/dist/index.html", "x")]);
    std::fs::create_dir(t.dir().join("apps/a/.git")).unwrap();
    let said = |f| t.one(f).gaps.iter().any(|g| g.contains("built files"));
    assert!(said(Facts::default()) && !said(Facts { hand_written: true, ..Facts::default() }));
}

#[test]
fn env_files_are_never_read() {
    let t = Apps::new(&[("apps/a/main.js", "x"), ("apps/a/.env", "TOKEN=hunter2")]);
    assert!(!serde_json::to_string(&t.scan(Config::default())).unwrap().contains("hunter2"));
}

#[test]
fn a_root_in_a_root_is_not_scanned_twice() {
    let t = Apps::new(&[("apps/inner/tool/requirements.txt", "flask==1.0"), ("apps/other/main.js", "x")]);
    let roots = ["apps", "apps/inner"].map(|p| (t.dir().join(p), "folder-of-apps".to_string())).to_vec();
    let i = t.scan(Config { roots, ..Config::default() });
    let mut n = names(&i);
    n.sort();
    assert_eq!(n, ["other", "tool"]);
}

#[test]
fn a_missing_root_and_an_unknown_app_are_reported() {
    let t = Apps::new(&[]);
    let i = t.scan(Config { roots: vec![(t.dir().join("gone"), "app".into())], apps: IndexMap::from([("typo".into(), Facts::default())]), ..Config::default() });
    assert_eq!((i.passed_over[0].reason.as_str(), i.config_warnings.len()), ("root folder not found", 1));
}

#[test]
fn agents_from_files_logs_and_settings() {
    let t = Apps::new(&[("apps/a/main.js", "x"), ("apps/a/CLAUDE.md", "x")]);
    write(t.dir(), "home/.codex/sessions/s.jsonl", json!({"cwd": t.dir().join("apps").join("a")}).to_string());
    let a = t.one(Facts { agents: vec!["Kiro".into()], ..Facts::default() });
    assert_eq!(serde_json::to_value(&a.agents).unwrap(), json!({"Claude": ["project files"], "Codex": ["session log"], "Kiro": ["set by you"]}));
}

#[test]
fn settings_file() {
    let up = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().find(|p| p.join("appglue.example.toml").is_file()).unwrap();
    assert_eq!(config::load(Some(&up.join("appglue.example.toml"))).unwrap().roots.len(), 2);
    let d = tempdir().unwrap();
    for url in ["http://x/y", "file:///x", "https://me:pw@x/y", "ext::sh", "-x"] {
        assert!(config::load(Some(&write(d.path(), "c.toml", format!("[homes.a]\nurl = \"{url}\"\n")))).is_err(), "{url}");
    }
    let good = config::load(Some(&write(d.path(), "c.toml", "[homes.a]\nurl = \"ssh://git@host:2222/me/\"\n"))).unwrap();
    assert_eq!(good.homes["a"].url, "ssh://git@host:2222/me");
}

// ---- the check

fn app(net: &Net, packages: &[Value]) -> Checked {
    let d = tempdir().unwrap();
    net.check(&common::inventory(packages).apps, "t", d.path()).unwrap().apps.remove(0)
}

fn status(advisories: Vec<Value>, packages: &[Value]) -> String {
    app(&Net::new(advisories), packages).status
}

#[test]
fn private_packages_are_never_sent() {
    let net = Net::new(vec![]);
    app(&net, &[json!({"name": "secret", "public": false}), json!({}), json!({"ecosystem": "PyPI", "name": "torch", "version": "2.5.1+cu121"})]);
    let mut asked = net.asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, [("lib".to_string(), "1.0.0".to_string()), ("torch".into(), "2.5.1".into())]);
}

#[test]
fn no_answer_is_an_error_not_a_clean_result() {
    let (net, d, inv) = (Net::new(vec![]), tempdir().unwrap(), common::inventory(&[json!({})]));
    net.broken.lock().unwrap().push("osv.dev");
    assert!(net.check(&inv.apps, "t", d.path()).is_err());
    let key = [("npm".to_string(), "a".to_string(), "1".to_string())];
    assert!(lookup::query("o", &key, &|_, _| Ok(json!({"results": []}))).is_err());
    let turn = std::sync::atomic::AtomicI32::new(0);
    let page = |_: &str, _: Option<&Value>| {
        Ok(if turn.fetch_add(1, Relaxed) == 0 { json!({"results": [{"vulns": [{"id": "A"}], "next_page_token": "t"}]}) } else { json!({"results": [{"vulns": [{"id": "B"}]}]}) })
    };
    assert_eq!(lookup::query("o", &key, &page).unwrap()[&key[0]].len(), 2);
}

#[test]
fn ranking() {
    let all = [("0", "2.0.0")];
    let g = |sev: &str| advisory("G", &all, sev, json!({}));
    let cve = |sev: &str| advisory("G", &all, sev, json!({"aliases": ["CVE-2026-0001"]}));
    let dev = json!({"ships": false});
    for (want, p, a) in [("act", &dev, flaw("MAL-1")), ("soon", &json!({}), g("HIGH")), ("low", &dev, g("HIGH")), ("plan", &json!({}), g("MODERATE")),
        ("plan", &json!({}), advisory("G", &[("0", "")], "HIGH", json!({}))), ("low", &json!({}), g("LOW")), ("plan", &json!({}), g("")),
        ("clear", &json!({}), advisory("G", &all, "HIGH", json!({"withdrawn": "2026-01-01"})))] {
        assert_eq!(status(vec![a.clone()], std::slice::from_ref(p)), want, "{a}");
    }
    let net = Net { advisories: vec![cve("LOW")].into(), kev: vec!["CVE-2026-0001"], ..Net::default() };
    assert_eq!(app(&net, &[dev]).status, "act");
    let net = Net { advisories: vec![cve("MODERATE")].into(), epss: [("CVE-2026-0001", 0.5)].into(), ..Net::default() };
    assert_eq!(app(&net, &[json!({})]).status, "soon");
}

#[test]
fn the_owner_chooses_what_is_serious() {
    let f = |severity: &str, epss| appglue::types::Flaw { severity: severity.into(), epss: Some(epss), fixed_in: Some("2".into()), ..Default::default() };
    let rank = |f: &_, serious: &str, odds| lookup::rank(f, true, "unknown", &lookup::Rules { odds, serious: serious.into() });
    assert_eq!([rank(&f("HIGH", 0.0), "HIGH", 0.1), rank(&f("HIGH", 0.0), "CRITICAL", 0.1), rank(&f("MODERATE", 0.0), "MODERATE", 0.1)], ["soon", "plan", "soon"]);
    assert_eq!([rank(&f("MODERATE", 0.2), "HIGH", 0.1), rank(&f("MODERATE", 0.2), "HIGH", 0.5)], ["soon", "plan"]);
}

#[test]
fn clear_needs_no_gaps() {
    assert_eq!([status(vec![], &[json!({})]), status(vec![], &[json!({"public": false})])], ["clear", "incomplete"]);
    let (mut inv, d) = (common::inventory(&[json!({})]), tempdir().unwrap());
    inv.apps[0].gaps.push("x".into());
    assert_eq!(Net::new(vec![]).check(&inv.apps, "t", d.path()).unwrap().apps[0].status, "incomplete");
}

#[test]
fn a_missing_exploit_list_is_a_warning() {
    let (net, d) = (Net::new(vec![advisory("G", &[("0", "2.0.0")], "HIGH", json!({"aliases": ["CVE-2026-0001"]}))]), tempdir().unwrap());
    net.broken.lock().unwrap().push("cisa.gov");
    assert!(net.check(&common::inventory(&[json!({})]).apps, "t", d.path()).unwrap().warnings[0].contains("NOT ranked first"));
}

#[test]
fn the_same_flaw_from_two_databases_counts_once() {
    let both = |id: &str, sev: &str| advisory(id, &[("0", "2.0.0")], sev, json!({"aliases": ["CVE-2026-0001"]}));
    let a = app(&Net::new(vec![both("PYSEC-1", ""), both("GHSA-1", "HIGH")]), &[json!({})]);
    let got: Vec<_> = a.affected[0].flaws.iter().map(|f| (f.id.as_str(), f.severity.as_str())).collect();
    assert_eq!(got, [("GHSA-1", "HIGH")]);
}

#[test]
fn upgrades() {
    let row = |list: &[(&str, &str, &str)]| app(&Net::new(list.iter().map(|(i, a, b)| advisory(i, &[(a, b)], "HIGH", json!({}))).collect()), &[json!({})]).affected.remove(0);
    let r = row(&[("A", "0", "1.5.0"), ("B", "1.4.0", "3.0.0")]); // skips versions hit by other flaws
    assert_eq!((r.upgrade_to.as_deref(), r.major_jump), (Some("3.0.0"), true));
    assert_eq!(row(&[("A", "0", "2.0.0-beta.1"), ("B", "0", "2.0.0")]).upgrade_to.as_deref(), Some("2.0.0"));
    let r = row(&[("A", "0", "2.0.0"), ("B", "0", "")]);
    let p = r.partial_fix.unwrap();
    assert_eq!((r.upgrade_to, p.version.as_str(), p.flaws_left), (None, "2.0.0", 1));
    assert!(report::detail(&app(&Net::new(vec![flaw("A"), advisory("B", &[("0", "")], "HIGH", json!({}))]), &[json!({})]), false).contains("leaving 1 known"));
}

#[test]
fn the_cache_refreshes_when_the_advisory_changes() {
    let (d, calls) = (tempdir().unwrap(), std::sync::atomic::AtomicI32::new(0));
    let fetch = |_: &str, _: Option<&Value>| {
        calls.fetch_add(1, Relaxed);
        Ok(json!({"id": "G", "modified": "2"}))
    };
    for (modified, want) in [("2", 1), ("2", 1), ("3", 2)] {
        lookup::Advisories::new(d.path().into(), "o", &fetch).unwrap().load(&IndexMap::from([("G".to_string(), modified.to_string())])).unwrap();
        assert_eq!(calls.load(Relaxed), want);
    }
}

#[test]
fn cvss() {
    for (v, want) in [("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)] {
        assert_eq!(lookup::cvss3(&format!("CVSS:3.1/{v}")), Some(want));
    }
}

#[test]
fn who_uses_and_export() {
    let inv = common::inventory(&[json!({"name": "@s/lib"}), json!({"name": "@s/lib-extra"})]);
    assert_eq!(report::who_uses(&inv, "@s/lib").lines().count(), 2);
    assert_eq!(report::cyclonedx(&inv.apps[0], "t")["components"][0]["purl"], "pkg:npm/%40s/lib@1.0.0");
}

#[test]
fn version_order_and_ranges() {
    for (eco, items) in [("npm", vec!["1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-beta", "1.0.0", "1.0.1", "1.10.0"]),
        ("PyPI", vec!["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.1"])] {
        for w in items.windows(2) {
            assert!(versions::key(eco, w[0]).unwrap() < versions::key(eco, w[1]).unwrap(), "{w:?}");
        }
    }
    assert!(versions::key("PyPI", "1.0") == versions::key("PyPI", "1.0.0"));
    let gap = [json!({"introduced": "0"}), json!({"fixed": "1.0.0"}), json!({"introduced": "2.0.0"}), json!({"fixed": "2.5.0"})];
    let got = ["0.9.0", "1.0.0", "1.5.0", "2.0.0", "2.5.0"].map(|v| versions::in_range("npm", v, &gap));
    assert_eq!(got, [true, false, false, true, false].map(Some));
    let last = [json!({"introduced": "0"}), json!({"last_affected": "1.0.0"})];
    assert_eq!([versions::in_range("npm", "1.0.0", &last), versions::in_range("npm", "1.0.1", &last), versions::in_range("npm", "weird", &last)], [Some(true), Some(false), None]);
}
