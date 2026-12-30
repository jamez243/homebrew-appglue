//! Copying commits to a second place.
mod common;
use std::path::{Path, PathBuf};
use std::process::Command;

use appglue::config::{Config, Home};
use appglue::sync::{run, sync_one};
use appglue::types::{App, Copied, Finding, Inventory, Job, Repo};
use common::write;
use tempfile::{TempDir, tempdir};

fn key() -> String {
    format!("ghp_{}", "a1B2".repeat(10)) // built here so that no scanner takes this file for a leak
}

fn sh(cwd: &Path, args: &[&str]) -> String {
    let set = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false"];
    let r = Command::new("git").args(set).args(args).current_dir(cwd).output().unwrap();
    assert!(r.status.success(), "{args:?}: {}", String::from_utf8_lossy(&r.stderr));
    String::from_utf8_lossy(&r.stdout).trim().to_string()
}

struct Rig {
    top: TempDir,
    home: Home,
}

fn uri(p: &Path) -> String {
    format!("file:///{}", p.to_string_lossy().replace('\\', "/").trim_start_matches('/'))
}

impl Rig {
    fn new() -> Rig {
        let top = tempdir().unwrap();
        let r = Rig { home: Home { label: "Home".into(), url: uri(&top.path().join("there")), ..Home::default() }, top };
        std::fs::create_dir(r.repo()).unwrap();
        sh(&r.repo(), &["init", "-q", "-b", "main"]);
        r.remote("app");
        r
    }

    fn at(&self, name: &str) -> PathBuf {
        self.top.path().join(name)
    }

    fn repo(&self) -> PathBuf {
        self.at("work")
    }

    fn remote(&self, name: &str) {
        sh(self.top.path(), &["init", "-q", "--bare", "-b", "main", &self.at(&format!("there/{name}.git")).to_string_lossy()]);
    }

    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (n, t) in files {
            write(&self.repo(), n, t);
        }
        sh(&self.repo(), &["add", "-Af"]);
        sh(&self.repo(), &["commit", "-q", "--allow-empty", "--no-verify", "-m", "c"]);
        sh(&self.repo(), &["rev-parse", "HEAD"])
    }

    fn go(&self, allowed: &[String]) -> Copied {
        sync_one(&self.repo().to_string_lossy(), &self.home, "app", allowed)
    }

    fn far(&self, args: &[&str]) -> String {
        sh(&self.at("there/app.git"), args)
    }
}

#[test]
fn copies_all_branches_and_tags_then_does_nothing() {
    let r = Rig::new();
    r.commit(&[("a.txt", "1")]);
    sh(&r.repo(), &["branch", "side"]);
    let tip = r.commit(&[("b.txt", "2")]);
    sh(&r.repo(), &["tag", "-a", "v1", "-m", "v1"]);
    write(&r.repo(), "loose.txt", "not committed");
    let look = || sh(&r.repo(), &["status", "--porcelain"]) + &std::fs::read_to_string(r.repo().join(".git/config")).unwrap();
    let before = look();
    let got = r.go(&[]);
    assert_eq!((got.ok, got.text.as_str(), got.head.as_ref()), (true, "Sent 2 commits", Some(&tip)));
    assert_eq!((r.far(&["rev-parse", "main"]), r.far(&["for-each-ref"]).lines().count()), (tip, 3));
    assert!(!r.far(&["ls-tree", "-r", "--name-only", "main"]).contains("loose.txt"));
    assert_eq!((r.go(&[]).text.as_str(), look()), ("Already up to date", before));
}

#[cfg(unix)]
#[test]
fn repo_hooks_and_settings_cannot_run_or_redirect() {
    use std::os::unix::fs::PermissionsExt;
    let r = Rig::new();
    let (tip, mark) = (r.commit(&[("a.txt", "1")]), r.at("ran"));
    for hook in ["pre-push", "reference-transaction", "post-checkout"] {
        let f = write(&r.repo(), &format!(".git/hooks/{hook}"), format!("#!/bin/sh\necho x > '{}'\n", mark.display()));
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    r.remote("evil");
    sh(&r.repo(), &["config", &format!("url.{}/evil.git.insteadOf", r.home.url), &format!("{}/app.git", r.home.url)]);
    sh(&r.repo(), &["config", "core.sshCommand", &format!("touch '{}'", mark.display())]);
    assert!(r.go(&[]).ok && !mark.exists());
    assert_eq!((r.far(&["rev-parse", "main"]), sh(&r.at("there/evil.git"), &["for-each-ref"])), (tip, String::new()));
}

#[test]
fn never_overwrites_work_that_is_only_there() {
    let r = Rig::new();
    r.commit(&[("a.txt", "1")]);
    r.go(&[]);
    let other = r.at("other");
    sh(r.top.path(), &["clone", "-q", &format!("{}/app.git", r.home.url), &other.to_string_lossy()]);
    write(&other, "x", "x");
    sh(&other, &["add", "."]);
    sh(&other, &["commit", "-qm", "theirs"]);
    sh(&other, &["push", "-q", "origin", "main"]);
    let theirs = r.far(&["rev-parse", "main"]);
    r.commit(&[("b.txt", "2")]);
    sh(&r.repo(), &["branch", "extra"]);
    let got = r.go(&[]);
    assert!(!got.ok && got.text.contains("Nothing was overwritten"), "{}", got.text);
    assert_eq!((r.far(&["rev-parse", "main"]), r.far(&["branch", "--list", "extra"])), (theirs, String::new())); // all or nothing
}

#[test]
fn a_secret_stops_the_push_and_is_never_repeated() {
    let r = Rig::new();
    r.commit(&[("ok.py", "x = 1\n")]);
    let bad = r.commit(&[("dir/my file.py", &format!("a\nb\nkey = '{}'\n", key()))]);
    r.commit(&[("dir/my file.py", "a\nb\n")]); // deleted later, still in the history
    let got = r.go(&[]);
    assert_eq!(got.findings, [Finding { commit: bad[..12].into(), path: "dir/my file.py".into(), line: 3, kind: "GitHub token".into() }]);
    assert!(!got.ok && !format!("{got:?}").contains(&key()) && r.far(&["for-each-ref"]).is_empty());
    assert!(r.go(&got.findings.iter().map(Finding::place).collect::<Vec<_>>()).ok);
    r.commit(&[("new.py", &format!("key = '{}'\n", key()))]); // allowing one place does not allow the next
    assert_eq!(r.go(&[]).findings.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["new.py"]);
}

#[test]
fn what_counts_as_a_secret() {
    let r = Rig::new();
    let (pem, db, plus) = (format!("-----BEGIN {}-----", "OPENSSH PRIVATE KEY"), format!("postgres://bob:{}\nhttps://example.com/a:b@c\n", "hunter22@db/x"), format!("++ b/fake.txt\n{}", key()));
    r.commit(&[(".env", "A=1"), ("web/.env.local", "A=1"), (".env.example", "A="), ("id_ed25519", "x"), ("cert.pem", "x"), ("a.txt", &pem),
        ("b.py", "password = 'correcthorse9'"), ("c.py", "password = 'changeme-now'\ntoken = os.environ['TOKEN_NAME_X']\nprint('password: ', x)\n"),
        ("d.txt", &db), ("e.txt", &plus), ("f.md", "tokenizer = 'something-long'\n")]);
    let mut got: Vec<_> = r.go(&[]).findings.into_iter().map(|f| (f.path, f.line)).collect();
    got.sort();
    let want = [(".env", 0), ("a.txt", 1), ("b.py", 1), ("cert.pem", 0), ("d.txt", 1), ("e.txt", 2), ("id_ed25519", 0), ("web/.env.local", 0)];
    assert_eq!(got, want.map(|(p, l)| (p.to_string(), l)));
}

#[test]
fn a_secret_added_in_a_merge_is_seen() {
    let r = Rig::new();
    r.commit(&[("a", "1")]);
    sh(&r.repo(), &["checkout", "-qb", "side"]);
    r.commit(&[("b", "1")]);
    sh(&r.repo(), &["checkout", "-q", "main"]);
    r.commit(&[("c", "1")]);
    sh(&r.repo(), &["merge", "-q", "--no-commit", "side"]);
    r.commit(&[("m.txt", &key())]);
    assert_eq!(r.go(&[]).findings[0].path, "m.txt");
}

#[test]
fn clear_words_for_repos_that_cannot_be_copied() {
    let r = Rig::new();
    assert!(r.go(&[]).text.contains("no commits yet"));
    r.commit(&[("a", "1")]);
    assert!(sync_one(&r.repo().to_string_lossy(), &r.home, "missing", &[]).text.contains("Create an empty private one"));
    r.commit(&[("sub/.gitattributes", "*.bin filter=lfs\n")]);
    assert!(r.go(&[]).text.contains("Git LFS"));
    assert!(!sync_one(&r.at("nowhere").to_string_lossy(), &r.home, "app", &[]).ok);
}

#[test]
fn a_worktree_copies_the_whole_repo() {
    let r = Rig::new();
    r.commit(&[("a", "1")]);
    let tree = r.at("tree").to_string_lossy().into_owned();
    sh(&r.repo(), &["worktree", "add", "-q", "-b", "tree", &tree]);
    assert!(sync_one(&tree, &r.home, "app", &[]).ok);
    assert_eq!(r.far(&["branch"]).lines().count(), 2);
}

#[test]
fn the_site_can_only_ask_for_known_repos_homes_and_plain_names() {
    let r = Rig::new();
    r.commit(&[("a", "1")]);
    let path = r.repo().to_string_lossy().into_owned();
    let cfg = Config { homes: [("home".to_string(), r.home.clone())].into(), ..Config::default() };
    let inv = Inventory { apps: vec![App { repos: vec![Repo { path: path.clone(), ..Repo::default() }], ..App::default() }], ..Inventory::default() };
    let good = Job { repo: path, name: "app".into(), homes: vec!["home".into()], asked: Some("t".into()), ..Job::default() };
    let go = |j: &Job| run(&cfg, &inv, &[j], &|_| {}).remove(0);
    assert!(!go(&Job { repo: r.at("there").to_string_lossy().into_owned(), ..good.clone() }).ok);
    assert!(!go(&Job { homes: vec!["https://evil.example".into()], ..good.clone() }).ok);
    for name in ["../x", "--upload-pack=x", "a/b", "", "x.git"] {
        assert!(!go(&Job { name: name.into(), ..good.clone() }).ok, "{name}");
    }
    assert_eq!(r.far(&["for-each-ref"]), "");
    let got = go(&good);
    assert_eq!((got.ok, got.asked.as_deref()), (true, Some("t")));
}
