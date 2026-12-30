//! Copy commits that already exist to a code home (Forgejo, GitHub, any Git server).
//!
//! Never commits, pulls, merges, forces or deletes, and never writes in the app's repo. Work goes through a temporary bare clone
//! that borrows the repo's objects, so the repo's own hooks and settings cannot run code or redirect the push.
//! The site says what to sync; this computer only accepts repos it scanned itself and homes approved here.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

use indexmap::IndexMap;
use regex::RegexSet;

use crate::config::{Config, Home};
use crate::types::{Copied, Finding, Inventory, Job};
use crate::util::{self, Problem, Ran, Res, RunError, address, cut, fail, now, plural, rx, safe_text, shell_quote};

pub const MOST: usize = 500; // findings kept per repo
/// Where an ssh repo can be public on the web.
const WEB_TWINS: [&str; 4] = ["github.com", "gitlab.com", "codeberg.org", "bitbucket.org"];

const SECRETS: [(&str, &str); 12] = [
    ("private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("Google key", r"\bAIza[A-Za-z0-9_-]{35}"),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    ("Discord webhook", r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}"),
    ("Home Assistant webhook or token", r"/api/webhook/[A-Za-z0-9_-]{16,}|\beyJhbGciOi[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
    ("AppGlue token", r"\bagc_[A-Za-z0-9_-]{30,}"),
    ("password in an address", r#"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'"<>{}$]{1,80}:[^\s/@'"<>{}$%]{4,}@[\w.-]+"#),
];
static ANY_SECRET: LazyLock<RegexSet> = LazyLock::new(|| RegexSet::new(SECRETS.map(|s| s.1)).expect("valid patterns"));

/// May a repo have this name? Dots in a row and some endings mean something else to Git servers.
pub fn good_name(name: &str) -> bool {
    let low = name.to_lowercase();
    rx!(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z").is_match(name) && !name.contains("..") && ![".git", ".lock", ".wiki"].iter().any(|e| low.ends_with(e))
}

/// The kind of secret on this line, if it seems to hold one.
pub fn secret_in(line: &str) -> Option<&'static str> {
    if let Some(n) = ANY_SECRET.matches(line).iter().next() {
        return Some(SECRETS[n].0);
    }
    if util::chars(line) >= 2000 {
        return None;
    }
    let assigned = rx!(r#"(?i)(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|credential)s?['"]?\s*(?::|=|=>|:=)\s*['"]([^'"\s]{8,200})['"]"#);
    let harmless = rx!(r"(?i)example|changeme|change[_-]me|your[_-]|placeholder|dummy|redacted|\bfake|\bxxx|^test|process\.env|environ|[${}<>()\[\]]|^\*+$|^\.+$|^x+$");
    assigned.captures_iter(line).any(|m| !harmless.is_match(&m[1])).then_some("password or key")
}

/// Does a file of this name usually hold secrets?
pub fn secret_file(path: &str) -> bool {
    let low = path.to_lowercase();
    let name = low.rsplit('/').next().unwrap_or("");
    if let Some(rest) = name.strip_prefix(".env") {
        return rest.is_empty() || rest.starts_with('.') && ![".example", ".sample", ".template", ".dist"].contains(&rest);
    }
    rx!(r"^(?:id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:pem|key|pfx|p12|jks|keystore|kdbx)|\.netrc|\.git-credentials|\.pgpass)$").is_match(name)
}

pub fn no_repo(said: &str) -> bool {
    rx!(r"(?i)not found|cannot find|does not exist|could not be found|does not appear to be a git repository").is_match(said)
}

/// A git command that listens to no one else's settings from the environment.
fn plain_git() -> Command {
    let mut c = Command::new("git");
    for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().to_uppercase().starts_with("GIT_")) {
        c.env_remove(k);
    }
    c
}

#[derive(Default)]
pub struct Git<'a> {
    pub cwd: Option<&'a Path>,
    pub home: Option<&'a Home>,
    pub anonymous: bool,
    pub seconds: u64,
    pub input: Option<&'a str>,
}

impl Git<'_> {
    pub fn run(&self, args: &[&str]) -> Res<Ran> {
        let mut c = plain_git();
        c.env("GIT_TERMINAL_PROMPT", "0").env("GCM_INTERACTIVE", "never").env("GIT_OPTIONAL_LOCKS", "0").env("LC_ALL", "C");
        c.args(["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "http.followRedirects=false"]);
        if self.anonymous {
            c.args(["-c", "credential.helper="]);
        }
        if let Some(h) = self.home {
            c.env("GIT_ALLOW_PROTOCOL", address(&h.url).scheme); // no redirect to another kind of transport
            if let (Some(key), Some(hosts)) = (&h.key_file, &h.known_hosts_file) {
                // ssh gives % a meaning in file names, and splits a list of files at spaces
                let q = |p: &str| p.replace('\\', "/").replace('%', "%%");
                c.env("GIT_SSH_COMMAND", format!(
                    "ssh -F /dev/null -i {} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -o {}",
                    shell_quote(&q(key)), shell_quote(&format!("UserKnownHostsFile=\"{}\"", q(hosts)))
                ));
            }
        }
        if let Some(d) = self.cwd {
            c.current_dir(d);
        }
        util::run(c.args(args), self.input, Duration::from_secs(if self.seconds > 0 { self.seconds } else { 120 })).map_err(|e| {
            Problem(match e {
                RunError::Slow => "Git took too long and was stopped.".into(),
                RunError::NotStarted(_) => "Git is not installed, or could not start.".into(),
            })
        })
    }
}

fn must(r: Ran, what: &str) -> Res<String> {
    if r.ok() {
        return Ok(r.out);
    }
    let said = safe_text(&r.err);
    fail(format!("{what}: {}", if said.is_empty() { "git gave no reason" } else { &said }))
}

type Refs = BTreeMap<String, String>;

fn refs(text: &str) -> Refs {
    let split = |l: &str| l.replace('\t', " ").split_once(' ').map(|(oid, name)| (name.to_string(), oid.to_string()));
    let ours = |n: &str| (n.starts_with("refs/heads/") || n.starts_with("refs/tags/")) && !n.ends_with("^{}");
    text.lines().filter_map(split).filter(|x| ours(&x.0)).collect()
}

fn remote_refs(home: &Home, address: &str, name: &str) -> Res<Refs> {
    let r = Git { home: Some(home), ..Git::default() }.run(&["ls-remote", "--heads", "--tags", address])?;
    if r.ok() {
        return Ok(refs(&r.out));
    }
    if !no_repo(&r.err) {
        return fail(format!("Could not reach {}: {}", home.label, safe_text(&r.err)));
    }
    if home.creates_repos {
        return Ok(Refs::new());
    }
    fail(format!("There is no repo called {name} there yet. Create an empty private one, then sync again."))
}

/// Can anyone read it without signing in? Cannot be told for an ssh server that is not a well-known site.
fn is_public(url: &str) -> Res<bool> {
    let at = address(url);
    let web = match at.scheme.as_str() {
        "ssh" if WEB_TWINS.contains(&at.host.as_str()) => format!("https://{}{}", at.host, at.path),
        "https" => url.to_string(),
        _ => return Ok(false),
    };
    let home = Home { url: web.clone(), ..Home::default() };
    Ok(Git { home: Some(&home), anonymous: true, ..Git::default() }.run(&["ls-remote", &web])?.ok())
}

/// One line per commit: those to look at, then those to leave out.
fn commit_list(new: &BTreeSet<&String>, known: &[&str]) -> String {
    new.iter().map(|o| format!("{o}\n")).chain(known.iter().map(|o| format!("^{o}\n"))).collect()
}

/// Look at every line the new commits add. Returns places, never values.
fn secrets_in(bare: &Path, wanted: &str) -> Res<Vec<Finding>> {
    let unread = || Problem("The secret check could not read the history, so nothing was sent.".into());
    let mut c = plain_git();
    c.current_dir(bare).args([
        "-c", "core.quotePath=false", "-c", "core.attributesFile=", "log", "--stdin", "--format=%x00%H", "-p", "-U0", "--diff-merges=first-parent",
        "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/",
    ]);
    let mut p = util::quiet(&mut c).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| unread())?;
    let (mut to, wanted) = (p.stdin.take().unwrap(), wanted.to_string());
    let feeder = std::thread::spawn(move || to.write_all(wanted.as_bytes()));

    let mut found: IndexMap<(String, i64, &str), String> = IndexMap::new();
    let (mut commit, mut path) = (String::new(), String::new());
    let (mut line_no, mut added, mut removed) = (0_i64, 0_i64, 0_i64);
    let mut note = |commit: &str, path: &str, line: i64, kind: &'static str| {
        if found.len() < MOST {
            found.entry((path.into(), line, kind)).or_insert_with(|| cut(commit, 12).into());
        }
    };
    let mut out = BufReader::new(p.stdout.take().unwrap());
    let mut raw = vec![];
    loop {
        raw.clear();
        if out.read_until(b'\n', &mut raw).map_err(|_| unread())? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end_matches(['\r', '\n']);
        if added > 0 || removed > 0 {
            // Inside a hunk, so nothing here can pass for a header.
            if line.starts_with('-') {
                removed -= 1;
            } else if let Some(text) = line.strip_prefix('+') {
                if let Some(kind) = secret_in(text) {
                    note(&commit, &path, line_no, kind);
                }
                line_no += 1;
                added -= 1;
            }
        } else if let Some(id) = line.strip_prefix('\0') {
            commit = id.into();
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            // "a/x b/x": both halves are the same without renames.
            path = rest.get(rest.len() / 2 + 1..).unwrap_or("").trim_matches('"').get(2..).unwrap_or("").into();
        } else if line.starts_with("new file mode") && secret_file(&path) {
            note(&commit, &path, 0, "file that usually holds secrets");
        } else if let Some(m) = rx!(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@").captures(line) {
            let n = |i: usize| m.get(i).map_or(1, |x| x.as_str().parse().unwrap_or(1));
            (removed, line_no, added) = (n(1), n(2), n(3));
        }
    }
    let _ = feeder.join();
    if !p.wait().map_err(|_| unread())?.success() {
        return Err(unread());
    }
    let clean = |p: &str| cut(&rx!(r"[\x00-\x1f]").replace_all(p, "?"), 500).to_string();
    Ok(found.into_iter().map(|((path, line, kind), commit)| Finding { commit, path: clean(&path), line, kind: kind.into() }).collect())
}

/// What one sync brought: words for the owner, and places that may hold secrets.
fn copy(repo: &str, home: &Home, name: &str, allowed: &[String], head: &mut Option<String>) -> Res<(String, Vec<Finding>)> {
    let url = format!("{}/{name}.git", home.url.trim_end_matches('/'));
    let plain = Git::default();
    let common = must(plain.run(&["-C", repo, "rev-parse", "--path-format=absolute", "--git-common-dir"])?, "Git could not read the repo")?;
    *head = Some(plain.run(&["-C", repo, "rev-parse", "-q", "--verify", "HEAD"])?.out.trim().to_string()).filter(|h| !h.is_empty());
    let tmp = tempfile::Builder::new().prefix("appglue-").tempdir()?;
    let bare = tmp.path().join("copy.git");
    let clone = ["clone", "-q", "--bare", "--shared", "--template=", "--", common.trim(), &bare.to_string_lossy()];
    must(Git { seconds: 900, ..Git::default() }.run(&clone)?, "Git could not read the repo")?;
    let here = Git { cwd: Some(&bare), ..Git::default() };
    let local = refs(&must(here.run(&["show-ref"])?, "This repo has no commits yet")?);
    if local.is_empty() {
        return fail("This repo has no commits yet.");
    }
    if here.run(&["grep", "-qE", "filter=lfs", "HEAD", "--", ":(glob)**/.gitattributes"])?.ok() {
        return fail("This repo uses Git LFS, which AppGlue cannot copy yet. Its large files would be missing.");
    }
    if is_public(&url)? {
        return fail("That repo is public. Make it private first, or push to it yourself.");
    }
    let theirs = remote_refs(home, &url, name)?;
    let same = |theirs: &Refs| local.iter().all(|(r, o)| theirs.get(r) == Some(o));
    if same(&theirs) {
        return Ok(("Already up to date".into(), vec![]));
    }
    let ask: String = theirs.values().collect::<BTreeSet<_>>().iter().map(|o| format!("{o}\n")).collect();
    let have = Git { cwd: Some(&bare), input: Some(&ask), ..Git::default() }.run(&["cat-file", "--batch-check=%(objectname) %(objecttype)"])?.out;
    let known: Vec<&str> = have.lines().filter(|l| !l.ends_with("missing")).filter_map(|l| l.split_whitespace().next()).collect();
    let wanted = commit_list(&local.values().collect(), &known);
    let allowed: HashSet<&String> = allowed.iter().collect();
    let findings: Vec<Finding> = secrets_in(&bare, &wanted)?.into_iter().filter(|f| !allowed.contains(&f.place())).collect();
    if !findings.is_empty() {
        return Ok(("Nothing was sent: the new commits may hold secrets.".into(), findings));
    }
    let count = must(Git { cwd: Some(&bare), input: Some(&wanted), ..Git::default() }.run(&["rev-list", "--count", "--stdin"])?, "Git could not count the commits")?;
    let push = || {
        let args = ["push", "--no-verify", "--atomic", "--porcelain", &url, "refs/heads/*:refs/heads/*", "refs/tags/*:refs/tags/*"];
        Git { cwd: Some(&bare), home: Some(home), seconds: 3600, ..Git::default() }.run(&args)
    };
    let mut r = push()?;
    if !r.ok() && home.creates_repos && theirs.is_empty() && rx!(r"(?i)unable to access repository path").is_match(&r.err) {
        std::thread::sleep(Duration::from_secs(2)); // Forgejo can make the repo and still fail the push that asked for it
        r = push()?;
    }
    if !r.ok() {
        if rx!(r"non-fast-forward|fetch first|already exists|stale info").is_match(&format!("{}{}", r.out, r.err)) {
            return fail(format!(
                "{} has commits or tags that differ from this computer. Nothing was overwritten; merge them yourself, then sync again.",
                home.label
            ));
        }
        return fail(format!("{} refused the push: {}", home.label, safe_text(&r.err)));
    }
    if !same(&remote_refs(home, &url, name)?) {
        return fail("The push went through, but the copy does not match this computer.");
    }
    Ok((format!("Sent {}", plural(count.trim().parse().unwrap_or(0), "commit")), vec![]))
}

pub fn sync_one(repo: &str, home: &Home, name: &str, allowed: &[String]) -> Copied {
    let mut head = None;
    let got = copy(repo, home, name, allowed, &mut head);
    let (ok, text, findings) = match got {
        Ok((text, findings)) => (findings.is_empty(), text, findings),
        Err(e) => (false, e.0, vec![]),
    };
    Copied { ok, text, head, findings, ..Copied::default() }
}

/// Do what the site asked, after checking every part of it against this computer.
pub fn run(cfg: &Config, inv: &Inventory, jobs: &[&Job], say: &dyn Fn(&str)) -> Vec<Copied> {
    let mine: HashSet<&String> = inv.apps.iter().flat_map(|a| &a.repos).map(|r| &r.path).collect();
    let no = |text: String| Copied { text, ..Copied::default() };
    let mut out = vec![];
    for j in jobs {
        for key in &j.homes {
            let r = match cfg.homes.get(key) {
                _ if !mine.contains(&j.repo) => no("This PC's last scan does not have that repo.".into()),
                None => no(format!("This computer has not approved a code home called {key}.")),
                Some(_) if !good_name(&j.name) => no("That repo name is not allowed.".into()),
                Some(home) => sync_one(&j.repo, home, &j.name, &j.allowed),
            };
            say(&format!("{} -> {key}: {}", j.repo, r.text));
            out.push(Copied { repo: j.repo.clone(), home: key.clone(), asked: j.asked.clone(), at: now(), ..r });
        }
    }
    out
}
