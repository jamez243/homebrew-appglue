//! Small helpers: time stamps, files, running programs, web requests.
use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Something the owner must see. The text must not hold a secret.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem(pub String);

pub type Res<T> = Result<T, Problem>;

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Problem {}

macro_rules! from_error {
    ($($t:ty),*) => {$(impl From<$t> for Problem {
        fn from(e: $t) -> Self { Problem(e.to_string()) }
    })*};
}
from_error!(std::io::Error, serde_json::Error, rusqlite::Error, minijinja::Error);

pub fn fail<T>(text: impl Into<String>) -> Res<T> {
    Err(Problem(text.into()))
}

/// A pattern that is compiled once.
macro_rules! rx {
    ($text:expr) => {{
        static RX: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new($text).expect("a valid pattern"));
        &*RX
    }};
}
pub(crate) use rx;

// ---- time

pub fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, false)
}

pub fn now() -> String {
    stamp(Utc::now())
}

/// Finer than now(), so that two presses of a button differ.
pub fn moment() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false)
}

/// Reads ISO dates and times. A time without a zone counts as UTC.
pub fn parse_stamp(text: &str) -> Res<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(text) {
        return Ok(t.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M"] {
        if let Ok(t) = NaiveDateTime::parse_from_str(text, f) {
            return Ok(t.and_utc());
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Ok(d.and_hms_opt(0, 0, 0).unwrap().and_utc());
    }
    fail("a date is wrong")
}

pub fn days_old(text: &str) -> i64 {
    parse_stamp(text).map_or(0, |t| (Utc::now() - t).num_seconds().div_euclid(86400))
}

pub fn ago(text: &str) -> String {
    let Ok(t) = parse_stamp(text) else { return "at an unknown time".into() };
    let s = (Utc::now() - t).num_seconds();
    for (size, word) in [(86400, "day"), (3600, "hour"), (60, "minute")] {
        if s >= size {
            return format!("{} ago", plural(s / size, word));
        }
    }
    "just now".into()
}

pub fn plural(n: i64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

// ---- text

pub fn cut(text: &str, chars: usize) -> &str {
    text.char_indices().nth(chars).map_or(text, |(i, _)| &text[..i])
}

pub fn chars(text: &str) -> usize {
    text.chars().count()
}

/// One space between words and none at the ends.
pub fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn has_controls(text: &str) -> bool {
    text.chars().any(|c| c < ' ' || c == '\x7f')
}

pub fn dedupe(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

/// Everything but letters, digits and _.-~ is escaped.
pub fn quote(text: &str) -> String {
    const SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'_').remove(b'.').remove(b'-').remove(b'~');
    utf8_percent_encode(text, SET).to_string()
}

/// Takes sign-ins out of addresses, and line breaks and other control characters out of the text. Keeps the end.
pub fn safe_text(text: &str) -> String {
    let t = rx!(r"//[^/@\s]*@").replace_all(text, "//");
    let t = rx!(r"[\x00-\x1f]+").replace_all(&t, " ");
    let t = t.trim();
    t.chars().skip(chars(t).saturating_sub(400)).collect()
}

/// Shell-style name patterns: * ? [abc] [!abc]. Capitals do not matter.
pub fn matches_pattern(name: &str, pattern: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut out, mut i) = (String::from("(?s)^"), 0);
    while i < p.len() {
        match p[i] {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => {
                let start = i + 1 + usize::from(p.get(i + 1) == Some(&'!'));
                match p.iter().skip(start + 1).position(|&c| c == ']') {
                    Some(n) => {
                        let end = start + 1 + n;
                        out.push('[');
                        if start > i + 1 {
                            out.push('^');
                        }
                        for (k, &c) in p[start..end].iter().enumerate() {
                            if !(c == '-' && k > 0 && start + k + 1 < end) {
                                out.push_str(&regex::escape(&c.to_string()));
                            } else {
                                out.push('-');
                            }
                        }
                        out.push(']');
                        i = end;
                    }
                    None => out.push_str(r"\["),
                }
            }
            c => out.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    out.push('$');
    Regex::new(&out).is_ok_and(|r| r.is_match(&name.to_lowercase()))
}

pub fn hidden(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| matches_pattern(name, p))
}

// ---- secrets and numbers from the system

pub fn random(bytes: usize) -> Vec<u8> {
    let mut b = vec![0; bytes];
    getrandom::fill(&mut b).expect("the system gives random numbers");
    b
}

pub fn token(bytes: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    (text.len() % 2 == 0 && text.is_ascii()).then(|| (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect())?
}

pub fn digest(text: &str) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(text.as_bytes()))
}

// ---- files and folders

/// Write whole or not at all, so a crash cannot leave half a file. Some of these hold a token, so only the owner may read them.
pub fn save<T: Serialize>(path: &Path, data: &T) -> Res<()> {
    if let Some(up) = path.parent() {
        private_folder(up)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut how = std::fs::OpenOptions::new();
    how.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    let mut f = how.open(&tmp)?;
    f.write_all(serde_json::to_string_pretty(data)?.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Make a folder that only its owner can open. One that exists already is left as it is.
pub fn private_folder(path: &Path) -> Res<()> {
    let mut how = std::fs::DirBuilder::new();
    how.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut how, 0o700);
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    Ok(how.create(path)?)
}

/// None if the file is not there. A file that cannot be read is an error.
pub fn read<T: DeserializeOwned>(path: &Path) -> Res<Option<T>> {
    match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t).map(Some).map_err(|e| Problem(format!("{} cannot be read: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => fail(format!("{} cannot be read: {e}", path.display())),
    }
}

pub fn read_line_file(path: &Path) -> Res<String> {
    let t = std::fs::read_to_string(path).map_err(|e| Problem(format!("{} cannot be read: {e}", path.display())))?;
    Ok(t.trim_start_matches('\u{feff}').trim().to_string())
}

/// One spelling for separators, and no "." parts.
pub fn tidy(path: &Path) -> PathBuf {
    path.components().collect()
}

/// Follow links and "..", also when the end of the path does not exist.
pub fn resolve(path: &Path) -> PathBuf {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for c in full.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            c => {
                out.push(c);
                if let Ok(real) = out.canonicalize() {
                    out = plain(real);
                }
            }
        }
    }
    out
}

/// Windows gives real paths as \\?\C:\x, which other programs may not take.
fn plain(path: PathBuf) -> PathBuf {
    if cfg!(windows) {
        let t = path.to_string_lossy();
        if let Some(rest) = t.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}").into();
        }
        if let Some(rest) = t.strip_prefix(r"\\?\") {
            return rest.to_string().into();
        }
    }
    path
}

pub fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| ".".into())
}

pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

pub fn in_docker() -> bool {
    env("APPGLUE_DOCKER").is_some()
}

// ---- other programs

pub struct Ran {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl Ran {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

pub enum RunError {
    Slow,
    NotStarted(std::io::Error),
}

pub fn quiet(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(cmd, 0x0800_0000); // no console window
    cmd
}

/// Run a program to its end, or stop it when the time is up.
pub fn run(cmd: &mut Command, input: Option<&str>, limit: Duration) -> Result<Ran, RunError> {
    quiet(cmd).stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(RunError::NotStarted)?;
    let collect = |mut from: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = from.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        })
    };
    let out = collect(Box::new(child.stdout.take().unwrap()));
    let err = collect(Box::new(child.stderr.take().unwrap()));
    if let Some(text) = input {
        let (mut pipe, text) = (child.stdin.take().unwrap(), text.to_string());
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let (start, mut pause) = (Instant::now(), 1);
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(pause)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::Slow);
            }
        }
        pause = (pause * 2).min(50);
    };
    Ok(Ran { code, out: out.join().unwrap_or_default(), err: err.join().unwrap_or_default() })
}

/// Find a program the way a shell does.
pub fn which(name: &str) -> Option<PathBuf> {
    let ends: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat"] } else { &[""] };
    std::env::split_paths(&std::env::var_os("PATH")?).flat_map(|d| ends.iter().map(move |e| d.join(format!("{name}{e}")))).find(|p| p.is_file())
}

// ---- web requests

/// Follows no redirect: one could carry a token or a secret address to another place.
pub static WEB: LazyLock<ureq::Agent> = LazyLock::new(|| agent(true));
/// For this computer's own address, which is never behind a proxy.
pub static NEAR_WEB: LazyLock<ureq::Agent> = LazyLock::new(|| agent(false));

fn agent(proxy: bool) -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig};
    let mut c = ureq::Agent::config_builder()
        .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(format!("HomeBrew-AppGlue/{}", env!("CARGO_PKG_VERSION")));
    if !proxy {
        c = c.proxy(None);
    }
    c.build().into()
}

/// A short reason that never holds the address.
pub fn web_error(e: &ureq::Error) -> &'static str {
    match e {
        ureq::Error::Timeout(_) => "it took too long",
        ureq::Error::HostNotFound => "that server name was not found",
        ureq::Error::ConnectionFailed | ureq::Error::Io(_) => "no connection",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "its certificate was not accepted",
        ureq::Error::BadUri(_) => "the address is not valid",
        _ => "the request failed",
    }
}

// ---- messages to the person at the keyboard, or to a log when nobody is there

static LOG: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> = std::sync::OnceLock::new();

pub fn log_to(path: &Path) -> Res<()> {
    if let Some(up) = path.parent() {
        private_folder(up)?;
    }
    let _ = LOG.set(std::sync::Mutex::new(std::fs::File::create(path)?));
    Ok(())
}

pub fn say(text: &str) {
    match LOG.get() {
        Some(f) => {
            let _ = writeln!(f.lock().unwrap(), "{text}");
        }
        None => {
            let _ = writeln!(std::io::stdout(), "{text}");
        }
    }
}

pub fn warn(text: &str) {
    match LOG.get() {
        Some(_) => say(text),
        None => {
            let _ = writeln!(std::io::stderr(), "{text}");
        }
    }
}

// ---- addresses

/// The parts of an address that matter here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Address {
    pub scheme: String,
    /// In small letters, without the brackets of an IPv6 address.
    pub host: String,
    pub port: Option<u16>,
    /// Host and port as written.
    pub place: String,
    pub path: String,
}

pub fn address(url: &str) -> Address {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (place, path) = rest.split_at(end);
    let place = place.rsplit_once('@').map_or(place, |x| x.1);
    let (host, port) = match place.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((host, port)) => (host, port.strip_prefix(':').unwrap_or("")),
        None => place.split_once(':').unwrap_or((place, "")),
    };
    Address { scheme: scheme.to_lowercase(), host: host.to_lowercase(), port: port.parse().ok(), place: place.into(), path: path.into() }
}

/// Put a word in quotes for a Unix shell, if it needs them.
pub fn shell_quote(text: &str) -> String {
    if !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c)) {
        return text.into();
    }
    format!("'{}'", text.replace('\'', r#"'"'"'"#))
}

pub fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Are two secrets the same? Takes as long for a near miss as for a far one.
pub fn same(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
