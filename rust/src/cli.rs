//! The commands.
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::de::DeserializeOwned;

use crate::config::{self, Config, is_full};
use crate::helper::{self, Approved, Far, Helper, Link, Site};
use crate::inventory::NO_ROOT;
use crate::schedule::{self, Kind, MINUTES};
use crate::store::Store;
use crate::types::{Findings, Inventory};
use crate::util::{self, Problem, Res, fail, rx, save, say, warn};
use crate::{inventory, lookup, report, web};

const NO_LINK: &str = "Connect this computer to a site first: appglue helper connect https://your-site";

/// What are my apps made of, and is any of it unsafe?
#[derive(Parser)]
#[command(name = "appglue", version)]
struct Cli {
    /// Settings file; default: appglue.toml here or in the data folder, if there is one
    #[arg(long, global = true)]
    config: Option<String>,
    /// Data folder; default: the usual place for app data on this system
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the site, and scan the apps on this computer
    Start {
        #[command(flatten)]
        at: At,
        /// Start by itself when you sign in to this computer, or stop doing so
        #[arg(long)]
        at_login: Option<Switch>,
    },
    /// Run only the site; other computers send their scans
    Portal {
        #[command(flatten)]
        at: At,
    },
    /// Connect this computer to a site on another one
    Helper {
        #[command(subcommand)]
        what: HelperCmd,
    },
    /// Allow new folders and code homes that the site asks for
    Approve,
    /// Fetch settings from the site and do what it asks; scans only if the settings changed
    Sync,
    /// Scan now, send it and run the daily syncs, writing to collect.log in the data folder
    Collect,
    /// Scan, then check
    Run,
    /// List what the apps are made of (offline)
    Scan,
    /// Match the last scan against vulnerability data
    Check,
    /// Show the last results
    Summary,
    /// Show one app in detail
    Show {
        app: String,
        /// Include low-priority packages
        #[arg(long)]
        all: bool,
    },
    /// Which apps contain a package?
    WhoUses { package: String },
    /// Write a CycloneDX file for one app
    Export { app: String, file: PathBuf },
    /// Send the last scan to a portal
    Push {
        /// Portal address; default comes from [portal] in the config
        #[arg(long)]
        url: Option<String>,
    },
    /// On the portal's computer: create a collector token and print it
    NewToken { name: String },
    /// Ask a running site on this computer if it is well, for Docker
    Health {
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
}

#[derive(Args)]
struct At {
    /// 0.0.0.0 lets other computers in; do that only behind https or on a network you trust
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 8787)]
    port: u16,
    /// Forget the password and sign everyone out
    #[arg(long)]
    reset_password: bool,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Switch {
    On,
    Off,
}

#[derive(Subcommand)]
enum HelperCmd {
    /// Save the site's address and a token
    Connect { url: String },
    /// Visit the site by itself, every few minutes
    Install {
        /// Minutes between visits
        #[arg(long, default_value_t = MINUTES, value_parser = clap::value_parser!(u32).range(5..=1440))]
        every: u32,
    },
    /// Stop doing that
    Remove,
    /// One visit, as the schedule does it; writes to helper.log
    Run {
        #[arg(long, default_value_t = MINUTES)]
        every: u32,
    },
}

fn load<T: DeserializeOwned>(path: &Path, hint: &str) -> Res<T> {
    util::read(path)?.ok_or_else(|| Problem(format!("{} is missing. Run '{hint}' first.", path.display())))
}

fn pick<T>(items: Vec<T>, name: &str, called: impl Fn(&T) -> &str) -> Res<T> {
    let want = name.to_lowercase();
    let (same, near): (Vec<T>, Vec<T>) = items.into_iter().filter(|x| called(x).to_lowercase().contains(&want)).partition(|x| called(x).to_lowercase() == want);
    let mut hits = if same.is_empty() { near } else { same };
    match (hits.pop(), hits.is_empty()) {
        (Some(hit), true) => Ok(hit),
        (None, _) => fail(format!("'{name}' matches no app")),
        (Some(last), _) => fail(format!("'{name}' matches {}, {}", hits.iter().map(&called).collect::<Vec<_>>().join(", "), called(&last))),
    }
}

fn step(text: &str) {
    warn(&format!("  {text}"));
}

fn link(cfg: &Config, url: Option<&str>) -> Res<Far> {
    helper::check_link(cfg, url)?.ok_or(Problem(NO_LINK.into()))
}

/// One round with the site. Returns an exit code.
fn visit(cfg: &Config, wait: u64, scan: bool, daily: bool, every: Option<u32>) -> i32 {
    let work = || -> Res<i32> {
        let Some(_lock) = helper::alone(&cfg.data_dir, wait)? else {
            say("Another AppGlue helper is at work.");
            return Ok(0);
        };
        Helper { cfg, site: &link(cfg, None)?, say: &step, every: every.map(i64::from) }.visit(scan, daily)
    };
    work().unwrap_or_else(|e| {
        warn(&format!("FAILED: {e}"));
        2
    })
}

/// A scan now, whatever the time of the last one. Tries again for a while: the network may not be up yet.
fn collect(cfg: &Config) -> i32 {
    link(cfg, None).map_or_else(
        |e| {
            warn(&e.0);
            1
        },
        |_| {
            for wait in [30, 120, 300] {
                let code = visit(cfg, 600, true, false, None);
                if code != 2 {
                    return code;
                }
                std::thread::sleep(Duration::from_secs(wait));
            }
            visit(cfg, 600, true, false, None)
        },
    )
}

/// For scheduled runs: no window is open, so everything goes to a log.
fn logged(cfg: &Config, name: &str) -> Res<()> {
    util::log_to(&cfg.data_dir.join(name))?;
    say(&chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false));
    Ok(())
}

fn yes(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut said = String::new();
    // Nothing at all means that nobody is at the keyboard.
    std::io::stdin().read_line(&mut said).is_ok() && ["y", "yes"].contains(&said.trim().to_lowercase().as_str())
}

/// The owner, sitting at this computer, allows what the site asked for.
fn approve(cfg: &Config) -> Res<i32> {
    let far = link(cfg, None)?;
    let Some(_lock) = helper::alone(&cfg.data_dir, 60)? else {
        return fail("Another AppGlue helper is at work. Try again in a minute.");
    };
    let h = Helper { cfg, site: &far, say: &step, every: None };
    let (doc, _) = h.get()?;
    let (_, roots, homes) = helper::apply(cfg, &doc, &Approved::load(cfg)?, false);
    if roots.is_empty() && homes.is_empty() {
        say("Nothing is waiting for approval.");
        return Ok(0);
    }
    for path in &roots {
        if yes(&format!("\nThe site asks to scan this folder:\n  {path}\nIt will learn package names and folder paths there, not your code. Allow it?")) {
            let mut got = Approved::load(cfg)?;
            got.roots.push(path.clone());
            got.save(cfg)?;
        }
    }
    let mut keyed = false;
    for key in &homes {
        let home = &doc.homes[key];
        let (ssh, mut line) = (home.url.starts_with("ssh:"), String::new());
        say(&format!("\nThe site asks to send code from this computer to {}:\n  {}", home.label, home.url));
        if ssh {
            match helper::server_key(&home.url) {
                Ok((l, seen)) => {
                    line = l;
                    say(&format!("  The server's key is {seen}"));
                }
                Err(e) => {
                    say(&format!("  Skipped. {e}"));
                    continue;
                }
            }
        }
        if yes("Is this your own server, and may your code go there?") {
            helper::approve_home(cfg, key, home, &line)?;
            keyed |= ssh;
        }
    }
    if keyed {
        say(&format!("\nAdd this key to your account on that server, then press Test on the site:\n{}", helper::own_key(&cfg.data_dir)?.1));
    }
    h.visit(false, false)
}

/// Remember the site's address and this computer's token.
fn connect(cfg: &Config, url: &str) -> Res<()> {
    if !rx!(r"^https?://[^\s/@]+(/[^\s@]*)?\z").is_match(url) {
        return fail("Give the address of the site, such as https://appglue.example.lan");
    }
    let token = if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Paste the token from the site (it stays hidden): ")?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    };
    let far = Far { url: url.trim_end_matches('/').into(), token: token.trim().into() };
    far.fetch().map_err(|e| Problem(format!("That did not work: {e}")))?;
    let file = cfg.data_dir.join("link.json");
    save(&file, &Link { url: far.url.clone(), token: far.token })?;
    say(&format!("Connected to {}.", far.url));
    Ok(())
}

fn scan(cfg: Config, file: &Path) -> Res<()> {
    let cfg = helper::saved(cfg)?;
    if cfg.roots.is_empty() {
        return fail("No folders to scan. Add them on the site, or as [[roots]] in appglue.toml.");
    }
    let inv = inventory::build(&cfg, &step, None);
    save(file, &inv)?;
    let packages: usize = inv.apps.iter().map(|a| a.packages.len()).sum();
    say(&format!("Found {} apps and {packages} package entries; passed over {} folders (listed in {}).", inv.apps.len(), inv.passed_over.len(), file.display()));
    for w in &inv.config_warnings {
        say(&format!("WARNING: {w}"));
    }
    for p in inv.passed_over.iter().filter(|p| p.reason == NO_ROOT) {
        say(&format!("WARNING: {}: {}", p.path, p.reason));
    }
    Ok(())
}

fn check(cfg: &Config, from: &Path, to: &Path) -> Res<i32> {
    let inv: Inventory = load(from, "appglue scan")?;
    let look = lookup::Check { data_dir: &cfg.data_dir, at: &cfg.lookup, rules: lookup::Rules::default(), fetch: &lookup::http_json, say: &step };
    match look.run(&inv.apps, &inv.scanned_at) {
        Ok(found) => {
            save(to, &found)?;
            say(&report::summary(&found));
            Ok(0)
        }
        Err(e) => {
            warn(&format!("CHECK FAILED, nothing was updated: {e}"));
            Ok(2)
        }
    }
}

fn health(port: u16) -> Res<i32> {
    let mut s = std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(4))?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut said = String::new();
    s.read_to_string(&mut said)?;
    if said.starts_with("HTTP/1.1 200 ") { Ok(0) } else { fail("The site is not well.") }
}

fn go(cli: Cli, quiet: bool) -> Res<i32> {
    if let Cmd::Health { port } = cli.cmd {
        return health(port);
    }
    let file = config::find(cli.config.as_deref());
    let mut cfg = config::load(file.as_deref())
        .map_err(|e| Problem(format!("Cannot use {}: {e}. See appglue.example.toml.", file.as_deref().unwrap_or(Path::new("appglue.toml")).display())))?;
    if let Some(d) = &cli.data {
        cfg.data_dir = std::path::absolute(d)?;
    }
    let (inv_file, find_file) = (cfg.data_dir.join("inventory.json"), cfg.data_dir.join("findings.json"));
    // For the scheduled command, which starts in another folder.
    let same = || -> Res<Vec<String>> {
        let full = |p: &Path| std::path::absolute(p).map(|p| p.to_string_lossy().into_owned());
        let mut out = vec!["--data".into(), full(&cfg.data_dir)?];
        if let Some(f) = &file {
            out.extend(["--config".into(), full(f)?]);
        }
        debug_assert!(is_full(&out[1]));
        Ok(out)
    };
    let with = |more: &[&str]| -> Res<Vec<String>> { Ok(same()?.into_iter().chain(more.iter().map(|m| m.to_string())).collect()) };
    match cli.cmd {
        Cmd::Health { .. } => {}
        Cmd::Collect => {
            logged(&cfg, "collect.log")?;
            return Ok(collect(&cfg));
        }
        Cmd::Sync => {
            link(&cfg, None)?;
            return Ok(visit(&cfg, 0, false, false, None));
        }
        Cmd::Approve => return approve(&cfg),
        Cmd::Helper { what: HelperCmd::Connect { url } } => connect(&cfg, &url)?,
        Cmd::Helper { what: HelperCmd::Run { every } } => {
            logged(&cfg, "helper.log")?;
            return Ok(visit(&cfg, 0, false, true, Some(every)));
        }
        Cmd::Helper { what: HelperCmd::Install { every } } => {
            link(&cfg, None)?;
            let at = schedule::install(Kind::Helper(every), &with(&["helper", "run", "--every", &every.to_string()])?)?;
            say(&format!("The helper now runs every {every} minutes. Set up in {at}."));
        }
        Cmd::Helper { what: HelperCmd::Remove } => {
            schedule::remove(Kind::Helper(MINUTES))?;
            say("The helper no longer runs by itself.");
        }
        Cmd::NewToken { name } => say(&Store::open(&cfg.data_dir.join("portal.db"))?.new_token(&name, None)?),
        Cmd::Start { at_login: Some(Switch::Off), .. } => {
            schedule::remove(Kind::Start)?;
            say("AppGlue no longer starts by itself.");
        }
        Cmd::Start { at_login: Some(Switch::On), at } => {
            if !Store::open(&cfg.data_dir.join("portal.db"))?.has_password() {
                return fail("Run 'appglue start' once by hand first, and choose a password with the link it prints.");
            }
            let at = schedule::install(Kind::Start, &with(&["start", "--host", &at.host, "--port", &at.port.to_string()])?)?;
            say(&format!("AppGlue now runs whenever you are signed in. Set up in {at}."));
        }
        Cmd::Start { at, .. } => {
            if quiet {
                logged(&cfg, "start.log")?;
            }
            web::serve(&cfg, &at.host, at.port, at.reset_password, true)?;
        }
        Cmd::Portal { at } => web::serve(&cfg, &at.host, at.port, at.reset_password, false)?,
        Cmd::Push { url } => {
            let (far, inv) = (link(&cfg, url.as_deref())?, load::<Inventory>(&inv_file, "appglue scan")?);
            if let Err(e) = far.scan(&inv) {
                warn(&format!("PUSH FAILED: {e}"));
                return Ok(2);
            }
            say(&format!("Sent {} apps to {}.", inv.apps.len(), far.url));
        }
        Cmd::Run => {
            scan(cfg.clone(), &inv_file)?;
            return check(&cfg, &inv_file, &find_file);
        }
        Cmd::Scan => scan(cfg, &inv_file)?,
        Cmd::Check => return check(&cfg, &inv_file, &find_file),
        Cmd::Summary => say(&report::summary(&load::<Findings>(&find_file, "appglue run")?)),
        Cmd::Show { app, all } => say(&report::detail(&pick(load::<Findings>(&find_file, "appglue run")?.apps, &app, |a| &a.name)?, all)),
        Cmd::WhoUses { package } => say(&report::who_uses(&load(&inv_file, "appglue scan")?, &package)),
        Cmd::Export { app, file } => {
            let inv: Inventory = load(&inv_file, "appglue scan")?;
            save(&file, &report::cyclonedx(&pick(inv.apps, &app, |a| &a.name)?, &inv.scanned_at))?;
            say(&format!("Wrote {}", file.display()));
        }
    }
    Ok(0)
}

/// Run a command and return its exit code. Quiet means that there is no window to write to.
pub fn main(quiet: bool) -> i32 {
    let cli = Cli::parse();
    // Deeply nested code needs room to be read.
    let work = std::thread::Builder::new().stack_size(64 << 20).spawn(move || go(cli, quiet)).map(std::thread::JoinHandle::join);
    match work {
        Ok(Ok(Ok(code))) => code,
        Ok(Ok(Err(e))) => {
            warn(&e.0);
            1
        }
        _ => 1,
    }
}
