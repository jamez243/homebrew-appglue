//! Setting up a private Forgejo server.
//!
//! When AppGlue runs directly on a computer, its owner can press a button and Installer starts Forgejo there with that computer's own
//! Docker. In every other case AppGlue only writes the file and the owner runs it: a container that could start containers would need the
//! Docker socket, and with it anyone who got into this site would own the server.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{Config, Home};
use crate::doc;
use crate::helper;
use crate::near::Wake;
use crate::store::{LOCAL, Store};
use crate::util::{self, Problem, Ran, Res, RunError, fail, rx, safe_text};

const HOST: &str = "data.forgejo.org"; // the project's own copy of its releases and images
const LTS: &str = "15"; // used when the newest release cannot be looked up
const PROJECT: &str = "appglue-forgejo"; // its own name, so it can never replace a Forgejo that was already there

/// What the owner filled in.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub host: String,
    pub web: String,
    pub ssh: String,
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
}

/// The newest stable release, such as 17.0.5, or None if the lookup fails.
pub fn latest() -> Option<String> {
    let url = format!("https://{HOST}/api/v1/repos/forgejo/forgejo/releases/latest");
    let mut r = util::WEB.get(&url).config().timeout_global(Some(Duration::from_secs(10))).build().call().ok()?;
    let tag = r.body_mut().read_json::<Value>().ok()?["tag_name"].as_str()?.to_string();
    rx!(r"^v(\d{1,3}\.\d{1,3}\.\d{1,3})\z").captures(&tag).map(|m| m[1].to_string())
}

impl Plan {
    /// What is wrong with it, if anything.
    pub fn problem(&self) -> Option<&'static str> {
        let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p >= 1024);
        let folder = &self.folder;
        if !rx!(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,200}\z").is_match(&self.host) {
            return Some("Give the server's name or address only, such as 192.168.1.20.");
        }
        if port(&self.web).is_none() || port(&self.ssh).is_none() || port(&self.web) == port(&self.ssh) {
            return Some("Ports go from 1024 to 65535, and the two must differ.");
        }
        if !folder.is_empty() && (!rx!(r"^(/[A-Za-z0-9._-]+)+\z").is_match(folder) || folder.contains("/..")) {
            return Some("The storage folder must be a full Linux path such as /srv/forgejo, in plain letters, digits, dots, dashes and underscores.");
        }
        let taken = ["admin", "user", "api", "git", "org", "repo"].contains(&self.user.to_lowercase().as_str());
        (taken || !rx!(r"^[A-Za-z][A-Za-z0-9._-]{0,38}[A-Za-z0-9]\z").is_match(&self.user))
            .then_some("Start the user name with a letter, and use only letters, digits, dots, dashes and underscores.")
    }

    /// The file for Docker Compose.
    pub fn compose(&self, project: &str) -> String {
        let Plan { host, web, ssh, folder, version, .. } = self;
        let q = |t: &str| Value::from(t).to_string();
        let only = if ["127.0.0.1", "localhost"].contains(&host.as_str()) { "127.0.0.1:" } else { "" };
        let main = if version.is_empty() { LTS } else { version.split('.').next().unwrap_or(LTS) };
        // Repos may sit on a network share, but the database may not: SQLite is unreliable there. So it gets its own volume.
        let (root, share) = if folder.is_empty() {
            ("/var/lib/gitea/repos", String::new())
        } else {
            ("/repos", format!(
                "      - type: bind\n        source: {}\n        target: /repos\n        bind:\n          create_host_path: false   # refuse to start if the disk or share is missing\n",
                q(folder)
            ))
        };
        let env: String = [
            ("server__ROOT_URL", format!("http://{host}:{web}/")),
            ("server__DOMAIN", host.clone()),
            ("server__SSH_DOMAIN", host.clone()),
            ("server__SSH_PORT", ssh.clone()),
            ("server__SSH_LISTEN_PORT", "2222".into()),
            ("database__DB_TYPE", "sqlite3".into()),
            ("repository__ROOT", format!("{root}/repositories")),
            ("lfs__PATH", format!("{root}/lfs")),
            ("repository__FORCE_PRIVATE", "true".into()),
            ("repository__ENABLE_PUSH_CREATE_USER", "true".into()),
            ("service__DISABLE_REGISTRATION", "true".into()),
            ("service__REQUIRE_SIGNIN_VIEW", "true".into()),
            ("security__INSTALL_LOCK", "true".into()),
        ].iter().map(|(k, v)| format!("      FORGEJO__{k}: {}\n", q(v))).collect();
        format!(
            r#"# Forgejo: a private Git server. Keep it on your home network, or put it behind https.
name: {project}
services:
  forgejo:
    image: {HOST}/forgejo/forgejo:{main}-rootless
    restart: unless-stopped
    ports:
      - "{only}{web}:3000"
      - "{only}{ssh}:2222"
    environment:
{env}    volumes:
      - data:/var/lib/gitea
      - config:/etc/gitea
{share}    healthcheck:
      test: ["CMD", "curl", "-fsS", "-o", "/dev/null", "http://127.0.0.1:3000/api/healthz"]
      interval: 10s
      retries: 12
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
volumes:
  data:
  config:
"#
        )
    }

    pub fn commands(&self) -> String {
        let (folder, user) = (&self.folder, &self.user);
        let first = if folder.is_empty() { String::new() } else { format!("sudo mkdir -p {folder} && sudo chown 1000:1000 {folder}\n") };
        format!(
            "{first}docker compose up -d --wait\ndocker compose exec forgejo forgejo admin user create --admin --username {user} --email {user}@example.invalid --random-password"
        )
    }
}

fn docker(args: &[&str], cwd: Option<&Path>, minutes: u64) -> Res<Ran> {
    let mut c = Command::new("docker");
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    util::run(c.args(args), None, Duration::from_secs(minutes * 60)).map_err(|e| match e {
        RunError::Slow => Problem(format!("Docker did not finish within {minutes} minutes. Check your connection, then try again.")),
        RunError::NotStarted(_) => Problem("Docker is not on this computer. Install it from docs.docker.com/get-docker, start it, then try again.".into()),
    })
}

#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub step: String,
    pub error: String,
    /// Kept in memory only, until the owner has saved it.
    pub password: String,
}

/// Installs Forgejo on this computer, once, when the owner asks for it.
pub struct Installer {
    pub dir: PathBuf,
    data_dir: PathBuf,
    store: Arc<Store>,
    wake: Arc<Wake>,
    at: Mutex<Progress>,
}

impl Installer {
    pub fn new(cfg: &Config, store: Arc<Store>, wake: Arc<Wake>) -> Arc<Self> {
        Arc::new(Installer { dir: cfg.data_dir.join("forgejo"), data_dir: cfg.data_dir.clone(), store, wake, at: Mutex::default() })
    }

    pub fn progress(&self) -> Progress {
        self.at.lock().unwrap().clone()
    }

    fn step(&self, text: String) {
        self.at.lock().unwrap().step = text;
    }

    pub fn forget_password(&self) {
        self.at.lock().unwrap().password.clear();
    }

    pub fn installed(&self) -> Option<Plan> {
        util::read(&self.dir.join("installed.json")).ok().flatten()
    }

    pub fn start(self: &Arc<Self>, plan: Plan) {
        let mut at = self.at.lock().unwrap();
        if !at.step.is_empty() || self.installed().is_some() {
            return;
        }
        *at = Progress { step: "Looking for Docker".into(), ..Progress::default() };
        let me = self.clone();
        std::thread::spawn(move || {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| me.install(plan))).unwrap_or_else(|_| fail("The setup stopped by itself."));
            let mut at = me.at.lock().unwrap();
            at.error = got.err().map(|e| safe_text(&e.0)).unwrap_or_default();
            at.step.clear();
            me.wake.set();
        });
    }

    fn install(&self, mut plan: Plan) -> Res<()> {
        for name in ["ssh-keygen", "ssh-keyscan"] {
            helper::tool(name)?; // needed at the end, so find out before anything is downloaded
        }
        let r = docker(&["version", "--format", "{{.Server.Os}}"], None, 1)?;
        if !r.ok() {
            return fail(format!("Docker did not answer. Start it, then try again. {}", safe_text(&r.err)));
        }
        if r.out.trim() != "linux" {
            return fail("Docker is set to Windows containers. Switch it to Linux containers, then try again.");
        }
        if !docker(&["compose", "version"], None, 1)?.ok() {
            return fail("Docker Compose is missing. Install it, then try again.");
        }
        self.step("Looking up the newest Forgejo".into());
        let version = latest().ok_or(Problem(format!("Could not look up the newest Forgejo at {HOST}. Check your connection, then try again.")))?;
        self.step(format!("Downloading and starting Forgejo {version}"));
        plan.version = version;
        util::private_folder(&self.dir)?;
        std::fs::write(self.dir.join("compose.yaml"), plan.compose(PROJECT))?;
        let r = docker(&["compose", "up", "-d", "--wait", "--pull", "always"], Some(&self.dir), 20)?;
        if !r.ok() {
            return fail(format!("Forgejo did not start: {}", safe_text(&r.err)));
        }
        self.step("Making your account".into());
        let mail = format!("{}@example.invalid", plan.user);
        let r = docker(
            &["compose", "exec", "-T", "forgejo", "forgejo", "admin", "user", "create", "--admin", "--username", &plan.user, "--email", &mail,
              "--random-password", "--random-password-length", "24", "--must-change-password=false"],
            Some(&self.dir), 1,
        )?;
        let made = rx!(r"generated random password is '([^'\s]+)'").captures(&r.out).map(|m| m[1].to_string()).filter(|_| r.ok());
        let Some(password) = made else {
            let said = safe_text(&r.err);
            return fail(format!("Forgejo runs, but the account was not made: {}", if said.is_empty() { "no password came back" } else { &said }));
        };
        self.at.lock().unwrap().password = password.clone();
        util::save(&self.dir.join("installed.json"), &plan)?;
        self.step("Connecting AppGlue to it".into());
        self.connect(&plan, &password)
            .map_err(|e| Problem(format!("Forgejo is installed, but AppGlue is not connected to it yet. Finish that under Settings, Code homes. {e}")))
    }

    /// Give Forgejo this computer's key, and add it as a code home. AppGlue started this server itself, so it can trust the key it shows.
    fn connect(&self, p: &Plan, password: &str) -> Res<()> {
        let url = format!("ssh://git@{}:{}/{}", p.host, p.ssh, p.user);
        let seen = helper::server_key(&url);
        let trust = seen.as_ref().map(|s| s.1.clone()).unwrap_or_default();
        let known = seen.and_then(|_| {
            let sign_in = format!("Basic {}", STANDARD.encode(format!("{}:{password}", p.user)));
            let body = json!({"title": "AppGlue", "key": helper::own_key(&self.data_dir)?.1});
            let r = util::NEAR_WEB.post(format!("http://127.0.0.1:{}/api/v1/user/keys", p.web)).header("Authorization", &sign_in).send_json(&body);
            match r.map_err(|e| Problem(format!("Forgejo did not take the key: {}.", util::web_error(&e))))?.status() {
                s if s.is_success() => Ok(()),
                s => fail(format!("Forgejo refused the key with error {}.", s.as_u16())),
            }
        });
        // Add the code home either way, so that the owner can finish by hand.
        self.store.change(LOCAL, false, |mut d| {
            let key = d.homes.iter().find(|h| h.1.url == url).map(|h| h.0.clone()).unwrap_or_else(|| doc::home_key("Forgejo", &d.homes));
            let web = format!("http://{}:{}/{}", p.host, p.web, p.user);
            d.homes.insert(key, Home { label: "Forgejo".into(), url, web, creates_repos: true, trust, ..Home::default() });
            Ok(d)
        })?;
        known
    }
}
