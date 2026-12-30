//! What a scan and a check are made of.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

pub const ECOSYSTEMS: [(&str, &str); 5] = [("npm", "npm"), ("PyPI", "pypi"), ("crates.io", "cargo"), ("Go", "golang"), ("NuGet", "nuget")];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub public: bool,
    pub ships: bool,
    pub direct: bool,
    pub via: Vec<String>,
    pub component: String,
    pub found_in: Vec<Seen>,
    /// What an installed Python package asks for. Used while scanning only.
    #[serde(skip)]
    pub requires: Vec<String>,
}

impl Package {
    pub fn key(&self) -> PackageKey {
        (self.ecosystem.clone(), self.name.clone(), self.version.clone())
    }
}

/// Ecosystem, name, version.
pub type PackageKey = (String, String, String);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Repo {
    pub path: String,
    pub shared: String,
    pub remote: Option<String>,
    pub last_commit: Option<String>,
    pub head: Option<String>,
    pub uncommitted: Option<i64>,
    pub agents: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct App {
    pub name: String,
    pub path: String,
    pub exposure: String,
    pub notes: String,
    pub agents: IndexMap<String, Vec<String>>,
    pub repos: Vec<Repo>,
    pub has_own_repo: bool,
    pub code_files: usize,
    pub hidden_folders: Vec<String>,
    pub packages: Vec<Package>,
    pub gaps: Vec<String>,
    // Added when the scans of all computers are joined.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub own: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub computer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub computer_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scanned_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Passed {
    pub path: String,
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub computer: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanHome {
    pub key: String,
    pub label: String,
    pub url: String,
    pub web: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub format: i64,
    pub scanned_at: String,
    pub apps: Vec<App>,
    pub passed_over: Vec<Passed>,
    pub homes: Vec<ScanHome>,
    pub config_warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Flaw {
    pub id: String,
    pub cves: Vec<String>,
    pub severity: String,
    pub summary: String,
    pub malicious: bool,
    pub exploited: bool,
    pub epss: Option<f64>,
    pub cwes: Vec<String>,
    pub fixed_in: Option<String>,
    pub url: String,
    pub rank: String,
    // Worked out for the pages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Partial {
    pub version: String,
    pub flaws_left: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    pub component: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub ships: bool,
    pub direct: bool,
    pub via: Vec<String>,
    pub found_in: Vec<Seen>,
    pub rank: String,
    pub upgrade_to: Option<String>,
    pub partial_fix: Option<Partial>,
    pub major_jump: bool,
    pub flaws: Vec<Flaw>,
}

impl Row {
    pub fn is(&self, ecosystem: &str, name: &str, version: &str) -> bool {
        self.ecosystem == ecosystem && self.name == name && self.version == version
    }
}

/// One app in the results of a check.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Checked {
    pub name: String,
    pub path: String,
    pub agents: IndexMap<String, Vec<String>>,
    pub status: String,
    pub packages: usize,
    pub looked_up: usize,
    pub affected: Vec<Row>,
    pub gaps: Vec<String>,
    pub hidden_folders: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub own: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub computer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub computer_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Findings {
    pub format: i64,
    pub checked_at: String,
    pub inventory_from: String,
    pub warnings: Vec<String>,
    pub apps: Vec<Checked>,
}

/// A place where a new commit seems to hold a secret. Never the secret itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub commit: String,
    pub path: String,
    pub line: i64,
    pub kind: String,
}

impl Finding {
    pub fn place(&self) -> String {
        format!("{}:{}:{}:{}", self.commit, self.line, self.kind, self.path)
    }
}

/// How one copy went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Copied {
    pub repo: String,
    pub home: String,
    pub ok: bool,
    pub text: String,
    pub at: String,
    pub head: Option<String>,
    pub asked: Option<String>,
    pub findings: Vec<Finding>,
}

/// One repo that the site wants copied, and where to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Job {
    pub repo: String,
    pub name: String,
    pub homes: Vec<String>,
    pub daily: bool,
    pub asked: Option<String>,
    pub allowed: Vec<String>,
}

/// How the last try to sign in to a code home went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tested {
    pub ok: bool,
    pub text: String,
    pub at: String,
    pub trust: String,
    pub url: String,
}

/// What a computer says about itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub roots: Vec<String>,
    pub homes: Vec<String>,
    pub tests: IndexMap<String, Tested>,
    pub key: String,
    pub busy: String,
    pub error: String,
    pub app: String,
    pub at: String,
    pub version: Option<i64>,
    /// Minutes between visits. Older helpers do not say, and visit every 15.
    pub every: Option<i64>,
}

/// Everything a computer needs from the site to do its work.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Brief {
    pub version: i64,
    pub settings: serde_json::Value,
    #[serde(default)]
    pub asked: IndexMap<String, String>,
    #[serde(default)]
    pub state: Tests,
    #[serde(default)]
    pub repos: Vec<Job>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tests {
    pub tests: IndexMap<String, Tested>,
}

/// The scans of all computers as one.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Joined {
    /// When the newest of them was made.
    pub scanned_at: String,
    pub apps: Vec<App>,
    /// Apps the owner left out after they were scanned.
    pub left_out: Vec<App>,
    /// Code homes by computer.
    pub homes: IndexMap<String, Vec<ScanHome>>,
    pub passed_over: Vec<Passed>,
    pub computers: Vec<Scanned>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Scanned {
    pub id: String,
    pub name: String,
    pub scanned_at: String,
}
