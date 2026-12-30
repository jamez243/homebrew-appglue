//! What the owner may choose about the site as a whole. Everything has a sensible start.
use serde::{Deserialize, Serialize};

use crate::lookup::{Rules, SEVERITIES};
use crate::util::{Res, chars, dedupe, fail, has_controls, squeeze};

pub const NAME: &str = "HomeBrew AppGlue";
pub const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
pub const THEMES: [(&str, &str); 3] = [("dark", "Dark"), ("light", "Light"), ("match", "Same as this device")];
pub const COLORS: [(&str, &str); 6] = [("ice", "Ice blue"), ("green", "Green"), ("teal", "Teal"), ("violet", "Violet"), ("rose", "Rose"), ("sand", "Sand")];
pub const SERIOUS: [(&str, &str); 3] = [("CRITICAL", "Critical only"), ("HIGH", "High and up"), ("MODERATE", "Moderate and up")];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// Shown at the top of each page, on the browser tab and in messages.
    pub site_name: String,
    pub theme: String,
    pub color: String,
    /// Suggestions under "Built with". Any other name is allowed there too.
    pub agents: Vec<String>,
    /// The mildest severity that counts as serious.
    pub serious: String,
    /// Percent odds of an attack that make a flaw count as one to fix soon.
    pub odds: i64,
    /// Days a "not affected" mark lasts, unless the owner picks another date.
    pub mark_days: i64,
    /// The day of the weekly summary, or "" for none.
    pub week_day: String,
    /// Days without a good check before a warning.
    pub unchecked_days: i64,
    /// Most lines in one message.
    pub lines: i64,
    /// Days a sign-in lasts.
    pub session_days: i64,
    /// Scans and results kept.
    pub keep: i64,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            site_name: NAME.into(),
            theme: "dark".into(),
            color: "ice".into(),
            agents: ["Claude", "Codex", "Cursor", "Gemini", "Copilot", "Grok", "By hand"].map(str::to_string).to_vec(),
            serious: "HIGH".into(),
            odds: 10,
            mark_days: 90,
            week_day: "Monday".into(),
            unchecked_days: 2,
            lines: 5,
            session_days: 30,
            keep: 30,
        }
    }
}

impl Prefs {
    /// Check every choice. The text of a problem is shown to the owner.
    pub fn clean(mut self) -> Res<Prefs> {
        self.site_name = squeeze(&self.site_name);
        if self.site_name.is_empty() {
            self.site_name = NAME.into();
        }
        self.agents = dedupe(self.agents.iter().map(|a| squeeze(a)).filter(|a| !a.is_empty()));
        if chars(&self.site_name) > 60 || has_controls(&self.site_name) {
            return fail("Keep the site name under 60 characters.");
        }
        if self.agents.len() > 30 || self.agents.iter().any(|a| chars(a) > 40 || has_controls(a)) {
            return fail("List up to 30 tools of up to 40 characters each.");
        }
        let known = |list: &[(&str, &str)], v: &str| list.iter().any(|x| x.0 == v);
        if !known(&THEMES, &self.theme) || !known(&COLORS, &self.color) || !known(&SERIOUS, &self.serious) {
            return fail("Pick one of the choices in the list.");
        }
        if !self.week_day.is_empty() && !DAYS.contains(&self.week_day.as_str()) {
            return fail("Pick a day of the week, or none.");
        }
        for (what, n, low, high) in [
            ("Odds of an attack", self.odds, 1, 100),
            ("The days a mark lasts", self.mark_days, 1, 365),
            ("The days before a warning about checks", self.unchecked_days, 1, 60),
            ("The lines in a message", self.lines, 1, 20),
            ("The days a sign-in lasts", self.session_days, 1, 365),
            ("The scans to keep", self.keep, 2, 365),
        ] {
            if !(low..=high).contains(&n) {
                return fail(format!("{what} must be a number from {low} to {high}."));
            }
        }
        Ok(self)
    }

    pub fn rules(&self) -> Rules {
        debug_assert!(SEVERITIES.contains(&self.serious.as_str()));
        Rules { odds: self.odds as f64 / 100.0, serious: self.serious.clone() }
    }
}
