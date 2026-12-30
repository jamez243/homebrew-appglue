//! Keep AppGlue running by itself, for the signed-in user only: Task Scheduler, launchd or systemd. Needs no admin rights.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::util::{self, Problem, Res, RunError, fail, shell_quote, xml};

/// How often the helper visits the site, unless the owner says otherwise.
pub const MINUTES: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// Visits the site every so many minutes.
    Helper(u32),
    /// Runs the site.
    Start,
}

impl Kind {
    /// The name on Windows, the name elsewhere, and what it does.
    fn names(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Kind::Helper(_) => ("AppGlue helper", "appglue-helper", "Scans your apps and copies commits"),
            Kind::Start => ("AppGlue", "appglue", "Runs the AppGlue site on this computer"),
        }
    }
}

/// This program. On Windows, its twin that opens no window.
fn command(args: &[String]) -> Res<Vec<String>> {
    let exe = std::env::current_exe()?;
    let quiet = exe.with_file_name("appgluew.exe");
    let exe = if cfg!(windows) && quiet.is_file() { quiet } else { exe };
    Ok([exe.to_string_lossy().into_owned()].into_iter().chain(args.iter().cloned()).collect())
}

/// Join words the way Windows programs take them apart again.
pub fn windows_line(args: &[String]) -> String {
    let one = |a: &String| {
        if !a.is_empty() && !a.contains([' ', '\t', '"']) {
            return a.clone();
        }
        let (mut out, mut slashes) = (String::from('"'), 0);
        for c in a.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => out.push_str(&"\\".repeat(slashes + 1)),
                _ => {}
            }
            if c != '\\' {
                slashes = 0;
            }
            out.push(c);
        }
        out + &"\\".repeat(slashes) + "\""
    };
    args.iter().map(one).collect::<Vec<_>>().join(" ")
}

pub fn windows_xml(kind: Kind, cmd: &[String], user: &str) -> String {
    let user = xml(user);
    let (when, limit, again) = match kind {
        Kind::Helper(n) => (
            format!("<TimeTrigger><Repetition><Interval>PT{n}M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger>"),
            "PT4H",
            "",
        ),
        Kind::Start => (
            format!("<LogonTrigger><UserId>{user}</UserId></LogonTrigger>"),
            "PT0S",
            "<RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure>",
        ),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>{}</Description></RegistrationInfo>
<Triggers>{when}</Triggers>
<Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>{again}<ExecutionTimeLimit>{limit}</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>
</Task>"#,
        kind.names().2,
        xml(&cmd[0]),
        xml(&windows_line(&cmd[1..]))
    )
}

pub fn mac_plist(kind: Kind, cmd: &[String]) -> String {
    let args: String = cmd.iter().map(|c| format!("<string>{}</string>", xml(c))).collect();
    let when = match kind {
        Kind::Helper(n) => format!("<key>StartInterval</key><integer>{}</integer>", n * 60),
        Kind::Start => "<key>KeepAlive</key><true/>".into(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>{}</string><key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><true/>{when}</dict></plist>
"#,
        kind.names().1
    )
}

/// The systemd files. The last one is the one to turn on.
pub fn linux_units(kind: Kind, cmd: &[String]) -> Vec<(String, String)> {
    let (_, name, what) = kind.names();
    let one = |c: &String| format!("\"{}\"", c.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$"));
    let line = cmd.iter().map(one).collect::<Vec<_>>().join(" ");
    match kind {
        Kind::Helper(n) => vec![
            (format!("{name}.service"), format!("[Unit]\nDescription={what}\n\n[Service]\nType=oneshot\nExecStart={line}\n")),
            (
                format!("{name}.timer"),
                format!("[Unit]\nDescription={what}\n\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec={n}min\n\n[Install]\nWantedBy=timers.target\n"),
            ),
        ],
        Kind::Start => vec![(
            format!("{name}.service"),
            format!("[Unit]\nDescription={what}\n\n[Service]\nExecStart={line}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n"),
        )],
    }
}

/// Run a system tool. With any, its exit code does not matter.
fn run(cmd: &[&str], any: bool) -> Res<()> {
    let r = util::run(Command::new(cmd[0]).args(&cmd[1..]), None, Duration::from_secs(60)).map_err(|e| {
        Problem(match e {
            RunError::Slow => format!("{} took too long.", cmd[0]),
            RunError::NotStarted(e) => format!("Could not run {}: {e}", cmd[0]),
        })
    })?;
    if r.ok() || any {
        return Ok(());
    }
    fail(format!("{} said: {}", cmd[0], if r.err.trim().is_empty() { r.out.trim() } else { r.err.trim() }))
}

/// Not every Linux has systemd, and it may not run for this user.
pub fn by_hand(kind: Kind, cmd: &[String]) -> String {
    let line = cmd.iter().map(|c| shell_quote(c)).collect::<Vec<_>>().join(" ").replace('%', "\\%"); // cron gives % a meaning
    let when = match kind {
        Kind::Helper(n) if n < 60 => format!("*/{n} * * * *"),
        Kind::Helper(n) => format!("0 */{} * * *", (n / 60).min(23)),
        Kind::Start => "@reboot".into(),
    };
    format!("No systemd for your user here, so nothing was set up. Run 'crontab -e' and add this line:\n{when} {line}")
}

fn mac_file(name: &str) -> PathBuf {
    util::home().join("Library/LaunchAgents").join(format!("{name}.plist"))
}

fn mac_user() -> Res<String> {
    let r = util::run(Command::new("id").arg("-u"), None, Duration::from_secs(10)).map_err(|_| Problem("Could not run id.".into()))?;
    Ok(format!("gui/{}", r.out.trim()))
}

fn systemd_folder() -> PathBuf {
    util::env("XDG_CONFIG_HOME").map_or_else(|| util::home().join(".config"), PathBuf::from).join("systemd/user")
}

/// Set it up, and say where.
pub fn install(kind: Kind, args: &[String]) -> Res<String> {
    let (cmd, (task, name, _)) = (command(args)?, kind.names());
    if cfg!(windows) {
        let user = format!("{}\\{}", util::env("USERDOMAIN").unwrap_or(".".into()), util::env("USERNAME").unwrap_or_default());
        let folder = tempfile::tempdir()?;
        let file = folder.path().join("task.xml");
        let text = windows_xml(kind, &cmd, &user);
        std::fs::write(&file, "\u{feff}".encode_utf16().chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect::<Vec<u8>>())?;
        run(&["schtasks", "/Create", "/F", "/TN", task, "/XML", &file.to_string_lossy()], false)?;
        run(&["schtasks", "/Run", "/TN", task], false)?;
        return Ok(format!("Task Scheduler, as \"{task}\""));
    }
    if cfg!(target_os = "macos") {
        let (file, me) = (mac_file(name), mac_user()?);
        std::fs::create_dir_all(file.parent().unwrap_or(Path::new("/")))?;
        run(&["launchctl", "bootout", &format!("{me}/{name}")], true)?;
        std::fs::write(&file, mac_plist(kind, &cmd))?;
        run(&["launchctl", "bootstrap", &me, &file.to_string_lossy()], false)?;
        return Ok(file.to_string_lossy().into_owned());
    }
    if util::which("systemctl").is_none() || run(&["systemctl", "--user", "show-environment"], false).is_err() {
        return fail(by_hand(kind, &cmd));
    }
    let folder = systemd_folder();
    std::fs::create_dir_all(&folder)?;
    let units = linux_units(kind, &cmd);
    for (unit, text) in &units {
        std::fs::write(folder.join(unit), text)?;
    }
    let last = &units[units.len() - 1].0;
    run(&["systemctl", "--user", "daemon-reload"], false)?;
    run(&["systemctl", "--user", "enable", "--now", last], false)?;
    Ok(folder.join(last).to_string_lossy().into_owned())
}

pub fn remove(kind: Kind) -> Res<()> {
    let (task, name, _) = kind.names();
    if cfg!(windows) {
        run(&["schtasks", "/End", "/TN", task], true)?;
        return run(&["schtasks", "/Delete", "/F", "/TN", task], false);
    }
    if cfg!(target_os = "macos") {
        run(&["launchctl", "bootout", &format!("{}/{name}", mac_user()?)], true)?;
        let _ = std::fs::remove_file(mac_file(name));
        return Ok(());
    }
    let units = linux_units(kind, &["x".into()]);
    run(&["systemctl", "--user", "disable", "--now", &units[units.len() - 1].0], true)?;
    for (unit, _) in &units {
        let _ = std::fs::remove_file(systemd_folder().join(unit));
    }
    run(&["systemctl", "--user", "daemon-reload"], false)
}
