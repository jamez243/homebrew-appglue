"""Keep AppGlue running by itself, for the signed-in user only: Task Scheduler, launchd or systemd. Needs no admin rights."""
import os
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

from .inventory import NO_WINDOW

MINUTES = 15
# kind -> (name on Windows, name elsewhere, what it does)
KINDS = {"helper": ("AppGlue helper", "appglue-helper", "Scans your apps and copies commits"),
         "start": ("AppGlue", "appglue", "Runs the AppGlue site on this computer")}


def command(args):
    exe = Path(sys.executable)
    quiet = exe.with_name("pythonw.exe")
    return [str(quiet if sys.platform == "win32" and quiet.is_file() else exe), "-m", "appglue", *args]


def folder():
    return str(Path(__file__).resolve().parent.parent)  # so that a copy that was not installed also works


def windows_xml(kind, cmd, user):
    if kind == "helper":
        when = (f"<TimeTrigger><Repetition><Interval>PT{MINUTES}M</Interval></Repetition>"
                "<StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger>")
        limit = "PT4H"
    else:
        when, limit = f"<LogonTrigger><UserId>{escape(user)}</UserId></LogonTrigger>", "PT0S"
    again = "" if kind == "helper" else "<RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure>"
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>{escape(KINDS[kind][2])}</Description></RegistrationInfo>
<Triggers>{when}</Triggers>
<Principals><Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>{again}<ExecutionTimeLimit>{limit}</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>{escape(cmd[0])}</Command><Arguments>{escape(subprocess.list2cmdline(cmd[1:]))}</Arguments>
<WorkingDirectory>{escape(folder())}</WorkingDirectory></Exec></Actions>
</Task>"""


def mac_plist(kind, cmd):
    out = {"Label": KINDS[kind][1], "ProgramArguments": cmd, "WorkingDirectory": folder(), "RunAtLoad": True}
    return plistlib.dumps({**out, **({"StartInterval": MINUTES * 60} if kind == "helper" else {"KeepAlive": True})})


def linux_units(kind, cmd):
    name, what = KINDS[kind][1:]
    line = " ".join('"' + c.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"' for c in cmd)
    where = folder().replace("%", "%%")
    if kind == "helper":
        return {f"{name}.service": f"[Unit]\nDescription={what}\n\n[Service]\nType=oneshot\nWorkingDirectory={where}\nExecStart={line}\n",
                f"{name}.timer": f"[Unit]\nDescription={what}\n\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec={MINUTES}min\n\n[Install]\nWantedBy=timers.target\n"}
    return {f"{name}.service": f"[Unit]\nDescription={what}\n\n[Service]\nWorkingDirectory={where}\nExecStart={line}\nRestart=on-failure\n\n"
                               "[Install]\nWantedBy=default.target\n"}


def run(*cmd, ok=()):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SystemExit(f"Could not run {cmd[0]}: {e}") from None
    if r.returncode and r.returncode not in ok:
        raise SystemExit(f"{cmd[0]} said: {(r.stderr or r.stdout).strip()}")


def by_hand(cmd, kind):
    """Not every Linux has systemd, and it may not run for this user."""
    line = f"cd {shlex.quote(folder())} && {shlex.join(cmd)}".replace("%", "\\%")  # cron gives % a meaning
    when = f"*/{MINUTES} * * * *" if kind == "helper" else "@reboot"
    return f"No systemd for your user here, so nothing was set up. Run 'crontab -e' and add this line:\n{when} {line}"


def install(kind, args):
    cmd, (task, name, _) = command(args), KINDS[kind]
    if sys.platform == "win32":
        user = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ['USERNAME']}"
        fd, file = tempfile.mkstemp(suffix=".xml")
        try:
            with open(fd, "w", encoding="utf-16") as f:
                f.write(windows_xml(kind, cmd, user))
            run("schtasks", "/Create", "/F", "/TN", task, "/XML", file)
        finally:
            os.unlink(file)
        run("schtasks", "/Run", "/TN", task)
        return f'Task Scheduler, as "{task}"'
    if sys.platform == "darwin":
        file = Path.home() / "Library/LaunchAgents" / f"{name}.plist"
        file.parent.mkdir(parents=True, exist_ok=True)
        run("launchctl", "bootout", f"gui/{os.getuid()}/{name}", ok=range(1, 256))
        file.write_bytes(mac_plist(kind, cmd))
        run("launchctl", "bootstrap", f"gui/{os.getuid()}", str(file))
        return str(file)
    if not shutil.which("systemctl") or subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True).returncode:
        raise SystemExit(by_hand(cmd, kind))
    where = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user"
    where.mkdir(parents=True, exist_ok=True)
    units = linux_units(kind, cmd)
    for unit, text in units.items():
        (where / unit).write_text(text, "utf-8")
    run("systemctl", "--user", "daemon-reload")
    run("systemctl", "--user", "enable", "--now", list(units)[-1])
    return str(where / list(units)[-1])


def remove(kind):
    task, name, _ = KINDS[kind]
    if sys.platform == "win32":
        run("schtasks", "/End", "/TN", task, ok=(1,))
        run("schtasks", "/Delete", "/F", "/TN", task)
    elif sys.platform == "darwin":
        run("launchctl", "bootout", f"gui/{os.getuid()}/{name}", ok=range(1, 256))
        (Path.home() / "Library/LaunchAgents" / f"{name}.plist").unlink(missing_ok=True)
    else:
        where = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user"
        units = list(linux_units(kind, ["x"]))
        run("systemctl", "--user", "disable", "--now", units[-1], ok=range(1, 256))
        for unit in units:
            (where / unit).unlink(missing_ok=True)
        run("systemctl", "--user", "daemon-reload")
