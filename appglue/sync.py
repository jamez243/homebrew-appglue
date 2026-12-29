"""Copy commits that already exist to a code home (Forgejo, GitHub, any Git server).

Never commits, pulls, merges, forces or deletes, and never writes in the app's repo. Work goes through a temporary bare
clone that borrows the repo's objects, so the repo's own hooks and settings cannot run code or redirect the push.
The portal says what to sync; this computer only accepts repos it scanned itself and homes named in its own config.
"""
import os
import re
import shlex
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .inventory import NO_WINDOW

NAME = re.compile(r"(?!.*\.\.)(?!.*\.(git|lock|wiki)$)[A-Za-z0-9][A-Za-z0-9._-]{0,99}", re.I)
MOST = 500  # findings kept per repo
NO_REPO = r"(?i)not found|cannot find|does not exist|could not be found|does not appear to be a git repository"
WEB_TWINS = ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org")  # where an ssh repo can be public on the web

SECRETS = [(kind, re.compile(rx)) for kind, rx in (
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
    ("password in an address", r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"<>{}$]{1,80}:[^\s/@'\"<>{}$%]{4,}@[\w.-]+"),
)]
ASSIGNED = re.compile(r"""(?i)(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|credential)s?['"]?\s*(?::|=|=>|:=)\s*['"]([^'"\s]{8,200})['"]""")
HARMLESS = re.compile(r"(?i)example|changeme|change[_-]me|your[_-]|placeholder|dummy|redacted|\bfake|\bxxx|^test|process\.env|environ|[${}<>()\[\]]|^\*+$|^\.+$|^x+$")
SECRET_FILE = re.compile(r"(?i)(?:^|/)(?:\.env(?!\.(?:example|sample|template|dist)$)(?:\.[^/]*)?|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key|pfx|p12|jks|keystore|kdbx)|\.netrc|\.git-credentials|\.pgpass)$")


class Problem(Exception):
    """Something the owner must see. The text must not hold a secret."""


def safe_text(text, limit=400):
    text = re.sub(r"//[^/@\s]*@", "//", text)
    return re.sub(r"[\x00-\x1f]+", " ", text).strip()[-limit:]


NOT_READY = re.compile(r"(?i)unable to access repository path")


def git(args, cwd=None, home=None, anonymous=False, timeout=120, stdin=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    extra = ["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "http.followRedirects=false"]
    if anonymous:
        extra += ["-c", "credential.helper="]
    if home:
        env["GIT_ALLOW_PROTOCOL"] = home["url"].partition(":")[0]  # no redirect to another kind of transport
        if home.get("key_file"):
            def q(p):  # ssh gives % a meaning in file names, and splits a list of files at spaces
                return str(p).replace("\\", "/").replace("%", "%%")
            env["GIT_SSH_COMMAND"] = (f"ssh -F /dev/null -i {shlex.quote(q(home['key_file']))} -o IdentitiesOnly=yes -o BatchMode=yes "
                                      f"-o StrictHostKeyChecking=yes -o ConnectTimeout=15 -o "
                                      + shlex.quote(f'UserKnownHostsFile="{q(home["known_hosts_file"])}"'))
    try:
        return subprocess.run(["git", *extra, *args], cwd=cwd, env=env, input=stdin, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise Problem("Git took too long and was stopped.") from None
    except OSError:
        raise Problem("Git is not installed, or could not start.") from None


def must(result, what):
    if result.returncode:
        raise Problem(f"{what}: {safe_text(result.stderr) or 'git gave no reason'}")
    return result.stdout


def refs(text):
    out = {}
    for line in text.splitlines():
        oid, _, ref = line.replace("\t", " ").partition(" ")
        if ref.startswith(("refs/heads/", "refs/tags/")) and not ref.endswith("^{}"):
            out[ref] = oid
    return out


def remote_refs(home, address, name):
    r = git(["ls-remote", "--heads", "--tags", address], home=home)
    if r.returncode == 0:
        return refs(r.stdout)
    if re.search(NO_REPO, r.stderr):
        if home.get("creates_repos"):
            return {}
        raise Problem(f"There is no repo called {name} there yet. Create an empty private one, then sync again.")
    raise Problem(f"Could not reach {home['label']}: {safe_text(r.stderr)}")


def is_public(address):
    """Can anyone read it without signing in? Cannot be told for an ssh server that is not a well-known site."""
    at = urlsplit(address)
    if at.scheme == "ssh" and at.hostname in WEB_TWINS:
        address = f"https://{at.hostname}{at.path}"
    elif at.scheme != "https":
        return False
    return git(["ls-remote", address], home={"url": address}, anonymous=True).returncode == 0


def secrets_in(bare, new, known):
    """Look at every line the new commits add. Returns places, never values."""
    cmd = ["git", "-c", "core.quotePath=false", "-c", "core.attributesFile=", "log", "--stdin", "--format=%x00%H", "-p", "-U0",
           "--diff-merges=first-parent", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    found, commit, path, line_no, added, removed = {}, "", "", 0, 0, 0

    def note(kind, line):
        if len(found) < MOST:
            found.setdefault((path, line, kind), {"commit": commit[:12], "path": re.sub(r"[\x00-\x1f]", "?", path)[:500], "line": line, "kind": kind})

    with tempfile.TemporaryFile() as errors, subprocess.Popen(
            cmd, cwd=bare, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, creationflags=NO_WINDOW) as p:
        p.stdin.write("".join(f"{o}\n" for o in new).encode() + "".join(f"^{o}\n" for o in known).encode())
        p.stdin.close()
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if added or removed:  # inside a hunk, so nothing here can pass for a header
                if line.startswith("-"):
                    removed -= 1
                elif line.startswith("+"):
                    text = line[1:]
                    for kind, rx in SECRETS:
                        if rx.search(text):
                            note(kind, line_no)
                            break
                    else:
                        if len(text) < 2000 and any(not HARMLESS.search(m) for m in ASSIGNED.findall(text)):
                            note("password or key", line_no)
                    line_no, added = line_no + 1, added - 1
            elif line.startswith("\0"):
                commit = line[1:]
            elif line.startswith("diff --git "):
                rest = line[len("diff --git "):]
                path = rest[len(rest) // 2 + 1:].strip('"')[2:]  # "a/x b/x": both halves are the same without renames
            elif line.startswith("new file mode") and SECRET_FILE.search(path):
                note("file that usually holds secrets", 0)
            elif m := re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line):
                removed, line_no, added = int(m[1] or 1), int(m[2]), int(m[3] or 1)
    if p.returncode:
        raise Problem("The secret check could not read the history, so nothing was sent.")
    return list(found.values())


def place(f):
    return f"{f['commit']}:{f['line']}:{f['kind']}:{f['path']}"


def sync_one(repo, home, name, allowed=()):
    """Returns {ok, text, head, findings}."""
    address = f"{home['url'].rstrip('/')}/{name}.git"
    head = None
    try:
        common = must(git(["-C", str(repo), "rev-parse", "--path-format=absolute", "--git-common-dir"]), "Git could not read the repo").strip()
        head = git(["-C", str(repo), "rev-parse", "-q", "--verify", "HEAD"]).stdout.strip() or None
        with tempfile.TemporaryDirectory(prefix="appglue-", ignore_cleanup_errors=True) as tmp:
            bare = Path(tmp) / "copy.git"
            must(git(["clone", "-q", "--bare", "--shared", "--template=", "--", common, str(bare)], timeout=900), "Git could not read the repo")
            local = refs(must(git(["show-ref"], cwd=bare), "This repo has no commits yet"))
            if not local:
                raise Problem("This repo has no commits yet.")
            if git(["grep", "-qE", "filter=lfs", "HEAD", "--", ":(glob)**/.gitattributes"], cwd=bare).returncode == 0:
                raise Problem("This repo uses Git LFS, which AppGlue cannot copy yet. Its large files would be missing.")
            if is_public(address):
                raise Problem("That repo is public. Make it private first, or push to it yourself.")
            theirs = remote_refs(home, address, name)
            if all(theirs.get(r) == o for r, o in local.items()):
                return {"ok": True, "text": "Already up to date", "head": head, "findings": []}
            have = git(["cat-file", "--batch-check=%(objectname) %(objecttype)"], cwd=bare, stdin="".join(o + "\n" for o in set(theirs.values()))).stdout
            known = [ln.split()[0] for ln in have.splitlines() if not ln.endswith("missing")]
            new = sorted(set(local.values()))
            findings = [f for f in secrets_in(bare, new, known) if place(f) not in set(allowed)]
            if findings:
                return {"ok": False, "text": "Nothing was sent: the new commits may hold secrets.", "head": head, "findings": findings}
            count = must(git(["rev-list", "--count", "--stdin"], cwd=bare, stdin="".join(o + "\n" for o in new) + "".join(f"^{o}\n" for o in known)),
                         "Git could not count the commits").strip()
            push = ["push", "--no-verify", "--atomic", "--porcelain", address, "refs/heads/*:refs/heads/*", "refs/tags/*:refs/tags/*"]
            r = git(push, cwd=bare, home=home, timeout=3600)
            if r.returncode and home.get("creates_repos") and not theirs and NOT_READY.search(r.stderr):
                time.sleep(2)  # Forgejo can make the repo and still fail the push that asked for it
                r = git(push, cwd=bare, home=home, timeout=3600)
            if r.returncode:
                if re.search(r"non-fast-forward|fetch first|already exists|stale info", r.stdout + r.stderr):
                    raise Problem(f"{home['label']} has commits or tags that differ from this computer. Nothing was overwritten; merge them yourself, then sync again.")
                raise Problem(f"{home['label']} refused the push: {safe_text(r.stderr)}")
            theirs = remote_refs(home, address, name)
            if any(theirs.get(r) != o for r, o in local.items()):
                raise Problem("The push went through, but the copy does not match this computer.")
            return {"ok": True, "text": f"Sent {count} commit{'' if count == '1' else 's'}", "head": head, "findings": []}
    except Problem as e:
        return {"ok": False, "text": str(e), "head": head, "findings": []}


def run(cfg, inv, jobs, say=lambda t: None):
    """Do what the portal asked, after checking every part of it against this computer."""
    mine = {r["path"] for a in inv["apps"] for r in a["repos"]}
    out = []
    for j in jobs:
        repo, name = j.get("repo"), j.get("name")
        for key in j.get("homes", []):
            home = cfg.homes.get(key)
            if repo not in mine:
                r = {"ok": False, "text": "This PC's last scan does not have that repo.", "head": None, "findings": []}
            elif not home:
                r = {"ok": False, "text": f"This computer has not approved a code home called {key}.", "head": None, "findings": []}
            elif not isinstance(name, str) or not NAME.fullmatch(name):
                r = {"ok": False, "text": "That repo name is not allowed.", "head": None, "findings": []}
            else:
                r = sync_one(repo, home, name, j.get("allowed", ()))
            say(f"{repo} -> {key}: {r['text']}")
            out.append({"repo": repo, "home": key, "asked": j.get("asked"),
                        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **r})
    return out
