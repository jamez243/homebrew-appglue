# HomeBrew AppGlue

Lists what your homemade apps are made of and tells you when a part has a known vulnerability. It has a command line and a web portal.

It is not related to the Homebrew package manager.

![The Apps page with five sample apps, the one under attack first](docs/apps.png)

The pictures here show made-up sample apps.

## Two versions

- **Rust, 0.5.0**, in the [rust](rust) folder. This is the newer one. It is a single program, and it can send messages to Home Assistant, Discord, Slack, Telegram, ntfy or any webhook. You choose most settings on the site. [Its README](rust/README.md) says how to run it and what is new.
- **Python, 0.4.0**, described below. It gives the same results and uses the same data folder, so you can go from one to the other. Copy that folder first.

## Install the Python version

Get the code first, then pick one way.

    git clone https://github.com/jamez243/homebrew-appglue
    cd homebrew-appglue

Tried on Windows and on Linux. Nobody has tried it on macOS yet.

### With Docker

    APPGLUE_CODE=/path/to/your/projects docker compose up -d --build
    docker compose logs appglue

In PowerShell, run `$env:APPGLUE_CODE = 'C:\Projects'` first, then the `docker compose` commands. The log prints a link. Open it, choose a password, and add the folder `/code`.

AppGlue reads your code and cannot change it: the folder is mounted read-only. If your user number is not 1000, set `APPGLUE_UID` too. [compose.yaml](compose.yaml) lists the other settings.

### Without Docker

Needs Python 3.12 or later, and git if you want copies of your code. In this folder:

    uv tool install ".[portal]"      # or: pipx install ".[portal]"
    appglue start

Open the link it prints, choose a password, and add your folders. To have it run whenever you are signed in, stop it and run `appglue start --at-login on`.

### One site for several computers

Run the site on a computer that stays on, in either way above. On the site, open Settings, Computers, and connect a computer. It gives you a token and two commands to run there:

    appglue helper connect https://appglue.example.lan
    appglue helper install

The helper visits every 15 minutes and scans once a day. It needs only `uv tool install .`, without `[portal]`.

If the site has no apps of its own, run `appglue portal` in place of `appglue start`. `deploy/docker-compose.example.yml` does that in Docker, and `deploy/update.sh user@server /path/to/stack` sends new code there and rebuilds.

## Use

- **Apps** lists every app, worst first. Open one to see its parts, their known flaws, and a prompt for your coding agent to fix them. You can also rename the app, change its Built with list, note what it does and touches, say where it can be reached from, or leave it out.

  ![What to fix in one app: each unsafe package, the version to move to, and what the flaw allows](docs/what-to-fix.png)

- **Folders** holds what is scanned and what is left out, by path or by name pattern.
- **Code** shows where each app's code is kept. Choose a copy under Sync to.
- **Settings** has alerts, code homes, computers and the site's address.

"Not affected" marks need a reason and an end date. A marked flaw comes back when the date passes or when CISA lists it as under attack. Packages reported as malicious cannot be marked. App names belong to the folder path, so they reset if you move the folder.

A Python app with no environment of its own shows as incomplete, because AppGlue cannot tell which versions it uses. If it runs on a Python that several apps share, name that Python in `appglue.toml` on that computer with `shared_python`; see `appglue.example.toml`.

### Who can reach it

Only its own computer, unless you pass `--host 0.0.0.0` or change `APPGLUE_LISTEN`. Before you do that, put it behind HTTPS. Open it by IP address, or set its name under Settings, Address. `APPGLUE_URL` works too.

Forgot the password? Stop it, then start it with `--reset-password`.

### Approve on the computer itself

On another computer, the helper asks before it scans a new folder or sends code to a new place. Run `appglue approve` there and answer. So a stranger who gets into the site cannot read that computer's other folders or send its code elsewhere. When the site runs on the same computer, signing in is the approval, but you still confirm the key of each ssh server.

### Keep copies of your code

Under Settings, Code homes, choose where copies go:

![The page that installs Forgejo with one button](docs/code-homes.png)

- **Your own Git server.** Press **Install the latest Forgejo here**. AppGlue downloads Forgejo, starts it, makes your account and connects to it. This needs Docker, and AppGlue must run directly on that computer. If AppGlue itself runs in Docker, or you want Forgejo on another computer, the same page gives you a Compose file and the commands.
- **GitHub.** Give your user name and add the key that AppGlue shows.
- **Another Git server.** Add its address.

AppGlue does not update Forgejo. The page says how.

For an `ssh://` address, AppGlue makes a key and shows the public half to paste into your account. An `https://` address uses the sign-in git already has on that computer.

GitHub does not create repos on push, so make an empty private one there first.

- Sync copies all branches and tags. It copies commits only, never files you have not committed.
- It never commits, pulls, merges, forces or deletes, and never writes in the app's repo. If both sides have changed, it stops and says so.
- It checks each new commit for passwords and keys, and sends nothing if it finds one. The check is a safety net: it cannot recognise every secret.
- It will not send to a public GitHub, GitLab, Codeberg or Bitbucket repo, or to any repo that can be read over https without signing in.
- Repos that use Git LFS are not supported yet.

### Alerts

Give Settings, Alerts a webhook address. AppGlue posts JSON there with a `title` and a `message`. For Home Assistant, make an automation with a local-only webhook trigger that passes `trigger.json.title` and `trigger.json.message` to your phone. Treat the address as a secret.

You get one message per change: a newly unsafe package marked Act now or Fix soon, or a flaw that has come under attack. You also hear when scans stop or checks fail for two days, and get a summary each Monday. **If no Monday message comes, something is broken**: Home Assistant answers "ok" even to a wrong webhook address.

AppGlue only tells you. It never updates an app.

## Command line

    appglue run                      # scan, then check, on this computer
    appglue show my-app              # one app in detail (--all adds low priority)
    appglue who-uses electron        # which apps contain a package?
    appglue scan                     # inventory only, offline
    appglue check                    # recheck the last inventory for new advisories
    appglue export my-app x.json     # CycloneDX file

From this folder without an install, use `python -m appglue`. `check` exits with code 2 and keeps the old results if OSV cannot answer.

Settings live in the data folder: `%LOCALAPPDATA%\AppGlue`, `~/Library/Application Support/AppGlue` or `~/.local/share/appglue`; in Docker, the `data` volume. `--data` or `APPGLUE_DATA` picks another. A settings file is optional: see `appglue.example.toml`. In it, a server's `[portal]` section takes `url`, `hosts`, `check_at`, `stale_days` and `alert_url_file`, and these win over the site.

`appglue collect` (scan, send, retry, log) and `appglue sync` (one visit) are for your own scheduler, in place of `helper install`.

To remove AppGlue: `appglue start --at-login off` or `appglue helper remove`, then `uv tool uninstall homebrew-appglue`, then delete the data folder.

## Reading the results

| Status | Meaning |
|---|---|
| ACT NOW | Known malicious, or on CISA's list of flaws under attack |
| FIX SOON | High or critical, ships with the app, has a fix. Internet exposure or high attack odds also raise moderate flaws to this |
| PLAN | Moderate, severity unknown, or no fix yet |
| LOW | Low severity, or a build tool that does not ship |
| INCOMPLETE | Nothing found, but something could not be checked |
| clear | Everything was looked up and nothing matched |

A match means the version is listed as vulnerable. It does not prove the app can be attacked through it.

## What leaves the machine

Public package names and versions go to OSV.dev; CVE numbers go to FIRST. Setting up Forgejo asks data.forgejo.org for the newest release. Packages without proof of a public source are never sent, and neither are names you list in `private_packages`. No lookup service gets source code, paths or app names. `.env` files are never opened.

## Reads

npm, Python (installed environments, uv, poetry, requirements, pyproject), Rust, Go, .NET.

Not yet: yarn, pnpm and bun lockfiles, container images, browser extension libraries, CDN scripts, and the Go, Node and Python runtimes themselves. Where AppGlue sees an unsupported lockfile, a Dockerfile, or an undeclared Python import, it reports a gap.

## License

MIT. See [LICENSE](LICENSE).
