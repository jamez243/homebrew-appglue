# HomeBrew AppGlue

Python 3.12+. The scanner uses the standard library only; the portal uses FastAPI, Uvicorn, Jinja and python-multipart.

The same program in Rust is in `rust/`, with one source file for most of the Python ones below; test it with `cargo test` there. Both must be able to open the same data folder.

## Map
- `appglue/readers.py`: lockfiles, manifests, installed environments -> packages
- `appglue/inventory.py`: finds apps, merges packages, git and agent evidence
- `appglue/match.py`: OSV, CISA KEV and EPSS lookups, ranking, upgrade choice
- `appglue/versions.py`: version ordering
- `appglue/config.py`, `settings.py`: appglue.toml, and the part of the settings kept on the site
- `appglue/helper.py`: one visit: fetch settings, check approvals, scan, copy commits. `portal/near.py` runs it inside the site
- `appglue/schedule.py`: Task Scheduler, launchd, systemd
- `appglue/sync.py`: secret check, then push commits to a code home through a temporary bare clone
- `appglue/report.py`, `cli.py`: text output, CycloneDX, commands
- `appglue/portal/store.py`: SQLite, sign-in, tokens, upload checks
- `appglue/portal/views.py`: ranking with marks, parts tree, search, fix prompts (no web code)
- `appglue/portal/alerts.py`: daily recheck, what deserves a phone alert, stale-scan warning
- `appglue/portal/forgejo.py`: the Forgejo setup file, and the installer behind the button
- `compose.yaml`: all in one container. `deploy/`: Dockerfile, site-only example Compose file, `update.sh`
- `appglue/portal/web.py`: routes and the `guard` that protects them
- `appglue.toml` (local, git-ignored): real folders. `data/`: generated output

## Verify
    uv sync --extra portal
    .venv\Scripts\python -m unittest
    .venv\Scripts\python -m appglue run

## Rules
- Never send a package with `public: False` to any service. When unsure, it is not public.
- Never open `.env` files, run app code, or write inside a scanned app.
- A failed or partial lookup must never look clean: raise, warn, or record a gap.
- `check` must work from `inventory.json` alone; it will run on another machine.
- Portal pages need a sign-in by default; only paths in `OPEN` skip it. Never turn off template escaping.
- Advisory text is untrusted: pass it through `one_line` before it enters a fix prompt.
- The page policy blocks inline styles and scripts; use `static/`.
- `dev` does not mean "does not ship": see `BUNDLED_RUNTIMES`.
- Sync never commits, pulls, forces or deletes. A helper on another computer scans and sends code only where `appglue approve` allowed it there, whatever the portal says.
- Never run git with a scanned repo's own hooks or settings when talking to a remote; use the temporary clone.
- Sync reports name where a secret is, never its value.
- AppGlue notifies; it never updates an app. The owner decides when.
- Never log or show the alert webhook address.
- Each computer has its own settings, scans, labels and marks: key them by computer.
- AppGlue in a container never gets the Docker socket. Only when it runs directly on a computer may it call `docker`, and only to install Forgejo when the owner presses the button.
- Forgejo's first password stays in memory until the owner has saved it. Never write it down or log it.
- The site never shows a private key or token twice.
- After changing dependencies: `uv lock`, then `uv export --frozen --extra portal --no-dev --no-emit-project -o requirements.txt`.
- No new dependencies without a strong reason. No hard-coded personal paths or hosts.
