# HomeBrew AppGlue

Rust, edition 2024. One program: command line, helper and web site.

## Map
- `src/readers.rs`: lockfiles, manifests, installed environments -> packages
- `src/inventory.rs`: finds apps, merges packages, git and agent evidence
- `src/lookup.rs`, `versions.rs`: OSV, CISA KEV and EPSS lookups, ranking, upgrade choice; version ordering
- `src/config.rs`, `doc.rs`, `prefs.rs`: appglue.toml; each computer's settings kept on the site; the site's own settings
- `src/helper.rs`: one visit: fetch settings, check approvals, scan, copy commits. `near.rs` runs it inside the site
- `src/schedule.rs`: Task Scheduler, launchd, systemd
- `src/sync.rs`: secret check, then push commits to a code home through a temporary bare clone
- `src/store.rs`, `clean.rs`: SQLite, sign-in, tokens; upload checks
- `src/views.rs`: ranking with marks, parts tree, search, code homes, fix prompts (no web code)
- `src/alerts.rs`, `notify.rs`: daily recheck and what deserves a message; how each kind of place wants it
- `src/forgejo.rs`: the Forgejo setup file, and the installer behind the button
- `src/web.rs`, `pages.rs`: routes and the checks that protect them; `templates/` and `static/` are built into the program
- `src/cli.rs`, `report.rs`: commands, text output, CycloneDX. `main_quiet.rs` is the Windows program without a console
- `compose.yaml`: all in one container. `deploy/`: site-only example Compose file, `update.sh`
- `.github/workflows/build.yml`: tests on three systems; a `v*` tag builds and publishes the release from `CHANGELOG.md`

## Verify
    cargo test
    cargo run -- run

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
- After changing dependencies, commit `Cargo.lock` too. Raise the version in `Cargo.toml` and add it to `CHANGELOG.md` before you tag a release.
- No new dependencies without a strong reason. No hard-coded personal paths or hosts.
