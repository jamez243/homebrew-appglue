# AppGlue in Rust

The same program as the Python one in the folder above, in one file with nothing else to install. Both read the same data folder, so you can go from one to the other and back.

## Run it

    cargo build --release            # needs a current Rust
    target/release/appglue start

Or in Docker, from this folder:

    APPGLUE_CODE=/path/to/your/projects docker compose up -d --build
    docker compose logs appglue

The commands are those in the [main README](../README.md): put `appglue` in place of `python -m appglue`. Stop the Python one first, because both use port 8787. To keep its data, point `--data` at its data folder. Copy that folder first.

On Windows, `appgluew.exe` is the same program without a console window. Keep it next to `appglue.exe`: the scheduled tasks use it.

## What is new

**Messages.** Under Settings, add any number of places: Home Assistant, Discord, Slack, Telegram, ntfy, or any webhook that takes JSON. Each uses your own account. For each place, choose which messages it gets, send a test, or pause it. An address you gave the Python one becomes the first place by itself.

**Settings.** These were fixed in the code and are now choices on the site:

- when the daily check runs, and which day the summary comes
- which flaws count as serious, and how likely an attack must be
- how many days without a scan or a check to allow, and how long a message may be
- the site's name, dark or light pages, and the color of links and buttons
- the tools offered under Built with, how long a "not affected" mark and a sign-in last, and how many scans to keep
- how often each computer scans (under Folders) and how often its helper visits (`appglue helper install --every 30`)

A value in `appglue.toml` for `url` or `hosts` wins over the site. For `check_at` and `stale_days` the site wins once you have saved them there.

Some things stay fixed on purpose: the shortest password, the limits on sign-in tries and uploads, and the check for secrets before a copy.

## Going back

Stop this one and start the Python one on the same data folder. It ignores the new settings and sends no messages to the new places, but it still uses the old webhook address if there was one.

## Tests

    cargo test
