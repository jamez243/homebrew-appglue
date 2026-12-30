#!/usr/bin/env bash
# Send this code to a server and rebuild the site there. Usage: deploy/update.sh user@host /path/to/stack [ssh options]
# The server needs a docker-compose.yml first: see docker-compose.example.yml. Its config and data are left alone.
set -euo pipefail
host=$1 dir=$2; shift 2
cd "$(dirname "$0")/.."
tar -czf - Cargo.toml Cargo.lock Dockerfile .dockerignore src templates static | ssh "$@" "$host" "set -e; cd '$dir'; grep -q 'build: ./rust' docker-compose.yml
  sudo -n rm -rf rust.new; sudo -n mkdir rust.new; sudo -n tar -xzf - -C rust.new --no-same-owner; sudo -n chmod -R u=rwX,go=rX rust.new
  sudo -n rm -rf rust.old; if [ -d rust ]; then sudo -n mv rust rust.old; fi; sudo -n mv rust.new rust
  sudo -n docker compose build --build-arg CARGO_BUILD_JOBS=8 2>&1 | tail -3
  sudo -n docker compose up -d --no-build --wait 2>&1 | tail -3"
