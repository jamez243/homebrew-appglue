#!/usr/bin/env bash
# Send this code to the server and rebuild. Usage: deploy/update.sh user@host /path/to/stack [ssh options]
# Leaves the server's docker-compose.yml, config and data alone.
set -euo pipefail
host=$1 dir=$2; shift 2
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp deploy/Dockerfile requirements.txt "$tmp/"
cp -r appglue "$tmp/"
find "$tmp" -name __pycache__ -prune -exec rm -rf {} +
tar -C "$tmp" -czf - . | ssh "$@" "$host" "set -e; cd '$dir'; test -f docker-compose.yml
  sudo -n rm -rf appglue.new; sudo -n mkdir appglue.new; sudo -n tar -xzf - -C appglue.new --no-same-owner
  sudo -n rm -rf appglue; sudo -n mv appglue.new/appglue appglue
  sudo -n mv appglue.new/Dockerfile appglue.new/requirements.txt .; sudo -n rm -rf appglue.new
  sudo -n chmod -R u=rwX,go=rX appglue Dockerfile requirements.txt
  sudo -n docker compose up -d --build --wait 2>&1 | tail -3"
