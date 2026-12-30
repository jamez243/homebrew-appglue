#!/usr/bin/env bash
# Print the notes for one release, from CHANGELOG.md. Usage: .github/release-notes.sh v0.6.0
set -euo pipefail
tag=$1 repo=https://github.com/jamez243/homebrew-appglue
news=$(awk -v want="${tag#v}" '/^## /{on = ($2 == want); next} on' "$(dirname "$0")/../CHANGELOG.md")
[ -n "$news" ]
file() { echo "| $1 | [appglue-$tag-$2]($repo/releases/download/$tag/appglue-$tag-$2) |"; }
cat <<END
## What is new
$news

## Downloads

| Computer | File |
| --- | --- |
$(file "Windows" windows-x64.zip)
$(file "Linux, Intel or AMD" linux-x64.tar.gz)
$(file "Linux, ARM (such as a Raspberry Pi with a 64-bit system)" linux-arm64.tar.gz)
$(file "Mac, Apple chip" macos-arm64.tar.gz)
$(file "Mac, Intel chip" macos-x64.tar.gz)

Unpack the file and run \`./appglue start\` in its folder. For Docker and the rest, see [Install]($repo/blob/$tag/README.md#install).

The downloads are not signed, so Windows and macOS may warn you. Each has a \`.sha256\` file to check it with. The Mac files can arrive some hours after the others.
END
