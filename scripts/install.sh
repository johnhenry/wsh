#!/bin/sh
# Installs the prebuilt `wsh` command (and, with WSH_SERVER=1, `wsh-server`) from the newest rust-v* GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/johnhenry/wsh/main/scripts/install.sh | sh
#
# Settings (environment):
#   WSH_VERSION=rust-v0.32.0   a release tag (default: the newest rust-v* release; the npm releases, v*, have no binaries)
#   WSH_INSTALL_DIR=DIR        where the binaries go (default: ~/.local/bin)
#   WSH_SERVER=1               also install wsh-server
#
# It picks the archive for this system, checks it against the release's SHA256SUMS, and installs it. Nothing runs as root.
set -eu

REPO=johnhenry/wsh
DIR=${WSH_INSTALL_DIR:-"$HOME/.local/bin"}
say() { printf 'wsh install: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }
need curl; need tar; need uname

os=$(uname -s); arch=$(uname -m)
case "$os/$arch" in
  Darwin/arm64) targets="aarch64-apple-darwin" ;;
  Darwin/x86_64) targets="x86_64-apple-darwin" ;;
  Linux/x86_64|Linux/amd64) targets="x86_64-unknown-linux-musl x86_64-unknown-linux-gnu" ;;
  Linux/aarch64|Linux/arm64) targets="aarch64-unknown-linux-musl" ;;
  Linux/i?86) targets="i686-unknown-linux-musl" ;;
  *) die "no prebuilt binary for $os $arch; build it: cargo install --git https://github.com/$REPO --locked wsh-cli" ;;
esac

tag=${WSH_VERSION:-}
if [ -z "$tag" ]; then
  # The newest rust-v* release (the list is newest first). The npm releases share the page, so "latest" alone is not enough.
  tag=$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=100" | grep -o '"tag_name": *"rust-v[^"]*"' | head -n 1 | sed 's/.*"\(rust-v[^"]*\)"/\1/') || true
  [ -n "$tag" ] || die "could not find a rust-v* release (GitHub API rate limit?); set WSH_VERSION=rust-vX.Y.Z"
fi
base="https://github.com/$REPO/releases/download/$tag"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "$tag has no SHA256SUMS: is it a rust-v* release?"
target=""
for t in $targets; do
  if grep -q "wsh-cli-$t.tar.gz" "$tmp/SHA256SUMS"; then target=$t; break; fi
done
[ -n "$target" ] || die "$tag has no build for $os $arch (looked for: $targets); try a newer release, or: cargo install --git https://github.com/$REPO --tag $tag --locked wsh-cli"

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
fetch() {   # fetch <archive name>: download, check, unpack into $tmp
  curl -fsSL "$base/$1" -o "$tmp/$1" || die "download failed: $base/$1"
  want=$(grep " \*\{0,1\}$1\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$(sha "$tmp/$1")" = "$want" ] || die "$1 does not match SHA256SUMS; not installing it"
  tar -xzf "$tmp/$1" -C "$tmp"
}

mkdir -p "$DIR"
fetch "wsh-cli-$target.tar.gz"
install -m 0755 "$tmp/wsh" "$DIR/wsh"
say "installed $DIR/wsh ($tag, $target)"
if [ "${WSH_SERVER:-}" = 1 ]; then
  fetch "wsh-server-$target.tar.gz"
  install -m 0755 "$tmp/wsh-server" "$DIR/wsh-server"
  say "installed $DIR/wsh-server"
fi
case ":$PATH:" in *":$DIR:"*) ;; *) say "$DIR is not on your PATH: add it, e.g. export PATH=\"$DIR:\$PATH\"" ;; esac
"$DIR/wsh" --version 2>/dev/null || true
