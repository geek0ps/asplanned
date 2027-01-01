#!/usr/bin/env bash
# Installs an asplanned release binary after checking its checksum and the
# SSH signature on the checksum file. Used by the GitHub Action (action.yml).
#
# Usage: install.sh VERSION DEST_DIR      (VERSION like v0.1.0-alpha.3, or "latest")
#
# For "latest", GITHUB_TOKEN is used if it's set: GitHub allows few requests
# without one, and its runners share that allowance.
set -euo pipefail

VERSION=${1:?version}
DEST=${2:?destination directory}
REPO=geek0ps/asplanned
# The key geek0ps signs releases with (also on github.com/geek0ps.keys under signing keys).
SIGNING_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGePVZdKLlgd5j9uCw6uK10t1mHYy8L9OHzvNjKpeD/T'

if [ "$VERSION" = latest ]; then
  # Read the whole reply before searching it: a search that stops early
  # closes the pipe on curl, and pipefail then ends the script.
  api="https://api.github.com/repos/$REPO/releases?per_page=1"
  releases=
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    # On stdin, so the token isn't in the process list. A token from a
    # GitHub Enterprise server doesn't work here, so a failure isn't final.
    releases=$(curl -fsSL --retry 3 -K - "$api" <<< "header = \"Authorization: Bearer $GITHUB_TOKEN\"") || releases=
  fi
  if [ -z "$releases" ] && ! releases=$(curl -fsSL --retry 3 "$api"); then
    echo "asplanned: couldn't look up the latest release on GitHub, which limits requests without a token; pass a version such as v0.1.0-beta.3, or set GITHUB_TOKEN" >&2
    exit 1
  fi
  VERSION=$(sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p' <<< "$releases")
  if [ -z "$VERSION" ]; then echo "asplanned: GitHub returned no release; pass a version such as v0.1.0-beta.3" >&2; exit 1; fi
fi
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW*|MSYS*|CYGWIN*) os=windows ;;
  *) echo "asplanned: unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "asplanned: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
name="asplanned_${VERSION#v}_${os}_${arch}"
ext=tar.gz; [ "$os" = windows ] && ext=zip
base="https://github.com/$REPO/releases/download/$VERSION"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
curl -fsSLO "$base/$name.$ext"
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.sig"

echo "geek0ps namespaces=\"file\" $SIGNING_KEY" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I geek0ps -n file -s SHA256SUMS.sig < SHA256SUMS >/dev/null
want=$(grep " $name.$ext\$" SHA256SUMS | cut -d' ' -f1)
if command -v sha256sum >/dev/null; then got=$(sha256sum "$name.$ext" | cut -d' ' -f1); else got=$(shasum -a 256 "$name.$ext" | cut -d' ' -f1); fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
  echo "asplanned: checksum mismatch for $name.$ext" >&2
  exit 1
fi

if [ "$ext" = zip ]; then unzip -q "$name.zip"; else tar -xzf "$name.tar.gz"; fi
mkdir -p "$DEST"
cp "$name"/asplanned* "$DEST/"
echo "asplanned $VERSION installed to $DEST (signature and checksum verified)"
