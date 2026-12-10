#!/usr/bin/env bash
#
# Releases Forensicator Core in one go, choosing the version itself:
#
#   FORENSICATOR_UPDATE_PRIVATE_KEY=/path/to/core-private.pem scripts/release.sh [channel]
#   FORENSICATOR_UPDATE_PRIVATE_KEY=... scripts/release.sh --minor stable notes.txt
#   FORENSICATOR_UPDATE_PRIVATE_KEY=... VERSION=1.5.0 scripts/release.sh stable
#
# Channel: stable (default), beta or preview.
#
# The version: the next patch after the highest of package.json, every channel's
# latest.json and the v* tags (1.4.19 -> 1.4.20); --minor gives 1.5.0, --major 2.0.0. If
# package.json is already ahead of all of them (bumped by hand, or left by a release that
# failed to publish), that version is used as is. VERSION=X.Y.Z forces one.
#
# Release notes: the file given, or else the subjects of the commits since the last
# "Bump version to" commit, one per line. They are shown before anything is published;
# --yes skips that question (and is needed when there is no terminal to ask on).
# --dry-run makes all the checks and shows the version and notes, and stops there.
#
# Steps, stopping at the first problem:
#   1. The signing key must be the one whose public half is committed
#      (deploy/update-public-key.pem: appliances refuse anything else), the working tree
#      clean, the branch not behind origin, and the version newer than what the channel
#      announces.
#   2. scripts/publish-update.sh with VERSION: bumps package.json and commits that, builds
#      and signs the .fpk, uploads it and then latest.json to R2, and makes the GitHub
#      release when gh is set up.
#   3. Tags v<version> (when gh has not already) and pushes the commit and the tag.
#
# Env: FORENSICATOR_UPDATE_PRIVATE_KEY (required), VERSION, UPDATE_BASE_URL
# (https://updates.forensicator.io/core).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

BUMP=patch
ASSUME_YES=0
DRY_RUN=0
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --minor) BUMP=minor ;;
    --major) BUMP=major ;;
    --yes|-y) ASSUME_YES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    *) echo "Unknown option $1 (--minor, --major, --yes, --dry-run)" >&2; exit 1 ;;
  esac
  shift
done
CHANNEL="${1:-stable}"
NOTES_FILE="${2:-}"
case "$CHANNEL" in stable|beta|preview) ;; *) echo "Channel must be stable, beta or preview (got: $CHANNEL)" >&2; exit 1 ;; esac
[[ -z "$NOTES_FILE" || -f "$NOTES_FILE" ]] || { echo "No release notes file at $NOTES_FILE" >&2; exit 1; }

: "${FORENSICATOR_UPDATE_PRIVATE_KEY:?Set FORENSICATOR_UPDATE_PRIVATE_KEY to the path of the Core Ed25519 update signing key (never commit it)}"
[[ -f "$FORENSICATOR_UPDATE_PRIVATE_KEY" ]] || { echo "No private key at $FORENSICATOR_UPDATE_PRIVATE_KEY" >&2; exit 1; }
export FORENSICATOR_UPDATE_PRIVATE_KEY

BASE_URL="${UPDATE_BASE_URL:-https://updates.forensicator.io/core}"; BASE_URL="${BASE_URL%/}"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# newer A B: exit 0 when version A > B (X.Y.Z)
newer() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]; }
valid() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
announced() { # the version a channel's latest.json announces, "" when it has none
  local code
  code="$(curl -sS -m 30 -o "$W/$1.json" -w '%{http_code}' "$BASE_URL/$1/latest.json" || echo 000)"
  case "$code" in
    200) node -p 'require(process.argv[1]).version' "$W/$1.json" ;;
    404|403) echo "" ;;
    *) echo "Cannot read $BASE_URL/$1/latest.json (HTTP $code); not releasing blind." >&2; return 1 ;;
  esac
}

# -- 1. Before building -------------------------------------------------------
git show HEAD:deploy/update-public-key.pem > "$W/public.pem" 2>/dev/null \
  || { echo "deploy/update-public-key.pem is not committed: appliances could not verify the package." >&2; exit 1; }
KEY="$FORENSICATOR_UPDATE_PRIVATE_KEY" PUB="$W/public.pem" node -e '
  const fs = require("fs"), c = require("crypto"), e = process.env;
  const mine = c.createPublicKey(c.createPrivateKey(fs.readFileSync(e.KEY, "utf8"))).export({ type: "spki", format: "der" });
  const want = c.createPublicKey(fs.readFileSync(e.PUB, "utf8")).export({ type: "spki", format: "der" });
  if (!mine.equals(want)) {
    console.error("REFUSED: FORENSICATOR_UPDATE_PRIVATE_KEY is not the key whose public half is in deploy/update-public-key.pem; appliances would refuse the package.");
    process.exit(1);
  }'

[[ -z "$(git status --porcelain --untracked-files=no)" ]] \
  || { echo "Commit or stash your changes first: a release is built from the committed HEAD." >&2; git status --short --untracked-files=no >&2; exit 1; }
if git fetch -q origin 2>/dev/null; then
  [[ -z "$(git rev-list HEAD..@{upstream} 2>/dev/null)" ]] || { echo "This branch is behind origin: pull first." >&2; exit 1; }
  git fetch -q --tags origin 2>/dev/null || true
else
  echo "    (could not reach origin; continuing with local state)" >&2
fi

CURRENT="$(node -p "require('./package.json').version")"
ON_CHANNEL="$(announced "$CHANNEL")"
HIGHEST="0.0.0"
for c in stable beta preview; do
  v="$([[ "$c" == "$CHANNEL" ]] && echo "$ON_CHANNEL" || announced "$c")"
  [[ -n "$v" ]] && newer "$v" "$HIGHEST" && HIGHEST="$v"
done
TAGGED="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' | sed 's/^v//' | sort -V | tail -1)"
[[ -n "$TAGGED" ]] && newer "$TAGGED" "$HIGHEST" && HIGHEST="$TAGGED"

if [[ -n "${VERSION:-}" ]]; then
  valid "$VERSION" || { echo "VERSION must look like X.Y.Z (got $VERSION)" >&2; exit 1; }
elif newer "$CURRENT" "$HIGHEST"; then
  VERSION="$CURRENT"
else
  IFS=. read -r MA MI PA <<< "$HIGHEST"
  case "$BUMP" in
    patch) VERSION="$MA.$MI.$((PA + 1))" ;;
    minor) VERSION="$MA.$((MI + 1)).0" ;;
    major) VERSION="$((MA + 1)).0.0" ;;
  esac
fi
if [[ -n "$ON_CHANNEL" ]] && ! newer "$VERSION" "$ON_CHANNEL"; then
  echo "REFUSED: $CHANNEL already announces $ON_CHANNEL; $VERSION is not newer (appliances would ignore it)." >&2
  exit 1
fi

# Release notes
if [[ -z "$NOTES_FILE" ]]; then
  LAST_BUMP="$(git log -1 --format=%H --grep '^Bump version to' || true)"
  RANGE="${LAST_BUMP:+$LAST_BUMP..}HEAD"
  mkdir -p dist
  NOTES_FILE="dist/release-notes-${VERSION}.txt"
  git log --no-merges --format='%s' "$RANGE" | grep -v '^Bump version to' | sed 's/^/- /' > "$NOTES_FILE" || true
  [[ -s "$NOTES_FILE" ]] || { echo "No commits since the last release ($CURRENT): nothing to release." >&2; exit 1; }
fi

echo "==> Forensicator Core $VERSION on $CHANNEL"
echo "    package.json $CURRENT; $CHANNEL announces ${ON_CHANNEL:-nothing}; highest released ${HIGHEST}"
echo "    release notes ($NOTES_FILE):"
sed 's/^/      /' "$NOTES_FILE"
if [[ "$DRY_RUN" == "1" ]]; then echo "==> Dry run: nothing built, committed or published."; exit 0; fi
if [[ "$ASSUME_YES" != "1" ]]; then
  if [[ ! -t 0 ]]; then echo "No terminal to confirm on: add --yes." >&2; exit 1; fi
  read -r -p "Publish Forensicator Core $VERSION to $CHANNEL? [y/N] " answer
  [[ "$answer" =~ ^[Yy] ]] || { echo "Not published." >&2; exit 1; }
fi

# -- 2. Build, sign, publish -----------------------------------------------------
VERSION="$VERSION" "$HERE/scripts/publish-update.sh" "$CHANNEL" "$NOTES_FILE"

# -- 3. Tag and push -------------------------------------------------------------
TAG="v$VERSION"
echo "==> Tagging $TAG and pushing"
git fetch -q --tags origin 2>/dev/null || true
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || git tag -a "$TAG" -m "Forensicator Core $VERSION ($CHANNEL)"
if ! git push -q origin HEAD "refs/tags/$TAG"; then
  echo "    PUBLISHED, but pushing failed: run  git push origin HEAD $TAG" >&2
  exit 1
fi
echo "==> Released Forensicator Core $VERSION ($CHANNEL)"
