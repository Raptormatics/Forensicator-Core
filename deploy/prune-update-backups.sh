#!/usr/bin/env bash
# Deletes old pre-update backups, keeping the newest few.
#
# Usage: prune-update-backups.sh <backups-dir>
#
# How many to keep: FORENSICATOR_KEEP_BACKUPS (environment, or else
# /etc/forensicator/forensicator.env), default 5. 0 keeps every backup.
#
# Only folders named like a backup id (20261215T120000Z) are touched; the
# names sort by time, so the newest, including the one an update in progress
# just made, is always kept. Called after a successful update or overlay apply
# by forensicator-update.sh, and by install-winartifacts-deps.sh so that the
# update which brings this script prunes too (the updater that runs an update
# is the one already installed).
set -euo pipefail

BACKUPS_DIR="${1:?Usage: $0 <backups-dir>}"
ENV_FILE="${FORENSICATOR_ENV_FILE:-/etc/forensicator/forensicator.env}"

keep="${FORENSICATOR_KEEP_BACKUPS:-}"
if [[ -z "$keep" && -r "$ENV_FILE" ]]; then
  keep="$(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?FORENSICATOR_KEEP_BACKUPS=["'\'']?([0-9]+)["'\'']?[[:space:]]*$/\2/p' "$ENV_FILE" | tail -1)"
fi
keep="${keep:-5}"
if ! [[ "$keep" =~ ^[0-9]+$ ]]; then
  echo "prune-update-backups: FORENSICATOR_KEEP_BACKUPS must be a whole number, got '${keep}'; nothing pruned." >&2
  exit 0
fi
[[ "$keep" -eq 0 || ! -d "$BACKUPS_DIR" ]] && exit 0

mapfile -t ids < <(find "$BACKUPS_DIR" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended \
  -regex '.*/[0-9]{8}T[0-9]{6}Z' -printf '%f\n' | sort)
(( ${#ids[@]} > keep )) || exit 0

for id in "${ids[@]:0:${#ids[@]}-keep}"; do
  rm -rf -- "${BACKUPS_DIR:?}/${id}"
  echo "Removed old update backup ${id}"
done
