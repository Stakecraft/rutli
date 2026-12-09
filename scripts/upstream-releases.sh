#!/usr/bin/env bash
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
#
# The versions this repository pins, next to the latest upstream releases: Canton, Splice, and the
# crates the threshold signature rests on (frost-ed25519, ed25519-dalek, curve25519-dalek). A fix
# upstream otherwise reaches us only through an advisory database or by hand. A report, not a gate:
# a newer release never fails the run. The run fails only when a pin cannot be read or an upstream
# cannot be listed, so the check does not go blind unnoticed.
#
#   Canton   CANTON_TAG in .github/workflows/ci.yml      GitHub releases of digital-asset/canton
#   Splice   the newest "Splice X.Y.Z" named in          GitHub tags of hyperledger-labs/splice
#            docs/compatibility.md                       (the project publishes no GitHub releases)
#   crates   every version in frost/Cargo.lock           the crates.io index
#
# Pre-releases and yanked crate versions are left out.
#
# Usage: scripts/upstream-releases.sh    (needs curl and jq; GH_TOKEN, if set, is used for the
#                                         GitHub API, which allows 60 anonymous requests an hour)
# Output: a table on stdout (and into $GITHUB_STEP_SUMMARY when set).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT="rutli-upstream-releases (https://github.com/${GITHUB_REPOSITORY:-Stakecraft/rutli})"
CRATES=(frost-ed25519 ed25519-dalek curve25519-dalek)
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
failed=0

fetch() { curl -fsSL --retry 2 --proto '=https' --tlsv1.2 -A "$AGENT" "$@"; }

# github_names REPO releases|tags: the names of every release (no drafts, no pre-releases) or tag.
github_names() {
  local page auth=()
  [ -z "${GH_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $GH_TOKEN")
  for page in 1 2 3 4 5; do
    fetch ${auth[@]+"${auth[@]}"} -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/$1/$2?per_page=100&page=$page" >"$WORK/page.json" || return 1
    jq -r '.[] | select((.draft or .prerelease) | not) | .tag_name // .name' "$WORK/page.json" || return 1
    [ "$(jq length "$WORK/page.json")" = 100 ] || break
  done
}

# crate_versions NAME: the versions of a crate that are not yanked. The index keeps a crate whose
# name has four or more characters under <first two>/<next two>/<name>.
crate_versions() {
  fetch "https://index.crates.io/${1:0:2}/${1:2:2}/$1" | jq -r 'select(.yanked | not) | .vers'
}

# row LABEL PINNED UPSTREAM-FILE: one table row. PINNED is a space-separated list (a crate can be
# in the lock file in two versions); "newer" is measured from the highest of them.
row() {
  local label="$1" pinned="$2" upstream="$3"
  if [ -z "$pinned" ]; then
    failed=1
    echo "| $label | **not found** | | |"
    return 0
  fi
  if [ ! -s "$upstream" ]; then
    failed=1
    echo "| $label | ${pinned// /, } | **lookup failed** | |"
    return 0
  fi
  jq -rRn --arg component "$label" --arg pinned "$pinned" '
    def key: ltrimstr("v") | sub("[-+].*$"; "") | split(".") | map(tonumber? // 0);
    ($pinned | split(" ") | map(key) | max) as $pin
    | [inputs | select(test("^v?[0-9]+(\\.[0-9]+)+$"))] | unique | sort_by(key) as $all
    | ($all | map(select(key > $pin))) as $newer
    | "| \($component) | \($pinned | split(" ") | join(", ")) | \($all | last // "none") | "
      + (if ($newer | length) == 0 then "up to date"
         elif ($newer | length) <= 6 then $newer | join(", ")
         else "\($newer | length) releases, the last of them \($newer[-6:] | join(", "))" end)
      + " |"' "$upstream"
}

report() {
  local pin crate
  echo "## Upstream releases"
  echo
  echo "What this repository pins, against the latest upstream releases on $(date -u +%Y-%m-%d). Nothing is gated."
  echo
  echo "| Component | Pinned | Latest | Newer than the pin |"
  echo "|---|---|---|---|"

  pin="$(sed -n 's/^ *CANTON_TAG: *\(v[0-9][0-9.]*\) *$/\1/p' "$ROOT/.github/workflows/ci.yml" | head -1)"
  github_names digital-asset/canton releases >"$WORK/canton" || : >"$WORK/canton"
  row "[Canton](https://github.com/digital-asset/canton/releases) (\`CANTON_TAG\`, \`.github/workflows/ci.yml\`)" "$pin" "$WORK/canton"

  pin="$(grep -o 'Splice [0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*' "$ROOT/docs/compatibility.md" | cut -d' ' -f2 \
    | jq -rRn '[inputs] | sort_by(split(".") | map(tonumber)) | last // empty')"
  github_names hyperledger-labs/splice tags >"$WORK/splice" || : >"$WORK/splice"
  row "[Splice](https://github.com/hyperledger-labs/splice/tags) (\`docs/compatibility.md\`)" "$pin" "$WORK/splice"

  for crate in "${CRATES[@]}"; do
    pin="$(awk -v name="name = \"$crate\"" '$0 == name { getline; gsub(/version = |"/, ""); print }' "$ROOT/frost/Cargo.lock" | paste -sd' ' -)"
    crate_versions "$crate" >"$WORK/$crate" || : >"$WORK/$crate"
    row "[\`$crate\`](https://crates.io/crates/$crate/versions) (\`frost/Cargo.lock\`)" "$pin" "$WORK/$crate"
  done
}

report >"$WORK/report.md"
cat "$WORK/report.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$WORK/report.md" >>"$GITHUB_STEP_SUMMARY"; fi
# `failed` is set inside report(), which runs in this shell (its output goes to a file, no pipe).
if [ "$failed" != 0 ]; then
  echo "::error::a pinned version could not be read or an upstream could not be listed (see the table)"
  exit 1
fi
