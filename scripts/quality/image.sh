#!/usr/bin/env bash
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
# Vulnerabilities in the released cosigner image, by severity (trivy, OS packages and Rust
# binaries). The image is QUALITY_IMAGE, or by default the image of the last release tag of the
# measured tree. trivy pulls the image from the registry itself; no docker needed. Like cargo
# audit, the counts move when advisories are published, so CI runs this nightly. Run by collect.sh
# only when asked for (--only image).
#
# The critical and high findings are also listed by id under "info" (<metric>.ids, entries joined
# with "; "), so ratchet.sh can name the ones a rise consists of.
set -euo pipefail
# shellcheck source=scripts/quality/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
q_init image
W="$Q_WORK/image"
SEVERITIES=(CRITICAL HIGH MEDIUM LOW)
KEYS=(image.trivy.critical image.trivy.high image.trivy.medium image.trivy.low)

q_need trivy "${KEYS[@]}" || exit 0
q_tool trivy trivy --version
image="${QUALITY_IMAGE:-}"
if [ -z "$image" ]; then
  tag="$(q_release_tag)"
  if [ -z "$tag" ]; then
    for k in "${KEYS[@]}"; do q_null "$k" "no release tag to take the image from"; done
    exit 0
  fi
  image="ghcr.io/stakecraft/rutli-cosigner:${tag#v}"
fi
q_info image.ref "$image"

if trivy image --quiet --skip-version-check --scanners vuln --format json --cache-dir "${TRIVY_CACHE_DIR:-$W/cache}" \
  --output "$W/trivy.json" "$image" 2>"$W/trivy.err" \
  && jq -e '.ArtifactName' "$W/trivy.json" >/dev/null 2>&1; then
  for s in "${SEVERITIES[@]}"; do
    k="image.trivy.$(echo "$s" | tr '[:upper:]' '[:lower:]')"
    q_metric "$k" "$(jq --arg s "$s" '[.Results[]? | .Vulnerabilities[]? | select(.Severity == $s) | .VulnerabilityID] | unique | length' "$W/trivy.json")"
    if [ "$s" != CRITICAL ] && [ "$s" != HIGH ]; then continue; fi
    # Assigned first: a jq failure inside q_info's argument would go unnoticed.
    ids="$(jq -r --arg s "$s" '
      [.Results[]? | .Vulnerabilities[]? | select(.Severity == $s)]
      | group_by(.VulnerabilityID)
      | map((map(.FixedVersion // "" | select(. != "")) | unique | join(", ")) as $fix
          | "\(.[0].VulnerabilityID) (\(map(.PkgName) | unique | join(", ")): \(if $fix == "" then "no fix" else "fixed in " + $fix end))")
      | join("; ")' "$W/trivy.json")"
    q_info "$k.ids" "$ids"
  done
else
  tail -5 "$W/trivy.err" >&2
  for k in "${KEYS[@]}"; do q_null "$k" "trivy failed on $image"; done
fi
