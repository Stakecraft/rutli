#!/usr/bin/env bash
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
# cargo audit on the two lock files: vulnerabilities, and warnings (unmaintained, unsound, yanked).
#   audit.*       frost/Cargo.lock: the cosigner, the dealer and their tools, which are released
#   audit.fuzz.*  frost/fuzz/Cargo.lock: the fuzz harness, a workspace of its own that cargo deny
#                 and the audit of frost/Cargo.lock do not read. It is test tooling and is not
#                 shipped, so its counts are kept apart from the released code's. It builds the
#                 same cryptographic crates and runs in CI every night, so a
#                 vulnerability there is gated like the others (metrics.json): the nightly run
#                 reports it once. Warnings are reported, not gated, for both lock files.
# The counts change when new advisories are published, not only when the code changes, so CI runs
# this area nightly rather than on every pull request. Run by collect.sh.
set -euo pipefail
# shellcheck source=scripts/quality/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
q_init audit
W="$Q_WORK/audit"
ALL_KEYS=(audit.vulnerabilities audit.warnings audit.fuzz.vulnerabilities audit.fuzz.warnings)

# audit PREFIX DIR: cargo audit on DIR/Cargo.lock (relative to the tree) into PREFIX.vulnerabilities
# and PREFIX.warnings.
audit() {
  local prefix="$1" dir="$2" k out
  local keys=("$prefix.vulnerabilities" "$prefix.warnings")
  out="$W/${prefix//./-}"
  if [ ! -f "$Q_ROOT/$dir/Cargo.lock" ]; then
    for k in "${keys[@]}"; do q_null "$k" "no $dir/Cargo.lock"; done
    return 0
  fi
  (cd "$Q_ROOT/$dir" && cargo-audit audit --json) >"$out.json" 2>"$out.err" || true
  if jq -e '.vulnerabilities.count' "$out.json" >/dev/null 2>&1; then
    q_metric "$prefix.vulnerabilities" "$(jq '.vulnerabilities.count' "$out.json")"
    q_metric "$prefix.warnings" "$(jq '[.warnings // {} | .[] | length] | add // 0' "$out.json")"
    q_info "$prefix.warnings" "$(jq -r '.warnings // {} | to_entries | map("\(.key) \(.value | length)") | join(", ")' "$out.json")"
    q_info "$prefix.ids" "$(jq -r '[(.vulnerabilities.list // [])[].advisory.id, ((.warnings // {})[] | .[] | .advisory.id // empty)] | unique | join(" ")' "$out.json")"
  else
    tail -5 "$out.err" >&2
    for k in "${keys[@]}"; do q_null "$k" "cargo audit failed on $dir/Cargo.lock"; done
  fi
}

q_need cargo-audit "${ALL_KEYS[@]}" || exit 0
q_tool cargo-audit cargo-audit audit --version
audit audit frost
audit audit.fuzz frost/fuzz
