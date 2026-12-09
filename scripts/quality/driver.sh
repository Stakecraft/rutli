#!/usr/bin/env bash
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
# Vulnerabilities in the JVM dependencies bundled into rutli-driver.jar, by severity (trivy sbom):
# driver.trivy.* for the last release, driver.tree.trivy.* for the measured tree, which differs
# from the release once a dependency is bumped. Like the image scan, the counts move when
# advisories are published, so CI runs this nightly. Run by collect.sh only when asked for
# (--only driver).
#
# The dependencies are read from driver/THIRD-PARTY-LICENSES.txt ("Components": the Maven
# coordinates of every jar in the fat jar; `scripts/third-party-licenses.sh --check jvm` keeps the
# list equal to sbt's runtime classpath on every pull request), of the last release tag
# (QUALITY_DRIVER_REF names another ref) and of the tree. The release asset
# rutli-driver-<version>.spdx.json is not used: it is made from the Maven metadata inside the
# assembled jar, and jars built without it (gRPC, protobuf-java, BouncyCastle, scala-library, ...)
# are missing from it: 12 of 37 dependencies are named in 0.5.0-rc.2.
#
# trivy matches a jar by its own coordinates. Code a dependency shades in (Netty inside
# grpc-netty-shaded) is found only through advisories filed against the dependency itself.
#
# A scan that matches nothing also reports zero, so every scan carries one more component with
# known advisories (CANARY). If trivy does not report it, or does not list every component as a
# Java package, the metrics are null instead of 0.
set -euo pipefail
# shellcheck source=scripts/quality/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
q_init driver
W="$Q_WORK/driver"
LIST=driver/THIRD-PARTY-LICENSES.txt
SEVERITIES=(critical high medium low)
# Never a dependency of the driver: the coordinates were retired with version 4
# (org.apache.commons:commons-collections4). CVE-2015-7501 and others.
CANARY=commons-collections:commons-collections:3.2.1
RELEASE_KEYS=() TREE_KEYS=()
for s in "${SEVERITIES[@]}"; do
  RELEASE_KEYS+=("driver.trivy.$s")
  TREE_KEYS+=("driver.tree.trivy.$s")
done

# nulls REASON KEY...
nulls() {
  local reason="$1" k
  shift
  for k in "$@"; do q_null "$k" "$reason"; done
}

# components FILE: group:artifact:version of every bundled jar, one per line.
components() {
  awk '
    /^Components$/ { on = 1; next }
    on && /^=+$/ { exit }
    on && $1 ~ /^[^:]+:[^:]+:[^:]+$/ && $2 ~ /^\[/ { print $1 }' "$1"
}

# scan PREFIX FILE WHAT: counts for the components listed in FILE into PREFIX.<severity>.
scan() {
  local prefix="$1" file="$2" what="$3" name n s keys=()
  name="${prefix//./-}"
  for s in "${SEVERITIES[@]}"; do keys+=("$prefix.$s"); done
  components "$file" | sort -u >"$W/$name.txt"
  n="$(q_lines "$W/$name.txt")"
  if [ "$n" = 0 ]; then
    nulls "no components in $LIST of $what" "${keys[@]}"
    return 0
  fi
  if grep -q "^${CANARY%:*}:" "$W/$name.txt"; then
    nulls "$LIST of $what lists ${CANARY%:*}, which the scan uses as its self-check" "${keys[@]}"
    return 0
  fi
  # A CycloneDX document with a Maven package URL per component, the form trivy reads.
  { cat "$W/$name.txt" && echo "$CANARY"; } | jq -Rn '
    {bomFormat: "CycloneDX", specVersion: "1.5", version: 1,
     components: [inputs | split(":") | (map(@uri) | "pkg:maven/\(.[0])/\(.[1])@\(.[2])") as $purl
       | {type: "library", "bom-ref": $purl, group: .[0], name: .[1], version: .[2], purl: $purl}]}' \
    >"$W/$name.cdx.json"
  if ! trivy sbom --quiet --skip-version-check --scanners vuln --list-all-pkgs --format json \
    --cache-dir "${TRIVY_CACHE_DIR:-$Q_WORK/trivy-cache}" --output "$W/$name.json" "$W/$name.cdx.json" \
    2>"$W/$name.err"; then
    tail -5 "$W/$name.err" >&2
    nulls "trivy failed on the components of $what" "${keys[@]}"
    return 0
  fi
  if ! jq -e --argjson n "$n" --arg canary "${CANARY%:*}" '
      ([.Results[]? | select(.Type == "jar") | .Packages[]?.Name] | unique | length) == $n + 1
      and ([.Results[]? | .Vulnerabilities[]? | select(.PkgName == $canary)] | length) > 0' \
    "$W/$name.json" >/dev/null 2>&1; then
    nulls "trivy did not read every component of $what as a Java package, or missed the self-check component" "${keys[@]}"
    return 0
  fi
  for s in "${SEVERITIES[@]}"; do
    q_metric "$prefix.$s" "$(jq --arg s "$s" --arg canary "${CANARY%:*}" '
      [.Results[]? | .Vulnerabilities[]? | select(.PkgName != $canary and (.Severity | ascii_downcase) == $s)
       | .VulnerabilityID] | unique | length' "$W/$name.json")"
  done
  q_info "$prefix.components" "$n components of $what"
  q_info "$prefix.ids" "$(jq -r --arg canary "${CANARY%:*}" '
    [.Results[]? | .Vulnerabilities[]? | select(.PkgName != $canary) | "\(.VulnerabilityID) (\(.PkgName))"]
    | unique | join(", ")' "$W/$name.json")"
}

q_need trivy "${RELEASE_KEYS[@]}" "${TREE_KEYS[@]}" || exit 0
q_tool trivy trivy --version

ref="${QUALITY_DRIVER_REF:-}"
[ -n "$ref" ] || ref="$(q_release_tag)"
if [ -z "$ref" ]; then
  nulls "no release tag to take the dependency list from" "${RELEASE_KEYS[@]}"
elif ! git -C "$Q_ROOT" show "$ref:$LIST" >"$W/release-list.txt" 2>/dev/null; then
  nulls "$ref has no $LIST" "${RELEASE_KEYS[@]}"
else
  q_info driver.ref "$ref"
  scan driver.trivy "$W/release-list.txt" "$ref"
fi

if [ -f "$Q_ROOT/$LIST" ]; then
  scan driver.tree.trivy "$Q_ROOT/$LIST" "the tree"
else
  nulls "no $LIST" "${TREE_KEYS[@]}"
fi
