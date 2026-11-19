#!/usr/bin/env bash
# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# Bring up Splice's LocalNet with the app-user participant on a local 2-of-3 Rütli cluster.
# Everything runs in local containers; nothing here touches a real node. See README.md.
#
#   deploy/localnet/up.sh
#
# Environment (all optional):
#   LOCALNET_DIR=<dir>          Use LocalNet's files from an extracted Splice release bundle
#                               (<bundle>/docker-compose/localnet) instead of fetching them.
#   SPLICE_VERSION=<x.y.z>      Splice image tag (default 0.10.1). Any other version needs
#                               LOCALNET_DIR from that version's bundle.
#   RUTLI_DRIVER_JAR=<file>     A driver jar you built (sbt driver/assembly) instead of the
#                               released one.
#   RUTLI_COSIGNER_IMAGE=<ref>  Another cosigner image instead of the pinned release.
#   APP_PROVIDER_PROFILE=on     Also run LocalNet's app-provider validator (on Canton's own keys).
#   Port overrides and the rest: LocalNet's own variables (its env/common.env).
set -euo pipefail

# shellcheck source=deploy/localnet/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

# A second run keeps the settings of the first (until down.sh); a variable set now overrides them.
# Paths up.sh chose itself (inside .state) are worked out again rather than restored.
if [ -f "$SETTINGS_FILE" ]; then
  for v in SPLICE_VERSION LOCALNET_DIR RUTLI_DRIVER_JAR APP_PROVIDER_PROFILE RUTLI_CANTON_UID IMAGE_REPO RUTLI_COSIGNER_IMAGE; do
    [ -z "${!v:-}" ] || continue
    # shellcheck disable=SC1090
    val="$( (. "$SETTINGS_FILE" && eval "printf '%s' \"\${$v:-}\"") 2>/dev/null || true)"
    case "$val" in
      '' | "$RUTLI_STATE_DIR"/*) ;;
      *) printf -v "$v" '%s' "$val" ;;
    esac
  done
fi

SPLICE_VERSION="${SPLICE_VERSION:-0.10.1}"
# LocalNet's files come from the repository the Splice images and release bundles are published
# from, at the release tag. Tags can move, so the commit is checked.
SPLICE_REPO="https://github.com/digital-asset/decentralized-canton-sync.git"
SPLICE_PINNED_VERSION="0.10.1"
SPLICE_PINNED_COMMIT="69260d05fafe4adca45b87b3fd49878b94328f8f"

RUTLI_RELEASE="0.4.0"
DRIVER_JAR_URL="https://github.com/Stakecraft/rutli/releases/download/v${RUTLI_RELEASE}/rutli-driver-${RUTLI_RELEASE}.jar"
DRIVER_JAR_SHA256="8ead19aff7354b6bf7bd0ebc7aa87d17aa57cba05c3d9bd5591c73a74ee483fc"

CERT_NAMES="cosigner1 cosigner2 cosigner3 driver operator"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

abs_path() { # an existing file or directory
  if [ -d "$1" ]; then
    (cd "$1" && pwd -P)
  else
    echo "$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"
  fi
}

check_prerequisites() {
  need_cmd docker openssl
  docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon; start Docker and run again"
  local v major minor
  v="$(docker compose version --short 2>/dev/null || true)"
  v="${v#v}"
  major="${v%%.*}"
  minor="${v#*.}"
  minor="${minor%%.*}"
  case "$major$minor" in
    '' | *[!0-9]*) die "Docker Compose v2 not found ('docker compose version' failed)" ;;
  esac
  if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 24 ]; }; then
    die "Docker Compose $v is too old; LocalNet's compose file needs 2.24 or later"
  fi
}

# Shares sealed under one secret and certificates from one CA: volumes from an earlier run are
# useless without the files that went with them, and the cosigners refuse to start on them.
refuse_stale_volumes() {
  local vols
  vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null || true)"
  [ -n "$vols" ] || return 0
  if [ ! -f "$SEAL_SECRET_FILE" ] || [ ! -f "$RUTLI_STATE_DIR/certs/ca.crt" ]; then
    die "volumes of an earlier '$PROJECT' stack exist, but its seal secret or certificates are gone from $RUTLI_STATE_DIR. Run deploy/localnet/down.sh first; it removes the volumes."
  fi
}

fetch_localnet() {
  if [ -n "${LOCALNET_DIR:-}" ]; then
    [ -f "$LOCALNET_DIR/compose.yaml" ] || die "LOCALNET_DIR=$LOCALNET_DIR has no compose.yaml; point it at <bundle>/docker-compose/localnet"
    LOCALNET_DIR="$(abs_path "$LOCALNET_DIR")"
    step "LocalNet files: $LOCALNET_DIR (yours)"
    return 0
  fi
  [ "$SPLICE_VERSION" = "$SPLICE_PINNED_VERSION" ] \
    || die "this script fetches LocalNet's files for Splice $SPLICE_PINNED_VERSION only. For $SPLICE_VERSION, extract that release bundle and set LOCALNET_DIR=<bundle>/docker-compose/localnet"
  need_cmd git
  local dest="$RUTLI_STATE_DIR/splice-$SPLICE_VERSION"
  LOCALNET_DIR="$dest/cluster/compose/localnet"
  if [ -f "$LOCALNET_DIR/compose.yaml" ] \
    && [ "$(git -C "$dest" rev-parse HEAD 2>/dev/null || true)" = "$SPLICE_PINNED_COMMIT" ]; then
    step "LocalNet files: Splice $SPLICE_VERSION, already fetched"
    return 0
  fi
  step "Fetching LocalNet's compose files (Splice $SPLICE_VERSION, a few small files)"
  rm -rf "$dest.tmp"
  # --template= : no sample hooks in a clone that only serves files.
  git -c advice.detachedHead=false clone --quiet --template= --depth 1 --filter=blob:none --sparse \
    --branch "v$SPLICE_VERSION" "$SPLICE_REPO" "$dest.tmp"
  git -C "$dest.tmp" sparse-checkout set cluster/compose/localnet
  local head
  head="$(git -C "$dest.tmp" rev-parse HEAD)"
  if [ "$head" != "$SPLICE_PINNED_COMMIT" ]; then
    rm -rf "$dest.tmp"
    die "tag v$SPLICE_VERSION of $SPLICE_REPO is at $head, expected $SPLICE_PINNED_COMMIT. Not using it."
  fi
  [ -f "$dest.tmp/cluster/compose/localnet/compose.yaml" ] || die "the fetched tree has no cluster/compose/localnet/compose.yaml"
  rm -rf "$dest"
  mv "$dest.tmp" "$dest"
}

fetch_driver_jar() {
  if [ -n "${RUTLI_DRIVER_JAR:-}" ]; then
    [ -f "$RUTLI_DRIVER_JAR" ] || die "RUTLI_DRIVER_JAR=$RUTLI_DRIVER_JAR is not a file"
    RUTLI_DRIVER_JAR="$(abs_path "$RUTLI_DRIVER_JAR")"
    step "Driver jar: $RUTLI_DRIVER_JAR (yours)"
    return 0
  fi
  RUTLI_DRIVER_JAR="$RUTLI_STATE_DIR/rutli-driver-$RUTLI_RELEASE.jar"
  if [ -f "$RUTLI_DRIVER_JAR" ] && [ "$(sha256_of "$RUTLI_DRIVER_JAR")" = "$DRIVER_JAR_SHA256" ]; then
    step "Driver jar: rutli-driver-$RUTLI_RELEASE.jar, already downloaded"
    return 0
  fi
  need_cmd curl
  step "Downloading rutli-driver-$RUTLI_RELEASE.jar (36 MB) from the GitHub release"
  curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
    -o "$RUTLI_DRIVER_JAR.tmp" "$DRIVER_JAR_URL"
  local got
  got="$(sha256_of "$RUTLI_DRIVER_JAR.tmp")"
  if [ "$got" != "$DRIVER_JAR_SHA256" ]; then
    rm -f "$RUTLI_DRIVER_JAR.tmp"
    die "rutli-driver-$RUTLI_RELEASE.jar has sha256 $got, expected $DRIVER_JAR_SHA256. Not using it."
  fi
  mv "$RUTLI_DRIVER_JAR.tmp" "$RUTLI_DRIVER_JAR"
}

generate_certs() {
  local dir="$RUTLI_STATE_DIR/certs" c missing=""
  if [ -f "$dir/ca.crt" ]; then
    for c in $CERT_NAMES; do
      if [ ! -f "$dir/$c.crt" ] || [ ! -f "$dir/$c.key" ]; then missing="$missing $c"; fi
    done
    [ -z "$missing" ] || die "$dir is incomplete (missing:$missing). Run deploy/localnet/down.sh, then up.sh again."
    step "Dev certificates: already generated"
    return 0
  fi
  step "Generating dev certificates (cluster CA, three cosigners, driver, operator)"
  if ! RUTLI_CERTS="$CERT_NAMES" "$REPO_ROOT/scripts/gen-frost-certs.sh" 3 "$dir" \
    >"$RUTLI_STATE_DIR/gen-certs.log" 2>&1; then
    cat "$RUTLI_STATE_DIR/gen-certs.log" >&2
    die "scripts/gen-frost-certs.sh failed"
  fi
  # The CA key can mint a driver or a cosigner certificate. Nothing here needs it again.
  rm -f "$dir/ca.key"
}

generate_seal_secret() {
  if [ -s "$SEAL_SECRET_FILE" ]; then
    step "Seal secret: already generated"
    return 0
  fi
  step "Generating the seal secret"
  (umask 077 && openssl rand -hex 32 >"$SEAL_SECRET_FILE")
}

# The uid Canton runs as in LocalNet's image; rutli-init hands the driver's key and state
# directory to it. This also pulls the image.
find_canton_uid() {
  if [ -n "${RUTLI_CANTON_UID:-}" ]; then return 0; fi
  local image
  image="$(compose config --images | grep -E '(^|/)canton:' | head -n 1 || true)"
  [ -n "$image" ] || die "could not find the canton image in LocalNet's compose file"
  step "Pulling $image and reading the user it runs as"
  RUTLI_CANTON_UID="$(docker run --rm --entrypoint id "$image" -u)"
  case "$RUTLI_CANTON_UID" in
    '' | *[!0-9]*) die "could not read the uid of the user in $image (got '$RUTLI_CANTON_UID')" ;;
  esac
}

write_settings() {
  {
    echo "# Written by up.sh: the settings of the running stack. Read by compose.sh, smoke.sh and down.sh."
    printf 'SPLICE_VERSION=%q\n' "$SPLICE_VERSION"
    printf 'LOCALNET_DIR=%q\n' "$LOCALNET_DIR"
    printf 'IMAGE_TAG=%q\n' "$IMAGE_TAG"
    printf 'APP_PROVIDER_PROFILE=%q\n' "$APP_PROVIDER_PROFILE"
    printf 'RUTLI_DRIVER_JAR=%q\n' "$RUTLI_DRIVER_JAR"
    printf 'RUTLI_CANTON_UID=%q\n' "$RUTLI_CANTON_UID"
    if [ -n "${IMAGE_REPO:-}" ]; then printf 'IMAGE_REPO=%q\n' "$IMAGE_REPO"; fi
    if [ -n "${RUTLI_COSIGNER_IMAGE:-}" ]; then printf 'RUTLI_COSIGNER_IMAGE=%q\n' "$RUTLI_COSIGNER_IMAGE"; fi
  } >"$SETTINGS_FILE"
}

diagnose() {
  echo
  echo "---- containers ----"
  compose ps -a || true
  echo "---- rutli-init, cosigners (last lines) ----"
  compose logs --no-color --tail 20 rutli-init cosigner1 cosigner2 cosigner3 2>&1 || true
  echo "---- canton: last errors and driver lines ----"
  compose logs --no-color --no-log-prefix --tail 4000 canton 2>/dev/null \
    | grep -E '"level":"ERROR"|rutli' | tail -n 15 | cut -c1-600 || true
  echo
  echo "More: deploy/localnet/compose.sh logs --tail 200 <service>   (README.md, Troubleshooting)"
}

check_prerequisites
mkdir -p "$RUTLI_STATE_DIR"
refuse_stale_volumes

fetch_localnet
fetch_driver_jar
generate_certs
generate_seal_secret

# Not ${IMAGE_TAG:-…}: an IMAGE_TAG left in the shell from other LocalNet work must not win.
IMAGE_TAG="$SPLICE_VERSION"
export_env
find_canton_uid
export_env
write_settings

step "Starting LocalNet (Splice $IMAGE_TAG) with app-user on Rütli. The first run pulls several GB of images."
if ! compose up -d; then
  diagnose
  die "the stack did not come up"
fi

splice_health="$(service_health splice)"
if [ "$splice_health" != "healthy" ]; then
  diagnose
  die "the validator apps are '$splice_health', expected healthy"
fi

cat <<EOF

LocalNet is up. The app-user participant runs on a 2-of-3 Rütli cluster.

  Wallet (app-user)   http://wallet.localhost:${APP_USER_UI_PORT:-2000}   log in as "app-user"
  Scan                http://scan.localhost:${SV_UI_PORT:-4000}
  SV                  http://sv.localhost:${SV_UI_PORT:-4000}             log in as "sv"

Check that it really signs through Rütli:   deploy/localnet/smoke.sh
Logs, ps, exec:                             deploy/localnet/compose.sh logs -f cosigner1
Tear down (containers, volumes, keys):      deploy/localnet/down.sh
EOF
