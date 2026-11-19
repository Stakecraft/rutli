# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# Shared by up.sh, down.sh, compose.sh and smoke.sh (sourced, not run). Written for bash 3.2, the
# bash macOS ships.
# shellcheck shell=bash
# shellcheck disable=SC2034 # the variables below are used by the scripts that source this file

RUTLI_LOCALNET_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$RUTLI_LOCALNET_DIR/../.." && pwd -P)"
# Everything up.sh downloads or generates lives here. Ignored by git; holds dev private keys.
RUTLI_STATE_DIR="$RUTLI_LOCALNET_DIR/.state"
SETTINGS_FILE="$RUTLI_STATE_DIR/settings.sh"
SEAL_SECRET_FILE="$RUTLI_STATE_DIR/seal-secret"

# The Compose project. Not LocalNet's default (`localnet`), so the volumes are this stack's own:
# the app-user participant must start on an empty database to be born on Rütli.
PROJECT="rutli-localnet"

# The key-id prefix of the app-user participant. It is also written in compose.rutli.yaml
# (frost.key-prefix) and in config/cosigner*.json (signing_policy.signer_acl): change all three
# together, and only before the first start.
KEY_PREFIX="localnet-app-user-"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

step() {
  echo "==> $*"
}

need_cmd() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || die "'$c' not found; install it and run again"
  done
}

# The settings up.sh recorded for the running stack. Returns 1 if there are none.
load_settings() {
  [ -f "$SETTINGS_FILE" ] || return 1
  # shellcheck disable=SC1090
  . "$SETTINGS_FILE"
}

# Export what the compose files interpolate. LOCALNET_DIR, IMAGE_TAG and RUTLI_DRIVER_JAR must be
# set by the caller (up.sh computes them; the other scripts get them from load_settings).
export_env() {
  export RUTLI_LOCALNET_DIR RUTLI_STATE_DIR
  export LOCALNET_DIR IMAGE_TAG RUTLI_DRIVER_JAR
  export RUTLI_CANTON_UID="${RUTLI_CANTON_UID:-}"
  if [ -n "${IMAGE_REPO:-}" ]; then export IMAGE_REPO; fi
  if [ -n "${RUTLI_COSIGNER_IMAGE:-}" ]; then export RUTLI_COSIGNER_IMAGE; fi

  # LocalNet's switches. sv carries the synchronizer and app-user is the participant on Rütli, so
  # both are always on. app-provider is off unless asked for: it only adds memory use.
  export SV_PROFILE=on
  export APP_USER_PROFILE=on
  export APP_PROVIDER_PROFILE="${APP_PROVIDER_PROFILE:-off}"

  # LocalNet 0.10 has an optional env file that turns on alpha protocol versions. Point it at a
  # file that does not exist, the way LocalNet itself skips the env file of a disabled profile.
  export ALPHA_PROTOCOL_VERSION_ENV="${ALPHA_PROTOCOL_VERSION_ENV:-$RUTLI_STATE_DIR/alpha-protocol-version-off.env}"

  if [ -z "${RUTLI_SEAL_SECRET:-}" ] && [ -f "$SEAL_SECRET_FILE" ]; then
    RUTLI_SEAL_SECRET="$(cat "$SEAL_SECRET_FILE")"
  fi
  export RUTLI_SEAL_SECRET="${RUTLI_SEAL_SECRET:-}"
}

# `docker compose` on LocalNet's files plus the Rütli overlay, the way Splice documents starting
# LocalNet (two env files, compose.yaml, resource-constraints.yaml, one profile per validator).
compose() {
  if [ "$APP_PROVIDER_PROFILE" = "on" ]; then
    docker compose -p "$PROJECT" \
      --env-file "$LOCALNET_DIR/compose.env" \
      --env-file "$LOCALNET_DIR/env/common.env" \
      -f "$LOCALNET_DIR/compose.yaml" \
      -f "$LOCALNET_DIR/resource-constraints.yaml" \
      -f "$RUTLI_LOCALNET_DIR/compose.rutli.yaml" \
      --profile sv --profile app-user --profile app-provider "$@"
  else
    docker compose -p "$PROJECT" \
      --env-file "$LOCALNET_DIR/compose.env" \
      --env-file "$LOCALNET_DIR/env/common.env" \
      -f "$LOCALNET_DIR/compose.yaml" \
      -f "$LOCALNET_DIR/resource-constraints.yaml" \
      -f "$RUTLI_LOCALNET_DIR/compose.rutli.yaml" \
      --profile sv --profile app-user "$@"
  fi
}

# Health of a service's container: healthy / unhealthy / starting, or its state when it has no
# health check, or `missing`.
service_health() {
  local cid
  cid="$(compose ps -aq "$1" 2>/dev/null | head -n 1)"
  if [ -z "$cid" ]; then
    echo missing
    return 0
  fi
  docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || echo unknown
}
