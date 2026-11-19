#!/usr/bin/env bash
# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# Tear the LocalNet quickstart down: containers, network and volumes (LocalNet's database, the
# cosigners' key shares, the driver's audit log), then the generated dev certificates and seal
# secret. Nothing of the stack's keys is left. The downloaded files (LocalNet's compose files, the
# driver jar) stay for the next run.
#
#   deploy/localnet/down.sh          # as above
#   deploy/localnet/down.sh --all    # also delete the downloaded files (the whole .state directory)
#
# To pause without losing anything: deploy/localnet/compose.sh stop, later compose.sh start.
set -euo pipefail

# shellcheck source=deploy/localnet/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

ALL=0
case "${1:-}" in
  '') ;;
  --all) ALL=1 ;;
  *) die "usage: down.sh [--all]" ;;
esac

need_cmd docker

if load_settings && [ -f "${LOCALNET_DIR:-}/compose.yaml" ]; then
  export_env
  step "Removing the '$PROJECT' containers, network and volumes"
  compose down -v --remove-orphans
else
  # No record of the stack (never started, or .state was deleted). Remove whatever carries the
  # project's label.
  step "No settings found; removing anything that belongs to the '$PROJECT' project"
  docker compose -p "$PROJECT" down -v --remove-orphans 2>/dev/null || true
  ids="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
  if [ -n "$ids" ]; then
    # shellcheck disable=SC2086
    docker rm -f $ids >/dev/null
  fi
  vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")"
  if [ -n "$vols" ]; then
    # shellcheck disable=SC2086
    docker volume rm $vols >/dev/null
  fi
  nets="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")"
  if [ -n "$nets" ]; then
    # shellcheck disable=SC2086
    docker network rm $nets >/dev/null
  fi
fi

if [ "$ALL" = 1 ]; then
  step "Deleting $RUTLI_STATE_DIR"
  rm -rf "$RUTLI_STATE_DIR"
else
  step "Deleting the generated certificates, seal secret and settings"
  rm -rf "$RUTLI_STATE_DIR/certs"
  rm -f "$SEAL_SECRET_FILE" "$SETTINGS_FILE" "$RUTLI_STATE_DIR/gen-certs.log"
fi

echo "Done."
