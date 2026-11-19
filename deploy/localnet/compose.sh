#!/usr/bin/env bash
# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# `docker compose` for the running LocalNet quickstart, with the files and variables up.sh used.
#
#   deploy/localnet/compose.sh ps
#   deploy/localnet/compose.sh logs -f cosigner1
#   deploy/localnet/compose.sh stop cosigner3
#   deploy/localnet/compose.sh run --rm rutli-operator verify-key --key-id … --expect-fingerprint …
#
# To start the stack or change its settings use up.sh; to remove it, down.sh.
set -euo pipefail

# shellcheck source=deploy/localnet/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

load_settings || die "no running stack recorded in $RUTLI_STATE_DIR; start one with deploy/localnet/up.sh"
export_env
compose "$@"
