#!/bin/sh
# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# One-shot init for the LocalNet quickstart (service `rutli-init` in compose.rutli.yaml). Runs as
# root inside the cosigner image and copies the dev certificates from the host into named volumes,
# owned by the user that reads them:
#
#   /out/cosigner<i>   ca.crt + cosigner<i>.{crt,key}   uid 10001 (the cosigner image's user)
#   /out/operator      ca.crt + operator.{crt,key}      uid 10001 (rutli-operator runs that image)
#   /out/driver        ca.crt + driver.{crt,key}        the Canton image's user (RUTLI_CANTON_UID)
#   /out/driver-state  empty, for the driver's audit log and signing journal; same user
#
# Why not bind-mount the certificates directly: on Linux a bind mount keeps the host's ownership,
# and the keys are 0600 for whoever ran up.sh, so neither container user could read them without
# sudo or world-readable keys. Each cosigner gets a volume with its own key only.
set -eu

SRC=/src
CANTON_UID="${RUTLI_CANTON_UID:-}"
case "$CANTON_UID" in
  '' | *[!0-9]*)
    echo "rutli-init: RUTLI_CANTON_UID is not set to a numeric uid (got '$CANTON_UID'); start the stack with deploy/localnet/up.sh" >&2
    exit 1
    ;;
esac

need() {
  for f in "$@"; do
    [ -r "$SRC/$f" ] || {
      echo "rutli-init: $SRC/$f is missing or unreadable; run deploy/localnet/up.sh" >&2
      exit 1
    }
  done
}

install_set() { # owner  target-dir  files...
  owner="$1"
  dir="$2"
  shift 2
  need "$@"
  chmod 0700 "$dir"
  for f in "$@"; do
    cp -f "$SRC/$f" "$dir/$f"
  done
  chown -R "$owner" "$dir"
  chmod 0500 "$dir"
  chmod 0400 "$dir"/*
}

for i in 1 2 3; do
  install_set 10001 "/out/cosigner$i" ca.crt "cosigner$i.crt" "cosigner$i.key"
done
install_set 10001 /out/operator ca.crt operator.crt operator.key
install_set "$CANTON_UID" /out/driver ca.crt driver.crt driver.key

chown "$CANTON_UID" /out/driver-state
chmod 0700 /out/driver-state

echo "rutli-init: certificates installed (cosigners and operator uid 10001, driver uid $CANTON_UID)"
