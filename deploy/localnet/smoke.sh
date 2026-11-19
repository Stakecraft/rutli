#!/usr/bin/env bash
# Copyright 2026 StakeCraft
# SPDX-License-Identifier: Apache-2.0
#
# Smoke check for the LocalNet quickstart: does the app-user participant really use Rütli, and not
# keys of its own? Run it after up.sh. Prints one line per check and ends with PASS or FAIL.
#
#   deploy/localnet/smoke.sh
#
# What it looks at:
#   1. The three cosigners are healthy, on mutual TLS with sealed shares, and enforce the policy.
#   2. Canton loaded the Rütli driver.
#   3. The driver's audit log: the participant's keys were generated through the driver, under this
#      participant's key-id prefix, and it signs with a signing intent.
#   4. The node's identity is a key of the cluster: the cosigners, asked with the operator
#      certificate, hold shares of a key whose fingerprint is the participant's namespace.
#   5. One real action: a wallet tap for app-user succeeds and leaves new signatures in the audit
#      log.
#
# Needs docker and openssl on the host. Reads only; the tap adds test coins to the app-user wallet.
set -euo pipefail

# shellcheck source=deploy/localnet/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

need_cmd docker openssl
load_settings || die "no running stack recorded in $RUTLI_STATE_DIR; start one with deploy/localnet/up.sh"
export_env

TAP_TIMEOUT="${TAP_TIMEOUT:-300}" # seconds to keep trying the tap (the validator buys traffic first)
FAIL=0
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { printf '  ok    %-44s %s\n' "$1" "${2:-}"; }
fail() {
  printf '  FAIL  %-44s %s\n' "$1" "${2:-}"
  FAIL=1
}
info() { printf '        %s\n' "$1"; }

# Lines of file $2 matching the fixed string $1 (0 when none; grep -c alone would end the script).
count() { grep -c -F -- "$1" "$2" || true; }

# ---------------------------------------------------------------------------------------------
echo "1. Cosigner cluster"
for i in 1 2 3; do
  svc="cosigner$i"
  log="$TMP/$svc.log"
  health="$(service_health "$svc")"
  if [ "$health" = "healthy" ]; then pass "$svc health" "healthy"; else fail "$svc health" "$health"; fi

  compose logs --no-color --no-log-prefix "$svc" >"$log" 2>&1 || true
  if grep -q -F "mutual TLS enabled" "$log" && ! grep -q -F "running WITHOUT TLS" "$log"; then
    pass "$svc transport" "mutual TLS"
  else
    fail "$svc transport" "no 'mutual TLS enabled' in its log"
  fi
  if grep -q -F "share sealing enabled" "$log" && ! grep -q -F "share sealing DISABLED" "$log"; then
    pass "$svc key shares" "sealed at rest"
  else
    fail "$svc key shares" "no 'share sealing enabled' in its log"
  fi
  policy="$(grep -F "signing policy" "$log" | tail -n 1 || true)"
  missing=""
  for flag in "require_intent=true" "require_ceremony_intent=true" "signer_acl_required=true" "signer_may_refresh=false"; do
    case "$policy" in
      *" $flag"*) ;;
      *) missing="$missing $flag" ;;
    esac
  done
  if [ -n "$policy" ] && [ -z "$missing" ]; then
    pass "$svc signing policy" "intents and key ACL required"
  else
    fail "$svc signing policy" "not in its log:${missing:- the 'signing policy' line}"
  fi
done

# ---------------------------------------------------------------------------------------------
echo "2. Canton"
canton_health="$(service_health canton)"
if [ "$canton_health" = "healthy" ]; then pass "canton health" "healthy"; else fail "canton health" "$canton_health"; fi

# Canton logs JSON at DEBUG; keep only the line we need.
loaded="$(compose logs --no-color --no-log-prefix canton 2>/dev/null \
  | grep -o 'Loaded driver rutli[^"\\]*' | tail -n 1 || true)"
if [ -n "$loaded" ]; then pass "KMS driver" "$loaded"; else fail "KMS driver" "no 'Loaded driver rutli' in canton's log"; fi

# ---------------------------------------------------------------------------------------------
echo "3. Driver audit log (/rutli-state/audit.jsonl in the canton container)"
AUDIT="$TMP/audit.jsonl"
read_audit() { compose exec -T canton cat /rutli-state/audit.jsonl >"$AUDIT" 2>/dev/null || : >"$AUDIT"; }
signs_ok() { grep -F '"op":"sign"' "$AUDIT" | grep -c -F 'outcome=ok' || true; }

read_audit
if [ -s "$AUDIT" ]; then
  pass "audit log" "$(wc -l <"$AUDIT" | tr -d ' ') entries"
else
  fail "audit log" "missing or empty: the participant has not used the driver"
fi

grep -F '"op":"generate' "$AUDIT" | grep -F 'outcome=ok' \
  | sed -n 's/.*keyId=\([A-Za-z0-9_-]*\).*/\1/p' >"$TMP/keys" || true
n_keys="$(wc -l <"$TMP/keys" | tr -d ' ')"
n_frost="$(count "${KEY_PREFIX}frost-" "$TMP/keys")"
n_hosted="$(count "${KEY_PREFIX}rutli-" "$TMP/keys")"
n_foreign="$(grep -c -v -F "$KEY_PREFIX" "$TMP/keys" || true)"
if [ "$n_frost" -ge 2 ]; then
  pass "Ed25519 keys born by FROST DKG" "$n_frost"
else
  fail "Ed25519 keys born by FROST DKG" "$n_frost (expected the namespace and the signing key)"
fi
if [ "$n_hosted" -ge 1 ]; then
  pass "encryption key hosted by the cluster" "$n_hosted"
else
  fail "encryption key hosted by the cluster" "0"
fi
if [ "$n_keys" -gt 0 ] && [ "$n_foreign" = "0" ]; then
  pass "every key id under the prefix" "$KEY_PREFIX"
else
  fail "every key id under the prefix" "$n_foreign of $n_keys outside $KEY_PREFIX"
fi
while IFS= read -r k; do info "$k"; done <"$TMP/keys"

n_signs="$(signs_ok)"
if [ "$n_signs" -gt 0 ]; then pass "signatures through the cluster" "$n_signs"; else fail "signatures through the cluster" "0"; fi
# A sign carries `intent=<request id in hex>`; `intent=off` or `intent=none` means it went without.
n_no_intent="$(grep -F '"op":"sign"' "$AUDIT" | grep -F 'outcome=ok' | grep -c -v 'intent=[0-9a-f]\{16,\}' || true)"
if [ "$n_signs" -gt 0 ] && [ "$n_no_intent" = "0" ]; then
  pass "signatures with a signing intent" "all"
else
  fail "signatures with a signing intent" "$n_no_intent of $n_signs without one"
fi
n_failed="$(count 'outcome=failed' "$AUDIT")"
if [ "$n_failed" = "0" ]; then
  pass "failed driver operations" "0"
else
  info "note: $n_failed failed driver operation(s) in the audit log (grep outcome=failed)"
fi

# ---------------------------------------------------------------------------------------------
echo "4. The node's identity is a key of the cluster"
# LocalNet's validator API takes HS256 tokens signed with the secret "unsafe" (dev only).
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() { # subject audience
  local h p s
  h="$(printf '%s' '{"alg":"HS256","typ":"JWT"}' | b64url)"
  p="$(printf '{"sub":"%s","aud":"%s"}' "$1" "$2" | b64url)"
  s="$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -hmac unsafe -binary | b64url)"
  printf '%s.%s.%s' "$h" "$p" "$s"
}
splice_env() { compose exec -T splice printenv "$1" 2>/dev/null | tr -d '\r\n' || true; }
json_str() { sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1; }

WALLET_USER="$(splice_env AUTH_APP_USER_WALLET_ADMIN_USER_NAME)"
WALLET_USER="${WALLET_USER:-app-user}"
AUDIENCE="$(splice_env AUTH_APP_USER_AUDIENCE)"
AUDIENCE="${AUDIENCE:-https://canton.network.global}"
PORT_SUFFIX="$(splice_env VALIDATOR_ADMIN_API_PORT_SUFFIX)"
VALIDATOR_URL="http://localhost:2${PORT_SUFFIX:-903}/api/validator"
TOKEN="$(jwt "$WALLET_USER" "$AUDIENCE")"

# Calls the app-user validator's wallet API from inside the splice container (the image has curl,
# its health check uses it). Prints the response body, then the HTTP status on a line of its own.
wallet_api() { # METHOD PATH [JSON-BODY]
  if [ -n "${3:-}" ]; then
    compose exec -T splice curl -sS -m 90 -w '\n%{http_code}\n' -X "$1" \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d "$3" "$VALIDATOR_URL$2" 2>&1 || true
  else
    compose exec -T splice curl -sS -m 90 -w '\n%{http_code}\n' -X "$1" \
      -H "Authorization: Bearer $TOKEN" "$VALIDATOR_URL$2" 2>&1 || true
  fi
}
http_code() { printf '%s\n' "$1" | tail -n 1 | tr -d '\r'; }
http_body() { printf '%s\n' "$1" | sed '$d'; }

out="$(wallet_api GET /v0/wallet/user-status)"
party="$(http_body "$out" | json_str party_id)"
fingerprint="${party##*::}"
case "$fingerprint" in
  1220*) pass "app-user party" "$party" ;;
  *)
    fail "app-user party" "wallet API answered $(http_code "$out"): $(http_body "$out" | head -c 200)"
    fingerprint=""
    ;;
esac

ns_key="$(grep -F '"op":"generateSigningKeyPair"' "$AUDIT" | grep -F 'outcome=ok' \
  | sed -n 's/.*name=[^ ]*namespace[^ ]* .*keyId=\([A-Za-z0-9_-]*\).*/\1/p' | head -n 1 || true)"
ns_key="${ns_key:-${KEY_PREFIX}frost-namespace}"
if [ -n "$fingerprint" ]; then
  # The party lives in the participant's namespace, so the part after `::` is the fingerprint of
  # the namespace key. verify-key asks every cosigner for its view of that key id and compares.
  if compose run --rm -T rutli-operator verify-key --key-id "$ns_key" \
    --expect-fingerprint "$fingerprint" >"$TMP/verify" 2>&1; then
    pass "cluster holds the namespace key" "$ns_key"
  else
    fail "cluster holds the namespace key" "verify-key failed for $ns_key"
  fi
  sed 's/^/        /' "$TMP/verify"
else
  fail "cluster holds the namespace key" "skipped: no party id"
fi

# ---------------------------------------------------------------------------------------------
echo "5. One real action: a wallet tap for $WALLET_USER"
before="$(signs_ok)"
deadline=$((SECONDS + TAP_TIMEOUT))
contract=""
while :; do
  out="$(wallet_api POST /v0/wallet/tap '{"amount":"10.0"}')"
  if [ "$(http_code "$out")" = "200" ]; then
    contract="$(http_body "$out" | json_str contract_id)"
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then break; fi
  info "tap not accepted yet (HTTP $(http_code "$out")); the validator may still be buying traffic, retrying"
  sleep 10
done
if [ -n "$contract" ]; then
  pass "tap of 10 coins" "contract $(printf '%s' "$contract" | cut -c1-16)…"
else
  fail "tap of 10 coins" "HTTP $(http_code "$out"): $(http_body "$out" | head -c 300)"
fi

read_audit
after="$(signs_ok)"
if [ "$after" -gt "$before" ]; then
  pass "new signatures during the tap" "$((after - before)) (now $after)"
else
  fail "new signatures during the tap" "none: $before before, $after after"
fi
last_sign="$(grep -F '"op":"sign"' "$AUDIT" | tail -n 1 | cut -c1-260 || true)"
[ -z "$last_sign" ] || info "last: $last_sign"

out="$(wallet_api GET /v0/wallet/balance)"
balance="$(http_body "$out" | json_str effective_unlocked_qty)"
if [ -n "$balance" ]; then
  pass "wallet balance" "$balance"
else
  info "note: could not read the wallet balance (HTTP $(http_code "$out"))"
fi

# ---------------------------------------------------------------------------------------------
echo
if [ "$FAIL" = "0" ]; then
  echo "SMOKE: PASS. The app-user participant's keys live in the Rütli cluster and it signs through it."
else
  echo "SMOKE: FAIL. See the lines marked FAIL above and README.md, Troubleshooting."
  exit 1
fi
