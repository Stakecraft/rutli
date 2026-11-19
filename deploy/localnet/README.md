# Rütli on Splice LocalNet

Splice's LocalNet (a super validator, the global synchronizer and a validator, all in local
containers) with the `app-user` participant on a local 2-of-3 Rütli cluster. Use it to try Rütli
against a real Splice stack without touching a real node.

What you get:

- **Three cosigners** with mutual TLS, sealed key shares and the strict signing policy: signing and
  ceremony intents required, a key ACL per client certificate, no refresh by the driver.
- **The `app-user` participant on Rütli, with no local key state.** Its namespace and signing keys
  are Ed25519 keys born by FROST DKG in the cluster. Its encryption key is an ECIES P-256 key hosted
  by the cluster (`delegate = "none"`). Hosted keys are replicated whole keys, not threshold shares;
  see [docs/hosted-keys.md](../../docs/hosted-keys.md).
- **The rest of LocalNet unchanged:** the `sv` participant, sequencer and mediator keep Canton's
  own keys. So does `app-provider` if you turn it on.

Dev only: one host, one shared seal secret, throwaway keys and certificates.

## Five-minute path

Prerequisites: Docker with Compose 2.24 or later and about 8 GB of memory for Docker, `git`,
`curl`, `openssl`, and a clone of this repository. The first run pulls several GB of images.

```sh
deploy/localnet/up.sh        # about 5 minutes once the images are pulled
deploy/localnet/smoke.sh     # proves app-user signs through Rütli; ends in SMOKE: PASS
```

Then open the wallet at <http://wallet.localhost:2000> and log in as `app-user`. Each tap there is
signed by the cluster: watch `deploy/localnet/compose.sh logs -f cosigner1`.

Tear down, keys included:

```sh
deploy/localnet/down.sh
```

## What `up.sh` does

1. Checks Docker and Compose.
2. Fetches LocalNet's compose files (`cluster/compose/localnet`, about 40 small text files) from the
   Splice repository at tag `v0.10.1`, and refuses them unless the tag is at the expected commit.
   To use an extracted Splice release bundle instead, set
   `LOCALNET_DIR=<bundle>/docker-compose/localnet`.
3. Downloads `rutli-driver-0.4.0.jar` from the GitHub release and checks its SHA-256. To use a jar
   you built (`sbt driver/assembly`), set `RUTLI_DRIVER_JAR=<path>`.
4. Generates dev certificates with [`scripts/gen-frost-certs.sh`](../../scripts/gen-frost-certs.sh):
   a cluster CA, three cosigners, the driver and the operator. It deletes the CA key right away.
5. Generates a seal secret for the cosigners' key shares.
6. Starts LocalNet's `sv` and `app-user` profiles with [`compose.rutli.yaml`](compose.rutli.yaml) on
   top. The overlay:
   - starts `rutli-init`, which copies each certificate into a volume owned by the user that reads
     it ([`docker/rutli-init.sh`](docker/rutli-init.sh)), so no key has to be world-readable;
   - starts `cosigner1..3` from the pinned `rutli-cosigner:0.4.0` image with the configs in
     [`config/`](config);
   - mounts the driver jar into LocalNet's `canton` container, puts it on the classpath
     (`EXTRA_CLASSPATH`) and sets `canton.participants.app-user.crypto` through
     `ADDITIONAL_CONFIG_RUTLI_KMS`, which the Canton image's entrypoint loads after LocalNet's own
     config. LocalNet's images stay as they are;
   - makes `canton` wait for the three cosigners.
7. Waits until the validator apps are healthy. On its first start the app-user validator initializes
   its participant: the participant generates its keys through the driver (DKG in the cluster) and
   signs its identity transactions with them.

Everything `up.sh` writes goes to `deploy/localnet/.state/` (ignored by git): the fetched files, the
jar, the certificates and keys, the seal secret, and `settings.sh`, which the other scripts read.
The Compose project is `rutli-localnet`, so its volumes are separate from a plain LocalNet.

| Script | Does |
|---|---|
| `up.sh` | Prepares and starts the stack. Safe to run again |
| `smoke.sh` | Checks that the participant uses Rütli. Ends in `SMOKE: PASS` or `SMOKE: FAIL` |
| `compose.sh <args>` | `docker compose` with the stack's files and variables: `ps`, `logs`, `stop`, `start`, `exec` |
| `down.sh` | Removes containers, volumes, certificates and the seal secret. `--all` also deletes the downloads |

## Confirm it really runs on Rütli

`smoke.sh` checks, in order:

1. **The cluster:** each cosigner is healthy and logs `mutual TLS enabled`, `share sealing enabled`
   and a `signing policy` line with `require_intent=true require_ceremony_intent=true
   signer_acl_required=true signer_may_refresh=false`.
2. **Canton** logs `Loaded driver rutli (API v1) build 0.4.0`.
3. **The driver's audit log** (`/rutli-state/audit.jsonl` in the `canton` container) shows the keys
   generated through the driver: two FROST keys (`localnet-app-user-frost-namespace`,
   `-frost-signing`) and one hosted key (`localnet-app-user-rutli-enc-encryption-…`), every id under
   the participant's prefix, and `sign` entries with `outcome=ok` and an `intent=<hex>`.
4. **The node's identity is the cluster's key:** the app-user party id is
   `app_user_…::1220<fingerprint>`, and the part after `::` is the fingerprint of the participant's
   namespace key. `rutli-cosigner verify-key`, run with the operator certificate (it cannot sign),
   asks every cosigner for its share of `localnet-app-user-frost-namespace` and checks that they
   agree on a group key with that fingerprint.
5. **One real action:** a wallet tap of 10 coins for `app-user` through the validator API. It must
   succeed and leave new `sign … outcome=ok` entries in the audit log. The validator buys traffic
   first after a fresh start, so the tap is retried for up to five minutes (`TAP_TIMEOUT`).

By hand:

```sh
deploy/localnet/compose.sh logs canton | grep -o 'Loaded driver rutli[^"]*'
deploy/localnet/compose.sh exec canton cat /rutli-state/audit.jsonl | tail -n 5
deploy/localnet/compose.sh logs cosigner1 | grep 'signing policy'
deploy/localnet/compose.sh exec cosigner1 ls /data/keys    # one share per FROST key, plus the hosted key
```

Try the threshold: stop one cosigner, tap again in the wallet, and it still signs. Stop a second
one and signing stops until you start one again.

```sh
deploy/localnet/compose.sh stop cosigner3
deploy/localnet/compose.sh start cosigner3
```

## Ports

The cosigners publish no ports; Canton reaches them on LocalNet's Docker network. LocalNet's own
ports are unchanged and bound to 127.0.0.1:

| Port | What |
|---|---|
| 2000 | app-user wallet and ANS UIs (`wallet.localhost`, `ans.localhost`) |
| 4000 | SV, scan and SV wallet UIs (`sv.localhost`, `scan.localhost`, `wallet.localhost`) |
| 2901, 2902, 2975, 2903 | app-user participant ledger, admin, JSON APIs, validator API |
| 4901, 4902, 4975, 4903 | the same for the sv participant |
| 5432 | Postgres |

`*.localhost` resolves to 127.0.0.1 on most systems; if not, add the names to `/etc/hosts`. The
port variables of LocalNet's `env/common.env` (for example `APP_USER_UI_PORT`) still apply.

## Options

| Variable | Default | Effect |
|---|---|---|
| `LOCALNET_DIR` | fetched | LocalNet's files from an extracted Splice release bundle |
| `SPLICE_VERSION` | `0.10.1` | Splice image tag. Another version needs `LOCALNET_DIR` from its bundle; Rütli is tested on 0.10.1 |
| `RUTLI_DRIVER_JAR` | release 0.4.0 | A driver jar you built |
| `RUTLI_COSIGNER_IMAGE` | `rutli-cosigner:0.4.0` by digest | Another cosigner image |
| `APP_PROVIDER_PROFILE` | `off` | `on` also runs LocalNet's app-provider validator, on Canton's own keys |

Settings are recorded at the first `up.sh` and kept until `down.sh`.

## Known limits

- **One participant on Rütli.** Moving `sv` or `app-provider` onto the same cluster needs its own
  `frost.key-prefix`, its own driver certificate and a `signer_acl` entry for it, set before its
  first start. Without a distinct prefix a second participant is silently handed the first one's
  keys ([docs/architecture.md](../../docs/architecture.md), "One cluster, several participants").
- **The keys are set at first start.** The participant is born on Rütli; the prefix and the key
  backend cannot change afterwards. `down.sh` and `up.sh` start over with new keys.
- **Not a production setup:** one host for all three cosigners, a shared seal secret in an
  environment variable instead of per-node seal bundles, generated certificates, LocalNet's unsafe
  auth. For production see [docs/key-ceremony.md](../../docs/key-ceremony.md) and
  [deploy/k8s](../k8s).
- **Not alongside another LocalNet.** LocalNet names its containers (`canton`, `postgres`, …) and its
  network (`localnet`) the same in every project, so stop any other LocalNet first.
- **Splice does not support KMS on its Compose bundles.** This is a test harness built on them.
- Restarting the stack keeps the keys (`compose.sh stop` / `start`), but the cosigners need the seal
  secret and certificates in `.state/`. If they are gone, `up.sh` refuses to reuse the old volumes;
  run `down.sh`.

## Troubleshooting

- **`up.sh` stops with "dependency failed to start" or canton restarts in a loop.** See what the
  driver says: `deploy/localnet/compose.sh logs canton | grep -i rutli | tail`. A cosigner refusal
  names its reason (`intent`, `acl`, …); check `compose.sh logs cosigner1`.
- **Cosigners exit at start.** `compose.sh logs cosigner1`. A config error names the file and the
  key. "Permission denied" on a certificate: `rutli-init` did not run; `compose.sh logs rutli-init`.
- **The tap keeps failing with 503** right after a fresh start: the validator is still buying
  traffic. Wait a few minutes, then run `smoke.sh` again.
- **Out of memory** (containers killed, exit 137): give Docker more memory. LocalNet's limits are in
  its `resource-constraints.yaml`.
- **Port already in use:** another LocalNet or Postgres is running. Stop it, or change LocalNet's
  port variables.
