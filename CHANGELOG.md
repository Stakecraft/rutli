# Changelog

All notable changes to Rütli are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow [SemVer](https://semver.org/).

Upgrading a 0.4.x cluster to 0.5.0: [docs/upgrading-to-0.5.md](docs/upgrading-to-0.5.md).

## [Unreleased]

## [0.5.0-rc.2] — 2026-11-28

_Second release candidate of 0.5.0. This section lists the changes since 0.5.0-rc.1. [docs/upgrading-to-0.5.md](docs/upgrading-to-0.5.md) is the upgrade path from 0.4.x, with the 0.5.0-rc.1 section below. For a cluster that already runs 0.5.0-rc.1: run the 0.5.0-rc.2 `check-config` against each cosigner's config first. Then upgrade the driver, then the cosigners one at a time, and create no hosted key while the cluster runs mixed versions. Three things to check: a driver certificate is now held to its ACL entry on the status RPCs ("Security"); a `production` config must not turn the refresh interval off (`0`) or set it below 72 h ("Changed"); and `verify-key --sign-test` and `keyfile prove` are run with the 0.5.0-rc.2 binary, and only once every cosigner runs 0.5.0-rc.2 or later: a 0.5.0-rc.1 cosigner still answers the version 1 sign test, which this `verify-key` refuses ("Changed")._

### Security

- **The status RPCs apply the per-key ACL to the driver role.** `KeyStatus`, `HostedKeyStatus` and
  `CeremonySignTest` checked the caller's role and pin only. A certificate on `signer_allowlist` is
  now held to its `signing_policy.signer_acl` entry on these three RPCs as on `Sign` and `Dkg`,
  `signer_acl_required` included, and a `CeremonySignTest` the ACL refuses takes nothing from the
  key's sign-test budget. The operator role still reads every key, and the refresher role keeps
  `KeyStatus` for every key. A driver certificate without a `signer_acl` entry reads every key while
  `signer_acl_required` is off, as before, and none once it is on. Upgrade note: `verify-key`,
  `verify-hosted` and `key show` run with a driver certificate now follow that certificate's ACL;
  for a key it does not cover, run them with the operator certificate (`operator_allowlist`).

### Added

- **The cluster suite runs the split ceremony first** (`migration` suite): an existing Canton
  namespace key (a Canton 3.6.1 test export) is brought in on the cluster by `scripts/e2e-migration.sh`
  itself (`E2E_ENV=k8s E2E_STAGES=ceremony`), with every cosigner command in the live pods, the
  dealer in a network-less pod of its own, the gates, the refresh and the destruction checks. The
  imported key then signs as the namespace-class key during the disruptions and the upgrade. With
  the upgrade suite, the dealer is built from the previous release (`frost/Dockerfile.dealer`).
  Test tooling only.

- **Helm chart: a per-node `nodeSelector`.** `nodes[].nodeSelector` is merged over the global `nodeSelector` for that cosigner only, so each cosigner can be placed on its own site. Set it before the first install: a volume bound in one zone keeps its pod there.
- **Cluster suite: the cosigners' placement is fixed and recorded.** The deploy pins cosigner `<id>` to a node labelled `rutli-perf/cosigner=<id>`; `cluster.json` records each cosigner's node and zone, and `compare.py` does not compare the latency of runs whose cosigners were placed differently.

### Changed

- **`verify-key --sign-test` signs a version 2 message, bound to the quorum, the sharing and a fresh
  challenge.** For every call `verify-key` draws a 32-byte challenge (`CeremonySignTestRequest.challenge`,
  forwarded to the members as `SignRound1Request.sign_test_challenge`). The message is `0x1220 ‖
  SHA-256` over a domain tag and the length-prefixed ceremony id, key id, epoch, PKP digest, sorted
  signer set and challenge. The leader and every member compute it from their own live share, and a
  member joins only a quorum of exactly `t` distinct cosigners of the key's roster that includes it,
  with or without a signing policy; a sign-test round that carries a signing intent is refused.
  `verify-key` recomputes it from the epoch and digest every node reported. The report states
  `sign_test_message_version`. A request without a challenge (a `verify-key` of 0.4.x or
  0.5.0-rc.1) still gets the version 1 message until 0.6 (#325); a `verify-key` of 0.5.0-rc.2 or
  later refuses a version 1 answer, which is all a cosigner of 0.4.x or 0.5.0-rc.1 gives, so run
  `verify-key --sign-test` and `keyfile prove` only after every cosigner runs 0.5.0-rc.2 or later. Every
  `keyfile prove` marker records the message version its report declares (`message_version`; a
  marker without it reads as version 1, one of an unknown version proves nothing); version 2 needs a
  distinct challenge on every row. A marker is never replaced by a lower version for the same
  sharing, and `keyfile prove` locks the marker while it writes. A version 1 marker still counts for
  `backup-retain`, which prints a `BACKUP_RETENTION_WARNING … proof=version-1` line until the epoch
  is proven again with a version 2 sign test.

- **The production profile requires the refresh interval.** Under `profile: production` a cosigner
  now refuses to start, and `check-config` lists a required finding, when
  `signing_policy.refresh_min_interval_secs` is `0` (off) or less than 259200 (72 h, the default).
  Before, a production node started with the interval turned off and only warned. Under `lab` the
  finding is logged and nothing is refused. `refresh_interval_waived_at`, the incident path for one
  refresh inside the interval, is unchanged. Upgrade note: a `production` config written for
  0.5.0-rc.1 that sets the key below 259200 must remove it or raise it; a config that does not set
  it needs no change.

### Fixed

- **A demotion that was held back no longer undoes a newer change of the preferred leader.** A
  cosigner that says it lacks a key loses the lead only when a later cosigner serves the call,
  which can be seconds after its answer. If another call moved the preferred leader in between,
  the late demotion could move it again, also onto a cosigner that call had just found
  unreachable; and so could the step that makes the cosigner that served the preferred leader.
  Both now move the lead only if nothing has moved it since the call saw it, and the demotion
  records the time of the cosigner's answer, not the time the call ended. (The fault
  affected 0.5.0-rc.1 and no final release. No configuration change is needed.)

- **Sign journal retention keeps the last day's entries and the newest segment.** The cosigner
  rebuilds its per-key sign rate limit from the journal's last 24 h when it opens a key's journal.
  Retention now keeps what that needs:
  - neither the size cap (`signing_policy.journal_max_mib_per_key`) nor the age limit deletes a
    segment whose newest entry is less than a day old, or whose last entry cannot be read. A key
    that writes more than the cap in a day stays above it until those entries age out; this is
    logged and counted in the new `rutli_sign_journal_over_cap_total`;
  - retention runs only right after the cosigner appended and synced an entry itself, never when a
    journal is opened, never deletes the current segment or the newest segment that holds entries,
    syncs the directory after each deletion, and stops at a segment it cannot read;
  - the rate limit is read back by each segment's newest entry, not its first;
  - a segment file is always created new: an existing file of that name is an error and is never
    truncated. A new segment's name always sorts after the current one;
  - the key directory is synced each time a journal is opened, and an error while listing it is
    returned instead of being read as a shorter listing;
  - links between segments are checked across empty segments, sequence numbers included;
  - a segment read on open that starts the hash chain afresh without being the key's first segment
    is logged and counted in the new `rutli_sign_journal_chain_restarts_total`; the journal still
    opens;
  - `check-config` reports an advisory finding when `journal_max_mib_per_key` is below an estimate
    of one day's journal at the highest daily sign limit (one share per charge, 600 bytes each,
    plus 8 MiB).

  No configuration change is needed. A journal above the cap with entries older than a day is
  trimmed after the first sign that follows a start or a rotation.

- **A sign can recover within the call at the first failover after cosigners restarted.** The
  driver keeps one channel per cosigner and sends nothing over the channels of the cosigners that do not lead. A
  cosigner that restarted meanwhile, above all one that came back under another address, left its
  channel unusable for one call: when the leader then went down, the driver failed over to
  cosigners that were up, every attempt failed with `UNAVAILABLE: io exception` before the request
  was sent, and the sign ended with "no cosigner left to try" (0.5.0-rc.1 during a rolling restart;
  Canton's retry succeeded). Now a call that failed at every cosigner can make one more attempt, at
  a cosigner its request was never sent to: it waits for one of their channels to reconnect, at
  most one attempt deadline and within `request-timeout`, and asks that cosigner once. If no
  channel reconnects in that time the call fails as it would have, and Canton retries it. This
  second pass does not repeat a request at a cosigner that may have seen it. It applies to signs
  and to the other calls that share the sign's failover walk; the generation of a hosted key, the
  group-key agreement and calls on an EC hosted key (ECIES) are unchanged. A call that fails at
  every cosigner while the request to at least one of them could not be sent (a cosigner that is
  down, a TLS handshake that fails) now takes up to one attempt deadline longer to fail.
- **The driver logs why an attempt failed at the transport level.** The WARN line of a failed
  attempt names the exception under the gRPC status (`UNAVAILABLE: io exception; cause:
  AnnotatedConnectException: … Connection refused: <host>/<address>`) and says when the request
  was not sent.

### Build

- **The release assets check caches sbt and the driver's dependencies.** It failed on a pull request
  because the sbt launcher could not download sbt itself (Maven Central answered HTTP 429 for 17
  minutes); it now restores them from the cache that `setup-java` keeps, as the unit-test job does.
  The release build still uses no cache; `docs/releasing.md` says that a 429 there fails before
  anything is signed and the failed jobs can be re-run.

- **The cluster suite runs the operator's and the refresher's commands from the cosigners' own
  image.** Its migration stage holds the split ceremony on the previous release's cosigners, but ran
  `verify-key --sign-test` in the load generator pod, which is the build under test; a
  `verify-key` of 0.5.0-rc.2 or later refuses the version 1 sign test of a 0.4 cluster, so the stage
  failed on main
  (#355). `scripts/e2e-migration-env-k8s.sh` now starts a pod `rutli-perf-client` from the image
  cosigner 1 runs and removes it at the end. `E2E_LOADGEN_POD` is gone; `E2E_CLIENT_SECRET` names
  the Secret with the client certificates (default `rutli-perf-driver`).

## [0.5.0-rc.1] — 2026-11-25

_First release candidate of 0.5.0, the release the external audit reviews. Pre-1.0 and not yet externally audited: for soak and review, not for production key custody. **Several defaults change and some settings are required before a node starts** (peer TLS key pins, the production profile, signing intents, a minimum interval between refreshes): read "Changed (operators must act)" and "Changed (breaking default)" below, and follow [docs/upgrading-to-0.5.md](docs/upgrading-to-0.5.md) in order: the driver first, then the cosigners one at a time, and no hosted-key creation while the cluster runs mixed versions._

### Added

- **The cluster suite has a diagnostic pass** (`scripts/perf/cluster.py --diagnose`, see
  `docs/cluster-suite.md`): it measures the flush cost of the cosigners' volume, ramps the load
  around the throughput knee while recording each cosigner's CPU, CPU and IO pressure and writes,
  and repeats the overloaded rate over 2, 20 and 200 keys, to tell CPU, a per-key lock and the
  disk apart. `k8s-deploy.sh` gains `--generators N` and a diagnostic-only `--diagnostic-tmpfs`
  install whose results are never used as a baseline. Test tooling only; nothing changes in the
  cosigner, the driver or the chart.
- **A scenario that ends in an unexpected code says why in its log**: a verdict (the cosigners
  cut slow handshakes, the load generator was starved of CPU or descriptors, or undecided), the
  cosigners' handshake timeouts, accept errors, open connections and connection limit, the load
  generator's CPU throttling (Kubernetes) and peak descriptors against its limit, and the most
  frequent error messages. `rutli-loadgen` reports its own peak descriptors (`fd_peak`,
  `fd_limit`, Linux).
- **The contested-DKG check of `limit-ceremony` tests what clients do**: `rutli-loadgen dkg
  --retry-aborted N` retries a contended ceremony with jittered backoff and a fresh intent, and
  checks that an `ALREADY_EXISTS` points at the group key the winners answered. The ten clients of
  one key id must all end with that key or `ALREADY_EXISTS` for it.
- **The cluster suite's load profile is measured** (`scripts/perf/profiles/devnet-validator.json`,
  a DevNet validator over 7 days): x1 is that load's shape, the average (0.063 signatures/s), its
  busiest minute (0.87/s) and its shortest burst (2.3/s), run one after another in every ramp step.
  The run reports the headroom factor of the whole shape and a headroom against each measure; a
  phase that fails drops out and the ramp goes on with the others. The former placeholder profile
  is `synthetic-ecdh.json`, labelled as synthetic: the measured validator sends no ECDH.

- **The cluster suite's load generator can follow the driver's deadlines**
  (`cluster.py --driver-deadlines`, or `--sign-attempt-timeout-secs` / `--attempt-timeout-secs` /
  `--request-timeout-secs`): a deadline per attempt, 5 s for signatures and 10 s for ECDH, with
  failover to the next cosigner, within a budget per call, so that
  disruption numbers say what a driver would see.

- **Signs can rotate over the healthy cosigners (`frost.sign-leader`, default `sticky`).** Every
  sign starts at one preferred leader (or at the next cosigner that has not answered another group
  key for that key): while it is healthy, that cosigner leads every signature, and the other two
  run their leader path only when a failover needs it. That stays the default.
  With `frost.sign-leader = rotate` each sign starts at the next cosigner in turn, among those not
  demoted within `frost.leader-recovery` and not answering another group key for that key. With
  the cosigners' choice of the second member, each node then leads about 1/3 of the signs and takes
  part in about 2/3. One call still has one attempt in flight, one signing intent and the same
  deadlines. Ceremonies and hosted-key calls stay on the preferred leader in both modes.
  - **Per-node sign rate limits:** under `rotate` the two cosigners that used to follow the leader
    take part in about 2/3 of a key's signatures instead of 1/2. A limit sized for the key's whole
    rate is unaffected. A limit sized for a non-leading node's old share needs raising before
    `rotate` is switched on.
  - **The default:** `sticky` in this release. Leaving the setting unset keeps the policy of
    earlier releases and does not switch rotation on. `rotate` has not yet run on the test stands
    for the two weeks asked of a default; it becomes the default in a later release.

- **`rutli-cosigner keyfile prove` records that an epoch of a FROST key is proven.** A refresh commit shows that the nodes agreed, not that the shares sign together; `verify-key --sign-test` shows that, but only on the workstation that ran it. `keyfile prove --key-id K --epoch E --report verify.json` takes the report of `verify-key --sign-test --json`, checks it against this node's own live epoch, sharing, group key, roster and threshold, and writes a clear marker `keys/.proven/<key>.<epoch>.json` (with the report's SHA-256 and the node's clock). A node whose live epoch differs cannot stamp. The report is the operator's statement; the node cannot check who produced it. New gauges `rutli_key_epoch_proven{key}` and `rutli_key_epoch_age_seconds{key}`, and a warning alert `RutliKeyEpochUnproven` (unproven, key file older than three days). **Upgrade note:** after upgrading, every key alerts until `keyfile prove` has been run for its live epoch on each node (`docs/ceremonies.md`, "Proving an epoch"). Backup retention (a later change) will keep older epochs until the newer one is proven.

- **`rutli-cosigner residue-scan`: an inventory of key files that are not the node's live state.**
  It reads `data_dir` and any backups you name (directories, plain tars, single key files), and
  lists:
  - plaintext key files;
  - files sealed under a DEK other than the current one;
  - older epochs of a live share;
  - key ids the node does not hold;
  - staged shares of ceremonies that are not in progress;
  - split-ceremony material;
  - copies of hosted keys and tombstones, each with a note that one copy of a hosted key is the
    whole key;
  - temps, unknown directories and a non-empty `lost+found`.

  `--legacy-master-env` reports whether the node's DEK is still the legacy master's derivation.
  The scan takes no lock and writes nothing, so it can run beside the daemon. It reports what it
  found on the paths given, never that a key is destroyed. Every report lists what a file walk
  cannot see: freed blocks, snapshots, copies elsewhere, core dumps and swap. Exit 0, 1 or 2;
  `--json` schema in `docs/residue-scan.md`.

- **The cluster suite runs under the production profile** (`scripts/perf/k8s-deploy.sh`), with
  everything it requires: operator and refresher roles, `signer_may_refresh: false`,
  `require_epoch_match`, key-file v2, a pinned cluster id, and two tenants whose driver
  certificates are pinned and limited to their own key prefixes. The matching load profile
  `scripts/perf/profiles/production.json` adds three key classes: the signing keys carry the
  measured ladder and the disruption load; each tenant's namespace key and hosted encryption key
  sign or decrypt once during every disruption and during the upgrade, within the driver's
  deadlines, and the namespace key's rate limit (10 a minute) must refuse the excess. The
  `limit-ceremony` refreshes run with the refresher's certificate. Its contested-DKG clients also retry
  `UNAVAILABLE` (a ceremony still resolving), which the driver hands Canton as retryable. `gen-frost-certs.sh` issues
  extra client certificates (`RUTLI_EXTRA_CLIENTS`). Test tooling only.

- **The load generator can start signatures as the driver's `frost.sign-leader` does**
  (`rutli-loadgen --sign-leader rotate|sticky`; `cluster.py --sign-leader`, implied as `rotate` by
  `--driver-deadlines`): rotate starts each signature at the next cosigner that has not failed in
  the last 60 s. The cluster suite's `disrupt` gains slow-node scenarios (one cosigner's node
  delayed 2.5 s under each policy, and 6 s under rotate) that record each cosigner's share of the
  signatures it led and took part in. Test tooling only.

- **`rutli-cosigner key show` and `key fingerprint`: read-only key commands** (`docs/admin-cli.md`).
  `key show --key-id ID [--expect-fingerprint FP] [--json]` asks every cosigner what it holds
  under an id and prints the public key, the Canton fingerprint (`1220…`), origin and epoch, and
  whether the nodes agree, for a FROST key or a cluster-hosted key (an id with the `rutli-` tag is
  read as hosted, any other as FROST, the cosigners' own rule). It runs the checks of `verify-key`
  and `verify-hosted` over the same two read-only RPCs with the same operator certificate; with
  `--expect-fingerprint` the verdict is the same. Without it the output is the cluster's own
  report, compared with nothing: do not take an import's or a migration's expected fingerprint
  from it. A report with any problem names no fingerprint for the cluster.
  `key fingerprint --in FILE` computes the fingerprint of a public key file offline
  (SubjectPublicKeyInfo as DER, PEM or hex, a Canton `keys.public.download` file, or a raw
  Ed25519 key as 64 hex digits). No new RPC, role, config key or wire change, and nothing that
  generates, imports or lists keys.

- **The cluster suite reports the cosigners' peer-call timings** per scenario, ramp step and
  diagnosis step (`peer_calls` in `cluster.json`, a table in the report): per call class the
  count, p50/p99/p99.9 and the share within a third of its deadline, with every call that misses
  that 3x margin flagged. The net-delay scenarios run at 50 and 150 ms by default. Test tooling
  only.

- **`RutliCosignerMemoryNearLimit`** warns when a cosigner's working set has been above 80 % of its
  memory limit for 5 minutes (Kubernetes, from cAdvisor and kube-state-metrics). The chart's
  `resources.limits.memory` default (320Mi) now states its rule: 1.5 times the highest working set
  the cluster suite measured, plus the memory-backed `/tmp`. `docs/performance.md` gives the
  measured peaks and about 75 KB per sign session in flight, for sizing a busier cluster.

- **Where a signature's time goes** (#186). New histograms: `rutli_sign_round1_duration_seconds`
  and `rutli_sign_round2_duration_seconds` (a member's rounds),
  `rutli_sign_journal_append_duration_seconds` (lock wait included),
  `rutli_nonce_marker_duration_seconds` and `rutli_intent_verify_duration_seconds`, each labelled
  `result` only, and `rutli_sign_journal_fsync_duration_seconds` (no labels). New gauges:
  `rutli_signs_in_flight` (signatures this node leads, raised and lowered as each starts and ends),
  and the async runtime's workers, alive tasks and global queue depth (`rutli_runtime_*` gauges),
  and the counter `rutli_runtime_busy_milliseconds_total` (busy ratio:
  `rate(..[5m]) / 1000 / rutli_runtime_workers`), both sampled from the key-store watchdog thread. The blocking-pool queue depth
  needs unstable tokio APIs and is not exported. Metrics only: nothing changes in what is signed,
  journaled or refused.

### Changed (operators must act)

- **Helm chart: a `helm upgrade` of a per-node install no longer restarts the cosigners; roll them
  with `scripts/upgrade-cosigners.sh`.** The three per-node StatefulSets now use
  `updateStrategy.type: OnDelete` (new value, default). Before, one `helm upgrade` restarted all three
  single-replica pods at once, and with threshold 2 of 3 nothing could sign until two were back:
  measured on a real three-node cluster, an outage of about 11 s and 54 of 750 signatures
  `UNAVAILABLE`. Now Helm changes the spec and restarts nothing; the script deletes one pod, waits
  until the replacement runs the new revision and is Ready, waits `--settle` seconds (default 120;
  use 300 on 0.4.x), checks all three are Ready, and takes the next. It is resumable, has `--only`,
  `--dry-run`, `--force` (restart nodes already on the target revision, for config-only changes),
  `--status` (running vs target revision and image per node) and `--allow-degraded` (the
  repair of one node that is not Ready, never a second node down). **Upgrade note:** after every
  `helm upgrade` that changes the pod template (image, resources, probes), run the script; until then
  the pods keep the old image, which `--status` and the new `RutliCosignerRolloutPending` alert
  (30 minutes) show. The `helm upgrade` that installs this chart version restarts no pod itself.
  `updateStrategy.type=RollingUpdate` restores the old behaviour. The legacy single StatefulSet is
  unchanged. Chart README, "Upgrading: one cosigner at a time".

### Changed (breaking default)

- **The production profile: `"profile": "production"` makes a cosigner refuse to start while any
  enforcement setting is off, and the Helm chart now defaults to it.** The threat model assumes TLS
  with peer key pins, per-node sealing, the operator and refresher roles, signing and ceremony intents, epoch match, the
  signer ACL and SPKI pins, rate limits, key-file v2 and a pinned cluster id. Several of these are
  off by default. Under `production` the node now names each one that is not set and stops. `lab`
  logs the same list and starts. Unset behaves as `lab` with a warning, and **becomes `production`
  in 0.6**. The new `rutli-cosigner check-config` prints the list without starting anything, under
  any profile (exit 0 clean, 1 required findings, 2 the config does not load). An approval rule for
  the namespace key is an advisory finding: reported, never refused. Table: `docs/production-profile.md`.
  - **Upgrade note.** The chart's new `profile: production` default stops an install that does not
    meet the list. Before `helm upgrade`, run `check-config` with the new image against the live
    config and fix what it lists, in the order `docs/production-profile.md` ("Upgrading") gives.
    Or set `profile: lab` for the upgrade and remove it once `check-config` exits 0. The chart
    refuses `production` with `topology: legacy` at render time. `deploy/k8s` ships with
    `production` and the enforcement that needs no per-cluster value. Fill in `clusterId`,
    `keyfile` and `signingPolicy.signer_pins` before the first apply. The compose examples set
    `lab`. A cosigner on 0.4.0 or 0.4.1 ignores `profile` and the peer pin keys (it rejects unknown
    keys only in `keyfile`), so a config written for this release gives none of those guarantees
    on such a binary: check the running version (`--version`, or the image digest) before relying
    on them.
- **The driver has the same profile: `profile = production` in `crypto.kms.config`.** It stops the
  participant at startup while any enforcement setting is off, and names each one. The settings
  are: backend `frost`; a delegate other than `software`; mTLS without `allow-expired-ca`; at least
  two endpoints, each with its own `tls-name`; `sign-intents` on; `cluster-id` set; the audit log
  and the signing journal; an HSM PIN from `pin-env`. A missing approval rule for the namespace key
  is advisory. `lab` logs the same list. Unset behaves as `lab` with a warning and becomes
  `production` in 0.6, so an existing driver config starts unchanged until then.
  `com.stakecraft.rutli.tools.ConfigCheck` lists the findings offline. A driver on 0.4.x ignores `profile`
  (it ignored every unknown key), so check the running version before relying on it.

- **A cosigner refuses to start on a config key it does not know.** Until now only the `keyfile`
  block was parsed strictly. A misspelt key such as `require_intnet`, or `requireIntent` in
  camelCase, was dropped without a word and the control it meant to set stayed at its default. Now
  every block of the config file (top level, `tls`, `peers`, `share_seal`, `hosted_keys`,
  `signing_policy` with its `rate_limits`, `rules` and `approvers`) refuses unknown keys. The error
  names the file, the key and its line, for example ``rutli-cosigner: configuration: config file
  /config/cosigner-1.json: unknown field `require_intnet`, expected one of … at line 48 column 20``.
  The same applies to the operator CLI, which reads the same file. No config shipped in `deploy/`
  carried an unknown key, and the configs the Helm chart renders for its CI values and the soak's
  values load unchanged. A unit test keeps the JSON configs under `deploy/frost` and `deploy/k8s`
  loading; the Helm renders were checked by hand.
- **The driver refuses a config key it does not know,** in every block of `crypto.kms.config`.
  Before, a misspelt key was ignored: `aproval { … }` meant no approval block, so every sign was
  auto-approved. The participant now stops at startup with `Unknown key` and the key's path, for
  example `frost.tls.allow-expired`.
- **`signing_policy.require_intent` is on by default** for every cosigner with TLS: a sign round
  without a valid client-signed signing intent is refused. Before, one cosigner's mesh certificate
  could lead a signature over any 34-byte digest and get a share from every peer that did not set
  `require_intent: true`. The setting now works like `require_ceremony_intent`: unset is on with TLS
  and off on a plaintext dev node, `true` without TLS is a config error, and `false` is the explicit
  opt-out, with a startup warning and `rutli_sign_intent_absent_total`. The split ceremony's sign
  test (`verify-key --sign-test`) needs no intent, as before. The TLS compose example keeps the
  default, so a hand-run `grpcurl … Signer/Sign` against it is refused; the CI smoke test runs on
  copies that opt out (`scripts/ci-frost-tls-smoke.sh`).

  **Upgrade note (from 0.4.0):**
  - Check the config for keys the cosigner does not know before you roll out: start one node, or
    run `rutli-cosigner --config <file> health` with the new image, and fix what it names. With
    Helm, check `signingPolicy` and `keyfile`, which are copied into the config as they are.
  - Do the same for the driver: check that the participant starts with your current
    `crypto.kms.config`. A key that used to do nothing now stops it.
  - A driver on 0.4.0-rc.3 or later with `frost.sign-intents` at its default (`on`) signs every
    sign, and a leader on 0.4.0 forwards that intent to its peers, so a rolling upgrade from 0.4.0
    keeps signing. A driver older than 0.4.0-rc.3, or one with `frost.sign-intents = off`, needs
    `require_intent: false` in `signing_policy` (`signingPolicy` in the Helm chart) on every node
    first. Remove it once the driver signs intents.
  - Clusters that already set `require_intent: true` see no change.
  - Docs: `docs/approval-quorum.md` ("Switching enforcement on"), `docs/security/threat-model.md`.
- **Cosigners pin each other's TLS keys, and a node with TLS refuses to start without the pins.**
  Before, a peer was any certificate with CN `cosignerN` under the cluster CA. A replaced node's old
  certificate stayed a valid peer until it expired, and whoever held the CA key could mint
  `cosignerN` and, from a position on the network, receive that node's round-2 packages in a DKG or
  refresh. Each roster entry now lists the SHA-256 of the SubjectPublicKeyInfo of that node's
  certificate, one or two values (two during a key roll):
  `"peers": [{ "identifier": 2, "endpoint": "…", "tls_spki_sha256": ["<64 hex>"] }]`. A node checks
  the key of a peer that calls it (every Peer RPC) and of a peer it dials, before any request.
  A mismatch is refused with the certificate's CN and the key it saw, logged, and counted in
  `rutli_peer_pin_refusals_total{direction="inbound"|"outbound"}`. Pins are required for every
  roster entry when TLS is on: `tls.require_peer_pins` unset is on, `false` is the explicit opt-out,
  with a startup warning and `rutli_peer_pins_unpinned`. A node also refuses to start when its own
  certificate's key is not in its own entry. One value under two nodes, an empty list or more than
  two values are config errors. The offline ceremony commands (`ceremony resolve`, `recover-commit`,
  `drop-quarantine`, `discard-partial-key`) join the mesh as the node, under the same rules. The
  operator CLI (`refresh`, `verify-key`, `verify-hosted`, `delete-hosted-key`) is a Signer API
  client: it checks a node's key when its client config lists pins, and does not require them.
  New command: `rutli-cosigner tls spki <cert>…` prints a certificate's pin; with `--config` and
  `tls spki --peers`, it shows the key each running node presents and whether it is pinned.
  Helm: `peerPins` (node id → values) and `tls.requirePeerPins`; the chart refuses to render while
  a node has no pins. `scripts/gen-frost-certs.sh` prints the pins of the cosigner certificates it
  leaves in its output directory and writes them to `peer-pins.json`, a Helm values file;
  `RUTLI_PIN_CONFIGS=<dir>` writes them into the JSON configs in `<dir>`. Not in this release: the
  driver does not pin the cosigners, and `signer_pins` stay optional for the client roles.

  **Upgrade note (from 0.4.0), one node at a time:**
  1. Get the pin of every cosigner's current certificate: `rutli-cosigner tls spki cosigner1.crt …`
     (this release's binary, on a workstation), or `openssl x509 -in cosigner1.crt -noout -pubkey |
     openssl pkey -pubin -outform DER | sha256sum`.
  2. Add the pins to every node's config while every node still runs 0.4.0. 0.4.0 ignores
     `tls_spki_sha256` and `require_peer_pins`. With Helm, upgrade to this chart with the image still
     at 0.4.0 and `peerPins` set: only the ConfigMap changes, and no pod restarts. Keep `peerPins` in
     the saved values.
  3. Upgrade one node to 0.5.0. It checks that every roster entry has a pin and that its own key is
     in its own entry, and logs `peer N TLS key pins` for every node. Its peers on 0.4.0 still
     present the keys you pinned, so it accepts them both ways, and they do not check pins at all.
     Gate: signatures complete through this node, and `rutli_peer_pin_refusals_total` stays at 0.
  4. Repeat for every other node. The protection holds once every node runs 0.5.0: a node on 0.4.0
     still dials whatever answers with a valid certificate for the peer's name.
  - A rollback of one node to 0.4.0 works with the same config: it ignores the pins, and the other
    nodes still pin its unchanged key.
  - Do not swap a certificate during the upgrade. To roll a key later: pins `[old, new]` on every
    node, swap the certificate, then pins `[new]` (`docs/ca-rotation.md` §10).
  - To upgrade without pins, set `tls.require_peer_pins: false` (Helm: `tls.requirePeerPins=false`)
    and add them later. These keys come with this release because 0.5.0 refuses keys it does not
    know: a key added in a later release would have to reach the binary before the config.
  - Docs: `docs/security/threat-model.md` ("Holder of the cluster CA key"), `docs/ca-rotation.md`
    (pins in Phases A and D, §10 key roll and emergency eviction), chart README ("Peer key pins").

- **A key is refreshed at most once per 72 hours.** Every cosigner takes part in at most one
  refresh of a key per `signing_policy.refresh_min_interval_secs` (default 259200, at most 30 days,
  `0` turns it off with a startup warning). Before, nothing limited refreshes: whoever held the
  refresher certificate, or the driver certificate while `signer_may_refresh` is on, could refresh a
  key over and over. Every refresh leaves the nodes' older backups unable to restore them, so the
  backups could end up on no common epoch and a later loss of nodes could lose the key. Each node
  checks the interval itself at the refresh fence and at part 1, before any guard, fence mark or
  crypto, and the leader checks it before it contacts a peer, so a compromised cosigner leading a
  refresh is held to it by the honest nodes. It counts from the last refresh the node staged
  (committed, or aborted after staging), read from its ceremony records, so a restart does not
  reset it; refreshes that failed earlier and DKGs do not count. A refused refresh fails with
  FAILED_PRECONDITION (`refresh of <key> refused: …`, trailer `rutli-error: refresh-too-soon`) and
  is counted in `rutli_refresh_interval_refusals_total`. It counts from when the last refresh
  committed (or aborted after staging) on the node, a new `resolved_ms` in the ceremony record;
  records written by 0.4.0 count from their last write. New: `rutli_refresh_interval_waived_total`,
  `rutli_refreshes_6d{key}`, alerts `RutliRefreshRefused` and `RutliRefreshOffSchedule`.
  **Incident path:** `signing_policy.refresh_interval_waived_at: "<UTC time>"` on every node lets one
  refresh of each key through after that time; it lapses after 24 h, may be at most
  `clock_skew_secs` ahead of the node's clock, and is logged at warn at every start while present. No client certificate can set it.

  **Upgrade note (from 0.4.0):**
  - A refresh within 72 h of the last one is now refused. Check scripts, drills and runbooks that
    refresh twice in a row; give test configs `refresh_min_interval_secs: 0` explicitly.
  - A 0.4.0 node enforces nothing, but a refresh needs every node, so the limit holds as soon as one
    node runs 0.5.0. A refresh led by a 0.4.0 node is refused at the 0.5.0 node's fence (the client
    sees INTERNAL wrapping the refusal) before any share is staged.
  - The backup sidecar now also backs up within `backup.checkEverySecs` (default 300 s) of any
    change to the node's committed key files, so a backup of the new epoch follows every refresh by
    itself (log `BACKUP_TRIGGER … reason=key-files-changed`). Outside the chart, run `backup` after
    each refresh. Change-triggered runs count toward `backup.destination.keep`.
  - Turn `signer_may_refresh` off: while it is on, a stolen driver certificate can still refresh once
    per interval.
  - Docs: `docs/ceremonies.md` ("Refresh interval"), `docs/disaster-recovery.md` ("Backups and
    refreshes": restoring a node needs its backup of the current epoch; a cluster rebuild needs `t`
    nodes' backups of one epoch; a refresh does not retire old shares or rotate the seal key).

### Changed

- **Helm chart: the PodDisruptionBudget sets `unhealthyPodEvictionPolicy: AlwaysAllow`** (new value
  `podDisruptionBudget.unhealthyPodEvictionPolicy`; set it to `""` to omit the field). A pod that is
  running but not ready can now be evicted by a node drain, so one stuck cosigner no longer blocks
  the drain; ready pods stay protected by `minAvailable`. Needs Kubernetes 1.27+ (the chart already
  requires 1.29). The legacy topology's `tls-select` init container gets requests and limits (new
  value `tlsSelect.resources`), and the soak-check CronJob in `deploy/soak` gets requests and limits.
  Upgrade: `helm upgrade` changes the PodDisruptionBudget, and in the legacy topology (the DevNet
  soak) it rolls the StatefulSet once because the pod template changes.
- **A sign round 2 for a session the node no longer holds answers `ABORTED`, not `INTERNAL`,** and
  is counted in the new `rutli_sign_round2_unknown_session_total`. It is what a node answers
  after a restart or a ceremony commit between the two rounds, or past the session TTL; nothing
  is wrong with the node. Leaders treat it as before (the member is left out of that signature
  and another subset signs), whatever release they run; `sign-test` reports a member's error as
  it is, so it shows the new code.
- **With a signing policy, a round 2 for a session the node holds no nonces for is an unknown
  session too, no longer a policy refusal.** A node that restarted between the two rounds has
  lost the session's round-1 authorization with its nonces, and answered `PERMISSION_DENIED`
  (`rutli_sign_policy_refusals_total{reason="missing"}`, or `reason="key"` with `require_intent`
  off). A leader that then found no other subset passed that refusal on to the client, and the
  driver does not try another cosigner on a refusal. Now it answers `ABORTED` like a node
  without a signing policy, the leader signs with another subset or reports `UNAVAILABLE`, and a
  cosigner restart no longer counts as a policy refusal. The same after a ceremony commit or an
  abort between the rounds and past the session TTL, whatever the policy would say about the
  session's intent by then (an intent that expired meanwhile was `reason="expiry"`). Nothing is
  released either way: there are no nonces to sign with. Still refused as before: a round 2 for
  a session whose nonces the node holds while its authorization is gone. For monitoring: a round
  2 for a session that was never opened used to count as a policy refusal on a node that
  requires intents and now counts in `rutli_sign_round2_unknown_session_total`. The new alert
  `RutliSignUnknownSessions` (`deploy/monitoring`, warning) fires at more than 3 in 15 minutes
  on a node, so a single such request no longer alerts, and neither do the one or two a restart
  or a refresh leaves behind.

- **Helm chart: the cosigner's `/tmp` and the backup sidecar's work directory are memory-backed and size-limited** (`tmp.sizeLimit`, default `64Mi`; `backup.workSizeLimit`, default `128Mi`), in both topologies, so what ceremonies and backup runs put there never reaches the Kubernetes node's disk. They count against the container memory limits, which grow with them: cosigner `320Mi` (was `256Mi`), backup sidecar `192Mi` (was `64Mi`). The sidecar links the key files into its work directory instead of copying them; the archive is unchanged, and a run that does not fit logs `BACKUP_FAILED reason=work-dir-full`. `scripts/check-deploy-policy.sh` refuses a disk-backed or unbounded `emptyDir` on a cosigner pod. Upgrade note: the pod templates change, so roll the cosigners one at a time (`scripts/upgrade-cosigners.sh`); a restore extracts the backup with `--exclude=./journal` (`docs/disaster-recovery.md`).

- **Backup retention by epoch** (`backup.retention`, on by default; `rutli-cosigner backup-retain`). The backup sidecar deletes the archives of an older key epoch only when the newer epoch is proven (`keyfile prove`, from the previous change) and the proof is `backup.retention.minProofAgeDays` old (default 7); a complete verified archive of the proven epoch and the newest archive always remain. With no proof nothing is deleted by epoch. It deletes nothing when an archive's epoch cannot be read (v1 key files, a damaged tar), when this node's live epoch is behind its newest archive's (a node that missed a refresh), or on any error, and says why in the sidecar log (`BACKUP_RETENTION …`). `backup.destination.keep` still caps the number of archives but never takes the newest or the proven one. `backup-retain --dry-run` lists what it would delete. **Upgrade note:** the sidecar now mounts the cosigner's config read-only and runs the cosigner binary after each backup (the sidecar image must contain it, as the default does); the pod template changes, so roll the cosigners one at a time. Until `keyfile prove` has been run for a key's live epoch, its older archives stay (up to `keep`); the `RutliKeyEpochUnproven` alert says so after three days. Set `backup.retention.enabled=false` for the old count-only rotation. `docs/disaster-recovery.md`, "Backup retention". New warning alert `RutliBackupVolumeFilling` (a backup PVC over 80% full for an hour, from the kubelet volume metrics): the sidecar exports no metrics, and the directory can now exceed `keep` while older epochs are unproven or retention is skipping or failing.

- **`verify-key` and `verify-hosted` print a little more.** The first line names the kind of key
  (`(FROST)`, `(hosted)`) and prints the expected fingerprint in its canonical form. When every
  check passed, the summary adds the fingerprint; for a FROST key it also adds origin, epoch,
  refresh count and threshold when the nodes agree on them. `--json` gains `kind` and
  `fingerprint` (null unless every check passed, a failed `--sign-test` included). For a symmetric
  hosted key the empty `public key (SPKI)` line is gone. Checks and exit codes are unchanged, and
  `keyfile prove` reads the report as before.

- **A leader's signing partners are spread over every cosigner** (#193). A leader still signs with
  itself; its partners now follow a hash of the intent's request id instead of always being the
  lowest other identifiers. Over many signatures each cosigner takes part in about the same share:
  about half each besides a sticky leader in 2-of-3 (before: 100 % and 0 %), about 60 % each in
  3-of-5 (before: 100, 100, 60, 20, 20 %). Journal appends, nonce markers and flushes are spread
  the same way, and no cosigner stays cold until a failover needs it. A leader keeps one order
  for all its attempts on a request. A Sign without an intent keeps the roster order. No
  configuration and no wire change; members of a mixed-version cluster run every check as before.
  `docs/architecture.md`, "Which partners a leader signs with".

- **A node number or key-envelope recipient from the wire that does not fit 16 bits is refused, and so is a config that lists more than 65,535 peers.** Before, a peer reporting node `65537` (or an envelope addressed to it) was read as node 1 and a roster of 65,536 would have wrapped `max_signers` to 0. The roster slot, the pinned key and the AEAD already held, so no key was ever exposed; the deviant value is now an error (`Config`), as it should be.

- **The sign round 1 and round 2 deadlines are configuration** (#249). `peer_deadlines.sign_round1_ms`
  (default 2000, 500 to 5000) and `peer_deadlines.sign_round2_ms` (default 5000, 1000 to 9000) replace
  the constants, for a cluster whose burst latency leaves less than a 3x margin. A node rejects the
  section until it runs this release, so set it only after every node is upgraded. The
  `rutli_peer_call_duration_seconds` histogram gains buckets at 1.05, 2.1, 3.15 and 5.25 s, just above
  the default deadlines, and at 4, 6, 7, 8, 9 and 9.5 s for configured ones.

- **Helm chart: `peerDeadlines` sets the peer round deadlines of a signing session.** It renders the cosigner's `peer_deadlines` section (`signRound1Ms`, `signRound2Ms`); empty keeps the defaults, which are recommended. A value out of bounds fails `helm template`. Set it only after every cosigner runs a release that knows the section.

### Fixed

- **The production profile's namespace-key advisory recognises Canton's own key name.** Canton's
  auto-init names the namespace key `<node>-namespace`, so its FROST id is
  `<prefix>frost-<node>-namespace`. A Splice validator names it `namespace`. The cosigner's advisory
  looked for the Splice form only and flagged a correct rule for the other. The docs and the Helm
  values example now say which form applies and where to read the real id, because a rule written
  for the wrong form never matches.
- **`rutli-cosigner audit-cross-check` no longer reports an empty side as consistent.** An empty
  driver audit log passed with exit 0, and every journaled signature was skipped as "older than the
  driver audit log". Empty journal directories passed the same way, their audited signatures skipped as
  "for keys no journal holds". Now an empty driver audit log, journals that are all empty, or a run that
  compared no signature at all prints `NOTHING TO COMPARE:` with the reason and exits **3**. Exit 3 is
  not a pass. A script that treats only exit 1 as a finding must also treat 3 as one (the e2e scripts
  in `scripts/` fail on any non-zero exit). Discrepancies still take precedence (exit 1). A missing file
  is still exit 2. One empty journal among others prints a `WARNING:` line only: a node the leaders
  never picked journals nothing. `docs/audit-cross-check.md`.
- **A cosigner that answers a sign wrongly no longer stays the driver's leader.** Up to 0.4.0 the
  driver made any node that answered its preferred leader before it checked the signature. One
  compromised cosigner that returned a signature that does not verify, or `NOT_FOUND`,
  `FAILED_PRECONDITION` or `PERMISSION_DENIED`, failed that sign and got every later one, so every
  FROST sign failed until the roster was changed. If it was the first endpoint, this held from
  startup. The bad signature was never released. Now:
  - A signature that does not verify against the pinned group key is withheld and the sign goes to
    the next cosigner in the same call, with the same signing intent. The audit entry shows
    `sig-verify=failed failover=<from>→<to> reason=BAD_SIGNATURE`.
  - A sign also fails over on every status except `PERMISSION_DENIED`, `UNAUTHENTICATED`,
    `RESOURCE_EXHAUSTED` and `INVALID_ARGUMENT`. Those still go back to Canton at once: a policy
    refusal by one cosigner is not retried on another.
  - Only a verified signature makes a cosigner the preferred leader for signs. A leader that fails
    loses that place, and so does one that refuses a sign carrying an intent, since every cosigner
    checks the intent itself. A refusal for a stale cluster id, or of a sign without an intent,
    keeps the lead.
  - Each cosigner charges its rate limit once per intent request id. Each leader tried can make a
    node release one more signature share for that id, up to `max_shares_per_request`. In 3-of-5,
    a call that fails over more than once can reach that bound and is then refused.
  - Other operations (decrypt, symmetric crypto, hosted keys, key reads) cannot be checked by the
    driver. They keep the lead on a refusal such as `RESOURCE_EXHAUSTED`, as before, and lose it
    only when the node is unreachable or failing. A DKG loses the lead only on `UNAVAILABLE`.
  - The non-retryable "does not verify" error now means that every cosigner was asked and none
    gave a valid signature. Nothing to configure.
- **A misspelt approval rule mode no longer means auto-approve.** `mode = "quorom"` or
  `mode = "Quorum"` made that rule auto-approve without a word, so the key signed with no
  approvals. The driver now stops at startup with a config error at the rule, for example
  `approval.rules.0.mode`, that names the rule and the value. The modes are `quorum` and `auto`, in
  lowercase, as on the cosigners. The driver also refuses a quorum rule that an earlier `auto` rule
  fully covers (for example `key-id-prefix = ""`), because it could never apply. A quorum
  `threshold` outside 1 to the number of approvers, refused before with a stack trace, is now a
  config error at `approval.rules`. Check your `approval` block before you upgrade:
  `docs/approval-quorum.md`.
- **A sign session belongs to the peer that opened it.** Up to 0.4.0 a node took a sign round 2
  or an abort for a session from any peer on the mesh allowlist. A compromised cosigner that was a
  member of a signature knows the session id, so it could abort another node's copy of the session
  or use it up with a round 2 of its own. The leader then saw that node fail, excluded it and
  logged it as the culprit; in 3-of-5 one such cosigner stopped every signature. Now a node records
  who opened each session at round 1: the peer's certificate CN, or the node's own leader for its
  own share. It refuses a round 2 or abort from anyone else with `PERMISSION_DENIED`, before
  anything is taken: the session keeps its nonces and authorization, nothing is charged or
  journaled, and no other peer can abort or advance the session. The refusal is counted in
  `rutli_sign_session_owner_refusals_total{call}` (new alert `RutliSignSessionOwnerRefused`) and
  logged with the caller and the owner. It is not counted as an unknown session. On a node without
  TLS (no peer allowlist) no caller is identified, with or without a certificate: remote callers
  are one owner, as before, but none can act on the node's own leader's sessions.
- **The leader gives each member of a sign attempt its own session id.** Up to 0.4.0 one id served
  every member. A member that got round 1 early could open that id on a later member first; the
  leader's round 1 there then failed as a duplicate and the honest member was excluded. Now each
  member, the leader's own share included, gets a separate random id for its round 1, round 2 and
  abort, and the id a member sees names nothing on another node. Nothing changes on the wire. One
  signature now shows a different session id in each node's log and journal; the leader logs an
  attempt id with the members' identifiers at `debug` (`sign attempt: one session id per member`),
  not their session ids.
  `audit-cross-check` matches by request id and digest and is unaffected.
- **One cosigner can no longer fill a key's waiting sign sessions.** Up to 0.4.0 a node held at
  most 1024 sessions per key waiting for round 2, for all leaders together. Round 1 charges
  nothing and one valid intent verifies again and again, so one compromised cosigner holding one
  intent could open 1024 sessions on every node and stop that key's signing for 5 minutes at a
  time. Now one opener (a peer's certificate CN, or the node's own leader) holds at most 256 per
  key, and at most 20 for one signing request. The total stays 1024, so the other leaders always
  have room. An honest leader holds about as many as it has signs in flight: a few at the soak's
  peak rate, up to about 128 on a large participant host. A refused round 1 answers `UNAVAILABLE`
  and says which cap was hit; it is counted in
  `rutli_sign_sessions_refused_total{cap="key"|"opener"|"request"}` (new alert
  `RutliSignSessionCapReached`) and logged with the opener. The caps apply with or without
  `require_intent`. A replay of a request already at its cap is refused before its intent's
  signature is checked. Without TLS all remote leaders share one opener's room.
- **A leader no longer leaves sign sessions behind.** A sign the driver gave up on (its deadline,
  a cancelled call) used to leave the sessions of the running attempt on the members until the
  5-minute TTL, and a member whose round 1 reply was lost kept its session too. The leader now
  aborts every session an attempt opened when the attempt fails or is dropped, the member that did
  not answer included. A member that answers "no room for this leader's sessions" is no longer
  excluded from the signature: the leader tries the other subsets, asks it once more at the end,
  and if it still has no room answers `UNAVAILABLE`, so the driver tries another leader.

  **Upgrade note:** no wire change: the owner comes from the mTLS certificate a peer already
  presents, and the session id was always a per-call string. A 0.4.0 leader and 0.5.0 peers, or the
  other way round, keep signing during a rolling upgrade. A 0.4.0 leader still uses one id for all
  members until it is upgraded. Re-apply the alert rules (`deploy/monitoring/prometheus-rules.yml`, or the rendered
  `deploy/monitoring/k8s/prometheusrule.yaml`).

- **A panic in a background pass no longer stops that loop for good.** The ceremony resolver, the
  epoch check, the nonce-marker pruner and hosted-key anti-entropy each run as a loop in its own
  task. A panic in one pass ended the task, and nothing showed it after the one panic line in the
  log: STAGED ceremonies stayed unresolved, or nonce markers piled up, or hosted keys stopped
  healing. The loop is now restarted 30 s after a panic (anti-entropy then also waits its usual
  interval before the next sweep). The new counter
  `rutli_background_loop_restarts_total{loop}` and the alert `RutliBackgroundLoopRestarted` report
  it. The panic is still a bug to report; its message is in the log line. Closes #127.
- **The driver reads an approver's key as `public-key-base64`,** the name the docs and
  `approve keygen` print. Up to 0.4.0 it only read `public-key-base-64`, so an `approval` block
  copied from the docs stopped the participant at startup with `Key not found`. Both names are read
  now. Give one of them per approver; an entry with both is refused.
- **`export-key` could write a key into an existing file with its old permissions.** The 0600 mode
  only applied to a file the export created: an `--out` that already existed (for example 0644)
  kept its mode and received the artifact, with `--unsafe-plaintext` the raw private key, and a
  symlink at `--out` was followed. `export-key` now refuses an existing `--out` or a symlink, like
  the other commands that write key material. Also in 0.4.1.
- **The cosigner did not stop on SIGTERM.** It handled only SIGINT, and in its image it runs as
  PID 1, where the kernel ignores a signal without a handler: every pod stop waited out the grace
  period and ended in SIGKILL, with no drain of in-flight requests. It now shuts down gracefully on
  SIGTERM or SIGINT. Also in 0.4.1.
- **`{:?}` on a cluster-hosted key printed its private key.** `HostedKey` derived `Debug`, so a
  test assertion, a log field or a panic message that formatted a key (or a tombstone still
  holding one) would have shown `private_der`. No log line did. Its `Debug` now prints
  `<redacted>` for the private half.
- **Loading a FROST share left an unwiped copy of its signing share in memory.** The key store
  parsed each decrypted key file into a `serde_json::Value` first, which copies every string, the
  share's hex included, into heap memory that is freed without being wiped. It now parses the
  record straight from the decrypted buffer (which is wiped), so the share's hex is no longer
  copied on the way. Copies made inside the FROST library itself are unchanged.
- **A cosigner's first signature after a restart could lose its session.** Two requests that used
  a key for the first time at once (a sign round 1 and, say, this node leading another signature)
  each loaded the share and built their own in-memory signing state; the one that finished second
  replaced the first in the cache, and with it the round-1 nonces of a session already opened.
  That session's round 2 then failed on this node with `unknown signing session` (gRPC
  `INTERNAL`), the leader excluded the node and signed with the others (seen once on the soak
  cluster, 2026-11-14, 11 s after a cosigner restart; the signature completed). The state loaded
  first is now kept and the second is dropped unused. No nonce was reused or could be: the
  replaced nonces were unreachable and never signed, and nothing was journaled or burned for the
  lost session.
- **A share read just before a ceremony commit could be cached after it.** A first use of a key
  that read the share file, then lost the processor while a refresh committed (new share written,
  cache entry evicted), went on to cache the share it had read: the old one. The node then signed
  from the old sharing, which every peer refuses (`epoch mismatch`), until its next restart or
  commit; the epoch check did not see it, because it reads the file. Found by reading the code
  for the fix above, not seen in operation: it needs an empty cache (a restart) at the moment of a
  commit. A load that an eviction overtook now reads the share again. The same guard covers
  `discard-partial-key`.
- **One lying cosigner and one restart could bench both honest cosigners for good.** The
  stale-share check ignored every peer that reported itself stale, also when that peer held this
  node's exact sharing. With A and B honest and C claiming a newer epoch: while B restarted, A
  heard only C and marked itself stale; B came back, ignored A, believed C and marked itself stale
  too; from then on each ignored the other, signing for the key stopped, and the alerts said both
  had been rolled back. A peer that holds this node's sharing now vouches for it even when it is
  marked stale on peers' answers. Two honest nodes on the same sharing that can reach each other
  recover on their next pass, also when one of them still runs 0.4.0. A peer marked stale by its
  own ceremony record does not vouch: `KeyEpoch` gains `stale_by_own_record` (field 12) to say so.
  A 0.4.0 peer leaves it unset and still vouches; 0.4.0 and 0.5.0 nodes keep working together. A
  stale peer's claim of a newer epoch never marks a node stale, but with no voucher it keeps the
  previous verdict instead of clearing a mark.
- **A staged node went stale when a peer claimed an epoch beyond the one it voted for.** The check
  compared its staged vote only with the newest epoch a peer claimed. Now any live peer on the
  staged sharing makes it wait for its resolver, as intended.
- **Stale keys are re-checked every 25–30 s** (random, so nodes do not poll in step) instead of
  every 5 minutes, and a stale mark is logged again only when the state or the epochs change, not
  when the wording of the reason does. One cosigner alone can still bench a node while no peer that
  holds this node's sharing answers (a restart, or a refresh still committing); the stale reason
  then says the claim is unconfirmed, the mark clears on the next pass that reaches such a peer,
  and `RutliStaleShare` now leads with what to check before restoring anything.
- **`scripts/e2e-split-ceremony.sh` passes again, and CI now runs it.** It had failed since
  0.4.0-rc.6: `require_ceremony_intent` became the default with TLS, so its raw Dkg probe on the
  import id was refused for the missing intent before reaching the reserved-id check. The script
  now starts with the setting off and turns it on at step 6, as it was written. The new workflow
  `.github/workflows/e2e.yml` runs it, `e2e-carry-protocol-keys.sh` and `e2e-ecies-hosted.sh`
  (`KEYFILE_V2_DELETES=1`). It runs on pushes to main, on pull requests that touch the code these
  scripts test, and on release-candidate tags; a failure on main opens an issue. The two Canton
  scripts now take `JAVA_HOME` when `CANTON_JAVA_HOME` is unset, and allow more time for console
  waits and polling on a slow host.
- **The migration procedure of `docs/migration.md` is under test.** `scripts/e2e-migration.sh`, a new step of the e2e
  workflow, walks it on Canton 3.6.1: a JCE participant with a party and contracts, the namespace key exported with a
  password, the split ceremony into a local 2-of-3 cluster with the full signing policy, a new participant under the same
  namespace on a fresh database, a rollback before the point of no return and a second cutover, the party moved with its
  contracts, and the checks of Step 7 and Step 8 that a script can make. Wrong passwords, wrong fingerprints and a
  dealt bundle after the refresh are refused on the way. Step 6 is the Splice re-onboard and needs a Splice network: the
  script makes the same topology changes from the new participant instead, and the Splice step is left to a LocalNet job.
- **The migration e2e also runs on Canton 3.7.2**, the version Splice 0.10.1 ships, as a second step of the e2e workflow.
  On 3.7 the participant serves the key export only with `canton.parameters.enable-key-download`, which the script
  sets there (3.6 refuses the key as unknown and gates the export with preview commands). The sequencer connections that
  `docs/migration.md` §10 (lesson a) saves and restores are now written at the synchronizer's protocol version: protocol
  version 35 no longer exists on Canton 3.7, so writing them at 35 fails there.

- **The driver keeps its group-key pins across restarts (`frost.pin-dir`).** Until now a FROST
  group key was pinned in memory only. After every driver restart it had to be agreed again, and
  one cosigner answering a different key blocked the pin and with it signing. Now:
  - a pin is written once, durably, before the key is used, and never replaced; every new pin is
    also an audit-log entry (`group-key-pin`);
  - once pinned, a cosigner that answers another key is logged at ERROR and routed around, for
    `getPublicKey`, sign leader choice and `keyExistsAndIsActive`, which now checks the answer
    against the pin;
  - a first pin needs a roster majority of identical answers. A DKG's new key also needs no
    disagreeing answer. For an existing key one dissenter is tolerated (reported and demoted) when
    every endpoint has its own `tls-name`;
  - `frost.expected-group-keys` lets the operator anchor a first pin to the ceremony record;
  - a damaged pin file stops the start, naming the file, and so does a pin file that names another
    key than its audit-log entry; a pin file that is lost while the audit log records it refuses
    that key. Recovery is in `docs/disaster-recovery.md` §3i;
  - `StateCheck --pin-dir` checks a copy read-only, and the production profile requires `pin-dir`;
  - the DKG ceremony ids the driver sends intents for are written to `pin-dir` (`<key-id>.dkg`,
    fsynced) before each request goes out. A driver killed between a DKG request and its reply (a
    pod restart during a bootstrap) takes the key as its own on the next start. Without this, the
    DKG fix (#169) would refuse it.

  Without `pin-dir` the driver warns and behaves as before. **Upgrade:** add `pin-dir` on the
  participant's state volume, ideally with `expected-group-keys` for the namespace key. The next
  use pins.

- **A DKG for a key another client created is refused instead of returned** (by a driver that
  signs its ceremony intents, as the production profile requires). Since 0.4.0-rc.3 a
  DKG for an id every cosigner already holds returns the existing key, so that Canton's retry after
  a timeout succeeds. A second participant on the same cluster without `frost.key-prefix` was handed
  the first participant's keys that way, without a warning. `DkgReply` now carries `existing` and
  `origin_ceremony_id`, the DKG that created the key. The driver accepts an existing key only as a
  retry of a ceremony it started itself. Otherwise the DKG fails with a message naming
  `frost.key-prefix` and the new `frost.adopt-existing-keys`, for deliberately adopting a key after
  checking it.
  - **Restart.** With `frost.pin-dir` the driver keeps its ceremony ids durably (#168), so a
    restart in the middle of a bootstrap adopts the key. Without `pin-dir` they live in memory,
    and such a restart is refused. The message then says what to do: adopt the key with
    `frost.adopt-existing-keys` once it is clear that no other participant uses the key prefix,
    and remove the entry once the key is registered.
  - **Rolling upgrade.** A 0.4.x driver ignores the new fields and behaves as before. A 0.5.0
    driver with a leader older than 0.5.0 cannot tell and accepts the key with a warning, as before.
    The DKG request is unchanged. The cosigners talk to each other as before (no peer message
    changed).
  - The Java stubs in `driver/src/main/java` were regenerated. They now also carry
    `KeyEpochReply.stale_by_own_record`, which was missing from them.

- **A cosigner that stops answering costs one short deadline, not a minute.** The driver's
  channels had no keepalive and every attempt had the full 60 s deadline, so each call in flight to
  a cosigner whose machine was powered off or cut off waited a minute before failing over. Now:
  - HTTP/2 keepalive runs on every cosigner channel, also while idle (`frost.keepalive-time` 10 s,
    `frost.keepalive-timeout` 5 s);
  - every attempt has its own deadline: `frost.sign-attempt-timeout` (5 s) and
    `frost.attempt-timeout` (10 s), both configurable, within `frost.request-timeout`, the
    budget of the whole call (now 30 s, was 60 s). A DKG keeps the whole budget in one attempt;
  - a failed-over sign keeps its intent, so the cosigners' per-request share cap still holds;
  - a cosigner that lost the lead gets it back after `frost.leader-recovery` (60 s), and each
    change of leader is logged with the leader order.

  A cluster that cannot be reached in time (`UNAVAILABLE`, `DEADLINE_EXCEEDED`, the budget spent)
  now reaches Canton as a retryable error, so Canton retries the call. Before, it was a final error.
  Refusals, bad signatures, pin mismatches and disagreement stay final. Why 5 s for signs: every
  confirmation response is a threshold signature unless session signing keys are on, and it must
  be sequenced within the confirmation response timeout (30 s by Canton's default).
  `docs/architecture.md`, "Deadlines, keepalive and what Canton waits for".

- **A cosigner that stops answering, or loses its volume, costs a signature one short deadline,
  not one or two 10 s timeouts** (#153, #174, #176). Before, peer calls had one 10 s timeout that
  started only after the connection, peer channels had no keepalive (a healed partition or a
  replaced pod left every call on a dead connection waiting the full timeout), the leader waited
  for the abort of the member that had just failed, and a leader cut off from its peers held a
  signature until the client gave up. Now:
  - peer channels run HTTP/2 keepalive (5 s, PONG within 3 s, also while idle), TCP keepalive and,
    on Linux, `TCP_USER_TIMEOUT`; a connection must be up within 3 s, and a dead one is replaced
    within about 8 s;
  - every peer call has its own deadline on the leader's clock (sign round 1 2 s, round 2 5 s,
    abort 1 s, `NodeInfo`/`KeyEpoch`/`CeremonyStatus` 3 s; ceremonies and hosted-key writes keep
    10 s), sent to the peer as `grpc-timeout`. Inside a Sign that carries a deadline the rounds fit
    it: a deadline under 1 s is refused at once with `DEADLINE_EXCEEDED`; without one a signature
    has 20 s (was 45 s). At most n − t + 1 subset attempts per signature (2 in 2-of-3, 3 in
    3-of-5; was 10), stopped earlier by that clock; a Sign that gives up answers `UNAVAILABLE` with
    the `rutli-error: attempts-exhausted` trailer;
  - each leader keeps a liveness state per peer, fed only by its own calls: a peer that is
    unreachable, whose sign rounds stop completing while it reports no progress (`rutli-load` reply
    metadata), or that answers `keystore-down` is tried last — never skipped — until a probe or a
    trial (one signature per window tries a subset with it first) brings it back. A busy member that
    keeps making progress is never marked down, nor is a 0.4.x member, which reports no load; a
    `KeyEpoch` or `CeremonyStatus` past its deadline marks nothing down. DKG, refresh and hosted-key
    writes do not consult it;
  - a leader that cannot reach t cosigners answers `UNAVAILABLE` with the `rutli-error: no-quorum`
    trailer before round 1; an overloaded leader (512 signatures in flight, or its own round late)
    answers `UNAVAILABLE` `overloaded`; the driver fails over on both as before;
  - a member whose round-2 store work fails with a definite I/O error marks its key store down at
    once and answers with the `rutli-error: keystore-down` trailer; store work still running after
    3 s starts a key-store probe at once. The next probe that finds the store working clears it,
    with no restart. A sign round that waited for a blocking thread past its caller's deadline is
    not started.

  New metrics `rutli_peer_call_duration_seconds{call}`, `rutli_peer_state{peer,state}`,
  `rutli_peer_breaker_transitions_total{peer,to,reason}` and
  `rutli_sign_fast_refusals_total{reason}`, and alerts `RutliPeerDown`, `RutliPeerFlapping` and
  `RutliNoQuorum` (critical). No configuration and no wire-format change; a mixed-version cluster
  works (an older member's refusals read as plain `UNAVAILABLE`). `docs/architecture.md`, "Peer
  liveness".

- **The driver no longer tells Canton that a key does not exist, or that a signature cannot be made,
  because one cosigner said so while the others could not be reached.** Canton retries a retryable
  KMS error and never retries a final one. `keyExistsAndIsActive` for a FROST key, a group-key read,
  every call on a hosted key that is or may be EC, and a sign whose leader answers from its own
  state (`NOT_FOUND`, a ceremony in progress, a signature that does not verify) are now decided over
  the whole roster, whatever the order the cosigners were asked in: the answer is final once all but
  one cosigner gave it (2 of 3, 4 of 5); short of that, while a cosigner is unreachable or does not
  answer within the attempt deadline, the call fails with that cosigner's status, which is
  retryable, and the audit entry carries `unconfirmed=<endpoint> reason=<CODE>`
  (`docs/observability.md`). Before, such a call could end `NOT_FOUND`, final, depending on the
  order. A ciphertext that a cosigner's shared secret does not open still ends as an ECIES failure.
  `keyExistsAndIsActive` for a FROST key the driver has not pinned now asks the next cosigner after
  a `NOT_FOUND` instead of returning the first one. No configuration change.

- **A hosted-key delete fence no longer reads the key store on a runtime worker** (#126). The fence a
  hosted-key delete takes on each cosigner reads the key file; it now runs on a blocking thread like
  every other key-store access, also for the leader's own node. A hung data volume during a delete
  parks that thread instead of stalling Health, `/metrics` and other requests on a node with one
  runtime worker (the default CPU limit).

- **A key generation or a sign that meets a ceremony already holding the key is retried by Canton
  instead of failing for good.** Canton retries a retryable KMS error and never retries a final
  one, and the driver reported only `UNAVAILABLE` and `DEADLINE_EXCEEDED` as retryable. The
  cosigners' "not now" is now retryable too: `ABORTED` (a DKG or refresh ceremony holds the key,
  the sign session is gone, this ceremony lost to a newer one), and the same "ceremony … is already
  in progress" when a leader passes a member's refusal on as `INTERNAL`. `ABORTED` for conflicting
  hosted-key material (`hosted-conflict`) and every other `INTERNAL` stay final. A DKG is still not
  re-run on another cosigner by the driver itself; the retry is Canton's (`docs/architecture.md`,
  "What Canton waits for"). No configuration change.

- **A burst of new connections no longer waits seconds before a cosigner accepts it** (#181). The gRPC
  listener asked the kernel for a listen backlog of 128; a burst of new clients (every driver
  reconnecting after a cosigner restart) overflowed it, the kernel dropped their connection attempts,
  and each client waited out its retransmissions (1 s, 3 s) and often its 5 s connect timeout. The
  listener now asks for 4096, which the kernel caps at `net.core.somaxconn`; the start-up line shows
  the effective value and warns when `somaxconn` caps it lower.

- **A cosigner that lacks a hosted key no longer makes the driver tell Canton that the key does not
  exist.** RSA decrypt, symmetric encrypt and decrypt, and `getPublicKey` / `keyExistsAndIsActive`
  for an RSA key returned the first cosigner's `NOT_FOUND` at once, as a final error, also when the
  other cosigners held the key. The driver now asks the next cosigner (audit note
  `failover=<from>→<to> reason=NOT_FOUND`), and the one without the key loses the lead. When no
  cosigner serves the call, the rule of the FROST and EC calls applies: `NOT_FOUND` is final once
  all but one cosigner said so; while a cosigner that may hold the key could not be reached the
  call is retryable, with `unconfirmed=<endpoint> reason=<CODE>` in the audit entry. A rate limit
  (`RESOURCE_EXHAUSTED`) is still returned at once and never routed around. For a hosted key whose
  type the driver has not seen yet, the hop past a cosigner without it is noted as `failover=`,
  no longer `ec-failover=` (which now marks an ECIES decrypt only). No configuration change.

- **A lookup of a key that no cosigner has no longer takes the lead from every cosigner.** Since
  the driver asks the next cosigner after a `NOT_FOUND`, each cosigner that answered so lost the
  lead at once; for a wrong or deleted key id that was all of them, and with
  `frost.sign-leader = rotate` the signs then went to one cosigner for `leader-recovery`. A cosigner
  that says it lacks a key now loses the lead only when another cosigner serves the call, and the
  lead goes to that one. Applies to hosted-key calls and to `keyExistsAndIsActive` for a pinned
  FROST key.
  (Unreleased behaviour; no configuration change.)

- **The nonce store makes its "this key has signed here" sentinel durable before pruning.** Before a
  pruning pass removes any nonce marker, the `.signed` sentinel is now complete and on disk (file
  and directory fsynced), also when an earlier pass already created it. A sentinel that differs
  from what a complete write leaves is rewritten through a temporary file and a rename, and a name
  that is not a regular file (a link, a FIFO, a directory) stops the pass before anything is
  removed. The sentinel is what `discard-partial-key` relies on to refuse a key that has signed on
  the node.

- **A sign that every cosigner refuses from its own state no longer takes the lead from every
  cosigner.** A sign leader that answers `NOT_FOUND`, `ABORTED`, `FAILED_PRECONDITION` or
  `UNIMPLEMENTED` (its share is gone, a ceremony holds the key, an older release) loses the lead.
  When all of them answered so, all lost it, and with `frost.sign-leader = rotate` the signs for
  every key then went to one cosigner for `leader-recovery`. Now none loses the lead when every
  cosigner answers so. Nothing else changes: such a leader loses the lead as before when another
  leader signs or fails in another way, when the request budget is spent, or when a later leader's
  refusal ends the sign. (Unreleased behaviour; no configuration change.)

- **One cosigner's reply no longer changes what the driver knows a hosted key to be.** The driver
  remembers the spec of each hosted key it has seen (RSA, AES, EC); a key id is never used twice,
  so the spec of an id does not change. A `getPublicKey` or `keyExistsAndIsActive` reply under
  another spec replaced the remembered one. Such a reply is now passed over like "not found": the
  next cosigner is asked (audit note `reason=OTHER_SPEC`), and the one that answered so loses the
  lead when another serves the key. The driver then asks every cosigner what it holds, and the
  remembered spec changes only when all but one of them, and at least two, hold the key under one
  other spec (audit note `hosted-spec=<old>→<new>`). Also: a hop of such a read past a cosigner
  that lacks a key known to be EC is noted `ec-failover=` again, and the retryable "not a final
  answer" error keeps the gRPC trailers of the cosigner's status. (Unreleased behaviour; no
  configuration change.)

### Security

- **The cosigner keeps serving when it runs short of file descriptors, and never stops serving
  without saying so.** At start-up it raises its soft open-file limit to the hard limit and logs
  both (`rutli_fd_limit`). It accepts gRPC connections in its own loop: an accept error such as
  running out of descriptors is retried after a short backoff and reported
  (`rutli_grpc_accept_errors_total`, alert `RutliGrpcAcceptErrors`), where it used to end the
  server. Open connections are capped below the descriptor limit (the soft limit less 256, or half
  of it under a limit below 512, at most 4096); past the cap new connections wait in the listen backlog
  (`rutli_grpc_connections`, `rutli_grpc_connection_limit`, alert `RutliGrpcConnectionsNearLimit`).
  A new connection gets 5 s to finish its TLS handshake (without TLS: to send its first
  bytes; `rutli_grpc_handshake_timeouts_total`), and an error during a handshake no longer ends
  the server. The server sends HTTP/2 keepalive pings
  (every 60 s, 20 s timeout), so connections to peers that vanished are closed. If the gRPC server
  ever returns without a shutdown request, the daemon logs it and exits non-zero. Also in 0.4.1.
- **heapless 0.7.17: nine `unsound` RustSec advisories (RUSTSEC-2026-0574 to -0582) are ignored in
  `frost/deny.toml`, with the reason recorded per advisory.** heapless comes in only through
  frost-core 2.2.0 → postcard 1.1.3, and no release of either moves it to the fixed heapless 0.9.4.
  frost-core calls only postcard's `to_allocvec` and `from_bytes`, which do not touch heapless;
  postcard itself uses only heapless' `Vec` and `String`, in functions frost-core does not call;
  and the cosigner and dealer binaries contain no heapless code (checked on their symbol tables).
  No code change; the same holds for 0.4.0 as released. In the lockfile, spin moves from 0.9.8 to
  0.9.9, because 0.9.8 was yanked. The ignores are also in 0.4.1, which keeps spin 0.9.8.

- **A cosigner no longer makes hosted key material servable on one peer's word.** Up to 0.4.0 one
  compromised cosigner could get an honest node to store its own material for a hosted key id that
  node did not hold yet: by pushing it during another node's `GenerateKey`, by fencing the id
  itself and pushing, by answering a read-repair first, or through the sweep's push, which then
  spread the copy. A leader also counted a node holding other material as a failed replica, so the
  leader and one more node could report a key created while a third served something else. Now:
  - A node stores a hosted key it does not hold only when two peers return the same material and
    every other peer answers, with no other material, no copy it cannot check and no valid
    tombstone (read-repair, the anti-entropy sweep, a leader that finds the key on its peers). Only
    an answer counts: a silent peer is unknown, never "does not hold it". Short of that it stores
    nothing and answers `UNAVAILABLE` (trailer `rutli-error: hosted-unconfirmed`); it answers
    `NOT_FOUND` only when `n - write_quorum + 1` nodes said they hold nothing under the id, or a node
    holds a tombstone for it (which a node lacking the key now applies before it pulls). This holds
    on every path that reads a key: `PublicKey`, `KeyInfo`, `Decrypt`, `EcdhDerive`,
    `SymmetricEncrypt`, `SymmetricDecrypt`. Read-repair fan-outs are capped at 20 a second per node;
    past that a lookup answers `UNAVAILABLE`, never `NOT_FOUND`.
  - The anti-entropy sweep no longer pushes. Each node pulls what it lacks, once per key per sweep.
  - A push into an id a node lacks is accepted only from the caller holding that node's generation
    fence for the id under the ceremony id it names, and only if no other peer that answers holds
    different material, a copy the node cannot check, or a valid tombstone.
  - A conflict aborts a generation: the leader rolls it back and answers `ABORTED` (trailer
    `rutli-error: hosted-conflict`). A rollback that misses a node is logged and counted
    (`rutli_hosted_rollback_incomplete_total`, `RutliHostedRollbackIncomplete`). A leader that lacks
    the id adopts a key its peers confirm instead of minting one, refuses over an unconfirmed
    copy, and mints only when `n - write_quorum + 1` nodes answered that they hold nothing under
    the id (with five nodes and `write_quorum: 2`, two nodes down stop generation). The leader
    writes a new key to its own disk only after the write quorum holds it. A rollback purge undoes
    only a write made under the same fence instance, and ends that fence on the node it reaches.
  - Each pull or push check is charged to a per-node fan-out ceiling, and one sweep pulls at most
    256 missing ids (64 per listing peer; ids more peers list first); the rest wait for the next
    sweep. Decrypt budgets are charged once the key is loaded.
  - Times on a pulled key are the latest of the agreeing peers', not the earliest.
  - The sweep lists its peers at the same time, 10 s each, and goes on without a peer that hangs.
  - A key from a peer whose creation or undelete time lies in the future (beyond
    `signing_policy.clock_skew_secs`) is refused, so it cannot make itself undeletable. An RSA key
    whose public half is not its own is refused, as EC keys already were.
  - Every refusal is logged with the peer and the key and counted in the new
    `rutli_hosted_replication_refusals_total{reason}`; conflicts also count in
    `rutli_anti_entropy_conflicts_total`. Keys held with a future time are reported in the new
    `rutli_hosted_keys_future_timestamp`. New alerts `RutliHostedReplicationRefused` and
    `RutliHostedKeyFutureTimestamp`.
  - `GenerateKeyReply` carries the leader's `commitment`, and `KeyInfo` with `local_only` reports a
    node's own copy (`commitment`, derived `public_key_der`, no read-repair), for the driver's check
    after a generation (the generate-intent entry).

  What stays open, in `docs/security/threat-model.md`: a plant still lands when every other holder
  is unreachable from the receiving node, and with `write_quorum: 2` a compromised cosigner can be
  one of the two holders without keeping a copy. (A compromised cosigner fencing an id nobody has
  created yet is closed by the client-signed generate intent, a separate entry.) With honest nodes
  only, a leader that dies after writing one replica, with that replica's node down when the client
  retries, can still leave the id forked (paged as a conflict); `docs/hosted-keys.md` has the step
  table.

  **What changes for operators:**
  - A key held by one node only is no longer copied automatically. That is a key whose other
    holders are gone for good, a key written with `write_quorum: 1`, or a cluster of two cosigners.
    `RutliHostedKeyCriticallyUnderReplicated` pages for it; copy it by hand with `export-key` and
    `import-key` (`docs/hosted-keys.md` §4, `docs/disaster-recovery.md` §3c).
  - `import-key` writes to one node, and the sweep no longer spreads it from there: run it on every
    cosigner, or on two and let the third pull.
  - After losing the whole cluster, restore two nodes' backups (or one, plus a hand copy).
  - The daemon warns at startup when `hosted_keys.write_quorum` is below 2 or the roster has fewer
    than three cosigners.

  **Upgrade note (from 0.4.0):** upgrade one cosigner at a time, and **do not create or delete
  hosted keys while the cluster is mixed**; existing keys keep being served. Upgraded nodes enforce
  the new rules only on what they accept. A 0.4.0 node still accepts a push from any peer, pulls
  the first copy and, as leader, writes its own copy first and treats a conflict as a failed
  replica; a 0.4.0 leader that dies after its own write can still fork the id with a retry. A 0.4.0
  node answers NOT_FOUND for a deleted key (it ignores `include_tombstone`), so until every node is
  upgraded a deleted key can be pulled back from two old replicas until the next sweep applies the
  tombstone. A 0.4.0 node's sweep push to an upgraded node is refused (`reason="unfenced"`,
  `RutliHostedReplicationRefused`) until the upgraded node has pulled the key itself. Before you start, run `verify-hosted` for every hosted key and check
  `rutli_anti_entropy_conflicts_total`: a replica that diverged earlier is not repaired by the
  upgrade (`docs/hosted-keys.md` §4).

- **Creating a hosted key needs a client-signed generate intent.** Before, a genkey fence needed
  no client authorization, so one compromised cosigner could fence an id nobody had created, store
  material it chose on one honest node and keep a copy itself; as the second agreeing peer it then
  had the material spread by pull, and a later generation adopted it. Now `GenerateKey` carries a
  `SignedIntent` with purpose `generate-key`, signed by the driver with its mTLS key: the cluster id,
  the key id, the spec, the roster identifier of the cosigner asked to lead, a request id (the
  ceremony id is `genkey-<hex(request_id)>`) and a short validity.
  - Every node verifies it at the genkey fence, before it takes the guard, through the same
    verifier as DKG intents: signer on `signer_allowlist` and within `signer_acl`, its pin, cluster,
    key, spec, and that the cosigner fencing it is the leader the intent names. The fence marks the
    request id spent, durably, on every node it reaches. A push that would create a copy is
    accepted only under the guard such a fence took, for the spec it declared (an identical copy
    already held stays a no-op). The leader checks the intent on `GenerateKey` too
    (the signer must be the caller), and fences its own node first, so nothing is minted before
    its own node verified the intent.
  - A cosigner shown the intent in its fence cannot use it: the intent names another leader.
  - Without a valid intent: `PERMISSION_DENIED` at the leader, and a peer refuses the fence and any
    push that would create a copy. Counted in `rutli_ceremony_intent_refusals_total{reason}` (new reasons `spec` and
    `leader`) and logged with the asking peer and the key; pushes in
    `rutli_hosted_replication_refusals_total` (new reasons `spec`, `intent`, `mixed-version`).
    `RutliCeremonyIntentRefused`, `RutliCeremonyIntentAbsent` and `RutliHostedReplicationRefused`
    cover them.
  - The switch is the existing `signing_policy.require_ceremony_intent` (on by default with TLS).
    With it off, a generation without an intent is accepted, counted in
    `rutli_ceremony_intent_absent_total` and warned about; an intent that is present is still
    verified in full. Opting out for a DKG now also opts out for hosted keys. The opt-out on one
    node exposes the whole cluster: with one compromised holder it makes the two copies of a key no
    client asked for (`write_quorum: 2`), and the enforcing nodes then pull it. It is meant only as
    a temporary state of a rollout, on every node.
  - The driver signs a fresh intent for every endpoint it tries, after asking that endpoint for its
    roster identifier (new `Capabilities.node_identifier`; an endpoint that does not report one is
    refused). After `GenerateKey` it asks every endpoint for its own copy (`KeyInfo`,
    `local_only`) and gives the key id to Canton only when at least two cosigners hold the reply's
    commitment, spec and public key and none reports other material. When it is short only because
    endpoints were silent, the next endpoint leads the same id under a fresh intent and is checked
    again (each endpoint once per call); the check uses what is left of the driver's
    request-timeout, keeping room for one more attempt. Otherwise the call fails, not retryable, and that leader
    does not become the preferred one; one endpoint that reports other material is enough, and its
    statement is not checked, so a faulty or compromised node can veto a generation this way. The
    same check applies when `GenerateKey` returns an existing key.
  - A leader asked to generate with an intent refuses (`FAILED_PRECONDITION`, `ceremony refused: …
    speaks hosted-key protocol 0`), before fencing anything, while a reachable cosigner predates
    generate intents (new `NodeInfo.hosted_protocol`; 0.4.0 reports 0). An unreachable one is
    skipped, as by the fence.
  - The leader the client asked still chooses the key material and can veto the generation; it
    reads every hosted key anyway, and the driver's check stops a key the other nodes do not
    confirm from reaching Canton. It can still push other material than it reports: the check then
    refuses, but that material stays under the id until an operator removes it. A leader that dies after one replica still leaves a copy that node serves
    (`docs/hosted-keys.md`, "A leader that dies mid-generation").
  - Proto: `SignIntent.hosted_spec` (11) and `leader` (12), `GenerateKeyRequest.intent` (3),
    `CeremonyFenceRequest.spec` (8; `intent` (7) is now valid on a genkey fence),
    `CapabilitiesReply.node_identifier` (4), `NodeInfoReply.hosted_protocol` (5). `FetchKeyRequest`
    3, `FetchKeyReply` 5–6 and `KeyInfoReply` 7–8 are reserved. The driver's Java stubs are
    regenerated.

  **Upgrade note (from 0.4.0):** a 0.5.0 cosigner refuses a generation without an intent, and a
  0.4.0 driver signs none. Upgrade the driver first: against 0.4.0 cosigners it refuses to generate
  hosted keys (`FAILED_PRECONDITION`, "does not report its roster identifier"), and everything else
  works as before. Then roll the cosigners with the default switch. While the cluster is mixed,
  generation is refused by the driver at a 0.4.0 endpoint, by a 0.5.0 leader while any 0.4.0
  cosigner it can reach is up ("speaks hosted-key protocol 0"), and at a 0.4.0 leader's fence by
  0.5.0 peers. With the 0.4.0 node unreachable, a 0.5.0 leader completes the generation on the
  upgraded nodes (client-authorized). Pause key creation (onboarding, rotation) until every
  cosigner runs 0.5.0. To roll the cosigners first instead, add
  `require_ceremony_intent: false` to each cosigner's config as you upgrade it; the 0.4.0 driver
  then keeps generating, at the old risk (a compromised cosigner can create a key nobody asked for,
  cluster-wide even if only one node opted out, and the switch also stops requiring DKG and refresh
  intents). Upgrade the driver after the last
  cosigner, then remove the opt-out on every node. To roll the driver back below 0.5.0, turn the
  opt-out on first. `docs/hosted-keys.md`, "Upgrading from 0.4.0".

- **The cosigner turns core dumps off at start and wipes key shares from memory when it drops
  them.** The daemon sets `RLIMIT_CORE = 0` and, on Linux, `PR_SET_DUMPABLE = 0` before it opens
  a key store, and logs one line saying what took effect (a warning names what did not). The same
  code now serves `rutli-dealer`. A FROST share held by the process (a loaded key file, the signing
  cache's copy, a ceremony's new share) is zeroized when dropped; before, the signing share stayed
  in freed memory. One copy is still not wiped: the old share the FROST library consumes during a
  refresh, which it drops unwiped (an upstream change). See `docs/production-profile.md`.

- **FROST library 3.0.0 (frost-ed25519 / frost-core, from 2.2.0).** 3.0.0 wipes from memory on drop
  what 2.2.0 left behind: signing keys, secret shares, key packages, signing nonces and the DKG
  secret packages. Key files, split bundles, wire messages and key digests stay byte-identical to
  2.2.0 in both directions. A cluster can therefore be upgraded one node at a time, sign and run
  ceremonies with mixed versions, and a node can be rolled back to 0.4.x/2.2.0 and load every key
  file written meanwhile. A key file or split bundle whose public key package records
  `min_signers` (which Rütli never writes) is refused. Intermediate values inside the library are
  still not wiped; process isolation remains the control for those.

- **The cosigner image applies Debian's security updates.** The runtime stage of `frost/Dockerfile`
  runs `apt-get upgrade` on top of the pinned base, which takes the Debian security updates
  published after the digest was taken (libc and zlib at the time of writing, #158). What Debian has no fix for (OpenSSL, util-linux and other
  packages of the slim base that the daemon does not use) remains; `docs/image-vulnerabilities.md`
  has the numbers. The image build check now scans the image it builds and prints the counts.

- **Release images are built on GitHub-hosted runners, signed and attested.** `publish-image.yml` no
  longer runs on the self-hosted CI runners (`vars.CI_RUNNER`), where a job is root on the runner's
  Docker host. It builds linux/amd64 and linux/arm64 natively on hosted runners (no QEMU), pushes
  each by digest and assembles the multi-arch index, which lists BuildKit's SBOM and provenance for
  both platforms (the job fails otherwise). A last job, the only one with the signing identity and
  no third-party action, gives the index a keyless cosign signature and a GitHub build provenance
  attestation and then runs the operator's verification commands. Operators: verify the digest you
  pin with the commands in `SECURITY.md`, "Verify the image", before deploying. Images up to 0.4.0
  are not signed.
- **Every GitHub Action is pinned to a full commit SHA**, with its version in a comment, in `ci.yml`
  and `publish-image.yml`; `.github/dependabot.yml` proposes updates (actions weekly, the runtime
  base image digest monthly). Dependabot's pull requests run CI on GitHub-hosted runners only, and
  the self-hosted runner guard refuses them (reinstall `deploy/ci-runner/job-started-guard.sh` on
  each runner). Helm in CI is downloaded and checked against pinned sha256 sums instead of
  `azure/setup-helm`, which checks none.
- **`frost/Dockerfile` builds with `cargo build --locked`** and pins both base images by the digest
  of their multi-arch index (`rust:1.100.0-slim`, `debian:stable-slim`). The image contents are
  otherwise unchanged.
- **One Rust version for CI and the release image:** `frost/rust-toolchain.toml` (1.100.0). CI
  installs that version instead of whatever `stable` is that day; the Dockerfile builds on the rust
  image of the same version.
- **New workflow `image-build-check.yml`** builds the release image for both platforms on hosted
  runners without pushing or signing, on pull requests that touch `frost/` or a workflow, and
  weekly, and checks the result has the attestation structure the release requires. It also fails
  if an action is not pinned by SHA or if the Dockerfile and `rust-toolchain.toml` name different
  Rust versions.

### Build

- **Every push to main runs the whole set of checks once, unfiltered, and a red main opens an issue.**
  `e2e.yml`, `image-build-check.yml`, `cluster-suite.yml` and `load.yml` now run on every push to
  main (before: only when a path filter matched, or only on pull requests; main broke unnoticed
  when two changes met that no single pull request's checks covered). The new workflow
  `main-status.yml` watches them and CI: on a failure it opens the issue "main is red" (labels
  `prio:p0`, `type:test`) with the first failing commit, the failing jobs and links, or comments on
  the open one; it closes the issue when every check is green on the tip of main. Pushes to main are
  never cancelled by a later push. The load test on a push runs on a GitHub-hosted runner and
  compares nothing, so the weekly comparison keeps its baseline on the repository's runner; its
  baseline lookup now ignores runs from pushes. The e2e workflow's own failure issue is replaced by
  "main is red". README: status badge for main.

- **Quality ratchet for every language in the repository.** The "Quality" workflow measures Rust
  (clippy, rustfmt, tests, coverage, cargo deny, unsafe code, rustqual), the Scala driver (warnings,
  tests, coverage, scalafmt), shell, Python, Dockerfiles, GitHub Actions, Helm/k8s manifests,
  protobuf, Semgrep, gitleaks and typos, and compares the numbers with `quality/baseline.json`. A pull
  request fails when it makes a gated metric worse; old debt does not block it. Pull requests run the
  areas they touch, pushes to main run everything with coverage (watched by "Main status"), cargo
  audit and a scan of the released image run nightly, and a report of the last release against main
  runs on Mondays. `scripts/quality-report.sh` compares any two refs; the first report, v0.4.0 to
  main, is in `quality/reports/`. See `quality/README.md`.

- **Changelog fragments.** A pull request adds one file `changelog.d/<PR number>.<section>.md` instead of
  editing `CHANGELOG.md`, so merges no longer conflict on the same lines. `scripts/changelog.py check`
  validates the fragments, `scripts/changelog.py assemble <version> <date>` writes the release section
  at release time, and the "Changelog" workflow requires a fragment (or the label `no-changelog`) on a
  pull request that changes `frost/`, `driver/`, `deploy/` or `scripts/`. Until 2026-12-18 an edit of
  `CHANGELOG.md` itself also passes. The existing `[Unreleased]` text stays where it is. See
  `changelog.d/README.md`.

- **A new push to a pull request cancels that pull request's earlier CI runs.** `ci.yml` and
  `image-build-check.yml` get a concurrency group per pull request with `cancel-in-progress` for
  `pull_request` events only; a push to main, a schedule or a manual run has its own group (the run
  id) and is never cancelled or replaced. Less load on the two self-hosted runners.

- **`PERF_RUNNER` for measured runs, and a cache plan before CI moves to hosted runners.** The
  scheduled load test now runs on `vars.PERF_RUNNER` (or `vars.CI_RUNNER` when unset), so clearing
  `CI_RUNNER` does not move a measured run to hosted hardware; a baseline from another kind of
  runner is not compared. The Rust caches of `ci.yml`, `e2e.yml` and `proptest.yml` are saved by
  main only (before, each pull request saved its own 440 MB copy and the repository's cache sat at
  10.4 of 10 GB). New weekly workflow "Cache usage" warns at 8 GB and fails at 9.5 GB.
  See `docs/ci-cache.md`.

- **CI checks that the self-hosted runner's installed job-started guard is the repository's.**
  `scripts/check-runner-guard.sh`, run daily by the new workflow "Runner guard" on the
  measured-runs runner (`vars.PERF_RUNNER`), compares the hook the runner runs
  (`ACTIONS_RUNNER_HOOK_JOB_STARTED`) with `deploy/ci-runner/job-started-guard.sh` and names the
  runner when they differ: a warning on a pull request, a failure otherwise.

- **The release path is proven without a tag.** A new hosted job in `image-build-check.yml` runs the
  steps of `publish-image.yml` (metadata, login, build by digest with SBOM and provenance, the index
  with its checks) against a registry that runs inside the job, with dummy credentials and no real
  registry. It runs on pull requests that touch `frost/` or the workflows, on main and weekly, and a
  new check keeps its docker action pins equal to the release workflow's. The checkout pin of
  `runner-guard.yml` is bumped to v7.0.1.

- **A workflow file that does not parse can no longer be merged unnoticed.** New workflow "Workflow
  lint" runs actionlint (pinned release, checked by sha256) on every pull request and on every push to
  main, and is watched by the "main is red" issue. It would have caught
  the YAML error that kept the new Runner guard workflow from running; that error is fixed here.

- **CI fails when the checked-in gRPC Java stubs differ from what the proto generates.** New workflow
  "Generated code" runs `scripts/gen-grpc-java.sh` on a hosted runner and fails on any difference
  under `driver/src/main/java`: on every push to main (watched by the "main is red" issue) and on
  pull requests that touch the proto, the stubs, the script or `build.sbt`. The generator now reads
  the protobuf and gRPC versions from `build.sbt`, downloads with `curl -f` over HTTPS, and CI checks
  the downloaded `protoc` and `protoc-gen-grpc-java` against pinned sha256 values.

- **Adding or removing a label no longer leaves a cancelled check on a pull request.** The
  changelog workflow re-runs on label changes; its earlier run on the same commit used to be cancelled
  and stayed next to the new one, which left the pull request unstable. The workflow now has no
  concurrency group (it takes seconds). The Fuzz workflow cancels in-progress runs only for pull
  requests, like the others: a nightly or manual release-candidate run is never cancelled by another.

- **The quality ratchet compares with main's last measurement instead of a committed file.** A pull
  request is compared with the Quality run of its base commit on main, main with its previous run,
  the nightly advisory scan with the previous night. An improvement is locked in by main's own run
  after the merge, so no pull request edits `quality/baseline.json` any more (it stays as the floor
  at the last release). A manual run on main with `accept` records a deliberate regression. Pull
  requests no longer run cargo audit or the image scan, and typos findings are reported, not gated.

- **The load generator reports per-call peer timings** (#249). For each `call` class of
  `rutli_peer_call_duration_seconds` its report now gives, per load, the call count, p50, p99 and
  p99.9, the deadline, the share of calls that finished within a third of it (read at the bucket
  edge there), and whether the 3× margin rule holds (at least 99.9 % within a third). This is the
  readout that decides whether a peer-call deadline stays a constant or becomes a bounded setting.

- **The driver jar and the dealer binary are built, signed and attested by the release.** New
  workflow `release-assets.yml` (on a `v*` tag, hosted runners, behind the `release` environment)
  builds `rutli-driver-<version>.jar` and `rutli-dealer-<version>-linux-x86_64` / `-linux-aarch64`
  from the tag, writes an SPDX SBOM for each, a `SHA256SUMS`, a keyless cosign signature (a
  `.sigstore.json` bundle) for every file and a GitHub build provenance attestation, checks them
  as a user would, and attaches them to the release (a missing release is created as a draft). The
  `sign` job (`id-token: write`, `attestations: write`) reads each build artifact from its own
  directory, checks that they are exactly the expected files and that each has the digest its
  producing job stated as a job output (the SBOMs come from a job without
  a signing identity, a release that already has `SHA256SUMS` is refused before anything is built); the `publish` job (`contents: write`) only attaches the signed set;
  `publish-image.yml` is unchanged. The new workflow "Release assets check" runs the same `scripts/release-assets.sh`
  steps on pull requests and on every push to main with a throwaway key. The driver jar keeps
  `META-INF/maven` (the dependencies' `pom.properties`) so scanners can identify its contents. Verification commands: `docs/releasing.md`, "Verify the release assets".
  The quality ratchet now prints the `shfmt -d` diff of every file it counts as unformatted.

- **The generated-stubs check no longer fails on a rate-limited download.** Maven Central answered
  HTTP 429 to the `protoc` download on a shared runner and the "Generated code" check failed without
  comparing anything. `scripts/gen-grpc-java.sh` now retries the download, the workflow caches the two
  binaries by their pinned sha256 (checked again after a restore), and a download that still fails
  stops with exit 3 and "this is not a difference in the stubs".

### Documentation

- **Roadmap dates after threshold ECIES moved into 1.0:** 1.0 follows about 34 weeks after the
  audit's funding is confirmed, not in the first quarter of 2027, and the four clean TestNet weeks
  are counted on the audited release. The README's status line names the Splice and Canton
  versions the DevNet validator runs today.
- **`docs/migration.md`, corrections found by the migration e2e test.** Step 4.3: the new participant must start
  without an identity; a participant configured by hand needs `init.identity.type = manual` and
  `init.generate-topology-transactions-and-keys = false`. Step 5.1 and 5.3 are written as console code that compiles
  (`Set(SigningKeyUsage.Namespace)`, `UniqueIdentifier.tryCreate`, `ParticipantId(NEW_UID)`). §6: a retry after a rollback
  must give its signing key a new name, because since 0.4.0-rc.3 a DKG for an id the cluster holds returns that key, so
  the retry would silently get the burned member's signing key; the offboarding command is written out. Step 8: the
  command that removes the offboarded member's owner-to-key mapping, with the `AlienMember` force flag and an exact
  member filter (`filterKeyOwnerUid` matches by prefix).
- **Threshold ECIES is planned for 1.0, not 2.0** (decided 2026-11-19). `docs/roadmap.md`, the
  README, `docs/hosted-keys.md` and the explorer page say so, and the second audit phase in
  `docs/audit-rfq.md` (section 2.2) now lists four features. No code changes.
- **Splice 0.10 / Canton 3.7** (`docs/splice-0.10.md`): the driver needs no change, because the KMS driver SPI and the
  conformance suite are byte-identical from v3.6.1 to v3.7.3. Operators get a new page covering the upgrade order for a
  Rütli validator: back up first, then the participant, then the validator, with no `--atomic`, and before the network's
  topology freeze. Canton 3.7 also adds two flags that the migration runbooks now set where needed:
  `enable-key-download` (`enableKeyDownload`), now the server-side gate for `ExportKeyPair`, and `enable-repair-commands`
  (`enableRepairCommands`), which Splice's party migrator needs after the point of no return. The page also covers the
  `synchronizerId` argument of the rotation commands, the PV 37 limit of 20 signing keys, and the HTTP health probes.
  The rehearsal records that pin `--version 0.9.0` carry a warning, and the README compatibility table lists Canton
  3.7.x and Splice 0.10.x as tested: two DevNet validators on Rütli run Splice 0.10.1 since 2026-11-15.
- **The external audit will review v0.5.0, not v0.4.0.** v0.5.0 is v0.4.0 plus hardening from a pre-audit review
  and the fixes made since; its code freeze is planned for mid-December 2026, and v0.4.0 is the auditors' pre-read
  (`docs/audit-rfq.md`, `docs/roadmap.md`, `SECURITY.md`).
- **The sealed software delegate is a test and migration aid, not a production option.** `docs/hosted-keys.md` and
  `docs/disaster-recovery.md` said it stays supported for production keys; `SECURITY.md` said never. The two now agree
  with `SECURITY.md`: it keeps every encryption key on the participant host; use cluster hosting or the HSM delegate.

- **One rotation recipe** (`docs/key-rotation.md`): generate the new key through the driver, then
  `owner_to_key_mappings.rotate_key`, as rehearsed in B8, with the check of the new key in the
  cluster and the Canton 3.7 `synchronizerId` caveat. `rotate_node_key(s)` is marked as not
  rehearsed, and `rotate_kms_node_key` as not applicable to keys Canton generates in Rütli. The
  roadmap's v0.5.0 row no longer promises a `rotate_kms_node_key` recipe and describes the admin
  CLI as it ships: read-only. `docs/admin-cli.md` maps each key task to its command and
  credential.

## [0.4.1] — 2026-11-20

_0.4.0 with two security fixes in the cosigner (serving under a low file-descriptor limit;
`export-key` and existing files), and the cosigner now stops on SIGTERM. No wire, key-file or
config change; roll the cosigners in any order. The driver is unchanged apart from its version
number._

### Security

- **The cosigner keeps serving when it runs short of file descriptors, and never stops serving
  without saying so.** At start-up it raises its soft open-file limit to the hard limit and logs
  both (`rutli_fd_limit`). It accepts gRPC connections in its own loop: an accept error such as
  running out of descriptors is retried after a short backoff and reported
  (`rutli_grpc_accept_errors_total`, alert `RutliGrpcAcceptErrors`), where it used to end the
  server. Open connections are capped below the descriptor limit (the soft limit less 256, or half
  of it under a limit below 512, at most 4096); past the cap new connections wait in the listen backlog
  (`rutli_grpc_connections`, `rutli_grpc_connection_limit`, alert `RutliGrpcConnectionsNearLimit`).
  A new connection gets 5 s to finish its TLS handshake (without TLS: to send its first
  bytes; `rutli_grpc_handshake_timeouts_total`), and an error during a handshake no longer ends
  the server. The server sends HTTP/2 keepalive pings
  (every 60 s, 20 s timeout), so connections to peers that vanished are closed. If the gRPC server
  ever returns without a shutdown request, the daemon logs it and exits non-zero.
- **`export-key` refuses an existing `--out` or a symlink.** The 0600 mode only applied to a
  file the export created: an `--out` that already existed (for example 0644) kept its mode and
  received the artifact, with `--unsafe-plaintext` the raw private key, and a symlink at `--out`
  was followed. `export-key` now creates a new owner-only file, like the other commands that write
  key material, and removes it again if the write fails. The export passphrase is wiped from memory
  after use.

### Fixed

- **The cosigner stops on SIGTERM.** It handled only SIGINT, and in its image it runs as PID 1,
  where the kernel ignores a signal without a handler: every pod stop waited out the grace period
  and ended in SIGKILL, with no drain of in-flight requests. It now shuts down gracefully on
  SIGTERM or SIGINT. (From 0.5.0's changes.)

### Build

- `frost/deny.toml` ignores the nine heapless 0.7.17 `unsound` advisories
  (RUSTSEC-2026-0574 to -0582), with the reason per advisory: heapless comes in only through
  frost-core 2.2.0 → postcard 1.1.3, and none of the affected functions is reachable. No code or
  lockfile change for it.

## [0.4.0] — 2026-11-14

_Audit code freeze. Pre-1.0 and not yet externally audited: do not put production authority keys behind it before the external audit is complete. No wire or config change from 0.4.0-rc.6: the code is rc.6's, plus a build-time lockfile update and the version number._

Builds on 0.4.0-rc.6. This is the release the external audit reviews (Cure53, start expected
December 2026 to January 2027, `docs/roadmap.md`). After the freeze only audit fixes enter the
audited surface (`docs/audit-rfq.md`). Since rc.6: one dependency update for a RustSec advisory that
does not reach the shipped binaries, and documentation: the in-place migration rehearsal (B8)
completed, supported keys and Canton compatibility in the README, and the roadmap after 0.4.0.

Evidence behind this release: a Splice DevNet validator has run on Rütli since 2026-10-07
(`docs/soak-2026-10-devnet.md`); the new-participant migration (Flow 2b) was rehearsed twice, B0
and B4, and the in-place migration (Flow 2a) once end to end, B8, including the rotation of both
keys with the cosigners on rc.6 and the SQL cleanup on 2026-11-12
(`docs/runbook-migration-inplace.md`, `docs/roadmap.md`). Read that evidence with two limits. Both
DevNet participants ran the 0.4.0-rc.4 driver during the rehearsals; they moved to the rc.6 driver,
whose code is this release's, on 2026-11-12 and 2026-11-13. And the soak cluster still seals its key
files with the legacy shared master.

### Security

- **rustix 1.1.4 → 1.1.6** in `frost/Cargo.lock` (RUSTSEC-2026-0486: rustix's xattr functions mark
  unwritten bytes as initialized when given a zero-length buffer). rustix reaches the Rust workspace
  only through `tempfile`: a build dependency (`prost-build`, `tonic-build`) and a dev dependency of
  the cosigner and frost-core tests. The cosigner image and the dealer binary do not contain it.
  Lockfile-only change (#81).

### Documented

- **B8 completed** (#83). `docs/runbook-migration-inplace.md`, `docs/roadmap.md` and the soak log
  record the rotation of both keys on 2026-11-01 (a cluster-hosted ECIES key and a FROST signing key
  from a DKG, cosigners on rc.6), 11 days of observation, the SQL cleanup of the JCE rows and the
  destruction of the safety dump and the key exports on 2026-11-12. The runbook lists what was not
  rehearsed (see "Known limitations").
- **README: "Supported keys and algorithms" and "Compatibility".** Which Canton key is threshold,
  which is hosted, which is served only through the HSM delegate; which Canton, Splice and Java
  versions are tested; the driver-before-cosigners rule for rc.6 and later. The README also no
  longer says Canton's built-in KMS is Enterprise-only (#82).
- **Roadmap** (#79): milestone and release status; the plan after 0.4.0 (v0.5.0, 1.0, 2.0);
  threshold ECIES moved to 2.0, with existing nodes moving to it by an ordinary encryption-key
  rotation. `docs/audit-rfq.md`: Cure53 also reviews the 1.0 features, as a second phase.
- **Rütli Cluster Explorer** (#80): an interactive page on GitHub Pages (`docs/explorer/`).
- **Stale statements corrected before the freeze** (#85): the RFQ's pre-read and residuals, the
  split ceremony's refresh step and its recovery table, the README's hosted-key list and status.

### What 0.4.0 contains since 0.3.2

Each line points to the release candidate that has the detail.

- **Split ceremony (B2):** an existing Canton Ed25519 key, the namespace key in practice, becomes a
  `t`-of-`n` FROST key with the same fingerprint; offline `rutli-dealer`, `verify-key`, the operator
  role. [0.4.0-rc.1]
- **Canton key parser (B1)**, shared by the split ceremony and `import-key`. [0.4.0-rc.1]
- **ECIES hosted keys (Track C):** EC P-256 encryption keys in the cluster, `EcdhDerive`, `import-key`
  for a Canton ECIES key. [0.4.0-rc.1]
- **Audit remediation, batches A and B:** per-node seal bundles, the `perNode` Helm topology,
  exec-free backup sidecar, group-key agreement and signature verification in the driver, stricter
  config validation, instance lock, per-peer TLS names, CA-only trust files. [0.4.0-rc.2]
- **Zero-downtime CA rotation** with the `cluster_id` pin. [0.4.0-rc.2]
- **Optional carry of the protocol signing and ECIES keys (B6)**, discouraged; `verify-hosted`.
  [0.4.0-rc.2]
- **Audit remediation, batch C:** confidential two-phase DKG and refresh with share epochs (C1, H1,
  M5); epoch-checked signing with stale-share detection and quorum retry; cosigner-enforced signing
  intents, per-node approvals, rate limits and sign journals, `audit-cross-check` (C2); key-file
  format v2 and DEK rotation (M4); authorized hosted-key tombstones and the delete role (M2);
  epoch-checked atomic restore (M1); the refresher role; `docs/security/threat-model.md`.
  [0.4.0-rc.3]
- **Ceremony intents** for DKG and refresh, verified by every node; a ceremony fence no longer stalls
  signing, and signing continues during a DKG or refresh. [0.4.0-rc.4]
- **Primed alert counters, third-party license notices in every artifact, `cargo deny`**, the
  in-place migration runbook, and the public release (Apache-2.0, DCO). [0.4.0-rc.5]
- **Leader-bound ceremonies with durable fence marks, disjoint FROST and hosted key ids, ceremony
  intents required by default with TLS**, TLS and HTTP/2 crate advisories closed, CI supply chain
  pinned. [0.4.0-rc.6]

### Upgrading

**From 0.4.0-rc.6:** replace the image and the jar, in either order, one node at a time. Nothing
else changes.

**From 0.4.0-rc.4 or rc.5:** apply the rc.6 notes below (ceremony intents on by default, hosted ids,
key prefix). rc.5 itself has no wire or config change ([0.4.0-rc.5], status line).

**From 0.4.0-rc.3:** the rc.4 rollout, then the rc.6 notes.

**From 0.3.2, rc.1 or rc.2:** every note below that applies to your source release, in release
order, and the batch C rollout of rc.3 in full. Read the sections in full; the list below is an
index, not a substitute. The DevNet soak cluster was upgraded release by release (0.3.2 → rc.2 →
rc.3 → rc.4 → rc.6); a direct upgrade from 0.3.2 to 0.4.0 was not rehearsed.

Release order, never mixed:

- **The dealer and the cosigners from the same release.** Share bundles are envelope version 3
  since rc.2; rc.2 and later cosigners refuse version 2 bundles, and older cosigners refuse version
  3. A split ceremony in flight across the upgrade is re-run with the new dealer. ([0.4.0-rc.2],
  "Upgrade notes"; "Changed")
- **Batch C rollout: every step on every node before the next** (step 0, measure each key's sign
  rate, through step 9, deletes). ([0.4.0-rc.3], "Rollout order across batch C (phases 1–4)")
- **DKG and refresh need every cosigner on ceremony protocol 2;** they are refused on a mixed
  cluster. Pause the refresh CronJob and onboarding DKGs during the roll. Never run a refresh while
  the cluster is mixed. ([0.4.0-rc.3], "Upgrade notes")
- **Signing intents: cosigners first, then the driver, then switch enforcement on.** A driver
  rollback needs `require_intent` off first. ([0.4.0-rc.3], "Upgrade notes")
- **Ceremony intents: every cosigner, then the driver and the refresh CronJob image, then
  `require_ceremony_intent`.** Rollback: turn the flag off first. ([0.4.0-rc.4], "Rollout (ceremony
  intents)")
- **`require_ceremony_intent` is on by default for every cosigner with TLS.** Before cosigners of
  rc.6 or later run with the default, the driver must be 0.4.0-rc.4 or later and the refresh
  CronJob's image the cosigners' release. Otherwise set `require_ceremony_intent: false`
  (`signingPolicy` in the Helm chart) on every node first, and remove it once both sign intents.
  Coming from before rc.4, where the order puts the cosigners first, this means rolling the
  cosigners with the explicit opt-out. ([0.4.0-rc.6], "Changed (breaking default)"; README,
  "Compatibility")

Defaults that changed:

- **Helm `tls.layout` defaults to `perNode`:** create the per-node TLS Secrets before
  `helm upgrade`, or set `tls.layout=shared`. ([0.4.0-rc.1], "Upgrade notes (breaking)")
- **Helm `topology` defaults to `perNode`:** pin `topology: legacy` to upgrade in place, then
  migrate with `docs/runbook-per-node-seal.md`. ([0.4.0-rc.2], "Upgrade notes")
- **PVCs default to `ReadWriteOncePod`:** an existing install pins `persistence.accessModes`, or
  `helm upgrade` is rejected. ([0.4.0-rc.2], "Upgrade notes")
- **The exec-based backup is removed;** delete its live CronJob, Role, RoleBinding and
  ServiceAccount by hand. `backup.enabled` now means the per-node sidecar. ([0.4.0-rc.2], "Upgrade
  notes")
- **Per-key sign rate limits are on by default** (300/min and 20 000/day per key, per node), and a
  refusal is final. Measure first. ([0.4.0-rc.3], rollout step 0 and "Upgrade notes")
- **Hosted-key deletes are refused by default** (`hosted_keys.delete_allowlist` empty), including
  Canton's `deleteKey` through the driver. ([0.4.0-rc.3], "Upgrade notes")
- **Hosted keys only under `rutli-` ids.** Before upgrading, check the hosted inventory
  (`verify-hosted`, `rutli_hosted_keys`) for ids without `rutli-` after the participant's
  `frost.key-prefix`; rotate such a key in Canton to a driver-minted id, or delete it. The driver
  refuses a `frost.key-prefix` that contains `frost-` or `rutli-`. ([0.4.0-rc.6], "Security" and
  "Changed (breaking default)")
- **Signing-policy enforcement is off by default,** except ceremony intents: `require_intent`,
  `signer_acl_required` and `require_epoch_match` default to `false`, `signer_may_refresh` to
  `true`. The threat model holds only with all of them switched on, identically, on every node.
  (`SECURITY.md`, "What the security properties assume"; `docs/approval-quorum.md`, "Switching
  enforcement on")

Checks before and during the upgrade:

- **Config validation is stricter**, and a cosigner refuses to start on a trust file holding
  anything but currently valid CA certificates. The driver applies the same rule to
  `frost.tls.ca-cert`. ([0.4.0-rc.2], "Upgrade notes"; "Security")
- **Mesh dials use per-peer TLS names (`cosigner<id>`):** check each certificate's SAN, or set
  `peers[].tls_server_name`. A driver talking to new certificates needs per-endpoint `tls-name`s.
  ([0.4.0-rc.2], "Upgrade notes")
- **`data_dir/cluster-id` is written at the first start;** a node whose cluster id changes then
  refuses to start. Pin `cluster_id` before any CA change. ([0.4.0-rc.2], "Upgrade notes"; "Added")
- **The driver fails closed on a malformed signing-journal line or a broken audit-log chain.** Run
  `StateCheck` on the participant's state first. ([0.4.0-rc.2], "Upgrade notes")
- **`getPublicKey` needs at least two cosigners that agree** on the group key. ([0.4.0-rc.2],
  "Upgrade notes")
- **Plaintext key files stop the daemon when sealing is on.** Check `keys/` first
  (`rutli-cosigner keyfile status`). ([0.4.0-rc.3], "Upgrade notes")
- **`restore` takes the instance lock:** run it with the daemon stopped (`maintenanceNodes` on
  perNode). ([0.4.0-rc.3], "Upgrade notes")
- **The refresh CronJob runs as a refresher** (`refresh_allowlist`). rc.1 had moved it to the
  driver certificate; rc.3 replaces that. ([0.4.0-rc.1], "Upgrade notes (breaking)";
  [0.4.0-rc.3], "Upgrade notes")
- **ECIES: upgrade every cosigner before any participant is configured for it.** ([0.4.0-rc.1],
  "Upgrade notes (breaking)")
- **`rutli-dealer --any-usage` is removed;** use `--expect-usage` and `--namespace-fingerprint`.
  ([0.4.0-rc.2], "Changed")
- **Delete approvals collected by an older `rutli-cosigner` are refused;** re-issue the delete.
  ([0.4.0-rc.3], "Batch C review fixes", F6)

Key files and keys:

- **Key-file format v2 is opt-in** (`keyfile.write_version: 2`, needs `keyfile.cluster_uuid`). From
  then on a rollback to an older release needs `keyfile downgrade` on each node first.
  `keyfile.accept_v1: false` once no rollback is wanted. ([0.4.0-rc.3], rollout step 6 and
  "Upgrade notes")
- **Treat every key generated or refreshed on 0.4.0-rc.2 or earlier as exposed to that ceremony's
  leader** (audit C1). A refresh on this release re-isolates the shares of a dealt key; it cannot
  repair a DKG key. Generate or split keys that matter only on a uniformly upgraded cluster.
  ([0.4.0-rc.3], "Upgrade notes"; `SECURITY.md`, "Keys from earlier releases")
- **Retire the legacy seal master** (clusters that came from `secret_env`) after every node has
  rotated its DEK and every backup sealed under a master-derived DEK has aged out. ([0.4.0-rc.3],
  rollout steps 7–8)

### Known limitations

Read these before relying on this release. Each item names the file that states it.

- **Not externally audited.** Pre-1.0. Do not put production authority keys behind Rütli before the
  external audit is complete; the DevNet soak validator runs on it as test material. (`SECURITY.md`,
  "Status")
- **Hosted keys are not threshold keys.** ECIES, RSA and AES keys are whole keys, sealed and
  replicated on every cosigner. One compromised cosigner reads them all, and rotation protects
  future traffic only. Threshold ECIES is planned for 2.0. (README, "Supported keys and algorithms";
  `docs/hosted-keys.md`; `docs/security/threat-model.md`, "Residual risks")
- **The guarantees need the enforcement switches on.** `require_intent`, `signer_acl_required` and
  `require_epoch_match` are off and `signer_may_refresh` is on by default; only
  `require_ceremony_intent` is on by default (with TLS). (`SECURITY.md`, "What the security
  properties assume")
- **Key-file v2 is opt-in, and M4 counts as closed only once `keyfile.accept_v1: false` on every
  node.** Until then v1 files and same-key rollbacks are accepted. (`docs/security/threat-model.md`,
  "Stale backups, snapshot rollbacks, planted files")
- **The legacy shared seal master still works** (`share_seal.secret_env`, with a deprecation
  warning). The threat model assumes per-node seal bundles, rotated DEKs and the master destroyed.
  (`docs/security/threat-model.md`, "Scope and assumptions"; [0.4.0-rc.2], "Security")
- **One Kubernetes cluster under one administration is one trust domain** (P10). Its
  administrator holds every share. For keys that matter, put the cosigners in separate clusters or
  accounts run by different people. (`docs/security/threat-model.md`, "Trust domains")
- **No TLS-terminating service mesh between cosigners** (P3), and **never snapshot, clone or
  live-migrate a running cosigner** (L7). Rütli cannot detect either. (`docs/security/threat-model.md`)
- **One compromised cosigner can stop ceremonies.** At n = 3 it can split a DKG or refresh it takes
  part in (F3, DS-CR4: availability, detected and recoverable, never the key), veto any ceremony by
  refusing (n-of-n), and keep a ceremony it bound to itself on an honest node until the 15-minute
  orphan timeout. ([0.4.0-rc.6], "Security"; `docs/security/threat-model.md`)
- **A refresh intent does not bind the expected `(epoch, PKP digest)`, and there is no per-key
  refresh ACL** (follow-ups). (`docs/ceremonies.md`, "Ceremony intents")
- **A stolen driver certificate** signs non-gated keys within its ACL and the rate limits (journaled,
  not prevented), and decrypts with hosted keys within the decrypt limit, which is per node: n times
  the budget across the cluster. (`docs/security/threat-model.md`; `docs/hosted-keys.md`, "Limits
  worth knowing")
- **Keys from 0.4.0-rc.2 and earlier are leader-exposed** (P9). The leader-sees-shares finding (C1)
  is fixed from rc.3 for new ceremonies; it cannot be repaired for a DKG key made before.
  (`SECURITY.md`, "Keys from earlier releases")
- **The namespace key cannot be rotated.** There is no recovery from its loss beyond a restore from
  backup, and none from its compromise beyond offboarding the node. (`SECURITY.md`, "Scope reminder")
- **A migrated key existed whole.** The split ceremony and both migration flows protect the future,
  not the past. (`docs/split-ceremony.md`, `docs/migration.md`, "Read this first")
- **Refresh needs a refresher certificate from the cluster CA** (`refresh_allowlist`), or
  `signer_may_refresh: true` for the window. A dealt key must be refreshed after import (Gate C).
  (`docs/runbook-migration-inplace.md`, D4; `docs/split-ceremony.md`, Step 6)
- **In-place migration (Flow 2a) is not a DA-documented procedure** (a support risk under a DA
  support contract) and was rehearsed once. Not rehearsed: the post-import refresh (D4), a cosigner
  key backup after the rotation, deleting object-storage copies, a backup job that resumes after the
  cleanup, the teardown, and a JCE rollback between the first rotation and the SQL cleanup.
  (`docs/runbook-migration-inplace.md`, status; `docs/roadmap.md`, "2a")
- **New-participant migration (Flow 2b)** leaves external parties unhosted, loses non-DSO contracts,
  and makes wallet users re-onboard. (`docs/roadmap.md`, "2b"; `docs/migration.md`, §7)
- **No RSA import.** Only an EC P-256 encryption key can be carried; an RSA node gets a fresh key,
  and the in-place runbook stops on an RSA encryption key. (`docs/hosted-keys.md`;
  `docs/migration.md`, §8; `docs/runbook-migration-inplace.md`, §0)
- **A shared cluster separates key ids, not authority.** `frost.key-prefix` does not stop a holder of
  the cluster's driver certificate from addressing another prefix; use a driver CN per participant
  with `signer_acl`. Two participants with the same prefix (or none) end up on the same Ed25519
  keys without an error: a DKG for an id the cluster already holds returns the existing key.
  (`docs/migration.md`, §7; `docs/approval-quorum.md`; `docs/architecture.md`, "One cluster,
  several participants")
- **Imported and DKG keys cannot be deleted from the cluster;** a failed attempt leaves its ids
  behind. Deleting a hosted key is not erasure: a tombstone keeps the material for the grace period,
  and old backups keep what they captured. (`docs/migration.md`, §7;
  `docs/security/threat-model.md`, "Residual risks")
- **`backend = "hsm"` is verified against SoftHSM only and is outside the audit.** (`SECURITY.md`,
  "Backends"; `docs/audit-rfq.md`, §3)
- **No recovery path if every cosigner is lost at once, and the audit log is not yet signed or
  exported off the host;** both are planned for 1.0. (`docs/roadmap.md`, "After v0.4.0")
- **Tested versions:** Canton 3.6.1 and Splice 0.9.0. Canton 3.5.x is supported (same driver SPI)
  but 0.4 is not re-tested there; Canton 3.4 and earlier are not supported. (README,
  "Compatibility")
- **DevNet only so far.** The Splice TestNet run (at least 4 weeks before 1.0) starts with this
  release. (`docs/roadmap.md`, "Releases and path to 1.0")

## [0.4.0-rc.6] — 2026-10-28

_Release candidate, pre-audit: for soak and review, not for production key custody. **Breaking default:** `require_ceremony_intent` is on for every cosigner with TLS; read "Changed (breaking default)" below before upgrading. No wire change._

Builds on 0.4.0-rc.5. Fixes from a multi-model review of rc.3 → rc.5 and four rounds of adversarial
review of the fixes: a ceremony is led only by the node that fenced it, and a durable fence mark spends
its id on every node that saw the intent; hosted keys can no longer squat on a FROST key's id; TLS and
HTTP/2 crate advisories closed; CI supply chain pinned.

### Security

- **rustls 0.23.37 → 0.23.46 and rustls-webpki 0.103.10 → 0.103.16** in the cosigner and dealer,
  closing GHSA-2mjx-qc3c-rqvc, GHSA-c8m5-c952-6cm4, GHSA-h2v8-394m-p7vv, GHSA-w44r-93j7-qv28 (rustls)
  and GHSA-82j2-j2ch-gfr8, GHSA-xgp8-3hg3-c2mh, GHSA-965h-392x-2mh5 (webpki). Exposure in Rütli is
  low: the cosigners configure no CRLs (the high-severity webpki panic is on CRL parsing), have no
  certificate compression, never `Debug`-format a TLS session, and their private CA carries no name
  constraints. The one advisory that applies as written is the TLS 1.3 handshake accepting messages
  across an encryption-level boundary (GHSA-2mjx-qc3c-rqvc) on the mutually authenticated
  cosigner-to-cosigner and client-to-cosigner links. The driver (Java) is not affected.
- **CI supply chain.** The `dpm` download in the conformance job is pinned to an exact release
  and verified against a sha256 before it is extracted, and is installed into the user's
  `~/.local/bin` without `sudo`. The cosigner image workflow no longer accepts a free-form tag from
  a manual run: it publishes only from a `v*` tag ref. `cargo deny` now also gates RustSec
  advisories in CI (`advisories`), not just licenses, bans and sources.
- **h2 0.4.15 → 0.4.20** (RUSTSEC-2026-0258, unbounded queueing of empty DATA frames, low severity)
  and **tokio 1.52.3 → 1.54.1** (RUSTSEC-2026-0386, unsound `AsyncFd` constructors; Rütli does not use
  `AsyncFd`), found by the new `cargo deny` advisories gate. Lockfile-only change.
- **A hosted key can no longer squat on a FROST key's id** (pre-existing since 0.3.0). A peer's
  `ReplicateKey` is authorized by the mesh allowlist alone and anti-entropy pulls what a peer lists,
  so one compromised cosigner could create a hosted key under a deterministic FROST id
  (`frost-namespace`, `<prefix>frost-<name>`) before its DKG: every node then refused that DKG, and
  a push after part 3 staged left that node STAGED while the others committed. FROST and hosted keys
  now have disjoint ids. An id's routing tag is the first of `frost-`/`rutli-` in it, and a node
  creates a hosted key — `GenerateKey`, `ReplicateKey`, the anti-entropy and read-repair pull, the
  genkey fence, `import-key` — or records a tombstone for a key it does not hold, or takes a delete
  fence where it holds nothing, only under one whose tag is `rutli-` (else `INVALID_ARGUMENT`). A
  hosted record already under another id stays deletable where it is (`DeleteKey` succeeds once
  every node answered, with a tombstone where the record was and "nothing here" elsewhere, whatever
  the write quorum), then `hosted-clear-tombstone` frees the id; `restore` never puts such a record
  back onto a node that has none. The driver refuses a `frost.key-prefix` containing either tag.
  Existing hosted ids (`<prefix>rutli-<kind>-…`) and deployed prefixes are unaffected; DKG ids are
  not restricted.
- **A fenced peer can no longer take over another leader's DKG or refresh** (since 0.4.0-rc.4). It
  sees the client's ceremony intent at its fence, and part 1 checked the intent but not the caller,
  so it could delay its fence reply, run parts 1–3 on the honest nodes under the leader's ceremony
  id and choose its round-1 commitments after seeing theirs (a bias of the DKG output, not a key
  compromise). Every node now binds the ceremony to the leader whose fence took its guard (the
  caller's certificate CN, or itself) and accepts parts 1–3, a second fence, an abort of the live
  ceremony and the release of the fence only from that leader; on a node requiring ceremony intents,
  part 1 never takes the guard without a fence; the leader fences its own node first, before any
  peer sees the intent; and a node fences a client intent's ceremony at most once: the fence writes
  a durable fence mark (`keys/.ceremonies/.fenced/<id>`, kept 24 h), which refuses every later fence
  under the id and any part 1 that would take a new guard for it. The in-memory guard can go — the
  leader's rollback releasing it while a stalling peer holds the leader, a preemption, a restart of
  every fenced node — without freeing the id, and the mark does not depend on the capped no-votes a
  peer can exhaust. A marked id is refused with or without an intent, so a node that opted out of
  ceremony intents cannot be re-fenced intent-less under a client's id; and one ceremony id guards
  one key, so a guard a peer plants under the same id on another key cannot stand in for the
  leader's. A generation's rollback purge (`PurgeKey` without an intent) is likewise accepted only
  from that generation's leader. A racing peer can still stop a ceremony, as it always could by
  refusing; a ceremony it bound to itself on an honest node stays there until it gives it up or the
  orphan timeout passes. Driver failover is unaffected (a fresh intent, so a fresh ceremony id, per
  attempt).

### Changed (breaking default)

- **`signing_policy.require_ceremony_intent` is on by default** for every cosigner with TLS: a DKG
  or refresh without a valid client-signed ceremony intent is refused. A plaintext dev node, which
  verifies no intents, leaves it off (an explicit `true` there is still a config error).
  `require_ceremony_intent: false` is the explicit opt-out, with the existing startup warning and
  `rutli_ceremony_intent_absent_total`. The TLS compose example (`deploy/frost/config-tls`) keeps
  the default, so a hand-run `grpcurl … Signer/Dkg` against it is refused; the CI smoke test runs on
  copies that opt out (`scripts/ci-frost-tls-smoke.sh`).

  **Upgrade note:** before cosigners of this release run with the default, the driver must be
  0.4.0-rc.4 or later (it signs DKG intents; `frost.sign-intents` on and a cluster id it can learn)
  and the refresh CronJob's image must be the cosigners' release (`rutli-cosigner refresh` signs
  refresh intents). Otherwise set `require_ceremony_intent: false` in `signing_policy`
  (`signingPolicy` in the Helm chart) on every node first, and remove it once both sign intents.
  Clusters that already set `require_ceremony_intent: true` (the rc.4 rollout's phase 3) see no
  change. Docs: `docs/approval-quorum.md` ("Switching enforcement on"), `docs/ceremonies.md`.
- **Hosted keys only under `rutli-` ids** (the F1 fix above). No Rütli release minted a hosted key
  under any other id, but a hand-made one (or one squatted on a FROST id) is, after the upgrade, no
  longer replicated, repaired by anti-entropy or read-repair, or tombstoned where absent; it keeps
  serving on the nodes that hold it. **Upgrade note:** before upgrading, check the hosted inventory
  (`verify-hosted`, `rutli_hosted_keys`) for ids without `rutli-` after the participant's
  `frost.key-prefix`; rotate such a key in Canton to a driver-minted id, or delete it.

### Documented

- `docs/security/threat-model.md`: a ceremony intent's validity bounds the **start** of a ceremony
  (fence and part 1), not its finish; why that is safe (a DKG is create-once, a refresh a
  compare-and-swap from the announced sharing that never changes the group key). The earlier
  "it can never take that ceremony over" was wrong before this release (above).

## [0.4.0-rc.5] — 2026-10-27

_Release candidate, pre-audit: for soak and review, not for production key custody. No wire or config change: the cosigner image and the driver jar can be upgraded in either order, one node at a time._

Builds on 0.4.0-rc.4. Alert counters primed so the first refusal fires its alert, third-party license
notices in every artifact, the in-place migration runbook (`docs/runbook-migration-inplace.md`), and the
repository's public release (Apache-2.0, DCO, fork pull requests kept off the self-hosted runners).

### Added

- **Third-party license notices in every release artifact.** `rutli-driver.jar` used to discard
  all of `META-INF`, and with it the license and notice files of the jars it bundles (gRPC, Netty,
  protobuf, BouncyCastle, pureconfig, Scala, …); the cosigner image and the dealer binary carried
  no notices for their Rust crates. Now:
  - the jar carries `META-INF/rutli/{LICENSE,NOTICE,THIRD-PARTY-LICENSES.txt}`, and no longer
    scala-library's root `LICENSE`/`NOTICE`, which read as the jar's own;
  - the image carries `/usr/share/doc/rutli-cosigner/THIRD-PARTY-LICENSES.txt`;
  - the dealer binary ships with `frost/THIRD-PARTY-LICENSES.txt` as a release asset
    (`docs/releasing.md`).

  Both files are generated by `scripts/third-party-licenses.sh` (cargo-about for Rust, POMs and
  the jars' own license files for the JVM) and CI fails when they are out of date.
- **CI: `cargo deny check licenses bans sources`** over the Rust workspace (`frost/deny.toml`):
  permissive licenses only, crates.io only. The JVM generator refuses a bundled jar whose license
  is not on its allowlist. Advisories are not gated yet.

### Fixed

- **The first refusal now fires its alert: the labelled alert counters are primed at start.** Found
  on the 2026-10-20 soak, where the rc.3 negative test did not fire `RutliSignPolicyRefusals`. The
  daemon created `rutli_sign_policy_refusals_total{reason}` (and the other labelled counters behind
  alerts) on the first event, at 1; Prometheus `increase()` reads 0 for a series that appears already
  at 1, so the first refusal per node and reason raised nothing. `prime()` now starts every reason of
  `rutli_sign_policy_refusals_total`, `rutli_ceremony_intent_refusals_total` and
  `rutli_delete_intent_refusals_total`, every `how` of `rutli_hosted_tombstones_written_total`, every
  `lock` of `rutli_lock_poison_recoveries_total` and every op/result of `rutli_hosted_key_ops_total`
  at 0. A test reads the call sites, so a new refusal reason that is not primed fails the build.
- **`rutli_hosted_tombstones_written_total` no longer documents a `how="deleted"` it never
  emitted.** The metric's doc comment listed `deleted|converted|recorded`; the daemon has only ever
  emitted `converted` (a live copy replaced by a tombstone — by a delete this node executed, DeleteKey's
  fan-out or a peer's PurgeKey, or by a peer's tombstone in anti-entropy) and `recorded` (a tombstone
  for a key the node did not hold), as `docs/observability.md` and the `RutliHostedKeyDeleted`
  annotation already said. The alert sums every `how`, so a delete fires it at delete time on every
  node it reaches, once per node: a retried delete counts nothing. A test now pins the emitted values,
  the primed list and the doc comment to each other, and one counts a delete, its retries, a
  propagated tombstone and a recorded one on the nodes that write them.

## [0.4.0-rc.4] — 2026-10-22

_Release candidate, pre-audit: for soak and review, not for production key custody. Wire change (optional proto fields only): upgrade every cosigner, then the driver and the refresh CronJob image, then `signing_policy.require_ceremony_intent` (see "Rollout (ceremony intents)" below)._

Builds on 0.4.0-rc.3. Ceremony-fence and guard hardening, client-signed ceremony intents for DKG and
refresh, plain cosigner logs outside a terminal, and CI timing fixes.

### Security

- **A ceremony fence can no longer stall signing** (ceremony-fence residual, L1 of the remediation).
  On 0.4.0-rc.3 a DKG/refresh guard refused every sign round 1 for its key. A fence that was never
  followed by part 1 never expired, and a re-fence under the same ceremony id restarted its timer.
  Any peer, or an honest leader dying between fence and part 1, could therefore stop a key's signing
  on the fenced nodes until a pod restart. That residual was documented as "≤ 15 min", which was
  wrong. Now:
  - DKG/refresh guards no longer block signing.
  - A fence with no part 1 is orphaned (preemptible by the next ceremony) after 60 s
    (`CEREMONY_FENCE_TIMEOUT`). A guard with a session keeps the 15-minute orphan timeout.
  - The same ceremony id taking its guard again never extends it, and cannot change its kind.
  - A guard counts as having a session only once part 1 has created it: a part 1 that fails earlier
    leaves its leader's fence fence-only (60 s), and releases a guard it took itself. Before, such a
    failure left the fence on the 15-minute orphan timeout. The same applies when the ceremony state
    is rebuilt after a panicked request dropped every in-memory session: the DKG/refresh guards
    those sessions had marked go back to fence-only.
  - The fence refuses a ceremony id the node already holds a record for, as part 1 does.

  A superseded ceremony still can never stage. See `docs/security/threat-model.md`.
- **Ceremony intents: a DKG or refresh happens only when an authorized client asked for it** (L2).
  A DKG or refresh now carries the client's signed **ceremony intent**. It reuses
  `SignIntent`/`SignedIntent` with the purposes `dkg` and `refresh`, which are domain-separated
  from `sign` and `delete-key`. The driver signs one for every DKG, and `rutli-cosigner refresh`
  (the refresh CronJob) signs one with its client certificate. **Every node** verifies it at the
  fence and at part 1, before it takes the guard or opens a session:
  - the chain to the cluster CA;
  - the signer's role: DKG by the signer role within its `signer_acl`; refresh by
    `refresh_allowlist`, or by the signer role while `signer_may_refresh`. Operator and cosigner
    certificates are refused;
  - the SPKI pin. Pins are now checked at every node for ceremonies, not only at the node called;
  - the cluster, purpose, key and validity;
  - that the ceremony id is the one the intent names, `<kind>-<hex(request_id)>`. One intent
    therefore runs at most one ceremony, enforced by the durable per-node ceremony records. A
    ceremony that fails, even at the fence, spends its id on every node it reached (the leader's
    rollback aborts it). A second fence under an id that holds the guard is refused, so two leaders
    never drive one id. Clients mint a fresh intent per attempt (the driver per failover leader).

  The leader also requires the intent's signer to be the mTLS caller. Enforcement:
  `signing_policy.require_ceremony_intent`. It is off in this release (verify-if-present: an
  absent intent is accepted and counted, a present one is always verified). With it on, a
  compromised cosigner can no longer start a DKG or refresh on an honest node. So it can no longer
  split the key or churn epochs at will. Unknown-id no-votes stay bounded by the existing caps.
  No approvals for DKG/refresh.
  Deferred: binding the expected `(epoch, PKP digest)` into refresh intents, and a per-key refresh
  ACL (`docs/ceremonies.md`, "Ceremony intents").

### Added

- Proto: `DkgRequest.intent`, `RefreshRequest.intent`, `CeremonyFenceRequest.intent`,
  `CeremonyPart1Request.intent` (optional fields; **no ceremony protocol bump**, older nodes ignore
  them). `signing_policy.require_ceremony_intent` (needs TLS). Metrics
  `rutli_ceremony_intent_refusals_total{reason}` and `rutli_ceremony_intent_absent_total`; alerts
  `RutliCeremonyIntentRefused` (warning) and `RutliCeremonyIntentAbsent` (info). A fence or part 1
  refused on its intent is logged with the asking peer's CN. An intent on a hosted-key
  genkey/delkey fence is `INVALID_ARGUMENT`.
- `rutli-cosigner refresh` learns the cluster id from the client config's `cluster_id`, or else from
  a majority (at least two agreeing) of the roster's `Capabilities`, and prints the ceremony id.
- Driver: `FrostIntentSigner.signCeremony`; the DKG request carries a ceremony intent (gated like
  signing intents: `frost.sign-intents`, TLS, a known cluster id).

### Rollout (ceremony intents)

1. Every cosigner on this release (flag off).
2. The driver release, and the refresh CronJob image at the same release.
3. `signing_policy.require_ceremony_intent: true` on every node, by rolling restart.
   `rutli_ceremony_intent_absent_total` must have stopped growing first.

Rollback: turn the flag off first.

### Changed

- **Signing no longer pauses during a DKG or refresh**, and a refresh is no longer refused while
  sign nonces are in flight (the "reverse fence"; the `SignInProgress` error is gone). Part 3 only
  stages, and the live share changes at commit, as before. A sign whose round 1 ran before the
  commit either completes on the old sharing (every member's round 2 had already started) or fails
  cleanly at round 2, and the next sign uses the new sharing; nonces are never reused.
  Operators no longer need to drain topology traffic before a refresh (`docs/ceremonies.md`,
  "Signing during a ceremony").

### Fixed

- **Cosigner logs are plain when stdout is not a terminal.** The daemon's `tracing_subscriber::fmt()`
  emitted ANSI colour codes even into k8s logs and files, which broke `grep` on structured fields
  (`acl_entries=…`, `cluster id`) and put escape sequences into stored logs. Colour is now on only
  when stdout is a terminal, and `NO_COLOR` (any non-empty value) turns it off there too.

## [0.4.0-rc.3] — 2026-10-18

_Release candidate, pre-audit: for soak and review, not for production key custody. Wire change: upgrade every cosigner, then the driver (see "Rollout order across batch C" below)._

Builds on 0.4.0-rc.2. Audit remediation batch C phase 1: confidential, two-phase DKG/refresh with
share epochs (audit C1, H1, M5), batch C phase 2: sign-time epoch checks, stale-share detection and
quorum retry (H1, M1), batch C phase 3: cosigner-enforced signing intents, approvals, rate limits
and sign journals (C2) with the audit cross-check, and batch C phase 4: key-file format v2 with
bound headers and DEK rotation (M4), authorized hosted-key tombstones (M2), an epoch-checked atomic
restore (M1), and the threat model (`docs/security/threat-model.md`). Batch C is complete.

### Rollout order across batch C (phases 1–4)

Every step on **every** node before the next; a flag is only as strong as the most lenient node a
quorum can reach. Pause the refresh CronJob and onboarding DKGs from step 1 until step 2 is done.
The DevNet soak's walk-through of these steps (legacy topology): `docs/runbook-rc3-soak-rollout.md`.

0. **Before any batch C image: measure each key's sign rate** (audit F8). The per-key sign rate
   limit is **on by default from step 1** (300/min, 20 000/day per key, per node) and a refusal is
   final (RESOURCE_EXHAUSTED, the driver does not fail over). Count each protocol key's busiest
   minute and day from a copy of the driver audit log (`docs/runbook-rc2-soak-rollout.md` §1 has the
   commands); without intents every retry is a separate charge. Add `signing_policy.rate_limits`
   rules (namespace key first, then protocol keys) on every node, in the same step-1 rollout, for
   any key within a factor of 3 of the defaults. Watch `rutli_sign_rate_limited_total` = 0 after.
1. **Upgrade every cosigner** (rolling restart, defaults unchanged). Signing keeps working across
   versions; DKG/refresh are refused until every node reports ceremony protocol 2; this release
   reads v1 and v2 key files and still writes v1; hosted-key deletes stay disabled (empty
   `hosted_keys.delete_allowlist`).
2. **Check the cluster is uniform** (every node `ceremony_protocol` 2, `rutli_ceremonies_staged` 0)
   before any ceremony. Then, if you want, one refresh per key to exercise the two-phase commit —
   and, for dealt keys, to re-isolate shares (keys generated or refreshed on an earlier release stay
   leader-exposed, decision P9).
3. **Upgrade the driver** (participant restart): it signs intents for every sign and delete.
4. **Policy, identical everywhere:** approval rules/approvers matching the driver's, `signer_acl`,
   `signer_pins`, rate-limit rules, the refresher certificate for the refresh job.
5. **Flip the switches on every node** (rolling restart): `signing_policy.require_intent: true`,
   `signer_acl_required: true`, `signer_may_refresh: false`, `require_epoch_match: true`.
6. **Key-file v2:** set `keyfile.cluster_uuid` (one lowercase UUID for the whole cluster, recorded,
   never changed) on every node, then `keyfile.write_version: 2` (each node re-seals its files as v2
   at start; check `rutli_keyfiles{format="v1"}` = 0 or `rutli-cosigner keyfile status`). From here a
   rollback to an older release needs `keyfile downgrade` on each node first. `keyfile.accept_v1:
   false` once no rollback is wanted — **M4 counts as closed only from then on** (audit F10): until
   `accept_v1: false` on every node, any v1 file sealed under the node's DEK is accepted, and even
   with v2 a rollback to an older genuine file of the same key and node (a tombstone swapped back
   for the key it replaced, say) passes the AEAD (`docs/security/threat-model.md`).
7. **DEK rotation, per node** (`seal rotate-dek` → new Secret → restart → `keyfile status` shows no
   previous-DEK file → backup → `seal drop-previous` → restart; `docs/disaster-recovery.md` §3h).
8. **Retire the legacy seal master** (clusters that came from `secret_env`): it stays escrowed
   offline until every node finished step 7 and every backup sealed under a master-derived DEK has
   aged out, then it is destroyed (decision P1).
9. **Deletes, if wanted:** `hosted_keys.delete_allowlist` (a delete-role CN, never a cosigner; the
   driver's CN only if Canton must delete), `delete_approval_threshold` ≥ 1 for production, the same
   on every node — only once every node runs this release (older nodes ignore tombstones), and only
   after every node has **started once** on it with hosted keys on (that start writes
   `data_dir/delete-policy.json`; a grant recorded later stops older delete intents from being
   replayed through peers' tombstones, audit F7). Canton calls `deleteKey` only from the operator's
   `keys.secret.delete`, so leaving deletes disabled does not affect normal operation (F9).

### Batch C follow-ups

- **The driver's sign audit line names the message (`msg=`).** Next to `intent=<request id>` each
  sign's audit entry now carries `msg=<hex SHA-256 of the bytes signed>`. `rutli-cosigner
  audit-cross-check` matches it against the SHA-256 of each journaled digest, so a message
  journaled under an audited request id that the driver did not sign is reported by name (`… was
  signed OUT OF BAND — the driver audit log signed only msg=… (seq N)`), and an audited sign is
  checked against the journals for that exact message. Audit lines without `msg=` (a driver from
  0.4.0-rc.2 or earlier) keep the count-based match on the request id; one log may mix both.
  `docs/audit-cross-check.md`.
- **CI: `promtool check rules`** (`scripts/ci-prometheus-rules.sh`, job `prometheus-rules`, pinned
  `prom/prometheus:v3.5.0` by digest) on `deploy/monitoring/prometheus-rules.yml` and on the rendered
  PrometheusRule's groups, failing on a stale render, duplicate rules, or a dashboard query that
  does not parse.
- **Grafana:** three rows for the batch C series — signing policy & sign journal, ceremonies & share
  epochs (including a per-(node, key) share-freshness timeline), and key store (`rutli_keyfiles`,
  `rutli_nonce_markers`).
- **Tests:** `KEYFILE_V2_DELETES=1 scripts/e2e-ecies-hosted.sh` runs the Canton 3.6.1 ECIES e2e with
  key-file v2 only (`write_version` 2, `accept_v1` false) and the driver on the hosted-key delete
  role: Canton's `keys.secret.delete` of the rotated-out key sends a driver-signed delete intent and
  every cosigner tombstones it. An integration test drives `rutli-cosigner delete-hosted-key
  --approvals-inbox` end to end over mTLS (refused without approval, timeout withdraws the request,
  an approval file completes it).

### Batch C review fixes

- **Sign rate-limit charges bind the operation (R1).** A charge is per signed intent — its request
  id *and* the SHA-256 of the intent — so re-using one request id for other digests is a new charge
  each time. Retries and failovers of one driver call (one intent, forwarded unchanged) still
  coalesce.
- **The audit cross-check keys on the authorized operation, not the bare request id.** Journal
  entries are compared per (key, request id, message): a request id journaled over more messages
  than the driver audited signs for it is a discrepancy (the extra signatures were made outside the
  driver with its certificate), where before a re-used request id hid behind the audited sign.
- **The sign journal survives I/O errors (F1).** A failed append (partial write, fsync error on a
  hung volume) is cut back to the last acknowledged length and the key's journal is reopened from
  disk on next use, instead of chaining the next entry onto stale state (which forked the chain and
  made the key's journal refuse to open after the next restart). Same for a panic mid-append.
- **Bounded no-votes for unknown ceremonies (F2).** A peer asking about made-up ceremony ids could
  make every node write a record file (two fsyncs) per id until the key volume filled. Now: at most
  256 per asking peer and 1024 in total, 1024 for failed or orphaned sessions, 64 sessions in memory;
  beyond a cap the node refuses (RESOURCE_EXHAUSTED) and records nothing — no vote, so the two-phase
  commit stays safe (`docs/ceremonies.md`). New `rutli_ceremony_unknown_refused_total`,
  `rutli_ceremony_unknown_no_votes`, alert `RutliCeremonyUnknownFlood`.
- **Split ceremonies are detected and recoverable (F3).** One Byzantine cosigner can tell one honest
  node STAGED and the other ABORTED (n = 3, f = 1: a documented residual, availability only). An
  abort that contradicts a peer's yes-vote now re-gathers the votes first; the resolver quarantines
  an aborted ceremony's staged share instead of deleting it (dropped once every peer is terminal with
  nobody committed, or after 7 days); a peer reporting COMMITTED for this node's outcome raises
  `rutli_ceremonies_split` / alert `RutliCeremonySplit`; `rutli-cosigner ceremony recover-commit`
  commits the quarantined share once a peer proves the sharing committed and live, `ceremony
  drop-quarantine` discards it. The "never resolve differently" guarantee is documented as holding
  for crash faults.
- **The startup ceremony repair no longer deletes a staged share whose vote it cannot read (F4):** it
  is skipped when the records cannot be listed, and a staged share is discarded only when no record
  file exists for its ceremony (or its vote is terminal and not quarantined).
- **The driver agrees on the cluster id by majority (F5)** (at least two endpoints, more than any
  other value) instead of trusting the first answer, learns it again when a cosigner refuses an
  intent for its cluster, and has an emergency switch `frost.sign-intents = off` (default `on`).
  `frost.cluster-id` stays the recommended pin.
- **Delete approvals are domain-separated from sign approvals (F6):** a delete's approval request id
  is computed over `delete:<key id>`; `ApproveCli` shows the operation and checks a delete's digest.
  The sign request id is unchanged. Delete approvals collected by an older `rutli-cosigner` are
  refused: re-issue the delete.
- **Propagated tombstones (F7)** are accepted only with a deletion time inside their intent's validity
  and an intent issued no earlier than the node last saw its signer's delete capability change
  (`data_dir/delete-policy.json`; `rutli_delete_intent_refusals_total{reason="policy-changed"}`).
  The backup sidecar copies the `keys/.cleared/` markers and `restore` merges them.
- **Round-2 delivery errors reach the leader as a category only (F11)**, never the recipient's text.
- Pre-existing items fixed on the way: round 1 is refused once 1024 sign sessions of a key wait for
  round 2 on a node, and a hosted-key (`genkey`/`delkey`) fence is refused for a FROST key.
  Remaining residual: any peer can still stall one key's signing for up to the 15-minute orphan
  timeout at a time by fencing it for a refresh it leads (`docs/security/threat-model.md`).

### Upgrade notes (operators must act or know)
- **Plaintext key files now stop the daemon when sealing is on (audit M4).** Earlier releases read
  a plaintext key file under sealing and re-sealed it at start as if it were genuine; now the
  cosigner refuses to start and names every such file. Before upgrading, check `keys/` holds no
  plaintext file (`rutli-cosigner keyfile status` on the new binary, offline; or every
  `keys/*.json` starts with `{"v":1,"sealed":true`). A genuine one is sealed offline with
  `rutli-cosigner keyfile migrate-plaintext --key-id <id>` (shows the key, asks for a confirmation
  code). Every load now also checks a file against its name: a share whose sealed plaintext names
  another key id, or belongs to another FROST identifier, is refused.
- **Key-file format v2 is opt-in** (`keyfile.write_version: 2`, needs `keyfile.cluster_uuid`), so a
  rollback stays possible until you switch; `keyfile downgrade` undoes it. The daemon re-seals at
  start every file under a previous DEK of its seal bundle and, when writing v2, every v1 file.
- **Hosted-key deletes need the new delete role and a signed delete intent (audit M2).** By default
  (`hosted_keys.delete_allowlist` empty) `DeleteKey` is refused (PERMISSION_DENIED), including
  Canton's `deleteKey` through the driver. A delete is now a tombstone kept on every node, with the
  material retained for `delete_grace_secs` (7 days). Do not enable deletes before every cosigner
  runs this release. A `PurgeKey` without a delete intent is only a write-quorum rollback.
- **`restore` takes the instance lock and refuses rollbacks (audit M1).** Run it with the daemon
  stopped — on Kubernetes with `maintenanceNodes: [<id>]` (perNode topology), not with `kubectl exec`
  next to a running daemon. `--force` no longer replaces a newer live share with an older one; the
  per-key break-glass is printed in the refusal. `docs/disaster-recovery.md` §1.
- **Backups include the sign journals** (sidecar and `rutli-cosigner backup`) and the break-glass
  `.cleared/` markers (sidecar); the tar layout now has the key files at the top and `journal/` and
  `.cleared/` beside them. `restore --from` the extracted directory as
  before.
- **Never snapshot, clone or live-migrate a running cosigner VM or container, and run no
  TLS-terminating service mesh between cosigners** (`docs/security/threat-model.md`: audit L7,
  decision P3). Both expose key material; neither is detectable from inside the process.
- **Signing intents (audit C2): cosigners first, then the driver, then switch enforcement on.** This
  release's cosigners verify a driver-signed intent when one is present and accept a sign without
  one (counted in `rutli_sign_intent_absent_total`); this release's driver signs one for every FROST
  sign with its mTLS key. The order is in `docs/approval-quorum.md` ("Switching enforcement on"):
  every cosigner → the driver → policy (approver rules matching the driver's, `signer_acl`,
  `signer_pins`) → flip `signing_policy.require_intent`, `signer_acl_required` and
  `signer_may_refresh: false` on **every** node. Until the last node enforces, approvals still bind
  only in the driver. A driver rollback needs `require_intent` off first. The driver learns the
  cluster id from `Capabilities` (new `cluster_id`) or `frost.cluster-id`; a cosigner whose clock is
  off by more than `clock_skew_secs` (120 s) refuses every intent — watch NTP.
- **Every cosigner now journals every signature share it releases** under `data_dir/journal`
  (hash-chained, fsynced before the share leaves; 4 MiB segments, 90 days / 64 MiB per key by
  default). A corrupt journal makes that node refuse to sign with the key (the others keep signing).
- **Per-key sign rate limits are on by default: 300/min and 20 000/day per key, per node**, charged
  once per driver request (per signed intent; per session for a sign without one) — measure first,
  rollout step 0. Far above a namespace key's traffic and a DevNet validator's protocol-key
  traffic; a refusal is RESOURCE_EXHAUSTED (non-retryable in the driver,
  `rutli_sign_rate_limited_total`). Size `sign_rate_limit_per_min`/`_per_day` for busier protocol
  keys and put a tight `rate_limits` rule on namespace keys.
- **The refresh CronJob now runs as a refresher** (`refresh_allowlist`: Refresh + KeyStatus, never
  Sign; `deploy/k8s/cronjob-refresh.yaml` mounts `rutli-refresher-tls`, `client-refresher.json`;
  `gen-frost-certs.sh` issues `refresher.{crt,key}`). Until a refresher certificate exists (the
  soak's CA key is lost), put the operator CN in `refresh_allowlist` too and use its certificate. The
  driver role keeps `Refresh` while `signing_policy.signer_may_refresh` is on (the default).
- **A Sign refused by the signing policy at the members answers that refusal** (PERMISSION_DENIED
  with `rutli-error: policy-refused`, or RESOURCE_EXHAUSTED), not UNAVAILABLE, so the driver does not
  fail over through every node on it.
- **DKG and refresh need every cosigner on this release (ceremony protocol 2), and are refused on a
  mixed-version cluster.** A leader refuses to start unless every node reports protocol 2
  (`Peer.NodeInfo.ceremony_protocol`), and an upgraded node refuses the old relayed RPCs
  (`DkgPart*`/`RefreshPart*`, FAILED_PRECONDITION) — so an older leader cannot run a ceremony with
  it either. Signing works across versions. Pause any refresh CronJob and onboarding DKGs during the
  roll; upgrade the whole cluster before the next ceremony. **Never run a refresh while the cluster
  is mixed.** Rolling back a node after a ceremony: an older binary ignores the new `epoch`/`key_id`
  fields and the `keys/.staged`/`keys/.ceremonies` directories; resolve every STAGED ceremony
  (`rutli_ceremonies_staged` = 0) before downgrading.
- **Treat every key generated or refreshed on an earlier release as exposed to that ceremony's
  leader** (audit C1): the leader received every round-2 package. A DKG key's secret was computable
  by it, and a refresh cannot repair that. A refresh on this release re-isolates the shares of a
  dealt (split-ceremony) key. Generate or split mainnet keys only on this release or later.
- **Signing is epoch-checked (audit H1, M1).** A leader sends its sharing (epoch, PKP digest) in
  sign round 1 and a node on another sharing refuses (FAILED_PRECONDITION, `rutli-error:
  epoch-mismatch`). A node that finds its own share behind the cluster at startup or in its
  5-minute check (a restore from an old backup, a snapshot rollback) marks the key stale and
  refuses to sign or lead it until its share is current. Rolling upgrade: a node of this release
  accepts round 1 from an older leader (which sends no sharing) with a warning and
  `rutli_epoch_check_skipped_total`; set `signing_policy.require_epoch_match: true` once every
  cosigner runs this release. New alerts: `RutliStaleShare`, `RutliEpochMismatch`,
  `RutliInvalidSignatureShare` (`deploy/monitoring`).
- **A Sign that cannot find a working quorum now answers UNAVAILABLE** (`could not reach signing
  threshold`) after trying every t-subset it can, instead of passing up the failing cosigner's own
  error code; the driver fails over on it.
- **A retried `Dkg` for a committed key now returns it** instead of ALREADY_EXISTS (audit M5), and a
  retry while a ceremony is resolving answers UNAVAILABLE. A key id left on only some nodes by an
  interrupted DKG on an older release answers FAILED_PRECONDITION; clear it with
  `rutli-cosigner discard-partial-key` (`docs/ceremonies.md`).

### Security
- **Key-file format v2 (audit M4).** Sealed key files gain a clear header `{fmt, cluster, node,
  key_id, kind, epoch, digest, dek_id}` bound as AES-GCM associated data (fixed binary encoding). A
  load checks it against `keyfile.cluster_uuid` (a new configured identity — never the CA-derived
  cluster id, which a CA rotation changes), the node, the file name and the expected kind before it
  decrypts, picks the DEK by id, and checks the plaintext against it (key id, a share's epoch and PKP
  digest, its FROST identifier). Renamed, cross-node, cross-cluster and kind-confused files are
  refused; covers committed and staged shares, hosted keys, tombstones and split-ceremony recipient
  secrets. Plaintext under sealing is refused. Tools: `keyfile status|migrate|downgrade|
  migrate-plaintext`, `seal rotate-dek|drop-previous`; metric `rutli_keyfiles{format,dek}`.
- **Authorized hosted-key tombstones (audit M2).** `DeleteKey` needs a `SignedIntent` with purpose
  `delete-key` from the delete role (`hosted_keys.delete_allowlist`, optional `delete_acl` and
  `delete_approval_threshold`), verified by every node; the key becomes a sealed tombstone that
  retains its material for the grace period (`hosted-undelete`), answers NOT_FOUND, is never
  overwritten, travels in `ListKeys` and beats a live copy in anti-entropy (verified, expiry
  ignored), so a stale node or a restore cannot resurrect a deleted key. A tombstoned id is not
  regenerated without `hosted-clear-tombstone` on every node. `PurgeKey` without an intent only
  rolls back a key the node created in the same still-fenced generation. New: `delete-hosted-key`
  (with approvals through the `rutli-approve` inbox), driver delete intents, metrics
  `rutli_delete_intent_refusals_total{reason}`, `rutli_hosted_tombstones_written_total{how}`,
  `rutli_hosted_tombstones{retained}`.
- **Epoch-checked, atomic restore (audit M1).** Instance lock; every backup file verified like a live
  key file before anything is written (one refusal writes nothing); never an older epoch, another
  sharing, other hosted material or a key over its tombstone — not even with `--force` — short of a
  per-key break-glass naming the exact backup; staged copy, then per-file atomic renames; a
  break-glass restore is caught by the stale-share check at the next start.
- **Deploy policy:** the backup sidecar may not mount the node's TLS key nor mount the data volume
  writable (`scripts/check-deploy-policy.sh` rules 4–5, with negative checks in CI).
- **Cosigner-enforced signing policy (audit C2).** Every FROST sign carries a `SignedIntent` the
  driver signs with its mTLS leaf key (`"rutli-intent-v1\n" ‖ SignIntent`: cluster id, key, the
  34-byte digest, a 16-byte request id, issued/not-after, approval nonce and approver signatures).
  Every participating cosigner verifies it **independently** before it commits to a nonce: chain to
  the cluster CA (the split-ceremony request rule, now shared), clientAuth, CN on its
  `signer_allowlist`, optional SPKI pins (`signer_pins`, revocation without the CA), signature,
  cluster, purpose, key, digest, expiry (generous skew), the signer's key ACL (`signer_acl`), and
  M-of-N approvals by its own configured approvers over the driver's `requestId` (golden vector
  shared with `FileApprovalGate.requestIdFor`). The session is bound to the intent digest and its
  message; round 2 re-checks digest, message and expiry, then charges the per-key rate limit (once
  per request id, rebuilt from the journal after a restart; `max_shares_per_request` caps a replayed
  intent) and appends to the durable hash-chained sign journal **before** the nonce marker burns
  (`Cosigner::round2_guarded`). The leader also binds the intent to the Signer caller's certificate
  (CN and key). A compromised cosigner or leader can no longer obtain a share for a digest the
  driver did not authorize, and a stolen driver certificate cannot sign gated keys, keys outside its
  ACL, beyond the rate limits, unjournaled, or (with `signer_may_refresh` off) refresh. The split
  ceremony's sign test needs no intent: each node accepts it only for its own provenance test
  digest. New metrics: `rutli_sign_intent_absent_total`, `rutli_sign_policy_refusals_total{reason}`,
  `rutli_sign_rate_limited_total`, `rutli_signer_acl_absent_total`,
  `rutli_sign_journal_entries_total`, `rutli_sign_journal_errors_total`. Proto: `SignRequest.intent`,
  `SignRound1Request.intent`/`purpose`, `SignRound2Request.intent_digest`,
  `CapabilitiesReply.cluster_id`, messages `SignIntent`, `SignedIntent`, `IntentApproval`.
- **Driver: intents and approval proofs.** `FrostIntentSigner` signs with `frost.tls.cert`/`key`;
  the same intent goes to every leader a sign fails over to; `ApprovalGate.authorizeWithProof`
  hands the collected approvals to `KmsBackend.sign(…, approval)`; the sign's audit entry notes
  `intent=<request id>`. New optional `frost.cluster-id`.
- **`rutli-cosigner audit-cross-check`** compares the driver's audit log with every node's sign
  journal (both chains verified): a signature a cosigner journaled that the driver audit lacks
  (audit tail truncated, or signing outside the driver — closes the L1 anchor gap), an audited one
  no journal holds, and intent-less signatures. `docs/audit-cross-check.md`.
- **Refresher role**: `refresh_allowlist` (Refresh + KeyStatus only); may coincide with the operator
  CN, never with the signer or mesh roles.
- **Epoch-matched signing quorums with retry (audit H1, M1).** The leader signs only with its own
  sharing of the key, which every participant checks in round 1; a node never signs from a
  mismatched epoch. Each node compares its sharing with its peers' at startup and every 5 minutes
  (`Peer.KeyEpoch`) and marks a share it finds behind as **stale** (also on its own commit record
  alone): a stale node refuses round 1 and leading, reports `stale` in `KeyEpoch`, `KeyStatus` and
  `verify-key`, and sets `rutli_stale_share{key}`. The leader tries t-subsets in a deterministic
  order (itself first), each a fresh session with fresh commitments; a cosigner that fails round 1
  or 2 or returns a share that fails verification (frost cheater detection) is excluded and the
  next subset is tried, at most 10 attempts within 45 s. A leader that `t` peers outvote on the
  sharing fails over (UNAVAILABLE). New metrics: `rutli_epoch_mismatch_total`,
  `rutli_epoch_check_skipped_total`, `rutli_stale_share`, `rutli_sign_retries_total`,
  `rutli_invalid_signature_shares_total`.
- **A panicking request no longer takes a whole cosigner down (audit L3).** Every lock in
  `frost/core` and the cosigner recovers from poisoning instead of making every later call panic:
  state that stays consistent is kept (ceremony guards, stale marks, rate-limit buckets), state that
  may be mid-update is reset (a cosigner's in-flight signing sessions and the loaded-key cache are
  dropped; ceremony votes are reloaded from disk and in-memory ceremony sessions dropped, as after a
  restart). Each recovery is logged and counted in `rutli_lock_poison_recoveries_total{lock}`
  (alert `RutliLockPoisonRecovered`). The key cache is no longer held while a cosigner's session
  lock is taken.
- **Nonce markers are pruned (audit L4).** Each node removes burned-session markers older than
  15 minutes (3 × the 5-minute pending TTL) at startup and every 10 minutes, at most 10 000 per
  pass, fsyncing the directory once per pass (`rutli_nonce_markers_pruned_total`, gauge
  `rutli_nonce_markers`). Round 2 now also refuses a session older than the pending TTL even before
  a sweep removed it, which is what makes pruning safe (argument on
  `NonceStore::prune_older_than`). The first prune leaves a `.signed` sentinel so
  `discard-partial-key` still refuses a key that signed.
- **Signing sessions are bound at round 1** (groundwork for signing intents, audit C2). The leader
  declares the message and the signer set in `SignRound1`; each cosigner binds its nonces to them
  and to the key, and refuses a round 2 with another message, another commitment set, or its own
  commitment altered, before burning the nonce marker (`CoreError::BindingMismatch`,
  FAILED_PRECONDITION). `rutli-frost-core`: `Cosigner::round1` takes a `SessionBinding`,
  `Cosigner::round2` the key id and an intent digest.
- **DKG and refresh round-2 packages never reach the leader (audit C1, ceremony protocol 2).** Each
  node delivers its round-2 packages directly to their recipients over the mTLS mesh
  (`Peer.CeremonyDeliver`): the sender dials the recipient under its own TLS name, the recipient
  takes the sender from the caller's certificate CN (exact roster mapping) and refuses another
  claimed sender, another recipient, or a second different package (equivocation). Every delivery
  carries the sender's digest of the round-1 map (bound to the ceremony, key, kind, n, t and the
  sharing being refreshed); part 3 requires all of them equal to the node's own and the leader's,
  so a leader that shows nodes different round-1 maps makes every honest node abort, and one that
  substitutes a node's own package is refused by that node. A node refuses a ceremony roster other
  than its own. No peer API returns a round-2 package (the relayed RPCs are kept only to refuse).
  The mesh must not run through a TLS-terminating proxy.
- **Two-phase DKG and refresh (audit H1, M5).** Part 3 stages the new share (`keys/.staged/`,
  sealed, fsynced) and records a durable vote (`keys/.ceremonies/`); a node commits only after
  confirming directly with every roster node that all staged the identical outcome, and aborts only
  on a no-vote or a divergent one. No interruption — a failed part 3, a lost commit, a cancelled
  caller, a dead leader, a node down after staging — can leave mixed epochs; every node's resolver
  (startup, every 30 s, and `Peer.CeremonyCommit`) finishes without the leader. A refresh replaces a
  share only if it is still the sharing the refresh started from, and is refused unless every node
  holds the same `(epoch, PKP digest)`. The orchestration runs as a detached task. Startup repairs
  crash leftovers (orphan staged shares deleted, an interrupted promotion completed).
- **Share epochs.** Each share records its `epoch` (1 after DKG, +1 per refresh; older files read
  as 0) and `key_id`. `Peer.KeyEpoch`, `KeyStatusReply.epoch`, and `verify-key` report epochs and
  flag a mix.

### Added
- **`docs/security/threat-model.md`**: the post-remediation capabilities of a compromised leader, a
  single cosigner, the driver, refresher, operator and delete-role certificates, the backup path,
  cluster-admin (single trust domain, P10), a TLS-terminating mesh (P3), VM/container memory
  snapshots (L7), clock skew, stale backups, and keys from earlier releases (P9).
- **Alerts** (`deploy/monitoring`): `RutliSignJournalErrors`, `RutliSignPolicyRefusals`,
  `RutliSignIntentAbsent`, `RutliSignRateLimited`, `RutliSignerAclAbsent`, `RutliDeleteIntentRefused`,
  `RutliHostedKeyDeleted`, `RutliKeyFilesUnopenable`, `RutliKeyFileMigrationPending`; the metrics
  are documented in `docs/observability.md`.
- **Helm:** `keyfile` (rendered verbatim), `hostedKeys.deleteAllowlist / deleteAcl /
  deleteApprovalThreshold / deleteGraceSecs`, and `maintenanceNodes` (perNode: those nodes' cosigner
  container runs no daemon, for the offline commands that take the instance lock).
- **Ceremony operator tools (`docs/ceremonies.md`)**, each run with the node's daemon stopped:
  `rutli-cosigner ceremony resolve --ceremony-id <id>` resolves a staged ceremony now, and with
  `--assume-lost <ids>` is the break-glass for a permanently lost node (commit if a reachable node
  committed, else abort); `rutli-cosigner discard-partial-key --key-id <id> --confirm-group-key
  <hex>` clears a legacy partial DKG key, refusing whenever any node holds it at a committed epoch,
  a node does not answer, every node holds it, or it ever signed here. Metrics
  `rutli_ceremonies_staged` and `rutli_ceremony_resolutions_total{result}`.

## [0.4.0-rc.2] — 2026-10-16

_Release candidate, pre-audit: for soak and review, not for production key custody._

Highlights: internal security audit remediation, batches A and B (driver pins and verifies FROST group
keys and signatures; cosigner config validation, single-instance lock, RWOP volumes; per-node seal
bundles and the `perNode` Helm topology; backup sidecar instead of exec RBAC; per-peer TLS server
names). Optional carry of the protocol signing and ECIES keys (roadmap B6: `rutli-dealer split-key
--expect-usage`, envelope v3 — pre-B6 bundles are refused — and `rutli-cosigner verify-hosted`); ECIES
failover past a cosigner with the wrong shared secret, and the per-node decrypt rate limit documented
(C2); a `verify-key` TLS probe; zero-downtime CA rotation with the `cluster_id` pin; the roadmap's two
flows. **Batch C (confidential and two-phase DKG/refresh, cosigner-enforced signing intents, epochs) is
still to come — see the warnings below; keys born or refreshed on this release are leader-exposed.**

### Upgrade notes (operators must act or know)
- **Run the dealer and the cosigners from the same release.** rc.1 cosigners refuse version 3 share
  bundles (what rc.2's `rutli-dealer` writes), and rc.2 cosigners refuse version 2 bundles (rc.1's
  dealer). A split ceremony in flight across the upgrade is re-run with the new dealer.
- **Do not run `refresh` until batch C ships.** A refresh still relays every round-2 package
  through the leader (audit C1), and one interrupted between nodes can leave mixed share epochs
  (H1). Nothing in this release changes that; leave any refresh CronJob disabled.
- **`getPublicKey` (and a DKG reply) now needs at least two cosigners that agree** on the group key,
  and none that disagrees. With one of three cosigners down it still works; with two down it fails
  retryably instead of trusting the last one. A single-endpoint (dev) roster still needs one.
- **The driver fails closed at startup on a malformed signing-journal line or a broken audit-log
  chain** (it used to skip or not check them). A torn final line from a crash mid-append is
  truncated with a warning, as before. Check a participant's state before upgrading the driver:
  `java -cp rutli-driver.jar com.stakecraft.rutli.tools.StateCheck --audit-log … --journal-dir …`
  (read-only; `docs/runbook-rc2-soak-rollout.md`).
- **PVCs default to `ReadWriteOncePod`** (Helm and `deploy/k8s`). `volumeClaimTemplates` are
  immutable, so an existing install must pin its mode (`persistence.accessModes: [ReadWriteOnce]`)
  or `helm upgrade` is rejected; `deploy/soak/cosigner-values.yaml` does this for the soak.
- **Config validation is stricter; a cosigner refuses to start on:** a duplicate peer identifier or
  endpoint, its own identifier listed twice, a CN in both `signer_allowlist` and `peer_allowlist`,
  a `peer_allowlist` that is not exactly the roster's client CNs (`cosigner<id>` by default), two
  peers sharing a `tls_server_name` or `tls_client_cn`, and `share_seal` with both or neither of
  `secret_env`/`secret_file`. The shipped and soak configs already comply.
- **Helm chart: `topology` defaults to `perNode`.** An existing install must pin
  `topology: legacy` to upgrade in place (byte-identical render; `deploy/soak/cosigner-values.yaml`
  does this), then migrate with `docs/runbook-per-node-seal.md`.
- **The exec-based backup is removed** — the chart's `backup` CronJob, its ServiceAccount and
  `pods/exec` Role, `deploy/k8s/cronjob-backup.yaml` and `deploy/soak/k8s/cosigner-backup-exec-cronjob.yaml`.
  Removing a file from the repo does not remove the live objects: `kubectl delete` the CronJob,
  Role, RoleBinding and ServiceAccount (`rutli-cosigner-backup` / `rutli-backup` on the soak).
  `backup.enabled` now means the per-node sidecar (perNode topology only).
- **Mesh dials use per-peer TLS names (`cosigner<id>`)**, not `tls.domain`. Every certificate
  `gen-frost-certs.sh` has issued carries `DNS:cosigner<id>`; check yours
  (`openssl x509 -noout -ext subjectAltName`) before upgrading, or set `peers[].tls_server_name`.
  New certificates no longer carry the shared `rutli-cosigner` SAN, so a driver talking to them
  needs per-endpoint `tls-name`s.
- The first start of this release writes `data_dir/cluster-id` with the id the node already runs
  under; nothing else changes. From then on a cosigner whose effective cluster id changes refuses
  to start. A dev setup that regenerates its CA on an existing data volume (e.g.
  `deploy/frost` compose without `down -v`) now hits this: remove the volume, or set
  `cluster_id_change_allowed` once.
- A cosigner now **refuses to start** when `tls.ca_cert` holds anything but currently valid CA
  certificates. Before upgrading, check the file: `openssl crl2pkcs7 -nocrl -certfile ca.crt |
  openssl pkcs7 -print_certs -noout` lists what it holds; every entry must be a CA
  (`openssl x509 -noout -ext basicConstraints`) and inside its validity period. A rolling upgrade
  stops at the first pod that refuses (it never becomes Ready), with the other nodes still signing.
  The driver applies the same rule to `frost.tls.ca-cert`: a participant whose file fails it does
  not start.

### Security
- **Per-node seal bundles (audit C3).** `share_seal.secret_file` points at a bundle holding only
  this node's share DEK and hosted-key distribution seed, read from a file (refused if it names
  another node or is readable by every host user). `rutli-cosigner seal split-legacy` derives each
  node's *existing* keys from the legacy master with the current derivations (golden-pinned), so a
  cluster migrates without re-sealing anything; `seal new-node` and `seal inspect` cover new
  installs. Peers' distribution keys and the hosted-key commitment key are pinned in config
  (`peers[].dist_public_key`, `hosted_keys.commitment_key`); the node no longer holds the master,
  checks its own pin at startup, and never wraps key material to a peer reporting a key other than
  its pin. A mixed legacy/bundle cluster interoperates. `share_seal.secret_env` still works, with a
  deprecation warning.
- **Helm `topology: perNode` (C3).** One StatefulSet and one Service per node; each pod spec
  references only its own TLS and seal-bundle Secrets, as files, so a kubelet can read only the
  secrets of the node it runs. `existingClaim` reuses the legacy claims. `deploy/k8s` is now the
  chart's render (`scripts/render-k8s.sh`).
- **Exec-free backups (C3).** A per-pod sidecar copies the node's sealed `keys/*.json` (read-only
  mount, same pod) to a per-node destination: a per-node backup PVC by default, or a script with
  per-node credentials. It never mounts the seal bundle or the TLS key.
- **Deploy policy gate.** `scripts/check-deploy-policy.sh` (CI job `deploy-policy`) fails on any
  `pods/exec`/`attach` RBAC, any `RUTLI_SEAL_SECRET` env, a pod spec naming more than one node's seal
  or TLS Secret, or a seal Secret mounted outside the `cosigner` container.
- **Mesh identity binding (M3).** Each peer is dialled under its own TLS name; a mesh caller is
  identified by an exact match on its configured client CN (the digit-stripping parser that read
  `cosigner-2`/`xcosigner2`/`cosigner02` as node 2 is gone). The operator CLI does the same:
  `refresh`, `verify-key` (and its TLS-alert probe) and `verify-hosted` verify each node under its own
  name.
- **Driver per-endpoint TLS names (M3).** `frost.endpoints = [{ url, tls-name }, …]`; a bare string
  keeps `tls.domain` with a startup warning.
- **Group-key agreement and pinning (H2).** The driver asks every endpoint, needs two identical
  answers and no dissent, pins the key per key id, and verifies every signature (Ed25519, strict)
  against it before returning it — a wrong-key or garbage signature is withheld.
- **Signing journal (M6):** rate window on a monotonic clock, future timestamps clamped, atomic
  check-and-append per key, recovery fails closed on unreadable or malformed journals, directory
  fsynced on create.
- **Audit log (L1):** directory fsynced on create, torn tail truncated, the whole chain verified on
  open.
- **Approvals (M7):** `ApproveCli` recomputes the request id from the displayed key id, digest and
  nonce and refuses a mismatch. `docs/approval-quorum.md` now states plainly that approvals are
  enforced in the driver only: the driver certificate or a compromised cosigner bypasses them until
  cosigner-side intent enforcement (batch C) lands.
- **Cosigner hardening (L2, L5, L6):** roster/allowlist validation (above); an exclusive `flock`
  on `data_dir` so a second daemon on the same shares refuses to start; the per-key rate-limit map
  is bounded (idle buckets evicted first); RWOP volumes by default.
- `SoftKeyStore` no longer swallows a directory-fsync failure (RUTLI-06).
- **Trust files hold CA certificates only (review M1).** rustls made every certificate in
  `tls.ca_cert` a full trust anchor, never checking its CA flag, key usage or validity: a cosigner
  leaf concatenated into the file (`cat ca.crt cosigner1.crt`) let whoever holds that leaf's key
  mint a `cosigner2` or `driver` certificate that passed the handshake and every CN allowlist, and
  an expired CA kept certifying its leaves. One shared validation (`trust::load_trust_anchors`) now
  refuses a trust file unless every PEM block is a `CERTIFICATE` that is a CA (basicConstraints
  CA, keyCertSign if a keyUsage is present) valid now; a private key pasted into it is refused
  without being echoed. Applied by the cosigner at startup (`tls::load`, so also `refresh` and
  `verify-key`), which then hands rustls exactly the certificates it validated, and by
  `rutli-dealer split-key --ca-cert` before it reads any request. The cosigner logs every anchor
  (`trust anchor` with subject, notAfter, SHA-256; WARN under 30 days to expiry); the dealer prints
  them, records them in `dealer-record.json` (`ca_anchors`, `ca_file_sha256`) and warns when the
  file holds more than one CA (review L8).
  - `tls.allow_expired_ca` (chart `tls.allowExpiredCa`), default off: accept an expired or
    not-yet-valid CA, never a non-CA. Only for a rotation away from a CA that has already expired.
  - **Driver:** the same rule (`FrostTrustFile`) on `frost.tls.ca-cert` before any channel is built;
    a bad file fails driver init with the path and the offending block. The channel trusts exactly
    the validated certificates (no longer Netty's `trustManager(File)`), and each anchor is logged
    (`FROST: trust anchor <i>: subject=… notAfter=… sha256=…`). `frost.tls.allow-expired-ca`
    mirrors the cosigner flag. (The JDK already refused a non-CA anchor at the handshake, as an
    opaque `UNAVAILABLE`; an expired CA it accepted.)

- **A dropped cluster id pin no longer moves a node to another cluster silently (review M2).** A
  `helm upgrade` without `--reuse-values` / `-f <saved values>` resets `clusterId` to `""`, and
  after a CA rotation the id derived from the trust file is a different one: hosted-key
  replication with the peers would fail and split-ceremony files in flight stop opening. Each
  cosigner now records the cluster id it runs under in `data_dir/cluster-id` at its first start
  and refuses to start under a different one (`cluster id mismatch`, naming both ids and the fix);
  `share-recipient` and `import-share` check it too. A deliberate change takes
  `cluster_id_change_allowed: true` (chart `clusterIdChangeAllowed`) for one start. The file sits
  beside `keys/`, so the key store, the readiness probe and `backup`/`restore` never see it; a node
  restored onto a fresh volume records its id again. The chart's `values.yaml` now says never to
  copy `clusterId` to another cluster (a new cluster leaves it empty, review L7) and to upgrade with
  saved values.

### Added
- **Zero-downtime cluster CA rotation (`docs/ca-rotation.md`).** A runbook to move a live cluster to
  a new mTLS CA — including when the old CA's private key is lost — by trusting a bundle of the old
  and the new CA during the overlap, swapping leaves node by node, then dropping the old CA.
  - **`cluster_id` config pin** (chart: `clusterId`). The identity hosted-key replication envelopes
    and split-ceremony requests/bundles are bound to was always derived from the bytes of
    `tls.ca_cert`, so adding a second CA would have split the cluster mid-rollout. Pin it to the
    current derived id (`shasum -a 256 ca.crt | cut -c1-16`) before changing the CA file; 16 lowercase
    hex characters, validated at startup and at `helm template`. Each cosigner logs
    `cluster id <id> (pinned in config)` (or `(derived from tls.ca_cert)`) at startup, and the CA
    certificate count of its trust file. Older images ignore the field — check that log line.
  - **Multi-CA trust files.** mTLS already trusted every certificate in `tls.ca_cert` (now only
    valid CA certificates, see Security; `tests/tls_rotation.rs` proves both directions over real
    sockets); the split ceremony's request verification now does too: a cosigner leaf certified by
    any valid CA in the file is accepted.
  - **`rutli-dealer split-key --cluster-id <ID>`**: the id the cosigners are pinned to; without it
    the id is derived from `--ca-cert`, as before. Required after a CA rotation.
  - **`gen-frost-certs.sh`**: `RUTLI_CA_DIR` reuses an existing CA to issue leaves (`ca.key` is never
    copied out), `RUTLI_CERTS` issues a subset (e.g. just `operator`), `RUTLI_CA_CN` / `RUTLI_CA_DAYS`
    name and size a new CA; it refuses to replace an existing `ca.key`, a key-less `ca.crt` or any
    leaf key unless `RUTLI_FORCE=1`, and prints the CA's SHA-256 and derived cluster id. It runs
    under `umask 077` (no key is ever readable by others, not even before its `chmod`; certificates
    end up 0644, the output directory 0700, chowned with `RUTLI_CERT_UID`), and `RUTLI_CA_CN` is
    limited to `[A-Za-z0-9._-]`, so it cannot inject name attributes into `-subj` (review L9).
  - The runbook's gates check the pin's exact value and print every `cluster id` line (L1); the
    Phase D negative control uses `verify-key`'s own exit code and requires a TLS alert per node
    (L2); the new CA key is shredded right after a tested escrow and the driver leaf is issued from
    escrow only in Phase B and shredded after the copy (L3); escrow uses PKCS#8 v2 with
    AES-256-CBC and 600 000 PBKDF2 iterations (L4); rolling back Phase 0 rolls the pods by hand
    (L5); the inventory lists the repo's client configs and says when the mesh gate proves nothing
    (L6).
  - Driver: `FrostTlsTrustBundleSpec` pins that the driver's Netty channel accepts a two-CA trust
    file.
  - The hosted-key anti-entropy sweep no longer skips an unreachable peer silently: it logs
    `anti-entropy: cannot list keys on peer` at WARN with the peer and the error (e.g. an mTLS
    `UnknownIssuer` during a rotation), once per peer per sweep.
- **Carrying the protocol signing and encryption keys (roadmap B6) — possible, and discouraged.**
  Runbook: `docs/migration.md` §8, which says why (these keys rotate, the new member's OTK is new
  anyway, and every pre-migration copy would then sign and decrypt as the new member).
  - `rutli-dealer split-key --expect-usage namespace|protocol` (default `namespace`). Namespace
    mode takes a key whose recorded usage is namespace alone; protocol mode needs signing or
    sequencer-auth and Canton metadata (no plain PKCS#8). `--namespace-fingerprint`, the old node's
    namespace read from its UID, is **always** required in protocol mode and must differ from the
    key's fingerprint — the recorded usage is unsigned metadata in the key file and cannot rule out
    a relabelled namespace key. In namespace mode it is required wherever the usage is not namespace
    alone — extra usages (a Splice validator's `signing` key has `SigningKeyUsage.All`), an empty
    (= all) or unknown usage — and must equal the key's fingerprint.
  - Protocol keys have their own ids, `<prefix>frost-import-sig-<name>` (usage includes signing)
    and `<prefix>frost-import-seqauth-<name>`, so approval rules can tell them from the namespace
    key (a rule on the bare `<prefix>frost-import-` prefix still matches all three; see
    `docs/migration.md` §8). Each mode refuses the other's ids before any secret is read.
  - The carried usage and the `--namespace-fingerprint` acknowledgement are recorded in
    `dealer-record.json` (`expected_usage`, `recorded_usage`, `namespace_fingerprint`) and travel in
    each share bundle, bound into the envelope's AAD (envelope version 3). `import-share` re-applies
    every dealer rule to them — usage for the mode, the acknowledgement against the bundle's own
    Canton fingerprint, the id's class and label — so a modified dealer cannot produce a bundle the
    real one would refuse. Kept in the share's provenance across refreshes, reported by `KeyStatus`
    (`carried_for`, `recorded_usage`) and compared across nodes by `verify-key`.
  - `rutli-cosigner verify-hosted --key-id --expect-fingerprint`: every node holds the hosted key
    (its own copy, new `HostedKeyStatus` RPC, no read-repair), with a byte-identical SPKI whose
    Canton fingerprint is the expected one. Public values only; the operator role may call it.
  - `scripts/e2e-carry-protocol-keys.sh`: on Canton 3.6.1, both protocol keys split against running
    cosigners and the ECIES key imported into a running cosigner, registered with the old
    fingerprints, the OTK rotated onto them, pings, and sequencer authentication with the carried key.
- `rutli-cosigner seal split-legacy | new-node | inspect` (no `--config` needed).
- `rutli-cosigner refresh --tls-server-name` for a non-roster target.
- `com.stakecraft.rutli.tools.StateCheck`: read-only preflight of the driver's audit log and signing
  journal against the fail-closed recovery.
- `docs/runbook-per-node-seal.md` (soak: legacy → perNode) and `docs/runbook-rc2-soak-rollout.md`
  (soak: plain rc.2 upgrade, the prerequisite).

### Changed
- **`--any-usage` is removed** from `rutli-dealer split-key` (no runbook used it); use
  `--expect-usage` and `--namespace-fingerprint`. Namespace mode is also stricter than before:
  a key whose usage includes namespace *and more* now needs `--namespace-fingerprint`.
- Share bundles are envelope version 3 (the usage in the AAD), and **cosigners refuse version 2
  bundles from a pre-B6 dealer**: such a dealer could split a namespace key under a
  `…frost-import-sig-…` id, where an `auto` approval rule for protocol keys would sign for the
  namespace. Bundles are single-ceremony and dead after install, so only a ceremony in flight across
  the upgrade is affected: re-run its split with this release's dealer. An older cosigner refuses a
  version 3 bundle, so run the dealer and the cosigners from the same release.
- `share-recipient` refuses an import id of no single class (`frost-import-` twice, or a `sig-` /
  `seqauth-` label with no name after it), which the dealer and `import-share` would refuse later.
- `import-key` is safe with the cosigner's daemon running: a create race with anti-entropy pulling
  the same key now compares instead of failing (`export::install_imported`); the docs no longer
  require the node to be stopped.
- The RSA import refusal no longer points at roadmap B3, which was dropped.

### Fixed
- `verify-key` printed an unreachable node as `Unknown: transport error`, dropping the reason. It now
  prints the error chain, e.g. `connection error: received fatal alert: UnknownCA` for a certificate
  the node does not trust — what the CA rotation's negative control checks for (review L2).
- docs: the `verify-key` sign-test digest is described accurately — domain-separated from every
  Canton `HashPurpose` (the preimage starts with `rutl`, 0x7275746C = 1 920 300 140 as a purpose),
  not "not a topology hash".
- `HostedKeyStatus` (`verify-hosted`) reports the public key each node's private key derives, EC
  and RSA, and refuses to answer for an inconsistent key file; a FROST share under the asked id
  reads absent instead of returning an error. Docs say it is the nodes' self-report.
- The driver logs a startup WARN for each approval quorum rule on `<p>frost-import-` that would
  also hold carried protocol keys (`<p>frost-import-sig-…` / `…-seqauth-…`).
- Operator-supplied fingerprints (`--expect-fingerprint`, `--namespace-fingerprint`) are
  normalised once (trimmed, lower case, `1220` + 64 hex checked) by the dealer, `import-share`,
  `verify-key`, `verify-hosted` and `import-key`; an upper-case paste no longer refuses the right key.
- Key-store files are written `0600` and the key directory is `0700` whatever the umask, also with
  sealing off.
- `docs/migration.md` §8: a gate before the split — no namespace delegation may name a carried
  key as its target (`--namespace-fingerprint` excludes only the root).
- **ECIES now fails over past a cosigner that answers `EcdhDerive` with the wrong shared secret**
  (second review of C2, medium, availability). The driver made an endpoint the preferred leader as
  soon as its `EcdhDerive` RPC succeeded, before the local MAC/padding check — so one cosigner with
  stale or corrupt EC material under the right key id failed every ECIES decrypt that led from it,
  and stayed preferred. An `EcdhDerive` now counts only once its shared secret opens the ciphertext;
  otherwise the next cosigner is asked (`ec-failover=… reason=ECIES_AFTER_ECDH` in the audit entry,
  WARN in the log), the bad node is not made preferred, and the decrypt fails
  (`ecies-failure=after-ecdh`) only if no cosigner's secret opens it. A forged ciphertext costs at
  most one `EcdhDerive` per roster entry, each charged to that node's rate limit;
  `RESOURCE_EXHAUSTED` is still surfaced at once, never failed over. Each cosigner's shared secret
  is wiped on every path. No key-extraction impact.

### Documented
- **`hosted_keys.decrypt_rate_limit_per_min` is per node, not per cluster** (second review of C2,
  medium). Each cosigner keeps its own buckets, so a stolen driver certificate that calls every
  node gets n × the budget per key (18 000/min on 3 nodes at the default). Now stated in the config
  doc, the Helm values, `docs/hosted-keys.md` §2 (new table row + sizing: `cluster_budget / n`,
  still above the legitimate per-key peak on one node, since the driver routes a key's traffic to
  one leader), §5, the alert text and the startup log line. Behaviour is unchanged: no
  distributed limiter and no cluster-budget setting (dividing on every node would cut legitimate
  headroom n-fold under one-leader routing).

## [0.4.0-rc.1] — 2026-10-09

_Release candidate, pre-audit: for soak and review, not for production key custody._

### Added
- **Split ceremony (roadmap B2): an existing Canton Ed25519 key, the namespace key in practice,
  becomes a `t`-of-`n` FROST key in a Rütli cluster with the same public key and fingerprint**, so
  the namespace and every party ID under it survive a migration. Runbook, role table, gates, failure
  table and record templates: `docs/split-ceremony.md`. A key born by DKG never exists whole; a key
  brought in this way did, so the runbook carries a location inventory and a destruction record,
  and says plainly that the ceremony cannot un-expose the past. For a new node, use DKG.
  - **`rutli-dealer split-key`** — a separate offline binary, not in the cosigner image. Reads the
    key file (`ExportKeyPair` / `keys.secret.download` output, plain or password-protected, a stored
    database row via `--in` or `--stored-hex`, or PKCS#8), requires `--expect-fingerprint`, and
    refuses a different fingerprint, a non-Ed25519 key, or (without `--any-usage`) a key without
    `namespace` usage. Before writing anything it proves that the group key equals the key's public
    key byte for byte, that every share passes VSS, and that every `t`-subset reconstructs the key
    and produces a signature `verify_strict` accepts. Hardening: refuses to run with swap enabled
    (`--allow-swap` for tests) or behind a core handler (piped `core_pattern`, `suid_dumpable = 2`),
    locks memory, zeroizes the key and refuses to overwrite an output file. Writes one `0600` share
    bundle per node and a public `dealer-record.json` (package, package digest, recipient keys, SAS
    and signer chains, binary hash, hardening outcome).
    - **Requests are authenticated (`--ca-cert`, mandatory).** A request names the key the dealer
      seals a real share to, so a substituted request is the dangerous direction. Each request is
      signed with the node's mTLS key and carries its certificate chain; the dealer refuses any that
      does not verify to the cluster CA as certificate CN `cosigner<identifier>`, or whose cluster id
      is not that CA's. Independently, each request has a short authentication string (SAS, 16 hex
      characters of its digest) that witnesses read in the pod and the dealer operator confirms
      (`--confirm-sas`, or typed at the prompt) before the dealer reads the key (Gate 0).
  - **Cosigner CLI, offline only, never RPCs:** `share-recipient` mints a one-time X25519 recipient
    key for a given key id and ceremony and prints the signed request and its SAS;
    `recipient-sas` recomputes the SAS from the node's sealed recipient file so a witness can check it
    in an independent session; `import-share` opens the bundle and installs the share after every
    check (the fingerprint typed, VSS against the commitment, the package interpolating to the group
    key), with `--dry-run` to run every check and write nothing, and an identical re-import that
    reports `already-installed`; `abort-import` deletes a pending recipient secret and, with
    `--yes-delete-installed-share`, an installed share only if it came from this ceremony and was
    never refreshed. A bundle is sealed to a recipient key bound to node, cluster, key id, ceremony
    id, group key, fingerprint and package digest, and that key is deleted the moment the share is
    installed. After an `abort-import` that deleted a share, restart the cosigner before importing
    under the id again.
  - **`verify-key`** — checks `KeyStatus` on every node: present everywhere, each node answers as its
    configured identifier, every group key has the expected fingerprint, one package digest everywhere
    (recomputed), each node's verifying share is the package's, the package interpolates for `t`, and
    provenance agrees. `--sign-test` then has the cluster sign with **every** `t`-subset of
    cosigners (`C(n,t)` signatures, the leader rotating) and verifies each with `verify_strict`
    under the Canton key, because a public view can be perfect while a node's secret share is wrong.
  - **Signer RPCs `KeyStatus` and `CeremonySignTest`** (the proto and the driver's generated gRPC
    Java stubs are updated). `KeyStatus` reports a node's view of a key without secret material.
    `CeremonySignTest` signs a named quorum over a digest the cosigners compute themselves from the
    key's provenance, `0x1220 ‖ SHA-256("rutli-verify-key/" ‖ ceremony ‖ key id)`; those bytes cannot
    be a Canton topology hash, so the RPC cannot be used to sign anything else. It is **rate-limited
    per key** on the leading node: `ceremony_sign_test_rate_limit_per_min` (default 10; refusals
    counted in `rutli_ceremony_sign_test_rate_limited_total`), because every signature leaves a
    single-use nonce marker on disk (`docs/phase-2-frost.md`).
  - **`operator_allowlist` role** (Helm `operatorAllowlist`). Client certificate CNs that may call
    `KeyStatus` and `CeremonySignTest` and nothing else: never `Sign`, DKG, `Refresh` or hosted
    keys. Empty by default (no operator role). `deploy/k8s/job-verify-key.example.yaml` runs
    `verify-key` as a one-off Job with an operator certificate that exists only for the ceremony.
  - **Provenance.** Each stored share carries `Share.origin` (`dealer-split`, with the ceremony id
    and the fingerprint) and a `refresh_count`, inside the sealed file. The daemon warns at every
    start while a dealt key has never been refreshed; the runbook has the refresh as Gate C, after
    which the dealt shares and every copy of them no longer combine with the live ones.
  - **Reserved ids.** DKG refuses every key id containing `frost-import-` (`ALREADY_EXISTS`), before
    and after an install, so a DKG can never mint or replace an imported key. Imported ids are
    `<prefix>frost-import-<fingerprint[4..12]>` and route to FROST through the driver's existing
    `frost-` prefix rule.
  - **`KeyStore::create` never replaces.** The no-clobber create is now atomic at the file system:
    `renameat2(RENAME_NOREPLACE)` on Linux/glibc, `renamex_np(RENAME_EXCL)` on macOS, and a
    hard-link fallback where neither is available, followed by a directory fsync. Used by the share
    install and every other create-once path.
  - Verified by the cluster tests in `frost/cosigner/tests/split_ceremony.rs` and `dealer_cli.rs`
    and by `scripts/e2e-split-ceremony.sh` on a local 3-node mTLS cluster (forged request and wrong
    SAS refused, operator certificate refused on `Sign` and `Refresh`, restarts, a node down) with the
    throwaway Canton 3.6.1 namespace key from B1.
  - Review fixes folded in: request authentication (HIGH-1); `verify-key` signs over every quorum and
    has an operator role (MEDIUM-1/2); an identical re-import checks the fingerprint and finishes the
    install (LOW-1); no-replace create and reserved ids (LOW-2/3); dealer secret hygiene and
    core-handler refusal (LOW-4); `CeremonySignTest` rate limit (NEW-3); stricter chain and identity
    checks on requests (NEW-4); share sealing only to a verified request (NEW-5); `recipient-sas`
    for an independent Gate 0 (NEW-2).
- **`rutli-canton-key` (roadmap B1)** — a new offline crate that parses every form in which an
  existing Canton node's private key can reach Rütli: stored `SigningPrivateKey` /
  `EncryptionPrivateKey` rows, `ExportKeyPair` output (plain and password-protected) and PKCS#8
  PEM/DER, for Ed25519, EC P-256 and RSA-2048. Every parse derives the public key from the private
  material and checks it against everything the input claims about itself, including the Canton
  fingerprint. Shared by the split ceremony and `import-key`. Tested against
  throwaway Canton 3.6.1 key vectors and their generator.
- **ECIES hosted keys (roadmap Track C, v1.5 of `docs/hosted-keys-design.md`).** The cluster now
  hosts EC P-256 encryption keys (`ec-p256-ecies`) beside RSA-2048 and AES-256-GCM, so a participant
  can keep the ECIES key type every JCE node uses — and the one that can become a threshold key
  later — with no HSM and no local key state.
  - **Cosigner:** keygen on aws-lc-rs; SPKI byte-identical to Canton's encoding; sealed, replicated,
    create-once, anti-entropy and portable export like every hosted key. New Signer RPC
    `EcdhDerive(key_id, peer_point) → Z` (the 32-byte x-coordinate of `d·V`): only a 65-byte
    uncompressed point on P-256 is accepted, every other spec and every split-ceremony id is
    refused, and each call is charged to the key's decryption budget (`op="ecdh_derive"` in
    `rutli_hosted_key_ops_total`). `Capabilities` reports the new spec. There is still no export RPC.
  - **`import-key` reads a Canton EC P-256 encryption key** (`keys.secret.download` output, plain or
    password-protected, or a stored row) with `--key-id` and `--expect-fingerprint`, and refuses
    unless the cluster will serve exactly the public key Canton recorded. A migrating node registers
    it by id (`register_kms_encryption_key`) and keeps its encryption key fingerprint. Signing,
    Ed25519, RSA (roadmap B3) and purpose-less PKCS#8 keys are refused.
  - **Driver:** advertises `EcP256` / `EciesHkdfHmacSha256Aes128Cbc` when the cluster reports
    `ec-p256-ecies`; `generateEncryptionKeyPair` and `getPublicKey` follow the key's real spec instead
    of assuming RSA; `decryptAsymmetric` checks Canton's `iv ‖ V ‖ ct ‖ tag` shape (≤ 256 bytes)
    before any cluster call, gets `Z` from `EcdhDerive` and completes the decryption in
    BouncyCastle's own `IESEngine`. To use it, set the participant's
    `crypto.encryption.keys.default = ec-p-256` and
    `crypto.encryption.algorithms.default = ecies-hkdf-hmac-sha-256-aes-128-cbc`; upgrade every
    cosigner first.
  - Verified by the upstream `KmsDriverTest` over the frost backend (`CONFORMANCE=1`), a
    BouncyCastle differential plus a randomised one (200 keys × 10 single-bit mutations per run;
    3000 × 4 in the review), invalid-point tests and `scripts/e2e-ecies-hosted.sh` on a real
    Canton 3.6.1 participant with a generated and a Canton-imported key.
  - **Rollout order: upgrade every cosigner, then switch the participant to ECIES.** A cosigner
    older than this release cannot serve an EC key. `NodeInfo` now reports each node's hosted-key
    specs, and a leader refuses to create an `ec-p256-ecies` key (`FAILED_PRECONDITION`) unless
    every peer reports it and is up. The driver asks every configured cosigner for `Capabilities`
    and advertises ECIES if every cosigner that answers reports it and a majority answers: an old
    cosigner that answers vetoes it, a silent one does not, so a participant still restarts with
    one cosigner down (silent nodes are retried for up to 30 s, 5 s once a majority answered, and
    named at WARN). For an EC hosted key, "not found"/UNIMPLEMENTED answers fail over to the next
    cosigner without making that node the preferred leader; RSA, AES and FROST keys keep
    `NOT_FOUND` authoritative.
  - `import-key --key-prefix P` enforces that `--key-id` is `P + "rutli-" + name`; ids containing
    `frost-` or outside `[A-Za-z0-9_-]` are refused.
  - An ECIES failure the cluster cannot see (MAC or padding, in the driver) is noted in the
    operation's audit entry (`ecies-failure=after-ecdh` / `=shape`) and logged at WARN; see
    `docs/observability.md` for the log-based alert.

### Changed
- The driver builds against BouncyCastle 1.85, the version Canton 3.6.1 ships (and, since Canton's
  jar comes first on its classpath, the one the driver already ran on inside a participant).

### Upgrade notes (breaking)
- **Helm chart: `tls.layout` now defaults to `perNode`.** The cosigner container of each pod sees
  only `ca.crt` and its own `cosigner<id>.{crt,key}`: a `tls-select` init container copies them from
  the source Secret(s) into an in-memory volume, and the source volume is mounted into that init
  container only. `perNode` reads one `kubernetes.io/tls` Secret per node,
  `rutli-cosigner-tls-<id>` (`tls.crt` / `tls.key`, cert-manager compatible), plus
  `rutli-cosigner-ca` (`ca.crt`). **An existing install that has only the shared
  `rutli-cosigner-tls` Secret must create the per-node Secrets before `helm upgrade`**, or the first
  rolled pod stays in `ContainerCreating` (a missing Secret) with two nodes still signing; the
  commands are in `deploy/k8s/README.md`, "Migrating from the shared TLS Secret". Or keep the old
  Secret for now with `--set tls.layout=shared` (the pods still get the init-container split). No
  certificate changes; copy `ca.crt` byte for byte, because the split ceremony's cluster id is its
  hash. The raw manifests in `deploy/k8s` use the same layout. Certificates are read at startup:
  restart the pods after rotating a Secret.
- **The refresh CronJob (`deploy/k8s/cronjob-refresh.yaml`; the Helm chart has none) now uses the driver certificate, not the shared TLS Secret.** It mounts only
  `rutli-driver-tls` (a `kubernetes.io/tls` Secret with the driver's cert and key) and the CA, with a
  new `client-driver.json`. If you run it, create `rutli-driver-tls` before upgrading.
- **Rolling out ECIES: upgrade every cosigner before any participant is configured for ECIES.** A
  cosigner older than this release cannot serve an EC key, and a participant whose cluster still has
  one will not advertise ECIES.
- The split ceremony needs every cosigner on this release (the `KeyStatus` / `CeremonySignTest` RPCs
  and the share-delivery commands); `operator_allowlist` is empty unless you set it.

### Notes
- Canton's ECIES authenticates the ciphertext but not the IV it prepends, so the first plaintext
  block is malleable. The driver matches Canton's decryptor exactly; see `docs/hosted-keys.md` §5.

## [0.3.2] — 2026-10-09

### Added
- **`frost.key-prefix`** — an optional per-participant prefix prepended to every key id the driver
  mints or looks up on the cluster, FROST and hosted alike. Default `""`, so an existing deployment's
  ids (`frost-namespace`, `frost-signing`, `rutli-enc-…`) are unchanged byte for byte and no config
  edit is needed. Motivation: the 2026-10-07 DevNet soak bring-up pointed a second participant at an
  already-populated cluster. FROST ids derive deterministically from Canton's key name, so the second
  participant asked for the same `frost-namespace` and the cosigner's create-once guard refused its
  DKG with `ALREADY_EXISTS` — correct behaviour, since that guard is what protects a live namespace
  key, but the only workaround was retiring the old shares by hand on every cosigner. With
  `key-prefix = "soak1-"` / `"soak2-"` the two participants birth `soak1-frost-namespace` and
  `soak2-frost-namespace` instead. Every path that builds or recognises an id now goes through one
  helper (`FrostKeyIds`), routing is strict on the full prefix, the prefix is validated against the
  cosigner keystore alphabet at startup, and the cosigners are untouched (ids are opaque to them).
  Docs: `docs/architecture.md` → *One cluster, several participants*.

### Fixed
- **The sign-latency alert and dashboard panel were blind: the cosigner exported a summary, not a
  histogram.** Found on the 2026-10-07 DevNet soak. `metrics-exporter-prometheus` renders any
  `histogram!` with no configured buckets as a Prometheus *summary*, so `/metrics` carried
  `rutli_sign_duration_seconds{quantile="…"}` and no `_bucket` series. Everything that reads the
  metric uses `histogram_quantile()` over `_bucket`. That covers `RutliSignLatencyHigh`, the
  Grafana *Sign Latency* panel and the soak gate's p99, so the alert could never fire and the
  panel never had data on any release up to and including 0.3.1. The cosigner now configures
  explicit buckets for `rutli_sign_duration_seconds`, its only histogram: 0.01, 0.025, 0.05,
  0.075, 0.1, 0.15, 0.25, 0.5, 1, 2.5, 5 and 10 s. Metric names and labels are unchanged. The
  bounds resolve a 50–150 ms FROST round trip and make the soak gate's 1 s an exact bound. The 10 s
  bound is required for the alert. `histogram_quantile()` reports a quantile that lands in `+Inf`
  as the highest finite bound, so with 5 s on top the `> 5` rule could still never fire; promtool
  confirms that case. Unit and HTTP-scrape tests pin the wire format: a histogram with every
  bucket line present and no `quantile=` series.
  - **Soak gate (`deploy/soak/soak-check.sh`).** The p99 branch now gets data. The summary
    fallback stays for clusters with no upgraded leader yet. Mid-rollout, the gate reports how many
    summary-only leaders the p99 leaves out. A `NaN` result now counts as "no data". Buckets with no
    samples in the window used to reach awk as `null` and pass.
  - The rules, dashboard and `docs/observability.md` already assumed a histogram, so they need no
    query changes. The rules header, `docs/observability.md` and `docs/performance.md` now
    document the buckets and the summary on 0.3.1 and earlier.
- **Hosted-key pull replication and read-repair over gRPC were broken: every cosigner believed it
  was node 0.** `hosted::identifier_index` read the last two bytes of a FROST identifier as
  big-endian, but Ed25519 identifiers serialize as a little-endian scalar (id 2 is `02 00 … 00`),
  so it returned 0 for every node. All nodes therefore derived the same distribution key (index 0)
  and reported `NodeInfo.identifier = 0`, while `Peer.FetchKey` wraps its reply to the number in the
  caller's certificate CN (`cosigner2` → 2). The receiver then refused its own envelope
  (`addressed to node 2, not this node (0)`), so read-repair and the pull half of the anti-entropy
  sweep never succeeded on a live cluster. Push replication (`generate_hosted_key`, the push half
  of the sweep) worked by accident: the pusher wraps to whatever `NodeInfo` reports, and that was
  consistently 0. Cluster tests wired nodes with `LocalPeer` and hid it. Found in code review while designing the split ceremony (B2).
  `identifier_index` now decodes little-endian and returns an error for an identifier wider than
  16 bits instead of truncating. Each node now gets its own distribution key, matching what peers
  derive for it from its cert CN.
  - **Commitments stay node-independent.** `hosted_commitment` was keyed off the computing node's
    own distribution key, which only agreed across nodes because they all had index 0. Left alone,
    the fix would have made every replication ack disagree (`stored different material`) and
    failed every hosted-key write. The commitment is now keyed off the index-0 distribution key on
    every node, byte-identical to the 0.3.1 value, so mixed-version clusters keep agreeing.
  - **Rolling upgrade is safe, no ordering required.** Wrap keys are derived on use and never
    stored, and nothing persisted depends on the index: sealed shares and hosted keys are keyed off
    the configured `identifier`, and commitments are computed on demand. Pushes between old and
    fixed nodes work in both directions, since the pusher addresses whatever the target's
    `NodeInfo` reports. A fixed node can pull from any node; an old node still cannot pull until it
    is upgraded, which is no worse than 0.3.1.
  - A new `hosted_grpc` integration test runs three nodes over real mTLS sockets (`cosigner1..3`
    CNs) and covers `NodeInfo`, read-repair via `FetchKey`, push replication and the anti-entropy
    pull. It fails on the old code. `LocalPeer::on_behalf_of` models a remote caller in-process,
    so the in-process repair test wraps to the caller as the network path does.

## [0.3.1] — 2026-10-07

### Changed
- **Conformance target bumped to Canton v3.6.1** — the version Splice DevNet now bundles for
  validators (the previous target, v3.5.6, is 13 patches behind its own line and superseded by the
  3.6 releases). The driver SPI (`kms-driver-api`) is byte-identical between v3.5.6 and v3.6.1, so
  the driver jar is unchanged and works on both lines; local conformance is 65/65 green against
  the v3.6.1 module closure. The bump surfaced three upstream drifts, all absorbed here:
  - Canton 3.6.1 builds on **Scala 2.13.18**, and SIP-51 forbids compiling against its artifacts
    with an older 2.13 compiler — `scalaVersion` bumped from 2.13.16.
  - `scalatest-utils` lost its upstream `publish/skip` and became a *compile*-scoped dependency of
    `community-testing`, so the closure walk's hardcoded exclusion of it had to go.
  - The module-closure walk in `publish-canton-deps.sh` is now **version-scoped**: modules
    published from an older Canton line (3.6.0-SNAPSHOT) no longer mask missing ones for the
    current line (3.7.0-SNAPSHOT) on machines that have built both.
  Docs now point at `canton-open-source-3.6.1`; the daml-components override default moved to a
  snapshot that v3.6.1 itself pins (`3.7.0-snapshot.20260929.14837.0.v5b67d18b`).
- **Kubernetes backups never touch a cosigner's volume from outside.** `deploy/k8s/cronjob-backup.yaml`
  — which until now mounted `cosigner-0`'s ReadWriteOnce PVC into a second pod, the exact pattern
  behind the DevNet soak's incident #1 on 2026-10-07 (`docs/soak-2026-10-devnet.md`) — is replaced
  by the exec design proven on the soak cluster (`deploy/soak/k8s/cosigner-backup-exec-cronjob.yaml`):
  a ServiceAccount whose Role grants only `get` and `pods/exec` on the cosigner pods *by name*, a
  CronJob on a digest-pinned `alpine/k8s` image that runs `rutli-cosigner backup` **inside** each
  cosigner (one `kubectl exec` per ordinal, seven-day rotation under `/data/backup-<weekday>`),
  streams each result out as a tar, and hands the tars to a `ship.sh` you supply in ConfigMap
  `rutli-backup-destination` — the placeholder exits 1, so an unconfigured destination is a failed
  Job rather than a silent gap. The Helm chart gains the same behind `backup.enabled`
  (`backup.ship`, `backup.extraEnv` / `backup.extraVolumes` for credentials and a destination of
  the Job's own) and refuses a `backup.extraVolumes` entry that names a cosigner's
  `data-<fullname>-N` claim; the chart never had a template mounting one elsewhere.
  `deploy/k8s/README.md`, the chart README and `docs/disaster-recovery.md` now state the rule in so
  many words, with the incident: **never mount a cosigner volume into another pod.** The soak
  cluster's applied copy gets the same Role tightening and image digest pin, behaviour unchanged.

### Fixed
- **A single sick cosigner could take down all signing** (DevNet soak incident, 2026-10-07).
  cosigner-0's `/data/keys` became unreadable after an external backup job remounted its RWO
  volume. The node stayed "ready" — its gRPC `Health` always said ok and the Kubernetes probes were
  TCP-only — and answered every `Sign`/`Dkg` with `INTERNAL: io: Permission denied (os error 13)`.
  The driver only failed over on UNAVAILABLE / DEADLINE_EXCEEDED (deliberately, so a real answer
  such as NOT_FOUND is never masked), and cosigner-0 was first in `frost.endpoints`, so every sign
  led from it and failed: 54 consecutive `sign … outcome=failed` audit entries while cosigners 1
  and 2 were healthy. Fixed on both sides:
  - **Driver — leader-side INTERNAL/UNKNOWN now fails over**, but only for operations that are
    safe to re-issue through another leader: `sign` (a fresh session on another leader is safe —
    the abandoned session's nonces are burnt by the cosigner's own abort/TTL logic),
    `getPublicKey`, `keyExistsAndIsActive`, and the hosted-key decrypt/symmetric/key-info reads.
    DKG, hosted `GenerateKey` and `DeleteKey` keep their stricter predicates (ceremonies are
    never retried blind — `docs/testnet-soak.md` → Incidents); NOT_FOUND, INVALID_ARGUMENT,
    ALREADY_EXISTS, FAILED_PRECONDITION, RESOURCE_EXHAUSTED and PERMISSION_DENIED still surface
    immediately from the first node that answers.
  - **Every failover is visible, not silently routed around**: a WARN log line with the endpoint
    and status, and `failover=<from>→<to> reason=<CODE>` recorded in that operation's own
    hash-chained audit entry (new `AuditNotes` plumbing; `KmsBackend.withAuditNotes`).
  - **Sticky preferred leader**: the driver leads from the last endpoint that gave a real answer,
    so one bad node at position 0 no longer adds a failed attempt to every call.
  - **Driver failover alone would not have ended this outage — the cosigner side needed two
    signing-path fixes too.** A cosigner that has signed since start-up keeps its share cached,
    so after its volume broke it still passed sign round 1 (`NonceStore::is_consumed` used
    `Path::exists`, which reads EACCES as "not burnt") and only failed in round 2 on the
    nonce-marker write — and because peers are tried in identifier order, the sick node landed
    in *every* leader's quorum, sinking every signature cluster-wide (reproduced in
    `frost/cosigner/tests/health.rs`). Now: `is_consumed` fails closed on a lookup error (an
    unreadable store is refused in round 1, so leaders skip it like a down peer), and a node
    whose key-store readiness probe last failed refuses `sign_round1`, refuses the DKG/refresh
    ceremony fence (so a ceremony rolls back before any share is rewritten instead of failing
    half-applied at that node's `save`), and answers `NOT_SERVING` → gRPC `UNAVAILABLE` at the
    entry of every store-touching Signer RPC (`Sign`, `Dkg`, `Refresh`, `GroupKey`, `PublicKey`,
    `KeyInfo`, `Decrypt`, `SymmetricEncrypt/Decrypt`, `GenerateKey`, `DeleteKey`) — a status
    every driver version already fails over on, so upgrading the cosigners first is enough.
    Leaders sign around the sick node with the remaining two. Burn-before-sign is unchanged:
    nothing here reuses a nonce; every change only refuses. Related hardening from the same
    review: `KeyStore::read_plaintext`/`delete` use `try_exists`, so an unreadable store is an
    IO error (`INTERNAL`), never `NOT_FOUND` (which Canton's `keyExistsAndIsActive` would have
    believed); peer RPCs (`GrpcPeer`) now carry a 10 s request + connect timeout, so a hung peer
    becomes a round-1 skip instead of a 60 s hang; a timed-out peer counts as unreachable for
    hosted-key writes.
  - **Cosigner readiness reflects key-store readability**: `Signer.Health` now probes
    `data_dir/keys` (list, open+read each key file, create+remove a uniquely named probe
    dotfile — a read-only remount is the same incident; 3 s timeout counts as unresponsive) and
    reports `ok=false, NOT_SERVING: keystore … unreadable: …` when it fails. The node is down
    only when the directory cannot be listed or written or *every* key file fails to open; a
    single unopenable file is counted in `rutli_unreadable_key_files_total` and logged, and the
    node keeps signing its other keys. Probes are single-flight with a 5 s cache (a Health flood
    cannot stack blocking threads; a late result never overwrites a newer verdict); a background
    loop re-probes every 15 s, logs transitions only, and prunes expired pending sign sessions
    while the node is refusing. New `rutli-cosigner health` subcommand (same probe plus a TCP
    check of the gRPC port, no seal secret needed) backs the Kubernetes readiness probe and the
    compose healthchecks, replacing the TCP-only checks; liveness stays TCP so a broken volume
    does not trigger restarts that destroy the evidence. `backup`/`restore` skip dotfiles so a
    live backup can never catch a probe file. New gauge `rutli_keystore_unreadable` and critical
    alert `RutliKeystoreUnreadable` (`deploy/monitoring/prometheus-rules.yml`, PrometheusRule
    regenerated). Note the headless Service publishes not-ready addresses (the mesh needs them
    during DKG), so readiness makes the sick node visible (`READY 0/1`, rollouts, PDB) while the
    driver's failover does the routing. **Upgrade note:** the manifests still pin the 0.3.0
    image, which lacks the subcommand, so the readiness command is `… health || [ $? -eq 2 ]`:
    clap's usage-error exit on an old binary degrades the probe to "process running" (liveness
    still checks the port) instead of leaving pods never Ready. Bump the image pin at the next
    release and drop the fallback.
- **A *hung* data volume froze the whole cosigner, not just its key store.** The readiness probe
  above catches a volume that *fails*; one that stops answering — a dead NFS/CSI hard mount, a
  snapshot hook's `fsfreeze` — parks every thread that touches it. Peer and Signer handlers ran
  their key-store IO (`sign_round1`'s nonce-marker lookup, share loads, hosted-key reads and
  writes) on tokio's async workers, and the shipped 500m CPU limit gives the cgroup-aware runtime
  exactly **one** worker: a single stalled `stat` froze Health, `/metrics`, every peer RPC and the
  probe's own timer, before the verdict could flip to "down". Now:
  - Every `Node` call from an RPC handler, the in-process `LocalPeer` and the orchestrator that may
    touch the store runs on the blocking pool (`Node::blocking`); memory-only and crypto-only calls
    stay inline. Ordering is unchanged: each round 2 is one blocking call that burns its nonce
    marker before computing the share, and runs to completion even if the leader stops waiting;
    ceremony fences are still taken in order before any ceremony IO.
  - The readiness monitor is a dedicated OS thread (`rutli-keystore-watchdog`) and each probe runs
    on a plain thread of its own; `Signer.Health` only awaits a notification. Neither needs the
    async runtime or its blocking pool to be responsive. Single-flight and the 5 s cache are kept;
    at most one probe thread is ever parked on a dead volume.
  - **Debounced "unresponsive"**: a probe that *returns* an error (EACCES, EROFS, ENOSPC, EIO,
    ESTALE…) still refuses round 1 at once, but a probe that merely hangs counts as unresponsive
    only after 6 s — two 3 s probe timeouts, a warning logged after the first — so a short fsfreeze
    that hits all three PVCs together no longer fails every sign cluster-wide. Health still answers
    within 3 s either way. (Previously a single 3 s timeout counted.)
  - The hosted-key mesh RPCs (`ReplicateKey`, `FetchKey`, `ListKeys`, `PurgeKey`) and the local
    anti-entropy sweep now refuse with UNAVAILABLE while the store is down — callers already treat
    that as a missing replica — so peers' anti-entropy cannot park a thread per pass on a dead
    mount.
  - Tests: `frost/cosigner/tests/hung_volume.rs` parks key-store calls through a fault-injection
    seam (`KeyStore::with_io_hook`) on a one-worker runtime and asserts that Health, a peer sign
    round on another key, and a full signature led by the affected node still answer; then that a
    hung probe turns the node away (UNAVAILABLE at once) while another leader signs around it, and
    that the watchdog flips the verdict with no async runtime at all. Verified to fail, not hang,
    with the store calls moved back inline.

### Added
- **`deploy/monitoring/kustomization.yaml`** — Rütli observability for a kube-prometheus-stack
  cluster in one `kubectl apply -k deploy/monitoring`: a ServiceMonitor for the cosigner metrics
  port, the alert rules as a PrometheusRule (`k8s/render-prometheusrule.py` wraps the plain
  `prometheus-rules.yml`, which stays the single source of truth for the compose stacks), a
  NetworkPolicy admitting the `monitoring` namespace to port 9200 (the chart's own policy only
  admits pods labelled `rutli.io/scraper=true`, and a stack-managed Prometheus pod does not carry
  that label), and the Grafana dashboard as a sidecar-discovered ConfigMap (the dashboard now has a
  *Key store readiness* state timeline of `rutli_keystore_unreadable` per instance beside
  *Cosigners Up*, and plots round-1 skips as `increase(…[5m])` per leader so the node being
  skipped around is visible at a glance). First used for the
  DevNet soak validator on 2026-10-07.
- **`deploy/soak/kustomization.yaml`** — the daily soak gate as a Kubernetes CronJob
  (`kubectl apply -k deploy/soak -n monitoring`): runs the unchanged `soak-check.sh` from a
  generated ConfigMap against the stack's Prometheus. `soak-check.sh` gained
  `SOAK_ALERT_FILTER` (regex, default everything) so that on a shared Prometheus only the Rütli
  alerts count. Metrics checks only on k8s — the audit-chain check needs the participant's RWO
  volume, which cannot be mounted twice. **Lesson that shaped this (DevNet soak, 2026-10-07, see
  `docs/soak-2026-10-devnet.md` incident #1):** a first attempt mounted a cosigner's data PVC
  into a backup CronJob pod on the same node; the second mount left `data_dir/keys` unreadable
  to the running cosigner, which kept passing its gRPC health check and answered every sign with
  `INTERNAL` — and because the driver deliberately does not fail over on INTERNAL and that node
  was first in `frost.endpoints`, signing stopped for the participant until the pod was restarted
  (5 minutes, 54 failed signs). Never share a cosigner's volume with another pod; back up via
  `kubectl exec` into the running cosigner instead.

## [0.3.0] — 2026-10-06

### Added
- **Cluster-hosted keys** (`hosted_keys` on the cosigners, `frost.hosted-keys` on the driver): the
  cluster now holds Canton's non-FROST key material too — RSA-2048-OAEP-SHA256 encryption keypairs
  and AES-256-GCM symmetric keys — so a participant can run with **no HSM and no local key state**
  (`frost.delegate = "none"`). Motivated by a DevNet incident where a participant restart destroyed
  a heap-only RSA key that peers were still encrypting to.

  These are **replicated whole keys, not threshold shares**, and the docs say so everywhere: keys
  are generated on one cosigner, wrapped per recipient, replicated to the others and sealed at rest
  on each. The Ed25519 namespace key is untouched and remains genuine 2-of-3 FROST. The security
  tier matches the recoverability tier — the key Canton *cannot* rotate stays in MPC; the keys that
  get only replication are the ones Canton *can* rotate. The cost is stated rather than buried: an
  attacker who extracts one encryption key gains *retrospective* read access to recorded traffic
  encrypted to it.

  - RSA-OAEP runs on `aws-lc-rs`, deliberately **not** the pure-Rust `rsa` crate: RUSTSEC-2023-0071
    (Marvin timing side-channel, key recovery by a network attacker) is still unpatched. The full
    OAEP unpad happens server-side and all decryption failures collapse to one opaque error, so
    there is no padding oracle.
  - Key material never crosses the mesh in the clear even inside mTLS (a service-mesh sidecar
    terminating TLS would otherwise see plaintext keys): each replica is sealed to one recipient
    with ephemeral X25519 → HKDF-SHA256 → AES-256-GCM, AAD-bound to cluster, key id, spec and
    recipient.
  - Write quorum defaults to 2 of 3 — matching the cluster's own fault model, since requiring all
    three would block key rotation whenever a node is down — with cluster-wide rollback below
    quorum, anti-entropy, read-repair, and a `rutli_key_replicas` alert for a shortfall that does
    not heal.
  - Hosted keys are create-once-immutable, so divergence between replicas is a hard error
    (`rutli_anti_entropy_conflicts_total`, page-worthy), never auto-reconciled. Replication applies
    to hosted keys **only** — copying a FROST share would give two nodes the same share and
    silently break the threshold scheme.
  - Stored beside FROST shares in `data_dir/keys/`, so the existing `backup`/`restore` already
    cover them; a rebuilt cosigner re-acquires hosted keys automatically via anti-entropy.
  - **Driver side, completing v1:** `FrostBackend` routes `rutli-`-prefixed key ids to the cluster
    alongside `frost-` (generate, decrypt, symmetric encrypt/decrypt, public key, key info, delete
    — hosted keys *are* deletable, unlike the namespace key, because Canton can rotate them), and
    asks the cluster for its `Capabilities` at startup instead of hardcoding a spec list, so adding
    a key type needs no driver release (an unreachable or older cluster falls back to the
    configured expectation and says so). `frost.delegate = "none"` (`NoDelegateBackend`) leaves no
    local backend at all: every call reaching it is a routing bug, so it fails loudly and names the
    key. There is deliberately **no** fallback to the delegate when the cluster reports a key
    missing — that would silently re-create split custody, which is the failure this feature exists
    to prevent; read-repair is what makes `NOT_FOUND` authoritative.
  - **Export/import of hosted keys** — `rutli-cosigner export-key --key-id … --out FILE
    --passphrase-env VAR` / `import-key --in FILE --passphrase-env VAR`: an offline, portable,
    passphrase-protected copy of one hosted key (Argon2id 64 MiB/t=3 → AES-256-GCM, header bound in
    as AAD so an artifact cannot be relabelled, 12-character minimum passphrase, file created 0600,
    both commands log at WARN). The distinction that matters: `backup` is sealed ciphertext that
    only reopens on the node and cluster it came from and covers routine durability, while `export`
    is portable and covers the two cases backup cannot — a lost seal master secret, and moving a
    key to a different cluster or KMS. Hosted keys only: a FROST share cannot be exported, since no
    node holds a whole namespace key. Import never overwrites differing material
    (create-once-immutable). Deliberately **not** an RPC — an export RPC would turn a stolen driver
    cert from an online, rate-limited decrypt *oracle* into permanent silent possession of the key.
    `docs/hosted-keys.md` §4; recovery procedure and the go-live decision in
    `docs/disaster-recovery.md` §3d.
  - **`rutli_unreadable_key_files_total`** (counter): a key file that cannot be opened — wrong seal
    secret after a rotation, a partial restore, corruption — is now logged, counted and **skipped**
    from the hosted-key inventory instead of failing the whole listing, which would stop
    anti-entropy for every healthy key too and turn one damaged file into a cluster-wide halt of
    self-healing. Skipping is safe (absence from a listing never causes a delete, and a push onto
    an unreadable local file still fails closed). Any non-zero value means some key is silently not
    being replicated or repaired: alert on it.
  - Operator guide: `docs/hosted-keys.md`. Design record and the reasoning for permanently ruling
    out threshold RSA (plus the thresholdable ECIES roadmap): `docs/hosted-keys-design.md`.

  **Verified end-to-end on a real Canton 3.5.6 participant** with `deploy/devnet/canton-hosted.conf`
  (`backend = "frost"`, `hosted-keys = true`, `delegate = "none"`): the node initialises with **no
  local key state and no HSM** — namespace, signing and sequencer-auth Ed25519 keys all born via
  cluster DKG and threshold-signed, plus an RSA-2048 encryption key generated as a cluster-hosted
  key and confirmed replicated to all three cosigners on disk. This is the configuration that would
  have made the DevNet incident a non-event: the participant never holds a private key, so a restart
  cannot lose one. Config gotcha worth knowing: Canton's HOCON name for the algorithm is
  `rsa-oaep-sha-256` (pureconfig kebab-cases `RsaOaepSha256`, splitting the digits), **not** the
  driver SPI's `RsaEsOaepSha256` spelling.

- **Per-key decryption rate limit** (`hosted_keys.decrypt_rate_limit_per_min`, default 6000 —
  100/s sustained on one key, `0` disables). Closes the gap the design record named as the
  highest-value security follow-up: the driver certificate authorizes `Decrypt`, and because
  Canton's encryption keys protect per-view session keys, a stolen one reads *retrospectively* —
  everything ever encrypted to that key. The driver's signing journal cannot bound that (it runs on
  the Canton host and can simply be bypassed), so the ceiling is enforced on the cosigner. Not a
  load shaper: the default is far above real traffic, the cosigner warns with the key id well
  before it starts refusing, and a refusal is `RESOURCE_EXHAUSTED` — which the driver deliberately
  does **not** fail over on, since every node enforces the same limit and retrying elsewhere would
  spread an attacker's load. New `rutli_decrypt_rate_limited_total` and `RutliDecryptRateLimited`.

### Fixed
- **`hosted_keys.write_quorum` was inert.** The field was validated against the roster size at load
  and documented, but the service passed the hardcoded default of 2 to every generate, so a
  configured value did nothing. It is now carried on the signer service and honoured — as a required
  struct field, so it cannot be dropped again.
- **Three hosted-key bugs that only live testing caught.** The in-process tests bypass the gRPC
  service layer, so none of these could have failed a unit test. (1) The gRPC ceremony fence
  accepted only `dkg`/`refresh`, so *every* hosted-key generate failed with `InvalidArgument`;
  `genkey`/`delkey` are now recognised. (2) The cluster-wide fence aborted on the first unreachable
  peer, so a write could never complete with a node down — defeating the entire purpose of the
  2-of-3 write quorum. An unreachable peer is now skipped (a node that is down cannot start a racing
  operation) and the quorum re-checked against the reachable peers, while a peer that *answers* with
  a conflict still aborts the write. (3) That fix at first classified only `UNAVAILABLE` /
  `DEADLINE_EXCEEDED` as absence, which is what the unit test asserted — but a genuinely stopped
  cosigner surfaces as `UNKNOWN("transport error")`, so the case that motivated the fix still
  failed. Now matched narrowly on that shape: our own refusals always carry a specific code
  (`ABORTED`, `FAILED_PRECONDITION`, …), never `UNKNOWN`, so a real conflict cannot be swallowed.
- **CI had been red for eight runs before this work started**, for three unrelated reasons, all now
  fixed: cert files are mode 0600 owned by the host user while the cosigner container runs as uid
  10001 (Docker Desktop on macOS masks host ownership, Linux does not), the GitHub artifact-storage
  quota was failing an otherwise-green test job, and — most consequentially — the TLS smoke test
  pulled the published image instead of building the working tree, so it could have "verified" a
  commit against a released binary. The smoke now also dumps container state and logs on failure;
  without that, a startup crash appeared only as `container ... is unhealthy`.
- **Weekly conformance CI rotted twice over while the tree was untouched.** (1) Digital Asset
  prunes old snapshots from the `public-unstable` dpm registry, so the daml-components version
  pinned *inside* the Canton `v3.5.6` tag stopped existing and `damlInstall` died with "not found"
  whenever the ivy cache had to be rebuilt; `scripts/publish-canton-deps.sh` now overrides the pin
  with a still-published version (bump it when the weekly run reports the next pruning;
  `DAML_COMPONENTS_VERSION=upstream` restores Canton's own pin). (2) Rust 1.99's clippy grew
  `double_must_use`, which fires inside prost/tonic-generated code; the generated `pb` module is
  now lint-exempt (`#[allow(clippy::all)]`) — it is codegen we cannot fix, and `-D warnings` stays
  on for all hand-written code. Also fixed en route: the module-closure walk in
  `publish-canton-deps.sh` silently died under `set -e`/`pipefail` when an ivy.xml had no
  `com.daml` dependencies at all (e.g. `wartremover-annotations`).

### Security
- **The mesh Peer API was unauthenticated (critical; affects ≤ 0.2.1).** Only the Signer API
  enforced the client-cert CN allowlist; every `Peer` RPC — the raw FROST rounds — was reachable by
  **any** cluster-CA-signed certificate, and the driver's cert is signed by that same CA. The
  34-byte Canton-digest guard also lived only in the leader (`orchestrator::sign`), not in
  `Node::sign_round2` behind the Peer RPC. Combined, a holder of the driver cert (or any cosigner
  cert) could call `SignRound1`/`SignRound2` directly on `threshold` cosigners with an arbitrary
  message and aggregate a valid namespace signature offline — bypassing the leader, the digest
  guard, the ceremony fence and the signing journal. Fixed by adding a mandatory-under-TLS
  `peer_allowlist` (cosigner CNs) enforced on **every** Peer RPC, and by enforcing the digest
  length in `Node::sign_round2` as well, so the Peer path fails closed even if the allowlist is
  misconfigured. Operators must add `peer_allowlist` to each cosigner config (the shipped
  compose/k8s/Helm configs now set it; Helm derives `cosigner1..N` by default).

### Added
- **Software-backend sealed key persistence** (`software { dir, seal-secret-env }`): the software
  delegate's keys (RSA-OAEP encryption, AES symmetric, EC signing) are now persisted as
  AES-256-GCM-sealed files (HKDF-keyed from an operator-injected secret, atomic + fsynced writes,
  ciphertext bound to its key id) and reloaded at startup — so a participant restart no longer
  destroys its encryption keys. Field incident on a DevNet validator: heap-only delegate + node
  upgrade → `KmsDecryptError: key not found` → fatal disconnect loop, key unrecoverable (peers keep
  encrypting to the published old key; rotation only fixes future traffic). The driver refuses
  `dir` without a seal secret (no plaintext persistence) and fails loudly on a wrong secret instead
  of starting keyless; heap-only remains for tests, with a startup warning. Recovery runbook for
  the incident (repair.ignore_events + topology rotation) in `docs/disaster-recovery.md` §3b.
- **Published cosigner image** on GHCR: `ghcr.io/stakecraft/rutli-cosigner:0.2.1` (+ `latest`),
  multi-arch (`linux/amd64`, `linux/arm64`). Docker Compose defaults to the published image;
  Helm chart at `deploy/helm/rutli-cosigner`. CI workflow `publish-image.yml` pushes on `v*` tags.
- **`docs/performance.md`** — DevNet multi-region sign latency evidence (~100 ms mean / ~70 ms
  summary p50 over 9k+ OK FROST signs) plus a checklist of benchmarks worth publishing next.

## [0.2.1] — 2026-07-17

Patch on 0.2.0: cluster-wide ceremony fencing, Signer digest enforcement, TLS CI smoke, sealing
migration, k8s/ops hardening — plus the metrics and soak harness landed right after the 0.2.0 tag.

### Security & robustness
- **Cluster-wide refresh/DKG fence:** before any ceremony crypto, the leader takes the per-key
  guard on every peer (`CeremonyFence`), so no node can start a new sign mid-ceremony. The reverse
  fence also applies — if any peer still holds in-flight sign nonces for that key, the fence fails
  (`SignInProgress`) and is rolled back cluster-wide. Closes the per-node fence gap left after the
  second hardening pass.
- **Canton digest length enforced at Sign:** the Signer API rejects messages that are not exactly
  34 bytes (Canton's `0x1220 ‖ sha256(tx)` wire contract), so a miswired client cannot mint
  signatures over arbitrary payloads through the cluster.
- **Plaintext share migration at startup:** with sealing enabled, any leftover plaintext share
  files are re-sealed immediately on cosigner start (not only on the next write). Seal-secret
  minimum length raised to 32 chars.
- **CI TLS smoke:** PR CI brings up the mTLS + sealed compose cluster and runs Health / DKG /
  Sign through the driver cert (plaintext client must be refused).
- **K8s hardening:** required pod anti-affinity, zone topology spread, PDB (`minAvailable: 2`),
  image tag `0.2.1` (digest-pin guidance), narrower NetworkPolicy (namespace + pod labels),
  example backup/refresh CronJobs.
- **ApproveCli** prints `digest` / `nonce` before signing an approval so humans can verify the
  bound operation. Audit engagement checklist in `docs/audit-prep.md`.

### Added
- **Prometheus metrics** (`metrics_listen`): opt-in plaintext `/metrics` endpoint per cosigner —
  sign throughput/latency/outcomes, ceremony outcomes, round-1 peer skips (quorum-margin canary),
  sign aborts, and an in-flight-sessions gauge. Counts and latencies only; never key material,
  digests, or session ids. Wired into the TLS compose (host ports 9201–9203) and the k8s bundle
  (port `metrics`/9200, scrape annotations, NetworkPolicy ingress for `rutli.io/scraper` pods).
  Alert rules + Grafana dashboard in `deploy/monitoring/`; runbook in `docs/observability.md`.
- **Testnet-soak harness** (`deploy/soak/`): one-command stack — the mTLS/sealed cosigner cluster
  (compose `include:`) plus Prometheus (rules loaded, 45-day retention) and Grafana (dashboard
  pre-provisioned) — a daily PASS/FAIL gate (`soak-check.sh`), and a Splice DevNet validator
  overlay (`validator/`): thin derived canton-participant image injecting `rutli-driver.jar` via
  `EXTRA_CLASSPATH` + an `ADDITIONAL_CONFIG_*` compose overlay wiring `crypto.provider = kms` to
  the cluster — no Splice images forked. Runbook with drill calendar and exit criteria in
  `docs/testnet-soak.md`. Whole KMS half verified live: DKG + threshold signs from every leader,
  a sign with one cosigner down, and a mid-traffic refresh (group key unchanged) — all through
  the mTLS + allowlist path, all visible in Prometheus/Grafana, soak gate green.
- **frost/.dockerignore**: the cosigner image build no longer copies the multi-GB host `target/`
  into its context.

## [0.2.0] — 2026-07-17

Devnet-hardened release: encryption-at-rest for shares, proactive refresh, M-of-N signing
approval, tamper-evident audit, disaster recovery, Docker/k8s deployment — plus two full
code-review hardening passes (all findings fixed and regression-tested). Still pre-audit;
see Status in the README.

### Security & robustness (code-review hardening)
- **Ceremony safety:** DKG/refresh for a key are serialized by a per-key guard (no split-brain
  shares); DKG refuses to overwrite an existing key (can't destroy the non-rotatable namespace key);
  out-of-order ceremony RPCs return errors instead of panicking (closes a remote DoS); the driver no
  longer auto-retries DKG on timeout.
- **Ceremony ownership (split-brain after a crash):** an orphaned ceremony guard is preempted only
  after a timeout, and preemption now also drops the dead leader's leftover session state, so a
  superseded DKG/refresh can no longer persist a share — `part2`/`part3` re-check ownership before
  writing. A new sign is fenced out while a ceremony holds the key. Regression-tested.
- **Sign session hygiene:** a duplicate `round1` for a still-in-flight session id is refused instead
  of silently overwriting live nonces; and when a signature gives up (round-2 failure or a
  threshold shortfall after round 1) the leader best-effort aborts the session on every quorum
  member, freeing their round-1 nonces immediately rather than waiting out the pending-TTL sweep.
- **Config redaction:** the confidential config writer (used when Canton echoes driver config back)
  now also redacts the TLS private-key path, not just the HSM PIN.
- **Audit:** the hash-chained log is now genuinely fail-closed — a successful op that can't be logged
  fails rather than returning an unlogged signature.
- **Signing journal:** the per-key rate limit survives a restart (rebuilt from the persisted window).
- **Signer API allowlist:** client-cert CN allowlist so only the driver (not a cosigner cert) can
  request signatures — **required whenever TLS is enabled** (startup fails without it); optional
  only for plaintext dev setups.
- **Durability/isolation:** keystore share writes fsync file + directory; blocking FROST/approval
  work runs on a dedicated bounded pool (not Canton's EC); in-flight sign sessions are TTL-pruned.
- **Docs:** corrected stale claims (mTLS/Raft/refresh/audit/seal-secret) to match the code.

### Added
- **Deployment: Docker & Kubernetes.** A production-flavored compose
  (`deploy/frost/docker-compose.tls.yml`, mutual TLS + sealed shares) alongside the dev one, and a
  full k8s bundle (`deploy/k8s/`: StatefulSet with per-pod durable PVCs, headless service, mTLS,
  sealed shares via a shared HKDF master secret, NetworkPolicy locking the signing port to the mesh
  + the Canton driver, non-root/read-only-rootfs, anti-affinity) with a runbook covering image
  build, cert/secret creation, DKG, and wiring the Canton driver. The mTLS mesh (cosigner↔cosigner
  and driver↔cosigner) is now verified end-to-end.
- **Signing journal** (`signing-journal`): a persistent, per-key, append-only record of every
  digest signed (fsynced before the signature is released), so there is a complete history for
  equivocation *detection* and forensics; repeats of an already-signed digest are flagged and
  counted (never blocked — Canton legitimately re-signs, and the driver only sees an opaque digest
  with no height/round, so semantic double-sign protection is impossible at this layer and is not
  claimed). Optional per-key rate limit (`max-per-window`) as a runaway/compromise brake. Rebuilds
  its state from disk on restart. Records the digest only, never key material.
- **Disaster recovery**: `rutli-cosigner backup`/`restore` copy a node's sealed shares to/from cold
  storage (encrypted at rest, so backups carry no plaintext key material), and the Repairable
  Threshold Scheme primitive (`rutli-frost-core::repair`) rebuilds a lost share from `t` survivors
  with no backup and no key reconstruction — group key unchanged. Full runbook (single-node, disk
  loss, below-threshold catastrophe, compromise, and the pre-go-live checklist) in
  `docs/disaster-recovery.md`. Tested: a wiped node recovers from backup and the cluster signs;
  a lost share is repaired from helpers and signs under the same group key.
- **M-of-N signing approval** (`approval { ... }` policy): high-value keys (by key-id prefix) are
  gated — a `sign` is held until a threshold of named approvers each drop a valid Ed25519 signature
  over the request into a shared inbox, or it fails non-retryably at timeout. A random per-request
  nonce prevents replay; each approver counts at most once; signatures are verified against the
  configured keys (cryptographic separation of duties, not a counter). Approver CLI:
  `com.stakecraft.rutli.policy.ApproveCli` (`keygen`, `approve`). Default is no gating so nodes
  bootstrap unchanged. Outcomes recorded in the hash-chained audit log. See `docs/approval-quorum.md`.
- **Proactive share refresh** (`Signer.Refresh` RPC + `rutli-cosigner refresh --key-id …`):
  re-randomizes every cosigner's share via a dealer-free DKG-style ceremony while keeping the
  group public key — and therefore the Canton node identity — unchanged. Shares stolen before a
  refresh become useless afterwards, so an attacker must compromise ≥ t nodes within one refresh
  epoch. Every node verifies the group key did not drift before persisting (a diverged refresh
  aborts). Old + new shares cannot combine to sign (tested).
- **Share sealing** (`share_seal.secret_env`): key shares are stored as AES-256-GCM envelopes,
  keyed per node via HKDF-SHA256 from an operator-injected master secret (env var from a secret
  manager — never on disk). A copied disk or backup of `data_dir` no longer yields usable shares.
  Legacy plaintext shares remain readable for migration and are re-sealed on next write; a sealed
  share is refused loudly when sealing is unconfigured or the secret is wrong. Software seam for
  future enclave/HSM sealing.
- **Tamper-evident audit log** (`audit-log-path`): every key operation appends a hash-chained JSONL
  entry (`hash = SHA-256(prev ‖ entry)`), fsynced before the result returns; the chain resumes
  across restarts and is verifiable offline (`HashChainedAuditLog.verify`). Any edit, reorder, or
  deletion breaks the chain at the exact entry. Entries carry operation metadata only — never key
  material or signatures. First piece of the Phase 3 institutional-controls layer.
- **Driver-side failover** across the FROST cosigner roster (`frost.endpoints`): any live cosigner
  leads a request; a node is skipped only when unreachable, never masking a real error. Removes the
  single-leader availability gap without a consensus layer (FROST sessions are independent — no
  replicated log to keep consistent, so Raft would buy nothing here).

### Fixed
- **mTLS cert model**: cosigner certs now carry a shared `rutli-cosigner` SAN, matched by the single
  global `tls.domain` used for every peer dial — so the mutual-TLS mesh actually verifies across
  Docker service names and k8s pod DNS alike (the previous per-node `domain` could not match all
  peers). `gen-frost-certs.sh` and the TLS configs updated; TLS configs also enable share sealing.

## [0.1.0] — 2026-07-03

First tagged release. **Devnet-grade, pre-production** — verified end-to-end against a real Canton
node and a live FROST cluster, but not yet hardened (no Raft, shares stored as plaintext JSON) and
not audited. Do not place production authority keys behind it.

### Added
- **Canton KMS Driver** (`driver/`) implementing the v1 KMS Driver SPI — plugs into an unmodified
  Canton 3.5.x node via `crypto.provider = kms`. Passes the upstream conformance suite (32 tests).
- **Backends** behind a common `KmsBackend` seam:
  - `software` — BouncyCastle, integration testing only.
  - `hsm` — PKCS#11 (SunPKCS11); EC P-256/P-384 signing, RSA-2048 OAEP decryption, AES-GCM,
    key persistence. Verified against SoftHSM.
  - `frost` — routes the Ed25519 namespace/identity key to an external FROST cosigner cluster
    (threshold signing; the whole key never exists on any machine), delegates all other keys to
    the HSM/software backend.
- **FROST cluster** (`frost/`, Rust):
  - `rutli-frost-core` — DKG, two-round signing, crash-safe single-use nonce store.
  - `rutli-cosigner` — gRPC cosigner daemon (Signer + Peer services), DKG/sign orchestration.
- **Mutual TLS** on both hops (mesh + driver→cluster) against one cluster CA.
- Per-operation audit logging; wire-contract capture.
- Deployment: `deploy/frost` (Docker compose 2-of-3, plaintext + TLS configs), `deploy/devnet`
  (Canton node on software or FROST backend). Cert + key tooling in `scripts/`.

### Verified
- Real Canton participant boots on `backend = "frost"`: all Ed25519 node keys born via cluster DKG,
  identity topology threshold-signed by a 2-of-3 quorum and accepted by Canton's verifier.
- FROST output passes strict `ed25519-dalek` and stock JDK Ed25519 verification.
- Signing survives one downed cosigner; nonce reuse refused across restarts; below-threshold
  quorums cannot sign; mTLS rejects uncertified clients.

### Known limitations / not yet done
- Static leader (no Raft leader election).
- Shares stored as plaintext JSON (no enclave/HSM sealing).
- No proactive share refresh; DR procedures documented but not automated.
- No M-of-N approval engine / RBAC / hash-chained audit log (Phase 3).
- HSM backend validated only against SoftHSM.
- No third-party security audit.

[0.5.0-rc.2]: https://github.com/Stakecraft/rutli/releases/tag/v0.5.0-rc.2
[0.5.0-rc.1]: https://github.com/Stakecraft/rutli/releases/tag/v0.5.0-rc.1
[0.4.0]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0
[0.4.0-rc.6]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.6
[0.4.0-rc.5]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.5
[0.4.0-rc.4]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.4
[0.4.0-rc.3]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.3
[0.4.0-rc.2]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.2
[0.4.0-rc.1]: https://github.com/Stakecraft/rutli/releases/tag/v0.4.0-rc.1
[0.3.2]: https://github.com/Stakecraft/rutli/releases/tag/v0.3.2
[0.3.1]: https://github.com/Stakecraft/rutli/releases/tag/v0.3.1
[0.3.0]: https://github.com/Stakecraft/rutli/releases/tag/v0.3.0
[0.2.1]: https://github.com/Stakecraft/rutli/releases/tag/v0.2.1
[0.2.0]: https://github.com/Stakecraft/rutli/releases/tag/v0.2.0
[0.1.0]: https://github.com/Stakecraft/rutli/releases/tag/v0.1.0
