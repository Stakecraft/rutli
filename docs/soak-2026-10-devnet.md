# Soak log — Splice DevNet, October 2026

Running record for the soak described in [testnet-soak.md](testnet-soak.md). Dates/times UTC.

## Setup

| | |
|---|---|
| Network | Canton Network **DevNet**, migration id 1, Splice 0.9.0, Canton 3.6.1 |
| Validator | `stakecraft-rutli-soak-1::12203286ffe2…` (fresh identity; sponsor: Global Synchronizer Foundation, `sv.sv-1.dev.global.canton.network.sync.global`, self-served DevNet secret) |
| Participant | Splice `splice-participant` 0.9.0 chart, `rutli-driver.jar` **0.3.0** on `EXTRA_CLASSPATH`, `backend = "frost"`, `hosted-keys = true`, `delegate = "none"` — **no local key material at all** |
| Cosigners | 3 × `rutli-cosigner:0.3.0` (Helm chart 0.3.0), 2-of-3, mTLS, sealed shares, `peer_allowlist`, `hosted_keys` on, one per data-centre location (three locations) |
| Keys | `frost-namespace`, `frost-signing` (FROST DKG); `rutli-enc-encryption-d625b676…` (RSA-2048, cluster-hosted, replicated 3/3) |
| Monitoring | cluster kube-prometheus-stack via `deploy/monitoring` (3/3 targets, 14 rules), daily `rutli-soak-check` CronJob in `monitoring`, Grafana dashboard "Rütli FROST Cosigner" (the operator's internal Grafana, dashboard JSON in `deploy/monitoring/grafana-dashboard.json`; fallback `kubectl -n monitoring port-forward svc/prometheus-grafana 3000:80`). Its *Sign Latency* panel stays empty while the cosigners run ≤ 0.3.1, which export a summary instead of a histogram ([#6](https://github.com/Stakecraft/rutli/pull/6)) |
| Prometheus retention | **10 d** (stack default) — shorter than the 45 d the soak doc asks for; daily verdicts are kept in the CronJob history instead |

## Day 0 — 2026-10-07

**Bring-up.** Cosigner cluster upgraded 0.2.1 → 0.3.0 in place (shares on PVCs reloaded;
the July `frost-namespace`/`frost-signing` shares of the previous, dead validator were moved to
`/data/retired-2026-07/` on every node first — the DKG refused to overwrite them, as designed).
Splice charts 0.7.0 → 0.9.0 with a fresh participant identity (old databases kept as
`zz_old_*`). Three bring-up blockers, all configuration:

1. the 0.9.0 participant chart requests 16 GiB; the node also hosts two other DevNet validators
   — set 4 GiB / 8 GiB like them;
2. the cosigner NetworkPolicy admits only pods labelled `rutli.io/client=true` — the chart's
   `pod.labels` must carry it or every FROST call is `UNAVAILABLE`;
3. retired shares (above).

06:03:08 DKG `frost-namespace` ok · 06:03:09 DKG `frost-signing` ok · 06:03:11 hosted RSA key
generated and replicated · 06:04 first threshold signatures · 06:14:35 `ValidatorLicense …
is visible` — onboarded. Validator visible on sv-1 Scan.

**Incident #1 — signing outage, 08:48:15 → 08:53:37 (last failed sign; node restarted 09:00),
54 failed signs, 0 after.**

- *Cause:* a first version of the cosigner backup CronJob mounted cosigner-0's data PVC into a
  second pod on the same node. After that mount, `data_dir/keys` was no longer readable by the
  running cosigner (the job pod carried no `fsGroup`; the volume's group ownership was not
  what the StatefulSet's `fsGroup: 10001` had established). The cosigner kept serving — its
  gRPC health check does not touch the key store — and answered every Sign with
  `INTERNAL: io: Permission denied`.
- *Why it became an outage rather than a degradation:* cosigner-0 is first in the driver's
  `frost.endpoints`, so it led every signing session; the driver fails over only on
  `UNAVAILABLE`/`DEADLINE_EXCEEDED` (deliberately — a real application error must not be
  masked), so a sick-but-answering leader at position 0 blocked all signing although 2-of-3
  healthy nodes were available.
- *Detection:* `rutli_sign_requests_total{result="error"}` + `RutliSignAborts` firing; the
  participant audit log (`outcome=failed … INTERNAL`); cosigner-0's own
  `anti-entropy sweep failed error=io: Permission denied`.
- *Fix:* deleted the backup jobs; restarted cosigner-0 (the StatefulSet's `fsGroup` re-applied
  ownership on mount); verified `data_dir/keys` readable and signing green.
- *Follow-ups filed:* (a) driver: fail over sign/read operations on a leader's `INTERNAL`/
  `UNKNOWN`, loudly, never for ceremonies; (b) cosigner: readiness must reflect key-store
  readability so Kubernetes pulls a broken node out of rotation; (c) backups via
  `kubectl exec` into the running cosigner, never a second mount of its volume.
- *Soak impact:* day 0 is not a clean day — exit criterion "zero KMS-attributable sign errors"
  restarts its count from the fix. The incident is operator-inflicted, not a KMS defect, but
  (a) and (b) are genuine resilience gaps it exposed.

**Day-0 `soak-check`:** cosigners 3/3, signatures flowing (140 in the window), ceremony
failures 0, pending sessions 0, peer skips 0; FAIL on sign errors (54, incident #1) and the
`RutliSignAborts` alert — both expected to clear from the 24 h window on day 1.

**Planned event — rollout to 0.3.1, 21:14:56 → 21:16:10 (participant down 75 s).**
Release [v0.3.1](https://github.com/Stakecraft/rutli/releases/tag/v0.3.1) carries the fixes for
incident #1 (driver failover on a sick leader, cosigner key-store readiness + `health`
subcommand, hung-volume hardening). Cosigners first: `helm upgrade` to the 0.3.1 digest, rolling
one pod at a time, readiness now `rutli-cosigner health` (answered `ready`, exit 0, on every
node); signing continued on 2-of-3 throughout. Then the participant: scaled to 0, driver jar
0.3.1 swapped on the bundle volume through a temporary pod (only ever while the participant is
down — never a second mount beside a running consumer, incident #1's lesson), scaled back;
`Loaded driver rutli (API v1) build 0.3.1`, mTLS channels and capabilities re-established within
a second of start. Old jars kept on the volume as `rutli-driver-0.2.1.jar` /
`rutli-driver-0.3.0.jar`. Monitoring re-applied earlier the same evening (15 rules incl.
`RutliKeystoreUnreadable`, readiness panel on the dashboard). This is the first planned restart
of the soak; the week-3 "participant restart" drill will repeat it under observation.

**Planned event — cosigners to 0.3.2, 2026-10-09 09:01:52 → 09:04:51 UTC (no participant restart).**
Release [v0.3.2](https://github.com/Stakecraft/rutli/releases/tag/v0.3.2) fixes hosted-key pull
replication and read-repair over gRPC (every cosigner had computed its identifier as 0) and moves the
sign latency to a histogram. Cosigners only: `helm upgrade` to chart 0.3.2 (revision 4) with the
saved values; a server-side dry-run diff showed only the image and the chart labels changing. Rolling,
one pod at a time; `health` answered `ready` on all three afterwards, and each node logged its own
identifier (1, 2, 3) at start. The driver stayed on 0.3.1 (the only driver change in 0.3.2 is the
optional `frost.key-prefix`). During the roll, one sign hit the restarting cosigner-0 and failed over
to cosigner-1 (`reason=UNAVAILABLE`, `outcome=ok`); 8/8 signs ok in the window, no participant errors.
Rollback path kept: `helm -n rutli rollback rutli 3`.

**Planned event: B0 cutover drill, 2026-10-09 11:59 → 13:09 UTC (party unhosted 7 s, wallet down ~25 min).**
The soak validator moved to a **new participant UID in the same FROST namespace**: the migration shape for
existing nodes ([b0-cutover-spike.md](b0-cutover-spike.md), [roadmap-migration.md](roadmap-migration.md) B0).
- Pre-flight: Splice 0.9.0 chart/images verified; identities dump held KMS ids only (`hasKeyPair: false` ×3).
  Baselines: wallet 120.3228663581 CC, ACS 5, purchased traffic 1.2 M. Manual `pg_dumpall` 10:59 (1.4 G,
  sha `362f18c6…`, S3 OK, 0 private-key rows) + cosigner backup.
- 12:13 old participant disconnected, reference ACS exported (`END_OLD` 921659), scaled to 0; old DB untouched.
- 12:26 new participant on `participant_b0` (needed `enableParticipantDbConflictCheck=false`). The three cluster
  keys were registered by KMS id, fingerprints identical (G1); `init_id` as `stakecraft-rutli-soak-1-b0`
  under namespace `12203286…22ea`; OTK signed by `frost-namespace` + `frost-signing` (12:35, G2).
- 12:37 trust certificate signed by `frost-namespace`; member onboarded; it processed ~850 k bootstrap topology
  events and caught up at 12:47 (G3).
- 13:03:14 **PNR** (`Preparing to remove domain trust certificate…`); 13:04:51 old party mapping removed;
  13:04:54 old trust certificate removed; 13:04:58 party hosted on `-b0`; 13:05:04 ACS imported from Scan;
  13:07:33 validator initialised, `ValidatorLicense found => already onboarded` (no onboarding secret used).
- G6: balance unchanged (120.3228663581 CC); the validator's top-up automation immediately ran a Tap
  (+581.36 CC) and an Extra Traffic Purchase (−581.36 CC) through the new participant, so signing and
  confirmation work end to end. A manual wallet Tap at 13:14:48 UTC (+8.0744789943 CC, 1 USD) also
  succeeded, so user-initiated submissions work too. No restarts, no ERROR in either app.
- Cost: the old member's 1.2 M purchased traffic is stranded; old member `PAR::stakecraft-rutli-soak-1` is
  offboarded for good. Old DB `participant` and `cantonnet_validator` kept for forensics.
- Gaps: participant stdout runs at DEBUG and rotated within minutes, so the per-sign driver audit for the
  window survives only in the driver's file audit log; one SV sequencer (C7) flapped throughout (not ours).

**Planned event: B4 cutover rehearsal, 2026-10-14 16:14 → 17:11 UTC (B4 wallet down ~52 min). Soak participant unaffected.**
Runbook: [b4-rehearsal.md](b4-rehearsal.md); pilot runbook: [migration.md](migration.md). Verification G1–G7 is green; the
verdict is **GO pending** (destruction and teardown below are still open).
- Source: scratch JCE validator `stakecraft-rutli-b4-1::122017bc…c859` (`NS_FP` = the part after `::`), one hosted party,
  `ACS_COUNT_PRE=5`. Pre-cutover `pg_dumpall` at 16:09 (820 MB, local only, see Gaps).
- Export: ExportKeyPair with password (Phase 2 of the plan).
- Split ceremony `b4-2026-10-13`: KEY_ID `b4-frost-import-17bc38d7`; dealer on the operator laptop (macOS, `--allow-swap`; DevNet relaxation, not air-gapped); Gate 0 SAS ×3; Gate B (3 quorums) ✓; refresh → Gate C ✓
  (pkp digest `4253c1a7…` → `c726bdad…`, group key unchanged).
- Cutover: validator stopped 16:14:52 (`T_START`), old participant disconnected and stopped, `T_STOP` 16:22:53 (`END_OLD` 988392).
  New participant `participant_b4`, driver 0.4.0-rc.1 loaded 16:25:03. G1 `b4-frost-import-17bc38d7` → `NS_FP` ✓.
  Fresh keys `b4-frost-signing` (FROST DKG) + `b4-rutli-enc-encryption-be578c92-…` (EC-P256, ECIES). `init_id`
  `PAR::stakecraft-rutli-b4-1-mig::122017bc…c859` 16:29:42; trust certificate 16:30:45, connected and healthy by 16:43 (G3).
  G2b: ECIES ping to the soak participant took 14 s, `decryptAsymmetric` ok, ecies failures 0.
- PNR 17:05:01 (an earlier attempt before the PNR failed on Helm 4 server-side-apply conflicts with `kubectl patch` probes;
  fixed with `--force-conflicts`). Old trust certificate removed 17:07:01, party hosted on `-mig` 17:07:04, ACS import
  complete 17:07:13, primary party set 17:07:14. Validator normalised (helm rev 5, already onboarded, no re-migration), dump
  Secret deleted, dump JSON shredded, `pg_dumpall` CronJob resumed.
- G4: the party is hosted only on `-mig` (Submission, serial 3), old trust certificate gone, 3 keys, all KMS. G5: ACS 5 → 6
  (+1 `ValidatorRewardCoupon`, the rest identical), 38 commitments persisted over 60 min, **0 mismatches**.
  G6: balance after migration 234.8027 CC; wallet-UI Tap of 10 USD = +85.667 CC, transfer out of 5 CC to the soak validator
  and in of 2 CC both accepted. G7: `decryptAsymmetric` ok during a real transfer, ecies failures 0, B4 driver audit non-ok 0
  (signing ok 92 at the first check); soak participant 0 rutli WARN/ERROR over 3 h.
- Old member's OTK removed (serial 2 Remove, signed by the namespace key via FROST); it needed
  `force = ForceFlags(ForceFlag.AlienMember)`.
- Destruction (5.4): **pending**, not before 2026-10-15 17:11Z, after GO and two green `soak-check` runs.
- **GO 2026-10-15 18:04Z** after a 24 h window: G4–G7 green, soak-check 2026-10-15 08:00Z PASS and a manual run 17:19Z
  PASS (p99 0.14 s, 0 errors). (The 2026-10-14 08:00Z run, before the cutover, had failed on p99 latency 1.75 s with
  0 errors; not caused by B4.)
- **Destruction 2026-10-15** (operator ran every irreversible step): `DROP DATABASE participant_1` (3 plaintext key
  rows) and `cantonnet_validator`; WAL checkpoint + switch; 4 `pg_dumpall` files + 1 checksum removed from the backup
  PVC, the next dump verified free of `participant_1` (0 rows in `common_crypto_private_keys`); S3: no objects (the
  uploads never succeeded); the password-protected export file was the only copy (sha256 scan) and was removed.
  Residue: not provable erasure on the provider's SSD volumes; dealer ran on the operator laptop (`--allow-swap`, encrypted swap).
- **Teardown 2026-10-16:** the `-mig` member offboarded at 10:08Z (trust certificate removed, signed by the carried
  namespace key through FROST — its 10th and last signature); `destroy.sh --teardown-all` at 13:16Z removed the
  namespace, its volumes, the three Auth0 apps and the wallet user. The `b4-` keys stay on the cosigners (no delete path).
- Gaps: the 4-hourly `pg_dumpall` CronJob in the B4 namespace fails its S3 upload (`InvalidAccessKeyId`: the namespace's
  `aws-credentials` Secret holds a key that no longer exists). Operator decision: local dump only for the scratch namespace;
  the dumps hold the old JCE key rows and are on the destruction list. The wallet API with the validator M2M token returns
  `No wallet found`, so G6 used the wallet UI; the M2M app also lacks a client grant for the Validator API audience.
- Deltas to the pilot runbook: [migration.md](migration.md), "Lessons from the B4 rehearsal (2026-10-14)".

**Planned event: soak to 0.4.0-rc.2 (audit remediation batches A+B), 2026-10-16 14:54 → 15:12 UTC.** Runbook
[runbook-rc2-soak-rollout.md](runbook-rc2-soak-rollout.md), legacy topology.
- Pre-checks: node certificates carry `CN=cosigner<i>` / `DNS:cosigner<i>`; the rc.2 render against the live values plus
  `deploy/soak/cosigner-values.yaml` differs from the live manifest only in the image and the version labels; the
  running configs pass rc.2 validation; `StateCheck` on a copy of the participant's state: audit 18 838 entries, chain
  intact; journal 18 812 entries.
- Cosigners: `helm upgrade` → rev 8, image `0.4.0-rc.2@sha256:dfb5c859…b2c4`, rolled one pod at a time (14:55–14:57Z).
  Each node logs per-peer TLS names (M3) and the expected legacy-shared-master warning. One sign failover on the
  participant (`UNAVAILABLE` → next cosigner), 0 errors. Rollback kept: `helm -n rutli rollback rutli 7`.
- Driver: soak participant moved from **0.3.1** straight to 0.4.0-rc.2 (jar sha `04d3a19b…`, 0.3.1 kept as
  `rutli-driver.jar.0.3.1-backup` in the bundle PVC); config unchanged (shared `domain`, per-endpoint names come with
  the per-node migration). After the restart: `pinned group key for frost-signing`, 27 signs ok, `sig-verify=failed` 0;
  `StateCheck` again OK (19 015 / 18 989 entries); manual soak-check 15:12Z PASS (p99 0.13 s, 0 errors).
- **Audit C3 closed on the soak:** the exec-based backup CronJob, its Role, RoleBinding and ServiceAccount deleted. No
  automatic share backup until the per-node migration adds the sidecar; manual sealed-file copies after key changes.
- Still open from the audit: C1 (DKG/refresh round 2 via the leader) and C2 (no cosigner-side signing policy) — batch C.
  The soak's DKG-born keys are treated as leader-exposed; **no refresh** until batch C.

**Planned event: soak to 0.4.0-rc.3 (audit batch C), phases 1–3, 2026-10-18 09:10 → 13:57 UTC.** Runbook
[runbook-rc3-soak-rollout.md](runbook-rc3-soak-rollout.md), legacy topology. Batch C settings live in
[`deploy/soak/cosigner-values-batch-c.yaml`](../deploy/soak/cosigner-values-batch-c.yaml).
- Pre-flight (07:45Z): cosigners rev 8 (rc.2), participant rev 7 (not 5: two upgrades on 2026-10-16); all 6 key files
  per node `v1`/sealed (3 are the offboarded `b4-` keys); driver config without approvals, prefix or cluster id;
  `StateCheck` with the rc.3 jar OK (23 434 / 23 408 entries); soak-check PASS; clocks within 3 s; no CronJob in
  `rutli`; manual sealed-key tars of all three nodes taken off-cluster.
- Sign rates from the audit log (2026-10-07..18): `frost-signing` busiest minute 42, busiest full day 2 801;
  `frost-namespace` 3 / 7. Rules: namespace 10/min, 200/day; signing 600/min, 100 000/day.
- Phase 1 (09:10Z): `helm upgrade` → rev 9, image `0.4.0-rc.3@sha256:f4d92758…31e8`, rolled 2 → 1 → 0. Every node:
  cluster id `453bb4aea2088bb5` (derived from `ca.crt`), `key-file format write_version=1 accept_v1=true`,
  `ceremonies_staged` 0, no stale share, journal errors 0, `verify-key` ok for both FROST keys (epoch 0, one
  `pkp_digest`). Two `epoch check skipped` on node 3 during the roll (rc.2 leader), as expected. Monitoring
  re-applied with the batch C rules and dashboard rows (09:47Z); `rate_limited` 0.
- Phase 2 (T2 = 09:49:59Z): driver jar `8cc421fb…e421` swapped in by atomic rename (rc.2 jar kept as
  `rutli-driver.jar.rc2`), `frost.cluster-id = "453bb4aea2088bb5"` added, participant rev 8 (start ≈ 20 s). Logs:
  `Loaded driver rutli (API v1) build 0.4.0-rc.3`, `signing intents are signed by O=rutli,CN=driver`; signs carry
  `msg=` and `intent=`; cosigners journal `purpose:"sign"`, `signer_cn:"driver"`; 15 min later intent-absent 0,
  policy refusals 0, sign errors 0, `sig-verify=failed` 0; `StateCheck` OK (23 681 / 23 655).
- Phase 3 (10:15Z → 13:57Z): `signer_acl { driver: [frost-, rutli-] }` and `signer_pins { driver: [1c20597e…76fe] }`
  (the participant's and the workstation's driver certificate share the key) → rev 10 (ConfigMap only); canary
  restarts node 2 (watched 15 min: refusals 0, retries 0, errors 0) → node 3 → node 1. All nodes
  `acl_entries=1 pinned_cns=1`; `verify-key` from the workstation still ok (pinned).
- Alerts: `RutliSignIntentAbsent` (≈10:48–10:50Z) and `RutliSignerAclAbsent` (10:47Z → ≈14:57Z, the node 1/3 restarts
  were delayed) fired as the runbook predicts (1 h window, `for: 1h`). `RutliHostedKeyReplicaShortfall` went pending
  after the node 1 restart: `rutli_hosted_keys` reads 0 until the node's first anti-entropy pass (≈ 5 min), then 2.
- Rollback points: cosigners `helm -n rutli rollback rutli 9` (phase 3) / `8` (phase 1); participant rev 7 + the
  `.rc2` jar. Next: phase 4 (`require_intent`, `signer_acl_required`, `signer_may_refresh: false`) on a later day after
  a clean soak-check, then phase 5 (`audit-cross-check`).

**Planned event: rc.3 phase 4 — enforcement on every node, 2026-10-20 20:48 → 22:40 UTC.** Runbook
[runbook-rc3-soak-rollout.md](runbook-rc3-soak-rollout.md) §4, after clean soak-checks on 2026-10-19 and 2026-10-20.
- Pre-checks (24 h): `intent_absent`, `signer_acl_absent`, `rate_limited` 0 on every node, no policy refusals, no
  staged ceremony, clocks within 3 s; since T2 the journals hold only `"purpose":"sign"` (node 1: 5 588, node 2: 5 589;
  node 3 has 2 `no-intent` entries from the phase 1 roll, before T2 — it is outside the leader's first pair).
- `require_intent`, `signer_acl_required`, `require_epoch_match` on and `signer_may_refresh` off → rev 11 (ConfigMap
  only; the render from main carries no field rc.3 does not know). Canary: node 2 (20:49Z, watched 15 min: refusals 0,
  errors 0, retries 0, 32 signs through the leader, node 2 journaling `sign`/`driver`) → node 3 → node 1 (≈22:36Z).
  All three log `require_intent=true signer_acl_required=true signer_may_refresh=false` and none of the "is off" notices.
- Positive: participant signs after the restarts `outcome=ok` with intents; nodes 1 and 2 journal `sign`/`driver`;
  `epoch_check_skipped` 0, sign errors 0; `verify-key` ok for both FROST keys from the pinned workstation certificate.
- Negative (22:38Z): an intent-less `Sign` for `frost-rc3-negative-test` sent to each node as leader with the driver
  certificate is refused by all three with `PermissionDenied … carries no signing intent and this node requires one`
  (`rutli_sign_policy_refusals_total{reason="missing"}` = 1 on each node). **Correction (2026-10-22):** the alert
  `RutliSignPolicyRefusals` did NOT fire — Prometheus has no `ALERTS` series for it in 22:30–23:30Z. The counter is not
  primed at start, so the first refusal per node and reason creates the series at 1 and `increase()` reads 0: a
  monitoring gap, filed for a code fix (prime the refusal counters).
- From now on the soak's driver key signs only with a journaled intent, only under `frost-`/`rutli-`, within the rate
  limits, and nobody can refresh until the CA rotation. Rollback: `helm -n rutli rollback rutli 10` + restarts 1 → 2 → 0.
  Next: phase 5 (`audit-cross-check`).
- Phase 5, first `audit-cross-check` (22:45Z, journals copied first, then the driver audit log): driver audit 29 514
  entries, 29 488 signs, 5 859 with an intent and a message digest; journals node 1 5 938, node 2 5 941, node 3 3
  entries. The first copy showed one `signed ok but is in 1 of the supplied journals` for the newest audit entry (a
  sign in flight during the copy); a fresh copy: `--allow-no-intent` exit 0. Strict run: exit 1 with only the
  rollout-window lines — node 1 and node 2 81 no-intent signatures each (2026-10-18 09:12:50Z .. 09:49:55Z), node 3 two
  (09:11:12Z .. 09:11:20Z), all before T2 (09:49:59Z): accepted. These lines repeat until journal retention (90 days)
  drops them. Schedule: weekly manual run, results in this log.

**Planned event: soak to 0.4.0-rc.4 (ceremony intents), 2026-10-22 12:48 → 22:10 UTC.** Runbook
[runbook-rc4-soak-rollout.md](runbook-rc4-soak-rollout.md), legacy topology.
- Pre-flight: cosigners rev 11 (rc.3, batch C enforced), participant rev 8, no CronJob, soak-check PASS; the chart pins
  `0.4.0-rc.4@sha256:03485f47…55dd63`; `StateCheck` with the rc.4 jar OK (33 182 / 33 156); `verify-key` ok; sealed-key
  tars taken (6 files per node).
- **Tooling lesson:** `kubectl exec`/`kubectl cp` streams from this cluster now drop after ≈ 2–10 MB (`unexpected EOF`),
  silently truncating copies. State files were fetched in 1 MiB `tail -c | head -c` chunks and the 35 MB driver jar was
  uploaded in sha-checked 2 MiB chunks (`~/rc4-rollout/stage-jar.sh`). The runbook's sha256 checks caught nothing bad,
  but plain `tar | tar` copies would have.
- Phase 1 (16:10Z): `helm upgrade` → rev 12, image rolled 2 → 1 → 0. Every node: rc.4 digest, plain logs (0 escape
  bytes), `require_intent=true require_ceremony_intent=false …`, cluster id `453bb4ae…`, the expected
  `require_ceremony_intent is off` warning; `ceremony_intent_absent` 0, nothing staged or stale, `verify-key` ok (one
  epoch, one `pkp_digest`). 15 min: sign errors 0, refusals 0, rate-limited 0, epoch skips 0. Monitoring re-applied:
  `RutliCeremonyIntentRefused` and `RutliCeremonyIntentAbsent` added.
- Phase 2 (T4 = 21:24:17Z): rc.3 jar kept as `rutli-driver.jar.rc3`, rc.4 jar `ea20dcba…f8c3` renamed into place,
  `kubectl rollout restart` (Recreate; participant up in ≈ 20 s; Helm stays rev 8). `Loaded driver rutli (API v1) build
  0.4.0-rc.4`, intents signed by `CN=driver`; signs `outcome=ok` with intents, no `intent=none`, no `sig-verify=failed`;
  15 min: refusals 0, errors 0; `StateCheck` OK (34 029 / 34 002). The first staging helper pod (`sleep 3600`) had
  exited before the swap; it was recreated and the staged jar re-verified (`sha256sum -c`) before the rename.
- Phase 3 (21:44Z → 22:01Z): `require_ceremony_intent: true` → rev 13 (ConfigMap only); canary node 2 (5 min: errors 0)
  → node 3 → node 1, all `require_ceremony_intent=true` with no "is off" warning. Positive: signs ok with intents,
  `verify-key` ok. Negative (22:02Z): an intent-less `Signer/Dkg` for `frost-import-rc4-negative-test` sent to each node
  as leader is refused `PermissionDenied … carries no ceremony intent and this node requires one`;
  `rutli_ceremony_intent_refusals_total{reason="missing"}` = 1 per node, `ceremonies_staged` 0 — nothing created. (The
  refusal counter is unprimed in rc.4, so `RutliCeremonyIntentRefused` may not have fired; primed from #56 on.)
- Phase 4 (22:08Z): `audit-cross-check` strict — driver audit 34 075 entries, 34 049 signs (10 420 with intent and
  digest); only the 2026-10-18 rollout-window no-intent lines (81/81/2, all before T2) plus one in-flight sign (the
  newest audit entry, seen in 1 journal at copy time, in 2 journals a minute later): accepted.
- Now: DKG and refresh need a client-signed ceremony intent on every node; refresh stays impossible until the CA
  rotation. Rollback: `helm -n rutli rollback rutli 12` + restarts 1 → 2 → 0 (flag off), then 11 (image) / the
  `.rc3` jar.

**Planned event: soak to 0.4.0-rc.6 (leader-bound ceremonies, disjoint key ids), 2026-10-28 14:49 → 14:53 UTC.**
- Pre-check: the rc.6 chart rendered with the exported values differs from the live manifest only in the image and the
  version labels. Every hosted key id on the three nodes already carries `rutli-`, so the new id rule touches nothing.
  `require_ceremony_intent: true` was already set (rc.4 phase 3). No refresh CronJob; the participants' drivers stay rc.4.
- `helm upgrade` → rev 15, image `0.4.0-rc.6@sha256:8304e662…f45ae3`, rolled 2 → 1 → 0. Every node: ready, 0 restarts,
  `require_intent=true require_ceremony_intent=true signer_acl_required=true`, cluster id `453bb4ae…`. Warnings are the
  known ones: legacy shared seal master, and the two B8 keys from the split ceremony never refreshed.
- While node 1 restarted, the B8 participant logged two `UNAVAILABLE` failovers to the next cosigner; both signatures
  completed (`outcome=ok`). Rollback: `helm -n rutli rollback rutli 14` (rc.4).

**Unplanned event: the cluster's nodes restarted one after another, 2026-11-01 02:17 → 03:13 UTC.**
- Every pod of the soak moved: the cosigners at 02:17, 02:39 and 03:13Z (never two at once), the soak participant and
  validator at 03:13Z, the B8 validator at 02:39Z. All came back unattended, both participants on `provider = kms`
  reconnected by themselves, and no pod has restarted since (checked 2026-11-12).
- Not measured: whether any signature failed during the restarts. The cause was not investigated. The 08:00Z database
  backup job of that day failed once; every later run succeeded.

**Planned event: B8, in-place migration rehearsal of a scratch JCE validator (Flow 2a), 2026-10-23 → 2026-11-12.**
Runbook [runbook-migration-inplace.md](runbook-migration-inplace.md). The soak participant was the ping target and was
otherwise unaffected.
- Phases 0–4 and 5.1 (2026-10-23..26, cosigners rc.4): policy for the `b8-` prefix (rev 14), two split ceremonies and one
  ECIES import, then the switch. Same UID, three keys carried with their fingerprints, B8 wallet down 15:19:16 →
  15:39:24Z on 2026-10-26, operator and end-user balances unchanged, no re-onboarding.
- 5.2 rotation (2026-11-01, cosigners rc.6, driver rc.4). Encryption 23:02:10 → 23:02:22Z onto a new cluster-hosted
  ECIES key, present on all three nodes; the ping decrypted under it. Signing 23:04:02 → 23:04:13Z onto
  `b8-frost-signing-r1` from a DKG: `dkg fence: ceremony intent verified` and `ceremony committed … epoch=1` on every
  node within a second, one fence mark per node, no namespace usage on the new key; reconnect 2.5 s; every later
  signature under the new key. OTK serial 1 → 3 → 5. `T_RB1` = 23:05:14Z. No cosigner key backup followed (this cluster
  has no backup sidecar and the exec CronJob is gone since the audit): the keys rely on 2-of-3 replication.
- 5.3 observation, 11 days. On 2026-11-12: driver audit 47 136 entries, 0 non-ok, 0 `ecies-failure=`, 2 `generate*`
  (the rotation); refusal, rate-limit and ceremony-intent counters 0 on every node (27 series each); participant logs
  show `Commitment correct` and no mismatch (the console lookup of commitments returns 0 periods, see the runbook);
  console: 5 keys, all KMS-backed, OTK = the two new keys, one trust certificate, ACS 7 → 7 with two contracts rolled
  over; ping decrypts under the new key. The audit cross-check and the wallet checks (login, balances, transfers) were
  not repeated.
- 5.4 SQL cleanup (2026-11-12, `T_CLEAN` = 21:48:23Z): validator and participant to 0, no session left, the three rows
  deleted in one transaction (`CLEANUP-COMMITTED`), `VACUUM FULL`, three WAL switches; 0 private-key rows, 5 KMS rows.
  The participant came back on the same revision, reconnected by itself with no `ERROR` line and passed the console
  check and the ping; the validator logged `has signed keys` and `already onboarded`, with no new `generate*` line.
  Validator down 21:48:23 → 21:56:58Z, about 4 min of it a tooling retry (the console ran before the admin API answered
  through a fresh port-forward).
- 5.5 destruction (22:00Z): the 4.2 safety dump (sha256 equal to the recorded one) deleted from the database volume; the
  three password-protected exports (sha256 equal to the export-time record) removed with `rm -P` (which unlinks only on current macOS); no share bundle left,
  ceremony records moved to the evidence, cosigner `/tmp` empty, migration dump volume empty, no driver private key in
  the drill workspace. WAL archiving has no target; old WAL and heap blocks stay on the live volume until teardown. The
  backup volume and the pre-migration database volume had been deleted earlier in the drill, unwiped.
- Kept on purpose: the three cosigner key tars of 2026-10-26 (never-refreshed B8 shares). They are also the only
  off-cluster copy of the soak's key files.
- Object storage (L4): no object, version or delete marker under the validator's prefix (checked 2026-11-12).
- Open: the workstation statements (shell history, password-manager entry) and the teardown of the scratch validator (offboarding, its prefix out of `signer_acl`, its volumes).

**Planned event: both participants' drivers to 0.4.0-rc.6, 2026-11-12 23:34 → 2026-11-13 00:40 UTC.**
The driver had stayed on rc.4 since 2026-10-22 while the cosigners moved to rc.6; the rc.5 and rc.6 driver changes
(license notices in the jar, the `frost.key-prefix` check) had only run in CI. Same procedure as the rc.4 swap: the jar
from the release (sha256 `98da3063…21b8`, checked against the release's `SHA256SUMS`) staged next to the running one in
verified 2 MiB chunks, the running jar kept as `.rc4`, an atomic rename, `rollout restart`.
- Before each swap: `StateCheck` with the running jar in the pod and with the rc.6 jar on a copy of the audit log, both
  OK (B8: 47 345 entries; soak: 90 934). The soak's driver config sets no key prefix.
- B8 first (swap 23:36:44Z, first signature 23:37:25Z): `Loaded driver rutli (API v1) build 0.4.0-rc.6`, same UID,
  reconnected by itself, the console check of the migration runbook green, the ping decrypted. One hour later: 97
  signatures and 1 decrypt since the swap, all `outcome=ok`, none without an intent, no failover; 27 commitments
  correct, no mismatch; validator untouched.
- Soak (swap 00:37:53Z, reconnected and signing by 00:39:00Z): the same driver line, `pinned group key for
  frost-signing`, same UID, no `ERROR` line. A ping from the B8 participant was decrypted with the soak's hosted ECIES
  key. In the first two minutes: 18 signatures and 1 decrypt, all `outcome=ok` with intents, `sig-verify=failed` 0;
  `StateCheck` with the rc.6 jar OK (90 955 entries); validator untouched, 0 `ERROR` lines; refusal counters 0 on
  every cosigner. A database backup job was running during the restart; it does not use the participant.
- Rollback: the `.rc4` copy on each bundle volume, then `rollout restart`. Helm revisions unchanged (soak participant
  rev 8).

**Check: one day on the rc.6 driver, 2026-11-14 00:26 → 00:28 UTC.** Read-only, before the 0.4.0 tag.
- B8 (25 h since the swap): 2 148 new audit entries, 2 145 signatures and 3 decrypts, all `outcome=ok`, none without
  an intent, `sig-verify=failed` 0, `ecies-failure=` 0, no failover. `StateCheck` in the pod OK (49 493 entries, hash
  chain intact; signing journal 49 474 entries). 37 commitments correct, no mismatch, and no `ERROR` or `WARN` line in
  the retained participant log (about one hour); validator 0 `ERROR` lines in 6 h.
- Soak (24 h since the swap): 2 078 new audit entries, 2 077 signatures and 1 decrypt, all `outcome=ok`, none without
  an intent, `sig-verify=failed` 0, no failover. `StateCheck` OK (93 014 entries; signing journal 92 975). 15
  commitments correct, no mismatch, no `ERROR` or `WARN` line in the retained participant log (about half an hour);
  validator 0 `ERROR` lines in 24 h. The four database backup jobs of the day completed; the 00:00Z one was still
  running, inside its usual 40 minutes.
- Both: the mounted jar is the release's rc.6 jar (sha256 `98da3063…21b8`). Cosigners 3/3 on rc.6 (rev 15), no restart
  since 2026-11-01; refusal, rate-limit and ceremony-intent counters 0 on every node (27 series each).

**Planned event: cosigners to 0.4.0, 2026-11-14 01:38 → 01:42 UTC (no participant restart).**
0.4.0 is rc.6's code with the version changed (tag `v0.4.0` on `ebab88b`); the roll replaces the image and nothing
else. The participants' drivers stay on the rc.6 jar.
- Pre-check: the 0.4.0 chart from main (`7b1465d`) rendered with the exported values differs from the live manifest
  only in the image (rc.6 → `0.4.0@sha256:6e606d2b…912d98`, twice: `tls-select` and `cosigner`) and the version labels,
  28 lines in all. No user-supplied image value in the release; revision 15 `deployed`; the PDB allows one disruption;
  no CronJob in the namespace. The last 500 audit entries of both participants: `outcome=ok`, all with intents.
- `helm upgrade` → rev 16 at 01:38:49Z, rolled 2 → 1 → 0: node 3 started 01:39:21Z, node 2 01:40:15Z, node 1
  01:41:11Z (serving at 01:41:33Z). Every node: ready, 0 restarts, pod spec and image id on the 0.4.0 digest,
  `require_intent=true require_ceremony_intent=true signer_acl_required=true`, cluster id `453bb4ae…`, no `ERROR` line.
  The warnings at start are the known ones: legacy shared seal master, and the two B8 keys from the split ceremony
  never refreshed.
- Participants, from the upgrade to 01:43Z: soak 6 signatures, 2 of them after a failover to another cosigner; B8 3
  signatures, 1 after a failover; all `outcome=ok` with intents, `sig-verify=failed` 0. Participant logs: 0 `ERROR`
  lines; 4 and 2 `UNAVAILABLE` lines, the failovers while a node restarted.
- One signature lost a member. At 01:41:44Z, 11 s after node 1 began serving, node 2 led a `frost-signing` signature
  and node 1 answered round 2 with `unknown signing session`; node 2 excluded it and the signature completed with the
  other two. Likely cause, read from the code and not reproduced: a node loads a key's signing state on first use
  without holding the cache lock across the load (`Node::cached`), so two concurrent first uses after a restart each
  build one, the later replaces the earlier, and the session whose round 1 used the earlier one finds no nonces at
  round 2. Those nonces are dropped, never reused. To fix after the freeze.
- Metrics after the roll: refusal, rate-limit and ceremony-intent counters 0 on every node (27 series each); no stale
  share, staged or split ceremony, epoch mismatch, journal error or unreadable key file. 11 `v1` key files on nodes 2
  and 3; node 1's line was cut in the evidence.
- Rollback, not needed: `helm -n rutli rollback rutli 15` (rc.6).
- Not checked: wallet login and balances; a refresh on 0.4.0; how long the signature at 01:41:44Z took.

**Planned event: both validators to Splice 0.10.1 (Canton 3.7.2), 2026-11-15 21:44 → 22:30 UTC.**
Done before the DevNet topology freeze of 2026-11-17 14:00 UTC. The driver jar (rc.6) and the cosigners (0.4.0) did
not change. B8 went first, as the canary.
- Pre-check, both: the 0.10.1 charts rendered with the exported values differ from 0.9.0 only in the Splice images,
  the version labels and the `postgres` image of the init containers; live values unchanged since the export;
  cosigners 3/3; more than 100 signatures in the last hour, none failed.
- B8 participant: `helm upgrade` 21:44:49Z, container started 21:45:28Z, `Loaded driver rutli (API v1) build
  0.4.0-rc.6`, first signature 21:46:05Z, 30 s after the schema setup began. 0 restarts.
- B8 validator, first try 21:46Z: stopped. Helm 4 applies server-side, and four probe fields of the validator
  Deployment were owned by an earlier `kubectl patch` (the B4 migration). The validator app stayed on 0.9.0 against
  the 0.10.1 participant for 21 minutes, Ready, with no failed signature. Second try 22:07:56Z with
  `--force-conflicts`: the probes went back to the chart's values and the validator came up on 0.10.1. It vetted the
  0.10 DARs, valid from the freeze time, with one namespace-key signature at 22:10:34Z.
- Soak: participant `helm upgrade` 22:27:05Z, container started 22:27:10Z, first signature 22:27:41Z, 25 s after the
  schema setup began; validator 22:28:02Z; DARs vetted with one namespace-key signature (`frost-namespace`) at
  22:29:41Z. 0 restarts. No field-manager conflict here.
- After, a 30 min window on each: B8 73 signatures, soak 83, all `outcome=ok` with intents, no failover; 0 `ERROR`
  lines in the participant and validator logs.
- Rollback point for the soak: the scheduled database backup of 20:44Z. A fresh backup job was started at 22:15Z and
  deleted before the upgrade: it would have cost 40 minutes, and DevNet's minimum validator version is 0.10.1 from
  2026-11-16, so a return to 0.9.0 was not a usable path anyway. A running dump holds a lock on every table, so the
  schema migration must not start under one. B8 had no backup (scratch node).
- Changed in the pre-check because of the B8 stop: it now does a server-side dry run of the target render, which shows
  field-manager conflicts before the participant is touched, and it refuses while a database dump is running.
- Not checked: wallet login and balances; cosigner metrics after the upgrade; both validators across the DevNet
  synchronizer upgrade of 2026-11-18 14:00 UTC (checked on 2026-11-18, see the next entry).

**Network event: DevNet Logical Synchronizer Upgrade to protocol version 37, 2026-11-18 14:00 UTC.** No action on our
side. Checked read-only at 20:06 UTC.
- Both participants are on the successor synchronizer: their logs reference physical synchronizer serial `37-8`
  (PV 37). The predecessors `36-7` and earlier appear only in older topology history.
- Driver audit log, 12:00 to 17:00 UTC, in 10-minute buckets: signatures in every bucket on both validators, 10 to 43
  per bucket, with no gap around 14:00 and every one `outcome=ok`.
- Post-check over the 6 hours before 20:06 UTC: both on 0.10.1, Ready, HTTP probes, 0 restarts; B8 531 signatures, soak
  685, all `ok` with intents; 0 `ERROR` lines in the participant and validator logs.
- Not checked: the exact switch time in the participant log, since the retained log starts after it. Also not checked:
  wallet login and balances, and the cosigner metrics across the switch.

**Planned event: cosigners to 0.4.1, 2026-11-20 19:37 → 19:40 UTC (no participant restart).**
0.4.1 is 0.4.0 plus the cosigner fixes of the patch release (open-file limit and accept loop, `export-key`, SIGTERM);
no wire, key-file or config change.
- `helm upgrade` → rev 17, chart from tag `v0.4.1`, image `0.4.1@sha256:16ad19650b580609dfd0b90136cfe07ec65126addcbdbd4c8676da41fd558326`,
  rolled one pod at a time 19:37–19:40Z (node 3, then 2, then 1). 3/3 Ready, 0 restarts. Each node logs its open-file
  limit at start (`rutli_fd_limit`).
- This stand uses the legacy topology (one StatefulSet with three replicas), so the upgrade rolls one pod at a time by
  itself. The `perNode` topology changes all three StatefulSets in one apply (issue #173).
- One signature lost a member. At 19:40:41Z a signature excluded the cosigner that had just restarted and completed
  with the other two. This is the cold-cache race described under the 0.4.0 roll above; it is fixed on `main` (#95) and
  not in 0.4.x.
- Rollback, not needed: `helm -n rutli rollback rutli 16` (0.4.0).

**Planned event: B8 to 0.5.0-rc.1 (driver and cosigners), 2026-11-27 11:22 → 12:42 UTC. Soak validator unaffected.**
Rehearsal of [upgrading-to-0.5.md](upgrading-to-0.5.md) on live keys before the soak validator follows.
- Setup since 2026-11-25: B8 signs through a cosigner cluster of its own, restored at 0.4.1 from the soak cluster's
  backups (its three FROST keys and two hosted keys, key prefix `b8-`), legacy topology. It runs with `profile: lab`;
  the soak cluster is the one that moves to the production profile.
- Pre-checks, nothing changed: TLS key pins in the values equal the keys the three pods present; the rc.1 chart
  rendered against the live values differs only in the image; jar sha256 `d243cd94…cbb726` and its signature verified;
  `ConfigCheck` of the rc.1 driver on the live participant config: no unknown key, 1 required and 2 advisory findings
  of the production profile; a copy of each node's sealed key files taken. Before the start: 6256 signatures since
  2026-11-25, 0 errors.
- Driver first: jar `0.4.0-rc.6` → `0.5.0-rc.1`, with `frost.sign-attempt-timeout = 12s`; participant restarted
  11:35:04Z. For 19 minutes a 0.5 driver signed through three 0.4.1 cosigners: every signature `outcome=ok` with
  an intent, 0 errors at the cosigners.
- Cosigners, step 1 (11:54Z): chart from tag `v0.5.0-rc.1` with the pins and `profile: lab`, image still 0.4.1. The
  StatefulSet restarted node 3, 2, 1 within 40 s.
- Cosigners, step 2: image `0.5.0-rc.1@sha256:01b14f1d4a73ac826df0db427f46dfd7d6d6a04c95661f30686720fef2a4cdcf`, one
  node at a time with the StatefulSet's `partition` (`scripts/upgrade-cosigners.sh` is for the `perNode` topology):
  node 3 at 12:03:57Z, node 2 at 12:07:05Z, node 1 at 12:08:37Z. Mixed versions for 5 minutes; a signature at
  12:07:51Z was made by node 1 (0.4.1, leading) with node 2 (rc.1). Each rc.1 node logs the three peers' pins and
  `profile lab`; pin refusals 0.
- Then `sign-attempt-timeout` removed (back to 5 s), participant restarted 12:24Z.
- **Two signatures failed at the driver and passed on Canton's repeat** (11:54:57Z, 12:08:56Z). Both times the leading
  cosigner had just restarted, the driver failed over, and the other two answered `UNAVAILABLE: io exception` although
  they were up and ready; the cosigners' own error counters stayed 0. A driver channel to a cosigner that restarted
  while it was not leading is first used at the next failover, and that first call fails. Issue #354, fixed on `main`
  (#361); 0.5.0-rc.1 has it. The cold-cache race of 0.4.x did not show, and the 12 s timeout was not needed.
- After, 12:42Z: 3/3 Ready, 0 restarts; `check-config` on each node: `profile lab, 6 required and 1 advisory`; policy
  and pin refusals 0, no stale share, 2 hosted keys on each node, every peer `up`.
- 24 hours later (2026-11-28 12:02Z): no restart of a cosigner or of the participant; 3209 signatures, 0 errors; all
  three cosigners take part (journal entries 3207 / 1640 / 1573); refusals 0. Not covered: driver warnings over the
  whole day, since the retained participant log is shorter.
- Not done: `verify-key --sign-test` (a 0.5 `verify-key` needs every cosigner on 0.5; not run after the last node
  either), `keyfile prove`, `residue-scan`, `frost.pin-dir`, alert rules for this cluster.
- Rollback, not needed: Helm revisions of the cosigner release (3 → 2 → 1) and of the participant, the previous jar
  kept next to the new one in the bundle volume.

**Versions from 2026-11-30 to 2026-12-14.** Each step is a planned `helm upgrade` or a new jar and image, without a
rollback. The driver jars were not rebuilt for any of them.

| Date | Validator | Change |
|---|---|---|
| 2026-11-30 | B8 | driver and cosigners 0.5.0-rc.1 → 0.5.0-rc.2 |
| 2026-12-01 | B8 | Splice 0.10.1 → 0.10.4 (Canton 3.7.5) |
| 2026-12-03 | soak | Splice 0.10.1 → 0.10.4 (Canton 3.7.5) |
| 2026-12-07 | B8 | Splice 0.10.4 → 0.10.5 (Canton 3.7.6) |
| 2026-12-08 | soak | Splice 0.10.4 → 0.10.5 (Canton 3.7.6) |
| 2026-12-11 | both | Splice 0.10.5 → 0.10.6 (Canton 3.7.7) |
| 2026-12-14 14:00 | both | DevNet moved to a new physical synchronizer, `37-8` → `37-9`. No action on our side; both participants logged the automatic upgrade as successful and kept signing |

The soak validator stayed on driver 0.4.0-rc.6 and cosigners 0.4.1 throughout. On 2026-12-21 its databases moved from
PostgreSQL 14 to PostgreSQL 18, with about 12 minutes of planned downtime.

**Planned event: both validators to Splice 0.11.0 (Canton 3.8.1), B8 on 2026-12-18 and soak on 2026-12-23.**
Drivers and cosigners unchanged: B8 on 0.5.0-rc.2, soak on driver 0.4.0-rc.6 with cosigners 0.4.1.
- What 0.11 needed from the operator, in the chart values: the participant's `nodeIdentifier`, set to the validator's;
  `enableAutoInit: false`, our choice for a participant that already has its identity; and authentication on the
  participant's admin API, which is now on by default (`adminApi.auth` on the participant,
  `participantClient.adminApi.auth.secretName` on the validator). Manual admin API calls now need a token. The `kms`
  block, the driver's config and its volumes did not change.
- The database schemas move: participant 7.2 → 8.0, validator 085 → 089. Once the 0.11 participant has started, going
  back means restoring a dump taken before the upgrade. Both had one. The restore was not rehearsed.
- B8: participant `helm upgrade` 2026-12-18 21:34:54Z, container started 21:35:21Z, first signatures 21:36:06Z;
  validator 21:36:12Z. In the 24 hours before 2026-12-21 11:23Z: 1521 signatures, none failed, no restart.
- Soak: upgrade started 2026-12-23 09:39:50Z, container started 09:39:57Z, first signature 09:40:36Z; validator
  09:40:44Z, ready about 09:42:30Z. In the 60 minutes before 12:26Z: 62 signatures, none failed, 0 `ERROR` lines in the
  participant and validator logs. The first scheduled database backup on 0.11 completed at 12:13Z.
- Participant identity unchanged on both, cosigners 3/3 and not restarted.
- Not checked: **a signature by the namespace key on 0.11**. Neither validator has asked for one since its
  upgrade; the next vetting of DARs should. Also not checked: wallet login and balances, and DevNet's next synchronizer
  upgrade.

## Drill calendar

| Week | Drill | Status |
|---|---|---|
| 1 | Kill one cosigner 30 min, restart | pending |
| 1 | Proactive refresh mid-traffic | pending |
| 2 | Full cluster restart, one node at a time | pending |
| 2 | Restore drill: wipe one cosigner's keys, restore from backup | pending (needs the per-node backup sidecar, which the soak does not run; the exec backup was removed in rc.2) |
| 3+ | Participant restart + host reboot | pending |

## Exit criteria tracking

See [testnet-soak.md](testnet-soak.md#exit-criteria-all-required). Clean-day counter starts
2026-10-08.
