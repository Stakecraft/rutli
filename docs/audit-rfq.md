# Request for Quote: security audit of Rütli

> **Note.** Addressed to Cure53, the auditor we have selected. Drafted 2026-10-08 for a shortlist of
> four firms; updated 2026-10-16 for the internal security review and on 2026-10-27 for
> `v0.4.0-rc.4`, the choice of auditor and the funding-dependent start; and on 2026-11-13 for
> `v0.4.0-rc.6` as the pre-read and the completed in-place rehearsal. Line counts below were
> re-measured on 2026-11-13 for `v0.4.0`. Updated 2026-11-18: the state to review is `v0.5.0`, not
> `v0.4.0` (section 2).
> Companion brief for the auditors: [audit-prep.md](audit-prep.md).

**To:** Cure53. **From:** Stakecraft, maintainers of Rütli. **Contact:** Vasily Istomin (commercial)
and Alex Novacovschi, CTO (technical), both at business@stakecraft.com.
**Reply requested by:** 2026-11-07. **Start:** after our funding is confirmed, expected December
2026 to January 2027; please give your earliest slots from mid-December and the notice you need.

## 1. Project summary

Rütli is an open-source (Apache-2.0), self-hosted threshold key management system for Canton Network
and Splice node authority keys. It plugs into an unmodified Canton node through the public KMS Driver
SPI (a JVM jar loaded by the node, no Canton fork), and forwards each private-key operation to a
cluster of Rust cosigners. The node's Ed25519 keys (namespace, protocol signing, sequencer
authentication) are held as FROST-ed25519 shares (2-of-3 by default), one share of each per
cosigner, and Canton receives a standard RFC 8032 signature. Canton's
encryption and symmetric keys can also live in the cluster as replicated, sealed whole keys (not
threshold).

The stakes are high. A Canton namespace key defines a node's on-chain identity and authorizes every
topology change. It cannot be rotated: if it leaks, an attacker controls the node, and if it is lost,
every party and Canton Coin balance hosted under that namespace is gone permanently. The project is
pre-production and has not been audited; its own docs say no production authority key should sit
behind it until an external review completes.

### 1.1 Internal security review (October 2026)

Before engaging you we ran an internal security audit: two independent reviews, each against
`v0.4.0-rc.1` (`903d318`), on 2026-10-16, followed by a review of the batch C design and code. It does
not replace your review; it is why the surface you will see differs from rc.1, and where we most want
a second pair of eyes. Finding ids carry the prefix `DS-`. The canonical list, with severity, impact
and the fix for each, is public at [docs/security/internal-review-2026-10.md](security/internal-review-2026-10.md).

**What was found, and where it is fixed** (`rc.2` = `v0.4.0-rc.2`, tagged 2026-10-16; `C` = batch C,
shipped in `v0.4.0-rc.3`, 2026-10-18; `v0.4.0-rc.4`, 2026-10-22, adds ceremony intents and the
fence-timeout fix; `v0.4.0-rc.6`, 2026-10-28, adds the fixes from a further review, see
[CHANGELOG.md](../CHANGELOG.md), `[0.4.0-rc.6]`):

| Id | Issue | Fixed in |
|---|---|---|
| DS-C1 | DKG and refresh round-2 packages (secret polynomial evaluations) are relayed through the leader in plaintext; a leader can reconstruct the key | C |
| DS-C2 | No signing policy on the cosigners: approval gate, journal and rate limit live only in the driver JVM, so a driver-certificate holder or one compromised cosigner can sign any digest | C |
| DS-C3 | The soak's exec-based backup could read the shared seal secret and every sealed share | rc.2 (closed on the soak) |
| DS-H1 | Refresh is not atomic; an interruption leaves mixed share epochs | C |
| DS-H2 | The driver trusted one cosigner's group key and did not verify signatures | rc.2 |
| DS-M1 | Stale or rolled-back shares undetectable; `restore --force` revives old epochs | C |
| DS-M2 | Hosted-key delete has no tombstone (anti-entropy resurrects deleted keys; one peer or the driver cert can purge every replica) | C |
| DS-M3 | Shared `rutli-cosigner` SAN: mesh server identity not bound to the peer identifier | rc.2 |
| DS-M4 | Share file lacks AAD (v2 format) | C (closed only with `accept_v1=false`) |
| DS-M5 | A wedged DKG key id | C |
| DS-M6 | Signing-journal rate limit | rc.2 |
| DS-M7 | `ApproveCli` request-id check | rc.2 |
| DS-L1 | Audit-log tail handling | rc.2 (plus a cross-check in C) |
| DS-L2 | Config deduplication | rc.2 |
| DS-L3 | Mutex poisoning | C |
| DS-L4 | Nonce markers; cosigner-side limit | C |
| DS-L5 | Unbounded rate-limiter map | rc.2 |
| DS-L6 | Two live instances on one share set (RWO volume, no instance lock) | rc.2 |
| DS-L7 | Nonce reuse after a VM snapshot restore | residual (documented) |
| DS-X1 | `SoftKeyStore` directory fsync | rc.2 |
| DS-X2 | Signing-journal short write | rc.2 |
| DS-CR1 to CR10 | Review of batch C itself: rate-limit amortization, journal I/O recovery, no-vote flood, Byzantine two-phase split (residual: availability), staged repair, driver cluster id, delete-approval domain separation, tombstone replay, error-text leak, cross-check key | within C |

The rc.2 fixes are in the tagged release (per-node seal bundles and the `perNode` Helm topology,
exec-free backup sidecar, per-peer TLS server names, group-key pinning and signature verification in
the driver, fail-closed journal and audit log, config validation); the DevNet soak has run rc.2 since
2026-10-16 and the exec backup was removed there. Details: [CHANGELOG.md](../CHANGELOG.md),
`[0.4.0-rc.2]`.

**Batch C shipped in `v0.4.0-rc.3`.** It is a wire change: confidential
peer-to-peer delivery of DKG and refresh round-2 packages over mutual TLS (DS-C1); cosigner-enforced,
driver-signed signing intents with per-node approvals, journal and rate limit (DS-C2); two-phase
ceremonies with epochs (DS-H1, DS-M1); share format v2 with AAD (DS-M4); hosted-key tombstones
(DS-M2). Keys born or refreshed on a cluster before it are treated as leader-exposed (the soak's keys
are test material).

**Residuals we state up front:**

- a cosigner can stop a ceremony it takes part in, by refusing or by holding it on an honest node
  until the orphan timeout (availability; since rc.4 a ceremony no longer pauses signing);
- a Byzantine two-phase split at n=3 can cost availability (DS-CR);
- one Kubernetes cluster is one trust domain (mainnet topology decided later);
- no HPKE layer on top of mTLS, with the deployment requirement that **no TLS-terminating service mesh
  sits between cosigners** (mTLS is the confidentiality boundary for round-2 packages);
- a stolen driver key acts within its ACL and rate limit; its use is journaled and it is revocable via
  the SPKI pin;
- nonce reuse after a VM snapshot restore (DS-L7), documented.

**What we ask of you**

1. **Verify the fixes** for the findings above, both those in rc.2 and those in batch C.
2. **Specifically re-review two batch C areas**: the DKG and refresh confidentiality design (what each
   party, the leader and the network can learn, and the mTLS-only delivery decision; DS-C1, DS-H1) and
   the cosigner-side signing policy (intent format, signature binding, where approvals, journal and
   rate limit are enforced, and what a compromised driver or a single compromised cosigner can still
   do; DS-C2). Please quote these as separate line items if you can.
3. **Pre-read:** the internal findings list is public in the repository; read it ahead of the
   engagement if that helps your estimate.

## 2. Scope (in)

Repository state to review: tag `v0.5.0`, planned for mid-December 2026, which will be our code freeze.
Nothing lands in the audited surface after it except audit fixes. Until 2026-11-18 this request named
`v0.4.0`; `v0.5.0` is `v0.4.0` plus hardening from an internal pre-audit review in November 2026 and the
fixes made since. We will tell you if a component is added before the freeze.

`v0.4.0` (tagged 2026-11-14, commit `ebab88b`) is the current release and the pre-read. It
contains the split ceremony (B2), the Canton key parser (B1), the ECIES hosted keys (Track C), the
optional carry of protocol keys (B6, row h) and remediation batches A, B and C (row j, including its
wire change), plus ceremony intents (rc.4), the in-place migration procedure (row i, rc.5, rehearsal
completed 2026-11-12) and the rc.6 review fixes. The release candidates are superseded.

| # | Component | Includes | Where |
|---|---|---|---|
| a | **FROST-ed25519 cosigner cluster** | DKG; t-of-n signing (two rounds); crash-safe nonce guard; proactive refresh; share repair; share sealing at rest (AES-256-GCM; per-node seal bundles in rc.2, each node holding only its own share key and hosted-key seed, replacing the shared master); mutual TLS and the `signer_allowlist` / `peer_allowlist` role split; per-key ceremony guards and a cluster-wide ceremony fence (signing itself is not fenced since rc.4); create-once guard | `frost/core`, `frost/cosigner` |
| b | **Cluster-hosted keys** | Replicated whole keys (RSA-2048-OAEP via `aws-lc-rs`, AES-256-GCM, and EC-P256 ECIES keys, see row g); per-recipient wrapping (ephemeral X25519, HKDF-SHA256, AES-256-GCM, AAD-bound); write quorum, anti-entropy, read-repair; offline passphrase-encrypted export/import; per-key decrypt rate limit | `frost/cosigner` (`hosted`, `wrap`, `sync`, `export`, `ratelimit`, `peer`, `verify_hosted`) |
| c | **JVM KMS driver** | Key-id routing (`frost-` / `rutli-` prefixes, `frost.key-prefix`); `FrostBackend` gRPC client with failover rules, group-key agreement and pinning, and signature verification (DS-H2); M-of-N approval gate and policy; hash-chained audit log; signing journal; Canton 34-byte digest handling; ECIES completion for hosted EC keys (`CantonEcies`) | `driver/src/main` |
| d | **Split ceremony (milestone B2)** | In `v0.4.0-rc.1`; in `v0.4.0` (B6 touches its usage guard, row h). Offline dealer binary `rutli-dealer` splits an existing Canton Ed25519 namespace key into t-of-n FROST shares via `frost_ed25519::keys::split`, using RFC 8032 seed-to-scalar conversion (ed25519-dalek's SHA-512, clamp, reduce mod l); before writing anything it proves group key == Canton key, VSS, `min_signers`, every t-subset reconstructs and signs (`verify_strict`). Each share is sealed to a one-time per-ceremony X25519 recipient key the node minted (`share-recipient`; the hosted-key envelope construction with extra AAD fields, not the static distribution key); every request is signed with the node's mTLS key and verified by the dealer to the cluster CA and the `cosigner<N>` CN, plus a human-confirmed SAS. `import-share` (offline CLI) checks bundle vs node, config and expected fingerprint, VSS, package interpolation, then a no-clobber create (`renameat2(RENAME_NOREPLACE)` / `link(2)`); `abort-import`; DKG and hosted keys refuse `frost-import-` ids; read-only `KeyStatus` and fixed-message `CeremonySignTest` RPCs for an `operator_allowlist` role, and `verify-key` (cross-node digest agreement, every t-subset signs); then `Refresh`. Process hardening of the dealer (core dumps, ptrace, core handlers, mlock, swap). Includes the Canton key parser (B1) it depends on | `frost/core/src/dealer.rs`; `frost/cosigner/src/{share_delivery,share_import,request_auth,verify_key,wrap}.rs`, `src/bin/rutli-dealer.rs`; `frost/canton-key`; runbook [split-ceremony.md](split-ceremony.md) |
| e | **Deployment artifacts** (secondary) | Helm chart with the `perNode` topology (one StatefulSet and Service per node, each pod referencing only its own seal and TLS Secrets), Kubernetes manifests (StatefulSet, NetworkPolicy, PDB, per-pod backup sidecar with no exec RBAC, refresh CronJob), deploy-policy CI gate, Docker Compose TLS config, cert generation script | `deploy/helm`, `deploy/k8s`, `deploy/frost`, `scripts/` |
| f | **Operational runbooks** (procedural review) | Key ceremony, split ceremony (incl. destruction of the whole key), DR/backup/restore, approval quorum, and the pilot migration runbook (`docs/migration.md`), whose steps were exercised in the DevNet B4 cutover rehearsal on 2026-10-14 | `docs/key-ceremony.md`, `docs/split-ceremony.md`, `docs/disaster-recovery.md`, `docs/approval-quorum.md`, `docs/migration.md` |
| g | **ECIES hosted keys (Track C)** | Merged and part of `v0.4.0` (in `v0.4.0-rc.1`); no longer a separate release or optional addendum. Hosted EC-P256 keys with an `EcdhDerive` RPC on the cosigner (`aws-lc-rs`) and a driver-side ECIES decrypt path (BouncyCastle `IESEngine`, shared secret supplied by the cluster); `import-key` of a Canton EC P-256 encryption key via the B1 parser. Details and our focus questions in section 2.1 | `frost/cosigner/src/{hosted,export,service,node}.rs`, `cosigner.proto`; `driver/.../backend/{CantonEcies,FrostBackend}.scala` |
| h | **Optional carry of protocol signing and ECIES encryption keys (milestone B6)** | Implemented and in `v0.4.0-rc.2`. A discouraged path: the recommended migration carries only the namespace key and gives the new node fresh keys. It touches the offline dealer's usage guard (`rutli-dealer --expect-usage`, envelope v3), adds the `HostedKeyStatus` RPC and the `rutli-cosigner verify-hosted` CLI, and docs | `frost/core/src/dealer.rs`, `frost/cosigner/src/bin/rutli-dealer.rs`, `frost/cosigner` (`verify-hosted`), `docs/` |
| i | **In-place migration of an existing node (Flow 2a)** | Procedure, in `v0.4.0`; rehearsed end to end on DevNet (milestone B8, 2026-10-23 to 2026-11-12). The existing participant keeps its database and UID: all its active keys are carried into the cluster with their fingerprints (namespace via the split ceremony, protocol signing and ECIES via B6), the node is restarted with `crypto.provider = kms`, the keys are registered by KMS id before it reconnects, then rotated per the operator's choice and the old plaintext rows removed. Mostly runbook and Canton console steps, little new code; not a procedure Digital Asset documents. We want the sequence, the rollback story and the residue reviewed. What the rehearsal did not cover is listed in the runbook's status. |
| j | **Internal-review remediation, batch C** | Shipped in `v0.4.0-rc.3`; a wire change. Confidential peer-to-peer delivery of DKG/refresh round-2 packages over mTLS (DS-C1); cosigner-enforced signed signing intents with per-node approvals, journal and rate limit (DS-C2); two-phase ceremonies with epochs (DS-H1); share format v2 with AAD; hosted-key tombstones. Our priority area for re-review (section 1.1) | `frost/core` (DKG, refresh), `frost/cosigner` (`orchestrator`, `node`, `service`, `keystore`, `peer`), `cosigner.proto`, `driver/src/main` (intent signing, approval gate) |
| k | **Pre-audit hardening for `v0.5.0`** | On `main` since 2026-11-19 and 2026-11-20, not released. A cosigner and the driver refuse a config key they do not know; signing intents required by default with TLS; cosigners pin each other's TLS keys (inbound and outbound), required with TLS; a sign session belongs to the peer that opened it, with per-opener caps; one peer lying about the epoch cannot bench both honest nodes; a minimum interval between refreshes, checked by every node; the driver fails over past a bad signature and refuses a misspelt approval mode; the production profile and `check-config`; release images built on hosted runners, signed and attested. The list for operators: `docs/upgrading-to-0.5.md` | `frost/cosigner` (`config`, `profile`, `peer`, `node`, `service`, `sign_policy`, `orchestrator`), `driver/src/main`, `.github/workflows/publish-image.yml` |

### Approximate size

**These numbers are for `v0.4.0`; we will re-measure at the `v0.5.0` freeze and expect them to move little.** Measured on 2026-11-13 at the `v0.4.0` release commit (the code
of `v0.4.0-rc.6` plus a lockfile update) with `wc -l` (physical lines, including comments and
blanks; `tokei` was not used). Rust non-test lines were counted by cutting each file at its first
`#[cfg(test)]`. Tests, generated code and build output are excluded from the "reviewable" column and
listed separately. The first version of this table, measured on 2026-10-14 at `v0.4.0-rc.1`, is the
baseline for the growth figures below.

| Component | Reviewable lines | Excluded (not counted) |
|---|---|---|
| `frost/core` (Rust, crypto core, includes `dealer.rs`) | ~1,270 | ~530 integration tests, ~380 inline unit tests |
| `frost/cosigner` (Rust daemon and `rutli-dealer`, `src/`) | ~19,370 | ~8,990 inline unit tests, ~11,940 integration tests |
| `frost/canton-key` (B1, Canton key parser) | ~1,520 | ~110 inline unit tests, ~600 vector tests, test vectors |
| `frost/cosigner/proto/cosigner.proto` | ~590 | |
| `driver/src/main/scala` (JVM driver, hand-written, 23 files) | ~4,630 | ~5,070 tests; 160 checked-in grpc-java generated files under `driver/src/main/java` |
| `deploy/helm`, `deploy/k8s` (YAML) | ~2,690 | |
| Runbooks and design docs | ~3,810 (`key-ceremony`, `disaster-recovery`, `approval-quorum`, `hosted-keys*`, `phase-2-frost`, `architecture`, `split-ceremony`, `migration`) | |

Growth since `v0.4.0-rc.1`, in reviewable lines: `frost/cosigner` +9,850, the driver +1,320 (18 to 23
files), `frost/core` +310, `cosigner.proto` +260, `frost/canton-key` +30. It comes from B6, the
remediation batches A, B and C, ceremony intents and the rc.6 review fixes; batch C and the ceremony
work are in the core ceremony and signing paths. Four documents written since are not in the last
row: `runbook-migration-inplace` (~680 lines), `ca-rotation` (~640), `ceremonies` (~410) and
`security/threat-model` (~310).

Measured at `v0.4.0-rc.1` and not re-measured: of the cosigner and core rows, the split ceremony (B2) accounts for ~2,850 lines (`dealer.rs`,
`share_delivery.rs`, `share_import.rs`, `verify_key.rs`, `request_auth.rs`, `rutli-dealer`), plus
changes in `wrap`, `keystore`, `node`, `service` and `main`. Track C (ECIES) added about 1,350 lines
across 11 files, inline tests included, in the 24 commits since its first commit (`e09d07f`),
mostly `FrostBackend.scala`, `CantonEcies.scala`, `hosted.rs` and `export.rs`.

Rough total: ~27,380 lines of Rust, protobuf and Scala (~15,600 at `v0.4.0-rc.1`), plus ~2,690 lines
of deployment YAML.

### 2.1 ECIES hosted keys (Track C): detail and where we want attention

Track C is merged and ships in `v0.4.0` (it is in `v0.4.0-rc.1` and `v0.4.0-rc.2`); it is part of the base scope, not a
separate release. If you can, show it as a separate line item in your quote so we can see its weight.
What it added, measured as lines added in the Track C commits (inline tests included):

| Area | Files | Added lines |
|---|---|---|
| Cosigner: `ec-p256-ecies` spec, keygen, SPKI, `ecdh_p256`, peer-point gate, `validate` | `frost/cosigner/src/hosted.rs` | ~350 (about 140 non-test) |
| Cosigner: `EcdhDerive` RPC, rate limit, reserved ids, capability gating | `service.rs`, `node.rs`, `error.rs`, `peer.rs`, `orchestrator.rs`, `cosigner.proto` | ~160 |
| Cosigner: `import-key` of a Canton EC P-256 encryption key (via B1's parser) | `export.rs` (`import_canton`), `main.rs` | ~300 |
| Driver: ECIES completion in `IESEngine`, spec-driven keygen/public key, routing, gating | `driver/.../backend/CantonEcies.scala`, `FrostBackend.scala` | ~540 |

Where we would like attention, in order:

1. **The `IESEngine` composition** (`CantonEcies.decrypt`): the engine is assembled as BouncyCastle's
   JCE does for `ECIESwithSHA256andAES-CBC`, with the ECDH replaced by an agreement that returns the
   cluster's `Z` for exactly one point. Is anything in that substitution (field size, `V` handling,
   the `AsymmetricKeyParameter` placeholder, exception mapping) not equivalent to Canton's own
   decryptor?
2. **Peer-point validation and the ECDH oracle.** `EcdhDerive` answers `x(d·V)` for any valid point
   a driver-certificate holder sends — a static Diffie-Hellman oracle, bounded only by the per-key
   decryption budget. We believe the uncompressed-only gate plus aws-lc's on-curve check close
   invalid-curve and small-subgroup attacks, and that the oracle is no stronger than `Decrypt`.
3. **An upstream property we inherit:** Canton's ECIES MACs the CBC ciphertext but not the IV it
   prepends, so the first plaintext block is malleable. We match Canton byte for byte rather than
   diverge; please tell us if you see a way that matters through a KMS.
4. **Canton-key import:** that the public key the cluster serves is provably the one Canton
   recorded, and nothing else can be imported as an ECDH key.
5. **Mixed-version clusters.** The driver enables ECIES only when every cosigner advertises
   `ec-p256-ecies` in its capabilities, and a leader refuses to create an EC key unless all peers
   serve it; EC operations fail over past an old node. Please check that a rolling upgrade cannot end
   with a key that only some nodes can serve, or an ECIES decrypt silently routed to the wrong place.

### 2.2 Phase 2, before 1.0 (separate line item)

After the first engagement, the features below are planned for Rütli 0.6 and 1.0. They are new code on
the key path, so we want them reviewed by the same team before 1.0 is tagged, as a second, smaller phase once
they are code-complete (expected in mid-2027):

| Feature | What it does | Where we want attention |
|---|---|---|
| **Post-quantum keys and connections** | ML-DSA-65 signing keys (Rütli 0.6), post-quantum encryption keys (X-Wing or ML-KEM-1024) and ML-DSA-87 (1.0, once the Canton KMS Driver API offers them), each held whole and sealed on every cosigner; hybrid key exchange (X25519MLKEM768) on the TLS links; post-quantum wrapping of replicated keys | That the new signing path has the same intent, approval, journal and limit checks as the FROST path; that a connection cannot be silently downgraded to classical key exchange; the wrapping construction; key generation and side channels of the libraries as we use them |
| **Emergency recovery** | Shares encrypted to offline keys held by several recovery officers, for the case where every cosigner is lost at once | It is a path to the whole key: the threshold of officers, the ceremony, storage and destruction of recovery material, and what an officer or a stolen recovery kit can do |
| **Signed audit log export** | The hash-chained audit log is periodically signed and shipped to append-only storage off the host | That a host administrator cannot rewrite or truncate history unnoticed; key handling for the signing key; gaps and replays |
| **Encryption-key rotation, mixed mode** | A runbook and driver support for rotating the participant's encryption key, serving an old hosted ECIES key and a new one side by side, with versioned key ids | That a decrypt can never be routed to the wrong key or kind of key, that an old key is retired only when no traffic needs it, and the move of existing nodes to a post-quantum encryption key |

Please quote phase 2 separately, with your best estimate of effort; we will confirm its scope and date
when the code is frozen.

## 3. Out of scope

- **Upstream `frost-ed25519` crate internals.** The Zcash Foundation FROST implementation has been
  independently assessed: NCC Group published a public report on it in October 2023 (reviewed
  release v0.6.0; the retest confirmed all findings fixed). `v0.5.0` pins
  `frost-ed25519` and `frost-core` 3.0.0 (`v0.4.x`: 2.2.0), which is newer than the reviewed release.
  We do want our *usage* of the crate reviewed: nonce handling, DKG and refresh orchestration,
  identifier and threshold parameters, serialization at our boundaries. On 23 December 2026 the
  Foundation moved these crates to
  [minimal maintenance](https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/)
  (security and bug fixes only). We would like your view on that dependency: what to watch, and what
  we should be ready to maintain ourselves.
- Canton and Splice themselves (validator business logic, topology semantics).
- The service mesh or CNI of a deployment. Our deployment requirement is that no TLS-terminating mesh
  sits between cosigners (see section 1.1 and the threat model); we ask you to review that
  requirement, not mesh products.
- Other third-party dependencies beyond their configuration and use by us (tonic, `aws-lc-rs`,
  BouncyCastle). Please flag known-vulnerable versions you notice.
- The HSM (PKCS#11) and `software` backends (`HsmBackend.scala`, ~400 lines; `SoftwareBackend.scala`
  and `SoftKeyStore.scala`, ~460 lines) are delegates for non-FROST keys. The shape we deploy
  and soak is `delegate = "none"` with cluster-hosted keys, which uses neither. The HSM delegate is
  experimental (verified on SoftHSM only) and explicitly excluded; the `software` backend is for
  testing only.
- Threshold ECDSA (Phase 4) and the networked share-repair ceremony: not shipped.

## 4. Threat model highlights and areas we want focus on

Each item below comes from our own design docs (`audit-prep.md`, `phase-2-frost.md`,
`hosted-keys.md`, `architecture.md`); we would like them tested, not assumed.

| Area | What we believe, and want challenged |
|---|---|
| **Nonce reuse** | Round-1 nonces are fresh per session from a CSPRNG; a nonce record is persisted and fsynced before a signature share is released; reuse is refused across restarts; in-flight nonces are freed on give-up. Reusing a nonce commitment across two messages leaks the share. |
| **DKG/refresh round-2 confidentiality (DS-C1, batch C focus)** | Round-2 packages carry secret polynomial evaluations; whoever sees all packages for a ceremony can reconstruct the key. In rc.2 they transit the leader in plaintext (known, open). Batch C delivers each package peer to peer over mutual TLS, never through the leader, with no HPKE layer on top. We want the design challenged: what the leader, a compromised cosigner and a network observer can learn; the reliance on mTLS alone and on the "no TLS-terminating mesh between cosigners" requirement (what breaks if it is violated, and can the cosigner detect it); binding of a package to ceremony, sender, recipient and epoch; replay and substitution. |
| **Epochs and atomicity of refresh (DS-H1, batch C focus)** | Rc.2 refresh is not atomic: an interruption between nodes leaves mixed share epochs. Batch C makes ceremonies two-phase (stage on all nodes, then commit) with an explicit epoch carried in the share, and share format v2 binds metadata with AAD. We want the state machine reviewed for partial commit, a crash at each step, a node restored from an old backup, abort and retry, concurrent ceremonies, and downgrade to the v1 share format. |
| **Ceremony races / split-brain** | A per-key guard, ownership re-checks on DKG/refresh part 2 and 3, a cluster-wide ceremony fence (since 0.4.0-rc.4 it no longer pauses signing: part 3 only stages, and a sign spanning a commit fails at round 2 and is retried), and create-once refusal of DKG should prevent two ceremonies from leaving nodes on different sharing polynomials, or from overwriting a live namespace key. Batch C adds epochs on top (previous row). |
| **Share exfiltration and seal secrets (changed in rc.2)** | Shares are sealed at rest. Rc.2 replaces the single shared seal master with per-node seal bundles (each node holds only its own share key and hosted-key seed, read from a file; peers' distribution keys are pinned in config), and the Helm `perNode` topology gives each pod only its own Secrets. This closes DS-C3: the soak's exec-based backup could read the master and every share, and is gone. Backups now come from a per-pod sidecar that copies sealed files and never mounts the seal bundle or the TLS key. We want the derivations, the pinning, the bundle-to-node binding and the migration from a legacy shared master (`seal split-legacy`) reviewed, and whether any remaining path (kubelet, other RBAC, node-local tooling) gives one actor more than one node's secrets. Obtaining fewer than `t` shares of one epoch must not yield the key (old copies of shares and the seal keys that open them count, however long ago they were taken; see `docs/security/threat-model.md`, "Key material at rest and its lifetime"). Hosted keys are the exception by design: one cosigner holds them. |
| **Malicious or compromised cosigner** | What can a cosigner holding a valid mTLS cert do to the others (bad round-1/round-2 messages, bad DKG contributions, replicating bogus hosted keys, forcing conflicts)? Includes the leader role: what a hostile leader can learn (DS-C1) or get signed (DS-C2), before and after batch C. |
| **Peer API bypass** | The Peer RPCs are the raw FROST protocol. A caller reaching `SignRound1/2` on `t` cosigners could sign any message, so `peer_allowlist` must exclude the driver, and the 34-byte digest check is repeated in `Node::sign_round2`. We want the allowlist and CN-matching logic reviewed, including behavior under misconfiguration. |
| **Signing policy enforcement point (DS-C2, batch C focus)** | In rc.2 the approval gate, signing journal and signing rate limit run only in the driver JVM; the cosigners sign any well-formed request from an allowed caller. A holder of a driver certificate, or one compromised cosigner acting as leader, can therefore obtain a signature on any digest. Batch C moves enforcement to the cosigners: a driver-signed intent carrying the approval proof, verified by every signing cosigner, with per-node approval verification, journal and rate limit. We want the whole path reviewed: the intent format and its domain separation, what it binds (key, digest, approvals, time, nonce, epoch), replay across nodes and restarts, how a node decides an intent is authentic when the leader is hostile, what a compromised driver key and what `t-1` compromised cosigners can still sign, and key-id and prefix handling in the policy match. |
| **Compromised driver host** | An attacker on the Canton host holds the driver's client certificate. Rc.2 bound (known gap, DS-C2): it can request signatures, and the approval gate and journal run on the same host, so they can be bypassed by not using the driver; `Decrypt` is rate-limited on the cosigner, per node. After batch C we claim the cosigners also enforce approvals, journal and rate limit on signing (previous row). It must not reach key material or nonce state. |
| **Approval bypass** | M-of-N Ed25519 approval over a per-request random id; each approver counted once; fail-closed on timeout; the approver CLI recomputes the request id from what it displays. It covers `sign`, deliberately not `Decrypt`. Approval is over key and opaque digest only, not transaction content (Canton does not pass more). In rc.2 it is enforced in the driver only; batch C enforces it on the cosigners (row above). |
| **Seed-to-scalar trap (split ceremony)** | `SigningKey::deserialize` takes a scalar but Canton exports an RFC 8032 seed. A wrong conversion signs under a different key. We assert group key == Canton public key before any write; we want the conversion, the assertion, dealer memory handling, and key-destruction steps reviewed. |
| **Carrying protocol keys (B6)** | Carrying a node's protocol signing and ECIES encryption keys into the cluster is a discouraged path (fresh keys are the default); it depends on the dealer's usage guard (`--expect-usage`) refusing a key of the wrong usage, and on `verify-hosted` proving what the cluster serves. We want that guard and the verification reviewed for ways to carry the wrong key, or to leave a plaintext copy behind unnoticed. In rc.2; runbook in `migration.md` section 8. |
| **Share delivery (split ceremony)** | Two directions. *Forged requests* (an attacker substituting recipient keys gets real shares): requests are signed by the node's mTLS key and verified to the cluster CA with a CN → identifier rule, backed by a witnessed SAS; we want the X.509 path verification (`request_auth.rs`, aws-lc-rs over x509-parser, no webpki), the identity rule and the canonical encoding reviewed. *Forged bundles*: sealing to a public key gives confidentiality, not sender authentication; we rely on the install-time checks (expected fingerprint, VSS, package interpolation, own verifying share) and on `verify-key`'s cross-node digest comparison and every-quorum signing to make a forged or mixed bundle fail. Also: the AAD binding, recipient-secret lifetime and deletion, the operator role's reach (`CeremonySignTest`), and the reserved-id / no-clobber install races. |
| **Rollback / stale state** | In rc.2, restoring a stale backup can resurrect a deleted hosted key (documented hazard, `disaster-recovery.md` section 3c); anti-entropy treats a missing key as something to repair. For FROST keys: round-1 nonces live only in RAM under a fresh random session id, and the on-disk single-use markers are keyed by that id (`nonce_store.rs`), so restoring or losing an old nonce store cannot cause nonce reuse. A node restored from a pre-refresh backup holds a stale share; the leader's aggregation verifies every signature share and attributes a bad one (`session.rs`), so it cannot produce a wrong signature, but rc.2 has **no explicit epoch or version check** that keeps such a node from taking part (the `refresh_count` in a share's provenance is informational and exists only for dealt keys). Batch C adds epochs (DS-H1, above; also DS-M1); please check whether they close replay of an old sealed share or backup after a refresh, or whether it needs a further control. Batch C also adds tombstones for hosted keys (DS-M2), aimed at the resurrection hazard: we want the tombstone and anti-entropy interaction reviewed. |
| **Hosted-key wrapping and replication** | Per-recipient wrap to the recipient's X25519 distribution key: its seed sits in that node's own seal bundle and peers' public keys are pinned in config (derived from the shared master only on a legacy cluster); AAD binds cluster id, key id, spec and recipient; replication never touches FROST shares (stated invariant); conflicting commitments for one id are a hard error, never auto-reconciled. |
| **Key-id handling** | Cosigners read the first `frost-` / `rutli-` tag in an id and create hosted keys only under `rutli-` ids (rc.6); otherwise ids are opaque strings. The driver derives them deterministically from Canton key names and applies `frost.key-prefix`. On a shared cluster a prefix is a namespace, not an authorization boundary: any driver cert can address any id unless `signer_acl` restricts it. Since rc.3 a DKG for an id that every node already holds from a DKG returns the existing key (so that a retry succeeds), so two participants with the same prefix end up on the same keys without an error. Look for prefix collisions, routing confusion between `frost-` / `rutli-` / delegate, and approval rules that match on a prefix that omits `key-prefix`. |
| **Audit log and journal integrity** | Hash-chained, fsynced write-ahead audit log; fails closed if a successful operation cannot be logged. The signing journal detects replays but cannot see height or round. |
| **Hosted-key side channels and exposure** | RSA decrypt performs full OAEP (no raw `c^d mod N` oracle) on `aws-lc-rs`, avoiding the pure-Rust `rsa` crate (RUSTSEC-2023-0071). Please check the cosigner-side error and timing behavior of `Decrypt`. |
| **Operational procedure** | Are the key ceremony, DR and migration runbooks sound? In particular the destruction of the whole key after a split, and the exposure of plaintext keys in old database backups. |

Known and accepted limits (so you do not spend time on them): the namespace key is non-rotatable;
an imported (migrated) key is weaker than a DKG key because it once existed whole; hosted keys have
no forward secrecy; seal-secret protection is software, not HSM or enclave; one Kubernetes cluster is one trust domain (an actor with enough control of the cluster is inside it; the mainnet topology is decided later); no HPKE layer is added on top of mTLS between cosigners, so confidentiality of ceremony traffic depends on mTLS being end to end (no TLS-terminating mesh).

## 5. Engagement

| Item | Request |
|---|---|
| Start | **After our funding is confirmed**, expected December 2026 to January 2027. Give us your earliest slots from mid-December and the notice you need; the project's 1.0 date follows the audit. |
| Duration | Propose it for the scope in section 2. Our guess is 3-4 weeks; if you quote 2-3, tell us what that covers and what it leaves out. |
| Code freeze | `v0.5.0`, planned for mid-December 2026: `v0.4.0` (the split ceremony, the ECIES hosted keys, milestone B6 and remediation batches A to C, section 1.1) plus hardening from our November pre-audit review. We will give you the commit hash on the day; only audit fixes land afterwards. |
| Our availability | One maintainer engineer, available during the engagement for questions. No feature work lands in the audited surface after the freeze. Walkthrough on request. |
| Deliverables | Written report with findings and severity ratings; per-finding recommendations; executive summary suitable for publication. |
| Verification of internal fixes | Verifying the internal-review fixes (rc.2 and batch C, section 1.1) is part of the engagement; please show it and the batch C re-review as separate line items. |
| Phase 2 | A second, smaller review before 1.0 of the features in section 2.2, by the same team, scheduled when they are code-complete. Quote it separately. |
| Retest | Verification of our fixes against your findings is included in the quote. State how it is scheduled and whether there is a time or finding cap. |
| Publication | The project is open source, and we expect the final report to be public (after fixes). Please state your publication policy and any embargo or redaction terms. |

## 6. What we ask in your reply

1. Your earliest start dates from mid-December 2026, and the notice you need once we confirm.
2. Proposed duration and staffing (number of reviewers, seniority, person-weeks).
3. Price, and whether fixed-fee or time-and-materials; payment terms and what changes the price.
4. Your track record with threshold-signature, MPC or FROST audits (named reports, if public).
5. Retest terms: scope, timing, cost.
6. Publication terms: whether you publish, our ability to publish, embargo and redaction handling.
7. The weight of the ECIES hosted keys (section 2.1), of milestone B6 and of the batch C re-review (section 1.1: DKG/refresh confidentiality, cosigner-side signing policy) as separate line items in your quote, if you can show them.
8. Anything in the public internal findings list you want discussed before quoting.
9. Any information you need from us before quoting (access, build instructions, a call).
10. An estimate for phase 2 (section 2.2) as its own line item, and how much notice you need to schedule it.

## 7. Materials we provide

- **Repository:** `https://github.com/Stakecraft/rutli` (public). Tag `v0.4.0` (2026-11-14, commit `ebab88b`) is the current pre-read; the release candidates are superseded. Tag `v0.5.0` will be cut at code freeze.
- **Design and operator docs** (relative to the repository root):
  - [README.md](../README.md), [SECURITY.md](../SECURITY.md), [CHANGELOG.md](../CHANGELOG.md)
  - [docs/audit-prep.md](audit-prep.md): engagement brief and evidence index
  - [docs/architecture.md](architecture.md), [docs/phase-2-frost.md](phase-2-frost.md)
  - [docs/hosted-keys.md](hosted-keys.md), [docs/hosted-keys-design.md](hosted-keys-design.md)
  - [docs/wire-contract.md](wire-contract.md): exactly what Canton sends the driver
  - [docs/approval-quorum.md](approval-quorum.md), [docs/key-ceremony.md](key-ceremony.md)
  - [docs/disaster-recovery.md](disaster-recovery.md), [docs/key-rotation.md](key-rotation.md)
  - [docs/roadmap-migration.md](roadmap-migration.md): split ceremony (B2) design and risks, milestone status
  - [docs/migration.md](migration.md): pilot migration runbook, exercised in the 2026-10-14 DevNet rehearsal
  - [docs/split-ceremony.md](split-ceremony.md): split ceremony runbook, records and destruction
  - [docs/testnet-soak.md](testnet-soak.md), [docs/soak-2026-10-devnet.md](soak-2026-10-devnet.md)
  - [docs/runbook-rc2-soak-rollout.md](runbook-rc2-soak-rollout.md), [docs/runbook-per-node-seal.md](runbook-per-node-seal.md): the rc.2 upgrade and the per-node seal migration (DS-C3)
  - [docs/roadmap.md](roadmap.md): the two migration flows and the milestone status
- **Tests and CI:** `cd frost && cargo test && cargo clippy --all-targets -- -D warnings`;
  `sbt driver/test`; TLS compose smoke (`scripts/ci-frost-tls-smoke.sh`); the driver passes the
  upstream Canton KMS driver conformance suite.
- **Internal security review:** the public findings list `docs/security/internal-review-2026-10.md` (two independent reviews on 2026-10-16 plus the batch C review) and [docs/security/threat-model.md](security/threat-model.md); the batch C design notes on request (section 1.1).
- **Environment:** an evidence pack from our DevNet soak (3 cosigners backing a Splice DevNet
  validator, cosigners on rc.6 since 2026-10-28 and on 0.4.0 since 2026-11-14): the soak log, the B0, B4 and B8 runbooks and their evidence (driver audit logs, hashes,
  timings), and dashboard exports; a live demo over video call on request. We do not grant access
  to the cluster itself (it is shared with other DevNet validators). The DevNet B4 cutover rehearsal
  (an existing JCE validator moved into the cluster with its namespace and party IDs unchanged) ran
  green on 2026-10-14; the soak log is [docs/soak-2026-10-devnet.md](soak-2026-10-devnet.md).
- **Build prerequisites:** JDK 17, sbt, Rust, Docker, Canton 3.6.1 release (KMS API jars are not on
  Maven Central; `scripts/publish-canton-deps.sh` handles it). The audited commit is built and
  tested against Canton **v3.6.1**: `build.sbt` and the CI `CANTON_TAG`, the upstream driver
  conformance suite, the ECIES end-to-end script (`scripts/e2e-ecies-hosted.sh`, a live 3.6.1
  participant), and the DevNet soak and B4 rehearsal (Splice 0.9.0, Canton 3.6.1). The earlier
  end-to-end runs in the docs (July and August 2026) were on Canton 3.5.6; the KMS driver SPI is
  byte-identical between 3.5.6 and 3.6.1 (`build.sbt`), but we do not claim 3.5.6 for the audited
  commit.

## 8. Contact

Vasily Istomin (commercial) and Alex Novacovschi, CTO (technical): business@stakecraft.com

Please send questions and the quote to the address above. Vulnerabilities found during the audit that
you consider urgent can also go through the private channel in [SECURITY.md](../SECURITY.md).
