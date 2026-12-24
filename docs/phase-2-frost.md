# Phase 2 — FROST-ed25519 MPC backend

> **Status:** protocol core **and** cosigner daemon implemented and tested.
> - `frost/core` (`rutli-frost-core`): DKG, two-round signing, crash-safe single-use nonce store.
>   5 e2e tests — 2-of-3 DKG signs Canton's 34-byte payload into a 64-byte signature that
>   `ed25519-dalek`'s **strict** verifier accepts; nonce reuse refused across restarts;
>   below-threshold quorums cannot sign.
> - `frost/cosigner` (`rutli-cosigner`): gRPC `Signer` (client) + `Peer` (mesh) services, DKG/sign
>   orchestration, JSON keystore, config. 3 cluster tests — DKG across 3 nodes, threshold sign,
>   **survives a downed cosigner**, shares persist across reload. Runnable via `deploy/frost`
>   (Docker compose, 2-of-3).
>
> - `driver` `FrostBackend` (Scala): composite backend routing the Ed25519 keys (namespace,
>   protocol signing, sequencer auth) to the cluster over gRPC (checked-in grpc-java stubs from the shared proto) and delegating every other
>   key to the HSM/software backend — and, with `frost.hosted-keys = true`, routing
>   `rutli-`-prefixed ids to the cluster too so the delegate can be dropped entirely
>   (`delegate = "none"`; *Cluster-hosted keys*, below). **Live e2e verified** (`FrostBackendIT`,
>   gated on `RUTLI_FROST_ENDPOINT`): against a real 3-node cluster it runs DKG for the namespace
>   key, threshold-signs a Canton 34-byte payload, and the **stock JDK Ed25519 verifier accepts** the
>   64-byte signature; non-Ed25519 keys fall through to the delegate. Config: `backend = "frost"`
>   + `frost { endpoints, delegate }` (plural — the full roster, for failover; see
>   `deploy/devnet/canton-frost.conf`).
>
> - **Canton ↔ FROST end-to-end: PASSED (2026-07-03).** A real Canton 3.5.6 participant booted with
>   `backend = "frost"` (`deploy/devnet/canton-frost.conf`): all three Ed25519 node keys (namespace,
>   sequencer-auth, signing) were born via cluster DKG, the identity topology transactions were
>   threshold-signed by the 2-of-3 quorum (`sign … inBytes=34 sigBytes=64 outcome=ok`), Canton's
>   verifier accepted them and the node reached `initialized`. Shares on disk per node; only the
>   signing quorum burned nonces. The participant's identity is the fingerprint of a key that never
>   exists whole anywhere.
>
> - **Mutual TLS: done.** Both hops (cosigner↔cosigner mesh, driver→cluster) authenticate with
>   mTLS against one cluster CA. Verified live: a 3-node mTLS cluster + driver runs DKG (over the
>   TLS mesh) and threshold-signs, 3/3; a plaintext client is refused at the handshake. Certs via
>   `scripts/gen-frost-certs.sh`; configs in `deploy/frost/config-tls`.
>
> - **Availability: driver-side failover (done).** The driver is configured with the full cosigner
>   roster (`frost.endpoints`) and fails over across them — any live cosigner leads a request.
>   Operations safe to re-issue through another leader (sign, group/public key, key info, decrypt,
>   symmetric crypto) skip a node that is unreachable (`UNAVAILABLE`/`DEADLINE_EXCEEDED`) **or**
>   that answers but cannot do its job (`INTERNAL`/`UNKNOWN`, e.g. an unreadable key store);
>   writes (hosted `GenerateKey`, `DeleteKey`) fail over only when the node is down, and DKG only
>   on a refused connection. Any other status is a real application answer and is never masked.
>   Each hop is logged at WARN and recorded in the operation's own audit entry
>   (`failover=<from>→<to> reason=<CODE>`), and the last cosigner that served leads the next
>   request, so a sick node costs one failed attempt, not one per call. Verified: signing succeeds
>   with a dead endpoint prepended to the roster. (Leader-side `INTERNAL` was added after the
>   2026-10-07 DevNet soak, where cosigner-0's unreadable key store turned every sign into
>   `INTERNAL` while cosigners 1 and 2 were healthy — one sick node was a total signing outage.)
>
> **On Raft:** we deliberately did **not** add a Raft/consensus layer. FROST signing sessions are
> independent (keyed by session id), shares are write-once at DKG then read-only, and the nonce
> store is per-node crash-safe — there is no replicated log to keep consistent, so "elect one
> leader" buys nothing here. Client-side failover fully closes the single-leader availability gap.
> A real consensus layer would only be warranted later if the cluster must self-manage membership or
> coordinate proactive refresh without an external trigger; revisit then, not before.
>
> - **Share sealing (software, done):** shares stored as AES-256-GCM envelopes under a per-node
>   key. Since 0.4.0-rc.2 each node reads its own **seal bundle** file (`share_seal.secret_file`:
>   that node's DEK and hosted-key distribution seed only; `rutli-cosigner seal new-node` /
>   `seal split-legacy`), with peers' distribution keys pinned in config. The legacy shared master
>   (`share_seal.secret_env`, per-node keys via HKDF) still works but lets whoever reads it derive
>   every node's key (audit C3; docs/runbook-per-node-seal.md). Closes the at-rest exposure while the node's seal bundle is not also obtained;
>   enclave/HSM sealing (which also protects share memory during signing) plugs into the same seam.
>
> - **Proactive share refresh (done):** `Signer.Refresh` RPC / `rutli-cosigner refresh` — dealer-free
>   DKG-style re-randomization of all shares, group key (and node identity) unchanged, verified by
>   every node before persisting. Shares of different epochs do not combine (tested), so a share stolen before a refresh
>   no longer adds to one stolen after it. It erases nothing: old copies, and the sealing keys that
>   open them, stay usable by t shares of one epoch (key-material-handling.md).
>
> - **Cluster-hosted keys, v1 (done, both sides):** the cluster also holds the **non-FROST**
>   material Canton needs — RSA-2048-OAEP-SHA256 encryption keypairs and AES-256-GCM symmetric
>   keys — so a participant can run with no HSM and no local key state; the driver-side `rutli-`
>   routing and `delegate = "none"` shipped in the same release. These are **replicated whole keys,
>   not threshold shares**; the namespace key remains true 2-of-3 FROST and is untouched. 9 cluster
>   tests: replicate-and-decrypt on every node, read-repair, anti-entropy push, under-quorum
>   rollback, restart survival, and FROST/hosted non-interference. **Verified end to end
>   (2026-08-28)** on a Canton 3.5.6 participant with no local key state
>   (`deploy/devnet/canton-hosted.conf`): three Ed25519 keys born by cluster DKG and
>   threshold-signed, plus an RSA-2048 encryption key generated in the cluster and replicated to all
>   three cosigners on disk. See *Cluster-hosted keys* below.
>
> Remaining for Phase 2 hardening: enclave/HSM sealing ("MPC-of-HSM") per the production-readiness
> list. The DR runbook shipped — [`disaster-recovery.md`](disaster-recovery.md).

The differentiator: the Canton **namespace / identity key** — the one whose compromise is
catastrophic and irreversible — is never held whole by any machine. A `t`-of-`n` cluster produces
standard Ed25519 signatures via FROST (RFC 9591). This is the "Horcrux for Canton" core.

> Prereq: Phase 1 `HsmBackend` ships first (HSM-first sequencing). Phase 2 slots a `FrostBackend`
> in behind the same `KmsBackend` seam — no change to the Canton-facing driver. Threshold
> *decryption* remains out of scope (see architecture.md); encryption keys either stay on the HSM or,
> since cluster-hosted keys v1, live in the cluster as replicated whole keys — which is a
> durability and relocation property, not a threshold one. See *Cluster-hosted keys* below.

## What the wire contract fixes for us

From `docs/wire-contract.md` (captured live):
- `sign` receives a **34-byte** payload (`0x1220 ‖ sha256(tx)`), returns a **64-byte** raw
  `R‖S` Ed25519 signature. Small, fixed-size — no streaming, trivial to ship through MPC rounds.
- Plain Ed25519 over those 34 bytes (not Ed25519ph). FROST's message = the 34-byte digest.
- Low frequency (bootstrap + topology changes). Multi-second round latency is acceptable.
- `getPublicKey` must return the group public key as 44-byte Ed25519 SPKI — the DKG output,
  encoded once at key-generation time.

## Crypto core

- **Library:** Zcash Foundation `frost-ed25519` (RFC 9591, MIT/Apache, assessed by NCC Group, public
  report Oct 2023 on v0.6.0; 0.4.x pins 2.2.0, 0.5.0 pins 3.0.0). Emits canonical RFC 8032 signatures — format-identical to single-signer Ed25519
  (not value-identical: the FROST nonce is random, RFC 8032's is derived from the message), which is
  exactly what Phase 0 proved Canton accepts.
- **Rust**, because the audited FROST implementations are Rust. The `FrostBackend` (Scala, in the
  driver) is a thin gRPC/mTLS client to the cluster; all FROST math lives in the Rust signer.
- **Key generation: DKG for new nodes; trusted-dealer split only to migrate.** Keys for a new node
  are born in the cluster via distributed key generation — the whole private key never exists
  anywhere. Canton 3.5+ does allow moving an existing node onto a KMS under the same identity
  (export keys, new participant, register by KMS id), so an existing namespace key can be split
  into shares by an offline dealer, as Horcrux does for Cosmos keys. That path ships in v0.4.0
  ([split-ceremony.md](split-ceremony.md), milestone B2 of
  [roadmap-migration.md](roadmap-migration.md)) and is weaker than DKG: the key existed whole on
  the old node and in its backups before the split.

## Topology

```
RutliDriver (JVM)  ──FrostBackend──►  gRPC/mTLS  ──►  Cosigner cluster (Rust, n nodes)
                                                          ├─ cosigner 1  (share 1)   region/acct A
                                                          ├─ cosigner 2  (share 2)   region/acct B
                                                          └─ cosigner 3  (share 3)   region/acct C
                                                             share i : distinct, never copied
                                                             hosted  : full replica on every node
```

- `n` cosigners, threshold `t` (e.g. 2-of-3). Each holds one FROST share, each on a separate
  host / cloud account / region — all within the node operator's organisation (self-custody), each
  administered by different people (go-live gate, `docs/audit-prep.md`).
- Each share ideally sealed in an enclave/HSM ("MPC-of-HSM"): breach needs `t` enclaves.
- A node's keystore may also hold **cluster-hosted keys** (ECIES P-256 and RSA encryption, AES
  symmetric), which are
  whole keys replicated to *every* node rather than split across them. The two kinds of material
  share a directory and a sealing key but nothing else — see *Cluster-hosted keys* below, and in
  particular the rule that replication never touches a FROST share.

## Coordination — cluster-side leader election (Horcrux-style)

The `FrostBackend` is a **dumb client**: it submits `{keyId, digest}` and awaits a 64-byte
signature. Round orchestration lives *inside* the cluster:

1. The node the driver contacts is the leader for that request (static leader; the driver fails over
   to another cosigner if it's unreachable, answers any status except `PERMISSION_DENIED`,
   `UNAUTHENTICATED`, `RESOURCE_EXHAUSTED` and `INVALID_ARGUMENT` (those four are returned to Canton
   at once), or returns a signature that does not verify against the pinned group key — a fresh session there
   with fresh nonces, the abandoned one's nonces burnt by `AbortSign`/TTL — no Raft, see the note
   above). The leader drives the session.
2. **Round 1 (commit):** leader collects nonce commitments `(Dᵢ, Eᵢ)` from ≥ `t` cosigners.
3. **Round 2 (sign):** leader sends the digest + commitment set; each cosigner returns a signature
   share `zᵢ`.
4. Leader aggregates → single `(R, s)` → returns to the client.

Why cluster-side, not a driver-side coordinator:
- Keeps nonce-session state and round logic out of the Canton JVM (which restarts independently).
- The client (and thus a compromised Canton host) never touches key material or nonce state — it
  can stall signing, never forge.
- The cluster is independently testable and deployable, exactly like Horcrux's cosigner set.

## Who can call which API

mTLS proves *cluster membership*, not *role*: every cosigner cert **and the driver cert** are signed
by the same cluster CA. Two separate allowlists carry the role separation, and **both are required
when `tls` is enabled** — the daemon refuses to start without them (non-empty lists). Plaintext dev
may omit both.

- **`signer_allowlist`** — who may call the client-facing Signer RPCs (`Dkg`/`Sign`/`Refresh`/
  `GroupKey`). Typically just the driver's CN (`"driver"` from `gen-frost-certs.sh`). `Health` stays
  open (no allowlist) for liveness/readiness checks; it answers `ok=false` (`NOT_SERVING: …`) while
  this node's key store fails its readability probe, and such a node also answers `UNAVAILABLE` to
  the store-touching Signer RPCs and refuses to join other leaders' quorums and ceremonies, so the
  driver and the other leaders work around it.
- **`peer_allowlist`** — who may call the mesh Peer RPCs. The **cosigner CNs only**; the driver must
  *not* be listed.

Two optional roles cannot sign arbitrary messages: `operator_allowlist` (`KeyStatus`, `HostedKeyStatus` and
`CeremonySignTest`, for `verify-key` / `verify-hosted`) and `refresh_allowlist` (`Refresh` and
`KeyStatus`, for the refresh job). The signer role keeps `Refresh` only while
`signing_policy.signer_may_refresh` is on ([approval-quorum.md](approval-quorum.md)).

Why the second one is load-bearing: the Peer API is the raw FROST protocol, below every policy check.
A caller that reaches `SignRound1`/`SignRound2` on `threshold` cosigners can assemble a signature
over **any** message, bypassing the leader, the 34-byte Canton-digest guard, the ceremony fence and
the driver's signing journal. Transport mTLS alone does not stop that, because the driver's cert
satisfies it. As defense in depth the digest-length check is also enforced in `Node::sign_round2`
(the function behind the Peer RPC), so the mesh path fails closed even with a misconfigured
allowlist. The TLS example configs, the k8s ConfigMap and the Helm chart set both lists (Helm derives
`peer_allowlist` as `cosigner1..N` when unset).

## Ceremony safety (DKG / refresh)

DKG and refresh rewrite a key's shares, so they must never overlap or clobber a live key:

- **DKG never overwrites a provisioned key.** The fence and part 1 refuse a DKG if the key already
  exists (`KeyExists`) — an accidental re-DKG (a failover retry, an ops mistake) would otherwise generate a
  brand-new key and **destroy the non-rotatable namespace key**. Since 0.4.0-rc.3 the leader answers
  a DKG for a key every node already holds from a DKG with that key
  ([ceremonies.md](ceremonies.md#idempotent-dkg)).
- **One ceremony per key at a time.** Each node holds a per-key ceremony guard: a second DKG or
  refresh for the same key (a different ceremony id) is refused (`CeremonyInProgress`) until the
  first releases at part 3, or its guard is orphaned (a leader that died mid-ceremony: 60 s for a
  fence never followed by part 1, 15 min once part 1 ran; re-fencing under the same id never extends
  it — see `docs/ceremonies.md`, "Guard timeouts"). This prevents two overlapping ceremonies from leaving nodes with shares on
  *different* sharing polynomials — which share the group key but cannot sign together (split-brain).
- **The driver never auto-retries DKG.** `FrostBackend` fails a DKG over to another endpoint only on
  a connection-level `UNAVAILABLE`, never on `DEADLINE_EXCEEDED` — a slow-but-succeeding ceremony
  must not be run a second time against a different leader — and never on a leader-side
  `INTERNAL`/`UNKNOWN`, which may have struck mid-ceremony (signing does fail over on those).

- **A superseded ceremony cannot persist.** The guard has an orphan timeout (a leader that dies
  mid-ceremony is preempted after it). To close the window between preempting the old guard and
  clearing its session, every `part2`/`part3` re-checks that the calling ceremony still owns the
  key's guard; a superseded one is refused (`CeremonySuperseded`) and never writes — this is the
  load-bearing safety for refresh, which would otherwise split/clobber shares.
- **Signing is not fenced by a ceremony (since 0.4.0-rc.4).** Before any DKG/refresh crypto the
  leader takes the per-key guard on **every** peer (`CeremonyFence`), which serializes ceremonies.
  It no longer refuses signs. Up to rc.3 it did, together with a reverse fence over in-flight sign
  nonces (`SignInProgress`), a leftover of ceremony protocol 1, where part 3 overwrote the live
  share. Under protocol 2, part 3 only stages and the live share changes at commit, after the guard
  is released. A sign already past round 1 when a refresh commits fails cleanly at round 2 (its
  nonces went with the old cosigner) and is retried: never a silent bad signature, never a reused
  nonce (`docs/ceremonies.md`, "Signing during a ceremony").

Concurrent ceremonies therefore fail closed (refused, retry later), never corrupt. Ordinary
signing is otherwise independent — each signature uses a fresh session id.

## The one dangerous failure mode: nonce reuse

Reusing a round-1 nonce commitment across two different messages **leaks the share's secret**. This
is *the* FROST footgun. Mitigations, all mandatory:
- Per-session fresh nonces from a CSPRNG; never derive deterministically from the key+message.
- Persist a nonce-session record **before** releasing a signature share; refuse to reuse a
  committed nonce even across process restarts (crash-safe single-use).
- Refuse a duplicate `round1` for a session id that is still in flight — overwriting live nonces
  would strand the first set and invites replay confusion; the leader must use a fresh id per attempt.
- Free in-flight nonces promptly: when a signature gives up (round-2 failure, or too few cosigners
  answered round 1) the leader best-effort tells each quorum member to abort the session, so a
  give-up doesn't pin round-1 nonces in RAM until the pending-TTL sweep. The per-session TTL remains
  the backstop if the abort can't be delivered.
- Enforce canonical encoding of the group public key and `R` at the boundary.
- Lean on the audited ZF crate's nonce API rather than hand-rolling.

**Nonce markers are pruned after 15 minutes (audit L4).** Every round 2 writes one small fsynced
marker file under `data_dir/keys/<key>.nonces/`. A marker only matters while some in-flight
round-1 nonces for its session could still sign, and round 2 refuses any session older than the
5-minute pending TTL; so each node removes markers older than three times that
(`MARKER_RETENTION`), at startup and every 10 minutes, at most 10 000 per pass, with one directory
fsync per pass (`rutli_nonce_markers_pruned_total`, gauge `rutli_nonce_markers`). The full argument
is on `NonceStore::prune_older_than`; in short, nonces live only in RAM and are used at most once
regardless, and a session id seen again after its marker is gone only ever gets *fresh* nonces. The
first prune leaves `.signed` in the key's marker directory so `discard-partial-key` still knows the
key signed there. The marker count is now bounded by the sign rate over 15 minutes; the operator
role's `CeremonySignTest` stays rate-limited per key (`ceremony_sign_test_rate_limit_per_min`,
default 10/min per leading node; metric `rutli_ceremony_sign_test_rate_limited_total`), and every
cosigner rate-limits signing per key (`signing_policy.sign_rate_limit_per_min` / `_per_day`,
audit C2; [approval-quorum.md](approval-quorum.md)). Markers never protected
against a memory snapshot of a running cosigner being cloned (audit L7): each clone holds its own
copy of the in-flight nonces, and with a snapshotted volume its own markers — never snapshot or
live-migrate a running cosigner.

## Cluster-hosted keys (non-FROST material in the same cluster)

The cluster also holds the key material FROST cannot produce: **RSA-2048-OAEP-SHA256** encryption
keypairs and **AES-256-GCM** symmetric keys, and since 0.4.0-rc.1 **EC P-256 (ECIES)** encryption
keys (*Where this goes next*, below). Before this, those keys were delegated to an HSM
(PKCS#11) or to the software backend, which kept them in JVM heap on the participant host — the
arrangement behind the 2026-08-12 DevNet incident, where a Splice 0.6.11→0.7.0 upgrade restarted the
participant, the heap-only RSA encryption key was gone, peers kept encrypting to the still-published
public key, and the resulting `KmsDecryptError` disconnected the node from the synchronizer. The key
was unrecoverable. Full rationale and the crate survey behind it:
[hosted-keys-design.md](hosted-keys-design.md).

**These are replicated whole keys, not threshold shares.** One cosigner generates the key, it is
replicated to the others, sealed at rest on each, and any node can serve a decrypt. There is no MPC
in that path and nothing here should be read as claiming otherwise. Threshold RSA is not a later
phase but permanently out of scope: no Rust implementation of threshold RSA decryption exists, and
[RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) (Marvin timing
side-channel, private-key recovery by a *network* attacker) is still unpatched in the pure-Rust
`rsa` crate — which is why the OAEP decrypt runs on `aws-lc-rs` instead.

So one cluster now holds two classes of material with deliberately different properties:

| | FROST namespace key | cluster-hosted keys |
|---|---|---|
| Scheme | 2-of-3 threshold Ed25519 (RFC 9591) | whole key, one replica per node |
| Whole key exists | **never, anywhere** | on every node, sealed |
| One cosigner compromised yields | nothing usable | that key |
| Canton can rotate it | **no** | yes, under the namespace key |
| Replicated / anti-entropy | **never** | yes |

**The security tier matches the recoverability tier.** The one key Canton *cannot* rotate stays in
real threshold MPC; the keys that get only replication are exactly the ones Canton *can* rotate
under that namespace key. The win is **relocation, not a threshold property** — key material moves
off the busy, internet-adjacent participant host onto three hardened, single-purpose, allowlisted
nodes. The cost, which must not be buried: Canton's encryption keys protect per-view session keys,
so an attacker who extracts one gains **retrospective** read access to any recorded traffic
encrypted to it. Rotation fixes the future, not the past; there is no forward secrecy here.

### The invariant: replication covers hosted keys only

**A FROST share is never listed, fetched, pushed or copied between nodes.** This is the
load-bearing rule of the whole feature, and it is enforced in code rather than by convention
because violating it fails *silently*. Two nodes holding the same share means the cluster no longer
has `n` distinct points on the sharing polynomial: a "2-of-3" quorum drawn from those two nodes is
really 1-of-3, one compromised host is enough to sign, and nothing about the resulting signature
looks wrong. Threshold security would be gone with no error and no alert — which is why this
invariant gets a hard boundary rather than a code comment.

Where it is enforced:

- `KeyStore::list_hosted` walks the key directory and returns hosted records only; FROST files are
  skipped. Every replication path — `Peer.ListKeys`, the anti-entropy sweep, read-repair — is built
  on that inventory, so a share has no way to enter one.
- The typed loads refuse the wrong kind in both directions: `load_hosted` on a share errors, and
  the FROST `load` on a hosted key errors. `Peer.FetchKey` and `Peer.ReplicateKey` go exclusively
  through the hosted path.
- `hosted_delete` re-reads the record before removing anything, so a `DeleteKey` naming the
  namespace key is refused rather than destroying a non-rotatable identity.
- An unreadable key file is logged at `error`, counted in `rutli_unreadable_key_files_total`, and
  **skipped** from the listing — not fatal to it. Failing the whole inventory (the first
  implementation) would stop anti-entropy for every *healthy* key too, turning one damaged file into
  a cluster-wide halt of self-healing. Skipping is safe because absence from a listing never causes
  a delete — peers only push keys a listing lacks — and a push onto an unreadable local file still
  fails closed in `hosted_store` rather than overwriting it. The counter is the compensating signal:
  a non-zero value means that key is neither pushed nor pulled until an operator resolves it.

Covered end-to-end by `hosted_keys_and_frost_shares_do_not_interfere`: DKG and hosted generation run
side by side in one keystore, threshold signing still verifies against the group key, the hosted
inventory contains only the hosted key, and the namespace key is neither loadable nor deletable
through the hosted API.

### One keystore, two record kinds

Hosted keys live in the **same** `data_dir/keys/` directory as FROST shares, one sealed file per
key, written through the same atomic path (tmp → fsync → rename → fsync dir). The sealed envelope's
plaintext is a tagged union: hosted records carry `"kind": "hosted"`, FROST shares carry no tag, so
files written before this feature existed parse unchanged.

Sharing the directory is deliberate, not incidental: `rutli-cosigner backup` / `restore` already
operate on it, so hosted keys are covered by the existing DR tooling for free. A sibling directory
would have been silently skipped by backup — the exact failure class the incident was about.

One honest limit: **delete does not claim secure erasure.** On copy-on-write filesystems,
wear-levelled SSDs and snapshotted volumes, removing a file does not destroy the bytes. Deleting
replaces the key with a tombstone that keeps the material sealed for
`hosted_keys.delete_grace_secs` (default 7 days, for `hosted-undelete`), then drops it; real
destruction means rotating the seal key (`seal rotate-dek`, `keyfile migrate`, `seal
drop-previous`) and destroying the old one, so that every old sealed blob — including the ones sitting in
backups — becomes undecryptable once every copy of the old DEK is destroyed (and, after a delete,
once the grace period is over: rotate after it, not during it).

### Replication wrapping, and why mTLS alone was judged insufficient

Replicating a hosted key means moving a *whole private key* across the mesh, a materially different
exposure from the FROST round packages that normally travel there. Transport mTLS does not cover it:

- A service-mesh sidecar (Istio, Linkerd) terminating TLS on the pod's behalf would see the
  plaintext private key. That is an ordinary, unremarkable Kubernetes deployment, not an exotic
  attack.
- The cluster CA also signs the **driver's** certificate, and certificates before 0.4.0-rc.2 carry
  the same shared `rutli-cosigner` SAN. As *Who can call which API* above puts it, the transport
  proved cluster membership, not identity. Since rc.2 each peer is dialled under its own name
  (`cosigner<id>`) and a mesh caller is identified by its exact client CN (audit M3), which tells
  peer 2 from peer 3 at the transport too; the envelope below still binds material to the
  recipient underneath any TLS-terminating proxy.

Key material is therefore sealed to **one specific recipient node** underneath the TLS, HPKE-style:

```text
esk, epk  ← ephemeral X25519 keypair, fresh per envelope
cek       = HKDF-SHA256(ikm  = X25519(esk, dist_pk_j),
                        info = "rutli-keywrap-v1" ‖ epk ‖ dist_pk_j)
envelope  = AES-256-GCM(cek, nonce, material,
                        aad = "rutli-kw-v1" ‖ j ‖ len-prefixed(cluster_id, key_id, spec))
```

The AAD binding is what makes an envelope non-transplantable: it cannot be replayed to a different
node, presented under a different key id, or relabelled as a different spec. Each of those is a
decryption failure, reported opaquely — wrong recipient, tampered AAD and corrupt ciphertext are all
just "this envelope is not for you or not intact". The `cluster_id` is derived from the CA
certificate (`sha256(ca_pem)[..8]`), so envelopes cannot cross trust domains. Since the CA rotation
work it can be pinned in config (`cluster_id`), so that changing the CA file does not change it
([ca-rotation.md](ca-rotation.md)).

The recipient's static X25519 key comes from its seal secret. Under the original (now deprecated)
shared master it is **derived, never generated or stored**:

```text
dist_sk_j = HKDF-SHA256(ikm  = cluster master secret,
                        salt = "rutli-dist/node-{j}",
                        info = "x25519-v1")
```

That is the same master secret as share sealing (`share_seal.secret_env`). Deriving avoids a
first-boot ordering problem — there is no keypair to distribute before the cluster can talk — but
any node can derive any peer's distribution key. Since 0.4.0-rc.2 each node can instead read its
own seal bundle (`share_seal.secret_file`), whose `dist_seed` is that node's X25519 key and nothing
of any other node's (`seal split-legacy` writes the same seeds the master derived). Every other
peer's public key is pinned in config (`peers[].dist_public_key`, required with a bundle when
hosted keys are on). A node whose own entry carries a pin that does not match its seal keys refuses
to start (the own pin is optional; set it), so a wrong secret or a wrong mount is caught *before*
any key is generated, which is precisely the class of failure the incident belonged to.

Two details that carry more weight than they look:

- On `FetchKey` — the pull side, where a node asks a peer for material — the recipient is taken
  from the **caller's client-certificate CN**, never from the request body. Otherwise any
  allowlisted peer could ask for key material wrapped to a node of its own choosing.
- A node's **commitment** to a key is a keyed digest: SHA-256 over a domain tag, that node's
  distribution public key, the spec and the private material. Two nodes can confirm they hold the
  same key without revealing anything about it, and the value is meaningless outside the cluster.

### Write quorum, anti-entropy and conflicts

A generate is fenced cluster-wide first, reusing the per-key ceremony guard from *Ceremony safety*
above (`kind = "genkey"`), so a concurrent generate for the same id on another leader serializes
behind it instead of racing. The leader then wraps and pushes the key to every peer.

- **Write quorum defaults to 2 of 3**, matching the cluster's own fault model. Requiring all three
  would mean you cannot mint or rotate an encryption key while any node is down — strictly worse
  than the single copy an HSM gives you. Below quorum the write **rolls back** (`PurgeKey` to every
  peer) instead of leaving one lonely copy, so the id stays free for a clean retry: one node holding
  the only copy is exactly the failure this feature exists to prevent. Validated range is `1..=n`.
- 2-of-3 is only safe *with* the two repair paths, which is why they shipped together. The
  **anti-entropy sweep** (`anti_entropy_interval_secs`, default 300) pulls keys this node is missing
  and pushes keys a peer is missing — pulling heals a node restored from a stale backup, pushing
  heals an under-quorum write. **Read-repair** pulls on demand when a request lands on a lagging
  replica; without it a decrypt there would return `NOT_FOUND`, and the driver deliberately does not
  fail over on `NOT_FOUND` because it is otherwise authoritative. Read-repair is what earns that
  assumption.
- **Generate is idempotent by `key_id`.** A client retry or driver failover repairs the replicas of
  the existing key rather than minting a second key under the same name; the same id requested with
  a *different* spec is refused outright.
- Hosted keys are **create-once-immutable** — a `key_id` maps to one key forever, and Canton rotates
  by minting a new id plus a topology transaction. That removes conflict *resolution* from
  anti-entropy entirely: a key either exists or it does not. Two nodes holding **different**
  material under one id is therefore a hard error — logged at `error`, counted in
  `rutli_anti_entropy_conflicts_total`, and never auto-reconciled, because reconciling would mean
  silently destroying material some node has already committed to. Any increase in that counter is
  page-worthy.

### Configuration

```json
"hosted_keys": { "enabled": true, "write_quorum": 2, "anti_entropy_interval_secs": 300 }
```

`share_seal` is a hard prerequisite: config validation refuses `hosted_keys.enabled` without it,
because a whole private key must never sit unsealed on disk — an unsealed replica would be strictly
worse than the HSM delegate it replaces — and the seal secret is also where the distribution keys
come from. The Peer RPCs that carry key material additionally require `peer_allowlist`: with
no allowlist there is no authenticated CN to identify the recipient, and the daemon refuses rather
than guessing.

### API surface and metrics

- **Signer** (client-facing, `signer_allowlist`): `Capabilities`, `GenerateKey`, `PublicKey`,
  `KeyInfo`, `DeleteKey`, `Decrypt`, `EcdhDerive`, `SymmetricEncrypt`, `SymmetricDecrypt`, and
  `HostedKeyStatus` (also open to `operator_allowlist`). `Capabilities` lets the
  driver learn the cluster's supported specs at startup instead of hardcoding them.
- **Peer** (mesh only, `peer_allowlist`): `ReplicateKey`, `FetchKey`, `ListKeys`, `PurgeKey`,
  `NodeInfo`. The reasoning in *Who can call which API* applies unchanged and with more force here:
  these RPCs move private key material, so the driver must not be on that list.
- **Metrics:** `rutli_hosted_keys` (gauge), `rutli_hosted_key_ops_total{op,result}`,
  `rutli_anti_entropy_repairs_total`, `rutli_key_replicas` (gauge — the fewest cosigners holding any
  one hosted key, recounted after each sweep repairs what it can; this is the alert that makes a
  write quorum below `n` safe), `rutli_unreadable_key_files_total`, and
  `rutli_anti_entropy_conflicts_total` — the last one alerts on *any* increase, since it signals a
  broken invariant rather than a transient. Runbook: [`observability.md`](observability.md).

### Driver routing

On the Scala side — shipped in the same release, and exercised against a real participant —
`FrostBackend` routes by key-id prefix: `frost-` to the FROST path, `rutli-` to the cluster-hosted
path, anything else to the delegate. With `frost.hosted-keys = true` the driver can run
`delegate = "none"` — a `NoDelegateBackend` that refuses every operation and names the key id, so a
key matching neither prefix is a loud routing bug rather than silent local crypto; the driver
rejects `delegate = "none"` without `hosted-keys = true` at startup. Supported specs come from the
cluster's `Capabilities` at startup instead of a hardcoded list. There is deliberately **no
automatic fallback to the delegate on `NOT_FOUND`**: quietly serving a key from a second custodian
is how split custody starts, and it could reproduce the incident class. Endpoint failover never
triggers on `NOT_FOUND` either: reads, decrypt and symmetric crypto fail over on a node that is down
(`UNAVAILABLE` / `DEADLINE_EXCEEDED`) or a leader that answers `INTERNAL` / `UNKNOWN`; the writes
(`GenerateKey`, `DeleteKey`) only on a node that is down.

### Where this goes next

**v1.5** (shipped in 0.4.0-rc.1) adds `EcdhDerive` and hosted **EC-P256** keys — still whole keys — with the driver
completing ECIES (KDF2 → AES-128-CBC → HMAC) via BouncyCastle's own `IESEngine`, so the byte-exact
reference implementation stays in the JVM next to Canton's encryptor. **v2** (planned for release
2.0, [roadmap.md](roadmap.md)) makes that path
genuinely *threshold* via `frost-p256`: with Shamir shares `dᵢ` of `d`, each node returns `λᵢ·dᵢ·R`
and the leader sums the points — one stateless round, **no nonce state**, and therefore none of the
footgun documented above. The wire contract is identical for v1.5 and v2, so promoting a key class
from replicated to threshold is a server-side change plus a config flag, not an API migration.
**Threshold RSA: never** — see the top of this section.

## Lifecycle

- **DKG** at namespace-key creation (`generateSigningKeyPair` for the namespace key routes to the
  cluster; the driver returns a `keyId` naming the group key). The driver does not believe one
  cosigner about that key: after DKG, and at `getPublicKey`, it asks every configured endpoint for
  the group key, needs at least two identical answers and no disagreeing one (a lone endpoint, a dev
  roster, needs one), and pins the result per key id in memory; a cosigner that later answers
  differently is an error. Every threshold signature is verified (Ed25519, strict) against the pinned
  key before the driver returns it, so a wrong-key or garbage signature is withheld, not handed to
  Canton.
- **Proactive refresh:** periodically re-randomize shares, same public key — shares of different epochs
  do not combine, so an attacker needs `t` shares of one epoch. Old copies of old shares (backups,
  snapshots, free blocks) stay usable while the sealing keys that open them exist.
- **DR:** encrypted per-share backups (fast node replacement) + a cold Shamir backup held by
  custodians (last resort). Recovery = re-share from surviving shares; the full key is never
  reconstructed on a live host. This matters because the namespace key is non-rotatable and its
  loss is total. Hosted keys sit in the same directory, so the same `backup`/`restore` covers them;
  a restored-from-stale-backup node is additionally healed by anti-entropy.
- **Hosted keys** are created on demand by the driver (`GenerateKey` with a caller-supplied
  `rutli-` id), never refreshed in place, and never re-shared: rotation means a new key id plus a
  Canton topology transaction, which is available precisely because these keys sit *under* the
  namespace key.

## Interfaces to define (next steps)

1. gRPC service: `Dkg(keyName) -> {keyId, groupPublicKey}`, `Sign(keyId, digest) -> signature64`,
   `Refresh(keyId)`, `Health` — plus the cluster-hosted key RPCs listed above. mTLS with cert
   pinning between driver↔cluster and cosigner↔cosigner.
2. `FrostBackend` (Scala) implementing `KmsBackend` — maps `generateSigningKeyPair`(Ed25519) and
   `sign` to the gRPC calls; every other op (encryption, symmetric, non-Ed25519 signing) delegates
   to the co-located `HsmBackend` (composite backend, routing by key type). With cluster-hosted keys
   enabled the encryption and symmetric ops route to the cluster instead and the delegate becomes
   optional (`delegate = "none"`); see *Cluster-hosted keys* above.
3. Rust cosigner: `frost-ed25519` + tonic (gRPC) + a crash-safe nonce store, packaged as a small
   static binary + container. (No Raft — static leader + driver-side failover; see the note above.)
4. `deploy/frost/` — docker-compose bringing up `n=3, t=2` cosigners + the devnet participant, for
   an end-to-end "namespace key signed by FROST, verified by Canton" integration test.

## Acceptance criteria (Phase 2)

- DKG produces a group Ed25519 key; `getPublicKey` returns its 44-byte SPKI.
- A Canton devnet participant using `backend = "frost"` for the namespace key initializes and signs
  its identity topology; Canton's verifier accepts the FROST-produced 64-byte signatures.
- Kill any single cosigner (with `t=2, n=3`): signing still succeeds.
- Nonce-reuse guard: a forced replay of a committed nonce is refused, verified by test.
- Cluster-hosted keys: an RSA key generated on one cosigner decrypts on every other; the cluster
  survives a full restart and still decrypts; a write that cannot reach quorum rolls back rather
  than leaving one copy.
- The hosted/FROST boundary holds: with both kinds of key in one keystore, the hosted inventory
  lists only hosted keys, and the namespace key can be neither read nor deleted through the hosted
  API.
