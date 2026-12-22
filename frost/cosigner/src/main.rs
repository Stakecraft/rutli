// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! Rütli FROST cosigner daemon entrypoint.

#![deny(clippy::undocumented_unsafe_blocks)]
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use clap::{Parser, Subcommand};
use frost_ed25519::Identifier;

use rutli_cosigner::config::Config;
use rutli_cosigner::keystore::KeyStore;
use rutli_cosigner::node::Node;
use rutli_cosigner::pb::peer_server::PeerServer;
use rutli_cosigner::pb::signer_client::SignerClient;
use rutli_cosigner::pb::signer_server::SignerServer;
use rutli_cosigner::pb::RefreshRequest;
use rutli_cosigner::peer::{GrpcPeer, LocalPeer, PeerApi};
use rutli_cosigner::service::{PeerPins, PeerSvc, SignerSvc};
use rutli_cosigner::{DaemonError, Result};

/// The soft open-file limit a container runtime typically starts a process with; below it the
/// daemon warns, and it is assumed when the limit cannot be read.
const CONTAINER_DEFAULT_NOFILE_SOFT_LIMIT: u64 = 1024;
/// How old a key-store create temp must be before the start-up sweep removes it.
const STALE_CREATE_TEMP_MIN_AGE_SECS: u64 = 300;
/// Days left on a trust anchor below which start-up warns that it expires soon.
const TRUST_ANCHOR_EXPIRY_WARN_DAYS: i64 = 30;
/// Shift that converts mebibytes to bytes.
const MIB_TO_BYTES_SHIFT: u32 = 20;
/// How often the key-epoch proof gauge is refreshed.
const PROOF_GAUGE_INTERVAL_SECS: u64 = 60;
/// Smallest allowed anti-entropy sweep interval.
const ANTI_ENTROPY_MIN_INTERVAL_SECS: u64 = 10;
/// How often the server pings an idle HTTP/2 connection.
const HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 60;
/// How long the server waits for a reply to a keepalive ping before closing the connection.
const HTTP2_KEEPALIVE_TIMEOUT_SECS: u64 = 20;
/// Length of a FROST group (verifying) key in bytes.
const GROUP_KEY_BYTES: usize = 32;
/// Milliseconds in one day.
const MILLIS_PER_DAY: u64 = 86_400_000;
/// Length of a sign intent request id in bytes.
const INTENT_REQUEST_ID_BYTES: usize = 16;
/// How long a delete-key intent stays valid after it is issued.
const DELETE_INTENT_LIFETIME_MS: u64 = 120_000;
/// Length of an approval nonce in bytes.
const APPROVAL_NONCE_BYTES: usize = 16;
/// Number of leading digest bytes shown as the confirmation code of a plaintext migration.
const MIGRATE_CONFIRM_CODE_BYTES: usize = 8;

#[derive(Parser)]
#[command(
    name = "rutli-cosigner",
    about = "FROST cosigner daemon for the Rütli Canton KMS"
)]
struct Args {
    /// Path to the JSON cluster config for this node. Required by every command except `seal`, `tls spki <CERT>` and `audit-cross-check`.
    #[arg(short, long, env = "RUTLI_COSIGNER_CONFIG")]
    config: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the cosigner daemon (default).
    Serve,
    /// Trigger a proactive share refresh for a key against a running cluster, then exit.
    Refresh {
        /// The FROST key id to refresh (e.g. frost-participant1-namespace).
        #[arg(long)]
        key_id: String,
        /// Signer endpoint to drive the refresh (default: the first peer in the roster).
        #[arg(long)]
        target: Option<String>,
        /// TLS server name the target must present. Default: that peer's `tls_server_name`
        /// (`cosigner<id>`) when the target is a roster endpoint, else `tls.domain`.
        #[arg(long)]
        tls_server_name: Option<String>,
    },
    /// Copy this node's (sealed) key shares to a backup directory. Run with the node stopped.
    Backup {
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Delete the backup archives (`node-<N>-<stamp>.tar`) of older key epochs from a directory, by
    /// the retention rule: an archive of an older epoch goes only once the newer epoch is PROVEN
    /// (`keyfile prove`) and the proof is old enough, and a complete verified archive of the proven
    /// epoch remains. Runs beside the daemon; reads the key files' clear headers only (no sealing
    /// key). Nothing is deleted when it cannot read an epoch, when this node's live epoch is behind
    /// an archive's, or on any error. `--dry-run` lists what it would do. The backup sidecar runs it
    /// after each backup (docs/disaster-recovery.md, "Backup retention").
    BackupRetain {
        /// The directory of this node's archives (the backup PVC's mount).
        #[arg(long)]
        dir: std::path::PathBuf,
        /// List the verdicts, delete nothing.
        #[arg(long)]
        dry_run: bool,
        /// How old a `keyfile prove` marker must be before the epoch before it may go.
        #[arg(long, default_value_t = 7)]
        min_proof_age_days: u64,
        /// Keep this many extra epochs below the proven one.
        #[arg(long, default_value_t = 0)]
        keep_older_epochs: usize,
        /// Hard cap on the number of archives (0 = none): the oldest go first, never the newest and
        /// never the proven one.
        #[arg(long, default_value_t = 0)]
        keep_count: usize,
    },
    /// Export ONE cluster-hosted key as a portable artifact. Run with the node stopped.
    ///
    /// Unlike `backup` (sealed with this cluster's master secret, restorable only onto this node),
    /// an export is portable: it can be imported into a different cluster, and it survives the loss
    /// of the seal master secret. That also makes it as dangerous as the key itself, so it is
    /// passphrase-protected unless you explicitly ask otherwise.
    ///
    /// FROST shares cannot be exported — no single node holds a whole namespace key.
    ExportKey {
        /// The hosted key to export (a `rutli-…` key id).
        #[arg(long)]
        key_id: String,
        /// File to write the export artifact to. It must not exist yet: the export refuses to
        /// overwrite a file or follow a symlink.
        #[arg(long)]
        out: std::path::PathBuf,
        /// Env var holding the passphrase that protects the artifact (Argon2id + AES-256-GCM).
        #[arg(long, conflicts_with = "unsafe_plaintext")]
        passphrase_env: Option<String>,
        /// Write the private key UNENCRYPTED. Only for piping straight into another KMS/HSM import
        /// tool on a trusted host — the file is the key.
        #[arg(long)]
        unsafe_plaintext: bool,
    },
    /// Import a cluster-hosted key from an export artifact. Safe with this node's daemon running
    /// (e.g. `kubectl exec` into the pod) or stopped.
    ///
    /// Reads either a Rütli `export-key` artifact (JSON) or an existing Canton node's EC P-256
    /// encryption key — `ExportKeyPair` / `keys.secret.download` output, plain or
    /// password-protected — which migrates the node without rotating its encryption key. A Canton
    /// key needs --key-id and --expect-fingerprint. The key is written to this node only (create-
    /// once, never an overwrite). Run it on every cosigner: a node that lacks a hosted key pulls it
    /// only once two peers hold the same copy, so a key imported on one node stays there (on two,
    /// the third pulls it within one `hosted_keys.anti_entropy_interval_secs`). Check with
    /// `verify-hosted`.
    ImportKey {
        /// The export artifact to read.
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
        /// Env var holding the passphrase of an encrypted Rütli artifact, or the password of a
        /// password-protected Canton export.
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Canton input only: the hosted key id to create, `<frost.key-prefix>rutli-…` (the driver
        /// routes only ids carrying its prefix and the `rutli-` tag), e.g. `rutli-enc-imported-1`.
        #[arg(long)]
        key_id: Option<String>,
        /// Canton input only: the key's Canton fingerprint (`1220…`), taken from the old node
        /// (`keys.secret.list`), not from the file. Any other key is refused.
        #[arg(long)]
        expect_fingerprint: Option<String>,
        /// Canton input only: the participant's `frost.key-prefix`; --key-id must then start with
        /// `<key-prefix>rutli-`. Without it the prefix is inferred and printed.
        #[arg(long)]
        key_prefix: Option<String>,
    },
    /// Readiness check for container probes (k8s exec readinessProbe, compose healthcheck): the key
    /// store under `data_dir/keys` can be listed, opened and written, and this node's gRPC port
    /// accepts connections. Prints `ready` (exit 0) or the reason (exit 1). Needs no seal secret.
    Health,
    /// Check a config file against the production profile without starting anything
    /// (docs/production-profile.md). Parses it (an unknown key is an error), runs the start-up
    /// validation, and lists every enforcement setting that is not at its production value, as
    /// `[required]` or `[advisory]` lines. Reads no file the config names, no key store, no secret.
    /// Exit 0: no required finding; 1: required findings; 2: the config does not load. Works under
    /// any `profile`, so run it against the live config before an upgrade.
    CheckConfig,
    /// Read-only inventory of key material on this node's volume and in the given backups that is
    /// not its live, current state (docs/residue-scan.md): plaintext files, files under a DEK other
    /// than the current one, older epochs, key ids that are not live, orphaned staged shares,
    /// ceremony material, hosted-key and tombstone copies, temps and unknown directories. Safe next
    /// to a running daemon: takes no lock and writes nothing. It reports what is found on the paths
    /// given, never that a key is destroyed. Exit 0: nothing found on the paths given; 1: findings;
    /// 2: a path could not be read, or the config or seal keys do not load.
    ResidueScan {
        /// A backup to read as well: a directory, a plain (uncompressed) tar, or one key file.
        /// Repeat for more.
        #[arg(long, value_name = "DIR|TAR")]
        backup: Vec<std::path::PathBuf>,
        /// Env var holding the legacy shared master: report whether this node's DEK (or a previous
        /// one) is still the master's derivation. Refuses an unset, empty or short value.
        #[arg(long, value_name = "VAR")]
        legacy_master_env: Option<String>,
        /// Print the report as JSON (docs/residue-scan.md has the schema).
        #[arg(long)]
        json: bool,
    },
    /// Restore this node's key files from a backup directory (audit M1). Run with the daemon
    /// STOPPED (the instance lock is taken). Every file is verified first — sealed, bound to this
    /// cluster/node/key (key-file v2), consistent — and one refusal writes nothing. Never rolls a
    /// FROST share back to an older epoch (nor another sharing, nor a hosted key over its
    /// tombstone), even with --force, short of a per-key break-glass naming the exact backup.
    /// Installs atomically per file. At its next start the node checks the restored shares against
    /// its peers and refuses to sign with any that is behind.
    Restore {
        #[arg(long)]
        from: std::path::PathBuf,
        /// Replace a live file when the backup is ahead of it (a newer epoch, a tombstone over a
        /// live key). Never allows going back.
        #[arg(long)]
        force: bool,
        /// BREAK-GLASS: restore --key-id despite a rollback refusal. Needs --expected-epoch and
        /// --expected-digest exactly as the refusal printed them.
        #[arg(long, requires_all = ["key_id", "expected_epoch", "expected_digest"])]
        break_glass: bool,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        expected_epoch: Option<u64>,
        #[arg(long)]
        expected_digest: Option<String>,
    },
    /// Split ceremony, step 1 (docs/split-ceremony.md): mint this node's one-time recipient key for
    /// an imported key and write the public request the dealer needs. The secret half stays here,
    /// sealed, until import-share installs the share. Needs share_seal.
    ShareRecipient {
        /// The id the imported key will have: `<prefix>frost-import-<name>`.
        #[arg(long)]
        key_id: String,
        /// An id for this ceremony, the same on every node (e.g. `b2-2026-10-20`).
        #[arg(long)]
        ceremony_id: String,
        /// Where to write the public request (refuses to overwrite unless --replace).
        #[arg(long)]
        out: std::path::PathBuf,
        /// Discard a pending recipient for this key; any bundle made for it will no longer open.
        #[arg(long)]
        replace: bool,
    },
    /// Split ceremony, Gate 0: print the SAS of this node's PENDING recipient request, read from
    /// the sealed recipient file (not from any request file). Read-only. Witnesses run it in their
    /// own session to check the SAS the dealer is given.
    RecipientSas {
        #[arg(long)]
        key_id: String,
    },
    /// Split ceremony: verify this node's share bundle and install it (never overwrites a key).
    /// Offline only — there is no RPC for this. Safe against a stopped node or inside the live pod.
    ImportShare {
        /// The dealer's `share-<key_id>-node<identifier>.json` for this node.
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
        /// The Canton fingerprint (`1220…`) of the key being imported, from the old node — not from
        /// the bundle. The import refuses any other key.
        #[arg(long)]
        expect_fingerprint: String,
        /// Run every check, install nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Split ceremony: back out on this node. Deletes the pending recipient secret. Deletes an
    /// installed share only if it came from this ceremony, was never refreshed, and
    /// --yes-delete-installed-share is given. Restart the daemon afterwards if it was running.
    AbortImport {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        ceremony_id: String,
        #[arg(long)]
        yes_delete_installed_share: bool,
    },
    /// Check that every cosigner in the roster holds a consistent share of a FROST key with the
    /// expected Canton fingerprint; with --sign-test (imported keys), also that EVERY t-subset of
    /// cosigners signs the ceremony test digest, verified under it. Runs against the live cluster
    /// with an operator certificate (`operator_allowlist`: KeyStatus, HostedKeyStatus and
    /// CeremonySignTest only, no Sign); the driver certificate also works, for a key its
    /// `signer_acl` lets it use. Exits non-zero on any problem.
    VerifyKey {
        #[arg(long)]
        key_id: String,
        /// The Canton fingerprint (`1220…`) the key must have.
        #[arg(long)]
        expect_fingerprint: String,
        /// Have every node lead one signature over a domain-separated test digest.
        #[arg(long)]
        sign_test: bool,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check that every cosigner in the roster holds the same cluster-hosted key — present on each
    /// node (no read-repair), byte-identical public key — and that its Canton fingerprint is the
    /// expected one. Run after `import-key` and before registering the key with the participant.
    /// Public values only: the operator certificate (`operator_allowlist`) suffices; the driver
    /// certificate also works, for a key its `signer_acl` lets it use. Exits non-zero on any
    /// problem.
    VerifyHosted {
        /// The hosted key, e.g. `<frost.key-prefix>rutli-enc-imported-1220afe2`.
        #[arg(long)]
        key_id: String,
        /// The Canton fingerprint (`1220…`) the key must have, taken from the old node
        /// (`keys.secret.list`), not from the cluster.
        #[arg(long)]
        expect_fingerprint: String,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read-only key commands: what the cluster holds under a key id, and the Canton fingerprint
    /// of a public key file. docs/admin-cli.md.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// TLS key pins (`peers[].tls_spki_sha256`): `tls spki <CERT>...` prints a certificate's pin
    /// (needs no `--config`); `tls spki --peers` checks the running roster nodes against theirs.
    Tls {
        #[command(subcommand)]
        command: TlsCommand,
    },
    /// Per-node seal bundles (`share_seal.secret_file`). Offline, on an operator workstation —
    /// never in the cluster. Needs no `--config`.
    Seal {
        #[command(subcommand)]
        command: SealCommand,
    },
    /// Delete a cluster-hosted key (audit M2) with a delete intent signed by THIS config's TLS
    /// certificate, which must be on every node's hosted_keys.delete_allowlist. Every node
    /// verifies it and replaces the key with a tombstone; the material stays sealed inside it for
    /// hosted_keys.delete_grace_secs (`hosted-undelete`). With --approvals-inbox, first collects
    /// approvals through the same inbox `rutli-approve` serves (for delete_approval_threshold).
    DeleteHostedKey {
        #[arg(long)]
        key_id: String,
        /// Signer endpoint (default: the first roster peer).
        #[arg(long)]
        target: Option<String>,
        /// TLS server name the target must present (default: that peer's `tls_server_name`).
        #[arg(long)]
        tls_server_name: Option<String>,
        /// The approval inbox (`<dir>/pending`, `<dir>/approvals`) to collect approvals in.
        #[arg(long)]
        approvals_inbox: Option<std::path::PathBuf>,
        /// How many distinct approvals to wait for (the nodes' delete_approval_threshold).
        #[arg(long, default_value_t = 0)]
        approvals: usize,
        /// How long to wait for the approvals.
        #[arg(long, default_value_t = 900)]
        approval_timeout_secs: u64,
    },
    /// Undo a hosted-key delete on THIS node (daemon stopped): restore the material its tombstone
    /// retains (within hosted_keys.delete_grace_secs). Run it on every node, then `verify-hosted`:
    /// a node still holding the tombstone answers NOT_FOUND for the key.
    HostedUndelete {
        #[arg(long)]
        key_id: String,
    },
    /// BREAK-GLASS (daemon stopped): remove a hosted key's tombstone on THIS node so the id can be
    /// generated again, and ignore its delete intent from peers from now on. Refused while the
    /// tombstone still retains material. Must be run on EVERY node before the id is generated
    /// again — a node that still holds the tombstone refuses the new key, and the generation fails.
    HostedClearTombstone {
        #[arg(long)]
        key_id: String,
        /// Repeat the key id to confirm.
        #[arg(long)]
        confirm_key_id: String,
    },
    /// Key-file format (audit M4): inspect this node's key files, migrate them to format v2,
    /// downgrade them to v1 for a rollback, seal a genuine plaintext file. Everything but `status`
    /// runs with this node's daemon STOPPED (the instance lock is taken).
    Keyfile {
        #[command(subcommand)]
        command: KeyfileCommand,
    },
    /// Two-phase DKG/refresh ceremonies on this node (docs/ceremonies.md). Run with this node's
    /// daemon STOPPED (the instance lock is taken); it talks to the other cosigners over the mesh
    /// with this node's certificate.
    Ceremony {
        #[command(subcommand)]
        command: CeremonyCommand,
    },
    /// Delete this node's file for a LEGACY partial DKG key — one an interrupted DKG from before
    /// two-phase ceremonies left on fewer than all nodes, wedging every retry of its id (audit M5).
    /// Run on each holder with its daemon stopped. Refuses unless: the key is a DKG share at epoch
    /// 0 here with the confirmed group key, no node holds it at a committed epoch or has a ceremony
    /// for it staged, every other node answers and fewer than all hold it, and it never signed
    /// here. Only discard a key Canton never registered — a 2-of-3 key held by two nodes can sign.
    DiscardPartialKey {
        #[arg(long)]
        key_id: String,
        /// The key's group verifying key (64 hex chars), as `verify-key` or the DKG reply shows it.
        #[arg(long)]
        confirm_group_key: String,
    },
    /// Compare the driver's hash-chained audit log with the cosigners' sign journals (audit C2):
    /// signatures a cosigner journaled that the driver audit lacks (its tail truncated, or a
    /// signature made outside the driver with its certificate), and audited signatures no journal
    /// holds. Verifies both hash chains. Offline, read-only, needs no `--config`. Exit 0:
    /// consistent; 1: discrepancies; 2: a file is unreadable or a chain is broken; 3: nothing to
    /// compare (an empty audit log or journal, or no signature on either side) — not a pass.
    /// docs/audit-cross-check.md.
    AuditCrossCheck {
        /// The driver's audit log (`audit-log-path`), copied AFTER the journals.
        #[arg(long)]
        driver_audit: std::path::PathBuf,
        /// One node's journal directory (`data_dir/journal`); repeat for every node.
        #[arg(long, required = true)]
        journal: Vec<std::path::PathBuf>,
        /// An audited signature must be in at least this many journals (the threshold, when every
        /// node's journal is given).
        #[arg(long, default_value_t = 1)]
        min_journals: usize,
        /// Do not count signatures made without a signing intent (before require_intent is on).
        #[arg(long)]
        allow_no_intent: bool,
    },
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Print what every cosigner in the roster holds under a key id — public key, Canton
    /// fingerprint (`1220…`), origin, epoch — and whether the nodes agree. A `<prefix>rutli-…` id
    /// is read as a cluster-hosted key, any other as a FROST key. The same checks, read-only RPCs and
    /// certificate as `verify-key` and `verify-hosted` (`operator_allowlist` suffices), and with
    /// --expect-fingerprint the same verdict. Without it the output is the cluster's own report,
    /// compared with nothing: never take an import's or a migration's expected fingerprint from
    /// it. Exits non-zero on any problem.
    Show {
        #[arg(long)]
        key_id: String,
        /// The Canton fingerprint (`1220…`) the key must have.
        #[arg(long)]
        expect_fingerprint: Option<String>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print the Canton fingerprint (`1220…`) of a public key file. Offline: needs no `--config`
    /// and no certificate. Reads SubjectPublicKeyInfo (DER, PEM or hex), a Canton
    /// `keys.public.download` file, or a raw Ed25519 public key as 64 hex digits. Public keys only.
    Fingerprint {
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum TlsCommand {
    /// Print the pin of a certificate: the SHA-256 of its SubjectPublicKeyInfo, the value
    /// `peers[].tls_spki_sha256` and `signing_policy.signer_pins` take. One line per file (the
    /// first certificate in it). With `--peers` instead: dial every roster peer of `--config` and
    /// print the key its certificate carries and whether that peer's pins list it.
    Spki {
        /// PEM certificate files (e.g. cosigner2.crt).
        #[arg(value_name = "CERT", required_unless_present = "peers")]
        certs: Vec<std::path::PathBuf>,
        /// Check the running nodes of the roster in `--config` instead of files.
        #[arg(long, conflicts_with = "certs")]
        peers: bool,
    },
}

#[derive(Subcommand)]
enum KeyfileCommand {
    /// List every key file (committed, staged, pending recipients): format, and which DEK seals
    /// it (current, a previous one of a rotation, or none this node holds). Read-only.
    Status,
    /// Re-seal every key file as format v2 under the current DEK (needs keyfile.cluster_uuid).
    /// Also finishes a DEK rotation. Idempotent.
    Migrate,
    /// Re-seal every key file as format v1 under the current DEK — before rolling this node back
    /// to a release that reads only v1. Set keyfile.write_version back to 1 first, or the daemon
    /// migrates them again at its next start.
    Downgrade,
    /// Seal ONE plaintext key file that sealing refuses. Run once without --confirm: it prints what
    /// the file holds (group key or hosted-key spec and public digest) and a confirmation code; run
    /// again with --confirm <code> to seal exactly that file.
    MigratePlaintext {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Record that an epoch of a FROST key is PROVEN: take the JSON of
    /// `verify-key --sign-test --json` (every quorum signed, every node on one epoch and sharing),
    /// check it against this node's live key, and write a clear marker `keys/.proven/<key>.<epoch>.json`.
    /// The report is the OPERATOR'S statement: this node cannot check who produced it, only that it is
    /// consistent and agrees with its own epoch, sharing and group key. Runs beside the daemon (it
    /// only reads the key files). Backup retention keeps older epochs until the next one is proven.
    Prove {
        #[arg(long)]
        key_id: String,
        /// The epoch being proven; must be this node's live epoch.
        #[arg(long)]
        epoch: u64,
        /// The report file written by `verify-key --sign-test --json`.
        #[arg(long)]
        report: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum CeremonyCommand {
    /// Resolve a STAGED ceremony on this node now: ask every roster node for its vote, commit only
    /// if all voted yes for the same outcome, abort only on a no-vote. The daemon's background
    /// resolver does the same every 30 s; this is for an operator who wants it now.
    Resolve {
        #[arg(long)]
        ceremony_id: String,
        /// BREAK-GLASS: treat these roster nodes as PERMANENTLY lost (their disks gone). Commits if
        /// any reachable node committed the ceremony, otherwise aborts it. Never name a node that
        /// may come back: it would hold a share nobody else can combine with.
        #[arg(long, value_delimiter = ',')]
        assume_lost: Vec<u16>,
    },
    /// Recover a SPLIT (audit F3; alert RutliCeremonySplit): commit the quarantined staged share of
    /// a ceremony this node aborted while a peer committed it. Refuses unless a peer reports the
    /// ceremony COMMITTED with this node's outcome AND holds that sharing live, and no peer voted
    /// for another outcome. A cosigner equivocated to cause the split: check which one first.
    RecoverCommit {
        #[arg(long)]
        ceremony_id: String,
    },
    /// Delete the quarantined staged share of an aborted ceremony (and clear its split alert) once
    /// it is settled that it will never be recovered.
    DropQuarantine {
        #[arg(long)]
        ceremony_id: String,
    },
}

#[derive(Subcommand)]
enum SealCommand {
    /// Split a legacy shared master into one bundle per node, with the CURRENT derivations: each
    /// node keeps its DEK and distribution key, so every sealed file and every envelope still opens
    /// and nothing is re-sealed. Writes `node-<id>.json` (0600, never overwrites) and prints the
    /// public values to pin: each node's `dist_public_key` and `hosted_keys.commitment_key`.
    SplitLegacy {
        /// Node identifiers to write bundles for, e.g. `1,2,3`.
        #[arg(long, value_delimiter = ',', required = true)]
        nodes: Vec<u16>,
        /// Directory to write the bundles into (created if missing).
        #[arg(long)]
        out_dir: std::path::PathBuf,
        /// Env var holding the legacy master, exactly as the cosigners read it.
        #[arg(long, default_value = "RUTLI_SEAL_SECRET")]
        master_env: String,
    },
    /// Write a bundle of fresh random keys for node `--node` of a NEW cluster (an existing node's
    /// sealed files would not open under it). Prints its `dist_public_key`.
    NewNode {
        #[arg(long)]
        node: u16,
        /// File to write (0600, never overwritten).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Print a bundle's node and `dist_public_key` (never its secrets).
    Inspect {
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
    },
    /// DEK rotation, step 1: write a bundle for the same node with a fresh random share DEK, the
    /// current one kept in `previous_share_deks` (so every file still opens) and the same
    /// distribution seed (no peer re-pins anything). Deploy it, then `keyfile migrate` (or restart:
    /// the daemon re-seals under the new DEK at start), then `seal drop-previous`.
    RotateDek {
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
        /// File to write (0600, never overwritten).
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// DEK rotation, last step: the same bundle without `previous_share_deks`. Only once `keyfile
    /// status` on that node shows no file under a previous DEK and a backup has been taken since.
    /// This removes the previous DEK from the bundle only; it is destroyed when every other copy
    /// is (docs/key-material-handling.md).
    DropPrevious {
        #[arg(long, value_name = "FILE")]
        r#in: std::path::PathBuf,
        #[arg(long)]
        out: std::path::PathBuf,
    },
}

/// Whether log lines may carry ANSI colour codes: only on a terminal, and never when `NO_COLOR` is
/// set to a non-empty value (<https://no-color.org>). In k8s and files the codes would sit between
/// the structured fields and break `grep`.
fn ansi_enabled(stdout_is_tty: bool, no_color: Option<String>) -> bool {
    stdout_is_tty && !no_color.is_some_and(|v| !v.is_empty())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(ansi_enabled(
            std::io::IsTerminal::is_terminal(&std::io::stdout()),
            std::env::var("NO_COLOR").ok(),
        ))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    if let Some(Command::Key {
        command: KeyCommand::Fingerprint { r#in },
    }) = args.command
    {
        return key_fingerprint_command(&r#in);
    }
    if let Some(Command::Seal { command }) = args.command {
        return seal_command(command);
    }
    if let Some(Command::Tls {
        command: TlsCommand::Spki {
            certs,
            peers: false,
        },
    }) = &args.command
    {
        return tls_spki_files_command(certs);
    }
    if let Some(Command::AuditCrossCheck {
        driver_audit,
        journal,
        min_journals,
        allow_no_intent,
    }) = args.command
    {
        audit_cross_check_command(&driver_audit, &journal, min_journals, allow_no_intent);
    }
    let config_path = args.config.ok_or_else(|| {
        DaemonError::Config("--config (or RUTLI_COSIGNER_CONFIG) is required".into())
    })?;
    if let Some(Command::CheckConfig) = args.command {
        check_config_command(&config_path);
    }
    if let Some(Command::ResidueScan {
        backup,
        legacy_master_env,
        json,
    }) = &args.command
    {
        residue_scan_command(&config_path, backup, legacy_master_env.as_deref(), *json);
    }
    // Printed with Display, not as main's `Error: Config("…")` debug dump: an operator reading a
    // crash loop must see which file and which key in one plain line.
    let cfg = match Config::load(&config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("rutli-cosigner: {e}");
            std::process::exit(1);
        }
    };

    match args.command {
        Some(Command::Refresh {
            key_id,
            target,
            tls_server_name,
        }) => return refresh_command(&cfg, &key_id, target, tls_server_name).await,
        Some(Command::Backup { out }) => return backup_command(&cfg, &out),
        Some(Command::BackupRetain {
            dir,
            dry_run,
            min_proof_age_days,
            keep_older_epochs,
            keep_count,
        }) => {
            return backup_retain_command(
                &cfg,
                &dir,
                dry_run,
                min_proof_age_days,
                keep_older_epochs,
                keep_count,
            )
        }
        Some(Command::ExportKey {
            key_id,
            out,
            passphrase_env,
            unsafe_plaintext,
        }) => {
            return export_key_command(
                &cfg,
                &key_id,
                &out,
                passphrase_env.as_deref(),
                unsafe_plaintext,
            )
        }
        Some(Command::ImportKey {
            r#in,
            passphrase_env,
            key_id,
            expect_fingerprint,
            key_prefix,
        }) => {
            return import_key_command(
                &cfg,
                &r#in,
                passphrase_env.as_deref(),
                key_id.as_deref(),
                expect_fingerprint.as_deref(),
                key_prefix.as_deref(),
            )
        }
        Some(Command::Restore {
            from,
            force,
            break_glass,
            key_id,
            expected_epoch,
            expected_digest,
        }) => {
            let glass = match (break_glass, key_id, expected_epoch, expected_digest) {
                (true, Some(key_id), Some(expected_epoch), Some(expected_digest)) => {
                    Some(rutli_cosigner::restore::BreakGlass { key_id, expected_epoch, expected_digest })
                }
                (false, None, None, None) => None,
                _ => {
                    return Err(DaemonError::Config(
                        "--key-id, --expected-epoch and --expected-digest go with --break-glass, all together".into(),
                    ))
                }
            };
            return restore_command(&cfg, &from, force, glass.as_ref());
        }
        Some(Command::ShareRecipient {
            key_id,
            ceremony_id,
            out,
            replace,
        }) => return share_recipient_command(&cfg, &key_id, &ceremony_id, &out, replace),
        Some(Command::RecipientSas { key_id }) => return recipient_sas_command(&cfg, &key_id),
        Some(Command::ImportShare {
            r#in,
            expect_fingerprint,
            dry_run,
        }) => return import_share_command(&cfg, &r#in, &expect_fingerprint, dry_run),
        Some(Command::AbortImport {
            key_id,
            ceremony_id,
            yes_delete_installed_share,
        }) => return abort_import_command(&cfg, &key_id, &ceremony_id, yes_delete_installed_share),
        Some(Command::VerifyKey {
            key_id,
            expect_fingerprint,
            sign_test,
            json,
        }) => {
            return verify_key_command(
                &cfg,
                "verify-key",
                &key_id,
                Some(&expect_fingerprint),
                sign_test,
                json,
            )
            .await
        }
        Some(Command::VerifyHosted {
            key_id,
            expect_fingerprint,
            json,
        }) => {
            return verify_hosted_command(
                &cfg,
                "verify-hosted",
                &key_id,
                Some(&expect_fingerprint),
                json,
            )
            .await
        }
        Some(Command::Key {
            command:
                KeyCommand::Show {
                    key_id,
                    expect_fingerprint,
                    json,
                },
        }) => {
            let expect = expect_fingerprint.as_deref();
            return match rutli_cosigner::key_cli::KeyKind::of(&key_id) {
                rutli_cosigner::key_cli::KeyKind::Frost => {
                    verify_key_command(&cfg, "key show", &key_id, expect, false, json).await
                }
                rutli_cosigner::key_cli::KeyKind::Hosted => {
                    verify_hosted_command(&cfg, "key show", &key_id, expect, json).await
                }
            };
        }
        // Handled before the config is read; named here so that it can never reach `_` below and
        // start the daemon.
        Some(Command::Key {
            command: KeyCommand::Fingerprint { r#in },
        }) => return key_fingerprint_command(&r#in),
        Some(Command::Health) => health_command(&cfg),
        Some(Command::Tls {
            command: TlsCommand::Spki { .. },
        }) => return tls_spki_peers_command(&cfg).await,
        Some(Command::Ceremony {
            command:
                CeremonyCommand::Resolve {
                    ceremony_id,
                    assume_lost,
                },
        }) => return ceremony_resolve_command(&cfg, &ceremony_id, &assume_lost).await,
        Some(Command::Ceremony {
            command: CeremonyCommand::RecoverCommit { ceremony_id },
        }) => return ceremony_recover_commit_command(&cfg, &ceremony_id).await,
        Some(Command::Ceremony {
            command: CeremonyCommand::DropQuarantine { ceremony_id },
        }) => return ceremony_drop_quarantine_command(&cfg, &ceremony_id),
        Some(Command::DiscardPartialKey {
            key_id,
            confirm_group_key,
        }) => return discard_partial_key_command(&cfg, &key_id, &confirm_group_key).await,
        Some(Command::Keyfile { command }) => return keyfile_command(&cfg, command),
        Some(Command::DeleteHostedKey {
            key_id,
            target,
            tls_server_name,
            approvals_inbox,
            approvals,
            approval_timeout_secs,
        }) => {
            return delete_hosted_key_command(
                &cfg,
                &key_id,
                target,
                tls_server_name,
                approvals_inbox.as_deref(),
                approvals,
                std::time::Duration::from_secs(approval_timeout_secs),
            )
            .await
        }
        Some(Command::HostedUndelete { key_id }) => return hosted_undelete_command(&cfg, &key_id),
        Some(Command::HostedClearTombstone {
            key_id,
            confirm_key_id,
        }) => return hosted_clear_tombstone_command(&cfg, &key_id, &confirm_key_id),
        _ => {}
    }
    tracing::info!(identifier = cfg.identifier, listen = %cfg.listen, "starting cosigner");
    // Before any key store is opened: a crash must not write share memory to a core file.
    log_core_dumps(&rutli_cosigner::process_hardening::disable_core_dumps());
    // Peer key pins: required with TLS unless opted out, and this node's own key must be among its
    // own pins — or every peer would refuse it. Before anything else, so a bad rollout stops here.
    cfg.check_peer_pins_required()?;
    cfg.check_own_peer_pin()?;
    log_profile(&cfg);

    // Every connection, key file and peer channel holds a descriptor; container runtimes often
    // start a process with a soft limit far below its hard one. Raise it, and size the gRPC
    // connection cap from the result.
    let fd_limit = rutli_cosigner::fdlimit::raise_nofile();
    match fd_limit {
        Some(l) if l.short_of_target() => tracing::warn!(
            soft_before = l.soft_before,
            soft = l.soft,
            hard = l.hard,
            target = l.target,
            "could not raise the open-file limit to its hard limit"
        ),
        Some(l) if l.soft < CONTAINER_DEFAULT_NOFILE_SOFT_LIMIT => tracing::warn!(
            soft = l.soft,
            hard = l.hard,
            "the open-file limit is low; raise the container's nofile limit (the gRPC connection cap follows it)"
        ),
        Some(l) => tracing::info!(soft_before = l.soft_before, soft = l.soft, hard = l.hard, "open-file limit"),
        None => tracing::warn!("open-file limit unknown on this platform"),
    }

    // One daemon per data directory, for the life of the process (released by the kernel on exit).
    // Taken first, so a second instance fails with this error rather than a port clash. The
    // offline subcommands above deliberately skip it: import-share and import-key are safe to run
    // inside the pod next to a running daemon (create-once, no-clobber key store writes).
    // Nothing under data_dir has been opened yet: the key store, the nonce stores and the sign
    // journal all come after it. A refusal is one plain line, like a config error above.
    let _instance_lock = match rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("rutli-cosigner: {e}");
            std::process::exit(1);
        }
    };

    // Prometheus /metrics endpoint (opt-in). Operation counts/latencies only — no key material.
    if let Some(metrics_listen) = &cfg.metrics_listen {
        rutli_cosigner::metrics::install(metrics_listen)?;
        tracing::info!(listen = %metrics_listen, "Prometheus metrics endpoint serving /metrics");
    }
    if let Some(l) = fd_limit {
        metrics::gauge!(rutli_cosigner::metrics::FD_LIMIT).set(l.soft as f64);
    }

    let identifier = ident(cfg.identifier)?;

    // Share sealing: encryption-at-rest for key shares, keyed from this node's seal bundle (or the
    // deprecated shared master). Read once; dropped below once the sealer and keyring exist.
    let seal_keys = cfg
        .share_seal
        .as_ref()
        .map(|s| rutli_cosigner::seal::SealKeys::load(s, cfg.identifier))
        .transpose()?;
    let sealer = if let Some(keys) = &seal_keys {
        match keys {
            rutli_cosigner::seal::SealKeys::Bundle { bundle, .. } => tracing::info!(
                source = %keys.describe(),
                "share sealing enabled (bundle node={}) — AES-256-GCM at rest",
                bundle.node
            ),
            rutli_cosigner::seal::SealKeys::LegacyMaster { .. } => tracing::warn!(
                source = %keys.describe(),
                "share sealing enabled from the legacy SHARED master (share_seal.secret_env) — \
                 whoever can read that one secret can derive every node's DEK; migrate to \
                 per-node seal bundles (share_seal.secret_file, docs/runbook-per-node-seal.md)"
            ),
        }
        Some(Arc::new(
            keys.sealer(cfg.identifier).with_keyfile(&cfg.keyfile),
        ))
    } else {
        tracing::warn!("share sealing DISABLED — key shares stored as plaintext JSON (dev only)");
        None
    };

    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), sealer)?;
    // Audit M4: a plaintext key file under sealing is refused, never sealed as genuine. Name every
    // one and stop: an operator decides, offline, whether each is genuine.
    let plaintext = keystore.plaintext_files()?;
    if !plaintext.is_empty() {
        let names: Vec<String> = plaintext.iter().map(|p| p.display().to_string()).collect();
        return Err(DaemonError::KeyFile(format!(
            "{} PLAINTEXT key file(s) under share sealing: {} — refusing to start. If a file is \
             genuine, seal it with this daemon stopped: `rutli-cosigner keyfile migrate-plaintext \
             --key-id <id>`; otherwise remove it (docs/disaster-recovery.md)",
            names.len(),
            names.join(", ")
        )));
    }
    log_keyfile_policy(&cfg);
    // Files sealed under a previous DEK (a DEK rotation), and v1 files while writing v2, are
    // re-sealed now — under the instance lock, before anything serves.
    match keystore.reseal_outdated() {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            count = n,
            "re-sealed key files under the current DEK / format"
        ),
        Err(e) => tracing::warn!(error = %e, "could not check key files for re-sealing"),
    }
    publish_keyfile_gauges(&keystore);
    // A key installed by the split ceremony is only as strong as its dealt shares until the first
    // refresh: every copy of a dealt bundle (and the dealer's memory) still combines with the live
    // shares. Say so at every start until someone runs one.
    // Temps of a create that crashed before its no-replace move: sealed keys that never became
    // live. Old enough that no concurrent offline create (import-share in the pod) still owns them.
    match keystore.sweep_stale_create_temps(std::time::Duration::from_secs(
        STALE_CREATE_TEMP_MIN_AGE_SECS,
    )) {
        Ok(removed) => {
            for name in removed {
                tracing::warn!(file = %name, "removed a stale key-store create temp (interrupted create)");
            }
        }
        Err(e) => tracing::warn!(error = %e, "could not sweep stale key-store create temps"),
    }
    match keystore.dealt_keys_never_refreshed() {
        Ok(keys) => {
            for key_id in keys {
                tracing::warn!(
                    key_id = %key_id,
                    "key installed by the split ceremony has never been refreshed — the dealt shares \
                     still combine with the live ones; run `rutli-cosigner refresh --key-id {key_id}` \
                     (docs/split-ceremony.md)"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "could not check for unrefreshed imported keys"),
    }
    let mut node = Node::new(identifier, cfg.max_signers(), cfg.threshold, keystore)
        .with_liveness(cfg.liveness())
        .with_require_epoch_match(cfg.signing_policy.require_epoch_match);
    if !cfg.signing_policy.require_epoch_match {
        tracing::info!(
            "signing_policy.require_epoch_match is off: sign round 1 from a leader that names no \
             sharing (a release before epochs) is accepted with a warning — turn it on once every \
             cosigner runs this release"
        );
    }

    // Load mTLS material once (if configured). Plaintext otherwise (dev only).
    let tls = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls::load)
        .transpose()?;
    if let Some(t) = &tls {
        // Every anchor of the trust file (2 while a CA rotation's bundle is live), validated by
        // `tls::load`: CA certificates only, valid now unless tls.allow_expired_ca.
        tracing::info!(
            ca_certs = t.anchors.len(),
            "mutual TLS enabled (cluster CA trust anchors); each peer is verified under its own \
             server name (tls_server_name, default cosigner<id>)"
        );
        for (index, a) in t.anchors.iter().enumerate() {
            tracing::info!(
                index,
                subject = %a.subject,
                not_after = %a.not_after,
                sha256 = %a.sha256,
                "trust anchor"
            );
            if !a.valid_now {
                tracing::warn!(
                    index,
                    subject = %a.subject,
                    "trust anchor is expired or not yet valid, accepted because tls.allow_expired_ca \
                     is set — finish the CA rotation and remove the flag"
                );
            } else if a.days_left < TRUST_ANCHOR_EXPIRY_WARN_DAYS {
                tracing::warn!(
                    index,
                    subject = %a.subject,
                    days_left = a.days_left,
                    "trust anchor expires soon — rotate the cluster CA (docs/ca-rotation.md)"
                );
            }
        }
        log_peer_pins(&cfg);
    } else {
        tracing::warn!("running WITHOUT TLS — plaintext gRPC, do not use in production");
    }

    // The cluster identity envelopes are bound to — logged whether or not hosted keys are on, so a
    // CA rotation can confirm the pin took effect on every node before the CA file changes
    // (docs/ca-rotation.md greps for `cluster id <id> (pinned in config)`).
    let cluster_id = cfg.cluster_id()?;
    let source = cfg.cluster_id_source();
    tracing::info!("cluster id {cluster_id} ({source})");
    if cfg.cluster_id.is_some() && cfg.tls.is_some() {
        if let Ok(derived) = cfg.derived_cluster_id() {
            if derived != cluster_id {
                tracing::info!(
                    "cluster id {cluster_id} differs from the id derived from tls.ca_cert \
                     ({derived}) — expected during and after a CA rotation (docs/ca-rotation.md)"
                );
            }
        }
    }
    // ...and it must be the id this node ran under before (review M2): a `helm upgrade` that drops
    // the pin would otherwise move the node to another cluster id silently.
    use rutli_cosigner::cluster_identity::{self, Recorded};
    match cluster_identity::reconcile(&cfg.data_dir, &cluster_id, source, cfg.cluster_id_change_allowed)? {
        Recorded::First => tracing::info!(
            "cluster id {cluster_id} recorded in {} (first start with this check)",
            cluster_identity::path(&cfg.data_dir).display()
        ),
        Recorded::Unchanged => {}
        Recorded::Changed { previous } => tracing::warn!(
            "cluster id CHANGED from {} to {cluster_id} ({source}) because cluster_id_change_allowed \
             is set — remove that flag now",
            previous.as_deref().unwrap_or("<unreadable record>")
        ),
    }
    if cfg.cluster_id_change_allowed {
        tracing::warn!(
            "cluster_id_change_allowed is set: this node would start under any cluster id — remove \
             it once the change has rolled out"
        );
    }

    // The signing policy (audit C2): intents verified against the cluster CA, key ACLs, SPKI pins,
    // approvals, the per-key sign rate limit, and the durable sign journal every released share is
    // written to first.
    let sign_guard = {
        // `require_intent` and `require_ceremony_intent` settled for this node: unset = on with
        // TLS, off without.
        let policy = cfg.signing_policy.clone().settled(cfg.tls.is_some());
        let policy = &policy;
        let ca_pem = match &cfg.tls {
            Some(t) => std::fs::read(&t.ca_cert)?,
            None => Vec::new(),
        };
        let mut verifier = rutli_cosigner::intent::IntentVerifier::new(
            ca_pem,
            cfg.tls.as_ref().is_some_and(|t| t.allow_expired_ca),
            cluster_id.clone(),
            cfg.signer_allowlist.clone().unwrap_or_default(),
            policy,
        )?;
        // The refresher role signs refresh ceremony intents (verified at every node, not only at the
        // node the refresh job calls).
        verifier = verifier.with_refreshers(cfg.refresh_allowlist.clone().unwrap_or_default());
        if let Some(h) = cfg.hosted_keys.as_ref().filter(|h| h.enabled) {
            let delete = rutli_cosigner::intent::DeletePolicy::from_config(h);
            // When each delete-role CN's capability last changed (audit F7): peers' tombstones whose
            // intent predates the change are not accepted by anti-entropy.
            let grants = rutli_cosigner::intent::DeleteGrants::load_and_update(
                &cfg.data_dir.join("delete-policy.json"),
                &delete,
                policy,
                rutli_cosigner::intent::now_ms(),
            )?;
            verifier = verifier
                .with_delete_policy(delete)
                .with_delete_grants(grants);
            if h.delete_allowlist.is_empty() {
                tracing::info!(
                    "hosted-key deletes are disabled (hosted_keys.delete_allowlist is empty): DeleteKey is \
                     refused and peers' tombstones are not accepted"
                );
            } else {
                tracing::info!(
                    deleters = ?h.delete_allowlist,
                    acl_entries = h.delete_acl.len(),
                    approvals = h.delete_approval_threshold,
                    grace_secs = h.delete_grace_secs,
                    "hosted-key delete role: tombstones need a delete intent signed by one of these CNs"
                );
                if h.delete_approval_threshold == 0 {
                    tracing::warn!(
                        "hosted_keys.delete_approval_threshold is 0: one delete-role certificate alone can \
                         delete a hosted key (recoverable for delete_grace_secs) — require approvals in production"
                    );
                }
            }
        }
        let journal = rutli_cosigner::journal::SignJournal::open(
            cfg.data_dir.join("journal"),
            cfg.identifier,
            rutli_cosigner::journal::Retention {
                days: policy.journal_retention_days,
                max_bytes: u64::from(policy.journal_max_mib_per_key) << MIB_TO_BYTES_SHIFT,
            },
        )?;
        tracing::info!(
            require_intent = policy.intent_required(cfg.tls.is_some()),
            require_ceremony_intent = policy.ceremony_intent_required(cfg.tls.is_some()),
            signer_acl_required = policy.signer_acl_required,
            signer_may_refresh = policy.signer_may_refresh,
            refresh_min_interval_secs = policy.refresh_min_interval_secs,
            acl_entries = policy.signer_acl.len(),
            pinned_cns = policy.signer_pins.len(),
            approval_rules = policy.rules.len(),
            approvers = policy.approvers.len(),
            rate_per_min = policy.sign_rate_limit_per_min,
            rate_per_day = policy.sign_rate_limit_per_day,
            journal = %journal.dir().display(),
            "signing policy"
        );
        // With TLS a switch is off only through its explicit opt-out; without TLS both are off
        // whatever the file says (`true` there is a config error), so there is no opt-out to remove.
        let tls = cfg.tls.is_some();
        if !tls {
            tracing::warn!(
                "this node runs without TLS, so it verifies no intents: a signature, a DKG, a refresh \
                 or a hosted-key generation without a client-signed intent is accepted (counted in \
                 rutli_sign_intent_absent_total and rutli_ceremony_intent_absent_total) — plaintext \
                 is for development only"
            );
        }
        if tls && !policy.intent_required(tls) {
            tracing::warn!(
                "signing_policy.require_intent is off (set to false): a signature without a client-signed \
                 intent is accepted (counted in rutli_sign_intent_absent_total), so a compromised \
                 cosigner can get this node's share for any digest — remove the opt-out, on every \
                 node, once the driver (0.4.0-rc.3 or later, frost.sign-intents on) signs intents \
                 (docs/approval-quorum.md)"
            );
        }
        if tls && !policy.ceremony_intent_required(tls) {
            tracing::warn!(
                "signing_policy.require_ceremony_intent is off (set to false): a DKG, a refresh or a \
                 hosted-key generation without a client-signed intent is accepted (counted in \
                 rutli_ceremony_intent_absent_total), so a compromised cosigner can start one on this \
                 node, or create a hosted key nobody asked for — remove the opt-out, on every node, once \
                 the driver (0.5.0 or later) and the refresh job sign their intents (docs/approval-quorum.md)"
            );
        }
        if policy.signer_may_refresh {
            tracing::info!(
                "signing_policy.signer_may_refresh is on: the driver certificate may still call Refresh \
                 — turn it off once the refresh job uses a refresh_allowlist certificate"
            );
        }
        if policy.refresh_min_interval_secs == 0 {
            tracing::warn!(
                "signing_policy.refresh_min_interval_secs is 0: this node takes part in refreshes of a key \
                 as often as asked, so a stolen refresher (or driver) certificate can move the key to new \
                 epochs faster than backups follow — set it back (default 72 h; docs/ceremonies.md)"
            );
        }
        if let (Some(at), Some(ms)) = (
            &policy.refresh_interval_waived_at,
            policy.refresh_waiver_ms(),
        ) {
            // Always at warn, live or lapsed, so a waiver left in the config is seen.
            let lapses_ms = ms + rutli_cosigner::config::REFRESH_WAIVER_LIFETIME_MS;
            let lapses_at = rutli_cosigner::audit_check::fmt_ms(lapses_ms);
            let state = if rutli_cosigner::intent::now_ms() < lapses_ms {
                "active"
            } else {
                "lapsed, no effect"
            };
            tracing::warn!(
                waived_at = %at,
                lapses_at = %lapses_at,
                state,
                "signing_policy.refresh_interval_waived_at is present: from that time until 24 h after it \
                 (up to clock_skew_secs early is accepted), one refresh of each key is let through \
                 refresh_min_interval_secs — remove it from every node's config once the incident refresh is done"
            );
        }
        Arc::new(rutli_cosigner::sign_policy::SignGuard::new(
            Arc::new(verifier),
            journal,
            cfg.ceremony_sign_test_rate_limit_per_min,
        ))
    };
    node = node.with_sign_guard(sign_guard.clone());

    // Cluster-hosted (non-FROST) keys. The wrapping key comes from the same seal keys as the at-rest
    // DEK, so hosted keys require share_seal (enforced by config validation) — a hosted key is a
    // whole private key and must never sit unsealed on disk.
    if cfg.hosted_keys.as_ref().is_some_and(|h| h.enabled) {
        let keys = seal_keys.as_ref().expect("validate() requires share_seal");
        // Bind envelopes to this trust domain (the pinned `cluster_id`, else derived from the CA
        // cert), so an envelope can never be replayed into a different deployment. Peers are known
        // by their pinned distribution keys (bundle) or derived ones (legacy master), never by a
        // master held here.
        node = node.with_hosted_keyring(keys.hosted_keyring(&cfg)?, cluster_id.clone())?;
        if let Some(h) = &cfg.hosted_keys {
            node = node
                .with_delete_grace(std::time::Duration::from_secs(h.delete_grace_secs))
                .with_hosted_write_quorum(h.write_quorum);
        }
        tracing::info!(
            "cluster-hosted keys enabled (RSA-2048 and EC P-256 encryption, AES-256-GCM symmetric)"
        );
    }
    // The bundle (or master) is no longer needed: the sealer holds the DEK, the node its own
    // distribution key and the peers' public pins. Wiped on drop.
    drop(seal_keys);
    let node = Arc::new(node);

    // Key-store readiness, re-probed in the background so `rutli_keystore_unreadable`, the
    // transition log and the refusal gate stay current even when nobody calls Health. A dedicated
    // OS thread, not a tokio task: on a stalled volume it must keep going when the runtime cannot.
    rutli_cosigner::health::spawn_monitor(node.clone(), rutli_cosigner::health::MONITOR_INTERVAL);
    // `rutli_key_epoch_proven` / `rutli_key_epoch_age_seconds`: read-only, its own thread.
    rutli_cosigner::proof::spawn_gauge_updater(
        cfg.data_dir.join("keys"),
        std::time::Duration::from_secs(PROOF_GAUGE_INTERVAL_SECS),
    );

    // Build the peer roster: this node as a local peer, every other as a lazy gRPC client.
    let mut peers: Vec<Arc<dyn PeerApi>> = Vec::new();
    for p in &cfg.peers {
        if p.identifier == cfg.identifier {
            peers.push(Arc::new(LocalPeer::new(node.clone())));
        } else {
            // Per-peer server name (M3): peer 2 must present cosigner2's certificate, so another
            // node's certificate cannot answer at peer 2's endpoint; and, pinned, cosigner2's key,
            // so a certificate minted under the CA or kept from a replaced node cannot either.
            let dial = tls.as_ref().map(|t| t.peer_dial(p)).transpose()?;
            peers.push(Arc::new(
                GrpcPeer::connect_lazy(ident(p.identifier)?, &p.endpoint, dial)?
                    .with_liveness(cfg.liveness()),
            ));
        }
    }
    peers.sort_by_key(|p| identifier_index(p.identifier()));
    // The mesh: the ceremony resolver asks every peer for its vote directly (never through a
    // leader). A pass now completes anything a crash left STAGED, then every 30 s.
    node.set_mesh(peers.clone())?;
    rutli_cosigner::ceremony::spawn_resolver(
        node.clone(),
        rutli_cosigner::ceremony::RESOLVER_INTERVAL,
    );
    // Stale-share check (audit M1): compare this node's sharing of every FROST key with the peers'
    // now and every few minutes; a share found behind is refused for signing until current.
    rutli_cosigner::epoch_check::spawn(node.clone());
    // Burned-session nonce markers past their retention (audit L4): now and every 10 minutes.
    Node::spawn_nonce_pruner(node.clone());

    let allowed_cns = cfg.signer_allowlist.as_ref().map(|v| {
        Arc::new(
            v.iter()
                .cloned()
                .collect::<std::collections::HashSet<String>>(),
        )
    });
    if let Some(cns) = &allowed_cns {
        tracing::info!(?cns, "Signer API restricted to allowlisted client CNs")
    } else {
        tracing::warn!(
            "Signer API has no client allowlist — any cluster-CA cert may request signatures; \
         set signer_allowlist (e.g. the driver cert CN) in production"
        )
    }

    let peer_cns = cfg.peer_allowlist.as_ref().map(|v| {
        Arc::new(
            v.iter()
                .cloned()
                .collect::<std::collections::HashSet<String>>(),
        )
    });
    if let Some(cns) = &peer_cns {
        tracing::info!(?cns, "mesh Peer API restricted to allowlisted cosigner CNs")
    } else {
        tracing::warn!(
            "Peer API has no client allowlist — any cluster-CA cert (including the driver's) may \
         drive the raw FROST rounds and could aggregate a signature over an arbitrary message; \
         set peer_allowlist (the cosigner cert CNs) in production"
        )
    }
    let operator_cns = cfg.operator_allowlist.as_ref().map(|v| {
        Arc::new(
            v.iter()
                .cloned()
                .collect::<std::collections::HashSet<String>>(),
        )
    });
    if let Some(cns) = &operator_cns {
        tracing::info!(
            ?cns,
            "operator role: KeyStatus, HostedKeyStatus and CeremonySignTest only"
        );
    }
    let refresh_cns = cfg.refresh_allowlist.as_ref().map(|v| {
        Arc::new(
            v.iter()
                .cloned()
                .collect::<std::collections::HashSet<String>>(),
        )
    });
    if let Some(cns) = &refresh_cns {
        tracing::info!(?cns, "refresher role: Refresh and KeyStatus only");
    }

    // Anti-entropy: pull hosted keys this node lacks, each confirmed by two agreeing peers. This
    // is what heals an under-quorum write and a node restored from a stale backup, so the 2-of-3
    // write quorum is only safe with it running, so a panic in a sweep restarts the loop. Nothing
    // is pushed: every node pulls for itself.
    if let Some(h) = cfg.hosted_keys.as_ref().filter(|h| h.enabled) {
        // Hosted keys held here with a time in the future (they refuse deletes): logged and
        // published now, and by every sweep.
        rutli_cosigner::orchestrator::report_future_timestamps(&node).await;
        if h.write_quorum < rutli_cosigner::orchestrator::PULL_AGREEMENT
            || cfg.peers.len() <= rutli_cosigner::orchestrator::PULL_AGREEMENT
        {
            tracing::warn!(
                write_quorum = h.write_quorum,
                cosigners = cfg.peers.len(),
                "a node that lacks a hosted key pulls it only when two peers hold the same copy: \
                 with hosted_keys.write_quorum below 2, or fewer than 3 cosigners, a key can stay \
                 on fewer nodes than the cluster has until an operator copies it \
                 (docs/hosted-keys.md)"
            );
        }
        let sweep = (node.clone(), peers.clone());
        let interval = std::time::Duration::from_secs(
            h.anti_entropy_interval_secs
                .max(ANTI_ENTROPY_MIN_INTERVAL_SECS),
        );
        rutli_cosigner::supervise::spawn_supervised(
            "anti_entropy",
            sweep,
            move |(sweep_node, sweep_peers)| async move {
                loop {
                    tokio::time::sleep(interval).await;
                    match rutli_cosigner::orchestrator::anti_entropy_sweep(
                        &sweep_node,
                        &sweep_peers,
                    )
                    .await
                    {
                        Ok(0) => {}
                        Ok(pulled) => {
                            tracing::info!(pulled, "anti-entropy pulled missing hosted keys");
                        }
                        Err(e) => tracing::warn!(error = %e, "anti-entropy sweep failed"),
                    }
                }
            },
        );
    }

    let hosted_write_quorum = cfg
        .hosted_keys
        .as_ref()
        .map_or(rutli_cosigner::orchestrator::DEFAULT_WRITE_QUORUM, |h| {
            h.write_quorum
        });
    let decrypt_limit = cfg.hosted_keys.as_ref().map_or(
        rutli_cosigner::config::DEFAULT_DECRYPT_RATE_LIMIT_PER_MIN,
        |h| h.decrypt_rate_limit_per_min,
    );
    if decrypt_limit == 0 {
        tracing::warn!(
            "hosted-key decryption rate limiting is DISABLED — a stolen driver certificate can \
             bulk-decrypt recorded traffic at line rate; set hosted_keys.decrypt_rate_limit_per_min"
        );
    } else {
        tracing::info!(
            per_key_per_min = decrypt_limit,
            "hosted-key decryption rate limit active — per key, on this node only; the cluster-wide \
             ceiling is this times the number of cosigners"
        );
    }
    let decrypt_limiter = Arc::new(rutli_cosigner::ratelimit::DecryptRateLimiter::new(
        decrypt_limit,
    ));
    if cfg.ceremony_sign_test_rate_limit_per_min == 0 {
        tracing::warn!(
            "CeremonySignTest rate limiting is DISABLED — an operator or driver certificate can \
             loop it and fill the key volume with nonce markers"
        );
    }
    let ceremony_test_limiter = Arc::new(rutli_cosigner::service::ceremony_sign_test_limiter(
        cfg.ceremony_sign_test_rate_limit_per_min,
    ));

    let signer = SignerSvc {
        node: node.clone(),
        peers,
        allowed_cns,
        operator_cns,
        hosted_write_quorum,
        decrypt_limiter,
        ceremony_test_limiter,
        sign_guard: Some(sign_guard),
        refresh_cns,
    };
    let peer_pins = tls
        .as_ref()
        .map(|_| PeerPins::from_config(&cfg))
        .transpose()?
        .map(Arc::new);
    let peer = PeerSvc {
        node,
        allowed_cns: peer_cns,
        peer_ids: Some(Arc::new(cfg.peer_identities())),
        peer_pins,
    };

    let addr: std::net::SocketAddr = cfg
        .listen
        .parse()
        .map_err(|e| DaemonError::Config(format!("bad listen addr {}: {e}", cfg.listen)))?;
    // Own accept loop (rutli_cosigner::accept): it never ends on an accept error, caps open
    // connections below the descriptor limit, and gives a new connection a deadline to finish its
    // TLS handshake (without TLS: to send its first bytes).
    let listener = rutli_cosigner::accept::bind(addr, rutli_cosigner::accept::LISTEN_BACKLOG)
        .map_err(|e| DaemonError::Config(format!("cannot listen on {addr}: {e}")))?;
    let connection_limit = rutli_cosigner::accept::connection_limit(
        fd_limit.map_or(CONTAINER_DEFAULT_NOFILE_SOFT_LIMIT, |l| l.soft),
    );
    let incoming = rutli_cosigner::accept::incoming(
        listener,
        connection_limit,
        rutli_cosigner::accept::Deadline::new(
            rutli_cosigner::accept::HANDSHAKE_TIMEOUT,
            tls.is_some(),
        ),
    );
    let backlog = rutli_cosigner::accept::LISTEN_BACKLOG;
    match rutli_cosigner::accept::effective_backlog(backlog) {
        Some(effective) if effective < backlog => tracing::warn!(
            %addr,
            connection_limit,
            listen_backlog = effective,
            requested = backlog,
            "gRPC serving Signer + Peer; net.core.somaxconn caps the listen backlog below what was \
             asked: a burst of new connections may wait for SYN retransmissions"
        ),
        effective => tracing::info!(
            %addr,
            connection_limit,
            listen_backlog = effective.unwrap_or(backlog),
            "gRPC serving Signer + Peer"
        ),
    }

    let mut server = tonic::transport::Server::builder()
        // A peer that vanished without closing (host down, a dropped NAT entry) is found by the
        // pings and its connection closed, instead of holding a descriptor and a slot for good.
        .http2_keepalive_interval(Some(std::time::Duration::from_secs(
            HTTP2_KEEPALIVE_INTERVAL_SECS,
        )))
        .http2_keepalive_timeout(Some(std::time::Duration::from_secs(
            HTTP2_KEEPALIVE_TIMEOUT_SECS,
        )));
    if let Some(t) = &tls {
        server = server.tls_config(t.server.clone())?;
    }
    let shutdown_requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = {
        // Called here, not inside the block: it installs the SIGTERM handler before serving starts.
        let stop = shutdown();
        let requested = Arc::clone(&shutdown_requested);
        async move {
            stop.await;
            requested.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    };
    let served = server
        .add_service(SignerServer::new(signer))
        .add_service(PeerServer::new(peer))
        .serve_with_incoming_shutdown(incoming, signal)
        .await;
    serve_outcome(
        served,
        shutdown_requested.load(std::sync::atomic::Ordering::SeqCst),
    )
}

/// How the gRPC server ended. It returns on its own only after the shutdown signal; returning
/// without one means it stopped serving, and the process exits non-zero so the orchestrator
/// restarts it and the stop is visible.
fn serve_outcome(
    served: std::result::Result<(), tonic::transport::Error>,
    shutdown_requested: bool,
) -> Result<()> {
    match served {
        Ok(()) if shutdown_requested => Ok(()),
        Ok(()) => {
            tracing::error!("the gRPC server stopped without a shutdown request; exiting non-zero");
            Err(DaemonError::Io(std::io::Error::other(
                "the gRPC server stopped without a shutdown request",
            )))
        }
        Err(e) => {
            tracing::error!(error = %e, "the gRPC server failed");
            Err(e.into())
        }
    }
}

/// `check-config`: the production-profile findings of the config at `path`. Never returns.
fn check_config_command(path: &std::path::Path) -> ! {
    use rutli_cosigner::profile::{self, Level, Profile};
    // Load as a lab node, so the structural checks run and a production config with findings is
    // listed instead of refused.
    let loaded = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read config file {}: {e}", path.display()))
        .and_then(|text| {
            serde_json::from_str::<Config>(&text)
                .map_err(|e| format!("config file {}: {e}", path.display()))
        })
        .and_then(|cfg| {
            let mut as_lab = cfg.clone();
            as_lab.profile = Some(Profile::Lab);
            as_lab
                .validate()
                .map(|()| cfg)
                .map_err(|e| format!("config file {}: {e}", path.display()))
        });
    let cfg = match loaded {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("rutli-cosigner check-config: {e}");
            std::process::exit(2)
        }
    };
    let findings = profile::findings(&cfg);
    let required = findings
        .iter()
        .filter(|f| f.level == Level::Required)
        .count();
    println!(
        "{}: profile {}, {} required and {} advisory finding(s) ({})",
        path.display(),
        match cfg.profile {
            Some(Profile::Production) => "production",
            Some(Profile::Lab) => "lab",
            None => "unset (lab until 0.6)",
        },
        required,
        findings.len() - required,
        profile::DOC
    );
    for f in &findings {
        println!("{f}");
    }
    if required == 0 {
        println!("meets the production profile");
    }
    std::process::exit(if required == 0 { 0 } else { 1 })
}

/// Startup: what [`rutli_cosigner::process_hardening::disable_core_dumps`] achieved, in one line.
/// INFO only when every setting took effect; otherwise WARN naming what did not.
fn log_core_dumps(d: &rutli_cosigner::process_hardening::CoreDumps) {
    let pattern = d.core_pattern.as_deref().unwrap_or("unknown");
    let suid = d
        .suid_dumpable
        .map_or_else(|| "unknown".into(), |v| v.to_string());
    let linux = cfg!(target_os = "linux");
    if d.all_applied() && !d.may_dump() {
        tracing::info!(
            rlimit_core_zero = d.core_limit_zero,
            not_dumpable = d.not_dumpable,
            core_pattern = pattern,
            suid_dumpable = %suid,
            "core dumps off: RLIMIT_CORE=0{}",
            if linux { ", not dumpable" } else { " (PR_SET_DUMPABLE is Linux-only)" }
        );
        return;
    }
    let failed = [
        (!d.core_limit_zero).then_some("RLIMIT_CORE could not be set to 0"),
        (linux && !d.not_dumpable).then_some("PR_SET_DUMPABLE could not be cleared"),
        d.may_dump().then_some(if d.core_pattern.as_deref().is_some_and(|p| p.starts_with('|')) {
            "a crash can still be dumped: a piped core_pattern ignores RLIMIT_CORE for a dumpable process"
        } else {
            "a crash can still be dumped"
        }),
    ];
    tracing::warn!(
        rlimit_core_zero = d.core_limit_zero,
        not_dumpable = d.not_dumpable,
        core_pattern = pattern,
        suid_dumpable = %suid,
        "core dumps not fully off: {}",
        failed.into_iter().flatten().collect::<Vec<_>>().join("; ")
    );
}

/// Startup: the production-profile findings of a node that is not refusing on them (a production
/// node with a required finding never gets here).
fn log_profile(cfg: &Config) {
    use rutli_cosigner::profile::{self, Level, Profile};
    let findings = profile::findings(cfg);
    let required = findings
        .iter()
        .filter(|f| f.level == Level::Required)
        .count();
    match cfg.profile {
        Some(Profile::Production) => tracing::info!("profile production: every required enforcement setting is on"),
        Some(Profile::Lab) => tracing::info!(
            required_findings = required,
            "profile lab: enforcement settings are not checked at startup — never for an authority key ({})",
            profile::DOC
        ),
        None => tracing::warn!(
            required_findings = required,
            "profile is not set: running as lab; set \"profile\": \"production\" (or \"lab\" explicitly). \
             Unset becomes production in 0.6 ({})",
            profile::DOC
        ),
    }
    for f in &findings {
        match (f.level, cfg.profile) {
            (Level::Advisory, _) => tracing::warn!("production profile, advisory: {f}"),
            (Level::Required, Some(Profile::Lab)) => {
                tracing::info!("production profile, not met: {f}");
            }
            (Level::Required, _) => tracing::warn!("production profile, not met: {f}"),
        }
    }
}

fn audit_cross_check_command(
    driver_audit: &std::path::Path,
    journals: &[std::path::PathBuf],
    min_journals: usize,
    allow_no_intent: bool,
) -> ! {
    use rutli_cosigner::audit_check;
    let run = || -> Result<audit_check::Report> {
        let audit = audit_check::read_driver_audit(driver_audit)?;
        let mut sets = Vec::new();
        for j in journals {
            sets.push((j.display().to_string(), audit_check::read_journal_root(j)?));
        }
        Ok(audit_check::cross_check(
            &audit,
            &sets,
            &audit_check::Options {
                min_journals,
                allow_no_intent,
            },
        ))
    };
    match run() {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            std::process::exit(report.verdict().exit_code())
        }
        Err(e) => {
            eprintln!("audit-cross-check: {e}");
            std::process::exit(2)
        }
    }
}

/// An offline node for the ceremony commands: this node's key store (sealed if configured), its
/// ceremony records (loaded and crash-repaired by `Node::new`), and the mesh, dialled with this
/// node's certificate under each peer's TLS name. The caller holds the instance lock.
fn offline_ceremony_node(cfg: &Config) -> Result<Arc<Node>> {
    // It joins the mesh as this node, with this node's certificate: the daemon's pin rules apply.
    cfg.check_peer_pins_required()?;
    cfg.check_own_peer_pin()?;
    let sealer = cfg
        .share_seal
        .as_ref()
        .map(|_| offline_sealer(cfg))
        .transpose()?;
    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), sealer)?;
    let node = Arc::new(
        Node::new(
            ident(cfg.identifier)?,
            cfg.max_signers(),
            cfg.threshold,
            keystore,
        )
        .with_liveness(cfg.liveness()),
    );
    let tls = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls::load)
        .transpose()?;
    let mut mesh: Vec<Arc<dyn PeerApi>> = Vec::new();
    for p in cfg.peers.iter().filter(|p| p.identifier != cfg.identifier) {
        let dial = tls.as_ref().map(|t| t.peer_dial(p)).transpose()?;
        mesh.push(Arc::new(
            GrpcPeer::connect_lazy(ident(p.identifier)?, &p.endpoint, dial)?
                .with_liveness(cfg.liveness()),
        ));
    }
    node.set_mesh(mesh)?;
    Ok(node)
}

/// `ceremony resolve`: see [`CeremonyCommand::Resolve`].
async fn ceremony_resolve_command(
    cfg: &Config,
    ceremony_id: &str,
    assume_lost: &[u16],
) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let node = offline_ceremony_node(cfg)?;
    let rec = node.ceremony_record(ceremony_id).ok_or_else(|| {
        DaemonError::Config(format!("this node has no record of ceremony {ceremony_id}"))
    })?;
    let info = if assume_lost.is_empty() {
        rutli_cosigner::ceremony::resolve(&node, ceremony_id).await?
    } else {
        rutli_cosigner::ceremony::resolve_assume_lost(&node, ceremony_id, assume_lost).await?
    };
    println!(
        "ceremony {ceremony_id} ({} of {}): {} on this node (was {})",
        rec.kind,
        rec.key_id,
        info.phase.as_str(),
        rec.state.as_str()
    );
    Ok(())
}

/// `ceremony recover-commit`: see [`CeremonyCommand::RecoverCommit`].
async fn ceremony_recover_commit_command(cfg: &Config, ceremony_id: &str) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let node = offline_ceremony_node(cfg)?;
    let info = rutli_cosigner::ceremony::recover_commit(&node, ceremony_id).await?;
    let rec = node.ceremony_record(ceremony_id);
    println!(
        "ceremony {ceremony_id} ({}): {} on this node (recovered from a quarantined abort); start the daemon",
        rec.map_or_default(|r| format!("{} of {}, epoch {}", r.kind, r.key_id, r.new_epoch)),
        info.phase.as_str()
    );
    Ok(())
}

/// `ceremony drop-quarantine`: see [`CeremonyCommand::DropQuarantine`].
fn ceremony_drop_quarantine_command(cfg: &Config, ceremony_id: &str) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let node = offline_ceremony_node(cfg)?;
    let rec = node.ceremony_record(ceremony_id).ok_or_else(|| {
        DaemonError::Config(format!("this node has no record of ceremony {ceremony_id}"))
    })?;
    if !rec.quarantined {
        return Err(DaemonError::Config(format!(
            "ceremony {ceremony_id} holds no quarantined share here"
        )));
    }
    node.drop_quarantine(ceremony_id)?;
    println!(
        "dropped the quarantined share of ceremony {ceremony_id} ({} of {})",
        rec.kind, rec.key_id
    );
    Ok(())
}

/// `discard-partial-key`: see [`Command::DiscardPartialKey`].
async fn discard_partial_key_command(
    cfg: &Config,
    key_id: &str,
    confirm_group_key: &str,
) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let confirm: [u8; GROUP_KEY_BYTES] = hex::decode(confirm_group_key.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            DaemonError::Config("--confirm-group-key must be 64 hex characters".into())
        })?;
    let node = offline_ceremony_node(cfg)?;
    let report = rutli_cosigner::ceremony::discard_partial_key(&node, key_id, &confirm).await?;
    println!(
        "discarded this node's file for {} (holders were {:?}); run this on every other holder, \
         then retry the DKG",
        report.key_id, report.holders
    );
    Ok(())
}

/// How long `rutli-cosigner refresh`'s ceremony intent is valid: the fence and part 1 on every
/// node happen within seconds of the call (the cosigners accept up to `intent_max_lifetime_secs`).
const REFRESH_INTENT_LIFETIME_MS: u64 = 120_000;

/// The cluster id a refresh intent names: `cluster_id` from this (client) config when set — pin
/// it in `client-refresher.json` to skip the probe — else what a majority of the roster reports
/// (`Capabilities.cluster_id`, each node verified under its own TLS name; [`agree_on_cluster_id`]).
///
/// `Ok(None)` means the roster does not agree on one. A TLS configuration that cannot be loaded is
/// an error, not "no cluster id": the caller would warn about the roster and hide the real cause.
///
/// [`agree_on_cluster_id`]: rutli_cosigner::intent::agree_on_cluster_id
async fn refresh_cluster_id(cfg: &Config) -> Result<Option<String>> {
    if let Some(id) = cfg.cluster_id.as_ref().filter(|id| !id.is_empty()) {
        return Ok(Some(id.clone()));
    }
    let tls = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls::load)
        .transpose()?;
    let mut answers: Vec<String> = Vec::new();
    for p in &cfg.peers {
        let Ok(mut c) = roster_signer_client(tls.as_ref(), p).await else {
            continue;
        };
        if let Ok(reply) = c
            .capabilities(rutli_cosigner::pb::CapabilitiesRequest {})
            .await
        {
            answers.push(reply.into_inner().cluster_id);
        }
    }
    let found = rutli_cosigner::intent::agree_on_cluster_id(&answers, cfg.peers.len());
    if answers
        .iter()
        .filter(|a| !a.is_empty())
        .collect::<std::collections::HashSet<_>>()
        .len()
        > 1
    {
        tracing::error!(
            ?answers,
            "the cosigners report DIFFERENT cluster ids — using the majority value, if any"
        );
    }
    Ok(found)
}

/// Operator command: connect to a running cosigner and drive a proactive refresh.
async fn refresh_command(
    cfg: &Config,
    key_id: &str,
    target: Option<String>,
    tls_server_name: Option<String>,
) -> Result<()> {
    let endpoint = refresh_endpoint(cfg, target)?;
    let channel = refresh_channel(cfg, &endpoint, tls_server_name).await?;
    let intent = signed_refresh_intent(cfg, key_id).await?;
    tracing::info!(%endpoint, %key_id, intent = intent.is_some(), "triggering proactive share refresh");
    let mut client = SignerClient::new(channel);
    let reply = client
        .refresh(RefreshRequest {
            key_id: key_id.to_string(),
            intent,
        })
        .await?
        .into_inner();
    println!(
        "refresh complete — group key unchanged: {}",
        hex::encode(reply.group_verifying_key)
    );
    Ok(())
}

/// The endpoint a refresh is sent to: the given target, else another roster peer, else the first.
fn refresh_endpoint(cfg: &Config, target: Option<String>) -> Result<String> {
    target
        .or_else(|| {
            cfg.peers
                .iter()
                .find(|p| p.identifier != cfg.identifier)
                .map(|p| p.endpoint.clone())
        })
        .or_else(|| cfg.peers.first().map(|p| p.endpoint.clone()))
        .ok_or_else(|| DaemonError::Config("no target endpoint for refresh".into()))
}

/// Connects to `endpoint` for a refresh: over mTLS when the config has TLS, else in the clear.
async fn refresh_channel(
    cfg: &Config,
    endpoint: &str,
    tls_server_name: Option<String>,
) -> Result<tonic::transport::Channel> {
    let channel = match &cfg.tls {
        Some(tls_cfg) => {
            let tls = rutli_cosigner::tls::load(tls_cfg)?;
            let same = |a: &str, b: &str| {
                a.trim()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(b.trim().trim_end_matches('/'))
            };
            let roster = cfg.peers.iter().find(|p| same(&p.endpoint, endpoint));
            let name = tls_server_name
                .or_else(|| roster.map(rutli_cosigner::config::PeerConfig::server_name))
                .or_else(|| tls_cfg.domain.clone())
                .ok_or_else(|| {
                    DaemonError::Config(format!(
                        "{endpoint} is not a roster endpoint: pass --tls-server-name (e.g. cosigner1)"
                    ))
                })?;
            // No call deadline: a refresh runs a whole ceremony across the mesh.
            operator_channel(endpoint, &tls, &name, roster, None).await?
        }
        None => {
            tonic::transport::Endpoint::from_shared(endpoint.to_string())
                .map_err(|e| DaemonError::Config(format!("bad endpoint {endpoint}: {e}")))?
                .connect()
                .await?
        }
    };
    Ok(channel)
}

/// The ceremony intent (refresh-fence remediation, L2): signed with the very certificate this
/// client presents, so every cosigner can check that a refresher (or, while signer_may_refresh,
/// the driver) asked for exactly this refresh — and the leader that it is this connection's.
async fn signed_refresh_intent(
    cfg: &Config,
    key_id: &str,
) -> Result<Option<rutli_cosigner::pb::SignedIntent>> {
    let intent = match &cfg.tls {
        Some(t) => {
            if let Some(cluster) = refresh_cluster_id(cfg).await? {
                let signer = rutli_cosigner::request_auth::NodeSigner::from_files(&t.cert, &t.key)?;
                let request_id = rutli_cosigner::intent::new_request_id();
                let intent = rutli_cosigner::intent::ceremony_intent(
                    &cluster,
                    rutli_cosigner::node::CeremonyKind::Refresh,
                    key_id,
                    request_id,
                    rutli_cosigner::intent::now_ms(),
                    REFRESH_INTENT_LIFETIME_MS,
                );
                println!(
                    "ceremony {} (intent signed by {} for cluster {cluster})",
                    rutli_cosigner::intent::ceremony_id_for(
                        rutli_cosigner::node::CeremonyKind::Refresh,
                        &request_id
                    ),
                    t.cert.display()
                );
                Some(rutli_cosigner::intent::sign_intent(&signer, &intent)?)
            } else {
                tracing::warn!(
                    "no cluster id: cluster_id is not set in this config and the roster does not \
                     agree on one (Capabilities) — refreshing WITHOUT a ceremony intent; cosigners \
                     with signing_policy.require_ceremony_intent refuse it"
                );
                None
            }
        }
        None => None,
    };
    Ok(intent)
}

/// What a report was compared with, for its first line.
fn expectation(expected: Option<&str>) -> String {
    match expected {
        Some(fp) => format!("expected {fp}"),
        None => "no expected fingerprint: the nodes' own report, compared with nothing".to_string(),
    }
}

/// Operator command: ask every cosigner for its view of `key_id` and check the cluster agrees on the
/// expected key. See [`rutli_cosigner::verify_key`]. `command` is the name it was run as
/// (`verify-key`, or `key show`, which may give no expectation).
async fn verify_key_command(
    cfg: &Config,
    command: &str,
    key_id: &str,
    expect_fingerprint: Option<&str>,
    sign_test: bool,
    json: bool,
) -> Result<()> {
    use rutli_cosigner::verify_key::check_views;

    let tls = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls::load)
        .transpose()?;
    let probe = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls_probe::TlsProbe::new)
        .transpose()?;
    let mut peers = cfg.peers.clone();
    peers.sort_by_key(|p| p.identifier);
    let roster: Vec<u16> = peers.iter().map(|p| p.identifier).collect();

    let (views, clients) = collect_node_views(tls.as_ref(), probe.as_ref(), &peers, key_id).await;
    let mut report = check_views(key_id, expect_fingerprint, &roster, cfg.threshold, &views);

    if sign_test {
        if report.ok {
            let probe = probe.as_ref();
            run_sign_test(&mut report, probe, &peers, clients, cfg.threshold, key_id).await;
        } else {
            report
                .problems
                .push("sign test skipped: the nodes' views are inconsistent".into());
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_verify_report(command, key_id, &report);
    }
    if report.ok {
        Ok(())
    } else {
        Err(DaemonError::Ceremony(format!(
            "{command}: {} problem(s)",
            report.problems.len()
        )))
    }
}

/// The Signer client of one roster node, or why it could not be made.
type NodeClient = Result<SignerClient<tonic::transport::Channel>>;

/// Asks every roster node for its view of `key_id`; returns the views and the clients used.
async fn collect_node_views(
    tls: Option<&rutli_cosigner::tls::Tls>,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    peers: &[rutli_cosigner::config::PeerConfig],
    key_id: &str,
) -> (
    Vec<rutli_cosigner::verify_key::NodeView>,
    Vec<(u16, NodeClient)>,
) {
    use rutli_cosigner::pb::KeyStatusRequest;
    use rutli_cosigner::verify_key::NodeView;

    let mut views = Vec::new();
    let mut clients = Vec::new();
    for p in peers {
        // Each node verified under its own name, so one node's certificate cannot answer for
        // another and make an inconsistent cluster look consistent.
        let client = roster_signer_client(tls, p).await;
        let status = match &client {
            Ok(c) => match c
                .clone()
                .key_status(KeyStatusRequest {
                    key_id: key_id.to_string(),
                })
                .await
            {
                Ok(r) => Ok(r.into_inner()),
                Err(s) => Err(explain_status(&s, probe, &p.endpoint, &p.server_name()).await),
            },
            Err(e) => Err(explain_unreachable(e, probe, &p.endpoint, &p.server_name()).await),
        };
        views.push(NodeView {
            identifier: p.identifier,
            endpoint: p.endpoint.clone(),
            status,
        });
        clients.push((p.identifier, client));
    }
    (views, clients)
}

/// Runs the sign test for every t-subset of the roster, leader rotating, and records each result.
async fn run_sign_test(
    report: &mut rutli_cosigner::verify_key::VerifyReport,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    peers: &[rutli_cosigner::config::PeerConfig],
    clients: Vec<(u16, NodeClient)>,
    threshold: u16,
    key_id: &str,
) {
    use rutli_cosigner::verify_key::sign_test_plan;

    let roster: Vec<u16> = peers.iter().map(|p| p.identifier).collect();
    // Every t-subset, leader rotating: every share and every possible quorum is exercised.
    let clients: std::collections::BTreeMap<u16, _> = clients.into_iter().collect();
    let endpoints: std::collections::BTreeMap<u16, (&str, String)> = peers
        .iter()
        .map(|p| (p.identifier, (p.endpoint.as_str(), p.server_name())))
        .collect();
    for (leader, signers) in sign_test_plan(&roster, threshold) {
        // A fresh challenge per call: each signature is bound to this run and this quorum.
        let mut challenge = [0u8; rutli_cosigner::verify_key::SIGN_TEST_CHALLENGE_LEN];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut challenge);
        let (Some((endpoint, server_name)), Some(client)) =
            (endpoints.get(&leader), clients.get(&leader))
        else {
            // Through the report, so that it fails and names no fingerprint.
            report.record_signature(
                leader,
                &signers,
                &challenge,
                Err("the leader is not in the roster".into()),
            );
            continue;
        };
        let call = SignTestCall {
            endpoint,
            server_name: server_name.as_str(),
            key_id,
            signers: &signers,
            challenge: &challenge,
        };
        let result = sign_test_once(client, probe, &call).await;
        report.record_signature(leader, &signers, &challenge, result);
    }
}

/// What one `CeremonySignTest` call asks of its leader.
struct SignTestCall<'a> {
    endpoint: &'a str,
    server_name: &'a str,
    key_id: &'a str,
    signers: &'a [u16],
    challenge: &'a [u8; rutli_cosigner::verify_key::SIGN_TEST_CHALLENGE_LEN],
}

/// One `CeremonySignTest` call to the leader: `(message, signature)`, or the explained error.
async fn sign_test_once(
    client: &NodeClient,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    call: &SignTestCall<'_>,
) -> std::result::Result<(Vec<u8>, Vec<u8>), String> {
    use rutli_cosigner::pb::CeremonySignTestRequest;

    let (endpoint, server_name) = (call.endpoint, call.server_name);
    match client {
        Ok(c) => match c
            .clone()
            .ceremony_sign_test(CeremonySignTestRequest {
                key_id: call.key_id.to_string(),
                signers: call.signers.iter().map(|&s| u32::from(s)).collect(),
                challenge: call.challenge.to_vec(),
            })
            .await
        {
            Ok(r) => {
                let r = r.into_inner();
                Ok((r.message, r.signature))
            }
            Err(s) => Err(explain_status(&s, probe, endpoint, server_name).await),
        },
        Err(e) => Err(explain_unreachable(e, probe, endpoint, server_name).await),
    }
}

/// Prints the `verify-key` / `key show` report of a FROST key as plain text.
fn print_verify_report(
    command: &str,
    key_id: &str,
    report: &rutli_cosigner::verify_key::VerifyReport,
) {
    println!(
        "{command} {key_id} (FROST) — {}",
        expectation(report.expected_fingerprint.as_deref())
    );
    for n in &report.nodes {
        print_verify_node(n);
    }
    if let (Some(g), Some(d)) = (&report.group_verifying_key, &report.pkp_digest) {
        println!("  group key {g}\n  pkp digest {d}");
    }
    if let Some(fp) = &report.fingerprint {
        println!("  fingerprint {fp}");
    }
    if let (Some(origin), Some(epoch), Some(refreshes)) =
        (&report.origin, report.epoch, report.refresh_count)
    {
        println!(
            "  origin {origin} epoch {epoch} refreshes {refreshes} threshold {}",
            report.threshold
        );
    }
    if let Some(v) = report.sign_test_message_version {
        println!("  sign test message version {v}");
    }
    for s in &report.sign_test {
        println!(
            "  sign test by {:?} led by node {}: {}",
            s.signers,
            s.leader,
            s.error
                .as_deref()
                .unwrap_or("ok (verify_strict under the Canton key)")
        );
    }
    for p in &report.problems {
        println!("  PROBLEM: {p}");
    }
    println!("{}", if report.ok { "OK" } else { "FAILED" });
}

/// Prints one node's row of the `verify-key` report.
fn print_verify_node(n: &rutli_cosigner::verify_key::NodeRow) {
    match &n.error {
        Some(e) => println!("  node {} {}: {e}", n.identifier, n.endpoint),
        None => println!(
            "  node {} {}: fp {} digest {} own-share {} origin {} ceremony {:?} refreshes {}{}",
            n.identifier,
            n.endpoint,
            n.fingerprint,
            n.pkp_digest,
            if n.own_share_in_package {
                "ok"
            } else {
                "MISMATCH"
            },
            n.origin,
            n.ceremony_id,
            n.refresh_count,
            if n.carried_for.is_empty() {
                String::new()
            } else {
                format!(
                    " carried-for {} usage {:?}",
                    n.carried_for, n.recorded_usage
                )
            }
        ),
    }
}

/// Operator command: ask every cosigner for its own copy of hosted key `key_id` and check the
/// cluster serves one key with the expected Canton fingerprint. See
/// [`rutli_cosigner::verify_hosted`]. `command` is the name it was run as (`verify-hosted`, or `key
/// show`, which may give no expectation).
async fn verify_hosted_command(
    cfg: &Config,
    command: &str,
    key_id: &str,
    expect_fingerprint: Option<&str>,
    json: bool,
) -> Result<()> {
    use rutli_cosigner::verify_hosted::check_hosted_views;

    let tls = cfg
        .tls
        .as_ref()
        .map(rutli_cosigner::tls::load)
        .transpose()?;
    let mut peers = cfg.peers.clone();
    peers.sort_by_key(|p| p.identifier);
    let roster: Vec<u16> = peers.iter().map(|p| p.identifier).collect();
    let views = collect_hosted_views(tls.as_ref(), &peers, key_id).await;
    let report = check_hosted_views(key_id, expect_fingerprint, &roster, &views);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_hosted_report(command, key_id, &report);
    }
    if report.ok {
        Ok(())
    } else {
        Err(DaemonError::Config(format!(
            "{command}: {} problem(s)",
            report.problems.len()
        )))
    }
}

/// Asks every roster node for its own copy of hosted key `key_id`, one view per node.
async fn collect_hosted_views(
    tls: Option<&rutli_cosigner::tls::Tls>,
    peers: &[rutli_cosigner::config::PeerConfig],
    key_id: &str,
) -> Vec<rutli_cosigner::verify_hosted::HostedView> {
    use rutli_cosigner::pb::HostedKeyStatusRequest;
    use rutli_cosigner::verify_hosted::HostedView;

    let mut views = Vec::new();
    for p in peers {
        // Each node verified under its own name (M3), so one node's certificate cannot answer for
        // another and make a key missing on one node look present everywhere.
        let status = match roster_signer_client(tls, p).await {
            Ok(mut c) => c
                .hosted_key_status(HostedKeyStatusRequest {
                    key_id: key_id.to_string(),
                })
                .await
                .map(tonic::Response::into_inner)
                .map_err(|s| status_text(&s)),
            Err(e) => Err(format!("unreachable: {}", error_chain(&e))),
        };
        views.push(HostedView {
            identifier: p.identifier,
            endpoint: p.endpoint.clone(),
            status,
        });
    }
    views
}

/// Prints the `verify-hosted` / `key show` report of a hosted key as plain text.
fn print_hosted_report(
    command: &str,
    key_id: &str,
    report: &rutli_cosigner::verify_hosted::HostedReport,
) {
    println!(
        "{command} {key_id} (hosted) — {}",
        expectation(report.expected_fingerprint.as_deref())
    );
    for n in &report.nodes {
        match &n.error {
            Some(e) => println!("  node {} {}: {e}", n.identifier, n.endpoint),
            None => println!(
                "  node {} {}: {} fp {} created_at {}",
                n.identifier, n.endpoint, n.spec, n.fingerprint, n.created_at
            ),
        }
    }
    match (&report.spec, &report.public_key_der) {
        (Some(spec), Some(der)) if der.is_empty() && report.ok => println!(
            "  {spec}: a symmetric key has no public key or fingerprint — every node holds a key of \
             this spec under the id; that it is the same key is not shown"
        ),
        (_, Some(der)) if !der.is_empty() => println!("  public key (SPKI) {der}"),
        _ => {}
    }
    if let Some(fp) = &report.fingerprint {
        println!("  fingerprint {fp}");
    }
    for p in &report.problems {
        println!("  PROBLEM: {p}");
    }
    println!("{}", if report.ok { "OK" } else { "FAILED" });
}

/// `key fingerprint`: the Canton fingerprint of a public key file, alone on stdout; what the file
/// was read as goes to stderr. Offline. See [`rutli_cosigner::key_cli::parse_public_input`].
fn key_fingerprint_command(path: &std::path::Path) -> Result<()> {
    use std::io::Read;
    let limit = rutli_cosigner::key_cli::MAX_PUBLIC_KEY_INPUT as u64 + 1;
    let mut input = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(limit).read_to_end(&mut input))
        .map_err(|e| DaemonError::Config(format!("{}: {e}", path.display())))?;
    let key = rutli_cosigner::key_cli::parse_public_input(&input)?;
    eprintln!("{} public key, read as {}", key.spec_name(), key.format);
    println!("{}", key.public.fingerprint());
    Ok(())
}

/// Connect and call deadlines of the operator commands' Signer clients.
const OPERATOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const OPERATOR_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A Signer client for an operator command, with bounded connect and call times. Plaintext without
/// `tls` (dev); with it, see [`roster_signer_client`].
async fn signer_client(
    endpoint: &str,
    tls: Option<tonic::transport::ClientTlsConfig>,
) -> Result<SignerClient<tonic::transport::Channel>> {
    let mut ep = tonic::transport::Endpoint::from_shared(endpoint.to_string())
        .map_err(|e| DaemonError::Config(format!("bad endpoint {endpoint}: {e}")))?
        .connect_timeout(OPERATOR_CONNECT_TIMEOUT)
        .timeout(OPERATOR_CALL_TIMEOUT);
    if let Some(tls) = tls {
        ep = ep.tls_config(tls)?;
    }
    Ok(SignerClient::new(ep.connect().await?))
}

/// A Signer client for roster node `p` (operator commands are Signer API clients, not mesh peers):
/// verified under the node's own server name and — when this config lists `tls_spki_sha256` for
/// it — its key, through the same dial as the mesh. A client config need not pin.
async fn roster_signer_client(
    tls: Option<&rutli_cosigner::tls::Tls>,
    p: &rutli_cosigner::config::PeerConfig,
) -> Result<SignerClient<tonic::transport::Channel>> {
    match tls {
        Some(t) => Ok(SignerClient::new(
            operator_channel(
                &p.endpoint,
                t,
                &p.server_name(),
                Some(p),
                Some(OPERATOR_CALL_TIMEOUT),
            )
            .await?,
        )),
        None => signer_client(&p.endpoint, None).await,
    }
}

/// An operator command's TLS channel to `endpoint`, verified under `server_name`: through the
/// pinned dial when `roster` (the roster entry of that endpoint) lists pins, else tonic's own TLS.
/// `call_timeout` bounds each call (`None`: no deadline).
async fn operator_channel(
    endpoint: &str,
    tls: &rutli_cosigner::tls::Tls,
    server_name: &str,
    roster: Option<&rutli_cosigner::config::PeerConfig>,
    call_timeout: Option<std::time::Duration>,
) -> Result<tonic::transport::Channel> {
    let deadline = |ep: tonic::transport::Endpoint| {
        let ep = ep.connect_timeout(OPERATOR_CONNECT_TIMEOUT);
        match call_timeout {
            Some(t) => ep.timeout(t),
            None => ep,
        }
    };
    let pins = roster
        .map(rutli_cosigner::config::PeerConfig::tls_spki_pins)
        .transpose()?
        .flatten();
    if let Some(pins) = pins {
        let dial = tls.dial_as(server_name, Some(pins), roster.map_or(0, |p| p.identifier))?;
        Ok(deadline(dial.endpoint(endpoint)?)
            .connect_with_connector(dial.connector())
            .await?)
    } else {
        let ep = tonic::transport::Endpoint::from_shared(endpoint.to_string())
            .map_err(|e| DaemonError::Config(format!("bad endpoint {endpoint}: {e}")))?;
        Ok(deadline(ep)
            .tls_config(tls.client_for(server_name))?
            .connect()
            .await?)
    }
}

/// Startup log of the peer pins: one line per roster peer, and a warning (with
/// `rutli_peer_pins_unpinned`) for every peer accepted by name alone.
fn log_peer_pins(cfg: &Config) {
    let mut unpinned = Vec::new();
    for p in &cfg.peers {
        match &p.tls_spki_sha256 {
            Some(pins) => {
                tracing::info!(peer = p.identifier, cn = %p.client_cn(), ?pins, "peer {} TLS key pins", p.identifier);
            }
            None => unpinned.push(p.identifier),
        }
    }
    metrics::gauge!(rutli_cosigner::metrics::PEER_PINS_UNPINNED).set(unpinned.len() as f64);
    if !unpinned.is_empty() {
        tracing::warn!(
            ?unpinned,
            "tls.require_peer_pins is off (set to false) and these peers have no tls_spki_sha256: any \
             certificate with their name under the cluster CA is accepted as them — a replaced node's \
             old certificate, or one minted by whoever holds the CA key; pin them (`rutli-cosigner tls \
             spki <cert>`) and remove the opt-out"
        );
    }
}

/// `tls spki <CERT>...`: the pin of each certificate file.
fn tls_spki_files_command(certs: &[std::path::PathBuf]) -> Result<()> {
    for c in certs {
        let pin = rutli_cosigner::tls::spki_sha256_of_pem_file(c)?;
        println!("{}  {}", hex::encode(pin), c.display());
    }
    Ok(())
}

/// `tls spki --peers`: the key each roster node presents now, against its pins in this config.
/// Exits non-zero when a node presents a key its pins do not list, or cannot be reached.
async fn tls_spki_peers_command(cfg: &Config) -> Result<()> {
    let tls_cfg = cfg
        .tls
        .as_ref()
        .ok_or_else(|| DaemonError::Config("tls spki --peers needs tls in the config".into()))?;
    let tls = rutli_cosigner::tls::load(tls_cfg)?;
    let mut bad = 0;
    for p in &cfg.peers {
        let dial = tls.dial_as(&p.server_name(), None, p.identifier)?;
        let pins = p.tls_spki_pins()?;
        match dial.presented_key(&p.endpoint).await {
            Ok((cn, key)) => {
                let verdict = match &pins {
                    Some(list) if list.contains(&key) => "pinned",
                    Some(_) => {
                        bad += 1;
                        "NOT PINNED"
                    }
                    None => "no pins configured",
                };
                println!(
                    "peer {} {} ({cn}): {}  {verdict}",
                    p.identifier,
                    p.endpoint,
                    hex::encode(key)
                );
            }
            Err(e) => {
                bad += 1;
                println!("peer {} {}: unreachable: {e}", p.identifier, p.endpoint);
            }
        }
    }
    if bad == 0 {
        Ok(())
    } else {
        Err(DaemonError::Config(format!(
            "tls spki --peers: {bad} node(s) not pinned or unreachable"
        )))
    }
}

/// A gRPC status for the operator: code, message, and the transport error behind it — a refused
/// handshake is only "transport error" without its source (`UnknownCA`, `UnknownIssuer`, ...), which
/// is what the CA rotation's negative control greps for (docs/ca-rotation.md, Phase D).
fn status_text(s: &tonic::Status) -> String {
    let mut out = format!("{:?}: {}", s.code(), s.message());
    append_sources(&mut out, std::error::Error::source(s));
    out
}

/// [`status_text`], plus — for a transport failure (a status with an error behind it; a status the
/// node *sent* has none) — how the node refuses this client at the TLS layer, if it does. The RPC
/// error alone may say only "connection closed" or "broken pipe" where the node sent `UnknownCA`
/// (a TLS 1.3 race, see [`rutli_cosigner::tls_probe`]).
async fn explain_status(
    s: &tonic::Status,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    endpoint: &str,
    server_name: &str,
) -> String {
    let text = status_text(s);
    if std::error::Error::source(s).is_none() {
        return text;
    }
    with_tls_refusal(text, probe, endpoint, server_name).await
}

/// `unreachable: …` for a failed connect, plus the node's TLS refusal if it gives one.
async fn explain_unreachable(
    e: &DaemonError,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    endpoint: &str,
    server_name: &str,
) -> String {
    let text = format!("unreachable: {}", error_chain(e));
    match e {
        DaemonError::Transport(_) => with_tls_refusal(text, probe, endpoint, server_name).await,
        _ => text,
    }
}

/// The probe verifies the node under `server_name`, the peer's own name (M3), as the RPC did.
async fn with_tls_refusal(
    text: String,
    probe: Option<&rutli_cosigner::tls_probe::TlsProbe>,
    endpoint: &str,
    server_name: &str,
) -> String {
    // The RPC already carried the alert: nothing to add.
    if text.contains("fatal alert") {
        return text;
    }
    match probe {
        Some(p) => match p.refusal_as(endpoint, server_name).await {
            Some(r) => format!("{text} (TLS probe: {r})"),
            None => text,
        },
        None => text,
    }
}

/// An error and every error behind it, `a: b: c`, skipping a source already in the text.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    append_sources(&mut out, e.source());
    out
}

fn append_sources(out: &mut String, mut source: Option<&(dyn std::error::Error + 'static)>) {
    while let Some(e) = source {
        let text = e.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = e.source();
    }
}

/// `backup-retain`: see [`Command::BackupRetain`].
fn backup_retain_command(
    cfg: &Config,
    dir: &std::path::Path,
    dry_run: bool,
    min_proof_age_days: u64,
    keep_older_epochs: usize,
    keep_count: usize,
) -> Result<()> {
    use rutli_cosigner::backup_retain::{self as r, Skip, Verdict};
    let settings = r::Settings {
        node: cfg.identifier,
        cluster_uuid: cfg.keyfile.cluster_uuid.clone(),
        min_proof_age_ms: min_proof_age_days.saturating_mul(MILLIS_PER_DAY),
        keep_older_epochs,
        keep_count,
    };
    let node = cfg.identifier;
    let (plan, version1) = r::run_with_warnings(
        dir,
        &cfg.data_dir.join("keys"),
        &settings,
        rutli_cosigner::intent::now_ms(),
        dry_run,
    )
    .map_err(|e| DaemonError::Config(format!("backup-retain: {e}")))?;
    let (mut deleted, mut kept) = (0, 0);
    for (name, verdict) in &plan.verdicts {
        match verdict {
            Verdict::Keep(why) => {
                kept += 1;
                println!(
                    "BACKUP_RETENTION node={node} archive={name} verdict=keep reason={}",
                    why.code()
                );
            }
            Verdict::DeleteOlderEpoch { covered_by } => {
                deleted += 1;
                println!(
                    "BACKUP_RETENTION node={node} archive={name} verdict={} reason=older-epoch covered-by={covered_by}",
                    if dry_run { "would-delete" } else { "deleted" }
                );
            }
            Verdict::DeleteCountCap => {
                deleted += 1;
                println!(
                    "BACKUP_RETENTION node={node} archive={name} verdict={} reason=count-cap",
                    if dry_run { "would-delete" } else { "deleted" }
                );
            }
        }
    }
    match &plan.skip {
        Some(Skip::Closed(why)) => {
            println!("BACKUP_RETENTION_SKIPPED node={node} mode=nothing-deleted reason=\"{why}\"");
        }
        Some(Skip::CapOnly(why)) => {
            println!("BACKUP_RETENTION_SKIPPED node={node} mode=count-cap-only reason=\"{why}\"");
        }
        None => {}
    }
    // Version 1 proofs still count in 0.5; version 1 goes in 0.6 (issue #325).
    for (key, epoch) in version1 {
        println!(
            "BACKUP_RETENTION_WARNING node={node} key={key} epoch={epoch} proof=version-1 \
             note=\"the proof of this epoch was recorded from a version 1 sign test; re-run \
             verify-key --sign-test and keyfile prove on 0.5 or later\""
        );
    }
    println!("BACKUP_RETENTION_DONE node={node} archives={} kept={kept} deleted={deleted} dry_run={dry_run}", plan.verdicts.len());
    Ok(())
}

/// `residue-scan`: see [`Command::ResidueScan`] and [`rutli_cosigner::residue`]. Exits the process.
fn residue_scan_command(
    config_path: &std::path::Path,
    backups: &[std::path::PathBuf],
    legacy_master_env: Option<&str>,
    json: bool,
) -> ! {
    let fail = |msg: String| -> ! {
        eprintln!("rutli-cosigner residue-scan: {msg}");
        std::process::exit(2)
    };
    let cfg = Config::load(config_path).unwrap_or_else(|e| fail(e.to_string()));
    let sealer = match &cfg.share_seal {
        Some(seal_cfg) => match rutli_cosigner::seal::SealKeys::load(seal_cfg, cfg.identifier) {
            Ok(keys) => Some(keys.sealer(cfg.identifier).with_keyfile(&cfg.keyfile)),
            Err(e) => fail(format!("the seal keys do not load: {e}")),
        },
        None => None,
    };
    // The master is read, derived and dropped here; only this node's derived DEK goes on, in a
    // wiped buffer, and it is compared in constant time.
    let legacy_dek = legacy_master_env.map(|var| {
        let master = rutli_cosigner::seal::read_master_env(var)
            .unwrap_or_else(|e| fail(format!("--legacy-master-env: {e}")));
        rutli_cosigner::seal::derive_share_dek(master.as_bytes(), cfg.identifier)
    });
    let input = rutli_cosigner::residue::ScanInput {
        data_dir: &cfg.data_dir,
        node: cfg.identifier,
        cluster_uuid: cfg.keyfile.cluster_uuid.as_deref(),
        sealer: sealer.as_ref(),
        backups,
        legacy_dek,
        config_names_secret_env: cfg
            .share_seal
            .as_ref()
            .is_some_and(|s| s.secret_env.is_some()),
    };
    let report = rutli_cosigner::residue::scan(&input);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => fail(e.to_string()),
        }
    } else {
        print!("{}", report.text());
    }
    std::process::exit(report.exit_code())
}

/// Back up the (sealed) key-share files from data_dir/keys to `out`. Shares are encrypted at rest
/// when sealing is enabled, so the backup carries no plaintext key material.
fn backup_command(cfg: &Config, out: &std::path::Path) -> Result<()> {
    let src = cfg.data_dir.join("keys");
    std::fs::create_dir_all(out)?;
    let n = copy_dir_files(&src, out, true)?;
    println!(
        "backed up {n} share file(s) from {} to {}",
        src.display(),
        out.display()
    );
    // The node's sign journals (audit C2): its own record of every share it released, which
    // `audit-cross-check` compares with the driver's audit log. Never restored over a live journal.
    let journal = cfg.data_dir.join("journal");
    if journal.is_dir() {
        let segments = copy_journal(&journal, &out.join("journal"))?;
        println!(
            "backed up {segments} sign-journal segment(s) to {}",
            out.join("journal").display()
        );
    }
    // The break-glass "cleared delete intent" markers (empty files): `restore` merges them, so a
    // node restored after an undelete keeps ignoring that tombstone (audit F7).
    let cleared = src.join(rutli_cosigner::keystore::CLEARED_DIR);
    if cleared.is_dir() {
        let dst = out.join(rutli_cosigner::keystore::CLEARED_DIR);
        std::fs::create_dir_all(&dst)?;
        let mut markers = 0;
        for entry in std::fs::read_dir(&cleared)? {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_file() && !name.to_string_lossy().starts_with('.') {
                std::fs::copy(entry.path(), dst.join(&name))?;
                markers += 1;
            }
        }
        println!(
            "backed up {markers} cleared-delete-intent marker(s) to {}",
            dst.display()
        );
    }
    if cfg.share_seal.is_none() {
        tracing::warn!("shares are NOT sealed — this backup contains plaintext key shares");
    }
    Ok(())
}

/// Container readiness probe — see [`Command::Health`]. Exits the process: 0 ready, 1 not.
fn health_command(cfg: &Config) -> ! {
    match readiness(cfg) {
        Ok(()) => {
            println!("ready");
            std::process::exit(0)
        }
        Err(reason) => {
            println!("not ready: {reason}");
            std::process::exit(1)
        }
    }
}

fn readiness(cfg: &Config) -> std::result::Result<(), String> {
    // check_dir rather than KeyStore::open: open would mkdir a missing key dir, and a probe must not
    // change what it inspects.
    KeyStore::check_dir(&cfg.data_dir.join("keys")).map_err(|e| e.to_string())?;

    // Prove the server is up with a bare TCP connect: the port speaks mTLS, and the probe needs no
    // client cert to know something is listening. Dial the local listen address, never this node's
    // own DNS name: a not-ready pod normally loses its Service DNS record, so a probe that resolved
    // itself would keep itself not-ready forever (the shipped headless Service publishes not-ready
    // addresses, but the probe must not depend on that).
    let listen: std::net::SocketAddr = cfg
        .listen
        .parse()
        .map_err(|e| format!("bad listen addr {}: {e}", cfg.listen))?;
    let target = match listen.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, listen.port()))
        }
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, listen.port()))
        }
        _ => listen,
    };
    std::net::TcpStream::connect_timeout(&target, std::time::Duration::from_secs(2))
        .map_err(|e| format!("gRPC listener {target} not accepting connections: {e}"))?;
    Ok(())
}

/// `restore`: see [`Command::Restore`] and [`rutli_cosigner::restore`].
fn restore_command(
    cfg: &Config,
    from: &std::path::Path,
    force: bool,
    glass: Option<&rutli_cosigner::restore::BreakGlass>,
) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let keystore = match &cfg.share_seal {
        Some(_) => offline_keystore(cfg)?,
        None => KeyStore::open(cfg.data_dir.join("keys"))?,
    };
    let plan = rutli_cosigner::restore::plan(&keystore, from, force, glass)?;
    for (key_id, why) in &plan.skipped {
        println!("  {key_id}: unchanged ({why})");
    }
    let n = rutli_cosigner::restore::apply(&keystore, &plan, false)?;
    for (key_id, _) in &plan.install {
        println!(
            "  {key_id}: restored{}",
            if plan.broke_glass.contains(key_id) {
                " (BREAK-GLASS)"
            } else {
                ""
            }
        );
    }
    for marker in &plan.cleared {
        println!("  .cleared/{marker}: cleared delete intent marker merged");
    }
    println!(
        "restored {n} key file(s) from {} into {}. At its next start this node compares every share \
         with its peers and refuses to sign with one that is behind (rutli_stale_share).",
        from.display(),
        keystore.dir().display()
    );
    Ok(())
}

/// Open this node's keystore for an offline command (export/import), with sealing configured.
///
/// Hosted keys are always sealed at rest, so the seal secret is required — which is exactly the
/// second factor that makes these commands safe as CLI operations: host access alone is not enough.
fn offline_keystore(cfg: &Config) -> Result<KeyStore> {
    let sealer = offline_sealer(cfg)?;
    KeyStore::open_with_sealer(cfg.data_dir.join("keys"), Some(sealer))
}

/// This node's sealer, for an offline command. Every such command handles key material, which is
/// never stored unsealed — so no share_seal, no command.
fn offline_sealer(cfg: &Config) -> Result<Arc<rutli_cosigner::seal::Sealer>> {
    let seal_cfg = cfg.share_seal.as_ref().ok_or_else(|| {
        DaemonError::Config(
            "share_seal is not configured — cluster-hosted keys and imported shares are always \
             sealed, so this command refuses to run without it"
                .into(),
        )
    })?;
    let keys = rutli_cosigner::seal::SealKeys::load(seal_cfg, cfg.identifier)?;
    Ok(Arc::new(
        keys.sealer(cfg.identifier).with_keyfile(&cfg.keyfile),
    ))
}

/// Say which key-file format this node writes and what it accepts (audit M4 rollout).
fn log_keyfile_policy(cfg: &Config) {
    let k = &cfg.keyfile;
    tracing::info!(
        write_version = k.write_version,
        accept_v1 = k.accept_v1,
        cluster_uuid = k.cluster_uuid.as_deref().unwrap_or("<unset>"),
        "key-file format"
    );
    if cfg.share_seal.is_some() && k.write_version == 1 {
        tracing::info!(
            "keyfile.write_version is 1: new key files carry no bound header (v1) — set \
             keyfile.cluster_uuid and write_version 2 on every node once the whole cluster runs this \
             release (docs/disaster-recovery.md, key-file format v2)"
        );
    }
}

/// `rutli_keyfiles{format, dek}`: how many key files are in each format and under which DEK —
/// what a v2 migration and a DEK rotation watch go to zero.
fn publish_keyfile_gauges(keystore: &KeyStore) {
    use rutli_cosigner::seal::DekUse;
    let Ok(paths) = keystore.key_file_paths() else {
        return;
    };
    let mut counts = std::collections::BTreeMap::new();
    for path in paths {
        let (format, dek) = match keystore.file_state(&path) {
            Ok(Some((v, d))) => (
                if v == 2 { "v2" } else { "v1" },
                match d {
                    DekUse::Current => "current",
                    DekUse::Previous(_) => "previous",
                    DekUse::Unknown => "unknown",
                },
            ),
            _ => ("plaintext", "none"),
        };
        *counts.entry((format, dek)).or_insert(0usize) += 1;
    }
    for format in ["v1", "v2", "plaintext"] {
        for dek in ["current", "previous", "unknown", "none"] {
            let n = counts.get(&(format, dek)).copied().unwrap_or(0);
            metrics::gauge!(rutli_cosigner::metrics::KEYFILES, "format" => format, "dek" => dek)
                .set(n as f64);
        }
    }
}

/// `seal …`: offline seal-bundle tooling. See [`SealCommand`].
fn seal_command(command: SealCommand) -> Result<()> {
    match command {
        SealCommand::SplitLegacy {
            nodes,
            out_dir,
            master_env,
        } => seal_split_legacy(&nodes, &out_dir, &master_env)?,
        SealCommand::NewNode { node, out } => seal_new_node(node, &out)?,
        SealCommand::Inspect { r#in } => seal_inspect(&r#in)?,
        SealCommand::RotateDek { r#in, out } => seal_rotate_dek(&r#in, &out)?,
        SealCommand::DropPrevious { r#in, out } => seal_drop_previous(&r#in, &out)?,
    }
    Ok(())
}

/// `seal split-legacy`: writes one bundle per node from the legacy master; prints the pins.
fn seal_split_legacy(nodes: &[u16], out_dir: &std::path::Path, master_env: &str) -> Result<()> {
    use rutli_cosigner::seal::NodeSealBundle;
    let mut ids = nodes.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != nodes.len() || ids.contains(&0) {
        return Err(DaemonError::Config(
            "--nodes must list distinct node identifiers ≥ 1".into(),
        ));
    }
    let master = rutli_cosigner::seal::read_master_env(master_env)?;
    std::fs::create_dir_all(out_dir)?;
    let mut pins = Vec::new();
    for &id in &ids {
        let bundle = NodeSealBundle::from_legacy_master(master.as_bytes(), id);
        let path = out_dir.join(format!("node-{id}.json"));
        write_new_private_file(&path, &bundle.to_json()?)?;
        pins.push((id, hex::encode(bundle.dist_public_key()), path));
    }
    let commitment = hex::encode(rutli_cosigner::wrap::legacy_commitment_key(
        master.as_bytes(),
    ));
    drop(master);
    print_split_legacy_summary(&commitment, &pins);
    Ok(())
}

/// Prints the files written by `seal split-legacy` and the public values to pin.
fn print_split_legacy_summary(commitment: &str, pins: &[(u16, String, std::path::PathBuf)]) {
    for (id, _, path) in pins {
        println!(
            "wrote {} (node {id}: its share DEK + distribution seed, nothing else)",
            path.display()
        );
    }
    println!("\nPublic values to pin (identical on every node; not secret):");
    println!("  hosted_keys.commitment_key = {commitment}");
    for (id, pk, _) in pins {
        println!("  peers[identifier={id}].dist_public_key = {pk}");
    }
    println!("\nHelm values (deploy/helm/rutli-cosigner, topology: perNode):");
    println!("hostedKeys:\n  commitmentKey: \"{commitment}\"\nnodes:");
    for (id, pk, _) in pins {
        println!("  - id: {id}\n    distPublicKey: \"{pk}\"");
    }
    println!(
        "\nEach file is ONE node's secret: create one Secret per node from it, delete the \
         local copies, and never put two nodes' bundles in one place."
    );
}

/// `seal new-node`: writes a bundle of fresh random keys for node `node` of a new cluster.
fn seal_new_node(node: u16, out: &std::path::Path) -> Result<()> {
    use rutli_cosigner::seal::NodeSealBundle;
    if node == 0 {
        return Err(DaemonError::Config("--node must be ≥ 1".into()));
    }
    let bundle = NodeSealBundle::random(node);
    write_new_private_file(out, &bundle.to_json()?)?;
    println!("wrote {} (node {node}, fresh random keys)", out.display());
    println!(
        "  dist_public_key = {}",
        hex::encode(bundle.dist_public_key())
    );
    println!(
        "A new cluster also needs one hosted_keys.commitment_key, the same on every node: \
         `openssl rand -hex 32`."
    );
    Ok(())
}

/// `seal inspect`: prints a bundle's node, `dist_public_key` and DEK ids (never its secrets).
fn seal_inspect(input: &std::path::Path) -> Result<()> {
    use rutli_cosigner::seal::NodeSealBundle;
    let bytes = zeroize::Zeroizing::new(std::fs::read(input)?);
    let bundle = NodeSealBundle::parse(&bytes)?;
    println!("node {}", bundle.node);
    println!("dist_public_key {}", hex::encode(bundle.dist_public_key()));
    println!(
        "share_dek id {} (+{} previous)",
        bundle.dek_id(),
        bundle.previous_count()
    );
    Ok(())
}

/// `seal rotate-dek`: writes the bundle with a fresh share DEK, the current one kept as previous.
fn seal_rotate_dek(input: &std::path::Path, out: &std::path::Path) -> Result<()> {
    use rutli_cosigner::seal::NodeSealBundle;
    let bundle = NodeSealBundle::parse(&zeroize::Zeroizing::new(std::fs::read(input)?))?;
    let rotated = bundle.rotated();
    write_new_private_file(out, &rotated.to_json()?)?;
    println!(
        "wrote {} (node {}): share_dek id {} (new), previous {} — dist_public_key unchanged",
        out.display(),
        rotated.node,
        rotated.dek_id(),
        bundle.dek_id()
    );
    println!(
        "Next: replace node {}'s seal Secret with it, restart the node (it re-seals every key \
         file under the new DEK at start), check `rutli-cosigner keyfile status`, take a \
         backup, then `seal drop-previous`.",
        rotated.node
    );
    Ok(())
}

/// `seal drop-previous`: writes the bundle without its previous share DEKs.
fn seal_drop_previous(input: &std::path::Path, out: &std::path::Path) -> Result<()> {
    use rutli_cosigner::seal::NodeSealBundle;
    let bundle = NodeSealBundle::parse(&zeroize::Zeroizing::new(std::fs::read(input)?))?;
    if bundle.previous_count() == 0 {
        return Err(DaemonError::Config(format!(
            "{} has no previous DEKs",
            input.display()
        )));
    }
    let dropped = bundle.without_previous();
    write_new_private_file(out, &dropped.to_json()?)?;
    println!(
        "wrote {} (node {}): share_dek id {}, {} previous DEK(s) removed from this bundle. \
         With this bundle, files sealed under a removed DEK no longer open on this node \
         (including old backups). The DEK is not destroyed until every other copy is: \
         earlier values of the seal Secret and their history, escrowed bundles, operator \
         machines (docs/key-material-handling.md).",
        out.display(),
        dropped.node,
        dropped.dek_id(),
        bundle.previous_count()
    );
    Ok(())
}

/// `delete-hosted-key`: see [`Command::DeleteHostedKey`].
async fn delete_hosted_key_command(
    cfg: &Config,
    key_id: &str,
    target: Option<String>,
    tls_server_name: Option<String>,
    inbox: Option<&std::path::Path>,
    approvals: usize,
    approval_timeout: std::time::Duration,
) -> Result<()> {
    use rutli_cosigner::pb;
    let tls_cfg = cfg.tls.as_ref().ok_or_else(|| {
        DaemonError::Config(
            "delete-hosted-key needs tls: the delete intent is signed with tls.cert / tls.key"
                .into(),
        )
    })?;
    let signer = rutli_cosigner::request_auth::NodeSigner::from_files(&tls_cfg.cert, &tls_cfg.key)?;
    let (endpoint, mut client) =
        delete_signer_client(cfg, tls_cfg, target, tls_server_name).await?;
    let cluster_id = delete_cluster_id(&mut client, &endpoint).await?;
    let digest = rutli_cosigner::intent::delete_digest(key_id);
    let (nonce, collected) = match inbox {
        Some(dir) if approvals > 0 => {
            collect_delete_approvals(dir, key_id, &digest, approvals, approval_timeout).await?
        }
        _ => (Vec::new(), Vec::new()),
    };
    let intent = delete_intent(cluster_id, key_id, &digest, nonce, collected);
    let signed = rutli_cosigner::intent::sign_intent(&signer, &intent)?;
    let reply = client
        .delete_key(pb::DeleteKeyRequest {
            key_id: key_id.into(),
            intent: Some(signed),
        })
        .await
        .map_err(|s| DaemonError::Config(format!("DeleteKey refused: {}", status_text(&s))))?
        .into_inner();
    println!(
        "{key_id}: {} — tombstoned on {} node(s); anti-entropy brings it to the rest. The material \
         stays sealed in the tombstones for hosted_keys.delete_grace_secs (rutli-cosigner hosted-undelete).",
        if reply.deleted { "deleted" } else { "already deleted / not held" },
        reply.tombstones
    );
    Ok(())
}

/// Resolves the target endpoint and TLS name of `delete-hosted-key` and connects to it.
async fn delete_signer_client(
    cfg: &Config,
    tls_cfg: &rutli_cosigner::config::TlsConfig,
    target: Option<String>,
    tls_server_name: Option<String>,
) -> Result<(String, SignerClient<tonic::transport::Channel>)> {
    let peer = match &target {
        Some(t) => cfg
            .peers
            .iter()
            .find(|p| p.endpoint.trim_end_matches('/') == t.trim_end_matches('/')),
        None => cfg.peers.first(),
    };
    let endpoint = target
        .clone()
        .or_else(|| peer.map(|p| p.endpoint.clone()))
        .ok_or_else(|| DaemonError::Config("no target endpoint".into()))?;
    let name = tls_server_name
        .or_else(|| peer.map(rutli_cosigner::config::PeerConfig::server_name))
        .or_else(|| tls_cfg.domain.clone())
        .ok_or_else(|| {
            DaemonError::Config(format!(
                "{endpoint} is not a roster endpoint: pass --tls-server-name"
            ))
        })?;
    let tls = rutli_cosigner::tls::load(tls_cfg)?;
    let client = SignerClient::new(
        operator_channel(&endpoint, &tls, &name, peer, Some(OPERATOR_CALL_TIMEOUT)).await?,
    );
    Ok((endpoint, client))
}

/// Asks the node behind `client` for its cluster id; an empty one is an error.
async fn delete_cluster_id(
    client: &mut SignerClient<tonic::transport::Channel>,
    endpoint: &str,
) -> Result<String> {
    let cluster_id = client
        .capabilities(rutli_cosigner::pb::CapabilitiesRequest {})
        .await?
        .into_inner()
        .cluster_id;
    if cluster_id.is_empty() {
        return Err(DaemonError::Config(format!(
            "{endpoint} reports no cluster id — a cosigner older than intents"
        )));
    }
    Ok(cluster_id)
}

/// Builds the delete intent for `key_id`: a fresh request id, valid for two minutes from now.
fn delete_intent(
    cluster_id: String,
    key_id: &str,
    digest: &[u8; 32],
    nonce: Vec<u8>,
    collected: Vec<rutli_cosigner::pb::IntentApproval>,
) -> rutli_cosigner::pb::SignIntent {
    let now = rutli_cosigner::intent::now_ms();
    let mut request_id = [0u8; INTENT_REQUEST_ID_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut request_id);
    rutli_cosigner::pb::SignIntent {
        version: rutli_cosigner::intent::INTENT_VERSION,
        cluster_id,
        purpose: rutli_cosigner::intent::PURPOSE_DELETE_KEY.into(),
        key_id: key_id.into(),
        digest: digest.to_vec(),
        request_id: request_id.to_vec(),
        issued_at_ms: now,
        not_after_ms: now + DELETE_INTENT_LIFETIME_MS,
        approval_nonce: nonce,
        approvals: collected,
        ..Default::default()
    }
}

/// Collect `threshold` approvals of a delete through a `rutli-approve` inbox: write the pending
/// request (the same flat JSON the driver's approval gate writes, over the delete digest) and wait
/// for `<inbox>/approvals/<requestId>.<approver>.sig`. Returns the nonce and the approvals.
/// Polls every two seconds, without blocking the runtime between polls.
async fn collect_delete_approvals(
    inbox: &std::path::Path,
    key_id: &str,
    delete_digest: &[u8; 32],
    threshold: usize,
    timeout: std::time::Duration,
) -> Result<(Vec<u8>, Vec<rutli_cosigner::pb::IntentApproval>)> {
    let mut nonce = [0u8; APPROVAL_NONCE_BYTES];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let (request_id, file, approvals_dir) =
        post_delete_request(inbox, key_id, delete_digest, threshold, &nonce)?;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let found = read_delete_approvals(&approvals_dir, &request_id)?;
        if found.len() >= threshold {
            let _ = std::fs::remove_file(&file);
            return Ok((
                nonce.to_vec(),
                found
                    .into_iter()
                    .map(
                        |(approver_id, signature)| rutli_cosigner::pb::IntentApproval {
                            approver_id,
                            signature,
                        },
                    )
                    .collect(),
            ));
        }
        if tokio::time::Instant::now() > deadline {
            let _ = std::fs::remove_file(&file);
            return Err(DaemonError::Config(format!(
                "delete of {key_id}: {} of {threshold} approvals within {timeout:?}",
                found.len()
            )));
        }
        // Not `std::thread::sleep`: this runs inside the command's async task and must not hold a
        // runtime worker for the whole wait.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Writes the pending delete request into the inbox and says who must approve it; returns the
/// request id, the pending file and the directory the approvals appear in.
fn post_delete_request(
    inbox: &std::path::Path,
    key_id: &str,
    delete_digest: &[u8; 32],
    threshold: usize,
    nonce: &[u8; APPROVAL_NONCE_BYTES],
) -> Result<(String, std::path::PathBuf, std::path::PathBuf)> {
    use sha2::Digest;
    // Domain-separated from sign approvals (audit F6): the request id is over `delete:<key>`, and
    // the pending file shows exactly that as its keyId, so `rutli-approve` recomputes the id from
    // what it displays and knows it is approving a DELETE (and checks the digest is the key's).
    let request_id =
        rutli_cosigner::intent::delete_approval_request_id(key_id, delete_digest, nonce);
    let (pending, approvals_dir) = (inbox.join("pending"), inbox.join("approvals"));
    std::fs::create_dir_all(&pending)?;
    std::fs::create_dir_all(&approvals_dir)?;
    let op_digest = hex::encode(sha2::Sha256::digest(delete_digest));
    let json = serde_json::json!({
        "requestId": request_id,
        "keyId": format!("{}{key_id}", rutli_cosigner::intent::DELETE_APPROVAL_KEY_PREFIX),
        "digest": op_digest, "nonce": hex::encode(nonce),
        "ts": rutli_cosigner::intent::now_ms(), "operation": "delete-hosted-key",
    });
    let file = pending.join(format!("{request_id}.json"));
    std::fs::write(&file, serde_json::to_vec(&json)?)?;
    println!(
        "waiting for {threshold} approval(s) of DELETE {key_id}: request {request_id} in {} — approvers run \
         `ApproveCli approve --inbox {} --request {request_id}` (its digest is SHA-256 of the delete digest)",
        file.display(),
        inbox.display()
    );
    Ok((request_id, file, approvals_dir))
}

/// Reads the signed approvals for `request_id` currently in `approvals_dir`, keyed by approver.
fn read_delete_approvals(
    approvals_dir: &std::path::Path,
    request_id: &str,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    use base64::Engine;
    let mut found: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    for entry in std::fs::read_dir(approvals_dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if !name.starts_with(&format!("{request_id}.")) || !name.ends_with(".sig") {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path)?) else {
            continue;
        };
        let (Some(id), Some(rid), Some(sig)) = (
            v.get("approverId").and_then(serde_json::Value::as_str),
            v.get("requestId").and_then(serde_json::Value::as_str),
            v.get("signature").and_then(serde_json::Value::as_str),
        ) else {
            continue;
        };
        if rid != request_id {
            continue;
        }
        if let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(sig) {
            found.insert(id.to_string(), sig);
        }
    }
    Ok(found)
}

/// `hosted-undelete`: see [`Command::HostedUndelete`].
fn hosted_undelete_command(cfg: &Config, key_id: &str) -> Result<()> {
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let keystore = offline_keystore(cfg)?;
    let key = keystore.undelete(key_id, rutli_cosigner::intent::now_ms())?;
    println!(
        "{key_id} undeleted on node {} (spec {}). Undelete it on EVERY node, then check with verify-hosted; \
         the old delete intent no longer applies to it.",
        cfg.identifier,
        key.spec.as_str()
    );
    Ok(())
}

/// `hosted-clear-tombstone`: see [`Command::HostedClearTombstone`].
fn hosted_clear_tombstone_command(cfg: &Config, key_id: &str, confirm: &str) -> Result<()> {
    if key_id != confirm {
        return Err(DaemonError::Config(
            "--confirm-key-id must repeat --key-id".into(),
        ));
    }
    let _lock = rutli_cosigner::instance_lock::InstanceLock::acquire(&cfg.data_dir)?;
    let keystore = offline_keystore(cfg)?;
    let t = keystore.clear_tombstone(key_id)?;
    tracing::warn!(
        key_id,
        deleted_at_ms = t.deleted_at_ms,
        "BREAK-GLASS: tombstone cleared"
    );
    println!(
        "{key_id}: tombstone cleared on node {} (its delete intent is now ignored here). Clear it on EVERY \
         node before generating the id again.",
        cfg.identifier
    );
    Ok(())
}

/// `keyfile …`: see [`KeyfileCommand`].
fn keyfile_command(cfg: &Config, command: KeyfileCommand) -> Result<()> {
    let sealer = offline_sealer(cfg)?;
    let lock = match command {
        KeyfileCommand::Status | KeyfileCommand::Prove { .. } => None,
        _ => Some(rutli_cosigner::instance_lock::InstanceLock::acquire(
            &cfg.data_dir,
        )?),
    };
    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), Some(sealer.clone()))?;
    let recipients = rutli_cosigner::share_delivery::list_recipients(&cfg.data_dir)?;
    match command {
        KeyfileCommand::Status => keyfile_status(cfg, &keystore, &sealer, &recipients)?,
        KeyfileCommand::Migrate | KeyfileCommand::Downgrade => {
            let version = if matches!(command, KeyfileCommand::Migrate) {
                2
            } else {
                1
            };
            keyfile_reseal_all(cfg, &keystore, &sealer, &recipients, version)?;
        }
        KeyfileCommand::Prove {
            key_id,
            epoch,
            report,
        } => keyfile_prove(cfg, &keystore, &key_id, epoch, &report)?,
        KeyfileCommand::MigratePlaintext { key_id, confirm } => {
            keyfile_migrate_plaintext(cfg, &keystore, &key_id, confirm)?;
        }
    }
    drop(lock);
    Ok(())
}

/// `keyfile status`: the format version and the DEK of every key file and recipient file.
fn keyfile_status(
    cfg: &Config,
    keystore: &KeyStore,
    sealer: &rutli_cosigner::seal::Sealer,
    recipients: &[String],
) -> Result<()> {
    let mut files = keystore.key_file_paths()?;
    for k in recipients {
        files.push(rutli_cosigner::share_delivery::recipient_path(
            &cfg.data_dir,
            k,
        )?);
    }
    let (mut outdated, mut previous) = (0, 0);
    println!(
        "node {} — writes v{} (cluster_uuid {}), current DEK {}",
        cfg.identifier,
        cfg.keyfile.write_version,
        cfg.keyfile.cluster_uuid.as_deref().unwrap_or("<unset>"),
        sealer.current_dek_id()
    );
    for path in &files {
        let bytes = std::fs::read(path)?;
        let state = keyfile_state(sealer, &bytes, &mut outdated, &mut previous);
        println!("  {}  {state}", path.display());
    }
    println!(
        "{} file(s): {outdated} not yet v2, {previous} under a previous DEK{}",
        files.len(),
        if previous == 0 && sealer.has_previous() {
            " — the previous DEK(s) can be dropped from the seal bundle (`seal drop-previous`) after a backup"
        } else {
            ""
        }
    );
    Ok(())
}

/// The status text of one key file's bytes; counts it as outdated and/or under a previous DEK.
fn keyfile_state(
    sealer: &rutli_cosigner::seal::Sealer,
    bytes: &[u8],
    outdated: &mut i32,
    previous: &mut i32,
) -> String {
    use rutli_cosigner::seal::DekUse;
    match rutli_cosigner::seal::file_version(bytes) {
        None => {
            *outdated += 1;
            "PLAINTEXT (refused)".to_string()
        }
        Some(v) => {
            if v < 2 {
                *outdated += 1;
            }
            let dek = match sealer.dek_use(bytes) {
                DekUse::Current => "current DEK".to_string(),
                DekUse::Previous(i) => {
                    *previous += 1;
                    format!("PREVIOUS DEK #{i}")
                }
                DekUse::Unknown => "UNKNOWN DEK (does not open here)".to_string(),
            };
            format!("v{v}, {dek}")
        }
    }
}

/// `keyfile migrate` / `downgrade`: re-seals every key and recipient file as format `version`.
fn keyfile_reseal_all(
    cfg: &Config,
    keystore: &KeyStore,
    sealer: &rutli_cosigner::seal::Sealer,
    recipients: &[String],
    version: u8,
) -> Result<()> {
    let plaintext = keystore.plaintext_files()?;
    if !plaintext.is_empty() {
        return Err(DaemonError::KeyFile(format!(
            "plaintext key file(s) {} — seal or remove them first (keyfile migrate-plaintext)",
            plaintext
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let mut n = 0;
    for path in keystore.key_file_paths()? {
        keystore.rewrite(&path, version)?;
        n += 1;
    }
    for k in recipients {
        rutli_cosigner::share_delivery::reseal_recipient(&cfg.data_dir, sealer, k, version)?;
        n += 1;
    }
    println!(
        "re-sealed {n} key file(s) as format v{version} under DEK {}",
        sealer.current_dek_id()
    );
    let tombstones = keystore.list_tombstones()?.len();
    if version == 1 && tombstones > 0 {
        println!(
            "{tombstones} tombstone(s) of deleted hosted keys: a release before tombstones reads each as \
             an unreadable file — it serves nothing for the id, but it no longer blocks the key from \
             coming back from a node that still holds it. Downgrade every node, or none."
        );
    }
    if version == 1 && cfg.keyfile.write_version == 2 {
        println!(
            "keyfile.write_version is still 2 here: set it to 1 before starting this release \
             again, or it migrates the files back to v2 at start"
        );
    }
    Ok(())
}

/// `keyfile prove`: checks the operator's report against this node's live key, records the proof.
fn keyfile_prove(
    cfg: &Config,
    keystore: &KeyStore,
    key_id: &str,
    epoch: u64,
    report: &std::path::Path,
) -> Result<()> {
    let share = keystore.load(key_id)?;
    if share.epoch != epoch {
        return Err(DaemonError::Config(format!(
            "keyfile prove: this node's live share of {key_id} is at epoch {}, not {epoch}",
            share.epoch
        )));
    }
    let live = live_proof_state(key_id, epoch, &share)?;
    let roster: Vec<u16> = cfg.peers.iter().map(|p| p.identifier).collect();
    let (marker, wrote) = rutli_cosigner::proof::prove(
        &cfg.data_dir.join("keys"),
        &live,
        &roster,
        cfg.threshold,
        &std::fs::read(report)?,
        rutli_cosigner::intent::now_ms(),
    )?;
    println!(
        "{} {} epoch {} (group key {}, report sha256 {})",
        if wrote {
            "recorded: proven"
        } else {
            "already recorded: proven"
        },
        marker.key_id,
        marker.epoch,
        marker.group_key,
        marker.report_sha256
    );
    println!("sign-test message version {}", marker.message_version);
    if marker.message_version < rutli_cosigner::verify_key::SIGN_TEST_MESSAGE_VERSION {
        println!(
            "WARNING: the report comes from a version 1 sign test (a verify-key older than 0.5). \
             The proof counts, and backup-retain warns about it: re-run verify-key --sign-test \
             and keyfile prove on 0.5 or later."
        );
    }
    println!(
        "NOTE: this marker is YOUR statement. This node checked that the report is consistent \
         and agrees with its own epoch, sharing and group key; it cannot check who produced the \
         report. Backups of older epochs are kept until this epoch is proven and old enough."
    );
    Ok(())
}

/// The live state of this node's share of `key_id` that a proof report is checked against.
fn live_proof_state(
    key_id: &str,
    epoch: u64,
    share: &rutli_cosigner::keystore::Share,
) -> Result<rutli_cosigner::proof::Live> {
    Ok(rutli_cosigner::proof::Live {
        key_id: key_id.to_string(),
        epoch,
        group_key: rutli_frost_core::dkg::group_verifying_key_bytes(&share.public_key_package)?,
        pkp_digest: share.pkp_digest()?,
        threshold: *share.key_package.min_signers(),
        roster: share
            .public_key_package
            .verifying_shares()
            .keys()
            .map(|id| rutli_cosigner::hosted::identifier_index(*id))
            .collect::<std::result::Result<Vec<u16>, _>>()?,
    })
}

/// `keyfile migrate-plaintext`: shows what a plaintext key file holds and its confirmation code, or
/// seals it when `confirm` is that code.
fn keyfile_migrate_plaintext(
    cfg: &Config,
    keystore: &KeyStore,
    key_id: &str,
    confirm: Option<String>,
) -> Result<()> {
    use sha2::Digest;
    let path = cfg.data_dir.join("keys").join(format!("{key_id}.json"));
    let bytes = std::fs::read(&path)?;
    if rutli_cosigner::seal::Sealer::is_sealed(&bytes) {
        return Err(DaemonError::Config(format!(
            "{} is already sealed",
            path.display()
        )));
    }
    let code = hex::encode(
        sha2::Sha256::digest(&bytes)
            .iter()
            .copied()
            .take(MIGRATE_CONFIRM_CODE_BYTES)
            .collect::<Vec<u8>>(),
    );
    let what = describe_plaintext_record(keystore, key_id)?;
    match confirm {
        Some(c) if c == code => {
            keystore.migrate_plaintext(key_id)?;
            println!("sealed {} ({what})", path.display());
        }
        Some(_) => {
            return Err(DaemonError::Config(format!(
                "confirmation code mismatch: the file is not the one inspected (code now {code})"
            )))
        }
        None => {
            println!("{}: PLAINTEXT {what}", path.display());
            println!(
                "If this is genuine, seal it: rutli-cosigner keyfile migrate-plaintext --key-id \
                 {key_id} --confirm {code}"
            );
        }
    }
    Ok(())
}

/// What the plaintext key file of `key_id` holds, in one line (never the secret share).
fn describe_plaintext_record(keystore: &KeyStore, key_id: &str) -> Result<String> {
    let what = match keystore.inspect_plaintext(key_id) {
        Ok(rutli_cosigner::keystore::Record::Frost(share)) => format!(
            "FROST share, group key {}, epoch {}",
            hex::encode(share.public_key_package.verifying_key().serialize()?),
            share.epoch
        ),
        Ok(rutli_cosigner::keystore::Record::Hosted(k)) => format!(
            "hosted key {}, public digest {}",
            k.spec.as_str(),
            hex::encode(rutli_cosigner::keystore::hosted_header_digest(&k))
        ),
        Ok(rutli_cosigner::keystore::Record::Tombstone(t)) => {
            format!(
                "tombstone of a deleted hosted key, deleted at {} ms",
                t.deleted_at_ms
            )
        }
        Err(e) => return Err(e),
    };
    Ok(what)
}

/// Create `path` owner-only and write `bytes`; refuses to replace an existing file.
fn write_new_private_file(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = rutli_cosigner::share_delivery::private_create_new(path).map_err(|e| {
        DaemonError::Config(format!(
            "cannot create {} (refusing to overwrite): {e}",
            path.display()
        ))
    })?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        // The file is ours (create_new): remove the partial copy, so a retry with the same path is
        // not refused as an overwrite.
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

/// Split ceremony: `share-recipient`. See [`rutli_cosigner::share_import::share_recipient`].
fn share_recipient_command(
    cfg: &Config,
    key_id: &str,
    ceremony_id: &str,
    out: &std::path::Path,
    replace: bool,
) -> Result<()> {
    use rutli_cosigner::share_import::{share_recipient, NodeContext};
    check_cluster_identity(cfg)?;
    let sealer = offline_sealer(cfg)?;
    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), Some(sealer.clone()))?;
    let ctx = NodeContext::from_config(cfg)?;
    if out.exists() && !replace {
        return Err(DaemonError::Config(format!(
            "{} exists; pass --replace to overwrite it (and discard any pending recipient)",
            out.display()
        )));
    }
    // The request is signed with this node's mTLS identity, so the dealer can tell it from one an
    // attacker substituted on the way (request_auth.rs). No TLS, no identity, no request.
    let tls = cfg.tls.as_ref().ok_or_else(|| {
        DaemonError::Config(
            "share-recipient signs the request with this node's mTLS certificate, and tls is not \
             configured — the split ceremony needs a TLS cluster"
                .into(),
        )
    })?;
    let signer = rutli_cosigner::request_auth::NodeSigner::from_files(&tls.cert, &tls.key)?;
    let request = share_recipient(
        &ctx,
        &keystore,
        &sealer,
        &signer,
        key_id,
        ceremony_id,
        replace,
    )?;
    let json = serde_json::to_vec_pretty(&request)?;
    if replace && out.exists() {
        std::fs::remove_file(out)?;
    }
    // The request is public, but create_new keeps a stale file from ever being mistaken for it.
    use std::io::Write;
    let mut f = rutli_cosigner::share_delivery::private_create_new(out)?;
    f.write_all(&json)?;
    f.sync_all()?;
    tracing::warn!(
        key_id,
        ceremony_id,
        identifier = cfg.identifier,
        "split ceremony: recipient key minted; its secret is sealed under data_dir/ceremony until \
         import-share or abort-import"
    );
    println!("{}", String::from_utf8_lossy(&json));
    println!(
        "wrote {} — hand it to the dealer; recipient_pub {}",
        out.display(),
        request.recipient_pub
    );
    // Gate 0: witnesses read this line here, in a session independent of the file transfer, and
    // the dealer operator must type it back before anything is sealed.
    println!(
        "SAS node {} {}",
        request.identifier,
        rutli_cosigner::request_auth::sas(&request)
    );
    Ok(())
}

/// The ceremony commands bind their files to the cluster id: refuse to use one this node does not
/// run under ([`rutli_cosigner::cluster_identity::check`], review M2). Never writes the record.
fn check_cluster_identity(cfg: &Config) -> Result<()> {
    rutli_cosigner::cluster_identity::check(
        &cfg.data_dir,
        &cfg.cluster_id()?,
        cfg.cluster_id_source(),
        cfg.cluster_id_change_allowed,
    )
}

/// Split ceremony: `import-share`. See [`rutli_cosigner::share_import::import_share`].
/// Split ceremony, Gate 0: `recipient-sas`. See [`rutli_cosigner::share_import::recipient_sas`].
fn recipient_sas_command(cfg: &Config, key_id: &str) -> Result<()> {
    let sealer = offline_sealer(cfg)?;
    let line = rutli_cosigner::share_import::recipient_sas(&cfg.data_dir, &sealer, key_id)?;
    println!("{line}");
    Ok(())
}

fn import_share_command(
    cfg: &Config,
    input: &std::path::Path,
    expect_fingerprint: &str,
    dry_run: bool,
) -> Result<()> {
    use rutli_cosigner::share_import::{import_share, read_bundle, NodeContext};
    check_cluster_identity(cfg)?;
    let sealer = offline_sealer(cfg)?;
    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), Some(sealer.clone()))?;
    let ctx = NodeContext::from_config(cfg)?;
    let bundle = read_bundle(input)?;
    let report = import_share(
        &ctx,
        &keystore,
        &sealer,
        &bundle,
        expect_fingerprint,
        dry_run,
    )?;
    if report.outcome == "installed" {
        // Audible on purpose: the node's log may be the only record that a dealt share arrived.
        tracing::warn!(
            key_id = %report.key_id,
            ceremony_id = %report.ceremony_id,
            fingerprint = %report.canton_fingerprint,
            pkp_digest = %report.pkp_digest,
            "IMPORTED a dealer-split FROST share; recipient secret deleted. Refresh the key once \
             every node has its share (docs/split-ceremony.md)"
        );
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Split ceremony: `abort-import`. See [`rutli_cosigner::share_import::abort_import`].
fn abort_import_command(
    cfg: &Config,
    key_id: &str,
    ceremony_id: &str,
    delete_installed: bool,
) -> Result<()> {
    use rutli_cosigner::share_import::{abort_import, NodeContext};
    let sealer = offline_sealer(cfg)?;
    let keystore = KeyStore::open_with_sealer(cfg.data_dir.join("keys"), Some(sealer.clone()))?;
    let ctx = NodeContext::from_config(cfg)?;
    let report = abort_import(
        &ctx,
        &keystore,
        &sealer,
        key_id,
        ceremony_id,
        delete_installed,
    )?;
    tracing::warn!(
        key_id,
        ceremony_id,
        recipient_deleted = report.recipient_deleted,
        installed_share = report.installed_share,
        "split ceremony aborted on this node"
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.installed_share == "kept" {
        println!(
            "an installed share from this ceremony is still present; pass \
             --yes-delete-installed-share to delete it"
        );
    }
    if report.installed_share == "deleted" {
        println!(
            "restart this cosigner if it is running, so it drops any cached copy of the share"
        );
    }
    Ok(())
}

/// Operator command: write one hosted key out as a portable artifact.
fn export_key_command(
    cfg: &Config,
    key_id: &str,
    out: &std::path::Path,
    passphrase_env: Option<&str>,
    unsafe_plaintext: bool,
) -> Result<()> {
    let keystore = offline_keystore(cfg)?;
    // load_hosted refuses a FROST share, so this is also the guard against exporting one.
    let key = keystore.load_hosted(key_id).map_err(|e| match e {
        DaemonError::UnknownKey(k) => DaemonError::Config(format!(
            "no such hosted key on this node: {k} (FROST shares cannot be exported — no single \
             node holds a whole namespace key)"
        )),
        other => other,
    })?;

    let envelope = if unsafe_plaintext {
        tracing::warn!(
            key_id,
            path = %out.display(),
            "writing an UNENCRYPTED private key — this file IS the key. Write it only to a place \
             you can destroy (a memory disk or an encrypted image), move it to an HSM or offline \
             media, then destroy that place: deleting or overwriting the file does not erase it on \
             flash, copy-on-write, journaling or network storage (docs/key-material-handling.md)"
        );
        rutli_cosigner::export::export_plaintext(key_id, &key)?
    } else {
        let env_name = passphrase_env.ok_or_else(|| {
            DaemonError::Config(
                "pass --passphrase-env NAME (the env var holding the export passphrase), or \
                 --unsafe-plaintext if you really want the key in the clear"
                    .into(),
            )
        })?;
        // Wiped on drop, like the import path's passphrase.
        let passphrase = zeroize::Zeroizing::new(std::env::var(env_name).map_err(|_| {
            DaemonError::Config(format!("export passphrase: env var {env_name} is not set"))
        })?);
        rutli_cosigner::export::export_encrypted(key_id, &key, &passphrase)?
    };

    // A new file, 0600 before any bytes land: an export must never be briefly world-readable. The
    // mode only applies to a file this call creates, so an existing path (with whatever mode it
    // has) or a symlink is refused, never written through.
    write_new_private_file(out, &serde_json::to_vec_pretty(&envelope)?)?;
    // Deliberately audible in the node's log: an export is a privileged, rare event, and the log is
    // often the only record that a portable copy of a key now exists.
    tracing::warn!(
        key_id,
        path = %out.display(),
        encrypted = !unsafe_plaintext,
        "EXPORTED a cluster-hosted key — a portable copy of this private key now exists outside \
         the cluster; treat the artifact as the key itself"
    );
    println!(
        "exported {key_id} -> {} ({})",
        out.display(),
        if unsafe_plaintext {
            "UNENCRYPTED"
        } else {
            "passphrase-protected"
        }
    );
    Ok(())
}

/// Operator command: read a portable artifact — a Rütli export, or an existing Canton node's EC
/// P-256 encryption key — into this node's keystore.
fn import_key_command(
    cfg: &Config,
    input: &std::path::Path,
    passphrase_env: Option<&str>,
    canton_key_id: Option<&str>,
    expect_fingerprint: Option<&str>,
    key_prefix: Option<&str>,
) -> Result<()> {
    let keystore = offline_keystore(cfg)?;
    let raw = zeroize::Zeroizing::new(std::fs::read(input)?);
    let passphrase = match passphrase_env {
        Some(name) => Some(zeroize::Zeroizing::new(std::env::var(name).map_err(
            |_| DaemonError::Config(format!("import passphrase: env var {name} is not set")),
        )?)),
        None => None,
    };

    // A Rütli artifact is a JSON object; a Canton export is a protobuf, which never starts with
    // `{` (its first field tag is 0x0a). The flags that only make sense for one of them are
    // refused for the other, so an operator never believes a check ran that did not.
    let is_rutli_envelope = raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    let secret = passphrase.as_deref().map(std::string::String::as_str);
    let (key_id, key, origin) = if is_rutli_envelope {
        if canton_key_id.is_some() || expect_fingerprint.is_some() || key_prefix.is_some() {
            return Err(DaemonError::Config(
                "--key-id, --expect-fingerprint and --key-prefix apply to a Canton key; this is a \
                 Rütli export artifact, which carries its own key id"
                    .into(),
            ));
        }
        read_rutli_export(&raw, secret)?
    } else {
        read_canton_export(&raw, secret, canton_key_id, expect_fingerprint, key_prefix)?
    };
    drop(raw);
    drop(passphrase);

    install_imported_key(&keystore, &key_id, &key, &origin, input)
}

/// Installs the imported `key` as hosted key `key_id`; a byte-identical key already there is fine.
fn install_imported_key(
    keystore: &KeyStore,
    key_id: &str,
    key: &rutli_cosigner::hosted::HostedKey,
    origin: &str,
    input: &std::path::Path,
) -> Result<()> {
    // Hosted keys are create-once-immutable: a key id maps to one key forever, because Canton
    // rotates by minting a new id. Overwriting could destroy material the cluster already
    // committed to, so refuse unless it is byte-identical. Safe against a running daemon — see
    // export::install_imported.
    use rutli_cosigner::export::Installed;
    if rutli_cosigner::export::install_imported(keystore, key_id, key)? == Installed::AlreadyPresent
    {
        println!("{key_id} is already present here and identical — nothing to do");
        return Ok(());
    }
    tracing::warn!(
        key_id = %key_id,
        path = %input.display(),
        origin = %origin,
        "IMPORTED a cluster-hosted key"
    );
    println!(
        "imported {key_id} ({}) from {origin} — anti-entropy replicates it to the cluster (within \
         one interval of a running daemon, or once it starts); then run verify-hosted",
        key.spec.as_str()
    );
    Ok(())
}

/// Reads a Rütli export artifact: its key id, the key, and where the key came from.
fn read_rutli_export(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<(String, rutli_cosigner::hosted::HostedKey, String)> {
    let envelope: rutli_cosigner::export::ExportEnvelope = serde_json::from_slice(raw)?;
    let key = rutli_cosigner::export::import(&envelope, passphrase)?;
    Ok((envelope.key_id.clone(), key, "a Rütli export".to_string()))
}

/// Reads a Canton key export: the hosted key id to create, the key, and where the key came from.
fn read_canton_export(
    raw: &[u8],
    passphrase: Option<&str>,
    canton_key_id: Option<&str>,
    expect_fingerprint: Option<&str>,
    key_prefix: Option<&str>,
) -> Result<(String, rutli_cosigner::hosted::HostedKey, String)> {
    let (Some(key_id), Some(expect)) = (canton_key_id, expect_fingerprint) else {
        return Err(DaemonError::Config(
            "this looks like a Canton key export: pass --key-id (the hosted key id to create, \
             <frost.key-prefix>rutli-…) and --expect-fingerprint (the key's 1220… fingerprint \
             from the old node)"
                .into(),
        ));
    };
    let prefix = rutli_cosigner::export::hosted_import_key_id(key_id, key_prefix)?;
    println!(
        "{key_id} is reachable by a driver whose frost.key-prefix is {prefix:?}{}",
        if key_prefix.is_none() {
            " (pass --key-prefix to enforce it)"
        } else {
            ""
        }
    );
    let imported = rutli_cosigner::export::import_canton(
        raw,
        passphrase.map(str::as_bytes),
        expect,
        rutli_cosigner::hosted::now_secs(),
    )?;
    Ok((
        key_id.to_string(),
        imported.key,
        format!("Canton key {}", imported.fingerprint),
    ))
}

/// Copy regular files from `src` to `dst`. When `!overwrite`, existing destination files are an
/// error (so a restore never clobbers a live share by accident).
///
/// Dotfiles are skipped: key files are `<key_id>.json` with ids limited to `[A-Za-z0-9_-]`, so a
/// dotfile is never key material — but the readiness probe's write-test file (`.readyz-…`) is one,
/// and a backup taken from a live pod (`kubectl exec … backup`) could otherwise catch it mid-probe.
fn copy_dir_files(src: &std::path::Path, dst: &std::path::Path, overwrite: bool) -> Result<usize> {
    if !src.is_dir() {
        return Err(DaemonError::Config(format!(
            "{} is not a directory",
            src.display()
        )));
    }
    let mut count = 0;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type()?.is_file() {
            let target = dst.join(entry.file_name());
            if target.exists() && !overwrite {
                return Err(DaemonError::Config(format!(
                    "{} exists; pass --force to overwrite",
                    target.display()
                )));
            }
            std::fs::copy(entry.path(), &target)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Copy `data_dir/journal/<key>/*.jsonl` into `dst`, keeping the layout. Returns the segment count.
fn copy_journal(src: &std::path::Path, dst: &std::path::Path) -> Result<usize> {
    let mut n = 0;
    for key_dir in std::fs::read_dir(src)? {
        let key_dir = key_dir?;
        if !key_dir.file_type()?.is_dir() || key_dir.file_name().to_string_lossy().starts_with('.')
        {
            continue;
        }
        let target = dst.join(key_dir.file_name());
        std::fs::create_dir_all(&target)?;
        for seg in std::fs::read_dir(key_dir.path())? {
            let seg = seg?;
            if seg.file_type()?.is_file() && seg.file_name().to_string_lossy().ends_with(".jsonl") {
                std::fs::copy(seg.path(), target.join(seg.file_name()))?;
                n += 1;
            }
        }
    }
    Ok(n)
}

fn ident(id: u16) -> Result<Identifier> {
    Identifier::try_from(id).map_err(DaemonError::Frost)
}

/// Stable ordering key for peers (identifiers serialize to fixed-width big-endian bytes).
fn identifier_index(id: Identifier) -> Vec<u8> {
    id.serialize()
}

/// Resolves on SIGINT or SIGTERM. SIGTERM matters most: Kubernetes stops a pod with it, and the
/// cosigner runs as PID 1 in its image, where the kernel ignores a signal that has no handler, so
/// without this every pod stop waited out the grace period and ended in SIGKILL with no drain.
/// A signal that cannot be registered is logged and never resolves: it must not stop the server.
///
/// The SIGTERM handler is installed when this is called (inside the runtime), not on first poll, so
/// from that point on a SIGTERM is caught rather than fatal.
fn shutdown() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    let term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(term) => Some(term),
        Err(e) => {
            tracing::error!(error = %e, "cannot listen for SIGTERM");
            None
        }
    };
    async move {
        let interrupt = async {
            match tokio::signal::ctrl_c().await {
                Ok(()) => "SIGINT",
                Err(e) => {
                    tracing::error!(error = %e, "cannot listen for SIGINT");
                    std::future::pending().await
                }
            }
        };
        #[cfg(unix)]
        let terminate = async move {
            match term {
                Some(mut term) => {
                    term.recv().await;
                    "SIGTERM"
                }
                None => std::future::pending().await,
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<&str>();
        let signal = tokio::select! {
            s = interrupt => s,
            s = terminate => s,
        };
        tracing::info!(
            signal,
            "shutdown signal received, draining in-flight requests"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_returns_without_a_shutdown_request_is_an_error() {
        assert!(
            serve_outcome(Ok(()), true).is_ok(),
            "after the signal: a clean stop"
        );
        let e = serve_outcome(Ok(()), false)
            .expect_err("without the signal: an error, so a non-zero exit");
        assert!(e.to_string().contains("without a shutdown request"), "{e}");
    }

    #[test]
    fn ansi_only_on_a_terminal_and_without_no_color() {
        assert!(ansi_enabled(true, None));
        assert!(ansi_enabled(true, Some(String::new()))); // NO_COLOR= (empty) does not count
        assert!(!ansi_enabled(true, Some("1".into())));
        assert!(!ansi_enabled(false, None)); // k8s logs, files, pipes
        assert!(!ansi_enabled(false, Some("1".into())));
    }

    #[test]
    fn backup_copies_key_files_but_never_dotfiles() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, dst) = (tmp.path().join("keys"), tmp.path().join("backup"));
        std::fs::create_dir_all(src.join("k.nonces")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(src.join("k.json"), b"sealed").unwrap();
        std::fs::write(src.join(".readyz-1-2-3"), b"1").unwrap(); // a readiness probe mid-flight

        assert_eq!(copy_dir_files(&src, &dst, false).unwrap(), 1);
        assert!(dst.join("k.json").exists());
        assert!(
            !dst.join(".readyz-1-2-3").exists(),
            "a probe file must never land in a backup"
        );
    }

    #[test]
    fn backup_copies_the_sign_journals_with_their_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, dst) = (
            tmp.path().join("journal"),
            tmp.path().join("backup").join("journal"),
        );
        std::fs::create_dir_all(src.join("frost-k")).unwrap();
        std::fs::write(
            src.join("frost-k").join("00000000000000000001.jsonl"),
            b"{}\n",
        )
        .unwrap();
        std::fs::write(src.join("frost-k").join("not-a-segment.tmp"), b"x").unwrap();
        assert_eq!(copy_journal(&src, &dst).unwrap(), 1);
        assert!(dst
            .join("frost-k")
            .join("00000000000000000001.jsonl")
            .exists());
        assert!(!dst.join("frost-k").join("not-a-segment.tmp").exists());
    }

    /// Kubernetes stops a pod with SIGTERM, and the cosigner is PID 1 in its image: without a
    /// handler the signal is ignored and the pod is SIGKILLed after the grace period.
    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_starts_a_graceful_shutdown() {
        // `shutdown()` installs the SIGTERM handler before it returns, so the signal below is
        // caught, not fatal to the test process. The signal is process-wide; it is safe here
        // because no other test in this binary installs or expects a signal handler.
        let stopped = tokio::spawn(shutdown());
        let kill = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(kill.success());
        tokio::time::timeout(std::time::Duration::from_secs(10), stopped)
            .await
            .expect("SIGTERM must resolve the shutdown future")
            .unwrap();
    }

    /// A refresh client config that pins no cluster id and whose TLS files do not exist.
    fn refresh_config_without_tls_files(dir: &std::path::Path) -> Config {
        let path = dir.join("client.json");
        let cfg = serde_json::json!({
            "identifier": 1,
            "listen": "127.0.0.1:0",
            "threshold": 2,
            "data_dir": dir.join("data"),
            "peers": [
                {"identifier": 1, "endpoint": "https://a:9101"},
                {"identifier": 2, "endpoint": "https://b:9101"},
                {"identifier": 3, "endpoint": "https://c:9101"}
            ],
            "tls": {
                "ca_cert": dir.join("ca.crt"),
                "cert": dir.join("tls.crt"),
                "key": dir.join("tls.key")
            },
            "signer_allowlist": ["driver"],
            "peer_allowlist": ["cosigner1", "cosigner2", "cosigner3"]
        });
        std::fs::write(&path, cfg.to_string()).unwrap();
        Config::load(&path).unwrap()
    }

    #[tokio::test]
    async fn a_refresh_whose_tls_files_cannot_be_loaded_fails_instead_of_finding_no_cluster_id() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = refresh_config_without_tls_files(tmp.path());
        // Before, the load error became `None`, which reads as "the roster does not agree on a
        // cluster id" and sent the operator after the wrong problem.
        let err = refresh_cluster_id(&cfg).await.unwrap_err();
        assert!(err.to_string().contains("ca.crt"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_delete_approvals_leaves_the_runtime_free_for_other_tasks() {
        let tmp = tempfile::tempdir().unwrap();
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = ticks.clone();
        // Stands for everything else on the runtime; it can only run while the wait is suspended.
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        // Nobody approves, so the wait runs to its timeout and fails.
        let waited = collect_delete_approvals(
            tmp.path(),
            "frost-k",
            &[0u8; 32],
            1,
            std::time::Duration::from_millis(50),
        )
        .await;
        ticker.abort();
        assert!(waited.is_err());
        assert!(
            ticks.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the wait blocked the runtime thread instead of yielding"
        );
    }
}
