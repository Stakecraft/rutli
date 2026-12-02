// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! The per-node sign journal (audit C2) and the per-key sign rate limit it backs.
//!
//! Every signature share this node releases is first appended here and fsynced — **before** the
//! nonce marker burns and the share is computed ([`rutli_frost_core::session::Cosigner::round2_guarded`]).
//! A crash between the fsync and the reply leaves an entry for a share nobody received; never the
//! reverse. So the journals of the cosigners are an independent record of every signature the
//! cluster produced, which a stolen driver certificate or a truncated driver audit log cannot
//! erase (`rutli-cosigner audit-cross-check` compares them with the driver's audit log).
//!
//! **Layout.** `data_dir/journal/<key_id>/<first seq, 20 digits>.jsonl`, one JSON object per line,
//! hash-chained: `hash = SHA-256("rutli-journal-v1\n" ‖ JSON of the entry without `hash`)`, and each
//! entry's `prev` is the hash before it (64 zeros for the very first). Segments rotate at
//! [`SEGMENT_BYTES`]. A segment file is always created new (`create_new`), never over an existing
//! one, and named after the sequence number of its first entry, or after the current file's name
//! when that is higher (a segment that restarted the chain), so names always sort in writing order.
//!
//! **Retention.** Whole segments are deleted, oldest first, past
//! `signing_policy.journal_retention_days` (by the file's modification time) or beyond
//! `journal_max_mib_per_key`. Neither rule deletes the current segment, the newest segment that
//! holds entries, a segment whose newest entry is less than a day old (the rate-limit ledger is
//! rebuilt from the last day's entries when the journal is opened), or a segment whose newest
//! entry cannot be read. A key that writes more than the cap in a day therefore stays above it
//! until those entries age out (logged, `rutli_sign_journal_over_cap_total`). Retention runs only
//! right after this process appended and synced an entry itself — the first append after the
//! journal is opened and the first one in each new segment — never on open and never on a head
//! taken over from disk. The directory is synced after each deletion; a failed sync, or a segment
//! whose size cannot be read, stops retention. A deleted prefix only moves the start of the chain;
//! what remains still verifies.
//!
//! **Time.** The last day is judged per segment by its newest entry, so segments are taken to be
//! written in clock order: a wall clock that steps back by more than [`CLOCK_MARGIN_MS`] across a
//! rotation can make an older segment look out of the window. Inside a segment the order does not
//! matter. The margin pads which segments are read back and kept; each charge still counts for
//! exactly 24 h.
//!
//! **Crashes.** Appends are `write_all` + `sync_data`, a new segment's directory entry is fsynced,
//! and so is the key directory each time the journal is opened. A torn final line (a crash mid-append, never fsynced, so no share left for it) is
//! truncated on open with a warning; any other malformed line or chain break makes the key's
//! journal refuse to open, and with it this node's signing for that key (fail closed — other
//! nodes keep the cluster signing). Among the segments read on open, one whose first entry starts
//! the chain afresh (`prev` = genesis) without being the key's first segment is logged and counted
//! once the journal has opened (`rutli_sign_journal_chain_restarts_total`); the journal still
//! opens, as its chain verifies from that entry on.
//!
//! **I/O errors.** An append that fails anywhere after the segment is opened (a partial write, an
//! fsync error on a hung volume) is rolled back to the last acknowledged length (`set_len`, best
//! effort), and the key's open journal is dropped from memory, so the next use reopens it from
//! disk: a torn tail is truncated there, a complete line whose fsync merely reported an error is
//! taken as the head — never a second entry with the same `seq`/`prev`, which would fork the chain
//! and make the key's journal refuse to open after the next restart. A per-key lock poisoned by a
//! panic mid-append is treated the same way.
//!
//! **Rate limit.** The per-key ceiling (per minute, per rolling 24 h) is charged when an entry is
//! appended for a *new* charge id — the intent's request id **and** the SHA-256 of the intent
//! bytes, or the session for a sign without an intent — so the t-subset retries and leader
//! failovers of one driver call (one signed intent, forwarded unchanged) share one charge, and a
//! replayed intent costs nothing more but is capped at `max_shares_per_request` releases. A client
//! that re-uses one request id for another digest signs another intent, which is a new charge (the
//! request id is chosen by the client; binding only it would let one id amortize any number of
//! digests). A charge counts from its first release for exactly 24 h (and one minute for the
//! per-minute limit): at 24 h to the millisecond it no longer counts, and its later shares leave
//! with it. The state is rebuilt on first use after a restart, by the same rule, from the segments
//! read back then (see **Time**), so a restart does not reset the limit, and it does not move a
//! charge whose first release is among the entries read ([`rebuild_ledger`] says what happens to
//! one whose first release is not).

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{DaemonError, Result};

/// Domain separation of an entry hash.
pub const ENTRY_CONTEXT: &[u8] = b"rutli-journal-v1\n";
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A segment is closed and a new one started once it reaches this size.
pub const SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
/// About the size of one typical sign entry (an intent, no approvers) as a journal line, for
/// sizing `journal_max_mib_per_key` against the daily sign limit. Gated keys write more.
pub const TYPICAL_ENTRY_BYTES: u64 = 600;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Added to the day when choosing which segments to read back and which to keep: the largest
/// `signing_policy.clock_skew_secs` accepted.
pub const CLOCK_MARGIN_MS: u64 = crate::config::MAX_CLOCK_SKEW_SECS * 1000;
const MINUTE_MS: u64 = 60 * 1000;

/// Why a share was released: a client's intent, the split ceremony's sign test, or a sign without
/// an intent (an older driver or leader, accepted while `require_intent` is off).
pub const PURPOSE_SIGN: &str = "sign";
pub const PURPOSE_SIGN_TEST: &str = "sign-test";
pub const PURPOSE_NO_INTENT: &str = "no-intent";

/// One journal line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// 1, 2, … per key on this node, across segments.
    pub seq: u64,
    pub ts_ms: u64,
    /// This node's configured identifier.
    pub node: u16,
    pub key_id: String,
    /// [`PURPOSE_SIGN`], [`PURPOSE_SIGN_TEST`] or [`PURPOSE_NO_INTENT`].
    pub purpose: String,
    /// The intent's request id (hex), empty without an intent. The driver's audit entry for the
    /// sign carries the same value (`intent=<hex>`).
    pub request_id: String,
    /// SHA-256 of the intent bytes (hex), empty without an intent.
    pub intent_sha256: String,
    /// The 34-byte message signed (hex).
    pub digest: String,
    pub session_id: String,
    /// The intent's signer CN, empty without an intent.
    pub signer_cn: String,
    /// Approvers whose signatures counted (gated keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
    pub prev: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
}

impl JournalEntry {
    /// The hash this entry must carry: over its JSON without `hash`.
    pub fn compute_hash(&self) -> String {
        let mut body = self.clone();
        body.hash = String::new();
        let mut h = Sha256::new();
        h.update(ENTRY_CONTEXT);
        h.update(serde_json::to_vec(&body).expect("a journal entry serializes"));
        hex::encode(h.finalize())
    }

    /// What the rate limit charges this entry to (`None`: not charged — the sign test has its own
    /// limiter). An intent's charge binds the authorized operation, not just the client-chosen
    /// request id: `r:<request id>:<intent sha256>` (audit R1).
    fn charge_id(&self) -> Option<String> {
        match self.purpose.as_str() {
            PURPOSE_SIGN => Some(format!("r:{}:{}", self.request_id, self.intent_sha256)),
            PURPOSE_NO_INTENT => Some(format!("s:{}", self.session_id)),
            _ => None,
        }
    }
}

/// Per-key limits for [`SignJournal::append_charged`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// 0 = unlimited.
    pub per_min: u32,
    pub per_day: u32,
    pub max_shares_per_charge: u32,
}

/// Retention of the segments of one key.
#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub days: u32,
    pub max_bytes: u64,
}

/// The verdict of reading one key's journal: entries, head, a torn tail.
#[derive(Debug, Default)]
pub struct ReadReport {
    pub entries: Vec<JournalEntry>,
    /// Bytes of a torn final line (not truncated by [`read_key_dir`], which never writes).
    pub torn_tail_bytes: usize,
    pub segments: usize,
}

/// The sign journal of one node.
pub struct SignJournal {
    dir: PathBuf,
    node: u16,
    retention: Retention,
    keys: Mutex<HashMap<String, Arc<Mutex<KeyJournal>>>>,
    /// Injected I/O faults (tests only), consumed one per append.
    #[cfg(test)]
    faults: Mutex<VecDeque<Fault>>,
}

/// An I/O fault a test injects into the next append.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Half the line is written, then the write fails (ENOSPC/EIO mid-write).
    PartialWrite,
    /// The whole line is written, then the fsync fails (and the rollback works).
    SyncFails,
    /// The whole line is written, the fsync fails, and so does the rollback's `set_len` (a hung
    /// volume): the line stays on disk without being acknowledged.
    SyncAndRollbackFail,
    /// A partial write whose rollback fails too: a torn tail stays on disk.
    PartialWriteNoRollback,
    /// A rotation creates the new segment, then the directory sync fails.
    RotationDirSyncFails,
}

#[cfg(test)]
type FaultArg = Fault;
/// No faults outside tests.
#[cfg(not(test))]
type FaultArg = std::convert::Infallible;

/// One key's open journal plus its rate-limit ledger.
struct KeyJournal {
    dir: PathBuf,
    current: PathBuf,
    current_len: u64,
    seq: u64,
    head: String,
    /// Distinct charges of the last 24 h, oldest first.
    charges: VecDeque<(u64, String)>,
    /// Shares released per charge id within the same window.
    shares: HashMap<String, u32>,
    /// An append failed (or a holder panicked) after touching the segment: memory may no longer
    /// match the disk, so nobody may append through this instance again — it is evicted and the
    /// next use reopens the journal from disk.
    broken: bool,
    /// How long the last append's `sync_data` took, taken by [`SignJournal::append_charged`] and
    /// recorded once the key's lock is released.
    fsync: Option<std::time::Duration>,
    /// Retention runs after the next append this instance syncs itself: set on open and rotation.
    sweep_due: bool,
}

impl SignJournal {
    /// The journal under `dir` (normally `data_dir/journal`) for node `node`. Nothing is read until
    /// a key is first used.
    pub fn open(dir: impl Into<PathBuf>, node: u16, retention: Retention) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            node,
            retention,
            keys: Mutex::new(HashMap::new()),
            #[cfg(test)]
            faults: Mutex::new(VecDeque::new()),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key(&self, key_id: &str, now_ms: u64) -> Result<Arc<Mutex<KeyJournal>>> {
        check_key_id(key_id)?;
        let mut keys = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(k) = keys.get(key_id) {
            return Ok(k.clone());
        }
        let k = Arc::new(Mutex::new(KeyJournal::open(
            &self.dir.join(key_id),
            now_ms,
        )?));
        keys.insert(key_id.to_string(), k.clone());
        Ok(k)
    }

    /// Drop `key_id`'s open journal if it is still `k` (a broken or poisoned instance): the next
    /// use reopens it from disk.
    fn evict(&self, key_id: &str, k: &Arc<Mutex<KeyJournal>>) {
        let mut keys = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        if keys.get(key_id).is_some_and(|cur| Arc::ptr_eq(cur, k)) {
            keys.remove(key_id);
        }
    }

    /// Charge (if `entry` has a new charge id) against `limits`, then append `entry` durably — or
    /// refuse with [`DaemonError::RateLimited`] and append nothing. `seq`, `ts_ms`, `node`, `prev`
    /// and `hash` are filled in here. The check and the append are one step per key. Timed in
    /// `rutli_sign_journal_append_duration_seconds`.
    pub fn append_charged(
        &self,
        entry: JournalEntry,
        limits: Limits,
        now_ms: u64,
    ) -> Result<JournalEntry> {
        crate::metrics::timed(crate::metrics::SIGN_JOURNAL_APPEND_DURATION, || {
            self.append_charged_untimed(entry, limits, now_ms)
        })
    }

    /// [`SignJournal::append_charged`] without its timing.
    fn append_charged_untimed(
        &self,
        entry: JournalEntry,
        limits: Limits,
        now_ms: u64,
    ) -> Result<JournalEntry> {
        // A broken or poisoned instance is evicted and the journal reopened from disk; twice in a
        // row means the disk itself is the problem, and the caller gets the error.
        for _ in 0..2 {
            let key = self.key(&entry.key_id, now_ms)?;
            let mut guard = match key.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    // A holder panicked mid-append: its write may or may not be on disk.
                    let mut g = poisoned.into_inner();
                    g.broken = true;
                    drop(g);
                    self.evict(&entry.key_id, &key);
                    crate::sync::note("sign_journal", "reopened");
                    continue;
                }
            };
            if guard.broken {
                drop(guard);
                self.evict(&entry.key_id, &key);
                continue;
            }
            let result = self.charge_and_append(&mut guard, entry.clone(), limits, now_ms);
            let fsync = guard.fsync.take();
            let broken = guard.broken;
            drop(guard);
            if broken {
                self.evict(&entry.key_id, &key);
            }
            if let Some(took) = fsync {
                metrics::histogram!(crate::metrics::SIGN_JOURNAL_FSYNC_DURATION)
                    .record(took.as_secs_f64());
            }
            return result;
        }
        Err(DaemonError::Journal(format!(
            "sign journal of {} could not be reopened after an I/O error — refusing to sign with this key on this node",
            entry.key_id
        )))
    }

    fn charge_and_append(
        &self,
        k: &mut KeyJournal,
        mut entry: JournalEntry,
        limits: Limits,
        now_ms: u64,
    ) -> Result<JournalEntry> {
        k.prune(now_ms);
        if let Some(id) = entry.charge_id() {
            match k.shares.get(&id) {
                Some(&n) if n >= limits.max_shares_per_charge => {
                    return Err(DaemonError::RateLimited(format!(
                        "key {}: request already released {n} signature share(s) on this node \
                         (signing_policy.max_shares_per_request)",
                        entry.key_id
                    )))
                }
                Some(_) => {}
                None => {
                    let last_min = k
                        .charges
                        .iter()
                        .rev()
                        .take_while(|(t, _)| in_window(*t, MINUTE_MS, now_ms))
                        .count();
                    if limits.per_min > 0 && last_min >= limits.per_min as usize {
                        return Err(DaemonError::RateLimited(format!(
                            "key {}: {last_min} signatures in the last minute on this node \
                             (signing_policy sign rate limit {}/min)",
                            entry.key_id, limits.per_min
                        )));
                    }
                    if limits.per_day > 0 && k.charges.len() >= limits.per_day as usize {
                        return Err(DaemonError::RateLimited(format!(
                            "key {}: {} signatures in the last 24 h on this node (signing_policy sign \
                             rate limit {}/day)",
                            entry.key_id,
                            k.charges.len(),
                            limits.per_day
                        )));
                    }
                }
            }
        }
        entry.node = self.node;
        entry.ts_ms = now_ms;
        #[cfg(test)]
        let fault = self.faults.lock().unwrap().pop_front();
        #[cfg(not(test))]
        let fault = None;
        let written = k.append(entry, self.retention, now_ms, fault)?;
        if let Some(id) = written.charge_id() {
            let n = k.shares.entry(id.clone()).or_insert(0);
            if *n == 0 {
                k.charges.push_back((now_ms, id));
            }
            *n += 1;
        }
        Ok(written)
    }
}

impl KeyJournal {
    /// Open one key's journal and rebuild its rate-limit ledger. Retention is not applied here (see
    /// the module doc).
    fn open(dir: &Path, now_ms: u64) -> Result<Self> {
        let created = !dir.exists();
        std::fs::create_dir_all(dir)?;
        if created {
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        let mut segs = segments(dir)?;
        // A torn tail can only be in the last segment: truncate it (it was never fsynced, so no
        // share was released for it).
        if let Some(last) = segs.last() {
            let torn = torn_tail(last)?;
            if torn > 0 {
                let len = std::fs::metadata(last)?.len();
                tracing::warn!(
                    file = %last.display(),
                    bytes = torn,
                    "sign journal ends with a torn line (a crash mid-append, never fsynced) — truncating it"
                );
                let f = std::fs::OpenOptions::new().write(true).open(last)?;
                f.set_len(len - torn as u64)?;
                f.sync_all()?;
            }
        }
        let back = read_back(&segs, now_ms)?;
        if segs.is_empty() {
            let first = dir.join(segment_name(1));
            create_segment(&first)?;
            segs.push(first);
        }
        // Every name in the directory is durable before anything is appended: a rotation whose
        // directory sync failed may have left a segment this open takes as the current one.
        sync_dir(dir)?;
        let current = segs.last().expect("one segment").clone();
        let current_len = std::fs::metadata(&current)?.len();
        let mut k = Self {
            dir: dir.to_path_buf(),
            current,
            current_len,
            seq: back.seq,
            head: back.head,
            charges: VecDeque::new(),
            shares: HashMap::new(),
            broken: false,
            fsync: None,
            sweep_due: true,
        };
        (k.charges, k.shares) = rebuild_ledger(&back.recent, now_ms);
        for (seg, seq) in &back.restarts {
            note_chain_restart(seg, *seq);
        }
        Ok(k)
    }

    fn prune(&mut self, now_ms: u64) {
        while let Some((t, id)) = self.charges.front() {
            if in_window(*t, DAY_MS, now_ms) {
                break;
            }
            self.shares.remove(id);
            self.charges.pop_front();
        }
    }

    /// Append one entry durably. On any error after the segment is touched the file is cut back to
    /// the last acknowledged length (best effort) and this instance is marked broken, so the caller
    /// evicts it and the next append reopens the journal from disk (see the module doc).
    fn append(
        &mut self,
        mut entry: JournalEntry,
        retention: Retention,
        now_ms: u64,
        #[allow(unused_variables)] fault: Option<FaultArg>,
    ) -> Result<JournalEntry> {
        if self.current_len >= SEGMENT_BYTES {
            self.rotate(fault)?;
        }
        entry.seq = self.seq + 1;
        entry.prev = self.head.clone();
        entry.hash = entry.compute_hash();
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.current)?;
        let written = (|| -> std::io::Result<()> {
            #[cfg(test)]
            if matches!(
                fault,
                Some(Fault::PartialWrite) | Some(Fault::PartialWriteNoRollback)
            ) {
                f.write_all(&line[..line.len() / 2])?;
                return Err(std::io::Error::other("injected: partial write"));
            }
            f.write_all(&line)?;
            #[cfg(test)]
            if matches!(
                fault,
                Some(Fault::SyncFails) | Some(Fault::SyncAndRollbackFail)
            ) {
                return Err(std::io::Error::other("injected: fsync failed"));
            }
            let syncing = std::time::Instant::now();
            let synced = f.sync_data();
            self.fsync = Some(syncing.elapsed());
            synced
        })();
        if let Err(e) = written {
            self.broken = true;
            #[cfg(test)]
            let skip_rollback = matches!(
                fault,
                Some(Fault::SyncAndRollbackFail) | Some(Fault::PartialWriteNoRollback)
            );
            #[cfg(not(test))]
            let skip_rollback = false;
            let rolled_back = !skip_rollback
                && f.set_len(self.current_len)
                    .and_then(|()| f.sync_all())
                    .is_ok();
            tracing::error!(
                file = %self.current.display(),
                error = %e,
                rolled_back,
                "sign journal append failed — the share is refused; the journal is reopened from disk on next use"
            );
            return Err(e.into());
        }
        self.current_len += line.len() as u64;
        self.seq = entry.seq;
        self.head = entry.hash.clone();
        metrics::counter!(crate::metrics::SIGN_JOURNAL_ENTRIES).increment(1);
        // The head is now an entry this instance wrote and synced, in the current segment.
        if std::mem::take(&mut self.sweep_due) {
            self.sweep(retention, now_ms);
        }
        Ok(entry)
    }

    /// Start the next segment. It is named after the sequence number its first entry will carry,
    /// or after the current file's name if that is higher, so it always sorts after the current
    /// file; a name past the largest one is refused. The file is created new: an existing file of
    /// that name is an error, never truncated. Any failure marks this instance broken, so the next
    /// use reopens the journal from what is on disk (an empty segment left behind becomes the
    /// current one there).
    fn rotate(&mut self, #[allow(unused_variables)] fault: Option<FaultArg>) -> Result<()> {
        let after_current = segment_number(&self.current).and_then(|n| n.checked_add(1));
        let Some(first) = self
            .seq
            .checked_add(1)
            .zip(after_current)
            .map(|(a, b)| a.max(b))
        else {
            self.broken = true;
            return Err(DaemonError::Journal(format!(
                "sign journal {} has no segment name left after {}",
                self.dir.display(),
                self.current.display()
            )));
        };
        let next = self.dir.join(segment_name(first));
        let created = create_segment(&next).and_then(|()| {
            #[cfg(test)]
            if fault == Some(Fault::RotationDirSyncFails) {
                return Err(std::io::Error::other("injected: directory fsync failed").into());
            }
            sync_dir(&self.dir)
        });
        if let Err(e) = created {
            self.broken = true;
            tracing::error!(
                file = %next.display(),
                error = %e,
                "could not start a new sign journal segment — the share is refused; the journal is reopened from disk on next use"
            );
            return Err(e);
        }
        self.current = next;
        self.current_len = 0;
        self.sweep_due = true;
        Ok(())
    }

    /// Delete closed segments past the retention age or the size cap, oldest first, up to the
    /// current segment (see the module doc for what is never deleted). Best effort: a failure is
    /// logged and the sweep stops.
    fn sweep(&mut self, retention: Retention, now_ms: u64) {
        let candidates = match self.sweep_candidates() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(dir = %self.dir.display(), error = %e, "sign journal retention skipped: the segments could not be listed or read");
                return;
            }
        };
        let (mut total, candidates) = candidates;
        let max_age = std::time::Duration::from_millis(u64::from(retention.days) * DAY_MS);
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_millis(now_ms);
        let mut blocked = None;
        for seg in &candidates {
            let too_old = seg
                .modified
                .is_some_and(|m| now.duration_since(m).is_ok_and(|age| age > max_age));
            let over_cap = total > retention.max_bytes;
            if !too_old && !over_cap {
                break;
            }
            let kept = seg.last_day(now_ms);
            if kept != LastDay::Past {
                if over_cap {
                    blocked = Some((seg.path.clone(), kept));
                }
                break;
            }
            if let Err(e) = std::fs::remove_file(&seg.path) {
                tracing::warn!(file = %seg.path.display(), error = %e, "could not delete an old sign journal segment");
                break;
            }
            tracing::info!(file = %seg.path.display(), "deleted an old sign journal segment (retention)");
            total = total.saturating_sub(seg.len);
            if let Err(e) = sync_dir(&self.dir) {
                tracing::warn!(dir = %self.dir.display(), error = %e, "could not sync the sign journal directory after a deletion — retention stops");
                break;
            }
        }
        if let Some((oldest, kept)) = blocked {
            metrics::counter!(crate::metrics::SIGN_JOURNAL_OVER_CAP).increment(1);
            let why = match kept {
                LastDay::Unreadable => "its oldest segment's newest entry cannot be read",
                _ => "its oldest segment holds entries younger than a day",
            };
            tracing::warn!(
                dir = %self.dir.display(),
                oldest = %oldest.display(),
                bytes = total,
                max_bytes = retention.max_bytes,
                "sign journal is above signing_policy.journal_max_mib_per_key and retention stops: {why} (raise the cap for this key's daily volume, or inspect the segment)"
            );
        }
    }

    /// The total size of the key's segments and the ones retention may delete, oldest first: those
    /// before the current segment and before the newest one that holds entries.
    fn sweep_candidates(&self) -> Result<(u64, Vec<Segment>)> {
        let mut all = segments(&self.dir)?
            .into_iter()
            .map(Segment::stat)
            .collect::<Result<Vec<_>>>()?;
        let total = all.iter().map(|s| s.len).sum();
        let Some(current) = all.iter().position(|s| s.path == self.current) else {
            return Err(DaemonError::Journal(format!(
                "the current segment {} is not in the listing",
                self.current.display()
            )));
        };
        all.truncate(current + 1);
        let keep_from = all.iter().rposition(|s| s.len > 0).unwrap_or(current);
        all.truncate(keep_from);
        Ok((total, all))
    }
}

/// What a segment's newest entry says about the last day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastDay {
    /// Older than the day and the margin, or no entries: retention may delete it.
    Past,
    /// Inside the day (plus the margin).
    Recent,
    /// The last line cannot be read, parsed or verified: kept.
    Unreadable,
}

/// One segment file as retention sees it.
struct Segment {
    path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl Segment {
    /// The segment's size and modification time; an error when they cannot be read (such a
    /// segment stops retention instead of passing for an empty one).
    fn stat(path: PathBuf) -> Result<Self> {
        let md = std::fs::metadata(&path)?;
        Ok(Self {
            len: md.len(),
            modified: md.modified().ok(),
            path,
        })
    }

    /// The segment against the last day, by the time stamp of its newest entry: the field the
    /// rate-limit ledger is rebuilt from on open.
    fn last_day(&self, now_ms: u64) -> LastDay {
        if self.len == 0 {
            return LastDay::Past;
        }
        match newest_entry_ms(&self.path) {
            None => LastDay::Unreadable,
            Some(t) if within_day(t, now_ms) => LastDay::Recent,
            Some(_) => LastDay::Past,
        }
    }
}

/// Whether time stamp `t` is inside the last day plus [`CLOCK_MARGIN_MS`] at `now_ms`.
fn within_day(t: u64, now_ms: u64) -> bool {
    in_window(t, DAY_MS + CLOCK_MARGIN_MS, now_ms)
}

/// The one rule for every window of this module (the minute and the day of the rate limit, and
/// the day plus margin that decides which segments are read back and kept): something stamped
/// `t_ms` is inside a window of `window_ms` from its own millisecond and for exactly that long. At
/// `t_ms + window_ms` it is outside.
fn in_window(t_ms: u64, window_ms: u64, now_ms: u64) -> bool {
    t_ms.saturating_add(window_ms) > now_ms
}

/// The rate-limit ledger at `now_ms` as the node that wrote `entries` (oldest first) holds it in
/// memory: the charges still inside the day, oldest first, and the shares released per charge.
///
/// A charge is dated by its first release. An entry is a further share of a charge only while
/// that charge is inside its day at the entry's time; a charge that has left the day takes all of
/// its shares with it, including the ones released less than a day ago. Counting the entries of
/// the last day one by one instead would date a replayed charge by its second share.
///
/// This needs a charge's first release among `entries`. An intent is checked live at every
/// release, so its releases lie hours apart at most and never a day: the worst a missing first
/// release does is date the charge by the oldest release read, later than the running node, never
/// earlier. A sign without an intent has no such bound. When `entries` do not start at the key's
/// first entry and such a charge is first seen less than a day after the oldest entry read, its
/// first release may be among the entries not read: it is then dated by its newest release and
/// carries every release read, which is never less than the running node counts.
fn rebuild_ledger(
    entries: &[JournalEntry],
    now_ms: u64,
) -> (VecDeque<(u64, String)>, HashMap<String, u32>) {
    /// One charge id as the entries show it.
    struct Seen {
        /// The charge by the running ledger's rule: its time, shares and entry position.
        charge: (u64, u32, usize),
        first_ms: u64,
        /// The newest release, the releases read and that release's position.
        newest: (u64, u32, usize),
        intent: bool,
    }
    let cut = entries.first().is_some_and(|e| e.seq != 1);
    let oldest_ms = entries.first().map_or(0, |e| e.ts_ms);
    let mut seen: HashMap<String, Seen> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        let Some(id) = e.charge_id() else { continue };
        let s = seen.entry(id).or_insert(Seen {
            charge: (e.ts_ms, 0, i),
            first_ms: e.ts_ms,
            newest: (e.ts_ms, 0, i),
            intent: e.purpose == PURPOSE_SIGN,
        });
        if !in_window(s.charge.0, DAY_MS, e.ts_ms) {
            s.charge = (e.ts_ms, 0, i);
        }
        s.charge.1 += 1;
        s.newest = (e.ts_ms, s.newest.1 + 1, i);
    }
    let mut live: Vec<(String, (u64, u32, usize))> = seen
        .into_iter()
        .map(|(id, s)| {
            let unanchored = cut && !s.intent && in_window(oldest_ms, DAY_MS, s.first_ms);
            (id, if unanchored { s.newest } else { s.charge })
        })
        .filter(|(_, (t, _, _))| in_window(*t, DAY_MS, now_ms))
        .collect();
    live.sort_unstable_by_key(|(_, (_, _, i))| *i);
    let charges = live
        .iter()
        .map(|(id, (t, _, _))| (*t, id.clone()))
        .collect();
    let shares = live.into_iter().map(|(id, (_, n, _))| (id, n)).collect();
    (charges, shares)
}

/// What [`KeyJournal::open`] reads back from the newest segments.
struct ReadBack {
    seq: u64,
    head: String,
    /// The entries of the segments read, oldest first.
    recent: Vec<JournalEntry>,
    /// Segments that start the chain afresh without being the key's first: (path, first seq).
    restarts: Vec<(PathBuf, u64)>,
}

/// Read back, newest first, every segment whose newest entry is inside the last day (plus the
/// margin), and the one before them; verify each and the links between them, across empty
/// segments too (a rotation that crashed before its first append leaves an empty newest segment).
fn read_back(segs: &[PathBuf], now_ms: u64) -> Result<ReadBack> {
    let mut back = ReadBack {
        seq: 0,
        head: GENESIS.to_string(),
        recent: Vec::new(),
        restarts: Vec::new(),
    };
    // The `prev` and `seq` the newest entry of the next older non-empty segment must carry.
    let mut expected: Option<(String, u64)> = None;
    for (i, seg) in segs.iter().enumerate().rev() {
        let (entries, torn) = read_segment(seg)?;
        if torn > 0 {
            return Err(corrupt(seg, "a torn line in a closed segment"));
        }
        verify_entries(&entries, seg)?;
        let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
            continue;
        };
        if let Some((prev, seq)) = &expected {
            if &last.hash != prev || last.seq.checked_add(1) != Some(*seq) {
                return Err(corrupt(seg, "the next segment does not continue its chain"));
            }
        }
        if back.seq == 0 {
            back.seq = last.seq;
            back.head = last.hash.clone();
        }
        let first_name = seg
            .file_name()
            .is_some_and(|n| n.to_str() == Some(segment_name(1).as_str()));
        if first.prev == GENESIS && (i > 0 || first.seq != 1 || !first_name) {
            back.restarts.push((seg.clone(), first.seq));
        }
        expected = Some((first.prev.clone(), first.seq));
        let newest = entries.iter().map(|e| e.ts_ms).max().unwrap_or(0);
        back.recent.splice(0..0, entries);
        if !within_day(newest, now_ms) {
            break;
        }
    }
    Ok(back)
}

/// The time stamp of the last entry of a segment, `None` when that line cannot be read, parsed or
/// verified. Reads only the end of the file.
fn newest_entry_ms(path: &Path) -> Option<u64> {
    let line = last_line(path).ok()??;
    let e: JournalEntry = serde_json::from_slice(&line).ok()?;
    (e.hash == e.compute_hash()).then_some(e.ts_ms)
}

/// The last line of a file (without its newline), read backwards in growing chunks.
fn last_line(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let mut chunk: u64 = 4096;
    loop {
        let start = len.saturating_sub(chunk);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        (&mut f).take(len - start).read_to_end(&mut buf)?;
        let body = buf.strip_suffix(b"\n").unwrap_or(&buf);
        if let Some(cut) = body.iter().rposition(|&b| b == b'\n') {
            return Ok(body.get(cut + 1..).map(<[u8]>::to_vec));
        }
        if start == 0 {
            return Ok((!body.is_empty()).then(|| body.to_vec()));
        }
        chunk = chunk.saturating_mul(4);
    }
}

/// Create a new, empty segment file and sync it. An existing file of that name is an error.
fn create_segment(path: &Path) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .sync_all()?;
    Ok(())
}

/// Sync a directory, so the names created in it are durable.
fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Log and count a segment, read on an open that succeeded, whose first entry starts the chain
/// afresh although the segment is not the key's first one (older segments exist, or its name or
/// the entry's sequence number is not 1). Such a segment can only come from an earlier release or
/// from a hand-edited directory; the chain from it on verifies, so the journal opens.
fn note_chain_restart(seg: &Path, first_seq: u64) {
    metrics::counter!(crate::metrics::SIGN_JOURNAL_CHAIN_RESTARTS).increment(1);
    tracing::warn!(
        file = %seg.display(),
        seq = first_seq,
        "sign journal segment starts the hash chain afresh although it is not the key's first segment — entries before it are not linked to it; check the key's journal with `rutli-cosigner audit-cross-check`"
    );
}

/// The number a segment file is named by.
fn segment_number(p: &Path) -> Option<u64> {
    p.file_stem()?.to_str()?.parse().ok()
}

fn segment_name(first_seq: u64) -> String {
    format!("{first_seq:020}.jsonl")
}

/// The segment files of one key directory, oldest first. An error while listing the directory is
/// returned, never taken for a shorter listing.
pub fn segments(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for entry in rd {
        let path = entry?.path();
        if is_segment_name(&path) {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// `<20 digits>.jsonl`.
fn is_segment_name(p: &Path) -> bool {
    p.extension().is_some_and(|x| x == "jsonl")
        && p.file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Bytes of a torn final line: no trailing newline and does not parse.
fn torn_tail(path: &Path) -> Result<usize> {
    let bytes = std::fs::read(path)?;
    if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        return Ok(0);
    }
    let cut = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    // A complete entry missing only its newline cannot be told from a torn one that happens to
    // parse; both are treated as never acknowledged (the append returns only after the newline is
    // fsynced with the rest).
    Ok(bytes.len() - cut)
}

/// The entries of one segment and the length of a torn final line.
fn read_segment(path: &Path) -> Result<(Vec<JournalEntry>, usize)> {
    let bytes = std::fs::read(path)?;
    let torn = if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        0
    } else {
        bytes.len()
            - bytes
                .iter()
                .rposition(|&b| b == b'\n')
                .map(|i| i + 1)
                .unwrap_or(0)
    };
    let body = bytes
        .get(..bytes.len().saturating_sub(torn))
        .ok_or_else(|| corrupt(path, "the torn tail is longer than the segment"))?;
    let mut out = Vec::new();
    for (i, line) in body
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let e: JournalEntry = serde_json::from_slice(line)
            .map_err(|err| corrupt(path, &format!("line {} does not parse: {err}", i + 1)))?;
        out.push(e);
    }
    Ok((out, torn))
}

/// Each entry's hash, and the chain within the slice.
fn verify_entries(entries: &[JournalEntry], path: &Path) -> Result<()> {
    let mut before: Option<&JournalEntry> = None;
    for e in entries {
        if e.hash != e.compute_hash() {
            return Err(corrupt(
                path,
                &format!("entry seq {} does not match its hash", e.seq),
            ));
        }
        if before.is_some_and(|p| e.prev != p.hash || p.seq.checked_add(1) != Some(e.seq)) {
            return Err(corrupt(path, &format!("the chain breaks at seq {}", e.seq)));
        }
        before = Some(e);
    }
    Ok(())
}

/// Read one key's journal directory without writing: every entry of every segment, the chain
/// verified across segments (the first remaining entry's `prev` is taken as given — older segments
/// may have been deleted by retention). For the offline tools.
pub fn read_key_dir(dir: &Path) -> Result<ReadReport> {
    let segs = segments(dir)?;
    let mut report = ReadReport {
        segments: segs.len(),
        ..Default::default()
    };
    for (i, seg) in segs.iter().enumerate() {
        let (entries, torn) = read_segment(seg)?;
        if torn > 0 {
            if i + 1 != segs.len() {
                return Err(corrupt(seg, "a torn line in a closed segment"));
            }
            report.torn_tail_bytes = torn;
        }
        if let (Some(prev), Some(first)) = (report.entries.last(), entries.first()) {
            if first.prev != prev.hash || first.seq != prev.seq + 1 {
                return Err(corrupt(
                    seg,
                    "the segment does not continue the previous one's chain",
                ));
            }
        }
        verify_entries(&entries, seg)?;
        report.entries.extend(entries);
    }
    Ok(report)
}

fn check_key_id(key_id: &str) -> Result<()> {
    if key_id.is_empty()
        || !key_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DaemonError::Config(format!("invalid key id: {key_id:?}")));
    }
    Ok(())
}

fn corrupt(path: &Path, what: &str) -> DaemonError {
    DaemonError::Journal(format!(
        "sign journal {} is corrupt ({what}) — refusing to sign with this key on this node; inspect it \
         with `rutli-cosigner audit-cross-check` and move the file aside only after it is understood",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        per_min: 3,
        per_day: 5,
        max_shares_per_charge: 2,
    };
    const KEEP: Retention = Retention {
        days: 90,
        max_bytes: 64 << 20,
    };

    fn entry(key: &str, request: &str) -> JournalEntry {
        JournalEntry {
            key_id: key.into(),
            purpose: PURPOSE_SIGN.into(),
            request_id: request.into(),
            digest: "12".repeat(34),
            session_id: format!("sign-{request}"),
            ..Default::default()
        }
    }

    #[test]
    fn entries_chain_and_survive_a_reopen_with_the_rate_limit_intact() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        {
            let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
            for (i, r) in ["a", "b", "c"].iter().enumerate() {
                j.append_charged(entry("k", r), LIMITS, t0 + i as u64)
                    .unwrap();
            }
            // Per minute: the 4th distinct request in the minute is refused, nothing appended.
            assert!(matches!(
                j.append_charged(entry("k", "d"), LIMITS, t0 + 10),
                Err(DaemonError::RateLimited(_))
            ));
            // The same request again is not a new charge, but is capped per request.
            j.append_charged(entry("k", "a"), LIMITS, t0 + 11).unwrap();
            assert!(matches!(
                j.append_charged(entry("k", "a"), LIMITS, t0 + 12),
                Err(DaemonError::RateLimited(_))
            ));
        }
        let report = read_key_dir(&tmp.path().join("k")).unwrap();
        assert_eq!(
            report.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(report.entries[0].prev, GENESIS);
        assert_eq!(report.entries[0].node, 1);

        // A restart rebuilds the ledger: still 3 charges in that minute, 3 of 5 for the day.
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        assert!(matches!(
            j.append_charged(entry("k", "e"), LIMITS, t0 + 20),
            Err(DaemonError::RateLimited(_))
        ));
        assert!(matches!(
            j.append_charged(entry("k", "a"), LIMITS, t0 + 21),
            Err(DaemonError::RateLimited(_))
        ));
        let later = t0 + 2 * MINUTE_MS;
        j.append_charged(entry("k", "e"), LIMITS, later).unwrap();
        j.append_charged(entry("k", "f"), LIMITS, later).unwrap();
        // Day limit: 5 charges in 24 h.
        assert!(matches!(
            j.append_charged(entry("k", "g"), LIMITS, later + 1),
            Err(DaemonError::RateLimited(_))
        ));
        // A day later the window has moved on.
        j.append_charged(entry("k", "g"), LIMITS, t0 + DAY_MS + 3 * MINUTE_MS)
            .unwrap();
        // Sign-test entries are journaled but never charged.
        for i in 0..10 {
            let mut e = entry("k", "");
            e.purpose = PURPOSE_SIGN_TEST.into();
            j.append_charged(e, LIMITS, t0 + DAY_MS + 3 * MINUTE_MS + i)
                .unwrap();
        }
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().entries.len(),
            17
        );
    }

    /// The window lengths and the segment size are the documented ones.
    #[test]
    fn window_lengths_and_segment_size() {
        assert_eq!((MINUTE_MS, DAY_MS), (60_000, 86_400_000));
        assert_eq!(SEGMENT_BYTES, 4 << 20);
    }

    /// The windows are half-open: a charge counts for exactly one minute and one day, not a
    /// millisecond more — in memory and after a reopen.
    #[test]
    fn a_charge_leaves_the_minute_and_the_day_window_exactly_on_time() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let per_min = Limits {
            per_min: 1,
            per_day: 100,
            max_shares_per_charge: 1,
        };
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        j.append_charged(entry("m", "a"), per_min, t0).unwrap();
        assert!(matches!(
            j.append_charged(entry("m", "b"), per_min, t0 + MINUTE_MS - 1),
            Err(DaemonError::RateLimited(_))
        ));
        j.append_charged(entry("m", "b"), per_min, t0 + MINUTE_MS)
            .unwrap();

        let per_day = Limits {
            per_min: 0,
            per_day: 1,
            max_shares_per_charge: 1,
        };
        j.append_charged(entry("d", "a"), per_day, t0).unwrap();
        assert!(matches!(
            j.append_charged(entry("d", "b"), per_day, t0 + DAY_MS - 1),
            Err(DaemonError::RateLimited(_))
        ));
        drop(j);
        // Reopened exactly a day later: the old charge is not replayed into the ledger.
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        j.append_charged(entry("d", "b"), per_day, t0 + DAY_MS)
            .unwrap();
        assert!(matches!(
            j.append_charged(entry("d", "c"), per_day, t0 + DAY_MS + 1),
            Err(DaemonError::RateLimited(_))
        ));
        // Kept in memory past the day: pruned on time too.
        j.append_charged(entry("d", "c"), per_day, t0 + 2 * DAY_MS)
            .unwrap();
    }

    /// A sign without an intent is charged per session: the rate limit holds for an older driver
    /// too, and each session counts once however many shares it releases.
    #[test]
    fn signs_without_an_intent_are_charged_per_session() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let limits = Limits {
            per_min: 2,
            per_day: 100,
            max_shares_per_charge: 1,
        };
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        let no_intent = |session: &str| JournalEntry {
            key_id: "k".into(),
            purpose: PURPOSE_NO_INTENT.into(),
            digest: "12".repeat(34),
            session_id: session.into(),
            ..Default::default()
        };
        j.append_charged(no_intent("s1"), limits, t0).unwrap();
        assert!(matches!(
            j.append_charged(no_intent("s1"), limits, t0 + 1),
            Err(DaemonError::RateLimited(_))
        ));
        j.append_charged(no_intent("s2"), limits, t0 + 2).unwrap();
        assert!(matches!(
            j.append_charged(no_intent("s3"), limits, t0 + 3),
            Err(DaemonError::RateLimited(_))
        ));
    }

    /// A key id is a directory name: anything that could leave the journal directory is refused
    /// before a file is touched.
    #[test]
    fn path_unsafe_key_ids_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let j = SignJournal::open(tmp.path().join("j"), 1, KEEP).unwrap();
        for bad in ["", "..", "../k", "a/b", "a.b", "a b", "k\\x"] {
            let err = j.append_charged(entry(bad, "r"), LIMITS, 1).unwrap_err();
            assert!(matches!(err, DaemonError::Config(_)), "{bad:?}: {err:?}");
        }
        assert_eq!(
            std::fs::read_dir(tmp.path().join("j"))
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
        for good in ["k", "frost-participant1_namespace-2"] {
            j.append_charged(entry(good, good), LIMITS, 1).unwrap();
            let report = read_key_dir(&tmp.path().join("j").join(good)).unwrap();
            assert_eq!(
                (
                    report.entries.len(),
                    report.segments,
                    report.torn_tail_bytes
                ),
                (1, 1, 0),
                "{good}"
            );
            assert_eq!(report.entries[0].key_id, good);
        }
    }

    /// Audit R1: the charge binds the authorized operation. One request id re-used for two intents
    /// over different digests is two charges; the same signed intent again (a t-subset retry or a
    /// leader failover forwards it unchanged) is still one.
    #[test]
    fn one_request_id_for_two_digests_is_two_charges() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let limits = Limits {
            per_min: 2,
            per_day: 100,
            max_shares_per_charge: 3,
        };
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        let intent = |digest: &str, intent_sha: &str| {
            let mut e = entry("k", "0f".repeat(16).as_str());
            e.digest = digest.into();
            e.intent_sha256 = intent_sha.into();
            e
        };
        let a = intent(&"12".repeat(34), &"aa".repeat(32));
        let b = intent(&"13".repeat(34), &"bb".repeat(32));
        j.append_charged(a.clone(), limits, t0).unwrap();
        // Retries / failovers of the same intent: no new charge.
        j.append_charged(a.clone(), limits, t0 + 1).unwrap();
        j.append_charged(a.clone(), limits, t0 + 2).unwrap();
        // Same request id, another digest: a second charge (the minute's limit of 2 is now full).
        j.append_charged(b.clone(), limits, t0 + 3).unwrap();
        let c = intent(&"14".repeat(34), &"cc".repeat(32));
        assert!(
            matches!(j.append_charged(c, limits, t0 + 4), Err(DaemonError::RateLimited(_))),
            "a third digest under the same request id is a third charge, refused by the per-minute limit"
        );
        // The per-charge share cap applies to each intent separately.
        assert!(matches!(
            j.append_charged(a, limits, t0 + 5),
            Err(DaemonError::RateLimited(_))
        ));
        j.append_charged(b, limits, t0 + 6).unwrap();
        let k = j.keys.lock().unwrap().get("k").unwrap().clone();
        let k = k.lock().unwrap();
        assert_eq!(k.charges.len(), 2, "two slots: {:?}", k.charges);
    }

    /// Audit F1: an append that fails after touching the segment never leaves the file and the
    /// in-memory head out of step: the next appends continue the chain, and the journal reopens.
    #[test]
    fn a_failed_append_rolls_back_and_the_chain_stays_intact() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let unlimited = Limits {
            per_min: 0,
            per_day: 0,
            max_shares_per_charge: u32::MAX,
        };
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        j.append_charged(entry("k", "a"), unlimited, t0).unwrap();

        // 1. A partial write: refused, the torn half is cut back, the next append is seq 2.
        j.faults.lock().unwrap().push_back(Fault::PartialWrite);
        assert!(matches!(
            j.append_charged(entry("k", "b"), unlimited, t0 + 1),
            Err(DaemonError::Io(_))
        ));
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().torn_tail_bytes,
            0,
            "rolled back"
        );
        assert_eq!(
            j.append_charged(entry("k", "b"), unlimited, t0 + 2)
                .unwrap()
                .seq,
            2
        );

        // 2. An fsync error after a full write, rollback works: the line is gone, seq 3 is next.
        j.faults.lock().unwrap().push_back(Fault::SyncFails);
        assert!(j
            .append_charged(entry("k", "c"), unlimited, t0 + 3)
            .is_err());
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().entries.len(),
            2
        );
        assert_eq!(
            j.append_charged(entry("k", "c"), unlimited, t0 + 4)
                .unwrap()
                .seq,
            3
        );

        // 3. An fsync error and a failed rollback (hung volume): the complete line stays on disk
        // unacknowledged. The instance was evicted, so the next append reopens from disk, takes
        // that line as the head and continues after it — never a second seq 4.
        j.faults
            .lock()
            .unwrap()
            .push_back(Fault::SyncAndRollbackFail);
        assert!(j
            .append_charged(entry("k", "d"), unlimited, t0 + 5)
            .is_err());
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().entries.len(),
            4,
            "the unacknowledged line stayed"
        );
        assert_eq!(
            j.append_charged(entry("k", "e"), unlimited, t0 + 6)
                .unwrap()
                .seq,
            5
        );

        // 4. A partial write whose rollback fails too: the torn tail stays until the reopen cuts it.
        j.faults
            .lock()
            .unwrap()
            .push_back(Fault::PartialWriteNoRollback);
        assert!(j
            .append_charged(entry("k", "f"), unlimited, t0 + 7)
            .is_err());
        assert!(read_key_dir(&tmp.path().join("k")).unwrap().torn_tail_bytes > 0);
        assert_eq!(
            j.append_charged(entry("k", "f"), unlimited, t0 + 8)
                .unwrap()
                .seq,
            6
        );

        // 5. A holder panicking mid-append poisons the per-key lock: evicted and reopened.
        let key = j.key("k", t0 + 9).unwrap();
        let k2 = key.clone();
        let _ = std::thread::spawn(move || {
            let _g = k2.lock().unwrap();
            panic!("injected: a holder panics mid-append");
        })
        .join();
        assert!(key.is_poisoned());
        assert_eq!(
            j.append_charged(entry("k", "g"), unlimited, t0 + 10)
                .unwrap()
                .seq,
            7
        );

        let report = read_key_dir(&tmp.path().join("k")).unwrap();
        assert_eq!(
            report.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(report.torn_tail_bytes, 0);
        drop(j);
        // A restart opens it cleanly and continues.
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        assert_eq!(
            j.append_charged(entry("k", "h"), unlimited, t0 + 11)
                .unwrap()
                .seq,
            8
        );
    }

    #[test]
    fn a_torn_tail_is_truncated_and_a_tampered_line_refuses_to_open() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let j = SignJournal::open(tmp.path(), 2, KEEP).unwrap();
        j.append_charged(entry("k", "a"), LIMITS, t0).unwrap();
        j.append_charged(entry("k", "b"), LIMITS, t0 + 1).unwrap();
        drop(j);
        let seg = segments(&tmp.path().join("k")).unwrap().pop().unwrap();
        let good = std::fs::read(&seg).unwrap();

        // Torn: half a line appended.
        let mut torn = good.clone();
        torn.extend_from_slice(b"{\"seq\":3,\"ts_ms\":");
        std::fs::write(&seg, &torn).unwrap();
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().torn_tail_bytes,
            17
        );
        let j = SignJournal::open(tmp.path(), 2, KEEP).unwrap();
        let e = j.append_charged(entry("k", "c"), LIMITS, t0 + 2).unwrap();
        assert_eq!(e.seq, 3);
        drop(j);
        assert_eq!(
            read_key_dir(&tmp.path().join("k")).unwrap().entries.len(),
            3
        );

        // Tampered: a digest rewritten in place.
        let text = String::from_utf8(std::fs::read(&seg).unwrap()).unwrap();
        std::fs::write(&seg, text.replacen(&"12".repeat(34), &"13".repeat(34), 1)).unwrap();
        assert!(matches!(
            read_key_dir(&tmp.path().join("k")),
            Err(DaemonError::Journal(_))
        ));
        let j = SignJournal::open(tmp.path(), 2, KEEP).unwrap();
        assert!(matches!(
            j.append_charged(entry("k", "d"), LIMITS, t0 + 3),
            Err(DaemonError::Journal(_))
        ));
    }

    /// A journal without a torn tail is opened without touching its last segment: a refused charge
    /// after a restart needs no write access, and the "torn line" warning is not logged for a
    /// clean one.
    #[test]
    fn opening_a_clean_journal_does_not_open_its_segment_for_writing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        {
            let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
            for (i, r) in ["a", "b", "c"].iter().enumerate() {
                j.append_charged(entry("k", r), LIMITS, t0 + i as u64)
                    .unwrap();
            }
        }
        let seg = segments(&tmp.path().join("k")).unwrap().pop().unwrap();
        std::fs::set_permissions(&seg, std::fs::Permissions::from_mode(0o400)).unwrap();
        if std::fs::OpenOptions::new().write(true).open(&seg).is_ok() {
            // root ignores the mode: the check below would prove nothing.
            eprintln!("skipped: a read-only segment is still writable here");
            return;
        }
        let j = SignJournal::open(tmp.path(), 1, KEEP).unwrap();
        // The 4th distinct request in the minute is refused by the rate limit, before anything is
        // written; an open that tried to write the segment would fail with an I/O error instead.
        assert!(matches!(
            j.append_charged(entry("k", "d"), LIMITS, t0 + 10),
            Err(DaemonError::RateLimited(_))
        ));
    }

    #[test]
    fn segments_rotate_and_retention_deletes_the_oldest_but_the_chain_still_verifies() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_800_000_000_000u64;
        let unlimited = Limits {
            per_min: 0,
            per_day: 0,
            max_shares_per_charge: u32::MAX,
        };
        let small = Retention {
            days: 90,
            max_bytes: SEGMENT_BYTES * 2,
        };
        let j = SignJournal::open(tmp.path(), 1, small).unwrap();
        let mut n = 0u64;
        // Fat entries rotate quickly: about five segments' worth. Ten minutes apart, so a closed
        // segment's newest entry is more than a day old by the time the next one closes (the size
        // cap never removes the last day's entries).
        while n * 16_000 < SEGMENT_BYTES * 5 {
            let mut e = entry("k", &format!("{n:032x}"));
            e.approvers = vec!["x".repeat(16_000)];
            j.append_charged(e, unlimited, t0 + n * 10 * MINUTE_MS)
                .unwrap();
            n += 1;
        }
        let segs = segments(&tmp.path().join("k")).unwrap();
        let total: u64 = segs
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        assert!(
            total <= SEGMENT_BYTES * 3,
            "the size cap holds (one current segment of slack): {total}"
        );
        let report = read_key_dir(&tmp.path().join("k")).unwrap();
        assert!(
            report.entries.first().unwrap().seq > 1,
            "the oldest entries were deleted"
        );
        assert_eq!(report.entries.last().unwrap().seq, n);
    }

    // ---- Deterministic tests of the open / append / sweep paths: clock and sizes are injected ----

    /// Retention that never deletes anything by age or size.
    const FOREVER: Retention = Retention {
        days: 100_000,
        max_bytes: u64::MAX,
    };
    const UNLIMITED: Limits = Limits {
        per_min: 0,
        per_day: 0,
        max_shares_per_charge: u32::MAX,
    };
    /// A fixed "now" for the tests below, in Unix milliseconds (2027-01-15).
    const T: u64 = 1_800_000_000_000;

    /// The key directory `root/k` holding one valid chained entry per element of `times` (each one
    /// a charge, stamped with that time), as a single segment.
    fn journal_with_entries(root: &Path, times: &[u64]) -> PathBuf {
        let j = SignJournal::open(root, 1, FOREVER).unwrap();
        for (i, t) in times.iter().enumerate() {
            j.append_charged(entry("k", &format!("{i:032x}")), UNLIMITED, *t)
                .unwrap();
        }
        root.join("k")
    }

    /// Rewrite the single segment of `dir` as one segment per element of `sizes` (that many
    /// entries each), each named by the sequence number of its first entry, as the journal does.
    fn split_segment(dir: &Path, sizes: &[usize]) -> Vec<PathBuf> {
        let seg = segments(dir).unwrap().pop().unwrap();
        let text = std::fs::read_to_string(&seg).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), sizes.iter().sum::<usize>());
        std::fs::remove_file(&seg).unwrap();
        let (mut first, mut at, mut out) = (1u64, 0usize, Vec::new());
        for n in sizes {
            let path = dir.join(segment_name(first));
            let mut body = lines[at..at + n].join("\n");
            body.push('\n');
            std::fs::write(&path, body).unwrap();
            out.push(path);
            first += *n as u64;
            at += n;
        }
        out
    }

    /// Make `path` look like it was last written `age_ms` before `now_ms`.
    fn set_age(path: &Path, now_ms: u64, age_ms: u64) {
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_millis(now_ms - age_ms);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// The segment file names of `dir`, oldest first.
    fn names(dir: &Path) -> Vec<String> {
        segments(dir)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    /// Open the key journal in `dir` at `now_ms` and apply `retention` to it.
    fn swept(dir: &Path, now_ms: u64, retention: Retention) -> KeyJournal {
        let mut k = KeyJournal::open(dir, now_ms).unwrap();
        k.sweep(retention, now_ms);
        k
    }

    #[test]
    fn the_rate_limit_ledger_is_read_back_from_the_segments_inside_the_last_day_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (min, hour) = (MINUTE_MS, 60 * MINUTE_MS);
        // Entries 1 and 2 are ten days old, 3 three days, 4 two days, 5 and 6 are inside the day.
        let dir = journal_with_entries(
            tmp.path(),
            &[
                T - 10 * DAY_MS,
                T - 10 * DAY_MS,
                T - 3 * DAY_MS,
                T - 2 * DAY_MS,
                T - hour,
                T - 10 * min,
            ],
        );
        let segs = split_segment(&dir, &[1, 2, 2, 1]);
        // The third segment starts two days back but its newest entry is inside the day, so the
        // one before it is read too; that one's newest entry is three days old, so nothing older
        // is read. Breaking the oldest proves that.
        std::fs::write(&segs[0], "not a journal\n").unwrap();
        let k = KeyJournal::open(&dir, T).unwrap();
        assert_eq!(k.seq, 6);
        assert_eq!(k.charges.len(), 2, "only entries 5 and 6 are in the window");
        assert_eq!(k.charges[0].0, T - hour);
        assert_eq!(k.charges[1].0, T - 10 * min);
        // Each of them is one share of its own charge; the entries outside the window left none.
        assert_eq!(k.shares.len(), 2);
        assert!(k.shares.values().all(|n| *n == 1), "{:?}", k.shares);
    }

    /// A charge that released a second share later is dated by its first release after a reopen
    /// too: a day after that release it is gone with both shares, as in the ledger of a node that
    /// kept running (issue #341).
    #[test]
    fn a_reopen_dates_a_replayed_charge_by_its_first_release() {
        let limits = Limits {
            per_min: 0,
            per_day: 1,
            max_shares_per_charge: 3,
        };
        let later = T + 80 * 1000;
        let ledger = |k: &KeyJournal| (k.charges.clone(), k.shares.clone());
        for now in [
            later,
            T + DAY_MS - 1,
            T + DAY_MS,
            later + DAY_MS - 1,
            later + DAY_MS,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let running = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            running.append_charged(entry("k", "a"), limits, T).unwrap();
            running
                .append_charged(entry("k", "a"), limits, later)
                .unwrap();
            let reopened = KeyJournal::open(&tmp.path().join("k"), now).unwrap();
            let key = running.key("k", now).unwrap();
            let mut kept = key.lock().unwrap();
            kept.prune(now);
            assert_eq!(ledger(&reopened), ledger(&kept), "at T + {}", now - T);
            let expected = usize::from(now < T + DAY_MS);
            assert_eq!(reopened.charges.len(), expected, "at T + {}", now - T);
            drop(kept);

            // And the decision is the same one: another request has room once the day is over.
            let restarted = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            assert_eq!(
                restarted
                    .append_charged(entry("k", "b"), limits, now)
                    .is_ok(),
                expected == 0,
                "at T + {}",
                now - T
            );
        }
    }

    /// A charge id that comes back after its day is a new charge, in the running ledger and in
    /// the rebuilt one.
    #[test]
    fn a_reopen_charges_an_id_again_once_its_day_is_over() {
        let limits = Limits {
            per_min: 0,
            per_day: 5,
            max_shares_per_charge: 3,
        };
        let times = [T, T + 2, T + DAY_MS, T + DAY_MS + 5];
        for now in [T + DAY_MS + 5, T + DAY_MS + DAY_MS - 1, T + 2 * DAY_MS] {
            let tmp = tempfile::tempdir().unwrap();
            let running = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            for t in times {
                running.append_charged(entry("k", "a"), limits, t).unwrap();
            }
            let reopened = KeyJournal::open(&tmp.path().join("k"), now).unwrap();
            let key = running.key("k", now).unwrap();
            let mut kept = key.lock().unwrap();
            kept.prune(now);
            assert_eq!(
                (&reopened.charges, &reopened.shares),
                (&kept.charges, &kept.shares),
                "at T + {}",
                now - T
            );
            let live = now < T + 2 * DAY_MS;
            assert_eq!(reopened.charges.len(), usize::from(live));
            if live {
                assert_eq!(reopened.charges[0].0, T + DAY_MS);
                assert_eq!(reopened.shares.values().copied().collect::<Vec<_>>(), [2]);
            }
        }
    }

    /// Entries that do not start at the key's first one may lack a charge's first release. A sign
    /// without an intent is then dated by its newest release and keeps every release read; an
    /// intent, and any charge first seen a day or more after the oldest entry read, follow the
    /// running ledger's rule.
    #[test]
    fn a_rebuild_without_the_first_entries_never_dates_a_sign_without_an_intent_too_early() {
        let e = |seq: u64, ts_ms: u64, session: &str, intent: bool| {
            let mut e = entry("k", if intent { session } else { "" });
            e.seq = seq;
            e.ts_ms = ts_ms;
            e.session_id = session.into();
            if !intent {
                e.purpose = PURPOSE_NO_INTENT.into();
            }
            e
        };
        // The oldest entry read is seq 7: "a" may have been charged before it, in which case its
        // release at T + DAY_MS is a new charge that is still inside its day at `now`.
        let entries = [
            e(7, T + 2, "a", false),
            e(8, T + 3, "b", true),
            e(9, T + 4, "b", true),
            e(10, T + DAY_MS, "a", false),
            e(11, T + DAY_MS + 2, "c", false),
            e(12, T + DAY_MS + 3, "c", false),
        ];
        let now = T + DAY_MS + 10;
        let (charges, shares) = rebuild_ledger(&entries, now);
        let c_id = entries[4].charge_id().unwrap();
        let a_id = entries[0].charge_id().unwrap();
        assert_eq!(
            charges,
            [(T + DAY_MS, a_id.clone()), (T + DAY_MS + 2, c_id.clone())]
        );
        assert_eq!(shares, HashMap::from([(a_id, 2), (c_id.clone(), 2)]));

        // The same entries from the key's first one: "a" was charged at T + 2 and has left.
        let mut whole = entries.clone();
        for (i, e) in whole.iter_mut().enumerate() {
            e.seq = i as u64 + 1;
        }
        let (charges, shares) = rebuild_ledger(&whole, now);
        assert_eq!(charges, [(T + DAY_MS + 2, c_id.clone())]);
        assert_eq!(shares, HashMap::from([(c_id, 2)]));
    }

    /// One comparison decides every window: inside from its own millisecond, outside at exactly
    /// the window's length.
    #[test]
    fn a_window_is_half_open() {
        for w in [MINUTE_MS, DAY_MS, DAY_MS + CLOCK_MARGIN_MS] {
            assert!(in_window(T, w, T));
            assert!(in_window(T, w, T + w - 1));
            assert!(!in_window(T, w, T + w));
            assert!(in_window(T, w, T - 1), "a stamp ahead of the clock counts");
        }
        assert!(in_window(u64::MAX - 1, DAY_MS, u64::MAX - 1));
        assert!(within_day(T, T + DAY_MS + CLOCK_MARGIN_MS - 1));
        assert!(!within_day(T, T + DAY_MS + CLOCK_MARGIN_MS));
    }

    #[test]
    fn an_entry_exactly_a_day_old_is_outside_the_window_and_a_millisecond_less_is_inside() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T]);
        let charges_at = |now| KeyJournal::open(&dir, now).unwrap().charges.len();
        assert_eq!(charges_at(T + DAY_MS - 1), 1);
        assert_eq!(charges_at(T + DAY_MS), 0);
    }

    #[test]
    fn a_torn_line_in_a_closed_segment_refuses_to_open_and_the_intact_journal_opens() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3]);
        let segs = split_segment(&dir, &[2, 2]);
        KeyJournal::open(&dir, T + 4).unwrap();
        let mut closed = std::fs::read(&segs[0]).unwrap();
        closed.extend_from_slice(b"{\"seq\":3,\"ts_ms\":");
        std::fs::write(&segs[0], closed).unwrap();
        let err = KeyJournal::open(&dir, T + 4).err().unwrap();
        assert!(
            matches!(&err, DaemonError::Journal(m) if m.contains("torn line in a closed segment")),
            "{err}"
        );
    }

    #[test]
    fn a_missing_segment_breaks_the_chain_and_the_journal_refuses_to_open() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3, T + 4]);
        let segs = split_segment(&dir, &[2, 2, 1]);
        KeyJournal::open(&dir, T + 5).unwrap();
        // The middle segment gone: each remaining segment is intact on its own.
        std::fs::remove_file(&segs[1]).unwrap();
        let err = KeyJournal::open(&dir, T + 5).err().unwrap();
        assert!(
            matches!(&err, DaemonError::Journal(m) if m.contains("does not continue its chain")),
            "{err}"
        );
    }

    #[test]
    fn retention_by_age_deletes_the_closed_segments_older_than_the_days_and_no_others() {
        let tmp = tempfile::tempdir().unwrap();
        // Every entry is past the last day: only the files' ages decide.
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3, T + 4]);
        let segs = split_segment(&dir, &[2, 2, 1]);
        let now = T + 2 * DAY_MS;
        set_age(&segs[0], now, 3 * DAY_MS);
        set_age(&segs[1], now, DAY_MS + DAY_MS / 2);
        set_age(&segs[2], now, 0);
        let two_days = Retention {
            days: 2,
            max_bytes: u64::MAX,
        };
        swept(&dir, now, two_days);
        // Three days old: gone. A day and a half: inside the two days. The newest is brand new.
        assert_eq!(names(&dir), [segment_name(3), segment_name(5)]);
    }

    #[test]
    fn the_newest_segment_is_never_deleted_by_age_alone_or_by_size_alone() {
        // Age alone: every segment is far past the retention age, the cap is out of reach.
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3, T + 4]);
        let segs = split_segment(&dir, &[2, 2, 1]);
        let now = T + 2 * DAY_MS;
        for (i, seg) in segs.iter().enumerate() {
            set_age(seg, now, (10 - i as u64) * DAY_MS);
        }
        let by_age = Retention {
            days: 1,
            max_bytes: u64::MAX,
        };
        swept(&dir, now, by_age);
        assert_eq!(names(&dir), [segment_name(5)]);
        // Size alone: no file is old, the cap is smaller than any one segment, and every entry is
        // past the last day (the size cap keeps that day's entries).
        let later = now + 1;
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3, T + 4]);
        for seg in split_segment(&dir, &[2, 2, 1]) {
            set_age(&seg, later, 0);
        }
        let by_size = Retention {
            days: 100_000,
            max_bytes: 1,
        };
        swept(&dir, later, by_size);
        assert_eq!(names(&dir), [segment_name(5)]);
    }

    #[test]
    fn retention_by_size_deletes_the_oldest_segments_until_the_total_fits_and_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3]);
        split_segment(&dir, &[1, 1, 1, 1]);
        let sizes: Vec<u64> = segments(&dir)
            .unwrap()
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .collect();
        let one = sizes[0];
        assert!(sizes.iter().all(|s| *s == one), "equal entries: {sizes:?}");
        // Every file is as new as "now" and every entry a day old: only the size can delete
        // anything here.
        let now = T + 4 + 2 * DAY_MS;
        for seg in segments(&dir).unwrap() {
            set_age(&seg, now, 0);
        }
        // Four segments over a cap of two and a half: the two oldest go, then it fits.
        let cap = Retention {
            days: 100_000,
            max_bytes: one * 5 / 2,
        };
        swept(&dir, now, cap);
        assert_eq!(names(&dir), [segment_name(3), segment_name(4)]);
        // Already within the cap: nothing more goes.
        swept(&dir, now, cap);
        assert_eq!(names(&dir), [segment_name(3), segment_name(4)]);
    }

    #[test]
    fn a_rotated_segment_is_named_by_the_sequence_number_of_its_first_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let dir = tmp.path().join("k");
        let mut n = 0u64;
        // About 4 MiB of 16 kB entries fill a segment; bounded, so a journal that stopped rotating
        // fails the assertion below instead of looping.
        while segments(&dir).unwrap().len() < 3 && n < 1_000 {
            let mut e = entry("k", &format!("{n:032x}"));
            e.approvers = vec!["x".repeat(16_000)];
            j.append_charged(e, UNLIMITED, T + n).unwrap();
            n += 1;
        }
        assert_eq!(
            segments(&dir).unwrap().len(),
            3,
            "the journal rotated twice"
        );
        let report = read_key_dir(&dir).unwrap();
        assert_eq!(report.entries.len() as u64, n);
        for seg in segments(&dir).unwrap() {
            let (entries, _) = read_segment(&seg).unwrap();
            let first = entries.first().expect("a closed or current segment").seq;
            assert_eq!(
                seg.file_name().unwrap().to_string_lossy(),
                segment_name(first)
            );
        }
    }

    // ---- Rotation and retention around the last day's entries ----

    /// The smallest `journal_max_mib_per_key` the config accepts (4 MiB).
    const MIN_CAP: u64 = 4 << 20;

    /// A large but valid charge (16 kB of approvers), so a segment fills in about 260 appends.
    fn fat(i: u64) -> JournalEntry {
        let mut e = entry("k", &format!("{i:032x}"));
        e.approvers = vec!["x".repeat(16_000)];
        e
    }

    /// Append large charges stamped `t0 + i` until the current segment of `dir` reaches
    /// [`SEGMENT_BYTES`], so that the next append rotates. Returns the next index.
    fn fill_one_segment(j: &SignJournal, dir: &Path, mut i: u64, limits: Limits, t0: u64) -> u64 {
        loop {
            j.append_charged(fat(i), limits, t0 + i).unwrap();
            i += 1;
            let cur = segments(dir).unwrap().pop().unwrap();
            if std::fs::metadata(&cur).unwrap().len() >= SEGMENT_BYTES {
                return i;
            }
            assert!(i < 2_000, "the segment never filled");
        }
    }

    /// The value a counter has in a rendered exposition (0 when it is absent).
    fn counter_value(rendered: &str, name: &str) -> u64 {
        rendered
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or(0)
    }

    /// The per-entry size the configuration check assumes covers a typical sign entry (an intent,
    /// a UUID session, no approvers).
    #[test]
    fn a_typical_sign_entry_fits_the_size_estimate() {
        let mut e = JournalEntry {
            seq: 123_456_789,
            ts_ms: T,
            node: 2,
            key_id: "rutli-protocol-signing-key-0001".into(),
            purpose: PURPOSE_SIGN.into(),
            request_id: "ab".repeat(16),
            intent_sha256: "cd".repeat(32),
            digest: "12".repeat(34),
            session_id: "0f8fad5b-d9cb-469f-a165-70867728950e".into(),
            signer_cn: "rutli-driver.participant-1".into(),
            approvers: vec![],
            prev: "ef".repeat(32),
            hash: String::new(),
        };
        e.hash = e.compute_hash();
        let line = serde_json::to_vec(&e).unwrap().len() as u64 + 1;
        assert!(
            line <= TYPICAL_ENTRY_BYTES,
            "{line} bytes > {TYPICAL_ENTRY_BYTES}"
        );
    }

    /// The size cap removes no segment that still holds entries of the last 24 h: the journal may
    /// stay above the cap (logged and counted), and a restart within the day rebuilds every charge
    /// of that day. Once the entries are a day old, the cap applies again.
    #[test]
    fn retention_by_size_keeps_segments_younger_than_a_day() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let cap = Retention {
            days: 90,
            max_bytes: 2 * MIN_CAP,
        };
        // About 11 MB of large entries within one day, against a cap of 8 MiB.
        let per_day: u32 = 700;
        let limits = Limits {
            per_min: 0,
            per_day,
            max_shares_per_charge: 8,
        };
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        metrics::with_local_recorder(&recorder, || {
            for i in 0..u64::from(per_day) {
                j.append_charged(fat(i), limits, T + i).unwrap();
            }
        });
        assert!(matches!(
            j.append_charged(fat(10_000), limits, T + 1_000),
            Err(DaemonError::RateLimited(_))
        ));
        let on_disk = read_key_dir(&dir).unwrap();
        assert_eq!(on_disk.entries.len() as u64, u64::from(per_day));
        assert_eq!(on_disk.entries.first().unwrap().seq, 1);
        let total: u64 = segments(&dir)
            .unwrap()
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        assert!(total > cap.max_bytes, "above the cap: {total}");
        assert!(
            counter_value(&handle.render(), crate::metrics::SIGN_JOURNAL_OVER_CAP) >= 1,
            "{}",
            handle.render()
        );
        drop(j);

        // A restart within the same 24 h: the whole day is still charged.
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        assert!(matches!(
            j.append_charged(fat(20_000), limits, T + 2_000),
            Err(DaemonError::RateLimited(_))
        ));
        drop(j);

        // Two days later the same entries are past the window, and the cap removes the oldest.
        let later = T + 2 * DAY_MS;
        swept(&dir, later, cap);
        let left = read_key_dir(&dir).unwrap();
        assert!(left.entries.first().unwrap().seq > 1, "the oldest went");
        assert_eq!(left.entries.last().unwrap().seq, u64::from(per_day));
        let total: u64 = segments(&dir)
            .unwrap()
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        assert!(total <= cap.max_bytes, "within the cap again: {total}");
    }

    /// Retention runs only after an entry of this instance is durable, and never removes the newest
    /// segment that holds entries. Here the closed segment is old enough for both rules to
    /// remove it; the first write into the new segment fails: the closed segment stays, and the
    /// journal continues its sequence and chain from it, in memory and after a reopen.
    #[test]
    fn rotation_never_removes_the_newest_written_segment() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let cap = Retention {
            days: 1,
            max_bytes: MIN_CAP,
        };
        let two_days_ago = T - 2 * DAY_MS;
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        let next = fill_one_segment(&j, &dir, 0, UNLIMITED, two_days_ago);
        set_age(&dir.join(segment_name(1)), T, 2 * DAY_MS);
        let head = read_key_dir(&dir).unwrap().entries.last().unwrap().clone();

        // The append that rotates fails on its first write into the new segment.
        j.faults.lock().unwrap().push_back(Fault::PartialWrite);
        assert!(j.append_charged(fat(next), UNLIMITED, T).is_err());
        assert_eq!(
            names(&dir),
            [segment_name(1), segment_name(head.seq + 1)],
            "the closed segment stays next to the new, empty one"
        );
        // A reopen (the instance was dropped after the failure) keeps it as well.
        let w = j.append_charged(fat(next), UNLIMITED, T + 1).unwrap();
        assert_eq!((w.seq, w.prev.as_str()), (head.seq + 1, head.hash.as_str()));
        // With that entry durable, retention removes the old segment.
        assert_eq!(names(&dir), [segment_name(head.seq + 1)]);
        drop(j);
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        let w2 = j.append_charged(fat(next + 1), UNLIMITED, T + 2).unwrap();
        assert_eq!((w2.seq, w2.prev.as_str()), (head.seq + 2, w.hash.as_str()));
    }

    /// The newest segment with entries also stays when the current one is empty (a rotation whose
    /// first write never happened), whatever retention says.
    #[test]
    fn retention_keeps_the_newest_segment_with_entries_behind_an_empty_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2]);
        let segs = split_segment(&dir, &[2, 1]);
        let empty = dir.join(segment_name(4));
        std::fs::write(&empty, b"").unwrap();
        let now = T + 10 * DAY_MS;
        for seg in &segs {
            set_age(seg, now, 5 * DAY_MS);
        }
        let strict = Retention {
            days: 1,
            max_bytes: 1,
        };
        let k = swept(&dir, now, strict);
        assert_eq!(names(&dir), [segment_name(3), segment_name(4)]);
        assert_eq!(k.seq, 3);
        assert_eq!(k.current, empty);
    }

    /// A rotation never truncates a file that already carries the new segment's name: it fails,
    /// the file is left as it was, and the key's journal refuses until the directory is understood.
    #[test]
    fn a_new_segment_never_overwrites_an_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let next = fill_one_segment(&j, &dir, 0, UNLIMITED, T);
        let closed = segments(&dir).unwrap().pop().unwrap();
        let closed_len = std::fs::metadata(&closed).unwrap().len();
        let last = read_key_dir(&dir).unwrap().entries.last().unwrap().seq;
        let taken = dir.join(segment_name(last + 1));
        std::fs::write(&taken, b"not a journal segment\n").unwrap();

        let err = j
            .append_charged(fat(next), UNLIMITED, T + next)
            .unwrap_err();
        assert!(
            matches!(&err, DaemonError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "{err}"
        );
        assert_eq!(
            std::fs::read(&taken).unwrap(),
            b"not a journal segment\n",
            "the existing file is untouched"
        );
        assert_eq!(std::fs::metadata(&closed).unwrap().len(), closed_len);
        // The next use reads the directory as it is, and refuses the file it cannot read.
        assert!(matches!(
            j.append_charged(fat(next), UNLIMITED, T + next + 1),
            Err(DaemonError::Journal(_))
        ));
    }

    /// A segment that is not the key's first one but starts the chain afresh is logged and counted
    /// once the journal has opened; the journal continues after it. A first segment is not counted,
    /// and neither is one in a journal that refuses to open.
    #[test]
    fn a_segment_that_restarts_the_chain_is_counted_and_the_journal_opens() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1]);
        let open_counting = |dir: &Path| {
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            let k = metrics::with_local_recorder(&recorder, || KeyJournal::open(dir, T + 2));
            let n = counter_value(
                &handle.render(),
                crate::metrics::SIGN_JOURNAL_CHAIN_RESTARTS,
            );
            (k, n)
        };
        let (k, n) = open_counting(&dir);
        assert_eq!((k.unwrap().seq, n), (2, 0));
        std::fs::rename(dir.join(segment_name(1)), dir.join(segment_name(257))).unwrap();
        let (k, n) = open_counting(&dir);
        assert_eq!((k.unwrap().seq, n), (2, 1));
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let e = j
            .append_charged(entry("k", "next"), UNLIMITED, T + 3)
            .unwrap();
        assert_eq!(e.seq, 3);
        drop(j);
        // An older segment that the restarted one does not continue: the journal refuses to open,
        // and nothing is counted.
        let other = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(other.path(), &[T, T + 1, T + 2, T + 3]);
        split_segment(&dir, &[2, 2]);
        std::fs::rename(dir.join(segment_name(1)), dir.join(segment_name(257))).unwrap();
        let (k, n) = open_counting(&dir);
        assert!(matches!(k, Err(DaemonError::Journal(_))));
        assert_eq!(n, 0);
    }

    /// A rotation after a segment that restarted the chain names the new segment after the current
    /// file when that is higher than the next sequence number, so names keep sorting in writing
    /// order; the journal reopens and continues either way.
    #[test]
    fn a_rotation_after_a_restarted_segment_sorts_after_the_current_file() {
        for name in [257u64, 1_000] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("k");
            let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            let next = fill_one_segment(&j, &dir, 0, UNLIMITED, T);
            drop(j);
            std::fs::rename(dir.join(segment_name(1)), dir.join(segment_name(name))).unwrap();
            let last = read_key_dir(&dir).unwrap().entries.last().unwrap().seq;
            let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            let e = j.append_charged(fat(next), UNLIMITED, T + next).unwrap();
            assert_eq!(e.seq, last + 1);
            let expected = (last + 1).max(name + 1);
            assert_eq!(
                names(&dir),
                [segment_name(name), segment_name(expected)],
                "{name}"
            );
            drop(j);
            let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
            let e = j
                .append_charged(fat(next + 1), UNLIMITED, T + next + 1)
                .unwrap();
            assert_eq!(e.seq, last + 2, "{name}");
            assert_eq!(read_key_dir(&dir).unwrap().entries.len() as u64, last + 2);
        }
    }

    /// A first segment file whose entries start after seq 1 (the older segments were deleted, and
    /// the file renamed) rotates into the name after its last entry.
    #[test]
    fn a_segment_one_whose_first_entry_is_not_seq_one_rotates_after_its_last_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let mut i = fill_one_segment(&j, &dir, 0, UNLIMITED, T);
        j.append_charged(fat(i), UNLIMITED, T + i).unwrap();
        i += 1;
        drop(j);
        let [old, newer] = segments(&dir).unwrap().try_into().unwrap();
        std::fs::remove_file(&old).unwrap();
        std::fs::rename(&newer, dir.join(segment_name(1))).unwrap();
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let i = fill_one_segment(&j, &dir, i, UNLIMITED, T);
        let last = read_key_dir(&dir).unwrap().entries.last().unwrap().seq;
        let e = j.append_charged(fat(i), UNLIMITED, T + i).unwrap();
        assert_eq!(e.seq, last + 1);
        assert_eq!(names(&dir), [segment_name(1), segment_name(last + 1)]);
    }

    /// Opening a journal never applies retention, and neither does taking over from disk a line
    /// whose sync failed: here the first write into a new segment is complete but its sync and the
    /// rollback fail. Only this instance's next synced append lets retention remove the old segment.
    #[test]
    fn retention_waits_for_an_append_this_instance_synced() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let cap = Retention {
            days: 1,
            max_bytes: MIN_CAP,
        };
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        let next = fill_one_segment(&j, &dir, 0, UNLIMITED, T - 2 * DAY_MS);
        set_age(&dir.join(segment_name(1)), T, 2 * DAY_MS);
        let last = read_key_dir(&dir).unwrap().entries.last().unwrap().seq;
        j.faults
            .lock()
            .unwrap()
            .push_back(Fault::SyncAndRollbackFail);
        assert!(j.append_charged(fat(next), UNLIMITED, T).is_err());
        let both = [segment_name(1), segment_name(last + 1)];
        assert_eq!(names(&dir), both);
        // A restart: the unacknowledged line is taken as the head; nothing is deleted.
        let k = KeyJournal::open(&dir, T + 1).unwrap();
        assert_eq!(k.seq, last + 1);
        assert_eq!(names(&dir), both);
        drop(k);
        let e = j.append_charged(fat(next + 1), UNLIMITED, T + 2).unwrap();
        assert_eq!(e.seq, last + 2);
        assert_eq!(names(&dir), [segment_name(last + 1)]);
    }

    /// A rotation whose directory sync fails is refused; the next append takes up the new, empty
    /// segment (the open syncs the directory first) and continues the chain in it.
    #[test]
    fn a_rotation_whose_directory_sync_fails_is_taken_up_by_the_next_append() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let next = fill_one_segment(&j, &dir, 0, UNLIMITED, T);
        let last = read_key_dir(&dir).unwrap().entries.last().unwrap().seq;
        j.faults
            .lock()
            .unwrap()
            .push_back(Fault::RotationDirSyncFails);
        assert!(j.append_charged(fat(next), UNLIMITED, T + next).is_err());
        let both = [segment_name(1), segment_name(last + 1)];
        assert_eq!(names(&dir), both);
        let e = j
            .append_charged(fat(next), UNLIMITED, T + next + 1)
            .unwrap();
        assert_eq!(e.seq, last + 1);
        assert_eq!(names(&dir), both);
        let (entries, _) = read_segment(&dir.join(segment_name(last + 1))).unwrap();
        assert_eq!(entries.len(), 1);
    }

    /// A key directory that cannot be listed refuses the append instead of passing for a new key.
    #[test]
    fn a_key_directory_that_cannot_be_listed_refuses_the_append() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T]);
        let _restore = RestoreMode(dir.clone());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&dir).is_ok() {
            assert!(
                std::env::var_os("CI").is_none(),
                "this test needs file permissions to be enforced, but the CI job runs as root"
            );
            eprintln!("skipped: permissions are not enforced here (running as root)");
            return;
        }
        let j = SignJournal::open(tmp.path(), 1, FOREVER).unwrap();
        let err = j
            .append_charged(entry("k", "next"), UNLIMITED, T + 1)
            .unwrap_err();
        assert!(
            matches!(&err, DaemonError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err}"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(read_key_dir(&dir).unwrap().entries.len(), 1);
    }

    /// The ledger is read back by each segment's newest entry, not its first: a segment whose first
    /// entry was stamped by a clock that was two days behind still lets the segment before it,
    /// which holds a charge of the last hour, count.
    #[test]
    fn a_segment_stamped_by_a_lagging_clock_does_not_hide_its_older_neighbour() {
        let tmp = tempfile::tempdir().unwrap();
        let hour = 60 * MINUTE_MS;
        let dir = journal_with_entries(
            tmp.path(),
            &[T - 3 * DAY_MS, T - hour, T - 2 * DAY_MS, T - 5 * MINUTE_MS],
        );
        split_segment(&dir, &[1, 1, 2]);
        let k = KeyJournal::open(&dir, T).unwrap();
        assert_eq!(k.seq, 4);
        assert_eq!(
            k.charges.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            [T - hour, T - 5 * MINUTE_MS]
        );
    }

    /// The share cap of one charge holds across rotations and a reopen, with the size cap below the
    /// day's volume.
    #[test]
    fn the_share_cap_of_a_charge_holds_after_a_reopen_across_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k");
        let cap = Retention {
            days: 90,
            max_bytes: 2 * MIN_CAP,
        };
        let limits = Limits {
            per_min: 0,
            per_day: 10_000,
            max_shares_per_charge: 3,
        };
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        let replayed = fat(999_999);
        j.append_charged(replayed.clone(), limits, T).unwrap();
        j.append_charged(replayed.clone(), limits, T + 1).unwrap();
        let mut i = 0;
        while segments(&dir).unwrap().len() < 3 {
            i = fill_one_segment(&j, &dir, i, limits, T + 10);
            j.append_charged(fat(i), limits, T + 10 + i).unwrap();
            i += 1;
        }
        drop(j);
        let j = SignJournal::open(tmp.path(), 1, cap).unwrap();
        j.append_charged(replayed.clone(), limits, T + 5_000)
            .unwrap();
        assert!(matches!(
            j.append_charged(replayed, limits, T + 5_001),
            Err(DaemonError::RateLimited(_))
        ));
    }

    /// An empty segment between two others does not hide a broken link between them.
    #[test]
    fn an_empty_segment_does_not_hide_a_broken_link() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3, T + 4]);
        let segs = split_segment(&dir, &[2, 1, 2]);
        KeyJournal::open(&dir, T + 5).unwrap();
        // Entry 3 gone with its segment emptied: segment 4 no longer continues segment 1.
        std::fs::write(&segs[1], b"").unwrap();
        let err = KeyJournal::open(&dir, T + 5).err().unwrap();
        assert!(
            matches!(&err, DaemonError::Journal(m) if m.contains("does not continue its chain")),
            "{err}"
        );
    }

    /// The link between segments covers the sequence numbers too: a segment whose first entry
    /// names the right `prev` but skips sequence numbers refuses to open.
    #[test]
    fn a_sequence_gap_between_segments_refuses_to_open() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 3]);
        let segs = split_segment(&dir, &[2, 2]);
        let (mut entries, _) = read_segment(&segs[1]).unwrap();
        let mut prev = entries[0].prev.clone();
        let mut body = String::new();
        for e in &mut entries {
            e.seq += 10;
            e.prev = prev;
            e.hash = e.compute_hash();
            prev = e.hash.clone();
            body.push_str(&serde_json::to_string(e).unwrap());
            body.push('\n');
        }
        std::fs::write(&segs[1], body).unwrap();
        let err = KeyJournal::open(&dir, T + 4).err().unwrap();
        assert!(
            matches!(&err, DaemonError::Journal(m) if m.contains("does not continue its chain")),
            "{err}"
        );
    }

    /// A segment whose size or time cannot be read stops retention: nothing is deleted.
    #[test]
    fn retention_stops_at_a_segment_it_cannot_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 10 * DAY_MS]);
        split_segment(&dir, &[2, 1]);
        let now = T + 10 * DAY_MS + 1;
        set_age(&dir.join(segment_name(1)), now, 5 * DAY_MS);
        std::os::unix::fs::symlink(dir.join("absent"), dir.join(segment_name(0))).unwrap();
        let strict = Retention {
            days: 1,
            max_bytes: 1,
        };
        swept(&dir, now, strict);
        assert_eq!(
            names(&dir),
            [segment_name(0), segment_name(1), segment_name(3)]
        );
    }

    /// A segment whose last line does not verify is kept by both rules, and a journal held above
    /// the cap by it is counted.
    #[test]
    fn retention_keeps_a_segment_whose_last_line_cannot_be_read() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = journal_with_entries(tmp.path(), &[T, T + 1, T + 2, T + 10 * DAY_MS]);
        let segs = split_segment(&dir, &[2, 1, 1]);
        let now = T + 10 * DAY_MS + 1;
        let text = std::fs::read_to_string(&segs[0]).unwrap();
        let (first, second) = text.trim_end().split_once('\n').unwrap();
        let altered = second.replacen(&"12".repeat(34), &"13".repeat(34), 1);
        std::fs::write(&segs[0], format!("{first}\n{altered}\n")).unwrap();
        for seg in &segs[..2] {
            set_age(seg, now, 5 * DAY_MS);
        }
        let strict = Retention {
            days: 1,
            max_bytes: 1,
        };
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || swept(&dir, now, strict));
        assert_eq!(
            names(&dir),
            [segment_name(1), segment_name(3), segment_name(4)]
        );
        assert_eq!(
            counter_value(&handle.render(), crate::metrics::SIGN_JOURNAL_OVER_CAP),
            1
        );
    }

    /// A key directory that cannot be listed is an error, never an empty journal.
    #[test]
    fn a_directory_listing_error_is_returned() {
        let tmp = tempfile::tempdir().unwrap();
        let not_a_dir = tmp.path().join("k");
        std::fs::write(&not_a_dir, b"").unwrap();
        assert!(matches!(segments(&not_a_dir), Err(DaemonError::Io(_))));
        assert!(segments(&tmp.path().join("absent")).unwrap().is_empty());
    }

    /// Restores a directory's permissions when dropped, so a failed assertion cannot leave a
    /// temp directory the cleanup cannot remove.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    #[test]
    fn a_new_key_directory_needs_its_parent_opened_for_the_sync_and_an_existing_one_does_not() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("journal");
        let j = SignJournal::open(&root, 1, FOREVER).unwrap();
        // Write and search, but not read: the parent can be written into but not opened to sync.
        let _restore = RestoreMode(root.clone());
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o300)).unwrap();
        let enforced = match std::fs::File::open(&root) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => true,
            Err(e) => panic!("unexpected error opening the parent: {e}"),
        };
        if !enforced {
            // Running as root (or with CAP_DAC_OVERRIDE) the mode is ignored and this test would
            // prove nothing. Locally that is a skip; in CI it must be loud, so that a job that
            // starts running as root cannot silently drop the coverage.
            assert!(
                std::env::var_os("CI").is_none(),
                "this test needs file permissions to be enforced, but the CI job runs as root"
            );
            eprintln!("skipped: permissions are not enforced here (running as root)");
            return;
        }
        let err = j
            .append_charged(entry("k", &format!("{:032x}", 1)), UNLIMITED, T)
            .expect_err(
                "a new key directory must be synced into its parent, which cannot be opened",
            );
        assert!(
            matches!(&err, DaemonError::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err}"
        );
        // The failed attempt did create the key directory before the parent could not be synced.
        // Remove it again: with the parent readable, a genuinely new key directory is created and
        // synced into it.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root.join("k")).unwrap();
        j.append_charged(entry("k", &format!("{:032x}", 2)), UNLIMITED, T)
            .unwrap();
        // From here on it exists: opening it, even in a parent that cannot be opened, must not
        // try to sync the parent again.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o300)).unwrap();
        let again = SignJournal::open(&root, 1, FOREVER).unwrap();
        again
            .append_charged(entry("k", &format!("{:032x}", 3)), UNLIMITED, T + 1)
            .unwrap();
    }
}
