// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! One cosigner process per data directory.
//!
//! Two live processes on one share directory are never intended: after a proactive refresh the
//! process that did not take part keeps the OLD share cached (its signatures then fail), and a
//! second process would also race the first on the key store and the nonce markers. The cluster
//! prevents it with `ReadWriteOncePod` volumes; this is the same guarantee for everything the
//! volume layer cannot see — two containers on one host, a compose file started twice, an old
//! process that outlived a restart on the same node.
//!
//! It is an advisory `flock(2)` on a file in `data_dir`, held for the life of the process and
//! released by the kernel when the process exits, however it exits. It does not help across nodes
//! (separate filesystems); that is what `ReadWriteOncePod` is for.
//!
//! **What depends on it.** The sign journal ([`crate::journal`]) has one writer: its per-key lock
//! is in memory, and a failed append is cut back to the last length this process acknowledged. A
//! second writer on the same segments could lose an acknowledged entry that way. The daemon takes
//! this lock before it opens the key store, a nonce store or the journal, and it is the only
//! caller that opens the journal for writing: no offline command does. `backup` and
//! `audit-cross-check` read journals and take no lock.
//!
//! **After a crash.** The lock belongs to the open file, not to the file's content: a killed
//! process leaves the file behind with its pid in it, and the next start locks it again and
//! overwrites the pid. There is no stale lock to clear. The pid is a hint for the refusal message
//! and nothing more. The file must not be deleted or replaced while a daemon runs: a second
//! process would lock the new one.
//!
//! **Network file systems.** The lock is as good as the file system's `flock`, and a call that
//! succeeds says nothing about other hosts. On a local file system on a volume one node attaches
//! it is exact for every process of that host, containers included. On NFS the kernel maps it to
//! a byte-range lock at the server. That holds between hosts only while no client keeps `flock`
//! local (`nolock` on NFSv3, `local_lock=flock` or `local_lock=all`); NFSv3 can keep a dead
//! client's lock until that host comes back, and NFSv4 can grant the lock to another host once
//! the lease of a client it lost contact with has expired, while the first process may still run.
//! So `data_dir` does not belong on a network file system. A lock call that fails makes
//! [`InstanceLock::acquire`] fail.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use crate::{DaemonError, Result};

/// Lock file name inside `data_dir`. Outside `data_dir/keys`, so `backup` (a flat copy of that
/// directory) and the key store's readiness probe never see it.
pub const LOCK_FILE: &str = ".rutli-cosigner.lock";

/// Holds the lock; drop it (or exit) to release. Keep it alive for the whole serve loop.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
    path: PathBuf,
}

impl InstanceLock {
    /// Take the exclusive lock on `data_dir` without blocking, creating the directory and the lock
    /// file if needed. Fails with a clear error if another process holds it.
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let path = data_dir.join(LOCK_FILE);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;

        // Non-blocking, so only a file system that takes the call to a server can be interrupted
        // in it; that is the one error retried. Every other failure is a refusal.
        // SAFETY: `flock` on a valid, owned file descriptor; no memory is touched.
        while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(refusal(data_dir, &path, &err));
            }
        }

        // Diagnostic only: who holds it. A failure to write it must not stop the node.
        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        Ok(Self { _file: file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The error for a lock that was not taken. Held by another process, or the call failed: either
/// way the caller stops before it opens the key store, a nonce store or the journal.
fn refusal(data_dir: &Path, path: &Path, err: &std::io::Error) -> DaemonError {
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return DaemonError::Config(format!(
            "data directory {} is already in use by another rutli-cosigner process{} — \
             refusing to start a second instance on the same shares (stop the other \
             one first)",
            data_dir.display(),
            match holder_pid(path) {
                Some(pid) => format!(" (pid {pid})"),
                None => String::new(),
            }
        ));
    }
    DaemonError::Config(format!(
        "data directory {} cannot be locked (flock on {}: {err}) — refusing to use it without the \
         lock. If the error persists, check that the file system under data_dir supports flock",
        data_dir.display(),
        path.display()
    ))
}

/// The pid in the lock file, if its first bytes read as one. A hint for the refusal message: the
/// holder writes it after it took the lock, so it can be missing or a previous holder's for a
/// moment, and anything else that is in the file is not repeated in a log line.
fn holder_pid(path: &Path) -> Option<u32> {
    use std::io::Read;
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(32)
        .read_to_string(&mut text)
        .ok()?;
    text.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_open_of_the_same_data_dir_fails() {
        let dir = tempfile::tempdir().unwrap();
        let first = InstanceLock::acquire(dir.path()).unwrap();
        let err = InstanceLock::acquire(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("already in use") && err.contains(&std::process::id().to_string()),
            "{err}"
        );
        assert_eq!(first.path(), dir.path().join(LOCK_FILE));
    }

    #[test]
    fn the_lock_is_released_on_drop_and_dirs_are_independent() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let held = InstanceLock::acquire(a.path()).unwrap();
        // A different data dir is unaffected.
        let _other = InstanceLock::acquire(b.path()).unwrap();
        drop(held);
        InstanceLock::acquire(a.path()).expect("released with the holder");
    }

    #[test]
    fn a_lock_file_left_by_a_dead_process_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        // What a killed daemon leaves: the file and its pid, no lock.
        std::fs::write(dir.path().join(LOCK_FILE), "4194304\n").unwrap();
        let held = InstanceLock::acquire(dir.path()).expect("nobody holds it");
        assert_eq!(
            std::fs::read_to_string(held.path()).unwrap().trim(),
            std::process::id().to_string()
        );
    }

    #[test]
    fn only_a_pid_is_taken_from_the_lock_file_into_the_message() {
        let dir = tempfile::tempdir().unwrap();
        let held = InstanceLock::acquire(dir.path()).unwrap();
        // Same file, other content: the lock stays with the holder.
        for content in ["7\nERROR a forged line\n", "not a pid", ""] {
            std::fs::write(held.path(), content).unwrap();
            let err = InstanceLock::acquire(dir.path()).unwrap_err().to_string();
            assert!(err.contains("already in use"), "{err}");
            assert!(!err.contains(" (pid ") && !err.contains('\n'), "{err}");
        }
        std::fs::write(held.path(), " 4194304\n").unwrap();
        let err = InstanceLock::acquire(dir.path()).unwrap_err().to_string();
        assert!(err.contains("process (pid 4194304) —"), "{err}");
    }

    #[test]
    fn a_lock_call_that_fails_is_a_refusal_too() {
        let dir = Path::new("/data");
        let err = refusal(
            dir,
            &dir.join(LOCK_FILE),
            &std::io::Error::from_raw_os_error(libc::ENOLCK),
        )
        .to_string();
        assert!(
            err.contains("data directory /data cannot be locked")
                && err.contains("/data/.rutli-cosigner.lock")
                && err.contains("refusing to use it without the lock"),
            "{err}"
        );
        assert!(!err.contains("already in use"), "{err}");
    }

    #[test]
    fn it_creates_a_missing_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("not/yet/there");
        let _l = InstanceLock::acquire(&nested).unwrap();
        assert!(nested.join(LOCK_FILE).exists());
    }
}
