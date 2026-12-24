// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! Marker pruning under file-system faults (issue #287): a marker that cannot be examined or
//! removed fails the pass instead of being skipped, a failed sentinel leaves every marker in place,
//! and concurrent passes do not fail on each other's removals.

#![cfg(unix)]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rutli_frost_core::nonce_store::{NonceStore, PruneReport, PRUNED_SENTINEL};
use rutli_frost_core::CoreError;

const HOUR: Duration = Duration::from_secs(3600);
const HORIZON: Duration = Duration::from_secs(900);

/// A store under `dir` with `sessions` consumed and their markers an hour old.
fn store_with_old_markers(dir: &Path, sessions: &[String]) -> NonceStore {
    let store = NonceStore::open(dir).unwrap();
    for s in sessions {
        store.consume(s).unwrap();
        let f = File::options()
            .write(true)
            .open(dir.join(format!("{s}.used")))
            .unwrap();
        f.set_modified(SystemTime::now() - HOUR).unwrap();
    }
    store
}

/// The exact bytes of a complete sentinel, as a pass writes them (the text itself is private to
/// the crate): a scratch store is pruned once and the file it leaves is read back.
fn complete_sentinel_bytes() -> Vec<u8> {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("scratch.nonces");
    let store = store_with_old_markers(&dir, &sessions(1));
    store.prune_older_than(HORIZON, 10).unwrap();
    fs::read(dir.join(PRUNED_SENTINEL)).unwrap()
}

fn sessions(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("s-{i}")).collect()
}

fn set_mode(dir: &Path, mode: u32) {
    fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
}

/// Permission bits are not enforced for root: such a test proves nothing there.
fn permissions_enforced(dir: &Path) -> bool {
    set_mode(dir, 0o500);
    let enforced = File::create(dir.join("probe")).is_err();
    set_mode(dir, 0o700);
    let _ = fs::remove_file(dir.join("probe"));
    if !enforced {
        eprintln!("permission bits not enforced (running as root?) — skipping");
    }
    enforced
}

/// A marker whose age cannot be read (the directory can be listed but not searched) fails the
/// pass: it is never skipped as if it were gone.
///
/// The pass gets no budget to remove anything (`max_remove` 0), so it cannot get as far as the
/// sentinel or a removal. With a budget, the sentinel lookup would fail on the unsearchable
/// directory with the same error, and a pass that never looked at a marker's age would pass this
/// test.
#[test]
fn a_marker_that_cannot_be_examined_fails_the_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("k.nonces");
    let store = store_with_old_markers(&dir, &sessions(2));
    if !permissions_enforced(&dir) {
        return;
    }
    // Readable (the names list) but not searchable (no stat of an entry).
    set_mode(&dir, 0o600);
    let verdict = store.prune_older_than(HORIZON, 0);
    set_mode(&dir, 0o700); // restore before asserting, or a failure leaves an undeletable tempdir
    assert!(
        matches!(&verdict, Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "got {verdict:?}"
    );
    for s in sessions(2) {
        assert!(store.is_consumed(&s).unwrap(), "{s} must still be burned");
    }
}

/// A marker that cannot be removed fails the pass: it is never counted as gone, nor silently
/// kept. The "marker" is a directory under the marker's name: unlinking a directory is refused
/// whatever the permissions, in a directory that is otherwise fully writable, so the removal is
/// the only step that can fail (with a read-only directory, rewriting the sentinel would fail
/// the same way and the removal might not be reached). The pass must fail with the very error that
/// removing the marker gives (EISDIR on Linux, EPERM on macOS), not with another step's. The
/// sentinel is complete, so a pass has no reason to rewrite it; the test checks that it did not:
/// same inode and bytes, and a modification time seeded long ago, because a rewrite in place keeps
/// the first two.
#[test]
fn a_marker_that_cannot_be_removed_fails_the_pass() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("k.nonces");
    let store = store_with_old_markers(&dir, &sessions(1));
    let marker = dir.join("s-0.used");
    fs::remove_file(&marker).unwrap();
    fs::create_dir(&marker).unwrap();
    File::open(&marker)
        .unwrap()
        .set_modified(SystemTime::now() - HOUR)
        .unwrap();
    let sentinel = complete_sentinel_bytes();
    let sentinel_path = dir.join(PRUNED_SENTINEL);
    fs::write(&sentinel_path, &sentinel).unwrap();
    File::options()
        .write(true)
        .open(&sentinel_path)
        .unwrap()
        .set_modified(SystemTime::now() - 2 * HOUR)
        .unwrap();
    let before = fs::metadata(&sentinel_path).unwrap();
    // What removing the marker itself gives; it leaves the marker where it is.
    let removal_error = fs::remove_file(&marker).unwrap_err().raw_os_error();
    assert!(removal_error.is_some(), "the removal gave no OS error");

    let verdict = store.prune_older_than(HORIZON, 10);

    match &verdict {
        Err(CoreError::Io(e)) => assert_eq!(
            e.raw_os_error(),
            removal_error,
            "the pass failed, but not on the removal: {e:?}"
        ),
        other => panic!("expected the removal's I/O error, got {other:?}"),
    }
    assert!(marker.is_dir(), "the marker is still there");
    assert!(
        store.is_consumed("s-0").unwrap(),
        "s-0 must still be burned"
    );
    // The complete sentinel was left as it was: not replaced (a rewrite through a temporary file
    // would succeed here and give the file a new inode), nor written over in place (same inode and
    // bytes, but a new modification time).
    let after = fs::metadata(&sentinel_path).unwrap();
    assert_eq!(after.ino(), before.ino());
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    assert_eq!(fs::read(&sentinel_path).unwrap(), sentinel);
}

/// Passes over the same store at once: none fails on a marker another removed first (between its
/// listing and its look at the marker, or its removal), and together they remove every old marker.
#[test]
fn concurrent_passes_do_not_fail_on_each_others_removals() {
    const N: usize = 600;
    for _round in 0..3 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("k.nonces");
        let all = sessions(N);
        drop(store_with_old_markers(&dir, &all));
        // All passes start together, so their listings and removals overlap.
        let start = std::sync::Barrier::new(4);
        let reports: Vec<PruneReport> = std::thread::scope(|scope| {
            let passes: Vec<_> = (0..4)
                .map(|_| {
                    let (dir, start) = (dir.clone(), &start);
                    scope.spawn(move || {
                        let store = NonceStore::open(&dir).unwrap();
                        start.wait();
                        store.prune_older_than(HORIZON, N)
                    })
                })
                .collect();
            passes
                .into_iter()
                .map(|p| p.join().unwrap().expect("a concurrent pass fails"))
                .collect()
        });
        // At least every marker once. Not exactly: macOS (APFS) can report one unlink of a file as
        // successful to several racing callers, so the counts may overlap there.
        let removed: usize = reports.iter().map(|r| r.removed).sum();
        assert!(removed >= N, "{reports:?}");
        let store = NonceStore::open(&dir).unwrap();
        for s in &all {
            assert!(!store.is_consumed(s).unwrap());
        }
        assert!(dir.join(PRUNED_SENTINEL).exists());
    }
}

/// The environment variable that makes this test binary, re-run by [`run_child`], play the
/// child: `<test name>:<store directory>`.
const CHILD: &str = "RUTLI_NONCE_FD_CHILD";

/// Re-run this test binary for the test `name` alone, on the store in `dir`, as a child that may
/// not write to any regular file (`ulimit -f 0`; the `trap` ignores the signal that limit raises,
/// SIGXFSZ, so a refused write is an error and not the end of the process). Creating a file and
/// removing one still work: a full disk, as far as the pass can tell.
fn run_child(name: &str, dir: &Path) {
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' 25; ulimit -f 0 && exec \"$0\" --exact \"$1\" --test-threads=1 --nocapture")
        .arg(&exe)
        .arg(name)
        .env(CHILD, format!("{name}:{}", dir.display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The child really ran the test: a filter that matches nothing passes too.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the child ran no test:\n{stdout}"
    );
}

/// In the child for test `name`: the store directory to work on.
fn child_dir(name: &str) -> Option<std::path::PathBuf> {
    let v = std::env::var(CHILD).ok()?;
    let (test, dir) = v.split_once(':')?;
    (test == name).then(|| dir.into())
}

/// If the sentinel cannot be written although markers could still be removed (here: the process
/// may not write to a file, so the sentinel can be created but not filled; as on a full disk, where
/// writing fails and `unlink` works), the pass fails before it removes anything: a store never
/// loses its markers without saying "this key has signed here".
///
/// The only write a pass makes is the sentinel's text, so the error it fails with can come from
/// nothing else: the test compares it with what a write in the same child gives. An earlier step
/// that failed (the listing, a look at a marker) would give another error, and one that was skipped
/// would let the pass go on to remove the markers.
///
/// Runs in a child process: the limit holds for the process that sets it.
#[test]
fn a_sentinel_that_cannot_be_written_leaves_every_marker() {
    const NAME: &str = "a_sentinel_that_cannot_be_written_leaves_every_marker";
    if let Some(dir) = child_dir(NAME) {
        let store = NonceStore::open(&dir).unwrap();
        // The limit is in force: a write to a file, anywhere, is refused.
        let scratch = tempfile::tempdir().unwrap();
        let refused = fs::write(scratch.path().join("probe"), b"x").expect_err("the limit holds");
        assert!(refused.raw_os_error().is_some(), "{refused:?}");

        let verdict = store.prune_older_than(HORIZON, 10);

        match &verdict {
            Err(CoreError::Io(e)) => assert_eq!(
                e.raw_os_error(),
                refused.raw_os_error(),
                "the pass failed, but not on the write: {e:?}"
            ),
            other => panic!("expected the write's I/O error, got {other:?}"),
        }
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("k.nonces");
    drop(store_with_old_markers(&dir, &sessions(3)));
    run_child(NAME, &dir);
    let store = NonceStore::open(&dir).unwrap();
    for s in sessions(3) {
        assert!(
            store.is_consumed(&s).unwrap(),
            "{s}: a marker went without the sentinel"
        );
    }
    assert!(!dir.join(PRUNED_SENTINEL).exists());
}
