// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! The data directory's lock, seen from outside the process: a second daemon stops before it
//! touches the directory, the offline commands that take the lock refuse under it, the read-only
//! ones do not, and a holder that is killed leaves nothing to clear.
//!
//! No test here binds a port: every process started on a held directory exits at the lock.

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use rutli_cosigner::instance_lock::{InstanceLock, LOCK_FILE};

/// A daemon that got past the lock would serve until killed; no command here needs longer.
const LIMIT: Duration = Duration::from_secs(60);

fn data(root: &Path) -> PathBuf {
    root.join("data")
}

/// A 2-of-3 node without TLS or sealing, its data directory under `root`.
fn config(root: &Path) -> PathBuf {
    let cfg = root.join("cfg.json");
    std::fs::write(
        &cfg,
        serde_json::json!({
            "identifier": 1, "listen": "127.0.0.1:0", "threshold": 2, "data_dir": data(root),
            "peers": (1..=3).map(|j| serde_json::json!({"identifier": j, "endpoint": format!("http://127.0.0.1:{}", 19500 + j)})).collect::<Vec<_>>(),
        })
        .to_string(),
    )
    .unwrap();
    cfg
}

/// Run `rutli-cosigner --config <cfg> <args>` to its exit. A process still running after
/// [`LIMIT`] is killed and fails the test.
fn cosigner(cfg: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rutli-cosigner"))
        .arg("--config")
        .arg(cfg)
        .args(args)
        .env_remove("RUTLI_COSIGNER_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + LIMIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            let out = child.wait_with_output().unwrap();
            panic!("{args:?} did not exit:\n{}", text(&out));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The names directly under `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn in_use_by(pid: u32) -> String {
    format!("already in use by another rutli-cosigner process (pid {pid})")
}

#[test]
fn a_second_daemon_exits_before_it_opens_anything_in_the_data_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let held = InstanceLock::acquire(&data(tmp.path())).unwrap();

    let invocations: [&[&str]; 2] = [&[], &["serve"]];
    for args in invocations {
        let out = cosigner(&cfg, args);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        // One plain line on stderr, naming the directory and the holder.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let refusal: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("rutli-cosigner: "))
            .collect();
        assert_eq!(refusal.len(), 1, "{stderr}");
        assert!(
            refusal[0].contains(&in_use_by(std::process::id()))
                && refusal[0].contains(&data(tmp.path()).display().to_string()),
            "{stderr}"
        );
        // No key store, no nonce store, no journal, no cluster id record: only the lock file,
        // still naming its holder.
        assert_eq!(names(&data(tmp.path())), [LOCK_FILE]);
        assert_eq!(
            std::fs::read_to_string(held.path()).unwrap().trim(),
            std::process::id().to_string()
        );
    }
}

#[test]
fn the_offline_commands_that_change_the_data_directory_refuse_under_a_held_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let backup = tmp.path().join("backup");
    std::fs::create_dir_all(&backup).unwrap();
    let _held = InstanceLock::acquire(&data(tmp.path())).unwrap();

    let group_key = "00".repeat(32);
    let commands: [&[&str]; 7] = [
        &["restore", "--from", backup.to_str().unwrap()],
        &["ceremony", "resolve", "--ceremony-id", "c1"],
        &["ceremony", "recover-commit", "--ceremony-id", "c1"],
        &["ceremony", "drop-quarantine", "--ceremony-id", "c1"],
        &[
            "discard-partial-key",
            "--key-id",
            "frost-p-namespace",
            "--confirm-group-key",
            &group_key,
        ],
        &["hosted-undelete", "--key-id", "rutli-enc-1"],
        &[
            "hosted-clear-tombstone",
            "--key-id",
            "rutli-enc-1",
            "--confirm-key-id",
            "rutli-enc-1",
        ],
    ];
    for args in commands {
        let out = cosigner(&cfg, args);
        assert!(!out.status.success(), "{args:?}: {}", text(&out));
        assert!(
            text(&out).contains(&in_use_by(std::process::id())),
            "{args:?}: {}",
            text(&out)
        );
        assert_eq!(names(&data(tmp.path())), [LOCK_FILE], "{args:?}");
    }
}

#[test]
fn a_backup_reads_the_keys_and_the_journal_beside_a_held_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let keys = data(tmp.path()).join("keys");
    let journal = data(tmp.path()).join("journal").join("frost-p-namespace");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::create_dir_all(&journal).unwrap();
    std::fs::write(keys.join("frost-p-namespace.json"), b"{}").unwrap();
    let segment = format!("{:020}.jsonl", 1);
    std::fs::write(journal.join(&segment), b"").unwrap();
    let _held = InstanceLock::acquire(&data(tmp.path())).unwrap();

    let out = tmp.path().join("out");
    let run = cosigner(&cfg, &["backup", "--out", out.to_str().unwrap()]);
    assert!(run.status.success(), "{}", text(&run));
    assert!(out.join("frost-p-namespace.json").is_file());
    assert!(out
        .join("journal")
        .join("frost-p-namespace")
        .join(&segment)
        .is_file());
    // The lock file stays where it is: it is no part of a backup.
    assert!(!out.join(LOCK_FILE).exists());
}

/// Makes this test binary, re-run by the test below, play the lock holder: the data directory.
const HOLDER: &str = "RUTLI_INSTANCE_LOCK_HOLDER";
const HOLDING: &str = "holding the lock";

/// Not a test of its own. As the child of the test below it takes the lock on the directory in
/// [`HOLDER`], says so, and waits to be killed.
#[test]
fn lock_holder() {
    let Some(dir) = std::env::var_os(HOLDER) else {
        return;
    };
    let _held = InstanceLock::acquire(Path::new(&dir)).unwrap();
    println!("{HOLDING}");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn a_killed_holder_releases_the_lock_and_leaves_nothing_to_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let dir = data(tmp.path());
    let mut holder = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lock_holder", "--test-threads=1", "--nocapture"])
        .env(HOLDER, &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = std::io::BufReader::new(holder.stdout.take().unwrap());
    let holding = stdout
        .lines()
        .map_while(|l| l.ok())
        .any(|l| l.contains(HOLDING));
    assert!(holding, "the child never took the lock");

    // Held by another process: this one is refused, and so is a daemon.
    let err = InstanceLock::acquire(&dir).unwrap_err().to_string();
    assert!(err.contains(&in_use_by(holder.id())), "{err}");
    let out = cosigner(&cfg, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains(&in_use_by(holder.id())),
        "{}",
        text(&out)
    );

    // SIGKILL: no destructor runs, the kernel closes the file and the lock goes with it.
    holder.kill().unwrap();
    holder.wait().unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join(LOCK_FILE)).unwrap().trim(),
        holder.id().to_string(),
        "the dead holder's pid is still in the file"
    );
    let held = InstanceLock::acquire(&dir).expect("released with the process");
    assert_eq!(
        std::fs::read_to_string(held.path()).unwrap().trim(),
        std::process::id().to_string()
    );
}
