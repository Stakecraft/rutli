// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! The gRPC code a client sees for three refusals that are not configuration errors (#130).
//!
//! `DaemonError::Config` answers `FAILED_PRECONDITION`: "the daemon is set up in a way that cannot
//! do this". A malformed key id is the caller's argument, and the driver and Canton choose retry
//! or failover by the code (`INVALID_ARGUMENT` is final and a sign is not failed over on it;
//! `FAILED_PRECONDITION` is final for Canton but a sign still fails over to another cosigner).
//! The sign journal's key-id check is tested in `journal.rs`; the tombstone race and the spec
//! mismatch have their own tests next to their harness (`tombstones.rs`, `ecies_hosted.rs`).

use rutli_cosigner::keystore::KeyStore;
use rutli_cosigner::share_delivery::recipient_path;
use rutli_cosigner::DaemonError;

/// Ids that are not a file name: empty, a path, a dot, a space.
const BAD_IDS: [&str; 6] = ["", "..", "../k", "a/b", "a.b", "a b"];

fn code(e: DaemonError) -> tonic::Code {
    tonic::Status::from(e).code()
}

#[test]
fn a_malformed_key_id_in_the_key_store_is_an_invalid_argument() {
    let tmp = tempfile::tempdir().unwrap();
    let ks = KeyStore::open(tmp.path().join("keys")).unwrap();
    for bad in BAD_IDS {
        let err = ks.load_record(bad).err().expect("refused");
        assert!(
            err.to_string().contains("invalid key id"),
            "{bad:?}: the refusal keeps its message: {err}"
        );
        assert_eq!(code(err), tonic::Code::InvalidArgument, "{bad:?}");
    }
}

#[test]
fn a_malformed_key_id_for_a_recipient_file_is_an_invalid_argument() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in BAD_IDS {
        let err = recipient_path(tmp.path(), bad).unwrap_err();
        assert!(
            err.to_string().contains("invalid key id"),
            "{bad:?}: the refusal keeps its message: {err}"
        );
        assert_eq!(code(err), tonic::Code::InvalidArgument, "{bad:?}");
    }
}
