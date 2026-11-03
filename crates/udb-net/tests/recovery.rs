//! Reconciling a staged file against its checkpoints - the decision recovery is built on.
//!
//! Every case here is a real file on a real disk, because the promise being tested is
//! about bytes that survived a process dying, not about a struct field.

use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use udb_core::store::Checkpoint;
use udb_net::{reconcile_staged, StagedTransfer, StagedVerdict};

const CHUNK: u64 = 65_536;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn prefix_digest(path: &Path, len: usize) -> String {
    let all = fs::read(path).unwrap();
    hex(&Sha256::digest(&all[..len]))
}

/// A staged file of `bytes` bytes whose whole-file digest would be `digest_of`.
fn staged(dir: &Path, bytes: u64, checkpoints: Vec<Checkpoint>) -> StagedTransfer {
    let part = dir.join("clip.mkv.part");
    let filler: Vec<u8> = (0..bytes as usize).map(|i| (i % 251) as u8).collect();
    fs::write(&part, &filler).unwrap();
    StagedTransfer {
        part_path: part,
        size: bytes.max(1_000_000_000),
        chunk_size: CHUNK,
        file_sha256: "a".repeat(64),
        checkpoints,
    }
}

fn checkpoint(offset: u64, path: &Path) -> Checkpoint {
    let prefix = if offset == 0 {
        hex(&Sha256::digest([]))
    } else {
        // The digest as it was computed when those bytes were acknowledged.
        let all = fs::read(path).unwrap();
        hex(&Sha256::digest(&all[..offset as usize]))
    };
    Checkpoint {
        offset,
        prefix_sha256: prefix,
        generation: 1,
        created_at: offset as i64,
    }
}

fn fresh(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("udb-m5-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn bytes_beyond_the_last_checkpoint_are_discarded_not_resumed_from() {
    // The writer died after flushing a tail the database never committed. Resuming from
    // the file's length would resume from bytes no digest ever covered.
    let dir = fresh("truncate");
    let mut s = staged(&dir, CHUNK * 10, vec![]);
    let cp = checkpoint(CHUNK * 4, &s.part_path);
    s.checkpoints = vec![cp];

    match reconcile_staged(&s) {
        StagedVerdict::Resumable { offset, truncated, .. } => {
            assert_eq!(offset, CHUNK * 4, "the resume offset is the checkpoint, not the file");
            assert!(truncated, "the uncommitted tail has to go");
            assert_eq!(fs::read(&s.part_path).unwrap().len(), (CHUNK * 4) as usize);
        }
        other => panic!("expected a resumable transfer, got {other:?}"),
    }
}

#[test]
fn a_file_shorter_than_its_committed_offset_falls_back_to_one_that_verifies() {
    // SQLite says 10 chunks; the disk holds 6. The rule is not "pick the smaller number"
    // but "pick the newest checkpoint whose digest still matches the bytes".
    let dir = fresh("short");
    let mut s = staged(&dir, CHUNK * 6, vec![]);
    // Committed when the file really did hold ten chunks; the disk kept six of them.
    let stale = Checkpoint {
        offset: CHUNK * 10,
        prefix_sha256: "f".repeat(64),
        generation: 1,
        created_at: 10,
    };
    let good = checkpoint(CHUNK * 3, &s.part_path);
    s.checkpoints = vec![stale, good];

    match reconcile_staged(&s) {
        StagedVerdict::Resumable { offset, truncated, .. } => {
            assert_eq!(offset, CHUNK * 3);
            // Chunks 4 to 6 were written but never committed, so they are the uncommitted
            // tail and they go, exactly as in the longer-than-checkpoint case.
            assert!(truncated, "bytes past the newest verifying checkpoint are uncommitted");
            assert_eq!(fs::read(&s.part_path).unwrap().len(), (CHUNK * 3) as usize);
        }
        other => panic!("expected the older checkpoint to be taken, got {other:?}"),
    }
}

#[test]
fn nothing_that_verifies_means_no_offset_at_all() {
    let dir = fresh("unverifiable");
    let mut s = staged(&dir, CHUNK * 5, vec![]);
    s.checkpoints = vec![Checkpoint {
        offset: CHUNK * 5,
        prefix_sha256: "b".repeat(64),
        generation: 1,
        created_at: 5,
    }];

    match reconcile_staged(&s) {
        StagedVerdict::Unusable { reason } => {
            assert!(reason.contains("digest"), "{reason}");
            assert!(!s.part_path.exists(), "unsafe bytes are dropped, not kept to trust");
        }
        other => panic!("a checkpoint that does not verify must not resume: {other:?}"),
    }
}

#[test]
fn an_offset_that_is_not_a_chunk_boundary_is_not_a_candidate() {
    // A partial chunk cannot be re-acknowledged: the next chunk the sender sends starts at
    // a boundary, so anything else would either skip or duplicate bytes.
    let dir = fresh("unaligned");
    let mut s = staged(&dir, CHUNK * 4 + 7, vec![]);
    s.checkpoints = vec![checkpoint(CHUNK * 4 + 7, &s.part_path)];

    match reconcile_staged(&s) {
        StagedVerdict::Unusable { reason } => assert!(reason.contains("boundary"), "{reason}"),
        other => panic!("an unaligned offset must be refused: {other:?}"),
    }
}

#[test]
fn a_checkpoint_past_the_declared_size_is_not_a_candidate() {
    // The staged file is honest about its own length; it is the *record* that claims an
    // offset the transfer never declared, which recovery must refuse rather than chase.
    let dir = fresh("oversized");
    let mut s = staged(&dir, 100_000, vec![]);
    s.size = 200_000;
    s.checkpoints = vec![Checkpoint {
        offset: 400_000,
        prefix_sha256: "d".repeat(64),
        generation: 1,
        created_at: 1,
    }];
    match reconcile_staged(&s) {
        StagedVerdict::Unusable { reason } => assert!(reason.contains("size"), "{reason}"),
        other => panic!("a checkpoint beyond the declared size must be refused: {other:?}"),
    }
}

#[test]
fn a_missing_staged_file_is_reported_rather_than_resumed_from_zero_silently() {
    let dir = fresh("missing");
    let s = StagedTransfer {
        part_path: dir.join("gone.part"),
        size: 1_000_000,
        chunk_size: CHUNK,
        file_sha256: "a".repeat(64),
        checkpoints: vec![],
    };
    match reconcile_staged(&s) {
        StagedVerdict::Unusable { reason } => assert!(reason.contains("staged"), "{reason}"),
        other => panic!("a vanished staged file is not a resume: {other:?}"),
    }
}

#[test]
fn an_empty_staged_file_resumes_from_zero_with_no_checkpoints_at_all() {
    // The degenerate, honest case: nothing was acknowledged, the file is empty, so the
    // transfer can continue from the beginning without trusting any stored number.
    let dir = fresh("empty");
    let part = dir.join("clip.mkv.part");
    fs::write(&part, []).unwrap();
    let s = StagedTransfer {
        part_path: part,
        size: 1_000_000,
        chunk_size: CHUNK,
        file_sha256: "a".repeat(64),
        checkpoints: vec![],
    };
    match reconcile_staged(&s) {
        StagedVerdict::Resumable { offset, truncated, .. } => {
            assert_eq!(offset, 0);
            assert!(!truncated);
        }
        other => panic!("an empty staged file is resumable from zero: {other:?}"),
    }
}

#[test]
fn the_prefix_digest_that_survives_is_the_one_returned_with_the_offset() {
    // The caller feeds this into the running hash before the next byte arrives; the
    // offset and its digest always travel together or neither is trusted.
    let dir = fresh("paired");
    let mut s = staged(&dir, CHUNK * 8, vec![]);
    s.checkpoints = vec![checkpoint(CHUNK * 8, &s.part_path)];
    match reconcile_staged(&s) {
        StagedVerdict::Resumable { offset, prefix_sha256, .. } => {
            assert_eq!(offset, CHUNK * 8);
            assert_eq!(prefix_sha256, prefix_digest(&s.part_path, (CHUNK * 8) as usize));
        }
        other => panic!("expected the newest checkpoint to verify: {other:?}"),
    }
}
