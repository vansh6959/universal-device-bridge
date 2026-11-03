//! Deciding what a staged file may honestly be resumed from.
//!
//! This is restart recovery's central question: the transfer database holds numbers, the
//! disk holds bytes, and after a crash the two can disagree in either direction. The
//! answer is neither the number nor the length, but the newest committed checkpoint whose
//! prefix digest still matches what is actually on disk - the only offset this side ever
//! acknowledged to the sender.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use udb_core::store::Checkpoint;

/// How much of the staged file is hashed at a time. The walk never holds a prefix.
const HASH_BUFFER: usize = 1 << 20;

const NO_STAGED_FILE: &str = "the staged file this record points at is gone";
const TOO_BIG: &str = "the staged file holds more bytes than the transfer ever declared";
const DIGEST_MISMATCH: &str = "the staged file's prefix digest matches no committed checkpoint";
const NOT_A_BOUNDARY: &str = "no committed checkpoint of this transfer is a chunk boundary";
const SHORTER_THAN_COMMITTED: &str = "the staged file is shorter than every offset committed for it";
const PAST_DECLARED_SIZE: &str = "every committed checkpoint is past the declared size of the file";
const NOTHING_COMMITTED: &str = "this transfer has no committed checkpoint to resume from";
const TRUNCATE_FAILED: &str = "the uncommitted tail of the staged file could not be discarded";

/// A staged file together with everything this device committed about it.
#[derive(Debug, Clone)]
pub struct StagedTransfer {
    pub part_path: PathBuf,
    /// The whole-file size the sender declared and this side accepted.
    pub size: u64,
    pub chunk_size: u64,
    /// The whole-file digest, used by the completion check rather than this walk.
    pub file_sha256: String,
    /// Committed checkpoints, newest first.
    pub checkpoints: Vec<Checkpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedVerdict {
    /// Continue from `offset`. `prefix_sha256` is the digest of exactly those bytes and
    /// is what the running hash has to be seeded with before the next chunk arrives;
    /// `truncated` says whether uncommitted bytes beyond it were discarded first.
    Resumable {
        offset: u64,
        prefix_sha256: String,
        truncated: bool,
    },
    /// Nothing here can be trusted. The partial has already been deleted: an unverifiable
    /// staged file is not evidence, and leaving it invites a later run to trust it.
    Unusable { reason: &'static str },
}

/// Reconcile the staged bytes against what was committed, and say what offset - if any -
/// a deliberate resume may honestly continue from.
pub fn reconcile_staged(staged: &StagedTransfer) -> StagedVerdict {
    let actual = match std::fs::metadata(&staged.part_path) {
        Ok(meta) if meta.is_file() => meta.len(),
        _ => return discard(staged, NO_STAGED_FILE),
    };
    if actual > staged.size {
        return discard(staged, TOO_BIG);
    }

    let mut saw_digest_mismatch = false;
    let mut saw_unaligned = false;
    let mut saw_past_declared = false;
    let mut saw_longer_than_file = false;

    for checkpoint in &staged.checkpoints {
        let offset = checkpoint.offset;
        if offset > staged.size {
            saw_past_declared = true;
            continue;
        }
        if staged.chunk_size == 0 || offset % staged.chunk_size != 0 {
            saw_unaligned = true;
            continue;
        }
        if offset > actual {
            // The disk lost bytes the database had committed. Smaller candidates are
            // still welcome; this one is not, and the committed number never becomes
            // trustworthy just because it was written down.
            saw_longer_than_file = true;
            continue;
        }
        if prefix_matches(staged, offset, &checkpoint.prefix_sha256) {
            return finish(staged, offset, actual, &checkpoint.prefix_sha256);
        }
        saw_digest_mismatch = true;
    }

    if actual == 0 {
        // Nothing acknowledged and nothing on disk: resuming from zero trusts no stored
        // number at all, which is the one safe answer without a digest to check.
        return finish(staged, 0, 0, &hex(&Sha256::digest([])));
    }
    let reason = if saw_digest_mismatch {
        DIGEST_MISMATCH
    } else if saw_unaligned {
        NOT_A_BOUNDARY
    } else if saw_longer_than_file {
        SHORTER_THAN_COMMITTED
    } else if saw_past_declared {
        PAST_DECLARED_SIZE
    } else {
        NOTHING_COMMITTED
    };
    discard(staged, reason)
}

/// Truncate to the verified offset when needed, then hand back that offset with its digest.
fn finish(staged: &StagedTransfer, offset: u64, actual: u64, prefix: &str) -> StagedVerdict {
    if actual > offset && truncate_to(&staged.part_path, offset).is_err() {
        return discard(staged, TRUNCATE_FAILED);
    }
    StagedVerdict::Resumable {
        offset,
        prefix_sha256: prefix.to_string(),
        truncated: actual > offset,
    }
}

fn discard(staged: &StagedTransfer, reason: &'static str) -> StagedVerdict {
    let _ = std::fs::remove_file(&staged.part_path);
    StagedVerdict::Unusable { reason }
}

fn truncate_to(path: &Path, offset: u64) -> std::io::Result<()> {
    let file = File::options().write(true).open(path)?;
    file.set_len(offset)?;
    // This length is now what this side will tell the sender it holds, so it has to be
    // what the disk holds before anything is promised again.
    file.sync_all()
}

/// Hash the first `offset` bytes with a bounded buffer.
fn prefix_matches(staged: &StagedTransfer, offset: u64, expected: &str) -> bool {
    let Ok(mut file) = File::open(&staged.part_path) else {
        return false;
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER];
    let mut left = offset;
    while left > 0 {
        let want = buffer.len().min(left as usize);
        match file.read(&mut buffer[..want]) {
            Ok(0) => return false,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                left -= read as u64;
            }
            Err(_) => return false,
        }
    }
    hex(&hasher.finalize()) == expected
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
