//! Live pairing state, addressed by an opaque `u64` handle.
//!
//! SPAKE2+ state does not serialize: `ProverState` holds an unreduced scalar and
//! `PairedKeys` holds `K_shared`. So the FFI cannot be stateless, and it must
//! not hand out raw pointers either (a Kotlin `Long` holding an address invites
//! use-after-free across a process restart). Instead the table below owns every
//! intermediate, hands out a monotonically increasing id, and only ever exposes
//! ids. Kotlin's contract: `udb_pair_release` when done; leaked handles die with
//! the process.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use udb_pair::{Claimant, PairedKeys, VerifierRun};

/// Upper bound on concurrent pairing runs per process. A caller that trips it is
/// leaking handles, which is a bug, not an attack: SPAKE2+ runs are short-lived.
const MAX_LIVE_HANDLES: usize = 128;

pub enum Entry {
    Claimant(Claimant),
    Verifier(VerifierRun),
    Keys(PairedKeys),
}

struct Table {
    next: u64,
    entries: HashMap<u64, Entry>,
}

static TABLE: OnceLock<Mutex<Table>> = OnceLock::new();

fn table() -> &'static Mutex<Table> {
    TABLE.get_or_init(|| {
        Mutex::new(Table {
            next: 1,
            entries: HashMap::new(),
        })
    })
}

/// Lock, tolerating poisoning. A panic inside FFI dispatch is caught by
/// `guarded()` and never unwinds through this lock while a mutation is half
/// done (entries are built before insertion), so the table is still consistent.
fn lock() -> std::sync::MutexGuard<'static, Table> {
    table().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn insert(entry: Entry) -> Option<u64> {
    let mut t = lock();
    if t.entries.len() >= MAX_LIVE_HANDLES {
        return None;
    }
    let handle = t.next;
    t.next = t.next.wrapping_add(1);
    t.entries.insert(handle, entry);
    Some(handle)
}

/// Store `entry` under an id the caller already holds, replacing whatever was
/// there. Used when `finish_*` consumes a run's state and yields the keys: the
/// caller keeps one handle for the whole pairing.
pub fn replace(handle: u64, entry: Entry) {
    lock().entries.insert(handle, entry);
}

pub fn take(handle: u64) -> Option<Entry> {
    lock().entries.remove(&handle)
}

pub fn release(handle: u64) -> bool {
    lock().entries.remove(&handle).is_some()
}

pub fn live() -> usize {
    lock().entries.len()
}
