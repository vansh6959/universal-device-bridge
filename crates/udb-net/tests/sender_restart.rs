//! The restarted sender: what a send that outlived its own process may honestly offer.
//!
//! A send is the one recovery case with no disk of ours to consult. The bytes are on the
//! peer, and the only number this side holds is the write-position hint it left itself.
//! These runs go through the journal exactly as the application does - `sending()` when the
//! transfer starts, stage writes at its edges - and then ask a startup pass what a restarted
//! app may offer, in what state the row is left, and what a second death does to it.
//!
//! Everything is a real `Store` in a real file beside a real source file, because the promise
//! under test is precisely about those two disagreeing after a process died.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use udb_core::store::{Store, TransferRecord};
use udb_net::journal::{Journal, Sent};
use udb_net::restore::{self, PathSources, Recovered};
use udb_net::TransferStage;

fn sha(bytes: &[u8]) -> String {
    udb_net::sha256_hex(bytes)
}

struct World {
    dir: PathBuf,
    store: Arc<Mutex<Store>>,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("udb-restart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Mutex::new(Store::open(dir.join("udb.sqlite")).unwrap()));
        // Recovery asks the device table before it asks the disk, so an untrusted peer would
        // decide every case here for the wrong reason.
        let mut device = udb_core::store::DeviceRecord::new(
            "peer-a".into(),
            "OnePlus".into(),
            "android".into(),
            vec![1, 2, 3],
        );
        device.trust_status = udb_core::store::TrustStatus::Trusted;
        device.paired = true;
        store.lock().unwrap().upsert_device(&device).unwrap();
        store
            .lock()
            .unwrap()
            .set_trust("peer-a", udb_core::store::TrustStatus::Trusted, 1)
            .unwrap();
        Self { dir, store }
    }

    fn source(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn row(&self, stream: u64) -> TransferRecord {
        self.store
            .lock()
            .unwrap()
            .get_transfer(stream, "peer-a")
            .unwrap()
            .unwrap_or_else(|| panic!("no row for stream {stream}"))
    }

    /// One startup pass, on the real database behind the journal.
    fn run(&self, now: i64) -> restore::Report {
        let store = self.store.lock().unwrap();
        restore::run(&store, now, &PathSources::new()).unwrap()
    }
}

/// The file every send in this file promises: 64 bytes.
fn payload() -> Vec<u8> {
    vec![5u8; 64]
}

/// What the application writes when it starts a send - which, for a fresh transfer, is a
/// hint of zero bytes.
fn announce(journal: &Journal, stream: u64, path: &Path, hint: u64) {
    journal
        .sending(&Sent {
            peer_id: "peer-a".into(),
            stream_id: stream,
            name: "clip.mkv".into(),
            size: 64,
            chunk_size: 8,
            file_sha256: sha(&payload()),
            source_ref: path.to_string_lossy().into_owned(),
            dest_path: "/storage/emulated/0/Download/clip.mkv".into(),
            proven: hint,
            generation: 1,
        })
        .unwrap();
}

/// A send killed with `framed` bytes on the wire: the row a restart actually reads.
fn killed_send(journal: &Journal, stream: u64, path: &Path, framed: u64) {
    announce(journal, stream, path, 0);
    journal.stage(
        stream,
        "peer-a",
        TransferStage::Interrupted,
        framed,
        1,
        Some("the session went away"),
    );
}

fn resumable(report: &restore::Report, stream: u64) -> Recovered {
    report
        .outcomes
        .iter()
        .find(|o| matches!(o, Recovered::Resumable { stream_id, .. } if *stream_id == stream))
        .cloned()
        .unwrap_or_else(|| panic!("stream {stream} was not offered a resume: {:?}", report.outcomes))
}

fn settled(report: &restore::Report, stream: u64) -> (String, String) {
    report
        .outcomes
        .iter()
        .find_map(|o| match o {
            Recovered::Settled { stream_id, status, reason, .. } if *stream_id == stream => {
                Some((status.clone(), reason.clone()))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("stream {stream} was not settled: {:?}", report.outcomes))
}

#[test]
fn a_send_dies_with_a_hint_and_no_proof_yet_a_restart_still_offers_it() {
    let world = World::new("hint");
    let path = world.source("restart-me.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 700, &path, 16);

    let before = world.row(700);
    assert_eq!(16, before.received, "the hint survived the death");
    assert_eq!(0, before.durable_offset, "and nothing in the row claims durability");

    let report = world.run(5_000);
    match resumable(&report, 700) {
        Recovered::Resumable { offset, .. } => assert_eq!(
            offset, 16,
            "the offer is the hint, offered as a hint - which is all a sender can claim"
        ),
        other => panic!("{other:?}"),
    }

    // The offer has to be enough to re-run the send: the stream id the peer already knows the
    // file by, the source to reopen, and the digest that was announced.
    let parked = restore::parked_send(&world.row(700), 16)
        .expect("a restart that found a valid source and a hint can offer that hint");
    assert_eq!(parked.stream_id, 700);
    assert_eq!(parked.peer_id, "peer-a");
    assert_eq!(parked.source_ref, path.to_string_lossy());
    assert_eq!(parked.name, "clip.mkv");
    assert_eq!(parked.size, 64);
    assert_eq!(parked.chunk_size, 8);
    assert_eq!(parked.file_sha256, sha(&payload()));
    assert_eq!(parked.hint, 16, "the offer carries the hint and calls it a hint");
    assert_eq!(parked.generation, 1);

    // Offering a hint is not promoting it: the row a pass leaves behind still proves nothing,
    // because the number that decides the resume is the receiver's, not this one.
    assert_eq!(
        0,
        world.row(700).durable_offset,
        "a restart that offers a hint must not record it as durable progress"
    );
}

#[test]
fn a_second_death_after_a_restarted_resume_is_offered_again_at_the_newest_hint() {
    // The cycle a user actually causes: send, death, restart, resume, death again. The resume
    // re-announces from the recovered hint, so the row goes through `sending()` twice - and a
    // hint written once must not harden into a proof by being recorded a second time.
    let world = World::new("twice");
    let path = world.source("twice.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 701, &path, 16);

    let Recovered::Resumable { offset, .. } = resumable(&world.run(5_000), 701) else {
        panic!("the first death has to yield an offer");
    };
    announce(&journal, 701, &path, offset);
    journal.stage(701, "peer-a", TransferStage::Interrupted, 24, 1, Some("gone again"));

    let after_second = world.row(701);
    assert_eq!(24, after_second.received, "the hint moved with the second attempt");
    assert_eq!(0, after_second.durable_offset, "the proof did not");

    match resumable(&world.run(6_000), 701) {
        Recovered::Resumable { offset, .. } => {
            assert_eq!(offset, 24, "and the next restart offers the newest hint")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_send_that_never_framed_a_byte_is_settled_rather_than_left_interrupted() {
    // Zero bytes framed is not a resume, it is a fresh transfer. A row left `interrupted` with
    // nothing behind it is re-offered at every startup for ever, and a Resume press on it can
    // only restart the file from zero under an id the peer may no longer recognise.
    let world = World::new("nothing-framed");
    let path = world.source("never-started.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 702, &path, 0);

    let (status, reason) = settled(&world.run(5_000), 702);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, status);
    assert!(reason.contains("start over"), "{reason}");
    assert_eq!(
        udb_core::store::STATUS_RECOVERY_REQUIRED,
        world.row(702).status,
        "and the row itself says so, so no later pass re-offers it"
    );
    assert!(
        world.run(6_000).outcomes.is_empty(),
        "a settled row is not examined again by the next startup"
    );
}

#[tokio::test]
async fn the_digest_a_sender_records_before_its_first_byte_is_the_ones_the_file_has() {
    // D5: the desktop hashed the source only inside the engine and wrote the announced digest
    // to the row *after* the peer's verdict. A sender killed mid-transfer therefore had no
    // digest at all, and startup recovery had to refuse it - correctly - with "the announced
    // digest was never recorded", which is what #66's Test 3 hit on the physical pair. The
    // application can only record the digest before the first byte if the engine's own hash is
    // reachable, so this is the seam that makes a killed Windows sender recoverable.
    let world = World::new("digest-early");
    let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let path = world.source("hashed-first.bin", &bytes);
    let digest = udb_net::hash_file(&path).await.unwrap();
    assert_eq!(
        sha(&bytes), digest,
        "the digest recorded before the transfer starts is the whole file's own"
    );

    // And a row written with it is a row a restart can offer, at the hint, without ever having
    // received a verdict.
    let journal = Journal::new(world.store.clone());
    journal
        .sending(&Sent {
            peer_id: "peer-a".into(),
            stream_id: 712,
            name: "hashed-first.bin".into(),
            size: bytes.len() as u64,
            chunk_size: 8,
            file_sha256: digest.clone(),
            source_ref: path.to_string_lossy().into_owned(),
            dest_path: String::new(),
            proven: 0,
            generation: 1,
        })
        .unwrap();
    journal.stage(712, "peer-a", TransferStage::Interrupted, 65_536, 1, Some("killed"));
    match resumable(&world.run(5_000), 712) {
        Recovered::Resumable { offset, .. } => assert_eq!(
            offset, 65_536,
            "the offer is the hint, and it exists because the digest did"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_refused_send_records_which_proof_was_missing_and_stops_looking_resumable() {
    // The application found, at the moment the user pressed Resume, that the source could not
    // be read at all. That has to become a state: a row left `interrupted` is offered again at
    // every startup, and the screen keeps a Resume button for a transfer that cannot run.
    let world = World::new("refused");
    let path = world.source("refused.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 711, &path, 16);

    assert!(journal.refuse(711, "peer-a", "the document permission this transfer needs is gone"));
    let row = world.row(711);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, row.status);
    assert!(row.reason.contains("permission"), "{:?}", row.reason);
    assert_eq!(
        16, row.received,
        "the hint stays on the record: it is history, and it is not a proof to withdraw"
    );
    assert_eq!(0, row.durable_offset);
    assert!(
        world.run(5_000).outcomes.is_empty(),
        "and a refused row is not re-offered by the next startup"
    );
    assert!(path.exists(), "refusing a send reads nothing and removes nothing");
}

#[test]
fn a_refusal_of_a_row_that_is_not_there_is_reported_rather_than_invented() {
    let world = World::new("refuse-missing");
    let journal = Journal::new(world.store.clone());
    assert!(
        !journal.refuse(999, "peer-a", "nothing here"),
        "a refusal that finds no row says so, rather than writing one"
    );
}

#[test]
fn a_replaced_source_of_the_same_length_refuses_the_offer() {
    // The digest, not the length, is what revalidates a source. Same bytes-count, different
    // file: exactly what a size-only check waves through, and what a resume would then deliver
    // against a digest the receiver can never match.
    let world = World::new("swapped");
    let path = world.source("swapped.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 703, &path, 16);
    std::fs::write(&path, vec![9u8; 64]).unwrap();

    let (status, reason) = settled(&world.run(5_000), 703);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, status);
    assert!(reason.contains("changed"), "{reason}");
    assert!(
        !matches!(world.run(6_000).outcomes.first(), Some(Recovered::Resumable { .. })),
        "a refusal is not re-offered while the file is still wrong"
    );
}

#[test]
fn a_refused_send_whose_source_comes_back_is_offered_at_the_hint_it_never_lost() {
    // A refusal must not burn the hint. The user restores the original file and interrupts the
    // transfer deliberately; the next pass then has the same honest offer it had before.
    let world = World::new("came-back");
    let path = world.source("came-back.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 704, &path, 16);
    std::fs::write(&path, vec![9u8; 64]).unwrap();
    settled(&world.run(5_000), 704);

    std::fs::write(&path, payload()).unwrap();
    // The application re-announces after the user puts the file back, exactly as a resume
    // would: the row goes back into a state a restart accounts for.
    announce(&journal, 704, &path, 16);
    journal.stage(704, "peer-a", TransferStage::Interrupted, 16, 1, Some("stopped again"));
    match resumable(&world.run(6_000), 704) {
        Recovered::Resumable { offset, .. } => {
            assert_eq!(offset, 16, "the hint is exactly where it always was")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_source_that_vanished_loses_the_offer_and_says_which_file_to_find() {
    let world = World::new("source-gone");
    let path = world.source("deleted.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 705, &path, 16);
    std::fs::remove_file(&path).unwrap();

    let (status, reason) = settled(&world.run(5_000), 705);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, status);
    assert!(reason.contains("deleted.bin"), "{reason}");
    assert_eq!(
        0,
        world.row(705).durable_offset,
        "a hint whose source is gone is not left looking like progress"
    );
}

#[test]
fn an_interrupted_send_beyond_its_own_declared_size_is_not_offered() {
    // A hint larger than the file cannot be a position to resume from - it says this side
    // framed bytes that do not exist. It is refused rather than clamped, because clamping a
    // number this side cannot explain is exactly the guessing recovery exists to avoid.
    let world = World::new("hint-over");
    let path = world.source("over.bin", &payload());
    let journal = Journal::new(world.store.clone());
    announce(&journal, 706, &path, 0);
    journal.stage(706, "peer-a", TransferStage::Interrupted, 96, 1, None);

    let (status, reason) = settled(&world.run(5_000), 706);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, status);
    assert!(reason.contains("past the end"), "{reason}");
}

#[test]
fn a_send_recovered_twice_offers_the_same_hint_and_changes_the_row_once() {
    // Idempotence at the sender seam: the first pass parks an offer, a second pass over the
    // same state must say the same thing and rewrite nothing, or a restart that ran recovery
    // twice would move a number nobody transferred.
    let world = World::new("idempotent");
    let path = world.source("twice-run.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 707, &path, 16);

    let first = world.run(5_000);
    let after_first = world.row(707);
    let second = world.run(6_000);
    let after_second = world.row(707);
    match (
        resumable(&first, 707),
        resumable(&second, 707),
    ) {
        (
            Recovered::Resumable { offset: a, .. },
            Recovered::Resumable { offset: b, .. },
        ) => assert_eq!(a, b, "the same state resolves to the same offer"),
        _ => panic!("both passes offer the same hint"),
    }
    assert_eq!(after_first.received, after_second.received);
    assert_eq!(after_first.durable_offset, after_second.durable_offset);
    assert_eq!(after_first.status, after_second.status);
}

#[test]
fn a_send_whose_digest_was_never_announced_is_refused_as_unprovable() {
    // The pass that hashes the source can die mid-file. The row then has no announced digest,
    // so nothing about a resume can be checked against the peer's promise - and the honest
    // answer is that, not an offer built on a hint alone.
    let world = World::new("no-digest");
    let path = world.source("half-hashed.bin", &payload());
    let journal = Journal::new(world.store.clone());
    announce(&journal, 708, &path, 0);
    journal.stage(708, "peer-a", TransferStage::Interrupted, 16, 1, None);
    // The kill landed inside the hashing pass: the row carries no announced digest.
    let mut row = world.row(708);
    row.file_sha256 = String::new();
    {
        let store = world.store.lock().unwrap();
        store.put_transfer(&row, 4_000).unwrap();
    }

    let (status, reason) = settled(&world.run(5_000), 708);
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, status);
    assert!(reason.contains("digest"), "{reason}");
    assert!(
        !reason.contains("changed"),
        "and it is not reported as a file the user edited: {reason}"
    );
}

#[test]
fn a_failed_resume_attempt_does_not_burn_the_hint_it_was_offered() {
    // The user resumes, the peer is gone before it can answer, and the engine's terminal
    // write reports position zero - which is true of that attempt and false of the transfer.
    // If the hint went backwards, the next startup would settle the row as unresumable and
    // the receiver would be left holding bytes nobody will ever ask for again.
    let world = World::new("hint-regression");
    let path = world.source("burned.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 709, &path, 16);

    let Recovered::Resumable { offset, .. } = resumable(&world.run(5_000), 709) else {
        panic!("the first death offers the hint");
    };
    announce(&journal, 709, &path, offset);
    // The attempt died at the acceptance, having framed nothing of its own.
    journal.stage(709, "peer-a", TransferStage::Interrupted, 0, 1, Some("the peer never answered"));

    let after = world.row(709);
    assert_eq!(
        16, after.received,
        "a write-position hint is cumulative: an attempt that framed nothing does not undo \
         the bytes the peer was offered"
    );
    assert_eq!(0, after.durable_offset, "and it is still not durability");
    match resumable(&world.run(6_000), 709) {
        Recovered::Resumable { offset, .. } => {
            assert_eq!(offset, 16, "the next restart offers the same hint, not a settled row")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_resume_that_gets_further_moves_the_hint_forward_as_it_should() {
    let world = World::new("hint-forward");
    let path = world.source("moved.bin", &payload());
    let journal = Journal::new(world.store.clone());
    killed_send(&journal, 710, &path, 16);
    let Recovered::Resumable { offset, .. } = resumable(&world.run(5_000), 710) else {
        panic!("the first death offers the hint");
    };
    announce(&journal, 710, &path, offset);
    journal.stage(710, "peer-a", TransferStage::Interrupted, 40, 1, Some("gone again"));
    assert_eq!(40, world.row(710).received, "bytes framed past the hint extend it");
    match resumable(&world.run(6_000), 710) {
        Recovered::Resumable { offset, .. } => assert_eq!(offset, 40),
        other => panic!("{other:?}"),
    }
}
