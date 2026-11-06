//! The application's transfer journal: the rows a restart reads back.
//!
//! The engine knows what it wrote; only the journal knows how to make that outlive the
//! process. These tests run against a real `Store` on a real file and a real checkpoint
//! seam, because the thing being proved is that a promise and a row say the same thing at
//! the same time - which is exactly what a restarted application has to be able to rely on.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use udb_core::store::{Store, TransferRecord};
use udb_net::journal::{Accepted, Journal};
use udb_net::restore::{PathSources, Sources};
use udb_net::{CheckpointProposal, CompletionProof, DurableCheckpoints, TransferStage};

fn sha(bytes: &[u8]) -> String {
    udb_net::sha256_hex(bytes)
}

struct World {
    dir: PathBuf,
    store: Arc<Mutex<Store>>,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("udb-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Mutex::new(Store::open(dir.join("udb.sqlite")).unwrap()));
        // The peer every row in this file belongs to. Recovery asks the device table before
        // it asks the disk, so an unpaired peer would decide every case here.
        let mut device = udb_core::store::DeviceRecord::new(
            "peer-a".into(),
            "Pixel".into(),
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

    fn path(&self, name: impl AsRef<std::path::Path>) -> PathBuf {
        self.dir.join(name)
    }

    /// One accepted 64-byte receive of `name`, with its row already written.
    fn accepted(&self, stream: u64, name: &str) -> (Journal, Accepted, DurableCheckpoints) {
        let journal = Journal::new(self.store.clone());
        let dest = self.path(name);
        let part = self.path(format!("{name}.part"));
        let offer = Accepted {
            peer_id: "peer-a".into(),
            stream_id: stream,
            name: name.into(),
            size: 64,
            chunk_size: 8,
            file_sha256: sha(b"the whole file"),
            part_path: part.to_string_lossy().into_owned(),
            dest_path: dest.to_string_lossy().into_owned(),
            generation: 1,
        };
        journal.accepted(&offer).unwrap();
        let seam = journal.checkpoints(stream, "peer-a", 16);
        (journal, offer, seam)
    }

    fn row(&self, stream: u64) -> TransferRecord {
        self.store
            .lock()
            .unwrap()
            .get_transfer(stream, "peer-a")
            .unwrap()
            .unwrap_or_else(|| panic!("no row for stream {stream}"))
    }

    fn checkpoints_of(&self, stream: u64) -> Vec<udb_core::store::Checkpoint> {
        self.store
            .lock()
            .unwrap()
            .checkpoints(stream, "peer-a")
            .unwrap()
    }
}

// ---------------------------------------------------------------- the row behind a receive

#[test]
fn an_accepted_transfer_is_a_row_before_its_first_byte() {
    let world = World::new("accept");
    let (journal, offer, _) = world.accepted(200, "clip.mkv");
    drop(journal);
    drop(offer);
    let row = world.row(200);
    assert_eq!(udb_core::store::STATUS_RECEIVING, row.status);
    assert_eq!(64, row.size);
    assert_eq!(8, row.chunk_size);
    assert_eq!("received", row.direction);
    assert_eq!(0, row.durable_offset, "nothing is promised before a promise is made");
    assert!(row.reason.is_empty());
}

#[test]
fn a_committed_checkpoint_advances_the_row_it_belongs_to() {
    let world = World::new("commit");
    let (_, _, seam) = world.accepted(201, "clip.mkv");
    (seam.commit)(&CheckpointProposal {
        offset: 16,
        prefix_sha256: sha(b"the whole fi"),
        generation: 3,
    })
    .unwrap();

    let row = world.row(201);
    assert_eq!(16, row.durable_offset);
    assert_eq!(sha(b"the whole fi"), row.prefix_sha256);
    assert_eq!(
        3, row.generation,
        "the epoch those bytes arrived in is recorded with them"
    );
    assert_eq!(
        vec![16],
        world.checkpoints_of(201).iter().map(|c| c.offset).collect::<Vec<_>>(),
        "and the checkpoint history has the same offset the row claims"
    );
    assert_eq!(
        udb_core::store::STATUS_RECEIVING, row.status,
        "a promise is not a state change: the transfer is still being received"
    );
}

#[test]
fn a_checkpoint_that_cannot_be_written_back_is_an_error_not_a_quiet_promise() {
    let world = World::new("no-row");
    let journal = Journal::new(world.store.clone());
    // The seam for a stream nobody ever accepted: there is no row to advance, and pretending
    // otherwise would hand recovery an offset no row will ever acknowledge.
    let seam = journal.checkpoints(999, "peer-a", 16);
    let err = (seam.commit)(&CheckpointProposal {
        offset: 16,
        prefix_sha256: sha(b"the whole fi"),
        generation: 1,
    })
    .expect_err("a promise with no row behind it must fail");
    assert!(err.to_string().contains("row"), "{err}");
    assert!(
        world.checkpoints_of(999).is_empty(),
        "and nothing was written down on the way to failing"
    );
}

#[test]
fn publishing_a_verified_file_is_recorded_before_the_name_changes() {
    let world = World::new("completing");
    let (_, _, seam) = world.accepted(202, "clip.mkv");
    (seam.commit)(&CheckpointProposal {
        offset: 32,
        prefix_sha256: sha(&[7u8; 32]),
        generation: 1,
    })
    .unwrap();
    let publishing = seam.publishing.clone().expect("a journal always offers the hook");
    publishing(&CompletionProof {
        size: 64,
        file_sha256: sha(b"the whole file"),
        generation: 1,
    })
    .unwrap();

    let row = world.row(202);
    assert_eq!(udb_core::store::STATUS_COMPLETING, row.status);
    assert_eq!(32, row.durable_offset, "and the earlier promise is still what recovery may use");
    assert!(row.completed_at == 0, "completing is not yet completed");
}

#[test]
fn a_publishing_hook_with_no_row_refuses_to_let_the_file_be_named() {
    let world = World::new("completing-no-row");
    let journal = Journal::new(world.store.clone());
    let seam = journal.checkpoints(998, "peer-a", 16);
    let err = (seam.publishing.unwrap())(&CompletionProof {
        size: 64,
        file_sha256: sha(b"x"),
        generation: 1,
    })
    .expect_err("no row, no record of publication");
    assert!(err.to_string().contains("row"), "{err}");
}

// ---------------------------------------------------------------- the stages a user sees

#[test]
fn each_engine_stage_lands_on_the_status_recovery_reads_back() {
    let world = World::new("stages");
    let (journal, _, _) = world.accepted(203, "clip.mkv");
    let peer = "peer-a";

    journal.stage(203, peer, TransferStage::Paused, 16, 2, None);
    assert_eq!(udb_core::store::STATUS_PAUSED, world.row(203).status);
    assert_eq!(16, world.row(203).received);
    assert_eq!(2, world.row(203).generation);

    journal.stage(203, peer, TransferStage::Interrupted, 24, 2, None);
    assert_eq!(udb_core::store::STATUS_INTERRUPTED, world.row(203).status);

    journal.stage(
        203,
        peer,
        TransferStage::Failed,
        24,
        2,
        Some("digest or size mismatch"),
    );
    let row = world.row(203);
    assert_eq!(udb_core::store::STATUS_FAILED, row.status);
    assert_eq!("digest or size mismatch", row.reason);

    journal.stage(203, peer, TransferStage::Done, 64, 2, None);
    let row = world.row(203);
    assert_eq!(udb_core::store::STATUS_COMPLETED, row.status);
    assert_ne!(0, row.completed_at, "a completion is stamped when it happens");

    journal.stage(203, peer, TransferStage::Cancelled, 64, 2, None);
    assert_eq!(
        udb_core::store::STATUS_COMPLETED, world.row(203).status,
        "a delivered file is never re-labelled by a late cancellation"
    );
}

#[test]
fn a_stage_write_that_fails_is_logged_and_not_claimed_as_done() {
    let world = World::new("stage-missing");
    let journal = Journal::new(world.store.clone());
    // No row exists for this stream, so the write has nothing to update. The caller is told;
    // the UI is not silently moved to a state the database does not agree with.
    let written = journal.stage(777, "peer-a", TransferStage::Paused, 8, 1, None);
    assert!(!written, "the journal reports that it wrote nothing");
    assert!(world
        .store
        .lock()
        .unwrap()
        .get_transfer(777, "peer-a")
        .unwrap()
        .is_none());
}

// ---------------------------------------------------------------- the page the history reads

#[test]
fn a_pause_that_has_not_been_confirmed_is_still_a_transfer_that_is_running() {
    let world = World::new("pausing");
    let (journal, _, _) = world.accepted(206, "clip.mkv");
    journal.stage(206, "peer-a", TransferStage::Pausing, 24, 1, None);
    assert_eq!(
        udb_core::store::STATUS_RECEIVING,
        world.row(206).status,
        "`Pausing` is a wish; the peer has confirmed nothing, and a row that said `paused` \
         would be a resume offer for bytes nobody agreed to stop at"
    );
    journal.stage(206, "peer-a", TransferStage::Paused, 24, 1, None);
    assert_eq!(
        udb_core::store::STATUS_PAUSED, world.row(206).status,
        "and the confirmed boundary is the word that changes it"
    );
}

#[test]
fn the_history_page_is_newest_first_and_bounded() {
    let world = World::new("page");
    let journal = Journal::new(world.store.clone());
    for n in 0..12u64 {
        let stream = 300 + n;
        journal
            .accepted(&Accepted {
                peer_id: "peer-a".into(),
                stream_id: stream,
                name: format!("f{stream}.bin"),
                size: 8,
                chunk_size: 8,
                file_sha256: sha(b"12345678"),
                part_path: world.path(format!("f{stream}.bin.part")).to_string_lossy().into_owned(),
                dest_path: world.path(format!("f{stream}.bin")).to_string_lossy().into_owned(),
                generation: 1,
            })
            .unwrap();
    }
    let page = journal.page(5, 0).unwrap();
    assert_eq!(5, page.len());
    assert_eq!(
        vec![311, 310, 309, 308, 307],
        page.iter().map(|r| r.stream_id as usize).collect::<Vec<_>>()
    );
    let next = journal.page(5, 5).unwrap();
    assert_eq!(306, next[0].stream_id as usize, "the second page continues the first");
}

// ---------------------------------------------------------------- source revalidation

fn source(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn sent_row(path: &Path, size: u64, digest: &str) -> TransferRecord {
    TransferRecord {
        stream_id: 400,
        peer_id: "peer-a".into(),
        name: "clip.mkv".into(),
        size: size as i64,
        received: 16,
        file_sha256: digest.into(),
        direction: "sent".into(),
        status: udb_core::store::STATUS_PAUSED.into(),
        generation: 1,
        chunk_size: 8,
        source_ref: path.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

#[test]
fn a_source_that_still_matches_its_record_is_accepted_for_a_resume() {
    let world = World::new("source-ok");
    let path = source(&world.dir, "sent-me.bin", b"the whole file");
    let sources = PathSources::new();
    sources
        .validate(&sent_row(&path, 14, &sha(b"the whole file")))
        .expect("same path, same length, same digest: nothing has changed");
}

#[test]
fn a_source_that_changed_says_so_in_terms_a_user_can_act_on() {
    let world = World::new("source-changed");
    let path = source(&world.dir, "sent-me.bin", b"edited by hand!");
    let sources = PathSources::new();
    let why = sources
        .validate(&sent_row(&path, 14, &sha(b"the whole file")))
        .expect_err("a changed source is not resumable");
    assert!(why.contains("changed"), "{why}");
    assert!(path.exists(), "revalidation reads, it never replaces");
}

#[test]
fn a_source_that_is_gone_is_not_a_zero_length_source() {
    let world = World::new("source-gone");
    let path = world.path("never-here.bin");
    let sources = PathSources::new();
    let why = sources
        .validate(&sent_row(&path, 14, &sha(b"the whole file")))
        .expect_err("a missing source is not resumable");
    assert!(why.contains("gone"), "{why}");

    // A file that exists but has been emptied is a *different* answer from a missing one,
    // and both are refusals: the size the peer was promised no longer exists either way.
    std::fs::write(&path, b"").unwrap();
    let why = sources
        .validate(&sent_row(&path, 14, &sha(b"the whole file")))
        .expect_err("an emptied source is not resumable either");
    assert!(why.contains("changed"), "{why}");
    assert!(
        why.contains("bytes") && why.contains("promised"),
        "the length answer says which two numbers disagree, so the digest branch and the \
         length branch are not the same sentence: {why}"
    );
}

#[test]
fn a_source_recorded_as_a_folder_is_refused_without_being_read() {
    let world = World::new("source-dir");
    std::fs::create_dir_all(world.path("a-folder")).unwrap();
    let sources = PathSources::new();
    let why = sources
        .validate(&sent_row(&world.path("a-folder"), 14, &sha(b"the whole file")))
        .expect_err("a folder is not a file to send");
    assert!(why.contains("folder"), "{why}");
}

#[test]
fn a_row_with_no_source_reference_is_not_a_source() {
    let world = World::new("source-empty");
    let sources = PathSources::new();
    let mut record = sent_row(&world.path("x"), 14, &sha(b"the whole file"));
    record.source_ref = String::new();
    let why = sources
        .validate(&record)
        .expect_err("nothing to read from is a refusal, not a pass");
    assert!(why.contains("reference"), "{why}");
}

#[test]
fn a_digest_is_read_from_the_disk_and_never_from_the_length_alone() {
    // Same size, different bytes: the case a length-only check waves through and a resume
    // then sends the peer a file whose digest cannot match what it was promised.
    let world = World::new("source-same-size");
    let path = source(&world.dir, "swapped.bin", b"THE WHOLE FILE");
    let sources = PathSources::new();
    let why = sources
        .validate(&sent_row(&path, 14, &sha(b"the whole file")))
        .expect_err("an equal length is not an equal file");
    assert!(why.contains("changed"), "{why}");
}

// ---------------------------------------------------------------- the sending half

/// What this side promised to send, in the shape a row needs.
fn sent(stream: u64, path: &Path, proven: u64) -> udb_net::journal::Sent {
    udb_net::journal::Sent {
        peer_id: "peer-a".into(),
        stream_id: stream,
        name: "clip.mkv".into(),
        size: 64,
        chunk_size: 8,
        file_sha256: sha(&sending_payload()),
        source_ref: path.to_string_lossy().into_owned(),
        dest_path: "/storage/emulated/0/Download/clip.mkv".into(),
        proven,
        generation: 1,
    }
}

/// The file a send in these tests promises: 64 bytes, of which 16 may have been framed.
fn sending_payload() -> Vec<u8> {
    vec![5u8; 64]
}

#[test]
fn a_sent_transfer_is_a_row_that_names_the_file_it_promised() {
    let world = World::new("sent-row");
    let path = source(&world.dir, "sending-me.bin", &sending_payload());
    let journal = Journal::new(world.store.clone());
    journal.sending(&sent(500, &path, 16)).unwrap();

    let row = world.row(500);
    assert_eq!("sent", row.direction);
    assert_eq!(path.to_string_lossy(), row.source_ref);
    assert_eq!(
        "", row.part_path,
        "a sender stages nothing, and a row that claimed a partial would give a sweep one"
    );
    assert_eq!(
        16, row.received,
        "the offset this side framed is kept as its own write-position hint"
    );
    assert_eq!(
        0, row.durable_offset,
        "and is never recorded as durability: only the receiver's checkpoints and its final \
         verdict prove bytes, and a sender stages neither"
    );
    assert_eq!(
        udb_core::store::STATUS_RECEIVING, row.status,
        "a send in flight is a row a restart has to account for, like any other"
    );
}

#[test]
fn a_sent_row_without_a_recorded_digest_is_refused_as_unprovable() {
    // The digest is what this side announces, and the engine only finishes computing it at
    // the end of a pass. A row written before that moment has no promise to revalidate
    // against, and the honest answer is "nothing here can be proved", never "it looks fine".
    let world = World::new("source-no-digest");
    let path = source(&world.dir, "half-recorded.bin", &sending_payload());
    let sources = PathSources::new();
    let why = sources
        .validate(&sent_row(&path, 64, ""))
        .expect_err("no recorded digest is not a matching digest");
    assert!(why.contains("digest"), "{why}");
    assert!(
        !why.contains("changed"),
        "and it is not reported as a file the user edited: {why}"
    );
    assert!(path.exists(), "refusing reads nothing it will not use");
}

#[test]
fn a_digest_is_recorded_on_the_row_once_this_side_has_computed_it() {
    let world = World::new("announced");
    let path = source(&world.dir, "announced.bin", &sending_payload());
    let journal = Journal::new(world.store.clone());
    let mut offer = sent(502, &path, 0);
    offer.file_sha256 = String::new();
    journal.sending(&offer).unwrap();
    assert_eq!(
        "",
        world.row(502).file_sha256,
        "the row starts with no announced digest, because nothing has computed one"
    );

    let written = journal.announced_digest(502, "peer-a", &sha(&sending_payload()));
    assert!(written, "the row is there, so the digest lands on it");
    assert_eq!(sha(&sending_payload()), world.row(502).file_sha256);
    assert!(
        !journal.announced_digest(777, "peer-a", "x"),
        "and a stream with no row is reported, not invented"
    );

    // With the digest recorded, the same source is now revalidable.
    PathSources::new()
        .validate(&sent_row(&path, 64, &sha(&sending_payload())))
        .expect("the file this row now describes is the file on disk");
}

#[test]
fn a_resumed_send_is_offered_only_after_the_source_is_re_read_from_disk() {
    // The two halves of the increment meet here: the journal writes the row, and startup
    // recovery decides from the file itself whether that row may still be continued.
    let world = World::new("sent-revalidate");
    let path = source(&world.dir, "still-the-same.bin", &sending_payload());
    let journal = Journal::new(world.store.clone());
    journal.sending(&sent(501, &path, 0)).unwrap();
    journal.stage(501, "peer-a", TransferStage::Interrupted, 16, 1, Some("the session went away"));

    let store = world.store.lock().unwrap();
    let report = udb_net::restore::run(&store, 5_000, &PathSources::new()).unwrap();
    assert_eq!(
        vec![udb_net::restore::Recovered::Resumable {
            stream_id: 501,
            peer_id: "peer-a".into(),
            offset: 16,
            prefix_sha256: String::new(),
            truncated: false,
        }],
        report.outcomes,
        "a source that still matches is offered at the offset this side proved"
    );
    drop(store);

    // The same row, with the file edited between runs: nothing is offered, and the reason
    // is the one a user can act on.
    std::fs::write(&path, b"edited by hand!").unwrap();
    let store = world.store.lock().unwrap();
    let report = udb_net::restore::run(&store, 6_000, &PathSources::new()).unwrap();
    let settled = report
        .outcomes
        .iter()
        .find_map(|o| match o {
            udb_net::restore::Recovered::Settled { status, reason, .. } => Some((status, reason)),
            _ => None,
        })
        .expect("the changed source is settled, not offered");
    assert_eq!(udb_core::store::STATUS_RECOVERY_REQUIRED, settled.0);
    assert!(settled.1.contains("changed"), "{}", settled.1);
    drop(store);
    assert_eq!(
        0,
        world.row(501).durable_offset,
        "and the offset no longer provable is not left in the row to be trusted later"
    );
}

#[test]
fn a_completed_send_records_the_whole_file_as_proved_rather_than_where_it_began() {
    // A sender stages nothing, so nothing this side writes is a promise: `received` holds its
    // own write position as a hint, and `durable_offset` stays at zero through the whole
    // attempt - bytes this device framed are bytes nobody vouched for yet. A *finished* send
    // is the one different answer: the peer hashed every byte and agreed, and that verdict is
    // receiver-proven durability, which is exactly what the row then records.
    let world = World::new("sent-complete");
    let path = source(&world.dir, "delivered.bin", &sending_payload());
    let journal = Journal::new(world.store.clone());
    journal.sending(&sent(601, &path, 16)).unwrap();

    // Mid-flight, a stage write invents no durability.
    assert!(journal.stage(601, "peer-a", TransferStage::Streaming, 40, 0, None));
    let mid = world.row(601);
    assert_eq!(
        0, mid.durable_offset,
        "bytes this side wrote are not bytes anybody vouched for"
    );
    assert_eq!(40, mid.received, "while the write-position hint does move");

    // The peer verified every byte: history says so, and names the digest of exactly those.
    assert!(journal.stage(601, "peer-a", TransferStage::Done, 64, 0, None));
    let done = world.row(601);
    assert_eq!(udb_core::store::STATUS_COMPLETED, done.status);
    assert_eq!(
        64, done.durable_offset,
        "a completed send proved the whole file, not the offset it restarted from"
    );
    assert_eq!(
        sha(&sending_payload()),
        done.prefix_sha256,
        "and the digest it records is of exactly that prefix"
    );

    // A send that ended any other way keeps nothing proved: a hint is not a receipt.
    journal.sending(&sent(602, &path, 16)).unwrap();
    assert!(journal.stage(602, "peer-a", TransferStage::Failed, 24, 0, Some("peer went away")));
    let failed = world.row(602);
    assert_eq!(0, failed.durable_offset, "a failed send proves nothing");
    assert_eq!(24, failed.received, "while the hint says how far this side got");
}
