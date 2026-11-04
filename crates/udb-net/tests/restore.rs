//! Startup recovery: what a restarted application may honestly offer, and what it must
//! leave alone.
//!
//! Every case runs against a real database file and real files on a real disk, because the
//! promise under test is precisely about disagreement between the two after a process died.
//! A number in the database is never the answer; the newest committed checkpoint whose
//! prefix digest the disk still reproduces is.

use std::path::{Path, PathBuf};

use udb_core::store::{
    self, DeviceRecord, Store, TransferRecord, TrustStatus, STATUS_INTERRUPTED, STATUS_RECOVERING,
};
use udb_net::restore::{self, Recovered, Retention, Sources};

fn sha(bytes: &[u8]) -> String {
    udb_net::sha256_hex(bytes)
}

/// A row's own staging pair, under the directory the app receives into.
struct World {
    dir: tempfile::TempDir,
    store: Store,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = tempfile::Builder::new().prefix(&format!("udb-restore-{name}-")).tempdir().unwrap();
        let store = Store::open(dir.path().join("udb.sqlite")).unwrap();
        let mut device = DeviceRecord::new(
            "peer-a".into(),
            "Pixel".into(),
            "android".into(),
            vec![1, 2, 3],
        );
        device.trust_status = TrustStatus::Trusted;
        device.paired = true;
        store.upsert_device(&device).unwrap();
        store.set_trust("peer-a", TrustStatus::Trusted, 1).unwrap();
        std::fs::create_dir_all(dir.path().join("received")).unwrap();
        Self { dir, store }
    }

    fn received(&self, name: &str) -> (PathBuf, PathBuf) {
        let dest = self.dir.path().join("received").join(name);
        let part = self.dir.path().join("received").join(format!("{name}.part"));
        (dest, part)
    }

    /// A received transfer that stopped: the row says one thing, the file says another,
    /// and the checkpoints are the only reconcilable truth between them.
    fn interrupted_receive(&self, stream: u64, name: &str, payload: &[u8], durable: usize) {
        let offsets: Vec<usize> = (8..=durable).step_by(8).collect();
        self.staged_row(stream, name, payload, durable, durable + 16, &offsets);
    }

    /// The same row, with the file length and the committed offsets stated exactly, so a
    /// test can be about one disagreement between them rather than about the helper.
    fn staged_row(
        &self,
        stream: u64,
        name: &str,
        payload: &[u8],
        durable: usize,
        file_len: usize,
        offsets: &[usize],
    ) {
        let (dest, part) = self.received(name);
        std::fs::write(&part, &payload[..file_len]).unwrap();
        let proven = sha(&payload[..durable]);
        self.store
            .put_transfer(
                &TransferRecord {
                    stream_id: stream,
                    peer_id: "peer-a".into(),
                    name: name.into(),
                    size: payload.len() as i64,
                    received: file_len as i64,
                    file_sha256: sha(payload),
                    direction: "received".into(),
                    status: store::STATUS_INTERRUPTED.into(),
                    generation: 1,
                    chunk_size: 8,
                    part_path: part.to_string_lossy().into_owned(),
                    dest_path: dest.to_string_lossy().into_owned(),
                    durable_offset: durable as i64,
                    prefix_sha256: proven.clone(),
                    protocol_version: 1,
                    created_at: 1_000,
                    updated_at: 1_000,
                    ..Default::default()
                },
                1_000,
            )
            .unwrap();
        for offset in offsets {
            self.store
                .record_checkpoint(stream, "peer-a", *offset as u64, &sha(&payload[..*offset]), 1, *offset as i64)
                .unwrap();
        }
    }

    /// A transfer that finished receiving and verifying, and died in the window between
    /// promising the whole file and naming it what the user chose.
    fn completing(
        &self,
        stream: u64,
        name: &str,
        payload: &[u8],
        part: Option<&[u8]>,
        dest: Option<&[u8]>,
    ) {
        let (dest_path, part_path) = self.received(name);
        match part {
            Some(bytes) => std::fs::write(&part_path, bytes).unwrap(),
            None => {
                let _ = std::fs::remove_file(&part_path);
            }
        }
        if let Some(bytes) = dest {
            std::fs::write(&dest_path, bytes).unwrap();
        }
        self.store
            .put_transfer(
                &TransferRecord {
                    stream_id: stream,
                    peer_id: "peer-a".into(),
                    name: name.into(),
                    size: payload.len() as i64,
                    received: payload.len() as i64,
                    file_sha256: sha(payload),
                    direction: "received".into(),
                    status: store::STATUS_COMPLETING.into(),
                    generation: 1,
                    chunk_size: 8,
                    part_path: part_path.to_string_lossy().into_owned(),
                    dest_path: dest_path.to_string_lossy().into_owned(),
                    durable_offset: payload.len() as i64,
                    prefix_sha256: sha(payload),
                    created_at: 1_000,
                    updated_at: 1_000,
                    ..Default::default()
                },
                1_000,
            )
            .unwrap();
    }

    /// A row in an arbitrary state, with the files that state implies, for the sweep tests:
    /// what a stale history row, an abandoned partial, or a published file looks like on
    /// disk when an application starts up again.
    fn row_in(
        &self,
        stream: u64,
        name: &str,
        status: &str,
        part: Option<&[u8]>,
        dest: Option<&[u8]>,
        at: i64,
    ) -> (PathBuf, PathBuf) {
        let (dest_path, part_path) = self.received(name);
        match part {
            Some(bytes) => std::fs::write(&part_path, bytes).unwrap(),
            None => {
                let _ = std::fs::remove_file(&part_path);
            }
        }
        match dest {
            Some(bytes) => std::fs::write(&dest_path, bytes).unwrap(),
            None => {
                let _ = std::fs::remove_file(&dest_path);
            }
        }
        self.store
            .put_transfer(
                &TransferRecord {
                    stream_id: stream,
                    peer_id: "peer-a".into(),
                    name: name.into(),
                    size: 64,
                    received: part.map(|b| b.len()).unwrap_or(64) as i64,
                    file_sha256: sha(&[7u8; 64]),
                    direction: "received".into(),
                    status: status.into(),
                    generation: 1,
                    chunk_size: 8,
                    part_path: part_path.to_string_lossy().into_owned(),
                    dest_path: dest_path.to_string_lossy().into_owned(),
                    durable_offset: 32,
                    prefix_sha256: sha(&[7u8; 32]),
                    created_at: at,
                    updated_at: at,
                    completed_at: if status == store::STATUS_COMPLETED { at } else { 0 },
                    ..Default::default()
                },
                at,
            )
            .unwrap();
        (dest_path, part_path)
    }

    fn completed(&self, stream: u64, name: &str, payload: &[u8], at: i64) -> (PathBuf, PathBuf) {
        let paths = self.row_in(stream, name, store::STATUS_COMPLETED, None, Some(payload), at);
        // `completed_at` is stamped by the resolve, not by a fresh insert.
        let mut row = self.row(stream);
        row.completed_at = at;
        self.store.put_transfer(&row, at).unwrap();
        paths
    }

    fn row(&self, stream: u64) -> TransferRecord {
        self.store.get_transfer(stream, "peer-a").unwrap().expect("the row is there")
    }

    /// A validator is the platform's answer about a source: this one always agrees, unless
    /// the test says otherwise.
    fn run(&self, now: i64) -> Vec<Recovered> {
        restore::run(&self.store, now, &AlwaysReachable)
            .unwrap()
            .outcomes
    }
}

struct AlwaysReachable;

impl Sources for AlwaysReachable {
    fn validate(&self, _record: &TransferRecord) -> std::result::Result<(), String> {
        Ok(())
    }
}

struct Refused(String);

impl Sources for Refused {
    fn validate(&self, _record: &TransferRecord) -> std::result::Result<(), String> {
        Err(self.0.clone())
    }
}

/// Where a pass says to continue. `truncated` is a fact about one pass - the tail is cut
/// once - so idempotence is judged on the offset and its digest instead.
fn answer(outcomes: &[Recovered]) -> Vec<(u64, u64, String)> {
    outcomes
        .iter()
        .map(|o| match o {
            Recovered::Resumable { stream_id, offset, prefix_sha256, .. } => {
                (*stream_id, *offset, prefix_sha256.clone())
            }
            Recovered::Settled { stream_id, status, .. } => (*stream_id, 0, status.clone()),
            Recovered::Skipped { stream_id, .. } => (*stream_id, 0, "skipped".into()),
        })
        .collect()
}

#[test]
fn startup_offers_a_resume_only_for_bytes_the_disk_still_proves() {
    let world = World::new("prove");
    let payload = vec![7u8; 64];
    // The row claims 48 bytes written; the last promise covers 32, so those 32 are what a
    // deliberate resume may continue from and the rest is a tail nobody acknowledged.
    world.interrupted_receive(11, "clip.mkv", &payload, 32);

    let outcomes = world.run(5_000);
    assert_eq!(
        outcomes,
        vec![Recovered::Resumable {
            stream_id: 11,
            peer_id: "peer-a".into(),
            offset: 32,
            prefix_sha256: sha(&payload[..32]),
            truncated: true,
        }],
        "recovery names the offset it verified, not the count the row was carrying"
    );

    let row = world.row(11);
    assert_eq!(row.status, STATUS_INTERRUPTED, "a resolved row is offered as interrupted again");
    assert_eq!(row.durable_offset, 32, "and records the verified pair, not the stale one");
    assert_eq!(row.prefix_sha256, sha(&payload[..32]));
    assert_eq!(row.reason, "", "a resumable row has nothing to apologise for");
    assert_eq!(
        std::fs::metadata(world.received("clip.mkv").1).unwrap().len(),
        32,
        "the uncommitted tail is cut before anything is promised again"
    );
}

#[test]
fn a_second_startup_pass_changes_what_it_already_changed_nowhere() {
    let world = World::new("twice");
    let payload = vec![9u8; 64];
    world.interrupted_receive(12, "clip.mkv", &payload, 32);

    let first = world.run(5_000);
    let after_first = world.row(12);
    let bytes_first = std::fs::read(world.received("clip.mkv").1).unwrap();
    let rows_first = world.store.checkpoints(12, "peer-a").unwrap().len();

    let second = world.run(6_000);
    let after_second = world.row(12);
    let bytes_second = std::fs::read(world.received("clip.mkv").1).unwrap();
    let rows_second = world.store.checkpoints(12, "peer-a").unwrap().len();

    assert_eq!(
        answer(&first),
        answer(&second),
        "the same state resolves to the same place to continue"
    );
    assert_eq!(after_first.durable_offset, after_second.durable_offset);
    assert_eq!(after_first.prefix_sha256, after_second.prefix_sha256);
    assert_eq!(after_first.status, after_second.status);
    assert_eq!(bytes_first, bytes_second, "and a valid partial is never cut twice");
    assert_eq!(
        rows_first, rows_second,
        "recovery never adds checkpoint rows, so it cannot grow the history"
    );
}

#[test]
fn a_row_another_recovery_is_holding_is_left_alone() {
    let world = World::new("single");
    let payload = vec![3u8; 64];
    world.interrupted_receive(13, "clip.mkv", &payload, 32);

    // Some other entry point claimed it a moment ago - a second Activity, a retried start.
    assert!(world.store.claim_for_recovery(13, "peer-a", 4_999).unwrap());

    let outcomes = world.run(5_000);
    assert_eq!(
        outcomes,
        vec![Recovered::Skipped { stream_id: 13, peer_id: "peer-a".into() }],
        "a fresh claim belongs to work still in progress"
    );
    assert_eq!(
        std::fs::metadata(world.received("clip.mkv").1).unwrap().len(),
        48,
        "and nothing about the bytes it is working on is touched here"
    );
    assert_eq!(world.row(13).status, STATUS_RECOVERING);
}

#[test]
fn a_claim_from_a_recovery_that_died_halfway_is_taken_up_again() {
    let world = World::new("stale");
    let payload = vec![5u8; 64];
    world.interrupted_receive(14, "clip.mkv", &payload, 32);
    assert!(world.store.claim_for_recovery(14, "peer-a", 1_500).unwrap());

    // Without this the transfer would be stranded for ever, or need its database edited.
    let aged = 1_500 + store::RECOVERY_CLAIM_STALE_SECONDS + 1;
    let outcomes = world.run(aged);
    assert_eq!(
        outcomes,
        vec![Recovered::Resumable {
            stream_id: 14,
            peer_id: "peer-a".into(),
            offset: 32,
            prefix_sha256: sha(&payload[..32]),
            truncated: true,
        }],
        "a stale claim is not a live one"
    );
    assert_eq!(world.row(14).status, STATUS_INTERRUPTED);
}

#[test]
fn a_row_whose_peer_is_no_longer_trusted_is_never_offered_a_resume() {
    let world = World::new("revoked");
    let payload = vec![6u8; 64];
    world.interrupted_receive(15, "clip.mkv", &payload, 32);
    world.store.set_trust("peer-a", TrustStatus::Revoked, 4_000).unwrap();

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a revoked peer cannot yield a resume: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("trust"), "{reason}");
    assert!(
        world.received("clip.mkv").1.exists(),
        "the bytes themselves are not the problem, so recovery does not destroy them"
    );
}

#[test]
fn a_part_shorter_than_every_promise_asks_for_a_new_transfer() {
    let world = World::new("short");
    let payload = vec![8u8; 64];
    // Committed at 24 and 32; the disk kept 20. Nothing this side promised can be proven,
    // so there is no offset to resume from - and the bytes that cannot be vouched for are
    // the ones that go.
    world.staged_row(16, "clip.mkv", &payload, 32, 20, &[24, 32]);

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a file shorter than its committed offset must not resume: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("shorter"), "{reason}");
    assert!(
        !world.received("clip.mkv").1.exists(),
        "bytes no checkpoint vouches for are not kept for a later run to trust"
    );
    assert_eq!(
        0,
        world.row(16).completed_at,
        "and a transfer that never delivered is not stamped with a completion time, which is \
         what history and retention both read as 'the user has this file'"
    );
}

#[test]
fn a_missing_part_is_reported_rather_than_resumed_from_a_number() {
    let world = World::new("gone");
    let payload = vec![4u8; 64];
    world.interrupted_receive(17, "clip.mkv", &payload, 32);
    std::fs::remove_file(world.received("clip.mkv").1).unwrap();

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a vanished staged file is not a resume: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("staged"), "{reason}");
    assert_eq!(world.row(17).durable_offset, 0, "and no stale number survives in the row");
}

#[test]
fn a_sender_row_is_offered_again_only_while_its_source_still_matches() {
    let world = World::new("source-ok");
    let payload = vec![2u8; 64];
    world.interrupted_receive(18, "clip.mkv", &payload, 32);
    world
        .store
        .put_transfer(
            &TransferRecord {
                stream_id: 19,
                peer_id: "peer-a".into(),
                name: "clip.mkv".into(),
                size: 64,
                received: 32,
                file_sha256: sha(&payload),
                direction: "sent".into(),
                status: store::STATUS_INTERRUPTED.into(),
                generation: 1,
                chunk_size: 8,
                dest_path: "content://doc/clip.mkv".into(),
                durable_offset: 32,
                prefix_sha256: sha(&payload[..32]),
                source_ref: world.received("clip.mkv").0.to_string_lossy().into_owned(),
                source_identity: "{\"size\":64}".into(),
                created_at: 1_000,
                updated_at: 1_000,
                ..Default::default()
            },
            1_000,
        )
        .unwrap();

    let outcomes = world.run(5_000);
    let resumable = outcomes
        .iter()
        .find(|o| matches!(o, Recovered::Resumable { stream_id: 19, .. }))
        .unwrap_or_else(|| panic!("an unexamined source is still the sender's own: {outcomes:?}"));
    match resumable {
        Recovered::Resumable { offset, .. } => assert_eq!(*offset, 32, "resume where this side proved it got to"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_changed_source_is_refused_with_the_reason_a_user_can_act_on() {
    let world = World::new("source-changed");
    let payload = vec![2u8; 64];
    world.interrupted_receive(20, "clip.mkv", &payload, 32);
    world
        .store
        .put_transfer(
            &TransferRecord {
                stream_id: 21,
                peer_id: "peer-a".into(),
                name: "clip.mkv".into(),
                size: 64,
                received: 32,
                file_sha256: sha(&payload),
                direction: "sent".into(),
                status: store::STATUS_INTERRUPTED.into(),
                generation: 1,
                chunk_size: 8,
                dest_path: "/remote/clip.mkv".into(),
                durable_offset: 32,
                prefix_sha256: sha(&payload[..32]),
                source_ref: "/docs/clip.mkv".into(),
                source_identity: "{\"size\":64}".into(),
                created_at: 1_000,
                updated_at: 1_000,
                ..Default::default()
            },
            1_000,
        )
        .unwrap();

    let outcomes = restore::run(&world.store, 5_000, &Refused("the source file changed".into()))
        .unwrap()
        .outcomes;
    let settled = outcomes
        .iter()
        .find(|o| matches!(o, Recovered::Settled { stream_id: 21, .. }))
        .unwrap_or_else(|| panic!("a source that no longer matches cannot be resumed: {outcomes:?}"));
    match settled {
        Recovered::Settled { status, reason, .. } => {
            assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
            assert_eq!(reason, "the source file changed", "the reason is shown as written");
        }
        other => panic!("{other:?}"),
    }
    assert!(
        world.received("clip.mkv").1.exists(),
        "refusing the sender's source must not touch the other row's staged bytes"
    );
}

#[test]
fn an_edited_row_cannot_point_recovery_at_another_directory() {
    // A row is data, not authorisation. Rewriting `part_path` to name some other file must
    // not make startup read, cut, or delete anything outside that row's own destination.
    let world = World::new("traversal");
    let payload = vec![1u8; 64];
    world.interrupted_receive(22, "clip.mkv", &payload, 32);
    let outside = world.dir.path().join("other").join("someone-elses.mkv.part");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, &payload).unwrap();
    let mut row = world.row(22);
    row.part_path = outside.to_string_lossy().into_owned();
    world.store.put_transfer(&row, 1_000).unwrap();

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a row that does not describe our own staging is not recoverable: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("staged file"), "{reason}");
    assert!(
        Path::new(&outside).exists(),
        "and the file it tried to name is left exactly where it was"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), payload);
}

#[test]
fn a_destination_folder_that_no_longer_exists_is_reported_not_recreated() {
    let world = World::new("nodir");
    let payload = vec![7u8; 64];
    world.interrupted_receive(23, "clip.mkv", &payload, 32);
    let moved = world.dir.path().join("moved-away");
    std::fs::create_dir_all(&moved).unwrap();
    std::fs::write(moved.join("clip.mkv.part"), &payload[..48]).unwrap();
    let mut row = world.row(23);
    row.dest_path = moved.join("clip.mkv").to_string_lossy().into_owned();
    row.part_path = moved.join("clip.mkv.part").to_string_lossy().into_owned();
    world.store.put_transfer(&row, 1_000).unwrap();
    // The user moved the folder away while the app was closed.
    std::fs::remove_dir_all(&moved).unwrap();

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a folder that is gone is not a resume: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("folder"), "{reason}");
    assert!(
        !moved.exists(),
        "recovery reports a missing destination, it does not build one somewhere else"
    );
    assert!(
        world.received("clip.mkv").1.exists(),
        "and the file the row used to point at is left for the user to find"
    );
}

// ---------------------------------------------------------------- the completing row
//
// Publication is the commit point, and the gap this covers is the one a user sees as
// "did I get the file or not": verified, promised, and not yet renamed. Four states, one
// answer each, and no branch deletes or overwrites a destination.

#[test]
fn a_row_left_receiving_by_a_killed_process_is_reconciled_like_any_other() {
    // The application was killed while bytes were arriving, so the last thing this row said
    // was `receiving`. That is the state a restart most often finds, and it is exactly as
    // recoverable as a paused one: the checkpoint walk decides, not the status word.
    let world = World::new("left-receiving");
    let payload = vec![9u8; 64];
    world.staged_row(31, "clip.mkv", &payload, 32, 48, &[8, 16, 24, 32]);
    let mut row = world.row(31);
    row.status = store::STATUS_RECEIVING.into();
    world.store.put_transfer(&row, 1_000).unwrap();

    let outcomes = world.run(5_000);
    let Recovered::Resumable { offset, .. } = &outcomes[0] else {
        panic!("a partial with checkpoints behind it is resumable: {outcomes:?}");
    };
    assert_eq!(*offset, 32, "the newest checkpoint the disk still reproduces");
    let (_, part) = world.received("clip.mkv");
    assert_eq!(std::fs::read(&part).unwrap().len(), 32);
    assert_eq!(world.row(31).status, store::STATUS_INTERRUPTED);
}

#[test]
fn a_partial_belonging_to_a_live_receive_is_never_swept() {
    // Two rows, one path: the cancelled row's own `part_path` is the file the receiving row
    // is writing. Protection is what stops a cleanup from deleting bytes mid-transfer, so
    // `receiving` has to be one of the states that protects a partial.
    let world = World::new("live-part");
    let payload = vec![7u8; 64];
    let (dest, part) = world.received("clip.mkv");
    std::fs::write(&part, &payload[..16]).unwrap();
    world
        .store
        .put_transfer(
            &TransferRecord {
                stream_id: 70,
                peer_id: "peer-a".into(),
                name: "clip.mkv".into(),
                size: 64,
                received: 16,
                file_sha256: sha(&payload),
                direction: "received".into(),
                status: store::STATUS_RECEIVING.into(),
                chunk_size: 8,
                part_path: part.to_string_lossy().into_owned(),
                dest_path: dest.to_string_lossy().into_owned(),
                ..Default::default()
            },
            1_000,
        )
        .unwrap();
    let (_, stale) = world.row_in(71, "clip.mkv", store::STATUS_CANCELLED, Some(b"half"), None, 2_000);
    assert_eq!(stale, part, "the two rows name the same path");

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert!(sweep.deleted.is_empty(), "{:?}", sweep.deleted);
    assert_eq!(sweep.refused.len(), 1, "{:?}", sweep.refused);
    assert!(part.exists(), "and a transfer in flight still has its bytes");
}

#[test]
fn a_row_left_completing_is_republished_from_the_bytes_it_proved() {
    let world = World::new("republish");
    let payload = vec![3u8; 64];
    world.completing(24, "clip.mkv", &payload, Some(&payload), None);

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, .. } = &outcomes[0] else {
        panic!("a complete, verified part is delivered, not resumed: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_COMPLETED);
    let (dest, part) = world.received("clip.mkv");
    assert_eq!(std::fs::read(&dest).unwrap(), payload, "the user has the file");
    assert!(!part.exists(), "and the staged name is gone, so nothing looks half-finished");
    let row = world.row(24);
    assert_eq!(row.completed_at, 5_000, "a completion is stamped once, at the rename");
    assert_eq!(row.durable_offset, 64);
}

#[test]
fn a_published_file_is_never_mistaken_for_an_incomplete_transfer() {
    let world = World::new("published");
    let payload = vec![4u8; 64];
    // Died after the rename, before the last commit: the destination is there and hashes
    // to what the transfer declared, and the part is already gone.
    world.completing(25, "clip.mkv", &payload, None, Some(&payload));

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, .. } = &outcomes[0] else {
        panic!("a file that verifies at its destination is completed: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_COMPLETED);
    assert_eq!(outcomes.iter().filter(|o| matches!(o, Recovered::Resumable { .. })).count(), 0,
        "and no resume is ever offered for a delivered transfer");
    let (dest, _) = world.received("clip.mkv");
    assert_eq!(std::fs::read(&dest).unwrap(), payload, "the file is not rewritten to say so");
    assert_eq!(world.row(25).completed_at, 5_000);

    // A third pass over a completed row has nothing left to do.
    let third = world.run(6_000);
    assert!(third.is_empty(), "completed is terminal: {:?}", third);
}

#[test]
fn a_destination_that_belongs_to_somebody_else_is_left_exactly_as_it_is() {
    let world = World::new("foreign");
    let payload = vec![5u8; 64];
    let other = vec![9u8; 64];
    world.completing(26, "clip.mkv", &payload, Some(&payload), Some(&other));

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("a name this transfer does not own must stop the pass: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("name"), "{reason}");
    let (dest, part) = world.received("clip.mkv");
    assert_eq!(std::fs::read(&dest).unwrap(), other, "somebody else's file is untouched");
    assert!(part.exists(), "and the partial this row owns is kept for the user to decide");
}

#[test]
fn a_completing_row_whose_part_is_short_falls_back_to_the_resume_the_disk_proves() {
    let world = World::new("short-completing");
    let payload = vec![6u8; 64];
    // The row says "verified", the disk says otherwise. The honest answer is the newest
    // checkpoint that still verifies, which is a resume - not a publication and not a lie.
    world.completing(27, "clip.mkv", &payload, Some(&payload[..48]), None);
    world
        .store
        .record_checkpoint(27, "peer-a", 32, &sha(&payload[..32]), 1, 32)
        .unwrap();

    let outcomes = world.run(5_000);
    assert_eq!(
        outcomes,
        vec![Recovered::Resumable {
            stream_id: 27,
            peer_id: "peer-a".into(),
            offset: 32,
            prefix_sha256: sha(&payload[..32]),
            truncated: true,
        }],
        "a completing row with an unfinished part is an interrupted one"
    );
    assert!(!world.received("clip.mkv").0.exists(), "nothing was published");
}

#[test]
fn a_completing_row_with_neither_file_nor_part_asks_for_a_new_transfer() {
    let world = World::new("nothing");
    let payload = vec![8u8; 64];
    world.completing(28, "clip.mkv", &payload, None, None);

    let outcomes = world.run(5_000);
    let Recovered::Settled { status, reason, .. } = &outcomes[0] else {
        panic!("nothing on disk is not a delivery: {outcomes:?}");
    };
    assert_eq!(status, store::STATUS_RECOVERY_REQUIRED);
    assert!(reason.contains("staged"), "{reason}");
    assert!(!world.received("clip.mkv").0.exists(), "and no file is conjured anywhere");
}

fn set_modified(path: &Path, seconds: u64) {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(
        std::fs::FileTimes::new()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)),
    )
    .unwrap();
}

// ---------------------------------------------------------------- the sweep
//
// Deletion is the part of recovery that cannot be undone, so it needs all four of
// §9's conditions at once, and refuses without them. These cases are on real files with
// real modification times, because "older than the window" is a fact about the disk.

#[test]
fn a_cancelled_or_failed_rows_partial_is_removed_and_said_out_loud() {
    let world = World::new("cancelled");
    let (_, cancelled) = world.row_in(40, "gone.bin", store::STATUS_CANCELLED, Some(&[1u8; 16]), None, 1_000);
    let (_, failed) = world.row_in(41, "broke.bin", store::STATUS_FAILED, Some(&[2u8; 16]), None, 1_000);

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert!(!cancelled.exists() && !failed.exists(), "both partials are this sweep's to take");
    let reasons: Vec<String> = sweep.deleted.iter().map(|(why, _)| why.clone()).collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons.iter().all(|r| r.contains("cancelled") || r.contains("failed")), "{reasons:?}");
}

#[test]
fn a_partial_a_deliberate_resume_still_needs_is_never_swept() {
    let world = World::new("keep");
    let (_, paused) = world.row_in(42, "held.bin", store::STATUS_PAUSED, Some(&[3u8; 16]), None, 1_000);
    let (_, interrupted) =
        world.row_in(43, "cut.bin", store::STATUS_INTERRUPTED, Some(&[4u8; 16]), None, 1_000);
    let (_, recovering) =
        world.row_in(44, "busy.bin", store::STATUS_RECOVERING, Some(&[5u8; 16]), None, 1_000);

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    for path in [&paused, &interrupted, &recovering] {
        assert!(path.exists(), "{path:?} is a live transfer's bytes, not litter");
    }
    assert!(sweep.deleted.is_empty(), "{:?}", sweep.deleted);
}

#[test]
fn a_recoverable_row_older_than_the_window_asks_for_a_new_transfer_and_its_bytes_go() {
    let world = World::new("aged");
    let month = 30 * 24 * 60 * 60;
    let (_, part) = world.row_in(45, "stale.bin", store::STATUS_INTERRUPTED, Some(&[6u8; 16]), None, 1_000);

    // Nothing at all happens before the window closes.
    let before = restore::sweep(&world.store, &[], month / 2, &Retention::default()).unwrap();
    assert!(before.deleted.is_empty() && part.exists(), "{before:?}");

    let after = restore::sweep(&world.store, &[], month * 2, &Retention::default()).unwrap();
    assert!(!part.exists(), "the window closed, so the partial goes with it");
    assert_eq!(after.expired, vec![45], "and the row says why on its own terms");
    assert_eq!(world.row(45).status, store::STATUS_RECOVERY_REQUIRED);
    assert!(world.row(45).reason.contains("30 days"), "{}", world.row(45).reason);
}

#[test]
fn a_published_file_survives_whenever_its_history_row_is_pruned() {
    let world = World::new("published");
    let payload = vec![7u8; 64];
    let year = 365 * 24 * 60 * 60;
    let (dest, _) = world.completed(46, "keep.bin", &payload, 1_000);

    let sweep = restore::sweep(&world.store, &[], year, &Retention::default()).unwrap();
    assert_eq!(sweep.pruned, vec![46], "the history row ages out");
    assert!(dest.exists(), "the file never does - deleting it is not this sweep's to do");
    assert!(sweep.deleted.is_empty(), "{:?}", sweep.deleted);
    assert!(
        world.store.get_transfer(46, "peer-a").unwrap().is_none(),
        "the row aged out of history, and only the row"
    );
}

#[test]
fn an_orphan_part_is_logged_while_young_and_removed_once_it_is_old() {
    let world = World::new("orphan");
    let root = world.dir.path().join("received");
    let orphan = root.join("no-row-here.bin.part");
    std::fs::write(&orphan, b"half a file somebody left").unwrap();
    set_modified(&orphan, 1_000);

    let first = restore::sweep(&world.store, std::slice::from_ref(&root), 100_000, &Retention::default()).unwrap();
    assert!(orphan.exists(), "a name ending in `.part` is not a reason to delete");
    assert_eq!(first.orphans, vec![orphan.clone()], "but it is a reason to say something: {:?}", first.orphans);

    let week = 7 * 24 * 60 * 60;
    let later = restore::sweep(&world.store, &[root], week * 2, &Retention::default()).unwrap();
    assert!(!orphan.exists(), "older than the window, and still belonging to no row: it goes");
    assert!(later.deleted.iter().any(|(_, path)| path == &orphan), "{:?}", later.deleted);
}

#[test]
fn nothing_outside_a_staging_root_is_touched_at_all() {
    // The desktop app receives into whichever folder the user chose, so it passes no root:
    // the sweep then works only from what rows say, and never from a directory scan.
    let world = World::new("noroot");
    let elsewhere = world.dir.path().join("documents").join("somebody.bin.part");
    std::fs::create_dir_all(elsewhere.parent().unwrap()).unwrap();
    std::fs::write(&elsewhere, b"not yours").unwrap();
    set_modified(&elsewhere, 1_000);

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert!(sweep.deleted.is_empty() && sweep.orphans.is_empty(), "{sweep:?}");
    assert!(elsewhere.exists());
}

#[test]
fn a_row_pointing_its_partial_at_another_directory_is_refused_not_deleted() {
    let world = World::new("refuse");
    let outside = world.dir.path().join("somewhere-else").join("clip.mkv.part");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, b"someone elses bytes").unwrap();
    let (_, _) = world.row_in(47, "clip.mkv", store::STATUS_CANCELLED, Some(b"ours"), None, 1_000);
    let mut row = world.row(47);
    row.part_path = outside.to_string_lossy().into_owned();
    world.store.put_transfer(&row, 1_000).unwrap();

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert!(sweep.deleted.is_empty(), "{:?}", sweep.deleted);
    assert_eq!(sweep.refused.len(), 1, "and the refusal is a logged fact: {:?}", sweep.refused);
    assert!(outside.exists(), "a modified row does not authorise arbitrary deletion");
}

#[test]
fn a_partial_that_is_another_rows_published_destination_is_left_alone() {
    let world = World::new("collide");
    // Two transfers the same user gave near-identical names to: the older one's
    // *destination* is literally `clip.mkv.part`, which is also the newer one's staging
    // name.
    let published = world.received("clip.mkv.part").0;
    world
        .store
        .put_transfer(
            &TransferRecord {
                stream_id: 48,
                peer_id: "peer-a".into(),
                name: "clip.mkv.part".into(),
                size: 14,
                received: 14,
                file_sha256: sha(b"a delivered file"),
                direction: "received".into(),
                status: store::STATUS_COMPLETED.into(),
                chunk_size: 8,
                dest_path: published.to_string_lossy().into_owned(),
                part_path: world.received("clip.mkv.part").1.to_string_lossy().into_owned(),
                durable_offset: 14,
                prefix_sha256: sha(b"a delivered file"),
                created_at: 1_000,
                completed_at: 1_000,
                updated_at: 1_000,
                ..Default::default()
            },
            1_000,
        )
        .unwrap();
    let (_, newer) = world.row_in(49, "clip.mkv", store::STATUS_CANCELLED, Some(b"half"), None, 2_000);
    assert_eq!(newer, published, "the two names do collide in this test");
    // The delivered file is what occupies that path now, so the sweep has to leave it.
    std::fs::write(&published, b"a delivered file").unwrap();

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert!(sweep.deleted.is_empty(), "{:?}", sweep.deleted);
    assert!(published.exists() && std::fs::read(&published).unwrap() == b"a delivered file");
    assert_eq!(sweep.refused.len(), 1, "{:?}", sweep.refused);
}

#[test]
fn the_sweep_twice_deletes_nothing_twice() {
    let world = World::new("twice");
    world.row_in(50, "a.bin", store::STATUS_CANCELLED, Some(&[1u8; 8]), None, 1_000);
    world.row_in(51, "b.bin", store::STATUS_FAILED, Some(&[2u8; 8]), None, 1_000);

    let first = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    let second = restore::sweep(&world.store, &[], 100_001, &Retention::default()).unwrap();
    assert_eq!(first.deleted.len(), 2, "{:?}", first.deleted);
    assert!(second.deleted.is_empty(), "{:?}", second.deleted);
    assert!(second.failed.is_empty() && second.refused.is_empty(), "{second:?}");
}

#[test]
fn a_delete_that_cannot_happen_is_reported_and_the_row_is_left_for_the_next_pass() {
    let world = World::new("failure");
    let (_, part) = world.row_in(52, "stuck.bin", store::STATUS_CANCELLED, Some(&[1u8; 8]), None, 1_000);
    // A directory where a file was expected: an external change that makes removal fail,
    // which is exactly the case a sweep must not pretend succeeded.
    std::fs::remove_file(&part).unwrap();
    std::fs::create_dir_all(&part).unwrap();

    let sweep = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert_eq!(sweep.failed.len(), 1, "{sweep:?}");
    assert!(sweep.deleted.is_empty());
    assert_eq!(
        world.row(52).status,
        store::STATUS_CANCELLED,
        "a row whose bytes could not be taken is not rewritten as if they had been"
    );
}

#[test]
fn a_sweep_pass_is_bounded_so_startup_never_waits_on_a_big_delete() {
    let world = World::new("batch");
    for n in 0..2 * Retention::default().batch {
        let stream = 60 + n as u64;
        let name = format!("f{stream}.bin");
        world.row_in(stream, &name, store::STATUS_CANCELLED, Some(&[1u8; 8]), None, 1_000);
    }
    let first = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert_eq!(
        first.deleted.len(),
        Retention::default().batch as usize,
        "one pass does one batch, however much is waiting"
    );
    let second = restore::sweep(&world.store, &[], 100_000, &Retention::default()).unwrap();
    assert_eq!(second.deleted.len(), Retention::default().batch as usize);
}

#[test]
fn retention_defaults_are_the_documented_ones_on_both_platforms() {
    let policy = Retention::default();
    assert_eq!(policy.history_seconds, 30 * 24 * 60 * 60, "completed history: 30 days");
    assert_eq!(policy.discardable_seconds, 7 * 24 * 60 * 60, "cancelled and failed: 7 days");
    assert_eq!(policy.recoverable_seconds, 30 * 24 * 60 * 60, "recoverable: 30 days, then a new transfer");
    assert_eq!(policy.orphan_seconds, 7 * 24 * 60 * 60, "orphan partials: 7 days");
    assert_eq!(policy.batch, 50, "and 50 rows at a time");
}

#[test]
fn completed_rows_are_history_and_never_offered_for_recovery() {
    let world = World::new("history-only");
    let payload = vec![1u8; 64];
    let (dest, part) = world.received("done.mkv");
    std::fs::write(&dest, &payload).unwrap();
    world
        .store
        .put_transfer(
            &TransferRecord {
                stream_id: 29,
                peer_id: "peer-a".into(),
                name: "done.mkv".into(),
                size: 64,
                received: 64,
                file_sha256: sha(&payload),
                direction: "received".into(),
                status: store::STATUS_COMPLETED.into(),
                chunk_size: 8,
                part_path: part.to_string_lossy().into_owned(),
                dest_path: dest.to_string_lossy().into_owned(),
                durable_offset: 64,
                prefix_sha256: sha(&payload),
                created_at: 1_000,
                completed_at: 1_500,
                updated_at: 1_500,
                ..Default::default()
            },
            1_500,
        )
        .unwrap();

    assert!(world.run(5_000).is_empty(), "a completed row is read, not re-decided");
    assert!(dest.exists() && !part.exists(), "history does not touch the file");
    assert_eq!(world.row(29).completed_at, 1_500, "or its timestamps");
}

#[test]
fn a_proven_resume_becomes_the_parked_record_the_receiver_validates_against() {
    let world = World::new("parkable");
    let payload = vec![5u8; 64];
    world.interrupted_receive(41, "clip.mkv", &payload, 32);
    let outcomes = world.run(5_000);
    let Recovered::Resumable { offset, prefix_sha256, .. } = &outcomes[0] else {
        panic!("expected the interrupted row to come back resumable, got {outcomes:?}");
    };
    let parked = restore::parkable(&world.row(41), *offset, prefix_sha256)
        .expect("a restart that proved bytes has to be able to offer them to a resume");
    assert_eq!(parked.stream_id, 41);
    assert_eq!(parked.written, 32, "the record carries this pass's proof, not the row's number");
    assert_eq!(parked.prefix_sha256, sha(&payload[..32]));
    assert_eq!(parked.name, "clip.mkv");
    assert_eq!(parked.size, 64);
    assert_eq!(parked.chunk_size, 8);
    assert_eq!(parked.generation, 1);
    assert_eq!(parked.file_sha256, sha(&payload));
    assert_eq!(parked.part_path, world.received("clip.mkv").1);

    // Two shapes park nothing: a proof of zero bytes is a fresh transfer, and a row whose
    // staged file is gone has no bytes for anybody to append to.
    assert_eq!(restore::parkable(&world.row(41), 0, prefix_sha256), None, "zero is not a resume");
    let no_part = TransferRecord { part_path: String::new(), ..world.row(41) };
    assert!(
        restore::parkable(&no_part, 32, prefix_sha256).is_none(),
        "a row with no partial behind it is not a partial anybody can continue"
    );
}
