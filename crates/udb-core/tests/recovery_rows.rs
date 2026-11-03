//! The rows recovery reads. Tested as behaviour, because every rule here is a promise
//! about what a second process, a repeated startup or a lost race must not be able to do.

use rusqlite::Connection;
use udb_core::store::{Store, TransferRecord};

fn store(dir: &tempfile::TempDir) -> Store {
    Store::open(dir.path().join("udb.sqlite")).unwrap()
}

fn row(stream_id: u64, status: &str) -> TransferRecord {
    TransferRecord {
        stream_id,
        peer_id: "peer-a".into(),
        name: "clip.mkv".into(),
        size: 40_000_000,
        received: 12_000_000,
        file_sha256: "a".repeat(64),
        direction: "received".into(),
        status: status.into(),
        ..Default::default()
    }
}

#[test]
fn a_recovery_row_round_trips_every_field_recovery_reads() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    let mut record = row(55, "interrupted");
    record.generation = 3;
    record.chunk_size = 65_536;
    record.part_path = "/tmp/clip.mkv.part".into();
    record.dest_path = "/tmp/clip.mkv".into();
    record.durable_offset = 8_388_608;
    record.prefix_sha256 = "b".repeat(64);
    record.source_ref = "content://document/9".into();
    record.source_identity = "{\"size\":40000000}".into();
    record.protocol_version = 1;
    record.reason = "the session ended".into();
    store.put_transfer(&record, 1_700).unwrap();

    let back = store
        .get_transfer(55, "peer-a")
        .unwrap()
        .expect("the row is there");
    assert_eq!(back.generation, 3);
    assert_eq!(back.chunk_size, 65_536);
    assert_eq!(back.part_path, "/tmp/clip.mkv.part");
    assert_eq!(back.dest_path, "/tmp/clip.mkv");
    assert_eq!(back.durable_offset, 8_388_608);
    assert_eq!(back.prefix_sha256, "b".repeat(64));
    assert_eq!(back.source_ref, "content://document/9");
    assert_eq!(back.source_identity, "{\"size\":40000000}");
    assert_eq!(back.protocol_version, 1);
    assert_eq!(back.reason, "the session ended");
    assert_eq!(back.status, "interrupted");
    assert_eq!(back.updated_at, 1_700);
}

#[test]
fn a_second_write_updates_the_row_and_keeps_when_it_began() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    let mut first = row(60, "streaming");
    first.created_at = 1_000;
    store.put_transfer(&first, 1_100).unwrap();

    let mut second = row(60, "interrupted");
    second.created_at = 9_999_999;
    store.put_transfer(&second, 2_000).unwrap();

    let back = store.get_transfer(60, "peer-a").unwrap().unwrap();
    assert_eq!(back.status, "interrupted", "the later write must win");
    assert_eq!(
        back.created_at, 1_000,
        "a restart re-writing the row must not invent a newer origin"
    );
    assert_eq!(store.list_transfers().unwrap().len(), 1, "one row per transfer");
}

#[test]
fn checkpoints_come_back_newest_first_for_the_walk_recovery_makes() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    store.put_transfer(&row(70, "streaming"), 1).unwrap();
    for (offset, generation) in [(1_000u64, 1i64), (2_000, 2), (3_000, 2)] {
        store
            .record_checkpoint(
                70,
                "peer-a",
                offset,
                &format!("{offset:0>64}"),
                generation,
                i64::try_from(offset).unwrap(),
            )
            .unwrap();
    }
    let found = store.checkpoints(70, "peer-a").unwrap();
    let offsets: Vec<u64> = found.iter().map(|c| c.offset).collect();
    assert_eq!(offsets, vec![3_000, 2_000, 1_000]);
    assert_eq!(found[0].prefix_sha256, format!("{:>064}", 3_000u64));
    assert_eq!(found[0].generation, 2);
}

#[test]
fn checkpoint_history_stays_bounded_so_a_long_transfer_cannot_grow_it_forever() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    store.put_transfer(&row(80, "streaming"), 1).unwrap();
    for index in 0..40u64 {
        store
            .record_checkpoint(80, "peer-a", index * 4_194_304, "x", 1, i64::try_from(index).unwrap())
            .unwrap();
    }
    let found = store.checkpoints(80, "peer-a").unwrap();
    assert!(
        found.len() <= MAX_CHECKPOINTS_KEPT,
        "kept {} checkpoints; recovery walks them one by one, so the walk must be bounded",
        found.len()
    );
    assert_eq!(found[0].offset, 39 * 4_194_304, "the newest must never be pruned");
}

#[test]
fn a_recovery_claim_is_won_by_exactly_one_caller() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    store.put_transfer(&row(90, "interrupted"), 1).unwrap();

    assert!(store.claim_for_recovery(90, "peer-a", 5).unwrap());
    assert!(
        !store.claim_for_recovery(90, "peer-a", 6).unwrap(),
        "a second recovery must not work on the same transfer at the same time"
    );
    let back = store.get_transfer(90, "peer-a").unwrap().unwrap();
    assert_eq!(back.status, "recovering");
    assert_eq!(back.updated_at, 5, "the loser must not move the row's stamp");
}

#[test]
fn a_finished_transfer_is_never_claimable() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    for (index, status) in [(101, "completed"), (102, "cancelled"), (103, "failed"), (104, "recovery_required")] {
        store.put_transfer(&row(index, status), 1).unwrap();
        assert!(
            !store.claim_for_recovery(index, "peer-a", 2).unwrap(),
            "a {status} row is terminal: offering it to recovery could resume a finished file"
        );
        assert_eq!(
            store.get_transfer(index, "peer-a").unwrap().unwrap().status,
            status,
            "a rejected claim must leave a terminal row exactly as it was"
        );
    }
    for (index, status) in [(110, "paused"), (111, "interrupted"), (112, "recovering")] {
        store.put_transfer(&row(index, status), 1).unwrap();
    }
    // A stale `recovering` row is the crashed-mid-recovery case and must be reclaimable,
    // or a device could never recover that transfer again without a manual edit.
    assert!(store.claim_for_recovery(112, "peer-a", STALE_AFTER + 1).unwrap());
}

#[test]
fn only_rows_that_can_honestly_be_resumed_are_listed_as_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    for (index, status) in [
        (120, "paused"),
        (121, "interrupted"),
        (122, "completed"),
        (123, "cancelled"),
        (124, "failed"),
        (125, "recovery_required"),
        (126, "streaming"),
    ] {
        store.put_transfer(&row(index, status), index.try_into().unwrap()).unwrap();
    }
    let found: Vec<u64> = store
        .recoverable()
        .unwrap()
        .iter()
        .map(|r| r.stream_id)
        .collect();
    assert_eq!(
        found,
        vec![121, 120],
        "recoverable is exactly paused plus interrupted, newest first"
    );
}

#[test]
fn history_is_read_as_a_bounded_page_never_the_whole_table() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    for index in 130..145u64 {
        store
            .put_transfer(&row(index, "completed"), index.try_into().unwrap())
            .unwrap();
    }
    let page = store.transfers_page(4, 0).unwrap();
    assert_eq!(
        page.iter().map(|r| r.stream_id).collect::<Vec<_>>(),
        vec![144, 143, 142, 141]
    );
    let next = store.transfers_page(4, 4).unwrap();
    assert_eq!(next[0].stream_id, 140, "the page after must continue, not repeat");
    assert_eq!(store.transfers_page(100, 0).unwrap().len(), 15, "bounded means optional");
}

#[test]
fn nothing_secret_is_stored_in_a_transfer_row() {
    // §11 of the mission: the row is a claim, and a claim that carried keys or pins
    // would turn a database read into an authorization.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    let store = Store::open(&path).unwrap();
    store.put_transfer(&row(150, "interrupted"), 1).unwrap();
    let conn = Connection::open(&path).unwrap();
    let text: String = conn
        .query_row(
            "SELECT group_concat(name || '=' || typeof(type), ',') FROM pragma_table_info('transfers')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    for forbidden in ["key", "pin", "secret", "token", "cert"] {
        assert!(
            !text.to_lowercase().contains(forbidden),
            "the transfers table carries a column that names {forbidden}: {text}"
        );
    }
}

const MAX_CHECKPOINTS_KEPT: usize = 8;
const STALE_AFTER: i64 = 300;

#[test]
fn a_stale_writer_cannot_uncommit_a_durable_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    let mut ahead = row(160, "streaming");
    ahead.durable_offset = 8_000_000;
    ahead.prefix_sha256 = "b".repeat(64);
    ahead.generation = 4;
    store.put_transfer(&ahead, 10).unwrap();

    // A writer that woke up late - a task from the run that just died, holding an older
    // view - must not be able to move what recovery was already promised. The digest has
    // to travel with the offset it describes, so one winning value moves both.
    let mut behind = row(160, "interrupted");
    behind.durable_offset = 4_000_000;
    behind.prefix_sha256 = "c".repeat(64);
    behind.generation = 2;
    store.put_transfer(&behind, 11).unwrap();

    let back = store.get_transfer(160, "peer-a").unwrap().unwrap();
    assert_eq!(back.durable_offset, 8_000_000, "a durable offset never moves back");
    assert_eq!(back.prefix_sha256, "b".repeat(64), "the digest stays the one that matches it");
    assert_eq!(back.generation, 4, "an epoch already opened is never lowered");
    assert_eq!(back.status, "interrupted", "status is still the latest word");
}




