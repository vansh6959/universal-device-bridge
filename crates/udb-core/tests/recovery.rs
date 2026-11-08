//! M5 recovery persistence, tested against the schema rather than against a wrapper.
//!
//! These tests deliberately reach past the `Store` API to SQLite's own introspection,
//! because the point of migration 3 is what the *file* looks like: a future build, or a
//! human with a database browser, has to be able to trust the columns. A test that only
//! exercised Rust setters would pass against a wrong schema.

use rusqlite::{params, Connection};
use std::path::Path;
use udb_core::store::{DeviceRecord, Store};

/// The v2 shape, written out here on purpose: this is what an existing installation
/// looks like before M5, and it must not be produced by the code under test.
const SETUP_V2: &str = r#"
CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
INSERT INTO schema_version(version) VALUES (1);
INSERT INTO schema_version(version) VALUES (2);
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    public_key BLOB NOT NULL,
    paired INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    capabilities TEXT NOT NULL DEFAULT '[]',
    advertised_name TEXT NOT NULL DEFAULT '',
    trust_status TEXT NOT NULL DEFAULT 'unpaired',
    ca_cert BLOB,
    pin_sha256 TEXT,
    first_paired_at INTEGER NOT NULL DEFAULT 0,
    last_connected_at INTEGER NOT NULL DEFAULT 0,
    protocol_version INTEGER NOT NULL DEFAULT 1,
    last_endpoint TEXT,
    pairing_metadata TEXT NOT NULL DEFAULT '{}',
    revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE transfers (
    stream_id INTEGER NOT NULL,
    peer_id TEXT NOT NULL,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    file_sha256 TEXT NOT NULL,
    direction TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (stream_id, peer_id)
);
CREATE TABLE pairing_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sid_hash TEXT NOT NULL,
    peer_device_id TEXT,
    outcome TEXT NOT NULL,
    transcript_sha256 TEXT,
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX devices_public_key ON devices(public_key);
"#;

fn columns(path: &Path, table: &str) -> Vec<String> {
    let conn = Connection::open(path).expect("open for introspection");
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("pragma");
    let names = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .expect("query")
        .filter_map(|r| r.ok())
        .collect();
    names
}

#[test]
fn migration_three_gives_the_transfer_row_what_recovery_has_to_reverify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    drop(Store::open(&path).unwrap());

    // Every one of these is a claim recovery reads off the disk and proves again; a
    // missing column would silently downgrade recovery to trusting the number.
    for column in [
        "generation",
        "chunk_size",
        "part_path",
        "dest_path",
        "durable_offset",
        "prefix_sha256",
        "source_ref",
        "source_identity",
        "protocol_version",
        "reason",
        "created_at",
        "completed_at",
        "cancelled_at",
    ] {
        assert!(
            columns(&path, "transfers").iter().any(|c| c == column),
            "transfers is missing the recovery column `{column}`"
        );
    }
    assert_eq!(
        Store::open(&path).unwrap().schema_version().unwrap(),
        4,
        "the newest migration did not record its version"
    );
}

#[test]
fn durable_checkpoints_are_rows_of_their_own_so_recovery_can_walk_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    drop(Store::open(&path).unwrap());

    let cols = columns(&path, "transfer_checkpoints");
    for column in ["stream_id", "peer_id", "offset", "prefix_sha256", "generation", "created_at"] {
        assert!(
            cols.iter().any(|c| c == column),
            "transfer_checkpoints is missing `{column}`: recovery could not re-hash to an \
             earlier offset and would have one chance only"
        );
    }
    // What recovery actually does is walk one transfer's checkpoints newest-first while
    // it re-hashes candidates, so the assertion is about that query's plan, not about an
    // index name: a sort in a temp B-tree would mean the walk is O(all checkpoints) per
    // candidate, and an unindexed scan would be discovered here rather than on a device.
    let conn = Connection::open(&path).unwrap();
    let plan: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN SELECT offset, prefix_sha256 FROM transfer_checkpoints
             WHERE stream_id = ?1 AND peer_id = ?2 ORDER BY offset DESC",
            params![1i64, "peer-a"],
            |r| r.get::<_, String>(3),
        )
        .unwrap();
    println!("checkpoint walk plan: {plan}");
    assert!(
        !plan.contains("TEMP B-TREE"),
        "the newest-first checkpoint walk sorts at read time: {plan}"
    );
    assert!(
        plan.contains("INDEX") || plan.contains("INTEGER PRIMARY KEY"),
        "the newest-first checkpoint walk scans the whole table: {plan}"
    );
}

#[test]
fn the_store_reports_the_durability_it_actually_got_not_the_one_it_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    let store = Store::open(&path).unwrap();

    // `synchronous` is per-connection, so no second connection can read it back: the
    // store has to say what it was given. WAL with synchronous=NORMAL can lose the last
    // committed transaction on power loss, and the checkpoint row *is* the promise that
    // recovery keeps, so NORMAL would make the truncation rule in §5 able to discard
    // bytes the peer was told were durable.
    let (journal, synchronous) = store.durability().unwrap();
    assert_eq!(journal.to_lowercase(), "wal");
    assert_eq!(synchronous.to_lowercase(), "full");
}

#[test]
fn an_existing_installation_opens_with_its_devices_and_history_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SETUP_V2).unwrap();
        conn.execute(
            "INSERT INTO devices (id,name,platform,public_key,trust_status,ca_cert,pin_sha256)
             VALUES ('peer-a','Pixel','android',X'78','trusted',X'01','pin-a')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transfers (stream_id,peer_id,name,size,received,file_sha256,direction,status,updated_at)
             VALUES (101,'peer-a','old.bin',10,5,'aa','received','completed',7)",
            [],
        )
        .unwrap();
    }

    let store = Store::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);

    let dev = store.get_device("peer-a").unwrap();
    assert_eq!(dev.name, "Pixel");
    assert_eq!(
        format!("{:?}", dev.trust_status),
        "Trusted",
        "a migration must never downgrade a trust decision"
    );

    let history = store.list_transfers().unwrap();
    assert_eq!(history.len(), 1, "an existing transfer history row was lost");
    assert_eq!(history[0].stream_id, 101);
    assert_eq!(history[0].name, "old.bin");
    assert_eq!(history[0].status, "completed");

    // The new columns came in with defaults, so the old row is readable rather than broken.
    let conn = Connection::open(&path).unwrap();
    let (durable, reason, generation): (i64, String, i64) = conn
        .query_row(
            "SELECT durable_offset, reason, generation FROM transfers WHERE stream_id = 101",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((durable, generation), (0, 0));
    assert_eq!(reason, "");
}

#[test]
fn the_store_asks_sqlite_for_a_durability_that_survives_a_hard_kill() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    let _store = Store::open(&path).unwrap();

    // WAL is a property of the file, so a fresh connection sees what the store actually
    // got - which is the only version of this worth recording. A checkpoint row that the
    // engine believes is durable but the disk never received would truncate good bytes
    // or resume from bytes that were never written.
    let journal = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
        .unwrap();
    assert_eq!(
        journal.to_lowercase(),
        "wal",
        "recovery correctness assumes a committed checkpoint survives an abrupt process kill"
    );
}

#[test]
fn a_wired_device_record_is_the_only_way_a_peer_can_stay_trusted() {
    // Guards the assumption recovery makes when it checks the peer: the devices table
    // shape M5 depends on is the one a v2 installation already had.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    let store = Store::open(&path).unwrap();
    let mut dev = DeviceRecord::new("peer-a".into(), "Pixel".into(), "android".into(), vec![9]);
    dev.trust_status = udb_core::store::TrustStatus::Trusted;
    store.upsert_device(&dev).unwrap();
    assert!(store.list_trusted().unwrap().iter().any(|d| d.id == "peer-a"));
    assert!(
        columns(&path, "devices").iter().any(|c| c == "trust_status"),
        "recovery has no way to check the peer is still trusted"
    );
}
