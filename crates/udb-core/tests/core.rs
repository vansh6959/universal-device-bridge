use udb_core::identity::{DeviceId, KeyPair};
use udb_core::store::{DeviceRecord, PairingAudit, Store, TransferRecord, TrustStatus};

#[test]
fn sign_and_verify() {
    let kp = KeyPair::generate();
    let msg = b"bridge handshake";
    let sig = kp.sign(msg);
    assert!(KeyPair::verify(&kp.public_key(), &sig, msg).is_ok());
    assert!(KeyPair::verify(&kp.public_key(), &sig, b"tampered").is_err());
}

#[test]
fn seed_is_deterministic_id() {
    let seed = [7u8; 32];
    let a = KeyPair::from_seed(seed).unwrap();
    let b = KeyPair::from_seed(seed).unwrap();
    assert_eq!(a.device_id(), b.device_id());
    assert_eq!(a.device_id(), DeviceId::from_public_key(&a.public_key()));
}

fn device(id: &str, name: &str, pk: Vec<u8>) -> DeviceRecord {
    DeviceRecord::new(id.into(), name.into(), "android".into(), pk)
}

#[test]
fn store_devices_and_transfers() {
    let store = Store::in_memory().unwrap();
    let mut dev = device("abc", "Pixel", vec![1, 2, 3]);
    dev.capabilities = vec!["files".into(), "clipboard".into()];
    store.upsert_device(&dev).unwrap();
    let got = store.get_device("abc").unwrap();
    assert_eq!(got.name, "Pixel");
    assert_eq!(got.advertised_name, "Pixel");
    assert_eq!(got.capabilities, vec!["files", "clipboard"]);
    assert_eq!(got.trust_status, TrustStatus::Unpaired);
    assert!(!got.paired);
    assert_eq!(store.list_devices().unwrap().len(), 1);

    let t = TransferRecord {
        stream_id: 42,
        peer_id: "abc".into(),
        name: "photo.jpg".into(),
        size: 1000,
        received: 640,
        file_sha256: "deadbeef".into(),
        direction: "in".into(),
        status: "resuming".into(),
        ..Default::default()
    };
    store.put_transfer(&t, 11).unwrap();
    let listed = store.list_transfers().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].received, 640);

    store.remove_device("abc").unwrap();
    assert!(store.get_device("abc").is_err());
}

#[test]
fn migration_reaches_version_four() {
    let store = Store::in_memory().unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
}

/// A database written by the Phase 0 schema must open, migrate in place, and
/// keep its rows.
#[test]
fn migrates_a_version_one_database_without_losing_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.sqlite");

    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
             INSERT INTO schema_version(version) VALUES (1);
             CREATE TABLE devices (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, platform TEXT NOT NULL,
                public_key BLOB NOT NULL, paired INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL DEFAULT 0,
                capabilities TEXT NOT NULL DEFAULT '[]');
             INSERT INTO devices (id,name,platform,public_key,paired,last_seen,capabilities)
                VALUES ('legacy','Old Pixel','android',X'09',1,55,'[\"files\"]');
             CREATE TABLE transfers (
                stream_id INTEGER NOT NULL, peer_id TEXT NOT NULL, name TEXT NOT NULL,
                size INTEGER NOT NULL, received INTEGER NOT NULL DEFAULT 0,
                file_sha256 TEXT NOT NULL, direction TEXT NOT NULL, status TEXT NOT NULL,
                updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (stream_id, peer_id));",
        )
        .unwrap();
    }

    let store = Store::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    let got = store.get_device("legacy").unwrap();
    assert_eq!(got.name, "Old Pixel");
    assert_eq!(got.last_seen, 55);
    assert_eq!(got.capabilities, vec!["files"]);
    // The legacy `paired` flag is preserved, so trust survives the upgrade.
    assert_eq!(got.trust_status, TrustStatus::Unpaired);
    assert!(got.paired);
    // Reopening must not re-run or double-apply migration 2.
    drop(store);
    let again = Store::open(&path).unwrap();
    assert_eq!(again.schema_version().unwrap(), 4);
    assert_eq!(again.list_devices().unwrap().len(), 1);
}

#[test]
fn trust_state_governs_the_pin_and_reconnect_material() {
    let store = Store::in_memory().unwrap();
    let mut dev = device("dev-1", "Pixel 7", vec![10, 11, 12]);
    dev.ca_cert = Some(vec![0xAA, 0xBB]);
    dev.pin_sha256 = Some("aabb".into());
    dev.trust_status = TrustStatus::Trusted;
    dev.paired = true;
    dev.protocol_version = 1;
    dev.last_endpoint = Some("192.168.1.5:53120".into());
    store.upsert_device(&dev).unwrap();

    assert_eq!(store.list_trusted().unwrap().len(), 1);
    assert_eq!(store.pinned_ca_certs().unwrap(), vec![vec![0xAA, 0xBB]]);

    let got = store.get_device("dev-1").unwrap();
    assert!(got.paired);
    assert_eq!(got.pin_sha256.as_deref(), Some("aabb"));

    // Revoking trust removes every credential that would let the device
    // reconnect as trusted, while keeping the row for history.
    store.revoke_device("dev-1", 900).unwrap();
    let after = store.get_device("dev-1").unwrap();
    assert_eq!(after.trust_status, TrustStatus::Revoked);
    assert!(!after.paired);
    assert!(after.ca_cert.is_none());
    assert!(after.pin_sha256.is_none());
    assert!(after.last_endpoint.is_none());
    assert_eq!(store.pinned_ca_certs().unwrap().len(), 0);
    assert_eq!(store.list_trusted().unwrap().len(), 0);

    // Forgetting deletes it outright.
    store.remove_device("dev-1").unwrap();
    assert!(store.get_device("dev-1").is_err());
}

#[test]
fn set_trust_records_first_paired_once_and_mirrors_paired() {
    let store = Store::in_memory().unwrap();
    store.upsert_device(&device("d", "Phone", vec![1])).unwrap();
    store.set_trust("d", TrustStatus::Pending, 100).unwrap();
    assert_eq!(
        store.get_device("d").unwrap().trust_status,
        TrustStatus::Pending
    );
    store.set_trust("d", TrustStatus::Trusted, 200).unwrap();
    let trusted = store.get_device("d").unwrap();
    assert_eq!(trusted.first_paired_at, 200);
    assert!(trusted.paired);
    store.set_trust("d", TrustStatus::Trusted, 300).unwrap();
    assert_eq!(
        store.get_device("d").unwrap().first_paired_at,
        200,
        "first_paired_at must not move on reconnect"
    );
    store.set_trust("d", TrustStatus::Revoked, 400).unwrap();
    let revoked = store.get_device("d").unwrap();
    assert!(!revoked.paired);
    assert!(matches!(store.set_trust("missing", TrustStatus::Trusted, 1), Err(udb_core::CoreError::NotFound(_))));
}

#[test]
fn rename_is_local_and_advertised_name_is_kept() {
    let store = Store::in_memory().unwrap();
    store.upsert_device(&device("d", "Phone", vec![1])).unwrap();
    store.rename_device("d", "Kitchen phone").unwrap();
    let got = store.get_device("d").unwrap();
    assert_eq!(got.name, "Kitchen phone");
    assert_eq!(got.advertised_name, "Phone");
    assert!(matches!(
        store.rename_device("nope", "x"),
        Err(udb_core::CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_identity_key_is_rejected() {
    let store = Store::in_memory().unwrap();
    store.upsert_device(&device("a", "One", vec![9, 9, 9])).unwrap();
    let dup = device("b", "Two", vec![9, 9, 9]);
    assert!(
        store.upsert_device(&dup).is_err(),
        "one Ed25519 identity must not be stored under two device ids"
    );
    let found = store
        .find_device_by_public_key(&[9, 9, 9])
        .unwrap()
        .expect("lookup by identity key");
    assert_eq!(found.id, "a");
    assert!(store.find_device_by_public_key(&[1, 1]).unwrap().is_none());
}

#[test]
fn touch_and_mark_connected_track_liveness_separately_from_trust() {
    let store = Store::in_memory().unwrap();
    store.upsert_device(&device("d", "Phone", vec![1])).unwrap();
    store.touch_device("d", 500, Some("10.0.0.5:1")).unwrap();
    let seen = store.get_device("d").unwrap();
    assert_eq!(seen.last_seen, 500);
    assert_eq!(seen.last_connected_at, 0, "discovery is not a connection");
    assert_eq!(seen.trust_status, TrustStatus::Unpaired, "discovery is not trust");

    store.mark_connected("d", 600, Some("10.0.0.6:1")).unwrap();
    let conn = store.get_device("d").unwrap();
    assert_eq!(conn.last_connected_at, 600);
    assert_eq!(conn.last_endpoint.as_deref(), Some("10.0.0.6:1"));
}

#[test]
fn pairing_audit_keeps_no_secret_material() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    {
        let store = Store::open(&path).unwrap();
        store
            .record_pairing(&PairingAudit {
                sid_hash: "9f86d081884c7d65".into(),
                peer_device_id: Some("dev-9".into()),
                outcome: "paired".into(),
                transcript_sha256: Some("aa".into()),
                created_at: 10,
            })
            .unwrap();
        store
            .record_pairing(&PairingAudit {
                sid_hash: "1234".into(),
                peer_device_id: None,
                outcome: "rejected".into(),
                transcript_sha256: None,
                created_at: 11,
            })
            .unwrap();
        let rows = store.list_pairing_audit(10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].outcome, "rejected", "newest first");
    }

    // The schema itself must have nowhere to put a pairing secret - and, since
    // migration 4, nowhere to put clipboard text either: the settings table holds
    // enum-like switches only, so the terms named here cover that table's content
    // words the same way the audit terms cover the pairing secret. `content` is in
    // this list because the longer terms do not cover the bare word, and a column
    // spelled `content` is precisely what an unguarded schema change would reach.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare("SELECT sql FROM sqlite_master WHERE type='table'")
        .unwrap();
    let all = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .flatten()
        .collect::<Vec<String>>()
        .join("\n")
        .to_lowercase();
    for forbidden in [
        "secret",
        "password",
        "private_key",
        "seed",
        "token",
        "content",
        "text_content",
        "clipboard_content",
        "payload",
    ] {
        assert!(
            !all.contains(forbidden),
            "schema must not contain a {forbidden} column"
        );
    }
    assert!(all.contains("pairing_audit"));
}

/// Migration 4 exists because the product had no way to remember a preference at
/// all: no settings table, no key/value store, nothing that survived a restart.
#[test]
fn settings_roundtrip_and_prefix_scoped_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("udb.sqlite")).unwrap();
    assert_eq!(4, store.schema_version().unwrap());

    assert_eq!(None, store.setting("clipboard_enabled").unwrap());
    store.set_setting("clipboard_enabled", "1", 1_700_000_000).unwrap();
    assert_eq!(Some("1".to_string()), store.setting("clipboard_enabled").unwrap());

    // A second write replaces rather than appends: a grant is one value per key.
    store.set_setting("clipboard_enabled", "0", 1_700_000_001).unwrap();
    assert_eq!(Some("0".to_string()), store.setting("clipboard_enabled").unwrap());

    for id in ["aa", "bb"] {
        store.set_setting(&format!("clipboard_sync:{id}"), "1", 1_700_000_002).unwrap();
    }
    assert_eq!(1, store.delete_settings_under("clipboard_sync:aa").unwrap());
    assert_eq!(None, store.setting("clipboard_sync:aa").unwrap());
    assert_eq!(Some("1".to_string()), store.setting("clipboard_sync:bb").unwrap());
    assert_eq!(
        Some("0".to_string()),
        store.setting("clipboard_enabled").unwrap(),
        "revoking one device must not touch the global switch"
    );
}

/// The privacy property M6 claims for the settings table is structural, not nominal.
///
/// A name ban only catches the names someone thought to forbid - `content` is caught only
/// once someone writes it down, and a column spelled `body` or `text` slips past every
/// list. So this reads the table SQLite actually built and asserts it is exactly the three
/// columns migration 4 was designed with, names and declared types together. Anything that
/// could hold clipboard text - a fourth column, a renamed one, a retyped one - has to
/// change this assertion first, and that is the seam the spec's property lives on.
#[test]
fn settings_table_holds_exactly_a_key_a_value_and_a_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("udb.sqlite");
    // One open is the whole migration: what is read back below is the schema that actually
    // reached the disk, not a copy of the statement text in a source file.
    drop(Store::open(&path).unwrap());

    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = conn.prepare("PRAGMA table_info(settings)").unwrap();
    let columns = stmt
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<(String, String)>>>()
        .unwrap();

    assert!(
        !columns.is_empty(),
        "PRAGMA table_info(settings) read nothing, so the settings table is not the one \
         migration 4 creates"
    );
    assert_eq!(
        vec![
            ("key".to_string(), "TEXT".to_string()),
            ("value".to_string(), "TEXT".to_string()),
            ("updated_at".to_string(), "INTEGER".to_string()),
        ],
        columns,
        "settings may hold only a key, its enum-like value and the time it was written: \
         any other column is a place clipboard text could land"
    );
}
