use udb_core::identity::{DeviceId, KeyPair};
use udb_core::store::{DeviceRecord, Store, TransferRecord};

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

#[test]
fn store_devices_and_transfers() {
    let store = Store::in_memory().unwrap();
    let dev = DeviceRecord {
        id: "abc".into(),
        name: "Pixel".into(),
        platform: "android".into(),
        public_key: vec![1, 2, 3],
        paired: true,
        last_seen: 10,
        capabilities: vec!["files".into(), "clipboard".into()],
    };
    store.upsert_device(&dev).unwrap();
    let got = store.get_device("abc").unwrap();
    assert_eq!(got.name, "Pixel");
    assert_eq!(got.capabilities, vec!["files", "clipboard"]);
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
    };
    store.put_transfer(&t, 11).unwrap();
    let listed = store.list_transfers().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].received, 640);

    store.remove_device("abc").unwrap();
    assert!(store.get_device("abc").is_err());
}
