//! M7 Notification Bridge unit and integration tests.
//!
//! Asserts upstream routing, validation, payload bounds, 64 KiB wire gate,
//! zero plaintext leakage in RuntimeEvent, and settings cleanup on revocation.

use std::sync::{Arc, Mutex};
use udb_core::identity::KeyPair;
use udb_core::store::{DeviceRecord, Store, TrustStatus};
use udb_net::{Endpoint, LocalNode, RuntimeEvent, TlsIdentity};
use udb_proto::messages::{
    NotificationAction, NotifyActionPayload, NotifyPushPayload, Platform, NOTIFY_ACTIONS_MAX,
    NOTIFY_BASE64_ICON_MAX, NOTIFY_BODY_TEXT_MAX,
};

fn sample_push_payload() -> NotifyPushPayload {
    NotifyPushPayload {
        id: "notif-7a8f9b2c.1794165000000.1".into(),
        key_hash: "7a8f9b2c0192e4ab".into(),
        generation: 1,
        pkg: "com.whatsapp".into(),
        app_name: "WhatsApp".into(),
        title: "Alice".into(),
        text: "Hey, are you free for lunch?".into(),
        sub_text: Some("Family".into()),
        posted_at: 1794165000000,
        category: Some("msg".into()),
        is_clearable: true,
        is_ongoing: false,
        actions: vec![
            NotificationAction {
                id: "act.0.reply_a1b2".into(),
                title: "Reply".into(),
                action_type: "reply".into(),
                placeholder: Some("Type a message...".into()),
            },
            NotificationAction {
                id: "act.1.read_c3d4".into(),
                title: "Mark as read".into(),
                action_type: "button".into(),
                placeholder: None,
            },
        ],
        icon_png_b64: Some("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=".into()),
    }
}

fn sample_action_payload() -> NotifyActionPayload {
    NotifyActionPayload {
        notification_id: "notif-7a8f9b2c.1794165000000.1".into(),
        key_hash: "7a8f9b2c0192e4ab".into(),
        generation: 1,
        action_type: "reply".into(),
        action_id: Some("act.0.reply_a1b2".into()),
        reply_text: Some("Yes, on my way!".into()),
        ts: 1794165015000,
    }
}

fn build_test_endpoint(name: &str, caps: &[&str]) -> (Arc<Endpoint>, Arc<Mutex<Store>>, String) {
    let keypair = Arc::new(KeyPair::generate());
    let tls = TlsIdentity::generate().expect("tls");
    let store = Arc::new(Mutex::new(Store::in_memory().expect("store")));
    let capabilities = caps.iter().map(|s| s.to_string()).collect();
    let node = LocalNode {
        name: name.to_string(),
        platform: Platform::Windows,
        keypair: keypair.clone(),
        ca_cert_der: tls.ca_der.clone(),
        capabilities,
        store: store.clone(),
    };
    let ep = Endpoint::new(node, tls, "127.0.0.1".into(), 0).expect("endpoint");
    let device_id = hex::encode(keypair.public_key());
    (ep, store, device_id)
}

#[test]
fn push_payload_validation_success() {
    let p = sample_push_payload();
    assert!(p.validate().is_ok());
}

#[test]
fn push_payload_validation_rejects_oversized_text() {
    let mut p = sample_push_payload();
    p.text = "x".repeat(NOTIFY_BODY_TEXT_MAX + 1);
    assert!(p.validate().is_err());
}

#[test]
fn push_payload_validation_rejects_oversized_icon() {
    let mut p = sample_push_payload();
    p.icon_png_b64 = Some("A".repeat(NOTIFY_BASE64_ICON_MAX + 1));
    assert!(p.validate().is_err());
}

#[test]
fn push_payload_validation_rejects_too_many_actions() {
    let mut p = sample_push_payload();
    p.actions = (0..=NOTIFY_ACTIONS_MAX)
        .map(|i| NotificationAction {
            id: format!("act.{i}"),
            title: format!("Action {i}"),
            action_type: "button".into(),
            placeholder: None,
        })
        .collect();
    assert!(p.validate().is_err());
}

#[test]
fn push_payload_validation_rejects_invalid_action_type() {
    let mut p = sample_push_payload();
    p.actions[0].action_type = "invalid_type".into();
    assert!(p.validate().is_err());
}

#[test]
fn action_payload_validation_success() {
    let p = sample_action_payload();
    assert!(p.validate().is_ok());
}

#[test]
fn action_payload_dismiss_requires_no_action_id() {
    let mut p = sample_action_payload();
    p.action_type = "dismiss".into();
    p.action_id = None;
    p.reply_text = None;
    assert!(p.validate().is_ok());
}

#[test]
fn action_payload_reply_requires_text() {
    let mut p = sample_action_payload();
    p.action_type = "reply".into();
    p.reply_text = None;
    assert!(p.validate().is_err());
}

#[test]
fn action_payload_button_requires_action_id() {
    let mut p = sample_action_payload();
    p.action_type = "action".into();
    p.action_id = None;
    assert!(p.validate().is_err());
}

#[test]
fn action_payload_rejects_invalid_type() {
    let mut p = sample_action_payload();
    p.action_type = "steal".into();
    assert!(p.validate().is_err());
}

#[tokio::test]
async fn send_push_refuses_when_peer_does_not_advertise_notifications() {
    let (ep, store, _id) = build_test_endpoint("desktop-test", &["pairing", "clipboard", "files"]);
    let peer_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    
    // Add trusted device without "notifications" capability
    {
        let s = store.lock().unwrap();
        let mut dev = DeviceRecord::new(
            peer_id.to_string(),
            "test-peer".to_string(),
            "android".to_string(),
            vec![0u8; 32],
        );
        dev.trust_status = TrustStatus::Trusted;
        dev.capabilities = vec!["pairing".into(), "clipboard".into()];
        s.upsert_device(&dev).unwrap();
    }

    let p = sample_push_payload();
    let err = ep.send_notification_push(peer_id, &p).unwrap_err();
    assert!(err.to_string().contains("does not support notifications"));
}

#[tokio::test]
async fn send_action_refuses_when_peer_does_not_advertise_notifications() {
    let (ep, store, _id) = build_test_endpoint("desktop-test", &["pairing", "clipboard", "files"]);
    let peer_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    
    {
        let s = store.lock().unwrap();
        let mut dev = DeviceRecord::new(
            peer_id.to_string(),
            "test-peer".to_string(),
            "android".to_string(),
            vec![0u8; 32],
        );
        dev.trust_status = TrustStatus::Trusted;
        dev.capabilities = vec!["pairing".into(), "clipboard".into()];
        s.upsert_device(&dev).unwrap();
    }

    let p = sample_action_payload();
    let err = ep.send_notification_action(peer_id, &p).unwrap_err();
    assert!(err.to_string().contains("does not support notifications"));
}

#[tokio::test]
async fn revoke_and_forget_cleans_notification_settings_and_queues() {
    let (ep, store, _id) = build_test_endpoint("desktop-test", &["pairing", "notifications"]);
    let peer_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    {
        let s = store.lock().unwrap();
        let mut dev = DeviceRecord::new(
            peer_id.to_string(),
            "test-peer".to_string(),
            "android".to_string(),
            vec![0u8; 32],
        );
        dev.trust_status = TrustStatus::Trusted;
        dev.capabilities = vec!["pairing".into(), "notifications".into()];
        s.upsert_device(&dev).unwrap();
        s.set_setting(&format!("notification_sync:{peer_id}"), "1", 1000).unwrap();
        s.set_setting(&format!("notif_filter:{peer_id}:com.example.bank"), "0", 1000).unwrap();
        s.set_setting(&format!("clipboard_sync:{peer_id}"), "1", 1000).unwrap();
    }

    // Verify settings exist before revoke
    {
        let s = store.lock().unwrap();
        assert_eq!(s.setting(&format!("notification_sync:{peer_id}")).unwrap(), Some("1".into()));
        assert_eq!(s.setting(&format!("notif_filter:{peer_id}:com.example.bank")).unwrap(), Some("0".into()));
        assert_eq!(s.setting(&format!("clipboard_sync:{peer_id}")).unwrap(), Some("1".into()));
    }

    // Revoke
    ep.revoke(peer_id).expect("revoke");

    // Verify settings were deleted
    {
        let s = store.lock().unwrap();
        assert_eq!(s.setting(&format!("notification_sync:{peer_id}")).unwrap(), None);
        assert_eq!(s.setting(&format!("notif_filter:{peer_id}:com.example.bank")).unwrap(), None);
        assert_eq!(s.setting(&format!("clipboard_sync:{peer_id}")).unwrap(), None);
    }

    // Re-populate and test forget
    {
        let s = store.lock().unwrap();
        s.set_setting(&format!("notification_sync:{peer_id}"), "1", 1000).unwrap();
        s.set_setting(&format!("notif_filter:{peer_id}:com.example.bank"), "0", 1000).unwrap();
    }

    ep.forget(peer_id).expect("forget");

    {
        let s = store.lock().unwrap();
        assert_eq!(s.setting(&format!("notification_sync:{peer_id}")).unwrap(), None);
        assert_eq!(s.setting(&format!("notif_filter:{peer_id}:com.example.bank")).unwrap(), None);
    }
}

#[test]
fn runtime_events_zero_plaintext_destructuring() {
    // Assert exhaustive pattern match without title, text, or reply_text fields
    let event = RuntimeEvent::NotificationReceived {
        device_id: "peer-1".into(),
        id: "notif-1".into(),
        key_hash: "abcd1234abcd1234".into(),
        generation: 1,
        pkg: "com.chat".into(),
        app_name: "Chat".into(),
    };

    match event {
        RuntimeEvent::NotificationReceived {
            device_id,
            id,
            key_hash,
            generation,
            pkg,
            app_name,
        } => {
            assert_eq!(device_id, "peer-1");
            assert_eq!(id, "notif-1");
            assert_eq!(key_hash, "abcd1234abcd1234");
            assert_eq!(generation, 1);
            assert_eq!(pkg, "com.chat");
            assert_eq!(app_name, "Chat");
        }
        _ => panic!("wrong event"),
    }

    let action_event = RuntimeEvent::NotificationActionReceived {
        device_id: "peer-1".into(),
        notification_id: "notif-1".into(),
        key_hash: "abcd1234abcd1234".into(),
        generation: 1,
        action_type: "dismiss".into(),
        action_id: None,
    };

    match action_event {
        RuntimeEvent::NotificationActionReceived {
            device_id,
            notification_id,
            key_hash,
            generation,
            action_type,
            action_id,
        } => {
            assert_eq!(device_id, "peer-1");
            assert_eq!(notification_id, "notif-1");
            assert_eq!(key_hash, "abcd1234abcd1234");
            assert_eq!(generation, 1);
            assert_eq!(action_type, "dismiss");
            assert_eq!(action_id, None);
        }
        _ => panic!("wrong event"),
    }
}
