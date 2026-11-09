use sha2::{Digest, Sha256};
use udb_proto::chunk::Chunk;
use udb_proto::frame::{encode, FrameDecoder, FrameKind};
use udb_proto::{Envelope, MessageType};

#[test]
fn control_frame_roundtrip() {
    let bytes = encode(FrameKind::Control, b"hello").unwrap();
    let mut d = FrameDecoder::new();
    d.feed(&bytes);
    let f = d.next_frame().unwrap().unwrap();
    assert_eq!(f.kind, FrameKind::Control);
    assert_eq!(f.payload, b"hello");
    assert!(d.next_frame().unwrap().is_none());
}

#[test]
fn decoder_handles_split_input() {
    let a = encode(FrameKind::Control, b"one").unwrap();
    let b = encode(FrameKind::Data, b"two").unwrap();
    let mut stream = a.clone();
    stream.extend_from_slice(&b);
    let mut d = FrameDecoder::new();
    let mut frames = Vec::new();
    for byte in stream {
        d.feed(std::slice::from_ref(&byte));
        while let Some(f) = d.next_frame().unwrap() {
            frames.push(f);
        }
    }
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].payload, b"one");
    assert_eq!(frames[1].kind, FrameKind::Data);
    assert_eq!(frames[1].payload, b"two");
}

#[test]
fn oversize_control_rejected() {
    let big = vec![0u8; udb_proto::MAX_CONTROL_FRAME + 1];
    assert!(encode(FrameKind::Control, &big).is_err());
}

#[test]
fn chunk_verify_and_tamper() {
    let mut c = Chunk::new(7, 0, 0, b"payload".to_vec(), true);
    assert!(c.verify());
    let enc = c.encode();
    let dec = Chunk::decode(&enc).unwrap();
    assert_eq!(dec, c);
    assert!(dec.final_chunk);
    // tamper the data
    let mut bad = enc.clone();
    let n = bad.len() - 1;
    bad[n] ^= 0xFF;
    let dec2 = Chunk::decode(&bad).unwrap();
    assert!(!dec2.verify());
    c.seq = 1;
    assert_ne!(c.encode(), dec.encode());
}

#[test]
fn envelope_roundtrip_and_unknown_type() {
    let env = Envelope::new(
        MessageType::Hello,
        "id-1",
        123,
        serde_json::json!({ "device_id": "abc" }),
    );
    let frame = env.to_frame().unwrap();
    let back = Envelope::from_frame(&frame).unwrap();
    assert_eq!(back.kind, MessageType::Hello);
    assert_eq!(back.id, "id-1");

    let unknown = br#"{"v":1,"type":"future_thing","id":"x","ts":0,"payload":{}}"#;
    let parsed: Envelope = serde_json::from_slice(unknown).unwrap();
    assert_eq!(parsed.kind, MessageType::Unknown);
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn shared_framing_vectors_match() {
    let raw = include_str!("../../../protocol/vectors/framing.json");
    let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let kind = match v["kind"].as_u64().unwrap() {
            1 => FrameKind::Control,
            2 => FrameKind::Data,
            other => panic!("bad kind {other}"),
        };
        let payload = unhex(v["payload_hex"].as_str().unwrap());
        let expected = unhex(v["frame_hex"].as_str().unwrap());
        assert_eq!(encode(kind, &payload).unwrap(), expected, "{}", v["name"]);
    }
}

/// The clipboard payload is the first message whose body carries user content, so
/// its exact bytes are pinned: both platforms must emit the same string.
///
/// The pinned order is serde_json's sorted-object-key order, not the struct's
/// declaration order, and the two are not the same call: `to_string(&payload)`
/// keeps declaration order, while the envelope's `payload` field is a
/// `serde_json::Value`, whose object is a `BTreeMap`, so the bytes that actually
/// reach the peer are sorted. Kotlin's `Json.write` sorts too, so sorted is the
/// only order both sides can produce; this serializes through `Value`, exactly as
/// `Envelope::new` does, rather than trusting the struct's field order.
#[test]
fn clipboard_set_payload_matches_the_shared_vector() {
    let vectors = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/clipboard.json",
    ))
    .expect("protocol/vectors/clipboard.json");
    let doc: serde_json::Value = serde_json::from_str(&vectors).unwrap();
    let payloads = doc["payload"].as_array().expect("`payload` is an array");
    assert!(!payloads.is_empty(), "the payload vectors are the contract");
    for v in payloads {
        let p: udb_proto::messages::ClipboardSetPayload =
            serde_json::from_value(v["payload"].clone()).unwrap();
        // The digest and the count are checked against the text rather than echoed
        // back from the JSON. Without this a future vector could carry a digest that
        // matches nothing and still pass, because the wire string would repeat the
        // same wrong value and both platforms would agree with it.
        let name = v["name"].as_str().unwrap();
        assert_eq!(
            p.text.len() as u64,
            p.bytes,
            "payload vector {name} counts chars, not bytes"
        );
        assert_eq!(
            hex::encode(Sha256::digest(p.text.as_bytes())),
            p.sha256,
            "payload vector {name} digests something else"
        );
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(&p).unwrap()).unwrap(),
            v["wire"].as_str().unwrap(),
            "payload vector {}",
            v["name"].as_str().unwrap()
        );
    }
}

/// `MessageType` and `protocol/schema/envelope.schema.json` are one list, not two.
/// Nothing asserted that before M6, which is how `clipboard_set` came to be
/// declared on both sides and handled by neither.
#[test]
fn message_types_are_exactly_the_schema_enum() {
    let schema = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/schema/envelope.schema.json",
    ))
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&schema).unwrap();
    let want: Vec<String> = doc["properties"]["type"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    let mut have: Vec<String> = vec![];
    for kind in udb_proto::all_message_types() {
        have.push(serde_json::to_string(&kind).unwrap().trim_matches('"').to_string());
    }
    have.sort();
    let mut want = want;
    want.sort();
    assert_eq!(have, want, "the Rust enum and the schema enum must be one list");
}

#[test]
fn notification_payloads_match_shared_vectors() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/notifications.json",
    ))
    .expect("protocol/vectors/notifications.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();

    // 1. push_payload vectors
    for v in doc["push_payload"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let p: udb_proto::messages::NotifyPushPayload =
            serde_json::from_value(v["payload"].clone()).unwrap();
        p.validate().expect(name);
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(&p).unwrap()).unwrap(),
            v["wire"].as_str().unwrap(),
            "push payload vector '{name}'"
        );
    }

    // 2. action_payload vectors
    for v in doc["action_payload"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let p: udb_proto::messages::NotifyActionPayload =
            serde_json::from_value(v["payload"].clone()).unwrap();
        p.validate().expect(name);
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(&p).unwrap()).unwrap(),
            v["wire"].as_str().unwrap(),
            "action payload vector '{name}'"
        );
    }

    // 3. boundary cases
    for v in doc["boundary_cases"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let want_valid = v["valid"].as_bool().unwrap();
        if v["type"].as_str().unwrap() == "action" {
            let res: Result<udb_proto::messages::NotifyActionPayload, _> =
                serde_json::from_value(v["payload"].clone());
            let is_valid = match res {
                Ok(p) => p.validate().is_ok(),
                Err(_) => false,
            };
            assert_eq!(is_valid, want_valid, "boundary case '{name}'");
        }
    }
}
