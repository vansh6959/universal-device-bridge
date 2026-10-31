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
