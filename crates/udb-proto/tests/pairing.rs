use udb_proto::pairing::{binding_blob, PairRole, Transcript};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn doc() -> serde_json::Value {
    let raw = include_str!("../../../protocol/vectors/pairing.json");
    serde_json::from_str(raw).unwrap()
}

fn compute(v: &serde_json::Value) -> (String, String) {
    let mut t = Transcript::new();
    for f in v["frames"].as_array().unwrap() {
        let role = PairRole::from_tag(f["role"].as_u64().unwrap() as u8)
            .expect("vector uses a valid role tag");
        t.push_frame(role, &unhex(f["frame_hex"].as_str().unwrap()));
    }
    let exporter = unhex(v["exporter_hex"].as_str().unwrap());
    let pk_a = unhex(v["initiator_pk_hex"].as_str().unwrap());
    let pk_b = unhex(v["responder_pk_hex"].as_str().unwrap());
    let hash = t.hash(&exporter, &pk_a, &pk_b);
    let sid = v["sid"].as_str().unwrap();
    let binding = if v["own_role"].as_u64() == Some(2) {
        binding_blob(&hash, &pk_b, &pk_a, sid)
    } else {
        binding_blob(&hash, &pk_a, &pk_b, sid)
    };
    (hex::encode(hash), hex::encode(binding))
}

#[test]
fn shared_pairing_transcript_vectors_match() {
    for v in doc()["vectors"].as_array().unwrap() {
        let (hash, binding) = compute(v);
        assert_eq!(hash, v["transcript_sha256_hex"].as_str().unwrap(), "{} transcript", v["name"]);
        assert_eq!(binding, v["binding_sha256_hex"].as_str().unwrap(), "{} binding", v["name"]);
    }
}

/// `cargo test -p udb-proto -- --ignored` prints digests for adding a vector.
#[test]
#[ignore]
fn print_pairing_vector_digests() {
    for v in doc()["vectors"].as_array().unwrap() {
        let (hash, binding) = compute(v);
        println!("{} transcript={hash} binding={binding}", v["name"]);
    }
}

#[test]
fn transcript_is_role_and_order_sensitive() {
    let exporter = [7u8; 32];
    let pk_a = [1u8; 32];
    let pk_b = [2u8; 32];

    let mut one = Transcript::new();
    one.push_frame(PairRole::Initiator, b"abc");
    one.push_frame(PairRole::Responder, b"def");

    let mut two = Transcript::new();
    two.push_frame(PairRole::Responder, b"abc");
    two.push_frame(PairRole::Initiator, b"def");

    let mut three = Transcript::new();
    three.push_frame(PairRole::Responder, b"def");
    three.push_frame(PairRole::Initiator, b"abc");

    assert_ne!(one.hash(&exporter, &pk_a, &pk_b), two.hash(&exporter, &pk_a, &pk_b));
    assert_ne!(one.hash(&exporter, &pk_a, &pk_b), three.hash(&exporter, &pk_a, &pk_b));
    // Splitting one frame into two changes the transcript, so framing cannot be
    // used to forge an equal transcript.
    let mut four = Transcript::new();
    four.push_frame(PairRole::Initiator, b"ab");
    four.push_frame(PairRole::Initiator, b"c");
    four.push_frame(PairRole::Responder, b"def");
    assert_ne!(one.hash(&exporter, &pk_a, &pk_b), four.hash(&exporter, &pk_a, &pk_b));
}

#[test]
fn binding_blob_binds_every_input() {
    let t = [3u8; 32];
    let pk_a = [1u8; 32];
    let pk_b = [2u8; 32];
    let base = binding_blob(&t, &pk_a, &pk_b, "sid-1");
    assert_ne!(base, binding_blob(&[4u8; 32], &pk_a, &pk_b, "sid-1"), "transcript");
    assert_ne!(base, binding_blob(&t, &pk_b, &pk_a, "sid-1"), "identity order");
    assert_ne!(base, binding_blob(&t, &pk_a, &pk_b, "sid-2"), "session id");
    // Cross-session confusion: a signature made for one pairing cannot verify
    // for another device pair even with an identical transcript.
    assert_ne!(base, binding_blob(&t, &pk_a, &[9u8; 32], "sid-1"), "peer identity");
}

#[test]
fn role_tags_are_stable() {
    assert_eq!(PairRole::Initiator.tag(), 0x01);
    assert_eq!(PairRole::Responder.tag(), 0x02);
    assert_eq!(PairRole::from_tag(0x03), None);
}
