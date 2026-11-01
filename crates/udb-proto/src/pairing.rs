//! Canonical pairing transcript and identity-binding blob.
//!
//! Both the Rust and the Kotlin stack must produce byte-identical transcripts;
//! the rule is fixed here and checked against `protocol/vectors/pairing.json`.

use sha2::{Digest, Sha256};

/// Domain separator for the pairing transcript hash.
pub const PAIR_DOMAIN: &[u8; 12] = b"UDB/PAIR/v1\0";
/// Domain separator for the identity-binding blob.
pub const ID_BIND_DOMAIN: &[u8; 15] = b"UDB/ID-BIND/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairRole {
    /// The device that scanned the QR code and drives pairing (SPAKE2+ claimant).
    Initiator,
    /// The device that displayed the QR code (SPAKE2+ verifier).
    Responder,
}

impl PairRole {
    pub fn tag(self) -> u8 {
        match self {
            PairRole::Initiator => 0x01,
            PairRole::Responder => 0x02,
        }
    }

    pub fn from_tag(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(PairRole::Initiator),
            0x02 => Some(PairRole::Responder),
            _ => None,
        }
    }
}

fn push_u32(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u32).to_be_bytes());
}

/// Accumulates the exact framed bytes exchanged during pairing, in wire order.
#[derive(Default)]
pub struct Transcript {
    parts: Vec<(u8, Vec<u8>)>,
}

impl Transcript {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one complete encoded frame (`u32 len | kind | payload` bytes).
    pub fn push_frame(&mut self, role: PairRole, frame: &[u8]) {
        self.parts.push((role.tag(), frame.to_vec()));
    }

    /// The recorded frames, for tests and for debugging a transcript mismatch.
    pub fn frames(&self) -> &[(u8, Vec<u8>)] {
        &self.parts
    }

    /// SHA-256 over the domain, every recorded frame, the TLS channel-binding
    /// exporter output, and both long-lived identity public keys.
    pub fn hash(&self, exporter: &[u8], initiator_pk: &[u8], responder_pk: &[u8]) -> [u8; 32] {
        let mut body = Vec::new();
        body.extend_from_slice(PAIR_DOMAIN);
        for (tag, frame) in &self.parts {
            body.push(*tag);
            push_u32(&mut body, frame.len());
            body.extend_from_slice(frame);
        }
        body.extend_from_slice(b"CB");
        push_u32(&mut body, exporter.len());
        body.extend_from_slice(exporter);
        body.extend_from_slice(b"IDA");
        body.push(initiator_pk.len() as u8);
        body.extend_from_slice(initiator_pk);
        body.extend_from_slice(b"IDB");
        body.push(responder_pk.len() as u8);
        body.extend_from_slice(responder_pk);
        Sha256::digest(body).into()
    }
}

/// The blob each device signs with its Ed25519 identity key. It ties the
/// signature to this transcript, to the sender's and receiver's identities and
/// to the one-time pairing session, so it cannot be replayed into another
/// session or device.
pub fn binding_blob(
    transcript: &[u8; 32],
    own_pk: &[u8],
    peer_pk: &[u8],
    sid: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ID_BIND_DOMAIN);
    h.update(transcript);
    h.update((own_pk.len() as u8).to_be_bytes());
    h.update(own_pk);
    h.update((peer_pk.len() as u8).to_be_bytes());
    h.update(peer_pk);
    h.update(b"SID");
    h.update((sid.len() as u32).to_be_bytes());
    h.update(sid.as_bytes());
    h.finalize().into()
}
