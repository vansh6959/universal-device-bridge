use crate::error::ProtoError;
use sha2::{Digest, Sha256};

pub const CHUNK_SHA_LEN: usize = 32;
const CHUNK_HEADER: usize = 8 + 8 + 8 + 1 + CHUNK_SHA_LEN; // 57

/// A single file-transfer chunk frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub stream_id: u64,
    pub seq: u64,
    pub offset: u64,
    pub final_chunk: bool,
    pub sha256: [u8; CHUNK_SHA_LEN],
    pub data: Vec<u8>,
}

impl Chunk {
    /// Build a chunk, computing the SHA-256 of `data`.
    pub fn new(stream_id: u64, seq: u64, offset: u64, data: Vec<u8>, final_chunk: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let sha256: [u8; CHUNK_SHA_LEN] = hasher.finalize().into();
        Self {
            stream_id,
            seq,
            offset,
            final_chunk,
            sha256,
            data,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHUNK_HEADER + self.data.len());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.push(if self.final_chunk { 1 } else { 0 });
        out.extend_from_slice(&self.sha256);
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() < CHUNK_HEADER {
            return Err(ProtoError::BadChunk);
        }
        let mut i = 0usize;
        let stream_id = read_u64(bytes, &mut i)?;
        let seq = read_u64(bytes, &mut i)?;
        let offset = read_u64(bytes, &mut i)?;
        let flags = bytes[i];
        i += 1;
        let mut sha256 = [0u8; CHUNK_SHA_LEN];
        sha256.copy_from_slice(&bytes[i..i + CHUNK_SHA_LEN]);
        i += CHUNK_SHA_LEN;
        let data = bytes[i..].to_vec();
        Ok(Self {
            stream_id,
            seq,
            offset,
            final_chunk: flags & 1 != 0,
            sha256,
            data,
        })
    }

    /// Verify the payload matches the embedded digest.
    pub fn verify(&self) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(&self.data);
        hasher.finalize().as_slice() == self.sha256
    }
}

fn read_u64(b: &[u8], i: &mut usize) -> Result<u64, ProtoError> {
    if *i + 8 > b.len() {
        return Err(ProtoError::BadChunk);
    }
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[*i..*i + 8]);
    *i += 8;
    Ok(u64::from_be_bytes(a))
}
