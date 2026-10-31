use crate::error::ProtoError;

/// Maximum control (JSON) frame payload.
pub const MAX_CONTROL_FRAME: usize = 1 << 20; // 1 MiB
/// Maximum data (file chunk) frame payload.
pub const MAX_DATA_FRAME: usize = 8 << 20; // 8 MiB

const HEADER_LEN: usize = 5; // u32 length (payload) + u8 kind

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Control,
    Data,
}

impl FrameKind {
    pub fn to_u8(self) -> u8 {
        match self {
            FrameKind::Control => 0x01,
            FrameKind::Data => 0x02,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0x01 => Ok(FrameKind::Control),
            0x02 => Ok(FrameKind::Data),
            other => Err(ProtoError::UnknownKind(other)),
        }
    }

    pub fn limit(self) -> usize {
        match self {
            FrameKind::Control => MAX_CONTROL_FRAME,
            FrameKind::Data => MAX_DATA_FRAME,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Encode a single frame: `u32 payload_len_be | u8 kind | payload`.
pub fn encode(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let limit = kind.limit();
    if payload.len() > limit {
        return Err(ProtoError::TooLarge {
            len: payload.len(),
            limit,
        });
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(kind.to_u8());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental frame parser. Feed arbitrary byte slices, pull complete frames.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    pos: usize,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Returns the next complete frame, or `Ok(None)` if more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, ProtoError> {
        if self.buf.len() - self.pos < HEADER_LEN {
            return Ok(None);
        }
        let rest = &self.buf[self.pos..];
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let kind = FrameKind::from_u8(rest[4])?;
        if len > kind.limit() {
            return Err(ProtoError::TooLarge {
                len,
                limit: kind.limit(),
            });
        }
        if rest.len() < HEADER_LEN + len {
            return Ok(None);
        }
        let payload = rest[HEADER_LEN..HEADER_LEN + len].to_vec();
        self.pos += HEADER_LEN + len;
        self.maybe_compact();
        Ok(Some(Frame { kind, payload }))
    }

    fn maybe_compact(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }
}
