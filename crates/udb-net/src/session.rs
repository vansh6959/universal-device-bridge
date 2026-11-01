use crate::error::{NetError, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use udb_proto::frame::encode;
use udb_proto::{Chunk, Envelope, Frame, FrameDecoder, FrameKind, ProtoError};

/// A framed, length-prefixed message session over any async byte stream
/// (typically a TLS connection).
pub struct Session<S> {
    io: S,
    dec: FrameDecoder,
    buf: Vec<u8>,
}

/// What one inbound frame carried, decided by its frame kind before any parsing.
#[derive(Debug)]
pub enum Inbound {
    Control(Envelope),
    Data(Chunk),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            dec: FrameDecoder::new(),
            buf: vec![0u8; 16 * 1024],
        }
    }

    pub async fn send_frame(&mut self, kind: FrameKind, payload: &[u8]) -> Result<()> {
        let bytes = encode(kind, payload)?;
        self.io.write_all(&bytes).await?;
        self.io.flush().await?;
        Ok(())
    }

    pub async fn send_envelope(&mut self, env: &Envelope) -> Result<()> {
        let frame = env.to_frame()?;
        self.send_frame(frame.kind, &frame.payload).await
    }

    pub async fn send_chunk(&mut self, chunk: &Chunk) -> Result<()> {
        self.send_frame(FrameKind::Data, &chunk.encode()).await
    }

    /// Read the next complete frame, blocking until one is available.
    pub async fn next_frame(&mut self) -> Result<Frame> {
        loop {
            if let Some(frame) = self.dec.next_frame()? {
                return Ok(frame);
            }
            let n = self.io.read(&mut self.buf).await?;
            if n == 0 {
                return Err(NetError::Closed);
            }
            self.dec.feed(&self.buf[..n]);
        }
    }

    pub async fn next_envelope(&mut self) -> Result<Envelope> {
        let frame = self.next_frame().await?;
        Ok(Envelope::from_frame(&frame)?)
    }

    /// One inbound frame, already separated by kind.
    ///
    /// The separation lives here rather than in each caller on purpose: a data
    /// frame is a perfectly normal thing to arrive on an established session, and
    /// feeding one to [`Envelope::from_frame`] reports it as a malformed
    /// envelope. Callers that read envelopes only therefore used to treat a
    /// peer's first file chunk as a broken socket and close the session.
    pub async fn next_inbound(&mut self) -> Result<Inbound> {
        let frame = self.next_frame().await?;
        match frame.kind {
            FrameKind::Control => Ok(Inbound::Control(Envelope::from_frame(&frame)?)),
            FrameKind::Data => Ok(Inbound::Data(Chunk::decode(&frame.payload)?)),
        }
    }

    pub async fn next_chunk(&mut self) -> Result<Chunk> {
        let frame = self.next_frame().await?;
        if frame.kind != FrameKind::Data {
            return Err(NetError::Proto(ProtoError::BadChunk));
        }
        Ok(Chunk::decode(&frame.payload)?)
    }

    pub fn into_inner(self) -> S {
        self.io
    }
}
