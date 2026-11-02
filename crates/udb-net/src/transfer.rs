//! File transfer over an authenticated session.
//!
//! The shape of a transfer is deliberately asymmetric in one respect: the
//! *receiver* decides whether bytes may arrive. A sender announces a file with
//! `transfer_begin`, and nothing is put on the wire until the peer answers with
//! `transfer_accept{accepted: true}`. A peer that does not want the file costs
//! one control frame, not a download.
//!
//! Both sides hash independently. The sender hashes the file before announcing
//! it, the receiver hashes the bytes it actually wrote, and completion means
//! those two digests are equal - never that a count of bytes was reached. The
//! receiver therefore reports a digest it computed itself, and the sender checks
//! it against its own before either side calls the file delivered.
//!
//! Memory is bounded on purpose. This engine never holds a whole file: the
//! digest pass reads a fixed buffer, and the send pass reads one chunk at a time
//! into the same buffer. On the receive side each chunk is written before the
//! next is read, so the working set is a chunk, not a file.

use crate::endpoint::MAX_ROUTED_CHUNK_BYTES;
use crate::error::{NetError, Result};
use crate::session::{Inbound, Session};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use udb_proto::messages::{
    TransferAcceptPayload, TransferBeginPayload, TransferCompletePayload, TransferCreditPayload,
    TransferResultPayload,
};
use udb_proto::{Chunk, Envelope, MessageType};

/// Chunk size a sender that has no preference should use.
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
/// A receiver refuses a transfer that declares itself larger than this. It is a
/// ceiling on the damage a lying sender can do, not a product limit.
pub const MAX_RECEIVE_BYTES: u64 = 1 << 30;
/// How long a sender waits for a peer to accept before giving up. Generous
/// because a human has to say yes.
pub const DEFAULT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a sender waits for the receiver's own digest.
pub const DEFAULT_RESULT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a receiver waits for the next chunk before it gives the stream up.
/// A sender can vanish between the offer and the first byte - it may simply have
/// given up waiting for this side to answer - and an unbounded read would hold
/// the session's receive queue forever. Matches Android's 15 s idle bound.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// How many chunks a receiver of this engine can hold un-consumed, and therefore
/// how far ahead of consumption a sender may get. It equals the session's inbound
/// queue depth on purpose: the window can never exceed the buffer it describes, so
/// a peer that respects it cannot overflow that buffer, and the worst case in
/// memory is this many times the chunk ceiling (16 MiB).
pub const TRANSFER_WINDOW_CHUNKS: usize = crate::endpoint::DATA_QUEUE_DEPTH;
/// Chunks consumed before this side bothers to tell the sender. One grant per
/// quarter of the window keeps flow-control frames at 6 percent of the data
/// frames at the default depth, and still leaves the sender room to keep working.
pub const CREDIT_GRANT_CHUNKS: u64 = (TRANSFER_WINDOW_CHUNKS / 4) as u64;
/// Longest filename kept after sanitising, so a hostile name cannot grow a path.
const MAX_NAME_LEN: usize = 200;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Wall-clock milliseconds, so a transfer line correlates with the session trace
/// and with the peer's own log.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The file a receiver ended up with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The published path: it only exists once the digest matched.
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// What one side of a transfer conversation can do.
///
/// Kept abstract so the same protocol runs over a raw session (tests, and the
/// self-test command) and over the endpoint's channels, where one owning task
/// holds the socket. There is never a second reader of the same socket.
pub trait TransferIo {
    fn send_env(&mut self, env: &Envelope) -> impl Future<Output = Result<()>> + Send;
    fn send_chunk(&mut self, chunk: &Chunk) -> impl Future<Output = Result<()>> + Send;
    fn recv_inbound(&mut self) -> impl Future<Output = Result<Inbound>> + Send;
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TransferIo for Session<S> {
    async fn send_env(&mut self, env: &Envelope) -> Result<()> {
        Session::send_envelope(self, env).await
    }

    async fn send_chunk(&mut self, chunk: &Chunk) -> Result<()> {
        Session::send_chunk(self, chunk).await
    }

    async fn recv_inbound(&mut self) -> Result<Inbound> {
        Session::next_inbound(self).await
    }
}

/// One transfer the local side wants to send.
#[derive(Debug, Clone)]
pub struct TransferRequest {
    pub stream_id: u64,
    pub path: PathBuf,
    pub chunk_size: u32,
    /// Byte offset the receiver already holds. 0 for a fresh transfer; resume is
    /// not offered by the M1 receiver.
    pub resume_from: u64,
    pub accept_timeout: Duration,
    pub result_timeout: Duration,
}

impl TransferRequest {
    pub fn new(stream_id: u64, path: &Path, chunk_size: u32) -> Self {
        Self {
            stream_id,
            path: path.to_path_buf(),
            chunk_size,
            resume_from: 0,
            accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
            result_timeout: DEFAULT_RESULT_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStage {
    /// Reading the file to compute its digest.
    Hashing,
    /// Metadata sent; waiting for the peer's yes or no.
    AwaitingAccept,
    /// Sending chunks.
    Streaming,
    /// All bytes sent; waiting for the peer's own digest.
    AwaitingResult,
    /// The peer's digest matched.
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub stage: TransferStage,
    pub bytes_sent: u64,
    pub total_bytes: u64,
}

/// What a completed transfer produced, from the sender's point of view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReport {
    pub stream_id: u64,
    pub name: String,
    pub size: u64,
    /// The digest this side computed from the source file.
    pub sha256: String,
    /// The digest the peer computed from the bytes it wrote.
    pub received_sha256: String,
    /// The peer's own verdict, and only true when the two digests match.
    pub verified: bool,
    pub bytes_sent: u64,
}

/// Reduce a sender-supplied filename to something that cannot escape a
/// directory or name an unsafe target.
///
/// The directory part is dropped first, so `../../etc/passwd` is `passwd`; then
/// characters that are control characters or reserved on a Windows filesystem
/// are removed, surrounding dots and spaces are trimmed, and an empty result
/// becomes a placeholder. Never returns an absolute path or a `..` segment.
pub fn sanitize_transfer_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        return "file.bin".to_string();
    }
    let kept: String = trimmed.chars().take(MAX_NAME_LEN).collect();
    let kept = kept.trim().trim_matches('.');
    if kept.is_empty() {
        "file.bin".to_string()
    } else {
        kept.to_string()
    }
}

/// Hash a file by reading a fixed buffer at a time, so a 4 GiB file costs the
/// same memory as a 4 KiB one.
async fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE as usize];
    loop {
        let n = read_fill(&mut file, &mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Fill `buf` from `file`, or return the short count at end of file. A single
/// `read` may return less than asked for, and chunk offsets must stay a
/// multiple of the declared chunk size for the receiver to check sequence.
async fn read_fill(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]).await? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

fn begin_envelope(
    req: &TransferRequest,
    name: &str,
    size: u64,
    sha: &str,
    chunk_size: u32,
) -> Result<Envelope> {
    let p = TransferBeginPayload {
        stream_id: req.stream_id,
        name: name.to_string(),
        size,
        chunk_size,
        file_sha256: sha.to_string(),
        resume_from: req.resume_from,
        mime: None,
    };
    Ok(Envelope::new(
        MessageType::TransferBegin,
        format!("begin-{}", req.stream_id),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

fn complete_envelope(stream_id: u64, sha: &str) -> Result<Envelope> {
    let p = TransferCompletePayload {
        stream_id,
        file_sha256: sha.to_string(),
    };
    Ok(Envelope::new(
        MessageType::TransferComplete,
        format!("complete-{stream_id}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

fn accept_envelope(stream_id: u64, accepted: bool, reason: Option<&str>) -> Result<Envelope> {
    let p = TransferAcceptPayload {
        stream_id,
        accepted,
        reason: reason.map(str::to_string),
        // This side's own bound, in chunks: see `crate::endpoint::DATA_QUEUE_DEPTH`.
        window_chunks: if accepted { TRANSFER_WINDOW_CHUNKS as u64 } else { 0 },
    };
    Ok(Envelope::new(
        MessageType::TransferAccept,
        format!("accept-{stream_id}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

fn result_envelope(
    stream_id: u64,
    verified: bool,
    expected: &str,
    actual: &str,
    received_bytes: u64,
    message: &str,
) -> Result<Envelope> {
    let p = TransferResultPayload {
        stream_id,
        verified,
        expected_sha256: expected.to_string(),
        actual_sha256: actual.to_string(),
        received_bytes,
        message: message.to_string(),
    };
    Ok(Envelope::new(
        MessageType::TransferResult,
        format!("result-{stream_id}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Next control envelope of one of the expected kinds, ignoring the ordinary
/// chatter of a live session.
///
/// A ping is not a transfer answer. It is answered and skipped, so a transfer
/// can wait for a decision without the heartbeat of the session it runs on
/// turning into a protocol error.
async fn next_control_of<I: TransferIo + ?Sized>(
    io: &mut I,
    want: &[MessageType],
    deadline: tokio::time::Instant,
) -> Result<Envelope> {
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        let inbound = tokio::time::timeout(left, io.recv_inbound()).await;
        match inbound {
            Err(_) => return Err(NetError::Timeout),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(Inbound::Data(_))) => {
                // Not ours to consume here; a chunk is not an answer.
                continue;
            }
            Ok(Ok(Inbound::Control(env))) => {
                match env.kind {
                    MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                    k if want.contains(&k) => return Ok(env),
                    // Anything else the peer sends while we wait is not part of
                    // this conversation; keep waiting rather than end the session.
                    _ => continue,
                }
            }
        }
    }
}

fn pong_for(ping: &Envelope) -> Envelope {
    Envelope::new(
        MessageType::Pong,
        ping.id.clone(),
        0,
        serde_json::json!({ "ref": ping.id }),
    )
}

/// How many chunks the receiver has freed, waiting up to `patience` for it.
///
/// A credit that never arrives is a peer that stopped reading, so this fails the
/// transfer rather than spinning. The wait is bounded by the same kind of deadline
/// every other transfer wait uses, and a ping heard while waiting is answered, not
/// treated as an error.
async fn wait_for_credit<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    patience: Duration,
) -> Result<u64> {
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let env = next_control_of(
            io,
            &[
                MessageType::TransferCredit,
                MessageType::TransferCancel,
                MessageType::TransferResult,
            ],
            deadline,
        )
        .await?;
        match env.kind {
            // A sender that is told to stop, or already handed a verdict, must stop
            // waiting for room that is now pointless. Requirement 8: cancellation
            // and failure release a blocked producer.
            MessageType::TransferCancel => {
                return Err(NetError::Denied("cancelled by sender".into()))
            }
            MessageType::TransferResult => {
                let v = serde_json::from_value::<TransferResultPayload>(env.payload)
                    .map_err(NetError::Json)?;
                return Err(NetError::Denied(format!(
                    "the receiver ended the transfer while this side waited for room: {}",
                    v.message
                )));
            }
            MessageType::TransferCredit => {
                if let Ok(p) = serde_json::from_value::<TransferCreditPayload>(env.payload) {
                    if p.stream_id == stream_id {
                        return Ok(p.chunks);
                    }
                }
            }
            other => unreachable!("next_control_of only returns the kinds it asked for: {other:?}"),
        }
    }
}

fn credit_envelope(stream_id: u64, chunks: u64) -> Result<Envelope> {
    let p = TransferCreditPayload { stream_id, chunks };
    Ok(Envelope::new(
        MessageType::TransferCredit,
        format!("credit-{stream_id}-{chunks}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Send one file over an authenticated session and return both digests.
///
/// `progress` sees every stage change and every byte count, so a user can watch
/// real bytes rather than a made-up percentage. It is generic rather than `dyn`
/// because a transfer runs on a spawned task: the callback has to cross threads.
pub async fn send_transfer<I, F>(
    io: &mut I,
    req: &TransferRequest,
    progress: &mut F,
) -> Result<TransferReport>
where
    I: TransferIo + ?Sized,
    F: FnMut(&TransferProgress) + Send,
{
    let size = tokio::fs::metadata(&req.path).await?.len();
    progress(&TransferProgress {
        stage: TransferStage::Hashing,
        bytes_sent: 0,
        total_bytes: size,
    });
    let file_sha = hash_file(&req.path).await?;
    let raw_name = req
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    let name = sanitize_transfer_name(&raw_name);
    // Announce the size this side will actually emit, so the receiver's sequence
    // arithmetic cannot disagree with the frames it is sent.
    let chunk_size = (req.chunk_size.max(1) as usize).min(MAX_ROUTED_CHUNK_BYTES);

    io.send_env(&begin_envelope(
        req,
        &name,
        size,
        &file_sha,
        chunk_size as u32,
    )?)
    .await?;
    progress(&TransferProgress {
        stage: TransferStage::AwaitingAccept,
        bytes_sent: 0,
        total_bytes: size,
    });

    // Nothing leaves this side until the peer has said yes.
    let deadline = tokio::time::Instant::now() + req.accept_timeout;
    let env = next_control_of(io, &[MessageType::TransferAccept], deadline).await?;
    let accepted: TransferAcceptPayload =
        serde_json::from_value(env.payload).map_err(NetError::Json)?;
    if accepted.stream_id != req.stream_id {
        return Err(NetError::Denied(format!(
            "acceptance for the wrong stream {}",
            accepted.stream_id
        )));
    }
    if !accepted.accepted {
        return Err(NetError::Denied(
            accepted
                .reason
                .unwrap_or_else(|| "declined by the receiver".into()),
        ));
    }

    let mut file = File::open(&req.path).await?;
    let mut buf = vec![0u8; chunk_size];
    if req.resume_from > 0 {
        file.seek(SeekFrom::Start(req.resume_from)).await?;
    }
    let mut offset = req.resume_from;
    let mut seq = offset / chunk_size as u64;

    // Flow control. The receiver said how many chunks it can hold; this side never
    // puts more than that on the wire ahead of consumption, so a slow disk slows the
    // sender instead of overflowing a buffer and losing bytes. A window of zero is an
    // M1/M2 peer that does not do this, and the transfer behaves as it always did.
    let window = accepted.window_chunks;
    let mut in_flight = 0u64;

    loop {
        while window > 0 && in_flight >= window {
            let granted = wait_for_credit(io, req.stream_id, req.result_timeout).await?;
            in_flight = in_flight.saturating_sub(granted);
        }
        let n = read_fill(&mut file, &mut buf).await?;
        if n == 0 {
            break;
        }
        let is_final = offset + n as u64 >= size;
        let chunk = Chunk::new(req.stream_id, seq, offset, buf[..n].to_vec(), is_final);
        io.send_chunk(&chunk).await?;
        in_flight += 1;
        offset += n as u64;
        seq += 1;
        progress(&TransferProgress {
            stage: TransferStage::Streaming,
            bytes_sent: offset,
            total_bytes: size,
        });
        if is_final {
            break;
        }
    }
    if size == 0 && offset == 0 {
        // An empty file still needs one final frame, or the receiver waits for
        // bytes that will never come.
        io.send_chunk(&Chunk::new(req.stream_id, 0, 0, Vec::new(), true))
            .await?;
    }

    io.send_env(&complete_envelope(req.stream_id, &file_sha)?)
        .await?;
    progress(&TransferProgress {
        stage: TransferStage::AwaitingResult,
        bytes_sent: offset,
        total_bytes: size,
    });

    let deadline = tokio::time::Instant::now() + req.result_timeout;
    let env = next_control_of(io, &[MessageType::TransferResult], deadline).await?;
    let result: TransferResultPayload =
        serde_json::from_value(env.payload).map_err(NetError::Json)?;
    if result.stream_id != req.stream_id {
        return Err(NetError::Denied(format!(
            "result for the wrong stream {}",
            result.stream_id
        )));
    }
    if !result.verified || result.actual_sha256 != file_sha {
        return Err(NetError::Integrity);
    }
    progress(&TransferProgress {
        stage: TransferStage::Done,
        bytes_sent: offset,
        total_bytes: size,
    });
    Ok(TransferReport {
        stream_id: req.stream_id,
        name,
        size,
        sha256: file_sha,
        received_sha256: result.actual_sha256,
        verified: true,
        bytes_sent: offset,
    })
}

/// The historical entry point, kept for callers that only want the digest.
pub async fn send_file<I: TransferIo>(
    io: &mut I,
    stream_id: u64,
    path: &Path,
    chunk_size: u32,
    resume_from: u64,
) -> Result<String> {
    let req = TransferRequest {
        stream_id,
        path: path.to_path_buf(),
        chunk_size,
        resume_from,
        accept_timeout: DEFAULT_ACCEPT_TIMEOUT,
        result_timeout: DEFAULT_RESULT_TIMEOUT,
    };
    Ok(send_transfer(io, &req, &mut |_| {}).await?.sha256)
}

/// Receive one file into `dest`, waiting for the sender's `transfer_begin` first.
pub async fn receive_file<I: TransferIo + ?Sized>(io: &mut I, dest: &Path) -> Result<Received> {
    let deadline = tokio::time::Instant::now() + DEFAULT_ACCEPT_TIMEOUT;
    let begin_env = next_control_of(io, &[MessageType::TransferBegin], deadline).await?;
    let begin: TransferBeginPayload =
        serde_json::from_value(begin_env.payload).map_err(NetError::Json)?;
    receive_announced_file(io, &begin, dest, DEFAULT_IDLE_TIMEOUT, &mut |_| {}).await
}

/// Receive a file this side has **already been offered and has decided to accept**.
///
/// The decision is not a formality here: nothing is created, and no acceptance is
/// sent, until the caller - which is the application, after a human chose the
/// destination - calls this. The declared size and digest are still only claims;
/// both are checked against the bytes that actually arrive before anything is
/// published.
///
/// Bytes go to `<dest>.part` and are renamed into place after verification, so a
/// failed or cancelled transfer cannot leave a file that looks complete.
///
/// `idle` bounds the wait for each chunk. A sender that stops answering - because
/// it gave up on this accept, or because its own link died quietly - must not
/// leave this side holding the session's receive queue indefinitely.
pub async fn receive_announced_file<I, F>(
    io: &mut I,
    begin: &TransferBeginPayload,
    dest: &Path,
    idle: Duration,
    progress: &mut F,
) -> Result<Received>
where
    I: TransferIo + ?Sized,
    F: FnMut(u64) + Send,
{
    let name = sanitize_transfer_name(&begin.name);
    let stream_id = begin.stream_id;
    if let Err(e) = validate_begin(begin) {
        let _ = io
            .send_env(&accept_envelope(stream_id, false, Some(&reason_of(&e)))?)
            .await;
        return Err(e);
    }

    // A resumed transfer appends to bytes that are already published; a fresh
    // one is staged beside the destination and only renamed once verified.
    let fresh = begin.resume_from == 0;
    let final_path = if fresh {
        unique_path(dest)
    } else {
        dest.to_path_buf()
    };
    let part_path = if fresh {
        staged_path(&final_path)
    } else {
        final_path.clone()
    };

    io.send_env(&accept_envelope(stream_id, true, None)?)
        .await?;

    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut file = if fresh {
        File::create(&part_path).await?
    } else {
        let existing = std::fs::read(&part_path)?;
        if existing.len() as u64 != begin.resume_from {
            let _ = fail(
                io,
                stream_id,
                "",
                "",
                0,
                "resume does not match the partial file",
            )
            .await;
            let _ = std::fs::remove_file(&part_path);
            return Err(NetError::Integrity);
        }
        hasher.update(&existing);
        received = begin.resume_from;
        OpenOptions::new().append(true).open(&part_path).await?
    };

    let read_result = collect_chunks(
        io,
        &mut file,
        &mut hasher,
        &mut received,
        begin,
        idle,
        progress,
    )
    .await;
    if let Err(e) = read_result {
        let _ = fail(
            io,
            stream_id,
            &begin.file_sha256,
            "",
            received,
            &reason_of(&e),
        )
        .await;
        if fresh {
            let _ = std::fs::remove_file(&part_path);
        }
        return Err(e);
    }

    // The sender's own summary of the finished file, then our verdict on what we
    // actually hold. The wait gets a fresh deadline: a long transfer has already
    // spent the time it took to arrive.
    let done_deadline = tokio::time::Instant::now() + DEFAULT_RESULT_TIMEOUT;
    let done_env = next_control_of(io, &[MessageType::TransferComplete], done_deadline).await;
    let declared = match done_env {
        Ok(env) => {
            serde_json::from_value::<TransferCompletePayload>(env.payload)
                .map_err(NetError::Json)?
                .file_sha256
        }
        Err(e) => {
            let _ = fail(
                io,
                stream_id,
                &begin.file_sha256,
                "",
                received,
                "no completion frame",
            )
            .await;
            if fresh {
                let _ = std::fs::remove_file(&part_path);
            }
            return Err(e);
        }
    };

    file.flush().await?;
    drop(file);
    let actual = hex::encode(hasher.finalize());
    if actual != begin.file_sha256 || actual != declared || received != begin.size {
        let _ = std::fs::remove_file(&part_path);
        let _ = fail(
            io,
            stream_id,
            &begin.file_sha256,
            &actual,
            received,
            "digest or size mismatch",
        )
        .await;
        return Err(NetError::Integrity);
    }

    if fresh {
        tokio::fs::rename(&part_path, &final_path)
            .await
            .map_err(NetError::Io)?;
    }
    io.send_env(&result_envelope(
        stream_id,
        true,
        &begin.file_sha256,
        &actual,
        received,
        "verified",
    )?)
    .await?;
    Ok(Received {
        path: final_path,
        name,
        size: received,
        sha256: actual,
    })
}

fn validate_begin(begin: &TransferBeginPayload) -> Result<()> {
    if begin.chunk_size == 0 {
        return Err(NetError::Denied("chunk size must not be zero".into()));
    }
    if begin.size > MAX_RECEIVE_BYTES {
        return Err(NetError::Denied(format!(
            "declared size {} exceeds the {} MiB ceiling",
            begin.size,
            MAX_RECEIVE_BYTES / (1 << 20)
        )));
    }
    if begin.name.trim().is_empty() {
        return Err(NetError::Denied("empty file name".into()));
    }
    if !is_hex_digest(&begin.file_sha256) {
        return Err(NetError::Denied("declared digest is not a SHA-256".into()));
    }
    Ok(())
}

fn is_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn reason_of(e: &NetError) -> String {
    e.to_string()
}

async fn fail<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    expected: &str,
    actual: &str,
    received_bytes: u64,
    message: &str,
) -> Result<()> {
    io.send_env(&result_envelope(
        stream_id,
        false,
        expected,
        actual,
        received_bytes,
        message,
    )?)
    .await
}

/// Pull chunks until the final one, answering pings as they arrive and reporting
/// the running byte count so a user can watch real bytes rather than a guess.
async fn collect_chunks<I, F>(
    io: &mut I,
    file: &mut File,
    hasher: &mut Sha256,
    received: &mut u64,
    begin: &TransferBeginPayload,
    idle: Duration,
    progress: &mut F,
) -> Result<()>
where
    I: TransferIo + ?Sized,
    F: FnMut(u64) + Send,
{
    // `validate_begin` already rejected a zero chunk size; `max(1)` keeps the
    // sequence arithmetic total even if a caller ever skips that check.
    let chunk_size = begin.chunk_size.max(1) as u64;
    let mut since_grant = 0u64;
    loop {
        let inbound = match tokio::time::timeout(idle, io.recv_inbound()).await {
            Ok(r) => r?,
            Err(_) => return Err(NetError::Timeout),
        };
        match inbound {
            Inbound::Data(chunk) => {
                if chunk.stream_id != begin.stream_id {
                    // A chunk for a stream this side never accepted is not part of
                    // this conversation and cannot corrupt it. It arrives when a
                    // sender that gave up on an earlier transfer had bytes still
                    // queued on the socket: dropping the *foreign* chunk keeps that
                    // one dead transfer from poisoning the next one, which is what
                    // an earlier milestone did - fail transfer N, then fail every
                    // transfer after it on the same session.
                    eprintln!(
                        "udb-transfer ts={} stream={} ev=ignored_chunk foreign={}",
                        now_ms(),
                        begin.stream_id,
                        chunk.stream_id
                    );
                    continue;
                }
                if chunk.data.len() > MAX_ROUTED_CHUNK_BYTES {
                    return Err(NetError::Integrity);
                }
                // The offset must continue exactly where the last byte landed,
                // and the sequence number must match the same arithmetic. A
                // replayed chunk fails the first test, a renumbered one the
                // second, and neither can silently rewrite bytes already stored.
                if chunk.offset != *received {
                    return Err(NetError::Integrity);
                }
                if chunk.seq != chunk.offset / chunk_size {
                    return Err(NetError::Integrity);
                }
                if !chunk.verify() {
                    return Err(NetError::Integrity);
                }
                file.write_all(&chunk.data).await?;
                hasher.update(&chunk.data);
                *received += chunk.data.len() as u64;
                progress(*received);
                if chunk.final_chunk {
                    return Ok(());
                }
                // Room has been made, so the sender may fill it. Granting a
                // quarter of the window at a time keeps the credit traffic at a
                // fraction of the data traffic without letting the sender stall
                // on an empty window.
                since_grant += 1;
                if since_grant >= CREDIT_GRANT_CHUNKS {
                    io.send_env(&credit_envelope(begin.stream_id, since_grant)?).await?;
                    since_grant = 0;
                }
            }
            Inbound::Control(env) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                // Credit is the sender's business; a receiver that is handed one has
                // nothing to do with it, and the transfer is not thereby broken.
                MessageType::TransferCredit => continue,
                MessageType::TransferCancel => {
                    return Err(NetError::Denied("cancelled by sender".into()))
                }
                k => {
                    return Err(NetError::Denied(format!(
                        "unexpected {} in the middle of a transfer",
                        message_type_name(k)
                    )));
                }
            },
        }
    }
}

fn message_type_name(t: MessageType) -> String {
    match serde_json::to_string(&t) {
        Ok(s) => s.trim_matches('"').to_string(),
        Err(_) => format!("{t:?}"),
    }
}

fn staged_path(final_path: &Path) -> PathBuf {
    let name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    final_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{name}.part"))
}

fn unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let ext = path.extension().map(|e| e.to_string_lossy().into_owned());
    for i in 1..1000 {
        let name = match &ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}
