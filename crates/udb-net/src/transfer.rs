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
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use udb_proto::messages::{
    TransferAcceptPayload, TransferBeginPayload, TransferCancelPayload, TransferCompletePayload,
    TransferCreditPayload, TransferPausePayload, TransferPausedPayload, TransferResultPayload,
    TransferResumePayload,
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
/// How long a sender waits for the receiver to confirm a pause. The receiver is
/// alive if the session is alive, so this is a guard against a peer that stops
/// answering the pause handshake, not against slow disk.
pub const DEFAULT_PAUSE_WAIT: Duration = Duration::from_secs(30);
/// How long either side holds a confirmed pause before it gives the transfer up.
/// A paused transfer costs no CPU and no queue growth, but it does hold the
/// session's one transfer slot, so it is not free forever.
pub const DEFAULT_PAUSE_HOLD: Duration = Duration::from_secs(3600);

/// What this device's user wants a running transfer to do next.
///
/// A *desired state*, not an event: pressing Pause twice leaves one `Paused`, and
/// pressing Resume after that leaves one `Running`. That is what makes pause,
/// resume and cancel idempotent by construction rather than by bookkeeping, and it
/// means a command that arrives while the transfer is somewhere it cannot go is
/// simply the state the transfer is already in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferIntent {
    Running,
    Paused,
    Cancelled,
}

/// The lifecycle of a transfer, as this side can prove it.
///
/// Every value here is reached because of a frame, a byte count or a digest - never
/// because a button was pressed. `Paused` in particular means the *peer* confirmed
/// an offset; the local wish to pause is `Pausing` until then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStage {
    /// Reading the file to compute its digest.
    Hashing,
    /// Metadata sent; waiting for the peer's yes or no.
    AwaitingAccept,
    /// Sending or receiving chunks under a credit window.
    Streaming,
    /// All bytes sent; waiting for the peer's own digest.
    AwaitingResult,
    /// A pause was asked for; the boundary has not been confirmed yet.
    Pausing,
    /// The peer confirmed this offset; no data is in flight.
    Paused,
    /// The source was re-proved; waiting for the receiver's resume offset.
    Resuming,
    /// Verification of the whole file, before anything is published.
    Verifying,
    /// A stop was asked for; handles are still being closed.
    Cancelling,
    /// Ended by a user or a peer, with no published file and the session intact.
    Cancelled,
    /// The session died mid-transfer. Never `Paused`: nothing can be confirmed.
    Interrupted,
    /// An integrity, protocol, timeout or local error ended it. Terminal.
    Failed,
    /// The peer's digest matched.
    Done,
}

/// What this side knows about one live transfer, readable without racing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStatus {
    pub stage: TransferStage,
    /// Bytes proved by *this* side: framed onto the session as a sender, written to
    /// disk as a receiver. It is the offset a resume starts from.
    pub offset: u64,
    /// The epoch in force. Zero until the receiver opens one.
    pub generation: u64,
    /// True once the peer has named an epoch, which is the only evidence that it
    /// can pause at all. An M3 peer never sets this, and the control for that
    /// transfer stays unavailable rather than promising a handshake nobody answers.
    pub peer_controls: bool,
    /// Why the transfer is where it is, for the user. Never file content.
    pub message: Option<String>,
    /// Where the bytes this side has proved are staged, for a receiver. It is what
    /// makes a deliberate resume after a disconnect possible in this process, and
    /// it means nothing at all after the process is gone.
    pub part_path: Option<PathBuf>,
    /// The digest of the first `offset` bytes of that file, as this side computed it.
    pub prefix_sha256: Option<String>,
}

impl Default for TransferStatus {
    fn default() -> Self {
        Self {
            stage: TransferStage::Hashing,
            offset: 0,
            generation: 0,
            peer_controls: false,
            message: None,
            part_path: None,
            prefix_sha256: None,
        }
    }
}

/// The application's handle on a transfer it is running.
///
/// One clone per holder, one shared wish. The transfer task reads it at chunk
/// boundaries and while it waits, so a press is honoured at the next boundary
/// rather than in the middle of a chunk; and the task writes `status`, so what the
/// screen shows is what the protocol reached.
#[derive(Debug, Clone)]
pub struct TransferControl {
    sender: Arc<tokio::sync::watch::Sender<TransferIntent>>,
    status: Arc<std::sync::Mutex<TransferStatus>>,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferControl {
    pub fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(TransferIntent::Running);
        Self {
            sender: Arc::new(tx),
            status: Arc::new(std::sync::Mutex::new(TransferStatus::default())),
        }
    }

    /// Ask this transfer to go to a state. Repeated asks are free: the wish is a
    /// single slot, so no queue grows and no stale command survives.
    ///
    /// One thing cannot be asked for: a stop that has already been asked for is not
    /// taken back. Ending a transfer spends it, so a resume - or the engine spending a
    /// pause it just confirmed - must not lift a cancel that arrived a moment earlier.
    pub fn wish(&self, intent: TransferIntent) {
        let _ = self.sender.send_if_modified(|current| {
            if *current == TransferIntent::Cancelled || *current == intent {
                false
            } else {
                *current = intent;
                true
            }
        });
    }

    pub fn pause(&self) {
        self.wish(TransferIntent::Paused)
    }

    pub fn resume(&self) {
        self.wish(TransferIntent::Running)
    }

    pub fn cancel(&self) {
        self.wish(TransferIntent::Cancelled)
    }

    pub fn intent(&self) -> TransferIntent {
        *self.sender.borrow()
    }

    pub fn status(&self) -> TransferStatus {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn stage(&self) -> TransferStage {
        self.status().stage
    }

    /// Record how the transfer ended, from the error that ended it.
    ///
    /// A cancellation is not a failure: it is what the user asked for, and reporting
    /// it as a fault would teach the wrong lesson. A session that died is neither: it
    /// is an interruption, which is the one ending that keeps a staged file worth
    /// proving again.
    fn ended(&self, e: &NetError, offset: u64) {
        let stage = match e {
            _ if session_lost(e) => TransferStage::Interrupted,
            NetError::Denied(why) if why.contains("cancel") => TransferStage::Cancelled,
            _ => TransferStage::Failed,
        };
        if !is_terminal(self.stage()) {
            self.set(stage, offset, Some(&e.to_string()));
        }
    }

    /// A fresh view of the wish slot for one waiting transfer task.
    fn subscribe(&self) -> tokio::sync::watch::Receiver<TransferIntent> {
        self.sender.subscribe()
    }

    fn set(&self, stage: TransferStage, offset: u64, message: Option<&str>) {
        if let Ok(mut s) = self.status.lock() {
            s.stage = stage;
            s.offset = offset;
            if message.is_some() {
                s.message = message.map(str::to_string);
            }
        }
    }

    fn note_epoch(&self, generation: u64, peer_controls: bool) {
        if let Ok(mut s) = self.status.lock() {
            s.generation = generation;
            s.peer_controls = peer_controls;
        }
    }

    /// Record where the receiver's proved bytes are, and what they hash to.
    fn set_staged(&self, part_path: Option<PathBuf>, prefix_sha256: Option<String>) {
        if let Ok(mut s) = self.status.lock() {
            s.part_path = part_path;
            s.prefix_sha256 = prefix_sha256;
        }
    }
}

/// The destination a staged file will be renamed into, or `None` when the name does
/// not follow this engine's own `<name>.part` rule.
fn published_path_of(part: &Path) -> Option<PathBuf> {
    let name = part.file_name()?.to_string_lossy().into_owned();
    let stem = name.strip_suffix(".part")?;
    Some(part.parent().unwrap_or_else(|| Path::new(".")).join(stem))
}

/// The staged file a receiver keeps when a transfer pauses or is interrupted.
///
/// Held in this process only: M4 resumes a transfer the application is still
/// running, and M5 owns anything that has to survive a restart. `prefix_sha256` is
/// what makes the retained `.part` file provable rather than merely plausible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedReceive {
    pub stream_id: u64,
    pub generation: u64,
    pub name: String,
    pub size: u64,
    pub chunk_size: u32,
    /// The whole-file digest the sender declared at the original announcement.
    pub file_sha256: String,
    pub part_path: PathBuf,
    /// Bytes proved written and flushed before the pause.
    pub written: u64,
    pub prefix_sha256: String,
}

/// Local context for the receiving half of a transfer.
#[derive(Debug, Default)]
pub struct ReceiveOptions {
    pub control: Option<TransferControl>,
    /// Set when the announcement claims a resume this process can account for.
    pub parked: Option<ParkedReceive>,
    /// Set when this device intends to still know where a transfer stands after it has
    /// been restarted. Without it the loop is the one M4 shipped, promise-free.
    pub checkpoints: Option<DurableCheckpoints>,
}

/// Bytes accepted between two durable checkpoints.
///
/// 4 MiB is 64 chunks of the default size, so one sync and one transaction are
/// amortised across 64 chunks rather than paid for every one of them, while a hard
/// crash costs at most the interval. It is deliberately far larger than M3's window:
/// flow control must never wait for it, and that is what keeps a 1 MiB window from
/// deadlocking against a 4 MiB promise.
pub const CHECKPOINT_BYTES: u64 = 4 << 20;

/// The three statements a checkpoint is made of, in the only order that gives the word
/// "durable" a meaning: the bytes are in the file, then they are on storage, then this
/// side promises them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurabilityEvent {
    /// About to flush and sync the staged file up to this offset.
    BeforeSync { offset: u64 },
    /// `offset` bytes reached storage. Nothing has promised them yet, and a restart
    /// that finds only this event has to discard whatever the file holds beyond it.
    Synced { offset: u64 },
    /// The transaction committed, so `offset` is now a number recovery may use.
    Committed {
        offset: u64,
        prefix_sha256: String,
        generation: u64,
    },
}

/// What this side asks the application to write down for one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointProposal {
    pub offset: u64,
    /// The digest of exactly the first `offset` bytes of the staged file: the proof a
    /// later run re-hashes against, rather than a length it has to trust.
    pub prefix_sha256: String,
    /// The epoch those bytes arrived in, so a resume can tell a stale row from a live one.
    pub generation: u64,
}

/// The application's half of a checkpoint: write this promise down so a restart can read
/// it back, in one transaction. An error means no promise exists, and the receive stops.
pub type CheckpointCommit = Arc<dyn Fn(&CheckpointProposal) -> Result<()> + Send + Sync>;

/// A witness to the three statements a checkpoint is made of. Told what happened, able to
/// change nothing.
pub type DurabilityObserver = Arc<dyn Fn(&DurabilityEvent) + Send + Sync>;

/// What this side vouches for at the moment it is about to publish: the whole declared
/// file is on the staged path and its digest is the one the transfer agreed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionProof {
    pub size: u64,
    pub file_sha256: String,
    pub generation: u64,
}

/// The application's record that publication has begun, before the name changes.
pub type MarkCompleting = Arc<dyn Fn(&CompletionProof) -> Result<()> + Send + Sync>;

/// The receiving loop's durability seam.
///
/// The engine owns no database: it knows what it wrote and what it synced, and only the
/// application knows how to make that outlive it. This is where the two meet. `observe`
/// is told what happened and cannot change it - the crash-injection tests hang their
/// injections on it, and a production caller can log the same three points.
pub struct DurableCheckpoints {
    /// One transaction: record this checkpoint and advance the transfer to it. An error
    /// means no promise could be made, and the receive stops rather than keep accepting
    /// bytes this device cannot account for afterwards.
    pub commit: CheckpointCommit,
    /// How many bytes to accept between promises. `CHECKPOINT_BYTES` is the product
    /// value; a smaller one only means more promises, never fewer.
    pub interval: u64,
    pub observe: Option<DurabilityObserver>,
    /// Called between "verified" and "renamed", so a restart can tell a finished transfer
    /// from an interrupted one. An error here stops publication: see the call site.
    pub publishing: Option<MarkCompleting>,
}

impl std::fmt::Debug for DurableCheckpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurableCheckpoints")
            .field("interval", &self.interval)
            .field("observed", &self.observe.is_some())
            .finish()
    }
}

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
    /// The offset this side believes the receiver holds, for a transfer resumed
    /// after the session went away. 0 for a fresh transfer. It is a claim: the
    /// receiver answers with its own proven offset and this side seeks there.
    pub resume_from: u64,
    pub accept_timeout: Duration,
    pub result_timeout: Duration,
    /// Set when the application wants to be able to pause or cancel this transfer
    /// while it runs. Without it the transfer behaves exactly as it did in M3.
    pub control: Option<TransferControl>,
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
            control: None,
        }
    }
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
    /// The digest of the source as it was read for *this* pass. For an
    /// uninterrupted transfer it is the same as `sha256`; after a resume it is
    /// what proves the file had not changed underneath the transfer.
    pub source_sha256: String,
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
///
/// Public because the application needs this digest *before* it writes the row that a restart
/// will revalidate: an engine-private hash meant the announced digest could only be recorded
/// after the peer's verdict, so a sender killed mid-transfer had no digest on its row and
/// startup recovery had to refuse it. The engine still hashes for itself - that pass is what
/// the announcement carries - and a resume re-proves the source again.
pub async fn hash_file(path: &Path) -> Result<String> {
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

/// The receiver's answer, which is also the only thing that can open an epoch or
/// name a resume offset. `generation` is absent when this side is answering an
/// M3-era peer that never asked for one, and then the peer keeps the M3 behaviour
/// it has, with no pause offered.
fn accept_envelope(
    stream_id: u64,
    accepted: bool,
    reason: Option<&str>,
    resume_from: u64,
    generation: Option<u64>,
) -> Result<Envelope> {
    let p = TransferAcceptPayload {
        stream_id,
        accepted,
        reason: reason.map(str::to_string),
        // This side's own bound, in chunks: see `crate::endpoint::DATA_QUEUE_DEPTH`.
        window_chunks: if accepted { TRANSFER_WINDOW_CHUNKS as u64 } else { 0 },
        resume_from: if accepted { resume_from } else { 0 },
        generation,
    };
    Ok(Envelope::new(
        MessageType::TransferAccept,
        format!("accept-{stream_id}-{resume_from}-{}", generation.unwrap_or(0)),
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
///
/// A blocked producer is also where a pause and a cancel have to land, or the user
/// could not stop a transfer that is waiting for room: a window that will not empty
/// is exactly the case where stopping matters.
enum CreditEvent {
    Granted(u64),
    /// The peer asked this side to pause.
    Pause,
    Intent(TransferIntent),
}

async fn wait_for_credit<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    patience: Duration,
    epoch: Option<u64>,
    control: Option<&TransferControl>,
    wish: &mut Wish,
    last_grant: &mut Option<String>,
) -> Result<CreditEvent> {
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        match wake(io, wish, control, left).await {
            Wake::Lost(e) => return Err(e),
            Wake::Timeout => return Err(NetError::Timeout),
            Wake::Intent(intent) => return Ok(CreditEvent::Intent(intent)),
            Wake::Frame(Inbound::Data(_)) => continue,
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                // A sender that is told to stop, or already handed a verdict, must
                // stop waiting for room that is now pointless. Requirement 8:
                // cancellation and failure release a blocked producer.
                MessageType::TransferCancel => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                MessageType::TransferResult => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    let v = serde_json::from_value::<TransferResultPayload>(env.payload)
                        .map_err(NetError::Json)?;
                    return Err(NetError::Denied(format!(
                        "the receiver ended the transfer while this side waited for room: {}",
                        v.message
                    )));
                }
                MessageType::TransferPause => {
                    if names_this_stream(&env, stream_id) && is_current_epoch(&env, epoch) {
                        return Ok(CreditEvent::Pause);
                    }
                }
                MessageType::TransferCredit => {
                    if let Ok(p) =
                        serde_json::from_value::<TransferCreditPayload>(env.payload.clone())
                    {
                        // A grant from an epoch this side has left is stale and
                        // authorizes nothing, and a second copy of a grant it has
                        // already applied cannot be told apart from a new one by
                        // count alone - so a grant is only believed while the epoch
                        // matches, and the frame's own id marks it as already used.
                        if p.stream_id == stream_id
                            && (p.generation.is_none() || p.generation == epoch)
                        {
                            // Only a numbered grant (an M4 peer) can be recognised as
                            // a repeat. A peer that predates transfer control numbers
                            // nothing, and its grants are applied exactly as in M3.
                            if p.generation.is_some()
                                && Some(env.id.as_str()) == last_grant.as_deref()
                            {
                                eprintln!(
                                    "udb-transfer ts={} stream={stream_id} \
                                     ev=duplicate_credit id={} ignored",
                                    now_ms(),
                                    env.id
                                );
                                continue;
                            }
                            *last_grant = Some(env.id.clone());
                            return Ok(CreditEvent::Granted(p.chunks));
                        }
                    }
                }
                other => {
                    // Anything else the peer sends while we wait is not part of this
                    // conversation; keep waiting rather than end the session.
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=ignored_while_paced kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                }
            },
        }
    }
}

/// The three things a waiting endpoint of a transfer can be woken by.
enum Wake {
    Frame(Inbound),
    Intent(TransferIntent),
    Timeout,
    Lost(NetError),
}

/// This side's view of the user's wish: the wake-up that follows a change, plus the
/// value this side has already acted on.
///
/// The second half is not bookkeeping for its own sake. A transfer parked in a pause
/// differs permanently from the wish that started it, so a wait that asked "is the
/// wish still different?" would return instantly, forever - a paused transfer burning
/// a core while its user thinks it is resting. Comparing against the value already
/// seen is what makes the wait sleep until something actually changes.
struct Wish {
    rx: Option<tokio::sync::watch::Receiver<TransferIntent>>,
    seen: TransferIntent,
}

impl Wish {
    fn new(control: Option<&TransferControl>) -> Self {
        Self {
            rx: control.map(|c| c.subscribe()),
            seen: control.map(|c| c.intent()).unwrap_or(TransferIntent::Running),
        }
    }

    /// Record that this side has acted on a wish, so the next wait sleeps.
    fn note(&mut self, intent: TransferIntent) {
        self.seen = intent;
    }
}

/// Wait for the peer's next frame, for this device's user to change their mind, or
/// for the clock - without polling any of them.
///
/// The wish is level-triggered: a value set while this side was busy is caught by the
/// check before parking, and every wake records what it saw. A session that dies
/// closes the inbound queue, which is what releases every wait in a transfer: there is
/// no wait here that can outlive the socket.
async fn wake<I: TransferIo + ?Sized>(
    io: &mut I,
    wish: &mut Wish,
    control: Option<&TransferControl>,
    patience: Duration,
) -> Wake {
    if let Some(c) = &control {
        let now = c.intent();
        if now != wish.seen {
            wish.note(now);
            return Wake::Intent(now);
        }
    }
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Wake::Timeout;
        }
        let changed = async {
            match wish.rx.as_mut() {
                Some(rx) => {
                    let _ = rx.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            r = io.recv_inbound() => {
                return match r { Ok(f) => Wake::Frame(f), Err(e) => Wake::Lost(e) };
            }
            _ = changed => {
                if let Some(c) = &control {
                    let now = c.intent();
                    if now != wish.seen {
                        wish.note(now);
                        return Wake::Intent(now);
                    }
                }
            }
            _ = tokio::time::sleep(left) => return Wake::Timeout,
        }
    }
}

/// Read this side's wish and record that it was read, so the next wait sleeps
/// until the user actually changes their mind.
fn observe(control: Option<&TransferControl>, wish: &mut Wish) -> TransferIntent {
    if let Some(c) = control {
        let now = c.intent();
        wish.note(now);
        now
    } else {
        wish.seen
    }
}

/// True when a control frame belongs to the epoch this side is in, or names none
/// because the peer predates transfer control.
fn is_current_epoch(env: &Envelope, epoch: Option<u64>) -> bool {
    let named = env
        .payload
        .get("generation")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    match epoch {
        // A peer that never opened an epoch cannot be contradicted about one.
        None => true,
        Some(current) => named == current,
    }
}

/// True when a control frame is about this transfer. A frame naming another stream
/// id belongs to a conversation that already ended, and letting it speak here is how
/// one failed transfer poisons the next one on the same session - which M3 tolerated
/// because a transfer was short-lived, and M4 cannot, because a paused transfer lives
/// long enough to hear from dead ones.
fn names_this_stream(env: &Envelope, stream_id: u64) -> bool {
    match env.payload.get("stream_id").and_then(|v| v.as_u64()) {
        Some(seen) => seen == stream_id,
        None => false,
    }
}

/// The peer's own words for why it cancelled, or the honest default.
fn cancel_reason_of(env: &Envelope) -> String {
    env.payload
        .get("reason")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| "cancelled by the other device".into())
}

/// A credit grant, numbered so that two grants of the same size are two different
/// frames. The number is the count of grants this side has issued for this epoch:
/// without it, every grant of `CREDIT_GRANT_CHUNKS` chunks would carry an identical
/// id, and the duplicate check a resume depends on would refuse the second real
/// grant as though it were a replay of the first.
fn credit_envelope(
    stream_id: u64,
    chunks: u64,
    generation: Option<u64>,
    grant_no: u64,
) -> Result<Envelope> {
    let p = TransferCreditPayload { stream_id, chunks, generation };
    Ok(Envelope::new(
        MessageType::TransferCredit,
        format!(
            "credit-{stream_id}-{chunks}-{}-{grant_no}",
            generation.unwrap_or(0)
        ),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Either direction: ask for this transfer to stop at its next boundary.
fn pause_envelope(stream_id: u64, generation: u64) -> Result<Envelope> {
    let p = TransferPausePayload { stream_id, generation };
    Ok(Envelope::new(
        MessageType::TransferPause,
        format!("pause-{stream_id}-{generation}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Sender -> receiver: this is the boundary; `offset` bytes were sent in total.
fn paused_envelope(stream_id: u64, generation: u64, offset: u64) -> Result<Envelope> {
    let p = TransferPausedPayload { stream_id, generation, offset };
    Ok(Envelope::new(
        MessageType::TransferPaused,
        format!("paused-{stream_id}-{generation}-{offset}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Receiver -> sender: `offset` bytes are on my disk, flushed, for this epoch.
fn pause_ok_envelope(stream_id: u64, generation: u64, offset: u64) -> Result<Envelope> {
    let p = TransferPausedPayload { stream_id, generation, offset };
    Ok(Envelope::new(
        MessageType::TransferPauseOk,
        format!("pause-ok-{stream_id}-{generation}-{offset}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Sender -> receiver: this transfer should continue, from the offset you prove.
fn resume_envelope(stream_id: u64, generation: u64) -> Result<Envelope> {
    let p = TransferResumePayload { stream_id, generation };
    Ok(Envelope::new(
        MessageType::TransferResume,
        format!("resume-{stream_id}-{generation}"),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Either direction: stop this transfer for good.
fn cancel_envelope(stream_id: u64, reason: &str, generation: Option<u64>) -> Result<Envelope> {
    let p = TransferCancelPayload {
        stream_id,
        reason: Some(reason.to_string()),
        generation,
    };
    Ok(Envelope::new(
        MessageType::TransferCancel,
        format!("cancel-{stream_id}-{}", generation.unwrap_or(0)),
        0,
        serde_json::to_value(&p).map_err(NetError::Json)?,
    ))
}

/// Re-read the first `len` bytes of a file, and hand back the hash state that
/// results, its digest, and the file's real total length.
///
/// One pass, one chunk buffer, so the proof of a staged file costs a read and not a
/// copy. Returning the *state* rather than only the digest is deliberate: the bytes
/// this side just verified are what the rest of the file continues to hash onto, so
/// proving the prefix and resuming the hash are the same work.
async fn rehash_prefix(path: &Path, len: u64) -> Result<(Sha256, String, u64)> {
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE as usize];
    let mut left = len;
    loop {
        if left == 0 {
            break;
        }
        let want = (left as usize).min(buf.len());
        let n = read_fill(&mut file, &mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        left -= n as u64;
    }
    let total = file.metadata().await?.len();
    let digest = hex::encode(hasher.clone().finalize());
    Ok((hasher, digest, total))
}

/// A state a transfer cannot leave. Something that ended is not resumable, not
/// reorderable, and not re-endable by a late frame - which is why a duplicate command
/// that reaches a terminal transfer is simply refused.
fn is_terminal(stage: TransferStage) -> bool {
    matches!(
        stage,
        TransferStage::Done
            | TransferStage::Cancelled
            | TransferStage::Failed
            | TransferStage::Interrupted
    )
}

/// True when an error means the session is gone, however the TLS layer chose to say
/// it. A closed queue and an unexpected EOF are the same fact on this side: there is
/// nobody left to talk to, and a transfer must stop rather than pretend otherwise.
fn session_lost(e: &NetError) -> bool {
    match e {
        NetError::Closed => true,
        NetError::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

/// Report one moment of the transfer: to the screen, and into the status this
/// device's application reads to decide which controls are valid.
fn report<F>(
    control: Option<&TransferControl>,
    progress: &mut F,
    stage: TransferStage,
    sent: u64,
    total: u64,
    message: Option<&str>,
) where
    F: FnMut(&TransferProgress) + Send,
{
    if let Some(c) = &control {
        c.set(stage, sent, message);
    }
    progress(&TransferProgress {
        stage,
        bytes_sent: sent,
        total_bytes: total,
    });
}

/// Stop this transfer for good, from this side: tell the peer, close what the
/// caller holds by dropping it, and say why in the error the application shows.
async fn cancel_send<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    reason: &str,
    epoch: Option<u64>,
    control: Option<&TransferControl>,
    sent: u64,
) -> NetError {
    if let Some(c) = &control {
        c.set(TransferStage::Cancelling, sent, Some(reason));
    }
    if let Ok(env) = cancel_envelope(stream_id, reason, epoch) {
        if let Err(err) = io.send_env(&env).await {
            eprintln!(
                "udb-transfer ts={} stream={stream_id} ev=cancel_send_failed reason={err}",
                now_ms()
            );
        }
    }
    if let Some(c) = &control {
        c.set(TransferStage::Cancelled, sent, Some(reason));
    }
    eprintln!(
        "udb-transfer ts={} stream={stream_id} ev=cancelled bytes={sent} reason={reason}",
        now_ms()
    );
    NetError::Denied(reason.to_string())
}

/// Trace for a frame this side saw, recognized, and refused to act on because it
/// belongs to another transfer.
fn log_stale(stream_id: u64, kind: MessageType) {
    eprintln!(
        "udb-transfer ts={} stream={stream_id} ev=stale_message kind={}",
        now_ms(),
        message_type_name(kind)
    );
}

/// Wait for the receiver's `transfer_accept`, answering heartbeats and refusing to
/// read a stale or duplicate one as an answer to this conversation.
///
/// `open_epoch` is the epoch this side is in. For a resume, the answer must open a
/// *later* one, because that acceptance is also the fresh credit window; a copy of
/// the epoch being resumed from authorizes nothing and is ignored. A cancel - from
/// the wire or from this device's user - releases the wait, so a transfer cannot
/// strand itself waiting for a yes that is no longer coming.
async fn await_acceptance<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    patience: Duration,
    open_epoch: Option<u64>,
    later_only: bool,
    control: Option<&TransferControl>,
    wish: &mut Wish,
) -> Result<TransferAcceptPayload> {
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        match wake(io, wish, control, left).await {
            Wake::Lost(e) => return Err(e),
            Wake::Timeout => return Err(NetError::Timeout),
            Wake::Intent(TransferIntent::Cancelled) => {
                // The peer is holding an offer this side no longer wants. Say so on
                // the session rather than walking away and letting it wait.
                return Err(cancel_send(
                    io,
                    stream_id,
                    "cancelled while waiting for the answer",
                    open_epoch,
                    control,
                    0,
                )
                .await);
            }
            // A pause asked for before the answer arrives cannot be honoured: no
            // epoch has opened yet, so there is nothing to stop at. The wish stays
            // set and lands at the first chunk boundary of the transfer instead.
            Wake::Intent(_) => continue,
            Wake::Frame(Inbound::Data(_)) => continue,
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                MessageType::TransferAccept => {
                    let Ok(p) = serde_json::from_value::<TransferAcceptPayload>(env.payload) else {
                        continue;
                    };
                    if p.stream_id != stream_id {
                        return Err(NetError::Denied(format!(
                            "acceptance for the wrong stream {}",
                            p.stream_id
                        )));
                    }
                    if later_only {
                        let newer = match (p.generation, open_epoch) {
                            (Some(g), Some(current)) => g > current,
                            (Some(_), None) => true,
                            (None, _) => false,
                        };
                        if !newer {
                            eprintln!(
                                "udb-transfer ts={} stream={stream_id} ev=stale_control \
                                 kind=accept epoch={:?} current={open_epoch:?}",
                                now_ms(),
                                p.generation
                            );
                            continue;
                        }
                    }
                    return Ok(p);
                }
                MessageType::TransferCancel => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                MessageType::TransferResult => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    let v = serde_json::from_value::<TransferResultPayload>(env.payload)
                        .map_err(NetError::Json)?;
                    return Err(NetError::Denied(format!(
                        "the receiver ended the transfer: {}",
                        v.message
                    )));
                }
                other => {
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=ignored_while_awaiting kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                }
            },
        }
    }
}

/// Where the sender stands after a pause and a negotiated resume.
struct Resumed {
    offset: u64,
    seq: u64,
    window: u64,
    epoch: Option<u64>,
}

/// Run the sender's half of a pause, then wait and renegotiate a resume.
///
/// The boundary this side names is the number of bytes it has framed onto the
/// session, and it is only named once, after the chunk in hand went out and before
/// another is read. The receiver drains to that number and answers with the bytes
/// it can prove on its own disk; the two must be the same or the transfer fails
/// rather than resuming from a guess.
#[allow(clippy::too_many_arguments)]
async fn sender_pause<I, F>(
    io: &mut I,
    req: &TransferRequest,
    size: u64,
    announced_sha: &str,
    epoch: u64,
    sent_total: u64,
    initiated_locally: bool,
    started: std::time::Instant,
    control: Option<&TransferControl>,
    wish: &mut Wish,
    progress: &mut F,
) -> Result<Resumed>
where
    I: TransferIo + ?Sized,
    F: FnMut(&TransferProgress) + Send,
{
    let stream_id = req.stream_id;
    if initiated_locally {
        // The peer only stops because it was told to. A press on this screen is
        // also a message on the session, and it goes first: the request, then the
        // boundary it produces.
        io.send_env(&pause_envelope(stream_id, epoch)?).await?;
    }
    io.send_env(&paused_envelope(stream_id, epoch, sent_total)?)
        .await?;
    report(
        control,
        progress,
        TransferStage::Pausing,
        sent_total,
        size,
        None,
    );

    // Drain confirmation. Nothing is read from the source while this waits, so the
    // only bytes in flight are the ones already inside the receiver's window.
    let mut confirmed: Option<u64> = None;
    let drain_deadline = tokio::time::Instant::now() + DEFAULT_PAUSE_WAIT;
    while confirmed.is_none() {
        let left = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        match wake(io, wish, control, left).await {
            Wake::Lost(e) => return Err(e),
            Wake::Timeout => return Err(NetError::Timeout),
            Wake::Intent(TransferIntent::Cancelled) => {
                return Err(cancel_send(
                    io,
                    stream_id,
                    "cancelled while waiting for the pause to be confirmed",
                    Some(epoch),
                    control,
                    sent_total,
                )
                .await)
            }
            Wake::Intent(_) => continue,
            Wake::Frame(Inbound::Data(_)) => continue,
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                MessageType::TransferPause => {
                    // The peer asked at the same moment this side did. The boundary
                    // is already announced, so repeat it and keep waiting: a pause
                    // request answered twice is the same pause.
                    if names_this_stream(&env, stream_id) {
                        io.send_env(&paused_envelope(stream_id, epoch, sent_total)?)
                            .await?;
                    }
                }
                MessageType::TransferPauseOk => {
                    let Ok(p) = serde_json::from_value::<TransferPausedPayload>(env.payload) else {
                        continue;
                    };
                    if p.stream_id != stream_id || p.generation != epoch {
                        eprintln!(
                            "udb-transfer ts={} stream={stream_id} ev=stale_control \
                             kind=pause_ok epoch={}",
                            now_ms(),
                            p.generation
                        );
                        continue;
                    }
                    confirmed = Some(p.offset);
                }
                MessageType::TransferCancel => {
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                other => {
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=ignored_while_pausing kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                }
            },
        }
    }
    let resume_from = confirmed.expect("the loop only ends once it is set");
    // One number, one truth: the receiver may confirm exactly the bytes this side
    // framed. Anything else means a chunk this side sent was thrown away somewhere,
    // and resuming onto a gap would silently rewrite the middle of the file.
    if resume_from != sent_total {
        eprintln!(
            "udb-transfer ts={} stream={stream_id} ev=boundary_mismatch sent={sent_total} \
             confirmed={resume_from}",
            now_ms()
        );
        return Err(NetError::Integrity);
    }
    if let Some(c) = &control {
        c.set(TransferStage::Paused, resume_from, None);
    }
    eprintln!(
        "udb-transfer ts={} stream={stream_id} ev=paused epoch={epoch} offset={resume_from} \
         ms={}",
        now_ms(),
        started.elapsed().as_millis()
    );
    report(
        control,
        progress,
        TransferStage::Paused,
        resume_from,
        size,
        None,
    );

    // Hold. A paused transfer waits on the session's own queue, not on a timer, so
    // it costs no polling and releases the moment the socket dies or the user acts.
    loop {
        match wake(io, wish, control, DEFAULT_PAUSE_HOLD).await {
            Wake::Lost(e) => {
                if let Some(c) = &control {
                    c.set(TransferStage::Interrupted, resume_from, Some("the session ended"));
                }
                return Err(e);
            }
            Wake::Timeout => {
                return Err(cancel_send(
                    io,
                    stream_id,
                    "paused for too long without a resume",
                    Some(epoch),
                    control,
                    resume_from,
                )
                .await)
            }
            Wake::Intent(TransferIntent::Cancelled) => {
                return Err(
                    cancel_send(io, stream_id, "cancelled while paused", Some(epoch), control, resume_from)
                        .await,
                )
            }
            Wake::Intent(TransferIntent::Running) => {
                io.send_env(&resume_envelope(stream_id, epoch)?)
                    .await?;
                if let Some(c) = &control {
                    c.set(TransferStage::Resuming, resume_from, None);
                }
                let answered = await_acceptance(
                    io,
                    stream_id,
                    req.result_timeout,
                    Some(epoch),
                    true,
                    control,
                    wish,
                )
                .await?;
                return finish_resume(io, req, size, announced_sha, answered, control, wish, progress).await;
            }
            Wake::Intent(TransferIntent::Paused) => continue,
            Wake::Frame(Inbound::Data(chunk)) => {
                eprintln!(
                    "udb-transfer ts={} stream={stream_id} ev=ignored_chunk foreign={}",
                    now_ms(),
                    chunk.stream_id
                );
            }
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                MessageType::TransferPause => {
                    if names_this_stream(&env, stream_id) && is_current_epoch(&env, Some(epoch)) {
                        io.send_env(&paused_envelope(stream_id, epoch, sent_total)?)
                            .await?;
                    }
                }
                MessageType::TransferPauseOk => {
                    // A repeat of the confirmation this side already acted on.
                }
                // The receiver opened a fresh window on its own: the resume was
                // asked for at the receiving end. Adopt it, after proving the source.
                MessageType::TransferAccept => {
                    let Ok(p) = serde_json::from_value::<TransferAcceptPayload>(env.payload) else {
                        continue;
                    };
                    let newer = match (p.generation, Some(epoch)) {
                        (Some(g), Some(current)) => g > current,
                        _ => false,
                    };
                    if p.stream_id != stream_id || !p.accepted || !newer {
                        continue;
                    }
                    if let Some(c) = &control {
                        c.set(TransferStage::Resuming, resume_from, None);
                    }
                    return finish_resume(io, req, size, announced_sha, p, control, wish, progress).await;
                }
                MessageType::TransferCancel => {
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                other => {
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=ignored_while_paused kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                }
            },
        }
    }
}

/// Prove the source is still the file the announcement promised, then position the
/// sender at the offset the receiver confirmed.
///
/// This is the step that makes a resumed file byte-identical to an uninterrupted
/// one: the length is re-checked and the whole file is hashed again, so a source
/// edited while paused cannot be resumed onto a digest that no longer describes it.
#[allow(clippy::too_many_arguments)]
async fn finish_resume<I: TransferIo + ?Sized, F>(
    io: &mut I,
    req: &TransferRequest,
    size: u64,
    announced_sha: &str,
    answered: TransferAcceptPayload,
    control: Option<&TransferControl>,
    _wish: &mut Wish,
    progress: &mut F,
) -> Result<Resumed>
where
    F: FnMut(&TransferProgress) + Send,
{
    let stream_id = req.stream_id;
    // The same clamp the announcement used, so the sequence numbers this side emits
    // still divide exactly into the offsets the receiver is checking.
    let chunk_size = (req.chunk_size.max(1) as usize).min(MAX_ROUTED_CHUNK_BYTES) as u64;
    let now_size = tokio::fs::metadata(&req.path).await?.len();
    if now_size != size {
        return Err(cancel_send(
            io,
            stream_id,
            "the source file changed size while the transfer was paused",
            answered.generation,
            control,
            answered.resume_from,
        )
        .await);
    }
    let source_sha = hash_file(&req.path).await?;
    if source_sha != announced_sha {
        return Err(cancel_send(
            io,
            stream_id,
            "the source file changed while the transfer was paused",
            answered.generation,
            control,
            answered.resume_from,
        )
        .await);
    }
    if answered.resume_from > size {
        return Err(NetError::Integrity);
    }
    let epoch = answered.generation;
    if let Some(c) = &control {
        c.note_epoch(epoch.unwrap_or(0), epoch.is_some());
        // The pause is spent. This side agreed to run again by seeking to the offset
        // the receiver named, so the wish that stopped it must not pull the transfer
        // back down at the next boundary: a resume started at the far end would
        // otherwise fight a button pressed here, forever.
        c.wish(TransferIntent::Running);
    }
    eprintln!(
        "udb-transfer ts={} stream={stream_id} ev=resumed epoch={:?} offset={} window={}",
        now_ms(),
        epoch,
        answered.resume_from,
        answered.window_chunks
    );
    report(
        control,
        progress,
        TransferStage::Streaming,
        answered.resume_from,
        size,
        None,
    );
    Ok(Resumed {
        offset: answered.resume_from,
        seq: answered.resume_from / chunk_size,
        window: answered.window_chunks,
        epoch,
    })
}

/// Send one file over an authenticated session and return both digests.
///
/// `progress` sees every stage change and every byte count, so a user can watch
/// real bytes rather than a made-up percentage. It is generic rather than `dyn`
/// because a transfer runs on a spawned task: the callback has to cross threads.
///
/// `req.control` is what makes this transfer controllable: pause and resume ride on
/// the same conversation, on the same session, and stop means the bytes stop rather
/// than the screen stopping. Without it the transfer runs exactly as it did before
/// transfer control existed, including toward a peer that does not implement it.
pub async fn send_transfer<I, F>(
    io: &mut I,
    req: &TransferRequest,
    progress: &mut F,
) -> Result<TransferReport>
where
    I: TransferIo + ?Sized,
    F: FnMut(&TransferProgress) + Send,
{
    let outcome = send_transfer_body(io, req, progress).await;
    // The net under every exit: no error may leave a transfer still looking like it
    // is running, because the screen would offer controls that cannot be honoured.
    if let (Err(e), Some(c)) = (&outcome, req.control.as_ref()) {
        let offset = c.status().offset;
        c.ended(e, offset);
    }
    outcome
}

async fn send_transfer_body<I, F>(
    io: &mut I,
    req: &TransferRequest,
    progress: &mut F,
) -> Result<TransferReport>
where
    I: TransferIo + ?Sized,
    F: FnMut(&TransferProgress) + Send,
{
    let control = req.control.clone();
    let mut wish = Wish::new(control.as_ref());
    let started = std::time::Instant::now();
    let size = tokio::fs::metadata(&req.path).await?.len();
    report(
        control.as_ref(),
        progress,
        TransferStage::Hashing,
        0,
        size,
        None,
    );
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
    report(
        control.as_ref(),
        progress,
        TransferStage::AwaitingAccept,
        0,
        size,
        None,
    );

    // Nothing leaves this side until the peer has said yes.
    let accepted = await_acceptance(
        io,
        req.stream_id,
        req.accept_timeout,
        None,
        false,
        control.as_ref(),
        &mut wish,
    )
    .await?;
    if !accepted.accepted {
        return Err(NetError::Denied(
            accepted
                .reason
                .unwrap_or_else(|| "declined by the receiver".into()),
        ));
    }
    let mut epoch = accepted.generation;
    if let Some(c) = &control {
        c.note_epoch(epoch.unwrap_or(0), epoch.is_some());
    }
    // The receiver's number when it named one. A peer that predates transfer
    // control names none, and only then does this side's own claim decide.
    let mut offset = if epoch.is_some() {
        accepted.resume_from
    } else {
        req.resume_from
    };
    if offset > size {
        return Err(NetError::Integrity);
    }
    let mut seq = offset / chunk_size as u64;

    let mut file = File::open(&req.path).await?;
    let mut buf = vec![0u8; chunk_size];
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).await?;
    }

    // Flow control. The receiver said how many chunks it can hold; this side never
    // puts more than that on the wire ahead of consumption, so a slow disk slows the
    // sender instead of overflowing a buffer and losing bytes. A window of zero is an
    // M1/M2 peer that does not do this, and the transfer behaves as it always did.
    let mut window = accepted.window_chunks;
    let mut in_flight = 0u64;
    // The id of the credit grant this side last acted on, so a second copy of the
    // same frame cannot buy room the receiver never offered.
    let mut last_grant: Option<String> = None;
    // The digest of the source as read for the pass that is running now.
    let mut source_sha = file_sha.clone();

    loop {
        // A pause is honoured between chunks, never inside one: a chunk that has
        // begun is already counted in the boundary this side is about to name.
        let wished = observe(control.as_ref(), &mut wish);
        if wished == TransferIntent::Cancelled {
            return Err(cancel_send(
                io,
                req.stream_id,
                "cancelled by this device",
                epoch,
                control.as_ref(),
                offset,
            )
            .await);
        }
        let mut pending_pause: Option<bool> = None;
        if wished == TransferIntent::Paused && epoch.is_some() {
            pending_pause = Some(true);
        }

        while window > 0 && in_flight >= window {
            match wait_for_credit(
                io,
                req.stream_id,
                req.result_timeout,
                epoch,
                control.as_ref(),
                &mut wish,
                &mut last_grant,
            )
            .await
            {
                Ok(CreditEvent::Granted(chunks)) => {
                    let chunks = chunks.min(window.max(1));
                    in_flight = in_flight.saturating_sub(chunks);
                }
                Ok(CreditEvent::Pause) => {
                    pending_pause.get_or_insert(false);
                    break;
                }
                Ok(CreditEvent::Intent(TransferIntent::Paused)) => {
                    pending_pause.get_or_insert(true);
                    break;
                }
                Ok(CreditEvent::Intent(TransferIntent::Cancelled)) => {
                    return Err(cancel_send(
                        io,
                        req.stream_id,
                        "cancelled while waiting for room",
                        epoch,
                        control.as_ref(),
                        offset,
                    )
                    .await);
                }
                Ok(CreditEvent::Intent(TransferIntent::Running)) => continue,
                Err(e) => {
                    // A local failure must not leave the peer waiting for the rest of
                    // a file that is gone.
                    let why = e.to_string();
                    let _ = io
                        .send_env(&cancel_envelope(req.stream_id, &why, epoch)?)
                        .await;
                    return Err(e);
                }
            }
        }

        if let Some(locally) = pending_pause.take() {
            let current = epoch.expect("a pause is only offered when an epoch is open");
            let after = sender_pause(
                io,
                req,
                size,
                &file_sha,
                current,
                offset,
                locally,
                started,
                control.as_ref(),
                &mut wish,
                progress,
            )
            .await?;
            offset = after.offset;
            seq = after.seq;
            window = after.window;
            epoch = after.epoch;
            in_flight = 0;
            last_grant = None;
            source_sha = file_sha.clone();
            file.seek(SeekFrom::Start(offset)).await?;
            if let Some(c) = &control {
                c.set(TransferStage::Streaming, offset, None);
            }
            continue;
        }

        let n = match read_fill(&mut file, &mut buf).await {
            Ok(n) => n,
            Err(e) => {
                let why = e.to_string();
                let _ = io
                    .send_env(&cancel_envelope(req.stream_id, &why, epoch)?)
                    .await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        let is_final = offset + n as u64 >= size;
        let chunk = Chunk::new(req.stream_id, seq, offset, buf[..n].to_vec(), is_final);
        if let Err(e) = io.send_chunk(&chunk).await {
            let why = e.to_string();
            let _ = io
                .send_env(&cancel_envelope(req.stream_id, &why, epoch)?)
                .await;
            return Err(e);
        }
        in_flight += 1;
        offset += n as u64;
        seq += 1;
        report(
            control.as_ref(),
            progress,
            TransferStage::Streaming,
            offset,
            size,
            None,
        );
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
    report(
        control.as_ref(),
        progress,
        TransferStage::Verifying,
        offset,
        size,
        None,
    );
    report(
        control.as_ref(),
        progress,
        TransferStage::AwaitingResult,
        offset,
        size,
        None,
    );

    // Every byte is sent and the summary is out. From here the receiver's verdict
    // decides: a press that arrives now cannot un-publish a file that got verified,
    // which is why the wait below does not stop on a cancel wish.
    let env = await_result(
        io,
        req.stream_id,
        req.result_timeout,
        control.as_ref(),
        &mut wish,
    )
    .await;
    let env = match env {
        Ok(env) => env,
        Err(e) => {
            if let Some(c) = &control {
                c.ended(&e, offset);
            }
            return Err(e);
        }
    };
    let result: TransferResultPayload =
        serde_json::from_value(env.payload).map_err(NetError::Json)?;
    if result.stream_id != req.stream_id {
        return Err(NetError::Denied(format!(
            "result for the wrong stream {}",
            result.stream_id
        )));
    }
    if !result.verified || result.actual_sha256 != file_sha {
        if let Some(c) = &control {
            c.set(TransferStage::Failed, offset, Some("the digests did not match"));
        }
        return Err(NetError::Integrity);
    }
    report(
        control.as_ref(),
        progress,
        TransferStage::Done,
        offset,
        size,
        None,
    );
    Ok(TransferReport {
        stream_id: req.stream_id,
        name,
        size,
        sha256: file_sha,
        received_sha256: result.actual_sha256,
        verified: true,
        bytes_sent: offset,
        source_sha256: source_sha,
    })
}

/// The receiver's verdict on the file it wrote.
///
/// A cancel wish is deliberately not honoured as an exit here: this side has sent
/// everything it has, and the only answer that means anything is the peer's digest.
/// A cancel *frame* is different - the peer ended the conversation, and its verdict
/// is therefore not coming.
async fn await_result<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    patience: Duration,
    control: Option<&TransferControl>,
    wish: &mut Wish,
) -> Result<Envelope> {
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        match wake(io, wish, control, left).await {
            Wake::Lost(e) => return Err(e),
            Wake::Timeout => return Err(NetError::Timeout),
            Wake::Intent(_) => continue,
            Wake::Frame(Inbound::Data(_)) => continue,
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                MessageType::TransferResult => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    return Ok(env);
                }
                MessageType::TransferCancel => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                other => {
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=ignored_while_awaiting_result \
                         kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                }
            },
        }
    }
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
        control: None,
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
/// leave this side holding the session's receive queue indefinitely. A *paused*
/// transfer is a different wait: it is not a missing sender, so the pause holds on
/// the epoch instead of on this timeout.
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
    receive_announced_file_with(io, begin, dest, idle, progress, &ReceiveOptions::default()).await
}

/// The same receive, with this side's control handle and, for a resumed transfer,
/// the record this process parked when the transfer paused or was interrupted.
#[allow(clippy::too_many_arguments)]
pub async fn receive_announced_file_with<I, F>(
    io: &mut I,
    begin: &TransferBeginPayload,
    dest: &Path,
    idle: Duration,
    progress: &mut F,
    opts: &ReceiveOptions,
) -> Result<Received>
where
    I: TransferIo + ?Sized,
    F: FnMut(u64) + Send,
{
    let control = opts.control.clone();
    let mut wish = Wish::new(control.as_ref());
    let name = sanitize_transfer_name(&begin.name);
    let stream_id = begin.stream_id;
    if let Err(e) = validate_begin(begin) {
        let _ = io
            .send_env(&accept_envelope(stream_id, false, Some(&reason_of(&e)), 0, None)?)
            .await;
        return Err(e);
    }

    // Where the resume claim came from, and whether this process can account for it.
    let parked = opts.parked.as_ref().filter(|p| p.stream_id == stream_id);
    if begin.resume_from != 0 && parked.is_none() {
        // No record, no proof, no resume. The sender's number is not evidence that
        // this device holds those bytes, so this side refuses rather than trusting it.
        let why = "this device has no paused transfer with that id to resume";
        let _ = io.send_env(&accept_envelope(stream_id, false, Some(why), 0, None)?)
            .await;
        return Err(NetError::Denied(why.into()));
    }
    let resumed = parked.is_some() && begin.resume_from != 0;
    if resumed {
        // The announcement that claims a resume has to be the *same* transfer, not
        // merely the same id: a peer cannot be allowed to re-announce a different
        // file, size or digest onto bytes this side already wrote for another.
        let p = parked.expect("a resume has a record");
        let same_file = p.file_sha256 == begin.file_sha256
            && p.size == begin.size
            && p.chunk_size == begin.chunk_size
            && sanitize_transfer_name(&p.name) == sanitize_transfer_name(&begin.name);
        if !same_file {
            let why = "the resumed announcement is not the transfer this device paused";
            let _ = io
                .send_env(&accept_envelope(stream_id, false, Some(why), 0, Some(p.generation))?)
                .await;
            return Err(NetError::Denied(why.into()));
        }
    }
    let final_path = if resumed {
        published_path_of(&parked.expect("a resume has a record").part_path)
            .unwrap_or_else(|| dest.to_path_buf())
    } else {
        unique_path(dest)
    };
    let part_path = if resumed {
        parked.expect("a resume has a record").part_path.clone()
    } else {
        staged_path(&final_path)
    };

    let mut hasher;
    let mut received: u64;
    let mut epoch: Option<u64>;
    // An `Option` because closing the handle is a step of the protocol, not an
    // accident: the staged file has to be provable on disk, and on Windows a file
    // this side still has open cannot be deleted or renamed out from under it.
    // Set the moment a pause is confirmed on disk: the proof that makes the staged
    // file worth keeping if the session dies.
    let mut pause_confirmed = false;
    let mut file: Option<File> = Some(if resumed {
        let p = parked.expect("a resume has a record");
        if p.written > begin.size {
            let why = "the resume offset is past the declared size of the file";
            let _ = io.send_env(&accept_envelope(stream_id, false, Some(why), 0, None)?)
                .await;
            return Err(NetError::Denied(why.into()));
        }
        // Prove the staged file before a single byte is appended to it: the length
        // must be the offset this side confirmed, and its own prefix must hash to
        // the digest recorded when the pause was agreed. A `.part` file is never
        // trusted because of its name.
        let (state, digest, total) = rehash_prefix(&p.part_path, p.written).await?;
        if total != p.written || digest != p.prefix_sha256 {
            let why = "the staged file no longer matches the transfer it belongs to";
            let _ = io.send_env(&accept_envelope(stream_id, false, 
Some(why), 0, Some(p.generation))?)
                .await;
            let _ = std::fs::remove_file(&p.part_path);
            return Err(NetError::Integrity);
        }
        if begin.resume_from != p.written {
            eprintln!(
                "udb-transfer ts={} stream={stream_id} ev=resume_claim_mismatch claim={} proven={}",
                now_ms(),
                begin.resume_from,
                p.written
            );
        }
        hasher = state;
        received = p.written;
        epoch = Some(p.generation + 1);
        OpenOptions::new().append(true).open(&p.part_path).await?
    } else {
        // A fresh transfer, including one whose sender decided to start over: the
        // staged file is created empty either way, so nothing old can ride in.
        hasher = Sha256::new();
        received = 0;
        epoch = Some(1);
        File::create(&part_path).await?
    });

    io.send_env(&accept_envelope(stream_id, true, None, received, epoch)?)
        .await?;
    if let Some(c) = &control {
        c.note_epoch(epoch.unwrap_or(0), true);
        c.set_staged(Some(part_path.clone()), None);
        c.set(TransferStage::Streaming, received, None);
    }
    if received > 0 {
        progress(received);
    }

    // The offset a checkpoint row already covers. A resume starts from the number its
    // parked record was built from, and both halves of M4 guarantee that number was
    // promised before it was ever answered: a pause syncs and commits before it replies,
    // and a restart's resume offset comes out of the reconciliation walk over committed
    // rows. So nothing is claimed durable here that a digest has not already vouched for.
    let mut durable = received;
    let checkpoints = opts.checkpoints.as_ref();

    // The pump is only a wait for bytes when there are bytes left to arrive. A
    // resume that starts at the end of the file has nothing to read, and waiting
    // for a chunk that cannot exist would time out a complete file.
    if resumed && received >= begin.size {
        // Nothing to collect: the staged file already holds the whole transfer.
    } else {
        let read_result = collect_chunks(
            io,
            &mut file,
            &mut hasher,
            &mut received,
            begin,
            &part_path,
            idle,
            progress,
            &mut epoch,
            control.as_ref(),
            &mut wish,
            &mut pause_confirmed,
            checkpoints,
            &mut durable,
        )
        .await;
        if let Err(e) = read_result {
            finish_failed(
                io,
                &mut file,
                &part_path,
                &e,
                received,
                begin,
                control.as_ref(),
                &hasher,
                pause_confirmed,
                &epoch,
                checkpoints,
                &mut durable,
            )
                .await;
            return Err(e);
        }
    }

    // The sender's own summary of the finished file, then our verdict on what we
    // actually hold. The wait gets a fresh deadline: a long transfer has already
    // spent the time it took to arrive. A cancel is honoured here, before the
    // rename, because nothing has been published yet; a cancel wish that arrives
    // after the rename cannot take the file back, and is not tried.
    if let Some(c) = &control {
        c.set(TransferStage::Verifying, received, None);
    }
    let declared = match await_completion(
        io,
        stream_id,
        DEFAULT_RESULT_TIMEOUT,
        control.as_ref(),
        &mut wish,
    )
    .await
    {
        Ok(env) => serde_json::from_value::<TransferCompletePayload>(env.payload)
            .map_err(NetError::Json)?
            .file_sha256,
        Err(e) => {
            finish_failed(
                io,
                &mut file,
                &part_path,
                &e,
                received,
                begin,
                control.as_ref(),
                &hasher,
                pause_confirmed,
                &epoch,
                checkpoints,
                &mut durable,
            )
                .await;
            return Err(e);
        }
    };

    if let Some(f) = file.as_mut() {
        f.flush().await?;
    }
    
    drop(file.take());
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
        if let Some(c) = &control {
            c.set(TransferStage::Failed, received, Some("digest or size mismatch"));
            c.set_staged(None, None);
        }
        return Err(NetError::Integrity);
    }

    // Between "verified" and "named" there is one moment a restart has to be able to tell
    // apart from a half-file, and the application's `completing` row is what says so. If
    // that record cannot be written, nothing is published: a delivered file no row will
    // ever acknowledge is worse for the user than a retry they can see, and it is the same
    // rule that stops the loop when a checkpoint is refused, applied at the last step.
    if let Some(publishing) = checkpoints.and_then(|c| c.publishing.as_ref()) {
        if let Err(why) = publishing(&CompletionProof {
            size: received,
            file_sha256: actual.clone(),
            generation: epoch.unwrap_or(0),
        }) {
            let _ = std::fs::remove_file(&part_path);
            let _ = fail(
                io,
                stream_id,
                &begin.file_sha256,
                &actual,
                received,
                "the completed transfer could not be recorded",
            )
            .await;
            if let Some(c) = &control {
                c.set(TransferStage::Failed, received, Some(&why.to_string()));
                c.set_staged(None, None);
            }
            return Err(why);
        }
    }

    // The commit point. From the moment the staged file is named the destination the
    // user chose, this transfer is completed and no cancellation may delete it.
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(NetError::Io)?;
    io.send_env(&result_envelope(
        stream_id,
        true,
        &begin.file_sha256,
        &actual,
        received,
        "verified",
    )?)
    .await?;
    if let Some(c) = &control {
        c.set(TransferStage::Done, received, None);
        c.set_staged(None, None);
    }
    Ok(Received {
        path: final_path,
        name,
        size: received,
        sha256: actual,
    })
}

/// Account for an ended-not-completed receive: keep the staged file only when the
/// session died *and* this side can say what the bytes it holds are, and say which of
/// the three endings this was.
///
/// Two proofs make retention honest, and neither is the sender's claim. A confirmed
/// pause came with a length and a prefix digest this side proved before it answered.
/// Since M5 a committed durable checkpoint is the same proof on its own - which is what
/// #66's Test 4 found missing: a sender killed with nobody having pressed Pause fell
/// through to a failure that deleted 12 MiB this side had already synced, digested and
/// written to its database. A transfer that died before the first promise has neither
/// proof, and M3's rule stands: nothing that looks complete survives a failure.
#[allow(clippy::too_many_arguments)]
async fn finish_failed<I: TransferIo + ?Sized>(
    io: &mut I,
    file: &mut Option<File>,
    part_path: &Path,
    e: &NetError,
    received: u64,
    begin: &TransferBeginPayload,
    control: Option<&TransferControl>,
    hasher: &Sha256,
    pause_confirmed: bool,
    epoch: &Option<u64>,
    checkpoints: Option<&DurableCheckpoints>,
    durable: &mut u64,
) {
    let interrupted = session_lost(e) && (pause_confirmed || *durable > 0);
    if let Some(f) = file.as_mut() {
        let _ = f.flush().await;
    }
    if interrupted {
        // These bytes are about to outlive the session, so they are promised while the
        // handle is still open - flushed is not synced, and the offset this side is
        // about to hand to a recovery manager has to be one the disk has taken. The
        // promise is best effort: a database that cannot make one must not turn a
        // reported interruption into a second failure, and reconciliation will simply
        // find nothing committed and refuse to resume.
        let generation = epoch.unwrap_or(0);
        if let Err(why) =
            durable_checkpoint(file, hasher, received, generation, checkpoints, durable).await
        {
            eprintln!(
                "udb-transfer ts={} stream={} ev=checkpoint_failed offset={received} why={why}",
                now_ms(),
                begin.stream_id
            );
        }
        // The handle goes before the file is touched: a staged file this side still has
        // open cannot be deleted on Windows, and a cleanup that silently fails is a
        // half-written file waiting to be mistaken for a whole one.
        *file = None;
        if let Some(c) = &control {
            let prefix = hex::encode(hasher.clone().finalize());
            c.set_staged(Some(part_path.to_path_buf()), Some(prefix));
            c.set(TransferStage::Interrupted, received, Some("the session ended"));
        }
        eprintln!(
            "udb-transfer ts={} stream={} ev=interrupted offset={received}",
            now_ms(),
            begin.stream_id
        );
        return;
    }
    *file = None;
    let _ = std::fs::remove_file(part_path);
    if let Some(c) = &control {
        let stage = match e {
            NetError::Denied(_) => TransferStage::Cancelled,
            _ => TransferStage::Failed,
        };
        c.set(stage, received, Some(&e.to_string()));
        c.set_staged(None, None);
    }
    let _ = fail(
        io,
        begin.stream_id,
        &begin.file_sha256,
        "",
        received,
        &reason_of(e),
    )
    .await;
}

/// Wait for the sender's summary of the finished file.
async fn await_completion<I: TransferIo + ?Sized>(
    io: &mut I,
    stream_id: u64,
    patience: Duration,
    control: Option<&TransferControl>,
    wish: &mut Wish,
) -> Result<Envelope> {
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(NetError::Timeout);
        }
        match wake(io, wish, control, left).await {
            Wake::Lost(e) => return Err(e),
            Wake::Timeout => return Err(NetError::Timeout),
            Wake::Intent(TransferIntent::Cancelled) => {
                return Err(NetError::Denied("cancelled while verifying".into()))
            }
            Wake::Intent(_) => continue,
            Wake::Frame(Inbound::Data(_)) => continue,
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                MessageType::TransferComplete => return Ok(env),
                MessageType::TransferCancel => {
                    if !names_this_stream(&env, stream_id) {
                        log_stale(stream_id, env.kind);
                        continue;
                    }
                    return Err(NetError::Denied(cancel_reason_of(&env)));
                }
                other => {
                    eprintln!(
                        "udb-transfer ts={} stream={stream_id} ev=unexpected_instead_of_complete kind={}",
                        now_ms(),
                        message_type_name(other)
                    );
                    return Err(NetError::Denied(format!(
                        "unexpected {} instead of the completion frame",
                        message_type_name(other)
                    )));
                }
            },
        }
    }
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

/// Pull chunks until the final one, answering heartbeats as they arrive and
/// reporting the running byte count so a user can watch real bytes rather than a
/// guess.
///
/// Pause is a phase of this loop rather than a different loop, so the byte counter,
/// the hash state and the staged file handle are the same objects from the first
/// chunk to the last. Three things hold while it is in here:
///
/// - a chunk that arrives after a confirmed pause boundary is a protocol breach, not
///   a byte to keep;
/// - a credit grant is only ever made for the epoch that is current now, and the
///   counter that decides when to grant starts again at a resume;
/// - the wait while paused is on the session's own queue, so it costs no polling and
///   ends the moment the peer speaks, the user acts, or the socket dies.
#[allow(clippy::too_many_arguments)]
async fn collect_chunks<I, F>(
    io: &mut I,
    file: &mut Option<File>,
    hasher: &mut Sha256,
    received: &mut u64,
    begin: &TransferBeginPayload,
    part_path: &Path,
    idle: Duration,
    progress: &mut F,
    epoch: &mut Option<u64>,
    control: Option<&TransferControl>,
    wish: &mut Wish,
    pause_confirmed: &mut bool,
    checkpoints: Option<&DurableCheckpoints>,
    durable: &mut u64,
) -> Result<()>
where
    I: TransferIo + ?Sized,
    F: FnMut(u64) + Send,
{
    // `validate_begin` already rejected a zero chunk size; `max(1)` keeps the
    // sequence arithmetic total even if a caller ever skips that check.
    let chunk_size = begin.chunk_size.max(1) as u64;
    let mut since_grant = 0u64;
    // How many grants this side has issued, so each one is a distinct frame.
    let mut grants_issued = 0u64;
    // A pause this side asked for, and the boundary the sender named in answer.
    let mut pausing = false;
    let mut boundary: Option<u64> = None;
    // Confirmed paused: nothing may be written, and the only waits are for a resume.
    let mut holding = false;

    loop {
        // 1. This device's own wish, read at a frame boundary.
        match observe(control, wish) {
            TransferIntent::Cancelled => {
                let _ = io
                    .send_env(&cancel_envelope(
                        begin.stream_id,
                        "cancelled by this device",
                        *epoch,
                    )?)
                    .await;
                return Err(NetError::Denied("cancelled by this device".into()));
            }
            TransferIntent::Paused => {
                if !pausing && !holding && epoch.is_some() {
                    io.send_env(&pause_envelope(begin.stream_id, epoch.expect("checked"))?)
                        .await?;
                    pausing = true;
                    if let Some(c) = control {
                        c.set(TransferStage::Pausing, *received, None);
                        progress(*received);
                    }
                }
            }
            TransferIntent::Running => {
                if holding {
                    grant_resume(
                        io,
                        file,
                        hasher,
                        received,
                        begin,
                        part_path,
                        epoch,
                        &mut since_grant,
                        control,
                    )
                    .await?;
                    holding = false;
                    boundary = None;
                    // Say so at once: the transfer is moving again as far as this device
                    // is concerned, and the screen must not still be showing a pause.
                    progress(*received);
                }
            }
        }

        // 2. The drain is complete when this side holds every byte the sender said
        //    it sent. Confirm then, and only then: the offset in the answer is the
        //    number this device can prove on its own disk.
        if pausing && !holding {
            if let Some(b) = boundary {
                if *received >= b {
                    if *received > b {
                        // More than the sender accounted for cannot be explained any
                        // other way than a bug, and resuming from it would duplicate.
                        return Err(NetError::Integrity);
                    }
                    confirm_pause(
                        io,
                        file,
                        hasher,
                        *received,
                        begin,
                        part_path,
                        epoch,
                        control,
                        pause_confirmed,
                        checkpoints,
                        durable,
                    )
                    .await?;
                    pausing = false;
                    holding = true;
                    // The parked state has to reach the application even though no byte
                    // moved to cause it: a screen that only hears about bytes would keep
                    // saying "receiving" while its own transfer sits still.
                    progress(*received);
                }
            }
        }

        // 3. Wait for whatever comes next. The patience depends on the phase: a
        //    missing chunk mid-transfer is a dead sender, while a paused transfer is
        //    waiting for a person and must not be timed out by an idle bound.
        let patience = if holding { DEFAULT_PAUSE_HOLD } else { idle };
        match wake(io, wish, control, patience).await {
            Wake::Lost(e) => {
                if holding || pausing {
                    eprintln!(
                        "udb-transfer ts={} stream={} ev=lost_while_paused offset={received}",
                        now_ms(),
                        begin.stream_id
                    );
                }
                return Err(e);
            }
            Wake::Timeout if holding => {
                let _ = io
                    .send_env(&cancel_envelope(
                        begin.stream_id,
                        "paused for too long without a resume",
                        *epoch,
                    )?)
                    .await;
                return Err(NetError::Denied("paused for too long without a resume".into()));
            }
            Wake::Timeout => return Err(NetError::Timeout),
            // Read again at the top of the loop, where the wish is acted on.
            Wake::Intent(_) => continue,
            Wake::Frame(Inbound::Data(chunk)) => {
                if holding {
                    // A byte after a confirmed boundary was not authorized by any
                    // window: the sender broke the pause agreement.
                    eprintln!(
                        "udb-transfer ts={} stream={} ev=data_after_pause_boundary offset={received}",
                        now_ms(),
                        begin.stream_id
                    );
                    return Err(NetError::Integrity);
                }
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
                // After a resume this is also what proves the sender seeked to the
                // offset this side named rather than to one it invented.
                if chunk.offset != *received {
                    return Err(NetError::Integrity);
                }
                if chunk.seq != chunk.offset / chunk_size {
                    return Err(NetError::Integrity);
                }
                if !chunk.verify() {
                    return Err(NetError::Integrity);
                }
                let sink = file
                    .as_mut()
                    .ok_or_else(|| NetError::State("the staged file was closed".into()))?;
                sink.write_all(&chunk.data).await?;
                hasher.update(&chunk.data);
                *received += chunk.data.len() as u64;
                progress(*received);
                if chunk.final_chunk {
                    if pausing {
                        eprintln!(
                            "udb-transfer ts={} stream={} ev=pause_overtaken offset={received}",
                            now_ms(),
                            begin.stream_id
                        );
                    }
                    // The whole file is worth promising, whatever the interval said:
                    // a restart that finds a staged file the length of the transfer and
                    // a checkpoint covering it can re-verify and publish instead of
                    // starting the transfer again.
                    let current = epoch.expect("the last chunk arrives inside an epoch");
                    durable_checkpoint(file, hasher, *received, current, checkpoints, durable)
                        .await?;
                    return Ok(());
                }
                // Room has been made, so the sender may fill it. Granting a
                // quarter of the window at a time keeps the credit traffic at a
                // fraction of the data traffic without letting the sender stall
                // on an empty window.
                since_grant += 1;
                if since_grant >= CREDIT_GRANT_CHUNKS {
                    grants_issued += 1;
                    io.send_env(&credit_envelope(
                        begin.stream_id,
                        since_grant,
                        *epoch,
                        grants_issued,
                    )?)
                    .await?;
                    since_grant = 0;
                }
                // Durability runs beside that, never in front of it. The grant above is
                // already paid, so a sync and a transaction - however long the disk
                // takes - cannot be what stops the sender from having room. The interval
                // is far bigger than the window on purpose, and reading only `durable`
                // here is what keeps the two clocks independent.
                let interval = checkpoints.map_or(u64::MAX, |c| c.interval.max(1));
                if received.saturating_sub(*durable) >= interval {
                    let current = epoch.expect("a chunk arrives inside an epoch");
                    durable_checkpoint(file, hasher, *received, current, checkpoints, durable)
                        .await?;
                }
            }
            Wake::Frame(Inbound::Control(env)) => match env.kind {
                MessageType::Ping => io.send_env(&pong_for(&env)).await?,
                // Credit is the sender's business; a receiver that is handed one has
                // nothing to do with it, and the transfer is not thereby broken.
                MessageType::TransferCredit => continue,
                MessageType::TransferPause => {
                    if !names_this_stream(&env, begin.stream_id) || !is_current_epoch(&env, *epoch)
                    {
                        eprintln!(
                            "udb-transfer ts={} stream={} ev=stale_control kind=pause",
                            now_ms(),
                            begin.stream_id
                        );
                        continue;
                    }
                    if !pausing && !holding && epoch.is_some() {
                        // The sender asked. It still owes this side the boundary, so
                        // the drain rule is the same whichever end pressed the button.
                        pausing = true;
                        if let Some(c) = &control {
                            c.set(TransferStage::Pausing, *received, None);
                            progress(*received);
                        }
                    }
                }
                MessageType::TransferPaused => {
                    let Ok(p) = serde_json::from_value::<TransferPausedPayload>(env.payload) else {
                        continue;
                    };
                    if p.stream_id != begin.stream_id
                        || Some(p.generation) != *epoch
                        || !pausing
                    {
                        eprintln!(
                            "udb-transfer ts={} stream={} ev=stale_control kind=paused epoch={}",
                            now_ms(),
                            begin.stream_id,
                            p.generation
                        );
                        continue;
                    }
                    boundary = Some(p.offset);
                }
                MessageType::TransferPauseOk => {
                    // This side is the one that sends those. A copy has no effect.
                    continue;
                }
                MessageType::TransferResume => {
                    if !names_this_stream(&env, begin.stream_id)
                        || !is_current_epoch(&env, *epoch)
                    {
                        eprintln!(
                            "udb-transfer ts={} stream={} ev=stale_control kind=resume",
                            now_ms(),
                            begin.stream_id
                        );
                        continue;
                    }
                    if !holding {
                        // Nothing is paused here. A resume during streaming is a
                        // duplicate of a state this side is already in.
                        continue;
                    }
                    grant_resume(
                        io,
                        file,
                        hasher,
                        received,
                        begin,
                        part_path,
                        epoch,
                        &mut since_grant,
                        control,
                    )
                    .await?;
                    holding = false;
                    boundary = None;
                    progress(*received);
                }
                MessageType::TransferCancel => {
                    if !names_this_stream(&env, begin.stream_id) {
                        log_stale(begin.stream_id, env.kind);
                        continue;
                    }
                    return Err(NetError::Denied(cancel_reason_of(&env)));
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

/// Make an offset durable, in the only order that makes the word mean anything: flush,
/// sync, promise, and only then move the cursor that decides what still needs promising.
///
/// Nothing in the data path waits on this, and nothing in the credit path reads it -
/// `collect_chunks` has already paid the sender by the time it gets here, which is the
/// whole reason a 4 MiB interval and a 1 MiB window can coexist. A promise is never
/// taken back, so an offset already committed is not offered twice; that is what lets
/// the final chunk, a pause and a session death each force one without arguing about
/// which of them arrived first.
async fn durable_checkpoint(
    file: &mut Option<File>,
    hasher: &Sha256,
    offset: u64,
    generation: u64,
    checkpoints: Option<&DurableCheckpoints>,
    durable: &mut u64,
) -> Result<()> {
    let Some(checkpoints) = checkpoints else {
        return Ok(());
    };
    if offset <= *durable {
        return Ok(());
    }
    note_durability(checkpoints, &DurabilityEvent::BeforeSync { offset });
    // The flush is not ceremony. A `tokio::fs::File` hands a write to the blocking pool
    // and returns, so a chunk can be counted as received while its bytes are still this
    // process's to deliver; `sync_data` on a handle holding a buffered write would
    // promise a length the disk has not taken. Flush drains, then sync durables.
    //
    // What a test can prove from here is that the bytes are readable out of the staged
    // file before the promise is written; that they were also *synced* first is this
    // function's own ordering, and an fsync that has already returned is indistinguishable
    // to a second handle on the same machine. Only losing power would tell, and that is
    // recorded as not tested rather than as proven.
    if let Some(f) = file.as_mut() {
        f.flush().await?;
        f.sync_data().await?;
    }
    note_durability(checkpoints, &DurabilityEvent::Synced { offset });
    let prefix = hex::encode(hasher.clone().finalize());
    (checkpoints.commit)(&CheckpointProposal {
        offset,
        prefix_sha256: prefix.clone(),
        generation,
    })?;
    note_durability(
        checkpoints,
        &DurabilityEvent::Committed {
            offset,
            prefix_sha256: prefix,
            generation,
        },
    );
    *durable = offset;
    Ok(())
}

fn note_durability(checkpoints: &DurableCheckpoints, event: &DurabilityEvent) {
    if let Some(observe) = &checkpoints.observe {
        observe(event);
    }
}

/// Close the staged file, prove what it holds, and tell the sender that number.
///
/// The handle is flushed and closed here because "safely written" is the claim being
/// made: bytes still in the operating system's cache are not a resume offset.
#[allow(clippy::too_many_arguments)]
async fn confirm_pause<I: TransferIo + ?Sized>(
    io: &mut I,
    file: &mut Option<File>,
    hasher: &Sha256,
    received: u64,
    begin: &TransferBeginPayload,
    part_path: &Path,
    epoch: &Option<u64>,
    control: Option<&TransferControl>,
    confirmed: &mut bool,
    checkpoints: Option<&DurableCheckpoints>,
    durable: &mut u64,
) -> Result<()> {
    let current = epoch.expect("a pause only exists inside an epoch");
    if let Some(f) = file.as_mut() {
        f.flush().await?;
    }
    // The offset named in `pause_ok` is the number a resume continues from and, after a
    // restart, the number a recovery manager reads. Both only mean something if a
    // checkpoint row already covers them, so the promise is made before the answer -
    // a pause the user can see is a pause the disk can prove.
    durable_checkpoint(file, hasher, received, current, checkpoints, durable).await?;
    *file = None;
    let prefix = hex::encode(hasher.clone().finalize());
    // From here the staged bytes are provable: a length this side wrote, and the
    // digest of exactly that prefix. That proof is what makes keeping the file after
    // a disconnect something a resume can check, rather than a guess with an
    // extension.
    *confirmed = true;
    if let Some(c) = &control {
        c.set_staged(Some(part_path.to_path_buf()), Some(prefix));
        c.set(TransferStage::Paused, received, None);
    }
    io.send_env(&pause_ok_envelope(begin.stream_id, current, received)?)
        .await?;
    eprintln!(
        "udb-transfer ts={} stream={} ev=paused epoch={current} offset={received}",
        now_ms(),
        begin.stream_id
    );
    Ok(())
}

/// Reopen a paused transfer on proof, not on memory: read the staged file back from
/// disk, hash the bytes this side says it has, and only then grant a fresh window.
///
/// The hash state that results is the one the rest of the file continues onto, so
/// the proof is not extra work - it is the resume. A file truncated, extended or
/// rewritten while paused fails here rather than becoming a corrupt delivery later.
#[allow(clippy::too_many_arguments)]
async fn grant_resume<I: TransferIo + ?Sized>(
    io: &mut I,
    file: &mut Option<File>,
    hasher: &mut Sha256,
    received: &mut u64,
    begin: &TransferBeginPayload,
    part_path: &Path,
    epoch: &mut Option<u64>,
    since_grant: &mut u64,
    control: Option<&TransferControl>,
) -> Result<()> {
    let current = epoch.expect("a resume only exists inside an epoch");
    let (state, digest, total) = rehash_prefix(part_path, *received).await?;
    // Two different promises, both required: the file on disk must be the length this
    // side confirmed, and it must hash to what this side's own hash state says it
    // was fed. A peer cannot talk this device into a different number.
    if total != *received || digest != hex::encode(hasher.clone().finalize()) {
        let why = "the staged file changed while the transfer was paused";
        let _ = io
            .send_env(&cancel_envelope(begin.stream_id, why, Some(current))?)
            .await;
        let _ = std::fs::remove_file(part_path);
        if let Some(c) = &control {
            c.set(TransferStage::Failed, *received, Some(why));
            c.set_staged(None, None);
        }
        return Err(NetError::Integrity);
    }
    *hasher = state;

    *file = Some(OpenOptions::new().append(true).open(part_path).await?);
    *epoch = Some(current + 1);
    *since_grant = 0;
    if let Some(c) = &control {
        c.note_epoch(current + 1, true);
        c.set_staged(Some(part_path.to_path_buf()), Some(digest));
        c.set(TransferStage::Streaming, *received, None);
        // A pause this side confirmed is spent once it has granted the fresh window:
        // the wish that stopped the bytes must not stop the next round of them.
        c.wish(TransferIntent::Running);
    }
    io.send_env(&accept_envelope(begin.stream_id, true, None, *received, *epoch)?)
        .await?;
    eprintln!(
        "udb-transfer ts={} stream={} ev=resumed epoch={} offset={received} window={}",
        now_ms(),
        begin.stream_id,
        current + 1,
        TRANSFER_WINDOW_CHUNKS
    );
    Ok(())
}

fn message_type_name(t: MessageType) -> String {
    match serde_json::to_string(&t) {
        Ok(s) => s.trim_matches('"').to_string(),
        Err(_) => format!("{t:?}"),
    }
}

/// Where a receiver stages one file's bytes: beside the destination, named after it. Public
/// because the application records this path in its journal at the moment it accepts, and
/// must name the same file the engine will open rather than guess at the rule.
pub fn staged_path(final_path: &Path) -> PathBuf {
    let name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    final_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{name}.part"))
}

/// A destination that is taken becomes `(1)`, `(2)`, ... beside it. Never silently
/// overwritten, so the name the application records is the name the bytes will arrive under.
pub fn unique_path(path: &Path) -> PathBuf {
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
