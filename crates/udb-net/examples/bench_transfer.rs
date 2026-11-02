//! Transfer engine benchmark over a real TLS socket.
//!
//! This drives the production `send_transfer` / `receive_announced_file` engine
//! over rustls on a loopback TCP connection, with real files on disk at both ends.
//! It is a measurement instrument, not a mock: framing, chunking, hashing,
//! queueing and verification are the ones the applications use, and only the human
//! consent step is replaced by an immediate accept so a run is repeatable. The
//! emulator and physical-device numbers still come from the apps themselves.
//!
//! ```text
//! cargo run -p udb-net --example bench_transfer -- --size 33554432 --chunk 65536 --runs 3
//! ```

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use udb_net::{
    client_config, receive_announced_file, send_transfer, server_config, server_name, Inbound,
    Result, Session, TransferIo, TransferProgress, TransferRequest, TransferStage, TlsIdentity,
    DEFAULT_IDLE_TIMEOUT,
};
use udb_proto::messages::{TransferAcceptPayload, TransferBeginPayload};
use udb_proto::MessageType;

/// A process snapshot, taken before and after each run.
#[derive(Clone, Copy, Default)]
struct Proc {
    cpu_ms: u128,
    working_set: u64,
    peak_working_set: u64,
}

#[cfg(windows)]
mod proc_win {
    use super::Proc;
    use std::mem::zeroed;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct Counters {
        cb: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged_pool: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool: usize,
        quota_non_paged_pool_usage: usize,
        page_peak: usize,
        page: usize,
    }

    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessTimes(
            h: *mut core::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(h: *mut core::ffi::c_void, c: *mut Counters, cb: u32) -> i32;
    }

    fn seconds(t: &FileTime) -> f64 {
        ((((t.high as u64) << 32) | t.low as u64) as f64) / 1e7
    }

    pub fn sample() -> Proc {
        unsafe {
            let h = GetCurrentProcess();
            let mut creation: FileTime = zeroed();
            let mut exit: FileTime = zeroed();
            let mut kernel: FileTime = zeroed();
            let mut user: FileTime = zeroed();
            let mut cpu_ms = 0u128;
            if GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) != 0 {
                cpu_ms = ((seconds(&kernel) + seconds(&user)) * 1000.0) as u128;
            }
            let mut counters: Counters = zeroed();
            counters.cb = std::mem::size_of::<Counters>() as u32;
            let (mut ws, mut peak) = (0u64, 0u64);
            if K32GetProcessMemoryInfo(h, &mut counters, counters.cb) != 0 {
                ws = counters.working_set as u64;
                peak = counters.peak_working_set as u64;
            }
            Proc { cpu_ms, working_set: ws, peak_working_set: peak }
        }
    }
}

#[cfg(not(windows))]
mod proc_win {
    use super::Proc;
    pub fn sample() -> Proc {
        Proc::default()
    }
}

fn now() -> Proc {
    proc_win::sample()
}

/// A `TransferIo` that records where its time goes: how long each call waited,
/// and the longest gap it saw between two chunks.
struct Metered<I> {
    io: I,
    chunks: u64,
    bytes: u64,
    wait: Duration,
    max_gap: Duration,
    last: Option<Instant>,
}

impl<I> Metered<I> {
    fn new(io: I) -> Self {
        Metered { io, chunks: 0, bytes: 0, wait: Duration::ZERO, max_gap: Duration::ZERO, last: None }
    }

    fn record(&mut self, waited: Duration, chunk: bool) {
        self.wait += waited;
        if chunk {
            if let Some(prev) = self.last {
                self.max_gap = self.max_gap.max(prev.elapsed());
            }
            self.last = Some(Instant::now());
        }
    }
}

impl<I: TransferIo + Send> TransferIo for Metered<I> {
    async fn send_env(&mut self, env: &udb_proto::Envelope) -> Result<()> {
        self.io.send_env(env).await
    }

    async fn send_chunk(&mut self, chunk: &udb_proto::Chunk) -> Result<()> {
        let at = Instant::now();
        let r = self.io.send_chunk(chunk).await;
        self.chunks += 1;
        self.bytes += chunk.data.len() as u64;
        self.record(at.elapsed(), true);
        r
    }

    async fn recv_inbound(&mut self) -> Result<Inbound> {
        let at = Instant::now();
        let r = self.io.recv_inbound().await;
        let chunk = matches!(r, Ok(Inbound::Data(_)));
        self.record(at.elapsed(), chunk);
        r
    }
}

/// Deterministic filler: pattern bytes defeat a trivial cache and cost nothing,
/// so the measured time stays the transfer's.
fn make_file(path: &Path, size: u64) {
    let mut f = std::fs::File::create(path).expect("create source");
    let mut buf = vec![0u8; 1 << 20];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u64 % 251) as u8;
    }
    let mut left = size;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        f.write_all(&buf[..n]).expect("write");
        left -= n as u64;
    }
    f.flush().unwrap();
}

fn sha256_of(path: &Path) -> String {
    let mut f = std::fs::File::open(path).expect("open");
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).expect("read");
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    hex::encode(h.finalize())
}

type Client = Metered<Session<tokio_rustls::client::TlsStream<TcpStream>>>;
type Server = Metered<Session<tokio_rustls::server::TlsStream<TcpStream>>>;

async fn tls_pair() -> (Client, Server) {
    let identity = TlsIdentity::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config(&identity).unwrap());
    let connector = TlsConnector::from(client_config(std::slice::from_ref(&identity.ca_der)).unwrap());
    let connect = connector.connect(server_name(), TcpStream::connect(addr).await.unwrap());
    let (raw, _) = listener.accept().await.unwrap();
    let (server, client) = tokio::join!(acceptor.accept(raw), connect);
    (Metered::new(Session::new(client.unwrap())), Metered::new(Session::new(server.unwrap())))
}

fn envelope(kind: MessageType, payload: serde_json::Value) -> udb_proto::Envelope {
    udb_proto::Envelope {
        v: 1,
        kind,
        id: "bench".into(),
        ts: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        payload,
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str, default: u64| -> u64 {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };

    let size = get("--size", 33_554_432);
    let chunk = get("--chunk", 65_536) as u32;
    let runs = get("--runs", 3);
    let stall_ms = get("--stall-ms", 0);
    let stall_every = get("--stall-every", 8).max(1);

    let dir = std::env::var("UDB_BENCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("udb-bench"));
    std::fs::create_dir_all(&dir).expect("bench dir");
    let src = dir.join(format!("bench-{size}.bin"));
    if src.exists() && src.metadata().map(|m| m.len()).unwrap_or(0) != size {
        std::fs::remove_file(&src).unwrap();
    }
    if !src.exists() {
        eprintln!("generating {size} source bytes...");
        make_file(&src, size);
    }
    let source_digest = sha256_of(&src);
    eprintln!(
        "meta size={size} chunk={chunk} runs={runs} stall_ms={stall_ms} stall_every={stall_every} source_sha={source_digest}"
    );

    for index in 1..=runs {
        let (sender, mut receiver) = tls_pair().await;
        let dest_dir = dir.join(format!("recv-{index}"));
        std::fs::create_dir_all(&dest_dir).unwrap();
        let dest = dest_dir.join("bench.bin");
        let before = now();
        let started = Instant::now();
        let phases: Arc<Mutex<(Option<Instant>, Option<Instant>)>> = Arc::new(Mutex::new((None, None)));

        let req = TransferRequest::new(1, &src, chunk);
        let send_phases = phases.clone();
        let send_task = tokio::spawn(async move {
            let mut sender = sender;
            let mut progress = move |p: &TransferProgress| {
                let mut guard = send_phases.lock().unwrap();
                match p.stage {
                    TransferStage::AwaitingAccept => guard.0 = guard.0.or(Some(Instant::now())),
                    TransferStage::AwaitingResult => guard.1 = guard.1.or(Some(Instant::now())),
                    _ => {}
                }
            };
            let report = send_transfer(&mut sender, &req, &mut progress).await;
            (report, sender)
        });

        // Receive the way the application does: read the announcement, decide,
        // then hand the stream to the engine.
        let begin = loop {
            match receiver.recv_inbound().await.unwrap() {
                Inbound::Control(env) if env.kind == MessageType::TransferBegin => {
                    break serde_json::from_value::<TransferBeginPayload>(env.payload).unwrap();
                }
                Inbound::Control(env) => {
                    receiver.send_env(&envelope(MessageType::Pong, env.payload.clone())).await.unwrap();
                }
                Inbound::Data(_) => panic!("a chunk arrived before the announcement"),
            }
        };
        receiver
            .send_env(&envelope(
                MessageType::TransferAccept,
                serde_json::to_value(TransferAcceptPayload {
                    stream_id: begin.stream_id,
                    accepted: true,
                    reason: None,
                    window_chunks: udb_net::TRANSFER_WINDOW_CHUNKS as u64,
                })
                .unwrap(),
            ))
            .await
            .unwrap();

        let mut first_byte_ms: Option<u128> = None;
        let mut since_stall = 0u64;
        let mut stall_rounds = 0u64;
        let received = receive_announced_file(
            &mut receiver,
            &begin,
            &dest,
            DEFAULT_IDLE_TIMEOUT,
            &mut |written: u64| {
                if written > 0 && first_byte_ms.is_none() {
                    first_byte_ms = Some(started.elapsed().as_millis());
                }
                // A slow consumer is precisely what backpressure exists for: this
                // stalls the writer while the peer keeps pumping frames in.
                if stall_ms > 0 && written > 0 {
                    since_stall += 1;
                    if since_stall >= stall_every {
                        since_stall = 0;
                        stall_rounds += 1;
                        std::thread::sleep(Duration::from_millis(stall_ms));
                    }
                }
            },
        )
        .await
        .expect("the receive must succeed");

        let (report, sender) = send_task.await.unwrap();
        let report = report.expect("the send must succeed");
        assert!(report.verified, "the peer reported a mismatch");
        let finished = Instant::now();
        let after = now();
        let disk_digest = sha256_of(&dest);

        let (hash_end, stream_end) = *phases.lock().unwrap();
        let ms_between = |a: Option<Instant>, b: Instant| {
            a.map(|t| b.duration_since(t).as_millis()).unwrap_or(0)
        };
        let hash_ms = ms_between(Some(started), hash_end.unwrap_or(started));
        let stream_ms = ms_between(hash_end, stream_end.unwrap_or(finished));
        let verify_ms = ms_between(stream_end, finished);
        let total_ms = finished.duration_since(started).as_millis();
        let bytes_per_s = |ms: u128| {
            if ms == 0 {
                0f64
            } else {
                size as f64 / (ms as f64 / 1000.0)
            }
        };
        let stream_rate = bytes_per_s(stream_ms.max(1));

        println!(
            "run{index} size={size} chunk={chunk} hash_ms={hash_ms} ttfb_ms={ttfb} \
             stream_ms={stream_ms} verify_ms={verify_ms} total_ms={total_ms} \
             mb_per_s={:.2} mib_per_s={:.2} send_wait_ms={} send_gap_ms={} \
             recv_wait_ms={} recv_gap_ms={} cpu_ms={} ws_delta_kb={} peak_ws_mb={:.1} \
             stall_rounds={} matched={}",
            stream_rate / 1e6,
            stream_rate / (1024.0 * 1024.0),
            sender.wait.as_millis(),
            sender.max_gap.as_millis(),
            receiver.wait.as_millis(),
            receiver.max_gap.as_millis(),
            after.cpu_ms.saturating_sub(before.cpu_ms),
            (after.working_set as i64 - before.working_set as i64) / 1024,
            after.peak_working_set.max(before.peak_working_set) as f64 / (1024.0 * 1024.0),
            stall_rounds,
            disk_digest == source_digest && received.sha256 == source_digest,
            index = index,
            size = size,
            chunk = chunk,
            hash_ms = hash_ms,
            ttfb = first_byte_ms.unwrap_or(0),
            stream_ms = stream_ms,
            verify_ms = verify_ms,
            total_ms = total_ms,
        );
        std::fs::remove_dir_all(&dest_dir).ok();
    }
}
