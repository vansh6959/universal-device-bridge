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
//! cargo run -p udb-net --example bench_transfer -- --size 33554432 --hold-ms 10000
//! ```
//!
//! `--hold-ms` pauses the transfer once the sender has framed `--pause-at-bytes`
//! (8 MiB by default), keeps it parked for that long, then resumes it: the run then
//! reports what the pause itself cost, in process CPU and resident memory, alongside
//! the throughput of the bytes that actually moved.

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
use udb_proto::messages::TransferBeginPayload;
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

/// What a pause hold measured, as opposed to what the transfer as a whole cost.
struct Hold {
    asked: bool,
    paused_after_ms: u128,
    /// How long the transfer actually stayed parked, measured inside the hold.
    held_ms: u128,
    offset_at_pause: u64,
    epoch_at_pause: u64,
    cpu_ms: u128,
    ws_delta_kb: i64,
    ticks_during_hold: u64,
    offset_after_hold: u64,
    resumed_at_offset: u64,
    epoch_after_resume: u64,
}

/// Press pause once the sender has framed `pause_at` bytes, hold it for `hold_ms`,
/// then resume and watch where the transfer picks up.
///
/// The numbers this returns are the ones the milestone is accountable for: a paused
/// transfer must move no bytes, hash no chunks, and above all must not poll. Process
/// CPU across the hold window is the direct measurement of that, and the progress
/// ticks counted inside the window are the proof that nothing was sent.
async fn watch_pause(
    control: udb_net::TransferControl,
    ticks: Arc<std::sync::atomic::AtomicU64>,
    pause_at: u64,
    hold_ms: u64,
    started: Instant,
) -> Hold {
    use std::sync::atomic::Ordering;
    use udb_net::TransferStage;
    let guard = |s: TransferStage| {
        matches!(s, TransferStage::Done | TransferStage::Failed | TransferStage::Cancelled | TransferStage::Interrupted)
    };
    // Wait for a transfer worth pausing.
    loop {
        let st = control.status();
        if st.peer_controls && st.stage == TransferStage::Streaming && st.offset >= pause_at {
            break;
        }
        if guard(st.stage) || st.stage == TransferStage::AwaitingResult {
            return Hold { asked: false, ..empty_hold() };
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    control.pause();
    let wait = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let st = control.status();
        if st.stage == TransferStage::Paused {
            break;
        }
        if guard(st.stage) || tokio::time::Instant::now() > wait {
            return Hold {
                asked: true,
                paused_after_ms: started.elapsed().as_millis(),
                offset_at_pause: st.offset,
                epoch_at_pause: st.generation,
                ..empty_hold()
            };
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let before = now();
    let ticks_at_pause = ticks.load(Ordering::Relaxed);
    let offset_at_pause = control.status().offset;
    let epoch_at_pause = control.status().generation;
    let paused_after_ms = started.elapsed().as_millis();
    let held_from = Instant::now();
    tokio::time::sleep(Duration::from_millis(hold_ms)).await;
    let held_ms = held_from.elapsed().as_millis();
    let after = now();
    let ticks_during_hold = ticks.load(Ordering::Relaxed) - ticks_at_pause;
    let offset_after_hold = control.status().offset;
    control.resume();
    let wait = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let st = control.status();
        if st.stage == TransferStage::Streaming || guard(st.stage) {
            return Hold {
                asked: true,
                paused_after_ms,
                held_ms,
                offset_at_pause,
                epoch_at_pause,
                cpu_ms: after.cpu_ms.saturating_sub(before.cpu_ms),
                ws_delta_kb: (after.working_set as i64 - before.working_set as i64) / 1024,
                ticks_during_hold,
                offset_after_hold,
                resumed_at_offset: st.offset,
                epoch_after_resume: st.generation,
            };
        }
        if tokio::time::Instant::now() > wait {
            return Hold {
                asked: true,
                paused_after_ms,
                held_ms,
                offset_at_pause,
                epoch_at_pause,
                cpu_ms: after.cpu_ms.saturating_sub(before.cpu_ms),
                ws_delta_kb: (after.working_set as i64 - before.working_set as i64) / 1024,
                ticks_during_hold,
                offset_after_hold,
                ..empty_hold()
            };
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn empty_hold() -> Hold {
    Hold {
        asked: false,
        paused_after_ms: 0,
        held_ms: 0,
        offset_at_pause: 0,
        epoch_at_pause: 0,
        cpu_ms: 0,
        ws_delta_kb: 0,
        ticks_during_hold: 0,
        offset_after_hold: 0,
        resumed_at_offset: 0,
        epoch_after_resume: 0,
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
    // A non-zero hold presses pause in the middle of the run, so the run also
    // measures what a pause costs: CPU, memory, and whether anything moves at all.
    let hold_ms = get("--hold-ms", 0);
    let pause_at = get("--pause-at-bytes", 8_388_608);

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
        "meta size={size} chunk={chunk} runs={runs} stall_ms={stall_ms} stall_every={stall_every} \
         hold_ms={hold_ms} pause_at_bytes={pause_at} source_sha={source_digest}"
    );

    for index in 1..=runs {
        let (sender, mut receiver) = tls_pair().await;
        let dest_dir = dir.join(format!("recv-{index}"));
        std::fs::create_dir_all(&dest_dir).unwrap();
        let dest = dest_dir.join("bench.bin");
        let before = now();
        let started = Instant::now();
        let phases: Arc<Mutex<(Option<Instant>, Option<Instant>)>> = Arc::new(Mutex::new((None, None)));

        let mut req = TransferRequest::new(1, &src, chunk);
        let control = udb_net::TransferControl::new();
        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        if hold_ms > 0 {
            req.control = Some(control.clone());
        }
        let monitor = (hold_ms > 0).then(|| {
            tokio::spawn(watch_pause(control, ticks.clone(), pause_at, hold_ms, started))
        });
        let send_phases = phases.clone();
        let send_task = tokio::spawn(async move {
            use std::sync::atomic::Ordering;
            let mut sender = sender;
            let mut progress = move |p: &TransferProgress| {
                ticks.fetch_add(1, Ordering::Relaxed);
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

        // Receive the way the application does: read the announcement, then hand the
        // stream to the engine. The engine's answer is the accept - the human consent
        // step is what is skipped here, not the protocol step - so this side sends no
        // accept of its own. A second, different accept would be a second authority
        // over the credit window and the epoch, which is exactly what the transfer
        // control rules make the receiver's single answer responsible for.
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
        let hold = match monitor {
            Some(m) => m.await.unwrap(),
            None => empty_hold(),
        };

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
        let Hold {
            asked,
            paused_after_ms,
            held_ms,
            offset_at_pause,
            epoch_at_pause,
            cpu_ms: hold_cpu_ms,
            ws_delta_kb: hold_ws_delta_kb,
            ticks_during_hold,
            offset_after_hold,
            resumed_at_offset,
            epoch_after_resume,
        } = hold;
        // With a pause pressed inside the run, the stream span includes the hold, so
        // the rate that compares with an uninterrupted run is the one with the hold
        // subtracted. Both are printed: a hold is a stop, not a slowdown.
        let rate_moving = bytes_per_s(stream_ms.saturating_sub(held_ms).max(1)) / 1e6;
        let peak_mb =
            after.peak_working_set.max(before.peak_working_set) as f64 / (1024.0 * 1024.0);
        let ttfb = first_byte_ms.unwrap_or(0);
        let matched = disk_digest == source_digest && received.sha256 == source_digest;

        println!(
            "run{index} size={size} chunk={chunk} hash_ms={hash_ms} ttfb_ms={ttfb} \
             stream_ms={stream_ms} verify_ms={verify_ms} total_ms={total_ms} \
             mb_per_s={:.2} mib_per_s={:.2} mb_per_s_moving={rate_moving:.2} \
             send_wait_ms={send_wait} send_gap_ms={send_gap} \
             recv_wait_ms={recv_wait} recv_gap_ms={recv_gap} cpu_ms={cpu_delta} \
             ws_delta_kb={ws_delta} peak_ws_mb={peak_mb:.1} stall_rounds={stall_rounds} \
             pause_asked={asked} paused_after_ms={paused_after_ms} \
             offset_at_pause={offset_at_pause} epoch_at_pause={epoch_at_pause} \
             held_ms={held_ms} hold_cpu_ms={hold_cpu_ms} \
             hold_ws_delta_kb={hold_ws_delta_kb} ticks_during_hold={ticks_during_hold} \
             offset_after_hold={offset_after_hold} resumed_at_offset={resumed_at_offset} \
             epoch_after_resume={epoch_after_resume} matched={matched}",
            stream_rate / 1e6,
            stream_rate / (1024.0 * 1024.0),
            index = index,
            size = size,
            chunk = chunk,
            hash_ms = hash_ms,
            stream_ms = stream_ms,
            verify_ms = verify_ms,
            total_ms = total_ms,
            send_wait = sender.wait.as_millis(),
            send_gap = sender.max_gap.as_millis(),
            recv_wait = receiver.wait.as_millis(),
            recv_gap = receiver.max_gap.as_millis(),
            cpu_delta = after.cpu_ms.saturating_sub(before.cpu_ms),
            ws_delta = (after.working_set as i64 - before.working_set as i64) / 1024,
        );
        // A handle still open on either side would make this fail on Windows, so the
        // clean-up is also the leak check: every path this run touched must be free.
        std::fs::remove_dir_all(&dest_dir)
            .unwrap_or_else(|e| panic!("run{index} left {} locked: {e}", dest_dir.display()));
        assert!(!dest_dir.exists(), "run{index} did not clean up its destination");
    }
}
