use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::Emitter;
use tauri::Manager;
use udb_secret_store::ProtectedSecret;
use udb_core::identity::{Identity, KeyPair};
use udb_core::store::{DeviceRecord, Store};
use udb_net::{
    detect_primary_ipv4, DeviceView, Endpoint, LocalNode, QrOffer, RuntimeEvent, TlsIdentity,
    DEFAULT_PORT,
};

fn data_dir(app: &tauri::AppHandle) -> PathBuf {
    let dir = app.path().app_data_dir().expect("no app data dir");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn open_store(app: &tauri::AppHandle) -> Result<Store, String> {
    Store::open(data_dir(app).join("udb.sqlite")).map_err(|e| e.to_string())
}

// Private key material is wrapped with Windows DPAPI before it touches disk
// (`crates/udb-secret-store`): user-scoped, bound to per-install entropy, and
// never left as plaintext after the first run. Two things matter here: the seed
// must survive restarts (paired peers pinned to this device id), and a failure
// to read it must be an error, never a silent new identity — silently switching
// identity would break every pairing and look like an attacker. See SECURITY.md
// for what DPAPI does and does not protect against.
fn identity_secret(app: &tauri::AppHandle) -> ProtectedSecret {
    ProtectedSecret::new(data_dir(app).join("identity.sealed"))
}

fn tls_secret(app: &tauri::AppHandle) -> ProtectedSecret {
    ProtectedSecret::new(data_dir(app).join("tls_identity.sealed"))
}

fn parse_seed_json(raw: &[u8]) -> Result<(KeyPair, String), String> {
    let v: serde_json::Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let seed_hex = v["seed"].as_str().ok_or("identity: missing seed")?;
    let bytes = hex::decode(seed_hex).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err("identity: bad seed length".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let keypair = KeyPair::from_seed(seed).map_err(|e| e.to_string())?;
    Ok((keypair, v["name"].as_str().unwrap_or("Windows").to_string()))
}

fn load_or_create_keypair(app: &tauri::AppHandle) -> Result<(KeyPair, String), String> {
    use zeroize::Zeroizing;
    let store = identity_secret(app);
    let legacy = data_dir(app).join("identity.json");

    // Adopt a Phase 0 plaintext file, then remove it. A leftover file is a hard
    // error: the point of this change is that no plaintext copy exists.
    if let Some(raw) = store
        .migrate_plaintext(&legacy)
        .map_err(|e| format!("identity migration failed: {e}"))?
    {
        let parsed = parse_seed_json(&raw)?;
        println!("identity: moved the plaintext seed into DPAPI storage");
        return Ok(parsed);
    }

    if store.exists() {
        let raw = store.load().map_err(|e| {
            format!(
                "identity could not be unlocked ({e}); refusing to create a new \
                 device id, because existing pairings would silently break"
            )
        })?;
        return parse_seed_json(&raw);
    }

    let id = Identity::generate("Windows");
    let name = id.name.clone();
    let keypair = id.keypair;
    let seed_hex = hex::encode(keypair.seed());
    let json = Zeroizing::new(
        serde_json::json!({ "name": name, "seed": seed_hex })
            .to_string()
            .into_bytes(),
    );
    store
        .store(&json)
        .map_err(|e| format!("identity could not be protected ({e})"))?;
    Ok((keypair, name))
}

/// The device's TLS CA + leaf, persisted through the same DPAPI path: the leaf
/// private key is as sensitive as the identity seed.
fn load_or_create_tls(app: &tauri::AppHandle) -> Result<TlsIdentity, String> {
    use base64::Engine;
    let store = tls_secret(app);
    let dec = |s: &str| -> Result<Vec<u8>, String> {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|e| e.to_string())
    };

    // A Phase 0 run left the leaf *private key* in plaintext next to the seed.
    // Adopt those exact bytes so the published pin does not change, then remove
    // the file.
    let legacy = data_dir(app).join("tls_identity.json");
    let bytes = match store.migrate_plaintext(&legacy).map_err(|e| e.to_string())? {
        Some(raw) => {
            println!("tls identity: moved the plaintext leaf key into DPAPI storage");
            raw
        }
        None if store.exists() => store
            .load()
            .map_err(|e| format!("tls identity could not be unlocked ({e})"))?,
        None => {
            let tls = TlsIdentity::generate().map_err(|e| e.to_string())?;
            let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
            let json = serde_json::json!({
                "ca": enc(&tls.ca_der),
                "leaf": enc(&tls.leaf_der),
                "leaf_key": enc(&tls.leaf_key_pkcs8),
            });
            store
                .store(json.to_string().as_bytes())
                .map_err(|e| format!("tls identity could not be protected ({e})"))?;
            return Ok(tls);
        }
    };

    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let field = |k: &str| -> Result<Vec<u8>, String> {
        dec(v[k].as_str().ok_or(format!("tls identity: missing {k}"))?)
    };
    Ok(TlsIdentity {
        ca_der: field("ca")?,
        leaf_der: field("leaf")?,
        leaf_key_pkcs8: field("leaf_key")?,
    })
}

#[derive(Serialize)]
struct IdentityInfo {
    device_id: String,
    name: String,
    platform: String,
}

/// Load this device's persistent identity, creating it on first run.
#[tauri::command]
fn device_identity(app: tauri::AppHandle) -> Result<IdentityInfo, String> {
    let (keypair, name) = load_or_create_keypair(&app)?;
    Ok(IdentityInfo {
        device_id: keypair.device_id().as_str().to_string(),
        name,
        platform: std::env::consts::OS.to_string(),
    })
}

#[derive(Serialize)]
struct DeviceDto {
    id: String,
    name: String,
    platform: String,
    paired: bool,
    public_key: String,
}

fn to_dto(d: DeviceRecord) -> DeviceDto {
    DeviceDto {
        id: d.id,
        name: d.name,
        platform: d.platform,
        paired: d.paired,
        public_key: hex::encode(d.public_key),
    }
}

/// Kept from Phase 0 (store-backed). The rich, live state is on `device_states`.
#[tauri::command]
fn list_devices(app: tauri::AppHandle) -> Result<Vec<DeviceDto>, String> {
    let store = open_store(&app)?;
    Ok(store
        .list_devices()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(to_dto)
        .collect())
}

#[derive(Serialize)]
struct SelfTest {
    bytes: u64,
    sha_ok: bool,
    pinned_handshake: bool,
}

/// Runs a real TLS + framed file-transfer round trip over an in-memory socket
/// using the production networking stack, verifying certificate pinning and
/// SHA-256 integrity. This is the app exercising the actual protocol, not a mock.
#[tauri::command]
async fn selftest_transfer() -> Result<SelfTest, String> {
    use tokio::io::duplex;
    use udb_net::tokio_rustls::{TlsAcceptor, TlsConnector};
    use udb_net::{
        client_config, receive_file, send_file, server_config, server_name, sha256_hex, TlsIdentity,
    };

    let server_id = TlsIdentity::generate().map_err(|e| e.to_string())?;
    let server_cfg = server_config(&server_id).map_err(|e| e.to_string())?;
    let client_cfg = client_config(&[server_id.ca_der.clone()]).map_err(|e| e.to_string())?;

    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);
    let (srv, cli) = tokio::join!(acceptor.accept(server_io), connector.connect(server_name(), client_io));
    let (srv, cli) = (srv.map_err(|e| e.to_string())?, cli.map_err(|e| e.to_string())?);
    let mut client = udb_net::Session::new(cli);
    let mut server = udb_net::Session::new(srv);

    let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 253) as u8).collect();
    let tmp = std::env::temp_dir().join("udb-selftest.bin");
    std::fs::write(&tmp, &payload).map_err(|e| e.to_string())?;
    let dest = std::env::temp_dir().join("udb-selftest-recv.bin");
    let _ = std::fs::remove_file(&dest);

    let (send_res, recv_res) = tokio::join!(send_file(&mut client, 1, &tmp, 16 * 1024, 0), receive_file(&mut server, &dest));
    send_res.map_err(|e| e.to_string())?;
    let received = recv_res.map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&dest);

    Ok(SelfTest {
        bytes: received.size,
        sha_ok: received.sha256 == sha256_hex(&payload),
        pinned_handshake: true,
    })
}

// ---------- runtime-backed commands ----------

/// One progress or outcome update for a file the user asked to send.
///
/// Every number in here is real: `bytes_sent` is what the transfer engine has
/// actually framed onto the session, `total_bytes` is the file's own length, and
/// `verified` is only true after the *peer* computed the same SHA-256 from the
/// bytes it wrote. There is no estimated or animated progress in this type.
#[derive(Clone, Serialize)]
struct TransferUpdate {
    device_id: String,
    name: String,
    stage: &'static str,
    /// `to_android` when this side is sending, `from_android` when it is
    /// receiving. One card can then tell the truth about either direction.
    direction: &'static str,
    bytes_sent: u64,
    /// Bytes this side has written to its own disk, for a receiving transfer.
    bytes_received: u64,
    total_bytes: u64,
    /// Milliseconds since this transfer started, so the page can turn real byte
    /// counts into a rate and an estimate instead of inventing one.
    elapsed_ms: u64,
    sha256: String,
    peer_sha256: String,
    verified: bool,
    message: String,
}

/// How often a transfer may report itself to the screen. The data path is never
/// slowed by this: an update per chunk would measure the emit, not the transfer.
const UI_REFRESH: std::time::Duration = std::time::Duration::from_millis(250);

/// Whether this progress moment deserves its own event: a throttled tick, a stage
/// change, or the first and last byte of the transfer.
fn worth_emitting(since_last: Option<std::time::Duration>, first_or_last: bool) -> bool {
    first_or_last || since_last.map(|d| d >= UI_REFRESH).unwrap_or(true)
}

fn stage_name(stage: udb_net::TransferStage) -> &'static str {
    use udb_net::TransferStage as S;
    match stage {
        S::Hashing => "hashing",
        S::AwaitingAccept => "awaiting accept",
        S::Streaming => "streaming",
        S::AwaitingResult => "awaiting result",
        S::Done => "done",
    }
}

/// Wall-clock milliseconds, so a transfer line correlates with the peer's own
/// `udb-transfer` log and with the session trace in the same file.
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Send one real file to a paired, connected device over the existing
/// authenticated session.
///
/// Nothing new is opened to make this work: no second socket, no new handshake,
/// no separate trust path. The bytes ride the session Phase 1 established, on the
/// single reader/writer task that already carries its heartbeats. If the peer does
/// not accept the file, no file byte is sent at all.
#[tauri::command]
async fn send_file_to_device(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    path: String,
) -> Result<TransferUpdate, String> {
    use tauri::Emitter;
    use udb_net::{send_transfer, DeviceState, TransferRequest};

    let ep = state.require()?;
    let view = ep
        .list_devices()
        .into_iter()
        .find(|d| d.device_id == device_id)
        .ok_or("that device is not known to this runtime")?;
    if !view.paired {
        return Err("only a paired device can be sent a file".into());
    }
    if view.state != DeviceState::Connected {
        return Err(format!(
            "the session to {} is not connected (state: {:?})",
            view.name, view.state
        ));
    }
    let source = std::path::Path::new(&path);
    if !source.is_file() {
        return Err("the chosen path is not a readable file".into());
    }
    let mut io = ep
        .transfer_io(&device_id)
        .await
        .ok_or("no transfer session is available for that device")?;

    let total = std::fs::metadata(source).map_err(|e| e.to_string())?.len();
    let name = source
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    // Unique per run and per peer: a stream id must never be reused while another
    // transfer on the same session could still be in flight.
    let stream_id = state.next_stream_id();
    let started = std::time::Instant::now();

    let mut base = TransferUpdate {
        device_id: device_id.clone(),
        name: name.clone(),
        stage: "hashing",
        direction: "to_android",
        bytes_sent: 0,
        bytes_received: 0,
        total_bytes: total,
        elapsed_ms: 0,
        sha256: String::new(),
        peer_sha256: String::new(),
        verified: false,
        message: String::new(),
    };
    let req = TransferRequest::new(stream_id, source, udb_net::DEFAULT_CHUNK_SIZE);
    let emit_app = app.clone();
    // One line per stage change, never per chunk: the phases are what a benchmark
    // needs to separate hashing from streaming from verification, and a log line per
    // chunk would measure the logging instead of the transfer.
    let mut last_stage = "";
    let mut first_byte = false;
    let mut last_emit: Option<std::time::Instant> = None;
    let mut progress = |p: &udb_net::TransferProgress| {
        let stage = stage_name(p.stage);
        let elapsed = started.elapsed();
        let sent = p.bytes_sent;
        if stage != last_stage {
            last_stage = stage;
            eprintln!(
                "udb-transfer ts={} peer={device_id} stream={stream_id} ev=stage stage={stage} \
                 bytes={sent} ms={}",
                wall_ms(),
                elapsed.as_millis()
            );
        }
        if !first_byte && sent > 0 {
            first_byte = true;
            eprintln!(
                "udb-transfer ts={} peer={device_id} stream={stream_id} ev=first_byte ms={}",
                wall_ms(),
                elapsed.as_millis()
            );
        }
        let edge = stage != "streaming" || sent == 0 || sent >= p.total_bytes;
        if !worth_emitting(last_emit.map(|t| t.elapsed()), edge) {
            return;
        }
        last_emit = Some(std::time::Instant::now());
        base.stage = stage;
        base.bytes_sent = sent;
        base.elapsed_ms = elapsed.as_millis() as u64;
        let _ = emit_app.emit("udb-transfer", base.clone());
    };
    let result = send_transfer(&mut io, &req, &mut progress).await;

    match result {
        Ok(report) => {
            let took_ms = started.elapsed().as_millis() as u64;
            let update = TransferUpdate {
                device_id,
                name: report.name,
                stage: "done",
                direction: "to_android",
                bytes_sent: report.bytes_sent,
                bytes_received: 0,
                total_bytes: report.size,
                elapsed_ms: took_ms,
                sha256: report.sha256.clone(),
                peer_sha256: report.received_sha256.clone(),
                verified: report.verified,
                message: format!(
                    "verified by the peer in {took_ms} ms ({} KiB/s)",
                    if took_ms > 0 {
                        report.size as u128 * 1000 / 1024 / took_ms as u128
                    } else {
                        0
                    }
                ),
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev={} name={} bytes={} sha={} \
                 peer_sha={} ms={}",
                wall_ms(),
                update.device_id,
                if update.verified { "verified" } else { "unverified" },
                update.name,
                update.bytes_sent,
                update.sha256,
                update.peer_sha256,
                took_ms,
            );
            Ok(update)
        }
        Err(e) => {
            let update = TransferUpdate {
                device_id,
                name,
                stage: "failed",
                direction: "to_android",
                bytes_sent: base.bytes_sent,
                bytes_received: 0,
                total_bytes: total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                sha256: base.sha256.clone(),
                peer_sha256: String::new(),
                verified: false,
                message: e.to_string(),
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev=failed name={} bytes={} ms={} \
                 reason={}",
                wall_ms(),
                update.device_id,
                update.name,
                update.bytes_sent,
                started.elapsed().as_millis(),
                update.message,
            );
            Err(e.to_string())
        }
    }
}

/// Refuse a file another device offered to send.
///
/// The refusal goes out before anything is created here, so the sender is not
/// allowed to put a single data frame on the wire, and this side never learns the
/// difference between "declined" and "nothing arrived".
#[tauri::command]
async fn decline_incoming_transfer(
    state: tauri::State<'_, AppState>,
    device_id: String,
    stream_id: u64,
) -> Result<(), String> {
    let ep = state.require()?;
    state.forget_offer(&device_id, stream_id);
    let mut io = ep
        .transfer_receiver(&device_id)
        .await
        .ok_or("no live session for that device")?;
    io.decline_offer(stream_id, "user declined")
        .await
        .map_err(|e| e.to_string())?;
    drop(io);
    Ok(())
}

/// Receive an offer the user accepted, into the destination the user chose.
///
/// The metadata is taken from what this process published as the offer, not from
/// what the renderer sends back, so a tampered UI cannot invent a size or digest;
/// and the offer is single-use, so the same stream cannot be accepted twice.
#[tauri::command]
async fn accept_incoming_transfer(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    stream_id: u64,
    dest_path: String,
) -> Result<TransferUpdate, String> {
    use tauri::Emitter;
    use udb_net::receive_announced_file;

    let ep = state.require()?;
    let begin = state
        .take_offer(&device_id, stream_id)
        .ok_or("that offer is no longer pending")?;
    if begin.resume_from != 0 {
        let mut io = ep
            .transfer_receiver(&device_id)
            .await
            .ok_or("no live session for that device")?;
        let _ = io.decline_offer(stream_id, "resumed transfers are not supported").await;
        return Err("resumed transfers are not supported".into());
    }
    let dest = std::path::PathBuf::from(&dest_path);
    if dest.parent().map(|p| !p.is_dir()).unwrap_or(true) {
        return Err("the chosen destination is not inside a directory".into());
    }
    let mut io = ep
        .transfer_receiver(&device_id)
        .await
        .ok_or("no live session for that device")?;

    let total = begin.size;
    let name = begin.name.clone();
    let started = std::time::Instant::now();
    let mut base = TransferUpdate {
        device_id: device_id.clone(),
        name: name.clone(),
        stage: "receiving",
        direction: "from_android",
        bytes_sent: 0,
        bytes_received: 0,
        total_bytes: total,
        elapsed_ms: 0,
        sha256: begin.file_sha256.clone(),
        peer_sha256: String::new(),
        verified: false,
        message: String::new(),
    };
    let emit_app = app.clone();
    // Same discipline as the sending side: a line when the first byte lands and a
    // line at the verdict, nothing in between. The receive phase split is what the
    // benchmark needs, and the peer's own log supplies the rest.
    let mut first_byte = false;
    let mut last_emit: Option<std::time::Instant> = None;
    let mut progress = |done: u64| {
        let elapsed = started.elapsed();
        if !first_byte && done > 0 {
            first_byte = true;
            eprintln!(
                "udb-transfer ts={} peer={device_id} stream={stream_id} ev=first_byte ms={} \
                 declared={}",
                wall_ms(),
                elapsed.as_millis(),
                begin.size,
            );
        }
        let edge = done == 0 || done >= total;
        if !worth_emitting(last_emit.map(|t| t.elapsed()), edge) {
            return;
        }
        last_emit = Some(std::time::Instant::now());
        base.bytes_received = done;
        base.elapsed_ms = elapsed.as_millis() as u64;
        let _ = emit_app.emit("udb-transfer", base.clone());
    };
    let result = receive_announced_file(
        &mut io,
        &begin,
        &dest,
        udb_net::DEFAULT_IDLE_TIMEOUT,
        &mut progress,
    )
    .await;
    drop(io);

    match result {
        Ok(received) => {
            let took_ms = started.elapsed().as_millis() as u64;
            let update = TransferUpdate {
                device_id,
                name: received.name,
                stage: "done",
                direction: "from_android",
                bytes_sent: 0,
                bytes_received: received.size,
                total_bytes: received.size,
                elapsed_ms: took_ms,
                sha256: begin.file_sha256.clone(),
                peer_sha256: received.sha256.clone(),
                verified: true,
                message: format!(
                    "verified here in {took_ms} ms ({} KiB/s) at {}",
                    if took_ms > 0 {
                        received.size as u128 * 1000 / 1024 / took_ms as u128
                    } else {
                        0
                    },
                    received.path.display()
                ),
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev=verified name={} bytes={} \
                 sha={} peer_sha={} ms={} path={}",
                wall_ms(),
                update.device_id,
                update.name,
                update.bytes_received,
                update.sha256,
                update.peer_sha256,
                took_ms,
                received.path.display(),
            );
            Ok(update)
        }
        Err(e) => {
            let update = TransferUpdate {
                device_id,
                name,
                stage: "failed",
                direction: "from_android",
                bytes_sent: 0,
                bytes_received: base.bytes_received,
                total_bytes: total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                sha256: begin.file_sha256.clone(),
                peer_sha256: String::new(),
                verified: false,
                message: e.to_string(),
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev=failed name={} bytes={} ms={} \
                 reason={}",
                wall_ms(),
                update.device_id,
                update.name,
                update.bytes_received,
                started.elapsed().as_millis(),
                update.message,
            );
            Err(e.to_string())
        }
    }
}

/// The live runtime event, flattened into something the frontend can render.
#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum UiEvent {
    Device { view: DeviceView },
    Removed { device_id: String },
    PairingRequest { peer: PeerDto },
    AuthFailure { device_id: Option<String>, code: String },
    PairingFailure {
        session_id: String,
        device_id: Option<String>,
        phase: String,
        message_type: String,
        code: String,
        category: &'static str,
    },
    /// A peer wants to send this device a file. Nothing has been written and no
    /// byte has been asked for: this is the claim, shown so a person can decide.
    TransferOffer {
        device_id: String,
        stream_id: u64,
        name: String,
        size: u64,
        chunk_size: u32,
        file_sha256: String,
        resume_from: u64,
    },
    /// The sender gave up on an offer, so a decision nobody made can be taken off
    /// screen instead of waiting for a file that will not come.
    TransferCancelled { device_id: String, stream_id: u64 },
}

#[derive(Clone, Serialize)]
struct PeerDto {
    device_id: String,
    name: String,
    platform: String,
    capabilities: Vec<String>,
    protocol_version: u16,
}

fn map_event(e: RuntimeEvent) -> UiEvent {
    match e {
        RuntimeEvent::DeviceChanged(view) => UiEvent::Device { view },
        RuntimeEvent::DeviceRemoved { device_id } => UiEvent::Removed { device_id },
        RuntimeEvent::PairingRequested { peer } => UiEvent::PairingRequest {
            peer: PeerDto {
                device_id: peer.device_id,
                name: peer.name,
                platform: match peer.platform {
                    udb_proto::messages::Platform::Windows => "windows".into(),
                    udb_proto::messages::Platform::Android => "android".into(),
                },
                capabilities: peer.capabilities,
                protocol_version: peer.protocol_version,
            },
        },
        RuntimeEvent::AuthFailure { device_id, code } => UiEvent::AuthFailure { device_id, code },
        RuntimeEvent::PairingFailed {
            session_id,
            device_id,
            phase,
            message_type,
            code,
        } => UiEvent::PairingFailure {
            session_id,
            phase,
            message_type,
            category: udb_net::runtime::pairing_failure::category(&code),
            device_id,
            code,
        },
        RuntimeEvent::TransferOffered {
            device_id,
            stream_id,
            name,
            size,
            chunk_size,
            file_sha256,
            resume_from,
        } => UiEvent::TransferOffer {
            device_id,
            stream_id,
            name,
            size,
            chunk_size,
            file_sha256,
            resume_from,
        },
        RuntimeEvent::TransferCancelled { device_id, stream_id } => {
            UiEvent::TransferCancelled { device_id, stream_id }
        }
    }
}

struct AppState {
    endpoint: Mutex<Option<Arc<Endpoint>>>,
    /// Stream ids handed out this run. Seeded from the clock so an id from a
    /// previous run is never reused against a peer that still remembers it.
    stream_seq: std::sync::atomic::AtomicU64,
    /// Offers this side has published, keyed by `device:stream`. The accepting
    /// command reads the metadata back from here rather than trusting the
    /// renderer, and a taken offer is gone: one decision per file.
    offers: Mutex<std::collections::HashMap<String, udb_proto::messages::TransferBeginPayload>>,
}

impl Default for AppState {
    fn default() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() % (1 << 40))
            .unwrap_or(0)
            << 20;
        Self {
            endpoint: Mutex::new(None),
            stream_seq: std::sync::atomic::AtomicU64::new(seed),
            offers: Mutex::new(std::collections::HashMap::new()),
        }
    }
}

impl AppState {
    fn require(&self) -> Result<Arc<Endpoint>, String> {
        self.endpoint
            .lock()
            .map_err(|_| "state poisoned".to_string())?
            .clone()
            .ok_or_else(|| "runtime not started; call start_runtime first".to_string())
    }

    /// The next transfer id. Two transfers on one session must never share one,
    /// because a chunk carries only its stream id to say whose bytes they are.
    fn next_stream_id(&self) -> u64 {
        self.stream_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    fn remember_offer(&self, device_id: &str, begin: &udb_proto::messages::TransferBeginPayload) {
        if let Ok(mut m) = self.offers.lock() {
            m.insert(format!("{device_id}:{}", begin.stream_id), begin.clone());
        }
    }

    fn take_offer(
        &self,
        device_id: &str,
        stream_id: u64,
    ) -> Option<udb_proto::messages::TransferBeginPayload> {
        self.offers
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&format!("{device_id}:{stream_id}")))
    }

    fn forget_offer(&self, device_id: &str, stream_id: u64) {
        if let Ok(mut m) = self.offers.lock() {
            m.remove(&format!("{device_id}:{stream_id}"));
        }
    }
}

#[derive(Serialize)]
struct RuntimeInfo {
    identity: IdentityInfo,
    host: String,
    port: u16,
    firewall_note: Option<String>,
}

/// Bring up mDNS advertise + browse, the accept loop and heartbeats, and forward
/// runtime events to the frontend. Idempotent: a second call reuses the runtime.
#[tauri::command]
async fn start_runtime(app: tauri::AppHandle, state: tauri::State<'_, AppState>) -> Result<RuntimeInfo, String> {
    if let Some(ep) = state.endpoint.lock().map_err(|_| "poisoned")?.clone() {
        return Ok(RuntimeInfo {
            identity: IdentityInfo {
                device_id: ep.self_device_id(),
                name: "Windows".into(),
                platform: std::env::consts::OS.into(),
            },
            host: ep.bound_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
            port: ep.bound_addr().map(|a| a.port()).unwrap_or(0),
            firewall_note: ep.firewall_note(),
        });
    }

    let (keypair, name) = load_or_create_keypair(&app)?;
    let tls = load_or_create_tls(&app)?;
    let store = Arc::new(Mutex::new(open_store(&app)?));
    let ca_cert_der = tls.ca_der.clone();
    let node = LocalNode {
        name: name.clone(),
        platform: udb_proto::messages::Platform::Windows,
        keypair: Arc::new(keypair),
        ca_cert_der,
        capabilities: vec!["pairing".into(), "files".into()],
        store,
    };
    let host = detect_primary_ipv4()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let device_id = node.device_id();
    let endpoint = Endpoint::new(node, tls, host.clone(), DEFAULT_PORT).map_err(|e| e.to_string())?;
    endpoint.start().await.map_err(|e| e.to_string())?;

    let mut rx = endpoint.subscribe();
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let RuntimeEvent::TransferOffered {
                ref device_id,
                ref name,
                size,
                chunk_size,
                ref file_sha256,
                resume_from,
                stream_id,
            } = ev
            {
                // Keep the claim beside the notification, so the command that
                // later accepts it verifies against what was actually offered
                // rather than against whatever the page sends back.
                let begin = udb_proto::messages::TransferBeginPayload {
                    stream_id,
                    name: name.clone(),
                    size,
                    chunk_size,
                    file_sha256: file_sha256.clone(),
                    resume_from,
                    mime: None,
                };
                if let Some(st) = handle.try_state::<AppState>() {
                    st.remember_offer(device_id, &begin);
                }
            }
            if let RuntimeEvent::TransferCancelled {
                ref device_id,
                stream_id,
            } = ev
            {
                // The sender has walked away from this stream. Forgetting the
                // claim means a later Accept cannot start receiving a file that
                // will never arrive.
                if let Some(st) = handle.try_state::<AppState>() {
                    st.forget_offer(device_id, stream_id);
                }
            }
            let _ = handle.emit("udb-event", map_event(ev));
        }
    });

    let info = RuntimeInfo {
        identity: IdentityInfo {
            device_id,
            name,
            platform: std::env::consts::OS.into(),
        },
        host,
        port: DEFAULT_PORT,
        firewall_note: endpoint.firewall_note(),
    };
    *state.endpoint.lock().map_err(|_| "poisoned")? = Some(endpoint);
    Ok(info)
}

#[tauri::command]
fn pairing_offer(state: tauri::State<'_, AppState>, ttl_secs: u64) -> Result<QrOffer, String> {
    let ep = state.require()?;
    ep.start_pairing_offer(ttl_secs).map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_pairing_offer(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.require()?.cancel_pairing_offer();
    Ok(())
}

#[tauri::command]
fn approve_pairing(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.require()?.approve_current_pairing().map_err(|e| e.to_string())
}

#[tauri::command]
fn reject_pairing(state: tauri::State<'_, AppState>, reason: String) -> Result<(), String> {
    state.require()?.reject_current_pairing(&reason).map_err(|e| e.to_string())
}

#[tauri::command]
async fn connect_device(state: tauri::State<'_, AppState>, device_id: String) -> Result<(), String> {
    let ep = state.require()?;
    ep.connect_to_paired(&device_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn disconnect_device(state: tauri::State<'_, AppState>, device_id: String) -> Result<(), String> {
    state.require()?.disconnect(&device_id);
    Ok(())
}

#[tauri::command]
fn forget_device(state: tauri::State<'_, AppState>, device_id: String) -> Result<(), String> {
    state.require()?.forget(&device_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_device(state: tauri::State<'_, AppState>, device_id: String) -> Result<(), String> {
    state.require()?.revoke(&device_id).map_err(|e| e.to_string())
}

/// The authoritative device list. Every state is computed from real mDNS
/// results, the store and live authenticated sessions.
#[tauri::command]
fn device_states(state: tauri::State<'_, AppState>) -> Result<Vec<DeviceView>, String> {
    let ep = state.require()?;
    Ok(ep.list_devices())
}

/// The QR text for an externally supplied offer (e.g. a scanned code), parsed
/// and echoed back so the UI can show what a scan resolves to. Validated against
/// this device's clock, so an expired scan is reported as the failure it is.
#[tauri::command]
fn inspect_qr(state: tauri::State<'_, AppState>, text: String) -> Result<String, String> {
    let _ = state;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    udb_net::parse_qr_at(&text, now)
        .map(|p| p.device_id)
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            device_identity,
            list_devices,
            selftest_transfer,
            start_runtime,
            pairing_offer,
            cancel_pairing_offer,
            approve_pairing,
            reject_pairing,
            connect_device,
            disconnect_device,
            send_file_to_device,
            accept_incoming_transfer,
            decline_incoming_transfer,
            forget_device,
            revoke_device,
            device_states,
            inspect_qr
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
