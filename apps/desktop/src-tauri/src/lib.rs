use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::Emitter;
use tauri::Manager;

#[cfg(windows)]
pub mod clipboard;
pub mod notifications;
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
    /// Which transfer this update is about, so the screen can address a control at
    /// the right one instead of at "whatever is moving".
    stream_id: u64,
    /// The epoch the peer opened. Zero means the other device cannot pause a
    /// transfer at all, and the controls for it stay unavailable rather than lying.
    generation: u64,
    /// Bytes this side can prove: framed here as a sender, on disk here as a
    /// receiver. A paused transfer's offset is the peer's confirmed number.
    paused_offset: u64,
    /// True when the peer named an epoch, which is the only evidence that a pause
    /// asked for on this screen will be honoured on the other one.
    peer_controls: bool,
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
        S::Pausing => "pausing",
        S::Paused => "paused",
        S::Resuming => "resuming",
        S::Verifying => "verifying",
        S::Cancelling => "cancelling",
        S::Cancelled => "cancelled",
        S::Interrupted => "interrupted",
        S::Failed => "failed",
        S::Done => "done",
    }
}

/// The word the screen shows for an engine state. Taking bytes is `receiving` on the
/// receiving side, not `streaming`: the same engine state, described from the side of
/// the conversation this device happens to be on.
fn shown_stage(stage: udb_net::TransferStage) -> &'static str {
    if stage == udb_net::TransferStage::Streaming {
        "receiving"
    } else {
        stage_name(stage)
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
///
/// `resume_from` and `stream_id` are only set by a resume of a transfer this device
/// already started: the offset is a claim the receiver checks against its own disk,
/// and reusing the id is what lets both ends keep talking about the same file.
#[tauri::command]
async fn send_file_to_device(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    path: String,
    resume_from: Option<u64>,
    stream_id: Option<u64>,
) -> Result<TransferUpdate, String> {
    use tauri::Emitter;
    use udb_net::{send_transfer, DeviceState, TransferRequest};

    let resume_from = resume_from.unwrap_or(0);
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
    // transfer on the same session could still be in flight. A resume keeps the id
    // the peer already knows this file by.
    let stream_id = stream_id.unwrap_or_else(|| state.next_stream_id());
    let started = std::time::Instant::now();

    // The row for an outgoing transfer, written before the first byte leaves. A sender
    // stages nothing, so the row names the source instead of a partial.
    //
    // The digest is computed here, before the row exists, rather than taken from the finished
    // transfer: a sender that is killed mid-file has no verdict to record, and a row without an
    // announced digest cannot be revalidated by a restart - which is what made #66's Test 3
    // settle a resumable send as `recovery_required`. Android already writes its row this way.
    // The engine hashes the file again for its own announcement, and the completion path still
    // corrects the row to the digest it actually sent.
    let announced = udb_net::hash_file(source)
        .await
        .map_err(|why| format!("the source could not be hashed, so it was not sent: {why}"))?;
    let journal = udb_net::Journal::new(ep.transfer_store());
    journal
        .sending(&udb_net::journal::Sent {
            peer_id: device_id.clone(),
            stream_id,
            name: name.clone(),
            size: total,
            chunk_size: udb_net::DEFAULT_CHUNK_SIZE as u64,
            file_sha256: announced,
            source_ref: path.clone(),
            dest_path: String::new(),
            proven: resume_from,
            generation: 0,
        })
        .map_err(|why| format!("the transfer could not be recorded, so it was not started: {why}"))?;
    let journal_peer = device_id.clone();

    // The handle this transfer is paused, resumed and cancelled through, and the
    // state the screen is allowed to show. Registered before the engine starts so a
    // press that arrives in the first millisecond reaches it.
    let control = udb_net::TransferControl::new();
    state.register(
        stream_id,
        LiveTransfer {
            device_id: device_id.clone(),
            control: control.clone(),
        },
    );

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
        stream_id,
        generation: 0,
        paused_offset: 0,
        peer_controls: false,
    };
    let mut req = TransferRequest::new(stream_id, source, udb_net::DEFAULT_CHUNK_SIZE);
    req.control = Some(control.clone());
    if resume_from > 0 {
        // A claim about the far side's disk, nothing more. The receiver answers with
        // its own proven number and this side seeks there.
        req.resume_from = resume_from;
    }
    let emit_app = app.clone();
    let live_control = control.clone();
    let send_journal = journal.clone();
    let send_peer = journal_peer.clone();
    // One line per stage change, never per chunk: the phases are what a benchmark
    // needs to separate hashing from streaming from verification, and a log line per
    // chunk would measure the logging instead of the transfer.
    let mut last_stage = "";
    let mut last_hint = 0u64;
    let mut first_byte = false;
    let mut last_emit: Option<std::time::Instant> = None;
    let mut progress = |p: &udb_net::TransferProgress| {
        let status = live_control.status();
        let stage = stage_name(p.stage);
        let elapsed = started.elapsed();
        let sent = p.bytes_sent;
        let changed = stage != last_stage;
        // The journal is not the log. A `sent` row's `received` is the only thing a
        // restarted sender can offer, and writing it on a stage change alone froze it at
        // the first chunk of a 100 MiB send - 65,536 in #66's Test 3, against 12 MiB
        // actually framed - and at zero on Android, whose first stage is announced before
        // any byte has moved. A zero hint is not parkable, so a restarted sender had no
        // stream to re-announce and the bytes the receiver had proved were unreachable.
        // The hint now moves on the cadence the receiver promises on.
        if changed || sent >= last_hint + udb_net::CHECKPOINT_BYTES {
            last_stage = stage;
            last_hint = sent;
            send_journal.stage(
                stream_id,
                &send_peer,
                p.stage,
                sent,
                status.generation,
                status.message.as_deref(),
            );
        }
        if changed {
            eprintln!(
                "udb-transfer ts={} peer={device_id} stream={stream_id} ev=stage stage={stage} \
                 bytes={sent} epoch={} ms={}",
                status.generation,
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
        base.generation = status.generation;
        base.peer_controls = status.peer_controls;
        base.paused_offset = status.offset;
        let _ = emit_app.emit("udb-transfer", base.clone());
    };
    let result = send_transfer(&mut io, &req, &mut progress).await;
    let final_status = control.status();
    // The terminal state, and - if this side got far enough to compute it - the digest of
    // the source it actually sent. A row without that digest stays unrevalidable, which is
    // the honest shape of a send that died during hashing.
    journal.stage(
        stream_id,
        &journal_peer,
        final_status.stage,
        final_status.offset,
        final_status.generation,
        final_status.message.as_deref(),
    );
    if let Ok(report) = &result {
        journal.announced_digest(stream_id, &journal_peer, &report.sha256);
    }
    state.unregister(stream_id);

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
                stream_id,
                generation: final_status.generation,
                paused_offset: report.bytes_sent,
                peer_controls: final_status.peer_controls,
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
            // A session that died leaves bytes on the other device this side can
            // account for, so keep what is known about them for a deliberate resume.
            // A cancel or an integrity failure keeps nothing: there is nothing to
            // resume from.
            if final_status.stage == udb_net::TransferStage::Interrupted {
                state.park_send(
                    stream_id,
                    ParkedSend {
                        device_id: device_id.clone(),
                        path: path.clone(),
                        name: name.clone(),
                        size: total,
                        offset: final_status.offset,
                        generation: final_status.generation,
                    },
                );
            }
            let update = TransferUpdate {
                device_id,
                name,
                stage: stage_name(final_status.stage),
                direction: "to_android",
                bytes_sent: final_status.offset,
                bytes_received: 0,
                total_bytes: total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                sha256: base.sha256.clone(),
                peer_sha256: String::new(),
                verified: false,
                message: e.to_string(),
                stream_id,
                generation: final_status.generation,
                paused_offset: final_status.offset,
                peer_controls: final_status.peer_controls,
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev={} name={} bytes={} ms={} \
                 reason={}",
                wall_ms(),
                update.device_id,
                update.stage,
                update.name,
                update.bytes_sent,
                started.elapsed().as_millis(),
                update.message,
            );
            Err(e.to_string())
        }
    }
}

/// Pause or resume a transfer this device is running, in either direction.
///
/// The command sets a wish and returns; the state the screen sees afterwards comes
/// from the engine's own record, so `paused` appears only once the peer has confirmed
/// the offset rather than at the moment the button was pressed.
#[tauri::command]
async fn control_transfer(
    state: tauri::State<'_, AppState>,
    device_id: String,
    stream_id: u64,
    action: String,
) -> Result<TransferStatusDto, String> {
    // One lock answers both questions: is this transfer running here, and does it
    // belong to the pairing the screen addressed. A control aimed at the wrong peer
    // is refused rather than applied to whoever happens to hold the stream id.
    let (control, belongs) = state
        .live
        .lock()
        .map(|m| match m.get(&stream_id) {
            Some(t) => (Some(t.control.clone()), t.device_id == device_id),
            None => (None, false),
        })
        .map_err(|_| "the transfer registry is unavailable")?;
    let control = control.ok_or("that transfer is not running on this device")?;
    if !belongs {
        return Err("that transfer does not belong to this device pairing".into());
    }
    match action.as_str() {
        "pause" => {
            if !control.status().peer_controls {
                return Err("the other device does not support pausing transfers".into());
            }
            control.pause();
        }
        "resume" => {
            if !control.status().peer_controls {
                return Err("the other device does not support pausing transfers".into());
            }
            control.resume();
        }
        "cancel" => control.cancel(),
        other => return Err(format!("unknown transfer action: {other}")),
    }
    Ok(status_dto(&control.status(), stream_id))
}

/// What this side knows about a transfer right now, for the screen to decide which
/// controls are legal.
#[derive(Clone, Serialize)]
struct TransferStatusDto {
    stream_id: u64,
    stage: &'static str,
    offset: u64,
    generation: u64,
    peer_controls: bool,
    message: String,
}

fn status_dto(status: &udb_net::TransferStatus, stream_id: u64) -> TransferStatusDto {
    TransferStatusDto {
        stream_id,
        stage: stage_name(status.stage),
        offset: status.offset,
        generation: status.generation,
        peer_controls: status.peer_controls,
        message: status.message.clone().unwrap_or_default(),
    }
}

/// The screen's question before it offers a resume: is there anything on this device
/// that a resume could legitimately continue?
#[tauri::command]
fn transfer_status(
    state: tauri::State<'_, AppState>,
    stream_id: u64,
) -> Result<TransferStatusDto, String> {
    if let Some(control) = state.control(stream_id) {
        return Ok(status_dto(&control.status(), stream_id));
    }
    if let Some(parked) = state.take_parked_send(stream_id) {
        // Put it back: asking is not consuming. The resume command takes it.
        let dto = TransferStatusDto {
            stream_id,
            stage: "interrupted",
            offset: parked.offset,
            generation: parked.generation,
            peer_controls: true,
            message: format!("{} can be resumed", parked.name),
        };
        state.park_send(stream_id, parked);
        return Ok(dto);
    }
    Err("no transfer with that id is known to this device".into())
}

/// Resume a send the session cut short, in the same run of this application.
///
/// This is a deliberate act, not a recovery: the bytes on the other device are
/// proven there, and the offset they name is the one this side seeks to. If the
/// source is gone or has changed, the engine cancels the resume rather than sending
/// a file that no longer matches the digest it announced.
#[tauri::command]
async fn resume_paused_send(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    stream_id: u64,
) -> Result<TransferUpdate, String> {
    let parked = state
        .take_parked_send(stream_id)
        .ok_or("this device has no interrupted send with that id to resume")?;
    let view = state
        .require()?
        .list_devices()
        .into_iter()
        .find(|d| d.device_id == parked.device_id)
        .ok_or("that device is not known to this runtime")?;
    if view.state != udb_net::DeviceState::Connected {
        state.park_send(stream_id, parked);
        return Err("the session must be reconnected before this can be resumed".into());
    }
    if !std::path::Path::new(&parked.path).is_file() {
        // The source went away while this device was closed, so no resume can be attempted at
        // all. Settling the row is the honest half of the refusal: left `interrupted`, it would
        // be offered again at every startup and the screen would keep a Resume that cannot run.
        let journal = udb_net::Journal::new(state.require()?.transfer_store());
        journal.refuse(stream_id, &parked.device_id, "the source file is gone, so this has to start over");
        return Err("the source file is gone, so this must be sent again from the start".into());
    }
    send_file_to_device(
        app,
        state,
        parked.device_id,
        parked.path,
        Some(parked.offset),
        Some(stream_id),
    )
    .await
}

/// The interrupted send a restarted application has to offer, in the shape its transfer
/// card already renders.
///
/// A send parked by `recover_at_startup` belongs to no live transfer, so nothing on the
/// screen would otherwise show it - and a Resume the user cannot reach is not a resume. This
/// is the same defect #66 fixed on Android, where the row's own text pushed the button off
/// the display. The card is filled from this side's journal, so every number in it is one
/// this device actually holds: `bytes_sent` is the write-position hint, and the offset a
/// resumed send really continues from is the one the receiver answers with.
///
/// The highest stream id wins when more than one send is parked, because stream ids only
/// ever increase; the rest stay parked and are offered by their own resume command.
#[tauri::command]
fn resumable_send(state: tauri::State<'_, AppState>) -> Option<TransferUpdate> {
    let (stream_id, p) = state
        .parked_sends
        .lock()
        .ok()
        .and_then(|m| m.iter().max_by_key(|(id, _)| *id).map(|(id, p)| (*id, p.clone())))?;
    Some(TransferUpdate {
        device_id: p.device_id,
        name: p.name,
        stage: "interrupted",
        direction: "to_android",
        bytes_sent: p.offset,
        bytes_received: 0,
        total_bytes: p.size,
        elapsed_ms: 0,
        sha256: String::new(),
        peer_sha256: String::new(),
        verified: false,
        message: "this PC stopped sending it; the other device keeps what it proved".into(),
        stream_id,
        generation: p.generation,
        paused_offset: p.offset,
        // The receiver names the epoch when it answers, and an interrupted send is resumed
        // by re-announcing it, which is a control this side can always offer.
        peer_controls: true,
    })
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
///
/// An offer that claims a resume is accepted only against a record this device
/// parked for that stream, and then the destination is the one already committed to:
/// a peer cannot point this side's staged bytes at a different file.
#[tauri::command]
async fn accept_incoming_transfer(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    stream_id: u64,
    dest_path: String,
) -> Result<TransferUpdate, String> {
    use tauri::Emitter;
    use udb_net::receive_announced_file_with;

    let ep = state.require()?;
    let begin = state
        .take_offer(&device_id, stream_id)
        .ok_or("that offer is no longer pending")?;
    let parked = state.take_parked_receive(stream_id);
    if begin.resume_from != 0 && parked.is_none() {
        let mut io = ep
            .transfer_receiver(&device_id)
            .await
            .ok_or("no live session for that device")?;
        let why = "this device has no paused transfer with that id to resume";
        let _ = io.decline_offer(stream_id, why).await;
        return Err(why.into());
    }
    if begin.resume_from == 0 {
        // The sender chose to start over, so the bytes from the paused run are not
        // part of any transfer this device will ever resume. They go.
        if let Some(p) = &parked {
            let _ = std::fs::remove_file(&p.part_path);
        }
    }
    let parked = if begin.resume_from == 0 {
        None
    } else {
        parked
    };
    let dest = match &parked {
        // A resume keeps the destination this side already chose at the original
        // accept; the dialog is not asked again, and cannot retarget the bytes.
        Some(p) => published_destination(&p.part_path),
        None => std::path::PathBuf::from(&dest_path),
    };
    if dest.parent().map(|p| !p.is_dir()).unwrap_or(true) {
        return Err("the chosen destination is not inside a directory".into());
    }
    // The row is written before the first byte, from the same path rules the engine will
    // use, so the journal names the file the bytes actually go to. A transfer this device
    // cannot account for after a restart is a transfer it should not have started, which is
    // why a failure here refuses the accept rather than carrying on without a record.
    let journal = udb_net::Journal::new(ep.transfer_store());
    let part_path = match &parked {
        Some(p) => p.part_path.clone(),
        None => udb_net::staged_path(&udb_net::unique_path(&dest)),
    };
    if parked.is_none() {
        journal
            .accepted(&udb_net::Accepted {
                peer_id: device_id.clone(),
                stream_id,
                name: begin.name.clone(),
                size: begin.size,
                chunk_size: begin.chunk_size as u64,
                file_sha256: begin.file_sha256.clone(),
                part_path: part_path.to_string_lossy().into_owned(),
                dest_path: published_destination(&part_path).to_string_lossy().into_owned(),
                generation: 0,
            })
            .map_err(|why| format!("the transfer could not be recorded, so it was not started: {why}"))?;
    } else {
        // A resume. The row is the one the interrupted run left, and its status still says
        // `interrupted`; moving it back to `receiving` is what keeps history from describing
        // a transfer that is, at this moment, taking bytes. The byte count is this side's own
        // proved offset, not the number the sender claimed on the wire.
        journal.stage(
            stream_id,
            &device_id,
            udb_net::TransferStage::Streaming,
            parked.as_ref().map(|p| p.written).unwrap_or(0),
            0,
            None,
        );
    }
    let journal_peer = device_id.clone();
    let mut io = ep
        .transfer_receiver(&device_id)
        .await
        .ok_or("no live session for that device")?;

    let control = udb_net::TransferControl::new();
    state.register(
        stream_id,
        LiveTransfer {
            device_id: device_id.clone(),
            control: control.clone(),
        },
    );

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
        stream_id,
        generation: 0,
        paused_offset: 0,
        peer_controls: false,
    };
    let emit_app = app.clone();
    let live_control = control.clone();
    // The journal is written when the *state* changes, not on every progress tick: a row
    // per chunk would be a database transaction per 64 KiB for no information a restart
    // did not already have in its checkpoints.
    let stage_journal = journal.clone();
    let stage_peer = journal_peer.clone();
    let mut recorded_stage = udb_net::TransferStage::Streaming;
    // Same discipline as the sending side: a line when the first byte lands and a
    // line at the verdict, nothing in between. The receive phase split is what the
    // benchmark needs, and the peer's own log supplies the rest.
    let mut first_byte = false;
    let mut last_emit: Option<std::time::Instant> = None;
    let mut progress = |done: u64| {
        let status = live_control.status();
        if status.stage != recorded_stage {
            recorded_stage = status.stage;
            stage_journal.stage(
                stream_id,
                &stage_peer,
                status.stage,
                status.offset,
                status.generation,
                status.message.as_deref(),
            );
        }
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
        if status.stage == udb_net::TransferStage::Paused
            || status.stage == udb_net::TransferStage::Pausing
        {
            // A pause is a state change worth its own line, and the byte count that
            // goes with it is the offset this side proved, not a progress tick.
            eprintln!(
                "udb-transfer ts={} peer={device_id} stream={stream_id} ev={} epoch={} \
                 offset={done}",
                wall_ms(),
                stage_name(status.stage),
                status.generation,
            );
        }
        let edge = done == 0 || done >= total;
        let stage = shown_stage(status.stage);
        let stage_changed = stage != base.stage;
        if !edge && !stage_changed && !worth_emitting(last_emit.map(|t| t.elapsed()), false) {
            return;
        }
        last_emit = Some(std::time::Instant::now());
        base.stage = stage;
        base.bytes_received = done;
        base.elapsed_ms = elapsed.as_millis() as u64;
        base.generation = status.generation;
        base.peer_controls = status.peer_controls;
        base.paused_offset = status.offset;
        let _ = emit_app.emit("udb-transfer", base.clone());
    };
    let opts = udb_net::ReceiveOptions {
        control: Some(control.clone()),
        parked: parked.clone(),
        checkpoints: Some(journal.checkpoints(stream_id, &journal_peer, udb_net::CHECKPOINT_BYTES)),
    };
    let result = receive_announced_file_with(
        &mut io,
        &begin,
        &dest,
        udb_net::DEFAULT_IDLE_TIMEOUT,
        &mut progress,
        &opts,
    )
    .await;
    let final_status = control.status();
    // One last write, whatever the engine ended on: the terminal stage is the state a restart
    // reads back. `Done` lands as `completed` beside the file the peer verified; an
    // interruption lands as `interrupted` beside the partial its checkpoints cover.
    journal.stage(
        stream_id,
        &journal_peer,
        final_status.stage,
        final_status.offset,
        final_status.generation,
        final_status.message.as_deref(),
    );
    state.unregister(stream_id);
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
                stream_id,
                generation: final_status.generation,
                paused_offset: received.size,
                peer_controls: final_status.peer_controls,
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
            // A session that died leaves provable bytes behind when a pause had been
            // confirmed on them, and that record is what makes a later resume of this
            // same file something this device can check rather than hope about.
            if final_status.stage == udb_net::TransferStage::Interrupted {
                if let (Some(part), Some(prefix)) =
                    (final_status.part_path.clone(), final_status.prefix_sha256.clone())
                {
                    state.park_receive(
                        stream_id,
                        udb_net::ParkedReceive {
                            stream_id,
                            generation: final_status.generation,
                            name: begin.name.clone(),
                            size: begin.size,
                            chunk_size: begin.chunk_size,
                            file_sha256: begin.file_sha256.clone(),
                            part_path: part,
                            written: final_status.offset,
                            prefix_sha256: prefix,
                        },
                    );
                }
            }
            let update = TransferUpdate {
                device_id,
                name,
                stage: stage_name(final_status.stage),
                direction: "from_android",
                bytes_sent: 0,
                bytes_received: final_status.offset,
                total_bytes: total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                sha256: begin.file_sha256.clone(),
                peer_sha256: String::new(),
                verified: false,
                message: e.to_string(),
                stream_id,
                generation: final_status.generation,
                paused_offset: final_status.offset,
                peer_controls: final_status.peer_controls,
            };
            let _ = app.emit("udb-transfer", update.clone());
            eprintln!(
                "udb-transfer ts={} peer={} stream={stream_id} ev={} name={} bytes={} ms={} \
                 reason={}",
                wall_ms(),
                update.device_id,
                update.stage,
                update.name,
                update.bytes_received,
                started.elapsed().as_millis(),
                update.message,
            );
            Err(e.to_string())
        }
    }
}

/// A staged file's destination: the name it will be renamed into once verified.
fn published_destination(part: &std::path::Path) -> std::path::PathBuf {
    let name = part
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    let stem = name
        .strip_suffix(".part")
        .unwrap_or(name.as_str());
    part.parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(stem)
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
    /// A peer's clipboard changed. Content is never emitted to UI; only metadata.
    ClipboardReceived {
        device_id: String,
        rev: u64,
        sha256: String,
        bytes: u64,
        sensitive: bool,
    },
    NotificationReceived {
        device_id: String,
        id: String,
        key_hash: String,
        generation: u64,
        pkg: String,
        app_name: String,
    },
    NotificationDismissed {
        device_id: String,
        notification_id: String,
        key_hash: String,
    },
}

#[derive(Clone, Serialize)]
struct PeerDto {
    device_id: String,
    name: String,
    platform: String,
    capabilities: Vec<String>,
    protocol_version: u16,
}

fn map_event(e: RuntimeEvent) -> Option<UiEvent> {
    match e {
        RuntimeEvent::DeviceChanged(view) => Some(UiEvent::Device { view }),
        RuntimeEvent::DeviceRemoved { device_id } => Some(UiEvent::Removed { device_id }),
        RuntimeEvent::PairingRequested { peer } => Some(UiEvent::PairingRequest {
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
        }),
        RuntimeEvent::AuthFailure { device_id, code } => {
            Some(UiEvent::AuthFailure { device_id, code })
        }
        RuntimeEvent::PairingFailed {
            session_id,
            device_id,
            phase,
            message_type,
            code,
        } => Some(UiEvent::PairingFailure {
            session_id,
            phase,
            message_type,
            category: udb_net::runtime::pairing_failure::category(&code),
            device_id,
            code,
        }),
        RuntimeEvent::TransferOffered {
            device_id,
            stream_id,
            name,
            size,
            chunk_size,
            file_sha256,
            resume_from,
        } => Some(UiEvent::TransferOffer {
            device_id,
            stream_id,
            name,
            size,
            chunk_size,
            file_sha256,
            resume_from,
        }),
        RuntimeEvent::TransferCancelled { device_id, stream_id } => {
            Some(UiEvent::TransferCancelled { device_id, stream_id })
        }
        RuntimeEvent::ClipboardReceived {
            device_id,
            rev,
            sha256,
            bytes,
            sensitive,
        } => Some(UiEvent::ClipboardReceived {
            device_id,
            rev,
            sha256,
            bytes,
            sensitive,
        }),
        RuntimeEvent::NotificationReceived {
            device_id,
            id,
            key_hash,
            generation,
            pkg,
            app_name,
        } => Some(UiEvent::NotificationReceived {
            device_id,
            id,
            key_hash,
            generation,
            pkg,
            app_name,
        }),
        RuntimeEvent::NotificationActionReceived {
            device_id,
            notification_id,
            key_hash,
            generation: _,
            action_type,
            action_id: _,
        } => {
            if action_type == "dismiss" {
                Some(UiEvent::NotificationDismissed {
                    device_id,
                    notification_id,
                    key_hash,
                })
            } else {
                None
            }
        }
    }
}

/// A transfer this device is running right now, and the handle its controls go to.
struct LiveTransfer {
    device_id: String,
    control: udb_net::TransferControl,
}

/// What this side kept of a send the session cut short, so that a deliberate resume
/// can re-announce the same file. In memory for this run - and after a restart, rebuilt by
/// startup recovery from the journal row, which is where the write-position hint lives.
#[derive(Clone)]
struct ParkedSend {
    device_id: String,
    path: String,
    name: String,
    /// The declared size of the whole file, so the screen can show a restarted send as the
    /// transfer it is rather than as a byte count with no total.
    size: u64,
    /// Bytes this side framed before the session went away. A claim toward the
    /// receiver, never a position this side writes at.
    offset: u64,
    /// The epoch the row was last proved in, so the screen can say which generation a
    /// resume will open next.
    generation: u64,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ClipboardActivityItem {
    pub digest_prefix: String,
    pub bytes: u64,
    pub direction: String,
    pub peer_id: String,
    pub peer_name: Option<String>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ClipboardStateDto {
    pub paused: bool,
    pub device_grants: std::collections::HashMap<String, bool>,
}

#[cfg(windows)]
struct ClipboardEngine {
    state: udb_net::ClipboardState<clipboard::WindowsClipboardBridge>,
    paused: bool,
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
    /// Transfers in progress, by stream id. One per session at a time, so this map
    /// holds a handful of entries for a handful of paired devices - it is not a queue
    /// and nothing accumulates in it.
    live: Mutex<std::collections::HashMap<u64, LiveTransfer>>,
    parked_sends: Mutex<std::collections::HashMap<u64, ParkedSend>>,
    parked_receives: Mutex<std::collections::HashMap<u64, udb_net::ParkedReceive>>,
    #[cfg(windows)]
    clipboard: Mutex<Option<ClipboardEngine>>,
    #[cfg(windows)]
    clipboard_listener: Mutex<Option<clipboard::ClipboardListenerHandle>>,
    clipboard_activity: Mutex<std::collections::VecDeque<ClipboardActivityItem>>,
    notifications: notifications::NotificationStore,
}

impl AppState {
    fn register(&self, stream_id: u64, transfer: LiveTransfer) {
        if let Ok(mut m) = self.live.lock() {
            m.insert(stream_id, transfer);
        }
    }

    fn unregister(&self, stream_id: u64) {
        if let Ok(mut m) = self.live.lock() {
            m.remove(&stream_id);
        }
    }

    fn control(&self, stream_id: u64) -> Option<udb_net::TransferControl> {
        self.live
            .lock()
            .ok()
            .and_then(|m| m.get(&stream_id).map(|t| t.control.clone()))
    }

    fn park_send(&self, stream_id: u64, parked: ParkedSend) {
        if let Ok(mut m) = self.parked_sends.lock() {
            m.insert(stream_id, parked);
        }
    }

    fn take_parked_send(&self, stream_id: u64) -> Option<ParkedSend> {
        self.parked_sends.lock().ok().and_then(|mut m| m.remove(&stream_id))
    }

    fn park_receive(&self, stream_id: u64, parked: udb_net::ParkedReceive) {
        if let Ok(mut m) = self.parked_receives.lock() {
            m.insert(stream_id, parked);
        }
    }

    fn take_parked_receive(&self, stream_id: u64) -> Option<udb_net::ParkedReceive> {
        self.parked_receives.lock().ok().and_then(|mut m| m.remove(&stream_id))
    }

    fn record_clipboard_activity(&self, item: ClipboardActivityItem) {
        if let Ok(mut q) = self.clipboard_activity.lock() {
            q.push_front(item);
            while q.len() > 8 {
                q.pop_back();
            }
        }
    }

    #[cfg(windows)]
    fn handle_local_clipboard_change(&self, handle: &tauri::AppHandle) {
        let ep = match self.endpoint.lock().ok().and_then(|g| g.clone()) {
            Some(ep) => ep,
            None => return,
        };
        let mut clip_guard = match self.clipboard.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let engine = match clip_guard.as_mut() {
            Some(e) => e,
            None => return,
        };
        if engine.paused {
            return;
        }

        let connected_devices: Vec<DeviceView> = ep
            .list_devices()
            .into_iter()
            .filter(|d| d.state.is_connected() && d.capabilities.iter().any(|c| c == "clipboard"))
            .collect();

        if connected_devices.is_empty() {
            return;
        }

        let store_arc = ep.transfer_store();
        let store = match store_arc.lock() {
            Ok(s) => s,
            Err(_) => return,
        };

        let enabled_peers: Vec<DeviceView> = connected_devices
            .into_iter()
            .filter(|d| {
                store
                    .setting(&format!("clipboard_sync:{}", d.device_id))
                    .ok()
                    .flatten()
                    == Some("1".to_string())
            })
            .collect();

        if enabled_peers.is_empty() {
            return;
        }

        engine.state.set_enabled(true);
        if let Some(payload) = engine.state.note_local_change() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);

            for peer in &enabled_peers {
                if ep.send_clipboard(&peer.device_id, &payload).is_ok() {
                    self.record_clipboard_activity(ClipboardActivityItem {
                        digest_prefix: if payload.sha256.len() >= 8 {
                            payload.sha256[..8].to_string()
                        } else {
                            payload.sha256.clone()
                        },
                        bytes: payload.bytes,
                        direction: "sent".to_string(),
                        peer_id: peer.device_id.clone(),
                        peer_name: Some(peer.name.clone()),
                        timestamp_ms: now,
                    });
                }
            }
            let _ = handle.emit(
                "udb-event",
                serde_json::json!({
                    "kind": "clipboard_sent",
                    "bytes": payload.bytes,
                    "sha256": payload.sha256,
                }),
            );
        }
    }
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
            live: Mutex::new(std::collections::HashMap::new()),
            parked_sends: Mutex::new(std::collections::HashMap::new()),
            parked_receives: Mutex::new(std::collections::HashMap::new()),
            #[cfg(windows)]
            clipboard: Mutex::new(None),
            #[cfg(windows)]
            clipboard_listener: Mutex::new(None),
            clipboard_activity: Mutex::new(std::collections::VecDeque::new()),
            notifications: notifications::NotificationStore::new(),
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

#[cfg(windows)]
fn handle_incoming_clipboard(handle: &tauri::AppHandle, device_id: &str, sha256: &str, bytes: u64) {
    let Some(st) = handle.try_state::<AppState>() else { return; };
    let Ok(ep_guard) = st.endpoint.lock() else { return; };
    let Some(ep) = ep_guard.as_ref() else { return; };
    let Some(payload) = ep.take_clipboard(device_id) else { return; };
    let Ok(mut clip_lock) = st.clipboard.lock() else { return; };
    let Some(engine) = clip_lock.as_mut() else { return; };

    let store_guard = ep.transfer_store();
    let is_granted = store_guard.lock().ok().and_then(|s| {
        s.setting(&format!("clipboard_sync:{device_id}")).ok().flatten()
    }) == Some("1".to_string());
    let is_paused = engine.paused;
    engine.state.set_enabled(is_granted && !is_paused);
    let decision = engine.state.accept_remote(device_id, &payload);
    let dir = match decision {
        udb_net::RemoteDecision::Applied { .. } => "applied",
        udb_net::RemoteDecision::SkippedDuplicate => "skipped_duplicate",
        udb_net::RemoteDecision::SkippedDisabled => "skipped_disabled",
        udb_net::RemoteDecision::SkippedStale => "skipped_stale",
        udb_net::RemoteDecision::SkippedSensitive => "skipped_sensitive",
        udb_net::RemoteDecision::RefusedKind => "refused_kind",
        udb_net::RemoteDecision::RefusedTooLarge => "refused_too_large",
        udb_net::RemoteDecision::RefusedEmpty => "refused_empty",
    };
    st.record_clipboard_activity(ClipboardActivityItem {
        digest_prefix: if sha256.len() >= 8 {
            sha256[..8].to_string()
        } else {
            sha256.to_string()
        },
        bytes,
        direction: dir.to_string(),
        peer_id: device_id.to_string(),
        peer_name: ep.list_devices().iter().find(|d| d.device_id == device_id).map(|d| d.name.clone()),
        timestamp_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    });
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
        capabilities: vec!["pairing".into(), "clipboard".into(), "files".into(), "notifications".into()],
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
            if let RuntimeEvent::ClipboardReceived {
                ref device_id,
                rev: _,
                ref sha256,
                bytes,
                sensitive: _,
            } = ev {
                #[cfg(windows)]
                handle_incoming_clipboard(&handle, device_id, sha256, bytes);
            }
            if let RuntimeEvent::NotificationReceived {
                ref device_id,
                ..
            } = ev
            {
                if let Some(st) = handle.try_state::<AppState>() {
                    if let Some(ep) = st.endpoint.lock().ok().and_then(|g| g.clone()) {
                        if let Some(payload) = ep.pop_notification(device_id) {
                            let notif = notifications::DesktopNotification::from_payload(device_id, payload);
                            notifications::show_desktop_toast(&notif.title, &notif.text, &notif.app_name);
                            st.notifications.add(notif);
                        }
                    }
                }
            }
            if let RuntimeEvent::NotificationActionReceived {
                ref device_id,
                ref key_hash,
                ref action_type,
                ..
            } = ev
            {
                if action_type == "dismiss" {
                    if let Some(st) = handle.try_state::<AppState>() {
                        st.notifications.dismiss(device_id, key_hash);
                    }
                }
            }
            if let RuntimeEvent::DeviceRemoved { ref device_id } = ev {
                if let Some(st) = handle.try_state::<AppState>() {
                    st.notifications.clear_device(device_id);
                }
            }
            // An event this screen has nothing to say about is not emitted at all:
            // the renderer has no handler that expects a payload it cannot show.
            if let Some(ui) = map_event(ev) {
                let _ = handle.emit("udb-event", ui);
            }
        }
    });

    #[cfg(windows)]
    {
        let store_lock = endpoint.transfer_store();
        let paused = store_lock
            .lock()
            .ok()
            .and_then(|s| s.setting("clipboard_paused").ok().flatten())
            == Some("1".to_string());

        let engine = ClipboardEngine {
            state: udb_net::ClipboardState::new(&device_id, clipboard::WindowsClipboardBridge),
            paused,
        };
        if let Ok(mut c) = state.clipboard.lock() {
            *c = Some(engine);
        }

        let handle_for_listener = app.clone();
        if let (Ok(listener), Ok(mut l)) = (
            clipboard::spawn_clipboard_listener(move || {
                if let Some(st) = handle_for_listener.try_state::<AppState>() {
                    st.handle_local_clipboard_change(&handle_for_listener);
                }
            }),
            state.clipboard_listener.lock(),
        ) {
            *l = Some(listener);
        }
    }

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

/// One row of transfer history, in the words the recovery pass used. `stage` is the stored
/// status - not a rendering hint - because whether a transfer may be continued is the
/// question the screen is asking.
#[derive(Serialize, Clone)]
struct HistoryRow {
    device_id: String,
    stream_id: u64,
    name: String,
    direction: String,
    stage: String,
    size: u64,
    proven: u64,
    reason: String,
    updated_at: i64,
}

fn history_row(record: &udb_core::store::TransferRecord) -> HistoryRow {
    HistoryRow {
        device_id: record.peer_id.clone(),
        stream_id: record.stream_id,
        name: record.name.clone(),
        direction: record.direction.clone(),
        stage: record.status.clone(),
        size: record.size.max(0) as u64,
        proven: record.durable_offset.max(0) as u64,
        reason: record.reason.clone(),
        updated_at: record.updated_at,
    }
}

#[tauri::command]
fn transfer_history(app: tauri::AppHandle, limit: u64, offset: u64) -> Result<Vec<HistoryRow>, String> {
    let store = open_store(&app)?;
    let journal = udb_net::Journal::new(Arc::new(Mutex::new(store)));
    let rows = journal
        .page(limit.min(200) as i64, offset as i64)
        .map_err(|e| e.to_string())?;
    Ok(rows.iter().map(history_row).collect())
}

/// Startup recovery, on its own thread: first what a restart may honestly offer, then what a
/// restart may safely clean up.
///
/// It runs at startup and nowhere else, because reconciliation reads files that a transfer in
/// flight is still writing. It sends no byte, grants no credit, resumes nothing on its own and
/// publishes nothing it did not verify - a person chooses to continue, and this says whether
/// there is anything to continue from. The hashing it does (one whole-file digest per
/// resumable outgoing transfer) is why it is not on the UI thread.
fn recover_at_startup(app: &tauri::AppHandle) {
    use tauri::Emitter;
    use udb_net::restore::{self, Recovered};

    let store = match open_store(app) {
        Ok(store) => Arc::new(Mutex::new(store)),
        Err(why) => {
            // Nothing is offered and nothing is deleted when the database cannot be opened.
            // The alternative is a screen full of claims with no rows behind them.
            eprintln!(
                "udb-restore ts={} ev=startup_failed why=database:{why}",
                wall_ms()
            );
            return;
        }
    };
    let journal = udb_net::Journal::new(store.clone());
    let now = (wall_ms() / 1000) as i64;
    let database = match store.lock() {
        Ok(guard) => guard,
        Err(_) => {
            eprintln!("udb-restore ts={} ev=startup_failed why=database:poisoned", wall_ms());
            return;
        }
    };
    match restore::run(&database, now, &restore::PathSources::new()) {
        Ok(report) => {
            for outcome in &report.outcomes {
                match outcome {
                    Recovered::Resumable {
                        stream_id,
                        peer_id,
                        offset,
                        prefix_sha256,
                        truncated,
                    } => {
                        let row = database
                            .get_transfer(*stream_id, peer_id)
                            .ok()
                            .flatten();
                        // A restarted *sender* has no staged file to hand the receiver; what it
                        // has is a hint and a revalidated source, and those go to the resume
                        // control. Parking only the receiver's shape leaves the sender with a
                        // journal row it can prove and no way to offer it.
                        if row.as_ref().map(|r| r.direction.as_str()) == Some("sent") {
                            let parked = row.as_ref().and_then(|r| restore::parked_send(r, *offset));
                            let parked_note = if parked.is_some() { "yes" } else { "no" };
                            if let Some(record) = parked {
                                app.state::<AppState>().park_send(
                                    record.stream_id,
                                    ParkedSend {
                                        device_id: record.peer_id.clone(),
                                        path: record.source_ref.clone(),
                                        name: record.name.clone(),
                                        size: record.size,
                                        offset: record.hint,
                                        generation: record.generation,
                                    },
                                );
                            }
                            eprintln!(
                                "udb-restore ts={} ev=resumable_send stream={stream_id} \
                                 peer={peer_id} hint={offset} parked={parked_note}",
                                wall_ms()
                            );
                            continue;
                        }
                        // The proof goes to the receiver, which is the only thing that can
                        // answer a resume offer. Logging an offset and parking nothing leaves
                        // this device refusing the peer's honest resume as an unknown transfer.
                        let parked = row
                            .as_ref()
                            .and_then(|r| restore::parkable(r, *offset, prefix_sha256));
                        let parked_note = if parked.is_some() { "yes" } else { "no" };
                        if let Some(record) = parked {
                            app.state::<AppState>().park_receive(*stream_id, record);
                        }
                        eprintln!(
                            "udb-restore ts={} ev=resumable stream={stream_id} peer={peer_id} \
                             offset={offset} truncated={truncated} parked={parked_note}",
                            wall_ms()
                        );
                    }
                    Recovered::Settled { stream_id, peer_id, status, reason } => {
                        eprintln!(
                            "udb-restore ts={} ev=settled stream={stream_id} peer={peer_id} \
                             status={status} reason={reason}",
                            wall_ms()
                        );
                    }
                    Recovered::Skipped { stream_id, peer_id } => {
                        eprintln!(
                            "udb-restore ts={} ev=skipped stream={stream_id} peer={peer_id} \
                             reason=another recovery holds this row",
                            wall_ms()
                        );
                    }
                }
            }
            eprintln!(
                "udb-restore ts={} ev=reconciled rows={}",
                wall_ms(),
                report.outcomes.len()
            );
        }
        Err(why) => eprintln!(
            "udb-restore ts={} ev=recovery_failed why={why}",
            wall_ms()
        ),
    }
    // Windows receives into whichever folder the user chose at the accept dialog, so there is
    // no staging root this application owns. `sweep` looks for orphan files only inside the
    // roots it is handed, so none are passed and none are deleted on a guess; rows still
    // settle, and a settled row's own partial still goes.
    match restore::sweep(&database, &[], now, &restore::Retention::default()) {
        Ok(sweep) => eprintln!(
            "udb-restore ts={} ev=cleanup deleted={} refused={} failed={} expired={} pruned={}",
            wall_ms(),
            sweep.deleted.len(),
            sweep.refused.len(),
            sweep.failed.len(),
            sweep.expired.len(),
            sweep.pruned.len(),
        ),
        Err(why) => eprintln!(
            "udb-restore ts={} ev=cleanup_failed why={why}",
            wall_ms()
        ),
    }
    drop(database);
    // The screen shows what the pass decided, so a half-finished transfer is never mistaken
    // for one that can be continued.
    match journal.page(50, 0) {
        Ok(rows) => {
            let _ = app.emit("udb-history", rows.iter().map(history_row).collect::<Vec<_>>());
        }
        Err(why) => eprintln!(
            "udb-restore ts={} ev=history_failed why={why}",
            wall_ms()
        ),
    }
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

#[tauri::command]
fn clipboard_state(state: tauri::State<'_, AppState>) -> Result<ClipboardStateDto, String> {
    let ep = state.require()?;
    let store_arc = ep.transfer_store();
    let store = store_arc.lock().map_err(|_| "store poisoned")?;
    #[cfg(windows)]
    let paused = state
        .clipboard
        .lock()
        .ok()
        .and_then(|c| c.as_ref().map(|e| e.paused))
        .unwrap_or(false);
    #[cfg(not(windows))]
    let paused = false;

    let devices = ep.list_devices();
    let mut device_grants = std::collections::HashMap::new();
    for d in devices {
        let granted = store
            .setting(&format!("clipboard_sync:{}", d.device_id))
            .ok()
            .flatten()
            == Some("1".to_string());
        device_grants.insert(d.device_id, granted);
    }
    Ok(ClipboardStateDto {
        paused,
        device_grants,
    })
}

#[tauri::command]
fn set_clipboard_paused(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    paused: bool,
) -> Result<(), String> {
    let ep = state.require()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    {
        let store_arc = ep.transfer_store();
        let store = store_arc.lock().map_err(|_| "store poisoned")?;
        store
            .set_setting("clipboard_paused", if paused { "1" } else { "0" }, now)
            .map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    if let Ok(mut c) = state.clipboard.lock()
        && let Some(engine) = c.as_mut()
    {
        engine.paused = paused;
    }
    let _ = app.emit(
        "udb-event",
        serde_json::json!({
            "kind": "clipboard_state_changed",
            "paused": paused,
        }),
    );
    Ok(())
}

#[tauri::command]
fn set_clipboard_enabled(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    enabled: bool,
) -> Result<(), String> {
    let ep = state.require()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    {
        let store_arc = ep.transfer_store();
        let store = store_arc.lock().map_err(|_| "store poisoned")?;
        store
            .set_setting(
                &format!("clipboard_sync:{device_id}"),
                if enabled { "1" } else { "0" },
                now,
            )
            .map_err(|e| e.to_string())?;
    }
    let _ = app.emit(
        "udb-event",
        serde_json::json!({
            "kind": "clipboard_grant_changed",
            "device_id": device_id,
            "enabled": enabled,
        }),
    );
    Ok(())
}

#[tauri::command]
fn clipboard_activity(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<ClipboardActivityItem>, String> {
    let q = state
        .clipboard_activity
        .lock()
        .map_err(|_| "activity poisoned")?;
    Ok(q.iter().cloned().collect())
}

#[tauri::command]
fn clear_clipboard_activity(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let mut q = state
        .clipboard_activity
        .lock()
        .map_err(|_| "activity poisoned")?;
    q.clear();
    Ok(())
}

#[tauri::command]
fn get_active_notifications(state: tauri::State<'_, AppState>) -> Vec<notifications::DesktopNotification> {
    state.notifications.list_all()
}

#[tauri::command]
fn dismiss_notification(
    state: tauri::State<'_, AppState>,
    device_id: String,
    key_hash: String,
    generation: u64,
    notification_id: String,
) -> Result<(), String> {
    state.notifications.dismiss(&device_id, &key_hash);
    let ep = state.require()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = udb_proto::messages::NotifyActionPayload {
        notification_id,
        key_hash,
        generation,
        action_type: "dismiss".into(),
        action_id: None,
        reply_text: None,
        ts: now,
    };
    ep.send_notification_action(&device_id, &payload).map_err(|e| e.to_string())
}

#[tauri::command]
fn reply_notification(
    state: tauri::State<'_, AppState>,
    device_id: String,
    key_hash: String,
    generation: u64,
    notification_id: String,
    action_id: String,
    reply_text: String,
) -> Result<(), String> {
    let ep = state.require()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = udb_proto::messages::NotifyActionPayload {
        notification_id,
        key_hash,
        generation,
        action_type: "reply".into(),
        action_id: Some(action_id),
        reply_text: Some(reply_text),
        ts: now,
    };
    ep.send_notification_action(&device_id, &payload).map_err(|e| e.to_string())
}

#[tauri::command]
fn execute_notification_action(
    state: tauri::State<'_, AppState>,
    device_id: String,
    key_hash: String,
    generation: u64,
    notification_id: String,
    action_id: String,
) -> Result<(), String> {
    let ep = state.require()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = udb_proto::messages::NotifyActionPayload {
        notification_id,
        key_hash,
        generation,
        action_type: "action".into(),
        action_id: Some(action_id),
        reply_text: None,
        ts: now,
    };
    ep.send_notification_action(&device_id, &payload).map_err(|e| e.to_string())
}

#[tauri::command]
fn mark_notifications_read(state: tauri::State<'_, AppState>) {
    state.notifications.mark_all_read();
}

#[tauri::command]
fn get_notification_sync(state: tauri::State<'_, AppState>, device_id: String) -> Result<bool, String> {
    let ep = state.require()?;
    let store_arc = ep.transfer_store();
    let s = store_arc.lock().map_err(|e| e.to_string())?;
    Ok(s.setting(&format!("notification_sync:{device_id}")).map_err(|e| e.to_string())? == Some("1".into()))
}

#[tauri::command]
fn set_notification_sync(state: tauri::State<'_, AppState>, device_id: String, enabled: bool) -> Result<(), String> {
    let ep = state.require()?;
    let store_arc = ep.transfer_store();
    let s = store_arc.lock().map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    s.set_setting(&format!("notification_sync:{device_id}"), if enabled { "1" } else { "0" }, now).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        // Reconciliation is a startup job, and hashing a resumable source is not something
        // the window should wait on. Nothing here touches the UI thread; the outcome arrives
        // as an event, and the screen shows what the pass actually decided.
        .setup(|app| {
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("udb-recovery".into())
                .spawn(move || recover_at_startup(&handle))
                .map_err(|e| format!("the startup recovery thread could not start: {e}"))?;
            Ok(())
        })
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
            control_transfer,
            transfer_status,
            resume_paused_send,
            resumable_send,
            transfer_history,
            forget_device,
            revoke_device,
            device_states,
            inspect_qr,
            clipboard_state,
            set_clipboard_paused,
            set_clipboard_enabled,
            clipboard_activity,
            clear_clipboard_activity,
            get_active_notifications,
            dismiss_notification,
            reply_notification,
            execute_notification_action,
            mark_notifications_read,
            get_notification_sync,
            set_notification_sync
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
