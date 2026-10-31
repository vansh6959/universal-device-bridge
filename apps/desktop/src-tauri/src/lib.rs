use serde::Serialize;
use std::path::PathBuf;
use tauri::Manager;
use udb_core::identity::{Identity, KeyPair};
use udb_core::store::{DeviceRecord, Store};

fn data_dir(app: &tauri::AppHandle) -> PathBuf {
    let dir = app.path().app_data_dir().expect("no app data dir");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn open_store(app: &tauri::AppHandle) -> Result<Store, String> {
    Store::open(data_dir(app).join("udb.sqlite")).map_err(|e| e.to_string())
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
    let keypath = data_dir(&app).join("identity.json");
    let identity: Identity = if keypath.exists() {
        let raw = std::fs::read_to_string(&keypath).map_err(|e| e.to_string())?;
        let v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let seed_hex = v["seed"].as_str().ok_or("missing seed")?;
        let bytes = hex::decode(seed_hex).map_err(|e| e.to_string())?;
        if bytes.len() != 32 {
            return Err("bad seed length".into());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        let keypair = KeyPair::from_seed(seed).map_err(|e| e.to_string())?;
        let name = v["name"].as_str().unwrap_or("Windows").to_string();
        Identity {
            id: keypair.device_id(),
            name,
            keypair,
        }
    } else {
        let id = Identity::generate("Windows");
        let json = serde_json::json!({
            "name": id.name,
            "seed": hex::encode(id.keypair.seed()),
        });
        std::fs::write(&keypath, json.to_string()).map_err(|e| e.to_string())?;
        id
    };
    Ok(IdentityInfo {
        device_id: identity.id.as_str().to_string(),
        name: identity.name,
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

#[tauri::command]
fn list_devices(app: tauri::AppHandle) -> Result<Vec<DeviceDto>, String> {
    let store = open_store(&app)?;
    Ok(store.list_devices().map_err(|e| e.to_string())?.into_iter().map(to_dto).collect())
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
        client_config, receive_file, send_file, server_config, server_name, sha256_hex,
        TlsIdentity,
    };

    let server_id = TlsIdentity::generate().map_err(|e| e.to_string())?;
    let server_cfg = server_config(&server_id).map_err(|e| e.to_string())?;
    let client_cfg = client_config(&[server_id.ca_der.clone()]).map_err(|e| e.to_string())?;

    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);
    let (srv, cli) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(server_name(), client_io)
    );
    let (srv, cli) = (srv.map_err(|e| e.to_string())?, cli.map_err(|e| e.to_string())?);
    let mut client = udb_net::Session::new(cli);
    let mut server = udb_net::Session::new(srv);

    let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 253) as u8).collect();
    let tmp = std::env::temp_dir().join("udb-selftest.bin");
    std::fs::write(&tmp, &payload).map_err(|e| e.to_string())?;
    let dest = std::env::temp_dir().join("udb-selftest-recv.bin");
    let _ = std::fs::remove_file(&dest);

    let (send_res, recv_res) = tokio::join!(
        send_file(&mut client, 1, &tmp, 16 * 1024, 0),
        receive_file(&mut server, &dest),
    );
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            device_identity,
            list_devices,
            selftest_transfer
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
