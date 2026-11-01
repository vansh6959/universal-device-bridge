use crate::error::{CoreError, Result};
use rusqlite::{params, Connection, Row};
use std::path::Path;

/// Lifecycle of a device's trust. Persisted as snake_case text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    /// Seen but never paired; may not open a trusted session.
    Unpaired,
    /// Pairing has started but no local user approval yet.
    Pending,
    /// Both users approved and pairing crypto verified.
    Trusted,
    /// Explicitly revoked or forgotten; pin is no longer accepted.
    Revoked,
}

impl TrustStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustStatus::Unpaired => "unpaired",
            TrustStatus::Pending => "pending",
            TrustStatus::Trusted => "trusted",
            TrustStatus::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "pending" => TrustStatus::Pending,
            "trusted" => TrustStatus::Trusted,
            "revoked" => TrustStatus::Revoked,
            _ => TrustStatus::Unpaired,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: String,
    /// User-facing name; a local rename wins over what the peer advertises.
    pub name: String,
    /// Name the peer last advertised itself.
    pub advertised_name: String,
    pub platform: String,
    pub public_key: Vec<u8>,
    /// Mirrors `trust_status == Trusted`; kept for the Phase 0 API.
    pub paired: bool,
    pub trust_status: TrustStatus,
    /// The paired device's self-signed CA DER: the TLS pin / trust anchor.
    pub ca_cert: Option<Vec<u8>>,
    pub pin_sha256: Option<String>,
    pub last_seen: i64,
    pub first_paired_at: i64,
    pub last_connected_at: i64,
    pub protocol_version: u16,
    pub capabilities: Vec<String>,
    /// Last `host:port` that successfully carried an authenticated session.
    pub last_endpoint: Option<String>,
    /// Non-secret pairing provenance (method, transcript hash, ...).
    pub pairing_metadata: serde_json::Value,
}

impl DeviceRecord {
    pub fn new(id: String, name: String, platform: String, public_key: Vec<u8>) -> Self {
        Self {
            id,
            advertised_name: name.clone(),
            name,
            platform,
            public_key,
            paired: false,
            trust_status: TrustStatus::Unpaired,
            ca_cert: None,
            pin_sha256: None,
            last_seen: 0,
            first_paired_at: 0,
            last_connected_at: 0,
            protocol_version: 1,
            capabilities: Vec::new(),
            last_endpoint: None,
            pairing_metadata: serde_json::json!({}),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferRecord {
    pub stream_id: u64,
    pub peer_id: String,
    pub name: String,
    pub size: i64,
    pub received: i64,
    pub file_sha256: String,
    pub direction: String,
    pub status: String,
}

/// One non-secret audit row per pairing attempt. The pairing secret is never
/// written to the database; only the transcript digest and outcome are kept.
#[derive(Debug, Clone)]
pub struct PairingAudit {
    pub sid_hash: String,
    pub peer_device_id: Option<String>,
    pub outcome: String,
    pub transcript_sha256: Option<String>,
    pub created_at: i64,
}

const MIGRATIONS: &[&str] = &[
    // 1: initial schema
    "CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        platform TEXT NOT NULL,
        public_key BLOB NOT NULL,
        paired INTEGER NOT NULL DEFAULT 0,
        last_seen INTEGER NOT NULL DEFAULT 0,
        capabilities TEXT NOT NULL DEFAULT '[]'
    );
    CREATE TABLE IF NOT EXISTS transfers (
        stream_id INTEGER NOT NULL,
        peer_id TEXT NOT NULL,
        name TEXT NOT NULL,
        size INTEGER NOT NULL,
        received INTEGER NOT NULL DEFAULT 0,
        file_sha256 TEXT NOT NULL,
        direction TEXT NOT NULL,
        status TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (stream_id, peer_id)
    );",
    // 2: device trust, pins, pairing provenance and audit
    "ALTER TABLE devices ADD COLUMN advertised_name TEXT NOT NULL DEFAULT '';
    ALTER TABLE devices ADD COLUMN trust_status TEXT NOT NULL DEFAULT 'unpaired';
    ALTER TABLE devices ADD COLUMN ca_cert BLOB;
    ALTER TABLE devices ADD COLUMN pin_sha256 TEXT;
    ALTER TABLE devices ADD COLUMN first_paired_at INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE devices ADD COLUMN last_connected_at INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE devices ADD COLUMN protocol_version INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE devices ADD COLUMN last_endpoint TEXT;
    ALTER TABLE devices ADD COLUMN pairing_metadata TEXT NOT NULL DEFAULT '{}';
    ALTER TABLE devices ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS pairing_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sid_hash TEXT NOT NULL,
        peer_device_id TEXT,
        outcome TEXT NOT NULL,
        transcript_sha256 TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS devices_public_key ON devices(public_key);",
];

const DEVICE_COLUMNS: &str =
    "id,name,advertised_name,platform,public_key,paired,trust_status,ca_cert,pin_sha256,\
     last_seen,first_paired_at,last_connected_at,protocol_version,capabilities,last_endpoint,\
     pairing_metadata";

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COALESCE(MAX(version),0) FROM schema_version", [], |r| r.get(0))
            .unwrap_or(0))
    }

    /// Applied once on open; each step runs inside its own transaction so a
    /// half-applied migration cannot leave the file at a new version with old
    /// columns.
    fn migrate(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);",
        )?;
        let current: i64 = self
            .conn
            .query_row("SELECT COALESCE(MAX(version),0) FROM schema_version", [], |r| r.get(0))
            .unwrap_or(0);
        for (idx, sql) in MIGRATIONS.iter().enumerate() {
            let version = (idx + 1) as i64;
            if version > current {
                self.conn.transaction().and_then(|tx| {
                    tx.execute_batch(sql)?;
                    tx.execute(
                        "INSERT INTO schema_version(version) VALUES (?1)",
                        params![version],
                    )?;
                    tx.commit()
                })?;
            }
        }
        Ok(())
    }

    pub fn upsert_device(&self, d: &DeviceRecord) -> Result<()> {
        let caps = serde_json::to_string(&d.capabilities).unwrap_or_else(|_| "[]".into());
        let meta = serde_json::to_string(&d.pairing_metadata).unwrap_or_else(|_| "{}".into());
        self.conn.execute(
            &format!(
                "INSERT INTO devices ({DEVICE_COLUMNS})
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
                 ON CONFLICT(id) DO UPDATE SET
                   name=excluded.name, advertised_name=excluded.advertised_name,
                   platform=excluded.platform, public_key=excluded.public_key,
                   paired=excluded.paired, trust_status=excluded.trust_status,
                   ca_cert=excluded.ca_cert, pin_sha256=excluded.pin_sha256,
                   last_seen=excluded.last_seen, first_paired_at=excluded.first_paired_at,
                   last_connected_at=excluded.last_connected_at,
                   protocol_version=excluded.protocol_version,
                   capabilities=excluded.capabilities, last_endpoint=excluded.last_endpoint,
                   pairing_metadata=excluded.pairing_metadata"
            ),
            params![
                d.id, d.name, d.advertised_name, d.platform, d.public_key,
                d.paired as i64, d.trust_status.as_str(), d.ca_cert, d.pin_sha256,
                d.last_seen, d.first_paired_at, d.last_connected_at,
                d.protocol_version as i64, caps, d.last_endpoint, meta
            ],
        )?;
        Ok(())
    }

    pub fn get_device(&self, id: &str) -> Result<DeviceRecord> {
        self.conn
            .query_row(
                &format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE id=?1"),
                params![id],
                row_to_device,
            )
            .map_err(|_| CoreError::NotFound(id.to_string()))
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices ORDER BY name"
        ))?;
        let rows = stmt.query_map([], row_to_device)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_trusted(&self) -> Result<Vec<DeviceRecord>> {
        Ok(self
            .list_devices()?
            .into_iter()
            .filter(|d| d.trust_status == TrustStatus::Trusted)
            .collect())
    }

    /// Every CA DER we currently pin, i.e. the TLS trust anchors for reconnect.
    pub fn pinned_ca_certs(&self) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT ca_cert FROM devices WHERE trust_status='trusted' AND ca_cert IS NOT NULL")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn find_device_by_public_key(&self, public_key: &[u8]) -> Result<Option<DeviceRecord>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE public_key=?1"))?;
        let mut rows = stmt.query_map(params![public_key], row_to_device)?;
        match rows.next() {
            Some(r) => Ok(Some(r?)),
            None => Ok(None),
        }
    }

    /// Rename locally without disturbing the peer's own advertised name.
    pub fn rename_device(&self, id: &str, name: &str) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE devices SET name=?2 WHERE id=?1",
            params![id, name],
        )?;
        if n == 0 {
            return Err(CoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    pub fn set_trust(&self, id: &str, status: TrustStatus, now: i64) -> Result<()> {
        let paired = (status == TrustStatus::Trusted) as i64;
        let n = self.conn.execute(
            "UPDATE devices SET trust_status=?2, paired=?3,
               first_paired_at=CASE WHEN ?2='trusted' AND first_paired_at=0 THEN ?4 ELSE first_paired_at END,
               revoked_at=CASE WHEN ?2='revoked' THEN ?4 ELSE 0 END
             WHERE id=?1",
            params![id, status.as_str(), paired as i64, now],
        )?;
        if n == 0 {
            return Err(CoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// Discovery/contact bookkeeping only; never changes trust.
    pub fn touch_device(&self, id: &str, last_seen: i64, endpoint: Option<&str>) -> Result<()> {
        match endpoint {
            Some(ep) => self.conn.execute(
                "UPDATE devices SET last_seen=?2, last_endpoint=?3 WHERE id=?1",
                params![id, last_seen, ep],
            )?,
            None => self.conn.execute(
                "UPDATE devices SET last_seen=?2 WHERE id=?1",
                params![id, last_seen],
            )?,
        };
        Ok(())
    }

    pub fn mark_connected(&self, id: &str, now: i64, endpoint: Option<&str>) -> Result<()> {
        self.conn.execute(
            "UPDATE devices SET last_connected_at=?2, last_seen=?2,
               last_endpoint=COALESCE(?3, last_endpoint) WHERE id=?1",
            params![id, now, endpoint],
        )?;
        Ok(())
    }

    /// Forget a device completely: its pin disappears with it, so a later
    /// connection attempt from that identity fails TLS.
    pub fn remove_device(&self, id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM devices WHERE id=?1", params![id])?;
        Ok(())
    }

    /// Keep the row (for history) but drop trust and every credential that
    /// would let the device reconnect as trusted.
    pub fn revoke_device(&self, id: &str, now: i64) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE devices SET trust_status='revoked', paired=0, ca_cert=NULL,
               pin_sha256=NULL, last_endpoint=NULL, revoked_at=?2 WHERE id=?1",
            params![id, now],
        )?;
        if n == 0 {
            return Err(CoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    pub fn record_pairing(&self, audit: &PairingAudit) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pairing_audit (sid_hash,peer_device_id,outcome,transcript_sha256,created_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                audit.sid_hash, audit.peer_device_id, audit.outcome,
                audit.transcript_sha256, audit.created_at
            ],
        )?;
        Ok(())
    }

    pub fn list_pairing_audit(&self, limit: i64) -> Result<Vec<PairingAudit>> {
        let mut stmt = self.conn.prepare(
            "SELECT sid_hash,peer_device_id,outcome,transcript_sha256,created_at
             FROM pairing_audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(PairingAudit {
                sid_hash: r.get(0)?,
                peer_device_id: r.get(1)?,
                outcome: r.get(2)?,
                transcript_sha256: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn put_transfer(&self, t: &TransferRecord, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO transfers (stream_id,peer_id,name,size,received,file_sha256,direction,status,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(stream_id,peer_id) DO UPDATE SET
               name=excluded.name, size=excluded.size, received=excluded.received,
               file_sha256=excluded.file_sha256, direction=excluded.direction,
               status=excluded.status, updated_at=excluded.updated_at",
            params![
                t.stream_id as i64, t.peer_id, t.name, t.size, t.received, t.file_sha256,
                t.direction, t.status, now
            ],
        )?;
        Ok(())
    }

    pub fn list_transfers(&self) -> Result<Vec<TransferRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT stream_id,peer_id,name,size,received,file_sha256,direction,status FROM transfers ORDER BY stream_id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(TransferRecord {
                stream_id: r.get::<_, i64>(0)? as u64,
                peer_id: r.get(1)?,
                name: r.get(2)?,
                size: r.get(3)?,
                received: r.get(4)?,
                file_sha256: r.get(5)?,
                direction: r.get(6)?,
                status: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn row_to_device(r: &Row<'_>) -> rusqlite::Result<DeviceRecord> {
    let caps_json: String = r.get(13)?;
    let capabilities = serde_json::from_str(&caps_json).unwrap_or_default();
    let meta_json: String = r.get(15)?;
    let pairing_metadata =
        serde_json::from_str(&meta_json).unwrap_or_else(|_| serde_json::json!({}));
    Ok(DeviceRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        advertised_name: r.get(2)?,
        platform: r.get(3)?,
        public_key: r.get(4)?,
        paired: r.get::<_, i64>(5)? != 0,
        trust_status: TrustStatus::parse(&r.get::<_, String>(6)?),
        ca_cert: r.get(7)?,
        pin_sha256: r.get(8)?,
        last_seen: r.get(9)?,
        first_paired_at: r.get(10)?,
        last_connected_at: r.get(11)?,
        protocol_version: r.get::<_, i64>(12)? as u16,
        capabilities,
        last_endpoint: r.get(14)?,
        pairing_metadata,
    })
}
