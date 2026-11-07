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

/// One transfer as this device last knew it. Every number is a claim to re-verify
/// against the file, not an instruction: `durable_offset` and `prefix_sha256` describe
/// bytes that were synced *and* committed, which is the only offset recovery may resume
/// from, and `source_identity` is what the source has to match before a resume starts.
///
/// A `sent` row is the one row with no disk of its own to consult, and its two offsets
/// mean different things:
/// - `received` is this side's write-position hint - the bytes it framed onto the session.
///   Startup recovery reads it back as the number a restarted sender *offers*.
/// - `durable_offset` is receiver-proven progress, and a sender may not invent it: it stays
///   zero for the whole life of an in-flight send, because only the peer's checkpoints -
///   which arrive on a `received` row - and the peer's final verdict prove bytes. A `sent`
///   row whose `durable_offset` is non-zero has therefore been verified complete by the
///   receiver, and holds the whole file.
#[derive(Debug, Clone, Default)]
pub struct TransferRecord {
    pub stream_id: u64,
    pub peer_id: String,
    pub name: String,
    pub size: i64,
    /// For a `received` row, bytes this side took in. For a `sent` row, the write-position
    /// hint described above - a claim toward the peer, never a position this device writes at.
    pub received: i64,
    pub file_sha256: String,
    pub direction: String,
    pub status: String,
    /// The M4 epoch this side proved, so a resume can open the next one and no old
    /// control message can be mistaken for a new one.
    pub generation: i64,
    pub chunk_size: i64,
    pub part_path: String,
    pub dest_path: String,
    /// Bytes proved durable *by the receiver* (a receive: its own synced checkpoints; a
    /// send: the peer's verdict at completion, which is the whole file).
    pub durable_offset: i64,
    pub prefix_sha256: String,
    pub source_ref: String,
    pub source_identity: String,
    pub protocol_version: i64,
    pub reason: String,
    pub created_at: i64,
    pub completed_at: i64,
    pub cancelled_at: i64,
    pub updated_at: i64,
}

/// One durable checkpoint of a received transfer: bytes that reached the file, were
/// synced, and were committed here together with the digest of exactly that prefix.
/// Recovery walks these newest-first and takes the first whose digest still matches the
/// bytes on disk, which is what makes "truncate to the last verified offset" an
/// algorithm rather than a hope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checkpoint {
    pub offset: u64,
    pub prefix_sha256: String,
    pub generation: i64,
    pub created_at: i64,
}

/// How many checkpoints a transfer keeps. Bounded because recovery re-hashes each
/// candidate in the worst case, and an unbounded history turns a restart into a
/// whole-file scan per candidate.
pub const CHECKPOINTS_KEPT: i64 = 8;

/// The states a transfer row can be in. Both platforms write these same words, and only
/// `paused`, `interrupted` and `recovering` are ever offered a resume.
pub const STATUS_RECEIVING: &str = "receiving";
pub const STATUS_PAUSED: &str = "paused";
pub const STATUS_INTERRUPTED: &str = "interrupted";
pub const STATUS_RECOVERING: &str = "recovering";
/// Verified and promised, not yet named what the user chose. Only a startup pass looks at
/// this state, and it is the reason publication cannot be mistaken for an incomplete
/// transfer: the destination's own digest decides before any row is rewritten.
pub const STATUS_COMPLETING: &str = "completing";
pub const STATUS_COMPLETED: &str = "completed";
pub const STATUS_CANCELLED: &str = "cancelled";
pub const STATUS_FAILED: &str = "failed";
/// Verified as far as the disk could prove, and no further: a new transfer is the only way
/// on, and the reason says which proof was missing.
pub const STATUS_RECOVERY_REQUIRED: &str = "recovery_required";

/// A `recovering` row untouched for this long belongs to a recovery that died halfway,
/// so it may be claimed again. Without this, a crash inside recovery would strand the
/// transfer permanently.
pub const RECOVERY_CLAIM_STALE_SECONDS: i64 = 300;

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
    // 3: what recovery needs to know, and the checkpoints it re-verifies against.
    //
    // Every number here is a claim, not an authority: `durable_offset` is only ever
    // advanced after the file was synced and the prefix digest was computed over exactly
    // those bytes, and recovery re-derives both from disk before it trusts either.
    "ALTER TABLE transfers ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE transfers ADD COLUMN chunk_size INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE transfers ADD COLUMN part_path TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN dest_path TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN durable_offset INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE transfers ADD COLUMN prefix_sha256 TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN source_identity TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN protocol_version INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE transfers ADD COLUMN reason TEXT NOT NULL DEFAULT '';
    ALTER TABLE transfers ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE transfers ADD COLUMN completed_at INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE transfers ADD COLUMN cancelled_at INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS transfer_checkpoints (
        stream_id INTEGER NOT NULL,
        peer_id TEXT NOT NULL,
        offset INTEGER NOT NULL,
        prefix_sha256 TEXT NOT NULL,
        generation INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (stream_id, peer_id, offset)
    );
    CREATE INDEX IF NOT EXISTS checkpoints_by_offset
        ON transfer_checkpoints(stream_id, peer_id, offset DESC);",
    // 4: the switches that decide whether a clipboard item may cross a session.
    //
    // One row per key, and every value is an enum-like string, never content. The
    // per-device key carries the device id, so revoking a device can delete exactly
    // its grant and leave the global switch alone. A test asserts no column in this
    // schema could hold clipboard text, in the same spirit as the pairing-audit rule.
    "CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );",
];

const DEVICE_COLUMNS: &str =
    "id,name,advertised_name,platform,public_key,paired,trust_status,ca_cert,pin_sha256,\
     last_seen,first_paired_at,last_connected_at,protocol_version,capabilities,last_endpoint,\
     pairing_metadata";

pub struct Store {
    conn: Connection,
}

/// Recovery's promise is that a committed checkpoint outlives an abrupt kill, so the
/// SQLite setting that decides it is configured here rather than assumed from the default.
/// A rollback journal - what this store silently used before - leaves a committed row
/// readable only once the journal is checkpointed, which is not the guarantee the
/// reconciliation in M5 is written against.
fn configure_durability(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    // WAL alone is not enough: with `synchronous=NORMAL` SQLite returns from a commit
    // before the WAL has reached the disk, so the last committed checkpoint can still be
    // lost on power loss - and that checkpoint row is exactly what recovery truncates or
    // resumes from. The cost is one fsync per checkpoint, and a checkpoint is one per
    // 4 MiB, never one per chunk.
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        configure_durability(&conn)?;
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

    /// The durability SQLite actually granted, as `(journal_mode, synchronous)`.
    ///
    /// Reported rather than assumed: `journal_mode` can be declined (a read-only or
    /// networked file keeps its old mode) and `synchronous` is a number the pragma layer
    /// translates, so what this connection believes about the disk is only knowable here.
    /// Recovery's truncation rule depends on both.
    pub fn durability(&self) -> Result<(String, String)> {
        let journal = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?;
        let synchronous = match self
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))?
        {
            0 => "off",
            1 => "normal",
            2 => "full",
            3 => "extra",
            other => return Ok((journal, other.to_string())),
        };
        Ok((journal, synchronous.to_string()))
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

    /// Insert or update a transfer row. Idempotent, and conservative in the three ways
    /// recovery depends on: `created_at` is never rewritten, `durable_offset` never moves
    /// back, and the prefix digest only changes together with the offset it describes.
    pub fn put_transfer(&self, t: &TransferRecord, now: i64) -> Result<()> {
        let born = if t.created_at == 0 { now } else { t.created_at };
        self.conn.execute(
            "INSERT INTO transfers (stream_id,peer_id,name,size,received,file_sha256,direction,status,
                                    generation,chunk_size,part_path,dest_path,durable_offset,prefix_sha256,
                                    source_ref,source_identity,protocol_version,reason,created_at,
                                    completed_at,cancelled_at,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
             ON CONFLICT(stream_id,peer_id) DO UPDATE SET
               name=excluded.name, size=excluded.size, received=excluded.received,
               file_sha256=excluded.file_sha256, direction=excluded.direction,
               status=excluded.status,
               generation=MAX(excluded.generation, transfers.generation),
               chunk_size=excluded.chunk_size, part_path=excluded.part_path,
               dest_path=excluded.dest_path,
               durable_offset=MAX(excluded.durable_offset, transfers.durable_offset),
               prefix_sha256=CASE WHEN excluded.durable_offset >= transfers.durable_offset
                                  THEN excluded.prefix_sha256 ELSE transfers.prefix_sha256 END,
               source_ref=excluded.source_ref, source_identity=excluded.source_identity,
               protocol_version=excluded.protocol_version, reason=excluded.reason,
               completed_at=COALESCE(NULLIF(excluded.completed_at,0), transfers.completed_at),
               cancelled_at=COALESCE(NULLIF(excluded.cancelled_at,0), transfers.cancelled_at),
               updated_at=excluded.updated_at",
            params![
                t.stream_id as i64, t.peer_id, t.name, t.size, t.received, t.file_sha256,
                t.direction, t.status, t.generation, t.chunk_size, t.part_path, t.dest_path,
                t.durable_offset, t.prefix_sha256, t.source_ref, t.source_identity,
                t.protocol_version, t.reason, born, t.completed_at, t.cancelled_at, now
            ],
        )?;
        Ok(())
    }

    /// The row for one transfer, as this device last committed it.
    pub fn get_transfer(&self, stream_id: u64, peer_id: &str) -> Result<Option<TransferRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TRANSFER_COLUMNS} FROM transfers WHERE stream_id=?1 AND peer_id=?2"
        ))?;
        let mut rows = stmt.query_map(params![stream_id as i64, peer_id], row_to_transfer)?;
        Ok(match rows.next() {
            Some(r) => Some(r?),
            None => None,
        })
    }

    pub fn list_transfers(&self) -> Result<Vec<TransferRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TRANSFER_COLUMNS} FROM transfers ORDER BY stream_id DESC"
        ))?;
        let rows = stmt.query_map([], row_to_transfer)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// History for the UI: newest activity first, and bounded, because a device that
    /// has transferred for a year must still open instantly.
    pub fn transfers_page(&self, limit: i64, offset: i64) -> Result<Vec<TransferRecord>> {
        self.transfers_matching(
            &format!(
                "SELECT {TRANSFER_COLUMNS} FROM transfers \
                 ORDER BY updated_at DESC, stream_id DESC LIMIT ?1 OFFSET ?2"
            ),
            params![limit, offset],
        )
    }

    /// Rows a deliberate resume may legitimately be offered for: paused or interrupted,
    /// nothing terminal, and nothing already under recovery.
    pub fn recoverable(&self) -> Result<Vec<TransferRecord>> {
        self.transfers_matching(
            &format!(
                "SELECT {TRANSFER_COLUMNS} FROM transfers \
                 WHERE status IN ('paused','interrupted') \
                 ORDER BY updated_at DESC, stream_id DESC"
            ),
            &[],
        )
    }

    /// Move one row into `recovering`, and report whether this caller won.
    ///
    /// The `WHERE` clause is the whole exclusion argument: a row another recovery already
    /// claimed is not `receiving`, `paused`, `interrupted` or `completing` any more, so a
    /// second caller changes zero rows. A `recovering` row older than
    /// [`RECOVERY_CLAIM_STALE_SECONDS`] belongs to a recovery that died halfway, and is
    /// claimable again - otherwise that transfer could never be recovered without editing the
    /// database by hand.
    ///
    /// `receiving` is claimable because it is the state an abrupt kill actually leaves: the
    /// application died with bytes in flight and nobody got to write a nicer word. It is only
    /// ever claimed at startup, when there is no live transfer to interrupt.
    pub fn claim_for_recovery(&self, stream_id: u64, peer_id: &str, now: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE transfers SET status='recovering', updated_at=?3
             WHERE stream_id=?1 AND peer_id=?2
               AND (status IN ('receiving','paused','interrupted','completing')
                    OR (status='recovering' AND ?3 - updated_at >= ?4))",
            params![stream_id as i64, peer_id, now, RECOVERY_CLAIM_STALE_SECONDS],
        )? > 0)
    }

    /// Rows a startup pass has to look at: the state an abrupt kill leaves (`receiving`),
    /// the two a deliberate resume could continue, the one a previous recovery was holding
    /// when it died, and the one that verified but never got named. Bounded, newest first, so
    /// an application with years of history still opens promptly.
    pub fn pending_recovery(&self, limit: i64) -> Result<Vec<TransferRecord>> {
        self.transfers_matching(
            &format!(
                "SELECT {TRANSFER_COLUMNS} FROM transfers \
                 WHERE status IN ('receiving','paused','interrupted','recovering','completing') \
                 ORDER BY updated_at DESC, stream_id DESC LIMIT ?1"
            ),
            params![limit],
        )
    }

    /// Move a row on from the state the caller read it in, and report whether this caller
    /// still held it.
    ///
    /// The `WHERE status=?3` is a compare-and-set, and it is what makes a lost race
    /// harmless: two passes cannot both settle one transfer, and a pass that discover
    /// someone else won writes nothing rather than overwriting a winner's state.
    #[allow(clippy::too_many_arguments)] // one argument per bind of the statement below
    pub fn resolve_recovery(
        &self,
        stream_id: u64,
        peer_id: &str,
        from_status: &str,
        to_status: &str,
        durable_offset: i64,
        prefix_sha256: &str,
        reason: &str,
        now: i64,
    ) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE transfers SET status=?4, durable_offset=?5, prefix_sha256=?6, reason=?7, updated_at=?8,
               completed_at=CASE WHEN ?4='completed' AND completed_at=0 THEN ?8 ELSE completed_at END
             WHERE stream_id=?1 AND peer_id=?2 AND status=?3",
            params![
                stream_id as i64, peer_id, from_status, to_status, durable_offset,
                prefix_sha256, reason, now
            ],
        )? > 0)
    }

    /// Rows a cleanup pass may look at, oldest activity first so a long backlog drains
    /// predictably instead of whichever row happened to sort high. Bounded, because startup
    /// must never wait on a delete.
    ///
    /// A row that still has a staged file comes first within that order, and that is what
    /// makes a bounded pass make progress: a pass that cleared fifty files and then re-read
    /// those same fifty rows next time would never reach the rest of the backlog.
    pub fn sweep_candidates(&self, limit: i64) -> Result<Vec<TransferRecord>> {
        self.transfers_matching(
            &format!(
                "SELECT {TRANSFER_COLUMNS} FROM transfers \
                 WHERE status IN ('cancelled','failed','recovery_required','paused','interrupted','completed') \
                 ORDER BY (part_path = '') ASC, updated_at ASC, stream_id ASC LIMIT ?1"
            ),
            params![limit],
        )
    }

    /// Every path a cleanup must not delete, with the row that protects it: each row's
    /// destination whatever its state, and the staged file of every transfer still live
    /// enough to be resumed. The owner comes along because a row's own partial is the thing
    /// a pass is there to take away - protection is about the *other* rows.
    pub fn protected_entries(&self) -> Result<Vec<(String, u64, String)>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT dest_path, stream_id, peer_id FROM transfers WHERE dest_path <> ''
             UNION
             SELECT part_path, stream_id, peer_id FROM transfers
               WHERE part_path <> '' AND status IN ('receiving','paused','interrupted','recovering','completing')",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Say that a row's staged file is no longer there, having deleted it or found it gone.
    ///
    /// This is what lets a bounded pass make progress: without it, every next pass would
    /// spend its batch on the same already-cleaned rows and never reach the rest of the
    /// backlog. It changes no status and no offset - a row that has been swept is still the
    /// history it was.
    pub fn forget_partial(&self, stream_id: u64, peer_id: &str, part_path: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE transfers SET part_path='' WHERE stream_id=?1 AND peer_id=?2 AND part_path=?3",
            params![stream_id as i64, peer_id, part_path],
        )? > 0)
    }

    /// Every path any transfer row mentions, whatever its state. An orphan sweep asks this
    /// before it calls a `.part` file nobody's: a name is not a claim of ownership, and a
    /// row that mentions a path has a say in what happens to it.
    pub fn recorded_paths(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT dest_path FROM transfers WHERE dest_path <> ''
             UNION SELECT part_path FROM transfers WHERE part_path <> ''",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Drop one history row, and the checkpoints that belonged to it. It deletes no file:
    /// a row aging out of history says nothing about the file it describes, which stays
    /// where the user put it.
    pub fn delete_transfer(&self, stream_id: u64, peer_id: &str) -> Result<bool> {
        // Row first, then its checkpoints: if the second statement cannot run, what is
        // left behind is unreachable rather than orphaned in front of a live row. Android
        // wraps the same two statements in one transaction, which is the stronger form of
        // the same argument - neither order can leave a live row missing its history.
        let gone = self.conn.execute(
            "DELETE FROM transfers WHERE stream_id=?1 AND peer_id=?2",
            params![stream_id as i64, peer_id],
        )? > 0;
        self.conn.execute(
            "DELETE FROM transfer_checkpoints WHERE stream_id=?1 AND peer_id=?2",
            params![stream_id as i64, peer_id],
        )?;
        Ok(gone)
    }

    /// Write one preference. `INSERT OR REPLACE` is the whole point: a grant is a
    /// single current value, and the write must land before the UI shows it, so a
    /// crash cannot leave a screen claiming sync is on over a database that says off.
    pub fn set_setting(&self, key: &str, value: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO settings (key,value,updated_at) VALUES (?1,?2,?3)",
            params![key, value, now],
        )?;
        Ok(())
    }

    /// The current value of one preference, or `None` when nothing was ever decided.
    /// Only a missing key is `None`: a real storage error is still returned as one,
    /// because "off" and "could not ask" are different answers.
    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        match self.conn.query_row(
            "SELECT value FROM settings WHERE key=?1",
            params![key],
            |r| r.get::<_, String>(0),
        ) {
            Ok(value) => Ok(Some(value)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Drop every key under a prefix - used when a device is revoked or forgotten,
    /// so a grant cannot outlive the trust it was given to. The global switch, whose
    /// key shares no prefix with `clipboard_sync:`, is untouched by construction.
    pub fn delete_settings_under(&self, prefix: &str) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM settings WHERE key LIKE ?1 || '%'",
            params![prefix],
        )?)
    }

    /// Record that `offset` bytes were synced to the file and committed together. Keeps
    /// each transfer's checkpoint history bounded to [`CHECKPOINTS_KEPT`].
    pub fn record_checkpoint(
        &self,
        stream_id: u64,
        peer_id: &str,
        offset: u64,
        prefix_sha256: &str,
        generation: i64,
        now: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO transfer_checkpoints
             (stream_id,peer_id,offset,prefix_sha256,generation,created_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![stream_id as i64, peer_id, offset as i64, prefix_sha256, generation, now],
        )?;
        self.conn.execute(
            "DELETE FROM transfer_checkpoints
             WHERE stream_id=?1 AND peer_id=?2 AND offset NOT IN (
               SELECT offset FROM transfer_checkpoints
               WHERE stream_id=?1 AND peer_id=?2 ORDER BY offset DESC LIMIT ?3)",
            params![stream_id as i64, peer_id, CHECKPOINTS_KEPT],
        )?;
        Ok(())
    }

    /// This transfer's checkpoints, newest first: the order recovery walks, re-hashing
    /// each candidate until one matches the bytes actually on disk.
    pub fn checkpoints(&self, stream_id: u64, peer_id: &str) -> Result<Vec<Checkpoint>> {
        let mut stmt = self.conn.prepare(
            "SELECT offset,prefix_sha256,generation,created_at FROM transfer_checkpoints
             WHERE stream_id=?1 AND peer_id=?2 ORDER BY offset DESC",
        )?;
        let rows = stmt.query_map(params![stream_id as i64, peer_id], |r| {
            Ok(Checkpoint {
                offset: r.get::<_, i64>(0)? as u64,
                prefix_sha256: r.get(1)?,
                generation: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn transfers_matching(
        &self,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<TransferRecord>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, row_to_transfer)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

const TRANSFER_COLUMNS: &str = "stream_id,peer_id,name,size,received,file_sha256,direction,status,\
    generation,chunk_size,part_path,dest_path,durable_offset,prefix_sha256,source_ref,\
    source_identity,protocol_version,reason,created_at,completed_at,cancelled_at,updated_at";

fn row_to_transfer(r: &Row<'_>) -> rusqlite::Result<TransferRecord> {
    Ok(TransferRecord {
        stream_id: r.get::<_, i64>(0)? as u64,
        peer_id: r.get(1)?,
        name: r.get(2)?,
        size: r.get(3)?,
        received: r.get(4)?,
        file_sha256: r.get(5)?,
        direction: r.get(6)?,
        status: r.get(7)?,
        generation: r.get(8)?,
        chunk_size: r.get(9)?,
        part_path: r.get(10)?,
        dest_path: r.get(11)?,
        durable_offset: r.get(12)?,
        prefix_sha256: r.get(13)?,
        source_ref: r.get(14)?,
        source_identity: r.get(15)?,
        protocol_version: r.get(16)?,
        reason: r.get(17)?,
        created_at: r.get(18)?,
        completed_at: r.get(19)?,
        cancelled_at: r.get(20)?,
        updated_at: r.get(21)?,
    })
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
