use crate::error::{CoreError, Result};
use rusqlite::{params, Connection};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub public_key: Vec<u8>,
    pub paired: bool,
    pub last_seen: i64,
    pub capabilities: Vec<String>,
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
];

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
                self.conn.execute_batch(sql)?;
                self.conn
                    .execute("INSERT INTO schema_version(version) VALUES (?1)", params![version])?;
            }
        }
        Ok(())
    }

    pub fn upsert_device(&self, d: &DeviceRecord) -> Result<()> {
        let caps = serde_json::to_string(&d.capabilities).unwrap_or_else(|_| "[]".into());
        self.conn.execute(
            "INSERT INTO devices (id,name,platform,public_key,paired,last_seen,capabilities)
             VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET
               name=excluded.name, platform=excluded.platform, public_key=excluded.public_key,
               paired=excluded.paired, last_seen=excluded.last_seen, capabilities=excluded.capabilities",
            params![d.id, d.name, d.platform, d.public_key, d.paired as i64, d.last_seen, caps],
        )?;
        Ok(())
    }

    pub fn get_device(&self, id: &str) -> Result<DeviceRecord> {
        self.conn
            .query_row(
                "SELECT id,name,platform,public_key,paired,last_seen,capabilities FROM devices WHERE id=?1",
                params![id],
                row_to_device,
            )
            .map_err(|_| CoreError::NotFound(id.to_string()))
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,name,platform,public_key,paired,last_seen,capabilities FROM devices ORDER BY name",
        )?;
        let rows = stmt.query_map([], row_to_device)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_device(&self, id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM devices WHERE id=?1", params![id])?;
        Ok(())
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

fn row_to_device(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    let caps_json: String = r.get(6)?;
    let capabilities = serde_json::from_str(&caps_json).unwrap_or_default();
    Ok(DeviceRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        platform: r.get(2)?,
        public_key: r.get(3)?,
        paired: r.get::<_, i64>(4)? != 0,
        last_seen: r.get(5)?,
        capabilities,
    })
}
