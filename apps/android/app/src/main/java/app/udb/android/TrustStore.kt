package app.udb.android

import android.content.Context
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.SimpleSQLiteQuery

/** Lifecycle of a device's trust, persisted as snake_case text like the Rust enum. */
enum class TrustStatus(val wire: String) {
    /** Seen but never paired; may not open a trusted session. */
    UNPAIRED("unpaired"),

    /** Pairing has started but no local user approval yet. */
    PENDING("pending"),

    /** Both users approved and the pairing crypto verified. */
    TRUSTED("trusted"),

    /** Explicitly revoked or forgotten; the pin is no longer accepted. */
    REVOKED("revoked"),
    ;

    companion object {
        fun parse(value: String): TrustStatus = entries.firstOrNull { it.wire == value } ?: UNPAIRED
    }
}

/**
 * One paired (or merely seen) device. Field-for-field the same row Rust's
 * `udb_core::store::DeviceRecord` reads and writes, so either app can open a
 * database the other produced.
 */
data class DeviceRecord(
    val id: String,
    val name: String,
    val advertisedName: String = name,
    val platform: String,
    val publicKey: ByteArray,
    val trustStatus: TrustStatus = TrustStatus.UNPAIRED,
    /** Mirrors `trust_status == TRUSTED`; kept for the older Rust API. */
    val paired: Boolean = trustStatus == TrustStatus.TRUSTED,
    val caCert: ByteArray? = null,
    val pinSha256: String? = null,
    val lastSeen: Long = 0,
    val firstPairedAt: Long = 0,
    val lastConnectedAt: Long = 0,
    val protocolVersion: Int = 1,
    val capabilities: List<String> = emptyList(),
    val lastEndpoint: String? = null,
    /** Non-secret pairing provenance, stored as JSON text. Never a secret. */
    val pairingMetadata: String = "{}",
) {
    /** The `host:port` a reconnect should aim at, if one ever succeeded. */
    val reconnectEndpoint: String? get() = lastEndpoint

    override fun equals(other: Any?): Boolean = other is DeviceRecord && other.id == id
    override fun hashCode(): Int = id.hashCode()
}

/** One non-secret audit row per pairing attempt, mirroring `PairingAudit`. */
data class PairingAudit(
    val sidHash: String,
    val peerDeviceId: String?,
    val outcome: String,
    val transcriptSha256: String?,
    val createdAt: Long,
)

/**
 * One transfer: what it was, where its bytes are, and what this device has *promised*
 * about them. Field for field the row Rust's `udb_core::store::TransferRecord` reads and
 * writes, so either app can open a database the other produced.
 *
 * `durableOffset` is the only offset here that recovery may use, and `prefixSha256` is its
 * proof: they arrive as a pair or not at all. `received` may legitimately run ahead of it
 * after a crash - that is the uncommitted tail, and it is discarded rather than resumed.
 *
 * A `sent` row is the one row with no disk of its own to consult, and its two offsets mean
 * different things:
 * - `received` is this side's write-position hint - the bytes it framed onto the session.
 *   Startup recovery reads it back as the number a restarted sender *offers*.
 * - `durableOffset` is receiver-proven progress, and a sender may not invent it: it stays
 *   zero for the whole life of an in-flight send, because only the peer's checkpoints (which
 *   arrive on a `received` row) and the peer's final verdict prove bytes. A `sent` row whose
 *   `durableOffset` is non-zero has therefore been verified complete by the receiver, and
 *   holds the whole file.
 */
data class TransferRecord(
    val streamId: Long,
    val peerId: String,
    val name: String,
    val size: Long,
    val received: Long = 0,
    val fileSha256: String,
    /** `sent` or `received`, from this device's point of view. */
    val direction: String,
    /** One of the `STATUS_*` names in [TrustSql]. */
    val status: String,
    val generation: Long = 0,
    val chunkSize: Long = 0,
    val partPath: String = "",
    val destPath: String = "",
    val durableOffset: Long = 0,
    val prefixSha256: String = "",
    /** A file path on Windows, a document URI on Android. A reference, never a secret. */
    val sourceRef: String = "",
    /** Size and modification time, or the document's own version: enough to re-identify it. */
    val sourceIdentity: String = "",
    val protocolVersion: Long = 1,
    val reason: String = "",
    val createdAt: Long = 0,
    val completedAt: Long = 0,
    val cancelledAt: Long = 0,
    /** When this row last changed. Age, and therefore retention, is measured from it. */
    val updatedAt: Long = 0,
)

/**
 * One committed checkpoint: `offset` bytes were synced to the staged file and promised
 * together with the digest of exactly those bytes, in `generation`.
 */
data class Checkpoint(
    val offset: Long,
    val prefixSha256: String,
    val generation: Long,
    val createdAt: Long,
)

/**
 * All UDB trust-store SQL in one place.
 *
 * The schema is the Rust migration sequence verbatim - `crates/udb-core/src/store.rs`
 * migration 1 (the Phase 0 tables) then migration 2 (trust status, the CA pin,
 * pairing provenance and the audit table, plus the unique index on the identity key
 * that makes a duplicate identity impossible at the database level as well as in
 * [PairingRunner]). Both stacks drive migrations from a `schema_version` table, so a
 * database written here can be opened by Rust and the other way round.
 */
object TrustSql {
    const val SCHEMA_TABLE = "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"

    /** Same two steps, same order, same column names and defaults as the Rust array. */
    val MIGRATIONS: List<List<String>> = listOf(
        // 1: initial schema
        listOf(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                platform TEXT NOT NULL,
                public_key BLOB NOT NULL,
                paired INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL DEFAULT 0,
                capabilities TEXT NOT NULL DEFAULT '[]'
            )
            """.trimIndent(),
            """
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
            )
            """.trimIndent(),
        ),
        // 2: device trust, pins, pairing provenance and audit
        listOf(
            "ALTER TABLE devices ADD COLUMN advertised_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN trust_status TEXT NOT NULL DEFAULT 'unpaired'",
            "ALTER TABLE devices ADD COLUMN ca_cert BLOB",
            "ALTER TABLE devices ADD COLUMN pin_sha256 TEXT",
            "ALTER TABLE devices ADD COLUMN first_paired_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE devices ADD COLUMN last_connected_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE devices ADD COLUMN protocol_version INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE devices ADD COLUMN last_endpoint TEXT",
            "ALTER TABLE devices ADD COLUMN pairing_metadata TEXT NOT NULL DEFAULT '{}'",
            "ALTER TABLE devices ADD COLUMN revoked_at INTEGER NOT NULL DEFAULT 0",
            """
            CREATE TABLE IF NOT EXISTS pairing_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sid_hash TEXT NOT NULL,
                peer_device_id TEXT,
                outcome TEXT NOT NULL,
                transcript_sha256 TEXT,
                created_at INTEGER NOT NULL
            )
            """.trimIndent(),
            "CREATE UNIQUE INDEX IF NOT EXISTS devices_public_key ON devices(public_key)",
        ),
        // 3: what recovery needs to know, and the checkpoints it re-verifies against.
        //
        // Every number here is a claim, not an authority: `durable_offset` is only ever
        // advanced after the file was synced and the prefix digest was computed over exactly
        // those bytes, and recovery re-derives both from disk before it trusts either.
        // Statement for statement this is Rust's migration 3 - `MigrationParityTest` fails
        // if the two ever drift.
        listOf(
            "ALTER TABLE transfers ADD COLUMN generation INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE transfers ADD COLUMN chunk_size INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE transfers ADD COLUMN part_path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN dest_path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN durable_offset INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE transfers ADD COLUMN prefix_sha256 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN source_identity TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN protocol_version INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE transfers ADD COLUMN reason TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE transfers ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE transfers ADD COLUMN completed_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE transfers ADD COLUMN cancelled_at INTEGER NOT NULL DEFAULT 0",
            """
            CREATE TABLE IF NOT EXISTS transfer_checkpoints (
                stream_id INTEGER NOT NULL,
                peer_id TEXT NOT NULL,
                offset INTEGER NOT NULL,
                prefix_sha256 TEXT NOT NULL,
                generation INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (stream_id, peer_id, offset)
            )
            """.trimIndent(),
            """
            CREATE INDEX IF NOT EXISTS checkpoints_by_offset
                ON transfer_checkpoints(stream_id, peer_id, offset DESC)
            """.trimIndent(),
        ),
        // 4: the switches that decide whether a clipboard item may cross a session.
        //
        // One row per key, and every value is an enum-like string, never content. The
        // per-device key carries the device id, so revoking a device can delete exactly
        // its grant and leave the global switch alone. Statement for statement this is
        // Rust's migration 4 - `MigrationParityTest` fails if the two ever drift.
        listOf(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        ),
    )

    const val DEVICE_COLUMNS =
        "id,name,advertised_name,platform,public_key,paired,trust_status,ca_cert,pin_sha256," +
            "last_seen,first_paired_at,last_connected_at,protocol_version,capabilities,last_endpoint," +
            "pairing_metadata"

    const val UPSERT_DEVICE =
        "INSERT INTO devices ($DEVICE_COLUMNS) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) " +
        "ON CONFLICT(id) DO UPDATE SET name=excluded.name, advertised_name=excluded.advertised_name, " +
        "platform=excluded.platform, public_key=excluded.public_key, paired=excluded.paired, " +
        "trust_status=excluded.trust_status, ca_cert=excluded.ca_cert, pin_sha256=excluded.pin_sha256, " +
        "last_seen=excluded.last_seen, first_paired_at=excluded.first_paired_at, " +
        "last_connected_at=excluded.last_connected_at, protocol_version=excluded.protocol_version, " +
        "capabilities=excluded.capabilities, last_endpoint=excluded.last_endpoint, " +
        "pairing_metadata=excluded.pairing_metadata"

    const val SELECT_DEVICE = "SELECT $DEVICE_COLUMNS FROM devices WHERE id=?"
    const val SELECT_DEVICE_BY_KEY = "SELECT $DEVICE_COLUMNS FROM devices WHERE public_key=?"
    const val SELECT_ALL_DEVICES = "SELECT $DEVICE_COLUMNS FROM devices ORDER BY name"
    const val SELECT_PINNED_CAS =
        "SELECT ca_cert FROM devices WHERE trust_status='trusted' AND ca_cert IS NOT NULL"
    const val RENAME_DEVICE = "UPDATE devices SET name=? WHERE id=?"
    const val REVOKE_DEVICE =
        "UPDATE devices SET trust_status='revoked', paired=0, ca_cert=NULL, pin_sha256=NULL, " +
            "last_endpoint=NULL, revoked_at=? WHERE id=?"
    const val TOUCH_WITH_ENDPOINT = "UPDATE devices SET last_seen=?, last_endpoint=? WHERE id=?"
    const val TOUCH = "UPDATE devices SET last_seen=? WHERE id=?"
    const val MARK_CONNECTED =
        "UPDATE devices SET last_connected_at=?, last_seen=?, last_endpoint=COALESCE(?, last_endpoint) WHERE id=?"
    const val DELETE_DEVICE = "DELETE FROM devices WHERE id=?"
    const val INSERT_AUDIT =
        "INSERT INTO pairing_audit (sid_hash,peer_device_id,outcome,transcript_sha256,created_at) " +
            "VALUES (?,?,?,?,?)"
    const val SELECT_AUDIT =
        "SELECT sid_hash,peer_device_id,outcome,transcript_sha256,created_at FROM pairing_audit " +
            "ORDER BY id DESC LIMIT ?"

    // ------------------------------------------------------------------ transfers
    //
    // The column list, the order of it, and every clause below are
    // `crates/udb-core/src/store.rs` verbatim. Android binds by position where Rust binds
    // by number, so `?3` here is `?` with the third argument - and nothing else differs.

    const val TRANSFER_COLUMNS =
        "stream_id,peer_id,name,size,received,file_sha256,direction,status," +
            "generation,chunk_size,part_path,dest_path,durable_offset,prefix_sha256,source_ref," +
            "source_identity,protocol_version,reason,created_at,completed_at,cancelled_at,updated_at"

    /**
     * Insert or update a transfer row. Idempotent, and conservative in the three ways
     * recovery depends on: `created_at` is not in the update list at all, the durable
     * offset and the epoch only ever move forward, and the prefix digest changes only
     * together with the offset it describes.
     */
    const val UPSERT_TRANSFER =
        "INSERT INTO transfers (stream_id,peer_id,name,size,received,file_sha256,direction,status," +
            "generation,chunk_size,part_path,dest_path,durable_offset,prefix_sha256," +
            "source_ref,source_identity,protocol_version,reason,created_at,completed_at," +
            "cancelled_at,updated_at) " +
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) " +
            "ON CONFLICT(stream_id,peer_id) DO UPDATE SET " +
            "name=excluded.name, size=excluded.size, received=excluded.received, " +
            "file_sha256=excluded.file_sha256, direction=excluded.direction, status=excluded.status, " +
            "generation=MAX(excluded.generation, transfers.generation), " +
            "chunk_size=excluded.chunk_size, part_path=excluded.part_path, dest_path=excluded.dest_path, " +
            "durable_offset=MAX(excluded.durable_offset, transfers.durable_offset), " +
            "prefix_sha256=CASE WHEN excluded.durable_offset >= transfers.durable_offset " +
            "THEN excluded.prefix_sha256 ELSE transfers.prefix_sha256 END, " +
            "source_ref=excluded.source_ref, source_identity=excluded.source_identity, " +
            "protocol_version=excluded.protocol_version, reason=excluded.reason, " +
            "completed_at=COALESCE(NULLIF(excluded.completed_at,0), transfers.completed_at), " +
            "cancelled_at=COALESCE(NULLIF(excluded.cancelled_at,0), transfers.cancelled_at), " +
            "updated_at=excluded.updated_at"

    const val SELECT_TRANSFER = "SELECT $TRANSFER_COLUMNS FROM transfers WHERE stream_id=? AND peer_id=?"
    const val SELECT_ALL_TRANSFERS = "SELECT $TRANSFER_COLUMNS FROM transfers ORDER BY stream_id DESC"
    const val SELECT_TRANSFERS_PAGE =
        "SELECT $TRANSFER_COLUMNS FROM transfers ORDER BY updated_at DESC, stream_id DESC LIMIT ? OFFSET ?"

    /** Rows a deliberate resume may legitimately be offered for: nothing terminal, and
     * nothing already under recovery. */
    const val SELECT_RECOVERABLE =
        "SELECT $TRANSFER_COLUMNS FROM transfers WHERE status IN ('paused','interrupted') " +
            "ORDER BY updated_at DESC, stream_id DESC"

    /**
     * Move one row into `recovering`, and let the caller count the rows it changed.
     *
     * The `WHERE` clause is the whole exclusion argument: a row another recovery already
     * claimed is no longer `receiving`, `paused`, `interrupted` or `completing`, so a second
     * caller changes nothing. A `recovering` row older than [RECOVERY_CLAIM_STALE_SECONDS]
     * belongs to a recovery that died halfway, and is claimable again - otherwise that
     * transfer could never be recovered without editing the database by hand.
     *
     * `receiving` is claimable because it is the state an abrupt kill actually leaves, and on
     * Android that is the normal case: the system ends the process with bytes in flight and
     * nobody gets to write a nicer word. It is only ever claimed at startup, when there is no
     * live transfer to interrupt. `completing` is claimable for the same reason: only a
     * startup pass looks at it - a row verified and promised but never named is exactly the
     * state a crash between the sync and the rename leaves behind.
     */
    const val CLAIM_FOR_RECOVERY =
        "UPDATE transfers SET status='recovering', updated_at=? " +
            "WHERE stream_id=? AND peer_id=? " +
            "AND (status IN ('receiving','paused','interrupted','completing') " +
            "OR (status='recovering' AND ?-updated_at>=?))"

    /** Rows a startup recovery pass has to account for. Bounded, newest first, so an app
     * with years of history still opens promptly. Mirrors Rust's `pending_recovery`. */
    const val SELECT_PENDING_RECOVERY =
        "SELECT $TRANSFER_COLUMNS FROM transfers " +
            "WHERE status IN ('receiving','paused','interrupted','recovering','completing') " +
            "ORDER BY updated_at DESC, stream_id DESC LIMIT ?"

    /**
     * Close one row's recovery with a compare-and-set on the status this pass claimed it at,
     * so a second actor that somehow holds the same row cannot overwrite the verdict. The
     * completion stamp happens here rather than at the call sites: a row that becomes
     * `completed` is born completed exactly once.
     */
    const val RESOLVE_RECOVERY =
        "UPDATE transfers SET status=?, durable_offset=?, prefix_sha256=?, reason=?, updated_at=?, " +
            "completed_at=CASE WHEN ?='completed' AND completed_at=0 THEN ? ELSE completed_at END " +
            "WHERE stream_id=? AND peer_id=? AND status=?"

    /** Rows a cleanup pass may look at, a row that still holds a staged file first so a
     * bounded pass makes progress instead of re-reading the rows it already cleared. */
    const val SELECT_SWEEP_CANDIDATES =
        "SELECT $TRANSFER_COLUMNS FROM transfers " +
            "WHERE status IN ('cancelled','failed','recovery_required','paused','interrupted','completed') " +
            "ORDER BY (part_path='') ASC, updated_at ASC, stream_id ASC LIMIT ?"

    /** Paths a cleanup must not delete, each with the row that protects it. Protection is
     * about the *other* rows: a row's own partial is what the pass is there to take away. */
    const val SELECT_PROTECTED_ENTRIES =
        "SELECT dest_path,stream_id,peer_id FROM transfers WHERE dest_path<>'' " +
            "UNION " +
            "SELECT part_path,stream_id,peer_id FROM transfers " +
            "WHERE part_path<>'' AND status IN ('receiving','paused','interrupted','recovering','completing')"

    /** Every path any row mentions: a name is not a claim of ownership, so an orphan sweep
     * asks this before it calls a `.part` file nobody's. */
    const val SELECT_RECORDED_PATHS =
        "SELECT dest_path FROM transfers WHERE dest_path<>'' " +
            "UNION SELECT part_path FROM transfers WHERE part_path<>''"

    /** Say a row's staged file is gone. No status and no offset move: a swept row is still
     * the history it was. */
    const val FORGET_PARTIAL =
        "UPDATE transfers SET part_path='' WHERE stream_id=? AND peer_id=? AND part_path=?"

    /** Drop one history row and its checkpoints. It deletes no file. */
    const val DELETE_TRANSFER = "DELETE FROM transfers WHERE stream_id=? AND peer_id=?"
    const val DELETE_TRANSFER_CHECKPOINTS =
        "DELETE FROM transfer_checkpoints WHERE stream_id=? AND peer_id=?"

    const val INSERT_CHECKPOINT =
        "INSERT OR REPLACE INTO transfer_checkpoints " +
            "(stream_id,peer_id,offset,prefix_sha256,generation,created_at) VALUES (?,?,?,?,?,?)"

    /** The checkpoint history stays bounded: recovery re-hashes each candidate in the
     * worst case, and an unbounded history turns a restart into a whole-file scan per row. */
    const val PRUNE_CHECKPOINTS =
        "DELETE FROM transfer_checkpoints WHERE stream_id=? AND peer_id=? AND offset NOT IN " +
            "(SELECT offset FROM transfer_checkpoints WHERE stream_id=? AND peer_id=? " +
            "ORDER BY offset DESC LIMIT ?)"

    const val SELECT_CHECKPOINTS =
        "SELECT offset,prefix_sha256,generation,created_at FROM transfer_checkpoints " +
            "WHERE stream_id=? AND peer_id=? ORDER BY offset DESC"

    /** One status for every row recovery may offer, and one for every ending. */
    const val STATUS_RECEIVING = "receiving"
    const val STATUS_PAUSED = "paused"
    const val STATUS_INTERRUPTED = "interrupted"
    const val STATUS_RECOVERING = "recovering"
    const val STATUS_COMPLETED = "completed"
    const val STATUS_CANCELLED = "cancelled"
    const val STATUS_FAILED = "failed"
    const val STATUS_RECOVERY_REQUIRED = "recovery_required"

    /** How many checkpoints a transfer keeps. Mirrors Rust's `CHECKPOINTS_KEPT`. */
    const val CHECKPOINTS_KEPT = 8L

    /** How long a `recovering` row may sit untouched before it may be claimed again.
     * Mirrors Rust's `RECOVERY_CLAIM_STALE_SECONDS`. */
    const val RECOVERY_CLAIM_STALE_SECONDS = 300L

    /** Trust flips `paired`, stamps `first_paired_at` once, and clears `revoked_at`. */
    const val SET_TRUST =
        "UPDATE devices SET trust_status=?, paired=?, " +
            "first_paired_at=CASE WHEN ?='trusted' AND first_paired_at=0 THEN ? ELSE first_paired_at END, " +
            "revoked_at=CASE WHEN ?='revoked' THEN ? ELSE 0 END WHERE id=?"

    // ------------------------------------------------------------------ settings
    //
    // Migration 4's preference store. Values are enum-like strings - "0" and "1" - and
    // no statement here can write content, which is the privacy property
    // `MigrationParityTest` asserts. `INSERT OR REPLACE` is the whole point: a grant is
    // one current value per key, never a history of them.

    const val UPSERT_SETTING =
        "INSERT OR REPLACE INTO settings (key,value,updated_at) VALUES (?,?,?)"
    const val SELECT_SETTING = "SELECT value FROM settings WHERE key=?"
    const val DELETE_SETTINGS_UNDER = "DELETE FROM settings WHERE key LIKE ? || '%'"

    const val SELECT_SCHEMA_VERSION = "SELECT COALESCE(MAX(version),0) FROM schema_version"
    const val RECORD_SCHEMA_VERSION = "INSERT INTO schema_version(version) VALUES (?)"

    // ------------------------------------------------------------------ durability
    //
    // Recovery's promise is that a committed checkpoint outlives an abrupt kill, so the
    // SQLite settings that decide it are configured here rather than taken on trust from
    // the platform default. WAL alone is not enough: with `synchronous=NORMAL` a commit can
    // be lost to a power cut, and the checkpoint row *is* the promise. Commits happen only
    // at checkpoint boundaries, so FULL costs at most one extra sync per 4 MiB.

    const val SET_JOURNAL_MODE = "PRAGMA journal_mode=WAL"
    const val SET_SYNCHRONOUS = "PRAGMA synchronous=FULL"
    const val SET_BUSY_TIMEOUT = "PRAGMA busy_timeout=5000"
    const val READ_JOURNAL_MODE = "PRAGMA journal_mode"
    const val READ_SYNCHRONOUS = "PRAGMA synchronous"

    /** `synchronous` is a number; the names are what both stacks report and compare. */
    fun synchronousName(value: Long): String = when (value) {
        0L -> "off"
        1L -> "normal"
        2L -> "full"
        3L -> "extra"
        else -> "unknown"
    }

    /** The bind order of [UPSERT_TRANSFER], with the one column a re-insert may not move. */
    fun transferArgs(record: TransferRecord, now: Long): Array<Any?> {
        val born = if (record.createdAt == 0L) now else record.createdAt
        return arrayOf(
            record.streamId, record.peerId, record.name, record.size, record.received,
            record.fileSha256, record.direction, record.status, record.generation,
            record.chunkSize, record.partPath, record.destPath, record.durableOffset,
            record.prefixSha256, record.sourceRef, record.sourceIdentity,
            record.protocolVersion, record.reason, born, record.completedAt,
            record.cancelledAt, now,
        )
    }

    fun checkpointArgs(streamId: Long, peerId: String, offset: Long, prefixSha256: String, generation: Long, now: Long): Array<Any?> =
        arrayOf(streamId, peerId, offset, prefixSha256, generation, now)

    fun pruneArgs(streamId: Long, peerId: String): Array<Any?> =
        arrayOf(streamId, peerId, streamId, peerId, CHECKPOINTS_KEPT)

    fun claimArgs(streamId: Long, peerId: String, now: Long): Array<Any?> =
        arrayOf(now, streamId, peerId, now, RECOVERY_CLAIM_STALE_SECONDS)

    /** [RESOLVE_RECOVERY]'s binds, in the order its `?` appear - the status it must still
     * be at comes last, because that is what makes the write a compare-and-set. */
    fun resolveArgs(
        streamId: Long, peerId: String, from: String, to: String, durableOffset: Long,
        prefixSha256: String, reason: String, now: Long,
    ): Array<Any?> = arrayOf(
        to, durableOffset, prefixSha256, reason, now, to, now, streamId, peerId, from,
    )

    fun setTrustArgs(status: TrustStatus, now: Long): Array<Any?> {
        val wire = status.wire
        return arrayOf(wire, if (status == TrustStatus.TRUSTED) 1L else 0L, wire, now, wire, now)
    }

    fun deviceArgs(record: DeviceRecord): Array<Any?> = arrayOf(
        record.id,
        record.name,
        record.advertisedName,
        record.platform,
        record.publicKey,
        if (record.paired) 1L else 0L,
        record.trustStatus.wire,
        record.caCert,
        record.pinSha256,
        record.lastSeen,
        record.firstPairedAt,
        record.lastConnectedAt,
        record.protocolVersion.toLong(),
        capabilitiesToJson(record.capabilities),
        record.lastEndpoint,
        record.pairingMetadata,
    )

    /** serde_json writes a string array compactly; match it so the text round-trips. */
    fun capabilitiesToJson(values: List<String>): String =
        Protocol.writeJson(Protocol.JsonValue.Arr(values.map { Protocol.JsonValue.Str(it) }))

    fun capabilitiesFromJson(text: String?): List<String> = try {
        val value = if (text == null) null else Protocol.parseJson(text)
        (value as? Protocol.JsonValue.Arr)?.items?.mapNotNull { (it as? Protocol.JsonValue.Str)?.value }
            ?: emptyList()
    } catch (e: Exception) {
        emptyList()
    }

    fun metadataFromJson(text: String?): String = try {
        when (Protocol.parseJson(text ?: "{}")) {
            is Protocol.JsonValue.Obj -> text ?: "{}"
            else -> "{}"
        }
    } catch (e: Exception) {
        "{}"
    }
}

/**
 * The device trust store: SQLite through `androidx.sqlite`, schema equivalent to
 * Rust's `MIGRATIONS` statement for statement - `MigrationParityTest` proves it.
 *
 * All SQL lives in [TrustSql] so the two implementations can be diffed by eye - and
 * `MigrationParityTest` reads the Rust file and fails if they ever drift. The statements
 * need a real SQLite handle, so their execution is covered by
 * `TrustStoreInstrumentedTest`, which runs on device or emulator: `androidx.sqlite` binds
 * the helper to a `Context`, and there is no framework-free way to open a database from
 * `testDebugUnitTest`. What the JVM suite does cover is every part of recovery that is not
 * the engine: the reconciliation walk, the checkpoint protocol in the receive loop, and the
 * parity of the statements themselves.
 */
class TrustStore private constructor(private val helper: SupportSQLiteOpenHelper) : TransferRows, JournalRows {

    init {
        val db = helper.writableDatabase
        applyDurability(db)
        applyMigrations(db)
    }

    /**
     * Set the durability settings recovery depends on, then read them back and log what
     * SQLite actually granted. `journal_mode` can be declined (a read-only or networked
     * file keeps its old mode), so the value is reported rather than assumed - and a
     * device that ended up on `delete` or `normal` is visible in the log instead of being
     * a promise that quietly never existed.
     */
    private fun applyDurability(db: SupportSQLiteDatabase) {
        // A PRAGMA with a value both applies and reports, so the set and the read-back are
        // the same statement and cannot disagree with each other.
        //
        // All three go through a query, never `execSQL`. On Android `execSQL` is the
        // row-changing path, and a statement that answers with a row throws
        // "Queries can be performed using SQLiteDatabase query or rawQuery methods only" -
        // which is what `PRAGMA busy_timeout=5000` does. The instrumented run on a real
        // device found this; no JVM test could, because a JVM SQLite lets it through.
        val busyTimeout = firstLong(db, TrustSql.SET_BUSY_TIMEOUT) ?: -1L
        val journal = firstText(db, TrustSql.SET_JOURNAL_MODE) ?: "unknown"
        val synchronous = firstLong(db, TrustSql.SET_SYNCHRONOUS) ?: -1L
        SessionLog.line(
            "udb-app ts=${System.currentTimeMillis()} ev=db_config " +
                "journal_mode=$journal synchronous=${TrustSql.synchronousName(synchronous)} " +
                "busy_timeout=$busyTimeout",
        )
    }

    /** The durability SQLite granted this database, as `(journal_mode, synchronous)`. */
    fun durability(): Pair<String, String> {
        val db = helper.readableDatabase
        val journal = firstText(db, TrustSql.READ_JOURNAL_MODE) ?: "unknown"
        val synchronous = TrustSql.synchronousName(firstLong(db, TrustSql.READ_SYNCHRONOUS) ?: -1L)
        return Pair(journal, synchronous)
    }

    private fun applyMigrations(db: SupportSQLiteDatabase) {
        db.execSQL(TrustSql.SCHEMA_TABLE)
        val current = db.query(SimpleSQLiteQuery(TrustSql.SELECT_SCHEMA_VERSION)).use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else 0L
        }
        for ((index, statements) in TrustSql.MIGRATIONS.withIndex()) {
            val version = (index + 1).toLong()
            if (version <= current) continue
            // One transaction per step, so a half-applied migration cannot leave the
            // file at a new version with old columns.
            db.beginTransaction()
            try {
                for (statement in statements) db.execSQL(statement)
                db.execSQL(TrustSql.RECORD_SCHEMA_VERSION, arrayOf(version))
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    val schemaVersion: Long
        get() = helper.readableDatabase.query(SimpleSQLiteQuery(TrustSql.SELECT_SCHEMA_VERSION)).use { cursor ->
            if (cursor.moveToFirst()) cursor.getLong(0) else 0L
        }

    fun upsertDevice(record: DeviceRecord) {
        helper.writableDatabase.execSQL(TrustSql.UPSERT_DEVICE, TrustSql.deviceArgs(record))
    }

    fun getDevice(id: String): DeviceRecord? =
        queryOne(helper.readableDatabase, TrustSql.SELECT_DEVICE, arrayOf(id))

    fun listDevices(): List<DeviceRecord> =
        queryList(helper.readableDatabase, TrustSql.SELECT_ALL_DEVICES, emptyArray())

    fun listTrusted(): List<DeviceRecord> = listDevices().filter { it.trustStatus == TrustStatus.TRUSTED }

    /** Every CA DER we currently pin: the TLS trust anchors for reconnect. */
    fun pinnedCaCerts(): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        helper.readableDatabase.query(SimpleSQLiteQuery(TrustSql.SELECT_PINNED_CAS)).use { cursor ->
            while (cursor.moveToNext()) {
                if (!cursor.isNull(0)) out.add(cursor.getBlob(0))
            }
        }
        return out
    }

    fun findDeviceByPublicKey(publicKey: ByteArray): DeviceRecord? {
        val cursor = helper.readableDatabase.query(
            SimpleSQLiteQuery(TrustSql.SELECT_DEVICE_BY_KEY, arrayOf(publicKey)),
        )
        return cursor.use { if (it.moveToFirst()) readDevice(it) else null }
    }

    /** Rename locally without disturbing what the peer advertises about itself. */
    fun renameDevice(id: String, name: String): Boolean = changed(TrustSql.RENAME_DEVICE, arrayOf(name, id))

    fun setTrust(id: String, status: TrustStatus, now: Long): Boolean =
        changed(TrustSql.SET_TRUST, TrustSql.setTrustArgs(status, now))

    /** Discovery/contact bookkeeping only; never changes trust. */
    fun touchDevice(id: String, lastSeen: Long, endpoint: String?) {
        if (endpoint != null) {
            helper.writableDatabase.execSQL(TrustSql.TOUCH_WITH_ENDPOINT, arrayOf(lastSeen, endpoint, id))
        } else {
            helper.writableDatabase.execSQL(TrustSql.TOUCH, arrayOf(lastSeen, id))
        }
    }

    fun markConnected(id: String, now: Long, endpoint: String?) {
        helper.writableDatabase.execSQL(TrustSql.MARK_CONNECTED, arrayOf(now, now, endpoint, id))
    }

    /** Forget a device completely: its pin disappears with it. */
    fun removeDevice(id: String) {
        helper.writableDatabase.execSQL(TrustSql.DELETE_DEVICE, arrayOf(id))
    }

    /** Keep the row for history, drop trust and every credential that would let it reconnect. */
    fun revokeDevice(id: String, now: Long): Boolean = changed(TrustSql.REVOKE_DEVICE, arrayOf(now, id))

    // ------------------------------------------------------------------ settings
    //
    // The first preference the product can remember across a restart. Every key is a
    // switch (`clipboard_enabled`, `clipboard_sync:<device_id>`), never content, and the
    // statements are Rust's `set_setting`/`setting`/`delete_settings_under` verbatim -
    // `MigrationParityTest` diffs them.

    /** One preference, replaced not appended. Written before the UI shows it. */
    fun setSetting(key: String, value: String, now: Long) {
        helper.writableDatabase.execSQL(TrustSql.UPSERT_SETTING, arrayOf(key, value, now))
    }

    /** The current value of one preference, or null when nothing was ever decided. */
    fun setting(key: String): String? =
        helper.readableDatabase.query(SimpleSQLiteQuery(TrustSql.SELECT_SETTING, arrayOf(key)))
            .use { if (it.moveToFirst()) it.getString(0) else null }

    /**
     * Every key under a prefix, dropped because the device it named is gone - a grant
     * cannot outlive the trust it was given to. The count comes from `SELECT changes()`,
     * the same read-back [changed] uses, so a caller can prove exactly the device's
     * grant went and the global switch stayed.
     */
    fun deleteSettingsUnder(prefix: String): Int {
        val db = helper.writableDatabase
        db.execSQL(TrustSql.DELETE_SETTINGS_UNDER, arrayOf(prefix))
        return firstLong(db, "SELECT changes()")?.toInt() ?: 0
    }

    /**
     * Persist a finished pairing: the peer row and a non-secret audit row. Refuses to
     * store a duplicate identity under a second device id, exactly like
     * `udb_net::pair::commit_paired`.
     */
    fun commitPaired(outcome: PairedOutcome, now: Long): Result<Unit> {
        val existing = try {
            findDeviceByPublicKey(outcome.peer.publicKey)
        } catch (e: Exception) {
            return Result.failure(e)
        }
        if (existing != null && existing.id != outcome.peer.id) {
            return Result.failure(
                DuplicateIdentityException(
                    "identity ${shortId(outcome.peer.id)} is already paired as ${shortId(existing.id)}",
                ),
            )
        }
        return try {
            upsertDevice(outcome.peer)
            recordPairing(
                PairingAudit(
                    sidHash = outcome.auditFingerprint,
                    peerDeviceId = outcome.peer.id,
                    outcome = "paired",
                    transcriptSha256 = transcriptOf(outcome.peer),
                    createdAt = now,
                ),
            )
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun transcriptOf(record: DeviceRecord): String? = try {
        val parsed = Protocol.parseJson(record.pairingMetadata) as? Protocol.JsonValue.Obj
        (parsed?.members?.get("transcript_sha256") as? Protocol.JsonValue.Str)?.value
    } catch (e: Exception) {
        null
    }

    fun recordPairing(audit: PairingAudit) {
        helper.writableDatabase.execSQL(
            TrustSql.INSERT_AUDIT,
            arrayOf(audit.sidHash, audit.peerDeviceId, audit.outcome, audit.transcriptSha256, audit.createdAt),
        )
    }

    fun listPairingAudit(limit: Long): List<PairingAudit> {
        val out = ArrayList<PairingAudit>()
        helper.readableDatabase.query(SimpleSQLiteQuery(TrustSql.SELECT_AUDIT, arrayOf(limit))).use { cursor ->
            while (cursor.moveToNext()) {
                out.add(
                    PairingAudit(
                        sidHash = cursor.getString(0),
                        peerDeviceId = cursor.getStringOrNull(1),
                        outcome = cursor.getString(2),
                        transcriptSha256 = cursor.getStringOrNull(3),
                        createdAt = cursor.getLong(4),
                    ),
                )
            }
        }
        return out
    }

    // ------------------------------------------------------------------ transfers
    //
    // The receiving half's own bookkeeping. Nothing here is an authority on its own bytes:
    // every offset a caller reads out of these rows is re-derived from the staged file
    // before it is used again, which is what [Reconcile] is for.

    /** Idempotent, and monotonic in the two columns recovery is built on. */
    override fun putTransfer(record: TransferRecord, now: Long) {
        helper.writableDatabase.execSQL(TrustSql.UPSERT_TRANSFER, TrustSql.transferArgs(record, now))
    }

    override fun getTransfer(streamId: Long, peerId: String): TransferRecord? =
        queryTransfer(helper.readableDatabase, TrustSql.SELECT_TRANSFER, arrayOf(streamId, peerId))

    fun listTransfers(): List<TransferRecord> =
        queryTransfers(helper.readableDatabase, TrustSql.SELECT_ALL_TRANSFERS, emptyArray())

    /** History for the screen: newest activity first, and bounded. */
    override fun transfersPage(limit: Long, offset: Long): List<TransferRecord> =
        queryTransfers(helper.readableDatabase, TrustSql.SELECT_TRANSFERS_PAGE, arrayOf(limit, offset))

    fun recoverableTransfers(): List<TransferRecord> =
        queryTransfers(helper.readableDatabase, TrustSql.SELECT_RECOVERABLE, emptyArray())

    /**
     * Move one row into `recovering` and report whether this caller won.
     *
     * This is the single-flight guard: two recovery passes over the same database - a second
     * start while the first is still running, or two entry points that both woke up - cannot
     * both modify one transfer, because only the first changes a row.
     */
    override fun claimForRecovery(streamId: Long, peerId: String, now: Long): Boolean =
        changed(
            TrustSql.CLAIM_FOR_RECOVERY,
            TrustSql.claimArgs(streamId, peerId, now),
        )

    /**
     * Close one row's recovery, and only if it is still where this pass claimed it. A row
     * that another actor already resolved is not overwritten with a second verdict.
     */
    override fun resolveRecovery(
        streamId: Long, peerId: String, from: String, to: String, durableOffset: Long,
        prefixSha256: String, reason: String, now: Long,
    ): Boolean = changed(
        TrustSql.RESOLVE_RECOVERY,
        TrustSql.resolveArgs(streamId, peerId, from, to, durableOffset, prefixSha256, reason, now),
    )

    /** The rows a startup pass has to account for, newest first and bounded. */
    override fun pendingRecovery(limit: Long): List<TransferRecord> =
        queryTransfers(helper.readableDatabase, TrustSql.SELECT_PENDING_RECOVERY, arrayOf(limit))

    /** The backlog a retention pass drains, a row with bytes still ahead of a row without. */
    override fun sweepCandidates(limit: Long): List<TransferRecord> =
        queryTransfers(helper.readableDatabase, TrustSql.SELECT_SWEEP_CANDIDATES, arrayOf(limit))

    override fun protectedEntries(): List<Triple<String, Long, String>> {
        val out = ArrayList<Triple<String, Long, String>>()
        helper.readableDatabase.query(SimpleSQLiteQuery(TrustSql.SELECT_PROTECTED_ENTRIES)).use { cursor ->
            while (cursor.moveToNext()) {
                out.add(Triple(cursor.getString(0), cursor.getLong(1), cursor.getString(2)))
            }
        }
        return out
    }

    override fun recordedPaths(): List<String> =
        queryStrings(helper.readableDatabase, TrustSql.SELECT_RECORDED_PATHS, emptyArray())

    override fun forgetPartial(streamId: Long, peerId: String, partPath: String): Boolean =
        changed(TrustSql.FORGET_PARTIAL, arrayOf(streamId, peerId, partPath))

    /**
     * Take one row out of history, and its checkpoints with it, in one transaction: the two
     * DELETEs are one decision, and a pass that died between them would otherwise leave a
     * row whose recovery data is gone while the row still offers a resume.
     */
    override fun deleteTransfer(streamId: Long, peerId: String): Boolean {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            db.execSQL(TrustSql.DELETE_TRANSFER, arrayOf(streamId, peerId))
            val gone = db.query(SimpleSQLiteQuery("SELECT changes()")).use {
                it.moveToFirst() && it.getInt(0) > 0
            }
            db.execSQL(TrustSql.DELETE_TRANSFER_CHECKPOINTS, arrayOf(streamId, peerId))
            db.setTransactionSuccessful()
            return gone
        } finally {
            db.endTransaction()
        }
    }

    override fun checkpointsOf(streamId: Long, peerId: String): List<Checkpoint> =
        checkpoints(streamId, peerId)

    /** A revoked or forgotten peer is not this application's to recover for. */
    override fun peerIsTrusted(peerId: String): Boolean =
        getDevice(peerId)?.trustStatus == TrustStatus.TRUSTED

    /** Record that `offset` bytes were synced and committed together, keeping the history bounded. */
    override fun recordCheckpoint(streamId: Long, peerId: String, offset: Long, prefixSha256: String, generation: Long, now: Long) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            db.execSQL(TrustSql.INSERT_CHECKPOINT, TrustSql.checkpointArgs(streamId, peerId, offset, prefixSha256, generation, now))
            db.execSQL(TrustSql.PRUNE_CHECKPOINTS, TrustSql.pruneArgs(streamId, peerId))
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /** This transfer's committed checkpoints, newest first - the order the walk expects. */
    fun checkpoints(streamId: Long, peerId: String): List<Checkpoint> {
        val out = ArrayList<Checkpoint>()
        helper.readableDatabase.query(
            SimpleSQLiteQuery(TrustSql.SELECT_CHECKPOINTS, arrayOf(streamId, peerId)),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out.add(
                    Checkpoint(
                        offset = cursor.getLong(0),
                        prefixSha256 = cursor.getString(1),
                        generation = cursor.getLong(2),
                        createdAt = cursor.getLong(3),
                    ),
                )
            }
        }
        return out
    }

    private fun queryTransfer(db: SupportSQLiteDatabase, sql: String, args: Array<Any?>): TransferRecord? =
        db.query(SimpleSQLiteQuery(sql, args)).use { if (it.moveToFirst()) readTransfer(it) else null }

    private fun queryTransfers(db: SupportSQLiteDatabase, sql: String, args: Array<Any?>): List<TransferRecord> {
        val out = ArrayList<TransferRecord>()
        db.query(SimpleSQLiteQuery(sql, args)).use { cursor ->
            while (cursor.moveToNext()) out.add(readTransfer(cursor))
        }
        return out
    }

    private fun queryStrings(db: SupportSQLiteDatabase, sql: String, args: Array<Any?>): List<String> {
        val out = ArrayList<String>()
        db.query(SimpleSQLiteQuery(sql, args)).use { cursor ->
            while (cursor.moveToNext()) out.add(cursor.getString(0))
        }
        return out
    }

    private fun readTransfer(cursor: android.database.Cursor): TransferRecord = TransferRecord(
        streamId = cursor.getLong(cursor.getColumnIndexOrThrow("stream_id")),
        peerId = cursor.getString(cursor.getColumnIndexOrThrow("peer_id")),
        name = cursor.getString(cursor.getColumnIndexOrThrow("name")),
        size = cursor.getLong(cursor.getColumnIndexOrThrow("size")),
        received = cursor.getLong(cursor.getColumnIndexOrThrow("received")),
        fileSha256 = cursor.getString(cursor.getColumnIndexOrThrow("file_sha256")),
        direction = cursor.getString(cursor.getColumnIndexOrThrow("direction")),
        status = cursor.getString(cursor.getColumnIndexOrThrow("status")),
        generation = cursor.getLong(cursor.getColumnIndexOrThrow("generation")),
        chunkSize = cursor.getLong(cursor.getColumnIndexOrThrow("chunk_size")),
        partPath = cursor.getString(cursor.getColumnIndexOrThrow("part_path")),
        destPath = cursor.getString(cursor.getColumnIndexOrThrow("dest_path")),
        durableOffset = cursor.getLong(cursor.getColumnIndexOrThrow("durable_offset")),
        prefixSha256 = cursor.getString(cursor.getColumnIndexOrThrow("prefix_sha256")),
        sourceRef = cursor.getString(cursor.getColumnIndexOrThrow("source_ref")),
        sourceIdentity = cursor.getString(cursor.getColumnIndexOrThrow("source_identity")),
        protocolVersion = cursor.getLong(cursor.getColumnIndexOrThrow("protocol_version")),
        reason = cursor.getString(cursor.getColumnIndexOrThrow("reason")),
        createdAt = cursor.getLong(cursor.getColumnIndexOrThrow("created_at")),
        completedAt = cursor.getLong(cursor.getColumnIndexOrThrow("completed_at")),
        cancelledAt = cursor.getLong(cursor.getColumnIndexOrThrow("cancelled_at")),
        updatedAt = cursor.getLong(cursor.getColumnIndexOrThrow("updated_at")),
    )

    private fun firstText(db: SupportSQLiteDatabase, sql: String): String? =
        db.query(SimpleSQLiteQuery(sql)).use { if (it.moveToFirst()) it.getString(0) else null }

    private fun firstLong(db: SupportSQLiteDatabase, sql: String): Long? =
        db.query(SimpleSQLiteQuery(sql)).use { if (it.moveToFirst()) it.getLong(0) else null }

    fun close() = helper.close()

    private fun changed(sql: String, args: Array<Any?>): Boolean {
        helper.writableDatabase.execSQL(sql, args)
        val cursor = helper.readableDatabase.query(SimpleSQLiteQuery("SELECT changes()"))
        return cursor.use { it.moveToFirst() && it.getInt(0) > 0 }
    }

    private fun queryOne(db: SupportSQLiteDatabase, sql: String, args: Array<Any?>): DeviceRecord? =
        db.query(SimpleSQLiteQuery(sql, args)).use { if (it.moveToFirst()) readDevice(it) else null }

    private fun queryList(db: SupportSQLiteDatabase, sql: String, args: Array<Any?>): List<DeviceRecord> {
        val out = ArrayList<DeviceRecord>()
        db.query(SimpleSQLiteQuery(sql, args)).use { cursor ->
            while (cursor.moveToNext()) out.add(readDevice(cursor))
        }
        return out
    }

    private fun readDevice(cursor: android.database.Cursor): DeviceRecord = DeviceRecord(
        id = cursor.getString(cursor.getColumnIndexOrThrow("id")),
        name = cursor.getString(cursor.getColumnIndexOrThrow("name")),
        advertisedName = cursor.getString(cursor.getColumnIndexOrThrow("advertised_name")),
        platform = cursor.getString(cursor.getColumnIndexOrThrow("platform")),
        publicKey = cursor.getBlob(cursor.getColumnIndexOrThrow("public_key")),
        paired = cursor.getLong(cursor.getColumnIndexOrThrow("paired")) != 0L,
        trustStatus = TrustStatus.parse(cursor.getString(cursor.getColumnIndexOrThrow("trust_status"))),
        caCert = cursor.getBytesOrNull("ca_cert"),
        pinSha256 = cursor.getStringOrNull("pin_sha256"),
        lastSeen = cursor.getLong(cursor.getColumnIndexOrThrow("last_seen")),
        firstPairedAt = cursor.getLong(cursor.getColumnIndexOrThrow("first_paired_at")),
        lastConnectedAt = cursor.getLong(cursor.getColumnIndexOrThrow("last_connected_at")),
        protocolVersion = cursor.getInt(cursor.getColumnIndexOrThrow("protocol_version")),
        capabilities = TrustSql.capabilitiesFromJson(cursor.getStringOrNull("capabilities")),
        lastEndpoint = cursor.getStringOrNull("last_endpoint"),
        pairingMetadata = TrustSql.metadataFromJson(cursor.getStringOrNull("pairing_metadata")),
    )

    companion object {
        /** A pairing succeeded for an identity already stored under another device id. */
        class DuplicateIdentityException(message: String) : Exception(message)

        const val DEFAULT_FILE = "udb-trust.db"

        fun open(context: Context, fileName: String = DEFAULT_FILE): TrustStore {
            val configuration = SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(fileName)
                .callback(object : SupportSQLiteOpenHelper.Callback(TrustSql.MIGRATIONS.size) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        // Migrations are driven from the schema_version table on first use.
                    }

                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

                    override fun onCorruption(db: SupportSQLiteDatabase) = Unit
                })
                .build()
            // The helper's callbacks are deliberately empty: migrations are driven from
            // the `schema_version` table on first use, exactly as Rust does, so opening a
            // database either app created is the same code path.
            return TrustStore(FrameworkSQLiteOpenHelperFactory().create(configuration))
        }

        private fun shortId(id: String): String = if (id.length <= 12) id else id.take(8) + "…"

        private fun android.database.Cursor.getBytesOrNull(column: String): ByteArray? {
            val index = columnIndexOrNullSafe(column) ?: return null
            return if (isNull(index)) null else getBlob(index)
        }

        private fun android.database.Cursor.getStringOrNull(index: Int): String? =
            if (isNull(index)) null else getString(index)

        private fun android.database.Cursor.getStringOrNull(column: String): String? {
            val index = columnIndexOrNullSafe(column) ?: return null
            return if (isNull(index)) null else getString(index)
        }

        private fun android.database.Cursor.columnIndexOrNullSafe(column: String): Int? =
            try {
                getColumnIndexOrThrow(column)
            } catch (e: IllegalStateException) {
                null
            }
    }
}
