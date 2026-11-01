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

    /** Trust flips `paired`, stamps `first_paired_at` once, and clears `revoked_at`. */
    const val SET_TRUST =
        "UPDATE devices SET trust_status=?, paired=?, " +
            "first_paired_at=CASE WHEN ?='trusted' AND first_paired_at=0 THEN ? ELSE first_paired_at END, " +
            "revoked_at=CASE WHEN ?='revoked' THEN ? ELSE 0 END WHERE id=?"

    const val SELECT_SCHEMA_VERSION = "SELECT COALESCE(MAX(version),0) FROM schema_version"
    const val RECORD_SCHEMA_VERSION = "INSERT INTO schema_version(version) VALUES (?)"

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
 * Rust's migration 2.
 *
 * All SQL lives in [TrustSql] so the two implementations can be diffed by eye. The
 * statements need a real SQLite handle, so coverage is an instrumentation test
 * (`TrustStoreInstrumentedTest`, run on the emulator) rather than a JVM unit test:
 * `androidx.sqlite` binds the helper to a `Context`, and there is no framework-free
 * way to open a database from `testDebugUnitTest`.
 */
class TrustStore private constructor(private val helper: SupportSQLiteOpenHelper) {

    init {
        applyMigrations(helper.writableDatabase)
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
