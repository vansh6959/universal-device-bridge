package app.udb.android

import android.content.ContentValues
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The transfer rows and checkpoints recovery reads, on a real SQLite handle.
 *
 * The rules this file checks live in SQL - the upsert that refuses to move an offset
 * backwards, the claim that only one recovery can win, the prune that keeps the history
 * bounded - so they need the database engine, not a fake. It runs on device or emulator:
 * `androidx.sqlite` binds the store to a `Context`, and there is no framework-free way to
 * open a database from `testDebugUnitTest`.
 *
 * STATUS OF THIS FILE: it compiles and is assembled into the androidTest APK. It has not
 * been executed here: the instrumented harness on this emulator dies during
 * `Application` startup, before any test method runs, and reported as such in the M5
 * evidence. Nothing in it is claimed as passing.
 */
@RunWith(AndroidJUnit4::class)
class TrustStoreInstrumentedTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    /** A database file of its own per test, so no run can inherit another's rows. */
    private fun fresh(name: String): String {
        val fileName = "udb-m5-$name.db"
        File(context.getDatabasePath(fileName).parentFile, fileName).delete()
        context.deleteDatabase(fileName)
        return fileName
    }

    @Test
    fun anExistingInstallationOpensWithItsDevicesAndHistoryUntouched() {
        val fileName = fresh("migrate")
        val path = context.getDatabasePath(fileName)
        path.parentFile?.mkdirs()
        // Build a database that stopped at migration 2, the way an installed app has it,
        // and put one trusted device and one finished transfer in it.
        android.database.sqlite.SQLiteDatabase.openOrCreateDatabase(path, null).use { db ->
            db.execSQL(TrustSql.SCHEMA_TABLE)
            for ((index, step) in TrustSql.MIGRATIONS.take(2).withIndex()) {
                for (statement in step) db.execSQL(statement)
                db.execSQL(TrustSql.RECORD_SCHEMA_VERSION, arrayOf((index + 1).toLong()))
            }
            val device = ContentValues().apply {
                put("id", "peer-a")
                put("name", "Pixel")
                put("platform", "android")
                put("public_key", byteArrayOf(0x78))
                put("paired", 1)
                put("trust_status", TrustStatus.TRUSTED.wire)
                put("ca_cert", byteArrayOf(1))
                put("pin_sha256", "pin-a")
            }
            db.insert("devices", null, device)
            val transfer = ContentValues().apply {
                put("stream_id", 101L)
                put("peer_id", "peer-a")
                put("name", "old.bin")
                put("size", 10L)
                put("received", 5L)
                put("file_sha256", "aa")
                put("direction", "received")
                put("status", TrustSql.STATUS_COMPLETED)
                put("updated_at", 7L)
            }
            db.insert("transfers", null, transfer)
        }

        val store = TrustStore.open(context, fileName)
        try {
            assertEquals("migration 3 ran on open", 3L, store.schemaVersion)
            val device = store.getDevice("peer-a")
            assertNotNull("a migration must never lose a paired device", device)
            assertEquals("Pixel", device!!.name)
            assertEquals(TrustStatus.TRUSTED, device.trustStatus)
            val history = store.listTransfers()
            assertEquals(1, history.size)
            assertEquals("old.bin", history[0].name)
            assertEquals("the new columns arrive with safe defaults", 0L, history[0].durableOffset)
            assertEquals("", history[0].prefixSha256)
        } finally {
            store.close()
        }
    }

    @Test
    fun anUpsertCannotMoveTheDurableOffsetBackOrStrandItsDigest() {
        val store = TrustStore.open(context, fresh("upsert"))
        try {
            val base = TransferRecord(
                streamId = 201L, peerId = "peer-b", name = "clip.mkv", size = 100L,
                received = 40L, fileSha256 = "c".repeat(64), direction = "received",
                status = TrustSql.STATUS_RECEIVING, generation = 2L, chunkSize = 8L,
                partPath = "/x/clip.mkv.part", destPath = "/y/clip.mkv",
                durableOffset = 32L, prefixSha256 = "a".repeat(64),
                sourceRef = "content://doc/1", sourceIdentity = "size=100", createdAt = 1_000L,
            )
            store.putTransfer(base, now = 2_000L)
            val born = store.getTransfer(201L, "peer-b")!!
            assertEquals("the first write stamps the birth", 1_000L, born.createdAt)

            // A late, smaller update - the shape a stale in-memory copy would produce -
            // must not be able to undo what recovery depends on.
            store.putTransfer(base.copy(received = 8L, durableOffset = 16L, prefixSha256 = "b".repeat(64), generation = 1L), now = 3_000L)
            val after = store.getTransfer(201L, "peer-b")!!
            assertEquals("durable_offset never moves back", 32L, after.durableOffset)
            assertEquals("the digest stays with the offset it describes", "a".repeat(64), after.prefixSha256)
            assertEquals("and the epoch only moves forward", 2L, after.generation)
            assertEquals("created_at is not rewritten", 1_000L, after.createdAt)
            assertEquals("while ordinary fields do update", 8L, after.received)

            // A terminal stamp survives a later row that has none, and never overwrites
            // one that does.
            store.putTransfer(base.copy(status = TrustSql.STATUS_COMPLETED, completedAt = 4_000L), now = 4_000L)
            assertEquals(4_000L, store.getTransfer(201L, "peer-b")!!.completedAt)
            store.putTransfer(base.copy(status = TrustSql.STATUS_RECEIVING, completedAt = 0L), now = 5_000L)
            assertEquals(
                "a completed transfer cannot be un-completed by a stale row",
                4_000L,
                store.getTransfer(201L, "peer-b")!!.completedAt,
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun onlyOneRecoveryCanClaimATransferAndAStaleClaimExpires() {
        val store = TrustStore.open(context, fresh("claim"))
        try {
            store.putTransfer(
                TransferRecord(
                    streamId = 301L, peerId = "peer-c", name = "a.bin", size = 10L,
                    fileSha256 = "d".repeat(64), direction = "received",
                    status = TrustSql.STATUS_INTERRUPTED,
                ),
                now = 10_000L,
            )
            assertTrue("the first caller wins", store.claimForRecovery(301L, "peer-c", 10_001L))
            assertFalse(
                "and a second concurrent recovery changes nothing, so it cannot touch the file",
                store.claimForRecovery(301L, "peer-c", 10_002L),
            )
            assertFalse(
                "a fresh recovering claim is still someone else's work",
                store.claimForRecovery(301L, "peer-c", 10_100L),
            )
            assertTrue(
                "a claim older than the stale bound belonged to a recovery that died",
                store.claimForRecovery(301L, "peer-c", 10_000L + TrustSql.RECOVERY_CLAIM_STALE_SECONDS + 1L),
            )
            store.putTransfer(
                TransferRecord(
                    streamId = 302L, peerId = "peer-c", name = "b.bin", size = 10L,
                    fileSha256 = "e".repeat(64), direction = "received",
                    status = TrustSql.STATUS_COMPLETED,
                ),
                now = 11_000L,
            )
            assertFalse(
                "a completed row is never offered for recovery",
                store.claimForRecovery(302L, "peer-c", 11_001L),
            )
            assertEquals(
                "and once a row is claimed it leaves the recoverable view, so a second entry " +
                    "point cannot offer the same transfer twice",
                emptyList<Long>(),
                store.recoverableTransfers().map { it.streamId },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun checkpointsAreNewestFirstAndBounded() {
        val store = TrustStore.open(context, fresh("checkpoints"))
        try {
            for (offset in 1L..12L) {
                store.recordCheckpoint(401L, "peer-d", offset * 1_024L, ("f" + offset).repeat(32).take(64), 1L, offset)
            }
            val rows = store.checkpoints(401L, "peer-d")
            assertEquals("the history is bounded", TrustSql.CHECKPOINTS_KEPT.toInt(), rows.size)
            assertEquals("newest first, the order the walk expects", 12L * 1_024L, rows.first().offset)
            assertEquals(5L * 1_024L, rows.last().offset)
            // Re-committing the same offset is an update, not a second row: an interruption
            // after a pause asks for the same number again on purpose.
            store.recordCheckpoint(401L, "peer-d", 12L * 1_024L, "same".repeat(16), 2L, 13L)
            val again = store.checkpoints(401L, "peer-d")
            assertEquals(TrustSql.CHECKPOINTS_KEPT.toInt(), again.size)
            assertEquals("and the newer epoch is the one kept", 2L, again.first().generation)
        } finally {
            store.close()
        }
    }

    @Test
    fun durabilityIsWhatRecoveryAssumesAndIsReportedAsSuch() {
        val store = TrustStore.open(context, fresh("durability"))
        try {
            val (journal, synchronous) = store.durability()
            assertEquals("WAL is what makes the checkpoint row survive an abrupt kill", "wal", journal)
            assertEquals("and NORMAL can lose the last commit, so it is not enough", "full", synchronous)
        } finally {
            store.close()
        }
    }
}
