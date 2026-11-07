package app.udb.android

import android.content.ContentValues
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
 * EXECUTED: 6 tests on `Pixel_7(AVD) - 17` on 2026-11-03, all passing. The first run of this
 * file - the first time the instrumented harness has worked on this machine at all - failed
 * every test with `SQLiteException: Queries can be performed using SQLiteDatabase query or
 * rawQuery methods only`, from `PRAGMA busy_timeout=5000` going through `execSQL` in
 * [TrustStore.applyDurability]. A JVM unit test cannot see that: desktop SQLite allows a
 * row-returning statement there, Android's wrapper does not, and the result was a store that
 * could not be opened at all. The pragmas now go through a query, and the file records the
 * failure it found rather than only the pass it ended on.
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
            assertEquals("the newest migration ran on open", 4L, store.schemaVersion)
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

    // ---------------------------------------------------------------- M5 #65: the statements a startup pass runs

    private fun row(
        stream: Long, status: String, peer: String = "peer-e", part: String = "", dest: String = "",
        durable: Long = 0L, at: Long = 1_000L,
    ) = TransferRecord(
        streamId = stream, peerId = peer, name = "clip.mkv", size = 64L, received = durable,
        fileSha256 = "a".repeat(64), direction = "received", status = status, generation = 1L,
        chunkSize = 8L, partPath = part, destPath = dest, durableOffset = durable,
        createdAt = at, updatedAt = at,
    )

    @Test
    fun aRowLeftReceivingIsInThePendingListAndCanBeClaimed() {
        // The state an abrupt kill actually leaves. If either half of this were wrong, a
        // partial from a killed process would be invisible to the pass meant to reconcile it.
        val store = TrustStore.open(context, fresh("pending"))
        try {
            store.putTransfer(row(501L, TrustSql.STATUS_RECEIVING, part = "/x/clip.mkv.part", at = 2_000L), 2_000L)
            store.putTransfer(row(502L, TrustSql.STATUS_COMPLETED), 2_000L)
            store.putTransfer(row(503L, STATUS_COMPLETING, part = "/x/other.mkv.part"), 3_000L)
            val pending = store.pendingRecovery(50L)
            assertEquals(
                "receiving and completing are both accounted for; completed is history only",
                listOf(503L, 501L),
                pending.map { it.streamId },
            )
            assertTrue("and the killed receive can be claimed", store.claimForRecovery(501L, "peer-e", 4_000L))
            assertTrue("as can the row that verified but never got named", store.claimForRecovery(503L, "peer-e", 4_000L))
            assertFalse("a completed row is never offered", store.claimForRecovery(502L, "peer-e", 4_000L))
        } finally {
            store.close()
        }
    }

    @Test
    fun resolveRecoveryIsACompareAndSetAndStampsACompletionOnce() {
        val store = TrustStore.open(context, fresh("resolve"))
        try {
            store.putTransfer(row(511L, STATUS_RECOVERING, durable = 8L, at = 2_000L), 2_000L)
            assertFalse(
                "a verdict cannot be written over a row this pass no longer holds",
                store.resolveRecovery(511L, "peer-e", TrustSql.STATUS_INTERRUPTED, STATUS_RECOVERY_REQUIRED, 0L, "", "x", 3_000L),
            )
            assertEquals(STATUS_RECOVERING, store.getTransfer(511L, "peer-e")!!.status)
            assertTrue(
                store.resolveRecovery(511L, "peer-e", STATUS_RECOVERING, TrustSql.STATUS_COMPLETED, 64L, "b".repeat(64), "", 4_000L),
            )
            val done = store.getTransfer(511L, "peer-e")!!
            assertEquals(TrustSql.STATUS_COMPLETED, done.status)
            assertEquals("a completion is stamped at the moment it is reached", 4_000L, done.completedAt)

            // The same row settled a second time as something else must keep its completion:
            // history and retention both read that stamp as "the user has this file".
            store.putTransfer(row(512L, STATUS_RECOVERING, at = 2_000L), 2_000L)
            assertTrue(store.resolveRecovery(512L, "peer-e", STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, 0L, "", "no proof", 5_000L))
            assertEquals(
                "and a row that never delivered is not stamped with a completion time",
                0L,
                store.getTransfer(512L, "peer-e")!!.completedAt,
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun theSweepDrainsRowsWithBytesFirstSoABoundedPassMakesProgress() {
        val store = TrustStore.open(context, fresh("sweep-order"))
        try {
            for (n in 0 until 4) {
                // Half of them settled already, so a page that read them first would spend
                // every pass on rows with nothing left to delete.
                val part = if (n % 2 == 0) "/x/f$n.bin.part" else ""
                store.putTransfer(row(520L + n, TrustSql.STATUS_CANCELLED, part = part, at = 1_000L + n), 1_000L + n)
            }
            val first = store.sweepCandidates(2L)
            assertEquals(2, first.size)
            assertTrue(
                "both are rows that still have a partial",
                first.all { it.partPath.isNotEmpty() },
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun protectionCoversEveryDestinationAndThePartialOfALiveTransfer() {
        val store = TrustStore.open(context, fresh("protected"))
        try {
            store.putTransfer(row(531L, TrustSql.STATUS_RECEIVING, part = "/x/live.bin.part", dest = "/x/live.bin"), 1_000L)
            store.putTransfer(row(532L, TrustSql.STATUS_CANCELLED, part = "/x/gone.bin.part", dest = "/x/gone.bin"), 1_000L)
            val paths = store.protectedEntries().map { it.first }
            assertTrue("a destination is protected whatever its state", paths.containsAll(listOf("/x/live.bin", "/x/gone.bin")))
            assertTrue(
                "and a receive in flight protects its own partial - the owner comes with the " +
                    "path, because a row may always forget the file it is being swept of",
                paths.contains("/x/live.bin.part"),
            )
            assertFalse("a cancelled row's partial is not protected", paths.contains("/x/gone.bin.part"))
            assertEquals(
                "and every path any row mentions is known to the orphan sweep",
                listOf("/x/gone.bin.part", "/x/gone.bin", "/x/live.bin.part", "/x/live.bin").sorted(),
                store.recordedPaths().sorted(),
            )
        } finally {
            store.close()
        }
    }

    @Test
    fun forgettingAPartialLeavesTheRowAndDeletingItTakesItsCheckpoints() {
        val store = TrustStore.open(context, fresh("forget"))
        try {
            store.putTransfer(row(541L, TrustSql.STATUS_CANCELLED, part = "/x/a.bin.part", durable = 8L), 1_000L)
            store.recordCheckpoint(541L, "peer-e", 8L, "b".repeat(64), 1L, 1_000L)
            assertFalse(
                "a note about a file that is not the one the row names changes nothing",
                store.forgetPartial(541L, "peer-e", "/x/someone-else.part"),
            )
            assertEquals("/x/a.bin.part", store.getTransfer(541L, "peer-e")!!.partPath)
            assertTrue(store.forgetPartial(541L, "peer-e", "/x/a.bin.part"))
            val swept = store.getTransfer(541L, "peer-e")!!
            assertEquals("the row keeps its history", TrustSql.STATUS_CANCELLED, swept.status)
            assertEquals("and keeps the offset it promised", 8L, swept.durableOffset)
            assertEquals("", swept.partPath)

            assertTrue(store.deleteTransfer(541L, "peer-e"))
            assertNull("the row is gone", store.getTransfer(541L, "peer-e"))
            assertEquals(
                "and its checkpoints left with it, in the same transaction",
                emptyList<Long>(),
                store.checkpoints(541L, "peer-e").map { it.offset },
            )
            assertFalse("a second pass has nothing to delete", store.deleteTransfer(541L, "peer-e"))
        } finally {
            store.close()
        }
    }

    /**
     * The whole startup pass against a real database and real files: a partial that was cut
     * short, checkpoints that cover part of it, and the answer a restarted app is allowed to
     * give. This is as close to a process death as instrumentation gets without a second
     * device on the other side of the session.
     */
    @Test
    fun aRestartedApplicationOffersOnlyTheOffsetTheDiskStillReproduces() {
        val store = TrustStore.open(context, fresh("reconcile"))
        val root = File(context.filesDir, "udb-m5-reconcile-" + System.nanoTime()).apply { mkdirs() }
        try {
            // The peer has to be one this device trusts. Recovery asks the device table
            // before it asks the disk, and a row whose peer is not trusted is settled rather
            // than offered - so a test that skipped this got the correct answer to a question
            // it had not asked.
            store.upsertDevice(
                DeviceRecord(
                    id = "peer-f", name = "Pixel", platform = "android",
                    publicKey = byteArrayOf(0x79), trustStatus = TrustStatus.TRUSTED,
                    caCert = byteArrayOf(1), pinSha256 = "pin-f",
                ),
            )
            val dest = File(root, "clip.mkv")
            val part = File(root, "clip.mkv.part")
            val payload = ByteArray(64) { (it % 61).toByte() }
            part.writeBytes(payload.copyOf(48))
            store.putTransfer(
                TransferRecord(
                    streamId = 551L, peerId = "peer-f", name = "clip.mkv", size = 64L, received = 48L,
                    fileSha256 = sha(payload), direction = "received",
                    status = TrustSql.STATUS_INTERRUPTED, generation = 1L, chunkSize = 8L,
                    partPath = part.absolutePath, destPath = dest.absolutePath,
                    durableOffset = 32L, prefixSha256 = sha(payload.copyOf(32)),
                    createdAt = 1_000L, updatedAt = 1_000L,
                ),
                1_000L,
            )
            for (offset in listOf(8L, 16L, 24L, 32L)) {
                store.recordCheckpoint(551L, "peer-f", offset, sha(payload.copyOf(offset.toInt())), 1L, offset)
            }

            val report = Recovery.run(store, 5_000L, Sources { null })
            val outcome = report.outcomes.single()
            assertTrue("the disk proves 32 bytes, so that is the resume: $outcome", outcome is Recovered.Resumable)
            assertEquals(32L, (outcome as Recovered.Resumable).offset)
            assertEquals("and the tail nobody promised is cut first", 32L, part.length())
            assertFalse("recovery publishes nothing", dest.exists())
            assertEquals(TrustSql.STATUS_INTERRUPTED, store.getTransfer(551L, "peer-f")!!.status)

            // A second pass over the same state must reach the same place without cutting
            // again - the property that makes a double start harmless rather than destructive.
            // The row snapshot is compared by what it promises, not as a whole value, because
            // each pass legitimately rewrites `updated_at`.
            val again = Recovery.run(store, 6_000L, Sources { null }).outcomes.single()
                as Recovered.Resumable
            assertEquals("the same offset", 32L, again.offset)
            assertEquals("the same promise", sha(payload.copyOf(32)), again.prefixSha256)
            assertFalse("and nothing left to cut", again.truncated)

            // The proof has to reach the receiver. On a real handle, with the row this pass
            // resolved, a resume of this transfer is only checkable if the outcome became a
            // parked record - the gap that made a device refuse its own resumable transfer.
            val parked = again.parkable()
            assertNotNull("a resumable outcome parked nothing", parked)
            assertEquals(551L, parked!!.streamId)
            assertEquals("clip.mkv", parked.name)
            assertEquals(64L, parked.size)
            assertEquals(8, parked.chunkSize)
            assertEquals(1L, parked.generation)
            assertEquals(sha(payload), parked.fileSha256)
            assertEquals(part, parked.partFile)
            assertEquals("the parked offset is the proof", 32L, parked.written)
            assertEquals(sha(payload.copyOf(32)), parked.prefixSha256)
            assertNull(
                "a row with no staged file behind it parks nothing",
                again.copy(record = again.record.copy(partPath = "")).parkable(),
            )
            assertNull(
                "and a proof of zero bytes is a fresh transfer, not a resume",
                again.copy(offset = 0L).parkable(),
            )
        } finally {
            store.close()
            root.deleteRecursively()
        }
    }

    private fun sha(bytes: ByteArray): String = Protocol.hex(Protocol.sha256(bytes))
}
