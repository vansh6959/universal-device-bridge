package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Startup recovery and the retention sweep, on the same rules as `udb_net::restore` and
 * tested case for case against the same states: real files on a real disk, rows in a map.
 *
 * The rows sit behind [TransferRows] because `androidx.sqlite` needs a `Context`, which a
 * JVM unit test has none of. That keeps the *decision* - what a restarted app may offer, and
 * what it may delete - testable where it is made. The SQL that carries the same decision is
 * `TrustStoreInstrumentedTest`, and the statements themselves are pinned to Rust's by
 * `MigrationParityTest`.
 */
class RecoveryTest {
    @Before
    fun captureSessionLog() {
        SessionLog.sink = { }
    }


    private val peer = "peer-a"
    private val digests = HashMap<Long, MutableMap<Long, String>>()

    /** Rows in a map, so a test says exactly what a crashed process left in the database. */
    private inner class Rows {
        val map = LinkedHashMap<Long, TransferRecord>()
        var trusted = true
        fun put(record: TransferRecord) {
            map[record.streamId] = record
        }

        fun row(stream: Long) = map.getValue(stream)

        fun store() = object : TransferRows {
            override fun pendingRecovery(limit: Long) =
                map.values.filter { it.status in RECOVERABLE_STATES }
                    .sortedByDescending { it.updatedAt }.take(limit.toInt())

            override fun claimForRecovery(streamId: Long, peerId: String, now: Long): Boolean {
                val record = map[streamId] ?: return false
                if (record.status == STATUS_RECOVERING) {
                    // A claim younger than the stale bound is somebody else's work in
                    // progress; older than it, the recovery that held it died.
                    if (now - record.updatedAt <= RECOVERY_CLAIM_STALE_SECONDS) return false
                } else if (record.status !in CLAIMABLE_STATES) {
                    return false
                }
                map[streamId] = record.copy(status = STATUS_RECOVERING, updatedAt = now)
                return true
            }

            override fun resolveRecovery(
                streamId: Long, peerId: String, from: String, to: String, durableOffset: Long,
                prefixSha256: String, reason: String, now: Long,
            ): Boolean {
                val record = map[streamId] ?: return false
                if (record.status != from) return false
                map[streamId] = record.copy(
                    status = to, durableOffset = durableOffset, prefixSha256 = prefixSha256,
                    reason = reason, updatedAt = now,
                    completedAt = if (to == TrustSql.STATUS_COMPLETED && record.completedAt == 0L) now else record.completedAt,
                )
                return true
            }

            override fun checkpointsOf(streamId: Long, peerId: String) =
                (digests[streamId] ?: emptyMap<Long, String>()).entries
                    .sortedByDescending { it.key }
                    .map { Checkpoint(it.key, it.value, 1L, it.key) }

            override fun peerIsTrusted(peerId: String) = trusted

            override fun sweepCandidates(limit: Long) = map.values
                .filter { it.status in SWEEPABLE_STATES }
                .sortedWith(
                    // Rows that still have bytes to take first, so a bounded pass always
                    // advances instead of re-reading the settled rows at the head.
                    compareBy({ it.partPath.isEmpty() }, { it.updatedAt }, { it.streamId })
                )
                .take(limit.toInt())

            override fun protectedEntries() = map.values.flatMap { record ->
                listOfNotNull(
                    record.destPath.takeIf { it.isNotEmpty() }
                        ?.let { Triple(it, record.streamId, record.peerId) },
                    record.partPath.takeIf {
                        it.isNotEmpty() && record.status in LIVE_PART_STATES
                    }?.let { Triple(it, record.streamId, record.peerId) },
                )
            }

            override fun recordedPaths() =
                map.values.flatMap { listOf(it.destPath, it.partPath) }.filter { it.isNotEmpty() }

            override fun forgetPartial(streamId: Long, peerId: String, partPath: String): Boolean {
                val record = map[streamId] ?: return false
                if (record.partPath != partPath) return false
                map[streamId] = record.copy(partPath = "")
                return true
            }

            override fun deleteTransfer(streamId: Long, peerId: String): Boolean =
                map.remove(streamId) != null
        }
    }

    private val reachable = Sources { null }

    private fun refused(why: String) = Sources { why }

    private fun dir(name: String) = Files.createTempDirectory("udb-m5-$name").toFile().apply { deleteOnExit() }

    /**
     * Make the directory this path sits in exist, and say so when it cannot. A JVM `File`'s
     * parent is a nullable type, and a fixture whose folder was never created would otherwise
     * fail somewhere inside the production code it is supposed to be exercising.
     */
    private fun File.parentExists(): File {
        val parent = parentFile ?: throw IllegalArgumentException("$this is not inside a directory")
        assertTrue("could not create $parent", parent.mkdirs() || parent.isDirectory)
        return this
    }

    private fun sha(bytes: ByteArray) = Protocol.hex(Protocol.sha256(bytes))

    private fun received(root: File, name: String) =
        File(root, "received/$name") to File(root, "received/$name.part")

    /**
     * A received transfer that stopped: `fileLen` bytes on disk, promises at `offsets`, and
     * the row claiming it got to `durable`. That is the whole disagreement recovery settles.
     */
    private fun staged(
        stream: Long, root: File, name: String, payload: ByteArray, durable: Long,
        fileLen: Int, offsets: List<Long>, status: String = TrustSql.STATUS_INTERRUPTED,
        at: Long = 1000L,
    ): Pair<File, File> {
        val (dest, part) = received(root, name)
        part.parentExists()
        part.writeBytes(payload.copyOf(fileLen))
        digests[stream] = offsets.associateWith { sha(payload.copyOf(it.toInt())) }.toMutableMap()
        return dest to part
    }

    private fun receivedRow(
        stream: Long, root: File, name: String, payload: ByteArray, durable: Long,
        status: String = TrustSql.STATUS_INTERRUPTED, at: Long = 1000L,
    ): TransferRecord {
        val (dest, part) = received(root, name)
        return TransferRecord(
            streamId = stream, peerId = peer, name = name, size = payload.size.toLong(),
            received = 48L, fileSha256 = sha(payload), direction = "received", status = status,
            generation = 1L, chunkSize = 8L, partPath = part.absolutePath,
            destPath = dest.absolutePath, durableOffset = durable,
            prefixSha256 = sha(payload.copyOf(durable.toInt())),
            createdAt = at, updatedAt = at,
        )
    }

    private fun sweptRow(
        stream: Long, root: File, name: String, status: String, part: File?, at: Long = 1000L,
    ): TransferRecord {
        val (dest, _) = received(root, name)
        return TransferRecord(
            streamId = stream, peerId = peer, name = name, size = 64L, received = 8L,
            fileSha256 = sha(ByteArray(64) { 7 }), direction = "received", status = status,
            generation = 1L, chunkSize = 8L, partPath = part?.absolutePath ?: "",
            destPath = part?.let { File(it.parentFile, it.name.removeSuffix(".part")).absolutePath }
                ?: dest.absolutePath,
            durableOffset = 32L, prefixSha256 = sha(ByteArray(32) { 7 }),
            createdAt = at, updatedAt = at,
        )
    }

    private fun resumable(verdict: Recovered, stream: Long, at: Long, prefix: String, cut: Boolean) {
        assertTrue("expected a resume for $stream, got $verdict", verdict is Recovered.Resumable)
        val r = verdict as Recovered.Resumable
        assertEquals(stream, r.record.streamId)
        assertEquals("the resume offset is the promise, not the file", at, r.offset)
        assertEquals(prefix, r.prefixSha256)
        assertEquals(cut, r.truncated)
    }

    // ---------------------------------------------------------------- recovery

    @Test
    fun startupOffersAResumeOnlyForBytesTheDiskStillProves() {
        val root = dir("prove")
        val payload = ByteArray(64) { (it % 61).toByte() }
        val rows = Rows()
        staged(11, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(11, root, "clip.mkv", payload, 32L))

        val report = Recovery.run(rows.store(), 5000L, reachable)
        resumable(report.outcomes[0], 11L, 32L, sha(payload.copyOf(32)), true)
        assertEquals(TrustSql.STATUS_INTERRUPTED, rows.row(11).status)
        assertEquals(32L, rows.row(11).durableOffset)
        assertEquals("the tail that was never promised is cut first", 32L,
            received(root, "clip.mkv").second.length())
        assertFalse("and recovery publishes nothing", received(root, "clip.mkv").first.exists())
    }

    @Test
    fun aProvenResumeReachesTheReceiverAsAParkedRecord() {
        val root = dir("park")
        val payload = ByteArray(64) { (it % 17).toByte() }
        val rows = Rows()
        staged(21, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(21, root, "clip.mkv", payload, 32L))

        val outcome = Recovery.run(rows.store(), 5000L, reachable).outcomes[0]
        val parked = (outcome as Recovered.Resumable).parkable()
        assertNotNull(
            "recovery proved 32 bytes, and the receiver then said it had no paused transfer " +
                "to resume - the proof never reached it",
            parked,
        )
        assertEquals(21L, parked!!.streamId)
        assertEquals("clip.mkv", parked.name)
        assertEquals(64L, parked.size)
        assertEquals(sha(payload), parked.fileSha256)
        assertEquals(8, parked.chunkSize)
        assertEquals(1L, parked.generation)
        assertEquals(File(rows.row(21).partPath), parked.partFile)
        assertEquals("the offset is what recovery proved, not a number off the wire", 32L, parked.written)
        assertEquals(sha(payload.copyOf(32)), parked.prefixSha256)

        // With the proof in hand, this transfer's resume is a claim this device can check.
        val receiver = TransferReceiver(root)
        val offer = TransferOffer(21L, "clip.mkv", 64L, 8, sha(payload), 40L)
        assertNull(
            "a resume of the transfer this device just proved was refused: " +
                receiver.check(offer, parked),
            receiver.check(offer, parked),
        )
        assertNotNull(
            "and with nothing parked behind it the same offer is still an unknown one",
            receiver.check(offer, null),
        )
    }

    @Test
    fun aProofWithNoPartialOrNoBytesBehindItParksNothing() {
        val root = dir("nopark")
        val payload = ByteArray(64) { 3 }
        val row = receivedRow(22, root, "clip.mkv", payload, 32L)
        val prefix = sha(payload.copyOf(32))
        assertNull(
            "a staged file with no path is a row, not bytes anybody can append to",
            Recovered.Resumable(row.copy(partPath = ""), 32L, prefix, false).parkable(),
        )
        assertNull(
            "zero proven bytes is a fresh transfer, not a resume of one",
            Recovered.Resumable(row, 0L, prefix, false).parkable(),
        )
    }

    @Test
    fun aSecondPassResolvesToTheSamePlaceAndCutsNothingTwice() {
        val root = dir("twice")
        val payload = ByteArray(64) { 9 }
        val rows = Rows()
        staged(12, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(12, root, "clip.mkv", payload, 32L))

        val first = Recovery.run(rows.store(), 5000L, reachable).outcomes
        val bytes = received(root, "clip.mkv").second.readBytes()
        val second = Recovery.run(rows.store(), 6000L, reachable).outcomes
        val opened = first.single() as Recovered.Resumable
        val again = second.single() as Recovered.Resumable
        assertEquals(opened.record.streamId, again.record.streamId)
        assertEquals("the second pass resolves to a different place", opened.offset, again.offset)
        assertEquals("and promises something else", opened.prefixSha256, again.prefixSha256)
        assertEquals("the cut is a one-time act", true, opened.truncated)
        assertEquals("and a second pass finds nothing left to cut", false, again.truncated)
        assertArrayEquals(bytes, received(root, "clip.mkv").second.readBytes())
    }

    @Test
    fun aRowAnotherRecoveryIsHoldingIsLeftAlone() {
        val root = dir("single")
        val payload = ByteArray(64) { 3 }
        val rows = Rows()
        staged(13, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(13, root, "clip.mkv", payload, 32L)
            .copy(status = STATUS_RECOVERING, updatedAt = 4999L))

        assertEquals(listOf(Recovered.Skipped(13L, peer)), Recovery.run(rows.store(), 5000L, reachable).outcomes)
        assertEquals("a fresh claim belongs to work still in progress", 4999L, rows.row(13).updatedAt)
        assertEquals("its bytes are nobody else's to touch", 48L, received(root, "clip.mkv").second.length())
    }

    @Test
    fun aClaimFromARecoveryThatDiedHalfwayIsTakenUpAgain() {
        val root = dir("stale")
        val payload = ByteArray(64) { 5 }
        val rows = Rows()
        staged(14, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(14, root, "clip.mkv", payload, 32L)
            .copy(status = STATUS_RECOVERING, updatedAt = 1500L))

        val report = Recovery.run(rows.store(), 1500L + RECOVERY_CLAIM_STALE_SECONDS + 1L, reachable)
        resumable(report.outcomes[0], 14L, 32L, sha(payload.copyOf(32)), true)
        assertEquals(TrustSql.STATUS_INTERRUPTED, rows.row(14).status)
    }

    @Test
    fun aRowWhosePeerIsNoLongerTrustedIsNeverOfferedAResume() {
        val root = dir("revoked")
        val payload = ByteArray(64) { 6 }
        val rows = Rows()
        rows.trusted = false
        staged(15, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(15, root, "clip.mkv", payload, 32L))

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("trust"))
        assertTrue("the bytes are not the problem, so nothing is destroyed for it",
            received(root, "clip.mkv").second.exists())
    }

    @Test
    fun aPartShorterThanEveryPromiseAsksForANewTransfer() {
        val root = dir("short")
        val payload = ByteArray(64) { 8 }
        val rows = Rows()
        staged(16, root, "clip.mkv", payload, 32L, 20, listOf(24L, 32L))
        rows.put(receivedRow(16, root, "clip.mkv", payload, 32L))

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("shorter"))
        assertFalse("bytes no checkpoint vouches for are not kept to trust",
            received(root, "clip.mkv").second.exists())
        assertEquals(
            "and a transfer that never delivered is not stamped with a completion time",
            0L, rows.row(16).completedAt,
        )
    }

    @Test
    fun aMissingPartIsReportedRatherThanResumedFromANumber() {
        val root = dir("gone")
        val payload = ByteArray(64) { 4 }
        val rows = Rows()
        // The folder is there and the staged file inside it is not: that is the difference
        // between "this app was interrupted" and "this row points somewhere that never existed".
        File(root, "received").mkdirs()
        rows.put(receivedRow(17, root, "clip.mkv", payload, 32L))

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("staged"))
        assertEquals("no stale number survives in the row", 0L, rows.row(17).durableOffset)
    }

    @Test
    fun aChangedSourceIsRefusedWithTheReasonAUserCanActOn() {
        val root = dir("source")
        val payload = ByteArray(64) { 2 }
        val rows = Rows()
        rows.put(
            receivedRow(19, root, "clip.mkv", payload, 32L).copy(
                direction = "sent", destPath = "content://doc/clip.mkv",
                sourceRef = "/docs/clip.mkv", sourceIdentity = "{\"size\":64}", partPath = "",
            ),
        )

        val settled = Recovery.run(rows.store(), 5000L, refused("the source file changed")).outcomes[0]
            as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertEquals("the reason is shown as the platform wrote it", "the source file changed", settled.reason)
    }

    @Test
    fun aSourceThatStillMatchesIsOfferedAtTheHintThisSideLeft() {
        val root = dir("source-ok")
        val payload = ByteArray(64) { 2 }
        val rows = Rows()
        // The row a killed sender really leaves: its write-position hint in `received`, no
        // staged file, and nothing at all claimed as durable.
        rows.put(
            receivedRow(20, root, "clip.mkv", payload, 0L)
                .copy(direction = "sent", partPath = "", received = 32L, prefixSha256 = "")
        )

        // The offer is the hint, and it carries no prefix proof - a sender has no disk to have
        // re-hashed. The receiver's own answer is what a resumed send will start from.
        resumable(Recovery.run(rows.store(), 5000L, reachable).outcomes[0], 20L, 32L, "", false)
        assertEquals(
            "offering a hint is not recording it as durability",
            0L,
            rows.row(20L).durableOffset,
        )
    }

    @Test
    fun anEditedRowCannotPointRecoveryAtAnotherDirectory() {
        val root = dir("traversal")
        val payload = ByteArray(64) { 1 }
        val outside = File(root, "other/someone-elses.mkv.part").apply {
            parentExists(); writeBytes(payload)
        }
        val rows = Rows()
        staged(22, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(22, root, "clip.mkv", payload, 32L).copy(partPath = outside.absolutePath))

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("staged file"))
        assertArrayEquals("the file it tried to name is left exactly where it was", payload, outside.readBytes())
    }

    @Test
    fun aDestinationFolderThatNoLongerExistsIsReportedNotRecreated() {
        val root = dir("nodir")
        val payload = ByteArray(64) { 7 }
        val moved = File(root, "moved-away").apply { mkdirs() }
        val rows = Rows()
        staged(23, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(
            receivedRow(23, root, "clip.mkv", payload, 32L).copy(
                destPath = File(moved, "clip.mkv").absolutePath,
                partPath = File(moved, "clip.mkv.part").apply { writeBytes(payload) }.absolutePath,
            ),
        )
        moved.deleteRecursively()

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("folder"))
        assertFalse("recovery reports a missing folder, it does not build one", moved.exists())
    }

    @Test
    fun aRowLeftReceivingByAKilledProcessIsReconciledLikeAnyOther() {
        // The process was killed with bytes in flight, so the last thing this row said was
        // `receiving`. That is the state a restart most often finds on Android, where the
        // system can end the process at any moment.
        val root = dir("left-receiving")
        val payload = ByteArray(64) { 9 }
        val rows = Rows()
        staged(31, root, "clip.mkv", payload, 32L, 48, listOf(8L, 16L, 24L, 32L))
        rows.put(receivedRow(31, root, "clip.mkv", payload, 32L).copy(status = TrustSql.STATUS_RECEIVING))

        val report = Recovery.run(rows.store(), 5000L, reachable)
        resumable(report.outcomes[0], 31L, 32L, sha(payload.copyOf(32)), true)
        assertEquals("the walk ends where the disk still agrees", 32L, received(root, "clip.mkv").second.length())
        assertEquals(TrustSql.STATUS_INTERRUPTED, rows.row(31).status)
    }

    @Test
    fun aPartialBelongingToALiveReceiveIsNeverSwept() {
        val root = dir("live-part")
        val rows = Rows()
        val part = File(root, "received/clip.mkv.part")
            .also { it.parentExists(); it.writeBytes(ByteArray(16)) }
        rows.put(sweptRow(70, root, "clip.mkv", TrustSql.STATUS_RECEIVING, part))
        rows.put(sweptRow(71, root, "clip.mkv", TrustSql.STATUS_CANCELLED, part))

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
        assertEquals("and the refusal is said out loud", 1, sweep.refused.size)
        assertTrue("a transfer in flight still has its bytes", part.exists())
    }

    // ---------------------------------------------------------------- completing

    private fun completing(
        stream: Long, root: File, name: String, payload: ByteArray, rows: Rows,
        part: ByteArray?, dest: ByteArray?,
    ) {
        val (destFile, partFile) = received(root, name)
        destFile.parentExists()
        if (part != null) partFile.writeBytes(part) else partFile.delete()
        if (dest != null) destFile.writeBytes(dest) else destFile.delete()
        digests[stream] = mutableMapOf(payload.size.toLong() to sha(payload))
        rows.put(
            receivedRow(stream, root, name, payload, payload.size.toLong(), STATUS_COMPLETING).copy(
                partPath = partFile.absolutePath,
                prefixSha256 = sha(payload),
            ),
        )
    }

    @Test
    fun aRowLeftCompletingIsRepublishedFromTheBytesItProved() {
        val root = dir("republish")
        val payload = ByteArray(64) { 3 }
        val rows = Rows()
        completing(24, root, "clip.mkv", payload, rows, part = payload, dest = null)

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(TrustSql.STATUS_COMPLETED, settled.status)
        val (dest, part) = received(root, "clip.mkv")
        assertArrayEquals(payload, dest.readBytes())
        assertFalse("the staged name is gone, so nothing looks half-finished", part.exists())
        assertEquals("a completion is stamped once", 5000L, rows.row(24).completedAt)
    }

    @Test
    fun aPublishedFileIsNeverMistakenForAnIncompleteTransfer() {
        val root = dir("published")
        val payload = ByteArray(64) { 4 }
        val rows = Rows()
        completing(25, root, "clip.mkv", payload, rows, part = null, dest = payload)

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(TrustSql.STATUS_COMPLETED, settled.status)
        assertArrayEquals("the file is not rewritten to say so", payload, received(root, "clip.mkv").first.readBytes())
        assertTrue("a third pass has nothing left to do",
            Recovery.run(rows.store(), 6000L, reachable).outcomes.isEmpty())
    }

    @Test
    fun aDestinationThatBelongsToSomebodyElseIsLeftExactlyAsItIs() {
        val root = dir("foreign")
        val payload = ByteArray(64) { 5 }
        val rows = Rows()
        completing(26, root, "clip.mkv", payload, rows, part = payload, dest = ByteArray(64) { 9 })

        val settled = Recovery.run(rows.store(), 5000L, reachable).outcomes[0] as Recovered.Settled
        assertEquals(STATUS_RECOVERY_REQUIRED, settled.status)
        assertTrue(settled.reason, settled.reason.contains("name"))
        val (dest, part) = received(root, "clip.mkv")
        assertArrayEquals("somebody else's file is untouched", ByteArray(64) { 9 }, dest.readBytes())
        assertTrue("and the partial this row owns stays for a person to decide about", part.exists())
    }

    @Test
    fun aCompletingRowWhosePartIsShortFallsBackToTheResumeTheDiskProves() {
        val root = dir("short-completing")
        val payload = ByteArray(64) { 6 }
        val rows = Rows()
        completing(27, root, "clip.mkv", payload, rows, part = payload.copyOf(48), dest = null)
        digests[27L] = mutableMapOf(32L to sha(payload.copyOf(32)))

        val report = Recovery.run(rows.store(), 5000L, reachable)
        resumable(report.outcomes[0], 27L, 32L, sha(payload.copyOf(32)), true)
        assertFalse("nothing was published", received(root, "clip.mkv").first.exists())
    }

    @Test
    fun completedRowsAreHistoryAndNeverOfferedForRecovery() {
        val root = dir("history-only")
        val payload = ByteArray(64) { 1 }
        val rows = Rows()
        val (dest, _) = received(root, "done.mkv").also { it.first.parentExists() }
        dest.writeBytes(payload)
        rows.put(receivedRow(29, root, "done.mkv", payload, 64L, TrustSql.STATUS_COMPLETED)
            .copy(partPath = "", completedAt = 1500L))

        assertTrue("a completed row is read, not re-decided",
            Recovery.run(rows.store(), 5000L, reachable).outcomes.isEmpty())
        assertTrue("recovery never touches a published file", dest.exists())
    }

    // ---------------------------------------------------------------- the sweep

    @Test
    fun aCancelledOrFailedRowsPartialIsRemovedAndSaidOutLoud() {
        val root = dir("cancelled")
        val rows = Rows()
        val a = File(root, "received/gone.bin.part").also { it.parentExists(); it.writeBytes(ByteArray(16)) }
        val b = File(root, "received/broke.bin.part").also { it.writeBytes(ByteArray(16)) }
        rows.put(sweptRow(40, root, "gone.bin", TrustSql.STATUS_CANCELLED, a))
        rows.put(sweptRow(41, root, "broke.bin", TrustSql.STATUS_FAILED, b))

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertFalse(a.exists()); assertFalse(b.exists())
        assertEquals(2, sweep.deleted.size)
        assertTrue(sweep.deleted.values.joinToString(), sweep.deleted.values.all {
            it.contains("cancelled") || it.contains("failed")
        })
    }

    @Test
    fun aPartialADeliberateResumeStillNeedsIsNeverSwept() {
        val root = dir("keep")
        val rows = Rows()
        val held = listOf(
            42L to ("held.bin" to TrustSql.STATUS_PAUSED),
            43L to ("cut.bin" to TrustSql.STATUS_INTERRUPTED),
            44L to ("busy.bin" to STATUS_RECOVERING),
        ).map { (stream, pair) ->
            val part = File(root, "received/${pair.first}.part")
                .also { it.parentExists(); it.writeBytes(ByteArray(16)) }
            rows.put(sweptRow(stream, root, pair.first, pair.second, part))
            part
        }

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        for (part in held) assertTrue("${part.name} is a live transfer's bytes", part.exists())
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
    }

    @Test
    fun aRecoverableRowOlderThanTheWindowAsksForANewTransferAndItsBytesGo() {
        val root = dir("aged")
        val rows = Rows()
        val part = File(root, "received/stale.bin.part")
            .also { it.parentExists(); it.writeBytes(ByteArray(16)) }
        rows.put(sweptRow(45, root, "stale.bin", TrustSql.STATUS_INTERRUPTED, part, at = 1000L))
        val month = 30L * 24 * 60 * 60

        val before = Recovery.sweep(rows.store(), emptyList(), month / 2, Retention())
        assertTrue("nothing happens before the window closes", before.deleted.isEmpty() && part.exists())

        val after = Recovery.sweep(rows.store(), emptyList(), month * 2, Retention())
        assertFalse("the window closed, so the partial goes with it", part.exists())
        assertEquals(listOf(45L), after.expired)
        assertEquals(STATUS_RECOVERY_REQUIRED, rows.row(45).status)
        assertTrue(rows.row(45).reason, rows.row(45).reason.contains("30 days"))
    }

    @Test
    fun aPublishedFileSurvivesWheneverItsHistoryRowIsPruned() {
        val root = dir("published")
        val rows = Rows()
        val dest = File(root, "received/keep.bin").also {
            it.parentExists(); it.writeBytes(ByteArray(64))
        }
        rows.put(sweptRow(46, root, "keep.bin", TrustSql.STATUS_COMPLETED, null, at = 1000L)
            .copy(destPath = dest.absolutePath, completedAt = 1000L))

        val sweep = Recovery.sweep(rows.store(), emptyList(), 365L * 24 * 60 * 60, Retention())
        assertEquals(listOf(46L), sweep.pruned)
        assertTrue("the file never ages out; deleting it is not this sweep's to do", dest.exists())
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
        assertFalse("the row is gone, not rewritten", rows.map.containsKey(46L))
    }

    @Test
    fun anOrphanPartIsLoggedWhileYoungAndRemovedOnceItIsOld() {
        val root = dir("orphan")
        val staging = File(root, "received").apply { mkdirs() }
        val orphan = File(staging, "no-row-here.bin.part")
            .apply {
                writeBytes("half a file".toByteArray())
                // The sweep compares against a test clock, so the file has to be older than
                // that clock says it is, not than the wall clock.
                setLastModified(1_000L * 1_000L)
            }
        val rows = Rows()

        val first = Recovery.sweep(rows.store(), listOf(staging), 100_000L, Retention())
        assertTrue("a name ending in `.part` is not a reason to delete", orphan.exists())
        assertEquals("but it is a reason to say something", listOf(orphan), first.orphans)

        val week = 7L * 24 * 60 * 60
        val later = Recovery.sweep(rows.store(), listOf(staging), week * 2, Retention())
        assertFalse("older than the window, and belonging to no row: it goes", orphan.exists())
        assertTrue(later.deleted.keys.toString(), later.deleted.keys.contains(orphan))
    }

    @Test
    fun nothingOutsideAStagingRootIsTouchedAtAll() {
        val root = dir("noroot")
        val elsewhere = File(root, "documents/somebody.bin.part")
            .apply { parentExists(); writeBytes("not yours".toByteArray()) }

        val sweep = Recovery.sweep(Rows().store(), emptyList(), 100_000L, Retention())
        assertTrue("$sweep", sweep.deleted.isEmpty() && sweep.orphans.isEmpty())
        assertTrue(elsewhere.exists())
    }

    @Test
    fun aRowPointingItsPartialAtAnotherDirectoryIsRefusedNotDeleted() {
        val root = dir("refuse")
        val outside = File(root, "somewhere-else/clip.mkv.part")
            .apply { parentExists(); writeBytes("someone elses bytes".toByteArray()) }
        val rows = Rows()
        val own = File(root, "received/clip.mkv.part")
            .also { it.parentExists(); it.writeBytes("ours".toByteArray()) }
        rows.put(sweptRow(47, root, "clip.mkv", TrustSql.STATUS_CANCELLED, own).copy(partPath = outside.absolutePath))

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
        assertEquals("and the refusal is a logged fact", 1, sweep.refused.size)
        assertTrue(outside.exists())
    }

    @Test
    fun aPartialThatAnotherRowCallsItsDestinationIsLeftAlone() {
        val root = dir("collide")
        val published = File(root, "received/clip.mkv.part").also { it.parentExists() }
        val rows = Rows()
        rows.put(sweptRow(49, root, "clip.mkv", TrustSql.STATUS_CANCELLED, published))
        rows.put(sweptRow(48, root, "clip.mkv.part", TrustSql.STATUS_COMPLETED, null)
            .copy(destPath = published.absolutePath, partPath = ""))
        published.writeBytes("a delivered file".toByteArray())

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
        assertEquals("a delivered file", published.readText())
        assertEquals(sweep.refused.toString(), 1, sweep.refused.size)
    }

    @Test
    fun theSweepTwiceDeletesNothingTwice() {
        val root = dir("twice")
        val rows = Rows()
        for ((stream, name) in listOf(50L to "a.bin", 51L to "b.bin")) {
            val part = File(root, "received/$name.part").also { it.parentExists(); it.writeBytes(ByteArray(8)) }
            rows.put(sweptRow(stream, root, name, TrustSql.STATUS_CANCELLED, part))
        }
        val first = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        val second = Recovery.sweep(rows.store(), emptyList(), 100_001L, Retention())
        assertEquals(2, first.deleted.size)
        assertTrue(second.deleted.toString(), second.deleted.isEmpty())
        assertTrue("$second", second.failed.isEmpty() && second.refused.isEmpty())
    }

    @Test
    fun aDeleteThatCannotHappenIsReportedAndTheRowIsLeftForTheNextPass() {
        val root = dir("failure")
        val rows = Rows()
        val part = File(root, "received/stuck.bin.part").apply { parentExists() }
        rows.put(sweptRow(52, root, "stuck.bin", TrustSql.STATUS_CANCELLED, part))
        assertTrue("a directory where a file was expected", part.mkdir())
        // Not empty: an empty directory is deletable on Windows, and this test is about the
        // delete that cannot happen.
        File(part, "inside.bin").writeBytes(ByteArray(4))

        val sweep = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertEquals(sweep.toString(), 1, sweep.failed.size)
        assertTrue(sweep.deleted.toString(), sweep.deleted.isEmpty())
        assertEquals("a row whose bytes could not be taken is not rewritten as if they had been",
            TrustSql.STATUS_CANCELLED, rows.row(52).status)
    }

    @Test
    fun aSweepPassIsBoundedSoStartupNeverWaitsOnABigDelete() {
        val root = dir("batch")
        val rows = Rows()
        val staging = File(root, "received").apply { mkdirs() }
        for (n in 0 until (2 * Retention().batch).toInt()) {
            val stream = 60L + n
            val part = File(staging, "f$stream.bin.part").apply { writeBytes(ByteArray(8)) }
            rows.put(sweptRow(stream, root, "f$stream.bin", TrustSql.STATUS_CANCELLED, part))
        }
        val first = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertEquals("one pass does one batch, however much is waiting",
            Retention().batch, first.deleted.size.toLong())
        val second = Recovery.sweep(rows.store(), emptyList(), 100_000L, Retention())
        assertEquals("and the next makes progress instead of re-reading the same rows",
            Retention().batch, second.deleted.size.toLong())
    }

    @Test
    fun retentionDefaultsAreTheDocumentedOnesOnBothPlatforms() {
        val policy = Retention()
        assertEquals(30L * 24 * 60 * 60, policy.historySeconds)
        assertEquals(7L * 24 * 60 * 60, policy.discardableSeconds)
        assertEquals(30L * 24 * 60 * 60, policy.recoverableSeconds)
        assertEquals(7L * 24 * 60 * 60, policy.orphanSeconds)
        assertEquals(50L, policy.batch)
    }

    // ---------------------------------------------------------------- assertions

    private fun assertArrayEquals(message: String, expected: ByteArray, actual: ByteArray) =
        assertTrue("$message: ${expected.size} vs ${actual.size} bytes", expected.contentEquals(actual))

    private fun assertArrayEquals(expected: ByteArray, actual: ByteArray) =
        assertArrayEquals("bytes differ", expected, actual)
}
