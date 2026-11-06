package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

/**
 * The restarted sender, Android half of `crates/udb-net/tests/sender_restart.rs`.
 *
 * A send is the one recovery case with no disk of ours to consult: the bytes are on the peer,
 * and the only number this side holds is the write-position hint it left itself. These runs go
 * through [TransferJournal] exactly as the application does - `sending()` when the transfer
 * starts, `stage()` at its edges - and then ask [Recovery] what a restarted app may offer, in
 * what state the row is left, and what a second death does to it.
 *
 * The source is a real file on a real disk, read back through the production [Documents]
 * validator; only the `ContentResolver` behind it is a port, because a JVM test has none.
 */
class SenderRestartTest {
    @Before
    fun captureSessionLog() {
        SessionLog.sink = { }
    }

    private val peer = "peer-a"

    /** Rows in a map, so a test says exactly what a killed process left in the database. */
    private inner class Rows : TransferRows {
        val map = LinkedHashMap<Long, TransferRecord>()
        var trusted = true

        override fun pendingRecovery(limit: Long) =
            map.values.filter { it.status in RECOVERABLE_STATES }
                .sortedByDescending { it.updatedAt }.take(limit.toInt())

        override fun claimForRecovery(streamId: Long, peerId: String, now: Long): Boolean {
            val record = map[streamId] ?: return false
            if (record.status == STATUS_RECOVERING) {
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
            )
            return true
        }

        override fun checkpointsOf(streamId: Long, peerId: String) = emptyList<Checkpoint>()
        override fun peerIsTrusted(peerId: String) = trusted
        override fun sweepCandidates(limit: Long) = emptyList<TransferRecord>()
        override fun protectedEntries() = emptyList<Triple<String, Long, String>>()
        override fun recordedPaths() = emptyList<String>()
        override fun forgetPartial(streamId: Long, peerId: String, partPath: String) = false
        override fun deleteTransfer(streamId: Long, peerId: String) = map.remove(streamId) != null

        /** The same ratchet the pinned SQL runs, so a pass cannot lower a recorded number. */
        fun put(record: TransferRecord, now: Long) {
            val existing = map[record.streamId]
            map[record.streamId] = record.copy(
                durableOffset = maxOf(record.durableOffset, existing?.durableOffset ?: 0L),
                generation = maxOf(record.generation, existing?.generation ?: 0L),
                createdAt = existing?.createdAt ?: record.createdAt,
                updatedAt = now,
            )
        }
    }

    /** The rows behind both the journal and the recovery pass, as one store. */
    private inner class Store2(val rows: Rows) : JournalRows {
        override fun getTransfer(streamId: Long, peerId: String) =
            rows.map[streamId]?.takeIf { it.peerId == peerId }

        override fun putTransfer(record: TransferRecord, now: Long) = rows.put(record, now)

        override fun recordCheckpoint(
            streamId: Long, peerId: String, offset: Long, prefixSha256: String, generation: Long, now: Long,
        ) = Unit

        override fun transfersPage(limit: Long, offset: Long) = rows.map.values.toList()
    }

    private fun sha(bytes: ByteArray) = Protocol.hex(Protocol.sha256(bytes))

    private fun payload() = ByteArray(64) { 5 }

    private fun dir(name: String) = Files.createTempDirectory("udb-restart-$name").toFile().apply { deleteOnExit() }

    /**
     * A document that really is a file: the production [Documents] rules, answered from bytes
     * on disk, so a "changed source" in these tests is a file that was rewritten and not a
     * boolean a test set.
     */
    private inner class FileDocuments : DocumentAccess {
        var granted = true
        override fun isGranted(uri: String) = granted
        override fun sizeOf(uri: String): Long? = file(uri)?.takeIf { it.isFile }?.length()
        override fun digestOf(uri: String): String? = file(uri)?.takeIf { it.isFile }?.inputStream()
            ?.use { input ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(1 shl 16)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                }
                Protocol.hex(digest.digest())
            }

        private fun file(uri: String) = File(uri.removePrefix("file://"))
    }

    private val root = dir("root")
    private val access = FileDocuments()
    private val sources = Documents(access)

    /** The URI form these rows carry; [FileDocuments] resolves it back to a real file. */
    private fun uriOf(path: File) = "file://${path.absolutePath}"

    private fun sourceFile(name: String, bytes: ByteArray): File =
        File(root, name).apply { writeBytes(bytes) }

    /** The row a killed sender leaves, written the way the application writes it. */
    private fun killedSend(journal: TransferJournal, stream: Long, source: File, framed: Long) {
        journal.sending(
            Sent(
                peerId = peer,
                streamId = stream,
                name = source.name,
                size = 64L,
                chunkSize = 8L,
                fileSha256 = sha(payload()),
                sourceRef = uriOf(source),
                destPath = "",
                proven = 0L,
                generation = 0L,
            ),
        )
        assertTrue(journal.stage(stream, peer, "interrupted", framed, 1L, "the session went away"))
    }

    /** The re-announcement a Resume makes: the same stream, offering the recovered hint. */
    private fun reannounce(journal: TransferJournal, stream: Long, source: File, hint: Long) {
        journal.sending(
            Sent(
                peerId = peer,
                streamId = stream,
                name = source.name,
                size = 64L,
                chunkSize = 8L,
                fileSha256 = sha(payload()),
                sourceRef = uriOf(source),
                destPath = "",
                proven = hint,
                generation = 1L,
            ),
        )
    }

    private fun resumable(report: Report, stream: Long): Recovered.Resumable {
        val found = report.outcomes.firstOrNull {
            it is Recovered.Resumable && it.record.streamId == stream
        }
        assertNotNull("stream $stream was not offered a resume, got ${report.outcomes}", found)
        return found as Recovered.Resumable
    }

    private fun settled(report: Report, stream: Long): Pair<String, String> {
        val found = report.outcomes.firstOrNull {
            it is Recovered.Settled && it.streamId == stream
        }
        assertNotNull("stream $stream was not settled, got ${report.outcomes}", found)
        return (found as Recovered.Settled).let { it.status to it.reason }
    }

    @Test
    fun aSendDiesWithAHintAndNoProofYetARestartStillOffersIt() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("restart-me.bin", payload())
        killedSend(journal, 700, source, 16L)

        val before = rows.map.getValue(700L)
        assertEquals("the hint survived the death", 16L, before.received)
        assertEquals("and nothing in the row claims durability", 0L, before.durableOffset)

        val offer = resumable(Recovery.run(rows, 5000L, sources), 700L)
        assertEquals("the offer is the hint, offered as a hint", 16L, offer.offset)

        // The offer has to be enough to re-run the send: the stream id the peer knows the file
        // by, the document to reopen, and the digest that was announced.
        val parked = offer.parkableSend()
        assertNotNull("a restart that found a valid source and a hint can offer that hint", parked)
        parked!!
        assertEquals(700L, parked.streamId)
        assertEquals(peer, parked.peerId)
        assertEquals(uriOf(source), parked.sourceRef)
        assertEquals("restart-me.bin", parked.name)
        assertEquals(64L, parked.size)
        assertEquals(8L, parked.chunkSize)
        assertEquals(sha(payload()), parked.fileSha256)
        assertEquals("the offer carries the hint and calls it a hint", 16L, parked.hint)
        assertEquals(1L, parked.generation)

        // Offering a hint is not promoting it.
        assertEquals(
            "a restart that offers a hint must not record it as durable progress",
            0L,
            rows.map.getValue(700L).durableOffset,
        )
    }

    @Test
    fun aSecondDeathAfterARestartedResumeIsOfferedAgainAtTheNewestHint() {
        // Send, death, restart, resume, death again. The resume re-announces from the recovered
        // hint, so a hint written once must not harden into a proof by being recorded twice.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("twice.bin", payload())
        killedSend(journal, 701, source, 16L)

        val first = resumable(Recovery.run(rows, 5000L, sources), 701L)
        reannounce(journal, 701, source, first.offset)
        journal.stage(701, peer, "interrupted", 24L, 1L, "gone again")

        assertEquals("the hint moved with the second attempt", 24L, rows.map.getValue(701L).received)
        assertEquals("the proof did not", 0L, rows.map.getValue(701L).durableOffset)
        assertEquals(
            "and the next restart offers the newest hint",
            24L,
            resumable(Recovery.run(rows, 6000L, sources), 701L).offset,
        )
    }

    @Test
    fun aSendThatNeverFramedAByteIsSettledRatherThanLeftInterrupted() {
        // Zero bytes framed is not a resume, it is a fresh transfer. A row left `interrupted`
        // with nothing behind it is re-offered at every startup for ever.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("never-started.bin", payload())
        killedSend(journal, 702, source, 0L)

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 702L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("start over"))
        assertEquals("and the row itself says so", STATUS_RECOVERY_REQUIRED, rows.map.getValue(702L).status)
        assertTrue(
            "a settled row is not examined again by the next startup",
            Recovery.run(rows, 6000L, sources).outcomes.isEmpty(),
        )
    }

    @Test
    fun aReplacedSourceOfTheSameLengthRefusesTheOffer() {
        // The digest, not the length, is what revalidates a source - exactly what a size-only
        // check waves through and a resume would then deliver against a stale digest.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("swapped.bin", payload())
        killedSend(journal, 703, source, 16L)
        source.writeBytes(ByteArray(64) { 9 })

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 703L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("changed"))
    }

    @Test
    fun aRefusedSendWhoseSourceComesBackIsOfferedAtTheHintItNeverLost() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("came-back.bin", payload())
        killedSend(journal, 704, source, 16L)
        source.writeBytes(ByteArray(64) { 9 })
        settled(Recovery.run(rows, 5000L, sources), 704L)

        source.writeBytes(payload())
        reannounce(journal, 704, source, 16L)
        journal.stage(704, peer, "interrupted", 16L, 1L, "stopped again")
        assertEquals(
            "a refusal burns no bytes: the hint is exactly where it was",
            16L,
            resumable(Recovery.run(rows, 6000L, sources), 704L).offset,
        )
    }

    @Test
    fun aSourceThatVanishedLosesTheOfferAndSaysWhichFileToFind() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("deleted.bin", payload())
        killedSend(journal, 705, source, 16L)
        assertTrue(source.delete())

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 705L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("deleted.bin"))
        assertEquals("a hint whose source is gone proves nothing", 0L, rows.map.getValue(705L).durableOffset)
    }

    @Test
    fun aDocumentPermissionThatIsGoneLosesTheOfferBeforeAnythingIsRead() {
        // The Android-only shape of a vanished source: the file may be perfectly intact while
        // the grant this transfer was started under is not. Asked before anything is opened.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("ungranted.bin", payload())
        killedSend(journal, 706, source, 16L)
        access.granted = false

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 706L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("permission"))
        access.granted = true
    }

    @Test
    fun anInterruptedSendBeyondItsOwnDeclaredSizeIsNotOffered() {
        // A hint larger than the file says this side framed bytes that do not exist. Refused
        // rather than clamped: adjusting a number this side cannot explain is the guessing
        // recovery exists to avoid.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("over.bin", payload())
        killedSend(journal, 707, source, 96L)

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 707L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("past the end"))
    }

    @Test
    fun aSendRecoveredTwiceOffersTheSameHintAndChangesTheRowOnce() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("twice-run.bin", payload())
        killedSend(journal, 708, source, 16L)

        val first = resumable(Recovery.run(rows, 5000L, sources), 708L)
        val afterFirst = rows.map.getValue(708L)
        val second = resumable(Recovery.run(rows, 6000L, sources), 708L)
        val afterSecond = rows.map.getValue(708L)
        assertEquals("the same state resolves to the same offer", first.offset, second.offset)
        assertEquals(afterFirst.received, afterSecond.received)
        assertEquals(afterFirst.durableOffset, afterSecond.durableOffset)
        assertEquals(afterFirst.status, afterSecond.status)
    }

    @Test
    fun aSendWhoseDigestWasNeverAnnouncedIsRefusedAsUnprovable() {
        // The hashing pass can die mid-file. With no announced digest there is nothing to
        // compare the document against, and the honest answer is that, not a pass.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("half-hashed.bin", payload())
        killedSend(journal, 709, source, 16L)
        rows.map[709L] = rows.map.getValue(709L).copy(fileSha256 = "")

        val (status, reason) = settled(Recovery.run(rows, 5000L, sources), 709L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue(reason, reason.contains("digest"))
        assertTrue("and it is not reported as a file the user edited: $reason", !reason.contains("changed"))
    }

    @Test
    fun aRefusedSendRecordsWhichProofWasMissingAndStopsLookingResumable() {
        // Mirrors the desktop's `a_refused_send_records_which_proof_was_missing_and_stops_
        // looking_resumable`. A resume that cannot even be attempted has to become a state: a
        // row left `interrupted` is offered again at every startup.
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("refused.bin", payload())
        killedSend(journal, 712, source, 16L)

        assertTrue(journal.refuse(712, peer, "the document permission this transfer needs is gone"))
        val row = rows.map.getValue(712L)
        assertEquals(STATUS_RECOVERY_REQUIRED, row.status)
        assertTrue(row.reason, row.reason.contains("permission"))
        assertEquals("the hint stays on the record", 16L, row.received)
        assertEquals(0L, row.durableOffset)
        assertTrue(
            "and a refused row is not re-offered by the next startup",
            Recovery.run(rows, 5000L, sources).outcomes.isEmpty(),
        )
        assertTrue("refusing a send reads nothing and removes nothing", source.isFile)
    }

    @Test
    fun aRefusalOfARowThatIsNotThereIsReportedRatherThanInvented() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        assertFalse(
            "a refusal that finds no row says so, rather than writing one",
            journal.refuse(999, peer, "nothing here"),
        )
    }

    @Test
    fun anUntrustedPeerLosesTheOfferWithoutTouchingTheSource() {
        val rows = Rows()
        val journal = TransferJournal(Store2(rows))
        val source = sourceFile("revoked.bin", payload())
        killedSend(journal, 710, source, 16L)
        rows.trusted = false

        val (status, _) = settled(Recovery.run(rows, 5000L, sources), 710L)
        assertEquals(STATUS_RECOVERY_REQUIRED, status)
        assertTrue("recovery reads a source it may offer, and nothing else", source.isFile)
        rows.trusted = true
    }
}
