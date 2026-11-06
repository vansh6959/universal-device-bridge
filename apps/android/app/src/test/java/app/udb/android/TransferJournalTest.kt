package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The journal a restart reads back, and the document revalidation a resumed send has to
 * pass - the Android halves of `crates/udb-net/src/journal.rs` and `restore::PathSources`.
 *
 * The rows sit behind [JournalRows] and the document behind [DocumentAccess], because
 * `androidx.sqlite` and `ContentResolver` both need a `Context` a JVM unit test has none of.
 * Those two ports are where the decisions are made, so they are where the decisions are
 * tested; the classes that implement them over a real database and a real content provider
 * are thin, and are covered by the instrumented suite on a device.
 *
 * Everything here mirrors the Rust cases one for one, including the words in the reasons:
 * the same disagreement between a row and a disk must reach the same verdict on both
 * platforms, or the user gets a different answer depending on which app they restarted.
 */
class TransferJournalTest {
    @Before
    fun captureSessionLog() {
        SessionLog.sink = { }
    }

    private val peer = "peer-a"
    private val rows = Rows()

    /** Rows in a map, so a test says exactly what a killed process left behind. */
    private inner class Rows : JournalRows {
        val map = LinkedHashMap<Long, TransferRecord>()

        override fun getTransfer(streamId: Long, peerId: String) = map[streamId]?.takeIf { it.peerId == peerId }

        override fun putTransfer(record: TransferRecord, now: Long) {
            val existing = map[record.streamId]
            // The same three monotonic rules the store enforces in SQL, because a test that
            // only ever moves a row forward would not notice a journal that relied on them.
            val durable = maxOf(record.durableOffset, existing?.durableOffset ?: 0L)
            val prefix = if (record.durableOffset >= (existing?.durableOffset ?: 0L)) {
                record.prefixSha256
            } else {
                existing?.prefixSha256 ?: ""
            }
            map[record.streamId] = record.copy(
                durableOffset = durable,
                prefixSha256 = prefix,
                generation = maxOf(record.generation, existing?.generation ?: 0L),
                createdAt = existing?.createdAt ?: record.createdAt,
                completedAt = if (record.completedAt != 0L) record.completedAt else existing?.completedAt ?: 0L,
                cancelledAt = if (record.cancelledAt != 0L) record.cancelledAt else existing?.cancelledAt ?: 0L,
                updatedAt = now,
            )
        }

        override fun recordCheckpoint(
            streamId: Long, peerId: String, offset: Long, prefixSha256: String, generation: Long, now: Long,
        ) {
            checkpoints[streamId] = (checkpoints[streamId] ?: emptyList()) +
                Checkpoint(offset, prefixSha256, generation, now)
        }

        val checkpoints = LinkedHashMap<Long, List<Checkpoint>>()

        override fun transfersPage(limit: Long, offset: Long) = map.values
            // The same two-key order the pinned SQL runs, so a page boundary means the same
            // thing here as it does on the device.
            .sortedWith(compareByDescending<TransferRecord> { it.updatedAt }.thenByDescending { it.streamId })
            .drop(offset.toInt())
            .take(limit.toInt())
    }

    private fun sha(bytes: ByteArray) = Protocol.hex(Protocol.sha256(bytes))

    private fun payload() = ByteArray(64) { (it % 251).toByte() }

    private fun accepted(stream: Long, digest: String = sha(payload())) = Accepted(
        peerId = peer,
        streamId = stream,
        name = "clip.mkv",
        size = 64L,
        chunkSize = 8L,
        fileSha256 = digest,
        partPath = "/data/user/0/app.udb.android/files/received/clip.mkv.part",
        destPath = "/data/user/0/app.udb.android/files/received/clip.mkv",
        generation = 0L,
    )

    private fun sentOffer(stream: Long, digest: String = "") = Sent(
        peerId = peer,
        streamId = stream,
        name = "clip.mkv",
        size = 64L,
        chunkSize = 8L,
        fileSha256 = digest,
        sourceRef = "content://com.android.providers.downloads.documents/document/42",
        destPath = "",
        proven = 16L,
        generation = 0L,
    )

    private fun journal() = TransferJournal(rows)

    private fun row(stream: Long) = rows.map.getValue(stream)

    // ---------------------------------------------------------------- the receive side

    @Test
    fun anAcceptedTransferIsARowBeforeItsFirstByte() {
        journal().accepted(accepted(200))
        val record = row(200)
        assertEquals(TrustSql.STATUS_RECEIVING, record.status)
        assertEquals(64L, record.size)
        assertEquals(8L, record.chunkSize)
        assertEquals("received", record.direction)
        assertEquals("nothing is promised before a promise is made", 0L, record.durableOffset)
        assertEquals("", record.reason)
    }

    @Test
    fun aCommittedCheckpointAdvancesTheRowItBelongsTo() {
        val journal = journal()
        journal.accepted(accepted(201))
        val seam = journal.checkpoints(201, peer)
        val prefix = sha(payload().copyOf(16))
        seam.commit(CheckpointProposal(16L, prefix, 3L))

        val record = row(201)
        assertEquals(16L, record.durableOffset)
        assertEquals(prefix, record.prefixSha256)
        assertEquals("the epoch those bytes arrived in is recorded with them", 3L, record.generation)
        assertEquals(listOf(16L), rows.checkpoints.getValue(201L).map { it.offset })
        assertEquals(
            "a promise is not a state change: the transfer is still being received",
            TrustSql.STATUS_RECEIVING,
            record.status,
        )
    }

    @Test
    fun aCheckpointWithNoRowBehindItIsAnErrorNotAQuietPromise() {
        val seam = journal().checkpoints(999, peer)
        val refused = runCatching { seam.commit(CheckpointProposal(16L, "x", 1L)) }
        assertTrue(
            "a promise no row acknowledges has to stop the receive: ${refused.exceptionOrNull()}",
            refused.isFailure,
        )
        assertTrue(refused.exceptionOrNull()!!.message!!, refused.exceptionOrNull()!!.message!!.contains("row"))
        assertFalse("and nothing was written down on the way to failing", rows.checkpoints.containsKey(999L))
    }

    @Test
    fun publishingAVerifiedFileIsRecordedCompletingBeforeTheNameChanges() {
        val journal = journal()
        journal.accepted(accepted(202))
        val seam = journal.checkpoints(202, peer)
        seam.commit(CheckpointProposal(32L, sha(payload().copyOf(32)), 1L))
        val publishing = seam.publishing
        assertNotNull("a journal always offers the publishing hook", publishing)
        publishing!!(CompletionProof(64L, sha(payload()), 1L))

        val record = row(202)
        assertEquals(STATUS_COMPLETING, record.status)
        assertEquals("the earlier promise is still what recovery may use", 32L, record.durableOffset)
        assertEquals("completing is not yet completed", 0L, record.completedAt)
    }

    @Test
    fun aPublicationWithNoRowRefusesToLetTheFileBeNamed() {
        val seam = journal().checkpoints(998, peer)
        val refused = runCatching { seam.publishing!!(CompletionProof(64L, "x", 1L)) }
        assertTrue("no row, no publication", refused.isFailure)
        assertTrue(refused.exceptionOrNull()!!.message!!.contains("row"))
    }

    @Test
    fun eachStageWordLandsOnTheStatusRecoveryReadsBack() {
        val journal = journal()
        journal.accepted(accepted(203))
        val steps = listOf(
            "pausing" to TrustSql.STATUS_RECEIVING,
            "paused" to TrustSql.STATUS_PAUSED,
            "interrupted" to TrustSql.STATUS_INTERRUPTED,
            "failed" to TrustSql.STATUS_FAILED,
            "done" to TrustSql.STATUS_COMPLETED,
        )
        for ((word, status) in steps) {
            assertTrue("$word must reach the journal", journal.stage(203, peer, word, 16L, 2L, null))
            assertEquals("the screen's `$word` is the database's `$status`", status, row(203).status)
        }
        assertEquals("a completion is stamped when it happens", 1, row(203).completedAt.let { if (it > 0) 1 else 0 })
        assertTrue("a delivered file cannot be written twice", journal.stage(203, peer, "cancelled", 16L, 2L, null))
        assertEquals(
            "and a late cancellation never re-labels it",
            TrustSql.STATUS_COMPLETED,
            row(203).status,
        )
    }

    @Test
    fun aReasonTravelsWithTheRowItDescribes() {
        val journal = journal()
        journal.accepted(accepted(204))
        journal.stage(204, peer, "failed", 24L, 1L, "digest mismatch: expected a, computed b")
        assertEquals("digest mismatch: expected a, computed b", row(204).reason)
    }

    @Test
    fun aStageWriteWithNoRowIsReportedRatherThanInvented() {
        assertFalse(
            "the journal says when it wrote nothing, so the screen cannot claim a state " +
                "the database does not agree with",
            journal().stage(777, peer, "paused", 8L, 1L, null),
        )
        assertFalse(rows.map.containsKey(777L))
    }

    @Test
    fun aPauseThatHasNotBeenConfirmedIsStillATransferThatIsRunning() {
        val journal = journal()
        journal.accepted(accepted(206))
        assertTrue(journal.stage(206, peer, "pausing", 24L, 1L, null))
        assertEquals(
            "`pausing` is a wish; the peer has confirmed nothing, and a row that said `paused` " +
                "would be a resume offer for bytes nobody agreed to stop at",
            TrustSql.STATUS_RECEIVING,
            row(206).status,
        )
        assertTrue(journal.stage(206, peer, "paused", 24L, 1L, null))
        assertEquals("and the confirmed boundary is the word that changes it", TrustSql.STATUS_PAUSED, row(206).status)
    }

    @Test
    fun anUnknownStageWordWritesNothingAndIsSaidOutLoud() {
        val journal = journal()
        journal.accepted(accepted(205))
        val before = row(205).status
        assertFalse("a word the journal does not know is not a status", journal.stage(205, peer, "vibing", 8L, 1L, null))
        assertEquals("and the row is left exactly as it was", before, row(205).status)
    }

    @Test
    fun theHistoryPageIsWhatTheJournalWrote() {
        val journal = journal()
        for (n in 0 until 12L) journal.accepted(accepted(300L + n))
        val page = journal.page(5L, 0L)
        assertEquals(5, page.size)
        assertEquals("newest activity first", 311L, page.first().streamId)
        assertEquals(306L, journal.page(5L, 5L).first().streamId)
    }

    // ---------------------------------------------------------------- the send side

    @Test
    fun aSentTransferIsARowThatNamesTheFileItPromised() {
        journal().sending(sentOffer(500))
        val record = row(500)
        assertEquals("sent", record.direction)
        assertEquals(sentOffer(500).sourceRef, record.sourceRef)
        assertEquals(
            "a sender stages nothing, and a row that claimed a partial would give a sweep one",
            "",
            record.partPath,
        )
        assertEquals(
            "the offset this side framed is kept as its own write-position hint",
            16L,
            record.received,
        )
        assertEquals(
            "and is never recorded as durability: only the receiver proves bytes, and a " +
                "sender stages none",
            0L,
            record.durableOffset,
        )
        assertEquals("a send in flight is a row a restart has to account for", TrustSql.STATUS_RECEIVING, record.status)
    }

    @Test
    fun aDigestLandsOnTheRowOnceThisSideHasComputedIt() {
        val journal = journal()
        journal.sending(sentOffer(502))
        assertEquals("", row(502).fileSha256)
        val digest = sha(payload())
        assertTrue(journal.announcedDigest(502, peer, digest))
        assertEquals(digest, row(502).fileSha256)
        assertFalse("and a stream with no row is reported, not invented", journal.announcedDigest(777, peer, digest))
    }

    // ---------------------------------------------------------------- document revalidation

    /** A content resolver that answers what it is asked, including the answers that hurt. */
    private class FakeDocuments(
        private val granted: Boolean = true,
        private val size: Long? = 64L,
        private val digest: String? = null,
    ) : DocumentAccess {
        var read = false
        override fun isGranted(uri: String) = granted
        override fun sizeOf(uri: String): Long? {
            read = true
            return size
        }

        override fun digestOf(uri: String): String? {
            read = true
            return digest
        }
    }

    private fun sentRecord(digest: String = sha(payload()), size: Long = 64L, source: String = "content://doc/42") =
        TransferRecord(
            streamId = 503, peerId = peer, name = "clip.mkv", size = size, received = 16L,
            fileSha256 = digest, direction = "sent", status = TrustSql.STATUS_PAUSED, generation = 1L,
            chunkSize = 8L, sourceRef = source, durableOffset = 16L, createdAt = 1000L, updatedAt = 1000L,
        )

    @Test
    fun aDocumentThatStillMatchesItsRecordIsAcceptedForAResume() {
        val sources = Documents(FakeDocuments(digest = sha(payload())))
        assertNull(sources.validate(sentRecord()))
    }

    @Test
    fun aRevokedDocumentPermissionIsRefusedAsTheLossItIs() {
        val access = FakeDocuments(granted = false, digest = sha(payload()))
        val why = Documents(access).validate(sentRecord())
        assertNotNull("a permission the user took back is not a silent pass", why)
        assertTrue(why!!, why.contains("permission"))
        assertFalse("and nothing is read through a permission that is gone", access.read)
    }

    @Test
    fun aDocumentThatChangedIsRefusedWithTheReasonAUserCanActOn() {
        val why = Documents(FakeDocuments(digest = sha("edited by hand".toByteArray()))).validate(sentRecord())
        assertNotNull(why)
        assertTrue(why!!, why.contains("changed"))
    }

    @Test
    fun anEqualLengthIsNotAnEqualDocument() {
        // Same size, different bytes: the case a length-only check waves through, and the
        // peer's own digest would only catch after both sides had moved the whole file again.
        val why = Documents(FakeDocuments(size = 64L, digest = sha(ByteArray(64) { 9 }))).validate(sentRecord())
        assertNotNull(why)
        assertTrue(why!!, why.contains("changed"))
    }

    @Test
    fun aDocumentThatIsGoneIsNotAZeroLengthDocument() {
        val missing = Documents(FakeDocuments(size = null)).validate(sentRecord())
        assertNotNull(missing)
        assertTrue(missing!!, missing.contains("gone"))

        val emptied = Documents(FakeDocuments(size = 0L, digest = sha(ByteArray(0)))).validate(sentRecord())
        assertNotNull(emptied)
        assertTrue(emptied!!, emptied.contains("changed"))
        assertTrue(
            "the length answer names the two numbers that disagree, so it is not the same " +
                "sentence as the digest answer: $emptied",
            emptied.contains("bytes") && emptied.contains("promised"),
        )
    }

    @Test
    fun aRowWithNoDocumentReferenceOrNoAnnouncedDigestIsNotAProvableResume() {
        val noReference = Documents(FakeDocuments(digest = sha(payload())))
            .validate(sentRecord(source = ""))
        assertNotNull(noReference)
        assertTrue(noReference!!, noReference.contains("reference"))

        // The digest is announced only once this side has finished hashing. Until then there
        // is nothing to compare the document against, and the honest answer says so.
        val noDigest = Documents(FakeDocuments(digest = sha(payload())))
            .validate(sentRecord(digest = ""))
        assertNotNull(noDigest)
        assertTrue(noDigest!!, noDigest.contains("digest"))
        assertFalse("it is not reported as a file the user edited", noDigest.contains("changed"))
    }

    @Test
    fun aDocumentThatCannotBeReadIsRefusedRatherThanAssumed() {
        val unreadable = Documents(FakeDocuments(size = null, digest = null)).validate(sentRecord())
        assertNotNull(unreadable)
    }

    @Test
    fun aCompletedSendRecordsTheWholeFileAsProvedRatherThanWhereItBegan() {
        // Mirrors the desktop's `a_completed_send_records_the_whole_file_as_proved_rather_than_
        // where_it_began`. A sender stages nothing, so nothing it frames is a promise: the hint
        // lives in `received` and `durableOffset` stays at zero through the whole attempt. The
        // peer's verdict at the end is the one proof a sender is handed, and that - not the
        // hint - is what the row then records as proved.
        val journal = journal()
        journal.sending(sentOffer(700, sha(payload())))
        assertEquals("the row starts with the hint and no proof", 16L, row(700).received)
        assertEquals("and nothing whatever claimed as durable", 0L, row(700).durableOffset)

        assertTrue(journal.stage(700, peer, "transferring", 40L, 0L, null))
        assertEquals(
            "bytes this side wrote are not bytes anybody vouched for",
            0L,
            row(700).durableOffset,
        )
        assertEquals("while the write position does move", 40L, row(700).received)

        assertTrue(journal.stage(700, peer, "done", 64L, 0L, null))
        val done = row(700)
        assertEquals(TrustSql.STATUS_COMPLETED, done.status)
        assertEquals(
            "a completed send proved the whole file, not the offset it restarted from",
            64L,
            done.durableOffset,
        )
        assertEquals(
            "and the digest it records is of exactly that prefix",
            sha(payload()),
            done.prefixSha256,
        )

        // A send that ended any other way keeps nothing proved: a hint is not a receipt.
        journal.sending(sentOffer(701, sha(payload())))
        assertTrue(journal.stage(701, peer, "failed", 24L, 0L, "peer went away"))
        assertEquals("a failed send proves nothing", 0L, row(701).durableOffset)
        assertEquals("while the hint says how far this side got", 24L, row(701).received)
    }

    @Test
    fun aResumedSendThatFramedNothingDoesNotUndoTheHintItWasOffered() {
        // Mirrors the desktop's `a_failed_resume_attempt_does_not_burn_the_hint_it_was_
        // offered`. The write-position hint is cumulative across attempts: a resumed send that
        // dies at the acceptance framed nothing of its own, and recording that zero would tell
        // the next startup there is nothing to resume while the peer still holds the bytes.
        val journal = journal()
        journal.sending(sentOffer(702, sha(payload())))
        assertTrue(journal.stage(702, peer, "interrupted", 16L, 1L, "the session went away"))
        assertEquals(16L, row(702).received)

        journal.sending(sentOffer(702, sha(payload())).copy(proven = 16L))
        assertTrue(journal.stage(702, peer, "interrupted", 0L, 1L, "the peer never answered"))
        assertEquals(
            "an attempt that framed nothing leaves the earlier bytes on the record",
            16L,
            row(702).received,
        )
        assertEquals("and it is still not durability", 0L, row(702).durableOffset)

        // Bytes past the hint do extend it - the rule is monotone, not frozen.
        assertTrue(journal.stage(702, peer, "interrupted", 40L, 1L, "gone again"))
        assertEquals(40L, row(702).received)
    }
}
