package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream

/**
 * The sending half of Android -> Windows.
 *
 * The rules that matter here are ordering and restraint. The sender announces
 * itself with `transfer_begin`, then waits: not one data frame may be produced
 * before the receiver answers `transfer_accept{accepted: true}`. Chunks carry a
 * stream id, a sequence number and an offset that must agree with each other, and
 * the last one says so. A read failure or a cancellation tells the receiver the
 * file is abandoned rather than leaving it waiting for bytes that will not come.
 *
 * The file is never held in memory: the digest pass and the send pass each read a
 * bounded buffer from a fresh stream, which is why `open` is a function rather
 * than an `InputStream`.
 */
class TransferSenderTest {

    /** Lifecycle lines captured instead of logged: `android.util.Log` is not mocked on the JVM. */
    private val lines = ArrayList<String>()

    @org.junit.Before
    fun captureSessionLog() {
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
    }

    @org.junit.After
    fun restoreSessionLog() {
        SessionLog.sink = { }
    }

    private class Recorder {
        val envelopes = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val frames = java.util.concurrent.CopyOnWriteArrayList<ByteArray>()
        val bytes = java.util.concurrent.CopyOnWriteArrayList<Long>()

        fun sendEnvelope(env: Protocol.Envelope) { envelopes.add(env) }
        fun sendData(payload: ByteArray) { frames.add(payload); bytes.add(payload.size.toLong()) }
        fun chunks(): List<Protocol.Chunk> = frames.map { Protocol.decodeChunk(it) }
    }

    private fun shaHex(b: ByteArray): String = Protocol.hex(Protocol.sha256(b))

    private fun streamOf(bytes: ByteArray): InputStream = ByteArrayInputStream(bytes)

    private fun acceptEnvelope(
        streamId: Long,
        accepted: Boolean,
        reason: String?,
        windowChunks: Long = 0L,
    ) =
        Protocol.Envelope(
            1,
            Protocol.TYPE_TRANSFER_ACCEPT,
            "accept-$streamId",
            0L,
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "accepted" to Protocol.JsonValue.Bool(accepted),
                    "reason" to (reason?.let { Protocol.JsonValue.of(it) } ?: Protocol.JsonValue.JsonNull),
                    "window_chunks" to Protocol.JsonValue.of(windowChunks),
                )
            ),
        )

    private fun creditEnvelope(streamId: Long, chunks: Long) =
        Protocol.Envelope(
            1,
            Protocol.TYPE_TRANSFER_CREDIT,
            "credit-$streamId-$chunks",
            0L,
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "chunks" to Protocol.JsonValue.of(chunks),
                )
            ),
        )

    private fun resultEnvelope(streamId: Long, verified: Boolean, actual: String, bytes: Long) =
        Protocol.Envelope(
            1,
            Protocol.TYPE_TRANSFER_RESULT,
            "result-$streamId",
            0L,
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "verified" to Protocol.JsonValue.Bool(verified),
                    "expected_sha256" to Protocol.JsonValue.of(actual),
                    "actual_sha256" to Protocol.JsonValue.of(actual),
                    "received_bytes" to Protocol.JsonValue.of(bytes),
                    "message" to Protocol.JsonValue.of(if (verified) "verified" else "failed"),
                )
            ),
        )

    private fun run(
        payload: ByteArray,
        name: String = "capture.bin",
        streamId: Long = 4242,
        chunkSize: Int = 8,
        accept: Protocol.Envelope? = null,
        result: Protocol.Envelope? = null,
        open: (() -> InputStream)? = null,
        cancelled: () -> Boolean = { false },
        windowChunks: Long = 0L,
        credits: List<Long> = emptyList(),
        rec: Recorder = Recorder(),
    ): Pair<SendOutcome, Recorder> {
        val sha = TransferSender.digestOf(streamOf(payload)).sha256
        val owed = java.util.concurrent.atomic.AtomicInteger(0)
        val outcome = TransferSender.send(
            streamId = streamId,
            name = name,
            size = payload.size.toLong(),
            declaredSha = sha,
            chunkSize = chunkSize,
            open = open ?: { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            awaitAccept = { _ ->
                accept ?: acceptEnvelope(streamId, true, null, windowChunks)
            },
            awaitResult = { _ -> result ?: resultEnvelope(streamId, true, sha, payload.size.toLong()) },
            awaitCredit = { _ ->
                // Each call hands out the next scheduled grant, and never more than
                // the sender is short on: the test can therefore see whether the
                // sender stopped at the window at all.
                val at = owed.getAndIncrement()
                if (at < credits.size) credits[at] else 0L
            },
            cancelled = cancelled,
            progress = {},
            creditWaitMillis = 200L,
        )
        return outcome to rec
    }

    @Test
    fun digestOfKnownBytesMatchesThePublishedVectors() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            TransferSender.digestOf(streamOf("abc".toByteArray())).sha256,
        )
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            TransferSender.digestOf(streamOf(ByteArray(0))).sha256,
        )
    }

    @Test
    fun onePassReportsTheLengthItActuallyMeasured() {
        // A content URI is not obliged to know its size; the pass that hashes also
        // counts, and the announcement must use the counted number.
        val payload = ByteArray(100_000) { (it % 253).toByte() }
        val read = TransferSender.digestOf(streamOf(payload))
        assertEquals(100_000L, read.bytes)
        assertEquals(shaHex(payload), read.sha256)
    }

    @Test
    fun theAnnouncementCarriesTheSendersClaimAndNoBytes() {
        val payload = "hello windows".toByteArray()
        val (outcome, rec) = run(payload, name = "note.txt", chunkSize = 6)
        assertTrue("$outcome", outcome is SendOutcome.Verified)

        val begin = rec.envelopes.first()
        assertEquals(Protocol.TYPE_TRANSFER_BEGIN, begin.type)
        assertEquals("begin-4242", begin.id)
        val members = (begin.payload as Protocol.JsonValue.Obj).members
        assertEquals(4242L, (members["stream_id"] as Protocol.JsonValue.Num).literal.toLong())
        assertEquals("note.txt", (members["name"] as Protocol.JsonValue.Str).value)
        assertEquals(payload.size.toLong(), (members["size"] as Protocol.JsonValue.Num).literal.toLong())
        assertEquals(6, (members["chunk_size"] as Protocol.JsonValue.Num).literal.toInt())
        assertEquals(shaHex(payload), (members["file_sha256"] as Protocol.JsonValue.Str).value)
        assertEquals(0L, (members["resume_from"] as Protocol.JsonValue.Num).literal.toLong())
    }

    @Test
    fun notOneDataFrameIsProducedBeforeTheReceiverAccepts() {
        val rec = Recorder()
        val payload = "must not leave the phone".toByteArray()
        val outcome = TransferSender.send(
            streamId = 5150,
            name = "gated.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            // The peer says nothing at all.
            awaitAccept = { _ -> null },
            awaitResult = { _ -> null },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
        )
        assertTrue("$outcome", outcome is SendOutcome.Failed)
        assertEquals("no chunk may be produced without an acceptance", 0, rec.frames.size)
        assertEquals("only the announcement goes out", 1, rec.envelopes.size)
    }

    @Test
    fun aDeclinedTransferProducesNoBytesAndKeepsTheReason() {
        val payload = "refused".toByteArray()
        val (outcome, rec) = run(
            payload,
            accept = acceptEnvelope(4242, false, "user declined"),
            result = null,
        )
        assertTrue("expected a decline, got $outcome", outcome is SendOutcome.Declined)
        assertEquals("user declined", (outcome as SendOutcome.Declined).reason)
        assertEquals(0, rec.frames.size)
    }

    @Test
    fun everyByteReachesThePeerInOrderWithAgreeingSequenceAndOffset() {
        val payload = ByteArray(30) { (it % 7).toByte() }
        val (outcome, rec) = run(payload, chunkSize = 8)
        assertTrue("$outcome", outcome is SendOutcome.Verified)

        val chunks = rec.chunks()
        assertEquals(4, chunks.size)
        var expected = 0L
        for (c in chunks) {
            assertEquals(4242L, c.streamId)
            assertEquals("offset must continue the file", expected, c.offset)
            assertEquals("sequence must match the offset", expected / 8, c.seq)
            assertTrue("each chunk must carry its own digest", c.verify())
            expected += c.data.size
        }
        assertEquals(payload.size.toLong(), expected)
        assertTrue("only the last chunk may be final", chunks.last().final)
        assertFalse("no earlier chunk may claim the end", chunks.dropLast(1).any { it.final })
        org.junit.Assert.assertArrayEquals(payload, chunks.flatMap { c -> c.data.toList() }.toByteArray())

        val kinds = rec.envelopes.map { it.type }
        assertEquals(
            listOf(Protocol.TYPE_TRANSFER_BEGIN, Protocol.TYPE_TRANSFER_COMPLETE),
            kinds,
        )
    }

    @Test
    fun anEmptyFileStillSendsOneFinalChunk() {
        val (outcome, rec) = run(ByteArray(0), chunkSize = 8)
        assertTrue("$outcome", outcome is SendOutcome.Verified)
        val chunks = rec.chunks()
        assertEquals(1, chunks.size)
        assertTrue(chunks[0].final)
        assertEquals(0, chunks[0].data.size)
        assertEquals(0L, (outcome as SendOutcome.Verified).bytes)
    }

    @Test
    fun aLargeFileIsReadInBoundedChunksAndNeverHeldWhole() {
        val size = 2 * 1024 * 1024
        val payload = ByteArray(size) { (it % 251).toByte() }
        val chunkSize = 64 * 1024
        val rec = Recorder()
        val seen = ArrayList<Long>()
        val outcome = TransferSender.send(
            streamId = 6161,
            name = "clip.bin",
            size = size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = chunkSize,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            awaitAccept = { _ -> acceptEnvelope(6161, true, null) },
            awaitResult = { _ -> resultEnvelope(6161, true, shaHex(payload), size.toLong()) },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = { done -> seen.add(done) },
        )
        assertTrue("$outcome", outcome is SendOutcome.Verified)
        assertEquals(size / chunkSize, rec.frames.size)
        // The largest thing the sender produced is one chunk, not the file.
        assertTrue(rec.frames.maxOf { it.size } <= chunkSize + 64)
        assertEquals(size.toLong(), seen.last())
        assertTrue("progress must not go backwards", seen.zipWithNext().all { (a, b) -> b >= a })
    }

    @Test
    fun aReadFailureAbandonsTheTransferAndTellsTheReceiver() {
        val payload = ByteArray(24)
        val rec = Recorder()
        val outcome = TransferSender.send(
            streamId = 7171,
            name = "broken.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            // The send pass is the only pass `send` makes: the caller hashed first.
            open = {
                object : FilterInputStream(streamOf(payload)) {
                    private var reads = 0
                    override fun read(b: ByteArray, off: Int, len: Int): Int {
                        if (++reads == 2) throw IOException("document vanished")
                        return super.read(b, off, len)
                    }
                }
            },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            awaitAccept = { _ -> acceptEnvelope(7171, true, null) },
            awaitResult = { _ -> null },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
        )
        assertTrue("expected a failure, got $outcome", outcome is SendOutcome.Failed)
        assertTrue(
            "the receiver must be told the file is abandoned",
            rec.envelopes.any { it.type == Protocol.TYPE_TRANSFER_CANCEL },
        )
        assertFalse("a broken send must not claim completion", rec.envelopes.any { it.type == Protocol.TYPE_TRANSFER_COMPLETE })
    }

    @Test
    fun cancellingTheSendStopsAndCancelsInsteadOfTrailingOff() {
        val payload = ByteArray(64)
        val rec = Recorder()
        var produced = 0
        val outcome = TransferSender.send(
            streamId = 8181,
            name = "stopped.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = { bytes -> produced++; rec.sendData(bytes) },
            awaitAccept = { _ -> acceptEnvelope(8181, true, null) },
            awaitResult = { _ -> null },
            awaitCredit = { 0L },
            // The user cancels once two chunks have gone out.
            cancelled = { produced >= 2 },
            progress = {},
        )
        assertTrue("$outcome", outcome is SendOutcome.Failed)
        assertEquals(2, produced)
        assertTrue(rec.envelopes.any { it.type == Protocol.TYPE_TRANSFER_CANCEL })
    }

    @Test
    fun aVerdictThatDisagreesIsReportedAsFailure() {
        val payload = "content".toByteArray()
        val sha = shaHex(payload)
        val (outcome, _) = run(
            payload,
            result = resultEnvelope(4242, false, "f".repeat(64), payload.size.toLong()),
        )
        assertTrue("expected a failure, got $outcome", outcome is SendOutcome.Failed)
        val reason = (outcome as SendOutcome.Failed).reason
        assertTrue(reason, reason.contains("verif", ignoreCase = true))
    }

    @Test
    fun noVerdictAtAllIsReportedAsFailureNotSuccess() {
        val payload = "waiting forever".toByteArray()
        val rec = Recorder()
        val outcome = TransferSender.send(
            streamId = 9191,
            name = "quiet.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            awaitAccept = { _ -> acceptEnvelope(9191, true, null) },
            // The receiver goes silent after taking the file.
            awaitResult = { _ -> null },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
        )
        assertTrue("$outcome", outcome is SendOutcome.Failed)
        assertTrue("the file must have been sent first", rec.frames.isNotEmpty())
        assertTrue(rec.envelopes.any { it.type == Protocol.TYPE_TRANSFER_COMPLETE })
    }

    @Test
    fun thePeerAnswerIsParsedFromTheWireFormatItself() {
        val accept = TransferSender.parseAccept(acceptEnvelope(12, false, "no thanks"))
        assertNotNull(accept)
        assertFalse(accept!!.accepted)
        assertEquals("no thanks", accept.reason)

        val verdict = TransferSender.parseResult(resultEnvelope(12, true, "c".repeat(64), 44))
        assertNotNull(verdict)
        assertTrue(verdict!!.verified)
        assertEquals("c".repeat(64), verdict.actualSha256)
        assertEquals(44L, verdict.receivedBytes)

        // A frame that is not an answer must not be mistaken for one.
        val ping = Protocol.Envelope(1, Protocol.TYPE_PING, "p", 0L, Protocol.JsonValue.JsonNull)
        assertEquals(null, TransferSender.parseAccept(ping))
        assertEquals(null, TransferSender.parseResult(ping))
    }

    @Test
    fun theFileNameSentIsTheOneTheUserChoseNotAPathThePeerInvented() {
        val payload = "x".toByteArray()
        val rec = Recorder()
        TransferSender.send(
            streamId = 1010,
            name = "holiday photo.jpg",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = rec::sendData,
            awaitAccept = { _ -> acceptEnvelope(1010, true, null) },
            awaitResult = { _ -> resultEnvelope(1010, true, shaHex(payload), 1L) },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
        )
        val members = (rec.envelopes.first().payload as Protocol.JsonValue.Obj).members
        assertEquals("holiday photo.jpg", (members["name"] as Protocol.JsonValue.Str).value)
    }

    @Test
    fun aSenderStopsAtTheWindowUntilTheReceiverGrantsRoom() {
        val payload = ByteArray(48) { (it % 251).toByte() }
        val (outcome, rec) = run(
            payload,
            chunkSize = 8,
            windowChunks = 2,
            credits = listOf(2, 2),
        )
        assertTrue("the paced send must finish: ", outcome is SendOutcome.Verified)
        assertEquals(6, rec.chunks().size)
        // Nothing beyond the window was ever handed over: two, then two more after
        // each grant.
        assertEquals(0L, rec.chunks()[0].offset)
        assertEquals(40L, rec.chunks().last().offset)
    }

    @Test
    fun aSenderThatIsGrantedNothingStopsInsteadOfFillingThePipe() {
        val payload = ByteArray(48) { (it % 251).toByte() }
        val (outcome, rec) = run(payload, chunkSize = 8, windowChunks = 2, credits = emptyList())
        val failed = outcome as? SendOutcome.Failed
        assertNotNull("a receiver that stops making room must fail the transfer", failed)
        assertTrue(failed!!.reason, failed.reason.contains("room"))
        assertEquals(
            "exactly the window crossed, and not the whole file",
            2,
            rec.chunks().size,
        )
        // The receiver was told, so it is not left waiting for bytes that will not come.
        assertEquals(
            Protocol.TYPE_TRANSFER_CANCEL,
            rec.envelopes.last().normalizedType(),
        )
    }

    @Test
    fun anAcceptanceWithoutAWindowStillStreamsTheWholeFile() {
        // The compatibility path: an M1/M2 receiver names no window, and the
        // sender must not sit waiting for credit that will never be sent.
        val payload = ByteArray(48) { (it % 251).toByte() }
        val (outcome, rec) = run(payload, chunkSize = 8)
        assertTrue("outcome=$outcome", outcome is SendOutcome.Verified)
        assertEquals(6, rec.chunks().size)
    }

    @Test
    fun aNegativeGrantEndsTheSendWithoutWaitingOutTheClock() {
        // The caller signals "stop asking" with a negative grant: a cancellation or a
        // lost session must release a blocked sender immediately, not at the timeout.
        val payload = ByteArray(48) { (it % 251).toByte() }
        val (outcome, rec) = run(payload, chunkSize = 8, windowChunks = 2, credits = listOf(-1L))
        val failed = outcome as? SendOutcome.Failed
        assertNotNull("a cancelled wait must end the send", failed)
        assertTrue(failed!!.reason, failed.reason.contains("cancelled"))
        assertEquals(2, rec.chunks().size)
    }

    @Test
    fun creditForAnotherStreamIsNotCountedAsRoom() {
        assertEquals(0L, TransferSender.parseCredit(creditEnvelope(7, 3), 8))
        assertEquals(3L, TransferSender.parseCredit(creditEnvelope(7, 3), 7))
        assertNull(TransferSender.parseAccept(creditEnvelope(7, 3)))
    }

    @Test
    fun aSessionThatDiesMidSendIsInterruptedAndNotAUserCancellation() {
        // Killing the receiving application is not somebody pressing cancel. The bytes that
        // already crossed are provable, and the sender keeping them is what makes a resume
        // possible - so a dead session must be reported as the session ending, must not answer
        // a peer that is gone with a cancel frame, and must not read as a cancellation anywhere
        // the runtime could read it. It did: the sender's own cancellation predicate included
        // "the session is not connected", so a killed receiver cost the user the whole file.
        val payload = ByteArray(64)
        val rec = Recorder()
        var produced = 0
        val stages = mutableListOf<String>()
        val outcome = TransferSender.send(
            streamId = 8282,
            name = "dying.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = 8,
            open = { streamOf(payload) },
            out = rec::sendEnvelope,
            dataOut = { bytes -> produced++; rec.sendData(bytes) },
            awaitAccept = { _ -> acceptEnvelope(8282, true, null) },
            awaitResult = { _ -> null },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
            sessionGone = { produced >= 2 },
            onStage = { word, _ -> stages.add(word) },
        )
        assertTrue("expected a failure, got $outcome", outcome is SendOutcome.Failed)
        val reason = (outcome as SendOutcome.Failed).reason
        assertFalse("a dead session was reported as a cancellation: $reason", reason.contains("cancel"))
        assertTrue("the reason never says the session ended: $reason", reason.contains("session"))
        assertFalse(
            "a cancel frame was sent at a peer that is already gone",
            rec.envelopes.any { it.type == Protocol.TYPE_TRANSFER_CANCEL },
        )
        assertEquals("the death was noticed at the next chunk boundary", 2, produced)
        assertEquals("the last stage a dead session may report", "interrupted", stages.last())
    }
}
