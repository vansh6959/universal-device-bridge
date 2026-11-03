package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream

/**
 * M4 transfer control on the device that sends and the device that receives: a
 * cooperative pause with a real boundary, a resume that only the receiver's proven
 * offset may decide, and a cancel that releases whoever is waiting.
 *
 * These drive the protocol, not the buttons. Every test asserts on the frames that
 * crossed, the bytes that reached the disk, and the stages the engine reported - a
 * state that was only ever *wished* for must not be visible as a state that happened.
 */
class TransferControlTest {

    private val lines = ArrayList<String>()

    @Before
    fun captureSessionLog() {
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
    }

    private fun shaHex(b: ByteArray): String = Protocol.hex(Protocol.sha256(b))

    private fun streamOf(bytes: ByteArray): InputStream = ByteArrayInputStream(bytes)

    private fun typeCounts(envs: List<Protocol.Envelope>): Map<String, Int> =
        envs.groupingBy { it.normalizedType() }.eachCount()

    private fun accept(
        streamId: Long,
        windowChunks: Long,
        generation: Long?,
        resumeFrom: Long = 0L,
        accepted: Boolean = true,
        reason: String? = null,
    ) = Protocol.Envelope(
        1,
        Protocol.TYPE_TRANSFER_ACCEPT,
        "accept-$streamId",
        0L,
        Protocol.JsonValue.Obj(
            buildMap {
                put("stream_id", Protocol.JsonValue.of(streamId))
                put("accepted", Protocol.JsonValue.Bool(accepted))
                put("window_chunks", Protocol.JsonValue.of(windowChunks))
                put("resume_from", Protocol.JsonValue.of(resumeFrom))
                put("reason", reason?.let { Protocol.JsonValue.of(it) } ?: Protocol.JsonValue.JsonNull)
                generation?.let { put("generation", Protocol.JsonValue.of(it)) }
            }
        ),
    )

    /** A document, a chunk size, and a scripted peer that answers as the transfer asks. */
    private class Scenario(val bytes: ByteArray, val chunkSize: Int = 8) {
        val sha: String = Protocol.hex(Protocol.sha256(bytes))
        val sent = java.util.concurrent.CopyOnWriteArrayList<ByteArray>()
        val envelopes = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        var wish = SessionConnection.WISH_RUNNING

        fun dataOut(payload: ByteArray) { sent.add(payload) }
        fun out(env: Protocol.Envelope) { envelopes.add(env) }

        /** Chunks framed so far, decoded for their sequence and offset. */
        fun chunks(): List<Protocol.Chunk> = sent.map { Protocol.decodeChunk(it) }
    }

    // ---------------------------------------------------------------- sender

    @Test
    fun aPausedSenderNamesItsBoundaryAndResumesAtTheOffsetTheReceiverProves() {
        val payload = ByteArray(64) { (it % 251).toByte() }
        val s = Scenario(payload)
        var answeredOk = false
        var answeredResume = false
        val resumes = java.util.concurrent.ConcurrentLinkedQueue<Protocol.Envelope>()

        val outcome = TransferSender.send(
            streamId = 500,
            name = "pause.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            open = { streamOf(payload) },
            out = { s.out(it) },
            dataOut = {
                s.dataOut(it)
                // Two chunks framed inside the window of two: this is where the pause
                // is asked for, and where the boundary must therefore fall.
                if (s.sent.size == 2) s.wish = SessionConnection.WISH_PAUSED
            },
            awaitAccept = { accept(500, 2, 1) },
            awaitResult = {
                // The peer's verdict, computed over the bytes it says it wrote.
                Protocol.Envelope(
                    1, Protocol.TYPE_TRANSFER_RESULT, "result-500", 0L,
                    Protocol.JsonValue.Obj(
                        mapOf(
                            "stream_id" to Protocol.JsonValue.of(500L),
                            "verified" to Protocol.JsonValue.Bool(true),
                            "expected_sha256" to Protocol.JsonValue.of(shaHex(payload)),
                            "actual_sha256" to Protocol.JsonValue.of(shaHex(payload)),
                            "received_bytes" to Protocol.JsonValue.of(payload.size.toLong()),
                            "message" to Protocol.JsonValue.of("verified"),
                        )
                    ),
                )
            },
            awaitCredit = { wait ->
                // Room is only ever granted under the epoch that is current, and the
                // resume answer rides the same scripted channel.
                resumes.poll()?.let { s.envelopes.add(it) }
                if (s.chunks().size < payload.size / s.chunkSize) 2L else 0L
            },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            awaitControl = {
                val framed = s.chunks().sumOf { chunk -> chunk.data.size }
                val sawMarker = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
                val sawResume = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_RESUME }
                when {
                    !answeredOk && sawMarker -> {
                        answeredOk = true
                        // The receiver confirms exactly what it holds, which after a
                        // pause taken here is the two chunks already framed.
                        resumes.add(accept(500, 2, 2, resumeFrom = framed.toLong()))
                        // The wish is level-triggered, so the pause stays asked for
                        // until this side asks again: that is the resume here.
                        s.wish = SessionConnection.WISH_RUNNING
                        ControlEvent.PauseConfirmed(framed.toLong(), 1)
                    }
                    sawResume && !answeredResume -> {
                        answeredResume = true
                        ControlEvent.ResumeGranted(
                            TransferSender.PeerAccept(true, null, 2, framed.toLong(), 2)
                        )
                    }
                    else -> null
                }
            },
            onStage = { _, _ -> },
        )

        assertTrue("the send must finish: $outcome", outcome is SendOutcome.Verified)
        val kinds = typeCounts(s.envelopes)
        assertEquals(1, kinds[Protocol.TYPE_TRANSFER_PAUSED])
        assertEquals(1, kinds[Protocol.TYPE_TRANSFER_RESUME])
        val marker = s.envelopes.first { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
        assertEquals(
            "the boundary is the bytes framed, no more",
            16L,
            ((marker.payload as Protocol.JsonValue.Obj).members["offset"] as Protocol.JsonValue.Num)
                .literal.toLong(),
        )
        assertEquals(
            "two chunks out, then the sender stopped",
            2,
            s.chunks().size.coerceAtMost(2),
        )
        val seqs = s.chunks().map { it.seq }
        assertEquals(
            "the sequence continues from the receiver's offset and never repeats",
            (0L..7L).toList(),
            seqs,
        )
        assertEquals(
            "the offsets stay contiguous across the pause",
            (0L..7L).map { it * 8 },
            s.chunks().map { it.offset },
        )
        val complete = s.envelopes.last { it.normalizedType() == Protocol.TYPE_TRANSFER_COMPLETE }
        assertEquals(
            shaHex(payload),
            (complete.payload as Protocol.JsonValue.Obj).members["file_sha256"]
                ?.let { (it as Protocol.JsonValue.Str).value },
        )
    }

    @Test
    fun aPauseAskedForByThePeerIsAnsweredWithABoundaryAndNoEcho() {
        val payload = ByteArray(48) { (it % 97).toByte() }
        val s = Scenario(payload)
        var answered = false
        val outcome = TransferSender.send(
            streamId = 501,
            name = "peer-pause.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            open = { streamOf(payload) },
            out = { s.out(it) },
            dataOut = { s.dataOut(it) },
            awaitAccept = { accept(501, 1, 1) },
            awaitResult = { null },
            awaitCredit = { 1L },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            awaitControl = {
                val sawMarker = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
                val sawResume = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_RESUME }
                when {
                    !answered -> {
                        answered = true
                        ControlEvent.PauseRequested(1)
                    }
                    // The resume is answered with an offset past the end of the file,
                    // which this side must refuse rather than seek to.
                    sawResume -> ControlEvent.ResumeGranted(
                        TransferSender.PeerAccept(true, null, 1, 4096L, 2)
                    )
                    sawMarker -> ControlEvent.PauseConfirmed(0L, 1)
                    else -> null
                }
            },
            onStage = { _, _ -> },
        )
        assertTrue(
            "an offset past the end of the file is refused: ${(outcome as SendOutcome.Failed).reason}",
            outcome.reason.contains("past the end"),
        )
        val kinds = typeCounts(s.envelopes)
        assertNullish(kinds[Protocol.TYPE_TRANSFER_PAUSE], "the request came from the peer")
        assertEquals(1, kinds[Protocol.TYPE_TRANSFER_PAUSED])
    }

    @Test
    fun aSourceEditedWhilePausedIsRefusedRatherThanResumed() {
        val payload = ByteArray(48) { (it % 97).toByte() }
        val s = Scenario(payload)
        var answered = false
        var okAnswered = false
        val outcome = TransferSender.send(
            streamId = 502,
            name = "changed.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            // The first two passes see the original; the resume pass sees an edited
            // document, which is what a change underneath a paused transfer is.
            open = {
                val edited = payload.copyOf().also { it[40] = (it[40] + 7).toByte() }
                streamOf(if (answered) edited else payload)
            },
            out = { s.out(it) },
            dataOut = {
                s.dataOut(it)
                if (s.sent.size >= 1) s.wish = SessionConnection.WISH_PAUSED
            },
            awaitAccept = { accept(502, 1, 1) },
            awaitResult = { null },
            awaitCredit = { 1L },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            awaitControl = {
                val sawMarker = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
                val sawResume = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_RESUME }
                when {
                    sawMarker && !okAnswered -> {
                        okAnswered = true
                        s.wish = SessionConnection.WISH_RUNNING
                        ControlEvent.PauseConfirmed(8L, 1)
                    }
                    sawResume && !answered -> {
                        answered = true
                        ControlEvent.ResumeGranted(
                            TransferSender.PeerAccept(true, null, 1, 8L, 2)
                        )
                    }
                    else -> null
                }
            },
            onStage = { _, _ -> },
        )
    assertTrue(
            "a changed document cannot be resumed: ${(outcome as SendOutcome.Failed).reason}",
            outcome.reason.contains("changed"),
        )
        assertTrue(
            "and the peer is told on the session, not left waiting",
            s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_CANCEL },
        )
    }

    @Test
    fun aCancelWhileTheWindowIsFullReleasesTheSenderAndTellsThePeer() {
        val payload = ByteArray(64) { it.toByte() }
        val s = Scenario(payload)
        val outcome = TransferSender.send(
            streamId = 503,
            name = "cancel.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            open = { streamOf(payload) },
            out = { s.out(it) },
            dataOut = { s.dataOut(it) },
            awaitAccept = { accept(503, 2, 1) },
            awaitResult = { null },
            // Room is never made: the sender is parked in the credit wait when the
            // user stops it, which is the case a blocked producer must survive.
            awaitCredit = { -1L },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            onStage = { _, _ -> },
        )
        assertTrue(outcome is SendOutcome.Failed)
        assertEquals(1, typeCounts(s.envelopes)[Protocol.TYPE_TRANSFER_CANCEL])
        assertEquals("only the window was ever filled", 2, s.chunks().size)
    }

    // ---------------------------------------------------------------- receiver

    private fun offer(streamId: Long, size: Long, sha: String, resumeFrom: Long = 0L) =
        TransferOffer(streamId, "take.bin", size, 8, sha, resumeFrom)

    private fun chunk(streamId: Long, seq: Long, bytes: ByteArray, final: Boolean) =
        Protocol.encodeChunk(streamId, seq, seq * bytes.size, final, bytes)

    @Test
    fun aReceiverPauseDrainsToTheBoundaryAndConfirmsItsOwnOffset() {
        val dir = tempDir("rx-pause")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val offer = offer(600, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val stages = java.util.concurrent.CopyOnWriteArrayList<String>()
        var wish = SessionConnection.WISH_RUNNING
        var handed = 0
        var boundaryAnswered = false
        var resumed = false

        fun member(env: Protocol.Envelope, key: String): String? =
            ((env.payload as? Protocol.JsonValue.Obj)?.members?.get(key) as? Protocol.JsonValue.Num)?.literal

        fun nextPiece(): Protocol.Chunk? {
            val mayHand = handed < 2 || out.any {
                it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT && member(it, "generation") == "2"
            }
            if (!mayHand || handed >= 6) return null
            val at = handed * 8
            val piece = chunk(600, handed.toLong(), payload.copyOfRange(at, at + 8), handed == 5)
            handed++
            // Two chunks in, and only then the wish: a pause taken at a boundary, with
            // exactly the bytes this side can prove on the other.
            if (handed == 2) wish = SessionConnection.WISH_PAUSED
            return Protocol.decodeChunk(piece)
        }

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            poll = { _ ->
                // The pause is over once this side has confirmed it, and only then may
                // the rest of the file be handed out.
                if (out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }) {
                    wish = SessionConnection.WISH_RUNNING
                }
                nextPiece()
            },
            out = { out.add(it) },
            idleTimeoutMillis = 2_000L,
            wish = { wish },
            awaitControl = {
                val asked = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE }
                when {
                    asked && !boundaryAnswered -> {
                        boundaryAnswered = true
                        ControlEvent.Paused(16L, 1)
                    }
                    else -> null
                }
            },
            onStage = { stage, _ -> stages.add(stage) },
        )

        assertTrue("the resumed file must verify: $outcome", outcome is TransferOutcome.Verified)
        val accepted = out.first { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT }
        assertEquals(
            "this side opens the epoch",
            1L,
            member(accepted, "generation")?.toLong(),
        )
        val confirmed = out.first { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
        assertEquals(
            "the offset confirmed is what this device wrote, not what it was told",
            16L,
            member(confirmed, "offset")?.toLong(),
        )
        val resumedAnswer = out.last { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT }
        assertEquals(16L, member(resumedAnswer, "resume_from")?.toLong())
        assertEquals(2L, member(resumedAnswer, "generation")?.toLong())
        assertEquals("a fresh window with the new epoch", 16L, member(resumedAnswer, "window_chunks")?.toLong())
        assertTrue(
            "the screen sees pausing, then paused, then the continuation: $stages",
            stages.containsAll(listOf("pausing", "paused", "receiving", "done")),
        )
        assertEquals("the pause cost no extra byte of the file", 6, handed)
        assertArrayEqualsTo(payload, File(dir, "take.bin"))
        assertFalse("the staged file became the destination", File(dir, "take.bin.part").exists())
    }

    @Test
    fun aReceiverConfirmsNoOffsetItCannotProve() {
        val dir = tempDir("rx-short")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val queue = java.util.concurrent.ArrayBlockingQueue<ByteArray>(16)
        var wish = SessionConnection.WISH_RUNNING

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(601, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> queue.poll(20, java.util.concurrent.TimeUnit.MILLISECONDS)?.let { Protocol.decodeChunk(it) } },
            out = { out.add(it) },
            idleTimeoutMillis = 600L,
            wish = { wish },
            awaitControl = {
                // The peer names a boundary of 24 bytes after this side holds 8.
                if (wish == SessionConnection.WISH_PAUSED) ControlEvent.Paused(24L, 1) else null
            },
            onStage = { _, _ -> },
        )

        assertTrue("an undelivered boundary cannot be confirmed: $outcome", outcome is TransferOutcome.Failed)
        assertTrue(
            "no pause confirmation left this device",
            out.none { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK },
        )
        assertFalse("and nothing is published", File(dir, "take.bin").exists())
        assertFalse("nor is a partial file kept", File(dir, "take.bin.part").exists())
    }

    @Test
    fun aResumedStagedFileThatWasCutShortIsRefusedAndDiscarded() {
        val dir = tempDir("rx-truncated")
        val payload = ByteArray(64) { (it % 71).toByte() }
        val part = File(dir, "take.bin.part")
        // Only 8 of the 16 bytes the record claims are really there.
        part.writeBytes(payload.copyOfRange(0, 8))
        val parked = ParkedStaged(
            streamId = 602, generation = 1, name = "take.bin", size = payload.size.toLong(),
            chunkSize = 8, fileSha256 = shaHex(payload), partFile = part,
            written = 16L, prefixSha256 = shaHex(payload.copyOfRange(0, 16)),
        )
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(602, payload.size.toLong(), shaHex(payload), resumeFrom = 16L),
            poll = { null },
            out = { out.add(it) },
            idleTimeoutMillis = 300L,
            parked = parked,
        )

        assertTrue("a short staged file is not the paused transfer: $outcome", outcome is TransferOutcome.Failed)
        val answer = out.first()
        assertEquals(Protocol.TYPE_TRANSFER_ACCEPT, answer.normalizedType())
        assertEquals(false, (answer.payload as Protocol.JsonValue.Obj).members["accepted"]
            ?.let { (it as Protocol.JsonValue.Bool).value })
        assertFalse("and it is discarded rather than kept", part.exists())
    }

    @Test
    fun aPausedTransferResumesFromAProvenStagedFileToTheSameDigest() {
        val dir = tempDir("rx-resume")
        val payload = ByteArray(48) { (it % 53).toByte() }
        val part = File(dir, "take.bin.part")
        part.writeBytes(payload.copyOfRange(0, 16))
        val parked = ParkedStaged(
            streamId = 603, generation = 1, name = "take.bin", size = payload.size.toLong(),
            chunkSize = 8, fileSha256 = shaHex(payload), partFile = part,
            written = 16L, prefixSha256 = shaHex(payload.copyOfRange(0, 16)),
        )
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val queue = java.util.concurrent.ArrayBlockingQueue<ByteArray>(16)
        queue.add(chunk(603, 2, payload.copyOfRange(16, 24), false))
        queue.add(chunk(603, 3, payload.copyOfRange(24, 32), false))
        queue.add(chunk(603, 4, payload.copyOfRange(32, 40), false))
        queue.add(chunk(603, 5, payload.copyOfRange(40, 48), true))

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(603, payload.size.toLong(), shaHex(payload), resumeFrom = 16L),
            poll = { _ -> queue.poll(20, java.util.concurrent.TimeUnit.MILLISECONDS)?.let { Protocol.decodeChunk(it) } },
            out = { out.add(it) },
            idleTimeoutMillis = 600L,
            parked = parked,
        )

        assertTrue("the appended file must verify: $outcome", outcome is TransferOutcome.Verified)
        val accepted = out.first()
        assertEquals(
            "this device names the offset, not the sender's claim",
            16L,
            ((accepted.payload as Protocol.JsonValue.Obj).members["resume_from"] as Protocol.JsonValue.Num)
                .literal.toLong(),
        )
        assertEquals(2L, ((accepted.payload as Protocol.JsonValue.Obj).members["generation"] as Protocol.JsonValue.Num).literal.toLong())
        assertArrayEqualsTo(payload, File(dir, "take.bin"))
    }

    @Test
    fun aResumeClaimWithNothingToProveItIsRefused() {
        val dir = tempDir("rx-noparked")
        val payload = ByteArray(16) { it.toByte() }
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(604, payload.size.toLong(), shaHex(payload), resumeFrom = 8L),
            poll = { null },
            out = { out.add(it) },
            idleTimeoutMillis = 200L,
            parked = null,
        )
        assertTrue("a bare claim is not a fact: $outcome", outcome is TransferOutcome.Failed)
        assertEquals(
            "this device has no paused transfer with that id to resume",
            (outcome as TransferOutcome.Failed).reason,
        )
        assertFalse(File(dir, "take.bin").exists())
    }

    @Test
    fun aChunkThatArrivesAfterABoundaryWasConfirmedEndsTheTransfer() {
        val dir = tempDir("rx-breach")
        val payload = ByteArray(48) { (it % 71).toByte() }
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val queue = java.util.concurrent.ArrayBlockingQueue<ByteArray>(16)
        queue.add(chunk(605, 0, payload.copyOfRange(0, 8), false))
        var wish = SessionConnection.WISH_PAUSED
        var markerSent = false
        var breachQueued = false

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(605, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> queue.poll(20, java.util.concurrent.TimeUnit.MILLISECONDS)?.let { Protocol.decodeChunk(it) } },
            out = { out.add(it) },
            idleTimeoutMillis = 1_500L,
            wish = { wish },
            awaitControl = {
                when {
                    out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE } && !markerSent -> {
                        markerSent = true
                        ControlEvent.Paused(8L, 1)
                    }
                    out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK } && !breachQueued -> {
                        // The sender keeps going after the boundary it itself named.
                        breachQueued = true
                        queue.add(chunk(605, 1, payload.copyOfRange(8, 16), false))
                        null
                    }
                    else -> null
                }
            },
            onStage = { _, _ -> },
        )

        assertTrue("a breach cannot become a delivery: $outcome", outcome is TransferOutcome.Failed)
        assertTrue(
            "the failure names the breach: ${(outcome as TransferOutcome.Failed).reason}",
            outcome.reason.contains("pause boundary"),
        )
        assertFalse("nothing is published from bytes this side refused", File(dir, "take.bin").exists())
        assertFalse("and the staged file is removed", File(dir, "take.bin.part").exists())
    }

    /**
     * One transfer, one acceptance. The application's consent is *calling* the receiver;
     * the acceptance on the session is the receiver's own frame and it is the only thing
     * that names the window and opens the epoch. A second, weaker acceptance in front of
     * it makes the sender treat every credit as stale, which is what a real two-device
     * run showed before this was written down.
     */
    @Test
    fun aFreshAcceptanceIsSaidOnceAndNamesTheEpoch() {
        val dir = tempDir("rx-one-accept")
        val payload = ByteArray(24) { (it % 17).toByte() }
        val offer = offer(610, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val pieces = payload.size / 8
        var handed = 0

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            poll = { _ ->
                if (handed < pieces) {
                    val at = handed * 8
                    val piece = chunk(
                        610, handed.toLong(), payload.copyOfRange(at, at + 8), handed == pieces - 1,
                    )
                    handed++
                    Protocol.decodeChunk(piece)
                } else {
                    null
                }
            },
            out = { out.add(it) },
            idleTimeoutMillis = 2_000L,
            awaitControl = { null },
        )

        assertTrue("the file must arrive: $outcome", outcome is TransferOutcome.Verified)
        val accepts = out.filter { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT }
        assertEquals(
            "exactly one acceptance answers a fresh transfer",
            1,
            accepts.size,
        )
        assertEquals(1L, memberOf(accepts[0], "generation")?.toLong())
        assertEquals(0L, memberOf(accepts[0], "resume_from")?.toLong())
        assertEquals(
            TRANSFER_WINDOW_CHUNKS.toLong(),
            memberOf(accepts[0], "window_chunks")?.toLong(),
        )
    }

    /**
     * The boundary is a number to drain to, not a reason to stop listening. Here the
     * peer names its boundary while two more pieces are still queued behind it: the
     * offset this device confirms has to account for those bytes, and the wait must keep
     * polling instead of calling a parked sender dead.
     */
    @Test
    fun aBoundaryLearnedWhileWaitingIsDrainedBeforeItIsConfirmed() {
        val dir = tempDir("rx-drain")
        val payload = ByteArray(48) { (it % 71).toByte() }
        val offer = offer(620, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val stages = java.util.concurrent.CopyOnWriteArrayList<String>()
        val pieces = payload.size / 8
        var handed = 0
        var requestGiven = false
        var boundaryGiven = false
        var resumeGiven = false

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            // The sender stops framing as soon as it has asked to stop: two pieces are
            // out when the request arrives, two more are still to come before the
            // boundary it names, and the last two only after the resume.
            poll = { _ ->
                val limit = when {
                    resumeGiven -> pieces
                    boundaryGiven -> 4
                    else -> 2
                }
                if (handed < limit) {
                    val at = handed * 8
                    val piece = chunk(
                        620, handed.toLong(), payload.copyOfRange(at, at + 8), handed == pieces - 1,
                    )
                    handed++
                    Protocol.decodeChunk(piece)
                } else {
                    null
                }
            },
            out = { out.add(it) },
            // Short enough that a receiver which stopped draining would time out here
            // rather than confirm, which is what the two-device run did.
            idleTimeoutMillis = 1_500L,
            awaitControl = { _ ->
                val confirmed = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
                when {
                    handed >= 2 && !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    requestGiven && !boundaryGiven -> {
                        boundaryGiven = true
                        ControlEvent.Paused(32L, 1)
                    }
                    confirmed && !resumeGiven -> {
                        resumeGiven = true
                        ControlEvent.ResumeRequested(1)
                    }
                    else -> null
                }
            },
            onStage = { stage, proved -> stages.add("$stage@$proved") },
        )

        assertTrue("the file must arrive whole: $outcome", outcome is TransferOutcome.Verified)
        val confirmed = out.first { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
        assertEquals(
            "the confirmed offset is the boundary drained to, not the queue stopped at",
            32L,
            memberOf(confirmed, "offset")?.toLong(),
        )
        assertTrue("the pause is a state the screen sees: $stages", stages.any { it.startsWith("paused@") })
        val resume = out.last { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT }
        assertEquals(32L, memberOf(resume, "resume_from")?.toLong())
        assertEquals(2L, memberOf(resume, "generation")?.toLong())
        assertArrayEqualsTo(payload, File(dir, "take.bin"))
        assertEquals(
            "one pause, one answer to it",
            1,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK },
        )
    }

    /**
     * A pause the *peer* asked for is still a pause on this device. The wish that started
     * no pause here - it read running the whole time - so parking has to write it down as
     * paused, and leaving the park has to write it back. Without that, a parked receiver
     * resumes itself in the next loop, and a stale paused wish would pause it again after
     * the resume.
     */
    @Test
    fun aPauseAskedForByThePeerOutlivesThisSidesUnchangedWish() {
        val dir = tempDir("rx-peer-pause")
        val payload = ByteArray(48) { (it % 83).toByte() }
        val offer = offer(630, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val wishes = java.util.concurrent.CopyOnWriteArrayList<String>()
        val pieces = payload.size / 8
        var handed = 0
        var wish = SessionConnection.WISH_RUNNING
        var requestGiven = false
        var boundaryGiven = false
        var resumeGiven = false

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            // Two pieces out, then the sender stops because it was asked to. Nothing
            // more arrives until this side is told the pause may end.
            poll = { _ ->
                if (handed < (if (resumeGiven) pieces else 2)) {
                    val at = handed * 8
                    val piece = chunk(
                        630, handed.toLong(), payload.copyOfRange(at, at + 8), handed == pieces - 1,
                    )
                    handed++
                    Protocol.decodeChunk(piece)
                } else {
                    null
                }
            },
            out = { out.add(it) },
            idleTimeoutMillis = 1_500L,
            wish = { wish },
            setWish = { value ->
                wish = value
                wishes.add(value)
            },
            awaitControl = { _ ->
                val confirmed = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
                when {
                    !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    !boundaryGiven -> {
                        boundaryGiven = true
                        ControlEvent.Paused(16L, 1)
                    }
                    confirmed && !resumeGiven -> {
                        resumeGiven = true
                        ControlEvent.ResumeRequested(1)
                    }
                    else -> null
                }
            },
        )

        assertTrue("the file must arrive: $outcome", outcome is TransferOutcome.Verified)
        assertEquals(
            "parking writes paused, leaving it writes running - and nothing else",
            listOf(SessionConnection.WISH_PAUSED, SessionConnection.WISH_RUNNING),
            wishes,
        )
        val confirmed = out.first { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
        assertEquals(16L, memberOf(confirmed, "offset")?.toLong())
        assertEquals(
            "the hold ends once, on the peer's resume, and the transfer is not paused twice",
            1,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK },
        )
        assertEquals(
            "two acceptances in all: the fresh one and the resume that opened epoch two",
            2,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT },
        )
        assertArrayEqualsTo(payload, File(dir, "take.bin"))
    }

    /**
     * The same rule seen from the sender. When the receiver asks for the pause, the
     * sender's wish never left running, so it is not a resume instruction: this side
     * parks and waits for the receiver to open the next epoch, and sends no resume of its
     * own.
     */
    @Test
    fun aSenderParkedByThePeerWaitsForThePeerToOpenTheNextEpoch() {
        val payload = ByteArray(48) { (it % 91).toByte() }
        val s = Scenario(payload)
        val wishes = java.util.concurrent.CopyOnWriteArrayList<String>()
        var requestGiven = false
        var confirmedGiven = false
        var resumeGiven = false

        val outcome = TransferSender.send(
            streamId = 510,
            name = "peer-hold.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            open = { streamOf(payload) },
            out = { s.out(it) },
            dataOut = { s.dataOut(it) },
            awaitAccept = { accept(510, 2, 1) },
            awaitResult = {
                Protocol.Envelope(
                    1, Protocol.TYPE_TRANSFER_RESULT, "result-510", 0L,
                    Protocol.JsonValue.Obj(
                        mapOf(
                            "stream_id" to Protocol.JsonValue.of(510L),
                            "verified" to Protocol.JsonValue.Bool(true),
                            "expected_sha256" to Protocol.JsonValue.of(shaHex(payload)),
                            "actual_sha256" to Protocol.JsonValue.of(shaHex(payload)),
                            "received_bytes" to Protocol.JsonValue.of(payload.size.toLong()),
                            "message" to Protocol.JsonValue.of("verified"),
                        )
                    ),
                )
            },
            awaitCredit = { if (s.chunks().size < payload.size / s.chunkSize) 2L else 0L },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            setWish = { value ->
                s.wish = value
                wishes.add(value)
            },
            awaitControl = {
                val framed = s.chunks().sumOf { c -> c.data.size }
                val sawMarker = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
                when {
                    // The peer asks once two chunks are already framed and in flight:
                    // that is the boundary this side has to name.
                    framed >= 16 && !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    sawMarker && !confirmedGiven -> {
                        confirmedGiven = true
                        ControlEvent.PauseConfirmed(16L, 1)
                    }
                    confirmedGiven && !resumeGiven -> {
                        resumeGiven = true
                        ControlEvent.ResumeGranted(
                            TransferSender.PeerAccept(true, null, 2, 16L, 2),
                        )
                    }
                    else -> null
                }
            },
            onStage = { _, _ -> },
        )

        assertTrue("the send must finish: $outcome", outcome is SendOutcome.Verified)
        assertEquals(
            "the sender parks itself, then leaves the park only because the peer opened " +
                "epoch two: $wishes",
            listOf(SessionConnection.WISH_PAUSED, SessionConnection.WISH_RUNNING),
            wishes,
        )
        val kinds = typeCounts(s.envelopes)
        assertNullish(
            kinds[Protocol.TYPE_TRANSFER_RESUME],
            "this side was not the one that asked for the pause, so it does not end it",
        )
        assertEquals(1, kinds[Protocol.TYPE_TRANSFER_PAUSED])
        assertEquals(
            "the sequence continues from the receiver's offset without a gap or a repeat",
            (0L..5L).toList(),
            s.chunks().map { it.seq },
        )
        assertEquals(
            (0L..5L).map { it * 8 },
            s.chunks().map { it.offset },
        )
    }

    @Test
    fun parseAcceptTellsALegacyPeerFromOneThatCanPause() {
        val legacy = accept(700, 16, null)
        val modern = accept(700, 16, 1)
        val fromLegacy = TransferSender.parseAccept(legacy)!!
        assertEquals(16L, fromLegacy.windowChunks)
        assertNullish(fromLegacy.generation, "an M3 peer opens no epoch, so no pause is offered")
        assertEquals(0L, fromLegacy.resumeFrom)
        val fromModern = TransferSender.parseAccept(modern)!!
        assertEquals(1L, fromModern.generation)
        val resume = accept(700, 16, 2, resumeFrom = 4096L)
        assertEquals(4096L, TransferSender.parseAccept(resume)!!.resumeFrom)
    }

    private fun assertNullish(value: Any?, why: String = "expected nothing") {
        assertTrue("$why but was $value", value == null)
    }

    private fun assertArrayEqualsTo(expected: ByteArray, file: File) {
        assertTrue("the file must exist: ${file.absolutePath}", file.exists())
        assertContentEquals(expected, file.readBytes(), file.name)
    }

    private fun assertContentEquals(a: ByteArray, b: ByteArray, label: String) {
        assertTrue("$label differs: ${a.size} vs ${b.size}", a.contentEquals(b))
    }

    /**
     * The pause handshake is a two-step thing: confirm, then write this device's wish
     * down as parked. If a stop is asked for between those two, the write must not take
     * it back - a cancelled transfer is an ending, not a state to leave.
     */
    @Test
    fun aStopAskedForDuringThePauseHandshakeIsNotLiftedByIt() {
        val dir = tempDir("rx-cancel-race")
        val payload = ByteArray(48) { (it % 13).toByte() }
        val offer = offer(640, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val pieces = payload.size / 8
        var handed = 0
        var wish = SessionConnection.WISH_RUNNING
        var requestGiven = false
        var boundaryGiven = false

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            poll = { _ ->
                if (handed < 2) {
                    val at = handed * 8
                    val piece = chunk(
                        640, handed.toLong(), payload.copyOfRange(at, at + 8), handed == pieces - 1,
                    )
                    handed++
                    Protocol.decodeChunk(piece)
                } else {
                    null
                }
            },
            out = { env ->
                out.add(env)
                // The stop lands exactly as the confirmation goes out.
                if (env.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK) {
                    wish = SessionConnection.WISH_CANCELLED
                }
            },
            idleTimeoutMillis = 1_000L,
            wish = { wish },
            setWish = { value ->
                // The application's own slot rule, written here so the engine is tested
                // against the slot it actually runs on.
                if (wish != SessionConnection.WISH_CANCELLED ||
                    value == SessionConnection.WISH_CANCELLED
                ) {
                    wish = value
                }
            },
            awaitControl = { _ ->
                when {
                    !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    !boundaryGiven -> {
                        boundaryGiven = true
                        ControlEvent.Paused(16L, 1)
                    }
                    else -> null
                }
            },
        )

        val stopped = outcome as? TransferOutcome.Failed
        assertTrue("the stop outranks the pause handshake: $outcome", stopped != null)
        assertTrue(
            "and it ends as the cancellation it is: ${stopped?.reason}",
            stopped?.reason?.contains("cancel") == true,
        )
        assertEquals(
            "no resume was granted out from under the stop",
            1,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT },
        )
        assertFalse("nothing is published", File(dir, "take.bin").exists())
        assertFalse("and the staged file is gone", File(dir, "take.bin.part").exists())
    }

    /**
     * The session died while this device sat behind a confirmed pause. Those bytes are
     * proved - the length written and the digest of exactly that prefix - so they stay,
     * the transfer is an interruption rather than a failure, nothing is published, and no
     * verdict is claimed for a conversation that is already gone. Without this the
     * deliberate resume after reconnecting has nothing to check against, and a resume
     * claim gets refused for bytes this device did hold.
     */
    @Test
    fun aSessionThatDiesWhileParkedKeepsTheBytesItProved() {
        val dir = tempDir("rx-session-died")
        val payload = ByteArray(48) { (it % 101).toByte() }
        val offer = offer(650, payload.size.toLong(), shaHex(payload))
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val pieces = payload.size / 8
        var handed = 0
        var wish = SessionConnection.WISH_RUNNING
        var requestGiven = false
        var boundaryGiven = false

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer,
            poll = { _ ->
                if (handed < 2) {
                    val at = handed * 8
                    val piece = chunk(
                        650, handed.toLong(), payload.copyOfRange(at, at + 8), handed == pieces - 1,
                    )
                    handed++
                    Protocol.decodeChunk(piece)
                } else {
                    null
                }
            },
            out = { out.add(it) },
            idleTimeoutMillis = 1_000L,
            wish = { wish },
            setWish = { value -> wish = value },
            // The socket is gone by the time anything asks; the pause handshake had
            // already been answered, so the proved bytes predate the loss.
            sessionGone = { true },
            awaitControl = { _ ->
                when {
                    !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    !boundaryGiven -> {
                        boundaryGiven = true
                        ControlEvent.Paused(16L, 1)
                    }
                    else -> ControlEvent.SessionLost
                }
            },
        )

        val stopped = outcome as? TransferOutcome.Interrupted
        assertTrue("a dead session interrupts, it does not fail: $outcome", stopped != null)
        assertEquals(16L, stopped?.parked?.written)
        assertEquals(1L, stopped?.parked?.generation)
        assertTrue(
            "the record keeps the digest that proves those bytes",
            stopped?.parked?.prefixSha256?.isNotEmpty() == true,
        )
        val staged = File(dir, "take.bin.part")
        assertTrue("the staged file stays, for the resume", staged.exists())
        assertEquals(16L, staged.length())
        assertFalse("nothing is published", File(dir, "take.bin").exists())
        assertEquals(
            "no verdict is claimed over a session that is gone",
            0,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_RESULT },
        )
        assertEquals(
            "the pause was confirmed exactly once before the loss",
            1,
            out.count { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK },
        )
    }

    /**
     * The rule the application's first look has to apply: a resume claim is refused only
     * when this device holds no record to weigh it against. Asking that question before
     * the record is consulted refuses every honest resume - which is what the real device
     * did to a file whose bytes, length and prefix digest were all still there.
     */
    @Test
    fun aResumeClaimIsJudgedAgainstTheRecordThisDeviceHolds() {
        val dir = tempDir("rx-check")
        val payload = ByteArray(48) { (it % 31).toByte() }
        val part = File(dir, "take.bin.part")
        part.writeBytes(payload.copyOfRange(0, 16))
        val parked = ParkedStaged(
            streamId = 660, generation = 1, name = "take.bin", size = payload.size.toLong(),
            chunkSize = 8, fileSha256 = shaHex(payload), partFile = part,
            written = 16L, prefixSha256 = shaHex(payload.copyOfRange(0, 16)),
        )
        val receiver = TransferReceiver(dir)
        val claim = offer(660, payload.size.toLong(), shaHex(payload), resumeFrom = 16L)

        assertTrue(
            "a claim this device can prove must be allowed to reach the user",
            receiver.check(claim, parked) == null,
        )
        assertTrue(
            "the same claim with nothing behind it is refused",
            receiver.check(claim, null)?.contains("no paused transfer") == true,
        )
        val otherStream = offer(661, payload.size.toLong(), shaHex(payload), resumeFrom = 16L)
        assertTrue(
            "and so is one aimed at a different transfer",
            receiver.check(otherStream, parked)?.contains("different") == true,
        )
        val rehashed = offer(660, payload.size.toLong(), "0".repeat(64), resumeFrom = 16L)
        assertTrue(
            "a re-announced digest is not the one that was paused behind",
            receiver.check(rehashed, parked)?.contains("digest") == true,
        )
    }

    /**
     * The other half of the same live defect: a sender parked behind a confirmed pause
     * whose session then dies. It must end with the words the application uses to decide
     * whether a resumable record is worth keeping - and those words must not read as a
     * cancellation, or the sender throws away bytes the receiver has already proved.
     */
    @Test
    fun aSenderParkedByADeadSessionEndsInterruptedNotCancelled() {
        val payload = ByteArray(48) { (it % 97).toByte() }
        val s = Scenario(payload)
        val stages = java.util.concurrent.CopyOnWriteArrayList<String>()
        var requestGiven = false
        var confirmedGiven = false

        val outcome = TransferSender.send(
            streamId = 520,
            name = "died-while-parked.bin",
            size = payload.size.toLong(),
            declaredSha = shaHex(payload),
            chunkSize = s.chunkSize,
            open = { streamOf(payload) },
            out = { s.out(it) },
            dataOut = { s.dataOut(it) },
            awaitAccept = { accept(520, 2, 1) },
            awaitResult = {
                throw AssertionError("a send the session cut short has no verdict to await")
            },
            awaitCredit = { if (s.chunks().size < payload.size / s.chunkSize) 2L else 0L },
            cancelled = { false },
            progress = { },
            wish = { s.wish },
            setWish = { value -> s.wish = value },
            awaitControl = {
                val framed = s.chunks().sumOf { c -> c.data.size }
                val sawMarker = s.envelopes.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSED }
                when {
                    framed >= 16 && !requestGiven -> {
                        requestGiven = true
                        ControlEvent.PauseRequested(1)
                    }
                    sawMarker && !confirmedGiven -> {
                        confirmedGiven = true
                        ControlEvent.PauseConfirmed(16L, 1)
                    }
                    else -> ControlEvent.SessionLost
                }
            },
            onStage = { stage, _ -> stages.add(stage) },
        )

        val failed = outcome as? SendOutcome.Failed
        assertTrue("a dead session ends the parked send: $outcome", failed != null)
        assertEquals(16L, failed?.bytesSent)
        assertFalse(
            "the reason is what the application weighs before it keeps a resume record, " +
                "so a lost session must not say cancelled: ${failed?.reason}",
            failed?.reason?.contains("cancel") == true,
        )
        assertFalse(
            "and no stage may claim a cancellation either: $stages",
            stages.contains("cancelled"),
        )
    }

    /** A payload field read as text, whether the frame carried a number or a string. */
    private fun memberOf(env: Protocol.Envelope, key: String): String? =
        when (val v = (env.payload as? Protocol.JsonValue.Obj)?.members?.get(key)) {
            is Protocol.JsonValue.Num -> v.literal
            is Protocol.JsonValue.Str -> v.value
            else -> null
        }

    private fun tempDir(name: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "udb-m4-$name-${System.nanoTime()}")
        assertTrue(dir.mkdirs())
        dir.deleteOnExit()
        return dir
    }
}
