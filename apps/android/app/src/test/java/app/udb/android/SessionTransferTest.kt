package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.After
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * A transfer on a live session, end to end on Android.
 *
 * These tests drive the real [SessionConnection] reader over the in-memory
 * [QueuePipe] - the same seam the production socket uses - with the real
 * [TransferReceiver]. They pin the properties that matter for M1: an offer only
 * becomes a file after the user accepts, heartbeats keep being answered while a
 * file is arriving on the same socket, a cancellation leaves nothing behind, and
 * the session is still `CONNECTED` and usable afterwards.
 */
class SessionTransferTest {

    private val lines = ArrayList<String>()
    private lateinit var directory: File

    @Before
    fun setUp() {
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
        directory = Files.createTempDirectory("udb-session-transfer").toFile()
    }

    @After
    fun tearDown() {
        SessionLog.sink = { }
        directory.deleteRecursively()
    }

    private fun connection(pipe: MessagePipe): Pair<SessionConnection, Thread> {
        val conn = SessionConnection.adopted(
            pipe = pipe,
            peerDeviceId = "peer-windows",
            sessionId = "sess-transfer",
            trace = SessionTrace("sess-transfer", "local-android", "peer-windows", "outbound"),
        )
        val reader = Thread { conn.readLoop() }
        reader.isDaemon = true
        return conn to reader
    }

    private fun beginEnvelope(
        streamId: Long,
        name: String,
        size: Long,
        chunkSize: Int,
        sha: String,
    ) = Protocol.Envelope(
        1,
        Protocol.TYPE_TRANSFER_BEGIN,
        "begin-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "name" to Protocol.JsonValue.of(name),
                "size" to Protocol.JsonValue.of(size),
                "chunk_size" to Protocol.JsonValue.of(chunkSize),
                "file_sha256" to Protocol.JsonValue.of(sha),
                "resume_from" to Protocol.JsonValue.of(0L),
                "mime" to Protocol.JsonValue.JsonNull,
            )
        ),
    )

    private fun cancelEnvelope(streamId: Long) = Protocol.Envelope(
        1,
        Protocol.TYPE_TRANSFER_CANCEL,
        "cancel-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(mapOf("stream_id" to Protocol.JsonValue.of(streamId))),
    )

    private fun chunkOf(streamId: Long, seq: Long, offset: Long, body: ByteArray, final: Boolean) =
        Protocol.encodeChunk(streamId, seq, offset, final, body)

    private fun ping(id: String) =
        Protocol.Envelope(1, Protocol.TYPE_PING, id, System.currentTimeMillis(), Protocol.JsonValue.JsonNull)

    private fun hasType(pipe: QueuePipe, type: String): Boolean =
        pipe.allSent().any { it.normalizedType() == type }

    @Test
    fun anOfferSurfacesFromTheReaderAndNothingIsWrittenBeforeTheUserAccepts() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        val payload = "hello".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        val receiver = TransferReceiver(directory)

        pipe.deliver(beginEnvelope(9, "note.txt", payload.size.toLong(), 4096, sha))
        reader.start()

        val envelope = conn.takeTransferOffer(3_000)
        assertNotNull("the reader must surface a transfer_begin", envelope)
        val offer = receiver.offerFrom(envelope!!)
        assertNotNull(offer)
        assertNull("a valid offer must reach the user, not be refused", receiver.check(offer!!))

        // The user has not decided, so: no acceptance sent, and no file created.
        assertFalse(hasType(pipe, Protocol.TYPE_TRANSFER_ACCEPT))
        assertEquals(emptyList<String>(), directory.list()?.sorted())
    }

    @Test
    fun anAcceptedTransferWritesThroughTheSameQueueTheReaderFills() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        val payload = "01234567".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        val receiver = TransferReceiver(directory)
        val offer = TransferOffer(9, "note.txt", payload.size.toLong(), 4, sha, 0)

        reader.start()
        // The acceptance goes out first - the sender only then starts streaming.
        conn.sendTransferFrame(receiver.acceptEnvelope(offer, true, null))
        pipe.deliverData(chunkOf(9, 0, 0, payload.copyOfRange(0, 4), false))
        pipe.deliverData(chunkOf(9, 1, 4, payload.copyOfRange(4, 8), true))

        val outcome = receiver.receiveChunks(
            offer,
            poll = { wait -> conn.pollDataFrame(wait) },
            cancelled = { conn.isTransferCancelled(offer.streamId) },
            idleTimeoutMillis = 3_000,            out = { conn.sendTransferFrame(it) },
        )
        assertTrue("expected verification, got $outcome", outcome is TransferOutcome.Verified)
        val verified = outcome as TransferOutcome.Verified
        assertEquals(sha, verified.sha256)
        assertArrayEqualsSafe(payload, verified.file.readBytes())
        assertTrue("the acceptance must have crossed the wire", hasType(pipe, Protocol.TYPE_TRANSFER_ACCEPT))
        assertTrue("the result must have crossed the wire", hasType(pipe, Protocol.TYPE_TRANSFER_RESULT))
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun heartbeatsAreAnsweredWhileAFileIsArriving() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        val payload = "01234567".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        val receiver = TransferReceiver(directory)
        val offer = TransferOffer(10, "beat.bin", payload.size.toLong(), 4, sha, 0)

        reader.start()
        conn.sendTransferFrame(receiver.acceptEnvelope(offer, true, null))
        pipe.deliverData(chunkOf(10, 0, 0, payload.copyOfRange(0, 4), false))
        // A ping lands in the middle of the file. The reader owns the socket and
        // must still answer it while the receiver waits for the next chunk.
        pipe.deliver(ping("p-mid-transfer"))
        pipe.deliverData(chunkOf(10, 1, 4, payload.copyOfRange(4, 8), true))

        val outcome = receiver.receiveChunks(
            offer,
            poll = { wait -> conn.pollDataFrame(wait) },
            idleTimeoutMillis = 4_000,            out = { conn.sendTransferFrame(it) },
        )
        assertTrue("$outcome", outcome is TransferOutcome.Verified)

        val pongs = pipe.allSent().filter { it.normalizedType() == Protocol.TYPE_PONG }
        assertEquals("the mid-transfer ping must be answered", 1, pongs.size)
        // A pong answers the ping it came from, by id.
        assertEquals("p-mid-transfer", pongs[0].id)
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun aCancelledTransferLeavesNoFileAndKeepsTheSession() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        val payload = "01234567".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        val receiver = TransferReceiver(directory)
        val offer = TransferOffer(11, "cut.bin", payload.size.toLong(), 4, sha, 0)

        reader.start()
        conn.sendTransferFrame(receiver.acceptEnvelope(offer, true, null))
        pipe.deliverData(chunkOf(11, 0, 0, payload.copyOfRange(0, 4), false))
        pipe.deliver(cancelEnvelope(11))

        val outcome = receiver.receiveChunks(
            offer,
            poll = { wait -> conn.pollDataFrame(wait) },
            cancelled = { conn.isTransferCancelled(offer.streamId) },
            idleTimeoutMillis = 2_000,            out = { conn.sendTransferFrame(it) },
        )
        assertTrue("expected a failure, got $outcome", outcome is TransferOutcome.Failed)
        assertEquals("a cancelled transfer must not publish", emptyList<String>(), directory.list()?.sorted())
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun theSessionCarriesASecondTransferAfterTheFirst() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val receiver = TransferReceiver(directory)

        val first = "first".toByteArray()
        val firstSha = Protocol.hex(Protocol.sha256(first))
        pipe.deliver(beginEnvelope(12, "one.txt", first.size.toLong(), 4096, firstSha))
        val offered = conn.takeTransferOffer(3_000)
        assertNotNull(offered)
        val offer1 = receiver.offerFrom(offered!!)!!
        conn.sendTransferFrame(receiver.acceptEnvelope(offer1, true, null))
        pipe.deliverData(chunkOf(12, 0, 0, first, true))
        assertTrue(
            receiver.receiveChunks(offer1, out = { conn.sendTransferFrame(it) }, poll = { conn.pollDataFrame(it) }, idleTimeoutMillis = 3_000)
                is TransferOutcome.Verified,
        )

        // A second offer on the same session, which the reader must surface too.
        val second = "second".toByteArray()
        val secondSha = Protocol.hex(Protocol.sha256(second))
        pipe.deliver(beginEnvelope(13, "two.txt", second.size.toLong(), 4096, secondSha))
        val next = conn.takeTransferOffer(3_000)
        assertNotNull("a session must stay able to receive another transfer", next)
        val offer2 = receiver.offerFrom(next!!)!!
        assertEquals(13L, offer2.streamId)
        conn.sendTransferFrame(receiver.acceptEnvelope(offer2, true, null))
        pipe.deliverData(chunkOf(13, 0, 0, second, true))
        val outcome2 = receiver.receiveChunks(offer2, out = { conn.sendTransferFrame(it) }, poll = { conn.pollDataFrame(it) }, idleTimeoutMillis = 3_000)
        assertTrue("$outcome2", outcome2 is TransferOutcome.Verified)
        assertEquals(DeviceState.CONNECTED, conn.state)
        assertEquals(2, directory.list()?.size)
    }

    @Test
    fun aRefusedOfferIsAnsweredWithoutTouchingTheDisk() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val receiver = TransferReceiver(directory)
        // A resume: this milestone does not support it, so it must be refused
        // before any byte is asked for.
        val offer = TransferOffer(14, "resume.bin", 8, 4, "0".repeat(64), resumeFrom = 4)
        conn.sendTransferFrame(
            receiver.acceptEnvelope(offer, false, receiver.check(offer) ?: "unreasonable")
        )

        val declined = pipe.allSent().first { it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT }
        val members = (declined.payload as Protocol.JsonValue.Obj).members
        assertEquals(false, (members["accepted"] as Protocol.JsonValue.Bool).value)
        assertTrue((members["reason"] as Protocol.JsonValue.Str).value.contains("resume"))
        assertEquals(emptyList<String>(), directory.list()?.sorted())
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun transferOutcomesAreWrittenToTheSharedSessionLogForCorrelation() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        val payload = "logme".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        val receiver = TransferReceiver(directory)
        val offer = TransferOffer(15, "log.bin", payload.size.toLong(), 4096, sha, 0)
        reader.start()
        conn.sendTransferFrame(receiver.acceptEnvelope(offer, true, null))
        pipe.deliverData(chunkOf(15, 0, 0, payload, true))
        receiver.receiveChunks(offer, out = { conn.sendTransferFrame(it) }, poll = { conn.pollDataFrame(it) }, idleTimeoutMillis = 3_000)

        // The session trace counts data frames, and its line format is the one the
        // desktop prints, keyed by the same `sid=`.
        val dataLine = synchronized(lines) { lines.firstOrNull { it.contains("ev=data_recv") } }
        assertNotNull("a received data frame must appear in the session log", dataLine)
        assertTrue(dataLine!!.contains("sid=sess-transfer"))
    }

    private fun assertArrayEqualsSafe(a: ByteArray, b: ByteArray) {
        assertEquals(a.size.toLong(), b.size.toLong())
        for (i in a.indices) assertEquals(a[i], b[i])
    }

    // ---------- M2: this device sending ----------

    private fun acceptFor(streamId: Long, accepted: Boolean) = Protocol.Envelope(
        1,
        Protocol.TYPE_TRANSFER_ACCEPT,
        "accept-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "accepted" to Protocol.JsonValue.Bool(accepted),
                "reason" to (if (accepted) Protocol.JsonValue.JsonNull else Protocol.JsonValue.of("user declined")),
            )
        ),
    )

    private fun resultFor(streamId: Long, verified: Boolean, sha: String, bytes: Long) = Protocol.Envelope(
        1,
        Protocol.TYPE_TRANSFER_RESULT,
        "result-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "verified" to Protocol.JsonValue.Bool(verified),
                "expected_sha256" to Protocol.JsonValue.of(sha),
                "actual_sha256" to Protocol.JsonValue.of(sha),
                "received_bytes" to Protocol.JsonValue.of(bytes),
                "message" to Protocol.JsonValue.of(if (verified) "verified" else "failed"),
            )
        ),
    )

    /**
     * Send through the real session: the reader must hand the peer's acceptance
     * and verdict to the sender, and the file's chunks must leave as data frames.
     */
    @Test
    fun anOutgoingFileLeavesAsDataFramesAndIsAnsweredThroughTheReader() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val payload = ByteArray(20) { (it % 11).toByte() }
        val sha = Protocol.hex(Protocol.sha256(payload))

        // The peer answers, over the wire, while the sender is waiting.
        pipe.deliver(acceptFor(21, true))
        pipe.deliver(resultFor(21, true, sha, payload.size.toLong()))

        val outcome = TransferSender.send(
            streamId = 21,
            name = "from-phone.bin",
            size = payload.size.toLong(),
            declaredSha = sha,
            chunkSize = 8,
            open = { java.io.ByteArrayInputStream(payload) },
            out = { conn.sendTransferFrame(it) },
            dataOut = { conn.sendTransferChunk(it) },
            awaitAccept = { wait -> conn.takeTransferReply(wait) },
            awaitResult = { wait -> conn.takeTransferReply(wait) },
            awaitCredit = { 0L },
            cancelled = { conn.state != DeviceState.CONNECTED },
            progress = {},
        )

        assertTrue("$outcome", outcome is SendOutcome.Verified)
        val chunks = pipe.sentData().map { Protocol.decodeChunk(it) }
        assertEquals(3, chunks.size)
        var expected = 0L
        for ((i, c) in chunks.withIndex()) {
            assertEquals(21L, c.streamId)
            assertEquals(expected, c.offset)
            assertEquals(i.toLong(), c.seq)
            assertTrue(c.verify())
            expected += c.data.size
        }
        assertTrue(chunks.last().final)
        val types = pipe.allSent().map { it.normalizedType() }
        assertEquals(
            listOf(Protocol.TYPE_TRANSFER_BEGIN, Protocol.TYPE_TRANSFER_COMPLETE),
            types.filter { it.startsWith("transfer") },
        )
        assertEquals("the session must survive its own send", DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun aPeerRefusalIsDeliveredToTheSenderAndProducesNoDataFrames() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val payload = "nothing".toByteArray()
        pipe.deliver(acceptFor(22, false))

        val outcome = TransferSender.send(
            streamId = 22,
            name = "refused.bin",
            size = payload.size.toLong(),
            declaredSha = Protocol.hex(Protocol.sha256(payload)),
            chunkSize = 8,
            open = { java.io.ByteArrayInputStream(payload) },
            out = { conn.sendTransferFrame(it) },
            dataOut = { conn.sendTransferChunk(it) },
            awaitAccept = { wait -> conn.takeTransferReply(wait) },
            awaitResult = { wait -> conn.takeTransferReply(wait) },
            awaitCredit = { 0L },
            cancelled = { conn.state != DeviceState.CONNECTED },
            progress = {},
        )

        assertTrue("$outcome", outcome is SendOutcome.Declined)
        assertEquals("a refusal must not be answered with bytes", 0, pipe.sentData().size)
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun aSessionThatDiesMidSendStopsInsteadOfStreamingIntoTheVoid() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val payload = ByteArray(64)
        pipe.deliver(acceptFor(23, true))

        val outcome = TransferSender.send(
            streamId = 23,
            name = "dying.bin",
            size = payload.size.toLong(),
            declaredSha = Protocol.hex(Protocol.sha256(payload)),
            chunkSize = 8,
            open = { java.io.ByteArrayInputStream(payload) },
            out = { conn.sendTransferFrame(it) },
            dataOut = { conn.sendTransferChunk(it) },
            awaitAccept = { wait -> conn.takeTransferReply(wait) },
            awaitResult = { wait -> conn.takeTransferReply(wait) },
            awaitCredit = { 0L },
            // The socket is pulled out from under the transfer after the first
            // chunk has gone out.
            cancelled = { conn.state != DeviceState.CONNECTED },
            progress = { if (it >= 8L) conn.disconnectGracefully("test: socket lost") },
        )

        assertTrue("expected a failure, got $outcome", outcome is SendOutcome.Failed)
        assertTrue(
            "the sender must stop once the session is gone",
            pipe.sentData().size < 8,
        )
    }

    @Test
    fun aSessionThatSentAFileCanStillReceiveOne() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.start()
        val payload = "sent".toByteArray()
        val sha = Protocol.hex(Protocol.sha256(payload))
        pipe.deliver(acceptFor(24, true))
        pipe.deliver(resultFor(24, true, sha, payload.size.toLong()))
        TransferSender.send(
            streamId = 24,
            name = "out.bin",
            size = payload.size.toLong(),
            declaredSha = sha,
            chunkSize = 8,
            open = { java.io.ByteArrayInputStream(payload) },
            out = { conn.sendTransferFrame(it) },
            dataOut = { conn.sendTransferChunk(it) },
            awaitAccept = { conn.takeTransferReply(it) },
            awaitResult = { conn.takeTransferReply(it) },
            awaitCredit = { 0L },
            cancelled = { false },
            progress = {},
        )

        // M1 must still work on the same session: an inbound offer surfaces to the
        // reader's offer queue, not the sender's reply queue.
        val receiver = TransferReceiver(directory)
        val begin = beginEnvelope(25, "inbound.txt", payload.size.toLong(), 4096, sha)
        pipe.deliver(begin)
        val offered = conn.takeTransferOffer(3_000)
        assertNotNull("an inbound offer must still reach the user after a send", offered)
        assertEquals(25L, receiver.offerFrom(offered!!)?.streamId)
        assertEquals(DeviceState.CONNECTED, conn.state)
    }

    @Test
    fun aSessionWithAClosedPipeStopsClaimingItCanCarryBytes() {
        val pipe = QueuePipe()
        val (conn, reader) = connection(pipe)
        reader.isDaemon = true
        reader.start()
        assertTrue("a live pipe is a usable session", conn.socketOpen)
        pipe.open = false
        assertFalse(
            "a dead pipe must never be handed to a sender: the file picker can leave " +
                "the session closed by the time the choice comes back",
            conn.socketOpen,
        )
    }
}
