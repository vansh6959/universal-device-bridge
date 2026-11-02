package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * M0 demultiplexing on Android.
 *
 * `SocketPipe.receive()` used to pull frames off one shared queue and throw away
 * anything that was not a control frame, so a peer's first data frame vanished and
 * the session then timed out. These tests pin the replacement behaviour: both
 * kinds are surfaced, neither starves the other, buffers stay bounded, and a
 * malformed frame is reported rather than ignored.
 *
 * They drive [SessionConnection] over the in-memory [QueuePipe], which is the same
 * seam the production socket uses, so nothing here is mocked at the level under
 * test.
 */
class DemuxTest {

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

    private fun newConnection(pipe: MessagePipe): Pair<SessionConnection, Thread> {
        val conn = SessionConnection.adopted(
            pipe = pipe,
            peerDeviceId = "peer-device",
            sessionId = "sess-demux",
            trace = SessionTrace("sess-demux", "local-device", "peer-device", "inbound"),
        )
        val reader = Thread { conn.readLoop() }
        reader.isDaemon = true
        return conn to reader
    }

    private fun chunk(streamId: Long = 5, seq: Long = 0, offset: Long = 0, body: String = "chunk"): ByteArray =
        Protocol.encodeChunk(streamId, seq, offset, false, body.toByteArray(Charsets.UTF_8))

    @Test
    fun dataFramesAreSurfacedInsteadOfDiscarded() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        pipe.deliverData(chunk())
        reader.start()

        val got = conn.pollDataFrame(3_000)
        assertNotNull("an inbound data frame must reach the consumer", got)
        assertEquals(5L, got!!.streamId)
        assertEquals(0L, got.offset)
        assertByteArraysEqual("chunk".toByteArray(Charsets.UTF_8), got.data)
        assertTrue("the chunk digest must survive framing", got.verify())
        assertEquals(DeviceState.CONNECTED, conn.state)
        assertTrue(
            "an accepted chunk must be visible in the correlated log: $lines",
            lines.any { it.contains("ev=data_recv") && it.contains("sid=sess-demux") },
        )
        conn.disconnectGracefully()
        reader.join(5_000)
    }

    @Test
    fun controlFramesStillReachTheControlHandler() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        reader.start()

        pipe.deliver(SessionConnection.pingEnvelope())
        var pong: Protocol.Envelope? = null
        val deadline = System.currentTimeMillis() + 3_000
        while (pong == null && System.currentTimeMillis() < deadline) {
            pong = pipe.allSent().firstOrNull { it.normalizedType() == Protocol.TYPE_PONG }
            if (pong == null) Thread.sleep(20)
        }
        assertNotNull("a ping must still be answered with a pong", pong)
        assertEquals(Protocol.TYPE_PING, pong!!.id)
        conn.disconnectGracefully()
        reader.join(5_000)
    }

    @Test
    fun mixedControlAndDataTrafficIsHandledTogether() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        reader.start()

        pipe.deliverData(chunk(seq = 0, body = "a"))
        pipe.deliver(SessionConnection.pingEnvelope())
        pipe.deliverData(chunk(seq = 1, body = "b"))

        val first = conn.pollDataFrame(3_000)
        val second = conn.pollDataFrame(3_000)
        assertNotNull("the first chunk must arrive", first)
        assertNotNull("a control frame between chunks must not swallow the next one", second)
        assertByteArraysEqual("a".toByteArray(Charsets.UTF_8), first!!.data)
        assertByteArraysEqual("b".toByteArray(Charsets.UTF_8), second!!.data)

        var pongSeen = false
        val deadline = System.currentTimeMillis() + 3_000
        while (!pongSeen && System.currentTimeMillis() < deadline) {
            pongSeen = pipe.allSent().any { it.normalizedType() == Protocol.TYPE_PONG }
            if (!pongSeen) Thread.sleep(20)
        }
        assertTrue("the heartbeat path must keep working alongside data", pongSeen)
        assertEquals(DeviceState.CONNECTED, conn.state)
        conn.disconnectGracefully()
        reader.join(5_000)
    }

    @Test
    fun aMalformedDataFrameEndsTheSessionWithAnExplicitReason() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        reader.start()

        pipe.deliverData(byteArrayOf(1, 2, 3))
        val deadline = System.currentTimeMillis() + 3_000
        while (conn.state == DeviceState.CONNECTED && System.currentTimeMillis() < deadline) {
            Thread.sleep(20)
        }
        assertTrue(
            "an undecodable chunk must be a visible failure, not a silent skip",
            conn.state != DeviceState.CONNECTED,
        )
        reader.join(5_000)
    }

    @Test
    fun anOverrunDataBufferIsCountedAndTheSessionSurvives() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        reader.start()

        // More chunks than the hand-off queue holds, and nobody consumes them.
        val flood = SessionConnection.MAX_HANDED_DATA + 8
        repeat(flood) { pipe.deliverData(chunk(seq = it.toLong(), body = "x$it")) }

        val deadline = System.currentTimeMillis() + 3_000
        while (conn.dataDropped == 0L && System.currentTimeMillis() < deadline) Thread.sleep(20)
        assertTrue(
            "refused chunks must be counted, never silently discarded",
            conn.dataDropped > 0L,
        )
        assertTrue(
            "the refusal reason must be in the log: $lines",
            lines.any { it.contains("ev=data_dropped_window_violation") },
        )
        assertEquals(
            "an overrun is a peer ignoring the window, not a protocol error on this side",
            DeviceState.CONNECTED,
            conn.state,
        )
        // The control path is unaffected by the overrun.
        pipe.deliver(SessionConnection.pingEnvelope())
        var pongSeen = false
        val until = System.currentTimeMillis() + 3_000
        while (!pongSeen && System.currentTimeMillis() < until) {
            pongSeen = pipe.allSent().any { it.normalizedType() == Protocol.TYPE_PONG }
            if (!pongSeen) Thread.sleep(20)
        }
        assertTrue("heartbeats must not be starved by data backpressure", pongSeen)
        conn.disconnectGracefully()
        reader.join(5_000)
    }

    @Test
    fun nothingIsReportedWhenNoDataHasArrived() {
        val pipe = QueuePipe()
        val (conn, _) = newConnection(pipe)
        assertNull(conn.pollDataFrame(0))
        assertEquals(0L, conn.dataDropped)
    }

    private fun assertByteArraysEqual(expected: ByteArray, actual: ByteArray) {
        assertTrue(
            "expected ${expected.toList()} got ${actual.toList()}",
            expected.contentEquals(actual),
        )
    }
}
