package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Android clipboard seam: the reader hands `clipboard_set` to a bounded queue
 * that always has a consumer, overflow is counted rather than silent, and
 * `clipboard_get` remains inert.
 *
 * Driven over the in-memory [QueuePipe], the same seam the production socket uses,
 * so nothing here is mocked at the level under test. The rule that a queue is never
 * added without its consumer is the one `41ecddb` established for transfer offers;
 * these tests keep it true for clipboard.
 */
class ClipboardSeamTest {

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
            sessionId = "sess-clip",
            trace = SessionTrace("sess-clip", "local-device", "peer-device", "inbound"),
        )
        val reader = Thread { conn.readLoop() }
        reader.isDaemon = true
        return conn to reader
    }

    private fun clipEnvelope(rev: Long, text: String = "hello"): Protocol.Envelope =
        Protocol.clipboardSet(
            id = "c$rev",
            ts = 0,
            rev = rev,
            text = text,
            sha256 = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8))),
            sensitive = false,
        )

    @Test
    fun aClipboardItemIsHandedToTheConsumerThatReadsIt() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        pipe.deliver(clipEnvelope(1))
        reader.start()

        val got = conn.takeClipboardItem(3_000)
        assertNotNull("the reader must hand the item to a consumer, not swallow it", got)
        assertEquals(Protocol.TYPE_CLIPBOARD_SET, got!!.normalizedType())
        assertEquals(0L, conn.clipboardDropped)
    }

    @Test
    fun anOverflowedClipboardQueueIsCountedAndLogged() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        repeat(SessionConnection.CLIPBOARD_QUEUE_CAPACITY + 4) { i ->
            pipe.deliver(clipEnvelope(i.toLong()))
        }
        reader.start()

        val deadline = System.currentTimeMillis() + 3_000
        while (conn.clipboardDropped == 0L && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertTrue(
            "dropping a clipboard item without a counter is the silent-swallow defect again",
            conn.clipboardDropped >= 1L,
        )
        synchronized(lines) {
            assertTrue(
                "the drop must leave a log line",
                lines.any { it.contains("ev=dropped") && it.contains("reason=queue_full") },
            )
        }
    }

    @Test
    fun aClipboardGetQueuesNothing() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        pipe.deliver(
            Protocol.Envelope(
                Protocol.PROTOCOL_VERSION,
                Protocol.TYPE_CLIPBOARD_GET,
                "g1",
                0,
                Protocol.JsonValue.Obj(emptyMap()),
            ),
        )
        reader.start()
        assertNull("a pull request must not be answered with content", conn.takeClipboardItem(300))
        assertEquals(0L, conn.clipboardDropped)
    }

    @Test
    fun aMalformedClipboardPayloadIsRefusedNotApplied() {
        // The parser must yield null for a payload missing its required fields, so
        // the pump logs a refusal instead of treating it as an empty item.
        val bad = Protocol.Envelope(
            Protocol.PROTOCOL_VERSION,
            Protocol.TYPE_CLIPBOARD_SET,
            "b1",
            0,
            Protocol.JsonValue.Obj(mapOf("rev" to Protocol.JsonValue.of(1L))),
        )
        assertNull(Protocol.clipboardSpecFrom(bad))
    }
}
