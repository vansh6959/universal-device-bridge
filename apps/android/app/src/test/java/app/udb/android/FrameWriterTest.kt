package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.io.OutputStream
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * One serialized writer per connection.
 *
 * The heartbeat loop and the read loop both write to the same socket stream, and
 * a frame is a length-prefixed byte sequence: if two frames interleave, the peer
 * sees a corrupt stream and drops the session for what looks like a protocol
 * violation. These tests pin the guarantee.
 *
 * The sink deliberately appends **one byte at a time under its own lock**,
 * because a real socket can be interrupted mid-write. A `ByteArrayOutputStream`
 * would make each `write` atomic on its own and the test would pass whether or
 * not [FrameWriter] held its lock - it would prove nothing.
 */
class FrameWriterTest {

    /** Appends byte-by-byte, so an unserialized writer visibly interleaves. */
    private class ByteAtATimeSink : OutputStream() {
        private val lock = Any()
        private val out = ArrayList<Byte>()
        val writeCalls = AtomicInteger()

        /** Throw from the middle of a frame, once, to simulate a torn write. */
        @Volatile
        var failAfterBytes = -1

        @Volatile
        var bytesWritten = 0

        override fun write(b: Int) {
            synchronized(lock) {
                bytesWritten++
                if (failAfterBytes in 0..bytesWritten) throw IOException("simulated mid-frame failure")
                out.add(b.toByte())
            }
            if (bytesWritten % 8 == 0) Thread.yield()
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            writeCalls.incrementAndGet()
            for (i in off until off + len) write(b[i].toInt())
        }

        fun bytes(): ByteArray = synchronized(lock) { ByteArray(out.size) { out[it] } }
    }

    private val threads = 8
    private val framesPerThread = 40

    @Test
    fun concurrentWritersNeverInterleaveFrames() {
        val sink = ByteAtATimeSink()
        val writer = FrameWriter(sink)
        val barrier = CyclicBarrier(threads)
        val failures = java.util.concurrent.CopyOnWriteArrayList<Throwable>()
        val expected = java.util.concurrent.ConcurrentHashMap<String, Int>()
        val done = java.util.concurrent.CountDownLatch(threads)

        repeat(threads) { t ->
            Thread {
                try {
                    barrier.await(10, TimeUnit.SECONDS)
                    repeat(framesPerThread) { i ->
                        val body = "thread$t-frame$i".toByteArray(Charsets.UTF_8)
                        expected[String(body, Charsets.UTF_8)] = 1
                        writer.write(Protocol.encodeFrame(Protocol.KIND_CONTROL, body))
                    }
                } catch (e: Throwable) {
                    failures.add(e)
                } finally {
                    done.countDown()
                }
            }.apply { isDaemon = true }.start()
        }

        assertTrue("writers finished in time", done.await(30, TimeUnit.SECONDS))
        assertEquals("no writer may fail: $failures", 0, failures.size)

        val total = threads * framesPerThread
        val decoder = Protocol.FrameDecoder()
        decoder.feed(sink.bytes())
        val payloads = ArrayList<String>()
        while (true) {
            val frame = decoder.nextFrame() ?: break
            assertEquals("every frame must be a control frame", Protocol.KIND_CONTROL, frame.kind)
            payloads.add(String(frame.payload, Charsets.UTF_8))
        }

        assertEquals(
            "every frame must decode whole: got ${payloads.size} of $total",
            total,
            payloads.size,
        )
        assertEquals("no frame may be lost or duplicated", total, payloads.distinct().size)
        assertTrue(
            "every payload must be one the writer produced",
            payloads.all { expected.containsKey(it) },
        )
    }

    @Test
    fun aTornWriteMakesTheStreamFailFast() {
        val sink = ByteAtATimeSink()
        // Fail inside the first frame, partway through.
        sink.failAfterBytes = 3
        val writer = FrameWriter(sink)

        assertThrows(IOException::class.java) {
            writer.write(Protocol.encodeFrame(Protocol.KIND_DATA, ByteArray(32) { 7 }))
        }
        assertTrue("a torn frame must mark the stream unusable", writer.isBroken)

        val attemptsBefore = sink.writeCalls.get()
        assertThrows("further writes must refuse rather than pile onto a broken stream", IOException::class.java) {
            writer.write(Protocol.encodeFrame(Protocol.KIND_DATA, ByteArray(32) { 9 }))
        }
        assertEquals(
            "a broken writer must not touch the stream again",
            attemptsBefore,
            sink.writeCalls.get(),
        )
    }

    @Test
    fun closingTheWriterFailsPendingAndFutureWrites() {
        val sink = ByteAtATimeSink()
        val writer = FrameWriter(sink)
        writer.write(Protocol.encodeFrame(Protocol.KIND_CONTROL, "before".toByteArray(Charsets.UTF_8)))
        writer.close()

        assertThrows(IOException::class.java) {
            writer.write(Protocol.encodeFrame(Protocol.KIND_CONTROL, "after".toByteArray(Charsets.UTF_8)))
        }
        val decoder = Protocol.FrameDecoder()
        decoder.feed(sink.bytes())
        val frames = ArrayList<Protocol.Frame>()
        while (true) {
            val f = decoder.nextFrame() ?: break
            frames.add(f)
        }
        assertEquals("only the pre-close frame may reach the socket", 1, frames.size)
        assertEquals("before", String(frames[0].payload, Charsets.UTF_8))
    }
}
