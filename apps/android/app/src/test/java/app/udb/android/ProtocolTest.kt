package app.udb.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolTest {
    @Test
    fun control_frame_matches_shared_vector() {
        val frame = Protocol.encodeFrame(Protocol.KIND_CONTROL, byteArrayOf('h'.code.toByte(), 'i'.code.toByte()))
        assertEquals("00000002016869", Protocol.hex(frame))
    }

    @Test
    fun chunk_roundtrip_verifies() {
        val data = ByteArray(1024) { (it % 7).toByte() }
        val bytes = Protocol.encodeChunk(9, 2, 2048, true, data)
        val chunk = Protocol.decodeChunk(bytes)
        assertEquals(9L, chunk.streamId)
        assertEquals(2L, chunk.seq)
        assertEquals(2048L, chunk.offset)
        assertTrue(chunk.final)
        assertTrue(chunk.verify())
        assertArrayEquals(data, chunk.data)
    }

    @Test
    fun tampered_chunk_fails_verification() {
        val data = ByteArray(64) { it.toByte() }
        val bytes = Protocol.encodeChunk(1, 0, 0, false, data)
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        val chunk = Protocol.decodeChunk(bytes)
        assertTrue(!chunk.verify())
    }
}
