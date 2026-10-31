package app.udb.android

import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Kotlin mirror of the UDB v1 framing and data-chunk format. Must stay in sync
 * with crates/udb-proto and protocol/vectors.
 */
object Protocol {
    const val KIND_CONTROL = 0x01
    const val KIND_DATA = 0x02
    const val MAX_CONTROL = 1 shl 20
    const val MAX_DATA = 8 shl 20

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    /** u32 payload_len (big endian) | u8 kind | payload */
    fun encodeFrame(kind: Int, payload: ByteArray): ByteArray {
        val limit = if (kind == KIND_CONTROL) MAX_CONTROL else MAX_DATA
        require(payload.size <= limit) { "frame too large" }
        val len = payload.size
        val header = byteArrayOf(
            (len ushr 24).toByte(),
            (len ushr 16).toByte(),
            (len ushr 8).toByte(),
            len.toByte(),
            kind.toByte(),
        )
        return header + payload
    }

    data class Chunk(
        val streamId: Long,
        val seq: Long,
        val offset: Long,
        val final: Boolean,
        val sha: ByteArray,
        val data: ByteArray,
    ) {
        fun verify(): Boolean = sha256(data).contentEquals(sha)
    }

    /** stream_id u64 | seq u64 | offset u64 | final u8 | sha256[32] | data */
    fun encodeChunk(streamId: Long, seq: Long, offset: Long, final: Boolean, data: ByteArray): ByteArray {
        val sha = sha256(data)
        val buf = ByteBuffer.allocate(57 + data.size)
        buf.putLong(streamId)
        buf.putLong(seq)
        buf.putLong(offset)
        buf.put(if (final) 1 else 0)
        buf.put(sha)
        buf.put(data)
        return buf.array()
    }

    fun decodeChunk(bytes: ByteArray): Chunk {
        require(bytes.size >= 57) { "short chunk" }
        val buf = ByteBuffer.wrap(bytes)
        val streamId = buf.long
        val seq = buf.long
        val offset = buf.long
        val final = buf.get().toInt() == 1
        val sha = ByteArray(32)
        buf.get(sha)
        val data = ByteArray(buf.remaining())
        buf.get(data)
        return Chunk(streamId, seq, offset, final, sha, data)
    }
}
