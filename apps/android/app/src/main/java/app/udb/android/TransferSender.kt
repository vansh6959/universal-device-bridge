package app.udb.android

import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * The sending half of Android -> Windows, mirroring
 * `crates/udb-net/src/transfer.rs` so both platforms speak the same protocol.
 *
 * Two properties are the whole design:
 *
 * **Restraint.** The announcement is sent, then this waits. Not one data frame is
 * produced before the receiver answers `transfer_accept{accepted: true}`, so a
 * device that does not want the file never has to receive it, and a refusal costs
 * nothing beyond the refusal.
 *
 * **Bounded memory.** The file is read through a caller-supplied `open` function,
 * once to hash it and once to send it, each time through a single chunk buffer.
 * Nothing here holds a whole file, and a 2 GiB document costs the same as a 2 KiB
 * one. That is also why `open` is a function: the two passes need two streams.
 *
 * Every stream is closed on success, on failure and on cancellation, and a
 * transfer that stops early tells the receiver so with `transfer_cancel` instead
 * of leaving it waiting for bytes that will never arrive.
 */
object TransferSender {

    /** How long to wait for the peer's yes. Longer than the peer's own decision window. */
    const val ACCEPT_WAIT_MS: Long = 130_000L
    /** How long to wait for the peer's digest of what it wrote. */
    const val RESULT_WAIT_MS: Long = 60_000L
    /** How long to wait for the receiver to make room before giving up. Matches the
     * receiver's own idle bound, so both sides call the same transfer dead. */
    const val CREDIT_WAIT_MS: Long = 15_000L

    private const val READ_BUFFER = 64 * 1024

    /** What one read pass over a document yields: its digest and its true length. */
    data class Read(val sha256: String, val bytes: Long)

    /**
     * SHA-256 and length of a stream, in bounded pieces. A content URI is not
     * required to report a size, so one pass produces both facts and the sender
     * announces the length it actually measured. Closes the stream.
     */
    fun digestOf(input: InputStream): Read {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(READ_BUFFER)
        var total = 0L
        input.use { stream ->
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                if (read > 0) {
                    digest.update(buffer, 0, read)
                    total += read
                }
            }
        }
        return Read(Protocol.hex(digest.digest()), total)
    }

    fun beginEnvelope(
        streamId: Long,
        name: String,
        size: Long,
        chunkSize: Int,
        fileSha256: String,
    ): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_BEGIN,
        "begin-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "name" to Protocol.JsonValue.of(name),
                "size" to Protocol.JsonValue.of(size),
                "chunk_size" to Protocol.JsonValue.of(chunkSize),
                "file_sha256" to Protocol.JsonValue.of(fileSha256),
                "resume_from" to Protocol.JsonValue.of(0L),
                "mime" to Protocol.JsonValue.JsonNull,
            )
        ),
    )

    fun completeEnvelope(streamId: Long, fileSha256: String): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_COMPLETE,
        "complete-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "file_sha256" to Protocol.JsonValue.of(fileSha256),
            )
        ),
    )

    fun cancelEnvelope(streamId: Long): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_CANCEL,
        "cancel-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(mapOf("stream_id" to Protocol.JsonValue.of(streamId))),
    )

    data class PeerAccept(val accepted: Boolean, val reason: String?, val windowChunks: Long)
    data class PeerVerdict(
        val verified: Boolean,
        val actualSha256: String,
        val receivedBytes: Long,
        val message: String,
    )

    /** The peer's yes or no, read from the wire format rather than a guess. */
    fun parseAccept(envelope: Protocol.Envelope?): PeerAccept? {
        if (envelope == null || envelope.normalizedType() != Protocol.TYPE_TRANSFER_ACCEPT) return null
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members ?: return null
        val accepted = (members["accepted"] as? Protocol.JsonValue.Bool)?.value ?: return null
        val reason = (members["reason"] as? Protocol.JsonValue.Str)?.value
        // Absent means an M1/M2 receiver: no flow control, send as before.
        val window = (members["window_chunks"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
        return PeerAccept(accepted, reason, window)
    }

    /** Chunks the peer has released, or 0 if none arrived in [waitMillis]. */
    fun parseCredit(envelope: Protocol.Envelope?, streamId: Long): Long {
        if (envelope == null || envelope.normalizedType() != Protocol.TYPE_TRANSFER_CREDIT) return 0L
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members ?: return 0L
        val forStream = (members["stream_id"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        if (forStream != streamId) return 0L
        return (members["chunks"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
    }

    /** The peer's own digest of the bytes it wrote, and its verdict on them. */
    fun parseResult(envelope: Protocol.Envelope?): PeerVerdict? {
        if (envelope == null || envelope.normalizedType() != Protocol.TYPE_TRANSFER_RESULT) return null
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members ?: return null
        val verified = (members["verified"] as? Protocol.JsonValue.Bool)?.value ?: return null
        val actual = (members["actual_sha256"] as? Protocol.JsonValue.Str)?.value ?: return null
        val bytes = (members["received_bytes"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
        val message = (members["message"] as? Protocol.JsonValue.Str)?.value ?: ""
        return PeerVerdict(verified, actual, bytes, message)
    }

    /**
     * Send one file. [open] is called twice - once to hash, once to transmit - so
     * the caller decides how the document is reached and this never holds it.
     */
    fun send(
        streamId: Long,
        name: String,
        size: Long,
        declaredSha: String,
        chunkSize: Int,
        open: () -> InputStream,
        out: (Protocol.Envelope) -> Unit,
        dataOut: (ByteArray) -> Unit,
        awaitAccept: (Long) -> Protocol.Envelope?,
        awaitResult: (Long) -> Protocol.Envelope?,
        /** Blocks up to the given millis for room to send. Returns the chunks the
         * peer granted, 0 if none arrived, and a negative number if this side should
         * stop waiting because the user or the session ended the transfer. */
        awaitCredit: (Long) -> Long,
        cancelled: () -> Boolean,
        progress: (Long) -> Unit,
        creditWaitMillis: Long = CREDIT_WAIT_MS,
    ): SendOutcome {
        val startedAt = System.currentTimeMillis()
        val pieces = chunkSize.coerceIn(1, MAX_CHUNK_BYTES)

        out(beginEnvelope(streamId, name, size, pieces, declaredSha))
        val accept = parseAccept(awaitAccept(ACCEPT_WAIT_MS))
        if (accept == null) {
            return SendOutcome.Failed("the other device did not answer the offer", 0L)
        }
        if (!accept.accepted) {
            // Nothing was produced: a refusal is answered with silence on the data side.
            return SendOutcome.Declined(accept.reason ?: "declined by the receiver")
        }

        var sent = 0L
        // Flow control: the receiver named how many chunks it can hold, and this
        // side never gets more than that far ahead of its consumption. A window of
        // zero is a receiver that predates flow control, and the transfer proceeds
        // exactly as it always did.
        val window = accept.windowChunks
        var inFlight = 0L
        val stream: InputStream = try {
            open()
        } catch (e: Exception) {
            abandon(streamId, out, "could not open the document")
            return SendOutcome.Failed("could not open the document: ${e.message}", 0L)
        }

        try {
            val buffer = ByteArray(pieces)
            var seq = 0L
            var offset = 0L
            var streamEnded = false
            while (!streamEnded) {
                if (cancelled()) {
                    abandon(streamId, out, "cancelled by the user")
                    return SendOutcome.Failed("cancelled after $sent bytes", sent)
                }
                val filled = fill(stream, buffer)
                if (filled <= 0) {
                    streamEnded = true
                    break
                }
                offset = sent
                val isFinal = sent + filled >= size
                // Wait for room rather than filling a buffer the receiver has not
                // read yet. This is what turns a slow disk into a slower sender
                // instead of a lost chunk.
                while (window > 0L && inFlight >= window) {
                    val granted = awaitCredit(creditWaitMillis)
                    if (granted < 0L) {
                        // The user cancelled, or the session went away, while this
                        // side was waiting for room. A blocked sender must still be
                        // able to stop.
                        abandon(streamId, out, "cancelled while waiting for room")
                        return SendOutcome.Failed("cancelled while waiting for room", sent)
                    }
                    if (granted <= 0L) {
                        abandon(streamId, out, "the receiver stopped making room")
                        return SendOutcome.Failed(
                            "the receiver granted no room within ${creditWaitMillis / 1000}s",
                            sent,
                        )
                    }
                    inFlight = (inFlight - granted).coerceAtLeast(0L)
                }
                dataOut(Protocol.encodeChunk(streamId, seq, offset, isFinal, buffer.copyOf(filled)))
                inFlight++
                sent += filled
                seq += 1
                progress(sent)
                if (isFinal) break
            }
            if (size == 0L && sent == 0L) {
                dataOut(Protocol.encodeChunk(streamId, 0, 0, true, ByteArray(0)))
                progress(0L)
            }
            if (sent != size) {
                abandon(streamId, out, "the document ended early")
                return SendOutcome.Failed("the document held $sent bytes, not the expected $size", sent)
            }
        } catch (e: IOException) {
            abandon(streamId, out, "a read failed")
            return SendOutcome.Failed("reading the document failed: ${e.message}", sent)
        } catch (e: RuntimeException) {
            abandon(streamId, out, "a read failed")
            return SendOutcome.Failed("reading the document failed: ${e.message}", sent)
        } finally {
            runCatching { stream.close() }
        }

        out(completeEnvelope(streamId, declaredSha))
        val verdict = parseResult(awaitResult(RESULT_WAIT_MS))
        if (verdict == null) {
            return SendOutcome.Failed("the receiving device gave no verdict", sent)
        }
        if (!verdict.verified) {
            return SendOutcome.Failed(
                "the receiving device did not verify the file: ${verdict.message}",
                sent,
            )
        }
        if (verdict.actualSha256 != declaredSha) {
            return SendOutcome.Failed(
                "digest mismatch: sent $declaredSha, they computed ${verdict.actualSha256}",
                sent,
            )
        }
        return SendOutcome.Verified(
            name = name,
            bytes = sent,
            sha256 = declaredSha,
            tookMillis = System.currentTimeMillis() - startedAt,
        )
    }

    /** Fill `buffer` completely, or return the short count at end of stream. */
    private fun fill(stream: InputStream, buffer: ByteArray): Int {
        var filled = 0
        while (filled < buffer.size) {
            val read = stream.read(buffer, filled, buffer.size - filled)
            if (read < 0) break
            filled += read
        }
        return filled
    }

    private fun abandon(streamId: Long, out: (Protocol.Envelope) -> Unit, why: String) {
        // The receiver must not be left waiting for the rest of a file that is gone.
        runCatching { out(cancelEnvelope(streamId)) }
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId ev=cancelled reason=$why",
        )
    }
}

sealed class SendOutcome {
    /** The receiver hashed the file itself and its digest matched. */
    data class Verified(val name: String, val bytes: Long, val sha256: String, val tookMillis: Long) :
        SendOutcome()

    /** It did not. `bytesSent` is real, so a partial send is visible as one. */
    data class Failed(val reason: String, val bytesSent: Long) : SendOutcome()

    /** The receiver said no before any byte moved. Nothing was produced. */
    data class Declined(val reason: String) : SendOutcome()
}
