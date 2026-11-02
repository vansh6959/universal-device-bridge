package app.udb.android

import java.io.File
import java.io.IOException
import java.security.MessageDigest

/**
 * The receiving half of a file transfer, mirrored from
 * `crates/udb-net/src/transfer.rs` so both platforms apply the same rules.
 *
 * Three things are deliberately ordered: validate the metadata, answer with
 * `transfer_accept`, and only then create a file. A peer cannot make this device
 * write bytes it has not agreed to, and it cannot make it agree on its behalf -
 * the caller supplies the user's decision.
 *
 * Nothing is trusted from the sender except as a claim to check. The declared size
 * is compared with the bytes that actually arrived; the declared digest is
 * compared with the digest computed here; each chunk's offset, sequence number,
 * stream and own digest are checked before it is written. Bytes land in a
 * `.part` file that is renamed only after that verification, and deleted if it
 * fails, so a failed transfer never leaves something that looks complete.
 *
 * Only one chunk buffer is alive at a time; a large file costs the same memory as
 * a small one.
 */

/** The ceiling on a declared file size: 1 GiB. Mirrors Rust's `MAX_RECEIVE_BYTES`. */
const val MAX_RECEIVE_BYTES: Long = 1L shl 30

/** The largest chunk this side will accept. Mirrors Rust's `MAX_ROUTED_CHUNK_BYTES`. */
const val MAX_CHUNK_BYTES: Int = 1 shl 20

/** How long the receiver waits for the next chunk before calling the sender dead. */
const val DEFAULT_IDLE_TIMEOUT_MS: Long = 15_000L

/**
 * Chunks this side can hold un-consumed, and therefore how far ahead a sender may
 * get. Equal to the reader's own buffer depth (`MAX_HANDED_DATA`), so a sender that
 * respects the window cannot overflow it. Mirrors Rust's `TRANSFER_WINDOW_CHUNKS`.
 */
const val TRANSFER_WINDOW_CHUNKS: Int = 16

/** Chunks consumed before this side grants more room: a quarter of the window. */
const val CREDIT_GRANT_CHUNKS: Long = (TRANSFER_WINDOW_CHUNKS / 4).toLong()

/**
 * Reduce a sender-supplied filename to something that cannot escape a directory.
 *
 * The path part is dropped first, so `../../etc/passwd` becomes `passwd`; then
 * control characters and the characters reserved on a Windows filesystem are
 * removed; leading and trailing dots and spaces are trimmed, because Windows
 * treats them as meaningless and `..` would otherwise survive as a name. An empty
 * result becomes a placeholder rather than an invisible file.
 */
fun sanitizeTransferName(raw: String): String {
    val base = raw.split('/', '\\').lastOrNull() ?: ""
    val cleaned = buildString(base.length) {
        for (ch in base) {
            if (!ch.isISOControl() && ch != ':' && ch != '*' && ch != '?' && ch != '"' &&
                ch != '<' && ch != '>' && ch != '|'
            ) append(ch)
        }
    }
    val trimmed = cleaned.trim().trim('.').trim()
    if (trimmed.isEmpty()) return "file.bin"
    val kept = trimmed.take(200).trim().trim('.').trim()
    return if (kept.isEmpty()) "file.bin" else kept
}

/** What the sender declared it wants to send. */
data class TransferOffer(
    val streamId: Long,
    val name: String,
    val size: Long,
    val chunkSize: Int,
    val fileSha256: String,
    val resumeFrom: Long,
)

sealed class TransferOutcome {
    /** The file was written, hashed here, and the digests agreed. */
    data class Verified(val file: File, val name: String, val bytes: Long, val sha256: String) :
        TransferOutcome()

    /** Refused or failed. No file remains at `name`, staged or otherwise. */
    data class Failed(val reason: String, val name: String, val sha256: String) : TransferOutcome()
}

class TransferReceiver(private val directory: File) {

    /** Parse a `transfer_begin` envelope; null when it is not one or is malformed. */
    fun offerFrom(envelope: Protocol.Envelope): TransferOffer? {
        if (envelope.normalizedType() != Protocol.TYPE_TRANSFER_BEGIN) return null
        val payload = envelope.payload as? Protocol.JsonValue.Obj ?: return null
        val members = payload.members
        val streamId = (members["stream_id"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
            ?: return null
        val name = (members["name"] as? Protocol.JsonValue.Str)?.value ?: return null
        val size = (members["size"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
            ?: return null
        val chunkSize = (members["chunk_size"] as? Protocol.JsonValue.Num)?.literal?.toIntOrNull()
            ?: return null
        val sha = (members["file_sha256"] as? Protocol.JsonValue.Str)?.value ?: return null
        // `resume_from` is optional on the wire (serde default), so absent means 0.
        val resumeFrom = (members["resume_from"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
            ?: 0L
        return TransferOffer(streamId, name, size, chunkSize, sha, resumeFrom)
    }

    /** Null when this offer may be shown to the user, otherwise the refusal reason. */
    fun check(offer: TransferOffer): String? {
        if (offer.resumeFrom != 0L) {
            return "resumed transfer is not supported here; restart the transfer from zero"
        }
        if (offer.chunkSize <= 0) return "chunk size must be positive"
        if (offer.size < 0) return "negative declared size"
        if (offer.size > MAX_RECEIVE_BYTES) {
            return "declared size ${offer.size} exceeds the ${MAX_RECEIVE_BYTES / (1 shl 20)} MiB ceiling"
        }
        if (offer.name.isBlank()) return "empty file name"
        if (offer.fileSha256.length != 64 ||
            !offer.fileSha256.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }
        ) {
            return "declared digest is not a SHA-256"
        }
        return null
    }

    /** A destination inside this directory that does not already exist. */
    fun destinationFor(offer: TransferOffer): File {
        if (!directory.exists()) directory.mkdirs()
        val wanted = File(directory, sanitizeTransferName(offer.name))
        if (!wanted.exists()) return wanted
        val stem = wanted.nameWithoutExtension
        val ext = wanted.extension
        for (i in 1..999) {
            val name = if (ext.isEmpty()) "$stem ($i)" else "$stem ($i).$ext"
            val candidate = File(directory, name)
            if (!candidate.exists()) return candidate
        }
        return wanted
    }

    fun acceptEnvelope(offer: TransferOffer, accepted: Boolean, reason: String?): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_ACCEPT,
            "accept-${offer.streamId}",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(offer.streamId),
                    "accepted" to Protocol.JsonValue.Bool(accepted),
                    "reason" to (reason?.let { Protocol.JsonValue.of(it) } ?: Protocol.JsonValue.JsonNull),
                    // This side's own bound, in chunks. A sender that honours it can
                    // never put more into the buffer than the buffer can hold, so the
                    // queue stops being the place where a slow disk loses bytes.
                    "window_chunks" to Protocol.JsonValue.of(
                        if (accepted) TRANSFER_WINDOW_CHUNKS.toLong() else 0L
                    ),
                )
            ),
        )

    /** Receiver -> sender: this many chunks have left this side's buffer. */
    fun creditEnvelope(streamId: Long, chunks: Long): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_CREDIT,
            "credit-$streamId-$chunks",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "chunks" to Protocol.JsonValue.of(chunks),
                )
            ),
        )

    fun resultEnvelope(
        offer: TransferOffer,
        verified: Boolean,
        actual: String,
        receivedBytes: Long,
        message: String,
    ): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_RESULT,
            "result-${offer.streamId}",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(offer.streamId),
                    "verified" to Protocol.JsonValue.Bool(verified),
                    "expected_sha256" to Protocol.JsonValue.of(offer.fileSha256),
                    "actual_sha256" to Protocol.JsonValue.of(actual),
                    "received_bytes" to Protocol.JsonValue.of(receivedBytes),
                    "message" to Protocol.JsonValue.of(message),
                )
            ),
        )

    /** Convenience for a caller that already holds every chunk (tests, small files). */
    fun receive(offer: TransferOffer, chunks: List<Protocol.Chunk>): TransferOutcome {
        var next = 0
        return receiveChunks(
            offer,
            poll = { _ -> chunks.getOrNull(next++) },
            cancelled = { false },
            out = { },
        )
    }

    /**
     * Write, hash and verify the file, taking chunks from [poll] and stopping when
     * [cancelled] says the sender gave up.
     *
     * [poll] receives how long it may wait for a chunk. It is the session's own
     * bounded data hand-off, so this never buffers a file and never reads the
     * socket itself - the single reader keeps reading, and keeps answering
     * heartbeats, while this runs.
     *
     * [out] is the session's send path. The verdict is part of the conversation,
     * so this reports it there: verified only after its own digest agreed, and a
     * failure with the reason. No caller has to remember to.
     */
    fun receiveChunks(
        offer: TransferOffer,
        poll: (Long) -> Protocol.Chunk?,
        cancelled: () -> Boolean = { false },
        out: (Protocol.Envelope) -> Unit,
        idleTimeoutMillis: Long = DEFAULT_IDLE_TIMEOUT_MS,
    ): TransferOutcome {
        val name = sanitizeTransferName(offer.name)
        check(offer)?.let { return TransferOutcome.Failed(it, name, "") }

        val final = destinationFor(offer)
        val staged = File(final.parentFile, final.name + ".part")
        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        var failure: String? = null
        var sinceGrant = 0L
        var ignoredForeign = 0L

        try {
            staged.outputStream().buffered(CHUNK_BUFFER_BYTES).use { sink ->
                while (true) {
                    if (cancelled()) {
                        failure = "cancelled by sender"
                        break
                    }
                    val polled = poll(idleTimeoutMillis)
                    if (polled == null) {
                        failure = "no chunk received within ${idleTimeoutMillis / 1000}s"
                        break
                    }
                    val chunk =
                        if (polled.streamId == offer.streamId) {
                            polled
                        } else {
                            // Another transfer's chunk, still draining from a send
                            // that was abandoned. It is not part of this file and
                            // cannot be allowed to fail it: earlier milestones did
                            // exactly that, and every later transfer on the same
                            // session then failed behind it.
                            ignoredForeign++
                            SessionLog.line(
                                "udb-transfer ts=${System.currentTimeMillis()} " +
                                    "stream=${offer.streamId} ev=ignored_chunk " +
                                    "foreign=${polled.streamId}",
                            )
                            continue
                        }
                    failure = verifyChunk(chunk, offer, written)
                    if (failure != null) break
                    sink.write(chunk.data)
                    digest.update(chunk.data)
                    written += chunk.data.size.toLong()
                    if (chunk.final) {
                        if (written != offer.size) {
                            failure = "declared ${offer.size} bytes, received $written"
                        }
                        break
                    }
                    // Room has been made, so the sender may fill it.
                    sinceGrant++
                    if (sinceGrant >= CREDIT_GRANT_CHUNKS) {
                        out(creditEnvelope(offer.streamId, sinceGrant))
                        sinceGrant = 0L
                    }
                }
            }
        } catch (e: IOException) {
            failure = "could not write the file: ${e.message}"
        }

        val actual = Protocol.hex(digest.digest())
        if (failure == null && actual != offer.fileSha256) {
            failure = "digest mismatch: expected ${offer.fileSha256}, computed $actual"
        }
        if (failure != null) {
            // Nothing that looks complete may survive a failure.
            staged.delete()
            out(resultEnvelope(offer, false, actual, written, failure))
            return TransferOutcome.Failed(failure, final.name, actual)
        }
        if (!staged.renameTo(final)) {
            staged.delete()
            out(resultEnvelope(offer, false, actual, written, "could not publish the verified file"))
            return TransferOutcome.Failed("could not publish the verified file", final.name, actual)
        }
        out(resultEnvelope(offer, true, actual, written, "verified"))
        return TransferOutcome.Verified(final, final.name, written, actual)
    }

    private fun verifyChunk(chunk: Protocol.Chunk, offer: TransferOffer, written: Long): String? {
        if (chunk.data.size > MAX_CHUNK_BYTES) {
            return "chunk of ${chunk.data.size} bytes exceeds the $MAX_CHUNK_BYTES byte bound"
        }
        if (chunk.offset != written) {
            return "chunk offset ${chunk.offset} does not continue the file at $written"
        }
        if (chunk.seq != chunk.offset / offer.chunkSize) {
            return "chunk sequence ${chunk.seq} does not match its offset ${chunk.offset} at ${offer.chunkSize}-byte chunks"
        }
        if (!chunk.verify()) {
            return "chunk ${chunk.seq} digest does not match its payload"
        }
        return null
    }

    private companion object {
        /** The one chunk buffer this receiver ever holds. */
        const val CHUNK_BUFFER_BYTES = 64 * 1024
    }
}
