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

/** How long either half of a pause handshake may take. Mirrors `DEFAULT_PAUSE_WAIT`. */
const val PAUSE_WAIT_MS: Long = 30_000L

/** How long a confirmed pause is held. Mirrors Rust's `DEFAULT_PAUSE_HOLD`. */
const val PAUSE_HOLD_MS: Long = 3_600_000L

/**
 * Bytes accepted between two durable promises. Mirrors Rust's `CHECKPOINT_BYTES`.
 *
 * 4 MiB is 64 chunks of the default size, so one sync and one transaction are amortised
 * across 64 chunks rather than paid for every one of them, while a hard crash costs at
 * most the interval. It is deliberately far larger than the window: flow control must
 * never wait for it, and that is what keeps a 1 MiB window from deadlocking against a
 * 4 MiB promise.
 */
const val CHECKPOINT_BYTES: Long = 4L shl 20

/**
 * The three statements a checkpoint is made of, in the only order that gives the word
 * "durable" a meaning. Mirrors Rust's `DurabilityEvent`.
 */
sealed class DurabilityEvent {
    /** About to flush this side's buffer and hand the bytes to storage. */
    data class BeforeSync(val offset: Long) : DurabilityEvent()

    /** [offset] bytes reached storage. Nothing has promised them yet. */
    data class Synced(val offset: Long) : DurabilityEvent()

    /** The transaction committed, so [offset] is now a number recovery may use. */
    data class Committed(val offset: Long, val prefixSha256: String, val generation: Long) :
        DurabilityEvent()
}

/** What this side asks the application to write down for one checkpoint. */
data class CheckpointProposal(val offset: Long, val prefixSha256: String, val generation: Long)

/**
 * What this side vouches for the moment it is about to publish: the whole declared file is
 * on the staged path and its digest is the one the transfer agreed. Mirrors Rust's
 * `CompletionProof`.
 */
data class CompletionProof(val size: Long, val fileSha256: String, val generation: Long)

/**
 * The receiving half's durability seam - the same shape Rust's `DurableCheckpoints` gives
 * the engine there.
 *
 * The receiver owns no database: it knows what it wrote and what it synced, and only the
 * application knows how to make that outlive it. [commit] is one transaction, and an error
 * from it means no promise exists, so the transfer stops rather than keep accepting bytes
 * this device cannot account for afterwards. [observe] is told what happened and changes
 * nothing - the crash-injection tests die inside it, and a production caller can log the
 * same three points.
 */
class DurableCheckpoints(
    val commit: (CheckpointProposal) -> Unit,
    /** Bytes to accept between promises; a smaller one means more promises, never fewer. */
    val intervalBytes: Long = CHECKPOINT_BYTES,
    val observe: ((DurabilityEvent) -> Unit)? = null,
    /**
     * Called between "verified" and "renamed", so a restart can tell a finished transfer
     * from an interrupted one. Throwing here stops publication: a delivered file no row will
     * ever acknowledge is worse for the user than a retry they can see, which is the same
     * rule that stops the loop when a checkpoint is refused, applied at the last step.
     */
    val publishing: ((CompletionProof) -> Unit)? = null,
    /**
     * What "on storage" means here. `FileChannel.force` is the call both the device and a
     * JVM test have, and it is a parameter because the *ordering* it makes true - storage
     * first, promise after - is what the tests assert, not its effect on a power cut.
     */
    val syncToStorage: (File) -> Unit = { file ->
        java.io.FileOutputStream(file, true).use { it.channel.force(true) }
    },
)

/**
 * Read the first [len] bytes of a file and return them with the file's real length and
 * their digest. One buffer at a time, so proving a staged file costs a read and never
 * a copy. Null when the file is shorter than the length claimed - which is exactly the
 * case a truncated `.part` file must not be allowed to pass.
 */
fun rehashPrefix(file: File, len: Long): Triple<ByteArray, Long, String>? {
    if (len == 0L) {
        val empty = MessageDigest.getInstance("SHA-256").digest()
        return Triple(ByteArray(0), file.length(), Protocol.hex(empty))
    }
    val bytes = ByteArray(len.toInt())
    var read = 0
    file.inputStream().use { input ->
        while (read < bytes.size) {
            val n = input.read(bytes, read, bytes.size - read)
            if (n < 0) break
            read += n
        }
    }
    if (read != bytes.size) return null
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(bytes, 0, read)
    return Triple(bytes, file.length(), Protocol.hex(digest.digest()))
}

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

/**
 * What this device kept about a staged file it paused or lost a session on, in this
 * run of the application. `prefixSha256` is the point: it is what makes resuming an
 * act this device can *prove* rather than a guess that the `.part` file with the right
 * name is still the one it was writing.
 */
data class ParkedStaged(
    val streamId: Long,
    val generation: Long,
    val name: String,
    val size: Long,
    val chunkSize: Int,
    val fileSha256: String,
    val partFile: File,
    /** Bytes proved written and flushed before the pause. */
    val written: Long,
    val prefixSha256: String,
)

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

    /** The session died with a confirmed pause behind it. The staged file stays, with
     * the proof recorded, and nothing is published. */
    data class Interrupted(
        val parked: ParkedStaged,
        val name: String,
        val written: Long,
    ) : TransferOutcome()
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

    /**
     * Null when this offer may be shown to the user, otherwise the refusal reason.
     *
     * A resume claim is checked against what this device parked, not accepted because
     * the sender asked: the offset in a `transfer_begin` is the sender's story about
     * this device's disk, and this device is the only authority on it.
     */
    fun check(offer: TransferOffer, parked: ParkedStaged? = null): String? {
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
        if (offer.resumeFrom != 0L) {
            if (parked == null) {
                return "this device has no paused transfer with that id to resume"
            }
            if (parked.streamId != offer.streamId) return "the parked transfer is a different one"
            if (parked.fileSha256 != offer.fileSha256) return "the resumed digest is not the paused one"
            if (parked.size != offer.size) return "the resumed size is not the paused one"
            if (parked.chunkSize != offer.chunkSize) return "the resumed chunk size is not the paused one"
            if (sanitizeTransferName(parked.name) != sanitizeTransferName(offer.name)) {
                return "the resumed name is not the paused one"
            }
            if (parked.written > offer.size) return "the resume offset is past the end of the file"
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

    /**
     * The receiver's answer, which is also the only thing that can open an epoch or
     * name a resume offset. Mirrors Rust's `accept_envelope`.
     */
    fun acceptEnvelope(
        offer: TransferOffer,
        accepted: Boolean,
        reason: String?,
        resumeFrom: Long = 0L,
        generation: Long? = null,
    ): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_ACCEPT,
            "accept-${offer.streamId}-$resumeFrom-${generation ?: 0L}",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                buildMap {
                    put("stream_id", Protocol.JsonValue.of(offer.streamId))
                    put("accepted", Protocol.JsonValue.Bool(accepted))
                    put(
                        "reason",
                        reason?.let { Protocol.JsonValue.of(it) } ?: Protocol.JsonValue.JsonNull,
                    )
                    // This side's own bound, in chunks. A sender that honours it can
                    // never put more into the buffer than the buffer can hold, so the
                    // queue stops being the place where a slow disk loses bytes.
                    put(
                        "window_chunks",
                        Protocol.JsonValue.of(
                            if (accepted) TRANSFER_WINDOW_CHUNKS.toLong() else 0L
                        ),
                    )
                    put("resume_from", Protocol.JsonValue.of(if (accepted) resumeFrom else 0L))
                    // Absent tells a peer this side cannot pause, which is the truth
                    // for a transfer that was offered before an epoch existed.
                    generation?.let { put("generation", Protocol.JsonValue.of(it)) }
                }
            ),
        )

    /** Receiver -> sender: this many chunks have left this side's buffer. */
    fun creditEnvelope(
        streamId: Long,
        chunks: Long,
        generation: Long?,
        grantNo: Long,
    ): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_CREDIT,
            "credit-$streamId-$chunks-${generation ?: 0L}-$grantNo",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                buildMap {
                    put("stream_id", Protocol.JsonValue.of(streamId))
                    put("chunks", Protocol.JsonValue.of(chunks))
                    generation?.let { put("generation", Protocol.JsonValue.of(it)) }
                }
            ),
        )

    /** Either direction: stop this transfer at its next chunk boundary. */
    fun pauseEnvelope(streamId: Long, generation: Long): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_PAUSE,
        "pause-$streamId-$generation",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "generation" to Protocol.JsonValue.of(generation),
            )
        ),
    )

    /** Receiver -> sender: this many bytes are on my disk, flushed, for this epoch. */
    fun pauseOkEnvelope(streamId: Long, generation: Long, offset: Long): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_PAUSE_OK,
            "pause-ok-$streamId-$generation-$offset",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "generation" to Protocol.JsonValue.of(generation),
                    "offset" to Protocol.JsonValue.of(offset),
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
     * bounded data hand-off, so this never buffers a file and never reads the socket
     * itself - the single reader keeps reading, and keeps answering heartbeats, while
     * this runs.
     *
     * [out] is the session's send path. The verdict is part of the conversation, so
     * this reports it there: verified only after its own digest agreed, and a failure
     * with the reason. No caller has to remember to.
     *
     * [parked] is what this device kept of a paused or interrupted run of the same
     * transfer: with it the staged file is proven from disk and appended, without it a
     * resume claim is refused. [wish] is this screen's level-triggered request,
     * [awaitControl] the peer's frames, and [sessionGone] what turns a stopped transfer
     * into an interruption with resumable bytes rather than a failure with none.
     */
    fun receiveChunks(
        offer: TransferOffer,
        poll: (Long) -> Protocol.Chunk?,
        cancelled: () -> Boolean = { false },
        out: (Protocol.Envelope) -> Unit,
        idleTimeoutMillis: Long = DEFAULT_IDLE_TIMEOUT_MS,
        parked: ParkedStaged? = null,
        wish: () -> String = { SessionConnection.WISH_RUNNING },
        /** Writes this device's wish for the running transfer, so a pause agreed with
         * the peer can also be *left* by a press on this screen. */
        setWish: (String) -> Unit = {},
        awaitControl: (Long) -> ControlEvent? = { null },
        sessionGone: () -> Boolean = { false },
        onStage: (String, Long) -> Unit = { _, _ -> },
        /** Set when this device means to still know where the transfer stands after it
         * has been restarted. Without it the loop is the one M4 shipped, promise-free. */
        durability: DurableCheckpoints? = null,
    ): TransferOutcome {
        val name = sanitizeTransferName(offer.name)
        check(offer, parked)?.let { return TransferOutcome.Failed(it, name, "") }
        val resumed = parked != null && offer.resumeFrom != 0L

        val final = if (resumed) publishedOf(parked!!.partFile) else destinationFor(offer)
        val staged =
            if (resumed) parked.partFile else File(final.parentFile, final.name + ".part")
        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        // This side opens the epoch, as it opens the window: it is the authority on its
        // own bytes. A resume continues from the epoch that paused, plus one.
        var epoch = if (resumed) parked.generation + 1 else 1L
        var sinceGrant = 0L
        var grants = 0L
        var failure: String? = null
        var pausing = false
        var holding = false
        var boundary: Long? = null
        var paused: ParkedStaged? = parked
        var interrupted = false

        if (resumed) {
            // Prove the staged file before a single byte is appended to it: the length
            // must be the offset this side confirmed, and those bytes must hash to the
            // digest recorded when the pause was agreed. A `.part` file is never
            // trusted because of its name.
            val proof = rehashPrefix(staged, parked.written)
            if (proof == null || proof.second != parked.written ||
                proof.third != parked.prefixSha256
            ) {
                staged.delete()
                val why = "the staged file no longer matches the transfer it belongs to"
                out(acceptEnvelope(offer, false, why, 0L, parked.generation))
                return TransferOutcome.Failed(why, final.name, "")
            }
            digest.update(proof.first)
            written = parked.written
        }
        out(acceptEnvelope(offer, true, null, written, epoch))
        onStage(if (written > 0) "resuming" else "receiving", written)

        var sink = openStaged(staged, written > 0)
        var sinkOpen = true

        // The offset a checkpoint row already covers. A resume starts from the number its
        // parked record was built from, and both halves of M4 guarantee that number was
        // promised before it was ever answered: a pause syncs and commits before it replies,
        // and a restart's resume offset comes out of the walk over committed rows. So
        // nothing is claimed durable here that a digest has not already vouched for.
        var durable = written
        // The last promise kept, so an interruption can hand on exactly what it promised.
        var promised: Pair<Long, String>? = null

        /**
         * Make [offset] durable: drain this side's buffer, hand the bytes to storage, and
         * only then ask for the promise.
         *
         * Nothing in the data path waits on this and nothing in the credit path reads it -
         * the grant is paid before this is ever called, which is the whole reason a 4 MiB
         * interval and a 1 MiB window can coexist. An offset already promised is not
         * promised twice, so the final chunk, a pause and a session death can each force one
         * without arguing about which of them arrived first.
         *
         * @return the reason the promise could not be made, or null when it stands.
         */
        fun promiseDurable(offset: Long): String? {
            val seam = durability ?: return null
            if (offset <= durable) return null
            seam.observe?.invoke(DurabilityEvent.BeforeSync(offset))
            try {
                // The buffer is this side's own: bytes still in it have not reached the file,
                // so a promise taken before the drain would describe a length the storage has
                // not taken. Flush first, then hand what is there down.
                if (sinkOpen) sink.flush()
                seam.syncToStorage(staged)
            } catch (e: Exception) {
                return "the staged file could not be made durable: ${e.message}"
            }
            seam.observe?.invoke(DurabilityEvent.Synced(offset))
            // The digest of exactly these bytes, from the running hash cloned at this offset
            // - the proof a later run re-hashes against, instead of a length to trust.
            val prefix = try {
                Protocol.hex((digest.clone() as MessageDigest).digest())
            } catch (e: Exception) {
                return "the prefix digest could not be computed: ${e.message}"
            }
            try {
                seam.commit(CheckpointProposal(offset, prefix, epoch))
            } catch (e: Exception) {
                return "the checkpoint database refused: "
            }
            seam.observe?.invoke(DurabilityEvent.Committed(offset, prefix, epoch))
            durable = offset
            promised = offset to prefix
            return null
        }

        /**
         * Answer a resume: close, read the staged file back from disk, hash the bytes
         * this side says it holds, and only then grant a fresh window at that offset.
         *
         * The bytes read here are fed into the digest the rest of the file continues
         * onto, so proving the prefix and resuming the hash are the same pass. A file
         * truncated, extended or rewritten while paused fails here rather than becoming
         * a corrupt delivery later.
         */
        fun grantResume(): Boolean {
            val proof = rehashPrefix(staged, written) ?: return false
            if (proof.second != written) return false
            digest.reset()
            digest.update(proof.first)
            epoch += 1
            sinceGrant = 0
            grants = 0
            out(acceptEnvelope(offer, true, null, written, epoch))
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} stream=${offer.streamId} " +
                    "ev=resumed epoch=$epoch offset=$written window=$TRANSFER_WINDOW_CHUNKS",
            )
            // The bytes are moving again, so the wish this side wrote when it parked
            // has to go back: left at PAUSED it would ask for a second pause the moment
            // the first one ended.
            setWish(SessionConnection.WISH_RUNNING)
            onStage("receiving", written)
            return true
        }

        try {
            var done = false
            while (!done) {
                // 1. This screen's own wish, read at a frame boundary.
                when (wish()) {
                    SessionConnection.WISH_CANCELLED -> {
                        out(TransferSender.cancelEnvelope(offer.streamId, "cancelled by this device"))
                        failure = "cancelled by this device"
                        break
                    }
                    SessionConnection.WISH_PAUSED -> if (!pausing && !holding) {
                        out(pauseEnvelope(offer.streamId, epoch))
                        pausing = true
                        onStage("pausing", written)
                    }
                    SessionConnection.WISH_RUNNING -> if (holding) {
                        if (!grantResume()) {
                            failure = "the staged file changed while the transfer was paused"
                            break
                        }
                        holding = false
                        boundary = null
                        sink = openStaged(staged, true)
                        sinkOpen = true
                    }
                }

                // 2. The drain is finished when this side holds every byte the sender
                //    said it framed. Confirm then, and only then: the number in the
                //    answer is what this device can prove on its own disk.
                val b = boundary
                if (pausing && !holding && b != null) {
                    if (written > b) {
                        failure = "more bytes arrived than the pause boundary accounted for"
                        break
                    }
                    if (written == b) {
                        runCatching { sink.flush() }
                        runCatching { sink.close() }
                        sinkOpen = false
                        val prefix = rehashPrefix(staged, written)
                        if (prefix == null || prefix.second != written) {
                            failure = "the staged file is not what this side just confirmed"
                            break
                        }
                        // The offset named in `pause_ok` is what a resume continues from and,
                        // after a restart, what a recovery manager reads. Both only mean
                        // something if a checkpoint row already covers them, so the promise is
                        // made before the answer: a pause the user can see is a pause the disk
                        // can prove.
                        val refusal = promiseDurable(written)
                        if (refusal != null) {
                            failure = refusal
                            break
                        }
                        paused = ParkedStaged(
                            streamId = offer.streamId, generation = epoch, name = offer.name,
                            size = offer.size, chunkSize = offer.chunkSize,
                            fileSha256 = offer.fileSha256, partFile = staged,
                            written = written, prefixSha256 = prefix.third,
                        )
                        out(pauseOkEnvelope(offer.streamId, epoch, written))
                        SessionLog.line(
                            "udb-transfer ts=${System.currentTimeMillis()} stream=${offer.streamId} " +
                                "ev=paused epoch=$epoch offset=$written",
                        )
                        onStage("paused", written)
                        pausing = false
                        holding = true
                        // Whoever asked for it, this device is parked now, and its wish
                        // says so. The next time that wish reads RUNNING it can only be
                        // a press on this screen, which is what ends the hold - a wish
                        // that never left RUNNING must not resume a peer's pause.
                        setWish(SessionConnection.WISH_PAUSED)
                    }
                }

                // 3. While paused nothing is written and nothing is queued: the window
                //    this side named is empty, so the only things that matter are the
                //    peer's control frames and this screen's wish.
                if (holding) {
                    // Nothing should be arriving at all. The drain rule means every
                    // chunk the sender framed before the boundary was already written
                    // before this side confirmed, so anything in the queue now was
                    // sent after the pause was agreed - and the resume will send it
                    // again, which is exactly the duplication this check exists to
                    // refuse. Rust's receiver ends the transfer on the same breach.
                    poll(0L)?.let {
                        failure = "a chunk crossed a confirmed pause boundary"
                        return@let
                    }
                    if (failure != null) break
                    when (val ev = awaitControl(500L)) {
                        is ControlEvent.ResumeRequested, is ControlEvent.ResumeGranted -> {
                            if (!grantResume()) {
                                failure = "the staged file changed while the transfer was paused"
                                break
                            }
                            holding = false
                            boundary = null
                            sink = openStaged(staged, true)
                        sinkOpen = true
                        }
                        is ControlEvent.SessionLost -> {
                            // The session died with a confirmed pause behind it. These
                            // bytes are proved, so they are kept: the transfer is
                            // interrupted, and a resume can be chosen deliberately after
                            // reconnecting. A cancellation deletes them instead.
                            interrupted = true
                            break
                        }
                        is ControlEvent.Cancelled -> {
                            failure = ev.why
                            break
                        }
                        is ControlEvent.PauseRequested ->
                            // Asked again while already paused: the answer is the same
                            // confirmed number, so a lost acknowledgement heals itself.
                            out(pauseOkEnvelope(offer.streamId, epoch, written))
                        else -> if (sessionGone()) {
                            interrupted = true
                            break
                        }
                    }
                    continue
                }

                // 4. Wait for the next thing: a chunk, or a control frame. Sliced, so a
                //    pause asked for while no data is coming is seen within half a
                //    second while the idle bound still says when a sender is dead.
                //    A known boundary does not end this wait - the bytes behind it
                //    still have to be drained, and confirming before they arrive would
                //    name an offset this device cannot prove.
                var waited = 0L
                var piece: Protocol.Chunk? = null
                var stopped = false
                while (!stopped && piece == null && waited < idleTimeoutMillis &&
                    written < (boundary ?: Long.MAX_VALUE)
                ) {
                    // A session that died is not a person who pressed cancel. The application's
                    // `cancelled` predicate answers true as soon as the session state drops, so
                    // without this guard a killed sender is written up as `cancelled by sender`,
                    // nothing is parked, and the bytes that really arrived become a row the sweep
                    // may delete - which is what #66's Test 3 caught on the receiving half. The
                    // death itself is still read where it can be told from a wish: after a poll
                    // that found nothing, through `SessionLost` or `sessionGone` below. Asking it
                    // *before* draining would throw away the chunks that are already queued and
                    // prove a digest over bytes this side never took.
                    if (cancelled() && !sessionGone()) {
                        failure = "cancelled by sender"
                        stopped = true
                        break
                    }
                    val slice = (idleTimeoutMillis - waited).coerceAtMost(500L)
                    val polled = poll(slice)
                    if (polled != null) {
                        piece = polled
                    } else {
                        waited += slice
                        when (val ev = awaitControl(0)) {
                            is ControlEvent.PauseRequested -> if (!pausing) {
                                pausing = true
                                onStage("pausing", written)
                            }
                            is ControlEvent.Paused -> if (ev.generation == epoch) {
                                boundary = ev.offset
                            }
                            is ControlEvent.SessionLost -> {
                                interrupted = true
                                stopped = true
                            }
                            is ControlEvent.Cancelled -> {
                                failure = ev.why
                                stopped = true
                            }
                            else -> if (sessionGone()) {
                                interrupted = true
                                stopped = true
                            }
                        }
                    }
                }
                if (failure != null || interrupted) break
                if (piece == null) {
                    // The boundary just became known: go round again so it can be
                    // confirmed, rather than mistaking a drained queue for a dead
                    // sender. This is the drain rule doing its job.
                    if (boundary != null) continue
                    failure = "no chunk received within ${idleTimeoutMillis / 1000}s"
                    break
                }
                val chunk = piece
                if (chunk.streamId != offer.streamId) {
                    // Another transfer's chunk, still draining from a send that was
                    // abandoned. It is not part of this file and cannot be allowed to
                    // fail it: earlier milestones did exactly that, and every later
                    // transfer on the same session failed behind it.
                    SessionLog.line(
                        "udb-transfer ts=${System.currentTimeMillis()} " +
                            "stream=${offer.streamId} ev=ignored_chunk foreign=${chunk.streamId}",
                    )
                    continue
                }
                if (holding) {
                    // A byte after a confirmed boundary was authorized by no window and
                    // no epoch: the sender broke the pause agreement.
                    failure = "a chunk crossed a confirmed pause boundary"
                    break
                }
                failure = verifyChunk(chunk, offer, written)
                if (failure != null) break
                sink.write(chunk.data)
                digest.update(chunk.data)
                written += chunk.data.size.toLong()
                if (chunk.final) {
                    if (written != offer.size) {
                        failure = "declared ${offer.size} bytes, received $written"
                    } else {
                        // The whole file is worth promising, whatever the interval said: a
                        // restart that finds a staged file the length of the transfer and a
                        // checkpoint covering it can re-verify and publish instead of
                        // starting the transfer again.
                        failure = promiseDurable(written)
                    }
                    done = true
                    break
                }
                sinceGrant++
                if (sinceGrant >= CREDIT_GRANT_CHUNKS) {
                    grants++
                    out(creditEnvelope(offer.streamId, sinceGrant, epoch, grants))
                    sinceGrant = 0L
                }
                onStage("receiving", written)
                // Durability runs beside flow control, never in front of it. The grant and
                // the byte count have both already been reported, so a sync and a
                // transaction - however long the storage takes - cannot be what stops the
                // sender from having room or the screen from showing progress.
                val seam = durability
                if (seam != null && written - durable >= seam.intervalBytes.coerceAtLeast(1L)) {
                    failure = promiseDurable(written)
                    if (failure != null) break
                }
            }
        } catch (e: IOException) {
            failure = "could not write the file: ${e.message}"
        } finally {
            runCatching { sink.flush() }
            runCatching { sink.close() }
            sinkOpen = false
        }

        val record = paused
        if (interrupted) {
            // The proof of the bytes this side actually holds: the offset the durability seam
            // last promised, or - when nothing was promised at that exact count - the digest of
            // the stream state right here. Both are this device's own number, computed from the
            // bytes it wrote, and neither is the sender's claim.
            val proof = promised?.takeIf { it.first == written }?.second
                ?: runCatching { Protocol.hex((digest.clone() as MessageDigest).digest()) }.getOrNull()
            if (proof != null && staged.length() == written) {
                // A session that died mid-stream, with no pause ever asked for, is the case #66's
                // Test 3 found unhandled: only a confirmed pause could produce an interruption, so
                // a killed sender fell through to "digest mismatch" against a file that was merely
                // unfinished - and the bytes this side had already synced and promised were thrown
                // away behind a failure. The durable checkpoints say what arrived; that is enough
                // to keep them, and enough to answer a resume with.
                if (record != null || durability != null) {
                    val refusal = promiseDurable(written)
                    if (refusal != null) {
                        SessionLog.line(
                            "udb-transfer ts=${System.currentTimeMillis()} stream=${offer.streamId} " +
                                "ev=checkpoint_failed offset=$written why=$refusal",
                        )
                    }
                }
                val base = record ?: ParkedStaged(
                    streamId = offer.streamId,
                    generation = epoch,
                    name = offer.name,
                    size = offer.size,
                    chunkSize = offer.chunkSize,
                    fileSha256 = offer.fileSha256,
                    partFile = staged,
                    written = written,
                    prefixSha256 = proof,
                )
                // The record handed back describes exactly the bytes kept. The number the pause
                // was confirmed on is stale once the transfer resumed, and a resume that appended
                // past it would duplicate bytes the sender is about to send again.
                val parked = base.copy(written = written, prefixSha256 = proof, generation = epoch)
                return TransferOutcome.Interrupted(parked, final.name, parked.written)
            }
            if (record != null && record.prefixSha256.isNotEmpty()) {
                // The bytes this side cannot prove are not kept on a promise: the pause record
                // still says where the transfer stood, and the staged file stays as it is.
                return TransferOutcome.Interrupted(record, final.name, record.written)
            }
        }
        if (failure != null) {
            // Nothing that looks complete may survive a failure.
            staged.delete()
            out(resultEnvelope(offer, false, Protocol.hex(digest.digest()), written, failure))
            return TransferOutcome.Failed(failure, final.name, "")
        }

        val actual = Protocol.hex(digest.digest())
        if (actual != offer.fileSha256) {
            staged.delete()
            out(
                resultEnvelope(
                    offer, false, actual, written,
                    "digest mismatch: expected ${offer.fileSha256}, computed $actual",
                )
            )
            return TransferOutcome.Failed(
                "digest mismatch: expected ${offer.fileSha256}, computed $actual", final.name, actual,
            )
        }
        // Between "verified" and "named" there is one moment a restart has to be able to tell
        // apart from a half-file, and the application's `completing` row is what says so. If
        // that record cannot be written, nothing is published.
        val refusal = durability?.publishing?.let { hook ->
            try {
                hook(CompletionProof(written, actual, epoch))
                null
            } catch (e: Exception) {
                e.message ?: e.toString()
            }
        }
        if (refusal != null) {
            staged.delete()
            val why = "the completed transfer could not be recorded: $refusal"
            out(resultEnvelope(offer, false, actual, written, why))
            return TransferOutcome.Failed(why, final.name, actual)
        }
        if (!staged.renameTo(final)) {
            staged.delete()
            out(resultEnvelope(offer, false, actual, written, "could not publish the verified file"))
            return TransferOutcome.Failed("could not publish the verified file", final.name, actual)
        }
        out(resultEnvelope(offer, true, actual, written, "verified"))
        onStage("done", written)
        return TransferOutcome.Verified(final, final.name, written, actual)
    }

    /** The destination a staged file will be renamed into: its name minus `.part`. */
    private fun publishedOf(part: File): File {
        val n = part.name
        return if (n.endsWith(".part")) File(part.parentFile, n.removeSuffix(".part")) else part
    }

    /** Open the staged file, appending when bytes of this transfer are already in it. */
    private fun openStaged(staged: File, append: Boolean): java.io.BufferedOutputStream =
        java.io.BufferedOutputStream(java.io.FileOutputStream(staged, append), CHUNK_BUFFER_BYTES)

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
