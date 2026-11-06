package app.udb.android

import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * One thing a running transfer must react to, from the peer's frame or from this
 * device's own screen. Top level because both halves of a transfer speak it: the
 * sender reacts to a pause request and a confirmed offset, the receiver to a pause
 * boundary and a resume.
 */
sealed class ControlEvent {
    /** Either endpoint asked for this transfer to stop at its next boundary. */
    data class PauseRequested(val generation: Long) : ControlEvent()

    /** Sender -> receiver: the boundary, and the bytes framed by then. The receiver
     * drains to this number before it may confirm. */
    data class Paused(val offset: Long, val generation: Long) : ControlEvent()

    /** Receiver -> sender: this many bytes are on the receiver's disk for this epoch. */
    data class PauseConfirmed(val offset: Long, val generation: Long) : ControlEvent()

    /** The sender's request to continue; it names no offset, because the offset
     * belongs to the receiver. */
    data class ResumeRequested(val generation: Long) : ControlEvent()

    /** The receiver's answer, which opens a fresh epoch at its own proven offset. */
    data class ResumeGranted(val accept: TransferSender.PeerAccept) : ControlEvent()

    /** The transfer was ended, by the peer or by this device's user. */
    data class Cancelled(val why: String) : ControlEvent()

    /** The session went away. This is not a cancellation: a transfer parked behind a
     * confirmed pause keeps the bytes it proved, so a resume stays possible, while a
     * cancelled one throws its staged file away on purpose. */
    object SessionLost : ControlEvent() {
        override fun toString() = "SessionLost"
    }
}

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
    /** How long to wait for the peer to confirm a pause. A pause is a human act, so
     * this is patience; a session that dies instead closes the socket and releases
     * the wait through another path. */
    const val PAUSE_WAIT_MS: Long = 30_000L
    /** How long a confirmed pause may be held before this side gives the transfer up.
     * Mirrors Rust's `DEFAULT_PAUSE_HOLD`. */
    const val PAUSE_HOLD_MS: Long = 3_600_000L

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
        resumeFrom: Long = 0L,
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
                // A claim about the far side's disk, checked there and never obeyed
                // here: the receiver answers with the offset it can prove.
                "resume_from" to Protocol.JsonValue.of(resumeFrom),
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

    fun cancelEnvelope(streamId: Long, reason: String? = null): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_CANCEL,
        "cancel-$streamId",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            buildMap {
                put("stream_id", Protocol.JsonValue.of(streamId))
                reason?.let { put("reason", Protocol.JsonValue.of(it)) }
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

    /** Sender -> receiver: the boundary. No chunk will follow it for this epoch. */
    fun pausedEnvelope(streamId: Long, generation: Long, offset: Long): Protocol.Envelope =
        Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION,
            Protocol.TYPE_TRANSFER_PAUSED,
            "paused-$streamId-$generation-$offset",
            System.currentTimeMillis(),
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(streamId),
                    "generation" to Protocol.JsonValue.of(generation),
                    "offset" to Protocol.JsonValue.of(offset),
                )
            ),
        )

    /** Receiver -> sender: this many bytes are on my disk, and a resume starts there. */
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

    /** Sender -> receiver: continue this transfer, from the offset you prove. */
    fun resumeEnvelope(streamId: Long, generation: Long): Protocol.Envelope = Protocol.Envelope(
        PairingEngine.PROTOCOL_VERSION,
        Protocol.TYPE_TRANSFER_RESUME,
        "resume-$streamId-$generation",
        System.currentTimeMillis(),
        Protocol.JsonValue.Obj(
            mapOf(
                "stream_id" to Protocol.JsonValue.of(streamId),
                "generation" to Protocol.JsonValue.of(generation),
            )
        ),
    )

    data class PeerAccept(
        val accepted: Boolean,
        val reason: String?,
        val windowChunks: Long,
        /** Bytes the receiver proved it already holds. Only a resume names a
         * non-zero value, and this side seeks there rather than anywhere it chose. */
        val resumeFrom: Long,
        /** The epoch the receiver opened. Null means a peer that predates transfer
         * control, which cannot pause, so no pause is offered for this transfer. */
        val generation: Long?,
    )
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
        val resumeFrom = (members["resume_from"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
        // Absent means the peer cannot pause; the distinction is the point, so it is
        // kept as null rather than folded into zero.
        val generation = (members["generation"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        return PeerAccept(accepted, reason, window, resumeFrom, generation)
    }

    /** Chunks the peer has released, or 0 if none arrived in [waitMillis]. */
    fun parseCredit(envelope: Protocol.Envelope?, streamId: Long): Long {
        if (envelope == null || envelope.normalizedType() != Protocol.TYPE_TRANSFER_CREDIT) return 0L
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members ?: return 0L
        val forStream = (members["stream_id"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        if (forStream != streamId) return 0L
        return (members["chunks"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
    }

    /** The epoch a grant belongs to, or null when the peer names none. */
    fun creditGeneration(envelope: Protocol.Envelope?): Long? =
        ((envelope?.payload as? Protocol.JsonValue.Obj)?.members?.get("generation")
            as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()

    /** The offset and epoch a peer confirmed, or null when the frame is not one. */
    fun parsePauseAck(envelope: Protocol.Envelope?): Pair<Long, Long>? {
        val kind = envelope?.normalizedType()
        if (kind != Protocol.TYPE_TRANSFER_PAUSE_OK && kind != Protocol.TYPE_TRANSFER_PAUSED) {
            return null
        }
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members ?: return null
        val offset = (members["offset"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: return null
        val generation = (members["generation"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L
        return offset to generation
    }

    /** The stream and epoch a control frame names, for filtering stale ones. */
    fun frameStreamAndGeneration(envelope: Protocol.Envelope): Pair<Long?, Long?> {
        val members = (envelope.payload as? Protocol.JsonValue.Obj)?.members
            ?: return null to null
        val stream = (members["stream_id"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        val generation = (members["generation"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        return stream to generation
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
     * Send one file. [open] is called for every pass over the document - once to hash
     * it, once to transmit it, and once more for each resume - so the caller decides
     * how the document is reached and this never holds it.
     *
     * [wish] is this screen's level-triggered request for the transfer: `running`,
     * `paused` or `cancelled`. [awaitControl] waits for the peer's transfer-control
     * frames. A pause is honoured between chunks and never inside one, and the
     * boundary this side names is the number of bytes it actually framed - so a
     * resumed file is byte-for-byte what an uninterrupted transfer would have
     * produced, or the transfer fails instead of quietly becoming one.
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
        wish: () -> String = { SessionConnection.WISH_RUNNING },
        /** Writes this device's wish for the running transfer, so a pause agreed with
         * the peer can also be *left* by a press on this screen. */
        setWish: (String) -> Unit = {},
        awaitControl: (Long) -> ControlEvent? = { null },
        /** True once the session carrying this transfer has ended by itself. Asked before
         * [cancelled], because a peer whose process died is not a person who pressed cancel:
         * the bytes that crossed are provable and the send is worth keeping for a resume. */
        sessionGone: () -> Boolean = { false },
        resumeFrom: Long = 0L,
        /** The stage a transfer reports as it goes, with the bytes this side can prove.
         * The screen shows this, not what a button was last asked for. */
        onStage: (String, Long) -> Unit = { _, _ -> },
        /** Told the epoch the receiver opened, so this device can recognise a credit
         * grant that belongs to it. Called again when a resume opens the next one. */
        onEpoch: (Long) -> Unit = {},
    ): SendOutcome {
        val startedAt = System.currentTimeMillis()
        val pieces = chunkSize.coerceIn(1, MAX_CHUNK_BYTES)

        out(beginEnvelope(streamId, name, size, pieces, declaredSha, resumeFrom))
        val accept = parseAccept(awaitAccept(ACCEPT_WAIT_MS))
        if (accept == null) {
            return SendOutcome.Failed("the other device did not answer the offer", 0L)
        }
        if (!accept.accepted) {
            // Nothing was produced: a refusal is answered with silence on the data side.
            return SendOutcome.Declined(accept.reason ?: "declined by the receiver")
        }

        var window = accept.windowChunks
        var epoch = accept.generation
        epoch?.let(onEpoch)
        var inFlight = 0L
        // The receiver's own proven number, when it named one. A peer that predates
        // transfer control names nothing, and this side starts at zero as it always
        // did - its own claim never decides where the *receiver's* file continues.
        var sent = if (epoch != null) accept.resumeFrom else 0L
        var seq = sent / pieces
        onStage("transferring", sent)

        var stream: InputStream = try {
            open()
        } catch (e: Exception) {
            abandon(streamId, out, "could not open the document")
            return SendOutcome.Failed("could not open the document: ${e.message}", 0L)
        }
        if (sent > 0L) {
            try {
                stream.skipNBytes(sent)
            } catch (e: Exception) {
                runCatching { stream.close() }
                abandon(streamId, out, "could not reach the resume offset")
                return SendOutcome.Failed("could not reach the resume offset: ${e.message}", 0L)
            }
        }

        try {
            val buffer = ByteArray(pieces)

            /**
             * Take whatever the peer has already said, without waiting.
             *
             * A pause asked for at the other end has to be noticed while there is
             * still room to send, not only once the window is full - otherwise a fast
             * receiver could ask, and never be heard.
             */
            fun peerAskedToStop(): Boolean {
                while (true) {
                    when (val ev = awaitControl(0)) {
                        is ControlEvent.PauseRequested -> return true
                        is ControlEvent.Cancelled -> return true
                        else -> return false
                    }
                }
            }

            var streamEnded = false
            while (!streamEnded) {
                // A session that died is not a person who pressed cancel. The bytes already
                // over there are provable and a resume is the user's choice to make, so this
                // is asked first: answering a peer that is gone with a cancel frame, and
                // calling it "cancelled by the user", threw that choice away - the sender
                // kept nothing and a killed receiver cost the whole file.
                if (sessionGone()) {
                    onStage("interrupted", sent)
                    return SendOutcome.Failed("the session ended after $sent bytes", sent)
                }
                if (cancelled() || wish() == SessionConnection.WISH_CANCELLED) {
                    abandon(streamId, out, "cancelled by the user")
                    onStage("cancelled", sent)
                    return SendOutcome.Failed("cancelled after $sent bytes", sent)
                }
                // A pause is honoured here, at the boundary between two chunks, and
                // never between a chunk and the credit that authorized it. Whether the
                // peer still has to be told is the difference between the two sources:
                // a press on this screen is a request, a request heard is already one.
                var pendingPause = false
                var askedHere = false
                if (wish() == SessionConnection.WISH_PAUSED && epoch != null) {
                    pendingPause = true
                    askedHere = true
                } else if (epoch != null && peerAskedToStop()) {
                    pendingPause = true
                }
                val filled = fill(stream, buffer)
                if (filled <= 0) {
                    streamEnded = true
                    break
                }
                val offset = sent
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
                        onStage("cancelled", sent)
                        return SendOutcome.Failed("cancelled while waiting for room", sent)
                    }
                    if (granted <= 0L) {
                        // No room yet. Before calling the peer dead, ask whether this
                        // screen would rather stop - a wish from the user or a pause
                        // the peer asked for - because a window that will not empty is
                        // exactly the case where stopping matters.
                        if (wish() == SessionConnection.WISH_PAUSED && epoch != null) {
                            pendingPause = true
                            askedHere = true
                            break
                        }
                        if (epoch != null && peerAskedToStop()) {
                            pendingPause = true
                            break
                        }
                        if (wish() == SessionConnection.WISH_CANCELLED) {
                            abandon(streamId, out, "cancelled while waiting for room")
                            onStage("cancelled", sent)
                            return SendOutcome.Failed("cancelled while waiting for room", sent)
                        }
                        abandon(streamId, out, "the receiver stopped making room")
                        onStage("failed", sent)
                        return SendOutcome.Failed(
                            "the receiver granted no room within ${creditWaitMillis / 1000}s",
                            sent,
                        )
                    }
                    inFlight = (inFlight - granted).coerceAtLeast(0L)
                }

                if (pendingPause) {
                    val outcome = pauseAndResum(
                        streamId, size, declaredSha, askedHere, epoch!!, sent,
                        open, out, awaitControl, wish, setWish, onStage,
                    )
                    when (outcome) {
                        is PauseOutcome.Stopped -> {
                            runCatching { stream.close() }
                            return outcome.outcome
                        }
                        is PauseOutcome.Running -> {
                            runCatching { stream.close() }
                            stream = outcome.stream
                            sent = outcome.offset
                            seq = sent / pieces
                            window = outcome.window
                            epoch = outcome.generation
                            outcome.generation.let(onEpoch)
                            inFlight = 0L
                            continue
                        }
                    }
                }
                dataOut(Protocol.encodeChunk(streamId, seq, offset, isFinal, buffer.copyOf(filled)))
                inFlight++
                sent += filled
                seq += 1
                progress(sent)
                onStage("transferring", sent)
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
        onStage("verifying", sent)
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

    /** What a pause-and-resume round produced: the transfer stopped, or it is running
     * again from the offset the receiver proved. */
    sealed class PauseOutcome {
        data class Stopped(val outcome: SendOutcome) : PauseOutcome()
        data class Running(
            val stream: InputStream,
            val offset: Long,
            val window: Long,
            val generation: Long,
        ) : PauseOutcome()
    }

    /**
     * The sender's half of a pause, then the wait for a resume.
     *
     * This side names its boundary as the bytes it framed and stops reading the
     * document until the receiver answers with the bytes it can prove on its own disk.
     * The two numbers must agree: a receiver confirming fewer means one this side sent
     * went missing, and resuming onto that gap would rewrite the middle of a file.
     */
    private fun pauseAndResum(
        streamId: Long,
        size: Long,
        declaredSha: String,
        askedHere: Boolean,
        epoch: Long,
        sent: Long,
        open: () -> InputStream,
        out: (Protocol.Envelope) -> Unit,
        awaitControl: (Long) -> ControlEvent?,
        wish: () -> String,
        setWish: (String) -> Unit,
        onStage: (String, Long) -> Unit,
    ): PauseOutcome {
        fun stop(reason: String): PauseOutcome {
            abandon(streamId, out, reason)
            onStage("cancelled", sent)
            return PauseOutcome.Stopped(SendOutcome.Failed(reason, sent))
        }

        // Leaving a pause, whoever asked for the pause or the resume: the wish goes back
        // to RUNNING with it, or the pause this side wrote down to park itself would ask
        // for another pause the moment the file started moving again.
        fun resume(answer: PeerAccept, at: Long): PauseOutcome {
            setWish(SessionConnection.WISH_RUNNING)
            return resumeFrom(streamId, size, declaredSha, answer, at, open, out, onStage)
        }

        onStage("pausing", sent)
        // A press on this screen is also a message on the session. A request that arrived
        // from the peer needs no echo back: the boundary below is its answer.
        if (askedHere) out(pauseEnvelope(streamId, epoch))
        out(pausedEnvelope(streamId, epoch, sent))

        var confirmed: Long? = null
        val drainBy = System.currentTimeMillis() + PAUSE_WAIT_MS
        while (confirmed == null) {
            val left = drainBy - System.currentTimeMillis()
            if (left <= 0) {
                onStage("failed", sent)
                return PauseOutcome.Stopped(
                    SendOutcome.Failed("the other device did not confirm the pause", sent)
                )
            }
            when (val ev = awaitControl(left.coerceAtMost(1_000L))) {
                null -> Unit
                // The boundary marker is this side's own message; a copy from a peer
                // that has it confused with the confirmation says nothing new.
                is ControlEvent.Paused -> Unit
                is ControlEvent.SessionLost -> {
                    // An interruption, not a cancellation: what the other side holds is
                    // still provable there, and this side's own record is kept so the
                    // send can be resumed deliberately after reconnecting.
                    return PauseOutcome.Stopped(SendOutcome.Failed("the session ended", sent))
                }
                is ControlEvent.Cancelled -> {
                    onStage("cancelled", sent)
                    return PauseOutcome.Stopped(SendOutcome.Failed(ev.why, sent))
                }
                is ControlEvent.PauseConfirmed -> {
                    if (ev.generation != epoch) {
                        SessionLog.line(
                            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId " +
                                "ev=stale_control kind=pause_ok epoch=${ev.generation}",
                        )
                        continue
                    }
                    if (ev.offset != sent) {
                        SessionLog.line(
                            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId " +
                                "ev=boundary_mismatch sent=$sent confirmed=${ev.offset}",
                        )
                        onStage("failed", sent)
                        return PauseOutcome.Stopped(
                            SendOutcome.Failed(
                                "the other device confirmed ${ev.offset} of $sent bytes",
                                sent,
                            )
                        )
                    }
                    confirmed = ev.offset
                }
                is ControlEvent.PauseRequested ->
                    // Asked at the same moment by the other side. The boundary is
                    // already announced, so repeat it: a pause answered twice is the
                    // same pause, not two pauses.
                    out(pausedEnvelope(streamId, epoch, sent))
                is ControlEvent.ResumeGranted -> {
                    // The peer confirmed and opened a fresh epoch in one breath.
                    return resume(ev.accept, sent)
                }
                is ControlEvent.ResumeRequested -> Unit
            }
        }

        val pausedAt = confirmed
        onStage("paused", pausedAt)
        // Whoever asked for it, this side is parked now, and its wish says so. The next
        // time that wish reads RUNNING it can only be a press on this screen: a pause
        // the *peer* asked for must not be undone by the wish this side never changed.
        setWish(SessionConnection.WISH_PAUSED)
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId ev=paused " +
                "epoch=$epoch offset=$pausedAt",
        )

        // Hold. Nothing is read from the document and nothing is queued, so a long
        // pause costs a file handle and no memory. The wish is level-triggered: a
        // resume pressed twice is one resume, and a cancel releases this wait.
        val holdBy = System.currentTimeMillis() + PAUSE_HOLD_MS
        while (System.currentTimeMillis() < holdBy) {
            when (wish()) {
                SessionConnection.WISH_CANCELLED ->
                    return stop("cancelled while paused")
                SessionConnection.WISH_RUNNING -> {
                    out(resumeEnvelope(streamId, epoch))
                    onStage("resuming", pausedAt)
                    val answer = waitForResume(streamId, epoch, pausedAt, out, awaitControl)
                        ?: run {
                            onStage("failed", pausedAt)
                            return PauseOutcome.Stopped(
                                SendOutcome.Failed(
                                    "the other device did not answer the resume",
                                    pausedAt,
                                )
                            )
                        }
                    return resume(answer, pausedAt)
                }
                else -> when (val ev = awaitControl(500L)) {
                    // The receiver opened the resume itself: this side takes its
                    // offset after proving its own source again.
                    is ControlEvent.ResumeGranted -> {
                        onStage("resuming", pausedAt)
                        return resume(ev.accept, pausedAt)
                    }
                    is ControlEvent.SessionLost ->
                        return PauseOutcome.Stopped(
                            SendOutcome.Failed("the session ended", pausedAt),
                        )
                    is ControlEvent.Cancelled -> {
                        onStage("cancelled", pausedAt)
                        return PauseOutcome.Stopped(SendOutcome.Failed(ev.why, pausedAt))
                    }
                    is ControlEvent.PauseRequested -> out(pausedEnvelope(streamId, epoch, pausedAt))
                    else -> Unit
                }
            }
        }
        abandon(streamId, out, "paused for too long without a resume")
        onStage("cancelled", pausedAt)
        return PauseOutcome.Stopped(
            SendOutcome.Failed("paused for too long without a resume", pausedAt)
        )
    }

    /** The receiver's answer that opens the next epoch at its own proven offset. */
    private fun waitForResume(
        streamId: Long,
        epoch: Long,
        pausedAt: Long,
        out: (Protocol.Envelope) -> Unit,
        awaitControl: (Long) -> ControlEvent?,
    ): PeerAccept? {
        val by = System.currentTimeMillis() + PAUSE_WAIT_MS
        while (System.currentTimeMillis() < by) {
            when (val ev = awaitControl((by - System.currentTimeMillis()).coerceAtMost(1_000L))) {
                is ControlEvent.ResumeGranted -> return ev.accept
                is ControlEvent.Cancelled -> return null
                is ControlEvent.PauseRequested -> out(pausedEnvelope(streamId, epoch, pausedAt))
                else -> Unit
            }
        }
        return null
    }

    /** Prove the document is still the one that was announced, then let the receiver's
     * offset decide where the next read begins.
     *
     * This is the step that makes a resumed file identical to an uninterrupted one:
     * the whole document is hashed again, and a file edited while paused is refused -
     * it is a different file, not a continuation of the old transfer. */
    private fun resumeFrom(
        streamId: Long,
        size: Long,
        declaredSha: String,
        answer: PeerAccept,
        pausedAt: Long,
        open: () -> InputStream,
        out: (Protocol.Envelope) -> Unit,
        onStage: (String, Long) -> Unit,
    ): PauseOutcome {
        val generation = answer.generation ?: return PauseOutcome.Stopped(
            SendOutcome.Failed("the other device resumed without opening an epoch", pausedAt)
        )
        if (answer.resumeFrom > size) {
            abandon(streamId, out, "the resume offset is past the end of the file")
            onStage("failed", pausedAt)
            return PauseOutcome.Stopped(
                SendOutcome.Failed("the resume offset is past the end of the file", pausedAt)
            )
        }
        val reread = try {
            open().use { digestOf(it) }
        } catch (e: Exception) {
            abandon(streamId, out, "the document could not be reopened for the resume")
            onStage("failed", pausedAt)
            return PauseOutcome.Stopped(
                SendOutcome.Failed("the document could not be reopened: ${e.message}", pausedAt)
            )
        }
        if (reread.bytes != size || reread.sha256 != declaredSha) {
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId " +
                    "ev=source_changed announced=$declaredSha now=${reread.sha256} " +
                    "size=$size now_size=${reread.bytes}",
            )
            abandon(streamId, out, "the document changed while the transfer was paused")
            onStage("cancelled", pausedAt)
            return PauseOutcome.Stopped(
                SendOutcome.Failed(
                    "the document changed while the transfer was paused; it must be sent again",
                    pausedAt,
                )
            )
        }
        val stream = try {
            open().also { if (answer.resumeFrom > 0) it.skipNBytes(answer.resumeFrom) }
        } catch (e: Exception) {
            abandon(streamId, out, "the document could not be reopened for the resume")
            return PauseOutcome.Stopped(
                SendOutcome.Failed("the document could not be reopened: ${e.message}", pausedAt)
            )
        }
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId ev=resumed " +
                "epoch=$generation offset=${answer.resumeFrom}",
        )
        onStage("transferring", answer.resumeFrom)
        return PauseOutcome.Running(stream, answer.resumeFrom, answer.windowChunks, generation)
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
