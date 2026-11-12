package app.udb.android

import java.io.IOException
import java.io.InterruptedIOException
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import javax.net.ssl.SSLSocket

/**
 * The ten connection states the UI may show, verbatim from `DeviceState` in
 * crates/udb-net/src/runtime.rs, with the same snake_case wire names so both apps
 * serialise identically.
 *
 * The invariant that matters is the one in that file's header: `CONNECTED` means a
 * socket exists, the TLS handshake verified against a stored pin, the peer's
 * Ed25519 identity authenticated on that channel, *and* the heartbeat is live.
 * Being discovered is `AVAILABLE` and nothing more.
 */
enum class DeviceState(val wire: String, val label: String) {
    /** Known device, no route to it. */
    OFFLINE("offline", "Offline"),

    /** A browse is in flight. */
    DISCOVERING("discovering", "Discovering"),

    /** Seen on the LAN and reachable, but not paired. */
    AVAILABLE("available", "Available"),

    /** A pairing run is in progress on this side. */
    PAIRING("pairing", "Pairing"),

    /** Pairing crypto succeeded and we are waiting for the local user. */
    AWAITING_APPROVAL("awaiting_approval", "Awaiting approval"),

    /** Both users approved; identity binding is being verified. */
    AUTHENTICATING("authenticating", "Authenticating"),

    /** Socket + pinned TLS + identity binding + live heartbeat. */
    CONNECTED("connected", "Connected"),

    /** Was connected, retrying against a known pin. */
    RECONNECTING("reconnecting", "Reconnecting"),

    /** A connection attempt failed; the reason travels in [DeviceView.note]. */
    CONNECTION_FAILED("connection_failed", "Connection failed"),

    /** Pairing was never completed, or trust was revoked. */
    UNPAIRED("unpaired", "Not paired"),
    ;

    /** Only ever true for a fully authenticated, live session. */
    val isConnected: Boolean get() = this == CONNECTED
}

/** Everything the UI shows about one device, derived only from real state. */
data class DeviceView(
    val deviceId: String,
    val name: String,
    val platform: String,
    val state: DeviceState,
    val endpoint: String? = null,
    val lastSeen: Long = 0,
    val lastConnectedAt: Long = 0,
    val capabilities: List<String> = emptyList(),
    val protocolVersion: Int = PairingEngine.PROTOCOL_VERSION,
    /** Coarse reason for CONNECTION_FAILED / UNPAIRED. Never a secret. */
    val note: String? = null,
    val clipboardEnabled: Boolean = false,
    val notificationSyncEnabled: Boolean = false,
)

/** Heartbeat cadence, identical to `HEARTBEAT_INTERVAL_MS` / `_TIMEOUT_MS` in Rust. */
const val HEARTBEAT_INTERVAL_MS = 5_000L
const val HEARTBEAT_TIMEOUT_MS = 20_000L

/** Port advertised by mDNS and used when an offer names none. */
const val DEFAULT_PORT = 53120

/**
 * The message pipe a [PairingRunner] drives a [PairingEngine] over: thin enough that
 * the state machine can be exercised with an in-memory pair in tests and with a
 * pinned TLS socket in production, from the same code.
 */
interface MessagePipe {
    fun send(envelope: Protocol.Envelope)

    /**
     * Next inbound **control** envelope, or null if none arrived within
     * [timeoutMillis]. Timeout is not closure: check [isOpen] to tell the two
     * apart. Data frames are never returned here and never discarded by it -
     * they go to [receiveDataFrame].
     */
    fun receive(timeoutMillis: Long): Protocol.Envelope?

    /** Queue one data frame payload (an encoded `Protocol.Chunk`). */
    fun sendDataFrame(payload: ByteArray)

    /** Next inbound data frame payload, or null if none arrived in time. */
    fun receiveDataFrame(timeoutMillis: Long): ByteArray?

    /** Data frames seen but refused because the buffer was full. Never silent. */
    val dataDropped: Long

    val isOpen: Boolean

    fun close()
}

/**
 * One serialized writer per connection.
 *
 * The heartbeat loop sends pings while the read loop answers the peer's pings,
 * and both write to the same socket stream. A frame is a length-prefixed byte
 * sequence, so two unguarded `write` calls can interleave and produce a stream
 * the peer cannot parse at all - which reads, from the other side, as a protocol
 * violation. Every frame is therefore emitted whole under one lock, or not at all.
 *
 * A failed write is permanent on purpose. Once a frame may have been torn off
 * mid-write the remaining stream is undecodable, so later writes fail fast
 * instead of appending more garbage onto it; the caller then closes the session,
 * which is the honest outcome.
 */
class FrameWriter(private val output: OutputStream) {
    private val lock = Any()

    @Volatile
    private var broken = false

    /** True once a write has failed and the stream can no longer be trusted. */
    val isBroken: Boolean get() = broken

    /** Stop accepting writes; anything already queued behind the lock will fail. */
    fun close() {
        synchronized(lock) {
            broken = true
        }
    }

    fun write(bytes: ByteArray) {
        synchronized(lock) {
            if (broken) throw IOException("socket stream is no longer writable")
            try {
                output.write(bytes)
                output.flush()
            } catch (e: IOException) {
                broken = true
                throw e
            } catch (e: RuntimeException) {
                // A stream that throws halfway through a frame is just as torn.
                broken = true
                throw e
            }
        }
    }
}

/**
 * Framed control and data messages over a socket's raw streams.
 *
 * Control and data frames are buffered in **separate, bounded** queues so that
 * neither can starve the other: a peer streaming file chunks cannot delay the
 * heartbeat answers that keep the session alive, and a burst of control traffic
 * cannot push chunks out of the buffer. Previously a single queue held both and
 * `receive()` threw away anything that was not a control frame.
 */
class SocketPipe(private val socket: SSLSocket) : MessagePipe {
    private val input = socket.getInputStream()
    private val writer = FrameWriter(socket.getOutputStream())
    private val decoder = Protocol.FrameDecoder()
    private val pendingControl = ArrayDeque<Protocol.Frame>()
    private val pendingData = ArrayDeque<Protocol.Frame>()
    private val scratch = ByteArray(16 * 1024)

    @Volatile
    override var isOpen = true
        private set

    @Volatile
    override var dataDropped: Long = 0L
        private set

    override fun send(envelope: Protocol.Envelope) {
        // `encodeBytes` already frames the payload as a control message.
        writer.write(envelope.encodeBytes())
    }

    override fun sendDataFrame(payload: ByteArray) {
        writer.write(Protocol.encodeFrame(Protocol.KIND_DATA, payload))
    }

    override fun receive(timeoutMillis: Long): Protocol.Envelope? {
        val frame = nextFrameOfKind(control = true, timeoutMillis = timeoutMillis) ?: return null
        return Protocol.Envelope.fromFramePayload(frame.payload)
    }

    override fun receiveDataFrame(timeoutMillis: Long): ByteArray? =
        nextFrameOfKind(control = false, timeoutMillis = timeoutMillis)?.payload

    /**
     * Wait for the next frame of one kind, leaving the other kind's queue intact.
     *
     * [timeoutMillis] of zero means **do not block**: only what has already
     * arrived is returned. That distinction matters, because `SSLSocket` uses
     * `soTimeout = 0` for "block forever" - passing a zero timeout straight
     * through parks the reader inside a socket read, which starves the heartbeat
     * answer on the other queue and gets the session closed by the peer.
     */
    private fun nextFrameOfKind(control: Boolean, timeoutMillis: Long): Protocol.Frame? {
        val queue = if (control) pendingControl else pendingData
        queue.removeFirstOrNull()?.let { return it }
        if (!isOpen) return null
        // Every read sets its own timeout first, and never 0: a socket left at
        // the platform default blocks forever, so no path may inherit one.
        applyTimeout(if (timeoutMillis <= 0L) NON_BLOCKING_READ_MS else timeoutMillis)
        val deadline = System.currentTimeMillis() + maxOf(timeoutMillis, NON_BLOCKING_READ_MS)
        while (true) {
            if (timeoutMillis <= 0L && !hasMoreBytes()) return queue.removeFirstOrNull()
            pull()
            queue.removeFirstOrNull()?.let { return it }
            if (!isOpen) return null
            if (System.currentTimeMillis() >= deadline) return null
        }
    }

    /** Only ever called with a positive timeout; zero means non-blocking elsewhere. */
    private fun applyTimeout(timeoutMillis: Long) {
        try {
            socket.soTimeout = timeoutMillis.toInt()
        } catch (e: Exception) {
            Unit
        }
    }

    /** True when a read is likely to return promptly, used only to avoid spinning. */
    private fun hasMoreBytes(): Boolean = try {
        input.available() > 0
    } catch (e: Exception) {
        true
    }

    private fun pull() {
        if (!isOpen) return
        try {
            val n = input.read(scratch)
            if (n <= 0) {
                isOpen = false
                return
            }
            decoder.feed(scratch.copyOfRange(0, n))
            while (true) {
                val frame = decoder.nextFrame() ?: break
                if (frame.kind == Protocol.KIND_CONTROL) {
                    if (pendingControl.size >= MAX_BUFFERED_CONTROL) {
                        // Nothing is reading control frames. Silently growing the
                        // queue would trade memory for a session that is already
                        // wedged, so this ends it instead.
                        isOpen = false
                        return
                    }
                    pendingControl.addLast(frame)
                } else {
                    if (pendingData.size >= MAX_BUFFERED_DATA) {
                        // Counted, not swallowed: `dataDropped` reaches the log.
                        dataDropped++
                        continue
                    }
                    pendingData.addLast(frame)
                }
            }
        } catch (e: InterruptedIOException) {
            // soTimeout expiry: no bytes this round, which the caller decides about.
        } catch (e: IOException) {
            isOpen = false
        } catch (e: Protocol.ProtocolException) {
            // Oversized or unknown-kind frame: a protocol error ends the session.
            isOpen = false
        }
    }

    override fun close() {
        isOpen = false
        // Fail pending and future writes deterministically: after the socket is
        // gone a write should say "closed", not half-append to a dead stream.
        writer.close()
        pendingControl.clear()
        pendingData.clear()
        runCatching { socket.close() }
    }

    companion object {
        /** Control frames buffered while the reader is busy elsewhere. */
        const val MAX_BUFFERED_CONTROL = 128

        /**
         * Data frames buffered ahead of the consumer. Deliberately the same depth
         * as Rust's `DATA_QUEUE_DEPTH`, so both peers hold the same worst-case
         * amount of another transfer's bytes.
         */
        const val MAX_BUFFERED_DATA = 16

        /**
         * A "do not block" read still has to name a timeout, because 0 on a Java
         * socket means the opposite. One millisecond bounds it without spinning.
         */
        private const val NON_BLOCKING_READ_MS = 1L
    }
}

/**
 * Drives one [PairingEngine] over one [MessagePipe]: sends what the engine emits,
 * feeds it what arrives, and surfaces the four things the UI cares about - phase,
 * the approval request, completion and coarse failure.
 *
 * Trust is persisted only from the completion branch, which the engine can only
 * reach after the peer's `identity_auth` verified, so nothing a peer *claims* about
 * itself becomes a stored pin before it has proved it owns the key.
 */
class PairingRunner(
    private val engine: PairingEngine,
    private val pipe: MessagePipe,
    private val commit: (PairedOutcome, Long) -> Result<Unit>,
    private val onState: (DeviceState, String?) -> Unit,
    private val onApprovalRequired: (PeerInfo) -> Unit,
    private val onCompleted: (PairedOutcome) -> Unit,
    private val onFailed: (String) -> Unit,
    /** Optional lifecycle record, printed in the desktop runtime's line format so
     * the two devices' logs correlate. Tests leave it out. */
    private val trace: SessionTrace? = null,
) {
    @Volatile
    private var running = true


    val phase: PairPhase get() = engine.phase
    val peerInfo: PeerInfo? get() = engine.peerInfo()

    /** Message 1 for the claimant; the verifier has nothing to send yet. */
    private fun initialStep(): PairStep = engine.start()

    /**
     * Run the exchange to completion. [approve] is called by the UI when the user
     * decides; this returns when the run is done, failed, or the pipe closed.
     */
    fun run(decide: (PeerInfo) -> PairDecision) {
        var step = try {
            initialStep()
        } catch (e: Spake2Unavailable) {
            fail(e.message ?: "pairing crypto unavailable"); return
        } catch (e: Exception) {
            fail("pairing start failed"); return
        }
        emitState()
        if (!sendAll(step)) return
        // Consent is asked of the user exactly once. `awaitingUser` afterwards
        // means the engine is gated on the *peer's* approval, and re-prompting
        // there would swallow the answer the user already gave.
        var consented = false

        while (running) {
            if (step.awaitingUser && !consented) {
                val peer = engine.peerInfo()
                if (peer != null) {
                    consented = true
                    onState(DeviceState.AWAITING_APPROVAL, null)
                    val decision = decide(peer)
                    val next = try {
                        when (decision) {
                            PairDecision.APPROVE -> engine.userApprove()
                            is PairDecision.REJECT -> engine.userReject(decision.reason)
                        }
                    } catch (e: Spake2Unavailable) {
                        fail(e.message ?: "pairing crypto unavailable"); return
                    } catch (e: Exception) {
                        fail("pairing rejected by state machine"); return
                    }
                    if (next.rejected) {
                        sendAll(next)
                        onState(DeviceState.UNPAIRED, "pairing declined")
                        running = false
                        return
                    }
                    step = next
                    emitState()
                    if (!sendAll(step)) return
                    continue
                }
            }

            val envelope = pipe.receive(POLL_MS)
            if (envelope == null) {
                if (!pipe.isOpen) {
                    fail("peer disconnected"); return
                }
                continue
            }
            // Any inbound frame is evidence of life on this channel.
            if (envelope.normalizedType() == Protocol.TYPE_SESSION_READY) {
                trace?.let {
                    it.readyRecvMs = SessionTrace.nowMs()
                    it.emit("ready_recv")
                }
            }
            val next = try {
                engine.onEnvelope(envelope)
            } catch (e: Spake2Unavailable) {
                // A build capability gap, not the peer's fault: say so and stop,
                // rather than dressing it up as an authentication failure.
                onState(DeviceState.CONNECTION_FAILED, e.message)
                running = false
                return
            } catch (e: Exception) {
                sendQuietly(PairingEngine.authFailureEnvelope("auth_failure"))
                fail("protocol violation"); return
            }
            val code = next.failed
            if (code != null) {
                sendQuietly(PairingEngine.authFailureEnvelope(code))
                fail(code); return
            }
            step = next
            emitState()
            if (!sendAll(step)) return
            val outcome = step.complete
            if (outcome != null) {
                val stored = commit(outcome, System.currentTimeMillis() / 1000L)
                if (stored.isFailure) {
                    fail(stored.exceptionOrNull()?.message ?: "trust store write failed"); return
                }
                running = false
                onState(DeviceState.CONNECTED, null)
                onCompleted(outcome)
                return
            }
        }
    }

    fun stop() {
        running = false
        pipe.close()
    }

    private fun sendAll(step: PairStep): Boolean {
        for (envelope in step.send) {
            if (envelope.normalizedType() == Protocol.TYPE_SESSION_READY) {
                trace?.let {
                    it.readySentMs = SessionTrace.nowMs()
                    it.emit("ready_sent")
                }
            }
            try {
                pipe.send(envelope)
            } catch (e: IOException) {
                fail("write failed")
                return false
            }
        }
        return running
    }

    private fun sendQuietly(envelope: Protocol.Envelope) {
        try {
            pipe.send(envelope)
        } catch (e: Exception) {
            Unit
        }
    }

    private fun fail(code: String) {
        if (!running) return
        running = false
        onState(DeviceState.CONNECTION_FAILED, code)
        onFailed(code)
    }

    private fun emitState() {
        if (engine.phase == PairPhase.DONE) return
        onState(stateForPhase(engine.phase), null)
    }

    companion object {
        private const val POLL_MS = 250L

        /** The UI state implied by a pairing phase, with no fudging. */
        fun stateForPhase(phase: PairPhase): DeviceState = when (phase) {
            PairPhase.AWAIT_IDENTITY_AUTH, PairPhase.AWAIT_SESSION_OPEN, PairPhase.AWAIT_SESSION_READY ->
                DeviceState.AUTHENTICATING
            PairPhase.DONE -> DeviceState.CONNECTED
            PairPhase.FAILED -> DeviceState.CONNECTION_FAILED
            else -> DeviceState.PAIRING
        }
    }
}

/** What the local user decided about a peer. */
sealed class PairDecision {
    object APPROVE : PairDecision()
    data class REJECT(val reason: String) : PairDecision()

}

/**
 * Where session lifecycle lines go. Swappable because `android.util.Log` is not
 * available to JVM unit tests, and because a diagnostics channel nobody can read
 * back cannot be tested.
 */
object SessionLog {
    const val TAG = "UdbSession"

    @Volatile
    var sink: (String) -> Unit = { line -> android.util.Log.i(TAG, line) }

    fun line(line: String) = sink(line)
}

/**
 * One session's lifecycle record, printed in exactly the line format
 * `crates/udb-net/src/endpoint.rs` uses. Both apps key the line on `sid=`, so a
 * Windows log and an Android log for the same connection can be read side by
 * side. Nothing in here is secret: ids, frame names, counters, wall-clock ms.
 */
class SessionTrace(
    initialId: String,
    private val localDeviceId: String,
    private val peerDeviceId: String,
    val direction: String,
) {
    var sessionId = initialId
    var pairedAtMs = nowMs()
    var registeredAtMs = 0L
    var readySentMs = 0L
    var readyRecvMs = 0L
    var socketOpen = true
    var pingSent = 0L
    var pingRecv = 0L
    var pongSent = 0L
    var pongRecv = 0L
    var dataRecv = 0L
    var dataDropped = 0L
    var lastInMs = 0L
    var lastOutMs = 0L
    private var lastSummaryMs = 0L
    private var closeReason = "-"

    /** Count one heartbeat frame; print the first of each kind, then a summary. */
    fun beat(kind: String, sent: Boolean) {
        val now = nowMs()
        val before: Long
        val event: String
        if (sent) {
            lastOutMs = now
            if (kind == Protocol.TYPE_PING) { before = pingSent; pingSent++; event = "ping_sent" }
            else { before = pongSent; pongSent++; event = "pong_sent" }
        } else {
            lastInMs = now
            if (kind == Protocol.TYPE_PING) { before = pingRecv; pingRecv++; event = "ping_recv" }
            else { before = pongRecv; pongRecv++; event = "pong_recv" }
        }
        if (before == 0L) {
            emit(event)
        } else if (now - lastSummaryMs >= SUMMARY_MS) {
            lastSummaryMs = now
            emit("hb_summary")
        }
    }

    /** The reason carried on the closing line, so both logs name the same cause. */
    fun closeReasonOf(note: String?) {
        closeReason = note ?: "-"
    }

    fun emit(event: String) {
        val num = { v: Long -> if (v == 0L) "-" else v.toString() }
        SessionLog.line(
            "udb-session ts=${nowMs()} sid=$sessionId peer=$peerDeviceId local=$localDeviceId " +
                "dir=$direction ev=$event paired=${num(pairedAtMs)} reg=${num(registeredAtMs)} " +
                "ready_sent=${num(readySentMs)} ready_recv=${num(readyRecvMs)} open=$socketOpen " +
                "ping_sent=$pingSent ping_recv=$pingRecv pong_sent=$pongSent pong_recv=$pongRecv " +
                "data_recv=$dataRecv data_dropped=$dataDropped " +
                "last_in=${num(lastInMs)} last_out=${num(lastOutMs)} reason=$closeReason",
        )
    }

    companion object {
        private const val SUMMARY_MS = 30_000L
        fun nowMs(): Long = System.currentTimeMillis()
    }
}

/**
 * An authenticated, live session with a paired device.
 *
 * The handshake is the established-session path from PROTOCOL.md: pinned TLS, then
 * `hello` (device id + base64 nonce) -> `hello_ok` (session id) -> `identity_auth`
 * signing `session_binding` over both nonces, the channel binding and both identity
 * keys. `Connected` is reported only once all of that has happened, and a peer
 * silent for [HEARTBEAT_TIMEOUT_MS] is declared lost.
 */
class SessionConnection private constructor(
    /** The pipe this session owns: a fresh pinned socket from [open], or the one
     * a completed pairing run was already speaking on (see [adopted]). */
    private val pipe: MessagePipe,
    val deviceId: String,
    val sessionId: String,
    val trace: SessionTrace,
) {
    @Volatile
    var lastBeatMillis: Long = System.currentTimeMillis()
        private set

    @Volatile
    var state: DeviceState = DeviceState.CONNECTED
        private set

    /** Still able to carry a frame. A session whose pipe died is history, not a
     * connection: callers must not queue bytes onto it. */
    val socketOpen: Boolean
        get() = state == DeviceState.CONNECTED && pipe.isOpen

    /**
     * Bounded hand-off buffer between the single reader and whoever consumes
     * chunks. Its capacity is the whole memory ceiling for inbound data on a
     * session: a slow consumer causes counted drops, never unbounded growth.
     */
    private val dataQueue = java.util.concurrent.ArrayBlockingQueue<Protocol.Chunk>(MAX_HANDED_DATA)

    @Volatile
    private var dataQueueDropped = 0L

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<(DeviceState, String?) -> Unit>()

    /**
     * `transfer_begin` frames the reader found, waiting for the user. Bounded at
     * one: M1 carries a single transfer per session, and an offer that arrives
     * while another is waiting is logged as dropped rather than quietly queued to
     * be written later - nothing is accepted on this device that nobody showed.
     */
    private val transferOffers =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(1)

    /** Streams the sender cancelled; the receiver stops and cleans up on these. */
    private val cancelledStreams = java.util.concurrent.ConcurrentHashMap.newKeySet<Long>()

    /** The next offer this side has not presented yet, or null after the wait. */
    fun takeTransferOffer(timeoutMillis: Long): Protocol.Envelope? =
        transferOffers.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /**
     * `clipboard_set` frames the reader found, waiting for the application. Bounded
     * at eight, not one: two copies in quick succession are two items and the second
     * is the one the user can still act on. Deliberately not a queue of one — that is
     * the shape `41ecddb` fixed for transfer offers, where a reader with no consumer
     * looks, from both screens, exactly like a device told to ignore the transfer.
     * Overflow is counted and logged, never silent.
     */
    private val clipboardQueue =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(CLIPBOARD_QUEUE_CAPACITY)

    /** Clipboard items refused because nothing was reading them. Counted, not lost. */
    private val _clipboardDropped = java.util.concurrent.atomic.AtomicLong(0L)
    val clipboardDropped: Long
        get() = _clipboardDropped.get()

    /** The consumer's side of [clipboardQueue]. Blocks up to [timeoutMillis]. */
    fun takeClipboardItem(timeoutMillis: Long): Protocol.Envelope? =
        clipboardQueue.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /** True once the sender gave this stream up, so a half-written file is abandoned. */
    fun isTransferCancelled(streamId: Long): Boolean = cancelledStreams.contains(streamId)

    /** Put one transfer frame (an acceptance or a result) on the session. */
    fun sendTransferFrame(envelope: Protocol.Envelope) = send(envelope)

    /** Put one clipboard frame (clipboard_set) on the session. */
    fun sendClipboard(envelope: Protocol.Envelope) = send(envelope)

    /**
     * `notify_push` frames received from the peer. Bounded at 32.
     */
    private val notificationQueue =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(NOTIFICATION_QUEUE_CAPACITY)

    private val _notificationDropped = java.util.concurrent.atomic.AtomicLong(0L)
    val notificationDropped: Long
        get() = _notificationDropped.get()

    fun takeNotification(timeoutMillis: Long): Protocol.Envelope? =
        notificationQueue.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /**
     * `notify_action` frames (dismiss, reply, button actions) from the peer. Bounded at 32.
     */
    private val notificationActionQueue =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(NOTIFICATION_QUEUE_CAPACITY)

    private val _notificationActionDropped = java.util.concurrent.atomic.AtomicLong(0L)
    val notificationActionDropped: Long
        get() = _notificationActionDropped.get()

    fun takeNotificationAction(timeoutMillis: Long): Protocol.Envelope? =
        notificationActionQueue.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /** Put one notification push frame on the session. */
    fun sendNotificationPush(envelope: Protocol.Envelope) = send(envelope)

    /** Put one notification action frame on the session. */
    fun sendNotificationAction(envelope: Protocol.Envelope) = send(envelope)

    /**
     * Answers to a transfer this side started: the peer's acceptance, then its
     * verdict. Bounded and short because one conversation produces two.
     */
    private val transferReplies =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(4)

    /** The peer's next answer to our offer, or null after the wait. */
    fun takeTransferReply(timeoutMillis: Long): Protocol.Envelope? =
        transferReplies.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /**
     * Flow-control grants waiting to be read by the sender. Deep because credit
     * arrives through a whole transfer, and small because a grant is a handful of
     * bytes: the reader must never block to park one, and never needs to.
     */
    private val transferCredits =
        java.util.concurrent.ArrayBlockingQueue<Protocol.Envelope>(64)

    /** The peer's next credit grant, or null after the wait. */
    fun takeTransferCredit(timeoutMillis: Long): Protocol.Envelope? =
        transferCredits.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /**
     * One thing a transfer needs to react to: a frame the peer sent, or a wish this
     * device's own user set. Both arrive through this one bounded inbox, so a button
     * press and a wire message cannot overtake each other and the transfer cannot
     * miss one while it is parked waiting for the other.
     */
    sealed class TransferSignal {
        /** A transfer control frame from the peer. */
        data class Frame(val envelope: Protocol.Envelope) : TransferSignal()

        /** This device's user asked for a state: `pause`, `resume` or `cancel`. */
        data class Wish(val streamId: Long, val wish: String) : TransferSignal()
    }

    /**
     * Pause, paused, pause-confirmed, resume and cancel frames, plus this screen's own
     * wishes. Bounded at 32: a transfer conversation produces a handful of these, and
     * a full inbox is counted and traced rather than allowed to grow.
     */
    private val transferSignals = java.util.concurrent.ArrayBlockingQueue<TransferSignal>(32)

    /** The wish this screen holds for each stream, by id. Cleared when the transfer
     * ends, so it can never outlive the thing it was about. */
    private val transferWishes = java.util.concurrent.ConcurrentHashMap<Long, String>()

    /** The next thing the running transfer must react to, or null after the wait. */
    fun takeTransferSignal(timeoutMillis: Long): TransferSignal? =
        transferSignals.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)

    /** Whatever is already waiting, without blocking. */
    fun pollTransferSignal(): TransferSignal? = transferSignals.poll()

    /** How many signals were refused because nothing was reading them. */
    val droppedSignals: Long get() = transferSignalsDropped

    @Volatile
    private var transferSignalsDropped = 0L

    /** The user's wish for a transfer, as this screen knows it. Read level-triggered
     * by the transfer task, so pressing the same button twice is one wish. */
    fun wishFor(streamId: Long): String = transferWishes[streamId] ?: WISH_RUNNING

    /** Set the wish and hand the transfer a signal telling it so. */
    fun postWish(streamId: Long, wish: String) {
        // A stop that has been asked for is not taken back. Both engines write this slot
        // when they spend a pause, and a cancel pressed a moment earlier must not be
        // lifted by that write - ending a transfer spends it.
        if (transferWishes[streamId] == WISH_CANCELLED && wish != WISH_CANCELLED) return
        transferWishes[streamId] = wish
        if (!transferSignals.offer(TransferSignal.Wish(streamId, wish))) {
            transferSignalsDropped++
            trace.emit("transfer_signal_dropped")
        }
    }

    /** Forget the wish once the transfer is over, so a stale press cannot reach the
     * next file that happens to reuse nothing (ids are monotonic, but the map must
     * not grow). */
    fun clearWish(streamId: Long) {
        transferWishes.remove(streamId)
    }

    private fun offerSignal(envelope: Protocol.Envelope) {
        if (!transferSignals.offer(TransferSignal.Frame(envelope))) {
            transferSignalsDropped++
            trace.emit("transfer_signal_dropped")
        }
    }

    /**
     * Put one file chunk on the session as a data frame. It goes through the same
     * serialized writer as every other frame, so a chunk cannot splice into the
     * middle of a ping or a pong.
     */
    fun sendTransferChunk(payload: ByteArray) {
        try {
            pipe.sendDataFrame(payload)
        } catch (e: IOException) {
            transition(DeviceState.RECONNECTING, "write failed")
        }
    }

    /** The stream id a transfer frame refers to, or null when it carries none. */
    fun streamIdOf(envelope: Protocol.Envelope): Long? =
        ((envelope.payload as? Protocol.JsonValue.Obj)?.members?.get("stream_id")
            as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()

    fun onStateChanged(listener: (DeviceState, String?) -> Unit) {
        listeners.add(listener)
    }

    /**
     * Read loop: answers pings, refreshes liveness on anything the peer sends, and
     * ends the session when the peer stops speaking or closes the socket.
     */
    /**
     * The single reader for this session's socket. It services both queues on
     * one thread: control frames are handled here, data frames are decoded and
     * handed to [pollDataFrame]'s consumer. Neither can starve the other, and a
     * data frame is never mistaken for a malformed envelope.
     */
    fun readLoop() {
        trace.emit("serve_start")
        while (state == DeviceState.CONNECTED && pipe.isOpen) {
            val envelope = pipe.receive(READ_POLL_MS)
            if (!serviceDataFrames()) return
            if (envelope == null) {
                if (!pipe.isOpen) {
                    transition(DeviceState.RECONNECTING, "connection closed")
                    return
                }
                if (timedOut()) {
                    transition(DeviceState.RECONNECTING, silenceReason())
                    return
                }
                continue
            }
            lastBeatMillis = System.currentTimeMillis()
            val kind = envelope.normalizedType()
            if (kind == Protocol.TYPE_PING || kind == Protocol.TYPE_PONG) {
                trace.beat(kind, sent = false)
            }
            when (kind) {
                Protocol.TYPE_PING -> {
                    send(pongFor(envelope))
                    trace.beat(Protocol.TYPE_PONG, sent = true)
                }
                Protocol.TYPE_PONG, Protocol.TYPE_ACK -> Unit
                Protocol.TYPE_TRANSFER_BEGIN -> {
                    // The reader only takes note. Nothing is written and nothing is
                    // accepted until the user says so, on the screen.
                    trace.emit("transfer_begin")
                    if (!transferOffers.offer(envelope)) trace.emit("transfer_offer_dropped")
                }
                Protocol.TYPE_TRANSFER_CANCEL -> {
                    streamIdOf(envelope)?.let { cancelledStreams.add(it) }
                    trace.emit("transfer_cancel_recv")
                    // Also into the inbox: a transfer parked in a pause has to wake on
                    // this, or the peer's cancel would arrive after the wait ended.
                    offerSignal(envelope)
                }
                Protocol.TYPE_TRANSFER_ACCEPT, Protocol.TYPE_TRANSFER_RESULT -> {
                    // Answers to a transfer this side started. The reader only
                    // hands them over; the sender decides what they mean.
                    trace.emit(if (kind == Protocol.TYPE_TRANSFER_ACCEPT) "transfer_accept" else "transfer_result")
                    if (!transferReplies.offer(envelope)) trace.emit("transfer_reply_dropped")
                }
                Protocol.TYPE_TRANSFER_COMPLETE -> Unit
                Protocol.TYPE_TRANSFER_CREDIT -> {
                    // Room the receiver has made for a transfer this side is sending.
                    trace.emit("transfer_credit")
                    if (!transferCredits.offer(envelope)) trace.emit("transfer_credit_dropped")
                }
                Protocol.TYPE_TRANSFER_PAUSE, Protocol.TYPE_TRANSFER_PAUSED,
                Protocol.TYPE_TRANSFER_PAUSE_OK, Protocol.TYPE_TRANSFER_RESUME -> {
                    // Transfer control: pause, its boundary, its confirmation and a
                    // resume request. The reader only hands them over; the transfer
                    // decides what they mean, and a stale one changes nothing.
                    trace.emit(kind)
                    offerSignal(envelope)
                }
                Protocol.TYPE_CLIPBOARD_SET -> {
                    // Handed to the application and nothing else. It is not part of any
                    // transfer conversation, and the Rust peer's transfer reader treats
                    // anything unrecognised mid-file as a corrupt transfer — the same
                    // rule keeps this side's receiver alive. The reader never decides
                    // what the item means; the pump and the rules do.
                    trace.emit("clipboard_set")
                    if (!clipboardQueue.offer(envelope)) {
                        val dropped = _clipboardDropped.incrementAndGet()
                        trace.emit("clipboard_dropped")
                        SessionLog.line(
                            "udb-clip ts=${System.currentTimeMillis()} sid=$sessionId " +
                                "peer=$deviceId ev=dropped reason=queue_full count=$dropped",
                        )
                    }
                }
                Protocol.TYPE_NOTIFY_PUSH -> {
                    trace.emit("notify_push")
                    if (!notificationQueue.offer(envelope)) {
                        val dropped = _notificationDropped.incrementAndGet()
                        trace.emit("notify_push_dropped")
                        SessionLog.line(
                            "udb-notif ts=${System.currentTimeMillis()} sid=$sessionId " +
                                "peer=$deviceId ev=push_dropped reason=queue_full count=$dropped",
                        )
                    }
                }
                Protocol.TYPE_NOTIFY_ACTION -> {
                    trace.emit("notify_action")
                    if (!notificationActionQueue.offer(envelope)) {
                        val dropped = _notificationActionDropped.incrementAndGet()
                        trace.emit("notify_action_dropped")
                        SessionLog.line(
                            "udb-notif ts=${System.currentTimeMillis()} sid=$sessionId " +
                                "peer=$deviceId ev=action_dropped reason=queue_full count=$dropped",
                        )
                    }
                }
                Protocol.TYPE_DISCONNECT -> {
                    trace.emit("disconnect_recv")
                    transition(DeviceState.OFFLINE, "peer disconnected")
                    return
                }
                else -> Unit
            }
        }
    }

    /**
     * Move every buffered data frame into the bounded hand-off queue. Returns
     * false when the session must end: an undecodable chunk is a protocol
     * violation, reported with a reason rather than swallowed.
     */
    private fun serviceDataFrames(): Boolean {
        while (true) {
            val payload = pipe.receiveDataFrame(0) ?: return true
            val chunk = try {
                Protocol.decodeChunk(payload)
            } catch (e: IllegalArgumentException) {
                trace.emit("data_malformed")
                transition(DeviceState.RECONNECTING, "malformed data frame")
                return false
            }
            lastBeatMillis = System.currentTimeMillis()
            if (!dataQueue.offer(chunk)) {
                // Only reachable if the peer ignored the window this side named, so
                // it is a protocol breach rather than flow control. The byte is lost
                // and the receiver's own offset check will fail the transfer loudly;
                // a conforming sender cannot get here.
                dataQueueDropped++
                trace.dataDropped = dataQueueDropped
                trace.emit("data_dropped_window_violation")
            } else {
                val before = trace.dataRecv
                trace.dataRecv = before + 1
                if (before == 0L) trace.emit("data_recv")
            }
        }
    }

    /**
     * Next inbound data chunk for a consumer, or null if none arrived in time.
     * This is the seam M1 onward builds transfers on; taking chunks here is what
     * applies backpressure to the reader.
     */
    fun pollDataFrame(timeoutMillis: Long = 0): Protocol.Chunk? =
        if (timeoutMillis > 0) dataQueue.poll(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS)
        else dataQueue.poll()

    /** Data frames refused because nothing was consuming [pollDataFrame]. */
    val dataDropped: Long get() = dataQueueDropped + pipe.dataDropped

    /** Heartbeat driver: pings on the cadence, declares the peer lost after 20 s. */
    fun heartbeatLoop(stopped: () -> Boolean) {
        while (state == DeviceState.CONNECTED && !stopped()) {
            try {
                Thread.sleep(HEARTBEAT_INTERVAL_MS)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
            if (stopped()) return
            if (timedOut()) {
                transition(DeviceState.RECONNECTING, silenceReason())
                return
            }
            send(pingEnvelope())
            trace.beat(Protocol.TYPE_PING, sent = true)
        }
    }

    private fun timedOut(): Boolean = System.currentTimeMillis() - lastBeatMillis > HEARTBEAT_TIMEOUT_MS

    private fun silenceReason(): String = "no reply for ${HEARTBEAT_TIMEOUT_MS / 1000}s"

    private fun send(envelope: Protocol.Envelope) {
        try {
            pipe.send(envelope)
        } catch (e: IOException) {
            transition(DeviceState.RECONNECTING, "write failed")
        }
    }

    fun disconnectGracefully(reason: String = "user requested") {
        state = DeviceState.OFFLINE
        sendQuietly(PairingEngine.disconnectEnvelope(reason))
        close()
    }

    fun close() {
        trace.socketOpen = false
        trace.closeReasonOf("closed locally")
        trace.emit("closed")
        pipe.close()
    }

    private fun sendQuietly(envelope: Protocol.Envelope) {
        try {
            pipe.send(envelope)
        } catch (e: Exception) {
            Unit
        }
    }

    private fun transition(next: DeviceState, note: String?) {
        state = next
        if (next != DeviceState.CONNECTED && trace.socketOpen) {
            trace.socketOpen = false
            trace.closeReasonOf(note)
            trace.emit("closed")
        }
        listeners.forEach { it(next, note) }
    }

    companion object {
        private const val OPEN_TIMEOUT_MS = 8_000L

        /**
         * How long the reader waits for a control frame per pass. Short so data
         * frames are serviced promptly on the same thread; liveness is still
         * decided by [HEARTBEAT_TIMEOUT_MS], not by this value.
         */
        private const val READ_POLL_MS = 250L

        /** Chunks buffered for the consumer. Matches Rust's `DATA_QUEUE_DEPTH`. */
        const val MAX_HANDED_DATA = 16

        /** Clipboard items buffered for the application. Eight, not one: see
         * [clipboardQueue]. Public so a test can overflow it deterministically. */
        const val CLIPBOARD_QUEUE_CAPACITY = 8

        /** Notification items buffered for the application. Bounded at 32. */
        const val NOTIFICATION_QUEUE_CAPACITY = 32

        /** The three states a transfer's own screen can wish it into. Mirrors Rust's
         * `TransferIntent`, and is read level-triggered by the transfer task. */
        const val WISH_RUNNING = "running"
        const val WISH_PAUSED = "paused"
        const val WISH_CANCELLED = "cancelled"

        /**
         * Adopt the pipe a completed pairing run was speaking on, instead of
         * dialling a second connection. Both identities are already proven on
         * this socket - SPAKE2+ key confirmation plus the identity-binding blob -
         * and `session_ready` carried the session id, so all that remains is to
         * keep it alive: read, ping, pong. The peer does exactly this with its
         * side of the same socket, which is why a session that is not adopted
         * here goes quiet and is declared lost.
         */
        fun adopted(
            pipe: MessagePipe,
            peerDeviceId: String,
            sessionId: String,
            trace: SessionTrace,
        ): SessionConnection {
            // Carry the pairing-sid record onto the session id it produced, so one
            // connection is greppable under either name, exactly as on the desktop.
            SessionLog.line(
                "udb-session rekey from=${trace.sessionId} to=$sessionId peer=$peerDeviceId " +
                    "dir=${trace.direction} ev=pair_done",
            )
            trace.sessionId = sessionId
            trace.registeredAtMs = SessionTrace.nowMs()
            val connection = SessionConnection(pipe, peerDeviceId, sessionId, trace)
            trace.emit("register")
            return connection
        }

        fun pingEnvelope(): Protocol.Envelope = Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION, Protocol.TYPE_PING, Protocol.TYPE_PING, 0L,
            Protocol.JsonValue.JsonNull,
        )

        /** A pong refers back to the ping it answers, the same `ref_id` Rust uses. */
        fun pongFor(ping: Protocol.Envelope): Protocol.Envelope = Protocol.Envelope(
            PairingEngine.PROTOCOL_VERSION, Protocol.TYPE_PONG, ping.id, 0L,
            Protocol.JsonValue.JsonNull,
        )

        /**
         * The blob a device signs to own its identity on *this* session. Covers both
         * nonces, the TLS channel binding and both identity keys, so it cannot be
         * replayed onto another connection or another session. Identical to
         * `udb_net::runtime::session_binding`.
         */
        fun sessionBinding(
            ownPk: ByteArray,
            peerPk: ByteArray,
            ownNonce: ByteArray,
            peerNonce: ByteArray,
            channelBinding: ByteArray,
            sessionId: String,
        ): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("UDB/SESSION/v1\u0000".toByteArray(Charsets.UTF_8))
            md.update(ownNonce)
            md.update(peerNonce)
            md.update(channelBinding)
            val th = md.digest()
            val outer = Protocol.sha256(th + ownPk + peerPk)
            return Protocol.bindingBlob(outer, ownPk, peerPk, sessionId)
        }

        /**
         * Opens a session to an already-paired device: pinned TLS, then the identity
         * binding. Anything that fails throws, so the caller can never report
         * `Connected` on an unverified channel.
         *
         * The session channel binding uses [Tls.SESSION_CB_CONTEXT], the fixed
         * string `udb_net::endpoint::SESSION_CB_CONTEXT` uses on Windows. PROTOCOL.md
         * pins the *pairing* exporter context to the pairing session id but leaves the
         * established-session context to the implementation, and neither peer knows the
         * other's session id before `hello`, so a shared constant is the only value
         * both can derive at handshake time. Both sides must use the same one: a
         * mismatch is a session that authenticates on neither.
         */
        fun open(
            host: String,
            port: Int,
            peer: DeviceRecord,
            identity: IdentityKeyPair,
            localName: String,
            capabilities: List<String>,
        ): SessionConnection {
            val caDer = peer.caCert ?: throw IOException("device has no stored pin")
            val socket = Tls.connectPinned(host, port, caDer, peer.pinSha256)
            try {
                val binding = Tls.channelBinding(socket, Tls.SESSION_CB_CONTEXT.toByteArray(Charsets.UTF_8))
                val pipe = SocketPipe(socket)

                val ownNonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
                pipe.send(
                    Protocol.Envelope(
                        PairingEngine.PROTOCOL_VERSION, Protocol.TYPE_HELLO, Protocol.TYPE_HELLO, 0L,
                        jsonObj(
                            "device_id" to Payload.str(identity.deviceId),
                            "name" to Payload.str(localName),
                            "platform" to Payload.str(Platform.ANDROID.wire),
                            "app_version" to Payload.str(APP_VERSION),
                            "capabilities" to Payload.array(capabilities),
                            "nonce" to Payload.str(B64.encodeStd(ownNonce)),
                        ),
                    ),
                )

                val ok = pipe.receive(OPEN_TIMEOUT_MS) ?: throw IOException("peer sent no hello_ok")
                if (ok.normalizedType() != Protocol.TYPE_HELLO_OK) throw IOException("expected hello_ok")
                val sessionId = obj(ok.payload, "hello_ok").text("session_id")

                val authBinding = sessionBinding(
                    ownPk = identity.publicKey,
                    peerPk = peer.publicKey,
                    ownNonce = ownNonce,
                    // The client binds against the session id it was just handed, the
                    // same way `open_session` in Rust uses session_id.as_bytes().
                    peerNonce = sessionId.toByteArray(Charsets.UTF_8),
                    channelBinding = binding,
                    sessionId = sessionId,
                )
                pipe.send(
                    Protocol.Envelope(
                        PairingEngine.PROTOCOL_VERSION, Protocol.TYPE_IDENTITY_AUTH,
                        Protocol.TYPE_IDENTITY_AUTH, 0L,
                        jsonObj(
                            "device_id" to Payload.str(identity.deviceId),
                            "binding_b64" to Payload.str(B64.encodeStd(authBinding)),
                            "signature_b64" to Payload.str(B64.encodeStd(identity.sign(authBinding))),
                        ),
                    ),
                )
                return SessionConnection(
                    pipe,
                    peer.id,
                    sessionId,
                    SessionTrace(sessionId, identity.deviceId, peer.id, "outbound").also {
                        it.registeredAtMs = SessionTrace.nowMs()
                    },
                )
            } catch (e: Throwable) {
                runCatching { socket.close() }
                throw e
            }
        }
    }
}

private const val APP_VERSION = "0.1.0"
