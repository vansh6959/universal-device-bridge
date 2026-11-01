package app.udb.android

import java.io.IOException
import java.io.InterruptedIOException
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
     * Next envelope, or null if none arrived within [timeoutMillis]. Timeout is not
     * closure: check [isOpen] to tell the two apart.
     */
    fun receive(timeoutMillis: Long): Protocol.Envelope?

    val isOpen: Boolean

    fun close()
}

/** Framed control envelopes over a socket's raw streams. */
class SocketPipe(private val socket: SSLSocket) : MessagePipe {
    private val input = socket.getInputStream()
    private val output = socket.getOutputStream()
    private val decoder = Protocol.FrameDecoder()
    private val pending = ArrayDeque<Protocol.Frame>()
    private val scratch = ByteArray(16 * 1024)

    @Volatile
    override var isOpen = true
        private set

    override fun send(envelope: Protocol.Envelope) {
        output.write(envelope.encodeBytes())
        output.flush()
    }

    override fun receive(timeoutMillis: Long): Protocol.Envelope? {
        try {
            socket.soTimeout = if (timeoutMillis > 0) timeoutMillis.toInt() else 0
        } catch (e: Exception) {
            Unit
        }
        while (true) {
            pull()
            while (true) {
                val frame = pending.removeFirstOrNull() ?: break
                if (frame.kind == Protocol.KIND_CONTROL) return Protocol.Envelope.fromFramePayload(frame.payload)
                // A data frame mid-handshake is a protocol violation; ignore it rather
                // than try to read an envelope out of it.
            }
            if (!isOpen) return null
            if (pending.isEmpty() && timeoutMillis > 0 && !hasMoreBytes()) return null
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
                pending.addLast(frame)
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
        runCatching { socket.close() }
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

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<(DeviceState, String?) -> Unit>()

    fun onStateChanged(listener: (DeviceState, String?) -> Unit) {
        listeners.add(listener)
    }

    /**
     * Read loop: answers pings, refreshes liveness on anything the peer sends, and
     * ends the session when the peer stops speaking or closes the socket.
     */
    fun readLoop() {
        trace.emit("serve_start")
        while (state == DeviceState.CONNECTED && pipe.isOpen) {
            val envelope = pipe.receive(HEARTBEAT_INTERVAL_MS)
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
                Protocol.TYPE_DISCONNECT -> {
                    trace.emit("disconnect_recv")
                    transition(DeviceState.OFFLINE, "peer disconnected")
                    return
                }
                else -> Unit
            }
        }
    }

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
