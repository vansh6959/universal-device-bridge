package app.udb.android

import java.security.SecureRandom

/**
 * The pairing state machine, mirrored message-for-message from
 * `crates/udb-net/src/pair.rs`. Both roles run this same code; the only
 * difference is which message each side sends in each phase.
 *
 * Wire order (`A` = claimant, the device that scanned the QR; `B` = verifier, the
 * device that showed it):
 *
 * ```text
 *  1. A -> B  pair_begin
 *  2. B -> A  identity_offer
 *  3. A -> B  identity_offer
 *  4. B -> A  pair_approve     B's local user approved
 *  5. A -> B  pair_approve     A's local user approved
 *  6. A -> B  pair_challenge   SPAKE2+ shareP
 *  7. B -> A  pair_response    SPAKE2+ shareV + confirmV
 *  8. A -> B  pair_confirm     confirmP
 *  9. A -> B  identity_auth    Ed25519 over the binding blob
 * 10. B -> A  identity_auth
 * 11. B -> A  session_open
 * 12. A -> B  session_ready
 * ```
 *
 * Rules carried over from the Rust engine, all of them load-bearing:
 *  - each phase accepts exactly one message type; anything else ends the run;
 *  - `pair_reject`, `auth_failure` and `disconnect` are legal in any phase;
 *  - local user consent is required before this side sends `pair_approve`, and the
 *    user is only asked once the peer's `identity_offer` says who is asking;
 *  - the SPAKE2+ context is frozen over the consent frames (1-5) plus the TLS
 *    exporter and both identity keys - the ephemeral shares are folded into the
 *    PAKE itself, so both sides must agree on the context before either can speak
 *    message 6 or 7;
 *  - nothing about a peer is trusted, and nothing is persisted, until its
 *    `identity_auth` verifies.
 *
 * The engine is pure: no sockets, no UI, no storage. `PairingRunner` drives it over
 * a transport, and the unit tests drive it with a fake provider and an in-memory
 * pipe.
 */
enum class PairEngineRole {
    /** Scanned the QR code; SPAKE2+ prover. */
    CLAIMANT,

    /** Showed the QR code; SPAKE2+ verifier. */
    VERIFIER,
    ;

    fun pairRole(): Protocol.PairRole = when (this) {
        CLAIMANT -> Protocol.PairRole.Initiator
        VERIFIER -> Protocol.PairRole.Responder
    }

    /** The role tag the *peer* frames are recorded under. */
    fun peerRole(): Protocol.PairRole = when (this) {
        CLAIMANT -> Protocol.PairRole.Responder
        VERIFIER -> Protocol.PairRole.Initiator
    }
}

enum class Platform(val wire: String) {
    WINDOWS("windows"),
    ANDROID("android"),
    ;

    companion object {
        fun fromWire(value: String): Platform? = entries.firstOrNull { it.wire == value }
    }
}

enum class PairPhase {
    START,
    /** B waits for pair_begin. */
    AWAIT_BEGIN,

    /** A waits for B's identity_offer. */
    AWAIT_OFFER,

    /** B waits for A's identity_offer. */
    AWAIT_PEER_OFFER,

    /** A waits for B's pair_approve. */
    AWAIT_PEER_APPROVE,

    /** B waits for A's pair_approve. */
    AWAIT_PEER_APPROVE_B,

    /** B waits for A's pair_challenge. */
    AWAIT_CHALLENGE,

    /** A waits for B's pair_response. */
    AWAIT_RESPONSE,

    /** B waits for A's pair_confirm. */
    AWAIT_CONFIRM,

    /** Both wait for the peer's identity_auth. */
    AWAIT_IDENTITY_AUTH,

    /** A waits for session_open. */
    AWAIT_SESSION_OPEN,

    /** B waits for session_ready. */
    AWAIT_SESSION_READY,
    DONE,
    FAILED,
}

/** What this side needs before it can speak. */
data class LocalMaterial(
    val identityPublicKey: ByteArray,
    val name: String,
    val platform: Platform,
    /** Our CA DER: the pin we offer, and the one every later session must present. */
    val caCertDer: ByteArray,
    val capabilities: List<String>,
    /** The QR pairing secret. Never persisted, never logged. */
    val pairingSecret: ByteArray,
    val sid: String,
    /** TLS exporter output for this connection. Must be non-empty. */
    val channelBinding: ByteArray,
    val nowEpochSecs: Long,
    /** Verifier only: when the published offer dies. */
    val expiresAtEpochSecs: Long,
) {
    override fun equals(other: Any?): Boolean = other is LocalMaterial &&
        identityPublicKey.contentEquals(other.identityPublicKey) && name == other.name &&
        platform == other.platform && caCertDer.contentEquals(other.caCertDer) &&
        capabilities == other.capabilities && pairingSecret.contentEquals(other.pairingSecret) &&
        sid == other.sid && channelBinding.contentEquals(other.channelBinding) &&
        nowEpochSecs == other.nowEpochSecs && expiresAtEpochSecs == other.expiresAtEpochSecs

    override fun hashCode(): Int = sid.hashCode() * 31 + name.hashCode()
}

/** The peer's claimed identity, shown to the user for approval. */
data class PeerInfo(
    val deviceId: String,
    val name: String,
    val platform: Platform,
    val capabilities: List<String>,
    val protocolVersion: Int,
    /**
     * SHA-256 of the CA DER this peer offered, so the approval screen can show the
     * pin hash the user would compare against the other device's screen. Rust's
     * `PeerInfo` omits it because its UI reads the stored offer; here the UI reads
     * only this struct, and a pin the user cannot see is a pin the user cannot check.
     */
    val pinSha256: String,
)

/** A finished pairing: the peer row to persist plus proof of the crypto run. */
class PairedOutcome(
    val peer: DeviceRecord,
    val sessionId: String,
    val auditFingerprint: String,
    val heartbeatIntervalMs: Long,
)

/** A step out of the engine: what to send, and where the run now stands. */
data class PairStep(
    val send: List<Protocol.Envelope> = emptyList(),
    /** The local user must approve before this side can continue. */
    val awaitingUser: Boolean = false,
    val complete: PairedOutcome? = null,
    /** Coarse failure code, safe to log and to put on the wire. */
    val failed: String? = null,
    val rejected: Boolean = false,
)

/** An illegal transition: out-of-order, already finished, or not started. */
class PairingRejectedException(message: String) : Exception(message)

/** A payload that did not decode. Reported as a coarse failure, never a detail. */
class PairingPayloadException(message: String) : Exception(message)

class PairingEngine private constructor(
    val role: PairEngineRole,
    private val local: LocalMaterial,
    private val identity: IdentityKeyPair,
    private val provider: Spake2Provider,
) {
    var phase: PairPhase = when (role) {
        PairEngineRole.CLAIMANT -> PairPhase.START
        PairEngineRole.VERIFIER -> PairPhase.AWAIT_BEGIN
    }
        private set

    private val transcript = Protocol.Transcript()
    private val consentTranscript = Protocol.Transcript()

    /** The SPAKE2+ context, computed once and never again. */
    private var frozenContext: ByteArray? = null
    private var peerOffer: IdentityOfferPayload? = null
    private var ownApproved = false
    private var peerApproved = false
    private var approveSent = false
    private var claimantRun: ClaimantRun? = null
    private var verifierRun: VerifierRun? = null
    private var keys: PairingKeys? = null
    private var sessionId: String = ""

    val isDone: Boolean get() = phase == PairPhase.DONE

    /** The pairing session id this run is bound to. Already in the QR code, so
     * naming it discloses nothing secret; it is what both logs key on. */
    val pairingSid: String get() = local.sid

    /** The session id the exchange negotiated, empty until it exists. */
    val negotiatedSessionId: String get() = sessionId

    fun peerInfo(): PeerInfo? = peerOffer?.let {
        PeerInfo(it.deviceId, it.name, it.platform, it.capabilities, it.protocolVersion, it.caCertSha256)
    }

    companion object {
        /** Shortest protocol version this engine will pair with. */
        const val MIN_SUPPORTED_VERSION = 1
        const val PROTOCOL_VERSION = Protocol.PROTOCOL_VERSION
        const val HEARTBEAT_INTERVAL_MS = 5_000L

        /**
         * The claimant side: the device that scanned the QR code.
         * @throws Spake2Unavailable when the pairing crypto cannot be reached.
         */
        fun claimant(
            local: LocalMaterial,
            identity: IdentityKeyPair,
            provider: Spake2Provider,
        ): PairingEngine {
            require(local.channelBinding.isNotEmpty()) { "channel binding must not be empty" }
            return PairingEngine(PairEngineRole.CLAIMANT, local, identity, provider)
        }

        /**
         * The verifier side: the device that showed the QR code. The SPAKE2+
         * verifier record is derived from the secret inside the provider, in memory,
         * for this run only.
         */
        fun verifier(
            local: LocalMaterial,
            identity: IdentityKeyPair,
            provider: Spake2Provider,
        ): PairingEngine {
            require(local.channelBinding.isNotEmpty()) { "channel binding must not be empty" }
            return PairingEngine(PairEngineRole.VERIFIER, local, identity, provider)
        }

        private fun newSessionId(): String {
            val bytes = ByteArray(12)
            SecureRandom().nextBytes(bytes)
            return "sess-" + Protocol.hex(bytes)
        }

        /** Coarse `auth_failure` frame, carrying only the code. */
        fun authFailureEnvelope(code: String): Protocol.Envelope = envelopeOf(
            Protocol.TYPE_AUTH_FAILURE, Protocol.TYPE_AUTH_FAILURE, 0L,
            jsonObj("code" to Payload.str(code)),
        )

        fun disconnectEnvelope(reason: String): Protocol.Envelope = envelopeOf(
            Protocol.TYPE_DISCONNECT, Protocol.TYPE_DISCONNECT, 0L,
            jsonObj("reason" to Payload.str(reason)),
        )
    }

    // ---------- transcript plumbing ----------

    private fun note(envelope: Protocol.Envelope, fromPeer: Boolean) {
        val bytes = envelope.encodeBytes()
        val tag = if (fromPeer) role.peerRole() else role.pairRole()
        transcript.pushFrame(tag, bytes)
        // The context has to be identical on both sides at the moment the shares are
        // computed, and each side adds its own share before the other can see it. So
        // it is frozen over the consent frames only; the shares go in through the
        // PAKE, and everything after them is covered by the identity signatures.
        if (envelope.normalizedType() != Protocol.TYPE_PAIR_CHALLENGE &&
            envelope.normalizedType() != Protocol.TYPE_PAIR_RESPONSE
        ) {
            consentTranscript.pushFrame(tag, bytes)
        }
    }

    /** (claimant pubkey, verifier pubkey), always in that order. */
    private fun boundIds(): Pair<ByteArray, ByteArray> {
        val offer = peerOffer ?: throw PairingRejectedException("peer identity not known yet")
        val peer = offer.identityPublicKey
        val own = local.identityPublicKey
        return when (role) {
            PairEngineRole.CLAIMANT -> own to peer
            PairEngineRole.VERIFIER -> peer to own
        }
    }

    /**
     * The SPAKE2+ `context`: consent transcript hash, both identity keys, then the
     * exporter label - byte-identical to `PairEngine::context`.
     */
    private fun context(): ByteArray {
        frozenContext?.let { return it }
        val (pkA, pkB) = boundIds()
        val hash = consentTranscript.hash(local.channelBinding, pkA, pkB)
        val ctx = hash + pkA + pkB + Tls.EXPORTER_LABEL.toByteArray(Charsets.UTF_8)
        frozenContext = ctx
        return ctx
    }

    /**
     * `SHA-256(context || K_shared)`. Both sides can compute it, and only a peer
     * holding the negotiated key can.
     *
     * @throws Spake2Unavailable when the provider cannot answer it - see
     * [FfiSpake2Provider.OP_CONSENT_HASH], the one capability the shipped
     * `libudb_ffi.so` is missing.
     */
    private fun consentHash(): ByteArray {
        val ctx = context()
        val keys = keys ?: throw PairingRejectedException("pairing keys not established")
        return keys.consentHash(ctx)
    }

    // ---------- message builders ----------

    private fun envelope(type: String, payload: Protocol.JsonValue.Obj): Protocol.Envelope =
        envelopeOf(type, type, local.nowEpochSecs, payload)

    private fun identityOffer(): Protocol.Envelope = envelope(
        Protocol.TYPE_IDENTITY_OFFER,
        jsonObj(
            "device_id" to Payload.str(Protocol.hex(local.identityPublicKey)),
            "identity_pubkey_b64" to Payload.str(B64.encodeStd(local.identityPublicKey)),
            "ca_cert_b64" to Payload.str(B64.encodeStd(local.caCertDer)),
            "ca_cert_sha256" to Payload.str(Protocol.hex(Protocol.sha256(local.caCertDer))),
            "name" to Payload.str(local.name),
            "platform" to Payload.str(local.platform.wire),
            "protocol_version" to Payload.num(PROTOCOL_VERSION),
            "capabilities" to Payload.array(local.capabilities),
        ),
    )

    private fun approve(): Protocol.Envelope = envelope(
        Protocol.TYPE_PAIR_APPROVE, jsonObj("sid" to Payload.str(local.sid)),
    )

    private fun identityAuth(): Protocol.Envelope {
        val blob = myBinding()
        val signature = identity.sign(blob)
        return envelope(
            Protocol.TYPE_IDENTITY_AUTH,
            jsonObj(
                "device_id" to Payload.str(Protocol.hex(local.identityPublicKey)),
                "binding_b64" to Payload.str(B64.encodeStd(blob)),
                "signature_b64" to Payload.str(B64.encodeStd(signature)),
            ),
        )
    }

    private fun myBinding(): ByteArray {
        val (own, peer) = peerPerspective()
        return bindingFor(own, peer)
    }

    /** (our identity key, theirs). */
    private fun peerPerspective(): Pair<ByteArray, ByteArray> {
        val peer = peerOffer ?: throw PairingRejectedException("no peer identity")
        return local.identityPublicKey to peer.identityPublicKey
    }

    /**
     * The blob the holder of `signerPk` must sign. Each side signs from its own
     * point of view, so verifying the peer means recomputing it the other way round.
     */
    private fun bindingFor(signerPk: ByteArray, otherPk: ByteArray): ByteArray =
        Protocol.bindingBlob(consentHash(), signerPk, otherPk, local.sid)

    // ---------- driver ----------

    /** Message 1 for the claimant; the verifier just waits with its offer published. */
    fun start(): PairStep = when {
        role == PairEngineRole.CLAIMANT && phase == PairPhase.START -> {
            val begin = envelope(
                Protocol.TYPE_PAIR_BEGIN,
                jsonObj(
                    "sid" to Payload.str(local.sid),
                    "name" to Payload.str(local.name),
                    "platform" to Payload.str(local.platform.wire),
                    "min_version" to Payload.num(MIN_SUPPORTED_VERSION),
                    "max_version" to Payload.num(PROTOCOL_VERSION),
                ),
            )
            note(begin, fromPeer = false)
            phase = PairPhase.AWAIT_OFFER
            PairStep(send = listOf(begin))
        }
        role == PairEngineRole.VERIFIER && phase == PairPhase.AWAIT_BEGIN -> PairStep()
        else -> throw PairingRejectedException("pairing already started")
    }

    /** The local user approved the peer we discovered. */
    fun userApprove(): PairStep {
        if (phase == PairPhase.DONE || phase == PairPhase.FAILED) {
            throw PairingRejectedException("pairing is not active")
        }
        if (peerOffer == null) throw PairingRejectedException("no peer identity to approve")
        ownApproved = true
        return releaseGated()
    }

    /** The local user refused. */
    fun userReject(reason: String): PairStep {
        val reject = envelope(
            Protocol.TYPE_PAIR_REJECT,
            jsonObj("sid" to Payload.str(local.sid), "reason" to Payload.str(reason)),
        )
        note(reject, fromPeer = false)
        phase = PairPhase.FAILED
        return PairStep(send = listOf(reject), rejected = true)
    }

    /** Emit whatever local consent now unlocks. */
    private fun releaseGated(): PairStep {
        return when {
            // A needs B's approve (message 4) before it may send its own approve and shareP.
            role == PairEngineRole.CLAIMANT && phase == PairPhase.AWAIT_PEER_APPROVE -> {
            if (!peerApproved) return PairStep(awaitingUser = true)
            val send = sendApprove() + emitChallenge()
            phase = PairPhase.AWAIT_RESPONSE
            PairStep(send = send)
        }
        // B's consent releases its own approve; A's approve must then arrive before
        // shareP, because A only speaks once it has seen ours.
        role == PairEngineRole.VERIFIER && phase == PairPhase.AWAIT_CHALLENGE -> {
            val send = sendApprove()
            if (send.isEmpty()) return PairStep(awaitingUser = true)
            phase = PairPhase.AWAIT_PEER_APPROVE_B
            PairStep(send = send)
        }
        else -> PairStep()
        }
    }

    private fun sendApprove(): List<Protocol.Envelope> {
        if (approveSent || !ownApproved) return emptyList()
        val approved = approve()
        note(approved, fromPeer = false)
        approveSent = true
        return listOf(approved)
    }

    /** A: build the prover over the frozen context and send shareP. */
    private fun emitChallenge(): List<Protocol.Envelope> {
        if (claimantRun != null) return emptyList()
        val ctx = context()
        val (pkA, pkB) = boundIds()
        val run = provider.startClaimant(local.pairingSecret, ctx, pkA, pkB)
        claimantRun = run
        val challenge = envelope(
            Protocol.TYPE_PAIR_CHALLENGE,
            jsonObj("sid" to Payload.str(local.sid), "x_b64" to Payload.str(B64.encodeStd(run.shareP))),
        )
        note(challenge, fromPeer = false)
        return listOf(challenge)
    }

    /** Feed one received envelope. */
    fun onEnvelope(envelope: Protocol.Envelope): PairStep {
        if (phase == PairPhase.DONE || phase == PairPhase.FAILED) {
            throw PairingRejectedException("pairing already finished")
        }
        val type = envelope.normalizedType()
        when (type) {
            Protocol.TYPE_AUTH_FAILURE -> {
                phase = PairPhase.FAILED
                return failed("peer_auth_failure")
            }
            Protocol.TYPE_PAIR_REJECT -> {
                phase = PairPhase.FAILED
                return PairStep(rejected = true)
            }
            Protocol.TYPE_DISCONNECT -> {
                phase = PairPhase.FAILED
                return failed("peer_disconnected")
            }
            else -> Unit
        }
        if (envelope.v != PROTOCOL_VERSION) {
            phase = PairPhase.FAILED
            return failed("version_mismatch")
        }
        val expected = expectedType(phase)
        if (expected == null || type != expected) {
            phase = PairPhase.FAILED
            throw PairingRejectedException("unexpected '$type' in phase $phase")
        }
        note(envelope, fromPeer = true)

        return when (phase) {
            PairPhase.AWAIT_BEGIN -> onBegin(envelope)
            PairPhase.AWAIT_OFFER -> onClaimantOffer(envelope)
            PairPhase.AWAIT_PEER_OFFER -> onVerifierPeerOffer(envelope)
            PairPhase.AWAIT_PEER_APPROVE, PairPhase.AWAIT_PEER_APPROVE_B -> onPeerApprove()
            PairPhase.AWAIT_CHALLENGE -> onChallenge(envelope)
            PairPhase.AWAIT_RESPONSE -> onResponse(envelope)
            PairPhase.AWAIT_CONFIRM -> onConfirm(envelope)
            PairPhase.AWAIT_IDENTITY_AUTH -> onIdentityAuth(envelope)
            PairPhase.AWAIT_SESSION_OPEN -> onSessionOpen(envelope)
            PairPhase.AWAIT_SESSION_READY -> onSessionReady()
            PairPhase.START, PairPhase.DONE, PairPhase.FAILED ->
                throw PairingRejectedException("pairing not running")
        }
    }

    private fun failed(code: String) = PairStep(failed = code)

    private fun onBegin(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "pair_begin")
        val sid = payload.text("sid")
        if (sid != local.sid) return failed("unknown_session")
        if (local.nowEpochSecs > local.expiresAtEpochSecs) return failed("pairing_expired")
        val minVersion = payload.number("min_version").toInt()
        val maxVersion = payload.number("max_version").toInt()
        if (maxVersion < MIN_SUPPORTED_VERSION || minVersion > PROTOCOL_VERSION) {
            return failed("version_mismatch")
        }
        phase = PairPhase.AWAIT_PEER_OFFER
        val offer = identityOffer()
        note(offer, fromPeer = false)
        // Consent is requested only once A's identity_offer says *who* is asking;
        // asking the user to approve an unknown device would be worse than useless.
        return PairStep(send = listOf(offer))
    }

    /** A received B's identity_offer (message 2). */
    private fun onClaimantOffer(envelope: Protocol.Envelope): PairStep {
        validateOffer(envelope)?.let { return it }
        val offer = identityOffer()
        note(offer, fromPeer = false)
        phase = PairPhase.AWAIT_PEER_APPROVE
        // A now has enough to show its user.
        return PairStep(send = listOf(offer), awaitingUser = true)
    }

    /** B received A's identity_offer (message 3). */
    private fun onVerifierPeerOffer(envelope: Protocol.Envelope): PairStep {
        validateOffer(envelope)?.let { return it }
        phase = PairPhase.AWAIT_CHALLENGE
        return PairStep(awaitingUser = true)
    }

    /** Returns a failure step when the offer is unusable, null when it is good. */
    private fun validateOffer(envelope: Protocol.Envelope): PairStep? {
        val payload = try {
            obj(envelope.payload, "identity_offer")
        } catch (e: PairingPayloadException) {
            return failed("bad_identity")
        }
        val fields = try {
            OfferFields(
                advertisedId = payload.text("device_id"),
                encodedPk = payload.text("identity_pubkey_b64"),
                encodedCa = payload.text("ca_cert_b64"),
                pin = payload.text("ca_cert_sha256"),
                name = payload.text("name"),
                platformWire = payload.text("platform"),
                version = payload.number("protocol_version").toInt(),
                capabilities = payload.stringList("capabilities"),
            )
        } catch (e: PairingPayloadException) {
            return failed("bad_identity")
        }

        val peerPk = B64.decodeStd(fields.encodedPk)
        if (peerPk == null || peerPk.size != IdentityKeyPair.PUBLIC_KEY_BYTES) return failed("bad_identity")
        // The advertised device id must be the identity key itself.
        if (fields.advertisedId != Protocol.hex(peerPk)) return failed("identity_mismatch")

        if (fields.version < MIN_SUPPORTED_VERSION || fields.version > PROTOCOL_VERSION) {
            return failed("version_mismatch")
        }
        val ca = B64.decodeStd(fields.encodedCa)
        if (ca == null || ca.isEmpty()) return failed("bad_identity")
        // The pin is bound to *this* connection because the TLS exporter inside the
        // channel binding covers the whole handshake transcript, including the
        // certificate the peer presented. A substitute pin would change the
        // exporter, hence the context, hence the confirmation tags.
        if (Protocol.hex(Protocol.sha256(ca)) != fields.pin.lowercase()) return failed("pin_mismatch")
        val platform = Platform.fromWire(fields.platformWire) ?: return failed("bad_identity")

        peerOffer = IdentityOfferPayload(
            deviceId = fields.advertisedId,
            identityPublicKey = peerPk,
            identityPublicKeyB64 = fields.encodedPk,
            caCertDer = ca,
            caCertB64 = fields.encodedCa,
            caCertSha256 = fields.pin.lowercase(),
            name = fields.name,
            platform = platform,
            protocolVersion = fields.version,
            capabilities = fields.capabilities,
        )
        return null
    }

    private class OfferFields(
        val advertisedId: String,
        val encodedPk: String,
        val encodedCa: String,
        val pin: String,
        val name: String,
        val platformWire: String,
        val version: Int,
        val capabilities: List<String>,
    )

    private fun onPeerApprove(): PairStep {
        peerApproved = true
        return when (role) {
            PairEngineRole.CLAIMANT -> releaseGated()
            // Consent exists on both sides, so shareP is the next legal frame.
            PairEngineRole.VERIFIER -> {
                phase = PairPhase.AWAIT_CHALLENGE
                PairStep()
            }
        }
    }

    private fun onChallenge(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "pair_challenge")
        if (payload.text("sid") != local.sid) return failed("unknown_session")
        val shareP = B64.decodeStd(payload.text("x_b64")) ?: return failed("bad_identity")
        val send = respondChallenge(shareP) ?: return failed("auth_failure")
        phase = PairPhase.AWAIT_CONFIRM
        return PairStep(send = send)
    }

    /** B: run the verifier over shareP and answer with shareV + confirmV. */
    private fun respondChallenge(shareP: ByteArray): List<Protocol.Envelope>? {
        val ctx = context()
        val (pkA, pkB) = boundIds()
        val run = try {
            provider.startVerifier(local.pairingSecret, shareP, ctx, pkA, pkB)
        } catch (e: Spake2Failure) {
            phase = PairPhase.FAILED
            return null
        }
        val response = envelope(
            Protocol.TYPE_PAIR_RESPONSE,
            jsonObj(
                "sid" to Payload.str(local.sid),
                "y_b64" to Payload.str(B64.encodeStd(run.shareV)),
                "confirm_b64" to Payload.str(B64.encodeStd(run.confirmV)),
            ),
        )
        note(response, fromPeer = false)
        verifierRun = run
        return listOf(response)
    }

    private fun onResponse(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "pair_response")
        if (payload.text("sid") != local.sid) return failed("unknown_session")
        val shareV = B64.decodeStd(payload.text("y_b64")) ?: return failed("auth_failure")
        val confirmV = B64.decodeStd(payload.text("confirm_b64")) ?: return failed("auth_failure")
        val run = claimantRun ?: throw PairingRejectedException("prover not started")
        claimantRun = null
        val done = try {
            run.finish(shareV, confirmV)
        } catch (e: Spake2Unavailable) {
            throw e
        } catch (e: Spake2Failure) {
            // The peer could not prove knowledge of the QR secret over this
            // transcript. Fail without saying which check tripped.
            phase = PairPhase.FAILED
            return failed("auth_failure")
        }
        keys = done.keys
        val confirm = envelope(
            Protocol.TYPE_PAIR_CONFIRM,
            jsonObj("sid" to Payload.str(local.sid), "confirm_b64" to Payload.str(B64.encodeStd(done.confirmP))),
        )
        note(confirm, fromPeer = false)
        val auth = identityAuth()
        note(auth, fromPeer = false)
        phase = PairPhase.AWAIT_IDENTITY_AUTH
        return PairStep(send = listOf(confirm, auth))
    }

    private fun onConfirm(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "pair_confirm")
        if (payload.text("sid") != local.sid) return failed("unknown_session")
        val confirmP = B64.decodeStd(payload.text("confirm_b64")) ?: return failed("auth_failure")
        val run = verifierRun ?: throw PairingRejectedException("verifier run missing")
        verifierRun = null
        keys = try {
            run.finish(confirmP)
        } catch (e: Spake2Unavailable) {
            throw e
        } catch (e: Spake2Failure) {
            phase = PairPhase.FAILED
            return failed("auth_failure")
        }
        phase = PairPhase.AWAIT_IDENTITY_AUTH
        return PairStep()
    }

    private fun onIdentityAuth(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "identity_auth")
        val offer = peerOffer ?: throw PairingRejectedException("no peer identity")
        if (payload.text("device_id") != offer.deviceId) {
            phase = PairPhase.FAILED
            return failed("identity_mismatch")
        }
        val binding = B64.decodeStd(payload.text("binding_b64"))
            ?: return failed("auth_failure").also { phase = PairPhase.FAILED }
        val signature = B64.decodeStd(payload.text("signature_b64"))
            ?: return failed("auth_failure").also { phase = PairPhase.FAILED }
        val (own, peerPk) = peerPerspective()
        val expected = bindingFor(peerPk, own)
        if (!binding.contentEquals(expected)) {
            phase = PairPhase.FAILED
            return failed("transcript_mismatch")
        }
        if (!IdentityKeyPair.verify(peerPk, signature, binding)) {
            phase = PairPhase.FAILED
            return failed("auth_failure")
        }

        return when (role) {
            PairEngineRole.CLAIMANT -> {
                phase = PairPhase.AWAIT_SESSION_OPEN
                PairStep()
            }
            PairEngineRole.VERIFIER -> {
                val auth = identityAuth()
                note(auth, fromPeer = false)
                val id = newSessionId()
                sessionId = id
                val open = envelope(
                    Protocol.TYPE_SESSION_OPEN,
                    jsonObj(
                        "session_id" to Payload.str(id),
                        "protocol_version" to Payload.num(PROTOCOL_VERSION),
                        "capabilities" to Payload.array(local.capabilities),
                        "heartbeat_interval_ms" to Payload.num(HEARTBEAT_INTERVAL_MS),
                    ),
                )
                note(open, fromPeer = false)
                phase = PairPhase.AWAIT_SESSION_READY
                PairStep(send = listOf(auth, open))
            }
        }
    }

    private fun onSessionOpen(envelope: Protocol.Envelope): PairStep {
        val payload = obj(envelope.payload, "session_open")
        val id = payload.text("session_id")
        sessionId = id
        val heartbeat = runCatching { payload.number("heartbeat_interval_ms") }.getOrNull()
            ?: HEARTBEAT_INTERVAL_MS
        val ready = envelope(
            Protocol.TYPE_SESSION_READY,
            jsonObj("session_id" to Payload.str(id), "heartbeat_interval_ms" to Payload.num(heartbeat)),
        )
        note(ready, fromPeer = false)
        phase = PairPhase.DONE
        return PairStep(send = listOf(ready), complete = outcome(heartbeat))
    }

    private fun onSessionReady(): PairStep {
        phase = PairPhase.DONE
        return PairStep(complete = outcome(HEARTBEAT_INTERVAL_MS))
    }

    /**
     * The device record for the verified peer. Only meaningful once the peer's
     * `identity_auth` has verified, which is the only way to reach [PairPhase.DONE].
     */
    fun outcome(heartbeatIntervalMs: Long): PairedOutcome {
        val offer = peerOffer ?: throw PairingRejectedException("an offer is required before Done")
        val audit = keys?.auditFingerprint ?: ""
        val record = DeviceRecord(
            id = offer.deviceId,
            name = offer.name,
            advertisedName = offer.name,
            platform = offer.platform.wire,
            publicKey = offer.identityPublicKey,
            paired = true,
            trustStatus = TrustStatus.TRUSTED,
            caCert = offer.caCertDer,
            pinSha256 = offer.caCertSha256,
            lastSeen = local.nowEpochSecs,
            firstPairedAt = local.nowEpochSecs,
            lastConnectedAt = local.nowEpochSecs,
            protocolVersion = offer.protocolVersion,
            capabilities = offer.capabilities,
            lastEndpoint = null,
            pairingMetadata = Protocol.writeJson(
                jsonObj(
                    "method" to Payload.str("qr-spake2plus"),
                    "suite" to Payload.str(provider.suiteName),
                    "transcript_sha256" to Payload.str(Protocol.hex(frozenContext ?: ByteArray(0))),
                    "audit" to Payload.str(audit),
                ),
            ),
        )
        return PairedOutcome(record, sessionId, audit, heartbeatIntervalMs)
    }

    private fun expectedType(phase: PairPhase): String? = when (phase) {
        PairPhase.AWAIT_BEGIN -> Protocol.TYPE_PAIR_BEGIN
        PairPhase.AWAIT_OFFER, PairPhase.AWAIT_PEER_OFFER -> Protocol.TYPE_IDENTITY_OFFER
        PairPhase.AWAIT_PEER_APPROVE, PairPhase.AWAIT_PEER_APPROVE_B -> Protocol.TYPE_PAIR_APPROVE
        PairPhase.AWAIT_CHALLENGE -> Protocol.TYPE_PAIR_CHALLENGE
        PairPhase.AWAIT_RESPONSE -> Protocol.TYPE_PAIR_RESPONSE
        PairPhase.AWAIT_CONFIRM -> Protocol.TYPE_PAIR_CONFIRM
        PairPhase.AWAIT_IDENTITY_AUTH -> Protocol.TYPE_IDENTITY_AUTH
        PairPhase.AWAIT_SESSION_OPEN -> Protocol.TYPE_SESSION_OPEN
        PairPhase.AWAIT_SESSION_READY -> Protocol.TYPE_SESSION_READY
        PairPhase.START, PairPhase.DONE, PairPhase.FAILED -> null
    }
}

/** The decoded `identity_offer`, with the base64 fields already parsed. */
class IdentityOfferPayload(
    val deviceId: String,
    val identityPublicKey: ByteArray,
    val identityPublicKeyB64: String,
    val caCertDer: ByteArray,
    val caCertB64: String,
    val caCertSha256: String,
    val name: String,
    val platform: Platform,
    val protocolVersion: Int,
    val capabilities: List<String>,
)

// ----------------------------------------------------------------------
// JSON helpers for payload objects. Rust serialises these with serde_json,
// whose object keys are sorted; Protocol.writeJson reproduces that.
// ----------------------------------------------------------------------

internal object Payload {
    fun str(value: String): Protocol.JsonValue = Protocol.JsonValue.Str(value)
    fun num(value: Int): Protocol.JsonValue = Protocol.JsonValue.of(value)
    fun num(value: Long): Protocol.JsonValue = Protocol.JsonValue.of(value)
    fun array(values: List<String>): Protocol.JsonValue =
        Protocol.JsonValue.Arr(values.map { Protocol.JsonValue.Str(it) })
}

internal fun jsonObj(vararg fields: Pair<String, Protocol.JsonValue>): Protocol.JsonValue.Obj =
    Protocol.JsonValue.Obj(mapOf(*fields))

internal fun obj(payload: Protocol.JsonValue, what: String): Protocol.JsonValue.Obj =
    payload as? Protocol.JsonValue.Obj ?: throw PairingPayloadException("$payload is not an object ($what)")

internal fun Protocol.JsonValue.Obj.text(key: String): String =
    (members[key] as? Protocol.JsonValue.Str)?.value
        ?: throw PairingPayloadException("missing text field '$key'")

internal fun Protocol.JsonValue.Obj.number(key: String): Long =
    (members[key] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
        ?: throw PairingPayloadException("missing numeric field '$key'")

internal fun Protocol.JsonValue.Obj.stringList(key: String): List<String> =
    (members[key] as? Protocol.JsonValue.Arr)?.items?.mapNotNull { (it as? Protocol.JsonValue.Str)?.value }
        ?: emptyList()

private fun envelopeOf(type: String, id: String, ts: Long, payload: Protocol.JsonValue): Protocol.Envelope =
    Protocol.Envelope(PairingEngine.PROTOCOL_VERSION, type, id, ts, payload)
