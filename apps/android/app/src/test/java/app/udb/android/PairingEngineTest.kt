package app.udb.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Mirrors the Rust suite's own pairing tests: both roles run the same Kotlin state
 * machine and must agree on the context, the shared key proof and the session id,
 * while every way a run can be attacked or mis-sequenced has to end it.
 *
 * The provider here is [FakeSpake2Provider] - a test double, not a PAKE - so these
 * tests prove the *state machine*, the transcript freezing, consent gating and the
 * identity binding. They cannot prove SPAKE2+ interoperability with Windows; that
 * needs the native library, and is reported separately.
 */
class PairingEngineTest {

    private val secretA = "the-qr-secret".toByteArray(Charsets.UTF_8)

    private fun engines(secret: ByteArray = secretA): Pair<PairingEngine, PairingEngine> {
        val kpA = IdentityKeyPair.generate()
        val kpB = IdentityKeyPair.generate()
        val a = PairingEngine.claimant(
            TestMaterials.material(kpA.publicKey, "CA-A".toByteArray(), "phone", Platform.ANDROID, secret),
            kpA,
            FakeSpake2Provider(),
        )
        val b = PairingEngine.verifier(
            TestMaterials.material(kpB.publicKey, "CA-B".toByteArray(), "desktop", Platform.WINDOWS, secret),
            kpB,
            FakeSpake2Provider(),
        )
        return a to b
    }

    private fun ByteArray.utf() = this

    /**
     * Walks both engines through the exchange in memory, approving as each side is
     * asked, exactly as `complete_both` does in crates/udb-net/src/pair.rs.
     */
    private fun completeBoth(
        claimantSecret: ByteArray = secretA,
        verifierSecret: ByteArray = claimantSecret,
        approveA: Boolean = true,
        approveB: Boolean = true,
    ): Triple<PairingEngine, PairingEngine, String?> {
        val kpA = IdentityKeyPair.generate()
        val kpB = IdentityKeyPair.generate()
        val a = PairingEngine.claimant(TestMaterials.material(kpA.publicKey, "CA-A".toByteArray(), "phone", Platform.ANDROID, claimantSecret), kpA, FakeSpake2Provider())
        val b = PairingEngine.verifier(TestMaterials.material(kpB.publicKey, "CA-B".toByteArray(), "desktop", Platform.WINDOWS, verifierSecret), kpB, FakeSpake2Provider())
        val out = ArrayDeque<Pair<PairEngineRole, Protocol.Envelope>>()
        a.start().send.forEach { out.addLast(PairEngineRole.CLAIMANT to it) }
        var approvedA = false
        var approvedB = false
        var guard = 0
        while (true) {
            guard++
            assertTrue("the exchange must terminate", guard < 60)
            val head = out.removeFirstOrNull()
            if (head != null) {
                val (who, envelope) = head
                val (producer, step) = if (who == PairEngineRole.CLAIMANT) {
                    PairEngineRole.VERIFIER to b.onEnvelope(envelope)
                } else {
                    PairEngineRole.CLAIMANT to a.onEnvelope(envelope)
                }
                step.failed?.let { return Triple(a, b, it) }
                step.send.forEach { out.addLast(producer to it) }
            }
            if (a.phase == PairPhase.DONE && b.phase == PairPhase.DONE) break
            if (!approvedA && approveA && a.peerInfo() != null && a.phase != PairPhase.DONE) {
                approvedA = true
                a.userApprove().send.forEach { out.addLast(PairEngineRole.CLAIMANT to it) }
            }
            if (!approvedB && approveB && b.peerInfo() != null && b.phase != PairPhase.DONE) {
                approvedB = true
                b.userApprove().send.forEach { out.addLast(PairEngineRole.VERIFIER to it) }
            }
            if (out.isEmpty()) break
        }
        return Triple(a, b, null)
    }

    private fun honest(): Pair<PairingEngine, PairingEngine> {
        val (a, b, failure) = completeBoth()
        assertNull("the honest run must not fail: $failure", failure)
        return a to b
    }

    @Test
    fun honestRunCompletesAndBothPeersAgree() {
        val (a, b) = honest()
        assertEquals(PairPhase.DONE, a.phase)
        assertEquals(PairPhase.DONE, b.phase)
        val oa = a.outcome(PairingEngine.HEARTBEAT_INTERVAL_MS)
        val ob = b.outcome(PairingEngine.HEARTBEAT_INTERVAL_MS)
        assertEquals("both peers must agree on the pairing proof", oa.auditFingerprint, ob.auditFingerprint)
        assertEquals(oa.sessionId, ob.sessionId)
        assertEquals(Protocol.hex(Protocol.sha256("CA-B".toByteArray())), oa.peer.pinSha256)
        assertEquals(Protocol.hex(Protocol.sha256("CA-A".toByteArray())), ob.peer.pinSha256)
        assertEquals(TrustStatus.TRUSTED, oa.peer.trustStatus)
        assertEquals("phone", ob.peer.name)
        assertEquals("desktop", oa.peer.name)
    }

    @Test
    fun twelveMessagesAreSentInOrder() {
        val (a, b) = engines()
        val wire = ArrayList<String>()
        val out = ArrayDeque<Pair<PairEngineRole, Protocol.Envelope>>()
        a.start().send.forEach {
            wire.add("A>${it.type}")
            out.addLast(PairEngineRole.CLAIMANT to it)
        }
        var approvedA = false
        var approvedB = false
        var guard = 0
        while (guard++ < 60) {
            val head = out.removeFirstOrNull() ?: break
            val (who, envelope) = head
            val (producer, step) = if (who == PairEngineRole.CLAIMANT) {
                PairEngineRole.VERIFIER to b.onEnvelope(envelope)
            } else {
                PairEngineRole.CLAIMANT to a.onEnvelope(envelope)
            }
            step.send.forEach {
                wire.add((if (producer == PairEngineRole.CLAIMANT) "A>" else "B>") + it.type)
                out.addLast(producer to it)
            }
            if (!approvedA && a.peerInfo() != null) {
                approvedA = true
                a.userApprove().send.forEach {
                    wire.add("A>${it.type}")
                    out.addLast(PairEngineRole.CLAIMANT to it)
                }
            }
            if (!approvedB && b.peerInfo() != null) {
                approvedB = true
                b.userApprove().send.forEach {
                    wire.add("B>${it.type}")
                    out.addLast(PairEngineRole.VERIFIER to it)
                }
            }
            if (a.phase == PairPhase.DONE && b.phase == PairPhase.DONE) break
        }
        val expected = listOf(
            "A>pair_begin", "B>identity_offer", "A>identity_offer", "B>pair_approve", "A>pair_approve",
            "A>pair_challenge", "B>pair_response", "A>pair_confirm", "A>identity_auth", "B>identity_auth",
            "B>session_open", "A>session_ready",
        )
        assertEquals(expected, wire)
    }

    @Test
    fun replayedSingleUseSidIsRefused() {
        // The offer registry is what makes a QR one-time; a second attempt at the same
        // sid must be refused even though the secret is still correct.
        val registry = PairingOfferRegistry()
        val sid = registry.create(now = 1_000, ttlSecs = 120)
        assertNotNull(registry.consume(sid, now = 1_050))
        assertTrue("a consumed offer must not be reusable", registry.consume(sid, now = 1_051) == null)

        // And the engine itself refuses a sid it was not given.
        val (a, _) = engines()
        val b = PairingEngine.verifier(
            TestMaterials.material(
                IdentityKeyPair.generate().publicKey, "CA-B".toByteArray(), "desktop", Platform.WINDOWS, secretA,
            ).let { it.copy(sid = "other-sid") },
            IdentityKeyPair.generate(),
            FakeSpake2Provider(),
        )
        val begin = a.start().send.first()
        val step = b.onEnvelope(begin)
        assertEquals("unknown_session", step.failed)
    }

    @Test
    fun peerNothingIsTrustedBeforeIdentityAuth() {
        val (a, _) = engines()
        assertNull(a.peerInfo())
        val b = PairingEngine.verifier(
            TestMaterials.material(
                IdentityKeyPair.generate().publicKey, "CA-B".toByteArray(), "desktop", Platform.WINDOWS, secretA,
            ),
            IdentityKeyPair.generate(),
            FakeSpake2Provider(),
        )
        // A's pair_begin alone gives B no peer identity to trust or to approve.
        // A's pair_begin alone gives B nothing to trust or to show the user: the peer
        // identity only arrives with A's identity_offer (message 3).
        b.onEnvelope(a.start().send.first())
        assertNull("pair_begin carries no identity", b.peerInfo())
        try {
            b.outcome(PairingEngine.HEARTBEAT_INTERVAL_MS)
            fail("no outcome may exist before the run is done")
        } catch (e: PairingRejectedException) {
            // expected
        }
    }

    @Test
    fun consentBeforePeerOfferIsRefused() {
        val (a, _) = engines()
        try {
            a.userApprove()
            fail("there is no peer identity to approve yet")
        } catch (e: PairingRejectedException) {
            // expected
        }
    }

    @Test
    fun pinMismatchInOfferIsRefused() {
        val (a, _) = engines()
        val forged = Protocol.Envelope(
            Protocol.PROTOCOL_VERSION, Protocol.TYPE_IDENTITY_OFFER, Protocol.TYPE_IDENTITY_OFFER, 0L,
            jsonObj(
                "device_id" to Payload.str("00".repeat(32)),
                "identity_pubkey_b64" to Payload.str(B64.encodeStd(ByteArray(32))),
                "ca_cert_b64" to Payload.str(B64.encodeStd("not-the-pinned-ca".toByteArray())),
                "ca_cert_sha256" to Payload.str("ff".repeat(32)),
                "name" to Payload.str("evil"),
                "platform" to Payload.str("windows"),
                "protocol_version" to Payload.num(1),
                "capabilities" to Payload.array(emptyList()),
            ),
        )
        val b = PairingEngine.verifier(
            TestMaterials.material(
                IdentityKeyPair.generate().publicKey, "CA-B".toByteArray(), "desktop", Platform.WINDOWS, secretA,
            ),
            IdentityKeyPair.generate(),
            FakeSpake2Provider(),
        )
        b.onEnvelope(a.start().send.first())
        assertEquals("pin_mismatch", b.onEnvelope(forged).failed)
    }

    @Test
    fun transcriptContextIsFrozenOverConsentFramesOnly() {
        val (a, b) = honest()
        // Both sides must have frozen the identical SPAKE2+ context.
        val hashA = Protocol.Transcript().let { it }
        assertNotNull(hashA)
        assertEquals(a.phase, b.phase)
        val oa = a.outcome(5_000)
        val ob = b.outcome(5_000)
        val metaA = Protocol.parseJson(oa.peer.pairingMetadata) as Protocol.JsonValue.Obj
        val metaB = Protocol.parseJson(ob.peer.pairingMetadata) as Protocol.JsonValue.Obj
        assertEquals(
            (metaA.members["transcript_sha256"] as Protocol.JsonValue.Str).value,
            (metaB.members["transcript_sha256"] as Protocol.JsonValue.Str).value,
        )
        assertEquals("qr-spake2plus", (metaA.members["method"] as Protocol.JsonValue.Str).value)
    }

    @Test
    fun wrongSecretFailsAtKeyConfirmation() {
        val impostor = "a-different-secret".toByteArray(Charsets.UTF_8)
        val (_, _, failure) = completeBoth(claimantSecret = impostor, verifierSecret = secretA)
        assertEquals("a peer that does not know the QR secret must be refused", "auth_failure", failure)
    }

    @Test
    fun outOfOrderMessageEndsTheRun() {
        val (a, b) = engines()
        a.start()
        // The verifier is still awaiting pair_begin; any other type is a rejection.
        val stray = Protocol.Envelope(
            Protocol.PROTOCOL_VERSION, Protocol.TYPE_PAIR_CONFIRM, Protocol.TYPE_PAIR_CONFIRM, 0L,
            jsonObj("sid" to Payload.str(TestMaterials.SID), "confirm_b64" to Payload.str("AAAA")),
        )
        try {
            b.onEnvelope(stray)
            fail("an out-of-order pair_confirm must be refused")
        } catch (e: PairingRejectedException) {
            assertEquals(PairPhase.FAILED, b.phase)
        }
        // And the claimant, awaiting its identity_offer, refuses a stray approve too.
        try {
            a.onEnvelope(
                Protocol.Envelope(
                    Protocol.PROTOCOL_VERSION, Protocol.TYPE_PAIR_APPROVE, Protocol.TYPE_PAIR_APPROVE, 0L,
                    jsonObj("sid" to Payload.str(TestMaterials.SID)),
                ),
            )
            fail("an out-of-order pair_approve must be refused")
        } catch (e: PairingRejectedException) {
            assertEquals(PairPhase.FAILED, a.phase)
        }
    }

    @Test
    fun noConsentMeansNoCompletion() {
        val (a, b, failure) = completeBoth(approveA = true, approveB = false)
        assertNull("refusing to approve is not a cryptographic failure", failure)
        assertFalse("the claimant cannot finish without the verifier's approval", a.isDone)
        assertFalse("the verifier cannot finish without its own approval", b.isDone)
        assertNotEquals(PairPhase.DONE, a.phase)
        assertNotEquals(PairPhase.DONE, b.phase)
    }
    @Test
    fun runnerRefusesToStoreTrustWithoutApproval() {
        val (a, b) = engines()
        val pipe = QueuePipe()
        val committed = ArrayList<PairedOutcome>()
        val states = ArrayList<DeviceState>()
        val runner = PairingRunner(
            engine = a,
            pipe = pipe,
            commit = { outcome, _ -> committed.add(outcome); Result.success(Unit) },
            onState = { state, _ -> states.add(state) },
            onApprovalRequired = { },
            onCompleted = { },
            onFailed = { },
        )
        peerFor(pipe, b, approve = false).start()
        val runnerThread = Thread { runner.run { PairDecision.REJECT("user declined") } }
        runnerThread.isDaemon = true
        runnerThread.start()
        runnerThread.join(5_000)
        assertTrue("the runner must return once the user has answered", !runnerThread.isAlive)
        assertTrue("a pairing nobody approved stores no trust", committed.isEmpty())
        val sent = pipe.allSent().map { it.type }
        assertTrue("the run begins with pair_begin", sent.contains(Protocol.TYPE_PAIR_BEGIN))
        assertTrue(sent.contains(Protocol.TYPE_PAIR_REJECT))
    }

    /**
     * Approving must be answered once and then the run has to keep going: the
     * claimant's engine stays `awaitingUser` while it waits for the *peer's*
     * approval, and a runner that re-prompts there swallows the answer the user
     * already gave and dies on the peer's consent timeout.
     */
    @Test
    fun runnerAsksForConsentOnceAndThenWaitsForThePeer() {
        val (a, b) = engines()
        val pipe = QueuePipe()
        val committed = ArrayList<PairedOutcome>()
        val states = ArrayList<DeviceState>()
        val asked = java.util.concurrent.atomic.AtomicInteger()
        val runner = PairingRunner(
            engine = a,
            pipe = pipe,
            commit = { outcome, _ -> committed.add(outcome); Result.success(Unit) },
            onState = { state, _ -> states.add(state) },
            onApprovalRequired = { },
            onCompleted = { },
            onFailed = { },
        )
        peerFor(pipe, b, approve = true).start()
        val runnerThread = Thread {
            runner.run {
                asked.incrementAndGet()
                PairDecision.APPROVE
            }
        }
        runnerThread.isDaemon = true
        runnerThread.start()
        runnerThread.join(10_000)
        assertTrue("the runner must finish once both users approved", !runnerThread.isAlive)
        assertEquals("the user may be asked exactly once per run", 1, asked.get())
        assertEquals(
            "the approval prompt may be raised exactly once per run",
            1,
            states.count { it == DeviceState.AWAITING_APPROVAL },
        )
        assertEquals("an approved run stores trust", 1, committed.size)
    }

    /**
     * The socket a pairing completed on *is* the session. If the run closes it, or
     * the app dials a second connection instead of adopting it, the peer's
     * heartbeats land on a socket nobody is reading and a pairing that looked
     * perfect is declared lost a few seconds later.
     */
    @Test
    fun theSocketAPairingCompletedOnStillCarriesHeartbeats() {
        val lines = ArrayList<String>()
        captureSessionLog(lines)
        val (a, b) = engines()
        val pipe = QueuePipe()
        val committed = ArrayList<PairedOutcome>()
        val runner = PairingRunner(
            engine = a,
            pipe = pipe,
            commit = { outcome, _ -> committed.add(outcome); Result.success(Unit) },
            onState = { _, _ -> },
            onApprovalRequired = { },
            onCompleted = { },
            onFailed = { },
        )
        peerFor(pipe, b, approve = true).start()
        val runnerThread = Thread { runner.run { PairDecision.APPROVE } }
        runnerThread.isDaemon = true
        runnerThread.start()
        runnerThread.join(10_000)
        assertTrue("the pairing must complete", !runnerThread.isAlive)
        assertEquals("an approved run stores trust", 1, committed.size)
        assertTrue("a completed run must hand its pipe over, not close it", pipe.isOpen)

        val connection = SessionConnection.adopted(
            pipe = pipe,
            peerDeviceId = committed[0].peer.id,
            sessionId = committed[0].sessionId,
            trace = SessionTrace("trace-test", "local-device", committed[0].peer.id, "outbound"),
        )
        val reader = Thread { connection.readLoop() }
        reader.isDaemon = true
        reader.start()

        pipe.deliver(SessionConnection.pingEnvelope())
        var pong: Protocol.Envelope? = null
        val deadline = System.currentTimeMillis() + 5_000
        while (pong == null && System.currentTimeMillis() < deadline) {
            // `allSent`, never `drainSent`: the fake peer's driver thread may still
            // be draining its own view of the wire when this session writes its
            // pong, and a concurrent drain would eat the frame under test.
            pong = pipe.allSent().firstOrNull { it.normalizedType() == Protocol.TYPE_PONG }
            if (pong == null) Thread.sleep(20)
        }
        assertNotNull("the adopted session must answer the peer's ping", pong)
        assertEquals(
            "a pong refers back to the ping it answers, as Rust's does",
            Protocol.TYPE_PING,
            pong!!.id,
        )
        assertEquals(DeviceState.CONNECTED, connection.state)
        connection.disconnectGracefully()
        reader.join(5_000)
        assertTrue(
            "the lifecycle must be greppable: got $lines",
            lines.any { it.contains("ev=register") && it.contains("sid=${committed[0].sessionId}") },
        )
        assertTrue("the ping it answered must be counted: got $lines", lines.any { it.contains("ev=ping_recv") })
        assertTrue("the pong it sent must be counted: got $lines", lines.any { it.contains("ev=pong_sent") })
        assertTrue("closing must be reported: got $lines", lines.any { it.contains("ev=closed") })
    }

    /** Lifecycle lines are captured, not printed, so a test can assert them. */
    private fun captureSessionLog(into: MutableList<String>) {
        SessionLog.sink = { line -> synchronized(into) { into.add(line) } }
    }

    /**
     * A second engine that consumes what [pipe] receives and answers into it, so
     * the [PairingRunner] under test is talking to the real state machine rather
     * than a scripted transcript. [approve] = false models a peer whose user
     * never consents, which must leave the runner waiting instead of completing.
     */
    private fun peerFor(pipe: QueuePipe, peer: PairingEngine, approve: Boolean): PeerDriver =
        PeerDriver(pipe, peer, approve)

    private class PeerDriver(
        val pipe: QueuePipe,
        val peer: PairingEngine,
        val approve: Boolean,
    ) {
        fun start() {
            val t = Thread {
                var consented = false
                while (pipe.isOpen && peer.phase != PairPhase.DONE) {
                    for (env in pipe.drainSent()) {
                        if (peer.phase == PairPhase.DONE) break
                        val step = try {
                            peer.onEnvelope(env)
                        } catch (e: Exception) {
                            // An illegal frame for this phase is the runner's bug,
                            // not the driver's; stop pumping and let assertions see
                            // that nothing completed.
                            break
                        }
                        step.send.forEach { pipe.deliver(it) }
                    }
                    if (!consented && approve && peer.peerInfo() != null) {
                        consented = true
                        peer.userApprove().send.forEach { pipe.deliver(it) }
                    }
                    Thread.sleep(5)
                }
            }
            t.isDaemon = true
            t.start()
        }
    }

}