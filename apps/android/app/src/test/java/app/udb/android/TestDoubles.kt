package app.udb.android

import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * A deterministic stand-in for the SPAKE2+ provider, used **only** by JVM unit
 * tests. It is deliberately not a PAKE: it derives shares and confirmation tags
 * from the inputs with SHA-256 so two instances agree when the secret matches and
 * disagree when it does not. That is enough to exercise the state machine, and
 * nothing else - production pairing goes through [FfiSpake2Provider] and the Rust
 * library, because a hand-written SPAKE2+ in Kotlin would be a protocol bug waiting
 * to happen.
 */
class FakeSpake2Provider : Spake2Provider {
    override val suiteName = "FAKE-SPAKE2+-TEST-ONLY"

    private val handles = AtomicLong(1)
    private val shared = ConcurrentHashMap<Long, ByteArray>()

    private fun digest(parts: List<ByteArray>): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        parts.forEach { md.update(it) }
        return md.digest()
    }

    private fun key(password: ByteArray, context: ByteArray, a: ByteArray, b: ByteArray) =
        digest(listOf("K".toByteArray(), password, context, a, b))

    private fun shareP(password: ByteArray, context: ByteArray, a: ByteArray, b: ByteArray) =
        digest(listOf("P".toByteArray(), password, context, a, b))

    private fun shareV(password: ByteArray, context: ByteArray, a: ByteArray, b: ByteArray) =
        digest(listOf("V".toByteArray(), password, context, a, b))

    private fun confirmV(k: ByteArray) = digest(listOf("CV".toByteArray(), k))
    private fun confirmP(k: ByteArray) = digest(listOf("CP".toByteArray(), k))

    override fun startClaimant(
        password: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): ClaimantRun {
        val handle = handles.getAndIncrement()
        val k = key(password, context, idClaimant, idVerifier)
        shared[handle] = k
        val expectedV = shareV(password, context, idClaimant, idVerifier)
        val expectedConfirmV = confirmV(k)
        return object : ClaimantRun {
            override val shareP = shareP(password, context, idClaimant, idVerifier)

            override fun finish(shareV: ByteArray, confirmV: ByteArray): ClaimantDone {
                if (!shareV.contentEquals(expectedV) || !confirmV.contentEquals(expectedConfirmV)) {
                    throw Spake2Failure("key confirmation failed")
                }
                return ClaimantDone(FakeKeys(handle, shared[handle]!!), confirmP(k))
            }
        }
    }

    override fun startVerifier(
        password: ByteArray,
        shareP: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): VerifierRun {
        val handle = handles.getAndIncrement()
        val k = key(password, context, idClaimant, idVerifier)
        shared[handle] = k
        val expectedP = shareP(password, context, idClaimant, idVerifier)
        if (!shareP.contentEquals(expectedP)) throw Spake2Failure("key confirmation failed")
        return object : VerifierRun {
            override val shareV = shareV(password, context, idClaimant, idVerifier)
            override val confirmV = confirmV(k)

            override fun finish(confirmP: ByteArray): PairingKeys {
                if (!confirmP.contentEquals(confirmP(k))) throw Spake2Failure("key confirmation failed")
                return FakeKeys(handle, shared[handle]!!)
            }
        }
    }

    override fun release(keys: PairingKeys) {
        if (keys is FakeKeys) shared.remove(keys.handle)
    }

    private class FakeKeys(val handle: Long, val kShared: ByteArray) : PairingKeys {
        override val auditFingerprint: String
            get() = Protocol.hex(derive("UDB/AUDIT/v1", 8))

        override fun derive(label: String, length: Int): ByteArray {
            val out = ByteArray(length)
            var written = 0
            var counter = 0
            while (written < length) {
                val block = MessageDigest.getInstance("SHA-256").digest(
                    kShared + label.toByteArray(Charsets.UTF_8) + byteArrayOf(counter.toByte()),
                )
                val take = minOf(block.size, length - written)
                System.arraycopy(block, 0, out, written, take)
                written += take
                counter++
            }
            return out
        }

        override fun consentHash(context: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(context + kShared)
    }
}


/**
 * A single-ended in-memory pipe. The test plays the peer: whatever the engine
 * emits lands in [sent], and [deliver] injects an envelope as if it had arrived.
 * Data frames travel through their own bounded queue, mirroring `SocketPipe`.
 */
class QueuePipe : MessagePipe {
    private val inbox = java.util.concurrent.ConcurrentLinkedQueue<Protocol.Envelope>()
    private val sent = java.util.concurrent.ConcurrentLinkedQueue<Protocol.Envelope>()
    private val allSent = java.util.concurrent.ConcurrentLinkedQueue<Protocol.Envelope>()
    private val dataInbox = java.util.concurrent.ConcurrentLinkedQueue<ByteArray>()
    private val dataOut = java.util.concurrent.ConcurrentLinkedQueue<ByteArray>()

    @Volatile
    override var dataDropped: Long = 0L
        private set

    // Everything ever written, never drained: the fake peer consumes [sent] as it
    // reads, so assertions about the whole wire have to look at this copy.
    fun allSent(): List<Protocol.Envelope> = allSent.toList()

    /** Data frames this pipe has written out, for assertions. */
    fun sentData(): List<ByteArray> = dataOut.toList()

    /** Queue an inbound data frame as if the peer had sent it. */
    fun deliverData(payload: ByteArray) {
        dataInbox.add(payload)
    }

    @Volatile
    var open = true

    override fun send(envelope: Protocol.Envelope) {
        if (!open) throw java.io.IOException("closed")
        allSent.add(envelope)
        sent.add(envelope)
    }

    override fun sendDataFrame(payload: ByteArray) {
        if (!open) throw java.io.IOException("closed")
        dataOut.add(payload)
    }

    /**
     * Blocks until a frame arrives or [timeoutMillis] elapses, the way
     * `SocketPipe` does on a real socket. Returning instantly would make every
     * caller spin at full CPU, which starves the other threads in a shared test
     * JVM and hides exactly the timing bugs these tests look for.
     */
    override fun receive(timeoutMillis: Long): Protocol.Envelope? = pollUntil(timeoutMillis) { inbox.poll() }

    override fun receiveDataFrame(timeoutMillis: Long): ByteArray? =
        pollUntil(timeoutMillis) { dataInbox.poll() }

    private inline fun <T> pollUntil(timeoutMillis: Long, pull: () -> T?): T? {
        if (timeoutMillis <= 0) return pull()
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (true) {
            pull()?.let { return it }
            if (!open || System.currentTimeMillis() >= deadline) return null
            Thread.sleep(5)
        }
    }

    override val isOpen: Boolean get() = open

    override fun close() {
        open = false
    }

    fun deliver(envelope: Protocol.Envelope) {
        inbox.add(envelope)
    }

    // The fake peer reads with poll(), so a concurrent drain cannot corrupt the
    // list mid-iteration.
    fun drainSent(): List<Protocol.Envelope> {
        val out = ArrayList<Protocol.Envelope>()
        while (true) out.add(sent.poll() ?: break)
        return out
    }
}

object TestMaterials {
    val CB = ByteArray(32) { (it % 251).toByte() }
    const val SID = "sid-1"

    fun material(publicKey: ByteArray, ca: ByteArray, name: String, platform: Platform, secret: ByteArray): LocalMaterial =
        LocalMaterial(
            identityPublicKey = publicKey,
            name = name,
            platform = platform,
            caCertDer = ca,
            capabilities = listOf("pairing"),
            pairingSecret = secret,
            sid = SID,
            channelBinding = CB,
            nowEpochSecs = 1_000,
            expiresAtEpochSecs = 2_000,
        )
}
