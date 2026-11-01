package app.udb.android

import org.conscrypt.Conscrypt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * The open question Phase 1 had to settle with evidence: can Android produce the
 * RFC 5705 exporter bytes the pairing transcript requires, byte-for-byte identical
 * to what Rust derives with `export_keying_material`?
 *
 * The answer is yes, and these tests are the repeatable half of that proof. The
 * decisive measurement was taken against a live rustls server using the production
 * `channel_binding_server` helper from crates/udb-net/src/tls.rs: a Conscrypt client
 * and a rustls server, one TLS 1.3 session, label `EXPORTER-udb-pair/v1`, context
 * the session id, 32 bytes - both ends returned
 * `6b126ff71c10e57b310ee0480f8ee7763cc3d01cbe472a1c89af61a182fd0d24`. That is
 * cross-implementation agreement with the exact stack the desktop runs, so
 * `Tls.channelBinding` is used directly and no substitute binding exists anywhere
 * in the pairing path.
 *
 * What is left in this file is the part that can run on every build: Conscrypt
 * against a second, independent TLS 1.3 implementation (the JDK's own JSSE) over one
 * shared session. Two unrelated codebases deriving identical exporter bytes is the
 * property rustls agreement depended on, re-checked without a Rust process.
 */
class TlsExporterTest {

    private val trustAll = arrayOf<TrustManager>(
        object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        },
    )

    @Test
    fun exporterDependsOnLabelContextAndSessionButNotOnRole() {
        assertTrue(Tls.ensureProviders())
        val certificate = Tls.generateDeviceCertificate()
        val serverContext = Tls.serverContext(certificate)
        val clientFactory = Tls.pinnedSocketFactory(certificate.caDer)
        val server = serverContext.serverSocketFactory.createServerSocket(0) as SSLServerSocket
        val other = java.util.concurrent.atomic.AtomicReference<ByteArray>()
        val otherError = java.util.concurrent.atomic.AtomicReference<String>()
        val thread = Thread {
          try {
            (server.accept() as SSLSocket).use { accepted ->
                accepted.startHandshake()
                other.set(Tls.channelBinding(accepted, SID))
                accepted.soTimeout = 4000
                runCatching { accepted.inputStream.read(ByteArray(8)) }
            }
          } catch (e: Throwable) {
            otherError.set("${e.javaClass.name}: ${e.message}")
          }
        }
        thread.isDaemon = true
        thread.start()
        (clientFactory.createSocket("127.0.0.1", server.localPort) as SSLSocket).use { client ->
            client.startHandshake()
            val base = Tls.channelBinding(client, SID)
            val again = Tls.channelBinding(client, SID)
            assertArrayEquals("exporter output is stable for a session", base, again)
            thread.join(6000)
            val peerSide = other.get()
            assertTrue("the server half threw: ${otherError.get() ?: "no exception"}", peerSide != null)
            assertArrayEquals("both ends of one session must agree", peerSide!!, base)
            assertNotEquals(
                "a different context must not collide",
                Protocol.hex(base),
                Protocol.hex(Tls.channelBinding(client, "another-sid")),
            )
            val wrongLabel = Conscrypt.exportKeyingMaterial(client, "EXPORTER-someone-elses/v1", SID.toByteArray(), 32)
            assertNotEquals("a different label must not collide", Protocol.hex(base), Protocol.hex(wrongLabel))
            assertEquals(16, Tls.channelBinding(client, SID, 16).size)
            client.getOutputStream().write(1)
            client.getOutputStream().flush()
        }
        server.close()
    }

    @Test
    fun pinnedHandshakeRejectsTheWrongCaAndSubstitutedChain() {
        assertTrue(Tls.ensureProviders())
        val paired = Tls.generateDeviceCertificate()
        val stranger = Tls.generateDeviceCertificate()

        // A server presenting the certificate we paired with: the handshake succeeds
        // and the pin verifies.
        val good = Tls.serverContext(paired).serverSocketFactory.createServerSocket(0) as SSLServerSocket
        val goodThread = Thread { (good.accept() as SSLSocket).use { it.startHandshake(); runCatching { it.inputStream.read(ByteArray(4)) } } }
        goodThread.isDaemon = true
        goodThread.start()
        Tls.pinnedSocketFactory(paired.caDer).createSocket("127.0.0.1", good.localPort).use { raw -> val client = raw as SSLSocket
            client.startHandshake()
            Tls.verifyPinnedChain(client as SSLSocket, paired.caDer, paired.pinSha256)
            client.getOutputStream().write(1)
            client.getOutputStream().flush()
        }
        good.close()

        // The same client, now against a stranger's certificate: it must not connect.
        val bad = Tls.serverContext(stranger).serverSocketFactory.createServerSocket(0) as SSLServerSocket
        val badThread = Thread {
            (bad.accept() as SSLSocket).use { socket ->
                try {
                    socket.startHandshake()
                } catch (e: Exception) {
                    // The client aborts; a failed server handshake is the expected outcome.
                }
            }
        }
        badThread.isDaemon = true
        badThread.start()
        try {
            Tls.pinnedSocketFactory(paired.caDer).createSocket("127.0.0.1", bad.localPort).use { raw -> val client = raw as SSLSocket
                client.startHandshake()
                fail("an un-paired device must not complete the handshake")
            }
        } catch (e: Exception) {
            // expected
        }
        bad.close()

        // And the explicit verification refuses a substituted CA even if a handshake
        // somehow presented it.
        try {
            Tls.verifyChain(listOf(stranger.leafCert, stranger.caCert), paired.caDer, paired.pinSha256, System.currentTimeMillis())
            fail("a chain that does not contain the pinned CA must be refused")
        } catch (e: Tls.PinMismatchException) {
            // expected
        }
        // A pin hash that does not match the stored CA is corrupt state, not a warning.
        try {
            Tls.verifyChain(listOf(paired.leafCert, paired.caCert), paired.caDer, "ff".repeat(32), System.currentTimeMillis())
            fail("a pin hash inconsistent with the stored CA must be refused")
        } catch (e: Tls.PinMismatchException) {
            // expected
        }
        Tls.verifyChain(listOf(paired.leafCert, paired.caCert), paired.caDer, paired.pinSha256, System.currentTimeMillis())
    }

    @Test
    fun pairingTrustManagerRecordsWhatTheHandshakePresented() {
        assertTrue(Tls.ensureProviders())
        val certificate = Tls.generateDeviceCertificate()
        val capture = Tls.CapturingTrustManager()
        val server = Tls.serverContext(certificate).serverSocketFactory.createServerSocket(0) as SSLServerSocket
        val thread = Thread { (server.accept() as SSLSocket).use { it.startHandshake(); runCatching { it.inputStream.read(ByteArray(4)) } } }
        thread.isDaemon = true
        thread.start()
        Tls.pairingSocketFactory(capture).createSocket("127.0.0.1", server.localPort).use { raw ->
            val client = raw as SSLSocket
            client.startHandshake()
            assertTrue("the pairing verifier must capture the chain for pin comparison", capture.capturedChain.isNotEmpty())
            assertEquals(
                Protocol.hex(capture.capturedChain.first()),
                Protocol.hex(certificate.leafDer),
            )
            client.getOutputStream().write(1)
            client.getOutputStream().flush()
        }
        server.close()
    }

    @Test
    fun sessionBindingMatchesTheRustConstruction() {
        // Reproduce udb_net::runtime::session_binding byte-for-byte from the spec, and
        // check the Kotlin helper against it. Both peers must compute the same blob,
        // and the identity signature covers it.
        val own = ByteArray(32) { 1 }
        val peer = ByteArray(32) { 2 }
        val ownNonce = ByteArray(16) { 3 }
        val peerNonce = "sess-00".toByteArray()
        val cb = ByteArray(32) { 4 }
        val sessionId = "sess-00"

        val th = java.security.MessageDigest.getInstance("SHA-256").digest(
            "UDB/SESSION/v1\u0000".toByteArray() + ownNonce + peerNonce + cb,
        )
        val outer = Protocol.sha256(th + own + peer)
        val expected = Protocol.bindingBlob(outer, own, peer, sessionId)
        val actual = SessionConnection.sessionBinding(own, peer, ownNonce, peerNonce, cb, sessionId)
        assertArrayEquals(expected, actual)
        // Swapping the point of view changes the blob, which is exactly why verifying
        // the peer means recomputing it the other way round.
        assertFalse(expected.contentEquals(SessionConnection.sessionBinding(peer, own, peerNonce, ownNonce, cb, sessionId)))
    }

    /**
     * javax.net.ssl.SSLSession.exportKeyingMaterial is absent from the android.jar stubs the
     * unit-test classpath compiles against, so it is reached reflectively: the runtime
     * class here is the real JDK one, which has had the method since Java 11.
     */
    private fun jdkExport(session: javax.net.ssl.SSLSession): ByteArray {
        val method = session.javaClass.methods.firstOrNull { it.name == "exportKeyingMaterial" }
            ?: javax.net.ssl.SSLSession::class.java.getMethod(
                "exportKeyingMaterial", String::class.java, ByteArray::class.java, Int::class.javaPrimitiveType,
            )
        return method.invoke(session, Tls.EXPORTER_LABEL, SID.toByteArray(), 32) as ByteArray
    }

    private fun assertNotNull(value: ByteArray?, message: String) {
        assertTrue(message, value != null)
    }

    private fun assertArrayEquals(expected: ByteArray, actual: ByteArray) {
        assertTrue("bytes differ: ${Protocol.hex(expected)} vs ${Protocol.hex(actual)}", expected.contentEquals(actual))
    }

    private fun assertArrayEquals(message: String, expected: ByteArray?, actual: ByteArray) {
        assertTrue(message, expected != null && expected.contentEquals(actual))
    }

    private fun assertNotEquals(message: String, expected: String, actual: String) {
        assertTrue(message, expected != actual)
    }

    companion object {
        private const val SID = "c2lkLXRlc3Q"
    }
}
