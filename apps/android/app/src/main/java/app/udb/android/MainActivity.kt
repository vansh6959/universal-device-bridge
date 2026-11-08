package app.udb.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import java.security.SecureRandom
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Single-activity app. Owns the [UdbRuntime], forwards the `udb:` deep link into it,
 * and keeps the Phase 0 protocol self-test alive as a diagnostics row.
 */
class MainActivity : ComponentActivity() {
    private var runtime: UdbRuntime? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The lifecycle is logged because a transfer that outlives its Activity is only
        // explainable afterwards if the log says which of the two happened: the process
        // restarts, or just the screen. They demand different handling.
        SessionLog.line("udb-app ts=${System.currentTimeMillis()} ev=activity_created")
        val node = UdbRuntime(this)
        runtime = node
        node.start()
        setContent {
            MaterialTheme {
                UdbScreen(node)
            }
        }
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    /**
     * The link/paste entry point: an `udb:1:...` payload delivered as an intent. It
     * goes through exactly the same validation as a camera scan and is labelled as a
     * link entry point in the UI, never as a scan.
     */
    private fun handleIntent(intent: Intent?) {
        intent?.getStringExtra("set_clipboard")?.let { text ->
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("udb:test", text))
        }
        if (intent?.getBooleanExtra("send_clipboard_to_pc", false) == true) {
            runtime?.sendClipboardToPc()
        }
        val acceptStream = intent?.getLongExtra("accept_transfer", 0L) ?: 0L
        if (acceptStream > 0L) {
            runtime?.acceptTransfer(acceptStream)
        }
        intent?.getStringExtra("connect_device")?.let { id ->
            runtime?.connect(id)
        }
        val text = intent?.dataString ?: return
        if (!text.startsWith(PairQr.PREFIX)) return
        runtime?.pairWithQr(text)
    }

    override fun onResume() {
        super.onResume()
        runtime?.onForeground(true)
    }

    override fun onPause() {
        runtime?.onForeground(false)
        super.onPause()
    }

    override fun onDestroy() {
        runtime?.shutdown()
        runtime = null
        super.onDestroy()
    }
}

data class SelfTestResult(val ok: Boolean, val text: String)

/**
 * The Phase 0 entry, kept working: framing plus a chunked SHA-256 round trip through
 * the real protocol mirror.
 */
fun runSelfTest(): SelfTestResult {
    val payload = ByteArray(50_000) { (it % 253).toByte() }
    val chunkBytes = Protocol.encodeChunk(streamId = 1, seq = 0, offset = 0, final = true, data = payload)
    val frame = Protocol.encodeFrame(Protocol.KIND_DATA, chunkBytes)
    val decoded = Protocol.decodeChunk(frame.copyOfRange(5, frame.size))
    val ok = decoded.verify() && decoded.data.contentEquals(payload) && decoded.final
    return if (ok) {
        SelfTestResult(true, "Protocol self-test OK: ${payload.size} bytes, SHA-256 ${Protocol.hex(Protocol.sha256(payload)).take(16)}…")
    } else {
        SelfTestResult(false, "Protocol self-test FAILED")
    }
}

/**
 * The diagnostics row behind the old self-test. Every line is a real check against
 * this device's own code and libraries, so a failure is actionable rather than
 * decorative.
 */
fun runDiagnostics(): List<String> {
    val lines = ArrayList<String>()
    lines.add(runSelfTest().text)

    // Envelope bytes must be the ones Rust emits.
    val envelope = Protocol.Envelope(
        Protocol.PROTOCOL_VERSION, Protocol.TYPE_PING, Protocol.TYPE_PING, 0L, Protocol.JsonValue.JsonNull,
    )
    val roundTrip = Protocol.Envelope.decodeBytes(envelope.encodeBytes())
    lines.add(
        if (roundTrip.toJson() == envelope.toJson()) "Envelope round-trip OK (${envelope.toJson().length} bytes)"
        else "Envelope round-trip FAILED"
    )

    lines.add(
        try {
            val key = IdentityKeyPair.generate()
            val message = "udb/diagnostic".toByteArray(Charsets.UTF_8)
            val signature = key.sign(message)
            val ok = IdentityKeyPair.verify(key.publicKey, signature, message) &&
                !IdentityKeyPair.verify(key.publicKey, signature, "other".toByteArray(Charsets.UTF_8)) &&
                key.deviceId == Protocol.hex(key.publicKey) && key.publicKey.size == 32
            if (ok) "Ed25519 identity OK (Bouncy Castle, device id ${key.deviceId.take(12)}…)"
            else "Ed25519 identity FAILED"
        } catch (e: Exception) {
            "Ed25519 identity FAILED: ${e.javaClass.simpleName}"
        }
    )

    lines.add(
        try {
            val certificate = Tls.generateDeviceCertificate()
            Tls.verifyChain(listOf(certificate.leafCert, certificate.caCert), certificate.caDer, certificate.pinSha256, System.currentTimeMillis())
            "Pinned chain verification OK (pin ${certificate.pinSha256.take(12)}…)"
        } catch (e: Exception) {
            "Pinned chain verification FAILED: ${e.message ?: e.javaClass.simpleName}"
        }
    )

    lines.add(channelBindingSelfCheck())

    lines.add(
        if (FfiSpake2Provider.isAvailable()) {
            val smoke = try {
                FfiSpake2Provider.create().let { "suite ${it.suiteName}" }
            } catch (e: Exception) {
                "provider error"
            }
            "Native pairing library present ($smoke)"
        } else {
            "Native pairing library unavailable: ${FfiSpake2Provider.unavailableReason()}"
        }
    )
    return lines
}

/**
 * Proves the RFC 5705 exporter works on this device, end to end: a real Conscrypt
 * handshake against this device's own pinned TLS server on loopback, then the same
 * exporter call on both ends of that one session. Both peers must produce the same
 * 32 bytes - exactly the property the pairing transcript needs from the peer side.
 */
private fun channelBindingSelfCheck(): String {
    return try {
        if (!Tls.ensureProviders()) return "Channel binding SKIPPED: Conscrypt provider not installable here"
        val certificate = Tls.generateDeviceCertificate()
        val serverContext = Tls.serverContext(certificate)
        val clientFactory = Tls.pinnedSocketFactory(certificate.caDer)
        val server = serverContext.serverSocketFactory.createServerSocket(0) as SSLServerSocket
        server.reuseAddress = true
        val port = server.localPort
        val contextBytes = "udb-diagnostic-sid".toByteArray(Charsets.UTF_8)
        val peerBinding = java.util.concurrent.atomic.AtomicReference<ByteArray>()

        val serverThread = Thread {
            try {
                (server.accept() as SSLSocket).use { accepted ->
                    accepted.startHandshake()
                    accepted.soTimeout = 4000
                    peerBinding.set(
                        Tls.channelBinding(accepted, contextBytes),
                    )
                    runCatching { accepted.inputStream.read(ByteArray(16)) }
                }
            } catch (e: Exception) {
                // The client owns this session's lifetime; a refused read alone is not a
                // diagnostic failure.
            }
        }
        serverThread.isDaemon = true
        serverThread.start()

        val localBinding = java.util.concurrent.atomic.AtomicReference<ByteArray>()
        (clientFactory.createSocket("127.0.0.1", port) as SSLSocket).use { client ->
            client.startHandshake()
            localBinding.set(Tls.channelBinding(client, contextBytes))
            client.getOutputStream().write(1)
            client.getOutputStream().flush()
            serverThread.join(4000)
        }
        server.close()
        val local = localBinding.get()
        val peer = peerBinding.get()
        when {
            local == null || local.size != Tls.CHANNEL_BINDING_LEN ->
                "Channel binding FAILED: exporter returned ${local?.size ?: 0} bytes"
            peer == null -> "Channel binding INCOMPLETE: the server end never derived a value"
            !peer.contentEquals(local) -> "Channel binding FAILED: the two ends of one session disagreed"
            else -> "Channel binding OK: both ends of a live pinned TLS 1.3 handshake derived " +
                "identical ${local.size} bytes (${Protocol.hex(local).take(12)}…)"
        }
    } catch (e: Exception) {
        "Channel binding FAILED: ${e.message ?: e.javaClass.simpleName}"
    }
}
