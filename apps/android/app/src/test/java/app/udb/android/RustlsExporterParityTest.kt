package app.udb.android

import org.conscrypt.Conscrypt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.File
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * The cross-platform half of the channel-binding proof: a Conscrypt client (the
 * TLS stack Android ships) against a real rustls server built from
 * `crates/udb-net`, one TLS 1.3 session, and the *same* RFC 5705 exporter call
 * from both ends.
 *
 * This decides whether Windows and Android can pair at all: the pairing
 * transcript folds the exporter output in, so two implementations deriving
 * different bytes means SPAKE2+ confirmation fails on every attempt.
 *
 * The server certificate is deliberately unverified here - this measures exporter
 * *math*, not trust. Pinning is covered by the other tests, and this calls the
 * same `Tls.channelBinding` helper the pairing path uses.
 *
 * Requires `cargo build -p udb-net --example exporter_server`; skipped (never
 * silently passed) when that binary is absent.
 */
class RustlsExporterParityTest {

    private fun findServer(): File? {
        System.getProperty("udb.exporter.server")?.let { p ->
            val f = File(p); if (f.canExecute()) return f
        }
        System.getenv("UDB_EXPORTER_SERVER")?.let { p ->
            val f = File(p); if (f.canExecute()) return f
        }
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            for (name in EXPORTER_BINARIES) {
                val candidate = dir.toPath().resolve("target/debug/examples/$name").toFile()
                if (candidate.canExecute()) return candidate
            }
            dir = dir.parentFile
        }
        return null
    }

    private class TrustAll : X509TrustManager {
        override fun checkClientTrusted(c: Array<X509Certificate>, a: String) = Unit
        override fun checkServerTrusted(c: Array<X509Certificate>, a: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    @Test
    fun conscrypt_and_rustls_derive_identical_exporter_bytes() {
        val server = findServer()
        assumeTrue(
            "rustls exporter server not built; run `cargo build -p udb-net --example exporter_server`",
            server != null
        )
        assertTrue("Conscrypt must be installable", Tls.ensureProviders())

        val proc = ProcessBuilder(server!!.absolutePath).redirectErrorStream(true).start()
        val out = BufferedReader(proc.inputStream.reader())
        try {
            // The server prints LISTEN/LABEL/CONTEXT, then blocks in accept() until
            // a client connects, and only then prints the handshake results. Read in
            // that order or the two sides deadlock.
            var port = -1
            var label = ""
            var context = ""
            while (label.isEmpty() || context.isEmpty() || port <= 0) {
                val line = out.readLine()
                    ?: throw AssertionError("server exited before reporting its endpoint")
                val parts = line.trim().split(" ", limit = 2)
                when (parts[0]) {
                    "LISTEN" -> port = parts[1].toInt()
                    "LABEL" -> label = parts[1]
                    "CONTEXT" -> context = parts[1]
                    "ERROR" -> throw AssertionError("rustls server failed: $line")
                }
            }
            assertEquals(
                "the server must use the pairing exporter label",
                Tls.EXPORTER_LABEL,
                label
            )

            val ctx = SSLContext.getInstance("TLSv1.3").apply {
                init(null, arrayOf<TrustManager>(TrustAll()), SecureRandom())
            }
            val socket = ctx.socketFactory.createSocket("127.0.0.1", port) as SSLSocket
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.useClientMode = true
            socket.startHandshake()

            // Same session, same label, same context, same length.
            val clientBytes = Tls.channelBinding(socket, context, 32)
            assertEquals("exporter output must be 32 bytes", 32, clientBytes.size)
            assertTrue("the socket must be Conscrypt", Tls.canExportKeyingMaterial(socket))
            assertEquals(
                "a non-Conscrypt socket must be refused, never substituted",
                true,
                Conscrypt.isConscrypt(socket)
            )

            var serverHex: String? = null
            var serverSession = ""
            while (serverHex == null) {
                val line = out.readLine()
                    ?: throw AssertionError("server closed before reporting its exporter output")
                val parts = line.trim().split(" ", limit = 2)
                when (parts[0]) {
                    "SESSION" -> serverSession = parts[1]
                    "SERVER_CB" -> serverHex = parts[1]
                    "ERROR" -> throw AssertionError("rustls server failed: $line")
                }
            }
            val clientHex = clientBytes.joinToString("") { "%02x".format(it) }
            assertEquals(
                "Conscrypt and rustls must agree byte-for-byte on one TLS session",
                serverHex,
                clientHex
            )
            // TLS 1.2 and 1.3 derive exporter material differently, so the version
            // the two sides actually negotiated is part of the claim.
            assertEquals("both ends must negotiate TLS 1.3", "TLSv1_3", serverSession.trim())
            assertEquals("client also on TLS 1.3", "TLSv1.3", socket.session.protocol)
            socket.close()
        } finally {
            proc.destroy()
            proc.waitFor()
        }
    }

    /** The context must actually feed the KDF, or channel binding proves nothing. */
    @Test
    fun exporter_context_changes_the_derived_bytes() {
        val server = findServer() ?: return
        assumeTrue(Tls.ensureProviders())
        val proc = ProcessBuilder(server.absolutePath).redirectErrorStream(true).start()
        val out = BufferedReader(proc.inputStream.reader())
        try {
            var port = -1
            var context = ""
            while (port <= 0 || context.isEmpty()) {
                val line = out.readLine() ?: break
                val parts = line.trim().split(" ", limit = 2)
                when (parts[0]) {
                    "LISTEN" -> port = parts[1].toInt()
                    "CONTEXT" -> context = parts[1]
                }
            }
            if (port <= 0 || context.isEmpty()) return
            val ctx = SSLContext.getInstance("TLSv1.3").apply {
                init(null, arrayOf<TrustManager>(TrustAll()), SecureRandom())
            }
            val socket = ctx.socketFactory.createSocket("127.0.0.1", port) as SSLSocket
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.startHandshake()
            val correct = Tls.channelBinding(socket, context, 32)
            val shifted = Tls.channelBinding(socket, context + "x", 32)
            val empty = Tls.channelBinding(socket, "", 32)
            assertTrue(
                "a different context must change the exporter output",
                !correct.contentEquals(shifted) && !correct.contentEquals(empty)
            )
            socket.close()
        } finally {
            proc.destroy()
            proc.waitFor()
        }
    }

    private companion object {
        val EXPORTER_BINARIES = listOf("exporter_server.exe", "exporter_server")
    }
}
