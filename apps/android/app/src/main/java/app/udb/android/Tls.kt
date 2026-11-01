package app.udb.android

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.conscrypt.Conscrypt
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Calendar
import java.util.Date
import java.util.GregorianCalendar
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Pinned TLS for UDB sessions, plus the one pairing-only handshake.
 *
 * The trust model is Rust's (crates/udb-net/src/tls.rs), kept identical on both
 * ends:
 *
 *  - every device owns a self-signed CA (its *pin*, i.e. the trust anchor) and a
 *    leaf certificate signed by it that it actually presents;
 *  - an established session uses an [SSLContext] that trusts ONLY the stored
 *    paired CA DER. System roots are never consulted - the key store handed to the
 *    trust factory contains that one certificate and nothing else - so an
 *    un-paired device fails the handshake before a single application byte;
 *  - the *pairing* handshake is the one place a peer certificate cannot be
 *    validated against a stored anchor, because obtaining that anchor is what
 *    pairing is for. The chain is accepted sight-unseen and recorded, exactly like
 *    `PairingVerifier` in Rust. That is safe only because the TLS exporter over
 *    this handshake is folded into the SPAKE2+ context: a substituted certificate
 *    changes the exporter, which changes the context, which fails key
 *    confirmation. [pairingSocketFactory] must never be used outside pairing.
 *
 * Hostname handling: the Rust leaf carries CN and SAN `udb.local`, which is not
 * resolvable and never matches the `192.168.x.x` address we dial, so JSSE's stock
 * endpoint identification is disabled and the chain is verified against the pin
 * explicitly by [verifyChain] instead: same CA bytes, same pin hash, valid PKIX
 * path to that anchor, inside the validity window, and `udb.local` in the leaf's
 * SAN. Anything else closes the socket.
 *
 * Conscrypt is a hard dependency of this file, not a preference: the channel
 * binding UDB requires is RFC 5705 exporter output, and Android's public
 * `javax.net.ssl.SSLSession` exposes no `exportKeyingMaterial` at any API level
 * this app can target. `org.conscrypt:conscrypt-android` provides the public
 * static `Conscrypt.exportKeyingMaterial(SSLSocket, String, byte[], int)` whose
 * native BoringSSL call is the one rustls was measured against (TlsExporterTest).
 */
object Tls {
    /** CN/SAN on every device leaf certificate; mirrors `TLS_SERVER_NAME` in Rust. */
    const val SERVER_NAME = "udb.local"

    /** RFC 5705 label for every UDB channel binding in this build. */
    const val EXPORTER_LABEL = "EXPORTER-udb-pair/v1"

    /**
     * Exporter context for an *established* session, as pinned by
     * `udb_net::endpoint::SESSION_CB_CONTEXT`. Neither peer knows the other's
     * session id before `hello`, so the context has to be a fixed string both
     * sides already share - and it has to be the *same* string, or the two
     * exporters disagree and every session proof is rejected.
     */
    const val SESSION_CB_CONTEXT = "udb-session-v1"

    /** Exporter length; mirrors `CHANNEL_BINDING_LEN` in crates/udb-net/src/runtime.rs. */
    const val CHANNEL_BINDING_LEN = 32

    private const val CA_SUBJECT_CN = "UDB Device CA"
    private const val CA_ENTRY_ALIAS = "udb-ca"
    private const val LEAF_ALIAS = "udb-leaf"
    private const val CONSCRYPT_NAME = "Conscrypt"
    private val PROTOCOLS = arrayOf("TLSv1.3", "TLSv1.2")

    /** The peer chain does not match the pin we hold. */
    class PinMismatchException(message: String) : Exception(message)

    /** Conscrypt could not be installed, so channel binding is impossible. */
    /** The TLS session could not yield RFC 5705 exporter material. */
    class ChannelBindingUnavailable(message: String) : Exception(message)

    class TlsProviderUnavailable(message: String) : Exception(message)

    /**
     * The Bouncy Castle we bundle, used as an object rather than by name.
     *
     * Android already registers a legacy, incomplete provider called "BC", so
     * `Security.getProvider("BC")` is non-null on a device, `addProvider` refuses
     * a second provider of the same name, and any lookup by the name "BC" lands
     * on the platform's copy - which fails for `SHA256withECDSA` and crashed the
     * app on first launch. Passing the instance side-steps the collision.
     */
    @Volatile
    private var bundledBc: BouncyCastleProvider? = null

    private fun bc(): BouncyCastleProvider =
        bundledBc ?: BouncyCastleProvider().also {
            bundledBc = it
            // Registered too, for any API that only takes a name; harmless when
            // the platform already owns the name "BC".
            if (Security.getProvider(it.name) === null) Security.addProvider(it)
        }

    /**
     * Installs Conscrypt (the `conscrypt-android` artifact ships its own native
     * library per ABI) as the TLS provider, and Bouncy Castle for X.509 work.
     * Idempotent; safe to call from any thread.
     */
    @Synchronized
    fun ensureProviders(): Boolean {
        bc()
        if (Security.getProvider(CONSCRYPT_NAME) != null) return true
        return try {
            if (!Conscrypt.isAvailable()) false else {
                Security.insertProviderAt(Conscrypt.newProvider(), 1)
                true
            }
        } catch (e: Throwable) {
            false
        }
    }

    // ------------------------------------------------------------------
    // Device certificate: self-signed CA (the pin) + presented leaf
    // ------------------------------------------------------------------

    /**
     * A device's TLS material, shaped like Rust's `TlsIdentity`: CA DER, leaf DER,
     * leaf key in PKCS#8, all ECDSA P-256, over the same fixed 2024-2034 validity
     * window rcgen uses, so each stack's verifier accepts the other's chain.
     */
    class DeviceCertificate(
        val caDer: ByteArray,
        val leafDer: ByteArray,
        val leafKeyPkcs8: ByteArray,
        val caCert: X509Certificate,
        val leafCert: X509Certificate,
        val leafKey: PrivateKey,
    ) {
        /** hex SHA-256 of the CA DER: the value the QR payload and `identity_offer` carry. */
        val pinSha256: String get() = Protocol.hex(Protocol.sha256(caDer))

        fun caBase64(): String = B64.encodeStd(caDer)
    }

    /**
     * Generates a fresh CA + leaf. Created once on first launch and persisted with
     * the identity, because the pin has to stay stable for the device's life.
     */
    fun generateDeviceCertificate(): DeviceCertificate {
        ensureProviders()
        val caKey = ecKeyPair()
        val leafKey = ecKeyPair()
        val notBefore = utcDate(2024, Calendar.JANUARY, 1)
        val notAfter = utcDate(2034, Calendar.JANUARY, 1)
        val random = SecureRandom()

        val caName = X500Name("CN=$CA_SUBJECT_CN")
        val caCert = sign(
            JcaX509v3CertificateBuilder(caName, serial(random), notBefore, notAfter, caName, caKey.public)
                .apply {
                    // Unconstrained CA, i.e. rcgen's `IsCa::Ca(BasicConstraints::Unconstrained)`.
                    addExtension(Extension.basicConstraints, true, BasicConstraints(true))
                    addExtension(
                        Extension.keyUsage, true,
                        KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyCertSign or KeyUsage.cRLSign),
                    )
                    addExtension(
                        Extension.subjectAlternativeName, false,
                        GeneralNames(GeneralName(GeneralName.dNSName, SERVER_NAME)),
                    )
                },
            caKey.private,
        )

        val leafCert = sign(
            JcaX509v3CertificateBuilder(
                X500Name(caCert.subjectX500Principal.name), serial(random), notBefore, notAfter,
                X500Name("CN=$SERVER_NAME"), leafKey.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                addExtension(
                    Extension.extendedKeyUsage, false,
                    ExtendedKeyUsage(arrayOf(KeyPurposeId.id_kp_serverAuth)),
                )
                addExtension(
                    Extension.subjectAlternativeName, true,
                    GeneralNames(GeneralName(GeneralName.dNSName, SERVER_NAME)),
                )
            },
            caKey.private,
        )

        return DeviceCertificate(
            caDer = caCert.encoded,
            leafDer = leafCert.encoded,
            leafKeyPkcs8 = leafKey.private.encoded,
            caCert = caCert,
            leafCert = leafCert,
            leafKey = leafKey.private,
        )
    }

    private fun ecKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        return generator.generateKeyPair()
    }

    private fun serial(random: SecureRandom): BigInteger = BigInteger(159, random).add(BigInteger.ONE)

    private fun utcDate(year: Int, month: Int, day: Int): Date =
        GregorianCalendar(TimeZone.getTimeZone("UTC")).apply {
            clear()
            set(year, month, day, 0, 0, 0)
        }.time

    private fun sign(builder: JcaX509v3CertificateBuilder, signingKey: PrivateKey): X509Certificate {
        val signer = JcaContentSignerBuilder("SHA256withECDSA")
            .setProvider(bc())
            .build(signingKey)
        return JcaX509CertificateConverter()
            .setProvider(bc())
            .getCertificate(builder.build(signer))
    }

    fun parseCertificate(der: ByteArray): X509Certificate {
        val factory = CertificateFactory.getInstance("X.509", bc())
        return factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun parsePrivateKey(pkcs8: ByteArray): PrivateKey =
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))

    // ------------------------------------------------------------------
    // Trust managers
    // ------------------------------------------------------------------

    /** Trust manager whose only anchor is the paired device's CA DER. */
    fun pinnedTrustManager(caDer: ByteArray): X509TrustManager {
        val anchor = parseCertificate(caDer)
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry(CA_ENTRY_ALIAS, anchor)
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(store)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /**
     * Trust manager for the pairing handshake only: accepts and records, validates
     * nothing. See the class comment for why that is survivable, and see
     * [connectPairing] for the only place it is used.
     */
    class CapturingTrustManager : X509TrustManager {
        @Volatile
        var capturedChain: List<ByteArray> = emptyList()
            private set

        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
            capturedChain = chain.map { it.encoded }
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            capturedChain = chain.map { it.encoded }
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    // ------------------------------------------------------------------
    // Sockets
    // ------------------------------------------------------------------

    private fun sslContext(trustManagers: Array<TrustManager>?): SSLContext {
        if (!ensureProviders()) {
            // Not optional: without Conscrypt there is no exporter, and a session
            // that cannot prove channel binding must not be built at all.
            throw TlsProviderUnavailable("Conscrypt TLS provider is not available on this device")
        }
        val context = SSLContext.getInstance(PROTOCOLS.first(), CONSCRYPT_NAME)
        context.init(null, trustManagers, SecureRandom())
        return context
    }

    /** Client socket factory that trusts only `caDer`. */
    fun pinnedSocketFactory(caDer: ByteArray): SSLSocketFactory =
        sslContext(arrayOf(pinnedTrustManager(caDer))).socketFactory

    /** Client socket factory for pairing; see [CapturingTrustManager]. */
    fun pairingSocketFactory(capture: CapturingTrustManager): SSLSocketFactory =
        sslContext(arrayOf<TrustManager>(capture)).socketFactory

    private fun configure(socket: SSLSocket): SSLSocket {
        val enabled = PROTOCOLS.filter { socket.supportedProtocols.contains(it) }
        if (enabled.isNotEmpty()) {
            val parameters = socket.sslParameters
            parameters.protocols = enabled.toTypedArray()
            // JSSE's HTTPS hostname verification is off by design here: the
            // certificate name is `udb.local`, never the address we dial, and
            // [verifyChain] is the real check.
            parameters.endpointIdentificationAlgorithm = null
            try {
                parameters.serverNames = listOf(javax.net.ssl.SNIHostName(SERVER_NAME))
            } catch (e: Exception) {
                // SNI is advisory for this protocol: the Rust server serves its one
                // certificate whatever the name, and pinning does not depend on it.
            }
            socket.sslParameters = parameters
        }
        return socket
    }

    /**
     * Connects to `host:port` as an already-paired peer. The handshake may only
     * succeed against the stored CA, and the presented chain is re-verified against
     * the stored pin hash afterwards. Any mismatch closes the socket and throws, so
     * a device can never be reported `Connected` on a channel we did not verify.
     */
    fun connectPinned(host: String, port: Int, caDer: ByteArray, pinSha256: String?): SSLSocket {
        val socket = pinnedSocketFactory(caDer).createSocket(InetAddress.getByName(host), port) as SSLSocket
        return try {
            configure(socket).apply { startHandshake() }
                .also { verifyPinnedChain(it, caDer, pinSha256) }
        } catch (e: Throwable) {
            runCatching { socket.close() }
            throw e
        }
    }

    /**
     * Connects for a pairing run. The peer certificate is deliberately unvalidated;
     * [CapturingTrustManager] keeps the chain so the offered pin can be compared
     * with what the handshake actually presented before anything is trusted.
     */
    fun connectPairing(host: String, port: Int, capture: CapturingTrustManager): SSLSocket {
        val socket = pairingSocketFactory(capture).createSocket(InetAddress.getByName(host), port) as SSLSocket
        // The handshake must be finished here: the channel binding is exporter
        // output, and there is no exporter material until the session exists.
        return configure(socket).apply { startHandshake() }
    }

    /** Post-handshake verification of a live socket against the stored pin. */
    fun verifyPinnedChain(socket: SSLSocket, caDer: ByteArray, pinSha256: String?) {
        val presented = socket.session.peerCertificates.filterIsInstance<X509Certificate>()
        if (presented.isEmpty()) throw PinMismatchException("peer presented no certificate")
        verifyChain(presented, caDer, pinSha256, System.currentTimeMillis())
    }

    /**
     * The pin rule, on certificate objects so it is unit-testable without a socket:
     * byte-identical pinned CA in the chain, pin hash matching that CA, a valid
     * PKIX path to it, current validity, and `udb.local` bound into the leaf.
     */
    fun verifyChain(presented: List<X509Certificate>, caDer: ByteArray, pinSha256: String?, nowMillis: Long) {
        if (pinSha256 != null && Protocol.hex(Protocol.sha256(caDer)) != pinSha256.lowercase()) {
            throw PinMismatchException("stored pin does not match the stored CA")
        }
        val anchor = parseCertificate(caDer)
        // The pinned CA must be in the chain the peer actually offered: presenting a
        // different CA while quoting our pin is a substitution attack.
        if (presented.none { it.encoded.contentEquals(anchor.encoded) }) {
            throw PinMismatchException("peer chain does not contain the pinned CA")
        }
        val now = Date(nowMillis)
        for (cert in presented) {
            try {
                cert.checkValidity(now)
            } catch (e: CertificateException) {
                throw PinMismatchException("peer certificate is outside its validity window")
            }
        }
        if (!isNameBound(presented.first())) throw PinMismatchException("leaf is not valid for $SERVER_NAME")

        val intermediates = presented.filterNot { it.encoded.contentEquals(anchor.encoded) }
        // Every non-anchor certificate in the chain must carry a signature the pinned
        // CA can verify. This is the path-building step of PKIX done directly with the
        // anchor we hold, rather than through CertPathValidator, whose PKIX provider is
        // not reliably present on every API level this app runs on. Revocation is not
        // consulted: there is no responder on an offline LAN, and revoking a device
        // here means forgetting its pin.
        for (cert in intermediates) {
            try {
                cert.verify(anchor.publicKey)
            } catch (e: Exception) {
                throw PinMismatchException("peer chain is not signed by the pinned CA")
            }
        }
    }

    /** Leaf must name `udb.local` in a DNS SAN, falling back to the subject CN. */
    private fun isNameBound(leaf: X509Certificate): Boolean {
        return try {
            val names = GeneralNames.fromExtensions(
                JcaX509CertificateHolder(leaf).extensions,
                Extension.subjectAlternativeName,
            )
            val dnsMatch = names?.names.orEmpty().any { entry ->
                entry.tagNo == GeneralName.dNSName &&
                    entry.name.toString().equals(SERVER_NAME, ignoreCase = true)
            }
            dnsMatch || leaf.subjectX500Principal.name.contains("CN=$SERVER_NAME", ignoreCase = true)
        } catch (e: Throwable) {
            false
        }
    }

    // ------------------------------------------------------------------
    // Channel binding
    // ------------------------------------------------------------------

    /**
     * RFC 5705 exporter output for this exact connection: the channel binding the
     * pairing transcript and every session identity proof are built on.
     *
     * @throws TlsProviderUnavailable if the socket is not Conscrypt, because then
     * no exporter exists to call. The value is never guessed or substituted.
     */
    fun channelBinding(socket: SSLSocket, context: ByteArray, length: Int = CHANNEL_BINDING_LEN): ByteArray {
        requireExporterSocket(socket)
        val out = Conscrypt.exportKeyingMaterial(socket, EXPORTER_LABEL, context, length)
        if (out == null || out.size != length) {
            throw ChannelBindingUnavailable(
                "TLS exporter returned no keying material; the session must be " +
                    "fully established before a channel binding can be derived"
            )
        }
        return out
    }

    /** [channelBinding] with the pairing session id as the exporter context. */
    fun channelBinding(socket: SSLSocket, sessionId: String, length: Int = CHANNEL_BINDING_LEN): ByteArray =
        channelBinding(socket, sessionId.toByteArray(Charsets.UTF_8), length)

    /** True when this socket can produce a channel binding at all. */
    fun canExportKeyingMaterial(socket: SSLSocket): Boolean = Conscrypt.isConscrypt(socket)

    private fun requireExporterSocket(socket: SSLSocket) {
        if (!Conscrypt.isConscrypt(socket)) {
            throw TlsProviderUnavailable(
                "channel binding needs a Conscrypt SSLSocket; refusing to substitute a stand-in value",
            )
        }
    }

    /**
     * Server context for the verifier role: presents this device's leaf and requires
     * nothing of the client, matching Rust's `with_no_client_auth` (identity binding
     * is done by the application layer, not by TLS client certificates).
     */
    fun serverContext(certificate: DeviceCertificate): SSLContext {
        if (!ensureProviders()) throw TlsProviderUnavailable("Conscrypt TLS provider is not available on this device")
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry(
                LEAF_ALIAS,
                certificate.leafKey,
                LEAF_ALIAS.toCharArray(),
                arrayOf(certificate.leafCert, certificate.caCert),
            )
        }
        val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).run {
            init(store, LEAF_ALIAS.toCharArray())
            keyManagers
        }
        val context = SSLContext.getInstance(PROTOCOLS.first(), CONSCRYPT_NAME)
        context.init(keyManagers, null, SecureRandom())
        return context
    }
}
