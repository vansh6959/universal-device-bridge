package app.udb.android

import java.net.Inet4Address
import java.security.SecureRandom

/**
 * The QR pairing payload: format, validation and generation.
 *
 * ```
 * udb:1:sid=<b64url>&s=<b64url 32-byte secret>&a=<ip:port>&id=<64-hex device id>&pin=<64-hex sha256(CA DER)>&n=<url-encoded name>&p=<windows|android>&e=<unix expiry, secs>
 * ```
 *
 * Bootstrap material only - no private key, no long-lived credential. `n` and `p`
 * are display hints for the approval screen and the authoritative copy of both
 * arrives in the peer's `identity_offer`, so they are optional here; `sid`, `s`,
 * `a`, `id`, `pin` and `e` are required.
 *
 * The endpoint in `a` is never trusted: it is an address hint the claimant dials,
 * and trust only comes from completing the PAKE and the identity binding over that
 * channel. Parsing is strict on purpose - an unknown or duplicated field, a
 * non-lowercase hex id, an out-of-range port or an expired offer is a rejection,
 * not a warning, because a QR that survives the camera is the input to a
 * key-agreement run.
 */
object PairQr {
    const val PREFIX = "udb:"
    const val VERSION = 1
    const val SECRET_BYTES = 32
    const val SID_BYTES = 16
    const val DEVICE_ID_HEX_CHARS = 64
    const val PIN_HEX_CHARS = 64

    /** `PAIRING_DEFAULT_TTL_SECS` in crates/udb-core/src/pairing.rs. */
    const val DEFAULT_TTL_SECS = 120L

    /**
     * Longest expiry accepted on a scanned code. A live offer lasts two minutes, so
     * anything beyond this is a malformed or hostile payload rather than a offer
     * that is merely slow to scan; it also bounds the damage of a clock that is set
     * wrongly.
     */
    const val MAX_PLAUSIBLE_TTL_SECS = 900L

    const val PLATFORM_WINDOWS = "windows"
    const val PLATFORM_ANDROID = "android"

    /** Field order the generator emits, matching the PROTOCOL.md example. */
    private val FIELD_ORDER = listOf("sid", "s", "a", "id", "pin", "n", "p", "e")

    /** A code that will not be accepted. [field] names what failed, for the UI. */
    class Invalid(val field: String, reason: String) : Exception("$field: $reason")

    /** A successfully parsed, still-live pairing offer. */
    data class Offer(
        val sid: String,
        val secret: ByteArray,
        val host: String,
        val port: Int,
        val deviceId: String,
        val pinSha256: String,
        val name: String?,
        val platform: String?,
        val expiresAt: Long,
    ) {
        /** The dial hint. Reaching it is necessary but never sufficient. */
        val endpoint: String get() = "$host:$port"

        fun isExpiredAt(nowSecs: Long): Boolean = nowSecs >= expiresAt

        override fun equals(other: Any?): Boolean = other is Offer &&
            other.sid == sid && other.secret.contentEquals(secret) && other.host == host &&
            other.port == port && other.deviceId == deviceId && other.pinSha256 == pinSha256 &&
            other.name == name && other.platform == platform && other.expiresAt == expiresAt

        override fun hashCode(): Int =
            (sid + deviceId + pinSha256 + host + port + name + platform + expiresAt).hashCode() * 31 +
                Protocol.sha256(secret).contentHashCode()

        /** Never include the secret: this string may reach a log or a crash report. */
        override fun toString(): String =
            "Offer(sid=$sid, endpoint=$endpoint, device=$deviceId, name=$name, expiresAt=$expiresAt, secret=redacted)"
    }

    private fun nowSeconds(): Long = System.currentTimeMillis() / 1000L

    /**
     * Parses and validates a scanned code.
     *
     * @throws Invalid for anything that must not be fed to a pairing run.
     */
    fun parse(text: String, nowSecs: Long = nowSeconds()): Offer {
        val trimmed = text.trim()
        if (!trimmed.startsWith(PREFIX)) throw Invalid("prefix", "not a UDB pairing code")
        // The endpoint field is itself `ip:port`, so only the first two colons
        // separate the prefix and the version from the field list.
        val parts = trimmed.split(":", limit = 3)
        if (parts.size != 3) throw Invalid("prefix", "expected udb:<version>:<fields>")
        val version = parts[1].toLongOrNull() ?: throw Invalid("v", "version is not a number")
        if (version != VERSION.toLong()) throw Invalid("v", "unsupported pairing version $version")

        val fields = LinkedHashMap<String, String>()
        for (pair in parts[2].split("&")) {
            if (pair.isEmpty()) throw Invalid("fields", "empty field")
            val index = pair.indexOf('=')
            if (index <= 0) throw Invalid("fields", "field '$pair' has no value")
            val key = pair.substring(0, index)
            val value = pair.substring(index + 1)
            if (key !in FIELD_ORDER) throw Invalid(key, "unknown field")
            if (fields.containsKey(key)) throw Invalid(key, "duplicate field")
            fields[key] = value
        }

        val sid = requireField(fields, "sid")
        val sidRaw = B64.decodeUrlNoPad(sid) ?: throw Invalid("sid", "not base64url")
        if (sidRaw.size != SID_BYTES) throw Invalid("sid", "expected $SID_BYTES bytes, got ${sidRaw.size}")
        if (sid.isEmpty()) throw Invalid("sid", "empty")

        val secretText = requireField(fields, "s")
        val secret = B64.decodeUrlNoPad(secretText) ?: throw Invalid("s", "secret is not base64url")
        if (secret.size != SECRET_BYTES) {
            throw Invalid("s", "secret must decode to $SECRET_BYTES bytes, got ${secret.size}")
        }

        val endpoint = requireField(fields, "a")
        val separator = endpoint.lastIndexOf(':')
        if (separator <= 0 || separator == endpoint.length - 1) throw Invalid("a", "expected ip:port")
        val host = validateHost(endpoint.substring(0, separator))
        val port = validatePort(endpoint.substring(separator + 1))

        val deviceId = requireField(fields, "id")
        if (deviceId.length != DEVICE_ID_HEX_CHARS) throw Invalid("id", "device id must be $DEVICE_ID_HEX_CHARS hex characters")
        if (!isLowerHex(deviceId)) throw Invalid("id", "device id must be lowercase hex")
        // A device id is the hex of the 32-byte Ed25519 key, so it must decode.
        val decodedId = try {
            Protocol.unhex(deviceId)
        } catch (e: IllegalArgumentException) {
            throw Invalid("id", "device id is not valid hex")
        }
        if (decodedId.size != IdentityKeyPair.PUBLIC_KEY_BYTES) {
            throw Invalid("id", "device id must decode to ${IdentityKeyPair.PUBLIC_KEY_BYTES} bytes")
        }

        val pin = requireField(fields, "pin")
        if (pin.length != PIN_HEX_CHARS) throw Invalid("pin", "pin hash must be $PIN_HEX_CHARS hex characters")
        if (!isLowerHex(pin)) throw Invalid("pin", "pin hash must be lowercase hex")

        val expiry = requireField(fields, "e").toLongOrNull()
            ?: throw Invalid("e", "expiry must be a unix timestamp in seconds")
        if (expiry <= nowSecs) throw Invalid("e", "this pairing code has expired")
        if (expiry - nowSecs > MAX_PLAUSIBLE_TTL_SECS) {
            throw Invalid("e", "expiry is more than ${MAX_PLAUSIBLE_TTL_SECS}s away, which no live offer is")
        }

        val name = fields["n"]?.let { percentDecode(it) ?: throw Invalid("n", "name is not url-encoded") }
        val platform = fields["p"]?.let {
            if (it != PLATFORM_WINDOWS && it != PLATFORM_ANDROID) throw Invalid("p", "platform must be windows or android")
            it
        }

        return Offer(
            sid = sid,
            secret = secret,
            host = host,
            port = port,
            deviceId = deviceId,
            pinSha256 = pin,
            name = name?.take(64),
            platform = platform,
            expiresAt = expiry,
        )
    }

    private fun requireField(fields: Map<String, String>, key: String): String =
        fields[key]?.takeIf { it.isNotEmpty() } ?: throw Invalid(key, "required field is missing")

    private fun validateHost(raw: String): String {
        // IPv4 only. An IPv6 literal would need bracket escaping and contains the
        // same separator as `ip:port`; the Rust generator never emits one.
        val address = runCatching {
            val octets = raw.split('.')
            if (octets.size != 4 || octets.any { it.isEmpty() || it.length > 3 || it.any { c -> !c.isDigit() } }) {
                throw IllegalArgumentException()
            }
            if (octets.any { it.toInt() > 255 || (it.length > 1 && it.startsWith("0")) }) throw IllegalArgumentException()
            Inet4Address.getByName(raw) as Inet4Address
        }.getOrNull() ?: throw Invalid("a", "'$raw' is not an IPv4 address")
        return address.hostAddress
    }

    private fun validatePort(raw: String): Int {
        val port = raw.toIntOrNull() ?: throw Invalid("a", "port is not a number")
        if (port < 1 || port > 65535) throw Invalid("a", "port $port is out of range")
        return port
    }

    private fun isLowerHex(s: String): Boolean = s.all { it in '0'..'9' || it in 'a'..'f' }

    /** Emits the wire text for a pairing offer (the reverse direction, and tests). */
    fun generate(
        sid: String,
        secret: ByteArray,
        host: String,
        port: Int,
        deviceId: String,
        pinSha256: String,
        name: String?,
        platform: String?,
        expiresAt: Long,
    ): String {
        require(secret.size == SECRET_BYTES) { "pairing secret must be $SECRET_BYTES bytes" }
        require(deviceId.length == DEVICE_ID_HEX_CHARS && isLowerHex(deviceId)) { "device id must be $DEVICE_ID_HEX_CHARS lowercase hex characters" }
        require(pinSha256.length == PIN_HEX_CHARS && isLowerHex(pinSha256)) { "pin must be $PIN_HEX_CHARS lowercase hex characters" }
        require(port in 1..65535) { "port out of range" }
        require(validateHostLenient(host)) { "endpoint host must be IPv4" }

        val values = linkedMapOf(
            "sid" to sid,
            "s" to B64.encodeUrlNoPad(secret),
            "a" to "$host:$port",
            "id" to deviceId,
            "pin" to pinSha256.lowercase(),
        )
        if (name != null) values["n"] = percentEncode(name.take(64))
        if (platform != null) values["p"] = platform
        values["e"] = expiresAt.toString()

        val body = FIELD_ORDER.filter { values.containsKey(it) }
            .joinToString("&") { key -> "$key=${values[key]}" }
        return "$PREFIX$VERSION:$body"
    }

    /** Convenience for the live path: fresh single-use sid + secret, default TTL. */
    fun generateNow(
        host: String,
        port: Int,
        deviceId: String,
        pinSha256: String,
        name: String?,
        platform: String?,
        ttlSecs: Long = DEFAULT_TTL_SECS,
        nowSecs: Long = nowSeconds(),
    ): Pair<String, Offer> {
        val sid = B64.encodeUrlNoPad(randomBytes(SID_BYTES))
        val secret = randomBytes(SECRET_BYTES)
        val expiresAt = nowSecs + ttlSecs
        val text = generate(sid, secret, host, port, deviceId, pinSha256, name, platform, expiresAt)
        return text to Offer(sid, secret, host, port, deviceId, pinSha256.lowercase(), name, platform, expiresAt)
    }

    fun randomSid(): String = B64.encodeUrlNoPad(randomBytes(SID_BYTES))

    fun randomSecret(): ByteArray = randomBytes(SECRET_BYTES)

    private fun randomBytes(count: Int): ByteArray =
        ByteArray(count).also { SecureRandom().nextBytes(it) }

    private fun validateHostLenient(raw: String): Boolean = try {
        validateHost(raw)
        true
    } catch (e: Invalid) {
        false
    }

    // Percent encoding is hand-rolled rather than `URLEncoder`, which is form
    // encoding: it turns a space into '+' and leaves '~' alone, and the two must
    // agree byte-for-byte with whatever the desktop emits for the same device name.
    private val UNRESERVED = ('A'..'Z') + ('a'..'z') + ('0'..'9') + '-' + '.' + '_' + '~'

    fun percentEncode(value: String): String = buildString {
        for (byte in value.toByteArray(Charsets.UTF_8)) {
            val ch = byte.toInt() and 0xFF
            val asChar = ch.toChar()
            if (ch < 0x80 && UNRESERVED.contains(asChar)) append(asChar) else append("%%%02X".format(ch))
        }
    }

    fun percentDecode(value: String): String? {
        return try {
        val bytes = ArrayList<Byte>(value.length)
        var i = 0
        while (i < value.length) {
            when (val ch = value[i]) {
                '%' -> {
                    if (i + 2 >= value.length) return null
                    val hex = value.substring(i + 1, i + 3)
                    if (hex.length != 2 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
                    bytes.add(hex.toInt(16).toByte())
                    i += 3
                }
                in '0'..'9', in 'A'..'Z', in 'a'..'z', '-', '.', '_', '~' -> {
                    bytes.add(ch.code.toByte())
                    i++
                }
                else -> return null
            }
        }
        String(bytes.toByteArray(), Charsets.UTF_8)
        } catch (e: Exception) {
            null
        }
    }
}
