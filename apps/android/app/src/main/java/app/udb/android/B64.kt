package app.udb.android

/**
 * RFC 4648 base64 for the two alphabets UDB uses: standard (with padding) on the
 * wire and in the pairing FFI, URL-safe without padding in the QR payload.
 *
 * Hand-rolled rather than `java.util.Base64` because that class needs API 26 and
 * this app supports API 24; `android.util.Base64` would work on device but not in
 * JVM unit tests, and the pairing logic must be testable on the JVM.
 * Decoding is strict: any character outside the selected alphabet is rejected
 * instead of silently skipped, matching the Rust `base64` crate's behaviour.
 */
object B64 {
    private const val STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun encodeStd(bytes: ByteArray): String = encode(bytes, STD_ALPHABET, pad = true)

    fun encodeUrlNoPad(bytes: ByteArray): String = encode(bytes, URL_ALPHABET, pad = false)

    /** Null when the input is not valid standard base64. */
    fun decodeStd(text: String): ByteArray? = decode(text, STD_ALPHABET)

    /** Null when the input is not valid URL-safe base64. */
    fun decodeUrlNoPad(text: String): ByteArray? = decode(text, URL_ALPHABET)

    private fun encode(bytes: ByteArray, alphabet: String, pad: Boolean): String {
        val out = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i + 2 < bytes.size) {
            val n = ((bytes[i].toInt() and 0xFF) shl 16) or
                ((bytes[i + 1].toInt() and 0xFF) shl 8) or
                (bytes[i + 2].toInt() and 0xFF)
            out.append(alphabet[(n shr 18) and 63])
                .append(alphabet[(n shr 12) and 63])
                .append(alphabet[(n shr 6) and 63])
                .append(alphabet[n and 63])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val n = (bytes[i].toInt() and 0xFF) shl 16
                out.append(alphabet[(n shr 18) and 63]).append(alphabet[(n shr 12) and 63])
                if (pad) out.append("==")
            }
            2 -> {
                val n = ((bytes[i].toInt() and 0xFF) shl 16) or ((bytes[i + 1].toInt() and 0xFF) shl 8)
                out.append(alphabet[(n shr 18) and 63])
                    .append(alphabet[(n shr 12) and 63])
                    .append(alphabet[(n shr 6) and 63])
                if (pad) out.append('=')
            }
        }
        return out.toString()
    }

    private fun decode(text: String, alphabet: String): ByteArray? {
        val reverse = IntArray(128) { -1 }
        for (index in alphabet.indices) reverse[alphabet[index].code] = index
        var body = text
        var padding = 0
        while (body.endsWith("=")) {
            body = body.substring(0, body.length - 1)
            padding++
        }
        if (padding > 2) return null
        val groups = ArrayList<Int>(body.length)
        for (ch in body) {
            if (ch.code >= 128) return null
            val v = reverse[ch.code]
            if (v < 0) return null
            groups.add(v)
        }
        // A remainder of one 6-bit group encodes no whole byte, so it is malformed.
        val rem = groups.size % 4
        if (rem == 1) return null
        val full = groups.size / 4
        val extra = if (rem == 2) 1 else if (rem == 3) 2 else 0
        val out = ByteArray(full * 3 + extra)
        var o = 0
        for (g in 0 until full) {
            val n = (groups[g * 4] shl 18) or (groups[g * 4 + 1] shl 12) or
                (groups[g * 4 + 2] shl 6) or groups[g * 4 + 3]
            out[o++] = ((n shr 16) and 0xFF).toByte()
            out[o++] = ((n shr 8) and 0xFF).toByte()
            out[o++] = (n and 0xFF).toByte()
        }
        if (extra > 0) {
            val base = full * 4
            val n = (groups[base] shl 18) or (groups[base + 1] shl 12) or
                (if (extra == 2) groups[base + 2] shl 6 else 0)
            out[o++] = ((n shr 16) and 0xFF).toByte()
            if (extra == 2) out[o++] = ((n shr 8) and 0xFF).toByte()
        }
        return out
    }
}
