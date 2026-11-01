package app.udb.android

import java.io.File

/**
 * Kotlin half of the SPAKE2+ (RFC 9383) pairing boundary. The crypto is Rust -
 * the same `crates/udb-pair` the Windows desktop links - compiled into
 * `libudb_ffi.so` and reached through one JNI symbol.
 *
 * Why JNI at all: there is no vetted SPAKE2+ implementation for the JVM, so
 * Android must not re-implement the pairing. One native call, one JSON contract,
 * audited once on each side.
 *
 * The contract, mirrored in `crates/udb-ffi/src/lib.rs` and asserted by both
 * `crates/udb-ffi/tests/ffi_contract.rs` and `NativePairTest`:
 * - the native call returns exactly one JSON object, either
 *   `{"ok":true,"data":{...}}` or `{"ok":false,"error":{"code":"..."}}`.
 * - Byte strings (the QR secret, shares, confirmations, keys) cross as standard
 *   base64; handles are unsigned 64-bit; every error is a coarse code and never a
 *   message, because this string is the only thing that could reach logcat.
 * - The library owns its memory, so there is no pointer, length or `free` for the
 *   caller to get wrong and nothing here needs a `try/finally`.
 *
 * Hand-rolled JSON and base64, deliberately: `org.json` is in `android.jar`, but
 * its unit-test stubs throw `Stub!`, and `java.util.Base64` needs API 26 while
 * this app is minSdk 24. These helpers have no platform dependency, so the same
 * code path runs in a plain JVM test against a host build of the same crate.
 */
object UdbPairNative {

    /** Must match `udb_ffi::ABI_VERSION`; checked by [selfTest]. */
    const val ABI_VERSION: Int = 1

    private const val LIBRARY_NAME = "udb_ffi"
    private const val ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    const val OP_START_CLAIMANT = "udb_pair_start_claimant"
    const val OP_FINISH_CLAIMANT = "udb_pair_finish_claimant"
    const val OP_START_VERIFIER = "udb_pair_start_verifier"
    const val OP_FINISH_VERIFIER = "udb_pair_finish_verifier"
    const val OP_DERIVE = "udb_pair_derive"
    const val OP_FINGERPRINT = "udb_pair_fingerprint"
    const val OP_RELEASE = "udb_pair_release"
    const val OP_SMOKE = "udb_pair_smoke"
    const val OP_VECTOR_SELFTEST = "udb_pair_vector_selftest"

    /** The single JNI symbol this class resolves; `nativeDispatch` in Rust. */
    private external fun nativeDispatch(op: String, requestJson: String): String

    @Volatile
    private var loaded = false

    /**
     * A native failure, identified only by its coarse code. The library hands us
     * nothing more, on purpose, so there is nothing more to accidentally log.
     */
    class PairingNativeError(val code: String) : Exception("pairing failed ($code)")

    /** Message 1 from the claimant (QR scanner) side. */
    data class ClaimantStart(val handle: Long, val shareP: ByteArray)

    /** The claimant accepted the verifier's proof; `confirmP` still owes it. */
    data class ClaimantFinish(val handle: Long, val confirmP: ByteArray, val audit: String)

    /** Message 2 plus the verifier's confirmation, from the QR-showing side. */
    data class VerifierStart(val handle: Long, val shareV: ByteArray, val confirmV: ByteArray)

    data class VerifierFinish(val handle: Long, val audit: String)

    /** `udb_pair_smoke`: does this exact library complete a run and reject a fake? */
    data class SelfTest(
        val abi: Int,
        val suite: String,
        val passed: Boolean,
        val keysAgree: Boolean,
        val wrongSecretRejected: Boolean,
    )

    /** `udb_pair_vector_selftest`: RFC 9383 Appendix C.1, value by value. */
    data class VectorSelfTest(
        val passed: Boolean,
        val suite: String,
        val steps: Map<String, Boolean>,
        val computed: Map<String, String>,
    )

    private fun ensureLoaded() {
        if (loaded) return
        try {
            System.loadLibrary(LIBRARY_NAME)
        } catch (linkFailure: UnsatisfiedLinkError) {
            // A plain JVM has no Android `.so` to find. Try a host build of the
            // same crate, which exports the same JNI symbol; that is how
            // NativePairTest exercises this exact code path.
            if (!loadAny(hostLibraryCandidates())) throw linkFailure
        }
        loaded = true
    }

    /** Loads the first candidate this JVM can actually map. */
    private fun loadAny(candidates: List<File>): Boolean {
        for (f in candidates) {
            try {
                System.load(f.absolutePath)
                return true
            } catch (_: Throwable) {
                // Wrong bitness or wrong platform for this JVM; try the next one.
            }
        }
        return false
    }

    /** Host cdylibs written beside the Android `.so`s by `build-native.sh`. */
    private fun hostLibraryCandidates(): List<File> {
        val explicit = System.getProperty("udb.ffi.lib") ?: System.getenv("UDB_FFI_LIB")
        if (explicit != null) return listOf(File(explicit))
        // Gradle runs unit tests with the module directory as the working
        // directory, so the host build sits just inside it, under build/.
        return listOf(File("build/native-host"), File("app/build/native-host"))
            .flatMap { dir -> dir.listFiles()?.toList() ?: emptyList() }
            .filter { it.isFile && it.name.contains("udb_ffi") }
    }

    /**
     * Raw call. Internal so a test can assert on reply strings themselves; throws
     * [PairingNativeError] carrying only the coarse code.
     */
    internal fun dispatch(op: String, requestJson: String): String {
        ensureLoaded()
        val reply = nativeDispatch(op, requestJson) ?: throw PairingNativeError("no_reply")
        // An unparseable reply means a broken library, not a failed pairing.
        Json.parse(reply) ?: throw PairingNativeError("bad_reply")
        return reply
    }

    private fun call(op: String, request: String): Map<String, Any?> {
        val reply = Json.parse(dispatch(op, request)) as? Map<*, *>
            ?: throw PairingNativeError("bad_reply")
        val data = reply["data"]
        if (reply["ok"] != "true" || data !is Map<*, *>) {
            val code = (reply["error"] as? Map<*, *>)?.get("code") as? String
            throw PairingNativeError(code ?: "unknown")
        }
        @Suppress("UNCHECKED_CAST")
        return data as Map<String, Any?>
    }

    /**
     * Begin the claimant (QR scanner) half of a run. [password] is the secret in
     * the QR code: it goes into the library and never comes back out.
     */
    fun startClaimant(
        password: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): ClaimantStart {
        val d = call(
            OP_START_CLAIMANT,
            Json.encode(
                "password" to b64(password),
                "context" to b64(context),
                "id_claimant" to b64(idClaimant),
                "id_verifier" to b64(idVerifier),
            ),
        )
        return ClaimantStart(handle(d), bytes(d, "share_p"))
    }

    /** Check the verifier's proof; success authenticates the peer on this side. */
    fun finishClaimant(handle: Long, shareV: ByteArray, confirmV: ByteArray): ClaimantFinish {
        val d = call(
            OP_FINISH_CLAIMANT,
            Json.encode(
                "handle" to handle,
                "share_v" to b64(shareV),
                "confirm_v" to b64(confirmV),
            ),
        )
        return ClaimantFinish(handle(d), bytes(d, "confirm_p"), string(d, "audit"))
    }

    /** Answer a claimant's message 1 using the local QR secret. */
    fun startVerifier(
        password: ByteArray,
        shareP: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): VerifierStart {
        val d = call(
            OP_START_VERIFIER,
            Json.encode(
                "password" to b64(password),
                "share_p" to b64(shareP),
                "context" to b64(context),
                "id_claimant" to b64(idClaimant),
                "id_verifier" to b64(idVerifier),
            ),
        )
        return VerifierStart(handle(d), bytes(d, "share_v"), bytes(d, "confirm_v"))
    }

    /** Complete the run on the verifier side. */
    fun finishVerifier(handle: Long, confirmP: ByteArray): VerifierFinish {
        val d = call(
            OP_FINISH_VERIFIER,
            Json.encode("handle" to handle, "confirm_p" to b64(confirmP)),
        )
        return VerifierFinish(handle(d), string(d, "audit"))
    }

    /**
     * HKDF expansion of `K_shared` for a domain-separated label. The session key
     * itself never leaves the library.
     */
    fun derive(handle: Long, label: String, len: Int): ByteArray {
        val d = call(
            OP_DERIVE,
            Json.encode("handle" to handle, "label" to label, "len" to len.toLong()),
        )
        return bytes(d, "key")
    }

    /** Public, non-reversible label for the pairing audit row. */
    fun fingerprint(handle: Long): String =
        string(call(OP_FINGERPRINT, Json.encode("handle" to handle)), "audit")

    /** Drop a run's state, and its key material, eagerly. */
    fun release(handle: Long): Boolean =
        call(OP_RELEASE, Json.encode("handle" to handle))["released"] == "true"

    /** Functional check of the library that actually got loaded. */
    fun selfTest(): SelfTest {
        val d = call(OP_SMOKE, Json.encode())
        return SelfTest(
            abi = d["abi"]?.toString()?.toIntOrNull() ?: 0,
            suite = string(d, "suite"),
            passed = d["passed"] == "true",
            keysAgree = d["keys_agree"] == "true",
            wrongSecretRejected = d["wrong_secret_rejected"] == "true",
        )
    }

    /** RFC 9383 known-answer run inside this library. */
    fun vectorSelfTest(): VectorSelfTest {
        val d = call(OP_VECTOR_SELFTEST, Json.encode())
        fun flat(key: String): Map<String, String> =
            (d[key] as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value.toString() }
                ?: emptyMap()
        return VectorSelfTest(
            passed = d["passed"] == "true",
            suite = string(d, "suite"),
            steps = flat("steps").mapValues { it.value == "true" },
            computed = flat("computed"),
        )
    }

    private fun handle(d: Map<String, Any?>): Long =
        d["handle"]?.toString()?.toLongOrNull() ?: throw PairingNativeError("bad_reply")

    private fun string(d: Map<String, Any?>, key: String): String =
        d[key] as? String ?: throw PairingNativeError("bad_reply")

    private fun bytes(d: Map<String, Any?>, key: String): ByteArray = b64decode(string(d, key))

    internal fun b64(data: ByteArray): String {
        val out = StringBuilder((data.size + 2) / 3 * 4)
        var i = 0
        while (i + 3 <= data.size) {
            val v = ((data[i].toInt() and 0xff) shl 16) or
                ((data[i + 1].toInt() and 0xff) shl 8) or
                (data[i + 2].toInt() and 0xff)
            out.append(ALPHABET[(v ushr 18) and 63]).append(ALPHABET[(v ushr 12) and 63])
                .append(ALPHABET[(v ushr 6) and 63]).append(ALPHABET[v and 63])
            i += 3
        }
        when (data.size - i) {
            1 -> {
                val v = (data[i].toInt() and 0xff) shl 16
                out.append(ALPHABET[(v ushr 18) and 63]).append(ALPHABET[(v ushr 12) and 63]).append("==")
            }

            2 -> {
                val v = ((data[i].toInt() and 0xff) shl 16) or ((data[i + 1].toInt() and 0xff) shl 8)
                out.append(ALPHABET[(v ushr 18) and 63]).append(ALPHABET[(v ushr 12) and 63])
                    .append(ALPHABET[(v ushr 6) and 63]).append('=')
            }
        }
        return out.toString()
    }

    /** Strict: rejects stray characters, bad padding and non-canonical tails. */
    internal fun b64decode(text: String): ByteArray {
        val s = ArrayList<Int>(text.length)
        var pad = 0
        for (c in text) {
            when {
                c == '\n' || c == '\r' -> {}
                c == '=' -> pad++
                else -> {
                    val idx = ALPHABET.indexOf(c)
                    require(idx >= 0 && pad == 0) { "not base64" }
                    s.add(idx)
                }
            }
        }
        require(pad <= 2 && s.size % 4 != 1 && (s.size + pad) % 4 == 0) { "bad base64 length" }
        val out = ByteArray(s.size * 3 / 4)
        var o = 0
        var i = 0
        while (i + 4 <= s.size) {
            val v = (s[i] shl 18) or (s[i + 1] shl 12) or (s[i + 2] shl 6) or s[i + 3]
            out[o++] = ((v ushr 16) and 0xff).toByte()
            out[o++] = ((v ushr 8) and 0xff).toByte()
            out[o++] = (v and 0xff).toByte()
            i += 4
        }
        when (s.size - i) {
            2 -> {
                val v = (s[i] shl 18) or (s[i + 1] shl 12)
                require(v and 0xf == 0) { "non-canonical base64 tail" }
                out[o] = ((v ushr 16) and 0xff).toByte()
            }

            3 -> {
                val v = (s[i] shl 18) or (s[i + 1] shl 12) or (s[i + 2] shl 6)
                require(v and 0x3 == 0) { "non-canonical base64 tail" }
                out[o++] = ((v ushr 16) and 0xff).toByte()
                out[o] = ((v ushr 8) and 0xff).toByte()
            }
        }
        return out
    }

    // The reply/request codec is below, next to the contract it serves.
}

/**
 * Minimal JSON for this boundary only: writes flat objects of string/number
 * fields and reads the reply shape the contract uses.
 *
 * Scalars come back as their literal text (`"42"`, `"true"`) or as [String], so a
 * 64-bit handle can never silently pass through a double. Depth is capped, since
 * a reply is only as trustworthy as the parser that survives it, and anything
 * malformed parses to null rather than a half-built structure.
 */
private object Json {

    private const val MAX_DEPTH = 16

    fun encode(vararg fields: Pair<String, Any>): String {
        val out = StringBuilder(64).append('{')
        fields.forEachIndexed { index, (key, value) ->
            if (index > 0) out.append(',')
            out.append(quote(key)).append(':')
            when (value) {
                is Number, is Boolean -> out.append(value.toString())
                else -> out.append(quote(value.toString()))
            }
        }
        return out.append('}').toString()
    }

    private fun quote(text: String): String {
        val out = StringBuilder(text.length + 2).append('"')
        for (c in text) {
            when (c) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (c < ' ') {
                    out.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                } else {
                    out.append(c)
                }
            }
        }
        return out.append('"').toString()
    }

    fun parse(text: String): Any? = try {
        val at = IntArray(1)
        val root = value(text, at, 0)
        space(text, at)
        if (at[0] != text.length) null else root
    } catch (e: RuntimeException) {
        null
    }

    private fun fail(reason: String): Nothing = throw IllegalArgumentException(reason)

    private fun space(s: String, at: IntArray) {
        while (at[0] < s.length && s[at[0]].isWhitespace()) at[0]++
    }

    private fun peek(s: String, at: IntArray): Char? = if (at[0] < s.length) s[at[0]] else null

    private fun value(s: String, at: IntArray, depth: Int): Any? {
        if (depth > MAX_DEPTH) fail("nested too deeply")
        space(s, at)
        return when (peek(s, at)) {
            '{' -> obj(s, at, depth)
            '[' -> arr(s, at, depth)
            '"' -> str(s, at)
            't', 'f', 'n' -> keyword(s, at)
            else -> {
                val c = peek(s, at) ?: fail("truncated")
                if (c == '-' || c.isDigit()) number(s, at) else fail("bad value")
            }
        }
    }

    private fun obj(s: String, at: IntArray, depth: Int): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        at[0]++
        space(s, at)
        if (peek(s, at) == '}') {
            at[0]++
            return out
        }
        while (true) {
            space(s, at)
            if (peek(s, at) != '"') fail("expected a key")
            val key = str(s, at)
            space(s, at)
            if (peek(s, at) != ':') fail("expected a colon")
            at[0]++
            out[key] = value(s, at, depth + 1)
            space(s, at)
            when (peek(s, at)) {
                ',' -> at[0]++
                '}' -> {
                    at[0]++
                    return out
                }

                else -> fail("unended object")
            }
        }
    }

    private fun arr(s: String, at: IntArray, depth: Int): List<Any?> {
        val out = ArrayList<Any?>()
        at[0]++
        space(s, at)
        if (peek(s, at) == ']') {
            at[0]++
            return out
        }
        while (true) {
            out.add(value(s, at, depth + 1))
            space(s, at)
            when (peek(s, at)) {
                ',' -> at[0]++
                ']' -> {
                    at[0]++
                    return out
                }

                else -> fail("unended array")
            }
        }
    }

    private fun str(s: String, at: IntArray): String {
        at[0] = at[0] + 1
        val out = StringBuilder()
        while (at[0] < s.length) {
            val c = s[at[0]]
            at[0] = at[0] + 1
            if (c == '"') return out.toString()
            if (c != '\\') {
                out.append(c)
                continue
            }
            if (at[0] >= s.length) fail("bad escape")
            val e = s[at[0]]
            at[0] = at[0] + 1
            if (e == 'u') {
                if (at[0] + 4 > s.length) fail("bad unicode escape")
                val code = s.substring(at[0], at[0] + 4).toIntOrNull(16) ?: fail("bad unicode escape")
                at[0] = at[0] + 4
                out.append(code.toChar())
            } else {
                out.append(CESCAPE[e] ?: fail("bad escape"))
            }
        }
        fail("unended string")
    }

    private val CESCAPE = mapOf(
        '"' to '"',
        '\\' to '\\',
        '/' to '/',
        'b' to '\b',
        'f' to 12.toChar(),
        'n' to '\n',
        'r' to '\r',
        't' to '\t',
    )

    private fun keyword(s: String, at: IntArray): Any? {
        for ((literal, value) in LITERALS) {
            if (s.regionMatches(at[0], literal, 0, literal.length)) {
                at[0] += literal.length
                return value
            }
        }
        fail("bad literal")
    }

    /** Numbers keep their exact text: `toLongOrNull` on the caller's side. */
    private fun number(s: String, at: IntArray): String {
        val start = at[0]
        if (s.getOrNull(at[0]) == '-') at[0]++
        while (at[0] < s.length && (s[at[0]].isDigit() || s[at[0]] == '.' ||
                s[at[0]] == 'e' || s[at[0]] == 'E' || s[at[0]] == '+' ||
                s[at[0]] == '-')
        ) {
            at[0]++
        }
        if (at[0] == start) fail("bad number")
        return s.substring(start, at[0])
    }

    private val LITERALS = listOf("true" to "true", "false" to "false", "null" to null)
}
