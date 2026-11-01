package app.udb.android

/**
 * The seam between the pairing state machine and the SPAKE2+ cipher suite.
 *
 * SPAKE2+ over P-256 with the UDB ciphersuite is not implemented here, and must
 * never be: there is no vetted JVM/Android implementation of RFC 9383 SPAKE2+,
 * and hand-written PAKE maths is exactly the kind of code that quietly breaks a
 * protocol. The maths live in the Rust `udb-pair` crate, shipped to this app as
 * `libudb_ffi.so` and reached through [FfiSpake2Provider].
 *
 * Roles are exactly the Rust ones: the device that scanned the QR code is the
 * claimant/prover, the device that showed it is the verifier.
 */
interface Spake2Provider {
    /** Suite identifier advertised in the pairing metadata. */
    val suiteName: String

    fun startClaimant(
        password: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): ClaimantRun

    fun startVerifier(
        password: ByteArray,
        shareP: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): VerifierRun

    /** Eagerly drop a run's key material. */
    fun release(keys: PairingKeys)
}

/** Claimant after message 6: holds `shareP`; `finish` consumes the run. */
interface ClaimantRun {
    val shareP: ByteArray
    fun finish(shareV: ByteArray, confirmV: ByteArray): ClaimantDone
}

/** Verifier after message 7: holds `shareV` and `confirmV`. */
interface VerifierRun {
    val shareV: ByteArray
    val confirmV: ByteArray
    fun finish(confirmP: ByteArray): PairingKeys
}

class ClaimantDone(val keys: PairingKeys, val confirmP: ByteArray)

/**
 * The result of a mutually confirmed run. `K_shared` itself never crosses into
 * Kotlin: [derive] and [consentHash] are answered by the provider, which is the
 * only party that can see the key.
 */
interface PairingKeys {
    /** Domain-separated HKDF expansion of `K_shared` for a named label. */
    fun derive(label: String, length: Int): ByteArray

    /** Public, non-reversible label for the audit row. */
    val auditFingerprint: String

    /**
     * `SHA-256(context || K_shared)` - the `th` value the identity-binding blob
     * is built from (see `PairEngine.consentHash` in crates/udb-net/src/pair.rs).
     */
    fun consentHash(context: ByteArray): ByteArray
}

/** Any cryptographic refusal from the provider. The reason is deliberately coarse. */
class Spake2Failure(message: String) : Exception(message)

/**
 * The provider's crypto is not reachable in this build. Distinct from
 * [Spake2Failure]: a pairing must not proceed at all, and the operator has to be
 * able to tell "this device cannot pair yet" from "the peer failed the PAKE".
 */
class Spake2Unavailable(message: String) : Exception(message)

/**
 * [Spake2Provider] backed by the prebuilt Rust library.
 *
 * `app.udb.android.UdbPairNative` is the JNI declaration side (the Rust symbol is
 * fixed to `Java_app_udb_android_UdbPairNative_nativeDispatch`), and it may be
 * delivered independently of this file, so it is resolved reflectively at run
 * time: this class compiles and the app runs whether or not that declaration has
 * landed, and pairing reports [Spake2Unavailable] instead of pretending.
 */
class FfiSpake2Provider private constructor(
    private val dispatch: (op: String, request: String) -> String,
) : Spake2Provider {

    override val suiteName: String = SUITE_NAME

    private fun call(op: String, request: Protocol.JsonValue.Obj): Protocol.JsonValue.Obj {
        val reply = try {
            dispatch(op, Protocol.writeJson(request))
        } catch (e: Spake2Unavailable) {
            throw e
        } catch (e: Throwable) {
            // Includes UnsatisfiedLinkError: a stale or mismatched .so is a build
            // gap, not a peer failure, and must not be reported as one.
            throw Spake2Unavailable("pairing library call '$op' did not complete")
        }
        val value = try {
            Protocol.parseJson(reply)
        } catch (e: Exception) {
            throw Spake2Unavailable("pairing library returned an unreadable reply")
        }
        if (value !is Protocol.JsonValue.Obj) {
            throw Spake2Unavailable("pairing library reply was not an object")
        }
        val ok = (value.members["ok"] as? Protocol.JsonValue.Bool)?.value ?: false
        if (!ok) {
            val error = value.members["error"] as? Protocol.JsonValue.Obj
            val code = (error?.members?.get("code") as? Protocol.JsonValue.Str)?.value ?: "unknown"
            when (code) {
                // The library is present but does not know this operation: a build
                // capability gap, not a peer failure. Never downgrade it to auth_failure.
                "unsupported_op" -> throw Spake2Unavailable("pairing library does not support operation '$op'")
                "internal" -> throw Spake2Unavailable("pairing library internal failure")
                else -> throw Spake2Failure("pairing refused: $code")
            }
        }
        return (value.members["data"] as? Protocol.JsonValue.Obj)
            ?: throw Spake2Unavailable("pairing library reply had no data")
    }

    private fun obj(vararg fields: Pair<String, Protocol.JsonValue>) =
        Protocol.JsonValue.Obj(mapOf(*fields))

    private fun num(v: Long) = Protocol.JsonValue.of(v)
    private fun str(v: String) = Protocol.JsonValue.Str(v)
    private fun bytes(v: ByteArray) = str(B64.encodeStd(v))

    private fun Protocol.JsonValue.Obj.handle(): Long =
        (members["handle"] as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
            ?: throw Spake2Unavailable("pairing library reply had no handle")

    private fun Protocol.JsonValue.Obj.bytesField(key: String): ByteArray {
        val text = (members[key] as? Protocol.JsonValue.Str)?.value
            ?: throw Spake2Unavailable("pairing library reply lacked '$key'")
        return B64.decodeStd(text) ?: throw Spake2Unavailable("pairing library sent bad base64")
    }

    private fun Protocol.JsonValue.Obj.strField(key: String): String =
        (members[key] as? Protocol.JsonValue.Str)?.value
            ?: throw Spake2Unavailable("pairing library reply lacked '$key'")

    override fun startClaimant(
        password: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): ClaimantRun {
        val data = call(
            OP_START_CLAIMANT,
            obj(
                "password" to bytes(password),
                "context" to bytes(context),
                "id_claimant" to bytes(idClaimant),
                "id_verifier" to bytes(idVerifier),
            ),
        )
        val handle = data.handle()
        return FfiClaimantRun(handle, data.bytesField("share_p"))
    }

    override fun startVerifier(
        password: ByteArray,
        shareP: ByteArray,
        context: ByteArray,
        idClaimant: ByteArray,
        idVerifier: ByteArray,
    ): VerifierRun {
        val data = call(
            OP_START_VERIFIER,
            obj(
                "password" to bytes(password),
                "share_p" to bytes(shareP),
                "context" to bytes(context),
                "id_claimant" to bytes(idClaimant),
                "id_verifier" to bytes(idVerifier),
            ),
        )
        val handle = data.handle()
        return FfiVerifierRun(handle, data.bytesField("share_v"), data.bytesField("confirm_v"))
    }

    override fun release(keys: PairingKeys) {
        if (keys is FfiPairingKeys) call(OP_RELEASE, obj("handle" to num(keys.handle)))
    }

    private inner class FfiClaimantRun(private val handle: Long, override val shareP: ByteArray) : ClaimantRun {
        override fun finish(shareV: ByteArray, confirmV: ByteArray): ClaimantDone {
            val data = call(
                OP_FINISH_CLAIMANT,
                obj(
                    "handle" to num(handle),
                    "share_v" to bytes(shareV),
                    "confirm_v" to bytes(confirmV),
                ),
            )
            return ClaimantDone(
                FfiPairingKeys(data.handle(), data.strField("audit")),
                data.bytesField("confirm_p"),
            )
        }
    }

    private inner class FfiVerifierRun(
        private val handle: Long,
        override val shareV: ByteArray,
        override val confirmV: ByteArray,
    ) : VerifierRun {
        override fun finish(confirmP: ByteArray): PairingKeys {
            val data = call(OP_FINISH_VERIFIER, obj("handle" to num(handle), "confirm_p" to bytes(confirmP)))
            return FfiPairingKeys(data.handle(), data.strField("audit"))
        }
    }

    private inner class FfiPairingKeys(val handle: Long, override val auditFingerprint: String) : PairingKeys {
        override fun derive(label: String, length: Int): ByteArray {
            val data = call(OP_DERIVE, obj("handle" to num(handle), "label" to str(label), "len" to num(length.toLong())))
            return data.bytesField("key")
        }

        override fun consentHash(context: ByteArray): ByteArray {
            val data = call(OP_CONSENT_HASH, obj("handle" to num(handle), "context" to bytes(context)))
            return data.bytesField("hash")
        }
    }

    companion object {
        const val SUITE_NAME = "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256"

        const val OP_START_CLAIMANT = "udb_pair_start_claimant"
        const val OP_FINISH_CLAIMANT = "udb_pair_finish_claimant"
        const val OP_START_VERIFIER = "udb_pair_start_verifier"
        const val OP_FINISH_VERIFIER = "udb_pair_finish_verifier"
        const val OP_DERIVE = "udb_pair_derive"
        const val OP_FINGERPRINT = "udb_pair_fingerprint"
        const val OP_RELEASE = "udb_pair_release"
        const val OP_SMOKE = "udb_pair_smoke"

        /**
         * NOT PRESENT in the shipped `libudb_ffi.so` (verified by reading both
         * crates/udb-ffi/src/lib.rs and the exported strings of the prebuilt
         * binaries): there is no operation that answers
         * `SHA-256(context || K_shared)` without releasing `K_shared`, and the
         * identity-binding blob needs exactly that value. This is the one honest
         * gap in Android pairing: `PairingEngine` reaches it after key
         * confirmation and reports [Spake2Unavailable] rather than substituting a
         * different binding. Supplying it means adding one op to udb-ffi
         * (`sha256(ctx || K_shared)` over a finished handle) and rebuilding the
         * `.so`; nothing in Kotlin changes.
         */
        const val OP_CONSENT_HASH = "udb_pair_consent_hash"

        /** True when the Rust pairing library is reachable from this process. */
        fun isAvailable(): Boolean = resolve() != null

        /**
         * Why the library is not reachable, in one sentence the UI can show.
         * Null when it is reachable.
         */
        fun unavailableReason(): String? {
            if (resolve() != null) return null
            return if (libraryLoaded) {
                "libudb_ffi.so loaded but did not answer its self-test, so pairing is disabled"
            } else {
                "libudb_ffi.so is not loadable on this device, so pairing is disabled"
            }
        }

        @Volatile
        private var cached: Spake2Provider? = null

        /** The FFI provider, or null when pairing crypto is unreachable here. */
        fun createOrNull(): Spake2Provider? {
            cached?.let { return it }
            val resolved = resolve() ?: return null
            return FfiSpake2Provider(resolved).also { cached = it }
        }

        fun create(): Spake2Provider = createOrNull()
            ?: throw Spake2Unavailable(unavailableReason() ?: "pairing library unavailable")

        private var libraryLoaded = false

        @Synchronized
        private fun resolve(): ((String, String) -> String)? {
            if (!libraryLoaded) {
                libraryLoaded = try {
                    System.loadLibrary("udb_ffi")
                    true
                } catch (e: UnsatisfiedLinkError) {
                    false
                } catch (e: SecurityException) {
                    false
                }
            }
            if (!libraryLoaded) return null
            // Call the bridge directly. Reflection was tried first and cannot
            // work: `nativeDispatch` is a private external member, so
            // `getMethod` never finds it and pairing looked unavailable even
            // though the library had loaded fine.
            return try {
                val call: (String, String) -> String = { op, request ->
                    UdbPairNative.dispatch(op, request)
                }
                // Prove the library answers before trusting it: an unsupported
                // operation here means the .so and this wrapper disagree.
                call(OP_SMOKE, "{}")
                call
            } catch (e: Exception) {
                null
            }
        }
    }
}
