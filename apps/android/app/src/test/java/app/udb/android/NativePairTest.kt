package app.udb.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.BeforeClass
import org.junit.Test
import java.nio.charset.StandardCharsets.UTF_8

/**
 * Proves the native pairing library works through the Kotlin side of the JNI
 * boundary.
 *
 * A plain JVM cannot map an Android `.so`, so [UdbPairNative] falls back to the
 * host cdylib of the same crate (produced beside the Android libraries by
 * `apps/android/build-native.sh`) and calls the identical `external fun`. That is
 * the point of this test: one source, one JSON contract, and the Kotlin wrapper is
 * exercised against a real binary rather than a fake. It is what tells you the
 * `.so` in jniLibs and the Windows library the desktop uses agree.
 *
 * The same assertions on the C ABI itself, plus the raw-pointer and free behaviour
 * Kotlin never sees, live in `crates/udb-ffi/tests/ffi_contract.rs`.
 */
class NativePairTest {

    companion object {
        /** Stands in for the secret in a pairing QR code. */
        private const val SECRET = "uDB-pair-secret-00000000-deadbeef"
        private val CONTEXT = "UDB pairing transcript bytes".toByteArray(UTF_8)
        private val ID_CLAIMANT = "claimant-identity".toByteArray(UTF_8)
        private val ID_VERIFIER = "verifier-identity".toByteArray(UTF_8)

        // RFC 9383 Appendix C.1, published values.
        private const val RFC_SHARE_P =
            "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727"
        private const val RFC_SHARE_V =
            "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048"
        private const val RFC_CONFIRM_V =
            "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68"
        private const val RFC_CONFIRM_P =
            "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527"
        private const val RFC_K_SHARED =
            "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7"

        @JvmStatic
        @BeforeClass
        fun loadNativeLibrary() {
            val reply = try {
                UdbPairNative.selfTest()
            } catch (e: Throwable) {
                throw AssertionError(
                    "no native pairing library to test; run sh apps/android/build-native.sh " +
                        "first (or set -Dudb.ffi.lib=<path to a udb-ffi cdylib>): $e",
                )
            }
            assertEquals(
                "the loaded library speaks a different FFI ABI than this wrapper",
                UdbPairNative.ABI_VERSION,
                reply.abi,
            )
        }

        private fun secret(): ByteArray = SECRET.toByteArray(UTF_8)
    }

    @Test
    fun honestRoundTripDerivesTheSameKeysOnBothSides() {
        val claimant = UdbPairNative.startClaimant(secret(), CONTEXT, ID_CLAIMANT, ID_VERIFIER)
        assertEquals("shareP is an uncompressed P-256 point", 65, claimant.shareP.size)

        val verifier = UdbPairNative.startVerifier(
            secret(),
            claimant.shareP,
            CONTEXT,
            ID_CLAIMANT,
            ID_VERIFIER,
        )
        assertEquals(65, verifier.shareV.size)
        assertEquals("confirmV is HMAC-SHA-256", 32, verifier.confirmV.size)
        assertNotEqualsHandles(claimant.handle, verifier.handle)

        val doneClaimant =
            UdbPairNative.finishClaimant(claimant.handle, verifier.shareV, verifier.confirmV)
        assertEquals(32, doneClaimant.confirmP.size)
        assertEquals(16, doneClaimant.audit.length)

        val doneVerifier = UdbPairNative.finishVerifier(verifier.handle, doneClaimant.confirmP)
        assertEquals(
            "both sides must hold the same K_shared",
            doneClaimant.audit,
            doneVerifier.audit,
        )

        val sessionC = UdbPairNative.derive(claimant.handle, "UDB/SESSION/v1", 32)
        val sessionV = UdbPairNative.derive(verifier.handle, "UDB/SESSION/v1", 32)
        assertArrayEquals(sessionC, sessionV)
        assertEquals(32, sessionC.size)
        // Domain separation is real, so two labels can never share a keystream.
        assertFalse(
            UdbPairNative.derive(claimant.handle, "UDB/OTHER/v1", 32).contentEquals(sessionC),
        )
        assertEquals(doneClaimant.audit, UdbPairNative.fingerprint(claimant.handle))

        assertTrue(UdbPairNative.release(claimant.handle))
        assertTrue(UdbPairNative.release(verifier.handle))
        assertFalse("a released handle stays released", UdbPairNative.release(claimant.handle))
    }

    private fun assertNotEqualsHandles(a: Long, b: Long) {
        if (a == b) fail("handles must be distinct: $a")
    }

    @Test
    fun wrongSecretFailsWithOneCoarseCode() {
        val claimant = UdbPairNative.startClaimant(secret(), CONTEXT, ID_CLAIMANT, ID_VERIFIER)
        val verifier = UdbPairNative.startVerifier(
            "a completely different qr secret".toByteArray(UTF_8),
            claimant.shareP,
            CONTEXT,
            ID_CLAIMANT,
            ID_VERIFIER,
        )
        try {
            UdbPairNative.finishClaimant(claimant.handle, verifier.shareV, verifier.confirmV)
            fail("a peer that does not know the secret must not complete pairing")
        } catch (expected: UdbPairNative.PairingNativeError) {
            assertEquals(
                "every crypto rejection has to look identical to the caller",
                "auth_failure",
                expected.code,
            )
            assertFalse(
                "the error must not describe the failure",
                expected.message!!.contains(SECRET) or expected.message!!.contains("qr"),
            )
        }
        UdbPairNative.release(verifier.handle)
    }

    @Test
    fun rfc9383VectorPassesThroughTheJsonBoundaryOfTheLoadedLibrary() {
        val v = UdbPairNative.vectorSelfTest()
        assertTrue("vector steps: ${v.steps}", v.passed)
        assertEquals(
            "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256",
            v.suite,
        )
        // Checked against the RFC here, not against a boolean from the library.
        assertEquals(RFC_SHARE_P, v.computed["share_p"])
        assertEquals(RFC_SHARE_V, v.computed["share_v"])
        assertEquals(RFC_CONFIRM_V, v.computed["confirm_v"])
        assertEquals(RFC_CONFIRM_P, v.computed["confirm_p"])
        assertEquals(RFC_K_SHARED, v.computed["k_shared"])
    }

    @Test
    fun noReplyEverCarriesThePairingSecret() {
        val secretB64 = UdbPairNative.b64(secret())
        val replies = ArrayList<String>()

        fun ask(op: String, request: String): String {
            val reply = UdbPairNative.dispatch(op, request)
            replies.add(reply)
            return reply
        }

        val started = ask(
            UdbPairNative.OP_START_CLAIMANT,
            "{\"password\":\"$secretB64\",\"context\":\"AA==\"," +
                "\"id_claimant\":\"AA==\",\"id_verifier\":\"AA==\"}",
        )
        // Pull shareP out of the reply text, the way a caller would via the API.
        val shareP = started.substringAfter("\"share_p\":\"").substringBefore('"')
        ask(
            UdbPairNative.OP_START_VERIFIER,
            "{\"password\":\"$secretB64\",\"share_p\":\"$shareP\",\"context\":\"AA==\"," +
                "\"id_claimant\":\"AA==\",\"id_verifier\":\"AA==\"}",
        )
        UdbPairNative.release(
            started.substringAfter("\"handle\":").substringBefore(',').toLong(),
        )
        ask(UdbPairNative.OP_SMOKE, "{}")
        ask(UdbPairNative.OP_VECTOR_SELFTEST, "{}")

        for (reply in replies) {
            assertFalse("reply leaked the secret: $reply", reply.contains(secretB64))
            assertFalse("reply leaked the secret: $reply", reply.contains(SECRET))
            assertTrue("reply must be one envelope: $reply", reply.startsWith("{\"ok\":"))
        }
    }

    @Test
    fun badRequestsComeBackAsEnvelopesNotCrashes() {
        val unknown = UdbPairNative.dispatch("udb_pair_nope", "{}")
        assertTrue(unknown, unknown.contains("\"unsupported_op\""))
        val malformed = UdbPairNative.dispatch(UdbPairNative.OP_SMOKE, "this is not json")
        assertTrue(malformed, malformed.contains("\"bad_request\""))
        val missing = UdbPairNative.dispatch(UdbPairNative.OP_START_CLAIMANT, "{}")
        assertTrue(missing, missing.contains("\"bad_request\""))
        // `dispatch` is the raw envelope boundary: a malformed handle is refused
        // with an error envelope, not accepted, and never thrown across JNI. The
        // typed wrappers above it turn that envelope into PairingNativeError.
        val badHandle = UdbPairNative.dispatch(UdbPairNative.OP_RELEASE, "{\"handle\":\"x\"}")
        assertTrue("non-numeric handle must not be accepted: $badHandle", badHandle.contains("\"bad_request\""))
        assertFalse("a refused call must not report success: $badHandle", badHandle.contains("\"ok\":true"))
    }

    @Test
    fun selfTestReportsTheSuiteAndRejectsAForgedPeer() {
        val s = UdbPairNative.selfTest()
        assertTrue(s.passed)
        assertTrue(s.keysAgree)
        assertTrue(s.wrongSecretRejected)
        assertEquals("SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256", s.suite)
    }

    @Test
    fun base64ShimMatchesTheContractOnBothSides() {
        // Round-trips that the Rust decoder must also accept, including every
        // 1- and 2-byte tail case where padding and canonical tails are easy to
        // get wrong.
        for (size in 0..40) {
            val data = ByteArray(size) { (it * 7 + size).toByte() }
            val text = UdbPairNative.b64(data)
            assertArrayEquals("size $size", data, UdbPairNative.b64decode(text))
        }
        assertEquals("", UdbPairNative.b64(ByteArray(0)))
        assertEquals("AA==", UdbPairNative.b64(byteArrayOf(0)))
        assertEquals("AAA=", UdbPairNative.b64(byteArrayOf(0, 0)))
        // Strictness, because a lenient decoder turns a corrupt share into a
        // silently wrong one.
        for (bad in listOf("A", "QQ!==", "!!!!", "AB=")) {
            try {
                UdbPairNative.b64decode(bad)
                fail("accepted invalid base64: $bad")
            } catch (expected: IllegalArgumentException) {
                // expected
            }
        }
    }
}
