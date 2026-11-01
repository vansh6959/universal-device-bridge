package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/** QR payload validation and generation. */
class PairQrTest {

    private val deviceId = "ab".repeat(32)
    private val pin = "0f".repeat(32)
    private val now = 1_700_000_000L

    private fun validText(): String = PairQr.generate(
        sid = B64.encodeUrlNoPad(ByteArray(16) { 1 }),
        secret = ByteArray(32) { 2 },
        host = "192.168.29.172",
        port = 53120,
        deviceId = deviceId,
        pinSha256 = pin,
        name = "Study Desk",
        platform = "windows",
        expiresAt = now + 120,
    )

    @Test
    fun generatedCodeRoundTrips() {
        val text = validText()
        assertTrue(text.startsWith("udb:1:"))
        val offer = PairQr.parse(text, now)
        assertEquals("192.168.29.172", offer.host)
        assertEquals(53120, offer.port)
        assertEquals(deviceId, offer.deviceId)
        assertEquals(pin, offer.pinSha256)
        assertEquals("Study Desk", offer.name)
        assertEquals("windows", offer.platform)
        assertEquals(32, offer.secret.size)
        assertEquals(now + 120, offer.expiresAt)
        assertFalse(offer.isExpiredAt(now))
    }

    @Test
    fun fieldOrderMatchesTheProtocolExample() {
        val body = validText().removePrefix("udb:1:")
        val keys = body.split("&").map { it.substringBefore('=') }
        assertEquals(listOf("sid", "s", "a", "id", "pin", "n", "p", "e"), keys)
    }

    private fun withField(key: String, value: String): String {
        val body = validText().removePrefix("udb:1:")
        return "udb:1:" + body.split("&").joinToString("&") { if (it.startsWith("$key=")) "$key=$value" else it }
    }

    private fun withoutField(text: String, key: String): String {
        val body = text.removePrefix("udb:1:")
        return "udb:1:" + body.split("&").filterNot { it.startsWith("$key=") }.joinToString("&")
    }

    @Test
    fun rejectsMissingFields() {
        for (key in listOf("sid", "s", "a", "id", "pin", "e")) {
            try {
                PairQr.parse(withoutField(validText(), key), now)
                fail("a code without '$key' must be rejected")
            } catch (e: PairQr.Invalid) {
                assertEquals(key, e.field)
            }
        }
    }

    @Test
    fun rejectsWrongVersion() {
        try {
            PairQr.parse(validText().replaceFirst("udb:1:", "udb:2:"), now)
            fail("an unknown pairing version must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("v", e.field)
        }
    }

    @Test
    fun rejectsNonHexDeviceIdAndPin() {
        try {
            PairQr.parse(validText().replace(deviceId, "zz".repeat(32)), now)
            fail("a non-hex device id must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("id", e.field)
        }
        try {
            PairQr.parse(validText().replace(pin, pin.uppercase()), now)
            fail("an uppercase pin must be rejected: Rust emits lowercase hex")
        } catch (e: PairQr.Invalid) {
            assertEquals("pin", e.field)
        }
        try {
            PairQr.parse(validText().replace(deviceId, "ab".repeat(31)), now)
            fail("a short device id must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("id", e.field)
        }
    }

    @Test
    fun rejectsBadSecretAndSidLengths() {
        val replaced = fun(key: String, value: String): String {
            val body = validText().removePrefix("udb:1:")
            return "udb:1:" + body.split("&").joinToString("&") { if (it.startsWith("$key=")) "$key=$value" else it }
        }
        try {
            PairQr.parse(replaced("s", B64.encodeUrlNoPad(ByteArray(31))), now)
            fail("a 31-byte pairing secret must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("s", e.field)
        }
        try {
            PairQr.parse(replaced("sid", B64.encodeUrlNoPad(ByteArray(15))), now)
            fail("a 15-byte sid must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("sid", e.field)
        }
    }

    @Test
    fun rejectsOutOfRangePortAndNonIpv4Host() {
        val badPort = validText().replace(":53120", ":70000")
        try {
            PairQr.parse(badPort, now)
            fail("port 70000 must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("a", e.field)
        }
        val badHost = validText().replace("192.168.29.172", "fe80::1")
        try {
            PairQr.parse(badHost, now)
            fail("an IPv6 endpoint must be rejected by the ip:port parser")
        } catch (e: PairQr.Invalid) {
            assertEquals("a", e.field)
        }
    }

    @Test
    fun rejectsExpiredAndImplausiblyFarFutureOffers() {
        val expired = withField("e", (now - 1).toString())
        try {
            PairQr.parse(expired, now)
            fail("an expired code must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("e", e.field)
        }
        val far = withField("e", (now + 10_000_000).toString())
        try {
            PairQr.parse(far, now)
            fail("a two-week offer is not a live pairing code")
        } catch (e: PairQr.Invalid) {
            assertEquals("e", e.field)
        }
    }

    @Test
    fun rejectsUnknownAndDuplicateFields() {
        val unknown = validText() + "&x=1"
        try {
            PairQr.parse(unknown, now)
            fail("an unknown field must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("x", e.field)
        }
        val duplicate = validText() + "&sid=AAAA"
        try {
            PairQr.parse(duplicate, now)
            fail("a duplicated field must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("sid", e.field)
        }
    }

    @Test
    fun rejectsBadPlatformAndNonQrText() {
        val text = withField("p", "symbian")
        try {
            PairQr.parse(text, now)
            fail("an unknown platform must be rejected")
        } catch (e: PairQr.Invalid) {
            assertEquals("p", e.field)
        }
        try {
            PairQr.parse("https://example.com", now)
            fail("a URL is not a pairing code")
        } catch (e: PairQr.Invalid) {
            assertEquals("prefix", e.field)
        }
    }

    @Test
    fun percentEncodingIsRfc3986NotFormEncoding() {
        assertEquals("Study%20Desk", PairQr.percentEncode("Study Desk"))
        assertEquals("a~b-c.d_e", PairQr.percentEncode("a~b-c.d_e"))
        assertEquals("Study Desk", PairQr.percentDecode("Study%20Desk"))
        assertEquals("Ära", PairQr.percentDecode("%C3%84ra"))
        assertNull(PairQr.percentDecode("%ZZ"))
        // '+' means a space only in form encoding; in a percent-encoded field it is
        // not legal, and accepting it would silently rewrite device names.
        assertNull(PairQr.percentDecode("+"))
        val offer = PairQr.parse(validText(), now)
        assertEquals("Study Desk", offer.name)
    }

    @Test
    fun generateRefusesMalformedInputs() {
        try {
            PairQr.generate("sid", ByteArray(16), "192.168.1.1", 53120, deviceId, pin, null, null, now + 60)
            fail("a short secret must not be publishable")
        } catch (e: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun toStringNeverLeaksTheSecret() {
        val offer = PairQr.parse(validText(), now)
        assertFalse(offer.toString().contains(B64.encodeUrlNoPad(ByteArray(32) { 2 })))
        assertTrue(offer.toString().contains("redacted"))
    }
}

/** Base64 parity with the Rust engine's two alphabets. */
class B64Test {
    @Test
    fun standardAndUrlAlphabetsMatchRust() {
        val bytes = ByteArray(256) { it.toInt().toByte() }
        // The JDK codec is the oracle: same alphabet, same padding rules as the Rust
        // `base64::STANDARD` the FFI and the wire use.
        assertEquals(java.util.Base64.getEncoder().encodeToString(bytes), B64.encodeStd(bytes))
        assertEquals(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), B64.encodeUrlNoPad(bytes))
        assertArrayEqualsSafe(bytes, B64.decodeStd(B64.encodeStd(bytes)))
        assertTrue(B64.encodeUrlNoPad(byteArrayOf(-1, -2)).let { !it.contains('=') && !it.contains('+') && !it.contains('/') })
        assertArrayEqualsSafe(byteArrayOf(-1, -2), B64.decodeUrlNoPad(B64.encodeUrlNoPad(byteArrayOf(-1, -2))))
    }

    @Test
    fun decodeRejectsForeignAlphabetAndPaddingTricks() {
        assertNull(B64.decodeUrlNoPad("ab+cd/ef"))
        assertNull(B64.decodeStd("ab-cd_ef"))
        assertNull(B64.decodeStd("a"))
        assertNull(B64.decodeStd("===="))
    }

    private fun assertArrayEqualsSafe(expected: ByteArray, actual: ByteArray?) {
        assertNotNull(actual)
        assertTrue(expected.contentEquals(actual!!))
    }
}

/** Discovery validation, dedupe, disappearance and expiry. No Android types needed. */
class DiscoveryRosterTest {

    private fun attrs(id: String, name: String = "Desktop", platform: String = "windows", caps: String = "files,clipboard") =
        mapOf(
            "v" to "1".toByteArray(),
            "id" to id.toByteArray(),
            "name" to name.toByteArray(),
            "platform" to platform.toByteArray(),
            "caps" to caps.toByteArray(),
            "port" to "53120".toByteArray(),
        )

    private fun record(id: String, host: String, address: String, port: Int, seen: Long = 0): ServiceRecord? =
        parseService("UDB-Test", host, listOf(address), port, attrs(id), seen)

    @Test
    fun advertisementIsParsedOnlyWhenEveryFieldIsValid() {
        assertNotNull(record("ab".repeat(32), "a.local.", "192.168.1.5", 53120))
        assertNull("a non-hex device id is dropped", record("zz".repeat(32), "a.local.", "192.168.1.5", 53120))
        assertNull("an unknown platform is dropped", record("ab".repeat(32), "a.local.", "192.168.1.5", 53120, 0)
            ?.let { parseService("i", "h", listOf("1.2.3.4"), 53120, attrs("ab".repeat(32), platform = "symbian"), 0) })
        assertNull("port 0 from the SRV record is dropped", record("ab".repeat(32), "a.local.", "192.168.1.5", 0))
        assertNull("a missing version is dropped", parseService("i", "h", listOf("1.2.3.4"), 53120, mapOf("id" to "ab".repeat(32).toByteArray()), 0))
    }

    @Test
    fun portComesFromTheServiceRecordNotTxt() {
        // TXT says 53120; the SRV record says 60000. The parsed record must use 60000.
        val parsed = parseService("i", "h", listOf("192.168.1.9"), 60000, attrs("ab".repeat(32)), 0)!!
        assertEquals(60000, parsed.port)
    }

    @Test
    fun namesAreTruncatedNotRejected() {
        val long = "x".repeat(200)
        val parsed = parseService("i", "h", listOf("1.2.3.4"), 53120, attrs("ab".repeat(32), name = long), 0)!!
        assertEquals(64, parsed.name.length)
    }

    @Test
    fun duplicatesRefreshAndAddressChangesReplace() {
        val roster = DiscoveryRoster()
        val first = record("ab".repeat(32), "a.local.", "192.168.1.5", 53120, seen = 100)!!
        assertTrue(roster.apply(first) is DiscoveryEvent.Seen)
        assertNull("a duplicate advertisement must not re-fire an event", roster.apply(first.copy(seenAtMillis = 500)))
        assertEquals(1, roster.size)
        val moved = record("ab".repeat(32), "a.local.", "10.0.0.4", 53120, seen = 600)!!
        assertTrue("an address change is reported once", roster.apply(moved) is DiscoveryEvent.Seen)
        assertEquals(1, roster.size)
        assertEquals(listOf("10.0.0.4"), roster.get("ab".repeat(32))!!.addresses)
    }

    @Test
    fun staleEntriesAreDroppedAndReported() {
        val roster = DiscoveryRoster()
        roster.apply(record("ab".repeat(32), "a.local.", "192.168.1.11", 53120, seen = 0)!!)
        val lost = roster.prune(STALE_AFTER_MS, nowMillis = STALE_AFTER_MS + 5_000)
        assertEquals(listOf("ab".repeat(32)), lost)
        assertTrue(roster.isEmpty)
    }

    @Test
    fun deviceWithTwoInstancesIsOnlyLostWhenBothGo() {
        val roster = DiscoveryRoster()
        val id = "cd".repeat(32)
        // Two distinct advertisements: the same identity published from two
        // instance names, which is the only case the multi-instance rule is about.
        roster.apply(parseService("first", "a.local.", listOf("192.168.1.2"), 53120, attrs(id), 0)!!)
        roster.apply(parseService("second", "b.local.", listOf("192.168.1.2"), 53120, attrs(id), 0)!!)
        assertNull("the first removal still leaves an advertisement", roster.lostByInstance("first"))
        assertEquals(id, roster.lostByInstance("second"))
        assertEquals(0, roster.size)
    }

    @Test
    fun txtRecordCarriesTheKeysRustReads() {
        val txt = txtRecord(1, "ab".repeat(32), "Desktop", "windows", listOf("files", "clipboard"), 53120)
        assertEquals("1", String(txt.getValue("v")))
        assertEquals("files,clipboard", String(txt.getValue("caps")))
        assertEquals("53120", String(txt.getValue("port")))
        assertEquals("windows", String(txt.getValue("platform")))
    }

    @Test
    fun capabilitiesAreBounded() {
        val many = (1..100).joinToString(",") { "cap$it" }
        val parsed = parseService("i", "h", listOf("1.2.3.4"), 53120, attrs("ab".repeat(32), caps = many), 0)!!
        assertEquals(32, parsed.capabilities.size)
    }
}

/** Ed25519 identity: keys, signature, persistence and device-id derivation. */
class IdentityTest {
    @Test
    fun signAndVerifyAndRejectTampering() {
        val key = IdentityKeyPair.generate()
        val message = "udb/binding".toByteArray(Charsets.UTF_8)
        val signature = key.sign(message)
        assertEquals(64, signature.size)
        assertEquals(32, key.publicKey.size)
        assertTrue(IdentityKeyPair.verify(key.publicKey, signature, message))
        assertFalse(IdentityKeyPair.verify(key.publicKey, signature, "other".toByteArray()))
        assertFalse(IdentityKeyPair.verify(ByteArray(32), signature, message))
    }

    @Test
    fun deviceIdIsHexOfThePublicKeyLikeRust() {
        val key = IdentityKeyPair.generate()
        assertEquals(64, key.deviceId.length)
        assertEquals(Protocol.hex(key.publicKey), key.deviceId)
        assertArrayEquals2(key.publicKey, Protocol.unhex(key.deviceId))
    }

    @Test
    fun seedReproducesTheSamePublicKey() {
        val key = IdentityKeyPair.generate()
        val rebuilt = IdentityKeyPair.fromSeed(key.seed)
        assertArrayEquals2(key.publicKey, rebuilt.publicKey)
        assertEquals(key.deviceId, rebuilt.deviceId)
    }

    @Test
    fun identityIsCreatedOnceAndReusedFromDisk() {
        val dir = File(System.getProperty("java.io.tmpdir"), "udb-identity-test-${System.nanoTime()}")
        dir.mkdirs()
        val first = IdentityKeyPair.loadOrCreate(dir)
        val second = IdentityKeyPair.loadOrCreate(dir)
        assertEquals("a device has exactly one identity", first.deviceId, second.deviceId)
        assertArrayEquals2(first.seed, second.seed)
        File(dir, IdentityKeyPair.FILE_NAME).delete()
        dir.delete()
    }

    private fun assertArrayEquals2(expected: ByteArray, actual: ByteArray) {
        assertTrue("arrays differ", expected.contentEquals(actual))
    }
}

/** The single-use offer registry: replay and expiry, with no secret persisted. */
class PairingOfferRegistryTest {
    @Test
    fun consumeIsSingleUse() {
        val registry = PairingOfferRegistry()
        val sid = registry.create(now = 1_000)
        assertEquals(1, registry.liveCount(1_001))
        assertNotNull(registry.consume(sid, now = 1_050))
        assertNull("a consumed offer cannot drive a second pairing", registry.consume(sid, now = 1_051))
        assertEquals(0, registry.liveCount(1_051))
    }

    @Test
    fun expiryAndCancelEndAnOffer() {
        val registry = PairingOfferRegistry()
        val sid = registry.create(now = 1_000, ttlSecs = 5L)
        assertEquals(1, registry.liveCount(1_004))
        assertNull(registry.consume(sid, now = 1_006))
        val other = registry.create(now = 1_000, ttlSecs = 120)
        registry.cancel(other)
        assertEquals(0, registry.liveCount(1_001))
    }

    @Test
    fun creatingAnOfferReplacesThePreviousOne() {
        val registry = PairingOfferRegistry()
        val first = registry.create(1_000)
        val second = registry.create(1_001)
        assertNotEquals(first, second)
        assertEquals(1, registry.liveCount(1_002))
        assertNull(registry.consume(first, 1_002))
    }

    @Test
    fun rateLimitBlocksAfterFiveFailuresPerSource() {
        val registry = PairingOfferRegistry()
        var last = 0L
        for (i in 0 until 5) {
            last = (100L + i)
            assertFalse(registry.rateLimited("1.2.3.4", last))
            registry.recordFailure("1.2.3.4", last)
        }
        assertTrue(registry.rateLimited("1.2.3.4", last))
        assertFalse("limits are per source", registry.rateLimited("5.6.7.8", last))
        registry.recordSuccess("1.2.3.4")
        assertFalse(registry.rateLimited("1.2.3.4", last))
    }

    @Test
    fun derivedPasswordIsNotTheRawSecret() {
        val secret = ByteArray(32) { 7 }
        val derived = PairingOfferRegistry.spake2Password(secret)
        assertEquals(32, derived.size)
        assertFalse(secret.contentEquals(derived))
        assertFalse(secret.contentEquals(PairingOfferRegistry.spake2Password(secret)))
    }

    @Test
    fun sessionToStringRedactsTheSecret() {
        val registry = PairingOfferRegistry()
        val sid = registry.create(1_000)
        val session = registry.consume(sid, 1_000)!!
        assertFalse(session.toString().contains(B64.encodeUrlNoPad(session.secret)))
    }
}
