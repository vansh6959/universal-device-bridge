package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The QR pairing payload is a cross-platform contract, and it has already drifted
 * once: the Rust side emitted one format while PROTOCOL.md and this app emitted
 * another. Both platforms now assert against the same vector file
 * (`protocol/vectors/qr.json`, mapped into test resources) so a format change
 * that the other side cannot parse fails the build instead of failing a pairing.
 */
class QrVectorTest {

    private fun resourceText(path: String): String =
        checkNotNull(javaClass.classLoader?.getResourceAsStream(path)) {
            "missing $path - run from the app module so ../../../protocol is on the test classpath"
        }.readBytes().toString(Charsets.UTF_8)

    private fun str(o: Protocol.JsonValue.Obj, key: String): String =
        (o.members[key]!! as Protocol.JsonValue.Str).value

    private fun num(o: Protocol.JsonValue.Obj, key: String): Long =
        (o.members[key]!! as Protocol.JsonValue.Num).literal.toLong()

    private fun optionalStr(o: Protocol.JsonValue.Obj, key: String): String? =
        (o.members[key] as? Protocol.JsonValue.Str)?.value

    @Test
    fun shared_qr_vectors_are_accepted_and_rejected_identically() {
        val doc = Protocol.parseJson(resourceText("vectors/qr.json")) as Protocol.JsonValue.Obj

        val valid = (doc.members["valid"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected at least one valid qr vector", valid.isNotEmpty())
        for (item in valid) {
            val v = item as Protocol.JsonValue.Obj
            val name = str(v, "name")
            val now = if (v.members.containsKey("now")) num(v, "now") else 1_700_000_000L
            val offer = try {
                PairQr.parse(str(v, "text"), nowSecs = now)
            } catch (e: PairQr.Invalid) {
                fail("vector '$name' must parse: ${e.message}")
                return
            }
            val e = v.members["expect"]!! as Protocol.JsonValue.Obj
            assertEquals("vector '$name' sid", str(e, "sid"), offer.sid)
            assertEquals("vector '$name' host", str(e, "host"), offer.host)
            assertEquals("vector '$name' port", num(e, "port").toInt(), offer.port)
            assertEquals("vector '$name' device id", str(e, "device_id"), offer.deviceId)
            assertEquals("vector '$name' pin", str(e, "pin_sha256"), offer.pinSha256)
            assertEquals("vector '$name' expiry", num(e, "expires_at"), offer.expiresAt)
            assertEquals(
                "vector '$name' secret bytes",
                str(e, "secret_b64"),
                B64.encodeUrlNoPad(offer.secret)
            )
            optionalStr(e, "name")?.let {
                assertEquals("vector '$name' decoded name", it, offer.name)
            }
            optionalStr(e, "platform")?.let {
                assertEquals("vector '$name' platform", it, offer.platform)
            }
        }

        val invalid = (doc.members["invalid"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected rejected qr vectors", invalid.isNotEmpty())
        for (item in invalid) {
            val v = item as Protocol.JsonValue.Obj
            val name = str(v, "name")
            val now = if (v.members.containsKey("now")) num(v, "now") else 1_700_000_000L
            try {
                val offer = PairQr.parse(str(v, "text"), nowSecs = now)
                fail("vector '$name' must be rejected, got $offer")
            } catch (expected: PairQr.Invalid) {
                assertNotNull(expected.message)
            }
        }
    }

    /**
     * What this app generates must be readable by the Rust parser, and vice
     * versa: same field order, same base64url, same percent-encoding of a name
     * that contains a space or a non-ASCII character.
     */
    @Test
    fun generated_offers_match_the_shared_format() {
        val idHex = "ab".repeat(32)
        val pinHex = "cd".repeat(32)
        val (text, offer) = PairQr.generateNow(
            host = "192.168.29.172",
            port = 53120,
            deviceId = idHex,
            pinSha256 = pinHex,
            name = "Living Room PC",
            platform = PairQr.PLATFORM_WINDOWS,
            nowSecs = 1_700_000_000,
        )
        assertTrue("must carry the documented prefix", text.startsWith("udb:1:"))
        assertTrue("endpoint must travel as ip:port", text.contains("&a=192.168.29.172:53120&"))
        assertTrue("name must be percent encoded", text.contains("&n=Living%20Room%20PC&"))
        assertEquals("generated offer must reparse", offer, PairQr.parse(text, nowSecs = 1_700_000_000))
        assertEquals("secret survives the round trip", 32, offer.secret.size)
        // The generator emits exactly the documented field set, in order.
        val fields = text.removePrefix("udb:1:").split("&").map { it.substringBefore("=") }
        assertEquals(listOf("sid", "s", "a", "id", "pin", "n", "p", "e"), fields)
    }

    @Test
    fun percent_encoding_matches_the_rust_rule() {
        assertEquals("Living%20Room%20PC", PairQr.percentEncode("Living Room PC"))
        assertEquals("a-b.c_d~e", PairQr.percentEncode("a-b.c_d~e"))
        assertEquals("Rajesh%27s%20Phone", PairQr.percentEncode("Rajesh's Phone"))
        assertEquals(
            "%E6%A1%8C%E9%9D%A2%E4%B8%8A%E7%9A%84%E7%94%B5%E8%84%91",
            PairQr.percentEncode("桌面上的电脑")
        )
        assertEquals("100%25", PairQr.percentEncode("100%"))
        assertEquals("Living Room PC", PairQr.percentDecode("Living%20Room%20PC"))
        // A '+' is not a space here; form encoding would be ambiguous with
        // base64url, so both sides reject it.
        assertEquals(null, PairQr.percentDecode("plus+sign"))
        assertEquals(null, PairQr.percentDecode("bad%zz"))
        assertEquals(null, PairQr.percentDecode("trailing%2"))
        for (name in listOf("Desktop", "A B C", "桌面上的电脑", "100% sure", "it's here")) {
            assertEquals(name, PairQr.percentDecode(PairQr.percentEncode(name)))
        }
    }
}
