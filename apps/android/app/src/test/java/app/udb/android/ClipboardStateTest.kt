package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin half of the clipboard rules, mirroring `crates/udb-net/tests/clipboard.rs`
 * by name so a reviewer can diff the two suites. The shared vectors in
 * `protocol/vectors/clipboard.json` are the contract; this file walks them with the
 * same overrides, the same `then` step and the same fail-closed key set as the Rust
 * walker, so neither language can quietly understand less of the file than the other.
 */
class ClipboardStateTest {

    private class FakeBridge : ClipboardBridge {
        var content: String? = null
        var marked: String? = null
        val writes = mutableListOf<Pair<String, String>>()
        override fun read(): String? = content
        override fun write(text: String, origin: String) {
            writes += text to origin
            content = text
            marked = origin
        }
        override fun origin(): String? = marked
    }

    private fun clip(rev: Long, text: String) = ClipboardSpec(
        rev = rev,
        kind = ClipboardState.KIND_TEXT,
        text = text,
        sha256 = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8))),
        bytes = text.toByteArray(Charsets.UTF_8).size.toLong(),
        sensitive = false,
    )

    /** L-01 — the failure that would echo one clipboard between two devices forever. */
    @Test
    fun applyingARemoteItemDoesNotSendItBack() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        assertEquals(RemoteDecision.APPLIED, s.acceptRemote("peer", clip(4, "from the peer")))
        assertEquals("from the peer", b.content)
        // The marker must be OUR id, not the peer's, or this gate would not fire.
        assertEquals("me", b.marked)
        assertNull("the change we just made is marked as ours", s.noteLocalChange())
    }

    /** L-02 */
    @Test
    fun theSameTextCopiedTwiceIsSentOnce() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        b.content = "twice"
        assertNotNull(s.noteLocalChange())
        b.content = "twice"
        assertNull(s.noteLocalChange())
    }

    /** L-03 — the tie-break must resolve the same way on both devices. */
    @Test
    fun simultaneousEditsConvergeOnBothDevices() {
        val ba = FakeBridge(); val bb = FakeBridge()
        val a = ClipboardState("aaa", ba).also { it.setEnabled(true) }
        val b = ClipboardState("bbb", bb).also { it.setEnabled(true) }
        ba.content = "from a"; bb.content = "from b"
        val pa = a.noteLocalChange()!!; val pb = b.noteLocalChange()!!
        assertEquals(pa.rev, pb.rev)
        assertEquals(RemoteDecision.SKIPPED_STALE, a.acceptRemote("bbb", pb))
        assertEquals(RemoteDecision.APPLIED, b.acceptRemote("aaa", pa))
        assertEquals("from a", ba.content)
        assertEquals("from a", bb.content)
    }

    /** L-04 */
    @Test
    fun aReplayedItemIsInert() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        s.acceptRemote("peer", clip(9, "current"))
        val before = b.content
        assertEquals(RemoteDecision.SKIPPED_STALE, s.acceptRemote("peer", clip(3, "old")))
        assertEquals(before, b.content)
    }

    @Test
    fun oversizedTextIsNeverSent() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        b.content = "x".repeat((ClipboardState.MAX_TEXT_BYTES + 1).toInt())
        assertNull(s.noteLocalChange())
    }

    @Test
    fun exactlyTheBoundIsSentAndAccepted() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        val text = "y".repeat(ClipboardState.MAX_TEXT_BYTES.toInt())
        b.content = text
        val sent = s.noteLocalChange()
        assertNotNull("exactly the bound is within it", sent)
        val b2 = FakeBridge()
        val s2 = ClipboardState("me", b2).also { it.setEnabled(true) }
        assertEquals(RemoteDecision.APPLIED, s2.acceptRemote("peer", sent!!))
    }

    @Test
    fun anEmptyClipboardNeitherSendsNorClears() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        b.content = ""
        assertNull(s.noteLocalChange())

        val b2 = FakeBridge()
        val s2 = ClipboardState("me", b2).also { it.setEnabled(true) }
        b2.content = "kept"
        assertEquals(RemoteDecision.REFUSED_EMPTY, s2.acceptRemote("peer", clip(1, "")))
        assertEquals("kept", b2.content)
    }

    /** A lying count must not clear the clipboard either. */
    @Test
    fun aClaimOfBytesWithNoTextIsRefused() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        b.content = "kept"
        val lying = clip(2, "").copy(bytes = 12)
        assertEquals(RemoteDecision.REFUSED_EMPTY, s.acceptRemote("peer", lying))
        assertEquals("kept", b.content)
    }

    @Test
    fun anUnknownKindIsRefusedAndChangesNothing() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        assertEquals(RemoteDecision.REFUSED_KIND, s.acceptRemote("peer", clip(1, "hi").copy(kind = "image/png")))
        assertNull(b.content)
    }

    @Test
    fun aSensitiveItemIsNeitherShownNorPlaced() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        assertEquals(RemoteDecision.SKIPPED_SENSITIVE, s.acceptRemote("peer", clip(2, "pin").copy(sensitive = true)))
        assertNull(b.content)
    }

    @Test
    fun aDisabledGrantIsItsOwnDecisionNotStale() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(false) }
        assertEquals(RemoteDecision.SKIPPED_DISABLED, s.acceptRemote("peer", clip(1, "hi")))
        assertNull(b.content)
    }

    @Test
    fun unicodeEmojiAndMultilineSurvive() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        val text = "héllo 🌍\nsecond line\ttab"
        b.content = text
        val p = s.noteLocalChange()!!
        assertEquals(text, p.text)
        assertEquals(text.toByteArray(Charsets.UTF_8).size.toLong(), p.bytes)
        val b2 = FakeBridge()
        val s2 = ClipboardState("me", b2).also { it.setEnabled(true) }
        s2.acceptRemote("peer", p)
        assertEquals(text, b2.content)
    }

    /** The floor rises on a refused receipt, so a later lower item is stale even
     * though this device holds nothing. Mirrors the Rust sequence test. */
    @Test
    fun aRefusedRevisionStillMakesALaterLowerItemStale() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(false) }
        assertEquals(RemoteDecision.SKIPPED_DISABLED, s.acceptRemote("peer", clip(50, "theirs")))
        s.setEnabled(true)
        assertEquals(RemoteDecision.SKIPPED_STALE, s.acceptRemote("peer", clip(3, "older")))
        assertNull(b.content)
    }

    /** A peer claiming the whole range must neither panic nor strand this device. */
    @Test
    fun aWildRevisionNeitherPanicsNorStrands() {
        val b = FakeBridge()
        val s = ClipboardState("me", b).also { it.setEnabled(true) }
        s.acceptRemote("peer", clip(Long.MAX_VALUE, "wild"))
        b.content = "honest local copy"
        b.marked = null
        val sent = s.noteLocalChange()
        assertNotNull("a wild claim must not stop honest sends", sent)
        assertTrue(sent!!.rev > ClipboardState.ADOPTED_REV_MAX - 1)
    }

    /** The digest claim is shape-checked before it can reach a log line. */
    @Test
    fun aDigestClaimThatIsNotADigestIsRefusedAndNeverEchoed() {
        val injected = "\nudb-clip ts=0 sid=fake ev=received sha=hunter2-my-card-pin"
        val hostile = clip(5, "somebody else's text").copy(sha256 = injected)
        val got = classifyClipReceive(7, "sess-1", "peer-1", hostile)
        assertTrue(got is ClipReceive.Refused)
        val line = (got as ClipReceive.Refused).line
        assertTrue(line.contains("ev=refused") && line.contains("reason=bad_digest"))
        assertTrue(line.contains("sha=-"))
        assertTrue(!line.contains("hunter2-my-card-pin"))
        assertTrue(!line.contains('\n'))
    }

    // ---- the shared vectors ----

    private fun obj(v: Protocol.JsonValue): Map<String, Protocol.JsonValue> =
        (v as Protocol.JsonValue.Obj).members

    private fun str(v: Protocol.JsonValue?): String = (v as Protocol.JsonValue.Str).value
    private fun num(v: Protocol.JsonValue?): Long {
        val n = (v as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()
            ?: error("expected non-negative integer within signed 64-bit range, found: $v")
        if (n < 0) {
            error("expected non-negative integer within signed 64-bit range, found negative: $n")
        }
        return n
    }
    private fun bool(v: Protocol.JsonValue?): Boolean = (v as Protocol.JsonValue.Bool).value

    private val vectorKeys = setOf("name", "me", "enabled", "held", "from", "incoming", "want", "then")
    private val heldKeys = setOf("owner", "rev", "text")
    private val incomingKeys = setOf("rev", "text", "kind", "bytes", "sensitive")
    private val thenKeys = setOf("enable", "copy")

    private fun assertKeys(name: String, m: Map<String, Protocol.JsonValue>, allowed: Set<String>) {
        for (k in m.keys) {
            assertTrue("$name: unknown key '$k' would be silently ignored", k in allowed)
        }
    }

    private fun incomingSpec(m: Map<String, Protocol.JsonValue>): ClipboardSpec {
        val text = if (m.containsKey("text")) str(m["text"]) else "theirs"
        val base = clip(num(m["rev"]), text)
        return base.copy(
            kind = if (m.containsKey("kind")) str(m["kind"]) else base.kind,
            bytes = if (m.containsKey("bytes")) num(m["bytes"]) else base.bytes,
            sensitive = if (m.containsKey("sensitive")) bool(m["sensitive"]) else base.sensitive,
        )
    }

    /** The vectors are the rule, and both languages must read the same ones. */
    @Test
    fun theResolutionVectorsAreTheRule() {
        val text = object {}.javaClass.getResourceAsStream("/vectors/clipboard.json")!!
            .readBytes().toString(Charsets.UTF_8)
        val doc = obj(Protocol.parseJson(text))
        val rows = (doc["resolution"] as Protocol.JsonValue.Arr).items
        assertTrue("the vector file must not be empty", rows.isNotEmpty())
        val seen = mutableSetOf<String>()
        for (row in rows) {
            val v = obj(row)
            val name = str(v["name"])
            assertKeys(name, v, vectorKeys)
            val b = FakeBridge()
            val s = ClipboardState(str(v["me"]), b).also { it.setEnabled(bool(v["enabled"])) }
            v["held"]?.let { h ->
                val hm = obj(h)
                assertKeys("$name.held", hm, heldKeys)
                s.acceptRemote(str(hm["owner"]), clip(num(hm["rev"]), str(hm["text"])))
            }
            val im = obj(v["incoming"]!!)
            assertKeys("$name.incoming", im, incomingKeys)
            val item = incomingSpec(im)
            // Seeding `held` applies an item and therefore writes; only writes caused
            // by the incoming item under test count against a skip.
            val writesBefore = b.writes.size
            val got = s.acceptRemote(str(v["from"]), item)
            assertEquals(name, str(v["want"]), got.wireName())
            seen += got.wireName()
            // A skip must not have written anything.
            if (got != RemoteDecision.APPLIED) {
                assertEquals("$name: a skip wrote to the clipboard", writesBefore, b.writes.size)
            }
            v["then"]?.let { t ->
                val tm = obj(t)
                assertKeys("$name.then", tm, thenKeys)
                s.setEnabled(bool(tm["enable"]))
                b.content = str(tm["copy"])
                b.marked = null
                val sent = s.noteLocalChange()
                assertNotNull("$name: the then step must produce a send", sent)
                assertTrue("$name: the send must clear the revision just seen", sent!!.rev > item.rev)
            }
        }
        // Structural coverage: every decision the enum names must be produced by
        // data, or the file is not the contract it claims to be.
        val every = RemoteDecision.values().map { it.wireName() }.toSet()
        assertEquals("the vectors must produce every decision", every, seen)
    }

    /** The wire gate, from the same file the Rust harness reads. `classify` runs on
     * the live receive path before anything is logged or emitted, so the two must
     * publish the same thing for one frame — including the under-declared oversized
     * body the independent review found Rust once publishing. */
    @Test
    fun theClassificationVectorsAreTheWireGate() {
        val text = object {}.javaClass.getResourceAsStream("/vectors/clipboard.json")!!
            .readBytes().toString(Charsets.UTF_8)
        val doc = obj(Protocol.parseJson(text))
        val rows = (doc["classification"] as Protocol.JsonValue.Arr).items
        assertTrue("classification must not be empty", rows.isNotEmpty())
        for (row in rows) {
            val v = obj(row)
            val name = str(v["name"])
            assertKeys(name, v, setOf("name", "payload", "want"))
            val pm = obj(v["payload"]!!)
            assertKeys(
                "$name.payload", pm,
                setOf("rev", "kind", "text", "sha256", "bytes", "sensitive"),
            )
            val p = ClipboardSpec(
                rev = num(pm["rev"]),
                kind = str(pm["kind"]),
                text = str(pm["text"]),
                sha256 = str(pm["sha256"]),
                bytes = num(pm["bytes"]),
                sensitive = bool(pm["sensitive"]),
            )
            val want = str(v["want"])
            val got = when (val c = classifyClipReceive(0, "sess", "peer", p)) {
                is ClipReceive.Publish -> {
                    assertEquals("$name publishes another revision", p.rev, c.rev)
                    assertEquals("$name publishes another digest", p.sha256, c.sha256)
                    assertEquals("$name publishes another count", p.bytes, c.bytes)
                    assertEquals("$name publishes another marking", p.sensitive, c.sensitive)
                    "publish"
                }
                is ClipReceive.Refused -> {
                    assertTrue("$name: one payload, one line", !c.line.contains('\n'))
                    when {
                        c.line.contains("reason=bad_digest") -> {
                            assertTrue("$name: a bad digest is not echoed", c.line.contains("sha=-"))
                            "refused_bad_digest"
                        }
                        c.line.contains("reason=too_large") -> "refused_too_large"
                        else -> error("$name: unrecognised refusal line: ${c.line}")
                    }
                }
            }
            assertEquals(name, want, got)
        }
    }

    /** Parser parity, from the same file the Rust harness reads. serde rejects a
     * negative count, a wrong-typed `sensitive` and a missing required field; the
     * Kotlin parser must refuse exactly the same frames rather than coercing them
     * into valid clipboard updates. Both also refuse a revision or count above the
     * signed 64-bit range, so neither platform applies what the other calls malformed. */
    @Test
    fun theParseVectorsAreSerdeStrictness() {
        val text = object {}.javaClass.getResourceAsStream("/vectors/clipboard.json")!!
            .readBytes().toString(Charsets.UTF_8)
        val doc = obj(Protocol.parseJson(text))
        val rows = (doc["parse"] as Protocol.JsonValue.Arr).items
        assertTrue("parse must not be empty", rows.isNotEmpty())
        for (row in rows) {
            val v = obj(row)
            val name = str(v["name"])
            assertKeys(name, v, setOf("name", "payload", "want"))
            val envelope = Protocol.Envelope(
                Protocol.PROTOCOL_VERSION,
                Protocol.TYPE_CLIPBOARD_SET,
                name,
                0,
                v["payload"]!!,
            )
            val parsed = Protocol.clipboardSpecFrom(envelope)
            val want = str(v["want"])
            if (want == "malformed") {
                assertNull("$name must be refused, not coerced", parsed)
            } else {
                assertNotNull("$name must parse", parsed)
                val pm = obj(v["payload"]!!)
                assertEquals("$name revision", num(pm["rev"]), parsed!!.rev)
                assertEquals("$name count", num(pm["bytes"]), parsed.bytes)
                val sens = pm["sensitive"] as? Protocol.JsonValue.Bool
                assertEquals("$name marking", sens?.value ?: false, parsed.sensitive)
            }
        }
    }

    /** Parity test: the vector numeric parser rejects negative numbers and values
     * above signed 64-bit max (Long.MAX_VALUE), matching Rust's `req_u64` boundary rules. */
    @Test
    fun vectorReaderNumericParityRejectsOutOfRangeAndNegative() {
        assertEquals(0L, num(Protocol.JsonValue.Num("0")))
        assertEquals(1L, num(Protocol.JsonValue.Num("1")))
        assertEquals(Long.MAX_VALUE, num(Protocol.JsonValue.Num(Long.MAX_VALUE.toString())))

        val neg = runCatching { num(Protocol.JsonValue.Num("-1")) }
        assertTrue("negative numbers must be rejected", neg.isFailure)

        val above = runCatching { num(Protocol.JsonValue.Num("9223372036854775808")) }
        assertTrue("values above Long.MAX_VALUE must be rejected", above.isFailure)

        val u64max = runCatching { num(Protocol.JsonValue.Num("18446744073709551615")) }
        assertTrue("u64::MAX must be rejected", u64max.isFailure)

        val notNum = runCatching { num(Protocol.JsonValue.Str("10")) }
        assertTrue("string must be rejected", notNum.isFailure)
    }
}
