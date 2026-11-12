package app.udb.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Parity tests proving the Kotlin mirror produces the SAME v1 wire bytes as the
 * Rust crates. Framing, pairing and clipboard vectors, and the envelope schema,
 * are read from the repo-root `protocol` tree via the single-copy Gradle resource
 * mapping declared in app/build.gradle.kts (`resources.srcDir("../../../protocol")`),
 * so the very same files the Rust suite asserts on are on the JVM classpath at
 * `vectors/framing.json`, `vectors/pairing.json`, `vectors/clipboard.json` and
 * `schema/envelope.schema.json` — exactly one authoritative copy, no duplicated
 * literals to drift.
 *
 * The envelope goldens (PAIR_BEGIN_JSON / IDENTITY_OFFER_JSON below) were
 * produced by a one-off Rust program OUTSIDE this repo that depended only on
 * serde/serde_json and reused the exact struct definitions from
 * crates/udb-proto/src/{envelope,messages}.rs, then run as
 * `serde_json::to_vec(&Envelope { .. })`. They are pasted verbatim; they were
 * not invented or hand-formatted.
 */
class ProtocolTest {

    private fun resourceText(path: String): String {
        val loader = javaClass.classLoader
            ?: throw AssertionError("no classloader available for test resource '$path'")
        return checkNotNull(loader.getResourceAsStream(path)) {
            "missing test resource '$path' (is resources.srcDir mapped?)"
        }.readBytes().toString(Charsets.UTF_8)
    }

    // ---------------- existing framing / chunk coverage ----------------

    @Test
    fun control_frame_matches_shared_vector() {
        val frame = Protocol.encodeFrame(Protocol.KIND_CONTROL, byteArrayOf('h'.code.toByte(), 'i'.code.toByte()))
        assertEquals("00000002016869", Protocol.hex(frame))
    }

    @Test
    fun chunk_roundtrip_verifies() {
        val data = ByteArray(1024) { (it % 7).toByte() }
        val bytes = Protocol.encodeChunk(9, 2, 2048, true, data)
        val chunk = Protocol.decodeChunk(bytes)
        assertEquals(9L, chunk.streamId)
        assertEquals(2L, chunk.seq)
        assertEquals(2048L, chunk.offset)
        assertTrue(chunk.final)
        assertTrue(chunk.verify())
        assertArrayEquals(data, chunk.data)
    }

    @Test
    fun tampered_chunk_fails_verification() {
        val data = ByteArray(64) { it.toByte() }
        val bytes = Protocol.encodeChunk(1, 0, 0, false, data)
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        val chunk = Protocol.decodeChunk(bytes)
        assertTrue(!chunk.verify())
    }

    // ---------------- shared framing vectors (protocol/vectors/framing.json) ----------------

    @Test
    fun shared_framing_vectors_match() {
        val doc = Protocol.parseJson(resourceText("vectors/framing.json")) as Protocol.JsonValue.Obj
        val vectors = (doc.members["vectors"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected at least one framing vector", vectors.isNotEmpty())
        for (item in vectors) {
            val v = item as Protocol.JsonValue.Obj
            val kind = (v.members["kind"]!! as Protocol.JsonValue.Num).literal.toInt()
            val payload = Protocol.unhex((v.members["payload_hex"]!! as Protocol.JsonValue.Str).value)
            val expected = (v.members["frame_hex"]!! as Protocol.JsonValue.Str).value
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            assertEquals("vector '$name'", expected, Protocol.hex(Protocol.encodeFrame(kind, payload)))
        }
    }

    // ---------------- shared pairing vectors (protocol/vectors/pairing.json) ----------------

    @Test
    fun shared_pairing_transcript_vectors_match() {
        val doc = Protocol.parseJson(resourceText("vectors/pairing.json")) as Protocol.JsonValue.Obj
        val vectors = (doc.members["vectors"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected at least one pairing vector", vectors.isNotEmpty())
        for (item in vectors) {
            val v = item as Protocol.JsonValue.Obj
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            val sid = (v.members["sid"]!! as Protocol.JsonValue.Str).value

            val t = Protocol.Transcript()
            for (f in (v.members["frames"]!! as Protocol.JsonValue.Arr).items) {
                val fo = f as Protocol.JsonValue.Obj
                val roleTag = (fo.members["role"]!! as Protocol.JsonValue.Num).literal.toInt()
                val role = Protocol.PairRole.fromTag(roleTag)
                    ?: throw AssertionError("vector '$name' has invalid role tag $roleTag")
                val frame = Protocol.unhex((fo.members["frame_hex"]!! as Protocol.JsonValue.Str).value)
                t.pushFrame(role, frame)
            }

            val exporter = Protocol.unhex((v.members["exporter_hex"]!! as Protocol.JsonValue.Str).value)
            val pkInit = Protocol.unhex((v.members["initiator_pk_hex"]!! as Protocol.JsonValue.Str).value)
            val pkResp = Protocol.unhex((v.members["responder_pk_hex"]!! as Protocol.JsonValue.Str).value)
            val hash = t.hash(exporter, pkInit, pkResp)

            val ownRole = (v.members["own_role"]!! as Protocol.JsonValue.Num).literal.toInt()
            val binding = if (ownRole == 2) {
                Protocol.bindingBlob(hash, pkResp, pkInit, sid)
            } else {
                Protocol.bindingBlob(hash, pkInit, pkResp, sid)
            }

            assertEquals(
                "vector '$name' transcript",
                (v.members["transcript_sha256_hex"]!! as Protocol.JsonValue.Str).value,
                Protocol.hex(hash),
            )
            assertEquals(
                "vector '$name' binding",
                (v.members["binding_sha256_hex"]!! as Protocol.JsonValue.Str).value,
                Protocol.hex(binding),
            )
        }
    }

    @Test
    fun transcript_is_role_and_order_sensitive() {
        val exporter = ByteArray(32) { 7 }
        val pkA = ByteArray(32) { 1 }
        val pkB = ByteArray(32) { 2 }

        fun transcript(frames: List<Pair<Protocol.PairRole, ByteArray>>): ByteArray {
            val t = Protocol.Transcript()
            for ((r, f) in frames) t.pushFrame(r, f)
            return t.hash(exporter, pkA, pkB)
        }

        val one = transcript(listOf(Protocol.PairRole.Initiator to byteArrayOf('a'.code.toByte()), Protocol.PairRole.Responder to byteArrayOf('d'.code.toByte())))
        val two = transcript(listOf(Protocol.PairRole.Responder to byteArrayOf('a'.code.toByte()), Protocol.PairRole.Initiator to byteArrayOf('d'.code.toByte())))
        assertNotEquals(one.toList(), two.toList())

        // Splitting one frame into two changes the transcript (framing cannot forge equality).
        val split = transcript(
            listOf(
                Protocol.PairRole.Initiator to byteArrayOf('a'.code.toByte()),
                Protocol.PairRole.Initiator to byteArrayOf('b'.code.toByte()),
                Protocol.PairRole.Responder to byteArrayOf('d'.code.toByte()),
            ),
        )
        val merged = transcript(listOf(Protocol.PairRole.Initiator to byteArrayOf('a'.code.toByte(), 'b'.code.toByte()), Protocol.PairRole.Responder to byteArrayOf('d'.code.toByte())))
        assertNotEquals(split.toList(), merged.toList())
    }

    // ---------------- envelope goldens produced by Rust ----------------

    private fun pairBeginEnvelope(): Protocol.Envelope = Protocol.Envelope(
        v = Protocol.PROTOCOL_VERSION,
        type = Protocol.TYPE_PAIR_BEGIN,
        id = "env-1",
        ts = 1700000000000L,
        payload = Protocol.JsonValue.Obj(
            mapOf(
                "sid" to Protocol.JsonValue.Str("sid-0001"),
                "name" to Protocol.JsonValue.Str("Pixel 9"),
                "platform" to Protocol.JsonValue.Str("android"),
                "min_version" to Protocol.JsonValue.of(1),
                "max_version" to Protocol.JsonValue.of(1),
            ),
        ),
    )

    private fun identityOfferEnvelope(): Protocol.Envelope = Protocol.Envelope(
        v = Protocol.PROTOCOL_VERSION,
        type = Protocol.TYPE_IDENTITY_OFFER,
        id = "env-2",
        ts = 42L,
        payload = Protocol.JsonValue.Obj(
            mapOf(
                "device_id" to Protocol.JsonValue.Str("dev-a1b2"),
                "identity_pubkey_b64" to Protocol.JsonValue.Str("AAEC"),
                "ca_cert_b64" to Protocol.JsonValue.Str("ZGVy"),
                "ca_cert_sha256" to Protocol.JsonValue.Str("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff"),
                "name" to Protocol.JsonValue.Str("Laptop"),
                "platform" to Protocol.JsonValue.Str("windows"),
                "protocol_version" to Protocol.JsonValue.of(1),
                "capabilities" to Protocol.JsonValue.Arr(
                    listOf(Protocol.JsonValue.Str("clipboard"), Protocol.JsonValue.Str("fs")),
                ),
            ),
        ),
    )

    @Test
    fun pair_begin_envelope_matches_rust_golden() {
        val env = pairBeginEnvelope()
        // Envelope members in struct order; payload members sorted; compact.
        assertEquals(
            "{\"v\":1,\"type\":\"pair_begin\",\"id\":\"env-1\",\"ts\":1700000000000," +
                "\"payload\":{\"max_version\":1,\"min_version\":1,\"name\":\"Pixel 9\",\"platform\":\"android\",\"sid\":\"sid-0001\"}}",
            env.toJson(),
        )
        // Control-frame JSON payload bytes (golden hex from the Rust generator).
        assertEquals(
            "7b2276223a312c2274797065223a22706169725f626567696e222c226964223a22656e762d31222c227473223a313730303030303030303030302c227061796c6f6164223a7b226d61785f76657273696f6e223a312c226d696e5f76657273696f6e223a312c226e616d65223a22506978656c2039222c22706c6174666f726d223a22616e64726f6964222c22736964223a227369642d30303031227d7d",
            Protocol.hex(env.payloadBytes()),
        )
        // The framed form is exactly `u32 len | 0x01 | json`.
        assertArrayEquals(
            Protocol.encodeFrame(Protocol.KIND_CONTROL, env.payloadBytes()),
            env.encodeBytes(),
        )

        // encode -> decode -> re-encode round-trip equals the original bytes.
        val decoded = Protocol.Envelope.decodeBytes(env.encodeBytes())
        assertEquals(Protocol.TYPE_PAIR_BEGIN, decoded.normalizedType())
        assertEquals(env.toJson(), decoded.toJson())
        assertArrayEquals(env.encodeBytes(), decoded.encodeBytes())
    }

    @Test
    fun identity_offer_envelope_matches_rust_golden() {
        val env = identityOfferEnvelope()
        assertEquals(
            "{\"v\":1,\"type\":\"identity_offer\",\"id\":\"env-2\",\"ts\":42," +
                "\"payload\":{\"ca_cert_b64\":\"ZGVy\",\"ca_cert_sha256\":\"00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff\"," +
                "\"capabilities\":[\"clipboard\",\"fs\"],\"device_id\":\"dev-a1b2\",\"identity_pubkey_b64\":\"AAEC\"," +
                "\"name\":\"Laptop\",\"platform\":\"windows\",\"protocol_version\":1}}",
            env.toJson(),
        )
        // Control-frame JSON payload bytes (golden hex from the Rust generator).
        assertEquals(
            "7b2276223a312c2274797065223a226964656e746974795f6f66666572222c226964223a22656e762d32222c227473223a34322c227061796c6f6164223a7b2263615f636572745f623634223a225a475679222c2263615f636572745f736861323536223a2230306666303066663030666630306666303066663030666630306666303066663030666630306666303066663030666630306666303066663030666630306666222c226361706162696c6974696573223a5b22636c6970626f617264222c226673225d2c226465766963655f6964223a226465762d61316232222c226964656e746974795f7075626b65795f623634223a2241414543222c226e616d65223a224c6170746f70222c22706c6174666f726d223a2277696e646f7773222c2270726f746f636f6c5f76657273696f6e223a317d7d",
            Protocol.hex(env.payloadBytes()),
        )
        assertArrayEquals(
            Protocol.encodeFrame(Protocol.KIND_CONTROL, env.payloadBytes()),
            env.encodeBytes(),
        )

        val decoded = Protocol.Envelope.decodeBytes(env.encodeBytes())
        assertEquals(Protocol.TYPE_IDENTITY_OFFER, decoded.normalizedType())
        assertEquals(env.toJson(), decoded.toJson())
        assertArrayEquals(env.encodeBytes(), decoded.encodeBytes())
    }

    // ---------------- forward-compatibility & size limits ----------------

    @Test
    fun unknown_type_decodes_to_marker_without_throwing() {
        val json = "{\"v\":1,\"type\":\"future_thing\",\"id\":\"x\",\"ts\":0,\"payload\":{}}"
        val env = Protocol.Envelope.fromJson(json)
        assertEquals("future_thing", env.type) // raw preserved for round-trip
        assertEquals(Protocol.TYPE_UNKNOWN, env.normalizedType())
        // round-trips byte-for-byte
        assertEquals(json, env.toJson())
    }

    @Test
    fun known_types_normalize_to_themselves() {
        val types = listOf(
            Protocol.TYPE_DISCOVER_META, Protocol.TYPE_PAIR_BEGIN, Protocol.TYPE_PAIR_CHALLENGE,
            Protocol.TYPE_PAIR_RESPONSE, Protocol.TYPE_PAIR_CONFIRM, Protocol.TYPE_PAIR_APPROVE,
            Protocol.TYPE_PAIR_REJECT, Protocol.TYPE_IDENTITY_OFFER, Protocol.TYPE_IDENTITY_AUTH,
            Protocol.TYPE_SESSION_OPEN, Protocol.TYPE_SESSION_READY, Protocol.TYPE_DISCONNECT,
            Protocol.TYPE_AUTH_FAILURE,
        )
        for (name in types) {
            val env = Protocol.Envelope(1, name, "id", 0L, Protocol.JsonValue.Obj(emptyMap()))
            assertEquals(name, env.normalizedType())
        }
    }

    @Test
    fun oversize_control_encode_rejected() {
        try {
            Protocol.encodeFrame(Protocol.KIND_CONTROL, ByteArray(Protocol.MAX_CONTROL + 1))
            fail("expected oversize control to be rejected")
        } catch (expected: IllegalArgumentException) {
            // ok
        }
    }

    @Test
    fun oversize_control_decode_rejected() {
        // Header claims a control payload just over the 1 MiB limit.
        val len = Protocol.MAX_CONTROL + 1
        val header = byteArrayOf(
            (len ushr 24).toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte(),
            Protocol.KIND_CONTROL.toByte(),
        )
        val d = Protocol.FrameDecoder()
        d.feed(header)
        try {
            d.nextFrame()
            fail("expected declared oversize length to be rejected")
        } catch (expected: Protocol.ProtocolException) {
            // ok
        }
    }

    @Test
    fun unknown_frame_kind_rejected() {
        val header = byteArrayOf(0, 0, 0, 0, 0x09) // kind 0x09 is neither control nor data
        val d = Protocol.FrameDecoder()
        d.feed(header)
        try {
            d.nextFrame()
            fail("expected unknown kind to be rejected")
        } catch (expected: Protocol.ProtocolException) {
            // ok
        }
    }

    @Test
    fun frame_decoder_handles_split_and_multi_input() {
        val a = Protocol.encodeFrame(Protocol.KIND_CONTROL, "one".toByteArray(Charsets.UTF_8))
        val b = Protocol.encodeFrame(Protocol.KIND_DATA, "two".toByteArray(Charsets.UTF_8))
        val stream = a + b
        val d = Protocol.FrameDecoder()
        val frames = ArrayList<Protocol.Frame>()
        for (byte in stream) {
            d.feed(byteArrayOf(byte))
            while (true) {
                val f = d.nextFrame() ?: break
                frames.add(f)
            }
        }
        assertEquals(2, frames.size)
        assertEquals(Protocol.KIND_CONTROL, frames[0].kind)
        assertArrayEquals("one".toByteArray(Charsets.UTF_8), frames[0].payload)
        assertEquals(Protocol.KIND_DATA, frames[1].kind)
        assertArrayEquals("two".toByteArray(Charsets.UTF_8), frames[1].payload)
    }

    @Test
    fun partial_frame_returns_null_until_complete() {
        val full = Protocol.encodeFrame(Protocol.KIND_CONTROL, "hello".toByteArray(Charsets.UTF_8))
        val d = Protocol.FrameDecoder()
        d.feed(full.copyOfRange(0, full.size - 1))
        assertNullFrame(d.nextFrame())
        d.feed(byteArrayOf(full.last()))
        val f = d.nextFrame()!!
        assertArrayEquals("hello".toByteArray(Charsets.UTF_8), f.payload)
    }

    /**
     * The established-session exporter context must be the exact string Windows
     * uses (`udb_net::endpoint::SESSION_CB_CONTEXT`). Different values make the
     * two peers derive different channel bindings, and then no session can
     * authenticate - so the literal is pinned on both sides.
     */
    @Test
    fun the_session_exporter_context_is_the_shared_constant() {
        assertEquals("udb-session-v1", Tls.SESSION_CB_CONTEXT)
    }

    // ---------------- clipboard payload + message-type parity (M6) ----------------

    /**
     * The same vector file Rust reads, off the classpath mapped in
     * build.gradle.kts. [Protocol.clipboardSet] builds the payload as a
     * [Protocol.JsonValue.Obj] and [Protocol.writeJson] sorts the keys, so this
     * compares the bytes that go on the wire against the literal Rust's
     * `Envelope` produces - the payload field order in the builder is not what is
     * being asserted here.
     */
    @Test
    fun clipboardSetPayloadMatchesTheSharedVector() {
        val doc = Protocol.parseJson(resourceText("vectors/clipboard.json")) as Protocol.JsonValue.Obj
        val vectors = (doc.members["payload"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected at least one clipboard payload vector", vectors.isNotEmpty())
        for (item in vectors) {
            val v = item as Protocol.JsonValue.Obj
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            val p = v.members["payload"]!! as Protocol.JsonValue.Obj
            val built = Protocol.clipboardSet(
                id = "x",
                ts = 0L,
                rev = (p.members["rev"]!! as Protocol.JsonValue.Num).literal.toLong(),
                text = (p.members["text"]!! as Protocol.JsonValue.Str).value,
                sha256 = (p.members["sha256"]!! as Protocol.JsonValue.Str).value,
                sensitive = (p.members["sensitive"]!! as Protocol.JsonValue.Bool).value,
            )
            assertEquals(
                "payload vector '$name'",
                (v.members["wire"]!! as Protocol.JsonValue.Str).value,
                Protocol.writeJson(built.payload),
            )
        }
    }

    /**
     * Kotlin's KNOWN_TYPES and the schema enum are one list. Before M6 nothing
     * asserted it: this file checked 13 of 42 types and passed whatever happened.
     * A type that is declared but handled by neither platform - which is exactly
     * how `clipboard_set` survived five milestones - now cannot stay that way
     * silently, because the lists themselves are the thing under test.
     */
    @Test
    fun knownTypesAreExactlyTheSchemaEnum() {
        val doc = Protocol.parseJson(resourceText("schema/envelope.schema.json")) as Protocol.JsonValue.Obj
        val typeProp = doc.members["properties"]!! as Protocol.JsonValue.Obj
        val schemaTypes = ((typeProp.members["type"]!! as Protocol.JsonValue.Obj)
            .members["enum"]!! as Protocol.JsonValue.Arr).items
            .map { (it as Protocol.JsonValue.Str).value }
            .toSet()
        assertEquals("KNOWN_TYPES must be the schema enum, member for member", schemaTypes, Protocol.KNOWN_TYPES)
    }

    @Test
    fun notificationPayloadsMatchSharedVectors() {
        val doc = Protocol.parseJson(resourceText("vectors/notifications.json")) as Protocol.JsonValue.Obj

        // 1. push_payload vectors
        val pushVectors = (doc.members["push_payload"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected push payload vectors", pushVectors.isNotEmpty())
        for (item in pushVectors) {
            val v = item as Protocol.JsonValue.Obj
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            val p = v.members["payload"]!! as Protocol.JsonValue.Obj
            val expectedWire = (v.members["wire"]!! as Protocol.JsonValue.Str).value

            val env = Protocol.Envelope(
                v = 1,
                type = Protocol.TYPE_NOTIFY_PUSH,
                id = "x",
                ts = 0L,
                payload = p,
            )
            val parsed = checkNotNull(Protocol.notifyPushFrom(env)) { "failed to parse push vector '$name'" }
            val built = Protocol.notifyPush("x", 0L, parsed)
            assertEquals("push wire vector '$name'", expectedWire, Protocol.writeJson(built.payload))
        }

        // 2. action_payload vectors
        val actionVectors = (doc.members["action_payload"]!! as Protocol.JsonValue.Arr).items
        assertTrue("expected action payload vectors", actionVectors.isNotEmpty())
        for (item in actionVectors) {
            val v = item as Protocol.JsonValue.Obj
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            val p = v.members["payload"]!! as Protocol.JsonValue.Obj
            val expectedWire = (v.members["wire"]!! as Protocol.JsonValue.Str).value

            val env = Protocol.Envelope(
                v = 1,
                type = Protocol.TYPE_NOTIFY_ACTION,
                id = "x",
                ts = 0L,
                payload = p,
            )
            val parsed = checkNotNull(Protocol.notifyActionFrom(env)) { "failed to parse action vector '$name'" }
            val built = Protocol.notifyAction("x", 0L, parsed)
            assertEquals("action wire vector '$name'", expectedWire, Protocol.writeJson(built.payload))
        }

        // 3. boundary cases
        val boundaryVectors = (doc.members["boundary_cases"]!! as Protocol.JsonValue.Arr).items
        for (item in boundaryVectors) {
            val v = item as Protocol.JsonValue.Obj
            val name = (v.members["name"]!! as Protocol.JsonValue.Str).value
            val wantValid = (v.members["valid"]!! as Protocol.JsonValue.Bool).value
            val type = (v.members["type"]!! as Protocol.JsonValue.Str).value
            val p = v.members["payload"]!! as Protocol.JsonValue.Obj

            val env = Protocol.Envelope(
                v = 1,
                type = if (type == "action") Protocol.TYPE_NOTIFY_ACTION else Protocol.TYPE_NOTIFY_PUSH,
                id = "x",
                ts = 0L,
                payload = p,
            )
            val isValid = if (type == "action") Protocol.notifyActionFrom(env) != null else Protocol.notifyPushFrom(env) != null
            assertEquals("boundary vector '$name'", wantValid, isValid)
        }
    }

    private fun assertNullFrame(frame: Protocol.Frame?) {
        assertTrue("expected no complete frame yet", frame == null)
    }
}
