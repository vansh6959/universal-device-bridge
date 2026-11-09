package app.udb.android

import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Kotlin mirror of the UDB v1 wire protocol: framing, control envelopes and the
 * canonical pairing transcript. Must stay byte-for-byte in sync with
 * crates/udb-proto and the shared vectors under protocol/vectors.
 *
 * JSON strategy (deliberate, dependency-free): the app has minSdk 24 and no JSON
 * library, and Rust serialises an [Envelope] as a *struct* (field order fixed:
 * `v, type, id, ts, payload`) while every nested object's keys are emitted in
 * **sorted** order because `serde_json` here has no `preserve_order` feature and
 * therefore backs `Value::Object` with a `BTreeMap`. Neither Gson nor
 * kotlinx-serialization guarantees that exact ordering, so rather than add a
 * dependency and hope the bytes line up, we ship a tiny deterministic writer and
 * reader ([Json]) that reproduces serde_json's layout precisely: envelope fields
 * in declaration order, object members key-sorted by UTF-8 bytes, compact output
 * (no insignificant whitespace) and serde's exact string-escape set. Byte equality
 * is then *proven* by golden tests against Rust-emitted literals, not assumed.
 */
object Protocol {
    const val KIND_CONTROL = 0x01
    const val KIND_DATA = 0x02
    const val MAX_CONTROL = 1 shl 20
    const val MAX_DATA = 8 shl 20

    /** Wire protocol version carried in every envelope (crates/udb-proto PROTOCOL_VERSION). */
    const val PROTOCOL_VERSION = 1

    // ---- MessageType (snake_case, mirrors crates/udb-proto/src/envelope.rs) ----
    const val TYPE_HELLO = "hello"
    const val TYPE_HELLO_OK = "hello_ok"
    const val TYPE_CAPABILITIES = "capabilities"
    const val TYPE_DEVICE_INFO = "device_info"
    const val TYPE_PAIR_START = "pair_start"
    const val TYPE_PAIR_COMMIT = "pair_commit"
    const val TYPE_DISCOVER_META = "discover_meta"
    const val TYPE_PAIR_BEGIN = "pair_begin"
    const val TYPE_PAIR_CHALLENGE = "pair_challenge"
    const val TYPE_PAIR_RESPONSE = "pair_response"
    const val TYPE_PAIR_CONFIRM = "pair_confirm"
    const val TYPE_PAIR_APPROVE = "pair_approve"
    const val TYPE_PAIR_REJECT = "pair_reject"
    const val TYPE_IDENTITY_OFFER = "identity_offer"
    const val TYPE_IDENTITY_AUTH = "identity_auth"
    const val TYPE_SESSION_OPEN = "session_open"
    const val TYPE_SESSION_READY = "session_ready"
    const val TYPE_DISCONNECT = "disconnect"
    const val TYPE_AUTH_FAILURE = "auth_failure"
    const val TYPE_CLIPBOARD_SET = "clipboard_set"
    const val TYPE_CLIPBOARD_GET = "clipboard_get"
    const val TYPE_NOTIFY_PUSH = "notify_push"
    const val TYPE_NOTIFY_ACTION = "notify_action"
    const val TYPE_MEDIA_COMMAND = "media_command"
    const val TYPE_MEDIA_STATE = "media_state"
    const val TYPE_FS_LIST = "fs_list"
    const val TYPE_FS_GET = "fs_get"
    const val TYPE_TRANSFER_BEGIN = "transfer_begin"
    const val TYPE_TRANSFER_ACCEPT = "transfer_accept"
    const val TYPE_TRANSFER_COMPLETE = "transfer_complete"
    const val TYPE_TRANSFER_RESULT = "transfer_result"
    /** Receiver -> sender: this many more chunks may be in flight. Mirrors Rust's
     * `MessageType::TransferCredit`, and is what stops a slow write from turning
     * into a dropped chunk. */
    const val TYPE_TRANSFER_CREDIT = "transfer_credit"
    const val TYPE_TRANSFER_RESUME = "transfer_resume"
    /** Either endpoint -> peer: stop scheduling this transfer at its next boundary.
     * Mirrors Rust's `MessageType::TransferPause`. */
    const val TYPE_TRANSFER_PAUSE = "transfer_pause"
    /** Sender -> receiver: the pause boundary, and how many bytes were framed.
     * Mirrors Rust's `MessageType::TransferPaused`. */
    const val TYPE_TRANSFER_PAUSED = "transfer_paused"
    /** Receiver -> sender: this many bytes are on my disk for this epoch, and a
     * resume starts there. Mirrors Rust's `MessageType::TransferPauseOk`. */
    const val TYPE_TRANSFER_PAUSE_OK = "transfer_pause_ok"
    const val TYPE_TRANSFER_CANCEL = "transfer_cancel"
    const val TYPE_ACK = "ack"
    const val TYPE_ERROR = "error"
    const val TYPE_PING = "ping"
    const val TYPE_PONG = "pong"

    /**
     * Forward-compatible marker for a `type` the receiver does not understand.
     * Rust mirrors this with `#[serde(other)] Unknown` (see envelope.rs): an
     * unknown type must decode to this, never throw and never drop the session.
     */
    const val TYPE_UNKNOWN = "unknown"

    /** Every type Rust can emit on the wire; anything else decodes as [TYPE_UNKNOWN]. */
    val KNOWN_TYPES: Set<String> = setOf(
        TYPE_HELLO, TYPE_HELLO_OK, TYPE_CAPABILITIES, TYPE_DEVICE_INFO,
        TYPE_PAIR_START, TYPE_PAIR_COMMIT, TYPE_DISCOVER_META, TYPE_PAIR_BEGIN,
        TYPE_PAIR_CHALLENGE, TYPE_PAIR_RESPONSE, TYPE_PAIR_CONFIRM, TYPE_PAIR_APPROVE,
        TYPE_PAIR_REJECT, TYPE_IDENTITY_OFFER, TYPE_IDENTITY_AUTH, TYPE_SESSION_OPEN,
        TYPE_SESSION_READY, TYPE_DISCONNECT, TYPE_AUTH_FAILURE, TYPE_CLIPBOARD_SET,
        TYPE_CLIPBOARD_GET, TYPE_NOTIFY_PUSH, TYPE_NOTIFY_ACTION, TYPE_MEDIA_COMMAND,
        TYPE_MEDIA_STATE, TYPE_FS_LIST, TYPE_FS_GET, TYPE_TRANSFER_BEGIN,
        TYPE_TRANSFER_ACCEPT, TYPE_TRANSFER_COMPLETE, TYPE_TRANSFER_RESULT,
        TYPE_TRANSFER_CREDIT,
        TYPE_TRANSFER_RESUME, TYPE_TRANSFER_PAUSE, TYPE_TRANSFER_PAUSED,
        TYPE_TRANSFER_PAUSE_OK, TYPE_TRANSFER_CANCEL,
        TYPE_ACK, TYPE_ERROR, TYPE_PING, TYPE_PONG,
    )

    /** Raised for malformed or oversized input; the mirror of Rust's `ProtoError`. */
    class ProtocolException(message: String) : Exception(message)

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0) { "odd hex length" }
        return ByteArray(s.length / 2) { i ->
            ((Character.digit(s[i * 2], 16) shl 4) + Character.digit(s[i * 2 + 1], 16)).toByte()
        }
    }

    private fun limitFor(kind: Int): Int =
        if (kind == KIND_CONTROL) MAX_CONTROL else MAX_DATA

    /** u32 payload_len (big endian) | u8 kind | payload */
    fun encodeFrame(kind: Int, payload: ByteArray): ByteArray {
        require(kind == KIND_CONTROL || kind == KIND_DATA) { "unknown frame kind 0x%02x".format(kind) }
        val limit = limitFor(kind)
        require(payload.size <= limit) { "frame payload ${payload.size} exceeds limit $limit" }
        val len = payload.size
        val header = byteArrayOf(
            (len ushr 24).toByte(),
            (len ushr 16).toByte(),
            (len ushr 8).toByte(),
            len.toByte(),
            kind.toByte(),
        )
        return header + payload
    }

    /** A decoded frame: [kind] is [KIND_CONTROL] or [KIND_DATA]. */
    data class Frame(val kind: Int, val payload: ByteArray)

    /**
     * Incremental frame parser mirroring `FrameDecoder` in crates/udb-proto.
     * Feed arbitrary slices, pull whole frames. Rejects an unknown kind or a
     * declared length above the per-kind limit rather than buffering it.
     */
    class FrameDecoder {
        private var buf = ByteArray(8192)
        private var size = 0

        fun feed(data: ByteArray) {
            if (size + data.size > buf.size) {
                var cap = buf.size
                while (cap < size + data.size) cap *= 2
                buf = buf.copyOf(cap)
            }
            System.arraycopy(data, 0, buf, size, data.size)
            size += data.size
        }

        /** Next complete frame, or null if more bytes are required. */
        fun nextFrame(): Frame? {
            if (size < 5) return null
            val len = ((buf[0].toInt() and 0xFF) shl 24) or
                ((buf[1].toInt() and 0xFF) shl 16) or
                ((buf[2].toInt() and 0xFF) shl 8) or
                (buf[3].toInt() and 0xFF)
            val kind = buf[4].toInt() and 0xFF
            if (kind != KIND_CONTROL && kind != KIND_DATA) {
                throw ProtocolException("unknown frame kind 0x%02x".format(kind))
            }
            val limit = limitFor(kind)
            if (len > limit) {
                throw ProtocolException("frame payload $len exceeds limit $limit")
            }
            if (size < 5 + len) return null
            val payload = buf.copyOfRange(5, 5 + len)
            val rest = size - (5 + len)
            System.arraycopy(buf, 5 + len, buf, 0, rest)
            size = rest
            return Frame(kind, payload)
        }
    }

    /** Decode exactly one complete frame; throws on trailing/insufficient bytes. */
    fun decodeFrame(bytes: ByteArray): Frame {
        val d = FrameDecoder()
        d.feed(bytes)
        val f = d.nextFrame() ?: throw ProtocolException("incomplete frame")
        if (d.nextFrame() != null) throw ProtocolException("unexpected trailing frame")
        return f
    }

    // ---------------------------------------------------------------------
    // Envelope (control JSON): v | type | id | ts | payload
    // ---------------------------------------------------------------------

    /**
     * The shared control envelope. [type] holds the raw wire string (so an
     * unknown value round-trips), while [normalizedType] maps it to a known
     * name or the [TYPE_UNKNOWN] marker. [payload] is an opaque JSON tree kept in
     * serde_json's canonical sorted-key form.
     */
    data class Envelope(
        val v: Int,
        val type: String,
        val id: String,
        val ts: Long,
        val payload: JsonValue = JsonValue.JsonNull,
    ) {
        /** Forward-compatible type view: known value or [TYPE_UNKNOWN]. */
        fun normalizedType(): String = if (type in KNOWN_TYPES) type else TYPE_UNKNOWN

        /** Compact JSON identical to serde_json's serialization of this struct. */
        fun toJson(): String {
            val sb = StringBuilder()
            sb.append('{')
            sb.append("\"v\":").append(v.toString())
            sb.append(",\"type\":"); Json.writeString(type, sb)
            sb.append(",\"id\":"); Json.writeString(id, sb)
            sb.append(",\"ts\":").append(ts.toString())
            sb.append(",\"payload\":"); Json.write(payload, sb)
            sb.append('}')
            return sb.toString()
        }

        /** Envelope JSON as UTF-8 bytes (the control-frame payload). */
        fun payloadBytes(): ByteArray = toJson().toByteArray(Charsets.UTF_8)

        /** `u32 len | 0x01 | json` — the same bytes Rust's encode_bytes() yields. */
        fun encodeBytes(): ByteArray = encodeFrame(KIND_CONTROL, payloadBytes())

        companion object {
            /** Parse an envelope from its JSON text; unknown types never throw. */
            fun fromJson(text: String): Envelope {
                val value = Json.parse(text)
                if (value !is JsonValue.Obj) throw ProtocolException("envelope is not an object")
                val members = value.members
                val v = (members["v"] as? JsonValue.Num)?.literal?.toLongOrNull()
                    ?: throw ProtocolException("envelope missing/invalid v")
                val type = (members["type"] as? JsonValue.Str)?.value
                    ?: throw ProtocolException("envelope missing/invalid type")
                val id = (members["id"] as? JsonValue.Str)?.value
                    ?: throw ProtocolException("envelope missing/invalid id")
                val ts = (members["ts"] as? JsonValue.Num)?.literal?.toLongOrNull()
                    ?: throw ProtocolException("envelope missing/invalid ts")
                val payload = members["payload"] ?: JsonValue.JsonNull
                return Envelope(v.toInt(), type, id, ts, payload)
            }

            /** Decode from a control frame's JSON bytes. */
            fun fromFramePayload(json: ByteArray): Envelope =
                fromJson(json.toString(Charsets.UTF_8))

            /** Decode a single complete control frame (header + JSON). */
            fun decodeBytes(bytes: ByteArray): Envelope {
                val frame = decodeFrame(bytes)
                if (frame.kind != KIND_CONTROL) throw ProtocolException("not a control frame")
                return fromFramePayload(frame.payload)
            }
        }
    }

    /**
     * `clipboard_set` — the first message whose payload carries user content. The
     * key order is not declaration order: serde_json sorts object keys by UTF-8
     * byte once the payload is a `Value` (which is what an envelope carries), and
     * [Json.write] does the same, so `bytes, kind, rev, sensitive, sha256, text`
     * is what both peers must see.
     *
     * [bytes] is derived from [text] rather than taken as an argument: a sender
     * that could declare its own length could understate the content it is
     * pushing. `kind` is `"text"` for M6, exactly as Rust's `ClipboardSetPayload`
     * documents it.
     */
    fun clipboardSet(
        id: String,
        ts: Long,
        rev: Long,
        text: String,
        sha256: String,
        sensitive: Boolean,
    ): Envelope {
        val bytes = text.toByteArray(Charsets.UTF_8).size.toLong()
        val payload = JsonValue.Obj(
            mapOf(
                "rev" to JsonValue.of(rev),
                "kind" to JsonValue.Str("text"),
                "text" to JsonValue.Str(text),
                "sha256" to JsonValue.Str(sha256),
                "bytes" to JsonValue.of(bytes),
                "sensitive" to JsonValue.Bool(sensitive),
            ),
        )
        return Envelope(PROTOCOL_VERSION, TYPE_CLIPBOARD_SET, id, ts, payload)
    }

    /**
     * Parse a received `clipboard_set` into the rules' input, or null when the
     * payload is not one. Required fields missing or of the wrong type yield null
     * rather than a default, so a malformed frame is refused by the caller instead
     * of being silently treated as an empty or zero-revision item.
     */
    fun clipboardSpecFrom(envelope: Envelope): ClipboardSpec? {
        val m = (envelope.payload as? JsonValue.Obj)?.members ?: return null
        // serde reads rev/bytes as u64: a negative literal fails deserialization, and
        // so must we. A literal above the signed 64-bit range cannot be represented
        // here; both platforms refuse it as malformed rather than one applying what
        // the other calls broken. The core's ADOPTED_REV_MAX clamp remains as
        // defence-in-depth for revisions constructed in-process.
        val rev = (m["rev"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null
        if (rev < 0) return null
        val kind = (m["kind"] as? JsonValue.Str)?.value ?: return null
        val text = (m["text"] as? JsonValue.Str)?.value ?: return null
        val sha = (m["sha256"] as? JsonValue.Str)?.value ?: return null
        val bytes = (m["bytes"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null
        if (bytes < 0) return null
        // serde's #[serde(default)] applies only when the key is absent; a present
        // key of the wrong type is a deserialization error, not a silent false.
        val sensitive = when (val s = m["sensitive"]) {
            null -> false
            is JsonValue.Bool -> s.value
            else -> return null
        }
        return ClipboardSpec(rev, kind, text, sha, bytes, sensitive)
    }

    const val NOTIFY_BODY_TEXT_MAX = 4096
    const val NOTIFY_RAW_ICON_MAX = 24576
    const val NOTIFY_BASE64_ICON_MAX = 32768
    const val NOTIFY_FRAME_MAX = 65536
    const val NOTIFY_ACTIONS_MAX = 5

    data class NotificationAction(
        val id: String,
        val title: String,
        val actionType: String,
        val placeholder: String? = null,
    )

    data class NotifyPushPayload(
        val id: String,
        val keyHash: String,
        val generation: Long,
        val pkg: String,
        val appName: String,
        val title: String,
        val text: String,
        val subText: String? = null,
        val postedAt: Long,
        val category: String? = null,
        val isClearable: Boolean = true,
        val isOngoing: Boolean = false,
        val actions: List<NotificationAction> = emptyList(),
        val iconPngB64: String? = null,
    )

    data class NotifyActionPayload(
        val notificationId: String,
        val keyHash: String,
        val generation: Long,
        val actionType: String,
        val actionId: String? = null,
        val replyText: String? = null,
        val ts: Long,
    )

    fun notifyPush(
        envelopeId: String,
        ts: Long,
        payload: NotifyPushPayload,
    ): Envelope {
        val members = mutableMapOf<String, JsonValue>(
            "id" to JsonValue.Str(payload.id),
            "key_hash" to JsonValue.Str(payload.keyHash),
            "generation" to JsonValue.of(payload.generation),
            "pkg" to JsonValue.Str(payload.pkg),
            "app_name" to JsonValue.Str(payload.appName),
            "title" to JsonValue.Str(payload.title),
            "text" to JsonValue.Str(payload.text),
            "posted_at" to JsonValue.of(payload.postedAt),
            "is_clearable" to JsonValue.Bool(payload.isClearable),
            "is_ongoing" to JsonValue.Bool(payload.isOngoing),
        )
        if (payload.subText != null) {
            members["sub_text"] = JsonValue.Str(payload.subText)
        }
        if (payload.category != null) {
            members["category"] = JsonValue.Str(payload.category)
        }
        if (payload.actions.isNotEmpty()) {
            val actList = payload.actions.map { act ->
                val m = mutableMapOf<String, JsonValue>(
                    "id" to JsonValue.Str(act.id),
                    "title" to JsonValue.Str(act.title),
                    "type" to JsonValue.Str(act.actionType),
                )
                if (act.placeholder != null) {
                    m["placeholder"] = JsonValue.Str(act.placeholder)
                }
                JsonValue.Obj(m)
            }
            members["actions"] = JsonValue.Arr(actList)
        }
        if (payload.iconPngB64 != null) {
            members["icon_png_b64"] = JsonValue.Str(payload.iconPngB64)
        }
        return Envelope(PROTOCOL_VERSION, TYPE_NOTIFY_PUSH, envelopeId, ts, JsonValue.Obj(members))
    }

    fun notifyAction(
        envelopeId: String,
        ts: Long,
        payload: NotifyActionPayload,
    ): Envelope {
        val members = mutableMapOf<String, JsonValue>(
            "notification_id" to JsonValue.Str(payload.notificationId),
            "key_hash" to JsonValue.Str(payload.keyHash),
            "generation" to JsonValue.of(payload.generation),
            "action_type" to JsonValue.Str(payload.actionType),
            "ts" to JsonValue.of(payload.ts),
        )
        if (payload.actionId != null) {
            members["action_id"] = JsonValue.Str(payload.actionId)
        }
        if (payload.replyText != null) {
            members["reply_text"] = JsonValue.Str(payload.replyText)
        }
        return Envelope(PROTOCOL_VERSION, TYPE_NOTIFY_ACTION, envelopeId, ts, JsonValue.Obj(members))
    }

    fun notifyPushFrom(envelope: Envelope): NotifyPushPayload? {
        val m = (envelope.payload as? JsonValue.Obj)?.members ?: return null
        val id = (m["id"] as? JsonValue.Str)?.value ?: return null
        if (id.isEmpty() || id.length > 64) return null

        val keyHash = (m["key_hash"] as? JsonValue.Str)?.value ?: return null
        if (keyHash.length != 16 || !keyHash.all { (it in '0'..'9') || (it in 'a'..'f') || (it in 'A'..'F') }) {
            return null
        }

        val generation = (m["generation"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null
        if (generation < 0) return null

        val pkg = (m["pkg"] as? JsonValue.Str)?.value ?: return null
        if (pkg.isEmpty() || pkg.length > 128) return null

        val appName = (m["app_name"] as? JsonValue.Str)?.value ?: return null
        if (appName.isEmpty() || appName.length > 128) return null

        val title = (m["title"] as? JsonValue.Str)?.value ?: return null
        if (title.length > 256) return null

        val text = (m["text"] as? JsonValue.Str)?.value ?: return null
        if (text.toByteArray(Charsets.UTF_8).size > NOTIFY_BODY_TEXT_MAX) return null

        val subText = when (val st = m["sub_text"]) {
            null -> null
            is JsonValue.Str -> if (st.value.length <= 128) st.value else return null
            else -> return null
        }

        val postedAt = (m["posted_at"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null

        val category = when (val c = m["category"]) {
            null -> null
            is JsonValue.Str -> if (c.value.length <= 32) c.value else return null
            else -> return null
        }

        val isClearable = when (val c = m["is_clearable"]) {
            null -> true
            is JsonValue.Bool -> c.value
            else -> return null
        }

        val isOngoing = when (val o = m["is_ongoing"]) {
            null -> false
            is JsonValue.Bool -> o.value
            else -> return null
        }

        val actions = mutableListOf<NotificationAction>()
        when (val acts = m["actions"]) {
            null -> Unit
            is JsonValue.Arr -> {
                if (acts.items.size > NOTIFY_ACTIONS_MAX) return null
                for (item in acts.items) {
                    val actObj = (item as? JsonValue.Obj)?.members ?: return null
                    val actId = (actObj["id"] as? JsonValue.Str)?.value ?: return null
                    if (actId.isEmpty() || actId.length > 64) return null
                    val actTitle = (actObj["title"] as? JsonValue.Str)?.value ?: return null
                    if (actTitle.isEmpty() || actTitle.length > 64) return null
                    val actType = (actObj["type"] as? JsonValue.Str)?.value ?: return null
                    if (actType != "button" && actType != "reply") return null
                    val placeholder = when (val p = actObj["placeholder"]) {
                        null -> null
                        is JsonValue.Str -> if (p.value.length <= 128) p.value else return null
                        else -> return null
                    }
                    actions.add(NotificationAction(actId, actTitle, actType, placeholder))
                }
            }
            else -> return null
        }

        val iconPngB64 = when (val ic = m["icon_png_b64"]) {
            null -> null
            is JsonValue.Str -> if (ic.value.length <= NOTIFY_BASE64_ICON_MAX) ic.value else return null
            else -> return null
        }

        return NotifyPushPayload(
            id = id,
            keyHash = keyHash,
            generation = generation,
            pkg = pkg,
            appName = appName,
            title = title,
            text = text,
            subText = subText,
            postedAt = postedAt,
            category = category,
            isClearable = isClearable,
            isOngoing = isOngoing,
            actions = actions,
            iconPngB64 = iconPngB64,
        )
    }

    fun notifyActionFrom(envelope: Envelope): NotifyActionPayload? {
        val m = (envelope.payload as? JsonValue.Obj)?.members ?: return null
        val notifId = (m["notification_id"] as? JsonValue.Str)?.value ?: return null
        if (notifId.isEmpty() || notifId.length > 64) return null

        val keyHash = (m["key_hash"] as? JsonValue.Str)?.value ?: return null
        if (keyHash.length != 16 || !keyHash.all { (it in '0'..'9') || (it in 'a'..'f') || (it in 'A'..'F') }) {
            return null
        }

        val generation = (m["generation"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null
        if (generation < 0) return null

        val actionType = (m["action_type"] as? JsonValue.Str)?.value ?: return null
        val actionId = (m["action_id"] as? JsonValue.Str)?.value
        val replyText = (m["reply_text"] as? JsonValue.Str)?.value
        val ts = (m["ts"] as? JsonValue.Num)?.literal?.toLongOrNull() ?: return null

        when (actionType) {
            "dismiss" -> Unit
            "action" -> {
                if (actionId.isNullOrEmpty() || actionId.length > 64) return null
            }
            "reply" -> {
                if (actionId.isNullOrEmpty() || actionId.length > 64) return null
                if (replyText.isNullOrEmpty() || replyText.toByteArray(Charsets.UTF_8).size > NOTIFY_BODY_TEXT_MAX) {
                    return null
                }
            }
            else -> return null
        }

        return NotifyActionPayload(
            notificationId = notifId,
            keyHash = keyHash,
            generation = generation,
            actionType = actionType,
            actionId = actionId,
            replyText = replyText,
            ts = ts,
        )
    }

    /** Public JSON entry points used by the JVM parity tests to read shared vectors. */
    fun parseJson(text: String): JsonValue = Json.parse(text)

    fun writeJson(value: JsonValue): String {
        val sb = StringBuilder()
        Json.write(value, sb)
        return sb.toString()
    }

    // ---------------------------------------------------------------------
    // Canonical pairing transcript + identity-binding blob
    // (crates/udb-proto/src/pairing.rs)
    // ---------------------------------------------------------------------

    /** Domain separator prefixing the pairing transcript hash (12 bytes). */
    val PAIR_DOMAIN: ByteArray = "UDB/PAIR/v1\u0000".toByteArray(Charsets.UTF_8)

    /** Domain separator prefixing the identity-binding blob (15 bytes). */
    val ID_BIND_DOMAIN: ByteArray = "UDB/ID-BIND/v1\u0000".toByteArray(Charsets.UTF_8)

    enum class PairRole(val tag: Int) {
        Initiator(0x01),
        Responder(0x02),
        ;

        companion object {
            fun fromTag(v: Int): PairRole? = values().firstOrNull { it.tag == v }
        }
    }

    /**
     * Accumulates the exact framed bytes exchanged during pairing, in wire order,
     * then hashes them with the TLS channel-binding exporter and both identity
     * public keys. Byte-for-byte identical to Rust's `Transcript`.
     */
    class Transcript {
        private val parts = ArrayList<Pair<Int, ByteArray>>()

        fun pushFrame(role: PairRole, frame: ByteArray) {
            parts.add(role.tag to frame)
        }

        fun hash(exporter: ByteArray, initiatorPk: ByteArray, responderPk: ByteArray): ByteArray {
            val body = ArrayList<Byte>()
            for (b in PAIR_DOMAIN) body.add(b)
            for ((tag, frame) in parts) {
                body.add(tag.toByte())
                pushU32(body, frame.size)
                for (b in frame) body.add(b)
            }
            for (b in "CB".toByteArray(Charsets.UTF_8)) body.add(b)
            pushU32(body, exporter.size)
            for (b in exporter) body.add(b)
            for (b in "IDA".toByteArray(Charsets.UTF_8)) body.add(b)
            body.add(initiatorPk.size.toByte())
            for (b in initiatorPk) body.add(b)
            for (b in "IDB".toByteArray(Charsets.UTF_8)) body.add(b)
            body.add(responderPk.size.toByte())
            for (b in responderPk) body.add(b)
            val arr = ByteArray(body.size) { body[it] }
            return sha256(arr)
        }
    }

    /**
     * The blob each device signs with its Ed25519 identity key. Ties the
     * signature to this transcript, both identities and the one-time pairing
     * session so it cannot be replayed elsewhere. Identical to Rust's
     * `binding_blob`.
     */
    fun bindingBlob(transcript: ByteArray, ownPk: ByteArray, peerPk: ByteArray, sid: String): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(ID_BIND_DOMAIN)
        md.update(transcript)
        md.update(byteArrayOf(ownPk.size.toByte()))
        md.update(ownPk)
        md.update(byteArrayOf(peerPk.size.toByte()))
        md.update(peerPk)
        md.update("SID".toByteArray(Charsets.UTF_8))
        md.update(encodeU32(sid.toByteArray(Charsets.UTF_8).size))
        md.update(sid.toByteArray(Charsets.UTF_8))
        return md.digest()
    }

    private fun encodeU32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    private fun pushU32(out: ArrayList<Byte>, v: Int) {
        out.add((v ushr 24).toByte())
        out.add((v ushr 16).toByte())
        out.add((v ushr 8).toByte())
        out.add(v.toByte())
    }

    // ---------------------------------------------------------------------
    // Data chunks (unchanged behaviour)
    // ---------------------------------------------------------------------

    data class Chunk(
        val streamId: Long,
        val seq: Long,
        val offset: Long,
        val final: Boolean,
        val sha: ByteArray,
        val data: ByteArray,
    ) {
        fun verify(): Boolean = sha256(data).contentEquals(sha)
    }

    /** stream_id u64 | seq u64 | offset u64 | final u8 | sha256[32] | data */
    fun encodeChunk(streamId: Long, seq: Long, offset: Long, final: Boolean, data: ByteArray): ByteArray {
        val sha = sha256(data)
        val buf = ByteBuffer.allocate(57 + data.size)
        buf.putLong(streamId)
        buf.putLong(seq)
        buf.putLong(offset)
        buf.put(if (final) 1 else 0)
        buf.put(sha)
        buf.put(data)
        return buf.array()
    }

    fun decodeChunk(bytes: ByteArray): Chunk {
        require(bytes.size >= 57) { "short chunk" }
        val buf = ByteBuffer.wrap(bytes)
        val streamId = buf.long
        val seq = buf.long
        val offset = buf.long
        val final = buf.get().toInt() == 1
        val sha = ByteArray(32)
        buf.get(sha)
        val data = ByteArray(buf.remaining())
        buf.get(data)
        return Chunk(streamId, seq, offset, final, sha, data)
    }

    // ---------------------------------------------------------------------
    // Minimal deterministic JSON model + serde_json-compatible writer/reader.
    // ---------------------------------------------------------------------

    sealed class JsonValue {
        object JsonNull : JsonValue()
        data class Bool(val value: Boolean) : JsonValue()
        /** Number stored as its canonical literal token for exact round-trips. */
        data class Num(val literal: String) : JsonValue()
        data class Str(val value: String) : JsonValue()
        data class Arr(val items: List<JsonValue>) : JsonValue()
        /** Members order is irrelevant on write: [Json.write] always sorts keys. */
        data class Obj(val members: Map<String, JsonValue>) : JsonValue()

        companion object {
            fun of(v: Int): JsonValue = Num(v.toString())
            fun of(v: Long): JsonValue = Num(v.toString())
            fun of(v: String): JsonValue = Str(v)
        }
    }

    /**
     * Hand-written serializer/parser that reproduces serde_json's compact layout:
     * object members emitted in sorted (UTF-8 byte) order, integers as bare
     * tokens, and the serde string-escape set (control chars, `"` and `\`; no
     * forward-slash or non-ASCII escaping).
     */
    private object Json {
        private const val HEX = "0123456789abcdef"

        fun write(v: JsonValue, out: StringBuilder) {
            when (v) {
                is JsonValue.JsonNull -> out.append("null")
                is JsonValue.Bool -> out.append(if (v.value) "true" else "false")
                is JsonValue.Num -> out.append(v.literal)
                is JsonValue.Str -> writeString(v.value, out)
                is JsonValue.Arr -> {
                    out.append('[')
                    v.items.forEachIndexed { i, item ->
                        if (i > 0) out.append(',')
                        write(item, out)
                    }
                    out.append(']')
                }
                is JsonValue.Obj -> {
                    out.append('{')
                    // serde_json (no preserve_order) sorts object keys by UTF-8 bytes.
                    val keys = v.members.keys.sortedWith(KEY_ORDER)
                    keys.forEachIndexed { i, key ->
                        if (i > 0) out.append(',')
                        writeString(key, out)
                        out.append(':')
                        write(v.members[key]!!, out)
                    }
                    out.append('}')
                }
            }
        }

        private val KEY_ORDER = Comparator<String> { a, b ->
            val ba = a.toByteArray(Charsets.UTF_8)
            val bb = b.toByteArray(Charsets.UTF_8)
            val n = minOf(ba.size, bb.size)
            for (k in 0 until n) {
                val d = (ba[k].toInt() and 0xFF) - (bb[k].toInt() and 0xFF)
                if (d != 0) return@Comparator d
            }
            ba.size - bb.size
        }

        fun writeString(s: String, out: StringBuilder) {
            out.append('"')
            for (ch in s) {
                when (ch) {
                    '"' -> out.append("\\\"")
                    '\\' -> out.append("\\\\")
                    '\b' -> out.append("\\b")
                    '\n' -> out.append("\\n")
                    '\r' -> out.append("\\r")
                    '\t' -> out.append("\\t")
                    '\u000C' -> out.append("\\f")
                    else -> {
                        val c = ch.code
                        if (c < 0x20) {
                            out.append("\\u00")
                            out.append(HEX[(c shr 4) and 0xF])
                            out.append(HEX[c and 0xF])
                        } else {
                            out.append(ch)
                        }
                    }
                }
            }
            out.append('"')
        }

        fun parse(text: String): JsonValue {
            val p = Parser(text)
            p.skipWs()
            val v = p.parseValue()
            p.skipWs()
            if (!p.eof()) throw ProtocolException("trailing JSON content")
            return v
        }
        private class Parser(private val s: String) {
            private var i = 0

            fun eof(): Boolean = i >= s.length
            private fun cur(): Char = s[i]

            fun skipWs() {
                while (i < s.length) {
                    val c = s[i]
                    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++ else break
                }
            }

            fun parseValue(): JsonValue {
                if (eof()) throw ProtocolException("unexpected end of JSON")
                return when (val c = cur()) {
                    '{' -> parseObject()
                    '[' -> parseArray()
                    '"' -> JsonValue.Str(parseString())
                    't' -> expect("true").let { JsonValue.Bool(true) }
                    'f' -> expect("false").let { JsonValue.Bool(false) }
                    'n' -> expect("null").let { JsonValue.JsonNull }
                    else -> if (c == '-' || c.isDigit()) parseNumber()
                    else throw ProtocolException("invalid JSON token '$c'")
                }
            }

            private fun expect(lit: String) {
                if (!s.startsWith(lit, i)) throw ProtocolException("invalid JSON literal")
                i += lit.length
            }

            private fun parseObject(): JsonValue.Obj {
                expect("{")
                val members = LinkedHashMap<String, JsonValue>()
                skipWs()
                if (!eof() && cur() == '}') { i++; return JsonValue.Obj(members) }
                while (true) {
                    skipWs()
                    val key = parseString()
                    skipWs()
                    if (eof() || cur() != ':') throw ProtocolException("expected ':'")
                    i++
                    skipWs()
                    members[key] = parseValue()
                    skipWs()
                    if (eof()) throw ProtocolException("unterminated object")
                    when (cur()) {
                        ',' -> { i++; continue }
                        '}' -> { i++; return JsonValue.Obj(members) }
                        else -> throw ProtocolException("expected ',' or '}'")
                    }
                }
            }

            private fun parseArray(): JsonValue.Arr {
                expect("[")
                val items = ArrayList<JsonValue>()
                skipWs()
                if (!eof() && cur() == ']') { i++; return JsonValue.Arr(items) }
                while (true) {
                    skipWs()
                    items.add(parseValue())
                    skipWs()
                    if (eof()) throw ProtocolException("unterminated array")
                    when (cur()) {
                        ',' -> { i++; continue }
                        ']' -> { i++; return JsonValue.Arr(items) }
                        else -> throw ProtocolException("expected ',' or ']'")
                    }
                }
            }

            private fun parseNumber(): JsonValue.Num {
                val start = i
                if (!eof() && cur() == '-') i++
                while (!eof() && (cur().isDigit() || cur() == '.' || cur() == 'e' ||
                        cur() == 'E' || cur() == '+' || cur() == '-')) i++
                val token = s.substring(start, i)
                if (token.isEmpty() || token == "-") throw ProtocolException("invalid number")
                return JsonValue.Num(token)
            }

            private fun parseString(): String {
                if (eof() || cur() != '"') throw ProtocolException("expected '\"'")
                i++
                val sb = StringBuilder()
                while (true) {
                    if (eof()) throw ProtocolException("unterminated string")
                    val c = cur()
                    i++
                    when {
                        c == '"' -> return sb.toString()
                        c != '\\' -> sb.append(c)
                        eof() -> throw ProtocolException("bad escape")
                        else -> {
                            val e = cur(); i++
                            when (e) {
                                '"' -> sb.append('"')
                                '\\' -> sb.append('\\')
                                '/' -> sb.append('/')
                                'b' -> sb.append('\b')
                                'n' -> sb.append('\n')
                                'r' -> sb.append('\r')
                                't' -> sb.append('\t')
                                'f' -> sb.append('\u000C')
                                'u' -> {
                                    val hex = s.substring(i, i + 4); i += 4
                                    sb.append(hex.toInt(16).toChar())
                                }
                                else -> throw ProtocolException("unknown escape '\\$e'")
                            }
                        }
                    }
                }
            }
        }
    }
}
