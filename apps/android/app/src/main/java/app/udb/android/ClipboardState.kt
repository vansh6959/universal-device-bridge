package app.udb.android

/**
 * The clipboard sync rules, mirrored statement for statement from
 * `crates/udb-net/src/clipboard.rs`. No operating system in sight: the OS lives
 * behind [ClipboardBridge], and `protocol/vectors/clipboard.json` is the authority
 * that the two mirrors agree — a test on each side reads the same file.
 *
 * Three properties this file is the only place they can be established on Android:
 *  - No loop. An applied clip is never re-transmitted: an origin marker recognising
 *    our own writes, plus digest equality for the case a third-party app strips it.
 *  - Convergence, and nothing more. Concurrent edits resolve to one value both
 *    devices reach, via a Lamport counter with a device-id tie-break. Wall-clock
 *    time never influences an outcome.
 *  - Content never escapes. Digest, byte count and revision are the only things
 *    returnable or loggable; [clipLogLine] has no parameter through which text
 *    could be passed.
 */

/** The payload of one `clipboard_set`, mirroring `ClipboardSetPayload`. */
data class ClipboardSpec(
    val rev: Long,
    val kind: String,
    val text: String,
    val sha256: String,
    val bytes: Long,
    val sensitive: Boolean,
)

/** The clip this device currently believes is current. Mirrors `HeldClip`. */
data class HeldClip(
    val rev: Long,
    /** Computed from the text on the side that holds it, never taken on trust. */
    val sha256: String,
    /** Whose clipboard this is — ours, or the peer we received it from. The
     * tie-break sorts against this, so marker and owner are different things. */
    val owner: String,
)

/** What this device decided about an item that arrived from a peer. */
enum class RemoteDecision {
    APPLIED,
    SKIPPED_DUPLICATE,
    /** Sync is off for this peer: nothing consulted, nothing applied. Distinct from
     * [SKIPPED_STALE] so the UI can say "paused by the other device" rather than
     * imply the item lost a race it never entered. */
    SKIPPED_DISABLED,
    SKIPPED_STALE,
    SKIPPED_SENSITIVE,
    REFUSED_KIND,
    REFUSED_TOO_LARGE,
    REFUSED_EMPTY,
    ;

    /** The snake-case name the shared vectors use, so both languages compare strings. */
    fun wireName(): String = name.lowercase()
}

/** What the wire path may do with one parsed payload. Mirrors `ClipReceive`. */
sealed class ClipReceive {
    /** Admissible; [sha256] is the peer's claim after the shape check, so it is safe
     * to log and to hand to a renderer. */
    data class Publish(
        val rev: Long,
        val sha256: String,
        val bytes: Long,
        val sensitive: Boolean,
    ) : ClipReceive()

    /** Refused. [line] is the whole and only thing this payload produces: no event,
     * and none of the offending value in it. */
    data class Refused(val line: String) : ClipReceive()
}

/** Whether a peer's `sha256` claim has the shape of the thing it claims to be.
 *
 * Exactly 64 hex characters. Without this, the invariant that content never appears
 * in a log line is defeatable through the field whose declared purpose is integrity
 * metadata: a claim containing a newline makes one payload into two log lines.
 * Deliberately a shape check, not a recomputation — verifying the claim against the
 * content belongs with the core's gates. Mirrors `is_sha256_hex`. */
fun isSha256Hex(claim: String): Boolean =
    claim.length == 64 && claim.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

/** Decide what a parsed clipboard payload may be logged and emitted as.
 * Mirrors `classify_clip_receive`. */
fun classifyClipReceive(nowMs: Long, sid: String, peer: String, p: ClipboardSpec): ClipReceive {
    if (!isSha256Hex(p.sha256)) {
        return ClipReceive.Refused(
            clipLogLine(nowMs, sid, peer, "refused", p.rev, p.bytes, "-", "bad_digest"),
        )
    }
    if (p.bytes > ClipboardState.MAX_TEXT_BYTES ||
        p.text.toByteArray(Charsets.UTF_8).size.toLong() > ClipboardState.MAX_TEXT_BYTES
    ) {
        return ClipReceive.Refused(
            clipLogLine(nowMs, sid, peer, "refused", p.rev, p.bytes, p.sha256, "too_large"),
        )
    }
    return ClipReceive.Publish(p.rev, p.sha256, p.bytes, p.sensitive)
}

/** The only log formatter for this feature. It takes a digest and a count and has no
 * parameter through which text could be passed, which is the point.
 * Mirrors `clip_log_line`. */
fun clipLogLine(
    nowMs: Long,
    sid: String,
    peer: String,
    ev: String,
    rev: Long,
    bytes: Long,
    sha: String,
    reason: String? = null,
): String {
    val base = "udb-clip ts=$nowMs sid=$sid peer=$peer ev=$ev rev=$rev bytes=$bytes sha=$sha"
    return if (reason == null) base else "$base reason=$reason"
}

/**
 * The sync state for one peer. Mirrors `ClipboardState`.
 *
 * [lamport] is the shared maximum both devices have ever *seen*, which is what makes
 * a concurrent edit resolvable without trusting either clock. [lastSentSha] is the
 * dedupe against unchanged content.
 */
class ClipboardState(private val me: String, private val bridge: ClipboardBridge) {

    private var enabled: Boolean = false
    private var lamport: Long = 0
    private var held: HeldClip? = null
    private var lastSentSha: String? = null
    private val seenIds = ArrayDeque<String>()

    /** Sync starts off: the grant comes from the settings table, and a device that
     * has never been enabled must not receive or transmit just because a process
     * started. */
    fun setEnabled(on: Boolean) {
        enabled = on
    }

    fun held(): HeldClip? = held

    /** A local copy happened. Null means there is nothing worth sending, and every
     * null here is a reason the wire stays quiet. Mirrors `note_local_change`. */
    fun noteLocalChange(): ClipboardSpec? {
        if (!enabled) return null
        // Defence one against a loop: content carrying our own marker was written by
        // us when we applied the peer's item. This gate precedes read(), so an echo
        // never even has its content measured.
        if (bridge.origin() == me) return null
        val text = bridge.read() ?: return null
        val bytes = text.toByteArray(Charsets.UTF_8).size.toLong()
        if (bytes == 0L || bytes > MAX_TEXT_BYTES) return null
        val sha = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8)))
        if (sha == lastSentSha) return null
        // lamport already carries the highest revision ever seen, remote items
        // included, so the next send cannot look older than anything either side
        // holds. Saturating: an overflow here would be a clock reset, and
        // ADOPTED_REV_MAX keeps that edge unreachable anyway.
        lamport = if (lamport == Long.MAX_VALUE) lamport else lamport + 1
        val rev = lamport
        lastSentSha = sha
        held = HeldClip(rev, sha, me)
        return ClipboardSpec(rev, KIND_TEXT, text, sha, bytes, sensitive = false)
    }

    /**
     * A peer's item arrived. Decide, and if it wins, write it.
     * Mirrors `accept_remote`, including the ordering the Rust side established:
     * the clock rises on receipt above every gate, and the empty-held arm compares
     * against the floor as it was *before* this receipt.
     */
    fun acceptRemote(from: String, p: ClipboardSpec): RemoteDecision {
        // The clock advances on what we have seen, not on what we are about to send.
        // Raising a counter is not consent, not storage, not transmission. seenBefore
        // is the floor before this receipt, which is what the empty-held arm needs:
        // after the next line lamport no longer distinguishes "never saw anything"
        // from "saw rev 50 and refused it".
        val seenBefore = lamport
        // The peer's claim is bounded on the way in: this is the only place a number
        // the peer typed enters this device's arithmetic. Kotlin's Long is signed, so
        // the Rust bound u64::MAX >> 2 is Long.MAX_VALUE shr 1 here — NOT shr 2.
        val claimed = minOf(p.rev, ADOPTED_REV_MAX)
        lamport = maxOf(lamport, claimed)
        if (!enabled) return RemoteDecision.SKIPPED_DISABLED
        if (p.kind != KIND_TEXT) return RemoteDecision.REFUSED_KIND
        // Empty is refused on the text as much as on the claimed count: a payload
        // that says twelve bytes and carries none must not clear the clipboard.
        if (p.bytes == 0L || p.text.isEmpty()) return RemoteDecision.REFUSED_EMPTY
        if (p.bytes > MAX_TEXT_BYTES ||
            p.text.toByteArray(Charsets.UTF_8).size.toLong() > MAX_TEXT_BYTES
        ) return RemoteDecision.REFUSED_TOO_LARGE
        if (p.sensitive) return RemoteDecision.SKIPPED_SENSITIVE

        val current = held
        val wins = when {
            // Holding nothing is not the same as having seen nothing. A device whose
            // grant was off holds nothing yet has a floor it must respect; answering
            // true here would write an out-of-order rev 3 while its peer, which
            // applied the rev 50 that arrived first, refused that very item.
            current == null -> claimed > seenBefore
            claimed > current.rev -> true
            // The same revision seen from two sides must resolve the same way on
            // both, so the comparison is against the routed peer id, not a claim.
            claimed == current.rev -> from < current.owner
            else -> false
        }
        if (!wins) return RemoteDecision.SKIPPED_STALE
        val sha = Protocol.hex(Protocol.sha256(p.text.toByteArray(Charsets.UTF_8)))
        if (current?.sha256 == sha) {
            // Same bytes already held under a different claim: nothing to write, and
            // writing it would fire a local change we would then have to suppress.
            // Defence two — what stops an echo when the marker has been stripped.
            return RemoteDecision.SKIPPED_DUPLICATE
        }
        bridge.write(p.text, me)
        held = HeldClip(claimed, sha, from)
        lastSentSha = null
        return RemoteDecision.APPLIED
    }

    /** Remember an envelope id; report whether it was already seen. Bounded, so a
     * long-lived session cannot grow a set without limit. Mirrors `note_envelope_id`. */
    fun noteEnvelopeId(id: String): Boolean {
        if (id in seenIds) return true
        if (seenIds.size == SEEN_IDS_MAX) seenIds.removeFirst()
        seenIds.addLast(id)
        return false
    }

    companion object {
        /** Mirrors Rust's CLIPBOARD_TEXT_MAX. Far below the 1 MiB control frame. */
        const val MAX_TEXT_BYTES: Long = 65_536L
        const val KIND_TEXT: String = "text"

        /** Rust's ADOPTED_REV_MAX is u64::MAX >> 2; Kotlin's Long is signed, so the
         * same quantity is Long.MAX_VALUE shr 1. Using shr 2 here would be a
         * different, smaller bound and the two engines would disagree. */
        const val ADOPTED_REV_MAX: Long = Long.MAX_VALUE shr 1
        const val SEEN_IDS_MAX: Int = 32
    }
}
