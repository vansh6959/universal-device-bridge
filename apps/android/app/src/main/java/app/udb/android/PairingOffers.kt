package app.udb.android

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Ephemeral pairing material: the one-time QR secret, its session, and the rate
 * limiter that guards it. The Kotlin mirror of `crates/udb-core/src/pairing.rs`.
 *
 * Nothing here is ever persisted. The secret exists only in memory for the length of
 * one offer, and an offer that outlives the screen showing it is useless, so the
 * registry holds a single live session and consumes it on the first attempt - which
 * is what makes a captured QR string unable to drive a second pairing.
 */
class PairingSession(
    val sid: String,
    val secret: ByteArray,
    val createdAt: Long,
    val expiresAt: Long,
) {
    fun isLive(now: Long): Boolean = now < expiresAt

    override fun toString(): String = "PairingSession(sid=$sid, expiresAt=$expiresAt, secret=redacted)"
}

class PairingOfferRegistry {
    private class Window(var start: Long, var failures: Int, var blockedUntil: Long)

    private var current: PairingSession? = null
    private val attempts = HashMap<String, Window>()

    /** Create a fresh offer, discarding any earlier one: only one QR can be shown. */
    fun create(now: Long, ttlSecs: Long = DEFAULT_TTL_SECS): String {
        val secret = ByteArray(SECRET_BYTES).also { SecureRandom().nextBytes(it) }
        val sid = B64.encodeUrlNoPad(ByteArray(SID_BYTES).also { SecureRandom().nextBytes(it) })
        current = PairingSession(sid, secret, now, now + ttlSecs)
        return sid
    }

    /**
     * Consume the offer for one attempt. Single use: it leaves the registry whether
     * or not the run later succeeds. Null when the sid is unknown or expired, which
     * is the answer a replay gets.
     */
    fun consume(sid: String, now: Long): PairingSession? {
        val session = current ?: return null
        if (session.sid != sid) return null
        if (!session.isLive(now)) return null
        current = null
        return session
    }

    fun cancel(sid: String) {
        if (current?.sid == sid) current = null
    }

    fun liveCount(now: Long): Int = if (current?.isLive(now) == true) 1 else 0

    /** Reject a source that has failed too often, before spending crypto on it. */
    fun rateLimited(key: String, now: Long): Boolean = (attempts[key]?.blockedUntil ?: 0L) > now

    fun recordFailure(key: String, now: Long) {
        val window = attempts.getOrPut(key) { Window(now, 0, 0) }
        if (now - window.start > RATE_LIMIT_WINDOW_SECS) {
            window.start = now
            window.failures = 0
        }
        window.failures += 1
        if (window.failures >= RATE_LIMIT_MAX_ATTEMPTS) window.blockedUntil = now + RATE_LIMIT_WINDOW_SECS
    }

    fun recordSuccess(key: String) {
        attempts.remove(key)
    }

    companion object {
        const val SECRET_BYTES = 32
        const val SID_BYTES = 16
        const val DEFAULT_TTL_SECS = 120L
        const val RATE_LIMIT_MAX_ATTEMPTS = 5
        const val RATE_LIMIT_WINDOW_SECS = 60L

        /**
         * Domain separation matching `PairingSecret::spake2_password`: the value fed
         * to SPAKE2+ is never the raw QR bytes, so a leaked QR string and a leaked
         * derived password can only ever be the same number by chance, never by
         * construction.
         */
        fun spake2Password(secret: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(
            "UDB/PAIR-SECRET/v1".toByteArray(Charsets.UTF_8) + secret,
        )
    }
}
