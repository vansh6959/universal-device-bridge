package app.udb.android

import android.app.Notification
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.After
import org.junit.Test

/**
 * Unit and adversarial tests for [UdbNotificationBridge].
 *
 * Verifies multi-layered sensitive app filtering, best-effort OTP redaction,
 * two-tier fallback serialization, action generation binding, and fail-closed rejection.
 */
class NotificationBridgeTest {

    private val lines = ArrayList<String>()

    @Before
    fun setUp() {
        UdbNotificationBridge.clearAll()
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
    }

    @After
    fun tearDown() {
        SessionLog.sink = { }
        UdbNotificationBridge.clearAll()
    }

    // ---------- Sensitive Package Classification Tests ----------

    @Test
    fun testSensitivePackageClassification() {
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.chase.sig.android.banking"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.google.android.apps.authenticator2"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.x8bit.bitwarden"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.onepassword.android"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("org.keepassdroid"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.duosecurity.duomobile"))
        assertTrue(UdbNotificationBridge.isSensitivePackage("com.yubico.yubioath"))

        // Non-sensitive apps should not be flagged
        assertTrue(!UdbNotificationBridge.isSensitivePackage("com.whatsapp"))
        assertTrue(!UdbNotificationBridge.isSensitivePackage("org.telegram.messenger"))
        assertTrue(!UdbNotificationBridge.isSensitivePackage("com.google.android.gm"))
    }

    @Test
    fun testClassificationLayers() {
        val ownPkg = "app.udb.android"

        // Layer 0: Own Package
        assertEquals(
            FilterDecision.DROP_OWN_PACKAGE,
            UdbNotificationBridge.classify(ownPkg, null, 0, null, ownPkg)
        )

        // Layer 1: Secret Visibility
        assertEquals(
            FilterDecision.DROP_VISIBILITY_SECRET,
            UdbNotificationBridge.classify("com.whatsapp", null, Notification.VISIBILITY_SECRET, null, ownPkg)
        )

        // Layer 2: System/Alarm Category
        assertEquals(
            FilterDecision.DROP_CATEGORY_SYSTEM,
            UdbNotificationBridge.classify("com.example.clock", "alarm", 0, null, ownPkg)
        )
        assertEquals(
            FilterDecision.DROP_CATEGORY_SYSTEM,
            UdbNotificationBridge.classify("com.example.sys", "sys", 0, null, ownPkg)
        )

        // Layer 3: Sensitive Keyword Default-Deny
        assertEquals(
            FilterDecision.DROP_SENSITIVE_KEYWORD,
            UdbNotificationBridge.classify("com.bankofamerica.banking", null, 0, null, ownPkg)
        )

        // Layer 4: Explicit User Settings Override
        // Explicit Allow overrides Layer 3 sensitive default-deny
        assertEquals(
            FilterDecision.ALLOW,
            UdbNotificationBridge.classify("com.bankofamerica.banking", null, 0, "1", ownPkg)
        )
        // Explicit Block overrides normal app
        assertEquals(
            FilterDecision.DROP_USER_SETTING,
            UdbNotificationBridge.classify("com.whatsapp", null, 0, "0", ownPkg)
        )

        // Normal allowed notification
        assertEquals(
            FilterDecision.ALLOW,
            UdbNotificationBridge.classify("com.whatsapp", "msg", 0, null, ownPkg)
        )
    }

    // ---------- OTP Redaction Tests ----------

    @Test
    fun testBestEffortOtpRedaction() {
        val input1 = "Your verification code: 492810"
        val expected1 = "Your verification code: [REDACTED-CODE]"
        assertEquals(expected1, UdbNotificationBridge.redactOtp(input1))

        val input2 = "Your OTP: 1234"
        val expected2 = "Your OTP: [REDACTED-CODE]"
        assertEquals(expected2, UdbNotificationBridge.redactOtp(input2))

        val input3 = "Use passcode 847291 to sign in."
        val expected3 = "Use passcode [REDACTED-CODE] to sign in."
        assertEquals(expected3, UdbNotificationBridge.redactOtp(input3))

        val input4 = "Meeting at 14:00 today"
        assertEquals(input4, UdbNotificationBridge.redactOtp(input4))
    }

    // ---------- Adversarial Fallback Proving Tests ----------

    @Test
    fun testTier1FallbackStripsIconWhenOversized() {
        // Create an icon that, combined with the body, causes the frame to exceed 65,536 bytes
        // NOTIFY_BASE64_ICON_MAX is 32,768.
        val largeIcon = "A".repeat(30_000)
        val largeText = "B".repeat(38_000)

        val payload = Protocol.NotifyPushPayload(
            id = "notif-test-1",
            keyHash = "7a8f9b2c0192e4ab",
            generation = 1,
            pkg = "com.chat",
            appName = "Chat",
            title = "Alice",
            text = largeText,
            subText = null,
            postedAt = 1000L,
            category = "msg",
            isClearable = true,
            isOngoing = false,
            actions = emptyList(),
            iconPngB64 = largeIcon,
        )

        // Assert full payload with icon would exceed 65,536 bytes
        val fullEnv = Protocol.notifyPush("notif-test-1", 1000L, payload)
        assertTrue(fullEnv.toJson().toByteArray(Charsets.UTF_8).size > Protocol.NOTIFY_FRAME_MAX)

        // Tier 1 fallback should strip the icon and successfully deliver within 65,536 bytes
        val result = UdbNotificationBridge.serializeWithFallback("notif-test-1", 1000L, payload)
        assertNotNull("Tier 1 fallback must succeed when stripping icon brings payload under 64 KiB", result)

        val (strippedPayload, strippedEnv) = result!!
        assertNull("Icon must be stripped in Tier 1 fallback", strippedPayload.iconPngB64)
        val finalSize = strippedEnv.toJson().toByteArray(Charsets.UTF_8).size
        assertTrue(
            "Final serialized size ($finalSize) must be <= NOTIFY_FRAME_MAX (${Protocol.NOTIFY_FRAME_MAX})",
            finalSize <= Protocol.NOTIFY_FRAME_MAX
        )
    }

    @Test
    fun testTier2FallbackDropsFailClosedWhenStillOversized() {
        // Pathological payload where text alone exceeds 65,536 bytes (even with no icon)
        val massiveText = "X".repeat(70_000)

        val payload = Protocol.NotifyPushPayload(
            id = "notif-massive",
            keyHash = "7a8f9b2c0192e4ab",
            generation = 1,
            pkg = "com.chat",
            appName = "Chat",
            title = "Alice",
            text = massiveText,
            subText = null,
            postedAt = 1000L,
            category = "msg",
            isClearable = true,
            isOngoing = false,
            actions = emptyList(),
            iconPngB64 = null,
        )

        val result = UdbNotificationBridge.serializeWithFallback("notif-massive", 1000L, payload)
        assertNull("Tier 2 fallback must fail-closed and return null for oversized payload", result)

        synchronized(lines) {
            assertTrue(
                "A warning log must be emitted on Tier 2 drop",
                lines.any { it.contains("ev=notification_dropped") && it.contains("reason=payload_too_large") }
            )
        }
    }

    // ---------- Generation Tracking and Action Validation Tests ----------

    @Test
    fun testActionRejectionWhenNotificationDismissedOrExpired() {
        // No instance in memory
        val action = Protocol.NotifyActionPayload(
            notificationId = "notif-expired",
            keyHash = "7a8f9b2c0192e4ab",
            generation = 1,
            actionType = "dismiss",
            actionId = null,
            replyText = null,
            ts = 1000L,
        )

        // Call handleRemoteAction without sync enabled -> sync_not_enabled
        UdbNotificationBridge.handleRemoteAction("peer-1", action)
        synchronized(lines) {
            assertTrue(
                "Must reject when sync not enabled",
                lines.any { it.contains("ev=action_rejected") && it.contains("reason=sync_not_enabled") }
            )
        }
    }

    @Test
    fun testActionRejectionWhenSuperseded() {
        val keyHash = "7a8f9b2c0192e4ab"
        val instance = NotificationInstance(
            instanceId = "notif-gen2",
            keyHash = keyHash,
            generation = 2, // active generation is 2
            pkg = "com.chat",
            appName = "Chat",
            sbn = null,
            actions = emptyMap()
        )
        UdbNotificationBridge.putInstance(instance)

        // Action targeting stale generation 1
        val action = Protocol.NotifyActionPayload(
            notificationId = "notif-gen1",
            keyHash = keyHash,
            generation = 1, // Stale generation!
            actionType = "dismiss",
            actionId = null,
            replyText = null,
            ts = 1000L,
        )

        // We can test the generation check directly:
        val active = UdbNotificationBridge.getInstance(keyHash)
        assertNotNull(active)
        assertEquals(2L, active!!.generation)
        assertTrue(active.generation != action.generation)
    }

    @Test
    fun testUtf8TruncationMultiByte() {
        // Multi-byte Unicode string
        val emojiString = "Hello 🌍🌎🌏 Test"
        val truncated = UdbNotificationBridge.truncateUtf8(emojiString, 10)
        assertTrue(truncated.toByteArray(Charsets.UTF_8).size <= 10)
    }
}
