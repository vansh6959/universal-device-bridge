package app.udb.android

import android.app.Notification
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Base64
import java.io.ByteArrayOutputStream
import java.lang.ref.WeakReference
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Robust in-memory representation of an interactive action bound to an active notification.
 */
data class ActionBinding(
    val actionId: String,
    val title: String,
    val actionType: String,
    val remoteInput: RemoteInput?,
    val pendingIntent: PendingIntent?,
    val createdAt: Long = System.currentTimeMillis()
)

/**
 * Robust in-memory representation of an active notification instance.
 */
data class NotificationInstance(
    val instanceId: String,
    val keyHash: String,
    val generation: Long,
    val pkg: String,
    val appName: String,
    val sbn: StatusBarNotification?,
    val actions: Map<String, ActionBinding>,
    val createdAt: Long = System.currentTimeMillis()
)

/**
 * Filter decision outcomes for Layer 0-5 classification pipeline.
 */
enum class FilterDecision {
    ALLOW,
    DROP_OWN_PACKAGE,
    DROP_VISIBILITY_SECRET,
    DROP_CATEGORY_SYSTEM,
    DROP_SENSITIVE_KEYWORD,
    DROP_USER_SETTING,
}

/**
 * Decoupled coordinator for Android notification forwarding and remote action dispatch.
 * All state is strictly memory-only; zero disk/database persistence.
 */
object UdbNotificationBridge {

    val SENSITIVE_KEYWORDS = listOf(
        "bank", "banking", "auth", "authenticator",
        "keepass", "bitwarden", "1password", "onepassword", "dashlane", "nordpass",
        "google.android.apps.authenticator2", "msauth", "duo", "yubico", "authy"
    )

    val OTP_REGEX = Regex("(?i)\\b(code|otp|pin|verification|passcode)\\b[:\\s]+([0-9]{4,8})\\b")

    private val activeInstances = ConcurrentHashMap<String, NotificationInstance>()
    private val slotGenerations = ConcurrentHashMap<String, AtomicLong>()

    private var runtimeRef = WeakReference<UdbRuntime>(null)
    private var listenerRef = WeakReference<NotificationListenerService>(null)

    fun registerRuntime(runtime: UdbRuntime) {
        runtimeRef = WeakReference(runtime)
    }

    fun unregisterRuntime() {
        runtimeRef.clear()
        activeInstances.clear()
    }

    fun registerListener(listener: NotificationListenerService) {
        listenerRef = WeakReference(listener)
    }

    fun unregisterListener() {
        listenerRef.clear()
        activeInstances.clear()
    }

    fun clearAll() {
        activeInstances.clear()
        slotGenerations.clear()
    }

    fun activeInstanceCount(): Int = activeInstances.size

    fun getInstance(keyHash: String): NotificationInstance? = activeInstances[keyHash]

    fun putInstance(instance: NotificationInstance) {
        activeInstances[instance.keyHash] = instance
    }

    fun removeInstance(keyHash: String): NotificationInstance? = activeInstances.remove(keyHash)

    // ---------- Classification Pipeline (Layers 0 - 5) ----------

    fun isSensitivePackage(pkg: String): Boolean {
        val lower = pkg.lowercase()
        return SENSITIVE_KEYWORDS.any { lower.contains(it) }
    }

    fun classify(
        pkg: String,
        category: String?,
        visibility: Int,
        userSetting: String?,
        ownPkg: String
    ): FilterDecision {
        // Layer 0: Own Package Loop Check
        if (pkg == ownPkg) {
            return FilterDecision.DROP_OWN_PACKAGE
        }

        // Layer 1: OS Visibility Compliance
        if (visibility == Notification.VISIBILITY_SECRET) {
            return FilterDecision.DROP_VISIBILITY_SECRET
        }

        // Layer 4: Explicit User Setting Override (checked before heuristics)
        if (userSetting == "0") {
            return FilterDecision.DROP_USER_SETTING
        }
        if (userSetting == "1") {
            return FilterDecision.ALLOW
        }

        // Layer 2: Metadata & Category Heuristics
        if (category != null) {
            val catLower = category.lowercase()
            if (catLower == "alarm" || catLower == "sys" || catLower == "system" ||
                category == Notification.CATEGORY_ALARM || category == Notification.CATEGORY_SYSTEM
            ) {
                return FilterDecision.DROP_CATEGORY_SYSTEM
            }
        }

        // Layer 3: Namespace Keyword Pattern Match (Default-Deny Blocklist)
        if (isSensitivePackage(pkg)) {
            return FilterDecision.DROP_SENSITIVE_KEYWORD
        }

        return FilterDecision.ALLOW
    }

    fun redactOtp(text: String): String {
        return OTP_REGEX.replace(text) { matchResult ->
            val code = matchResult.groups[2]?.value ?: ""
            matchResult.value.replace(code, "[REDACTED-CODE]")
        }
    }

    fun truncateUtf8(s: String, maxBytes: Int): String {
        val bytes = s.toByteArray(Charsets.UTF_8)
        if (bytes.size <= maxBytes) return s
        val bb = ByteBuffer.wrap(bytes, 0, maxBytes)
        val cb = CharBuffer.allocate(maxBytes)
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.IGNORE)
            .onUnmappableCharacter(CodingErrorAction.IGNORE)
        decoder.decode(bb, cb, true)
        decoder.flush(cb)
        cb.flip()
        return cb.toString()
    }

    fun computeKeyHash(key: String): String {
        return Protocol.hex(Protocol.sha256(key.toByteArray(Charsets.UTF_8))).take(16)
    }

    fun computeActionId(index: Int, title: String, resultKey: String?): String {
        val digest = Protocol.hex(Protocol.sha256((title + "|" + (resultKey ?: "btn")).toByteArray(Charsets.UTF_8))).take(8)
        return "act.$index.$digest"
    }

    // ---------- Two-Tier Fallback Serialization ----------

    fun serializeWithFallback(
        instanceId: String,
        postTime: Long,
        payload: Protocol.NotifyPushPayload
    ): Pair<Protocol.NotifyPushPayload, Protocol.Envelope>? {
        // Attempt 0: full payload with icon
        var currentPayload = payload
        var env = Protocol.notifyPush(instanceId, postTime, currentPayload)
        var size = env.toJson().toByteArray(Charsets.UTF_8).size
        if (size <= Protocol.NOTIFY_FRAME_MAX) {
            return currentPayload to env
        }

        // Tier 1 Fallback: strip icon if present
        if (currentPayload.iconPngB64 != null) {
            currentPayload = currentPayload.copy(iconPngB64 = null)
            env = Protocol.notifyPush(instanceId, postTime, currentPayload)
            size = env.toJson().toByteArray(Charsets.UTF_8).size
            if (size <= Protocol.NOTIFY_FRAME_MAX) {
                return currentPayload to env
            }
        }

        // Tier 2 Fallback: drop locally fail-closed if still over limit
        SessionLog.line(
            "udb-notif ts=${System.currentTimeMillis()} ev=notification_dropped " +
                "reason=payload_too_large bytes=$size id=$instanceId"
        )
        return null
    }

    // ---------- Android SBN Handling ----------

    fun onNotificationPosted(sbn: StatusBarNotification) {
        val runtime = runtimeRef.get() ?: return
        val context = runtime.appContext
        val ownPkg = context.packageName
        val pkg = sbn.packageName
        val notif = sbn.notification ?: return

        val keyHash = computeKeyHash(sbn.key)
        val genCounter = slotGenerations.computeIfAbsent(keyHash) { AtomicLong(0L) }
        val generation = genCounter.incrementAndGet()
        val instanceId = "notif-$keyHash.${sbn.postTime}.$generation"

        val category = notif.category
        val visibility = notif.visibility

        // Resolve app label
        val appName = try {
            val pm = context.packageManager
            val appInfo = pm.getApplicationInfo(pkg, 0)
            pm.getApplicationLabel(appInfo).toString()
        } catch (e: Exception) {
            pkg
        }

        // Extract title, text, subText
        val title = notif.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.take(256) ?: appName
        var rawText = notif.extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: notif.extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?: ""
        val subText = notif.extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()?.take(128)

        // Extract actions
        val rawActions = notif.actions ?: emptyArray()
        val actionBindings = mutableMapOf<String, ActionBinding>()
        val protoActions = ArrayList<Protocol.NotificationAction>()

        for (i in 0 until minOf(rawActions.size, Protocol.NOTIFY_ACTIONS_MAX)) {
            val a = rawActions[i] ?: continue
            val remoteInput = a.remoteInputs?.firstOrNull()
            val actionType = if (remoteInput != null) "reply" else "button"
            val placeholder = remoteInput?.label?.toString()?.take(128)
            val actionTitle = a.title?.toString()?.take(64) ?: "Action"
            val actionId = computeActionId(i, actionTitle, remoteInput?.resultKey)

            actionBindings[actionId] = ActionBinding(
                actionId = actionId,
                title = actionTitle,
                actionType = actionType,
                remoteInput = remoteInput,
                pendingIntent = a.actionIntent
            )
            protoActions.add(
                Protocol.NotificationAction(
                    id = actionId,
                    title = actionTitle,
                    actionType = actionType,
                    placeholder = placeholder
                )
            )
        }

        // Extract icon PNG base64 (bounded to 24 KiB raw PNG, 32 KiB base64)
        val iconB64: String? = try {
            val icon = notif.getLargeIcon() ?: notif.smallIcon
            if (icon != null) {
                val drawable = icon.loadDrawable(context)
                drawableToPngBase64(drawable)
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }

        val sanitizedText = truncateUtf8(redactOtp(rawText), Protocol.NOTIFY_BODY_TEXT_MAX)

        val instance = NotificationInstance(
            instanceId = instanceId,
            keyHash = keyHash,
            generation = generation,
            pkg = pkg,
            appName = appName,
            sbn = sbn,
            actions = actionBindings
        )
        activeInstances[keyHash] = instance

        // Find connected peers with notification sync enabled
        val connectedPeers = runtime.store.listDevices().filter { record ->
            runtime.store.setting("notification_sync:${record.id}") == "1" &&
                record.capabilities.contains("notifications")
        }

        if (connectedPeers.isEmpty()) {
            return
        }

        for (peer in connectedPeers) {
            val userFilter = runtime.store.setting("notif_filter:${peer.id}:$pkg")
            val decision = classify(pkg, category, visibility, userFilter, ownPkg)
            if (decision != FilterDecision.ALLOW) {
                SessionLog.line(
                    "udb-notif ts=${System.currentTimeMillis()} peer=${peer.id} " +
                        "ev=notification_filtered reason=$decision pkg=$pkg id=$instanceId"
                )
                continue
            }

            val payload = Protocol.NotifyPushPayload(
                id = instanceId,
                keyHash = keyHash,
                generation = generation,
                pkg = pkg,
                appName = appName,
                title = title,
                text = sanitizedText,
                subText = subText,
                postedAt = sbn.postTime,
                category = category?.take(32),
                isClearable = sbn.isClearable,
                isOngoing = sbn.isOngoing,
                actions = protoActions,
                iconPngB64 = iconB64
            )

            val serialized = serializeWithFallback(instanceId, sbn.postTime, payload) ?: continue
            val (_, env) = serialized
            runtime.sendNotificationEnvelopeToPeer(peer.id, env)
            SessionLog.line(
                "udb-notif ts=${System.currentTimeMillis()} peer=${peer.id} " +
                    "ev=notification_forwarded id=$instanceId key_hash=$keyHash gen=$generation pkg=$pkg"
            )
        }
    }

    fun onNotificationRemoved(sbn: StatusBarNotification) {
        val runtime = runtimeRef.get() ?: return
        val keyHash = computeKeyHash(sbn.key)
        val instance = activeInstances.remove(keyHash) ?: return

        val connectedPeers = runtime.store.listDevices().filter { record ->
            runtime.store.setting("notification_sync:${record.id}") == "1" &&
                record.capabilities.contains("notifications")
        }

        val actionPayload = Protocol.NotifyActionPayload(
            notificationId = instance.instanceId,
            keyHash = keyHash,
            generation = instance.generation,
            actionType = "dismiss",
            actionId = null,
            replyText = null,
            ts = System.currentTimeMillis()
        )
        val env = Protocol.notifyAction(instance.instanceId, System.currentTimeMillis(), actionPayload)

        for (peer in connectedPeers) {
            runtime.sendNotificationEnvelopeToPeer(peer.id, env)
            SessionLog.line(
                "udb-notif ts=${System.currentTimeMillis()} peer=${peer.id} " +
                    "ev=local_dismissal_forwarded id=${instance.instanceId} key_hash=$keyHash gen=${instance.generation}"
            )
        }
    }

    // ---------- Remote Action Dispatch ----------

    fun handleRemoteAction(peerDeviceId: String, action: Protocol.NotifyActionPayload) {
        val runtime = runtimeRef.get()
        val store = runtime?.store
        if (store == null || store.setting("notification_sync:$peerDeviceId") != "1") {
            SessionLog.line(
                "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                    "ev=action_rejected reason=sync_not_enabled id=${action.notificationId}"
            )
            return
        }

        val instance = activeInstances[action.keyHash]
        if (instance == null) {
            SessionLog.line(
                "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                    "ev=action_rejected reason=notification_dismissed_or_expired id=${action.notificationId}"
            )
            return
        }

        if (instance.generation != action.generation) {
            SessionLog.line(
                "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                    "ev=action_rejected reason=notification_superseded active_gen=${instance.generation} " +
                    "action_gen=${action.generation} id=${action.notificationId}"
            )
            return
        }

        when (action.actionType) {
            "dismiss" -> {
                val sbn = instance.sbn
                if (sbn != null && !sbn.isClearable) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=not_clearable id=${action.notificationId}"
                    )
                    return
                }
                val listener = listenerRef.get()
                if (listener != null && sbn != null) {
                    listener.cancelNotification(sbn.key)
                }
                activeInstances.remove(action.keyHash)
                SessionLog.line(
                    "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                        "ev=action_dismissed id=${action.notificationId} key_hash=${action.keyHash}"
                )
            }
            "reply" -> {
                val actionId = action.actionId
                val replyText = action.replyText
                if (actionId.isNullOrEmpty() || replyText.isNullOrEmpty()) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=missing_reply_data id=${action.notificationId}"
                    )
                    return
                }
                val binding = instance.actions[actionId]
                if (binding == null) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=unsupported_action id=${action.notificationId} action_id=$actionId"
                    )
                    return
                }
                val remoteInput = binding.remoteInput
                if (remoteInput == null || binding.pendingIntent == null) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=no_remote_input id=${action.notificationId} action_id=$actionId"
                    )
                    return
                }
                try {
                    val context = listenerRef.get() ?: runtime.appContext
                    val intent = Intent()
                    val bundle = Bundle()
                    bundle.putCharSequence(remoteInput.resultKey, replyText)
                    RemoteInput.addResultsToIntent(arrayOf(remoteInput), intent, bundle)
                    binding.pendingIntent.send(context, 0, intent)
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_replied id=${action.notificationId} action_id=$actionId"
                    )
                } catch (e: PendingIntent.CanceledException) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=expired_pending_intent id=${action.notificationId}"
                    )
                }
            }
            "action" -> {
                val actionId = action.actionId
                if (actionId.isNullOrEmpty()) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=missing_action_id id=${action.notificationId}"
                    )
                    return
                }
                val binding = instance.actions[actionId]
                if (binding == null || binding.pendingIntent == null) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=unsupported_action id=${action.notificationId} action_id=$actionId"
                    )
                    return
                }
                try {
                    binding.pendingIntent.send()
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_executed id=${action.notificationId} action_id=$actionId"
                    )
                } catch (e: PendingIntent.CanceledException) {
                    SessionLog.line(
                        "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                            "ev=action_rejected reason=expired_pending_intent id=${action.notificationId}"
                    )
                }
            }
            else -> {
                SessionLog.line(
                    "udb-notif ts=${System.currentTimeMillis()} peer=$peerDeviceId " +
                        "ev=action_rejected reason=unrecognized_action_type type=${action.actionType} id=${action.notificationId}"
                )
            }
        }
    }

    private fun drawableToPngBase64(drawable: Drawable?): String? {
        if (drawable == null) return null
        val bitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
            drawable.bitmap
        } else {
            val width = if (drawable.intrinsicWidth > 0) drawable.intrinsicWidth else 48
            val height = if (drawable.intrinsicHeight > 0) drawable.intrinsicHeight else 48
            val bmp = Bitmap.createBitmap(width.coerceAtMost(64), height.coerceAtMost(64), Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            bmp
        }
        val scaled = if (bitmap.width > 64 || bitmap.height > 64) {
            Bitmap.createScaledBitmap(bitmap, 64, 64, true)
        } else {
            bitmap
        }
        val stream = ByteArrayOutputStream()
        scaled.compress(Bitmap.CompressFormat.PNG, 100, stream)
        val bytes = stream.toByteArray()
        if (bytes.size > Protocol.NOTIFY_RAW_ICON_MAX) {
            return null
        }
        val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        return if (b64.length <= Protocol.NOTIFY_BASE64_ICON_MAX) b64 else null
    }
}
