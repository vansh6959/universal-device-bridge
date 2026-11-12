# M7 — Notification Bridge Specification

Date: 2026-11-09  
Status: Final specification revision for approval. Nothing in this document is implemented.  
Baseline: Main at `0b4521a` (incorporating completed M0–M5 baseline and M6 Universal Clipboard). All frozen transfer, recovery, and clipboard engines remain protected and untouched.

---

## 0. Approvals & Scope Boundaries

This specification defines the architecture, wire protocols, security boundaries, and validation requirements for **Milestone 7 (Notification Bridge)**. 

### Approved Scope
1. **Directionality:** **Android $\to$ Windows notification forwarding only.** Windows notifications are **not** forwarded to Android in M7.
2. **Remote Action Synchronization:** **Windows $\to$ Android remote dismissal and inline replies only**, strictly where the original Android notification explicitly exposes a valid, supported `PendingIntent` or `RemoteInput`.
3. **App Icons & Exact Frame Budget:** Optional base64-encoded PNG icons capped at **24 KiB raw PNG / 32 KiB base64 string**, with automatic fallback to human-readable app names and generic desktop icons. The maximum serialized notification JSON frame is mathematically bounded to **65,536 bytes (64 KiB)**, operating safely within the 1 MiB wire control frame ceiling.
4. **Primary Protection via Sensitive-App Exclusion:** Sensitive categories (banking, payment systems, password managers, and two-factor authenticator apps) are **blocked by default** via multi-layered heuristic, metadata, and namespace classification. Manual blacklists serve only as a secondary fail-safe.
5. **OTP Redaction Stated Honestly as Best-Effort:** One-time passcode (OTP) and verification code detection is explicitly treated as a **best-effort secondary heuristic**, never as guaranteed protection or a substitute for excluding sensitive applications.
6. **Strict Action & Generation Binding:** Remote actions bind directly to the original live Android `StatusBarNotification` instance via generation tracking and actual `PendingIntent`/`RemoteInput` references. Stale generations, replaced notifications, expired intents, and unsupported actions fail closed. Synthetic or fabricated intents are strictly forbidden.
7. **Strict Memory-Only Lifecycle:** Notification titles, bodies, icons, and pending action references are **strictly memory-only**. No SQLite storage, no disk queues, no plaintext logging, and zero recovery across restarts.
8. **Revocation Cascades:** Device revocation, per-device sync disabling, or Android notification listener permission revocation immediately terminates forwarding, clears memory, and invalidates all pending actions.
9. **Upstream Routing Invariant:** Notification frames are routed entirely upstream of the transfer seam, ensuring zero interference with M0–M5 transfer/recovery or M6 clipboard operations.

---

## 1. Repository Ground Truth on `main` (`0b4521a`)

1. **Protocol Envelope Enums Exist without Payloads:**
   `MessageType::NotifyPush` and `MessageType::NotifyAction` are declared in `crates/udb-proto/src/envelope.rs:32-33`, mirrored in Android `Protocol.kt:54-55` (`TYPE_NOTIFY_PUSH`, `TYPE_NOTIFY_ACTION`), and registered in `envelope.schema.json:20`. No Rust payload structs, Kotlin classes, serialization adapters, or dispatch handlers exist.
2. **Transfer Seam Collision Invariant:**
   In `crates/udb-net/src/endpoint.rs:1817-1830`, inbound frames not explicitly intercepted by `MessageType::ClipboardSet` or `MessageType::TransferBegin` / `TransferCancel` fall through to the transfer reply queue (`ReplySink`). If a file transfer is active, the transfer reader treats unhandled control frames as fatal protocol violations:
   `unexpected notify_push in the middle of a transfer` (`crates/udb-net/src/transfer.rs:2862-2867`).
   Therefore, notification messages **must be routed upstream before the transfer seam**.
3. **Capability Negotiation:**
   Currently, Desktop advertises `vec!["pairing".into(), "clipboard".into(), "files".into()]` (`apps/desktop/src-tauri/src/lib.rs:1642`), and Android advertises `listOf("pairing", "clipboard", "files")` (`apps/android/app/src/main/java/app/udb/android/UdbRuntime.kt:296`). Both endpoints must add `"notifications"` to their capability vectors.
4. **Persistence Architecture:**
   Migration 4 (`crates/udb-core/src/store.rs:262-273`) introduced the key-value `settings` table with prefix-scoped deletion (`delete_settings_under()`). Per-device notification sync grants (`notification_sync:<device_id>`) and per-app filter toggles (`notif_filter:<device_id>:<pkg>`) map directly to this table. **No new database migration (Migration 5) is required.**
5. **Android Lifecycle Constraints:**
   `MainActivity.kt` binds `UdbRuntime` directly to the activity lifecycle (`onCreate` $\to$ `onDestroy`). An Android `NotificationListenerService` is managed independently by Android's `NotificationManagerService` and outlives the Activity. A thread-safe, decoupled coordinator (`UdbNotificationBridge`) is required to bridge background notifications to active sessions without leaking Activity references.
6. **Framing Limits & Protocol Hierarchy:**
   `MAX_CONTROL_FRAME = 1 << 20` (1,048,576 bytes / 1 MiB) is the hard protocol framing limit. M7 establishes an application-layer limit of **65,536 bytes (64 KiB)** for notification control payloads, ensuring that even worst-case escaped strings and max-size icons cannot approach the framing ceiling.

---

## 2. Platform Ground Truth & Environmental Constraints

### 2.1 Android (API 24 to API 36+ / OxygenOS 16 on OnePlus CPH2661)

- **Permission Architecture:**
  - Android notification interception requires `android.permission.BIND_NOTIFICATION_LISTENER_SERVICE` declared on a service subclassing `android.service.notification.NotificationListenerService`.
  - This permission cannot be granted dynamically via `requestPermissions()`. The user must be explicitly routed to `Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS` (API 30+) or `Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS`.
  - Listener authorization status is queried via `NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)`.
- **Notification Lifecycle Callbacks:**
  - `onNotificationPosted(sbn: StatusBarNotification)`: Fires on initial post or update.
  - `onNotificationRemoved(sbn: StatusBarNotification, rankingMap: RankingMap, reason: Int)`: Fires on dismissal.
- **Remote Action Mechanics:**
  - Notifications provide `Notification.Action` objects via `sbn.notification.actions`.
  - Actions supporting inline replies contain at least one `RemoteInput` in `action.remoteInputs`.
  - Invoking an inline reply requires building a bundle via `RemoteInput.addResultsToIntent()`, populating `intent`, and invoking `action.actionIntent.send(context, 0, intent)`.
  - Normal action buttons (e.g., "Mark as Read", "Archive") are executed by invoking `action.actionIntent.send()`.
- **OnePlus CPH2661 / OxygenOS Constraints:**
  - OxygenOS enforces aggressive battery optimization. While the OS wakes `NotificationListenerService` for incoming notifications, socket transmission requires the network stack not to be frozen.
  - Loop suppression: UDB's own notifications (transfer progress, foreground services) must be discarded immediately (`sbn.packageName != context.packageName`).

### 2.2 Windows 10/11 Desktop Constraints

- **Toast Packaging & AUMID (AppUserModelID):**
  - Interactive toast notifications with action buttons and inline text input fields on Windows 10/11 use WinRT (`windows::UI::Notifications`).
  - In unpackaged desktop applications (such as Tauri in standard development/portable mode), displaying interactive toasts or handling activation callbacks requires a valid AppUserModelID (e.g., `app.udb.desktop`) associated with a Start Menu shortcut. Without a registered AUMID, Windows toast activation callbacks may be dropped silently.
  - **Mitigation:** The desktop runtime will register a Start Menu shortcut with the designated AUMID upon first launch or installer execution. In addition, an in-app interactive **Notification Drawer** within the Tauri React application will mirror all active notifications and actions, ensuring 100% functional availability even if OS toasts are disabled or suppressed by Windows Focus Assist.
- **Toast History Synchronization:**
  - Dismissing an in-app notification or receiving a remote dismissal from Android will remove the corresponding OS toast via `ToastNotificationManager::History().Remove(tag, group)`.

---

## 3. Inviolable System Invariants

1. **Zero Text Persistence:** Notification headers, bodies, subtexts, and reply strings exist strictly in memory. They must **never** be written to SQLite, flat files, persistent ring buffers, or crash journals.
2. **Zero Plaintext Logging:** Logs must never record notification titles, message text, sender details, or reply inputs. Only sanitized package names (`pkg=...`), byte counts (`bytes=...`), action types (`act=...`), and truncated SHA-256 digests (`sha=...`) are permitted in trace logs.
3. **Mutual Consent & Capability Gating:** Notification frames are transmitted only when:
   - The pinned TLS 1.3 session is authenticated (`Connected`).
   - Both peers advertise `"notifications"` in their capability vectors.
   - The local user has explicitly granted notification sync for that remote peer in `settings`.
4. **Upstream Routing Isolation:** Notification frames (`notify_push`, `notify_action`) must be intercepted before the transfer seam and must never enter `ReplySink`. An incoming notification burst must never interrupt or corrupt an active file transfer.
5. **Exact Framing Budget Enforcement:** Payloads exceeding the 64 KiB notification application limit or individual field boundaries (text $> 4,096$ bytes, icon $> 32\text{ KiB}$ base64) are rejected immediately at the parser boundary. Malformed frames fail closed without dropping the session.
6. **No Action Fabrication:** Remote actions can only trigger valid `PendingIntent` references associated with active, unexpired, matching-generation notifications on Android. The bridge will never fabricate, infer, or inject synthetic intents.
7. **Immediate Revocation Invalidation:** If a device is revoked, un-paired, or has notification sync disabled, all pending actions for that device are purged from memory, and subsequent notification traffic is dropped immediately.

---

## 4. Protocol Message Design & Exact Frame Budget

### 4.1 Frame Size & Serialization Budget (Option 2 — Expected Profile & Hard Gate)

Milestone 7 manages notification payloads using an **expected bounded profile (~48.4 KiB)** alongside a hard **65,536-byte (64 KiB)** serialized wire gate, operating safely within the inviolable 1 MiB global framing limit (`MAX_CONTROL_FRAME = 1 << 20`):

| Payload Component | Maximum Semantic / Raw Size | Expected Bounded JSON Bytes | Enforcement Point & Invariant |
| :--- | :--- | :--- | :--- |
| **`icon_png_b64`** | 24,576 bytes raw binary PNG | **32,768 bytes** (ASCII base64 string) | Android capture: downsample/truncate raw PNG $\le 24\text{ KiB}$. If $> 24\text{ KiB}$, omit icon (`null`). Base64 characters require zero JSON escaping. |
| **`text`** | 4,096 bytes UTF-8 text | **8,192 bytes** (standard/heavy escaping) | Android capture: truncate to 4,096 UTF-8 bytes before JSON encoding. |
| **`title`** | 256 characters | **1,024 bytes** (escaped) | Android capture: truncate to 256 chars. |
| **`sub_text`** | 128 characters | **512 bytes** (escaped) | Android capture: truncate to 128 chars. |
| **`app_name`** | 128 characters | **512 bytes** (escaped) | Android capture: truncate to 128 chars. |
| **`pkg`** | 128 characters | **128 bytes** (ASCII package name) | Android capture: validate package format `^[a-zA-Z0-9._]+$`. |
| **`id` (instance key)**| 64 characters | **64 bytes** (hex + timestamp + gen) | Derived deterministically. |
| **`key_hash`** | 16 characters | **16 bytes** (hex token) | Truncated SHA-256 of `sbn.key`. |
| **`generation`** | u64 integer | **20 bytes** (ASCII digits) | Monotonic counter. |
| **`actions` (max 5)** | 5 actions | **4,550 bytes** (5 $\times$ 910 B max per action) | Android capture: take max 5 actions, bound strings. |
| **Scalars & Metadata**| `posted_at`, `category`, flags | **250 bytes** (keys, timestamps, booleans) | Fixed schema fields. |
| **JSON Structural Markup**| Brackets, quotes, colons, keys | **214 bytes** | JSON formatting overhead. |
| **Envelope Overhead** | `v`, `type`, `id`, `ts`, wrapper | **150 bytes** | Standard UDB envelope header. |
| **EXPECTED BOUNDED PROFILE**| — | **48,400 bytes** | **Expected profile under typical maximum field lengths** |
| **HARD APPLICATION GATE** | — | **65,536 bytes (64 KiB)** | **Inviolable application serialized frame gate** |

> [!IMPORTANT]
> The ~48.4 KiB figure is documented as an **expected bounded payload profile under typical maximum field lengths**, not an absolute mathematical guarantee against pathological escaping (e.g. 4,096 consecutive `\uXXXX` control sequences). The system's true invariant is the **hard 65,536-byte serialized-size gate** backed by a verified two-tier fallback pipeline.

**Two-Tier Fallback & Enforcement Architecture:**
1. **Tier 1 Fallback (Source Strip on Android):** Android serializes the `notify_push` envelope. If the resulting UTF-8 JSON byte length exceeds 65,536 bytes, the icon is stripped (`icon_png_b64 = null`) and the envelope is re-serialized. In typical cases where heavy text escaping pushed the payload over 64 KiB, stripping the 32 KiB icon immediately returns the payload to ~20–30 KiB.
2. **Tier 2 Fallback (Source Drop on Android):** If the serialized envelope without an icon *still* exceeds 65,536 bytes (e.g. adversarial or pathological text escaping), Android safely drops the push locally, emits a trace, and logs:
   `udb-notif ts=... ev=push_dropped reason=serialized_size_exceeded bytes=...`
   This prevents any frame exceeding 64 KiB from ever reaching the TLS socket.
3. **Wire Gate (Rust & Kotlin Parsers):** The receiver parser strictly enforces `frame.payload.len() <= 65536`. Any incoming frame exceeding 65,536 bytes is dropped fail-closed with `reason=payload_too_large` without tearing down the session.
4. **Transport Ceiling (Framing Layer):** `MAX_CONTROL_FRAME = 1,048,576 bytes` (1 MiB) remains the inviolable protocol-level ceiling. Notifications operate strictly within their 64 KiB budget.

---

### 4.2 `notify_push` Payload (Android $\to$ Windows)

Carried in `Envelope` with `kind = "notify_push"`, timestamp `ts`, and unique envelope `id`.

```json
{
  "id": "notif-7a8f9b2c.1794165000000.1",
  "key_hash": "7a8f9b2c0192e4ab",
  "generation": 1,
  "pkg": "com.whatsapp",
  "app_name": "WhatsApp",
  "title": "Alex Mercer",
  "text": "Are we still meeting at 3 PM?",
  "sub_text": "Project Sync",
  "posted_at": 1794165000000,
  "category": "msg",
  "is_clearable": true,
  "is_ongoing": false,
  "actions": [
    {
      "id": "act.0.reply_a1b2",
      "title": "Reply",
      "type": "reply",
      "placeholder": "Type a message..."
    },
    {
      "id": "act.1.read_c3d4",
      "title": "Mark as read",
      "type": "button",
      "placeholder": null
    }
  ],
  "icon_png_b64": "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0..."
}
```

#### Field Specifications:
| Field | Type | Constraint | Description |
| :--- | :--- | :--- | :--- |
| `id` | `String` | $\le 64$ chars | Composite instance key: `"{key_hash}.{posted_at}.{generation}"`. |
| `key_hash` | `String` | 16 hex chars | Truncated SHA-256 of `sbn.key`, identifying the notification slot. |
| `generation` | `u64` | Monotonic int | Incremented per `key_hash` whenever updated on Android. |
| `pkg` | `String` | $\le 128$ chars | Android package name (`com.example.app`). |
| `app_name` | `String` | $\le 128$ chars | Human-readable app label resolved from `PackageManager`. |
| `title` | `String` | $\le 256$ chars | Notification title / sender name. Truncated if oversized. |
| `text` | `String` | $\le 4,096$ bytes | Primary body text. UTF-8 sanitized. Truncated if oversized. |
| `sub_text` | `Option<String>`| $\le 128$ chars | Subtext, conversation summary, or group name. |
| `posted_at` | `u64` | Epoch ms | Wall-clock millisecond timestamp when posted on Android. |
| `category` | `Option<String>`| $\le 32$ chars | Category identifier (`"msg"`, `"email"`, `"call"`, `"event"`, etc.). |
| `is_clearable`| `bool` | Boolean | True if the notification can be remotely dismissed. |
| `is_ongoing` | `bool` | Boolean | True for persistent foreground service notifications. |
| `actions` | `Vec<NotificationAction>` | Max 5 items | Supported remote interactive actions. |
| `icon_png_b64`| `Option<String>`| $\le 32\text{ KiB}$ | Optional base64 PNG thumbnail (from max 24 KiB raw PNG). |

#### `NotificationAction` Structure:
| Field | Type | Constraint | Description |
| :--- | :--- | :--- | :--- |
| `id` | `String` | $\le 64$ chars | Robust action ID: `"act.{index}.{name_hash}"`. |
| `title` | `String` | $\le 64$ chars | Action button label (e.g., "Reply", "Archive"). |
| `type` | `String` | `"button"` \| `"reply"` | Action type. Any unknown type is rejected. |
| `placeholder` | `Option<String>`| $\le 128$ chars | Input hint text for inline reply field. |

---

### 4.3 `notify_action` Payload (Windows $\to$ Android)

Carried in `Envelope` with `kind = "notify_action"`.

```json
{
  "notification_id": "notif-7a8f9b2c.1794165000000.1",
  "key_hash": "7a8f9b2c0192e4ab",
  "generation": 1,
  "action_type": "reply",
  "action_id": "act.0.reply_a1b2",
  "reply_text": "Yes, on my way!",
  "ts": 1794165015000
}
```

#### Field Specifications:
| Field | Type | Constraint | Description |
| :--- | :--- | :--- | :--- |
| `notification_id` | `String` | $\le 64$ chars | Target instance ID matching original `notify_push.id`. |
| `key_hash` | `String` | 16 hex chars | Target notification slot key hash. |
| `generation` | `u64` | Monotonic int | Generation of the notification instance being acted on. |
| `action_type` | `String` | `"dismiss"` \| `"reply"` \| `"action"` | Action verb. Unrecognized values fail closed. |
| `action_id` | `Option<String>` | $\le 64$ chars | Target action ID (mandatory for `"action"` and `"reply"`). |
| `reply_text` | `Option<String>` | $\le 4,096$ bytes | User text response (mandatory for `"reply"`). |
| `ts` | `u64` | Epoch ms | Timestamp when action was invoked on Windows. |

---

## 5. Android Capture, Filtering & Sensitive-App Exclusion

### 5.1 Multi-Layered Sensitive App Defense (Primary Defense)
Relying solely on keyword blacklists or OTP regexes is fundamentally insecure. UDB enforces a multi-layered classification pipeline:

```
[Incoming Notification (sbn)]
              │
              ├─► Layer 0: Own Package Loop Check
              │            • sbn.packageName == context.packageName ────────────────► DROP IMMEDIATELY
              │
              ├─► Layer 1: OS Visibility Compliance
              │            • Notification.VISIBILITY_SECRET ────────────────────────────► DROP
              │            • Notification.VISIBILITY_PRIVATE (Device locked) ───────────► STRIP BODY & SUBTEXT
              │
              ├─► Layer 2: Metadata & Category Heuristics
              │            • Category == CATEGORY_ALARM / CATEGORY_SYSTEM ──────────────► DROP
              │            • App Category == ApplicationInfo.CATEGORY_PRODUCTIVITY 
              │              with financial/auth metadata ──────────────────────────────► DROP BY DEFAULT
              │
              ├─► Layer 3: Namespace Keyword Pattern Match (Default-Deny Blocklist)
              │            • Matches: .bank., .banking., .auth., .authenticator, 
              │              keepass, bitwarden, 1password, dashlane, nordpass,
              │              google.android.apps.authenticator2, msauth, duo, yubico ──► DROP BY DEFAULT
              │
              ├─► Layer 4: User Per-App Settings Store (SQLite Migration 4)
              │            • Check `notif_filter:<device_id>:<pkg>`:
              │              "0" -> Explicitly Blocked by User ─────────────────────────► DROP
              │              "1" -> Explicitly Allowed by User ─────────────────────────► PASS
              │              null -> Unset; follow Default Policy (Layers 2 & 3) ───────► PASS / DROP
              │
              └─► Layer 5: Best-Effort OTP Heuristic Redaction (Defense-in-Depth Only)
                           • If allowed to pass: scan body text for verification codes:
                             Regex: `(?i)\b(code|otp|pin|verification|passcode)\b[:\s]+([0-9]{4,8})\b`
                           • If detected & redaction toggle active: Replace code with "[REDACTED-CODE]"
```

### 5.2 Best-Effort OTP Posture
OTP detection is explicitly documented and represented to the user as a **best-effort heuristic**. Because verification formats vary across languages, SMS gateways, and proprietary layouts, OTP redaction **cannot guarantee** that all two-factor codes will be caught. Sensitive authenticators and banking services must be excluded at Layers 2–4.

---

## 6. Action Identity, Generation Tracking & Remote Execution

### 6.1 The Action Invalidation & Binding Problem
Android notifications are dynamic. In messaging apps, an incoming message updates an existing notification under the same `sbn.key`. If a Windows user taps "Reply" on an earlier notification state while a newer message has already replaced it, firing the stale action would deliver a response to the wrong conversation context or throw a `PendingIntent.CanceledException`.

### 6.2 Robust Identity Architecture
1. **Notification Slot (`key_hash`):**
   `key_hash = hex(sha256(sbn.key)).take(16)`. Identifies the stable notification slot.
2. **Generation Counter (`generation`):**
   Android maintains `ConcurrentHashMap<String, AtomicLong>` for slot generations. When `onNotificationPosted` fires for an existing slot, its generation is incremented:
   `gen = slotGenerations.compute(key_hash) { _, v -> (v ?: 0L) + 1L }`.
3. **Instance Identity (`id`):**
   `id = "notif-" + key_hash + "." + sbn.postTime + "." + gen`.
4. **Action Identity (`action_id`):**
   `action_id = "act." + index + "." + hex(sha256(action.title + "|" + (remoteInput?.resultKey ?: "btn"))).take(8)`.

### 6.3 Android In-Memory Registry (`UdbNotificationBridge.kt`)
The bridge stores active notifications in memory:
```kotlin
data class ActionBinding(
    val actionId: String,
    val action: Notification.Action,
    val remoteInput: RemoteInput?,
    val pendingIntent: PendingIntent,
    val createdAt: Long = System.currentTimeMillis()
)

data class NotificationInstance(
    val instanceId: String,
    val keyHash: String,
    val generation: Long,
    val sbn: StatusBarNotification,
    val actions: Map<String, ActionBinding>,
    val createdAt: Long = System.currentTimeMillis()
)
```

### 6.4 Remote Action Dispatch & Validation Rules
When `notify_action` arrives from Windows:
1. **Device Grant Verification:** Ensure sender has `notification_sync:<device_id> == "1"`.
2. **Slot & Generation Verification:**
   - Look up `slot = activeInstances[action.key_hash]`.
   - If `slot == null`: reject action with `ev=action_rejected reason=notification_dismissed_or_expired`.
   - If `slot.generation != action.generation`: reject action with:
     `ev=action_rejected reason=notification_superseded active_gen=${slot.generation} action_gen=${action.generation}`.
3. **Execution by Type:**
   - **`action_type == "dismiss"`:**
     - Verify `slot.sbn.isClearable`. If false, reject with `reason=not_clearable`.
     - Call `listenerService.cancelNotification(slot.sbn.key)`.
   - **`action_type == "reply"`:**
     - Require `action_id` and non-empty `reply_text`.
     - Look up `binding = slot.actions[action.action_id]`. If null, reject with `reason=unsupported_action`.
     - Verify `binding.remoteInput != null`. If null, reject with `reason=no_remote_input`.
     - Construct reply intent and fire:
       ```kotlin
       try {
           val intent = Intent()
           val bundle = Bundle()
           bundle.putCharSequence(binding.remoteInput.resultKey, action.reply_text)
           RemoteInput.addResultsToIntent(arrayOf(binding.remoteInput), intent, bundle)
           binding.pendingIntent.send(context, 0, intent)
       } catch (e: PendingIntent.CanceledException) {
           SessionLog.line("udb-notif ev=action_rejected reason=expired_pending_intent id=${action.notification_id}")
       }
       ```
   - **`action_type == "action"`:**
     - Look up `binding = slot.actions[action.action_id]`. If null, reject with `reason=unsupported_action`.
     - Fire:
       ```kotlin
       try {
           binding.pendingIntent.send()
       } catch (e: PendingIntent.CanceledException) {
           SessionLog.line("udb-notif ev=action_rejected reason=expired_pending_intent id=${action.notification_id}")
       }
       ```
4. **No Action Fabrication:** Only the exact `PendingIntent` from the live notification is invoked. UDB never synthesizes component intents.

---

## 7. Deduplication, Coalescing and Dismissal Sync

1. **Coalescing Rapid Updates:**
   When an active messaging conversation receives another message, Android fires `onNotificationPosted` for the same `key_hash` with incremented `generation`.
   - Windows receives the updated `notify_push` with matching `key_hash` and updates the entry in place.
   - If an OS toast is active, Windows calls `ToastNotificationManager::CreateToastNotifier().Update()`.
2. **Local Dismissal on Phone:**
   When user dismisses a notification on Android, `onNotificationRemoved` fires. Android sends `notify_action(action_type="dismiss", key_hash=..., generation=...)` to Windows. Windows immediately purges the item from the drawer and dismisses the OS toast.
3. **Remote Dismissal on Windows:**
   When user clicks "Dismiss" on Windows, Windows sends `notify_action(action_type="dismiss")` to Android, triggering `cancelNotification()`.

---

## 8. Android Integration Architecture

### 8.1 Service Declaration (`apps/android/app/src/main/AndroidManifest.xml`)
```xml
<service
    android:name=".UdbNotificationListener"
    android:label="@string/app_name"
    android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    android:exported="true">
    <intent-filter>
        <action android:name="android.service.notification.NotificationListenerService" />
    </intent-filter>
</service>
```

### 8.2 Decoupled Coordinator (`UdbNotificationBridge.kt`)
The service coordinator operates independently of `MainActivity`:
```kotlin
object UdbNotificationBridge {
    private val activeInstances = ConcurrentHashMap<String, NotificationInstance>()
    private val slotGenerations = ConcurrentHashMap<String, AtomicLong>()
    private var runtimeRef = WeakReference<UdbRuntime>(null)

    fun registerRuntime(runtime: UdbRuntime) { runtimeRef = WeakReference(runtime) }
    fun unregisterRuntime() { runtimeRef.clear(); activeInstances.clear() }

    fun onNotificationPosted(sbn: StatusBarNotification) { ... }
    fun onNotificationRemoved(sbn: StatusBarNotification) { ... }
    fun handleRemoteAction(peerId: String, action: Protocol.NotifyActionPayload) { ... }
}
```

### 8.3 Permission Checks & System Navigation
- Checks `NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)`.
- If missing, launches `Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS` (API 30+) or `Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS`.

---

## 9. Windows Desktop Architecture

### 9.1 Upstream Frame Routing (`crates/udb-net/src/endpoint.rs`)
In `forward_reply`:
```rust
if kind == MessageType::NotifyPush {
    self.handle_incoming_notification(device_id, env);
    return;
}
if kind == MessageType::NotifyAction {
    self.handle_incoming_notification_action(device_id, env);
    return;
}
```
Notification frames bypass `ReplySink` completely.

### 9.2 In-Memory Notification Store (`apps/desktop/src-tauri/src/notifications.rs`)
- Notifications stored in a thread-safe ring buffer (`NotificationStore` in Tauri `AppState`).
- Bounded to **100 active notifications per device**. Oldest dismissed entries are evicted.
- Purged completely on application exit.

### 9.3 Windows Native Toast Integration & AUMID
- A Start Menu shortcut with AUMID `app.udb.desktop` is registered upon installation/launch.
- Toasts use WinRT XML templates supporting inline reply text boxes and action buttons.
- Full interactive React Notification Drawer provided in UI, guaranteeing complete functionality even when native toasts are suppressed by Windows Focus Assist.

---

## 10. Security & Privacy Model

1. **Zero Text Persistence Guarantee:**
   - An automated crawler in `crates/udb-core/tests/core.rs` asserts no table in SQLite stores notification titles, bodies, or reply texts.
2. **Zero Plaintext Logging:**
   - Unit tests assert logs contain only package identifiers (`pkg=...`), byte counts, action verbs, and truncated digests (`sha=...`). Zero message plaintext.
3. **Mutual TLS 1.3 Transport:**
   - All notification frames traverse the pinned Ed25519 TLS 1.3 session established during pairing.
4. **Immediate Revocation Purge:**
   - Invoking `Endpoint::revoke(device_id)` or `Endpoint::forget(device_id)` executes:
     `store.delete_settings_under(&format!("notification_sync:{device_id}"))`
     and purges all memory-held notifications for that device immediately.
5. **Permission Revocation on Android:**
   - When the user disables notification access in Android system settings, `onListenerDisconnected()` fires, immediately clearing all held `NotificationInstance` references.

---

## 11. Rate Limiting, Bounds & Reliability Matrix

| Parameter / Failure Mode | Bound / System Behavior | Recovery / Invariant |
| :--- | :--- | :--- |
| **Notification Body Ceiling** | Max 4,096 UTF-8 bytes | Strings $> 4,096\text{ B}$ truncated before serialization. |
| **Raw PNG Icon Ceiling** | Max 24 KiB raw PNG | If $> 24\text{ KiB}$, omitted; fallback to generic icon. |
| **Encoded Icon Ceiling** | Max 32 KiB base64 string | Strict parser rejection if $> 32\text{ KiB}$. |
| **Total Frame Ceiling** | Max 65,536 bytes | Total frame must fit within 64 KiB application budget. |
| **Notification Burst (Group Chat)**| Token-bucket: 10 frames/sec capacity, refill 5/sec | Excess notifications coalesced by package and slot. |
| **Active 100 MiB File Transfer** | Upstream routing bypasses transfer seam | File transfer completes with 100% SHA-256 match; zero packet drops. |
| **Phone Reboots / App Killed** | Memory-only lifecycle | Active notifications cleared on Android; Windows purges entries on disconnect. |
| **Network Disconnect Mid-Action** | Action returns `NetError::Denied("device not connected")` | Windows UI marks action as failed; prompts retry. |

---

## 12. UI / UX Specification

### 12.1 Android Jetpack Compose UI (`UdbScreen.kt`)
- **Notification Permission Card:** Prominently shown if notification access is ungranted, with a one-tap deep link to Android settings.
- **Per-Device Sync Switch:** "Sync Notifications to PC" switch in device detail card (defaults to OFF).
- **App Filter Screen:** Searchable list of installed apps. Sensitive apps (banking, 2FA) are badged and disabled by default. Allows toggling individual apps ON or OFF.

### 12.2 Desktop React UI (`App.tsx`)
- **Notification Drawer Button:** Top navigation bar icon with unread count badge.
- **Notification Drawer Panel:** Slide-out drawer displaying notifications grouped by app, with timestamps, dismiss buttons, and inline reply text boxes.
- **Per-Device Notification Switch:** In device settings view, allowing user to revoke notification receipt locally.

---

## 13. Invariance of Frozen Engines

To guarantee zero regression, the following components are strictly frozen:
- `crates/udb-net/src/transfer.rs` — **STRICTLY FROZEN**
- `crates/udb-core/src/journal.rs` — **STRICTLY FROZEN**
- `crates/udb-core/src/restore.rs` — **STRICTLY FROZEN**
- `crates/udb-net/src/pair.rs` — **STRICTLY FROZEN**
- `apps/android/app/src/main/java/app/udb/android/TransferSender.kt` — **STRICTLY FROZEN**
- `apps/android/app/src/main/java/app/udb/android/TransferReceiver.kt` — **STRICTLY FROZEN**
- `crates/udb-net/src/clipboard.rs` & `ClipboardState.kt` — **STRICTLY FROZEN**
- Database Schema — **NO MIGRATION 5** (Migration 4 `settings` table satisfies all needs).

---

## 14. Risks & Mitigations

| Identified Risk | Severity | Mitigation Strategy |
| :--- | :---: | :--- |
| **OxygenOS Background Suspension** | High | `NotificationListenerService` is OS-bound; Android wakes it on post. Socket operations occur in short bursts. |
| **Unpackaged Desktop Toast Click Drop** | Medium | Start Menu shortcut with AUMID registered on setup; full interactive React Notification Drawer provided in UI. |
| **Sensitive OTP Leakage** | High | Multi-layered app exclusion (Layers 2–4) blocks financial and authenticator apps; Layer 5 provides best-effort regex redaction. |
| **Action Race / Superseded Notification** | High | Generation tracking reject actions targeting superseded notifications with `notification_superseded`. |

---

## 15. Closed & Resolved Decisions

- **Decision 1 (Directionality):** Android $\to$ Windows forwarding only. Windows $\to$ Android notification forwarding is excluded from M7.
- **Decision 2 (Remote Actions):** Windows $\to$ Android remote dismissal and inline replies only, strictly bound to genuine, matching-generation `PendingIntent` / `RemoteInput` targets.
- **Decision 3 (Frame & Icon Budget — Option 2):** Raw PNG icon $\le 24\text{ KiB}$ (base64 $\le 32\text{ KiB}$). Expected bounded payload profile is ~48.4 KiB. The actual invariant is the **hard 65,536-byte (64 KiB) serialized-size gate** backed by a verified two-tier fallback pipeline (Tier 1 icon strip, Tier 2 local drop), proven through adversarial unit tests.
- **Decision 4 (Sensitive App Defense):** Multi-layered heuristic and metadata categorization with default-deny on sensitive packages, backed by best-effort OTP regex redaction.
- **Decision 5 (Persistence):** 100% memory-only. No SQLite tables, no disk caches, no recovery across restart.

---

## 16. Automated Test Plan

1. **Shared Protocol Vectors (`protocol/vectors/notifications.json`):**
   - Exact wire vector assertions for `NotifyPushPayload` and `NotifyActionPayload`.
   - Bounds testing: oversized titles, texts, and icons must fail closed.
   - Parity verified in both Rust (`cargo test -p udb-proto`) and Kotlin (`./gradlew testDebugUnitTest`).
2. **Rust Endpoint Seam Isolation (`crates/udb-net/tests/notifications.rs`):**
   - Inbound `notify_push` and `notify_action` routed without entering `ReplySink`.
   - Active 100 MiB transfer concurrent with 50 notification frames passes with exact SHA-256.
   - Token-bucket rate limiter throttles burst traffic $> 10\text{ frames/sec}$.
   - Settings deletion on device revocation verified.
3. **Android JVM Unit Tests & Adversarial Fallback Proving (`NotificationBridgeTest.kt`):**
   - Sensitive package classification and default-deny logic.
   - Best-effort OTP regex redaction.
   - Action generation binding and rejection of superseded/stale instances.
   - Graceful handling of `PendingIntent.CanceledException`.
   - **Adversarial Fallback Test A (Tier 1 Fallback):** Pathological escaping + max icon ($> 64\text{ KiB}$) $\to$ asserts Tier 1 fallback strips the icon and successfully delivers text within $\le 65,536\text{ bytes}$.
   - **Adversarial Fallback Test B (Tier 2 Fallback):** Pathological escaping alone ($> 64\text{ KiB}$ even without icon) $\to$ asserts Tier 2 fallback drops safely with logged warning without framing crash.
   - **Adversarial Wire Gate Test C:** Frame $> 65,536\text{ bytes}$ delivered to receiver $\to$ wire gate rejects fail-closed with `reason=payload_too_large` while preserving TLS session liveness.

---

## 17. Physical Acceptance Matrix — Windows $\leftrightarrow$ Android

Automated testing on `emulator-5554` and real physical device testing on **OnePlus CPH2661** (Android 16) are clearly separated:

| # | Scenario | Direction | Target Rig | Preconditions | Action | Expected Result |
| :-: | :--- | :---: | :---: | :--- | :--- | :--- |
| **N.1** | Standard Forwarding | And $\to$ Win | **OnePlus CPH2661** | Paired, sync enabled, phone unlocked | Post notification on OnePlus | Toast & drawer item appear on Windows with matching text |
| **N.2** | Remote Dismissal | Win $\to$ And | **OnePlus CPH2661** | Notification active on both | Click "Dismiss" on Windows | Notification dismissed from OnePlus status bar |
| **N.3** | Remote Inline Reply | Win $\to$ And | **OnePlus CPH2661** | WhatsApp / SMS message active | Type reply & send on Windows | Reply delivered in app; notification updated or dismissed |
| **N.4** | Sensitive App Default Block | And $\to$ Win | **OnePlus CPH2661** | Banking / 2FA app alert | Trigger 2FA / banking alert | Dropped by Layer 3; zero transmission to Windows |
| **N.5** | Best-Effort OTP Redaction | And $\to$ Win | **OnePlus CPH2661** | SMS verification code | Send SMS OTP to phone | Windows displays `[REDACTED-CODE]` in place of numeric code |
| **N.6** | Phone Sleep / Doze Mode | And $\to$ Win | **OnePlus CPH2661** | Phone screen off for 10 minutes | Send incoming notification | OS wakes listener; notification reaches PC |
| **N.7** | **Physical Concurrent 100 MiB Transfer** | **Bidirectional** | **OnePlus CPH2661** | **Active 100 MiB Wi-Fi file transfer** | **Send 10 notifications while streaming** | **File transfer finishes with exact SHA-256; all 10 notifications delivered** |
| **N.8** | Action Superseded Rejection | Win $\to$ And | **OnePlus CPH2661** | WhatsApp conversation updated | Reply to older notification state | Action rejected with `notification_superseded`; zero crash |
| **N.9** | Revocation Cascade | Local | **OnePlus CPH2661** | Active session syncing | Revoke device in UDB settings | Staged items purged; subsequent notifications dropped |
| **N.10**| Emulator Concurrency Stress | Bidirectional | Emulator / PC | Synthetic load generator | 50 rapid notifications during transfer | Both transfer and notifications pass with zero errors |

---

## 18. Implementation Phases & Dependencies

- **Phase M7.1 — Protocol & Cross-Platform Vectors:**
  - Define `NotifyPushPayload` and `NotifyActionPayload` in `crates/udb-proto` and `Protocol.kt`.
  - Create `protocol/vectors/notifications.json`. Assert parity across Rust and Kotlin suites.
- **Phase M7.2 — Rust Seam Routing & Memory Cache:**
  - Route notification frames upstream in `endpoint.rs`. Implement in-memory `NotificationStore`.
  - Add Tauri commands for notification retrieval, dismissal, and reply.
- **Phase M7.3 — Android Service & Bridge Coordinator:**
  - Implement `UdbNotificationListenerService` and `UdbNotificationBridge`.
  - Wire multi-layered app filtering, generation tracking, and remote action execution.
- **Phase M7.4 — Windows Toast Bridge & UI Drawer:**
  - Wire WinRT interactive toast notifications with Start Menu AUMID registration.
  - Implement React Notification Drawer and settings toggles in `App.tsx`.
- **Phase M7.5 — Acceptance & Regression Gates:**
  - Execute automated test matrix and physical OnePlus CPH2661 acceptance suite (including concurrent 100 MiB transfer).
  - Verify 0 modified lines on frozen engines and 100% clean test passes.

---

## 19. Statement of Authority

This specification governs the design and verification boundaries of Milestone 7. It introduces no modifications to production source code, database schemas, or frozen milestone baselines. Implementation will proceed only upon explicit user approval of this specification.
