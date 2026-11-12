# Universal Device Bridge (M0–M7) — Feature-to-UI Implementation Plan

## 1. Feature-to-UI Capability Matrix

| Milestone | Backend Capability | Windows UI Requirement | Android UI Requirement | Status / Gap Analysis |
|---|---|---|---|---|
| **M0: Session & Connections** | mDNS discovery, pinned TLS handshake, session lifecycle, connection state machine (`connected`, `connecting`, `reconnecting`, `failed`, `offline`). | Connected devices overview, connection status indicators, connect/disconnect buttons, device identity details, empty states when unpaired/disconnected. | Overview hero card, connection state pills (Green/Amber/Pink/Muted), connection retry actions, device identity card. | **Gap**: Currently buried in unorganized vertical lists; needs dedicated Overview and Devices views. |
| **M1: Windows $\to$ Android Transfer** | Chunked framing, SHA-256 verification, `send_file_to_device`, `accept_incoming_transfer`, `decline_incoming_transfer`. | File picker, target device selector, progress bar, transferred / total bytes, verified badge, error banners. | Incoming offer dialog/card with sender info, file name, size, declared hash, Accept & Decline buttons, receiving progress. | **Existing basic wiring**: Needs dedicated Transfers tab, cleaner card hierarchy, and unified active transfer bar. |
| **M2: Android $\to$ Windows Transfer** | SAF persistable document grant, incoming offer handler on desktop, save location picker, receiver verification. | Incoming file banner/dialog with sender info, Save As picker, receiving progress, verification status. | Outgoing file picker (`PersistableOpenDocument`), target device picker, sending progress, speed, completion toast. | **Existing basic wiring**: Needs consistent styling and placement in unified Transfers view. |
| **M3: Performance & Backpressure** | Measured windowed transfer speed (`recentRate`), average speed, elapsed time, estimated time remaining (`etaSeconds`). | Live MiB/s transfer speed, average rate, ETA countdown, visual backpressure indicator when waiting. | Live KiB/s & MiB/s transfer speed, average rate, remaining time estimate, bytes transferred / total. | **Partially exposed**: Needs dedicated progress gauges and refined layout in Transfers screen. |
| **M4: Pause, Resume, Cancel** | Epoch tracking, confirmed offset handshake, `control_transfer("pause"\|"resume"\|"cancel")`, recovery of interrupted sends. | Explicit Pause, Resume, and Cancel buttons enabled strictly by protocol state (`peer_controls`, epoch, confirmed offset). | Pause, Resume, Cancel buttons enabled strictly according to protocol capability and confirmed offset. | **Exposed in cards**: Needs cleaner integration into active transfer card with state explanation. |
| **M5: Persistent History & Recovery** | SQLite journal table (`history_page`), startup recovery status classification (`completed`, `paused`, `interrupted`, `recovery_required`). | History table with search & filter pills (**All**, **Sending**, **Receiving**, **Completed**, **Failed**, **Interrupted**), proven bytes, resume buttons for interrupted sends. | History list with filter chips (**All**, **Sending**, **Receiving**, **Interrupted**, **Completed**), status indicators, resume buttons for resumable sends. | **Gap**: Currently shows flat list without filtering; needs interactive tabbed filters and clear recovery states. |
| **M6: Universal Clipboard** | In-memory sync, Lamport floor, loop prevention, digest deduplication, background restriction handling, no disk persistence. | Clipboard section: global pause toggle, per-device sync toggles, recent activity stream with direction & digest prefix, privacy notice. | Dedicated Clipboard tab: global toggle, "Send clipboard to PC", "Paste from Windows", foreground capture status banner, activity stream. | **Partially in single card**: Needs dedicated view with honest background restriction explanation. |
| **M7: Notification Bridge** | Android listener service, 5-layer sensitive app filtering, two-tier fallback, WinRT native toasts, remote dismiss & inline reply. | Notification Center view: unread badge, grouped notification cards, app icons, title/body, timestamp, inline reply input, action buttons, dismissal. | Dedicated Notification tab: Notification listener permission status & setup button, sensitive app defense explanation, OTP notice, per-device sync toggles. | **Gap on Android**: Android has toggles on device cards but lacks a dedicated Notification management view. Desktop has drawer but needs full tab/drawer parity. |

---

## 2. Desktop Information Architecture (Windows)

```mermaid
graph TD
    App[UDB Desktop Application]
    App --> Sidebar[Modern Acrylic Sidebar Navigation]
    Sidebar --> TabOverview[Overview Dashboard]
    Sidebar --> TabDevices[Devices & Pairing]
    Sidebar --> TabTransfers[Transfers & History]
    Sidebar --> TabClipboard[Universal Clipboard]
    Sidebar --> TabNotifications[Notification Center]
    Sidebar --> TabSettings[Settings & Diagnostics]

    TabOverview --> QuickStats[Connection & Sync Quick Status]
    TabOverview --> ActiveTransfersMini[Active Transfer Widget]
    TabOverview --> RecentNotifsMini[Recent Notifications Widget]
    TabOverview --> RecentClipMini[Recent Clipboard Activity]

    TabDevices --> PairedList[Trusted Devices List & Controls]
    TabDevices --> PairingQR[Pairing QR & Link Generator]
    TabDevices --> NearbyList[Discovered LAN Devices]

    TabTransfers --> SendWidget[Send File Action & Target Picker]
    TabTransfers --> IncomingWidget[Incoming Transfer Prompt]
    TabTransfers --> ActiveTransferDetail[Live Transfer: Progress, Speed, ETA, Controls]
    TabTransfers --> HistoryView[Persistent History with Filter Tabs & Resume]

    TabClipboard --> ClipControls[Global Sync & Per-Device Grants]
    TabClipboard --> ClipStream[Activity Stream: In/Out/Held]

    TabNotifications --> NotifList[Full Notification Cards with Reply & Actions]
    TabNotifications --> NotifSettings[Per-Device Notification Sync Toggles]

    TabSettings --> IdentityCard[Device ID, Key Material & Host/Port]
    TabSettings --> SelfTest[Networking & Pinning Self-Test]
    TabSettings --> PrivacyInfo[Privacy & Memory-Only Security Guarantees]
```

---

## 3. Android Information Architecture (Jetpack Compose)

```mermaid
graph TD
    AndroidApp[UDB Android App]
    AndroidApp --> BottomNav[Material 3 Navigation Bar]
    BottomNav --> NavOverview[Overview / Home]
    BottomNav --> NavDevices[Devices & Pairing]
    BottomNav --> NavTransfers[Transfers & History]
    BottomNav --> NavClipboard[Clipboard]
    BottomNav --> NavNotifications[Notifications]
    BottomNav --> NavSettings[Settings]

    NavOverview --> HeroCard[Device State & Connection Hero]
    NavOverview --> QuickActions[Send File, Pair, Sync Clipboard]
    NavOverview --> ActiveMini[Active Transfers / Incoming Prompts]

    NavDevices --> TrustedCards[Trusted Devices with Actions]
    NavDevices --> PairButtons[Scan QR CameraX / Paste Link / Show QR]
    NavDevices --> DiscoveredList[Nearby LAN Devices]

    NavTransfers --> SendFAB[Send Document Picker]
    NavTransfers --> ActiveTransferCard[Active Progress, Gauge, Speed, Controls]
    NavTransfers --> HistoryList[Transfer History with Status Filter Chips]

    NavClipboard --> ClipHero[Foreground Sync Status & Banner]
    NavClipboard --> PasteAction[Paste from Windows Prompt]
    NavClipboard --> ClipActivity[Live Activity Feed]

    NavNotifications --> PermBanner[Notification Listener Permission Card]
    NavNotifications --> SensitiveExplanation[5-Layer Security & OTP Notice]
    NavNotifications --> PerDeviceNotifToggles[Per-Device Sync Grants]

    NavSettings --> AndroidIdentity[Local Identity & Capabilities]
    NavSettings --> DiagnosticRunner[Protocol Diagnostics]
    NavSettings --> PrivacyDoc[Memory-Only Storage Explanation]
```

