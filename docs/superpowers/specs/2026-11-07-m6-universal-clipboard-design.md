# M6 — Universal Clipboard

Date: 2026-11-07
Status: specification for approval. Nothing in this document is implemented.
Baseline: M0 `6fc3de1`, M1 `18de253`, M2 `bff4130`, M3 `778ce73`, M4 `a65e192` + `4255c7a` + `843a39d`, `fed32e4`, M5 `76f17d6`…`c62311f`, Test 4 `9c9c093` `ce24ac2` `e820b4e` `2898d2f` `35d8b84`. None of these is amended.

## 0. Approvals this document implements

Asked and answered before this document was written:

- **Decision A — Android capture: foreground listener plus an explicit manual send.** Android cannot read the clipboard without input focus, so M6 reads only while UDB holds focus, and adds one "Send clipboard to PC" action that works from anywhere because pressing it gives UDB focus. No accessibility service, no IME, no privileged background access.
- **Decision B — consent: one enable per paired device, then automatic.** The user turns clipboard sync on for a device once, as a revocable per-device grant, and items then flow without a prompt. This is the rule SECURITY.md:169-171 already states for remote actions ("explicit per-device, per-capability grant stored locally and revocable") and it is not implemented today.
- **Decision C — persistence: never content, metadata only.** No clipboard text is ever written to disk. Recent activity is in-memory and dies with the process.
- **Decision D — settings live in a new SQLite migration 4**, one `settings` key/value table per platform, so the grant survives a restart and is revoked with the device.

Two further decisions are **open** and are listed in §19 rather than decided silently.

## 1. What the audit actually found

Everything below was read from source, not assumed. Four findings change the shape of M6.

**1.1 The protocol already declares clipboard messages and nothing handles them.**
`MessageType::ClipboardSet` and `ClipboardGet` exist at `crates/udb-proto/src/envelope.rs:30-31`, mirrored as `TYPE_CLIPBOARD_SET` / `TYPE_CLIPBOARD_GET` at `apps/android/.../Protocol.kt:52-53` and listed in `KNOWN_TYPES` (`Protocol.kt:97-98`). There is no payload struct, no dispatch arm, and no handler on either side. Message kinds are **JSON strings**, not numbers (`#[serde(rename_all = "snake_case")]`, `envelope.rs:9-10`); the only numeric kinds are frame kinds `0x01` control / `0x02` data (`frame.rs:19-20`).

**1.2 Android already advertises a capability Windows does not, and capabilities gate nothing.**
`UdbRuntime.kt:283` advertises `listOf("pairing","clipboard","files")`; `apps/desktop/src-tauri/src/lib.rs:1449` advertises `vec!["pairing".into(), "files".into()]`. Capabilities are transported (`runtime.rs:395`, `DeviceView`) and validated, but no code anywhere reads them to permit or refuse an action. M6 is the first feature that must.

**1.3 There is no generic unsolicited-message path on Windows.**
`Endpoint`'s public surface is `transfer_receiver` (`endpoint.rs:1794`), `transfer_io` (`:1849`) and `data_frames` (`:1875`). Every inbound control frame that is not Ping/Pong/Disconnect falls into `_ =>` at `endpoint.rs:1573-1581` and is handed to `forward_reply` (`:1706`). `forward_reply` special-cases only two kinds — `TransferBegin` → `publish_offer` and return (`:1708-1714`), `TransferCancel` → `publish_cancel` (`:1715-1717`) — and otherwise pushes into that peer's `ReplySink`. When no transfer seam holds the queue, `None => return` (`:1742`) **drops the frame with no counter and no log**. That is the same silent-swallow shape as the adopted-session defect fixed in `41ecddb`.

**1.4 A clipboard frame arriving during an active transfer would fail that transfer.**
If a seam *does* hold the reply queue, the frame is delivered to the transfer's control reader, whose catch-all is `k => return Err(NetError::Denied(format!("unexpected {} in the middle of a transfer", message_type_name(k))))` at `crates/udb-net/src/transfer.rs:2862-2867`. So the naive M6 kills file transfers with an unrelated frame. The brief forbids changing file-transfer behaviour, therefore M6 must route clipboard **before** the seam, not negotiate with it.

**1.5 There is no preferences mechanism anywhere.**
No `Switch`, `Checkbox`, `RadioButton` or `rememberSaveable` in `UdbScreen.kt`; no `localStorage` and no settings affordance in `App.tsx` (1040 lines, 3 components). Zero uses of SharedPreferences or DataStore on Android. `AppState` (`lib.rs:1298-1313`) is all in-memory `Mutex<HashMap>` and is lost on restart. ADR-0004 says SQLite is the only persistence, so that is where the grant goes.

**1.6 Content is never stored today, and there is a test-shaped precedent for that.**
`transfers` stores names, paths, document URIs, sizes and digests — never bytes. `pairing_audit` stores hashes with the comment "The pairing secret is never written to the database" (`store.rs:173-181`), and SECURITY.md:75-79 records that a test asserts the schema contains no column that could hold a secret. M6's metadata rule follows the same shape.

**1.7 Android has no lifecycle callbacks at all.**
`MainActivity.kt` implements only `onCreate` (:19), `onNewIntent` (:36) and `onDestroy` (:52). There is no `onPause`/`onStop`/`onResume` and no `ProcessLifecycleOwner`. `UdbRuntime` is a plain field of the Activity (:17), not a ViewModel. No `<service>` of any kind is declared. minSdk 24, targetSdk 35, compileSdk 35 (`build.gradle.kts:9,13,14`).

**1.8 Framing bounds.** `MAX_CONTROL_FRAME = 1 << 20` (`frame.rs:4-6`). An oversized control frame is a protocol error that ends the session, not a truncation (`frame.rs:49-54`, `:86-91`; Kotlin `Protocol.kt:128,174-176`). A clipboard text must therefore be bounded well below 1 MiB at the application layer.

## 2. Platform ground truth, verified rather than assumed

**Android.** The Android 10 privacy changes state, verbatim: *"Unless your app is the default input method editor (IME) or is the app that currently has focus, your app cannot access clipboard data on Android 10 or higher."* The restriction is on **access** (read). Android 12 (API 31) shows a user-visible toast when an app accesses the clipboard. Android 13 (API 33) added `ClipDescription.EXTRA_IS_SENSITIVE` (`android.content.extra.IS_SENSITIVE`) to mark content the platform should not preview, and `clearPrimaryClip()` exists from API 28. Sources: developer.android.com Android 10 privacy changes ("Limited access to clipboard data"), `privacy-and-security/risks/secure-clipboard-handling`.

Consequences that are **not** negotiable in this design:

- No background read. A foreground service does not grant it — a foreground service is not input focus.
- `setPrimaryClip` (write) is not covered by that sentence, so Windows → Android should work from the background. **This is the one load-bearing platform claim M6 has not measured.** It is scheduled as the first physical check in §17 (row P0) and the design does not depend on it being true — §5.2 specifies the degraded shape if it is not.
- Below API 29 a background read *would* succeed. M6 will not use it. Taking the weaker protection on old OS versions while the same binary runs on new ones is exactly "silently weaken security". One uniform rule: **read only with focus.**
- The phone in this rig is a OnePlus CPH2661 on Android 16 / SDK 36. Android 15 and 16 clipboard behaviour has **not** been verified in this audit and must be checked before M6.3 is written.

**Windows.** `AddClipboardFormatListener` posts `WM_CLIPBOARDUPDATE` to a window whenever clipboard contents change; a message-only window (`HWND_MESSAGE`) with its own `GetMessage` loop is sufficient and needs no UI. `GetClipboardSequenceNumber()` gives a cheap change counter. Writing is `OpenClipboard` / `EmptyClipboard` / `SetClipboardData(CF_UNICODETEXT, …)` / `CloseClipboard`, and can fail transiently with `ClipboardLocked`. This is event-driven, so **no polling is needed or allowed**.

Dependency cost: no clipboard crate exists in the tree today — `arboard`, `copypause`, `copypasta`, `clipboard-master`, `clipbird` and `tauri-plugin-clipboard-manager` all return zero matches across `Cargo.lock`, `src-tauri/Cargo.lock`, `package.json` and `package-lock.json`. `windows` v0.62.2 is **already resolved** in `src-tauri/Cargo.lock:5118-5119`, pulled transitively by `tao`, `tauri`, `wry` and `webview2-com`. Declaring it for the `desktop` crate adds no new crate to the graph. `crates/udb-secret-store` already uses `windows-sys` 0.59 for DPAPI (`Cargo.toml:8-13`, `lib.rs:143-145`), so first-party Win32 is an established pattern here. **Decision: use the `windows` crate behind a trait; add no clipboard crate.**

## 3. Invariants

Carried forward unchanged from M0-M5: one socket per peer, owned by the single reader/writer; only a paired, pinned, identity-verified, heartbeat-alive session is `Connected`; the receiver decides; `generation` is the replay defence; nothing is published incomplete; no unbounded queue; no secret in any log; SQLite is the only persistence; M0-M5 file-transfer behaviour is untouched.

Added by M6:

1. **A clipboard item is content, not metadata, and content is never persisted.** No table, column, log line, trace or error string may contain clipboard text. This is enforced by a test, not by care.
2. **Reading the local clipboard is a privileged act, so it happens only where the OS allows it.** No background read on Android, no workaround, no elevated privilege requested.
3. **Sync is opt-in per device and defaults to off.** No device receives clipboard content until a human turns it on for that device, on the receiving side as well as the sending side.
4. **A clip this device applied from a peer is never re-transmitted.** Two independent defences (§7), because a loop between two always-on devices is the worst failure mode this feature has.
5. **Convergence is guaranteed; picking the "nice" winner is not.** Concurrent edits resolve to one value that both devices end up holding, deterministically. That is the whole promise, and it is stated rather than oversold.
6. **A clipboard frame must never be able to affect a file transfer.** Asserted by an explicit test (§16, T-10) because the current code would fail the transfer (`transfer.rs:2862-2867`).
7. **Nothing is sent to a peer that has not advertised `clipboard`, and nothing is sent on a session that is not `Connected`.** Capability strings stop being decoration here.

## 4. Protocol message design

One message, `clipboard_set`, in both directions on the existing session. `clipboard_get` stays declared and inert; M6 does not use it, and a test asserts an unanswered `clipboard_get` changes nothing, so a later milestone can add pull semantics without a compatibility question.

Payload (new struct in `crates/udb-proto/src/messages.rs`, mirrored in `Protocol.kt`):

```json
{ "rev": 17, "kind": "text", "text": "…", "sha256": "64-hex", "bytes": 128, "sensitive": false }
```

| field | type | why it exists |
|---|---|---|
| `rev` | u64 | Lamport timestamp (§7). Not a sequence number, not comparable to a different device's counter except by the rule below. |
| `kind` | string | `"text"` in M6. Any other value is refused with `ev=clip_refused reason=kind`. Present so a later media milestone does not require a schema change. |
| `text` | string | The content. UTF-8, multiline and emoji preserved by construction (JSON string, no encoding layer). Never logged, never persisted. |
| `sha256` | string | SHA-256 of the UTF-8 bytes of `text`. The only thing about the item that is ever written down. |
| `bytes` | u64 | UTF-8 length, for the size bound and the UI row, so a receiver need not measure content it is about to refuse. |
| `sensitive` | bool | The sender's own marking. Receiver policy: if true, do not apply and do not display (§6). |

Rules:

- **No `origin` field.** The sender's identity is the routed peer id, which `forward_reply` already carries as an argument (`endpoint.rs:1706`, the same way `publish_offer(device_id, &env)` works at `:1757`). Putting a device id in the payload would create a claim to trust where the session already provides a fact. SECURITY.md:40-49 and `accept_session` are explicit that a payload's self-reported id is not authority.
- **Size bound: 65,536 UTF-8 bytes.** Refused before send and again before apply, with `reason=too_large`. Chosen because a 64 KiB string escaped into JSON stays far below `MAX_CONTROL_FRAME`, so an oversized clipboard is an application-level refusal with a clear message rather than a session-ending framing error (§1.8). Oversized text is **not** routed through the transfer engine; that would couple clipboard to file-transfer state for no benefit.
- **Empty text is never sent.** An empty clipboard is not a "clear the other device" command.
- `envelope.ts` stays what it is: wall-clock, used for nothing in the sync rule. The rule uses `rev` precisely so clock skew between a PC and a phone cannot pick a winner.

Files that change to add the message (the audit's list, confirmed): `crates/udb-proto/src/envelope.rs` (already has the variant), `crates/udb-proto/src/messages.rs` (new payload struct), `protocol/schema/envelope.schema.json:12-27`, `PROTOCOL.md:36-40` plus a new lifecycle section, `apps/android/.../Protocol.kt` (`TYPE_*` already exists; confirm `KNOWN_TYPES` membership), Rust dispatch in `endpoint.rs`, Kotlin dispatch in `SessionRuntime.kt:797-842`, and the shared vectors in `protocol/vectors/`.

**A gap this milestone should close:** no test today keeps the Rust and Kotlin message-type lists in sync. `ProtocolTest.kt:263-275` asserts only 13 of 42 types, so it passes regardless. DEVELOPMENT.md:254-255 makes keeping them together a prose rule. M6 adds the missing assertion (§16, T-12) because clipboard is exactly the feature that breaks quietly when the two lists drift.

## 5. Direction one — Windows to Android

### 5.1 Windows side

A `ClipboardBridge` trait, one implementation per platform concern:

```rust
trait ClipboardBridge {
    fn watch(&mut self, on_change: Box<dyn FnMut() + Send>);
    fn read_text(&self) -> Option<String>;
    fn write_text(&self, text: &str, origin: &str) -> Result<()>;
    fn origin_of_last_write(&self) -> Option<String>;
}
```

Real implementation: a dedicated thread owning an `HWND_MESSAGE` window with its own `GetMessage` loop, `AddClipboardFormatListener` on it, `WM_CLIPBOARDUPDATE` → compare `GetClipboardSequenceNumber()` against the last seen value → read `CF_UNICODETEXT`. Writing registers a private format (`RegisterClipboardFormatW(L"UDB-Clipboard-Origin")`) and stores this device's id in it on every `write_text`, which is what makes loop suppression deterministic (§7.2) rather than time-based.

No polling. `watch` is subscription-only and the thread blocks in `GetMessage`, so an idle cost is zero.

### 5.2 Android side

`ClipboardManager` obtained from `applicationContext`. Applying a received clip is `setPrimaryClip(newPlainText(label, text))` where `label` carries this device's id for loop detection, and — for content arriving from the PC — `EXTRA_IS_SENSITIVE` is **not** set, because UDB did not originate it and does not know whether it is sensitive.

If the P0 probe (§17) shows that a backgrounded app cannot write the clipboard on the measured device and API level, the degraded shape is specified now rather than discovered later: the received item is held in memory and surfaced as an in-app "Paste from Windows" action, and the UI states plainly that Android restricts the automatic write. That is a product limitation stated honestly, not a workaround.

### 5.3 What is deliberately not done

No accessibility service, no notification-listener service, no custom IME, no `READ_CLIPBOARD`-style permission (none exists), no rooted-device capability. The brief's "never design around OS security restrictions" is the whole reason §5.2's degraded path exists.

## 6. Direction two — Android to Windows

- **While UDB is in the foreground:** a `ClipboardManager.OnPrimaryClipChangedListener` registered in a new `onResume` and removed in a new `onPause` (`MainActivity.kt` has neither today, §1.7). This is the only automatic Android capture M6 will do, and it works because the app has focus.
- **From anywhere:** one "Send clipboard to PC" action in the UDB UI. Pressing it gives the app focus, so the read is permitted by the platform on its own terms. This is the answer to "I copied something in another app" and it is the honest half of the feature.
- **Windows side applies** via `write_text`, with the origin marker set so the resulting `WM_CLIPBOARDUPDATE` is recognised as ours and not re-sent.
- **Reading the local clip on Android sets `sensitive` from the platform flag** (`ClipDescription.EXTRA_IS_SENSITIVE`) when it is present, and a sensitive item is not transmitted. Windows has no equivalent signal, so its `sensitive` is always false and the receiving side's own policy is what protects it there.
- The Android 12 clipboard-access toast is a platform behaviour, not a bug: the first automatic read per item may show the system preview. The UI text says so in one line rather than pretending it away.

## 7. Loop prevention, dedupe and conflict resolution

### 7.1 State each device holds

```
lamport: u64            // shared max, strictly increasing across both devices
held: { rev, sha, origin }   // the clip this device currently believes is current
last_sent_sha: String   // dedupe against unchanged content
seen_ids: ring of 32 envelope ids
```

### 7.2 Sending

On a local change:

1. If the change carries this device's origin marker → it was applied by us → **stop**. Defence one.
2. If `sha == last_sent_sha` → unchanged content → **stop**. This also swallows the duplicate-notification case, because both Windows and Android can fire more than one event per copy.
3. Otherwise `lamport = max(lamport, peer_rev_seen) + 1`; send `{rev: lamport, …}`; record `last_sent_sha`.

On receiving a peer's clip: `peer_rev_seen = max(peer_rev_seen, rev)`, and if it exceeds our own `lamport`, adopt it.

### 7.3 Applying

An incoming item is applied iff it passes policy (§10) and, on ordering:

- this device holds nothing, and `rev` is greater than the highest revision it has **seen** — not merely greater than zero, because a device that was disabled while a peer climbed to 50 must not later accept a redelivered 3; or
- `rev > held.rev`; or
- `rev == held.rev` **and** the routed peer id sorts before `held.owner`.

Then `held = {rev, sha, origin: peer}`, `lamport = max(lamport, rev)`, and the local clipboard is written with **this device's own** marker — not the peer's, because recognition is by self-comparison — so §7.2 step 1 fires on the resulting local change.

Defence two is digest equality, not the revision rule. If some other application strips the marker, the echo leaves at a *higher* `rev` — §7.2 step 3 guarantees a local change increments past the shared maximum, so a revision comparison cannot stop it. What stops it is that the receiver already holds those exact bytes: `sha` matches, the item is `SkippedDuplicate`, and nothing is written, so no second echo is generated. The sender's own `last_sent_sha` closes the same hole from the other side. The revision rule's job is ordering between genuinely different contents; it is not a loop defence, and an earlier draft of this section said it was.

### 7.4 Simultaneous changes, stated exactly

Both devices copy at the same instant. Each computes `rev = max(0,0)+1 = 1` and sends. Each receives the other's `rev 1` while holding `rev 1`. The tie-break — *lower device id wins* — is evaluated identically on both devices, so both adopt the same value and neither re-sends.

The guaranteed property is **convergence with no loop**. The property M6 does **not** claim is that the winner is the copy you wanted. With two independent clocks and no lock-step handshake that is not achievable, and a design that promised it would be lying. What the user gets instead is a visible answer: the activity row shows which device a clip arrived from, so a surprising result is at least explainable.

### 7.5 Reconnect

`held`, `lamport` and `last_sent_sha` are in memory and die with the process. On a new session the state is empty, so the first local change sends and the first remote change applies — which is correct, and is why no resume protocol is needed for clipboard. A clip that is unchanged across a reconnect is not re-sent, because `last_sent_sha` is only lost when the process dies.

## 8. Windows integration design

- `AppState` gains `clipboard: Mutex<ClipboardState>` alongside `parked_sends` / `parked_receives` (`lib.rs:1311-1312`), same in-memory `Mutex<HashMap>` idiom.
- New Tauri commands, following the existing 22 (`lib.rs:1794-1817`): `clipboard_state`, `set_clipboard_enabled { device_id, enabled }`, `set_clipboard_paused { paused }`, `clipboard_activity`.
- New `RuntimeEvent::ClipboardReceived { device_id, rev, sha256, bytes, sensitive }` — **note the absence of `text`**. The event exists so the UI can show that something arrived; the text is handed to the bridge directly by the engine and never round-trips through the renderer. This keeps the WebView out of the content path, consistent with `lib.rs:654-661` re-reading transfer metadata from the engine rather than trusting arguments passed in from the UI.
- Routing: an explicit arm in `forward_reply` for `MessageType::ClipboardSet` that publishes and **returns**, exactly like `TransferBegin` at `endpoint.rs:1708-1714`. This is what keeps the frame out of the transfer seam and satisfies invariant 6.
- Sending: a new `Endpoint::send_clipboard(&self, device_id, env) -> Result<()>` that `try_send`s onto that peer's existing control queue `Active.tx` (`endpoint.rs:362`, capacity 64). `try_send`, never `await`, because this runs on the task that reads the socket (`:1698-1701`). If the queue is full the frame is counted and dropped and the item is reported as not sent — never buffered without bound.
- Silent-drop fix: `forward_reply`'s `None => return` at `:1742` currently drops an unrouted frame with no evidence. M6 gives clipboard a counter and a log line at that seam, because a dropped clipboard item that leaves no trace is the `41ecddb` defect repeating in a new feature.
- Capabilities: `lib.rs:1449` gains `"clipboard"` so both platforms advertise the same set.
- Restart: the Windows app has no `onPause` equivalent; the bridge thread starts in `setup` next to `"udb-recovery"` (`lib.rs:1786-1793`) and stops when the process exits. Sync state is rebuilt from the `settings` table at startup, so a restart does not silently turn the feature off — the failure mode Decision D was chosen to avoid.

## 9. Android integration design

- `ClipboardBridge` interface mirroring the Rust one, with a hand-written fake in `TestDoubles.kt` alongside `QueuePipe` (:121) and `TestMaterials` (:198). JVM tests cannot touch `ClipboardManager` — the same reason `SessionLog.sink` is reassigned in `DemuxTest.kt:24` — so the seam is mandatory, not optional.
- `MainActivity` gains `onResume` / `onPause` (§1.7) that register and unregister the listener. Nothing else in the app has ever needed them, so this is the first real lifecycle surface in the Android app.
- The listener callback does the read on the `udb-io` cached pool (`UdbRuntime.kt:184-186`), never on the main thread; a clipboard read can be slow and this app has a documented ANR history (`fed32e4`).
- Routing: an explicit `TYPE_CLIPBOARD_SET` arm in `SessionRuntime.kt`'s `when (kind)` (:797-842). Today unknown kinds die at `else -> Unit` (:841) with **no counter** — the same silent-swallow shape as the desktop. M6 adds a counted drop, mirroring `transferSignalsDropped` (:724-727).
- Delivery: a dedicated `ArrayBlockingQueue(1)` would repeat the queue-of-one defect (`UdbRuntime.kt:849-852`, fixed for transfers in `41ecddb` by starting `transferPump` at :854-859). M6 uses a bounded queue of 8 with a consumer started by `startSessionTasks` (`:854-859`) at the same moment the session is adopted or opened, and drops with a log line when full. **The rule is: no queue is added without its consumer being added in the same commit.**
- No polling. The listener is push-based; the existing 250 ms `READ_POLL_MS` loop (`SessionRuntime.kt:960`) is not extended for clipboard, and no new `scheduleAtFixedRate` task is added.
- `parkedSends` / `parkedReceives` are deliberately process-scoped (`UdbRuntime.kt:1955-1970`); clipboard state follows the same rule and is documented as such in the UI.

## 10. Security and privacy model

| question | answer |
|---|---|
| Which events are transmitted | A local clipboard change while sync is enabled for that peer, that is non-empty, ≤64 KiB, not marked sensitive, and not identical to the last item sent. Plus one manual send from Android. |
| How bound to the session | It rides the existing authenticated socket and is routed by peer device id (`endpoint.rs:1706`, `SessionConnection.deviceId`). TLS pinning plus identity-signature verification already mean an unpaired device cannot open the session at all (SECURITY.md:37-49, four named tests). No new trust surface is introduced. |
| Untrusted or unpaired devices | Impossible by construction: there is no second connection and no unauthenticated session. Additionally, sync is gated on the peer's advertised `clipboard` capability and on a per-device grant that revocation removes. |
| Dedupe | `last_sent_sha` for unchanged content; a 32-entry ring of envelope ids for duplicate delivery; `rev` monotonicity for replay. |
| Loop prevention | Origin marker written with every apply (private clipboard format on Windows, `ClipData` label on Android) **plus** the `rev` rule. Two independent defences, §7.2-7.3. |
| History stored | No. In-memory recent activity only, lost on process death, with a user-facing "Clear" action. |
| Content persisted | Never. Only `sha256`, byte count, direction, peer id and a timestamp *could* ever be written, and in this design even that is not — see §15, open item O-2. |
| Disable | A global pause and a per-device toggle, both immediate. Turning sync off stops transmission at the next item; there is no in-flight queue to drain because the control queue is bounded and checked. |
| Exclude sensitive | `sensitive` from the platform flag is honoured on both directions; a marked item is never transmitted and never applied. The user can also pause everything. There is no allow-list of apps and M6 does not pretend to have one. |
| Device revoked or disconnected | `close_peer` / `disconnect` on desktop (`endpoint.rs:1945`, `:1240`) and `onStateChanged` (`UdbRuntime.kt:800-804`) on Android are the seams. On any transition away from `Connected`, the peer's pending item is dropped, its grant stops applying, and nothing is queued to be sent later. `revoke_device` (`lib.rs:1750`) and `forget_device` (`:1745`) delete the grant row. |
| Logging | `udb-clip ts=… sid=… peer=… ev=<sent\|received\|applied\|skipped\|refused\|dropped> rev=… bytes=… sha=… reason=…`. Never `text`. Enforced by a test that formats a real emitted event and asserts the payload it carried is absent — the same technique already used for `QrOffer` (SECURITY.md:64-67). |
| Schema privacy | A test asserts no column in any table can hold clipboard text, mirroring SECURITY.md:75-79. |

## 11. Reliability matrix

| case | behaviour |
|---|---|
| Peer offline | Item not sent; activity row says `not sent — device offline`. No queueing for later. |
| Reconnect | State is empty (§7.5); first change sends, first remote item applies. No replay of pre-disconnect items. |
| Simultaneous change | Lamport plus device-id tie-break; both converge; no loop (§7.4). |
| Duplicate event | `last_sent_sha`, id ring, `rev` monotonicity. |
| Empty clipboard | Ignored, never transmitted, never clears the peer. |
| Large text | Refused at ≤64 KiB with `reason=too_large` on both sides, before framing, so the session survives. |
| Unicode / emoji / multiline | JSON string transport; asserted by named vectors (§16). |
| Permission revoked (Android focus lost) | Listener unregistered in `onPause`; automatic capture stops, manual send still works. |
| Android process death | State gone; grant survives in SQLite; UI says sync restarts on next open. |
| Windows app restart | Grant re-read from `settings`; bridge thread restarted; nothing lost that was supposed to persist. |
| Device revoked | Grant deleted; in-memory state cleared; no further sends on that session. |
| Sync disabled on one side | Both sides must have it on for that pair. A one-sided enable shows as `paused by the other device`, never as a silent failure. |
| Queue full | Counted, logged, dropped, reported. Never unbounded. |
| Clipboard locked (Windows) | Bounded retry (3 × 25 ms), then `reason=locked`. Never a busy loop. |

## 12. UI/UX specification

Both platforms reuse what exists. No new design language, no new animation vocabulary, no unrelated screen touched. Windows tokens are `App.css:1-18` and Android's are `Palette` (`UdbScreen.kt:59-68`) — the two already agree on background `#06070A`, text `#E8EDE9`, muted `#8A94A0`, success `#8DF0AD`, danger `#F472B6`; Android additionally has `Warn #F5D08F`, `Field #11151C`, `Line #1C2230`, and Windows additionally has `--accent #7CF5C4` which has no Android equivalent. Motion today is exactly: `transition: transform 120ms var(--ease), background 120ms var(--ease)` (`App.css:107`), `button:active { transform: scale(0.97) }` (`:115`), `button:disabled { opacity: 0.5 }` (`:119`), `.overlay { backdrop-filter: blur(6px) }` (`:239`), with `--ease: cubic-bezier(0.22, 1, 0.36, 1)`. There are **no `@keyframes` and no `prefers-reduced-motion` anywhere** — M6 does not introduce either, and the one new motion in this spec reuses the existing 120 ms `--ease`.

Two token defects found in passing and fixed only if approved separately: `--space-sm` is used at `App.css:151` but never defined, and `--radius-pill` survives only via an inline fallback at `:194`.

### 12.1 Windows

**One new card**, placed between "File transfer" (`App.tsx:693-836`) and "Transfer history" (`:838-888`), titled **Clipboard**. It uses the existing `.card`, `.label`, `.value`, `.mono` and `StateChip` (`:997`) — no new component vocabulary.

Layout, top to bottom:

1. Head row: `Clipboard` + `StateChip` — states `On`, `Paused`, `Off`, `Restricted`.
2. Global control: a single `button` toggling `On`/`Paused`. This is the first toggle in the Windows app; it is a `button` with an existing `StateChip`, not a new switch component.
3. Per-device rows inside the existing `.scroll` pattern (`:671`), one row per paired device that advertises `clipboard`: device name in `.value`, its state chip, and a `Sync` / `Stop` text button. Devices lacking the capability are listed with a muted `Not supported` chip and no button — visible, so the absence is explainable.
4. Recent activity, at most 8 rows in the same scroller: `128 B  3f9a2c…  ← CPH2661  22:14` in `.mono` with `font-variant-numeric: tabular-nums`. **Digest prefix, size, direction, peer, time. Never content.** A row is a plain row, not a nested box.
5. One muted line of status text, only when it is not the normal state: `Android must be open to send its clipboard`, `Text over 64 KiB is not synced`, or `Clipboard history is not stored on this device`.

Interaction flows: enable a device (tap `Sync` → chip flips immediately → the grant is written before the UI repaints, so a crash cannot show `On` over a database that says off — the same rule the journal already follows); pause globally; clear the visible list.

States to design for: no paired device · peer lacks capability · connected but grant off · on and idle · on with an item refused for size · on with a sensitive item skipped · Windows clipboard locked · activity list empty vs full.

### 12.2 Android

**One new section**, `ClipboardSection`, in `UdbScreen`'s Column between `TransfersSection` (`:652`) and `HistorySection` (`:892`), following the existing `Column` + `SectionTitle` + `MaterialTheme.shapes.medium` + `Palette.Field` + `spacedBy(14.dp)` structure.

1. `SectionTitle("Clipboard")` in `titleSmall`, matching `:208`'s treatment.
2. Global `Switch` — the app's first, and the one genuinely new control in either UI. `MaterialTheme` default styling, no custom track colour.
3. Foreground/background status line, which is the honest core of the Android screen: `Capturing while UDB is open` in `bodySmall` / `Palette.Muted`, changing to `UDB is in the background — automatic capture is paused` in `Palette.Warn` (`#F5D08F`, already defined, already used for warnings). This is driven by the new `onResume`/`onPause`, so it tells the truth about the current moment rather than a general disclaimer.
4. Per-device rows in `DeviceCard` (`:545`) alongside Connect/Revoke/Forget — a clipboard row action belongs on the device, matching the existing pattern rather than inventing a second place to manage devices.
5. **Send clipboard to PC** — a `Button` that works from anywhere, because pressing it means UDB has focus. Disabled with `opacity 0.5` semantics when no device is connected.
6. Recent activity, same eight-row shape as Windows, `.mono` values, `FontFamily.Monospace` per `:352`.
7. `Clear list` as a `TextButton`, consistent with the existing action vocabulary.

No explanatory paragraph about how clipboard works. The status line does that job in one sentence, and the brief's "no excessive explanatory text" is deliberate.

### 12.3 What is not redesigned

`Header`, `PermissionRow`, `CryptoAvailabilityRow`, `PairingSection`, `AddDeviceSection`, `QrScanner`, `PairedSection`, `TransfersSection`, `HistorySection`, `NearbySection` on Android; the header, "This device", "Paired devices", "File transfer", "Transfer history", "Nearby devices", "Networking self-test" and both overlays on Windows. All stay exactly as they render today.

## 13. What M6 must not touch

`serve_live`'s inbound dispatch beyond one added arm; `collect_chunks` and every transfer state machine; the credit window and `CHECKPOINT_BYTES`; pairing, SPAKE2+, consent-in-transcript and TLS pinning; `transfer.rs:2862-2867`'s catch-all (it is *not* loosened — clipboard frames simply never reach it, and T-10 proves that); migrations 1-3; the retention sweep; `App.tsx`'s existing sections; the phone's file-transfer UI.

## 14. Risks

| # | risk | severity | mitigation |
|---|---|---|---|
| R-1 | A clipboard frame fails an active file transfer (`transfer.rs:2862-2867`) | **high** | Route in `forward_reply` before the seam; T-10 test asserts a transfer survives a concurrent clipboard push. |
| R-2 | Android background write does not work on the measured device | high | The P0 probe runs before M6.4 is written; §5.2 already specifies the degraded in-app-paste shape. |
| R-3 | A loop between two always-on devices | **high** | Two independent defences (§7.2-7.3); L-01..L-04 tests; a global pause. |
| R-4 | Clipboard text leaks into a log, a trace or an error string | high | Content never enters `RuntimeEvent`; log format has no text field; a formatting test asserts absence. |
| R-5 | Silent drop, the `41ecddb` shape | medium | Counters plus a log line at both drop seams; the queue is added with its consumer in the same commit. |
| R-6 | Android 15/16 clipboard behaviour not yet verified in this audit | medium | Verified before M6.3 is written; the design does not depend on undocumented behaviour. |
| R-7 | Windows `ClipboardLocked` under contention with other apps | low | Bounded retry then a named refusal. |
| R-8 | Two 1000-line files grow again (`App.tsx` 1040, `UdbScreen.kt` 942) | medium | Clipboard lives in one new component per side; the spec explicitly rejects extracting unrelated code in this milestone. |
| R-9 | Capability gating breaks an older peer | low | Gate on send only; an old peer simply receives nothing and the UI says `Not supported`. |
| R-10 | Clock skew picks an unexpected winner | accepted | The design uses Lamport counters, not wall clocks, and only claims convergence (§7.4). |

## 15. Open decisions requiring approval

- **O-1 — is the manual "Send clipboard to PC" button enough of the Android→Windows direction, or does the product need automatic background capture badly enough to ask the user for an Accessibility service?** This spec assumes the button plus foreground capture. It is the only option that asks nothing of the OS it cannot grant.
- **O-2 — is even metadata (digest, size, direction, time) worth a persisted table?** Decision C permits it; this spec does not create it, keeping migration 4 to `settings` alone. A persisted audit trail is a product argument, not an engineering one.
- **O-3 — does Windows pause automatic capture when a password field has focus?** There is no reliable OS signal for this and every approach is heuristic. M6 as specified does not attempt it.
- **O-4 — one `settings` table with composite keys (`clipboard_sync:<device_id>`) versus a dedicated grants table.** The key/value shape is proposed because it will absorb the next setting without a migration 5; a dedicated table is more explicit. Either satisfies Decision D.
- **O-5 — the two CSS token defects in §12** are pre-existing and are fixed only in a separate, approved change.

## 16. Test plan — automated evidence

**Rust, engine (`crates/udb-net/tests/clipboard.rs`, new).** Test ids are `T-` because `R-` already names the risks in §14.
T-01 an unknown `kind` is refused and the session lives · T-02 `bytes` over 65,536 refused before send · T-03 empty text never sent · T-04 a frame with no subscriber is counted and logged, not silently dropped · T-05 control-queue overflow drops with a counter, never blocks the reader · T-06 Unicode, emoji and multiline survive a round trip byte-for-byte · T-07 a `clipboard_set` from a peer whose capability list lacks `clipboard` is not sent · T-08 revocation deletes the grant and stops the next send · T-09 a disabled grant applies nothing.
**T-10 — the regression test that matters:** a 100 MiB transfer in flight, a clipboard push interleaved at the third chunk; the transfer completes and the digest matches. Written to fail before the routing arm exists.
**T-11** `clipboard_get` remains inert. **T-12** the Rust and Kotlin message-type lists are asserted equal from one source. **T-13** formatting an emitted clipboard event cannot contain the text it carried.

**Rust, protocol (`crates/udb-proto/tests/proto.rs`).** Golden payload vectors from `protocol/vectors/clipboard.json`, shared with Kotlin.

**Kotlin (`SenderClipboardTest`, `ReceiverClipboardTest`, new).** The same rules on the Android half, using a `FakeClipboardBridge` in `TestDoubles.kt`; L-01 an apply does not re-send · L-02 a duplicate notification is deduped · L-03 concurrent edits converge to the lower device id on both · L-04 a replayed frame is inert. Plain JUnit 4, hand-written fakes, no Robolectric — consistent with the existing 20 classes. `MigrationParityTest` extended for migration 4, which already parses `store.rs` from disk and will fail if the two schemas drift.

**Platform integration.** Windows: a `#[cfg(windows)]` test that really touches the OS clipboard (write, receive `WM_CLIPBOARDUPDATE`, read back, origin marker recognised) — labelled machine-dependent and run only on Windows. Android: an `androidTest` instrumented case for the same, because `android.content` is unavailable on the JVM (`build.gradle.kts:51-55` precedent).

## 17. Physical acceptance matrix — Windows ↔ OnePlus

Automated evidence and physical evidence are separate claims. Nothing below is a pass until run on the pair, with the same rig discipline as M5 (`C:\Users\Vansh\udb-acceptance\`, one directory per attempt, kill watchers, both databases snapshotted, human consent for every Accept).

**P0 is not part of the end-of-milestone matrix.** It is a standalone probe run *before* M6.4 is written, using a throwaway instrumented case that calls `setPrimaryClip` from a backgrounded process and reads the result back — its answer decides which branch of §5.2 ships, so it cannot be left until M6.6.

| # | scenario | expected |
|---|---|---|
| P0 | backgrounded UDB applies a clip from Windows | measured, not assumed — decides whether §5.2's degraded path ships |
| P1 | copy on Windows, sync on, phone open | text on the phone clipboard, one `ev=applied`, no echo |
| P2 | copy on Windows, phone backgrounded | as P0 resolved |
| P3 | copy in any phone app with UDB foreground | arrives on Windows once |
| P4 | copy in another app, UDB backgrounded, then "Send to PC" | arrives once |
| P5 | same text copied twice | one transmission |
| P6 | 200 KiB text | refused on both, sessions alive |
| P7 | emoji + CJK + 4,000-line text | byte-identical both ends |
| P8 | copy on both within one second | converge, no loop, one row each |
| P9 | kill the phone mid-sync, restart | no echo storm; grant survived; state empty as designed |
| P10 | kill the Windows app mid-sync, restart | same, and sync is still on |
| P11 | revoke the device | stops within one item, grant gone, UI truthful |
| P12 | clipboard push during a 100 MiB transfer | transfer completes, digest matches — the physical twin of T-10 |
| P13 | sync off on one side | nothing crosses; status explains which side |
| P14 | sensitive item (password manager copy on the phone) | not transmitted |
| P15 | 10 minutes idle with sync on | no measurable wakeups, no polling observed |

## 18. Milestones, ordered, with dependencies

| # | milestone | depends | deliverable |
|---|---|---|---|
| M6.0 | **Protocol and seam** | — | payload struct both sides, shared vectors, `forward_reply` arm, `RuntimeEvent::ClipboardReceived`, `Endpoint::send_clipboard`, Kotlin dispatch plus bounded queue **and its consumer in the same commit**, capability strings matched, drop counters at both silent seams, T-10 and T-12 written red first. The only milestone that touches `udb-net`. |
| M6.1 | **Settings** | — | migration 4 `settings` both sides, DAO, parity test, revoke/forget delete the grant. Parallel to M6.0. |
| M6.2 | **Sync core** | M6.0 | Lamport state, dedupe, loop rules, policy bounds — engine-side, fully unit-tested with a fake bridge before any real clipboard code exists. |
| M6.3 | **Windows bridge** | M6.2 | `windows`-crate listener, apply, origin marker, locked retry; the `#[cfg(windows)]` integration test. |
| M6.4 | **Android bridge** | M6.2, and the P0 probe answered first | `ClipboardManager` bridge, `onResume`/`onPause`, manual send, sensitive flag honoured, instrumented test. |
| M6.5 | **UI** | M6.3, M6.4 | the one Windows card and the one Android section, per §12. |
| M6.6 | **Physical acceptance** | all | P0-P15 on the pair, negative cases walked one at a time, diary entry and evidence in separate commits — the M5 discipline. |

M6.0 is the risky one and is deliberately first: it is where R-1 can break a shipped milestone, and it is testable before any clipboard API is touched.

## 19. Statement of what this document is

Specification only. No production source file was modified to write it; every file named here was read, not edited. Implementation begins only after approval, and the first implementation act is a failing test, not a bridge.

## 20. As built in Plan A, and what was actually measured

Plan A (Tasks 1–7) is implemented on branch `m6-clipboard-seam-settings-core`. It delivers the
routed seam, the preference store and the rule set on both platforms — and **no clipboard API is
called on either platform**, so no user-visible feature ships yet and probe P0 remains unanswered.
That boundary is deliberate: the Android bridge's shape depends on P0, and the OS write plus the
local-capture listener plus running `accept_remote` on the live path are Plan B's first hard
requirement, not silently assumed done here.

Measured gates at the head of Plan A:

| gate | result |
|---|---|
| `cargo test --workspace` | 348 passed / 0 failed / 1 pre-existing ignored |
| `cargo clippy --workspace --all-targets` | 27 warning-lines, the pre-existing set; none from M6 files |
| desktop crate compile | checked at `da19a63` from a byte-identical scratch copy (the literal `--manifest-path` check fails inside a nested worktree because cargo resolves the main checkout's workspace); `apps/desktop` unchanged since, so the check stands |
| Android `testDebugUnitTest` | 295 passed / 0 failed (27 suites) on the final run |
| Android `assembleDebug` | BUILD SUCCESSFUL |
| Android `lintDebug` | **fails on 4 pre-existing errors** (skipNBytes ×2 at TransferSender.kt:377/804, CoarseFineLocation, ExperimentalGetImage at UdbScreen.kt:464); none in an M6 file. Reported as not-passed, not fixed |

Known unrelated flake, documented not hidden: `DemuxTest > anOverrunDataBufferIsCountedAndTheSessionSurvives`
throws a ConcurrentModificationException under load and passes in isolation; it predates M6 and was
A/B'd as unrelated. It did not trigger on the final full run.

Process note, disclosed: subagent dispatch became credit-blocked partway through Task 4. Tasks 1–4
and their reviews ran subagent-driven; the Task 4 fix completion and Tasks 5–7 were executed inline
by the controller with the same TDD and mutation-proof discipline, and **no independent subagent
review was performed for those**. The mutation proofs (flipped tie-break, deleted digest defence,
peer-id marker, removed readLoop arm, removed routing arm) stand in for the review's deletion
thought-experiments. A final whole-branch independent review is the remaining seat, if credits allow.

Corrections made to this spec during implementation, each because the code or a reviewer showed the
prose wrong: §7.3's second loop defence is digest equality, not the revision rule (a stripped-marker
echo leaves at a *higher* rev); §7.3's apply rule now states the empty-held floor comparison; the
origin marker written on apply is this device's id, not the peer's; and the payload-key sorting note
clarifies that serde sorts `Value`, not structs.
