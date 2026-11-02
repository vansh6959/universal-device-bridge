# Architecture

## Layers

```
┌─────────────────────────┐   ┌──────────────────────────┐
│  apps/desktop (Tauri)   │   │   apps/android (Compose) │
│  React UI + Rust glue   │   │  Kotlin UI + networking  │
└───────────┬─────────────┘   └───────────┬──────────────┘
            │ invoke()                     │ JNI
┌───────────▼──────────────┐   ┌──────────▼───────────────┐
│  crates/udb-net          │   │ crates/udb-ffi (cdylib)  │
│  discovery · TLS · sess  │   │  same pairing crypto,    │
│  pairing state machine   │   │  JSON-in / JSON-out      │
└───────────┬──────────────┘   └──────────┬───────────────┘
            │                              │
┌───────────▼──────────────────────────────▼──────────────┐
│  crates/udb-pair  SPAKE2+ (RFC 9383) wrapper            │
│  crates/udb-core  identity · pairing secret · SQLite    │
│  crates/udb-proto framing · envelopes · transcript rule  │
└───────────────────────────────┬─────────────────────────┘
                                │
                   protocol/ (JSON Schema + vectors)
```

The **protocol** is the contract. Rust is authoritative for the desktop; Kotlin
mirrors the same framing, envelopes and transcript in
`apps/android/.../Protocol.kt`, and both are validated against
`protocol/vectors`. Pairing crypto is **not** mirrored: Android links the same
Rust `udb-pair` code through `libudb_ffi.so`, because no vetted JVM SPAKE2+
exists (ADR 5). A Kotlin/Rust reimplementation split is deliberately avoided.

## Module responsibilities

- **udb-proto** — no I/O. Frame codec (`u32 len | kind | payload`), control
  envelope, typed message payloads, data chunk with SHA-256, and the canonical
  pairing transcript + identity-binding blob. Pure and tested on both platforms.
- **udb-core** — Ed25519 device identity, the ephemeral pairing secret/registry
  (single-use, expiring, rate limited, zeroized, never persisted) and the SQLite
  store (devices with trust + pins, transfers, non-secret pairing audit) with
  versioned migrations. No networking.
- **udb-pair** — the pinned SPAKE2+ cipher: RFC 9383 roles, verifier record,
  key confirmation and domain-separated key expansion.
- **udb-ffi** — the Android boundary for `udb-pair`: one JNI dispatch entry,
  JSON contract, coarse error codes, `catch_unwind`, and a runtime self-test
  that re-runs the RFC vectors on the device.
- **udb-net** — mDNS discovery, rustls TLS with certificate pinning, the framed
  `Session`, the pairing state machine, session authentication for paired peers,
  heartbeats and the device state machine. This is where LAN and, later, remote
  (WebRTC/relay) connectivity plug in behind a common `Session`.

## Pairing and session flow

See `PROTOCOL.md` for the normative 12-message order. In short: QR carries a
one-time high-entropy secret; both `identity_offer`s and both user approvals are
folded into the SPAKE2+ context, so consent is cryptographic rather than
cosmetic (ADR 7); the TLS exporter binds the transcript to the actual
connection, which is what lets pairing run before a pin exists (ADR 6); the
peer's Ed25519 key is then proven by a signature over the frozen context plus
`SHA-256(K_shared)`. Afterwards every connection is pinned TLS plus the same
identity binding on fresh nonces, and `Connected` additionally requires a live
heartbeat.

**The socket that paired is the socket that runs the session.** When a pairing run
completes, both platforms hand the same connection to their long-lived session
loop rather than opening a second one: Windows through `serve_live`, Android
through `SessionConnection.adopted`. This is not an optimisation. The peer is
already pinging that socket, and a side that drops it to dial elsewhere leaves the
session to be declared lost seconds after a pairing that looked perfect — which is
exactly what it did. Heartbeat traffic never requires a new connection.

**Device lists derive from trust, not from a state string.** `DeviceView::paired`
is true when and only when a trusted record exists, and each app partitions its
lists on that fact. A transient flag left behind by one failed handshake is not a
device, so `view_for` refuses to render a row for an id that is neither trusted,
nor live, nor pairing, nor currently discovered. Without this, the same phone can
read `Connected` under "Paired" and `Offline` under "Nearby" at the same moment.

**A reconnect endpoint is only an address this device actually dialled.** An
inbound peer address is an observation, and behind NAT it is routinely not
dialable back, so it is never stored as a reconnect target; discovery remains the
source of truth for peers this side initiates to, and a failed dial reports the
address it tried.

## File transfer

A transfer is built on the session, never beside it: no second socket, no second
handshake, no separate trust path.

- **One socket owner.** `Endpoint::serve_live` is the only reader and writer of a
  session's socket. A transfer talks to it through `Endpoint::transfer_io(device_id)`,
  which hands back a `SessionIo`: one bounded **ordered** queue for the transfer's own
  outbound frames (control and data share it, because `transfer_complete` overtaking
  the last chunk is indistinguishable from a truncated file) and the session's bounded
  reply queue for inbound answers. Taking the reply queue is exclusive, so two
  transfers cannot split one conversation; dropping the `SessionIo` returns it, so a
  session can carry many transfers over its life.
- **The receiver decides.** `transfer_begin` carries the claim; `transfer_accept` is
  the gate, and it is only sent after this side has validated the metadata and its
  user has agreed. On Android the reader surfaces the offer on a bounded queue and a
  worker on the IO pool waits for the UI's decision; the reader keeps reading and
  answering pings the whole time. On Windows the same shape holds: the serve loop
  publishes the offer as a `RuntimeEvent::TransferOffered`, the UI shows it, and
  `accept_incoming_transfer` claims the receive queue only after the user picks a
  destination. A decline sends `transfer_accept{accepted: false}` and asks for no bytes.
- **Inbound chunks share the conversation's queue.** When a Windows transfer is live,
  `route_data` sends that session's data frames into the transfer's ordered
  `ReplySink` instead of the M0 per-device chunk sink, so control and data keep the
  order they were received in. The flag is set when the queue is claimed and cleared
  when the `SessionIo` is dropped, so an idle session's data frames still go to
  `subscribe_data` consumers.
- **`TransferIo`** is the seam that lets the same protocol run over a raw `Session`
  (tests, the self-test command) and over those channels (production). It is not an
  abstraction for its own sake: without it the transfer engine would have to own the
  socket, which is exactly what M0 removed.
- **Bounded by construction.** One 64 KiB buffer for the sender's digest pass, one
  for its chunk pass, and a receiver that writes each chunk before asking for the
  next. A 32 MiB file measured +1.6 MB of working set on the sender.
- **Flow control is named, not assumed.** The acceptance carries
  `window_chunks`, equal to the receiving side's own buffer depth, and the receiver
  returns room on `transfer_credit` as it consumes. The sender stops at its window
  instead of filling a buffer and making the receiver throw bytes away: before this,
  a stalled Android write dropped chunks past the 16-deep hand-off queue, and the
  gap surfaced as a corrupt file. Memory per direction stays
  `window_chunks × MAX_ROUTED_CHUNK_BYTES` = 16 MiB worst case, ~1 MiB at the
  default chunk size. A window of 0 (an M1/M2 peer) means no pacing, so the field
  cannot break an older counterpart.
- **A dead transfer cannot poison the next one.** A chunk whose stream id is not the
  accepted one is counted and ignored rather than failed: that is the residue of a
  send the peer abandoned, and treating it as corruption made every later transfer on
  the same session fail behind it. Cancellation and a returned verdict also release a
  sender that is parked on the window, so a blocked producer cannot sit out its whole
  timeout.
- **The transfer has a state machine, and the states come from the protocol.**
  `TransferStage` names what actually happened - `hashing`, `awaiting accept`,
  `streaming`, `pausing`, `paused`, `resuming`, `verifying`, `cancelling`, `cancelled`,
  `interrupted`, `failed`, `done` - and a screen may only offer a transition that state
  allows. A pause is not a state until the peer confirms an offset; a cancel is not a
  failure; a dead session is `interrupted`, never `paused`. Both ends keep this in the
  same shape: `TransferControl` on the Rust side, `stage` + `onStage` on the Kotlin side.
- **Intent is a level, not an event queue.** A pressed button writes one slot
  (`TransferIntent` in Rust, the per-stream wish in Kotlin) and the transfer reads it at
  a chunk boundary, comparing against the value it last acted on. That is what makes
  pause and cancel idempotent by construction: ten presses are one pause, a press before
  the acceptance lands takes effect at the first boundary, and a parked transfer sleeps
  instead of polling - a wait that asked "is the wish still different?" would wake
  forever. A stop is the one intent a later write cannot take back: spending a pause
  writes `running` into the slot, and that write is refused over a `cancelled`, so a
  cancel pressed during the pause handshake still ends the transfer.
- **Waiting is one primitive, and everything releases it.** `wake()` races the next
  inbound frame against the intent slot, a deadline and a lost session, so no wait -
  for the acceptance, for credit, for the peer's pause boundary, for the verdict - can
  outlive the thing it waits for. Cancellation and a session death release a producer
  parked on a full window and a consumer parked in a pause; heartbeats keep being
  answered in every one of those states because the single reader never blocks on a
  transfer.
- **The epoch is the receiver's, and it is the only replay defence that matters.**
  The acceptance opens generation 1; each resume the receiver grants opens the next.
  Pause, boundary, confirmation, credit and resume frames all name the generation they
  belong to, so a late frame from a transfer this session has already left behind is
  inert rather than confusing - and a credit grant from a dead epoch cannot authorize
  a byte. Grants issued under an epoch carry a per-epoch id, so a duplicate copy of one
  grant is recognised as already spent.
- **A pause stops at a boundary both ends can check.** The sender's
  `transfer_paused` names the bytes it *framed*; the receiver drains to that number and
  answers `transfer_pause_ok` with the bytes it *wrote and flushed*. Equal numbers or the
  transfer fails - and reaching the boundary is also the proof that no chunk was lost, so
  every pause doubles as a flow-control audit. A pause asked for while the window is full
  is the case where this matters most, and a byte that crosses a confirmed boundary ends
  the transfer on both platforms.
- **Resume is a re-proving, not a continuation.** The receiver re-reads its staged file
  and hashes the prefix it claims to hold, re-checks that the file belongs to this
  transfer id, size and digest, and only then answers with a fresh acceptance carrying
  its own offset and window. The sender re-stats the source, recomputes the whole-file
  digest and refuses to continue if either changed - a document edited while paused needs
  a new transfer, and an offset past the declared size is refused rather than seeked to.
  The prefix hash is not wasted work: the state it produces is the state the rest of the
  file continues hashing onto.
- **Publication is the commit point.** A verdict that has already gone out outranks a
  cancel pressed after it, because the file has been renamed and reported; a cancel
  before it removes the staged bytes and leaves nothing published. Nothing partial is
  ever renamed, and a cancelled or failed transfer is never resumable.
- A paused-then-interrupted transfer keeps its staged file only while it is provable,
  in this process, for a deliberate resume after reconnect. There is no restart recovery:
  the record is a `ParkedReceive`/`ParkedSend` held in memory, which is exactly the scope
  M4 promises and no more.
- **Publish-on-verify.** Bytes go to `<name>.part`; only a matching independently
  computed SHA-256 renames it. Refusals write nothing.
- Android's receiver lives in `TransferReceiver.kt` (pure JVM, no Android imports, so
  the rules are unit-testable) and writes to `files/received`. Android's sender lives
  beside it in `TransferSender.kt`, also pure JVM: it is handed an `() -> InputStream`
  and two frame-emitting closures, so the ContentResolver, `FrameWriter` and socket
  plumbing stay in `UdbRuntime`/`SessionRuntime` where they can be tested against a
  fake. `UdbRuntime.sendFile` digests the content URI in one bounded pass, then drives
  the same lifecycle Windows → Android used, in reverse.
- The Rust and Kotlin engines enforce the same chunk and pause rules. They differ where
  a platform's own machinery forces it: Rust routes control and data through one ordered
  queue and so has one wake-up channel, while Android's reader hands frames to separate
  bounded queues (`data`, offers, replies, credits, signals) and a transfer there polls
  them in slices, so a pause request is seen within half a second and a dead sender is
  still detected by its own bound. Both refuse a peer's offset that they cannot prove,
  and neither honours `transfer_begin.resume_from` without a parked record behind it.

## Connectivity model

- **LAN**: mDNS discovery + direct TCP + TLS. Never leaves the network.
- **Remote (Phase 7)**: a `ConnectivityProvider` interface with two impls —
  direct P2P (ICE/NAT traversal) and an optional relay. The relay is behind a
  replaceable provider trait so no vendor is baked in and none is mandatory.

## Decisions

See `docs/adr/`: length-prefixed binary framing over TLS; CA-per-device
pinning; SQLite as the only persistence; protocol vectors as the cross-language
oracle; SPAKE2+ dependency selection (5); pairing channel binding (6); consent
inside the transcript (7); discovery is not identity (8); transfer pause, resume and
cancellation, with the receiver as the authority on its own offset (9).
