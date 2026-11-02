# 9. Transfer control: pause, resume, cancel, and a resume epoch

Date: 2026-11-02
Status: accepted (M4). Written as the design note before implementation; the
implementation follows it except in the three details recorded at the end.

## Context

M1 and M2 made both transfer directions work over the authenticated Phase 1
session. M3 made the byte flow receiver-driven: the receiver names a window in
`transfer_accept{window_chunks}` and releases it with `transfer_credit` as it
consumes, so a slow disk slows the sender instead of overflowing a buffer.

M4 has to let a human stop and restart an active transfer without breaking any
of that. The constraints that shape this design:

- one socket, one TLS session, one reader, one ordered conversation per transfer;
- the receiver stays authoritative about bytes it actually holds;
- memory bounded, no unbounded queue, nothing loaded whole into RAM;
- a pause must be real (bytes stop) and must not look like a completion;
- a resumed file must hash to exactly what an uninterrupted one would.

## Decision

### States

One state per transfer, same names on both platforms, always derived from a
protocol fact rather than a button press:

| State | Reached when |
|---|---|
| `offered` | a `transfer_begin` arrived and is waiting for a human |
| `awaiting consent` | this side has an offer on screen, unanswered |
| `preparing` | accepted here; digest pass / staging, no data chunk yet |
| `transferring` | data chunks are moving under a credit window |
| `pausing` | a pause was requested; the sender is finishing the chunk in hand and the receiver is draining to the agreed boundary |
| `paused` | the receiver confirmed a written offset for the current epoch |
| `resuming` | the sender re-proved its source and is waiting for the receiver's proven offset |
| `cancelling` | a cancel was requested or seen; handles are being closed |
| `cancelled` | both sides stopped, temporary file removed, session still connected |
| `verifying` | final chunk seen; this side is hashing what it wrote |
| `completed` | both digests matched and the file is published |
| `failed` | an integrity, protocol, timeout or local I/O error ended it |
| `interrupted` | the session died mid-transfer; the temporary file and its proof are retained in this process |

Valid transitions only. `completed`, `cancelled` and `failed` are terminal: they
cannot resume, and a resume request that reaches one of them is refused with the
state named in the reason. `paused` and `interrupted` resume; nothing else does.
`verifying` accepts cancel but a cancel that arrives after this side has already
published is answered with the verdict, not with a cancellation - see "who wins".

### Epoch (generation)

Every transfer carries a `generation`, assigned by the **receiving** endpoint:
`1` in the acceptance of a fresh transfer, `n+1` in the acceptance that resumes
it. It is echoed in `transfer_credit`, `transfer_pause`, `transfer_paused`,
`transfer_pause_ok` and `transfer_resume`. A control frame whose generation is
not the current one is ignored and traced (`ev=stale_control`); it can neither
pause nor resume nor grant room. That is what makes "stale credits cannot
authorize data after resume" and "duplicate or stale commands must not corrupt
the transfer" fall out of one rule instead of many special cases.

A peer that predates M4 sends no `generation` field at all. Absent means "the
peer does not do transfer control": the transfer runs exactly as it did in M3,
with no credit generation filter, and Pause is not offered for it. Presence, not
a claim, is the capability signal.

### Pause boundary

Cooperative, and bounded by the window M3 already established.

1. Either endpoint requests a pause for the active `stream_id`. The request
   travels as `transfer_pause{stream_id, generation}`; a *local* button press
   takes the same path as the wire message, because a local command is injected
   into the transfer's own inbound queue rather than being a second channel.
2. The sender stops scheduling: it finishes the chunk it already has in hand and
   reads no further byte of the source for this generation.
3. The sender transmits `transfer_paused{stream_id, generation, offset}` where
   `offset` is the total number of file bytes it has framed onto the session for
   this transfer. This is the **drain rule**: `offset` names exactly how many
   bytes the receiver must hold before it may confirm.
4. The receiver keeps accepting and writing chunks until its own written count
   reaches that `offset` - chunks already on the wire are accounted for, not
   discarded, and a chunk that cannot be accounted for is a loud failure, not a
   silent loss.
5. The receiver flushes, closes the file handle, and answers
   `transfer_pause_ok{stream_id, generation, offset}` with the count it wrote
   **from its own disk state**, plus a prefix digest of the staged file it
   recorded for the resume proof.
6. Both sides now display `paused`. If the two offsets disagree the transfer
   fails rather than resuming from a number one side invented.

Bytes read from the source, bytes framed onto the session, bytes accepted by the
receiver and bytes written to disk are four distinct numbers, and the pause
exchange compares the last two. Heartbeats, pings and every unrelated control
frame keep flowing: the paused wait blocks on the transfer's own queue, never on
the socket, and a paused transfer holds only its file handle and its chunk
buffer. Nothing is queued while paused - the sender is not producing and the
receiver's buffer is drained - so memory does not grow with the length of the
pause.

### Resume

The receiver's `transfer_accept` is the only thing that can set a resume offset,
which keeps M3's rule intact: the receiver decides.

1. A resume intent on either endpoint reaches the sender as
   `transfer_resume{stream_id, generation}`; a resume intent on the receiver
   makes it answer a resume with its proven acceptance straight away.
2. The sender re-proves its source before it sends another byte: the file (or
   content URI) still opens, its length is unchanged, its SHA-256 is recomputed
   and equals the digest in the original `transfer_begin`, and the session it is
   talking on is still the authenticated one for the same peer device. Any
   failure ends the transfer with `transfer_cancel{reason}` and the temporary
   file is discarded: a changed source is a new file, not a resumption.
3. The receiver re-proves its staged file: it belongs to this `stream_id` in this
   process's retained context, its name/size/digest/chunk-size match the parked
   record, its length equals the offset it confirmed at pause, and recomputing
   the SHA-256 of its first `offset` bytes gives the prefix digest recorded at
   pause. It answers `transfer_accept{stream_id, accepted, resume_from,
   window_chunks, generation: n+1}`.
4. The sender seeks to **that** `resume_from`, sets `seq = resume_from /
   chunk_size`, resets its in-flight count to zero, and continues. It never
   chooses the offset itself: a sender-supplied `resume_from` in a
   `transfer_begin` is a claim this side checks against its own proof, and a
   mismatch is refused.
5. The fresh `window_chunks` in that same acceptance re-opens M3's credit window
   under the new generation, so credits granted in the old generation are inert.
6. Completion is unchanged: the receiver hashes the **whole** file it wrote, from
   the beginning of the staged file, and publishes only when that digest equals
   the digest the sender declared at the original announcement. A resumed
   transfer therefore has to produce exactly the digest an uninterrupted one
   would, and a `.part` file is never trusted because of its name.

### Cancellation

`transfer_cancel{stream_id, reason}` from either endpoint, for the active
transfer id. It stops scheduling, releases a sender parked in a credit wait,
releases a receiver parked in a chunk or paused wait, closes the source stream
and the staged file, deletes the temporary file, and is confirmed back to the
peer with the same id. The session stays connected and a new transfer may start
immediately - the reply queue and the data routing are handed back by the same
`Drop`/`finally` path that M2 already relies on.

**Who wins when cancel races verification.** Publication is the commit point.
Once this side has renamed the staged file into its destination, the transfer is
`completed` and a cancel that arrives afterwards is answered with
`transfer_result{verified: true}`: a published file is never reported as
cancelled and a completed destination is never deleted. Before that rename, a
cancel wins and the staged file is removed. Both sides reach the same verdict
because the receiver's published/verdict state is what the sender's `awaiting
verdict` wait is built on.

### Disconnect

A dead session ends the running transfer: the read returns closed, waits
release, handles close, and the state is `interrupted` - never `paused`, because
this side cannot confirm anything to a peer that is gone. Nothing partial is
published, ever.

Within the same process run the receiver keeps a validated record of the staged
file (stream id, name, declared size and digest, chunk size, confirmed offset,
prefix digest, path, epoch) and the sender keeps a record of the source it was
sending. A deliberate resume after reconnection re-enters through the normal
announcement (`transfer_begin` for a stream this side holds a parked record for,
with the receiver's offset proven by the receiver) and re-runs every validation
above. If the source is gone, the staged file has changed, or no parked record
exists, the answer is an explicit refusal and a fresh transfer is required.
Nothing here survives a process restart, reconnects by itself, or runs in the
background; that is M5.

### Cleanup policy

`<name>.part` (Windows: beside the destination the user chose; Android: in
app-private `files/received`) is the only place unverified bytes live. It is
deleted on cancel, on failure, on a verification mismatch, and on a resume that
cannot prove its own prefix. It is retained on `interrupted` and on `paused`,
and it is renamed into place - never copied - after the whole-file digest
matches. A destination that already exists is never overwritten: M2's
unique-name rule still applies.

## Consequences

- Three new control types (`transfer_pause`, `transfer_paused`,
  `transfer_pause_ok`), one existing type used for real (`transfer_resume`), and
  two additive fields (`generation` on accept and credit, `resume_from` on
  accept). All additive and `#[serde(default)]`/optional-parsed, so an M3 peer
  still works and this is still version 1 of the protocol.
- `protocol/schema/envelope.schema.json` is behind the implementation already
  (`transfer_accept`, `transfer_result`, `transfer_credit` are missing); it gets
  corrected with these types.
- Pause costs a round trip and resume costs a full re-hash of the source plus a
  re-hash of the received prefix. That is correctness bought with time, which is
  the trade this project has made from the start.
- Windows and Android each need a per-transfer control inbox that carries both
  peer frames and this device's own button presses, so a race between the two is
  settled by ordering rather than by a lock.

## Implementation notes, as run against a second device

Three things this design got wrong in detail, each found by running the two real
applications against each other rather than by a unit test - and each now fixed and
covered.

1. **One transfer, one acceptance.** The Android application sent its consent
   acceptance and the receive engine then sent its own, so the sender latched onto
   the first - an M3-shaped frame with no epoch - and filtered every credit the
   receiver went on to issue under epoch 1. The transfer stalled at exactly one
   window and died on the receiver's idle timeout. The same double answer existed in
   the benchmark harness, where a hand-written legacy acceptance sat beside the
   engine's. Both are gone: the engine's acceptance is the only one, because it is the
   frame that names the window and opens the epoch. A second authority on those two
   numbers is not a harmless duplicate.
2. **A wish level is not a resume instruction.** Android's per-stream wish is
   level-triggered, so a transfer parked by the *peer* - whose own wish never left
   `running` - resumed itself on the next loop, in about half a second. Parking a
   transfer now writes the wish to `paused`, and leaving the park writes it back to
   `running`; that way a level read of `running` can only mean a person pressed
   resume. The write is one-directional: `cancelled` is the state a later write may
   not take back, because a cancel pressed while the pause handshake was in flight
   was otherwise erased by the pause being spent.
3. **A state the screen never sees is a state that did not happen.** Both the Windows
   receive card and the Android send card derive their buttons from the reported
   stage, and both were updated only when a byte moved. A parked transfer moves no
   bytes, so the cards kept saying "streaming", with Pause enabled and Resume
   disabled on a transfer that was already paused. The engines now report a stage
   change on its own, and both cards publish it.

Measured cost of the pause itself, engine over real TLS on one machine (32 MiB,
64 KiB chunks, 10 s hold): 0 ms of process CPU across the hold, 0 progress
callbacks, the framed offset unchanged for the whole window, and the working set
flat or slightly down; resuming cost one further whole-file hash of the source
(~0.5 s for 32 MiB) plus two control round trips. Throughput of an uninterrupted
transfer was unchanged within machine noise, measured back to back against the M3
baseline in the same session.
