# M5 — Persistent transfer history and application-restart recovery

Date: 2026-11-03
Status: design approved by the user with mandatory refinements; implementation follows TDD
Baseline: M0 `6fc3de1`, M1 `18de253`, M2 `bff4130`, M3 `778ce73`, M4 `a65e192` + `4255c7a` + `843a39d`; ANR work `fed32e4`. None of these is amended.

## 0. Approvals this document implements

- **Decision A — approved as proposed.** Existing SQLite stays. No Room, no second persistence system. One new numbered migration per platform plus DAO code.
- **Decision B — approved with changes.** The 4 MiB durable checkpoint interval and the write → `sync_data` → SQLite-transaction ordering are kept. Two things changed: **M3 credits are decoupled from checkpoint durability** (the receiver keeps granting as it consumes — the M3 window is 16 × 64 KiB = 1 MiB, so gating credits on a 4 MiB durable checkpoint would deadlock the sender), and **SQLite durability is made explicit and tested** rather than assumed. A file shorter than the committed offset is `RecoveryRequired` **unless an earlier checkpoint verifies independently** — a shorter file is never trusted as the answer by itself.
- **Decision C — approved with clarification.** A custom `ActivityResultContract` requests a persistable read grant, the code captures the flags actually returned, calls `takePersistableUriPermission`, and recovery revalidates by opening the document. A URI in a row proves nothing.
- **Additional mandatory requirements** are addressed in §6 (crash injection), §7.3 (concurrent recovery), §8 (crash-safe completion and publication) and §9 (cleanup safety). Constraints 5-7 (preserve commits, protocol, M3/M4 semantics; ANR stays in `fed32e4`) are §12.

## 1. Invariants

Carried forward unchanged from M0-M4: a pause is real only at a boundary the **receiver** confirms; only the receiver names a resume offset; the destination of a resumed receive comes from the record, not from a dialog or the peer's claim; publishing the verified file is the commit point; `generation` is the replay defence; the user's "yes" is said once, by the engine; nothing is published incomplete; no unbounded queue; no whole file in memory.

Added by M5:

1. **A row is a claim to verify, never an authorization.** Nothing a persisted number says is trusted without re-deriving it from the file and the trust store.
2. **Two distinct offsets exist and are never confused**: `written` (bytes the OS has) and `durable` (bytes whose prefix digest was synced to the file *and* committed in SQLite), with `durable ≤ written` always.
3. **Flow control answers the wire; durability answers the disk.** Granting a credit never waits for a checkpoint, and committing a checkpoint never withholds a credit already owed.
4. **Recovery is local and deliberate.** It sends no byte, opens no session and pairs with nobody. It restores state and offers a choice.
5. **No secret is ever written to the transfer database** — no key material, no pin, no session or pairing data, no file content.

## 2. Persistence ownership

Two independent databases, one per device. Nothing is shared, replicated or synced.

| | Windows | Android |
|---|---|---|
| file | `data_dir/udb.sqlite` | `databases/udb-trust.db` |
| engine | rusqlite (bundled SQLite) | framework SQLite via `SupportSQLiteOpenHelper` |
| migrations | `crates/udb-core/src/store.rs` `MIGRATIONS`, one transaction per step, `schema_version` table | `TrustSql.MIGRATIONS`, same order, same names, one transaction per step |
| view of a transfer | the row it owns locally: a **receiver** row proves its own bytes, a **sender** row is only a claim | same, mirrored |

ADR-0004's "schema parity is a manual discipline" is kept: migration 3 is written twice, from one text, and a test on each side asserts the resulting column set matches.

## 3. Migration 3 — schema

`transfers` is already keyed `(stream_id, peer_id)`, already carries `name, size, received, file_sha256, direction, status, updated_at`, and already has an idempotent upsert (`Store::put_transfer`) that no production code calls. M5 extends it rather than replacing it, and adds one table for checkpoints.

**Identifiers and names, evaluated as the mission asks.** `stream_id` is adopted as the stable transfer id and no second identifier is introduced: M4 already seeds it from the clock specifically so an id from a previous run is never reused against a peer that still remembers it, so it survives restart with the uniqueness a `transfer_id` would have to provide anyway. A second surrogate key would be a second thing to keep consistent and to collide. `name` keeps the original filename exactly as announced (what the user on either end recognises); the sanitized, collision-free form is not duplicated in a column but is already implied by `dest_path`, which stores the destination this side committed to, and by `part_path`, which is derived from it by the existing staging rule.

New columns on `transfers` (all with safe defaults, so an existing v2 database opens unchanged and no `devices` row is touched):

| column | why recovery needs it |
|---|---|
| `generation INTEGER NOT NULL DEFAULT 0` | the M4 epoch the next resume must open; rejects a replayed old epoch |
| `chunk_size INTEGER NOT NULL DEFAULT 0` | part of the M4 identity gate; a resume with a different chunk size is a different transfer |
| `part_path TEXT NOT NULL DEFAULT ''` | which file holds the proved bytes |
| `dest_path TEXT NOT NULL DEFAULT ''` | the destination this side already committed to |
| `durable_offset INTEGER NOT NULL DEFAULT 0` | the last checkpoint that was synced and committed |
| `prefix_sha256 TEXT NOT NULL DEFAULT ''` | the digest of exactly `durable_offset` bytes |
| `source_ref TEXT NOT NULL DEFAULT ''` | Windows: absolute path. Android: content URI string |
| `source_identity TEXT NOT NULL DEFAULT ''` | JSON `{size, mtime_ms, sha256, permission_held}` — recorded, always re-verified |
| `protocol_version INTEGER NOT NULL DEFAULT 1` | refuse to recover across a protocol this build no longer speaks |
| `reason TEXT NOT NULL DEFAULT ''` | the §9 mission requirement: interruption/failure reason survives restart |
| `created_at / completed_at / cancelled_at INTEGER NOT NULL DEFAULT 0` | history, durations, retention |

New table:

```sql
CREATE TABLE IF NOT EXISTS transfer_checkpoints (
  stream_id INTEGER NOT NULL,
  peer_id   TEXT NOT NULL,
  offset    INTEGER NOT NULL,
  prefix_sha256 TEXT NOT NULL,
  generation INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (stream_id, peer_id, offset)
);
CREATE INDEX IF NOT EXISTS checkpoints_lookup
  ON transfer_checkpoints(stream_id, peer_id, offset DESC);
```

Checkpoint history is what makes the user's "unless an earlier independently verified checkpoint exists" rule implementable: recovery walks down this list and takes the highest entry whose `prefix_sha256` re-hashes correctly from the actual file. Rows are pruned to the newest 8 per transfer so the table stays bounded.

`status` vocabulary, shared by both platforms: `awaiting_accept`, `streaming`, `paused`, `interrupted`, `recovering`, `completing`, `completed`, `cancelled`, `failed`, `recovery_required`. Rows in the last three are terminal; only `paused`, `interrupted` and `recovering` can be offered a resume.

Existing installs: `transfers` has never been written by production code, so migration 3 needs no backfill. A test asserts that opening a v2 file that *does* contain device rows and old transfer rows preserves both.

## 4. Two offsets, and what each is worth

- `written` — bytes handed to the file and flushed. Survives process death (the kernel owns the page cache), does not survive power loss.
- `durable` — bytes that were `sync_data`-ed to the file **and** committed to SQLite in the same checkpoint. Survives both.
- `claim` (sender rows) — what this side framed. Never used as a position; the receiver's proof overrides it, as in M4.

Invariants enforced in code and tested: `durable ≤ written`; `durable` only ever advances to a value whose prefix digest was computed over exactly those bytes; no resume offset is ever taken from `durable` alone — the file is re-hashed and must match.

## 5. Checkpoint protocol on the receiver

Ordering per accepted chunk, unchanged from M4, with durability added beside it:

1. validate chunk (offset continuity, seq, digest, stream id);
2. write to `part`, update the running prefix hash;
3. **credit accounting exactly as M3 does today** — credits are returned as buffer space is consumed, `CREDIT_GRANT_CHUNKS` and the 16-chunk window unchanged; the credit path never reads or waits on any checkpoint state;
4. when `written - durable >= CHECKPOINT_BYTES` (4 MiB), or at a pause confirmation, a final chunk, or a session-death release: `sync_data(part)` **then** one SQLite transaction that inserts the `transfer_checkpoints` row and advances `transfers.durable_offset/prefix_sha256/status`; a terminal transition (cancel, refusal, integrity failure) instead gets its own single transaction that records the ending status and reason — no checkpoint row, because those bytes are about to be deleted;
5. only after that transaction does `durable` move. Nothing in the data path blocks on it.

A 4 MiB batch is 64 chunks of 64 KiB, so the sync cost is amortised ~64× against a per-chunk sync, while the maximum work lost to a hard crash stays under one checkpoint interval. Every boundary that already ends a state (pause, verdict, cancel, death) forces a checkpoint, so a pause the user can see is always a durable one.

**SQLite durability made explicit.** On open, both platforms set and then *read back*: `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`. Values are logged once per run (`ev=db_config journal_mode=… synchronous=…`) and asserted by a test, so a platform that quietly ignores one of them is caught rather than assumed. WAL is chosen because recovery correctness depends on a committed checkpoint surviving an abrupt process kill while a large write is in flight; `synchronous=FULL` (not `NORMAL`) because WAL+`NORMAL` can lose the last commit on power loss, and the checkpoint row *is* the promise. Commits happen only at checkpoint boundaries, so this costs at most one extra fsync per 4 MiB.

Measured and reported (§15): per-checkpoint commit latency, throughput with and without M5 in the receive loop, and the emulator/engine distinction kept separate as always.

## 6. Crash-injection tests (mandatory requirement 1)

A seam is added to the receive loop — two optional callbacks, `before_sync` and `after_commit`, defaulting to no-op, used only by tests (same injection style as the existing `poll`/`out`/`awaitControl` lambdas in `TransferControlTest` and the scripted peer in `crates/udb-net/tests/transfer.rs`). Each named crash point is a real test that aborts the loop there and rebuilds state from disk plus database:

| dies between | file | DB | expected recovery |
|---|---|---|---|
| write and `sync_data` | ahead or lost | older durable | truncate to `durable`, verify prefix, resume there |
| `sync_data` and the transaction | ahead | older durable | same as above — the uncommitted tail is discarded |
| transaction commit and the next credit | at `durable` | at `durable` | consistent, resume exactly there |
| final chunk and `completing` | complete | not completing | re-verify, publish, mark completed (§8) |
| `completing` commit and rename | complete, no dest | completing | re-publish from the proved part |
| rename and `completed` commit | gone (renamed) | completing | destination verifies → mark completed, never re-resume |

The negative cases are equally explicit: file shorter than `durable` with no checkpoint verifying ⇒ `recovery_required`, part deleted; prefix digest mismatch ⇒ `recovery_required`; missing part ⇒ `recovery_required` with the reason shown; modified source ⇒ refuse resume.

**As built in `udb-net` (`ccf595f`… this increment).** The seam is one `DurableCheckpoints` on `ReceiveOptions`: a required `commit(&CheckpointProposal)`, an `interval`, and an optional `observe(&DurabilityEvent)` witness. The witness names three points — `BeforeSync`, `Synced`, `Committed` — which is the two-callback plan above with the crash point *before* the flush made explicit, because that is the row of the table where a killed process leaves the newest chunk undelivered. A test injects its death by panicking inside `observe`, which kills the receiving task and leaves the real file and the real database behind for `reconcile_staged` to judge.

**Two platform facts, found by measurement rather than assumed.** (1) `tokio::fs::File::write_all` returning does not mean the bytes have left the process: the handle queues writes to the blocking pool, so a checkpoint must `flush` before it can `sync_data`, and the pause path closes its handle only after both. (2) While the receiving loop still holds the staged file open, a *second* handle on Windows can report a length shorter than what the writer has already delivered — both `metadata(path)` and `File::metadata()` were measured doing this at 4 MiB. Reading the bytes back is unaffected: every promise in the tests is verified by opening the staged file, reading `offset` bytes and hashing them. Two consequences are binding for §7: the reconciliation walk runs only at startup, when no handle from the dead process remains, and a crash-consistency assertion must never be built on a length polled beside a live writer.

**Not testable here, said plainly.** That `sync_data` completed before the transaction is the receive loop's own ordering and the `Synced`-before-`Committed` witness proves the statements ran in that order; it cannot be observed from a second handle on the same machine, because an fsync that has already returned is indistinguishable to a reader. Only losing power would tell, which is a device-level test and is recorded in §15 as not performed. A mutant that moved the flush and sync after the commit passed the whole suite, so this specific claim rests on the code's order and the event witness, not on a test.

## 7. Recovery manager

One per platform, run once at startup, on the existing background pool — never on the main thread, and never ahead of the first frame. The UI shows "restoring transfer history" from the snapshot and fills in as records resolve; the ANR finding in `fed32e4` is the reason this is a hard requirement rather than a preference.

### 7.1 Sequence

1. Read rows in `paused`, `interrupted` or `recovering` (bounded page, newest first).
2. For each, check the peer still exists in `devices` with `trust_status = trusted`; a revoked or forgotten peer makes the row unrecoverable, reason `peer is no longer trusted`.
3. Claim it (§7.3).
4. Stat and open `part_path`; read its actual length.
5. Walk `transfer_checkpoints` from the newest down; re-hash the file prefix for each candidate (bounded buffer, one chunk at a time) until one matches its recorded `prefix_sha256`.
6. If the newest candidate is `durable` and the file is longer, truncate the file to it — the uncommitted tail was never acknowledged to anyone.
7. If the file is shorter than `durable`, that checkpoint is discarded and the walk continues; the row's `durable_offset/prefix_sha256` is rewritten to the verified value. Only if **no** checkpoint verifies, including the degenerate `offset = 0` case, is the part deleted and the row `recovery_required`.
8. Sender rows additionally re-resolve `source_ref` (§10, §11) and re-hash; mismatch, missing or revoked ⇒ `recovery_required` with the reason.
9. Rows that resolve become `interrupted` with a verified `resume_offset`, and the UI may offer Resume.
10. Sweep orphans and expired rows (§9).
11. Publish history to the UI.

### 7.2 What it never does

Sends bytes, grants credits, opens a socket, starts pairing, resumes automatically, deletes a destination file, offers Resume for a row it could not verify, or treats a stored number as proof.

### 7.3 Concurrent recovery (mandatory requirement 2)

Two layers, so neither an in-process race nor a restart-during-recovery can put two actors on one transfer:

- **Row claim, atomic in SQL**: `UPDATE transfers SET status='recovering', updated_at=? WHERE stream_id=? AND peer_id=? AND status IN ('paused','interrupted')`. Only the caller whose `changes()` is 1 proceeds. A second pass — a second Activity, a retried startup, a reboot where the previous run died mid-recovery — sees 0 rows and skips, and the `recovering` row is then picked up again only after a bounded staleness window (`updated_at` older than 5 minutes), so a crash inside recovery can neither strand nor double-apply.
- **Process guard**: an in-memory set of streams under recovery per process, so the same manager never overlaps itself, and M4's existing per-stream ownership registry still refuses a second live transfer on the same stream id.

Every mutation after the claim is a compare-and-set on `status`, so a lost race cannot overwrite a winner's state. Idempotency is a tested property, not a claim: running the manager twice in a row leaves rows, offsets and files identical.

## 8. Crash-safe completion, publication and the Completed row (mandatory requirement 3)

Publication stays the commit point, made observable in three steps:

1. whole-file digest equals the declared digest → `sync_data(part)` → transaction: `status='completing'`, `durable_offset = size`, checkpoint at `size` → **commit**.
2. rename `part` → `dest` (atomic within one directory on both platforms).
3. transaction: `status='completed'`, `completed_at` → commit.

Recovery then has four cases and exactly one answer each:

| state found | meaning | action |
|---|---|---|
| `completing`, no destination, part of `size` bytes verifying | died before the rename | re-publish, then `completed` |
| `completing`, destination exists and hashes to the declared digest | died after the rename, before the last commit | mark `completed`; **never** offer resume; never re-copy |
| `completing`, destination exists but hashes differently | somebody else owns that name | leave it alone, `recovery_required`, keep the part, report |
| `completed` | done | history only; no Resume action exists for it |

The rule this encodes: **a published file can never be mistaken for an incomplete transfer**, because the digest of the destination is checked against the transfer's own declared digest before any state is rewritten, and because `completed` rows are terminal. Nothing here deletes a destination file, in any branch.

## 9. Cleanup, orphans and retention (mandatory requirement 4)

Deletion requires all of:

1. the path is inside a UDB-owned staging root (Android `files/received`; Windows the recorded destination's parent), resolved without following symlinks or reparse points and rejected if it escapes that root;
2. the name matches our own staging form (`<sanitized-name>.part`) for the row in question, or the row records that exact `part_path`;
3. the row's status is in the discardable set (`cancelled`, `failed`, `recovery_required`, or expired history) — and never `paused`, `interrupted`, `recovering`, `completing` or `completed`;
4. it is not, and does not resolve to, any recorded `dest_path` or any published file.

Orphan `.part` files with no row at all are left alone during the first sweep, logged, and only deleted once they are older than the retention window — a name ending in `.part` is never a reason to delete. Each deletion is logged with its reason (`ev=cleanup_deleted path=… reason=…`), and the sweep is idempotent: running it twice deletes nothing twice.

Retention defaults, proposed as reasonable rather than aggressive, as named constants on each side and documented:

| kind | rows | bytes |
|---|---|---|
| completed history | 30 days, then pruned (the file stays) | — |
| cancelled / failed | 7 days | their parts removed at the transition, as today |
| recoverable (`paused`/`interrupted`) | until the user acts, 30 days | then `recovery_required` and the part is dropped |
| orphan `.part`, no row | — | removed after 7 days, logged |

The sweep runs in bounded batches (50 rows per pass) so database access stays responsive and startup never waits on a big delete.

## 10. Android: SAF persistence and its limits (Decision C)

- New `PersistableOpenDocument : ActivityResultContract<Array<String>, Uri?>` launching `ACTION_OPEN_DOCUMENT` with `FLAG_GRANT_READ_URI_PERMISSION | FLAG_GRANT_PERSISTABLE_URI_PERMISSION`, reading `ActivityResult`'s returned `flags` and calling `takePersistableUriPermission(uri, grantedFlags)` in a try/catch; the outcome is stored per row as `source_identity.permission_held = true|false`. A provider that refuses a persistable grant is recorded honestly as unresumable rather than optimistically stored.
- Recovery revalidates by opening the stream through `ContentResolver` before anything else, then re-reads size and re-hashes; the declaration must match or the row is `recovery_required`. A stored URI string is never treated as access.
- Rows written before M5, whose URIs were picked without a persistable flag, recover as `recovery_required` with the reason "the source grant did not survive the restart".
- Incoming side: `files/received` is already app-private persistent storage; nothing changes there except that its identity now lives in a row.
- No new permissions. No broad storage access. Activity recreation, process death, force-stop, reboot (where the platform allows), storage full or unavailable, and a revoked grant are each a distinct tested case (§14) and are reported separately in the final report, as the mission demands.

## 11. Windows: source and destination

- Source reference is an absolute path plus recorded `{size, mtime_ms, sha256}`. Recovery checks existence, then size, then re-hashes; a size or digest difference means the source was modified or replaced and resume is refused with that reason. `mtime` alone is never the verdict, only a cheap early warning.
- Destination and `part_path` are re-resolved; a missing or inaccessible parent directory yields `recovery_required`, reason `the destination folder is gone`, and no file is created anywhere else. `unique_path` collision behaviour is unchanged: an existing destination is never silently overwritten, and a resumed receive keeps the destination its record already committed to.
- Cleanup and reconciliation operate only on paths validated against the recorded parent, with no link following.

## 12. Compatibility with M3 and M4 (requirements 5, 6, 7)

Unchanged by design and asserted by the existing suites: framing, `protocol/schema`, `udb-proto` messages, the 16-chunk window, `CREDIT_GRANT_CHUNKS`, credit-on-consumption backpressure, M4 pause boundary confirmation, cancel semantics, `generation`/epoch replay defence, receiver-authoritative offset negotiation, and the single authenticated session with no second connection or trust path. M5 adds **local state and local reconciliation**; it adds no wire behaviour. If implementation appears to need a protocol change, that is a stop-and-report condition, not a licence.

The ANR investigation stays in `fed32e4` and the diary; M5 does not reopen it without new evidence. M0-M4 commits are not amended; M5 is one separate commit.

## 13. History UI

Both apps get one history block, fed by a bounded query (newest 50, load-more by offset — never a full table load). Per row: name, direction, peer, size, final state, timestamps, duration and average rate when known, and the stored reason for anything that did not complete. Duration is `completed_at - created_at` and the average rate is `size / duration`, both derived at read time rather than stored twice, so a row cannot contradict itself. Actions, only where the row's verified state permits: **Resume** (recoverable, peer still trusted, session reachable), **Retry as new transfer**, **Remove from history** (deletes the row and, per §9, its part — never a published file), and **Open destination** on Windows. Android keeps its existing scroller and row-action pattern; no new boxes, no decorative states, no auto-resume when the app opens.

## 14. Test plan

**Rust — `crates/udb-core`**: migration 3 over a real v2 file containing device and transfer rows (both preserved, version recorded, safe to re-open); upsert idempotency; atomic claim (`changes()` 1 then 0); checkpoint insert and prune; terminal-state guards; retention sweep purity (a completed row's file survives; a cancelled row's part goes).

**Rust — `crates/udb-net`**: the whole §6 crash-injection matrix against the real receive loop; recover-to-earlier-verified-checkpoint when the file is short; tampered prefix; replaced part; two-phase completion recovery including the "destination already correct" case; stale `generation` and stale credit still rejected after a restart; M3 backpressure and M4 pause/cancel regression unchanged.

**Kotlin — `app/src/test`**: reconcile long/short/tampered/missing part; captured grant flags and `permission_held` recorded honestly; revoked and moved source; recovery idempotency and single-flight claim; no Resume state produced for an unverified row; cleanup never touching a published file; M4 control tests still green.

**Instrumented (`androidTest`)**: real `takePersistableUriPermission` round trip and the force-stop → relaunch recovery, where the emulator permits it; if a case cannot be run honestly, it is reported as not run.

**Live two-app (§15 of the mission)**: W→A interrupted by Android process death, restart, restore, reconcile, trusted reconnect, deliberate resume, complete, full hash; A→W interrupted by Windows process termination and restart, same sequence; sender-restart in both directions; plus restart while paused, while cancelled, after completion, with a missing source, with a corrupted `.part`, with an inaccessible destination, a fresh transfer started after recovering an old one, no duplicate rows, no unintended overwrite. Hashes are recorded in full 64 characters and computed independently (`Get-FileHash`, host `sha256sum`, `run-as … sha256sum`), never by the apps alone. Anything not safely automatable is reported as a limitation.

## 15. Measurements

Startup with an empty versus a 500-row history; recovery time over 1, 8 and 64 interrupted records; reconciliation of a 1 GiB `.part` including its peak buffer; per-checkpoint commit latency and the throughput effect of the checkpoint branch, engine over loopback (3 runs, same machine, before and after) and emulator figures labelled separately as emulator; memory during reconciliation (bounded, one chunk buffer, never proportional to the file). No correctness is traded for a number, and no engine number is quoted for the emulator path.

## 16. Security review

| threat | answer |
|---|---|
| edited SQLite row authorizing file access | every field is re-derived from the file and the trust store; §1 invariant 1 |
| path traversal / link substitution | roots are recorded parents; paths validated without following links; escape ⇒ refuse |
| temporary file replaced between runs | prefix digest per checkpoint and full-file digest before publish |
| source file modified or moved | re-hash before resume; mismatch is a refusal, not a retry |
| stale peer identity | peer must still be `trusted`; revoked or forgotten is unrecoverable |
| duplicate or concurrent resume | atomic row claim + process guard + M4's per-stream ownership |
| replayed announcement, old epoch, old credit | M4's `generation` gate and identity gate, unchanged |
| half-written tail presented as durable | truncate to the newest *verified* checkpoint, never to file length |
| corrupt or locked database | recovery reports unavailable and deletes nothing; the UI degrades to no history |
| secrets in the transfer table | none stored; §1 invariant 5 and a test that the column set contains nothing secret |

`SECURITY.md` gains this threat model for persistent recovery.

## 17. Documentation and ADRs

Update `PROTOCOL.md` (recovery is local; wire unchanged), `SECURITY.md`, `ARCHITECTURE.md` (checkpoint + recovery manager), `DEVELOPMENT.md` (durability pragmas, reproducing a restart recovery), `README.md` (verified builds and what is proven), `diary.md`. New ADRs: 0010 persistent transfer record ownership, 0011 crash-consistent checkpoints and durability pragmas, 0012 startup recovery and reconciliation, 0013 temporary-file retention and cleanup safety, 0014 Android SAF persistable-grant limits.

## 18. Order of work and gates

Tests first and red, in this order: schema/migration, checkpoint/offset semantics, crash injection, recovery reconciliation, completion two-phase, cleanup safety, then the production code that turns them green; then UI, then live acceptance, then docs. Before committing: full Rust workspace tests, full Android unit tests, debug APK build, Windows desktop build, `cargo clippy`, M1/M2/M3/M4 regressions, restart recovery verified in both directions, migrations verified clean, no unrelated files, no temporary mutation left, final working-tree review. One M5 commit. Stop after M5; M6 does not start without approval.

## 19. Known risks

- Android framework SQLite may not honour WAL for this database; the pragma is read back and reported, and correctness must not depend on which journal mode was obtained — only on `synchronous` actually being durable. If it is not, the rollback-journal path is slower per checkpoint and the measurement says so.
- `getFD().sync()` cost per 4 MiB on the emulator is unknown until measured; if it dominates, the interval is raised with a documented number, never silently.
- Some DocumentsProviders will not grant persistence; those transfers become `recovery_required` by design.
- The emulator's current instability (load, ANRs under automation) may block parts of §14's live matrix; unrun cases are reported as unrun.


## 20. As built in increment #65, and what was actually measured

Startup recovery and retention are now running code on both platforms, not only decisions on
paper. What follows is what each claim was measured against.

**Managers.** `crates/udb-net/src/restore.rs` (reconcile + sweep) and `crates/udb-net/src/journal.rs`
(the rows behind it) are mirrored by `Recovery.kt` and `TransferJournal.kt`. A startup pass runs
once, on a background thread - `recover_at_startup` in `apps/desktop/src-tauri/src/lib.rs`,
`recoverAtStartup` on the Android `io` pool - and never during a transfer, because reconciliation
cuts a staged file back to an offset and a live receiver is still writing it. It sends no byte,
grants no credit and publishes nothing it did not verify.

**Receiving half.** `DurableCheckpoints` gained a `publishing` hook: between "the whole file
verified" and "the file now has the user's name on it" the application writes `completing`. If
that write fails, publication stops, the partial is taken back, and the sender is told. Two tests
per stack hold that seam to its word (`a_verified_file_is_recorded_completing_before_it_is_named`,
`a_transfer_that_cannot_record_completing_publishes_nothing`, and their Kotlin twins).

**One state more than planned: `receiving`.** The design listed the states a *clean* stop produces.
An abrupt kill produces another: the row still says the transfer is running. `pending_recovery`,
`claim_for_recovery` and `protected_entries` now include `receiving`, on both stacks, pinned by
`MigrationParityTest`. Without it a killed process leaves a partial that is never reconciled, never
offered, and never cleaned - the exact hole this milestone exists to close.

**Android SAF.** The document picker asks for `FLAG_GRANT_PERSISTABLE_URI_PERMISSION` and takes the
grant in the result callback while the temporary one is still alive. A revoked or never-persisted
grant is answered by a reason, not a guess: `Documents.validate` refuses before reading anything.
`ResolverDocuments` is the thin `ContentResolver` shell; the decisions are in `Documents`, where a
JVM test can reach them.

**Instrumented execution, and what it found.** The instrumented suite ran for the first time on
`Pixel_7(AVD) - 17` on 2026-11-03. Its first run failed all six tests with
`SQLiteException: Queries can be performed using SQLiteDatabase query or rawQuery methods only`,
thrown from `PRAGMA busy_timeout=5000` going through `execSQL` in `TrustStore.applyDurability` -
a defect introduced in #64 and invisible to every JVM test, because desktop SQLite tolerates a
row-returning statement there and Android's wrapper does not. The effect was total: the trust store
could not be opened, so the application could not start. The pragmas now go through a query and
report what SQLite granted (`journal_mode=wal synchronous=full busy_timeout=5000`). The suite is
12 tests, all passing, covering the claim's single-flight, the compare-and-set and its completion
stamp, the sweep's ordering and protection set, `forgetPartial`, `deleteTransfer` with its
checkpoints in the same transaction, and `Recovery.run` end to end against a real database and real
files.

**§19 risk, answered:** Android framework SQLite does honour WAL for this database on this emulator,
measured by reading the pragma back on a real handle. Not yet known for a physical device.

**Mutation battery, as run.** 29 mutants of the guards this increment added: 27 killed, 2 survived
and recorded, none rejected or unapplied. Two of the 27 were survivors on the first pass - the
source-length check, and the rule that a completion is stamped exactly once - and were killed only
after the assertions were strengthened to make each guard observable rather than merely present,
which is the answer the exercise is for. Both remaining survivors are the same shape: the claim
inside publication, `create_new` on Rust and the `exists()` check on Android, mutated into "take the
name anyway". A single-threaded test cannot produce the race they guard, and the destination's own
digest is checked before publication is ever reached, so no assertion changes. They stay because a
second entry point, or a file manager writing into the same folder, is exactly what they are for.

**Limits of what is claimed here.** The history screens, the Windows `setup` hook and the Android
`start()` path are wired and compile-clean, but no restart of both real applications has been
observed together - that is #66 and it needs the second device. No throughput number in this
increment comes from a physical device. The instrumented run is an emulator, which is reported as
such. A `sent` row's announced digest is recorded only once this side has finished hashing, so a send
killed during hashing is refused with "the announced digest was never recorded", and resuming it
means sending again - conservative by design.
