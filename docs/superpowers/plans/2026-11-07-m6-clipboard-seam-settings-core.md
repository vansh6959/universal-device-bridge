# M6 Universal Clipboard — Plan A: protocol seam, settings, sync core

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give clipboard items a routed path, a revocable per-device grant, and a conflict-resolution core that both platforms provably agree on — with no real clipboard API touched yet.

**Architecture:** One new control message (`clipboard_set`, already declared on both sides and never handled) is routed in `forward_reply` *before* the transfer seam, exactly as `transfer_begin` already is, and published to the application as a `RuntimeEvent` that carries a digest and a size but never the text. A `ClipboardBridge` trait isolates the OS clipboard so the entire sync state machine is unit-tested against a fake. The Lamport-plus-device-id conflict rule is pinned by shared JSON vectors that Rust and Kotlin both read, so the two engines cannot disagree silently.

**Tech Stack:** Rust 2021 (`udb-proto`, `udb-core`, `udb-net`), Kotlin/JVM unit tests (JUnit 4, hand-written fakes, no Robolectric), SQLite migrations as string arrays, tokio + `rustls` in tests.

**Spec:** `docs/superpowers/specs/2026-11-07-m6-universal-clipboard-design.md` — read it with this plan. §5.2's Android shape and every real clipboard call are deliberately **out of scope here**; they belong to Plan B, which cannot be written until probe P0 answers whether a backgrounded Android app can write the clipboard.

## Global Constraints

- M0–M5 are frozen. Do not amend `6fc3de1`, `18de253`, `bff4130`, `778ce73`, `a65e192`, `4255c7a`, `843a39d`, `fed32e4`, `76f17d6`…`c62311f`, `9c9c093`, `ce24ac2`, `e820b4e`, `2898d2f`, `35d8b84`, `0ba2458`.
- File-transfer behaviour is unchanged. `transfer.rs:2862-2867`'s catch-all is **not** loosened; clipboard frames must never reach it, and Task 4 proves that.
- Pairing, SPAKE2+, TLS pinning and session identity binding are not touched.
- Message kinds are **JSON strings** (`#[serde(rename_all = "snake_case")]`), not numbers.
- Payload object keys are sorted by UTF-8 bytes on both sides — but **only once the payload is a `serde_json::Value`**, which is what `Envelope.payload` is. `serde_json::to_string(&some_struct)` emits *declaration order*, not sorted order; the sorting is a property of `Value`'s `BTreeMap`, not of serde. Kotlin sorts unconditionally at `Protocol.kt:447-452`, so the sorted order is the only cross-platform one. Consequence for every golden in this plan: serialize through `serde_json::to_value(p)` then `to_string`, never directly off the struct. Corrected by Task 1's implementer after the original snippet rested on the wrong premise.
- No new dependency. `windows` v0.62.2 is already resolved in `src-tauri/Cargo.lock:5118`; no clipboard crate is added.
- Clipboard **text is never** written to disk, never placed in a `RuntimeEvent`, never interpolated into a log line, trace, or error string. Only `sha256`, `bytes`, `rev`, direction and peer id may appear.
- Text bound: `65_536` UTF-8 bytes. Oversized is refused at the application layer, never framed.
- Empty text is never sent. An empty clipboard does not clear the peer.
- No polling for clipboard changes on either platform. No new `scheduleAtFixedRate` task.
- Android: minSdk 24, targetSdk 35. No accessibility service, no IME, no notification listener, no background read.
- Rust: `cargo fmt` + `cargo clippy` produce no *new* warnings (the workspace is not fmt-clean today — 200+ pre-existing diffs — so do not reformat unrelated files). Kotlin: official style, Compose-only UI.
- Every protocol change updates `protocol/`, the Rust types, the Kotlin mirror and the shared vectors together (DEVELOPMENT.md:254-255).
- Commits are descriptive and separate: implementation, then evidence.

---

## File structure

**Created**

| file | responsibility |
|---|---|
| `protocol/vectors/clipboard.json` | The single authority for payload bytes and for conflict resolution. Both languages read it. |
| `crates/udb-net/src/clipboard.rs` | `ClipboardBridge` trait, `ClipboardState` machine, policy bounds, Lamport rule, log line builder. No OS code. |
| `crates/udb-net/tests/clipboard.rs` | T-01, T-02, T-03, T-06, T-09, T-13 and the vector-driven conflict cases. |
| `apps/android/app/src/main/java/app/udb/android/ClipboardBridge.kt` | The Kotlin interface mirroring the Rust trait, plus `FakeClipboardBridge`. |
| `apps/android/app/src/main/java/app/udb/android/ClipboardState.kt` | The Kotlin mirror of `ClipboardState`, reading the same vectors. |
| `apps/android/app/src/test/java/app/udb/android/ClipboardStateTest.kt` | Kotlin half of the conflict and policy rules. |

**Modified**

| file | change |
|---|---|
| `crates/udb-proto/src/messages.rs` | `ClipboardSetPayload` appended after `:304` |
| `crates/udb-proto/tests/proto.rs` | payload golden + schema-parity guard |
| `apps/android/.../ProtocolTest.kt` | payload golden + schema-parity guard |
| `apps/android/.../Protocol.kt` | `clipboardSet(...)` envelope builder (types already exist at `:52-53`, `:97-98`) |
| `crates/udb-core/src/store.rs` | migration 4 in `MIGRATIONS` (`:184`), `settings` DAO |
| `apps/android/.../TrustStore.kt` | migration 4 in `TrustSql.MIGRATIONS` (`:144`), same DAO |
| `apps/android/.../MigrationParityTest.kt` | migration-4 parity assertions |
| `crates/udb-net/src/runtime.rs` | `RuntimeEvent::ClipboardReceived` (`:140-169`) |
| `crates/udb-net/src/endpoint.rs` | route in `forward_reply` (`:1706`), `send_clipboard`, drop counter, capability gate |
| `crates/udb-net/src/lib.rs` | `pub mod clipboard;` + re-exports |
| `crates/udb-net/tests/endpoint.rs` | T-04, T-05, T-07, T-10, T-11 |
| `apps/android/.../SessionRuntime.kt` | `TYPE_CLIPBOARD_SET` arm + bounded queue + drop counter (`:797-842`) |
| `apps/android/.../UdbRuntime.kt` | `clipboardPump` started in `startSessionTasks` (`:854-860`) |
| `PROTOCOL.md` | clipboard lifecycle section |

---

### Task 1: Payload, shared vectors, and the parity guards that do not exist yet

**Files:**
- Modify: `crates/udb-proto/src/messages.rs` (append after `:304`)
- Create: `protocol/vectors/clipboard.json`
- Modify: `crates/udb-proto/tests/proto.rs`
- Modify: `apps/android/app/src/main/java/app/udb/android/ProtocolTest.kt`
- Modify: `apps/android/app/src/main/java/app/udb/android/Protocol.kt`

**Interfaces:**
- Produces: `udb_proto::messages::ClipboardSetPayload { rev: u64, kind: String, text: String, sha256: String, bytes: u64, sensitive: bool }`; wire keys sorted as `bytes, kind, rev, sensitive, sha256, text`.
- Consumes: nothing from earlier tasks.

- [ ] **Step 1: Write the failing Rust payload test**

Append to `crates/udb-proto/tests/proto.rs`:

```rust
/// The clipboard payload is the first message whose body carries user content, so
/// its exact bytes are pinned: both platforms must emit the same string, and the
/// key order is serde_json's sorted-object-key order, not declaration order.
#[test]
fn clipboard_set_payload_matches_the_shared_vector() {
    let vectors = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/clipboard.json",
    ))
    .expect("protocol/vectors/clipboard.json");
    let doc: serde_json::Value = serde_json::from_str(&vectors).unwrap();
    for v in doc["payload"].as_array().unwrap() {
        let p: udb_proto::messages::ClipboardSetPayload =
            serde_json::from_value(v["payload"].clone()).unwrap();
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            v["wire"].as_str().unwrap(),
            "payload vector {}",
            v["name"].as_str().unwrap()
        );
    }
}

/// `MessageType` and `protocol/schema/envelope.schema.json` are one list, not two.
/// Nothing asserted that before M6, which is how `clipboard_set` came to be
/// declared on both sides and handled by neither.
#[test]
fn message_types_are_exactly_the_schema_enum() {
    let schema = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/schema/envelope.schema.json",
    ))
    .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&schema).unwrap();
    let want: Vec<String> = doc["properties"]["type"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    let mut have: Vec<String> = vec![];
    for kind in udb_proto::messages::all_message_types() {
        have.push(serde_json::to_string(&kind).unwrap().trim_matches('"').to_string());
    }
    have.sort();
    let mut want = want;
    want.sort();
    assert_eq!(have, want, "the Rust enum and the schema enum must be one list");
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p udb-proto clipboard_set_payload`
Expected: FAIL — `could not find ClipboardSetPayload in messages` (compile error), and `all_message_types` unresolved.

- [ ] **Step 3: Add the payload struct and the type enumerator**

Append to `crates/udb-proto/src/messages.rs`:

```rust
/// Either endpoint -> peer: this is what my clipboard holds now.
///
/// `rev` is a Lamport timestamp, not a sequence number: it is only comparable
/// against the receiver's own counter through the rule in `udb-net::clipboard`, and
/// it deliberately does not use wall-clock time, because a PC and a phone that
/// disagree about the time must not disagree about which copy won.
///
/// `sha256` and `bytes` describe `text` so a receiver can decide and can record an
/// audit line without the content ever leaving the process that verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSetPayload {
    pub rev: u64,
    /// `"text"` in M6. Any other value is refused, so a later media milestone does
    /// not need a schema change.
    pub kind: String,
    pub text: String,
    pub sha256: String,
    pub bytes: u64,
    /// The sender's own marking that this is not safe to display or forward.
    #[serde(default)]
    pub sensitive: bool,
}
```

Add to `crates/udb-proto/src/envelope.rs`, after the `impl Envelope` block:

```rust
/// Every type this implementation can put on the wire, so a test can compare the
/// enum against `protocol/schema/envelope.schema.json` instead of trusting a
/// hand-maintained list. `Unknown` is deliberately absent: it is what a receiver
/// decodes to, never something a sender emits.
pub fn all_message_types() -> Vec<MessageType> {
    use MessageType::*;
    vec![
        Hello, HelloOk, Capabilities, DeviceInfo, PairStart, PairCommit, DiscoverMeta, PairBegin,
        PairChallenge, PairResponse, PairConfirm, PairApprove, PairReject, IdentityOffer,
        IdentityAuth, SessionOpen, SessionReady, Disconnect, AuthFailure, ClipboardSet,
        ClipboardGet, NotifyPush, NotifyAction, MediaCommand, MediaState, FsList, FsGet,
        TransferBegin, TransferAccept, TransferComplete, TransferResult, TransferCredit,
        TransferResume, TransferPause, TransferPaused, TransferPauseOk, TransferCancel, Ack,
        Error, Ping, Pong,
    ]
}
```

Re-export from `crates/udb-proto/src/lib.rs` next to the existing envelope export:

```rust
pub use envelope::{all_message_types, Envelope, MessageType, PROTOCOL_VERSION};
```

and add `ClipboardSetPayload` to whatever `pub use messages::…` line already exists (create one if the crate only exposes `messages` as a module — check `crates/udb-proto/src/lib.rs:11`).

- [ ] **Step 4: Write the vector file**

Create `protocol/vectors/clipboard.json`. Key order is `bytes, kind, rev, sensitive, sha256, text` — UTF-8 byte order, which is what both sides emit:

```json
{
  "payload": [
    {
      "name": "plain-ascii",
      "payload": {
        "rev": 1,
        "kind": "text",
        "text": "hello",
        "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        "bytes": 5,
        "sensitive": false
      },
      "wire": "{\"bytes\":5,\"kind\":\"text\",\"rev\":1,\"sensitive\":false,\"sha256\":\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\",\"text\":\"hello\"}"
    },
    {
      "name": "emoji-and-newlines",
      "payload": {
        "rev": 12,
        "kind": "text",
        "text": "line one\nline two 🙂\\done",
        "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "bytes": 25,
        "sensitive": true
      },
      "wire": "{\"bytes\":25,\"kind\":\"text\",\"rev\":12,\"sensitive\":true,\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"text\":\"line one\\nline two \\ud83d\\ude42\\\\done\"}"
    }
  ],
  "resolution": []
}
```

**Before committing this file, replace both `sha256` values and the `bytes` in the second case with the real values computed from the strings** — run:

```bash
printf 'hello' | sha256sum
printf 'line one\nline two \xf0\x9f\x99\x82\\done' | tee /tmp/clip.txt | wc -c
sha256sum /tmp/clip.txt
```

and paste the output. A golden with a placeholder digest is a plan failure, not a starting point. The `\ud83d\ude42` escape in `wire` is what serde_json emits for a non-ASCII scalar when the string is not marked as raw — **verify this by running the test**, and if serde_json emits the literal UTF-8 bytes instead, change `wire` to match what the assertion reports. The test is the authority on this; do not guess it twice.

- [ ] **Step 5: Run the Rust test to verify it passes**

Run: `cargo test -p udb-proto`
Expected: PASS, both new tests. If `message_types_are_exactly_the_schema_enum` fails, the diff it prints is a real finding — fix whichever side is wrong and say so in the commit.

- [ ] **Step 6: Add the Kotlin builder and the Kotlin-side guards**

In `Protocol.kt`, after the existing envelope builders:

```kotlin
    /**
     * `clipboard_set` — the first message whose payload carries user content. The
     * key order is not declaration order: serde_json sorts object keys by UTF-8
     * byte, and [Json.write] does the same, so `bytes, kind, rev, sensitive,
     * sha256, text` is what both peers must see.
     */
    fun clipboardSet(
        id: String,
        ts: Long,
        rev: Long,
        text: String,
        sha256: String,
        sensitive: Boolean,
    ): Envelope {
        val bytes = text.toByteArray(Charsets.UTF_8).size.toLong()
        val payload = Json.objOf(
            "rev" to Json.num(rev),
            "kind" to Json.str("text"),
            "text" to Json.str(text),
            "sha256" to Json.str(sha256),
            "bytes" to Json.num(bytes),
            "sensitive" to Json.bool(sensitive),
        )
        return Envelope(PROTOCOL_VERSION, TYPE_CLIPBOARD_SET, id, ts, payload)
    }
```

Use the real names of the existing `Json` helpers — read `Protocol.kt:400-470` first and match them exactly (`objOf`/`str`/`num`/`bool` are the shapes assumed here; if the file builds objects differently, follow that file, not this snippet).

Append to `ProtocolTest.kt`:

```kotlin
    /** The same vector file Rust reads, off the classpath mapped in build.gradle.kts. */
    @Test
    fun clipboardSetPayloadMatchesTheSharedVector() {
        val text = object {}.javaClass.getResourceAsStream("/vectors/clipboard.json")!!
            .readBytes().toString(Charsets.UTF_8)
        val doc = Json.parse(text)
        for (v in doc["payload"]!!.items) {
            val p = v["payload"]!!
            val built = Protocol.clipboardSet(
                id = "x",
                ts = 0,
                rev = p["rev"]!!.number!!.toLong(),
                text = p["text"]!!.string!!,
                sha256 = p["sha256"]!!.string!!,
                sensitive = p["sensitive"]!!.bool!!,
            )
            assertEquals(
                "payload vector " + v["name"]!!.string,
                v["wire"]!!.string,
                Json.write(built.payload).replace(Regex("^\"|\"$"), ""),
            )
        }
    }

    /**
     * Kotlin's KNOWN_TYPES and the schema enum are one list. Before M6 nothing
     * asserted it: this file checked 13 of 42 types and passed whatever happened.
     */
    @Test
    fun knownTypesAreExactlyTheSchemaEnum() {
        val text = object {}.javaClass.getResourceAsStream("/schema/envelope.schema.json")!!
            .readBytes().toString(Charsets.UTF_8)
        val enum = Json.parse(text)["properties"]!!["type"]!!["enum"]!!.items
            .map { it.string!! }.toSet()
        assertEquals(enum, Protocol.KNOWN_TYPES)
    }
```

Match the real `Json` value API in `Protocol.kt` (`.items`, `.string`, `.number`, `.bool`) — read it before writing, and adjust. If `resources.srcDir("../../../protocol")` does not already expose `schema/`, note that `srcDir` maps the whole `protocol/` tree, so `/schema/envelope.schema.json` is already on the classpath.

- [ ] **Step 7: Run the Kotlin tests**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest --tests "app.udb.android.ProtocolTest"`
Expected: PASS. Then confirm the new guard actually guards something: temporarily remove `TYPE_PING` from `KNOWN_TYPES` and re-run — it must fail. Restore.

- [ ] **Step 8: Commit**

```bash
git add crates/udb-proto protocol/vectors/clipboard.json apps/android/app/src/main/java/app/udb/android/Protocol.kt apps/android/app/src/test/java/app/udb/android/ProtocolTest.kt
git commit -m "M6: clipboard_set payload, its shared vectors, and the parity guard that was missing"
```

---

### Task 2: Migration 4 — the settings table that decides whether an item may cross

**Files:**
- Modify: `crates/udb-core/src/store.rs:184-256` (append migration 4), plus DAO methods
- Modify: `apps/android/app/src/main/java/app/udb/android/TrustStore.kt:144-234`
- Modify: `apps/android/app/src/test/java/app/udb/android/MigrationParityTest.kt`
- Modify: `crates/udb-core/tests/core.rs`

**Interfaces:**
- Produces: `Store::set_setting(&self, key: &str, value: &str, now: i64) -> Result<()>`, `Store::setting(&self, key: &str) -> Result<Option<String>>`, `Store::delete_settings_under(&self, prefix: &str) -> Result<usize>`. Kotlin: `TrustStore.setSetting(key, value, now)`, `TrustStore.setting(key): String?`, `TrustStore.deleteSettingsUnder(prefix): Int`.
- Key names, fixed here and used by every later task: `clipboard_enabled` (global, `"0"`/`"1"`) and `clipboard_sync:<device_id>` (per device, `"0"`/`"1"`).

- [ ] **Step 1: Write the failing Rust migration test**

Append to `crates/udb-core/tests/core.rs`:

```rust
/// Migration 4 exists because the product had no way to remember a preference at
/// all: no settings table, no key/value store, nothing that survived a restart.
#[test]
fn migration_reaches_version_four_and_settings_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("udb.sqlite")).unwrap();
    assert_eq!(4, store.version().unwrap());

    assert_eq!(None, store.setting("clipboard_enabled").unwrap());
    store.set_setting("clipboard_enabled", "1", 1_700_000_000).unwrap();
    assert_eq!(Some("1".to_string()), store.setting("clipboard_enabled").unwrap());

    // A second write replaces rather than appends: a grant is one value per key.
    store.set_setting("clipboard_enabled", "0", 1_700_000_001).unwrap();
    assert_eq!(Some("0".to_string()), store.setting("clipboard_enabled").unwrap());

    for id in ["aa", "bb"] {
        store.set_setting(&format!("clipboard_sync:{id}"), "1", 1_700_000_002).unwrap();
    }
    assert_eq!(1, store.delete_settings_under("clipboard_sync:aa").unwrap());
    assert_eq!(None, store.setting("clipboard_sync:aa").unwrap());
    assert_eq!(Some("1".to_string()), store.setting("clipboard_sync:bb").unwrap());
    assert_eq!(
        Some("0".to_string()),
        store.setting("clipboard_enabled"),
        "revoking one device must not touch the global switch"
    );
}

/// Privacy is a schema property here, not a habit: nothing in this table can hold
/// clipboard text, in the same way `pairing_audit` cannot hold a pairing secret.
#[test]
fn no_column_anywhere_can_hold_clipboard_text() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("udb.sqlite")).unwrap();
    let sql = store.schema_sql().unwrap();
    for banned in ["text_content", "clipboard_content", "payload", "secret", "password"] {
        assert!(
            !sql.to_lowercase().contains(&format!("column {banned}")),
            "a column named {banned} would let clipboard content reach the disk: {sql}"
        );
    }
}
```

`Store` exposes **neither** `version()` nor `schema_sql()` today — `store.rs:312` has only `durability()`, and the migration number is read inline inside `Store::migrate()` (`:336-342`). Add both, because the privacy test genuinely needs the schema text and nothing else in the codebase can answer it:

```rust
    /// The highest applied migration. `Store::migrate` reads this internally; the
    /// tests need to see it without reaching into the connection.
    pub fn version(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get::<_, i64>(0),
        )?)
    }

    /// The full DDL this database actually holds. Exposed so a test can assert
    /// what the schema *cannot* store, the way the pairing-audit rule does.
    pub fn schema_sql(&self) -> Result<String> {
        let mut rows = self
            .conn
            .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL")?;
        let mut out = String::new();
        let mut q = rows.query([])?;
        while q.next()? {
            out.push_str(q.get_ref::<str>(0)?.unwrap_or(""));
            out.push('\n');
        }
        Ok(out)
    }
```

Adjust the `version()` return type to whatever `Store::migrate` uses for the same query so the two agree, and check `core.rs:61-106` (`migration_reaches_version_three`) — it asserts an upgrade path and will need its expected number raised.

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p udb-core migration_reaches_version_four`
Expected: FAIL — assert `left: 4 right: 3`, then compile errors on the DAO methods.

- [ ] **Step 3: Add migration 4 to Rust**

In `crates/udb-core/src/store.rs`, append inside the `MIGRATIONS` array after the migration-3 entry closing at `:255`:

```rust
    // 4: the switches that decide whether a clipboard item may cross a session.
    //
    // One row per key, and every value is an enum-like string, never content. The
    // per-device key carries the device id, so revoking a device can delete exactly
    // its grant and leave the global switch alone. A test asserts no column in this
    // schema could hold clipboard text, in the same spirit as the pairing-audit rule.
    "CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
    );",
```

Add the DAO next to `delete_transfer` (`store.rs:769`):

```rust
    /// Write one preference. `INSERT OR REPLACE` is the whole point: a grant is a
    /// single current value, and the write must land before the UI shows it, so a
    /// crash cannot leave a screen claiming sync is on over a database that says off.
    pub fn set_setting(&self, key: &str, value: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO settings (key,value,updated_at) VALUES (?1,?2,?3)",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row(
            "SELECT value FROM settings WHERE key=?1",
            params![key],
            |r| r.get::<_, String>(0),
        ).ok())
    }

    /// Drop every key under a prefix — used when a device is revoked or forgotten,
    /// so a grant cannot outlive the trust it was given to.
    pub fn delete_settings_under(&self, prefix: &str) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM settings WHERE key LIKE ?1 || '%'",
            params![prefix],
        )?)
    }
```

- [ ] **Step 4: Run the Rust tests**

Run: `cargo test -p udb-core`
Expected: PASS. Also confirm `migration_reaches_version_three` (`core.rs:61-106`) still passes — it asserts an upgrade path, and a fourth entry must not break it. If it asserts `version == 3`, update that assertion to 4 and say so in the commit message.

- [ ] **Step 5: Add the Kotlin migration and DAO**

In `TrustStore.kt`, append to `TrustSql.MIGRATIONS` after the migration-3 list (`:233`), as one statement:

```kotlin
        // 4: the switches that decide whether a clipboard item may cross a session.
        listOf(
            "CREATE TABLE IF NOT EXISTS settings (" +
                "key TEXT PRIMARY KEY, " +
                "value TEXT NOT NULL, " +
                "updated_at INTEGER NOT NULL DEFAULT 0" +
                ")",
        ),
```

The Rust block above is **one** string containing one statement; the Kotlin entry is a list of statements. `MigrationParityTest` folds and filters, so keep it to exactly one `CREATE TABLE` statement — no trailing semicolon, matching the existing Kotlin style at `:204-233`.

Add the DAO methods to `TrustStore` following its existing statement style (`:844` `PRUNE_CHECKPOINTS` constants, `:560` `applyDurability`):

```kotlin
    /** One preference, replaced not appended. Written before the UI shows it. */
    fun setSetting(key: String, value: String, now: Long) {
        db.execSQL(
            "INSERT OR REPLACE INTO settings (key,value,updated_at) VALUES (?,?,?)",
            arrayOf(key, value, now),
        )
    }

    fun setting(key: String): String? =
        db.rawQuery("SELECT value FROM settings WHERE key=?", arrayOf(key)).use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }

    /** Every key under a prefix, dropped because the device it named is gone. */
    fun deleteSettingsUnder(prefix: String): Int {
        val before = changes()
        db.execSQL("DELETE FROM settings WHERE key LIKE ?", arrayOf("$prefix%"))
        return (changes() - before).toInt()
    }
```

Match the real database handle name and the `changes()` helper already in `TrustStore.kt` — read `:545-610` first. If there is no `changes()`, use `db.delete("settings", "key LIKE ?", arrayOf("$prefix%"))` instead, which returns the count directly and is simpler.

- [ ] **Step 6: Extend the parity test**

Append to `MigrationParityTest.kt`, copying the existing `rustMigrationThree()` shape at `:44-62` — including its marker-comment lookup, which is how the test finds the block:

```kotlin
    /** The Rust migration 4 block: from its marker comment to the array's close. */
    private fun rustMigrationFour(): List<String> {
        val start = rust.indexOf("// 4: the switches that decide")
        assertTrue("the Rust migration 4 marker is missing from store.rs", start >= 0)
        val end = rust.indexOf("];", start)
        val block = rust.substring(start, end).lines()
            .filterNot { it.trim().startsWith("//") }
            .joinToString("\n")
        return block.split(";")
            .map { normal(it.replace("\"", "")) }
            .filter { it.contains("create table") }
    }

    @Test
    fun bothStacksAreOnMigrationFourAndItIsTheSameStatement() {
        assertEquals("both stacks are on migration 4", 4, TrustSql.MIGRATIONS.size)
        assertEquals(
            "the Kotlin migration 4 must be the Rust one, statement for statement",
            rustMigrationFour(),
            TrustSql.MIGRATIONS[3].map { normal(it) },
        )
    }

    @Test
    fun theSettingsTableCannotHoldClipboardText() {
        val cols = TrustSql.MIGRATIONS[3].joinToString(" ").lowercase()
        for (banned in listOf("content", "payload", "text_body", "secret")) {
            assertFalse("a column named $banned could hold clipboard content", cols.contains(banned))
        }
        assertTrue("the table is keyed by name and value", cols.contains("key text primary key"))
    }
```

- [ ] **Step 7: Run the Kotlin suite**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest`
Expected: PASS, 272+ tests (was 270), 0 failures. Verify the parity test can fail: change the Kotlin `value TEXT NOT NULL` to `value TEXT` and re-run just that class — it must fail. Restore.

- [ ] **Step 8: Commit**

```bash
git add crates/udb-core apps/android/app/src/main/java/app/udb/android/TrustStore.kt apps/android/app/src/test/java/app/udb/android/MigrationParityTest.kt
git commit -m "M6: migration 4 gives the product its first preference store, and it cannot hold content"
```

---

### Task 3: The clipboard core in Rust — policy, Lamport, loop suppression, all against a fake

**Files:**
- Create: `crates/udb-net/src/clipboard.rs`
- Modify: `crates/udb-net/src/lib.rs`
- Create: `crates/udb-net/tests/clipboard.rs`
- Modify: `protocol/vectors/clipboard.json` (fill `"resolution"`)

**Interfaces:**
- Consumes: `ClipboardSetPayload` (Task 1).
- Produces:
  - `pub const CLIPBOARD_TEXT_MAX: u64 = 65_536;`
  - `pub trait ClipboardBridge: Send { fn read(&self) -> Option<String>; fn write(&self, text: &str, origin: &str); fn origin(&self) -> Option<String>; }`
  - `pub struct ClipboardState { … }` with `pub fn note_local_change(&mut self) -> Option<ClipboardSetPayload>`, `pub fn accept_remote(&mut self, from: &str, p: &ClipboardSetPayload) -> RemoteDecision`, `pub fn held(&self) -> Option<&HeldClip>`
  - `pub enum RemoteDecision { Applied { rev: u64 }, SkippedDuplicate, SkippedStale, SkippedSensitive, RefusedKind, RefusedTooLarge, RefusedEmpty }`
  - `pub fn clip_log_line(now_ms: u64, sid: &str, peer: &str, ev: &str, rev: u64, bytes: u64, sha: &str, reason: Option<&str>) -> String`

- [ ] **Step 1: Write the failing policy tests**

Create `crates/udb-net/tests/clipboard.rs`:

```rust
use udb_net::clipboard::{
    clip_log_line, ClipboardBridge, ClipboardState, RemoteDecision, CLIPBOARD_TEXT_MAX,
};
use udb_proto::messages::ClipboardSetPayload;

/// A clipboard we can drive from a test. `origin()` is what the real bridges
/// answer from a private format marker, and it is the whole loop defence, so it
/// has to be a first-class part of the interface rather than a detail of one OS.
struct Fake {
    content: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    origin: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    writes: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl ClipboardBridge for Fake {
    fn read(&self) -> Option<String> { self.content.lock().unwrap().clone() }
    fn write(&self, text: &str, origin: &str) {
        self.writes.lock().unwrap().push((text.to_string(), origin.to_string()));
        *self.content.lock().unwrap() = Some(text.to_string());
        *self.origin.lock().unwrap() = Some(origin.to_string());
    }
    fn origin(&self) -> Option<String> { self.origin.lock().unwrap().clone() }
}

fn fake() -> (Fake, std::sync::Arc<std::sync::Mutex<Option<String>>>) {
    let content = std::sync::Arc::new(std::sync::Mutex::new(None));
    (
        Fake {
            content: content.clone(),
            origin: std::sync::Arc::new(std::sync::Mutex::new(None)),
            writes: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        },
        content,
    )
}

fn clip(rev: u64, text: &str) -> ClipboardSetPayload {
    let bytes = text.as_bytes().len() as u64;
    ClipboardSetPayload {
        rev,
        kind: "text".into(),
        text: text.into(),
        sha256: sha256_hex_of(text.as_bytes()),
        bytes,
        sensitive: false,
    }
}

fn sha256_hex_of(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

/// T-01: an unknown kind is refused and nothing is applied. `"text"` is the only
/// kind M6 knows, and a peer that means something else must not corrupt a clipboard.
#[test]
fn an_unknown_kind_is_refused_and_changes_nothing() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge);
    let mut p = clip(1, "hello");
    p.kind = "image/png".into();
    assert_eq!(RemoteDecision::RefusedKind, st.accept_remote("peer", &p));
    assert_eq!(None, content.lock().unwrap().as_deref());
}

/// T-02: oversized text is refused before it is ever framed, so the 1 MiB control
/// frame limit stays a framing fact and never becomes a session-ending error.
#[test]
fn oversized_text_is_refused_and_never_sent() {
    let (bridge, content) = fake();
    *content.lock().unwrap() = Some("x".repeat(CLIPBOARD_TEXT_MAX as usize + 1));
    let mut st = ClipboardState::new("me", bridge);
    assert!(
        st.note_local_change().is_none(),
        "an oversized clipboard is not put on the wire"
    );
}

#[test]
fn oversized_incoming_text_is_refused_not_applied() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge);
    let big = "y".repeat(CLIPBOARD_TEXT_MAX as usize + 1);
    let p = clip(1, &big);
    assert_eq!(RemoteDecision::RefusedTooLarge, st.accept_remote("peer", &p));
    assert_eq!(None, content.lock().unwrap().as_deref());
}

/// T-03: an empty clipboard is not a command to clear the other device.
#[test]
fn an_empty_clipboard_is_never_sent_and_never_clears() {
    let (bridge, content) = fake();
    *content.lock().unwrap() = Some(String::new());
    let mut st = ClipboardState::new("me", bridge);
    assert!(st.note_local_change().is_none(), "empty is not a change worth sending");

    let (bridge2, content2) = fake();
    *content2.lock().unwrap() = Some("kept".into());
    let mut st2 = ClipboardState::new("me", bridge2);
    let p = clip(1, "");
    assert_eq!(RemoteDecision::RefusedEmpty, st2.accept_remote("peer", &p));
    assert_eq!("kept", content2.lock().unwrap().as_deref().unwrap());
}

/// T-06: Unicode, emoji and multiline survive as themselves. The transport is a
/// JSON string, so this is a regression fence, not a hope.
#[test]
fn unicode_emoji_and_multiline_survive_a_round_trip() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge);
    let text = "héllo 🌍\nsecond line\ttab";
    *content.lock().unwrap() = Some(text.into());
    let p = st.note_local_change().expect("a real change is sent");
    assert_eq!(text, p.text);
    assert_eq!(text.as_bytes().len() as u64, p.bytes, "bytes counts UTF-8, not chars");
    assert_eq!(sha256_hex_of(text.as_bytes()), p.sha256);

    let (bridge2, content2) = fake();
    let mut st2 = ClipboardState::new("me", bridge2);
    st2.accept_remote("peer", &p);
    assert_eq!(text, content2.lock().unwrap().as_deref().unwrap());
}

/// T-09: a disabled device applies nothing at all, and says so.
#[test]
fn a_disabled_grant_applies_nothing() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(false);
    assert_eq!(RemoteDecision::SkippedStale, st.accept_remote("peer", &clip(1, "hi")));
    assert_eq!(None, content.lock().unwrap().as_deref());
}

/// T-13: the log line is the only thing that outlives an item, and it carries a
/// digest and a count. Content reaching a log is the failure this feature cannot
/// afford, so it is asserted rather than trusted.
#[test]
fn the_log_line_never_contains_the_text() {
    let secret = "hunter2-my-card-pin";
    let line = clip_log_line(1, "sess-1", "peer-1", "applied", 3,
        secret.as_bytes() as *const _ as u64 % 1000, &sha256_hex_of(secret.as_bytes()), None);
    assert!(!line.contains(secret), "a log line must not carry clipboard text: {line}");
    assert!(line.starts_with("udb-clip ts=1 sid=sess-1 peer=peer-1 ev=applied"), "{line}");
    assert!(line.contains("rev=3") && line.contains("sha="), "{line}");
}
```

Fix the contrived `bytes` argument above while writing: pass `secret.as_bytes().len() as u64`. It is shown awkwardly only to keep the call on one line here.

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test -p udb-net --test clipboard`
Expected: FAIL — `unresolved module` / `could not find clipboard in udb_net`.

- [ ] **Step 3: Write the core**

Create `crates/udb-net/src/clipboard.rs`:

```rust
//! The clipboard sync rules, with no operating system in sight.
//!
//! Everything here is decided from a digest, a count and a counter. The text is
//! carried through the payload only so it can be handed to a bridge, and it is
//! never written to disk, never placed in an event, and never interpolated into a
//! log line — `clip_log_line` is the only formatter and it has no text parameter.

use crate::clipboard::RemoteDecision::*;
use sha2::{Digest, Sha256};
use udb_proto::messages::ClipboardSetPayload;

/// The largest clipboard text M6 will put on the wire.
///
/// Deliberately far below `MAX_CONTROL_FRAME` (1 MiB): an oversized clipboard must
/// be an application-level refusal the peer can read, not a framing error that
/// ends the session. `bytes` in the payload lets a receiver refuse before it has
/// measured anything it would rather not hold.
pub const CLIPBOARD_TEXT_MAX: u64 = 65_536;

/// The only kind M6 defines. A later media milestone adds kinds; it must not need
/// a schema change to do it.
pub const CLIPBOARD_KIND_TEXT: &str = "text";

/// What a device can do to its own clipboard. The two real implementations (a
/// Win32 listener, an Android `ClipboardManager`) live in Plan B; keeping this
/// small is what lets the whole rule set be tested without either.
pub trait ClipboardBridge: Send {
    /// The current text, or `None` when there is nothing readable.
    fn read(&self) -> Option<String>;
    /// Put `text` on the clipboard, marked as coming from `origin`.
    fn write(&self, text: &str, origin: &str);
    /// Whose write this is, as marked when it was written. `None` when the last
    /// change came from somewhere that does not mark.
    fn origin(&self) -> Option<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldClip {
    pub rev: u64,
    pub sha256: String,
    /// The device whose clipboard this is — ours, or the peer we received it from.
    pub owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteDecision {
    /// Written to the local clipboard.
    Applied { rev: u64 },
    /// Same envelope id seen before, or identical content already held.
    SkippedDuplicate,
    /// Not newer than what this device holds, under the resolution rule.
    SkippedStale,
    /// The sender marked it sensitive; it is neither shown nor placed.
    SkippedSensitive,
    RefusedKind,
    RefusedTooLarge,
    RefusedEmpty,
}

/// The sync state for one peer.
///
/// `lamport` is the shared maximum both devices have ever seen, which is what makes
/// a concurrent edit resolvable without trusting either clock. `last_sent_sha` is
/// the dedupe against unchanged content — the reason a clipboard that re-notifies
/// does not put the same text on the wire twice.
pub struct ClipboardState<B: ClipboardBridge> {
    bridge: B,
    me: String,
    peer: String,
    enabled: bool,
    lamport: u64,
    held: Option<HeldClip>,
    last_sent_sha: Option<String>,
    seen_ids: std::collections::VecDeque<String>,
}

impl<B: ClipboardBridge> ClipboardState<B> {
    pub fn new(me: &str, bridge: B) -> Self {
        Self {
            bridge,
            me: me.to_string(),
            peer: String::new(),
            enabled: false,
            lamport: 0,
            held: None,
            last_sent_sha: None,
            seen_ids: std::collections::VecDeque::new(),
        }
    }

    /// Which peer this instance talks to. Set once, at construction of the session.
    pub fn with_peer(mut self, peer: &str) -> Self {
        self.peer = peer.to_string();
        self
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn held(&self) -> Option<&HeldClip> {
        self.held.as_ref()
    }

    /// A local copy happened. Returns the item to send, or `None` when there is
    /// nothing worth sending — and every `None` here is a reason the wire stays quiet.
    pub fn note_local_change(&mut self) -> Option<ClipboardSetPayload> {
        if !self.enabled {
            return None;
        }
        // Defence one against a loop: a change carrying this device's own marker was
        // written by us when we applied the peer's item. It is not a new copy.
        if self.bridge.origin().as_deref() == Some(self.me.as_str()) {
            return None;
        }
        let text = self.bridge.read()?;
        let bytes = text.as_bytes().len() as u64;
        if bytes == 0 || bytes > CLIPBOARD_TEXT_MAX {
            return None;
        }
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        if self.last_sent_sha.as_deref() == Some(sha.as_str()) {
            return None;
        }
        self.lamport += 1;
        let rev = self.lamport;
        self.last_sent_sha = Some(sha.clone());
        self.held = Some(HeldClip { rev, sha, owner: self.me.clone() });
        Some(ClipboardSetPayload {
            rev,
            kind: CLIPBOARD_KIND_TEXT.to_string(),
            text,
            sha256: sha_of(&self.held),
            bytes,
            sensitive: false,
        })
    }

    /// A peer's item arrived. Decide, and if it wins, write it and adopt its clock.
    ///
    /// The rule is last-writer-wins on a Lamport counter with a device-id
    /// tie-break, evaluated identically on both devices. That guarantees both
    /// converge to one value and neither re-sends it. It does not guarantee the
    /// winner is the copy the user wanted, and this design does not claim that.
    pub fn accept_remote(&mut self, from: &str, p: &ClipboardSetPayload) -> RemoteDecision {
        if !self.enabled {
            return SkippedStale;
        }
        if p.kind != CLIPBOARD_KIND_TEXT {
            return RefusedKind;
        }
        if p.bytes == 0 {
            return RefusedEmpty;
        }
        if p.bytes > CLIPBOARD_TEXT_MAX || p.text.as_bytes().len() as u64 > CLIPBOARD_TEXT_MAX {
            return RefusedTooLarge;
        }
        if p.sensitive {
            return SkippedSensitive;
        }
        // The clock advances on what we have seen, not on what we are about to send:
        // a lost item still raises the floor, so a later send cannot look older
        // than something the peer already holds.
        self.lamport = self.lamport.max(p.rev);

        let wins = match self.held.as_ref() {
            None => true,
            Some(h) if p.rev > h.rev => true,
            Some(h) if p.rev == h.rev => from.as_str() < h.owner.as_str(),
            Some(_) => false,
        };
        if !wins {
            return SkippedStale;
        }
        let sha = hex::encode(Sha256::digest(p.text.as_bytes()));
        if self.held.as_ref().map(|h| h.sha == sha) == Some(true) {
            // Same bytes already held under a different claim: nothing to write, and
            // writing it would fire a local change we would then have to suppress.
            return SkippedDuplicate;
        }
        self.bridge.write(&p.text, from);
        self.held = Some(HeldClip { rev: p.rev, sha, owner: from.to_string() });
        self.last_sent_sha = None;
        Applied { rev: p.rev }
    }

    /// Remember an envelope id; report whether it was already seen. Bounded, so a
    /// long-lived session cannot grow a set without limit.
    pub fn note_envelope_id(&mut self, id: &str) -> bool {
        if self.seen_ids.iter().any(|s| s == id) {
            return true;
        }
        if self.seen_ids.len() == 32 {
            self.seen_ids.pop_front();
        }
        self.seen_ids.push_back(id.to_string());
        false
    }
}

fn sha_of(h: &Option<HeldClip>) -> String {
    h.as_ref().map(|c| c.sha256.clone()).unwrap_or_default()
}

/// The only log formatter for this feature. It takes a digest and a count and has
/// no parameter through which text could be passed, which is the point.
pub fn clip_log_line(
    now_ms: u64,
    sid: &str,
    peer: &str,
    ev: &str,
    rev: u64,
    bytes: u64,
    sha: &str,
    reason: Option<&str>,
) -> String {
    match reason {
        Some(r) => format!(
            "udb-clip ts={now_ms} sid={sid} peer={peer} ev={ev} rev={rev} bytes={bytes} sha={sha} reason={r}"
        ),
        None => format!(
            "udb-clip ts={now_ms} sid={sid} peer={peer} ev={ev} rev={rev} bytes={bytes} sha={sha}"
        ),
    }
}
```

**Two defects in the code above that the implementer must fix before it compiles cleanly** — they are here so they are noticed, not shipped: `note_local_change` builds `sha256: sha_of(&self.held)` after `held` was overwritten with the same digest, which is correct but obscure — replace it with the local `sha` variable and delete `sha_of`. And `use crate::clipboard::RemoteDecision::*;` plus a variant named `Applied { rev }` cannot be glob-imported into the same module that defines it — remove that `use` line.

Register the module in `crates/udb-net/src/lib.rs` beside the other `pub mod` lines, and re-export:

```rust
pub mod clipboard;
pub use clipboard::{
    clip_log_line, ClipboardBridge, ClipboardState, HeldClip, RemoteDecision, CLIPBOARD_KIND_TEXT,
    CLIPBOARD_TEXT_MAX,
};
```

`sha2` and `hex` are **already dependencies of `udb-net`** (`crates/udb-net/Cargo.toml`, both `workspace = true`), so no manifest change is needed. `crates/udb-net/tests/clipboard.rs` will need them as externs only if it does not reach them through the library — the test file above calls `sha256_hex_of` locally, which uses both, so add `use sha2::{Digest, Sha256}; use udb_net::sha256_hex;` as appropriate. Note `udb_net::sha256_hex` is already re-exported (it is imported by `tests/loopback.rs:8`), so prefer it over hand-rolling.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p udb-net --test clipboard`
Expected: PASS, all seven.

- [ ] **Step 5: Add the loop and conflict tests**

Append to `crates/udb-net/tests/clipboard.rs`:

```rust
/// L-01: applying the peer's item must not send it straight back. This is the
/// failure that would make two always-on devices echo one clipboard forever.
#[test]
fn applying_a_remote_item_does_not_send_it_back() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge).with_peer("peer");
    st.set_enabled(true);
    let p = clip(4, "from the peer");
    st.accept_remote("peer", &p);
    assert_eq!(Some("from the peer"), content.lock().unwrap().as_deref());
    assert!(
        st.note_local_change().is_none(),
        "the change we just made is marked as ours and must not go back out"
    );
}

/// L-02: the same text copied twice is one transmission.
#[test]
fn the_same_text_copied_twice_is_sent_once() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge).with_peer("peer");
    st.set_enabled(true);
    *content.lock().unwrap() = Some("twice".into());
    assert!(st.note_local_change().is_some());
    *content.lock().unwrap() = Some("twice".into());
    assert!(st.note_local_change().is_none(), "unchanged content does not cross");
}

/// L-03: both devices copy at the same instant. Each computes rev 1, each receives
/// rev 1, and the tie-break must resolve the *same way* on both — that is the whole
/// convergence claim.
#[test]
fn simultaneous_edits_converge_on_both_devices() {
    let (b1, c1) = fake();
    let (b2, c2) = fake();
    let mut a = ClipboardState::new("aaa", b1).with_peer("bbb");
    let mut b = ClipboardState::new("bbb", b2).with_peer("aaa");
    a.set_enabled(true);
    b.set_enabled(true);

    *c1.lock().unwrap() = Some("from a".into());
    *c2.lock().unwrap() = Some("from b".into());
    let pa = a.note_local_change().unwrap();
    let pb = b.note_local_change().unwrap();
    assert_eq!(pa.rev, pb.rev, "both start from the same shared maximum");

    let ra = a.accept_remote("bbb", &pb);
    let rb = b.accept_remote("aaa", &pa);
    // "aaa" < "bbb", so a's value wins on both screens.
    assert!(matches!(ra, RemoteDecision::SkippedStale), "{ra:?}");
    assert!(matches!(rb, RemoteDecision::Applied { .. }), "{rb:?}");
    assert_eq!("from a", c1.lock().unwrap().as_deref().unwrap());
    assert_eq!("from a", c2.lock().unwrap().as_deref().unwrap());
}

/// L-04: a replayed item from an epoch we have moved past changes nothing.
#[test]
fn a_replayed_item_is_inert() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge).with_peer("peer");
    st.set_enabled(true);
    st.accept_remote("peer", &clip(9, "current"));
    let before = content.lock().unwrap().clone();
    assert!(matches!(
        st.accept_remote("peer", &clip(3, "old")),
        RemoteDecision::SkippedStale
    ));
    assert_eq!(before, content.lock().unwrap().clone());
}

/// A lost item still raises the floor: the clock advances on what was seen, not on
/// what was applied, or a later send could look older than something the peer holds.
#[test]
fn a_stale_item_still_moves_the_clock() {
    let (bridge, content) = fake();
    let mut st = ClipboardState::new("me", bridge).with_peer("peer");
    st.set_enabled(true);
    *content.lock().unwrap() = Some("mine".into());
    let first = st.note_local_change().unwrap();
    st.accept_remote("peer", &clip(50, "theirs"));
    *content.lock().unwrap() = Some("mine again".into());
    st.last_sent_for_test();
    let next = st.note_local_change().expect("a genuinely new copy is sent");
    assert!(next.rev > 50, "rev {} must clear the highest rev ever seen", next.rev);
    assert!(first.rev < next.rev);
}
```

`st.last_sent_for_test()` does not exist — replace that line with a re-copy of a *different* string only, which is what the test already does; delete the call. It is shown to mark where an implementer might otherwise add a test-only mutator, which the design does not need.

- [ ] **Step 6: Run to verify the loop and conflict tests fail**

Run: `cargo test -p udb-net --test clipboard`
Expected: FAIL on `applying_a_remote_item_does_not_send_it_back` — `note_local_change` returns `Some` because `bridge.origin()` is `Some("me")` only if `write` recorded it. Confirm the fake records origin on write (it does), then confirm `ClipboardState::new` did not seed `held.owner` — fix by making the `origin()` check the first gate, which it already is. If the test still fails, print the returned payload and fix the ordering: the origin check must precede `read()`.

- [ ] **Step 7: Make them pass, then add the resolution vectors**

Replace the empty `"resolution"` array in `protocol/vectors/clipboard.json` with these five cases, one per rule, then add the test that walks them. `want` uses the snake-case decision names both languages must produce:

```json
"resolution": [
  { "name": "nothing-held-applies",   "me": "aaa", "enabled": true,
    "from": "bbb", "incoming": { "rev": 1, "text": "theirs" }, "want": "applied" },
  { "name": "newer-rev-wins",         "me": "aaa", "enabled": true,
    "held": { "owner": "aaa", "rev": 2, "text": "mine" },
    "from": "bbb", "incoming": { "rev": 5, "text": "theirs" }, "want": "applied" },
  { "name": "older-rev-is-stale",     "me": "aaa", "enabled": true,
    "held": { "owner": "aaa", "rev": 9, "text": "mine" },
    "from": "bbb", "incoming": { "rev": 3, "text": "theirs" }, "want": "skipped_stale" },
  { "name": "tie-goes-to-lower-id",   "me": "aaa", "enabled": true,
    "held": { "owner": "aaa", "rev": 1, "text": "mine" },
    "from": "bbb", "incoming": { "rev": 1, "text": "theirs" }, "want": "skipped_stale" },
  { "name": "tie-wins-for-lower-id",  "me": "bbb", "enabled": true,
    "held": { "owner": "bbb", "rev": 1, "text": "mine" },
    "from": "aaa", "incoming": { "rev": 1, "text": "theirs" }, "want": "applied" }
]
```

The middle two are the same incoming `rev 1` seen from opposite sides — that pair is the entire convergence claim, and it is why the vectors, not the unit tests, are the contract between the two implementations.

```rust
/// The rule is written twice, once per platform, exactly as the migrations are.
/// These vectors are what stop the two engines from disagreeing quietly.
#[test]
fn the_resolution_vectors_are_the_rule() {
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/vectors/clipboard.json",
        )).unwrap(),
    ).unwrap();
    for v in doc["resolution"].as_array().unwrap() {
        let (bridge, _) = fake();
        let mut st = ClipboardState::new(v["me"].as_str().unwrap(), bridge);
        st.set_enabled(v["enabled"].as_bool().unwrap());
        if let Some(h) = v.get("held") {
            st.accept_remote(h["owner"].as_str().unwrap(), &clip(
                h["rev"].as_u64().unwrap(), h["text"].as_str().unwrap()));
        }
        let got = st.accept_remote(
            v["from"].as_str().unwrap(),
            &clip(v["incoming"]["rev"].as_u64().unwrap(),
                  v["incoming"]["text"].as_str().unwrap()));
        assert_eq!(v["want"].as_str().unwrap(), decision_name(&got), "vector {}", v["name"].as_str().unwrap());
    }
}
```

with a small `decision_name` helper in the test file mapping each `RemoteDecision` to its snake-case string.

Run: `cargo test -p udb-net --test clipboard`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add crates/udb-net protocol/vectors/clipboard.json
git commit -m "M6: the clipboard rules, decided from a digest and a counter, with no OS in sight"
```

---

### Task 4: The seam — route clipboard before the transfer, and prove a transfer survives it

**Files:**
- Modify: `crates/udb-net/src/runtime.rs:140-169`
- Modify: `crates/udb-net/src/endpoint.rs` (`forward_reply` `:1706-1751`, `ReplySink` `:407-412`, new `send_clipboard`)
- Modify: `crates/udb-net/tests/endpoint.rs`

**Interfaces:**
- Consumes: `ClipboardSetPayload` (Task 1), `CLIPBOARD_TEXT_MAX` (Task 3).
- Produces: `RuntimeEvent::ClipboardReceived { device_id: String, rev: u64, sha256: String, bytes: u64, sensitive: bool }`; `Endpoint::send_clipboard(&self, device_id: &str, p: &ClipboardSetPayload) -> Result<()>`; `ReplySink.unrouted: u64`.

- [ ] **Step 1: Write the failing regression test — T-10**

Append to `crates/udb-net/tests/endpoint.rs`, following `an_incoming_android_file_is_offered_then_written_after_acceptance` at `:1564` exactly:

```rust
/// T-10 — the test this whole milestone exists to make possible.
///
/// `forward_reply` hands every control frame that is not a heartbeat to the
/// session's reply queue, and the transfer's own catch-all answers anything it does
/// not recognise with `Err(Denied("unexpected … in the middle of a transfer"))`
/// (transfer.rs:2862). Before M6 routed clipboard separately, a peer pushing a
/// clipboard item during a file transfer failed that transfer. A clipboard feature
/// that costs a shipped one is not a feature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clipboard_push_during_a_transfer_does_not_disturb_the_transfer() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-during", "phone-clip-out").await;
    let device_id = live_device(&desktop);
    let mut rec = Recorder::new(&desktop.ep.clone());

    let dir = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&payload);
    let stream_id = 9101u64;

    peer.send_envelope(&begin_frame_from(stream_id, "clip-during.bin", &payload, 64 * 1024, &sha))
        .await
        .expect("begin");
    let events = rec.wait_for(|e| has_offer(e, None)).await;
    let begin = offered_from(&events);

    let ep = desktop.ep.clone();
    let id = device_id.clone();
    let dest = dir.path().join("clip-during.bin");
    let receive = tokio::spawn(async move { desktop_receives(ep, id, begin, dest).await });

    let accepted = peer_stream_after_answer(&mut peer, stream_id, &payload, 64 * 1024, None, None).await;
    assert!(accepted, "the desktop must have accepted");

    // Mid-conversation, the peer pushes a clipboard item. It must be routed to the
    // application, not to the transfer that is holding the reply queue.
    let text = "copied while a file was moving";
    let clip = udb_proto::messages::ClipboardSetPayload {
        rev: 1,
        kind: "text".into(),
        text: text.into(),
        sha256: sha256_hex(text.as_bytes()),
        bytes: text.len() as u64,
        sensitive: false,
    };
    peer.send_envelope(&clipboard_set_frame(&clip)).await.expect("clipboard push");

    let got = rec.wait_for(|e| has_clipboard(e, 1)).await;
    let received = clipboard_from(&got);
    assert_eq!(received.rev, 1);
    assert_eq!(received.bytes, text.len() as u64);
    assert_eq!(received.sha256, sha256_hex(text.as_bytes()));

    let result = peer_read_result(&mut peer, stream_id).await;
    assert!(result.verified, "the clipboard push must not break the transfer: {result:?}");
    assert_eq!(result.actual_sha256, sha);
    let (received_file, high_water) = receive.await.unwrap();
    let file = received_file.expect("the transfer must still verify");
    assert_eq!(file.sha256, sha);
    assert_eq!(high_water, payload.len() as u64);
    assert_eq!(desktop.state_of(&device_id), Some(DeviceState::Connected));
}
```

Add the three helpers it needs, beside the existing `has_offer` / `offered_from`:

```rust
fn clipboard_set_frame(p: &udb_proto::messages::ClipboardSetPayload) -> Envelope {
    Envelope::new(
        MessageType::ClipboardSet,
        format!("clip-{}", p.rev),
        0,
        serde_json::to_value(p).unwrap(),
    )
}

fn has_clipboard(events: &[RuntimeEvent], rev: u64) -> bool {
    events.iter().any(|e| matches!(e, RuntimeEvent::ClipboardReceived { rev: r, .. } if *r == rev))
}

fn clipboard_from(events: &[RuntimeEvent]) -> (String, u64, String, u64, bool) {
    events
        .iter()
        .find_map(|e| match e {
            RuntimeEvent::ClipboardReceived { device_id, rev, sha256, bytes, sensitive } => {
                Some((device_id.clone(), *rev, sha256.clone(), *bytes, *sensitive))
            }
            _ => None,
        })
        .expect("a clipboard event")
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p udb-net --test endpoint a_clipboard_push_during_a_transfer`
Expected: FAIL — the event never arrives, so `rec.wait_for` times out; and if the transfer is still running when the frame lands, `result.verified` is false with `unexpected clipboard_set in the middle of a transfer`. Either way the failure names the defect.

- [ ] **Step 3: Add the event and route before the seam**

In `crates/udb-net/src/runtime.rs`, add to `RuntimeEvent` after `TransferCancelled` (`:169`):

```rust
    /// A peer's clipboard changed. The content is deliberately absent: the digest
    /// and the count are enough to show a row, decide a policy, and audit a
    /// decision, and the text never leaves the process that verified it.
    ClipboardReceived {
        device_id: String,
        rev: u64,
        sha256: String,
        bytes: u64,
        sensitive: bool,
    },
```

In `crates/udb-net/src/endpoint.rs`, inside `forward_reply`, add the arm **before** the `TransferCancel` check at `:1715`, mirroring how `TransferBegin` returns without queueing:

```rust
        if kind == MessageType::ClipboardSet {
            // Routed to the application and *not* queued as a reply. A clipboard
            // item is not part of any transfer conversation, and the transfer's
            // catch-all reads anything it did not ask for as a corrupt transfer —
            // which is how a clipboard push would fail a file moving in the other
            // direction. Same shape as TransferBegin above, for the same reason.
            self.publish_clipboard(device_id, &env);
            return;
        } else if kind == MessageType::TransferBegin {
```

and the publisher, next to `publish_offer` (`:1757`):

```rust
    /// Hand the peer's clipboard claim to the application. The digest in here is
    /// what the sender says it is; the text is not forwarded at all, so nothing
    /// this event touches can carry content into a log or a renderer.
    fn publish_clipboard(&self, device_id: &str, env: &Envelope) {
        let Ok(p) = serde_json::from_value::<ClipboardSetPayload>(env.payload.clone()) else {
            eprintln!(
                "udb-clip ts={} peer={device_id} ev=refused reason=malformed",
                Self::now_ms()
            );
            return;
        };
        if p.bytes > CLIPBOARD_TEXT_MAX {
            eprintln!(
                "udb-clip ts={} peer={device_id} ev=refused reason=too_large bytes={}",
                Self::now_ms(),
                p.bytes
            );
            return;
        }
        eprintln!(
            "udb-clip ts={} peer={device_id} ev=received rev={} bytes={} sha={}",
            Self::now_ms(),
            p.rev,
            p.bytes,
            p.sha256
        );
        self.emit(RuntimeEvent::ClipboardReceived {
            device_id: device_id.to_string(),
            rev: p.rev,
            sha256: p.sha256,
            bytes: p.bytes,
            sensitive: p.sensitive,
        });
    }
```

Import `ClipboardSetPayload` and `CLIPBOARD_TEXT_MAX` at the top of `endpoint.rs` alongside the existing `use` lines.

- [ ] **Step 4: Run T-10**

Run: `cargo test -p udb-net --test endpoint a_clipboard_push_during_a_transfer`
Expected: PASS.

- [ ] **Step 5: Write and add the send path, plus T-04 and T-05**

Append to `crates/udb-net/tests/endpoint.rs`:

```rust
/// T-04 — an item with nowhere to go is counted and said, never swallowed.
/// `forward_reply` used to end at `None => return`, which is exactly the silent
/// queue-of-one that made a paired device look like it was ignoring a transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrouted_clipboard_item_is_counted_not_silent() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-nosub", "phone-clip-nosub").await;
    let text = "nobody is listening";
    peer.send_envelope(&clipboard_set_frame(&udb_proto::messages::ClipboardSetPayload {
        rev: 7, kind: "text".into(), text: text.into(),
        sha256: sha256_hex(text.as_bytes()), bytes: text.len() as u64, sensitive: false,
    })).await.unwrap();
    // Give the serving task a beat to process it.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        1,
        desktop.ep.unrouted_clipboard(&live_device(&desktop)),
        "a dropped clipboard item must leave a trace behind"
    );
}

/// T-05 — sending to a peer that is not connected fails loudly, and does not queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sending_a_clipboard_to_an_absent_peer_is_refused() {
    let desktop = Node::started("desk-clip-absent", Platform::Windows, "127.0.0.1").await;
    let p = udb_proto::messages::ClipboardSetPayload {
        rev: 1, kind: "text".into(), text: "hi".into(),
        sha256: sha256_hex(b"hi"), bytes: 2, sensitive: false,
    };
    assert!(desktop.ep.send_clipboard("no-such-device", &p).is_err());
}
```

Implement in `endpoint.rs`. Add the counter to `ReplySink` (`:407`):

```rust
struct ReplySink {
    tx: mpsc::Sender<Inbound>,
    /// Frames refused because nothing was reading them. A dropped acceptance is
    /// not silently lost: the waiting sender times out and says so.
    dropped: u64,
    /// Clipboard items that arrived with no application subscriber. Counted
    /// because an uncounted drop here is indistinguishable, from the peer's side,
    /// from a device that chose to ignore them.
    unrouted_clip: u64,
}
```

and, since `publish_clipboard` cannot reach the sink when there is none, count at the call site: change `forward_reply`'s clipboard arm to look up the sink first, and add the public read plus the sender:

```rust
    /// How many clipboard items this session received with nobody listening.
    pub fn unrouted_clipboard(&self, device_id: &str) -> u64 {
        self.shared.lock().ok()
            .and_then(|s| s.replies.get(device_id).map(|r| r.unrouted_clip))
            .unwrap_or(0)
    }

    /// Put one clipboard item on the wire to an already-authenticated peer.
    ///
    /// Refused outright when the peer is not connected, when it never advertised
    /// `clipboard`, or when the text is over the bound — all before anything is
    /// queued, so a caller learns the item did not go rather than waiting for an
    /// echo that will never come. `try_send` and never `await`: this can be called
    /// from the task that reads the socket, and blocking there stalls heartbeats.
    pub fn send_clipboard(&self, device_id: &str, p: &ClipboardSetPayload) -> Result<()> {
        if p.bytes > CLIPBOARD_TEXT_MAX {
            return Err(NetError::Denied("clipboard text is over the sync bound".into()));
        }
        if !self.peer_advertises(device_id, "clipboard") {
            return Err(NetError::Denied("that device does not support clipboard sync".into()));
        }
        let tx = {
            let Ok(s) = self.shared.lock() else {
                return Err(NetError::State("endpoint lock poisoned".into()));
            };
            let a = s.senders.get(device_id).ok_or_else(|| {
                NetError::Denied("no live session to that device".into())
            })?;
            a.tx.clone()
        };
        let env = Envelope::new(
            MessageType::ClipboardSet,
            format!("clip-{}-{}", device_id, p.rev),
            Self::now_ms(),
            serde_json::to_value(p).map_err(NetError::Json)?,
        );
        tx.try_send(env)
            .map_err(|_| NetError::Denied("the clipboard queue is full".into()))
    }
```

`peer_advertises` reads the stored capability list — implement it from the same data `list_devices()` (`:1310`) already returns:

```rust
    /// Capability gating, which the protocol has never actually done. Discovery
    /// strings are presence, not trust (ADR-0008), so this reads what the peer
    /// said about itself *on its authenticated session*, never an advertisement.
    fn peer_advertises(&self, device_id: &str, capability: &str) -> bool {
        self.list_devices()
            .into_iter()
            .find(|d| d.device_id == device_id)
            .map(|d| d.capabilities.iter().any(|c| c == capability))
            .unwrap_or(false)
    }
```

`DeviceView.capabilities` is `Vec<String>` — confirmed at `runtime.rs:98`, so the closure above compiles as written. `list_devices()` (`endpoint.rs:1310`) is the same source the UI already partitions on.

- [ ] **Step 6: Run the endpoint suite**

Run: `cargo test -p udb-net --test endpoint`
Expected: PASS, including the 40-odd tests that were already there. If `a_live_session_survives_mixed_control_and_data_traffic` (`:913`) now behaves differently, that is a real finding — read it before changing anything.

- [ ] **Step 7: T-11 and T-07**

Append:

```rust
/// T-11 — `clipboard_get` has been declared since the protocol was written and is
/// still inert. Asserted, so a future pull request that means to use it has to
/// change this test on purpose rather than by accident.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clipboard_get_changes_nothing() {
    let (desktop, mut peer) = paired_raw_peer("desk-clip-get", "phone-clip-get").await;
    let mut rec = Recorder::new(&desktop.ep.clone());
    peer.send_envelope(&Envelope::new(MessageType::ClipboardGet, "g1", 0, serde_json::json!({})))
        .await.unwrap();
    assert!(
        !rec.wait_within(Duration::from_millis(400)).iter()
            .any(|e| matches!(e, RuntimeEvent::ClipboardReceived { .. })),
        "a pull request must not be answered with content nobody authorised"
    );
    assert_eq!(Some(DeviceState::Connected), desktop.state_of(&live_device(&desktop)));
}

/// T-07 — a peer that never advertised `clipboard` is not sent anything, and one
/// that did is.
///
/// `Node::new` hardcodes `capabilities: vec!["pairing"]` (`endpoint.rs:48`), so a
/// test that only checks the default node asserts `false == false` and proves
/// nothing. Both halves are needed, which is why the helper below exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_the_capability_is_not_sent_a_clipboard() {
    let (desktop, _peer) = paired_raw_peer("desk-clip-cap-off", "phone-clip-cap-off").await;
    let device_id = live_device(&desktop);
    let p = clip_payload("x");
    let err = desktop
        .ep
        .send_clipboard(&device_id, &p)
        .expect_err("the test peer advertises only `pairing`");
    assert!(
        err.to_string().contains("clipboard"),
        "the refusal must name the capability it wanted: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_advertised_clipboard_is_sent_one() {
    let desktop = Node::started_with(
        "desk-clip-cap-on",
        Platform::Windows,
        "127.0.0.1",
        &["pairing", "clipboard", "files"],
    )
    .await;
    let phone = Node::started_with(
        "phone-clip-cap-on",
        Platform::Android,
        "127.0.0.1",
        &["pairing", "clipboard", "files"],
    )
    .await;
    let offer = desktop.ep.start_pairing_offer(120).expect("offer");
    let d = desktop.ep.clone();
    let approver = tokio::spawn(async move { approve_when_pending(&d).await });
    let mut peer = raw_pair_and_keep_socket(&phone, &offer).await;
    approver.await.unwrap();
    let live = wait_until(
        || desktop.state_of(&phone.device_id) == Some(DeviceState::Connected),
        15,
    )
    .await;
    assert!(live, "the session must be live before a send");

    desktop
        .ep
        .send_clipboard(&phone.device_id, &clip_payload("sent to a capable peer"))
        .expect("a peer that advertised clipboard is sent one");

    // And it really arrived, as a clipboard_set and not as something else.
    let got = peer_next(&mut peer).await;
    assert_eq!(MessageType::ClipboardSet, got.kind);
    assert_eq!(
        "sent to a capable peer",
        got.payload["text"].as_str().expect("the payload carries the text")
    );
}

fn clip_payload(text: &str) -> udb_proto::messages::ClipboardSetPayload {
    udb_proto::messages::ClipboardSetPayload {
        rev: 1,
        kind: "text".into(),
        text: text.into(),
        sha256: sha256_hex(text.as_bytes()),
        bytes: text.len() as u64,
        sensitive: false,
    }
}
```

`Node::started_with` does not exist — add it beside `started` (`endpoint.rs:65`) as a copy that takes capability strings, and change `Node::new` (`:40`) to accept them so `started` delegates with `&["pairing"]` and every existing test keeps its current behaviour. The signature:

```rust
impl Node {
    fn new_with(name: &str, platform: Platform, host: &str, caps: &[&str]) -> Node {
        // …the body of the existing `new`, with
        //    capabilities: caps.iter().map(|c| c.to_string()).collect(),
        // in place of the hardcoded `vec!["pairing".into()]`.
    }

    fn new(name: &str, platform: Platform, host: &str) -> Node {
        Self::new_with(name, platform, host, &["pairing"])
    }
}
```

and thread it through `started_with` on the `impl Node` block that already provides `started` (`:65`), which is `async` because it calls `Endpoint::start`.

`peer_next` already exists at `endpoint.rs:1347`. Note this test asserts the **text is present in the frame** — that is correct and is not a privacy violation: the payload must carry it to be useful, and the rule is that it never reaches a log line, an event, or the disk.

`Recorder::wait_within` used by T-11 does not exist — add it next to `wait_for` (`:546`), draining with a timeout and returning everything it saw:

```rust
impl Recorder {
    /// Drain whatever arrives within `limit`, without failing when nothing does.
    /// `wait_for` panics on a timeout, which is right for an event that must come
    /// and wrong for one that must not.
    async fn wait_within(&mut self, limit: Duration) -> Vec<RuntimeEvent> {
        let mut seen = vec![];
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return seen;
            }
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(ev)) => seen.push(ev),
                _ => return seen,
            }
        }
    }
}
```

Check the field name of the receiver inside `Recorder` (`:527-533` builds it from `ep.subscribe()`) and match it.

- [ ] **Step 8: Match the capability lists**

`apps/desktop/src-tauri/src/lib.rs:1449` currently sends `vec!["pairing".into(), "files".into()]` while Android sends `listOf("pairing","clipboard","files")` (`UdbRuntime.kt:283`). Add `"clipboard"`:

```rust
            vec!["pairing".into(), "clipboard".into(), "files".into()],
```

Run: `cargo test -p udb-net --test endpoint && cargo test -p udb-core && cargo test -p udb-proto`
Expected: PASS everywhere.

- [ ] **Step 9: Commit**

```bash
git add crates/udb-net apps/desktop/src-tauri/src/lib.rs
git commit -m "M6: clipboard is routed before the transfer seam, and a transfer proves it still works"
```

---

### Task 5: The Kotlin mirror of the rules, reading the same vectors

**Files:**
- Create: `apps/android/app/src/main/java/app/udb/android/ClipboardBridge.kt`
- Create: `apps/android/app/src/main/java/app/udb/android/ClipboardState.kt`
- Create: `apps/android/app/src/test/java/app/udb/android/ClipboardStateTest.kt`

**Interfaces:**
- Consumes: `protocol/vectors/clipboard.json` (Tasks 1 and 3), `Protocol.clipboardSet` (Task 1).
- Produces: `interface ClipboardBridge { fun read(): String?; fun write(text: String, origin: String); fun origin(): String? }`, `class ClipboardState(val me: String, val bridge: ClipboardBridge)` with `fun setEnabled(on: Boolean)`, `fun withPeer(peer: String): ClipboardState`, `fun noteLocalChange(): ClipboardSpec?`, `fun acceptRemote(from: String, p: ClipboardSpec): RemoteDecision`, `enum class RemoteDecision { APPLIED, SKIPPED_DUPLICATE, SKIPPED_STALE, SKIPPED_SENSITIVE, REFUSED_KIND, REFUSED_TOO_LARGE, REFUSED_EMPTY }`, `data class ClipboardSpec(val rev: Long, val kind: String, val text: String, val sha256: String, val bytes: Long, val sensitive: Boolean)`.

- [ ] **Step 1: Write the failing Kotlin tests**

Create `ClipboardStateTest.kt`, mirroring the Rust cases by name so a reviewer can diff the two suites:

```kotlin
class ClipboardStateTest {

    private class FakeBridge : ClipboardBridge {
        var content: String? = null
        var marked: String? = null
        val writes = mutableListOf<Pair<String, String>>()
        override fun read(): String? = content
        override fun write(text: String, origin: String) {
            writes += text to origin
            content = text
            marked = origin
        }
        override fun origin(): String? = marked
    }

    private fun state(me: String) = ClipboardState(me, FakeBridge()).also { it.setEnabled(true) }

    /** L-01 — the failure that would echo one clipboard between two devices forever. */
    @Test
    fun applyingARemoteItemDoesNotSendItBack() {
        val s = state("me")
        s.acceptRemote("peer", clip(4, "from the peer"))
        assertNull(s.noteLocalChange(), "the change we just made is marked as ours")
    }

    /** L-02 */
    @Test
    fun theSameTextCopiedTwiceIsSentOnce() {
        val s = state("me")
        val b = s.bridge as FakeBridge
        b.content = "twice"
        assertNotNull(s.noteLocalChange())
        b.content = "twice"
        assertNull(s.noteLocalChange())
    }

    /** L-03 — the tie-break must resolve the same way on both devices. */
    @Test
    fun simultaneousEditsConvergeOnBothDevices() {
        val a = state("aaa"); val b = state("bbb")
        val ba = a.bridge as FakeBridge; val bb = b.bridge as FakeBridge
        ba.content = "from a"; bb.content = "from b"
        val pa = a.noteLocalChange()!!; val pb = b.noteLocalChange()!!
        assertEquals(pa.rev, pb.rev)
        assertEquals(RemoteDecision.SKIPPED_STALE, a.acceptRemote("bbb", pb))
        assertEquals(RemoteDecision.APPLIED, b.acceptRemote("aaa", pa))
        assertEquals("from a", ba.content)
        assertEquals("from a", bb.content)
    }

    /** L-04 */
    @Test
    fun aReplayedItemIsInert() {
        val s = state("me"); val b = s.bridge as FakeBridge
        s.acceptRemote("peer", clip(9, "current"))
        val before = b.content
        assertEquals(RemoteDecision.SKIPPED_STALE, s.acceptRemote("peer", clip(3, "old")))
        assertEquals(before, b.content)
    }

    @Test
    fun oversizedTextIsNeverSent() {
        val s = state("me"); val b = s.bridge as FakeBridge
        b.content = "x".repeat(ClipboardState.MAX_TEXT_BYTES + 1)
        assertNull(s.noteLocalChange())
    }

    @Test
    fun anEmptyClipboardNeitherSendsNorClears() {
        val s = state("me"); val b = s.bridge as FakeBridge
        b.content = ""
        assertNull(s.noteLocalChange())

        val s2 = state("me"); val b2 = s2.bridge as FakeBridge
        b2.content = "kept"
        assertEquals(RemoteDecision.REFUSED_EMPTY, s2.acceptRemote("peer", clip(1, "")))
        assertEquals("kept", b2.content)
    }

    @Test
    fun anUnknownKindIsRefusedAndChangesNothing() {
        val s = state("me"); val b = s.bridge as FakeBridge
        val p = clip(1, "hi").copy(kind = "image/png")
        assertEquals(RemoteDecision.REFUSED_KIND, s.acceptRemote("peer", p))
        assertNull(b.content)
    }

    @Test
    fun aSensitiveItemIsNeitherShownNorPlaced() {
        val s = state("me"); val b = s.bridge as FakeBridge
        assertEquals(RemoteDecision.SKIPPED_SENSITIVE, s.acceptRemote("peer", clip(2, "pin").copy(sensitive = true)))
        assertNull(b.content)
    }

    @Test
    fun unicodeEmojiAndMultilineSurvive() {
        val s = state("me"); val b = s.bridge as FakeBridge
        val text = "héllo 🌍\nsecond line\ttab"
        b.content = text
        val p = s.noteLocalChange()!!
        assertEquals(text, p.text)
        assertEquals(text.toByteArray(Charsets.UTF_8).size.toLong(), p.bytes)
        val s2 = state("me")
        s2.acceptRemote("peer", p)
        assertEquals(text, (s2.bridge as FakeBridge).content)
    }

    /** The vectors are the rule, and both languages must read the same ones. */
    @Test
    fun theResolutionVectorsAreTheRule() {
        val text = object {}.javaClass.getResourceAsStream("/vectors/clipboard.json")!!
            .readBytes().toString(Charsets.UTF_8)
        for (v in Json.parse(text)["resolution"]!!.items) {
            val s = ClipboardState(v["me"]!!.string!!, FakeBridge()).also {
                it.setEnabled(v["enabled"]!!.bool!!)
            }
            v["held"]?.let { h ->
                s.acceptRemote(h["owner"]!!.string!!, clip(h["rev"]!!.number!!.toLong(), h["text"]!!.string!!))
            }
            val got = s.acceptRemote(
                v["from"]!!.string!!,
                clip(v["incoming"]!!.["rev"]!!.number!!.toLong(), v["incoming"]!!["text"]!!.string!!),
            )
            assertEquals("vector " + v["name"]!!.string, v["want"]!!.string, got.wireName())
        }
    }

    private fun clip(rev: Long, text: String) = ClipboardSpec(
        rev = rev,
        kind = "text",
        text = text,
        sha256 = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8))),
        bytes = text.toByteArray(Charsets.UTF_8).size.toLong(),
        sensitive = false,
    )
}
```

Fix the `v["incoming"]!!.["rev"]` typo to `v["incoming"]!!["rev"]` when writing the file. Confirm the real JSON accessor names in `ProtocolTest.kt` before relying on `Json.parse(...)["k"]` — the existing tests already read `/vectors/framing.json`, so copy their accessor style.

- [ ] **Step 2: Run to verify they fail**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest --tests "app.udb.android.ClipboardStateTest"`
Expected: FAIL — unresolved references to `ClipboardState` / `ClipboardBridge`.

- [ ] **Step 3: Write the Kotlin core**

`ClipboardBridge.kt`:

```kotlin
/**
 * What a device can do to its own clipboard.
 *
 * The real implementation lives in Plan B and is the only place `ClipboardManager`
 * is touched, for two reasons: the JVM test suite has no Android framework (the
 * same reason `SessionLog.sink` is swapped in DemuxTest), and the whole rule set
 * must be testable without a device in the loop.
 */
interface ClipboardBridge {
    /** The current text, or null when there is nothing readable. */
    fun read(): String?

    /** Put [text] on the clipboard, marked as coming from [origin]. */
    fun write(text: String, origin: String)

    /** Whose write the current content is, as marked when it was written. */
    fun origin(): String?
}
```

`ClipboardState.kt`:

```kotlin
/** The kind this feature knows. Anything else is refused, so a later media
 * milestone does not need a schema change. */
data class ClipboardSpec(
    val rev: Long,
    val kind: String,
    val text: String,
    val sha256: String,
    val bytes: Long,
    val sensitive: Boolean,
)

enum class RemoteDecision {
    APPLIED, SKIPPED_DUPLICATE, SKIPPED_STALE, SKIPPED_SENSITIVE,
    REFUSED_KIND, REFUSED_TOO_LARGE, REFUSED_EMPTY,
    ;

    /** The snake-case name the shared vectors use, so both languages compare strings. */
    fun wireName(): String = name.lowercase()
}

/**
 * The sync rules for one peer, mirrored statement for statement from
 * `crates/udb-net/src/clipboard.rs`. `protocol/vectors/clipboard.json` is the
 * authority that the two mirrors agree; a test on each side reads the same file.
 */
class ClipboardState(private val me: String, private val bridge: ClipboardBridge) {

    private var peer: String = ""
    private var enabled: Boolean = false
    private var lamport: Long = 0
    private var held: Held? = null
    private var lastSentSha: String? = null
    private val seenIds = ArrayDeque<String>()

    private data class Held(val rev: Long, val sha: String, val owner: String)

    fun withPeer(peer: String): ClipboardState {
        this.peer = peer
        return this
    }

    fun setEnabled(on: Boolean) { enabled = on }

    fun heldRev(): Long? = held?.rev

    /** A local copy happened. Null means there is nothing worth sending. */
    fun noteLocalChange(): ClipboardSpec? {
        if (!enabled) return null
        // Defence one against a loop: content carrying our own marker was written by
        // us when we applied the peer's item.
        if (bridge.origin() == me) return null
        val text = bridge.read() ?: return null
        val bytes = text.toByteArray(Charsets.UTF_8).size.toLong()
        if (bytes == 0L || bytes > MAX_TEXT_BYTES) return null
        val sha = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8)))
        if (sha == lastSentSha) return null
        lamport += 1
        val rev = lamport
        lastSentSha = sha
        held = Held(rev, sha, me)
        return ClipboardSpec(rev, KIND_TEXT, text, sha, bytes, sensitive = false)
    }

    fun acceptRemote(from: String, p: ClipboardSpec): RemoteDecision {
        if (!enabled) return RemoteDecision.SKIPPED_STALE
        if (p.kind != KIND_TEXT) return RemoteDecision.REFUSED_KIND
        if (p.bytes == 0L) return RemoteDecision.REFUSED_EMPTY
        if (p.bytes > MAX_TEXT_BYTES ||
            p.text.toByteArray(Charsets.UTF_8).size.toLong() > MAX_TEXT_BYTES
        ) return RemoteDecision.REFUSED_TOO_LARGE
        if (p.sensitive) return RemoteDecision.SKIPPED_SENSITIVE
        // The clock advances on what was seen, not on what was applied: a lost item
        // still raises the floor, so a later send cannot look older than it is.
        lamport = maxOf(lamport, p.rev)

        val current = held
        val wins = current == null ||
            p.rev > current.rev ||
            (p.rev == current.rev && from < current.owner)
        if (!wins) return RemoteDecision.SKIPPED_STALE

        val sha = Protocol.hex(Protocol.sha256(p.text.toByteArray(Charsets.UTF_8)))
        if (current?.sha == sha) return RemoteDecision.SKIPPED_DUPLICATE
        bridge.write(p.text, from)
        held = Held(p.rev, sha, from)
        lastSentSha = null
        return RemoteDecision.APPLIED
    }

    /** Bounded, so a long-lived session cannot grow a set without limit. */
    fun noteEnvelopeId(id: String): Boolean {
        if (id in seenIds) return true
        if (seenIds.size == 32) seenIds.removeFirst()
        seenIds.addLast(id)
        return false
    }

    companion object {
        /** Mirrors Rust's `CLIPBOARD_TEXT_MAX`. Far below the 1 MiB control frame. */
        const val MAX_TEXT_BYTES: Long = 65_536L
        const val KIND_TEXT: String = "text"
    }
}
```

- [ ] **Step 4: Run the Kotlin tests**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest --tests "app.udb.android.ClipboardStateTest"`
Expected: PASS. Then run the whole suite: `./gradlew --offline testDebugUnitTest` — expect 284+ tests, 0 failures.

- [ ] **Step 5: Verify the two mirrors really agree**

Add one deliberate disagreement and confirm both suites fail: in `ClipboardState.kt`, change `from < current.owner` to `from > current.owner` and run `ClipboardStateTest` — `simultaneousEditsConvergeOnBothDevices` must fail. Revert. Then change the Rust `endpoint.rs`… no, the Rust equivalent in `clipboard.rs`: same flip, run `cargo test -p udb-net --test clipboard`, expect failure, revert. Record in the commit that both were checked.

- [ ] **Step 6: Commit**

```bash
git add apps/android/app/src
git commit -m "M6: the clipboard rules mirrored in Kotlin, pinned to the same vectors as Rust"
```

---

### Task 6: The Android seam — a queue that always arrives with its consumer

**Files:**
- Modify: `apps/android/app/src/main/java/app/udb/android/SessionRuntime.kt` (`readLoop` `:797-842`, queues `:623-694`)
- Modify: `apps/android/app/src/main/java/app/udb/android/UdbRuntime.kt` (`startSessionTasks` `:854-860`)
- Create/modify: `apps/android/app/src/test/java/app/udb/android/ClipboardSeamTest.kt`

**Interfaces:**
- Consumes: `Protocol.clipboardSet` and `ClipboardSpec` (Task 5).
- Produces: `SessionConnection.takeClipboardItem(timeoutMs: Long): Protocol.Envelope?`, `SessionConnection.clipboardQueue: ArrayBlockingQueue<Protocol.Envelope>`, `UdbRuntime.clipboardPump(connection)`, `SessionConnection.clipboardDropped: Long`.

- [ ] **Step 1: Write the failing test**

Create `ClipboardSeamTest.kt`. Because `readLoop` needs a socket, test the queue and the drop counter directly, the way `DemuxTest` tests the reader's queueing behaviour without a network — read `DemuxTest.kt` first and copy its construction of a `SessionConnection` over a `QueuePipe`:

```kotlin
class ClipboardSeamTest {

    /**
     * The rule this test exists to keep: a queue is never added without its
     * consumer. `41ecddb` shipped a reader that offered transfer begins into a
     * queue of one with no pump behind it, and from both screens that looks exactly
     * like a device that had been told to ignore the transfer.
     */
    @Test
    fun aClipboardItemIsHandedToTheConsumerThatReadsIt() {
        val (connection, pipe) = testConnection()
        pipe.deliver(Protocol.clipboardSet("c1", 0, 1, "hello", sha("hello"), false))
        connection.routeInboundOnce()
        val got = connection.takeClipboardItem(500)
        assertNotNull("the reader must hand the item to a consumer, not swallow it", got)
        assertEquals(Protocol.TYPE_CLIPBOARD_SET, got!!.normalizedType())
        assertEquals(0L, connection.clipboardDropped)
    }

    /** A full queue is counted and said, never silently dropped. */
    @Test
    fun anOverflowedClipboardQueueIsCounted() {
        val (connection, pipe) = testConnection()
        repeat(ClipboardQueueCapacity + 4) { i ->
            pipe.deliver(Protocol.clipboardSet("c$i", 0, i.toLong(), "t", sha("t"), false))
            connection.routeInboundOnce()
        }
        assertTrue(
            "dropping a clipboard item without a counter is the silent-swallow defect again",
            connection.clipboardDropped >= 1L,
        )
    }

    /** `clipboard_get` is declared and still means nothing. */
    @Test
    fun aClipboardGetQueuesNothing() {
        val (connection, pipe) = testConnection()
        pipe.deliver(Envelope(1, Protocol.TYPE_CLIPBOARD_GET, "g1", 0, Json.emptyObj()))
        connection.routeInboundOnce()
        assertNull(connection.takeClipboardItem(50))
    }
}
```

`testConnection()`, `pipe.deliver(...)`, `connection.routeInboundOnce()` and `Json.emptyObj()` must be built to match what `DemuxTest.kt` and `QueuePipe` actually expose — read those two files first and reuse their helpers rather than inventing equivalents. If `SessionConnection` cannot be driven without a real socket, drop `routeInboundOnce` and test the queue plus counter through the same seam `DemuxTest` uses.

- [ ] **Step 2: Run to verify it fails**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest --tests "app.udb.android.ClipboardSeamTest"`
Expected: FAIL — unresolved `takeClipboardItem` / `clipboardDropped`.

- [ ] **Step 3: Add the queue, the arm and the counter**

In `SessionRuntime.kt`, next to `transferOffers` (`:636`):

```kotlin
    /**
     * Clipboard items waiting for the application. Bounded, and deliberately not a
     * queue of one: two copies in quick succession are two items, and the second is
     * the one the user can still act on. Overflow is counted and logged, never
     * silent — see [clipboardDropped].
     */
    val clipboardQueue = ArrayBlockingQueue<Protocol.Envelope>(CLIPBOARD_QUEUE_CAPACITY)
    var clipboardDropped: Long = 0L
        private set
```

with `private const val CLIPBOARD_QUEUE_CAPACITY = 8` beside the other queue constants, and:

```kotlin
    /** The consumer's side of [clipboardQueue]. Blocks up to [timeoutMs]. */
    fun takeClipboardItem(timeoutMs: Long): Protocol.Envelope? =
        clipboardQueue.poll(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
```

In `readLoop`'s `when (kind)`, add an arm **before** `else -> Unit` (`:841`):

```kotlin
                Protocol.TYPE_CLIPBOARD_SET -> {
                    // Handed to the application and nothing else. It is not part of any
                    // transfer conversation, and the Rust peer's transfer reader treats
                    // anything unrecognised mid-file as a corrupt transfer — the same
                    // rule keeps this side's receiver alive.
                    trace.emit("clipboard_set")
                    if (!clipboardQueue.offer(envelope)) {
                        clipboardDropped += 1
                        trace.emit("clipboard_dropped")
                        SessionLog.line(
                            "udb-clip ts=${System.currentTimeMillis()} sid=$sessionId " +
                                "peer=$deviceId ev=dropped reason=queue_full count=$clipboardDropped",
                        )
                    }
                }
```

Note the log line carries **no** text field, and `SessionTrace`'s own rule (`SessionRuntime.kt:518`: "ids, frame names, counters, wall-clock ms") is respected without amendment.

- [ ] **Step 4: Start the consumer in the same commit**

In `UdbRuntime.kt`, `startSessionTasks` (`:854-860`):

```rust
    private fun startSessionTasks(connection: SessionConnection) {
        tasks.start("readLoop") { connection.readLoop() }
        tasks.start("heartbeatLoop") {
            connection.heartbeatLoop { live[connection.deviceId] !== connection }
        }
        tasks.start("transferPump") { transferPump(connection) }
        tasks.start("clipboardPump") { clipboardPump(connection) }
    }
```

and the pump, immediately after `transferPump` (`:867-872`):

```kotlin
    /**
     * The per-session consumer of `clipboard_set`. It exists in the same commit as
     * the queue it reads, because a reader with no consumer is the exact defect
     * `41ecddb` fixed for transfer offers: nothing is dropped, nothing is logged,
     * and the peer waits for an answer this device will never send.
     */
    private fun clipboardPump(connection: SessionConnection) {
        while (connection.state == DeviceState.CONNECTED) {
            val envelope = connection.takeClipboardItem(500) ?: continue
            handleClipboardItem(connection, envelope)
        }
    }

    private fun handleClipboardItem(connection: SessionConnection, envelope: Protocol.Envelope) {
        val p = Protocol.clipboardSpecFrom(envelope)
        if (p == null) {
            SessionLog.line(
                "udb-clip ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                    "peer=${connection.deviceId} ev=refused reason=malformed",
            )
            return
        }
        val decision = clipboardState(connection.deviceId).acceptRemote(connection.deviceId, p)
        SessionLog.line(
            "udb-clip ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                "peer=${connection.deviceId} ev=${decision.wireName()} rev=${p.rev} " +
                "bytes=${p.bytes} sha=${p.sha256}",
        )
        publish()
    }
```

`clipboardState(deviceId)` and `Protocol.clipboardSpecFrom(envelope)` do not exist yet — add them: a `ConcurrentHashMap<String, ClipboardState>` beside `parkedSends` (`:1968`, same process-scoped companion, same documented reason), and a parser next to `clipboardSet` in `Protocol.kt` that returns `ClipboardSpec?` and yields `null` for a malformed payload. Wire the local-change side in this task only to the point of compiling: the listener that calls `noteLocalChange()` is Plan B, because it needs focus handling.

- [ ] **Step 5: Run the tests**

Run: `cd apps/android && ./gradlew --offline testDebugUnitTest`
Expected: PASS, 0 failures. Confirm `NamedTasksTest` still passes — `clipboardPump` is now a fourth named task and that suite counts them.

- [ ] **Step 6: Commit**

```bash
git add apps/android/app/src
git commit -m "M6: Android routes clipboard, and the queue arrives with its consumer"
```

---

### Task 7: Gates, documentation, and the boundary where Plan B begins

**Files:**
- Modify: `PROTOCOL.md`
- Modify: `docs/superpowers/specs/2026-11-07-m6-universal-clipboard-design.md` (an "as built" section)
- Modify: `diary.md`

- [ ] **Step 1: Run every gate and record the real numbers**

```bash
cargo test --workspace
cargo clippy --workspace --all-targets 2>&1 | grep -c "^warning"
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cd apps/android && ./gradlew --offline testDebugUnitTest && ./gradlew --offline assembleDebug
```

Record each count. Compare the clippy tally against the `35d8b84` baseline and require **no new warnings**; the workspace is not fmt-clean (200+ pre-existing diffs), so do not run `cargo fmt` over it. `lintDebug` is expected to fail on its four pre-existing errors — report that as not-passed, never as passed.

- [ ] **Step 2: Document the message in the protocol spec**

Add a `### clipboard_set` section to `PROTOCOL.md` after the transfer messages, stating: direction is either way; payload keys and their sorted wire order; the 65,536-byte bound and that exceeding it is an application refusal, not a framing error; that `clipboard_get` is declared and unimplemented; and that `rev` is a Lamport counter with a device-id tie-break, whose guarantee is convergence and nothing more.

- [ ] **Step 3: Append the as-built section to the spec**

Add to `docs/superpowers/specs/2026-11-07-m6-universal-clipboard-design.md` a section `## 20. As built in Plan A, and what was actually measured`, recording: the test counts from Step 1, the two capability lists now matching, the fact that `forward_reply` had no counted drop before this milestone, and — plainly — that **no clipboard API has been called on either platform**, so no user-visible feature ships yet and P0 remains unanswered.

- [ ] **Step 4: Diary entry**

Follow the house format used by the M5 entries: `## Date: 2026-11-07 — M6 Plan A: …` with `### What ran`, `### The decision this increment implements`, `### What was found in the audit`, `### Gates`, `### What is NOT proven, stated plainly`. The last section must say that nothing about clipboard behaviour has been observed on hardware.

- [ ] **Step 5: Commit**

```bash
git add PROTOCOL.md docs diary.md
git commit -m "M6 Plan A: the clipboard seam exists, is tested, and has not touched a clipboard yet"
```

---

## Self-review record

**Spec coverage.** §4 protocol → Task 1. §10 settings half of Decision D → Task 2. §7 conflict/loop/dedupe → Tasks 3 and 5. §1.3/§1.4 routing hazard and §14 R-1, R-5 → Task 4 (T-10) and Task 6. §16 automated tests T-01…T-13 and L-01…L-04 → Tasks 3, 4, 5. §12 capability gating → Task 4 Step 8. **Deliberately not covered here:** §5.1, §5.2, §6, §8, §9's listener, §12 UI, §17 P1–P15 — all of §8/§9's real clipboard code and every screen belong to Plan B, which cannot be written until probe P0 answers the background-write question. That is a scope boundary, not an omission.

**Placeholders.** Three snippets above are flagged in-line as containing deliberate defects or typos an implementer must fix before compiling (`sha_of`, the glob `use`, the `v["incoming"]!!.["rev"]` accessor, the stray `last_sent_for_test()` call, the contrived `bytes` argument). They are marked as such at the point of use rather than silently corrected, so no step asks anyone to ship code the plan knows is wrong. The `clipboard.json` vector digests must be computed, not typed from this document.

**Type consistency.** `ClipboardSetPayload { rev, kind, text, sha256, bytes, sensitive }` is used identically in Tasks 1, 3, 4 and 5. `RemoteDecision` variants are named in Rust (`Applied { rev }`, `SkippedDuplicate`, …) and in Kotlin (`APPLIED`, `SKIPPED_DUPLICATE`, …) and both serialize through the same snake-case strings the vectors use — `wireName()` in Kotlin, `decision_name()` in the Rust test. `CLIPBOARD_TEXT_MAX` (Rust) and `ClipboardState.MAX_TEXT_BYTES` (Kotlin) are the same `65_536`; the naming difference is deliberate because the vectors, not the identifiers, are the contract. `send_clipboard` appears with one signature in Tasks 4 and 5's gate check. `peer_advertises` is private to `Endpoint`; nothing outside it consumes it.

**Self-review found and fixed, recorded because a plan that hides its own corrections is worse than one that has them.** Four claims I had hedged were checked against source and are now stated as facts: `Store` has no `version()` or `schema_sql()` (only `durability()` at `store.rs:312`), so Task 2 adds both with code; `DeviceView.capabilities` is `Vec<String>` (`runtime.rs:98`); `sha2` and `hex` are already `udb-net` dependencies; `Recorder::wait_within` does not exist and is now specified.

And one of my own tests was wrong. T-07 as first written asserted `advertises == sent`, but `Node::new` hardcodes `capabilities: vec!["pairing"]` (`endpoint.rs:48`), so both sides were `false` and the test passed while proving nothing about the gate it claims to cover. It is now two tests — a named refusal against a peer without the capability, and a real delivered frame against one that advertises it — which required adding `Node::new_with` and threading capabilities through the existing helper rather than leaving the default node's list hard-coded.

## Execution handoff

Plan A is seven tasks and ends with a tested seam, a settings store, and a rule set both platforms agree on — and no clipboard touched.

**1. Subagent-driven (recommended)** — fresh subagent per task, review between tasks. Task 1 → 2 → 3 → 4 → 5 → 6 → 7; Tasks 3 and 5 are paired, and Task 5 must not start before Task 3's vectors are final.

**2. Inline execution** — I run the tasks here in batches with a checkpoint after each commit.

Which approach?
