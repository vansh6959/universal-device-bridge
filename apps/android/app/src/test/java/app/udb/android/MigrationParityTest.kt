package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The two persistence stacks have to be one schema wearing two languages.
 *
 * Android and Windows open databases with the same file format and the same migration
 * sequence, so a row written by either app means the same thing to the other. That
 * equivalence is what this test measures: it reads Rust's `crates/udb-core/src/store.rs`
 * and compares the statements, normalized, against the Kotlin ones in [TrustSql]. A drift
 * between them fails here rather than on a device that recovered the wrong offset.
 */
class MigrationParityTest {

    /** Whitespace and case are formatting; the statement is the thing being compared. */
    private fun normal(sql: String): String =
        sql.lowercase().replace(Regex("\\s+"), " ").replace(Regex("\\s*([(),;])\\s*"), "$1").trim()

    /** Positional binds differ between the stacks (Rust numbers them); spacing does too. */
    private fun bind(sql: String): String = normal(sql).replace(Regex("\\?\\d"), "?")

    /** The comparison used for clause presence: case, spacing and bind numbering aside. */
    private fun fold(sql: String): String = bind(sql).replace(" ", "")

    private val rust: String by lazy {
        var at: File? = File("").absoluteFile
        while (at != null) {
            val candidate = File(at, "crates/udb-core/src/store.rs")
            if (candidate.isFile) return@lazy candidate.readText()
            at = at.parentFile
        }
        throw AssertionError(
            "crates/udb-core/src/store.rs is not reachable from the test working directory; " +
                "this test is the only proof the two stacks agree, so it fails rather than skips",
        )
    }

    /** The Rust migration 3 block: from its marker comment to the array's closing bracket. */
    private fun rustMigrationThree(): List<String> {
        val start = rust.indexOf("// 3: what recovery needs")
        assertTrue("the Rust migration 3 marker is missing from store.rs", start >= 0)
        val end = rust.indexOf("];", start)
        // Rust writes this migration as one string literal with the commentary interleaved;
        // the comments are stripped first, then the literal is split into its statements.
        val block = rust.substring(start, end).lines()
            .filterNot { it.trim().startsWith("//") }
            .joinToString("\n")
        return block.split(";")
            .map { normal(it.replace("\"", "")) }
            .filter { it.contains("alter table") || it.contains("create table") || it.contains("create index") }
    }

    @Test
    fun theThirdMigrationAddsExactlyTheColumnsRecoveryNeeds() {
        assertEquals("both stacks are on migration 3", 3, TrustSql.MIGRATIONS.size)
        val expected = rustMigrationThree()
        val actual = TrustSql.MIGRATIONS[2].map { normal(it) }
        // The table and the index are created in both; the ALTERs must be the same list.
        assertEquals(
            "the Kotlin migration 3 must be the Rust one, statement for statement",
            expected,
            actual,
        )
    }

    @Test
    fun everyRecoveryColumnExistsInTheKotlinRowAndInTheSelect() {
        val selected = TrustSql.TRANSFER_COLUMNS.split(",").map { it.trim() }
        val inserted = TrustSql.UPSERT_TRANSFER
            .substringAfter("insert into transfers")
            .substringAfter("(")
            .substringBefore(")")
            .split(",")
            .map { it.trim() }
        for (column in listOf(
            "generation", "chunk_size", "part_path", "dest_path", "durable_offset",
            "prefix_sha256", "source_ref", "source_identity", "protocol_version", "reason",
            "created_at", "completed_at", "cancelled_at",
        )) {
            assertTrue("$column must be read back", selected.contains(column))
            assertTrue("$column must be written by the upsert", inserted.contains(column))
        }
        assertEquals(
            "the column list is the same order the Rust row reader indexes",
            normal(rustColumnList()),
            normal(TrustSql.TRANSFER_COLUMNS),
        )
    }

    private fun rustColumnList(): String {
        val start = rust.indexOf("const TRANSFER_COLUMNS: &str = \"")
        assertTrue("Rust's TRANSFER_COLUMNS is missing", start >= 0)
        val rest = rust.substring(start)
        return rest.substringAfter("= \"")
            .replace("\\\n", "")
            .replace("\\", "")
            .substringBefore("\";")
    }

    @Test
    fun anUpsertNeverRewritesTheBirthOrRegressesTheDurableOffset() {
        // Three guarantees, in both stacks, in the same words: created_at is not in the
        // UPDATE list, and the two monotonic columns take the larger of the pair.
        val updateList = TrustSql.UPSERT_TRANSFER.substringAfter("DO UPDATE SET")
        assertFalse(
            "a re-insert must not be able to move an existing row's created_at",
            updateList.contains("created_at="),
        )
        for (clause in listOf(
            "generation=MAX(excluded.generation, transfers.generation)",
            "durable_offset=MAX(excluded.durable_offset, transfers.durable_offset)",
            "prefix_sha256=CASE WHEN excluded.durable_offset >= transfers.durable_offset " +
                "THEN excluded.prefix_sha256 ELSE transfers.prefix_sha256 END",
            "completed_at=COALESCE(NULLIF(excluded.completed_at,0), transfers.completed_at)",
            "cancelled_at=COALESCE(NULLIF(excluded.cancelled_at,0), transfers.cancelled_at)",
        )) {
            assertTrue("the Kotlin upsert lost: $clause", fold(TrustSql.UPSERT_TRANSFER).contains(fold(clause)))
            assertTrue("the Rust upsert lost: $clause", fold(rust).contains(fold(clause)))
        }
    }

    /** One Rust statement, found by how it starts and read to its closing quote. */
    private fun rustStatement(start: String): String {
        val at = rust.indexOf(start)
        assertTrue("no Rust statement starting with ${start.take(28)}", at >= 0)
        val opening = rust.lastIndexOf('"', at)
        val closing = rust.indexOf('"', at)
        return rust.substring(opening + 1, closing)
    }

    @Test
    fun recoveryClaimsOneRowAndPrunesToEightCheckpoints() {
        val claim = fold(TrustSql.CLAIM_FOR_RECOVERY)
        assertTrue(TrustSql.CLAIM_FOR_RECOVERY, claim.contains(fold("status IN ('paused','interrupted')")))
        assertTrue(
            "a claim older than the stale bound is reclaimable, so a crash inside " +
                "recovery cannot strand a transfer: ${TrustSql.CLAIM_FOR_RECOVERY}",
            claim.contains(fold("status='recovering' AND ?3 - updated_at >= ?4")),
        )
        // The two stacks bind differently - Rust by number, Android by position - so the
        // comparison is of the statement with its binds folded, and it has to be equal, not
        // merely similar.
        assertEquals(fold(rustStatement("UPDATE transfers SET status='recovering'")), fold(TrustSql.CLAIM_FOR_RECOVERY))
        assertEquals(
            "both stacks bound the checkpoint history the same way",
            8L,
            TrustSql.CHECKPOINTS_KEPT,
        )
        assertEquals(
            "and both let a stale claim go stale at the same age",
            300L,
            TrustSql.RECOVERY_CLAIM_STALE_SECONDS,
        )
        assertEquals(
            "the checkpoint insert is the same statement on both",
            fold(rustStatement("INSERT OR REPLACE INTO transfer_checkpoints")),
            fold(TrustSql.INSERT_CHECKPOINT),
        )
        assertEquals(
            "and so is the prune that keeps the history bounded",
            fold(rustStatement("DELETE FROM transfer_checkpoints")),
            fold(TrustSql.PRUNE_CHECKPOINTS),
        )
    }

    @Test
    fun durabilityIsConfiguredAndThenReadBackOnBothStacks() {
        // The checkpoint row is the promise, so WAL+NORMAL - which can lose the last
        // commit on power loss - is not acceptable on either platform.
        assertEquals("PRAGMA journal_mode=WAL", TrustSql.SET_JOURNAL_MODE)
        assertEquals("PRAGMA synchronous=FULL", TrustSql.SET_SYNCHRONOUS)
        assertEquals("PRAGMA busy_timeout=5000", TrustSql.SET_BUSY_TIMEOUT)
        assertEquals("PRAGMA journal_mode", TrustSql.READ_JOURNAL_MODE)
        assertEquals("PRAGMA synchronous", TrustSql.READ_SYNCHRONOUS)
        for (pragma in listOf(TrustSql.READ_JOURNAL_MODE, TrustSql.READ_SYNCHRONOUS)) {
            assertTrue("$pragma must be read back in Rust too", rust.contains(pragma))
        }
        // Rust's own names for the same settings, so the two report the same words.
        assertTrue(rust, rust.contains("\"journal_mode\"") && rust.contains("WAL"))
        assertEquals("full", TrustSql.synchronousName(2L))
        assertEquals("normal", TrustSql.synchronousName(1L))
    }

    @Test
    fun noTransferRowHoldsASecret() {
        // The transfer table is written on both platforms and read at every start; the
        // pairing secret, the private key and the session material belong nowhere in it.
        val schema = normal(TrustSql.MIGRATIONS[2].joinToString(" ") + " " + TrustSql.TRANSFER_COLUMNS)
        for (forbidden in listOf("private_key", "password", "token", "pin_sha256", "ca_cert", "secret")) {
            assertFalse("the transfers schema mentions $forbidden", schema.contains(forbidden))
        }
    }
}
