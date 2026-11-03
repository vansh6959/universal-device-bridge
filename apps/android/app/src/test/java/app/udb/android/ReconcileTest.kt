package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Reconciling a staged file against its checkpoints - the decision restart recovery is
 * built on, mirrored case for case from `crates/udb-net/tests/recovery.rs`.
 *
 * Every case here is a real file on a real disk, because the promise under test is about
 * bytes that survived a process dying, not about a field on a struct. The two stacks must
 * reach the same verdict on the same state; where they would disagree, the user gets a
 * different file depending on which app they restarted.
 */
class ReconcileTest {

    private fun dir(name: String): File = Files.createTempDirectory("udb-m5-$name").toFile()

    /** A staged file of [bytes] bytes, and the checkpoints the database would hold. */
    private fun staged(
        dir: File,
        bytes: Long,
        checkpoints: List<Long>,
        size: Long = 1_000_000_000L,
    ): StagedTransfer {
        val part = File(dir, "clip.mkv.part")
        val filler = ByteArray(bytes.toInt()) { (it % 251).toByte() }
        part.writeBytes(filler)
        return StagedTransfer(
            partFile = part,
            size = size,
            chunkSize = CHUNK,
            fileSha256 = "a".repeat(64),
            // Newest first, the way the store returns them.
            checkpoints = checkpoints.sortedDescending().map { checkpoint(part, it) },
        )
    }

    /** A checkpoint whose digest is the one those bytes really do hash to. */
    private fun checkpoint(part: File, offset: Long): Checkpoint = Checkpoint(
        offset = offset,
        prefixSha256 = Protocol.hex(Protocol.sha256(part.readBytes().copyOf(offset.toInt()))),
        generation = 1L,
        createdAt = offset,
    )

    private companion object {
        const val CHUNK = 65_536L
    }

    @Test
    fun bytesBeyondTheLastCheckpointAreDiscardedNotResumedFrom() {
        val dir = dir("truncate")
        val staged = staged(dir, CHUNK * 10, listOf(CHUNK * 4))
        val verdict = Reconcile.reconcileStaged(staged)
        assertTrue("expected a resumable transfer, got $verdict", verdict is StagedVerdict.Resumable)
        val resumable = verdict as StagedVerdict.Resumable
        assertEquals(
            "the resume offset is the checkpoint, not the file",
            CHUNK * 4,
            resumable.offset,
        )
        assertTrue("the uncommitted tail has to go", resumable.truncated)
        assertEquals(
            "and the file on disk is now the length that was promised",
            CHUNK * 4,
            staged.partFile.length(),
        )
    }

    @Test
    fun aFileShorterThanItsCommittedOffsetFallsBackToOneThatVerifies() {
        // SQLite says ten chunks; the disk holds six. The rule is not "pick the smaller
        // number" but "pick the newest checkpoint whose digest still matches the bytes".
        val dir = dir("short")
        val staged = staged(dir, CHUNK * 6, listOf())
        val stale = Checkpoint(CHUNK * 10, "f".repeat(64), 1L, 10L)
        val good = checkpoint(staged.partFile, CHUNK * 3)
        val verdict = Reconcile.reconcileStaged(staged.copy(checkpoints = listOf(stale, good)))
        assertTrue("expected the older checkpoint to be taken, got $verdict", verdict is StagedVerdict.Resumable)
        val resumable = verdict as StagedVerdict.Resumable
        assertEquals(CHUNK * 3, resumable.offset)
        // Chunks 4 to 6 were written but never committed, so they are the uncommitted tail
        // and they go, exactly as in the longer-than-checkpoint case.
        assertTrue("bytes past the newest verifying checkpoint are uncommitted", resumable.truncated)
        assertEquals(CHUNK * 3, staged.partFile.length())
    }

    @Test
    fun nothingThatVerifiesMeansNoOffsetAtAll() {
        val dir = dir("tampered")
        val staged = staged(dir, CHUNK * 6, listOf(CHUNK * 4))
        // Rewrite the bytes so the recorded digest no longer describes them, the way a
        // replaced or partially overwritten `.part` file would be after a crash.
        staged.partFile.writeBytes(ByteArray((CHUNK * 6).toInt()) { (it % 19).toByte() })
        val verdict = Reconcile.reconcileStaged(staged)
        assertTrue("a checkpoint that does not verify must not resume, got $verdict", verdict is StagedVerdict.Unusable)
        assertTrue((verdict as StagedVerdict.Unusable).reason.contains("digest"))
        assertFalse("unsafe bytes are dropped, not kept to trust", staged.partFile.exists())
    }

    @Test
    fun anOffsetThatIsNotAChunkBoundaryIsNotACandidate() {
        val dir = dir("unaligned")
        val staged = staged(dir, CHUNK * 4, listOf(CHUNK * 3 + 7))
        val verdict = Reconcile.reconcileStaged(staged) as StagedVerdict.Unusable
        assertTrue("boundary", verdict.reason.contains("boundary"))
    }

    @Test
    fun aCheckpointPastTheDeclaredSizeIsNotACandidate() {
        val dir = dir("oversized")
        // The staged file is honest about its own length; it is the *record* that claims an
        // offset the transfer never declared, which recovery must refuse rather than chase.
        val staged = staged(dir, 100_000, listOf(), size = 200_000)
        val claim = Checkpoint(400_000L, "d".repeat(64), 1L, 1L)
        val verdict = Reconcile.reconcileStaged(staged.copy(checkpoints = listOf(claim)))
        assertTrue(
            "a checkpoint beyond the declared size must be refused, got $verdict",
            verdict is StagedVerdict.Unusable,
        )
        assertTrue("size", (verdict as StagedVerdict.Unusable).reason.contains("size"))
    }

    @Test
    fun aMissingStagedFileIsReportedRatherThanResumedFromZeroSilently() {
        val dir = dir("missing")
        val staged = StagedTransfer(
            partFile = File(dir, "gone.mkv.part"),
            size = CHUNK * 8,
            chunkSize = CHUNK,
            fileSha256 = "a".repeat(64),
            checkpoints = listOf(Checkpoint(CHUNK * 4, "b".repeat(64), 1L, 0L)),
        )
        val verdict = Reconcile.reconcileStaged(staged) as StagedVerdict.Unusable
        assertTrue("staged", verdict.reason.contains("staged"))
    }

    @Test
    fun anEmptyStagedFileResumesFromZeroWithNoCheckpointsAtAll() {
        val dir = dir("empty")
        // The degenerate, honest case: nothing acknowledged, the file is empty, so
        // continuing from the beginning trusts no stored number at all.
        val staged = staged(dir, 0, listOf())
        val resumable = Reconcile.reconcileStaged(staged) as StagedVerdict.Resumable
        assertEquals(0L, resumable.offset)
        assertEquals(Protocol.hex(Protocol.sha256(ByteArray(0))), resumable.prefixSha256)
        assertFalse(resumable.truncated)
    }

    @Test
    fun thePrefixDigestThatSurvivesIsTheOneReturnedWithTheOffset() {
        val dir = dir("pairing")
        val staged = staged(dir, CHUNK * 6, listOf(CHUNK * 6, CHUNK * 2))
        val resumable = Reconcile.reconcileStaged(staged) as StagedVerdict.Resumable
        // The offset and its digest are a pair or nothing: the caller seeds the running
        // hash from this digest, so it has to be the digest of exactly these bytes.
        assertEquals(CHUNK * 6, resumable.offset)
        assertEquals(
            Protocol.hex(Protocol.sha256(staged.partFile.readBytes().copyOf((CHUNK * 6).toInt()))),
            resumable.prefixSha256,
        )
    }
}
