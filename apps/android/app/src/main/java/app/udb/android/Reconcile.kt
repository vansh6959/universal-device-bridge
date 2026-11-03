package app.udb.android

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Deciding what a staged file may honestly be resumed from - the Android half of
 * `crates/udb-net/src/recovery.rs`, with the same rules and the same words.
 *
 * This is restart recovery's central question: the database holds numbers, the disk holds
 * bytes, and after a crash the two can disagree in either direction. The answer is neither
 * of them, but the newest committed checkpoint whose prefix digest still matches what is
 * actually on disk - the only offset this side ever acknowledged to the sender.
 *
 * Both platforms must reach the same verdict on the same state, or the user gets a
 * different file depending on which app they happened to restart.
 */

/** A staged file together with everything this device committed about it. */
data class StagedTransfer(
    val partFile: File,
    /** The whole-file size the sender declared and this side accepted. */
    val size: Long,
    val chunkSize: Long,
    /** The whole-file digest, used by the completion check rather than by this walk. */
    val fileSha256: String,
    /** Committed checkpoints, newest first. */
    val checkpoints: List<Checkpoint>,
)

sealed class StagedVerdict {
    /**
     * Continue from [offset]. [prefixSha256] is the digest of exactly those bytes and is
     * what the running hash has to be seeded with before the next chunk arrives;
     * [truncated] says whether uncommitted bytes beyond it were discarded first.
     */
    data class Resumable(val offset: Long, val prefixSha256: String, val truncated: Boolean) :
        StagedVerdict()

    /**
     * Nothing here can be trusted. The partial has already been deleted: an unverifiable
     * staged file is not evidence, and leaving it invites a later run to trust it.
     */
    data class Unusable(val reason: String) : StagedVerdict()
}

object Reconcile {

    private const val NO_STAGED_FILE = "the staged file this record points at is gone"
    private const val TOO_BIG = "the staged file holds more bytes than the transfer ever declared"
    private const val DIGEST_MISMATCH = "the staged file's prefix digest matches no committed checkpoint"
    private const val NOT_A_BOUNDARY = "no committed checkpoint of this transfer is a chunk boundary"
    private const val SHORTER_THAN_COMMITTED = "the staged file is shorter than every offset committed for it"
    private const val PAST_DECLARED_SIZE = "every committed checkpoint is past the declared size of the file"
    private const val NOTHING_COMMITTED = "this transfer has no committed checkpoint to resume from"
    private const val TRUNCATE_FAILED = "the uncommitted tail of the staged file could not be discarded"

    /** How much of the staged file is hashed at a time. The walk never holds a prefix. */
    private const val HASH_BUFFER = 1 shl 20

    /**
     * Reconcile the staged bytes against what was committed, and say what offset - if any -
     * a deliberate resume may honestly continue from.
     */
    fun reconcileStaged(staged: StagedTransfer): StagedVerdict {
        val actual = if (staged.partFile.isFile) staged.partFile.length() else return discard(staged, NO_STAGED_FILE)
        if (actual > staged.size) return discard(staged, TOO_BIG)

        var sawDigestMismatch = false
        var sawUnaligned = false
        var sawPastDeclared = false
        var sawLongerThanFile = false

        for (checkpoint in staged.checkpoints) {
            val offset = checkpoint.offset
            if (offset > staged.size) {
                sawPastDeclared = true
                continue
            }
            if (staged.chunkSize == 0L || offset % staged.chunkSize != 0L) {
                sawUnaligned = true
                continue
            }
            if (offset > actual) {
                // The disk lost bytes the database had committed. Smaller candidates are
                // still welcome; this one is not, and the committed number never becomes
                // trustworthy just because it was written down.
                sawLongerThanFile = true
                continue
            }
            if (prefixMatches(staged, offset, checkpoint.prefixSha256)) {
                return finish(staged, offset, actual, checkpoint.prefixSha256)
            }
            sawDigestMismatch = true
        }

        if (actual == 0L) {
            // Nothing acknowledged and nothing on disk: resuming from zero trusts no stored
            // number at all, which is the one safe answer without a digest to check.
            return finish(staged, 0L, 0L, Protocol.hex(Protocol.sha256(ByteArray(0))))
        }
        val reason = when {
            sawDigestMismatch -> DIGEST_MISMATCH
            sawUnaligned -> NOT_A_BOUNDARY
            sawLongerThanFile -> SHORTER_THAN_COMMITTED
            sawPastDeclared -> PAST_DECLARED_SIZE
            else -> NOTHING_COMMITTED
        }
        return discard(staged, reason)
    }

    /** Truncate to the verified offset when needed, then hand back that offset with its digest. */
    private fun finish(staged: StagedTransfer, offset: Long, actual: Long, prefix: String): StagedVerdict {
        if (actual > offset && !truncateTo(staged.partFile, offset)) {
            return discard(staged, TRUNCATE_FAILED)
        }
        return StagedVerdict.Resumable(offset, prefix, actual > offset)
    }

    private fun discard(staged: StagedTransfer, reason: String): StagedVerdict {
        staged.partFile.delete()
        return StagedVerdict.Unusable(reason)
    }

    private fun truncateTo(part: File, offset: Long): Boolean = try {
        java.io.RandomAccessFile(part, "rw").use { file ->
            file.setLength(offset)
            // This length is now what this side will tell the sender it holds, so it has to
            // be what the disk holds before anything is promised again. `channel.force` is
            // the one durability call that exists on both the device and a JVM test.
            file.channel.force(true)
        }
        true
    } catch (e: Exception) {
        false
    }

    /** Hash the first `offset` bytes with a bounded buffer, and compare. */
    private fun prefixMatches(staged: StagedTransfer, offset: Long, expected: String): Boolean {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(HASH_BUFFER)
        var left = offset
        try {
            FileInputStream(staged.partFile).use { input ->
                while (left > 0) {
                    val want = minOf(buffer.size.toLong(), left).toInt()
                    val read = input.read(buffer, 0, want)
                    if (read <= 0) return false
                    digest.update(buffer, 0, read)
                    left -= read.toLong()
                }
            }
        } catch (e: Exception) {
            return false
        }
        return Protocol.hex(digest.digest()) == expected
    }
}
