package app.udb.android

import java.io.File
import java.security.MessageDigest

/**
 * Startup recovery and retention, the Android half of `crates/udb-net/src/restore.rs`.
 *
 * The database holds numbers and the disk holds bytes; after a process died they may
 * disagree in either direction. This decides between them the only way that can be
 * defended - by asking the disk to reproduce what the database promised, one committed
 * checkpoint at a time - and then removes what is genuinely nobody's any longer.
 *
 * It is a startup routine, not a transfer engine. It sends no byte, grants no credit, opens
 * no socket and resumes nothing on its own: a person chooses to continue, and this says
 * whether there is anything to continue from.
 */

/** Rows a startup pass has to look at: the state an abrupt kill leaves, the ones a
 * deliberate resume could continue, and the one that verified but never got named. */
val RECOVERABLE_STATES = setOf(
    TrustSql.STATUS_RECEIVING, TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED,
    STATUS_RECOVERING, STATUS_COMPLETING,
)

/** Rows the claim will take: anything that has stopped, plus a stale `recovering` row. */
val CLAIMABLE_STATES = setOf(
    TrustSql.STATUS_RECEIVING, TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED,
    STATUS_COMPLETING,
)

/** Rows whose staged file is somebody's, and must not be swept. */
val LIVE_PART_STATES = RECOVERABLE_STATES

/** Rows a cleanup pass looks at, oldest activity first. */
val SWEEPABLE_STATES = setOf(
    TrustSql.STATUS_CANCELLED, TrustSql.STATUS_FAILED, STATUS_RECOVERY_REQUIRED,
    TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED, TrustSql.STATUS_COMPLETED,
)

/** The state a claim puts a row in while a pass is deciding it. */
const val STATUS_RECOVERING = "recovering"

/** Verified and promised, not yet named: only a startup pass looks at this state. */
const val STATUS_COMPLETING = "completing"

/** Proven as far as the disk could say, and no further: a new transfer is the only way on. */
const val STATUS_RECOVERY_REQUIRED = "recovery_required"

/** A row that entered `recovering` is left in peace for this long: a claim older than it
 * belongs to a recovery that died, and would otherwise strand the transfer for ever. */
const val RECOVERY_CLAIM_STALE_SECONDS = TrustSql.RECOVERY_CLAIM_STALE_SECONDS

/** How many rows one pass looks at. Bounded, so opening the app never waits on a sweep. */
const val RECOVERY_PAGE = 50L

/** The rows behind the work: a JVM test has a map, the application has [TrustStore]. */
interface TransferRows {
    fun pendingRecovery(limit: Long): List<TransferRecord>
    fun claimForRecovery(streamId: Long, peerId: String, now: Long): Boolean
    fun resolveRecovery(
        streamId: Long, peerId: String, from: String, to: String, durableOffset: Long,
        prefixSha256: String, reason: String, now: Long,
    ): Boolean

    fun checkpointsOf(streamId: Long, peerId: String): List<Checkpoint>
    fun peerIsTrusted(peerId: String): Boolean
    fun sweepCandidates(limit: Long): List<TransferRecord>

    /** Paths that must not be deleted, with the row that protects each of them. */
    fun protectedEntries(): List<Triple<String, Long, String>>
    fun recordedPaths(): List<String>
    fun forgetPartial(streamId: Long, peerId: String, partPath: String): Boolean
    fun deleteTransfer(streamId: Long, peerId: String): Boolean
}

/** Can this device still reach the source it declared, and is it still the one it named? */
fun interface Sources {
    /** null when the source is as described, otherwise the reason a user is shown. */
    fun validate(record: TransferRecord): String?
}

/** What one row came to after a pass looked at it. */
sealed class Recovered {
    data class Resumable(
        /** The row as this pass found it: name, size, digest, epoch and staged path. */
        val record: TransferRecord,
        val offset: Long,
        val prefixSha256: String,
        val truncated: Boolean,
    ) : Recovered() {
        /**
         * The parked record this proof entitles the receiver to resume against, or null when
         * there is nothing to append to.
         *
         * Recovery is the only thing that can say what bytes survived a process that died: it
         * walked the committed checkpoints, re-hashed the prefix, and cut the staged file back
         * to the offset it could vouch for. That answer has to reach the receiver, because the
         * receiver validates every resume claim against a parked record of its own and refuses
         * one it cannot check. Without this the device says `ev=resumable offset=8388608` to its
         * own log and then answers the sender's honest resume with "no paused transfer with
         * that id" - the proof existed and went nowhere, which is the difference between a
         * restart that costs 8 MiB of transfer and one that costs the whole file again.
         *
         * Nothing is parked for a proof of zero bytes or a row with no staged file: either way
         * there are no bytes *here* to append to, and the next offer is a fresh transfer. That
         * makes this the receiver's half only; a `sent` row is parked by [parkableSend].
         */
        fun parkable(): ParkedStaged? {
            if (offset <= 0L || record.partPath.isEmpty()) return null
            return ParkedStaged(
                streamId = record.streamId,
                generation = record.generation,
                name = record.name,
                size = record.size,
                chunkSize = record.chunkSize.toInt(),
                fileSha256 = record.fileSha256,
                partFile = File(record.partPath),
                written = offset,
                prefixSha256 = prefixSha256,
            )
        }

        /**
         * What a restarted *sender* may re-announce, or null when this row cannot support even
         * a hint.
         *
         * A send owns no staged file, so there is nothing here to prove against the disk: the
         * whole claim is the write-position hint, plus the two facts the pass just re-checked on
         * this side - that the source is still reachable and still hashes to what was announced.
         * Without this the sender restarts, proves its own source, logs `ev=resumable` and then
         * has nothing to hand its Resume control, so the offer dies in the log line and the user
         * re-sends a whole file the peer partly holds.
         *
         * The receiver answers this offer with the offset it can prove on *its* disk, and that
         * answer - never [offset] - is where the continuing send starts. Mirrors Rust's
         * `restore::parked_send`.
         */
        fun parkableSend(): ParkedSendOffer? {
            if (record.direction != "sent") return null
            if (record.sourceRef.isEmpty() || record.fileSha256.isEmpty()) return null
            if (offset <= 0L || offset > record.size.coerceAtLeast(0L)) return null
            return ParkedSendOffer(
                streamId = record.streamId,
                peerId = record.peerId,
                name = record.name,
                size = record.size,
                chunkSize = record.chunkSize,
                fileSha256 = record.fileSha256,
                sourceRef = record.sourceRef,
                hint = offset,
                generation = record.generation,
            )
        }
    }

    data class Settled(
        val streamId: Long,
        val peerId: String,
        val status: String,
        val reason: String,
    ) : Recovered()

    data class Skipped(val streamId: Long, val peerId: String) : Recovered()
}

/**
 * What a restarted sender may re-announce: the same stream the peer knows this file by, the
 * document to reopen, and the offset this side means to *offer*.
 *
 * `hint` is a claim toward the receiver, never a position this device writes at, and it is not
 * durability: a `sent` row's `durableOffset` stays at zero until the peer's verdict arrives.
 */
data class ParkedSendOffer(
    val streamId: Long,
    val peerId: String,
    val name: String,
    val size: Long,
    val chunkSize: Long,
    val fileSha256: String,
    val sourceRef: String,
    val hint: Long,
    val generation: Long,
)

data class Report(val outcomes: List<Recovered>)

/** How long each kind of history, and the bytes behind it, are kept. */
class Retention(
    /** A completed row leaves history after this; its file stays forever. */
    val historySeconds: Long = 30L * 24 * 60 * 60,
    /** A cancelled, failed or unrecoverable row leaves history after this. */
    val discardableSeconds: Long = 7L * 24 * 60 * 60,
    /** A paused or interrupted partial is kept this long for a deliberate resume. */
    val recoverableSeconds: Long = 30L * 24 * 60 * 60,
    /** A `.part` file no row mentions at all is only removed after this, and logged before. */
    val orphanSeconds: Long = 7L * 24 * 60 * 60,
    /** Rows one pass handles. */
    val batch: Long = 50L,
)

/** What a cleanup pass did. Every entry is logged, because the irreversible part of
 * recovery is the part a user cannot re-check. */
data class Sweep(
    val deleted: Map<File, String> = LinkedHashMap(),
    val refused: Map<File, String> = LinkedHashMap(),
    val failed: Map<File, String> = LinkedHashMap(),
    val expired: List<Long> = emptyList(),
    val pruned: List<Long> = emptyList(),
    val orphans: List<File> = emptyList(),
)

object Recovery {

    private const val HASH_BUFFER = 1 shl 20

    /** Reconcile every row a restart has to account for, and say what each may do next. */
    fun run(rows: TransferRows, now: Long, sources: Sources): Report {
        val outcomes = ArrayList<Recovered>()
        for (record in rows.pendingRecovery(RECOVERY_PAGE)) {
            val streamId = record.streamId
            val peerId = record.peerId
            if (!rows.peerIsTrusted(peerId)) {
                // Read-only, so it comes before any claim: a row whose peer has been revoked
                // is not this application's to recover, and the partial it points at is
                // nobody's to delete either.
                settle(rows, record, record.status, STATUS_RECOVERY_REQUIRED, record.durableOffset,
                    record.prefixSha256, "the peer this transfer belongs to is no longer trusted",
                    now, outcomes)
                continue
            }
            if (!rows.claimForRecovery(streamId, peerId, now)) {
                outcomes.add(Recovered.Skipped(streamId, peerId))
                continue
            }
            // Everything after this belongs to a pass that owns the row, and every write it
            // makes is a compare-and-set from `recovering`, so a second actor cannot collide.
            if (record.direction == "sent") {
                // A send has no disk of its own to reconcile. What it has is a hint - the bytes
                // this side framed, kept in `received` - and one thing this side can still
                // prove: that the source is reachable and still hashes to what was announced.
                val hint = record.received.coerceAtLeast(0L)
                val reason = sources.validate(record)
                when {
                    reason != null -> settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
                        0L, "", reason, now, outcomes)
                    hint > record.size.coerceAtLeast(0L) -> settle(rows, record, STATUS_RECOVERING,
                        STATUS_RECOVERY_REQUIRED, 0L, "",
                        "this side recorded bytes past the end of the file it was sending, so " +
                            "no resume can be offered", now, outcomes)
                    hint <= 0L -> settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
                        0L, "", "nothing of this file had been sent when it stopped, so it has " +
                        "to start over", now, outcomes)
                    else -> finishResumable(rows, record, hint, "", false, true, now, outcomes)
                }
                continue
            }
            if (record.status == STATUS_COMPLETING) {
                complete(rows, record, now, outcomes)
                continue
            }
            resolveReceived(rows, record, now, outcomes)
        }
        return Report(outcomes)
    }

    /** Decide a received row from its staged file. */
    private fun resolveReceived(
        rows: TransferRows, record: TransferRecord, now: Long, outcomes: MutableList<Recovered>,
    ) {
        val why = stagedIsOurs(record)
        if (why != null) {
            settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, 0L, "", why, now, outcomes)
            return
        }
        val part = File(record.partPath)
        val verdict = Reconcile.reconcileStaged(
            StagedTransfer(
                partFile = part,
                size = record.size.coerceAtLeast(0L),
                chunkSize = record.chunkSize.coerceAtLeast(0L),
                fileSha256 = record.fileSha256,
                checkpoints = rows.checkpointsOf(record.streamId, record.peerId),
            )
        )
        when (verdict) {
            is StagedVerdict.Resumable -> finishResumable(
                rows, record, verdict.offset, verdict.prefixSha256, verdict.truncated, false,
                now, outcomes,
            )
            is StagedVerdict.Unusable -> settle(
                rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, 0L, "", verdict.reason,
                now, outcomes,
            )
        }
    }

    /**
     * A row that was verified and promised but never named. Publication is the commit
     * point, and the destination's own digest decides which of the four states this is -
     * always before any row is rewritten, because a published file must never be mistaken
     * for an incomplete transfer.
     */
    private fun complete(
        rows: TransferRows, record: TransferRecord, now: Long, outcomes: MutableList<Recovered>,
    ) {
        val dest = File(record.destPath)
        val digest = digestOf(dest)
        if (digest != null) {
            if (digest == record.fileSha256) {
                // Died after the rename, before the last commit: it is delivered. Record
                // that, offer nothing, and leave the file exactly as it is.
                settle(rows, record, STATUS_RECOVERING, TrustSql.STATUS_COMPLETED,
                    record.durableOffset, record.prefixSha256, "", now, outcomes)
            } else {
                // Somebody else owns that name now. It is not this transfer's to overwrite,
                // and the partial this one wrote stays for a person to decide about.
                settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
                    record.durableOffset, record.prefixSha256,
                    "the destination name belongs to somebody else", now, outcomes)
            }
            return
        }
        if (stagedIsOurs(record) == null && digestOf(File(record.partPath)) == record.fileSha256) {
            publish(rows, record, now, outcomes)
            return
        }
        // Not complete after all. The checkpoint walk says what the disk does prove.
        resolveReceived(rows, record, now, outcomes)
    }

    /** Move a verified file onto the name the user chose, never onto somebody else's. */
    private fun publish(
        rows: TransferRows, record: TransferRecord, now: Long, outcomes: MutableList<Recovered>,
    ) {
        val dest = File(record.destPath)
        // Refuse a name that is already taken: a rename on Android replaces whatever is
        // there, and a completed transfer must never take a file it does not own. The
        // check and the move are not one transaction; the directory this happens in is
        // `filesDir/received`, which no other application can write to.
        if (dest.exists()) {
            settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, record.durableOffset,
                record.prefixSha256, "the destination name belongs to somebody else", now, outcomes)
            return
        }
        if (!File(record.partPath).renameTo(dest)) {
            // The name was free a moment ago and the move still failed, or somebody took it
            // in between. Either way this pass created nothing, so it deletes nothing: the
            // verified partial stays exactly where it is for the next pass or a person.
            settle(rows, record, STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, record.durableOffset,
                record.prefixSha256, "the verified file could not be put in place", now, outcomes)
            return
        }
        log("ev=republished stream=${record.streamId} size=${record.size} path=${dest.name}")
        settle(rows, record, STATUS_RECOVERING, TrustSql.STATUS_COMPLETED, record.durableOffset,
            record.prefixSha256, "", now, outcomes)
    }

    private fun finishResumable(
        rows: TransferRows, record: TransferRecord, offset: Long, prefixSha256: String,
        truncated: Boolean, offerOnly: Boolean, now: Long, outcomes: MutableList<Recovered>,
    ) {
        // `offerOnly` is the sender's case: the offset is a hint this side may offer but
        // cannot prove, so it reaches the application in the outcome and not the row's
        // durable column. A receive's offset is the opposite - the pass just re-hashed those
        // exact bytes - and lands in the row as the durability it re-derived.
        val won = rows.resolveRecovery(record.streamId, record.peerId, STATUS_RECOVERING,
            TrustSql.STATUS_INTERRUPTED, if (offerOnly) 0L else offset,
            if (offerOnly) "" else prefixSha256, "", now)
        outcomes.add(
            if (won) Recovered.Resumable(record, offset, prefixSha256, truncated)
            else Recovered.Skipped(record.streamId, record.peerId)
        )
    }

    private fun settle(
        rows: TransferRows, record: TransferRecord, from: String, to: String, durableOffset: Long,
        prefixSha256: String, reason: String, now: Long, outcomes: MutableList<Recovered>,
    ) {
        val won = rows.resolveRecovery(record.streamId, record.peerId, from, to, durableOffset,
            prefixSha256, reason, now)
        outcomes.add(
            if (won) Recovered.Settled(record.streamId, record.peerId, to, reason)
            else Recovered.Skipped(record.streamId, record.peerId)
        )
    }

    /**
     * A row is data, not authorisation. Its staged file is only ours to open, cut or delete
     * if it is where this application would have written it: beside the destination the row
     * recorded, named after that destination, with no traversal in either path. Every check
     * is lexical on purpose - following a link to decide what to delete is how a stale row
     * becomes a way to reach somebody else's file.
     */
    private fun stagedIsOurs(record: TransferRecord): String? {
        val part = File(record.partPath)
        val dest = File(record.destPath)
        val partName = part.name
        val destName = dest.name
        if (record.partPath.isEmpty() || record.destPath.isEmpty() ||
            partName != "$destName.part" || part.parent != dest.parent ||
            record.partPath.contains("..") || record.destPath.contains("..")
        ) {
            return "the staged file this row names is not one this app wrote"
        }
        val parent = dest.parentFile ?: return "the destination folder is gone"
        if (!parent.isDirectory) return "the destination folder is gone"
        return null
    }

    // ---------------------------------------------------------------- retention

    /**
     * Remove what a transfer left behind, and only what it left behind. Four conditions
     * have to hold at once before a file is deleted; without all of them the pass says so
     * instead of guessing. `stagingRoots` is the only place orphan files are looked for,
     * and an application that receives into whichever folder a user chose passes none.
     */
    fun sweep(rows: TransferRows, stagingRoots: List<File>, now: Long, policy: Retention): Sweep {
        val deleted = LinkedHashMap<File, String>()
        val refused = LinkedHashMap<File, String>()
        val failed = LinkedHashMap<File, String>()
        val expired = ArrayList<Long>()
        val pruned = ArrayList<Long>()
        val orphans = ArrayList<File>()
        val protected = rows.protectedEntries()
        val recorded = rows.recordedPaths().map { File(it) }.toSet()

        for (record in rows.sweepCandidates(policy.batch)) {
            val age = now - record.updatedAt
            val status = record.status
            if (status == TrustSql.STATUS_CANCELLED || status == TrustSql.STATUS_FAILED ||
                status == STATUS_RECOVERY_REQUIRED
            ) {
                discard(
                    rows, record, protected, deleted, refused, failed,
                    "its $status transfer left these bytes behind",
                )
                if (age > policy.discardableSeconds && rows.deleteTransfer(record.streamId, record.peerId)) {
                    pruned.add(record.streamId)
                }
            } else if ((status == TrustSql.STATUS_PAUSED || status == TrustSql.STATUS_INTERRUPTED) &&
                age > policy.recoverableSeconds
            ) {
                val reason = "its partial was kept for " +
                    "${policy.recoverableSeconds / (24 * 60 * 60)} days and no resume happened"
                // Settled before the bytes are touched: a row that says it has finished is
                // never left pointing at a half-file that is already gone.
                if (rows.resolveRecovery(record.streamId, record.peerId, status,
                        STATUS_RECOVERY_REQUIRED, 0L, "", reason, now)
                ) {
                    expired.add(record.streamId)
                    discard(
                        rows, record, protected, deleted, refused, failed,
                        "the row aged out of being resumable",
                    )
                }
            } else if (status == TrustSql.STATUS_COMPLETED) {
                val born = maxOf(record.completedAt, record.updatedAt)
                // History only. The destination is not this pass's to touch, in any branch,
                // at any age.
                if (now - born > policy.historySeconds &&
                    rows.deleteTransfer(record.streamId, record.peerId)
                ) {
                    pruned.add(record.streamId)
                }
            }
        }

        for (root in stagingRoots) {
            val entries = try {
                root.listFiles()?.toList() ?: emptyList()
            } catch (e: Exception) {
                failed[root] = "the staging root could not be read: ${e.message}"
                continue
            }
            for (path in entries) {
                if (!path.isFile || !path.name.endsWith(".part") || recorded.contains(path)) continue
                val at = modifiedSeconds(path)
                if (at == null) {
                    failed[path] = "its age could not be read"
                } else if (now - at > policy.orphanSeconds) {
                    val removed = runCatching { path.delete() }.getOrDefault(false)
                    if (removed) {
                        deleted[path] = "no transfer row has ever claimed it, and it is past the window"
                    } else {
                        failed[path] = "it could not be removed"
                    }
                } else {
                    orphans.add(path)
                }
            }
        }

        for ((path, why) in deleted) log("ev=cleanup_deleted path=${path.name} reason=$why")
        for ((path, why) in refused + failed) log("ev=cleanup_kept path=${path.name} reason=$why")
        return Sweep(deleted, refused, failed, expired, pruned, orphans)
    }

    /**
     * Delete one row's staged file if all four conditions say it may be, and record that the
     * row has no partial left once it is gone - which is what lets the next pass move on to
     * somebody else's litter instead of re-examining this one.
     */
    private fun discard(
        rows: TransferRows, record: TransferRecord, protected: List<Triple<String, Long, String>>,
        deleted: MutableMap<File, String>, refused: MutableMap<File, String>,
        failed: MutableMap<File, String>, reason: String,
    ) {
        if (record.partPath.isBlank()) return
        val part = File(record.partPath)
        val heldByOther = protected.any { (path, stream, peer) ->
            File(path) == part && (stream != record.streamId || peer != record.peerId)
        }
        if (heldByOther) {
            refused[part] = "another row calls it its destination, or is still resumable with it"
            return
        }
        stagedIsOurs(record)?.let { why ->
            refused[part] = why
            return
        }
        if (!part.exists()) {
            // Already gone is the outcome this pass wanted, not a failure to report - and it
            // is still recorded, so the row leaves the next pass's way.
            rows.forgetPartial(record.streamId, record.peerId, record.partPath)
        } else if (part.delete()) {
            rows.forgetPartial(record.streamId, record.peerId, record.partPath)
            deleted[part] = reason
        } else {
            failed[part] = "it could not be removed"
        }
    }

    private fun modifiedSeconds(path: File): Long? = try {
        path.lastModified() / 1000L
    } catch (e: Exception) {
        null
    }

    /** The digest of a whole file, one buffer at a time. Never a length alone. */
    private fun digestOf(path: File): String? {
        if (!path.isFile) return null
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(HASH_BUFFER)
        return try {
            java.io.FileInputStream(path).use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                }
            }
            Protocol.hex(digest.digest())
        } catch (e: Exception) {
            null
        }
    }

    private fun log(detail: String) {
        SessionLog.line("udb-restore ts=${System.currentTimeMillis()} $detail")
    }
}
