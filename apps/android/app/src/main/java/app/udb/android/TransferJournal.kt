package app.udb.android

import java.security.MessageDigest

/**
 * The rows a restart reads back, beside the durability seam that writes them - the Android
 * half of `crates/udb-net/src/journal.rs`.
 *
 * The receiver knows what it wrote and what it synced; only this class can make that
 * outlive the process. It is also the one place where the two vocabularies meet: a stage
 * word from the screen becomes a status, a checkpoint proposal becomes a durable offset
 * beside the digest of exactly those bytes, and a completion proof becomes the row that
 * tells a restarted app "this was verified, finish naming it".
 *
 * Nothing here re-derives a decision recovery makes. The statuses are the ones
 * [Recovery] reads back, the statements are the ones [TrustStore] runs, and both are pinned
 * to Rust's by `MigrationParityTest` - because a journal that disagreed with the recovery
 * pass would be a two-headed machine, and the disk would not know which head to answer.
 */

/** What this device agreed to receive, in the shape a row needs. */
data class Accepted(
    val peerId: String,
    val streamId: Long,
    val name: String,
    val size: Long,
    val chunkSize: Long,
    val fileSha256: String,
    val partPath: String,
    val destPath: String,
    val generation: Long,
)

/** What this device promised to send. [proven] is this side's own write position, and the row
 * keeps it as exactly that: it lands in `received`, never in `durableOffset`. It is a claim
 * toward the receiver, not a position this device writes at and not durability - the receiver
 * answers a resume with its own offset, and that answer is the only number a continuing send
 * is started from. */
data class Sent(
    val peerId: String,
    val streamId: Long,
    val name: String,
    val size: Long,
    val chunkSize: Long,
    /** Empty until this side has finished hashing the source. A row without it cannot be
     * revalidated, so a resume of that send is refused rather than guessed at. */
    val fileSha256: String,
    val sourceRef: String,
    val destPath: String,
    val proven: Long,
    val generation: Long,
)

/** The store behind the journal: a JVM test has a map, the application has [TrustStore]. */
interface JournalRows {
    fun getTransfer(streamId: Long, peerId: String): TransferRecord?
    fun putTransfer(record: TransferRecord, now: Long)

    /** One transaction with the prune, as [TrustStore] does it: a checkpoint that outlives
     * its own pruning step is how the history grows without bound. */
    fun recordCheckpoint(
        streamId: Long, peerId: String, offset: Long, prefixSha256: String, generation: Long, now: Long,
    )

    fun transfersPage(limit: Long, offset: Long): List<TransferRecord>
}

/** Seconds since the epoch - the unit every retention window in [Retention] is written in. */
private fun nowSeconds(): Long = System.currentTimeMillis() / 1000L

/**
 * The status a stage word leaves behind, or null when the screen said something this journal
 * does not know. `pausing` is the case worth naming: a pause the peer has not answered is
 * still a transfer that is running, and a row that said otherwise would be a resume offer
 * for bytes nobody has agreed to stop at.
 */
private val STAGE_STATUS = mapOf(
    "hashing" to TrustSql.STATUS_RECEIVING,
    "awaiting accept" to TrustSql.STATUS_RECEIVING,
    "streaming" to TrustSql.STATUS_RECEIVING,
    "transferring" to TrustSql.STATUS_RECEIVING,
    "resuming" to TrustSql.STATUS_RECEIVING,
    "awaiting verdict" to TrustSql.STATUS_RECEIVING,
    "awaiting result" to TrustSql.STATUS_RECEIVING,
    "receiving" to TrustSql.STATUS_RECEIVING,
    "resumed" to TrustSql.STATUS_RECEIVING,
    "verifying" to TrustSql.STATUS_RECEIVING,
    "pausing" to TrustSql.STATUS_RECEIVING,
    "cancelling" to TrustSql.STATUS_RECEIVING,
    "paused" to TrustSql.STATUS_PAUSED,
    "interrupted" to TrustSql.STATUS_INTERRUPTED,
    "cancelled" to TrustSql.STATUS_CANCELLED,
    "failed" to TrustSql.STATUS_FAILED,
    "done" to TrustSql.STATUS_COMPLETED,
)

class TransferJournal(private val rows: JournalRows) {

    /** Record that a receive has been accepted, before its first byte arrives. A transfer
     * that is never written down is a transfer a restart cannot account for. */
    fun accepted(offer: Accepted) {
        val now = nowSeconds()
        rows.putTransfer(
            TransferRecord(
                streamId = offer.streamId,
                peerId = offer.peerId,
                name = offer.name,
                size = offer.size,
                received = 0L,
                fileSha256 = offer.fileSha256,
                direction = "received",
                status = TrustSql.STATUS_RECEIVING,
                generation = offer.generation,
                chunkSize = offer.chunkSize,
                partPath = offer.partPath,
                destPath = offer.destPath,
                durableOffset = 0L,
                prefixSha256 = "",
                protocolVersion = PairingEngine.PROTOCOL_VERSION.toLong(),
                createdAt = now,
                updatedAt = now,
            ),
            now,
        )
    }

    /** Record an outgoing transfer. It names the document rather than a staged file, because
     * this side stages nothing, and there is therefore no partial of ours for a sweep to
     * consider.
     *
     * `Sent.proven` is kept as what it is: this side's write position, recorded in `received`
     * as the hint startup recovery will offer. `durableOffset` stays at zero for the whole
     * life of an in-flight send, because nothing this device framed has been proved on
     * anybody's disk. Only the peer's verdict - which [stage] records as the whole file -
     * gives a sent row a durable offset. */
    fun sending(offer: Sent) {
        val now = nowSeconds()
        rows.putTransfer(
            TransferRecord(
                streamId = offer.streamId,
                peerId = offer.peerId,
                name = offer.name,
                size = offer.size,
                received = offer.proven,
                fileSha256 = offer.fileSha256,
                direction = "sent",
                status = TrustSql.STATUS_RECEIVING,
                generation = offer.generation,
                chunkSize = offer.chunkSize,
                partPath = "",
                destPath = offer.destPath,
                durableOffset = 0L,
                prefixSha256 = "",
                sourceRef = offer.sourceRef,
                protocolVersion = PairingEngine.PROTOCOL_VERSION.toLong(),
                createdAt = now,
                updatedAt = now,
            ),
            now,
        )
    }

    /**
     * Write one confirmed state change, and report whether the row was moved.
     *
     * The answer matters: a screen that shows `paused` while the database says nothing is the
     * exact disagreement a restart inherits. A delivered file is never re-labelled either -
     * a cancellation arriving after the rename would turn history into a claim that the
     * user's file did not arrive.
     */
    fun stage(
        streamId: Long,
        peerId: String,
        stage: String,
        bytes: Long,
        generation: Long,
        reason: String?,
    ): Boolean {
        val wanted = STAGE_STATUS[stage] ?: run {
            SessionLog.line(
                "udb-journal ts=${System.currentTimeMillis()} stream=$streamId " +
                    "ev=stage_unknown word=$stage",
            )
            return false
        }
        val existing = rows.getTransfer(streamId, peerId) ?: run {
            SessionLog.line(
                "udb-journal ts=${System.currentTimeMillis()} stream=$streamId " +
                    "ev=stage_missing_row word=$stage",
            )
            return false
        }
        if (existing.status == TrustSql.STATUS_COMPLETED && wanted != TrustSql.STATUS_COMPLETED) return true
        val now = nowSeconds()
        // For a `sent` row `received` is the write-position hint a restart will offer, and it is
        // cumulative across attempts: a resumed send that dies at the acceptance has framed
        // nothing *itself*, and writing that zero over the hint would settle a row the peer
        // still holds bytes for. A receive's count is this side's own bytes and moves freely in
        // both directions, because its truth is the staged file rather than a claim.
        val received = if (existing.direction == "sent") {
            maxOf(existing.received, bytes)
        } else {
            bytes
        }
        // The peer's verdict on every byte of the file is the only durability a sender is ever
        // handed, and that verdict is the whole file. Nothing else moves a sent row's durable
        // offset off zero - not the hint, and no mid-flight byte count. Mirrors `write_stage`
        // on the desktop.
        val proved = existing.direction == "sent" &&
            wanted == TrustSql.STATUS_COMPLETED &&
            existing.size > 0L &&
            bytes >= existing.size &&
            existing.fileSha256.isNotEmpty()
        rows.putTransfer(
            existing.copy(
                status = wanted,
                received = received,
                durableOffset = if (proved) existing.size else existing.durableOffset,
                prefixSha256 = if (proved) existing.fileSha256 else existing.prefixSha256,
                generation = if (generation != 0L) generation else existing.generation,
                reason = reason ?: existing.reason,
                completedAt = if (wanted == TrustSql.STATUS_COMPLETED && existing.completedAt == 0L) now else existing.completedAt,
                cancelledAt = if (wanted == TrustSql.STATUS_CANCELLED && existing.cancelledAt == 0L) now else existing.cancelledAt,
            ),
            now,
        )
        return true
    }

    /**
     * Take a row out of the resumable states for good, and say which proof was missing.
     *
     * A resume that cannot even be attempted - the document cannot be opened, the grant is
     * gone, the peer has no record of the stream - has to become a state rather than a toast
     * message: a row left `interrupted` is offered again at every startup, and the screen
     * keeps a Resume button for a transfer that cannot run. Mirrors `refuse` on the desktop.
     */
    fun refuse(streamId: Long, peerId: String, reason: String): Boolean {
        val existing = rows.getTransfer(streamId, peerId) ?: return false
        rows.putTransfer(
            existing.copy(
                status = STATUS_RECOVERY_REQUIRED,
                reason = reason,
                // The write-position hint is left as it was: it records what this side did,
                // and withdrawing a claim the peer never honoured would rewrite history.
                durableOffset = 0L,
                prefixSha256 = "",
            ),
            nowSeconds(),
        )
        return true
    }

    /** Record the digest this side computed for the source it is sending. */
    fun announcedDigest(streamId: Long, peerId: String, sha256: String): Boolean {
        val existing = rows.getTransfer(streamId, peerId) ?: return false
        rows.putTransfer(existing.copy(fileSha256 = sha256), nowSeconds())
        return true
    }

    /**
     * The durability seam for one transfer. Both hooks refuse - by throwing, which is how
     * [TransferReceiver] is told a promise could not be made - when there is no row to write
     * into: a checkpoint no row acknowledges is worse than no checkpoint, because the loop
     * would go on taking bytes this device cannot account for after a restart.
     */
    fun checkpoints(
        streamId: Long,
        peerId: String,
        intervalBytes: Long = CHECKPOINT_BYTES,
        observe: ((DurabilityEvent) -> Unit)? = null,
    ): DurableCheckpoints = DurableCheckpoints(
        commit = { proposal ->
            val existing = rows.getTransfer(streamId, peerId)
                ?: throw IllegalStateException(
                    "no journal row for stream $streamId: this checkpoint has no row to promise into",
                )
            val now = nowSeconds()
            rows.recordCheckpoint(
                streamId, peerId, proposal.offset, proposal.prefixSha256, proposal.generation, now,
            )
            rows.putTransfer(
                existing.copy(
                    durableOffset = proposal.offset,
                    prefixSha256 = proposal.prefixSha256,
                    generation = proposal.generation,
                ),
                now,
            )
        },
        intervalBytes = intervalBytes,
        observe = observe,
        publishing = { proof ->
            val existing = rows.getTransfer(streamId, peerId)
                ?: throw IllegalStateException(
                    "no journal row for stream $streamId: publication has no row to record",
                )
            rows.putTransfer(
                existing.copy(
                    status = STATUS_COMPLETING,
                    received = proof.size,
                    fileSha256 = proof.fileSha256,
                    generation = proof.generation,
                ),
                nowSeconds(),
            )
        },
    )

    /** One page of history, newest activity first. */
    fun page(limit: Long, offset: Long): List<TransferRecord> = rows.transfersPage(limit, offset)
}

/**
 * What this device can still reach of a document it meant to send.
 *
 * A document URI is not access, and a stored one is certainly not access after a restart.
 * This is the question asked to the platform rather than answered from the row, which is why
 * it is a port: the ContentResolver behind it cannot run in a JVM test, and the decision
 * made on its answers can.
 */
interface DocumentAccess {
    /** True only while the persistable grant this transfer was started under still exists. */
    fun isGranted(uri: String): Boolean

    /** The document's current length, or null when it cannot be opened at all. */
    fun sizeOf(uri: String): Long?

    /** The document's whole-file digest, read a piece at a time. Null if it cannot be read. */
    fun digestOf(uri: String): String?
}

/** The Android answer to `restore::PathSources`, for a source that lives in a content provider. */
class Documents(private val access: DocumentAccess) : Sources {

    override fun validate(record: TransferRecord): String? {
        val uri = record.sourceRef
        if (uri.isEmpty()) return "this transfer has no document reference to read from"
        if (record.fileSha256.isEmpty()) {
            return "the announced digest was never recorded for this transfer, so its " +
                "document cannot be revalidated"
        }
        // Asked before anything is opened: a permission the user took back is not a reason to
        // read through the framework and hope.
        if (!access.isGranted(uri)) return "the document permission this transfer needs is gone"
        val size = access.sizeOf(uri)
            ?: return "the document ${record.name} is gone from the provider that held it"
        if (size != record.size) {
            return "the document ${record.name} changed: it is $size bytes and the peer " +
                "was promised ${record.size}"
        }
        val digest = access.digestOf(uri)
            ?: return "the document ${record.name} could not be read"
        if (digest != record.fileSha256) {
            return "the document ${record.name} changed: its contents are no longer the " +
                "ones that were announced"
        }
        return null
    }
}

/** The resolver-backed [DocumentAccess] the application uses. Nothing here is a decision;
 * the decisions are in [Documents], where a test can reach them. */
class ResolverDocuments(private val context: android.content.Context) : DocumentAccess {

    override fun isGranted(uri: String): Boolean = try {
        // The list `persistedUriPermissions` is what survives a restart, and only a grant
        // this app took with FLAG_GRANT_PERSISTABLE_URI_PERMISSION appears in it. Whether the
        // document can still be *opened* is the next question, and `sizeOf` answers it; a
        // stale entry in this list is a "not yet", never a licence to read.
        context.contentResolver.persistedUriPermissions.any { permission ->
            permission.uri.toString() == uri && permission.isReadPermission
        }
    } catch (e: Exception) {
        // A content provider that will not answer is not a grant. Reported, never assumed.
        SessionLog.line(
            "udb-restore ts=${System.currentTimeMillis()} ev=grant_query_failed why=${e.message}",
        )
        false
    }

    override fun sizeOf(uri: String): Long? = try {
        context.contentResolver.openFileDescriptor(android.net.Uri.parse(uri), "r")?.use { it.statSize }
    } catch (e: Exception) {
        null
    }

    override fun digestOf(uri: String): String? {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1 shl 20)
        return try {
            val stream = context.contentResolver.openInputStream(android.net.Uri.parse(uri))
                ?: return null
            stream.use { input ->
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
}
