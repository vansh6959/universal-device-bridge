package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

/**
 * M5 durable checkpoints on the receiving half: what this device promises to its own
 * database, and when.
 *
 * Two clocks run in the receive loop, and keeping them apart is the point. Flow control
 * answers the wire - credit is paid as chunks are consumed, on M3's rhythm, because a
 * sender with no window stops moving. Durability answers the disk - an offset is promised
 * only after those same bytes have been flushed out of this side's buffer and handed to
 * storage. The M3 window is 1 MiB and the checkpoint interval is 4 MiB, so a loop that let
 * credit wait for a checkpoint would deadlock a sender that never agreed to wait.
 *
 * The crash cases die inside the witness - the thing that is told what happened and
 * changes nothing - at a named point of one checkpoint. What a restart would really find,
 * the staged file and the rows, is then handed to [Reconcile], so the recovery answer is
 * measured on the state instead of asserted about it.
 */
class DurableCheckpointTest {

    /** The engine narrates through `SessionLog`, whose default sink is Android's `Log`. */
    @Before
    fun captureSessionLog() {
        SessionLog.sink = { }
    }

    private fun shaHex(bytes: ByteArray): String = Protocol.hex(Protocol.sha256(bytes))

    private fun tempDir(name: String): File =
        File(System.getProperty("java.io.tmpdir"), "udb-m5-$name-${System.nanoTime()}")
            .apply { assertTrue(mkdirs()); deleteOnExit() }

    private fun offer(streamId: Long, size: Long, sha: String, chunkSize: Int = 8) =
        TransferOffer(streamId, "clip.bin", size, chunkSize, sha, 0L)

    private fun member(env: Protocol.Envelope, key: String): String? =
        ((env.payload as? Protocol.JsonValue.Obj)?.members?.get(key) as? Protocol.JsonValue.Num)?.literal

    private fun pieces(streamId: Long, payload: ByteArray, chunkSize: Int): List<Protocol.Chunk> =
        payload.toList().chunked(chunkSize).mapIndexed { i, part ->
            val bytes = part.toByteArray()
            Protocol.decodeChunk(
                Protocol.encodeChunk(streamId, i.toLong(), (i * chunkSize).toLong(),
                    (i + 1) * chunkSize >= payload.size, bytes)
            )
        }

    /** Which named point of a checkpoint the injected death happens at. */
    private enum class Point { BeforeSync, Synced, Committed }

    /** Thrown by the witness to stop the loop where a killed process would have stopped. */
    private class CrashHere(at: String) : RuntimeException("injected crash at $at")

    /** The rows, the promise log and the sync record a test watches through. */
    private inner class Ledger(val staged: File) {
        val events = CopyOnWriteArrayList<DurabilityEvent>()
        val rows = CopyOnWriteArrayList<CheckpointProposal>()
        val order = CopyOnWriteArrayList<String>()
        private var commits = 0
        private var sighted = 0

        /** Fail the nth commit (1-based); 0 never fails. */
        var refuseOn = 0

        /** The application's record that publication has begun, when the test wants one. */
        var publishing: ((CompletionProof) -> Unit)? = null

        /** Die in the witness at this point on its nth sighting (1-based). */
        var crashAt: Pair<Point, Int>? = null

        fun commit(p: CheckpointProposal) {
            // A promise is only ever for bytes this side has already handed to storage.
            // The write buffer here is ours, so unlike a length polled beside a foreign
            // writer this file's size is the truth at this moment.
            val held = staged.length()
            assertTrue("committed ${p.offset} bytes while the file holds $held", held >= p.offset)
            order.add("commit:${p.offset}")
            commits++
            if (commits == refuseOn) throw IllegalStateException("the checkpoint database refused")
            rows.add(p)
        }

        fun observe(ev: DurabilityEvent) {
            events.add(ev)
            val point = when (ev) {
                is DurabilityEvent.BeforeSync -> Point.BeforeSync
                is DurabilityEvent.Synced -> Point.Synced
                is DurabilityEvent.Committed -> Point.Committed
            }
            val (target, nth) = crashAt ?: return
            if (target == point && ++sighted >= nth) throw CrashHere("$point #$nth")
        }

        /** The rows newest first, the way the store returns them to the walk. */
        fun checkpoints(): List<Checkpoint> = rows.sortedByDescending { it.offset }
            .map { Checkpoint(it.offset, it.prefixSha256, it.generation, 0L) }

        fun offsets(): List<Long> = rows.map { it.offset }.sortedDescending()

        fun seam(intervalBytes: Long) = DurableCheckpoints(
            commit = { commit(it) },
            intervalBytes = intervalBytes,
            observe = { observe(it) },
            publishing = publishing,
            // A JVM process has no fsync to reach, so the operation is injected. That the
            // promise follows it is what `order` shows, and what the length above proves.
            syncToStorage = { order.add("sync:${it.name}") },
        )
    }

    private class Crashed(val ledger: Ledger, val staged: File, val length: Long)

    /** Run the receiving loop to an injected death, and report what a restart would find. */
    private fun crash(point: Point, nth: Int, streamId: Long): Crashed {
        val dir = tempDir("crash-${point.name}-$nth")
        val payload = ByteArray(64) { (it % 251).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        ledger.crashAt = point to nth
        var handed = 0
        val pieces = pieces(streamId, payload, 8)
        val raised = runCatching {
            TransferReceiver(dir).receiveChunks(
                offer = offer(streamId, payload.size.toLong(), shaHex(payload)),
                poll = { _ -> pieces.getOrNull(handed++) },
                out = { },
                idleTimeoutMillis = 500L,
                durability = ledger.seam(16),
            )
        }
        assertTrue(
            "the injected crash at $point #$nth has to stop the loop",
            raised.exceptionOrNull() is CrashHere,
        )
        assertFalse("a transfer that died publishes nothing", File(dir, "clip.bin").exists())
        return Crashed(ledger, staged, staged.length())
    }

    private fun resumable(verdict: StagedVerdict, at: Long, truncated: Boolean) {
        assertTrue("expected a resumable transfer, got $verdict", verdict is StagedVerdict.Resumable)
        val r = verdict as StagedVerdict.Resumable
        assertEquals("the resume offset is the promise, not the file", at, r.offset)
        assertEquals("and only the tail that was never promised goes", truncated, r.truncated)
    }

    // ---------------------------------------------------------------- the two clocks

    @Test
    fun everyCheckpointIsSyncedBeforeItIsCommittedAndCarriesTheBytesItDescribes() {
        val dir = tempDir("order")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        var handed = 0
        val stages = CopyOnWriteArrayList<String>()
        val pieces = pieces(700, payload, 8)
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(700, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { },
            idleTimeoutMillis = 500L,
            onStage = { stage, _ -> stages.add(stage) },
            durability = ledger.seam(16),
        )
        assertTrue("durability must not break a delivery: $outcome", outcome is TransferOutcome.Verified)
        assertEquals(
            "every chunk still reports its byte count: $stages",
            6,
            stages.count { it == "receiving" },
        )

        val expected = ArrayList<String>()
        for (offset in listOf(16L, 32L, 48L)) {
            expected.add(DurabilityEvent.BeforeSync(offset).toString())
            expected.add(DurabilityEvent.Synced(offset).toString())
            expected.add(DurabilityEvent.Committed(offset, shaHex(payload.copyOf(offset.toInt())), 1L).toString())
        }
        assertEquals(
            "BeforeSync, then Synced, then Committed, at the same offset, with the digest of " +
                "exactly those bytes",
            expected.joinToString(", "),
            ledger.events.joinToString(", "),
        )
        assertEquals(listOf(48L, 32L, 16L), ledger.offsets())
        assertFalse("the staged file became the destination", staged.exists())
    }

    @Test
    fun creditKeepsTheM3RhythmWhileDurableCheckpointsRun() {
        val dir = tempDir("credit")
        val payload = ByteArray(24 * 8) { (it % 7).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        val out = CopyOnWriteArrayList<Protocol.Envelope>()
        var handed = 0
        val pieces = pieces(701, payload, 8)
        TransferReceiver(dir).receiveChunks(
            offer = offer(701, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { out.add(it) },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(64),
        )

        val granted = out.filter { it.normalizedType() == Protocol.TYPE_TRANSFER_CREDIT }
            .mapNotNull { member(it, "chunks")?.toLong() }
        // Twenty-three of the twenty-four chunks are not the last, and a grant is paid for
        // every four consumed: the same list M3 measures with no durability attached.
        assertEquals(
            "credit must keep M3's rhythm",
            List((payload.size / 8 - 1) / CREDIT_GRANT_CHUNKS.toInt()) { CREDIT_GRANT_CHUNKS },
            granted,
        )
        assertEquals("and checkpoints kept their own rhythm", listOf(192L, 128L, 64L), ledger.offsets())
    }

    @Test
    fun everyPromiseFollowsAFileSync() {
        val dir = tempDir("fsync")
        val payload = ByteArray(24) { (it % 13).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        var handed = 0
        val pieces = pieces(702, payload, 8)
        TransferReceiver(dir).receiveChunks(
            offer = offer(702, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(8),
        )
        assertEquals(
            "a sync, then its promise, with nothing promised before it reached storage",
            listOf("sync:clip.bin.part", "commit:8", "sync:clip.bin.part", "commit:16",
                "sync:clip.bin.part", "commit:24"),
            ledger.order,
        )
    }

    // ---------------------------------------------------------------- the named crash points

    @Test
    fun aDeathBeforeTheSyncPromisesNothingItDidNotSync() {
        val after = crash(Point.BeforeSync, 3, 703)
        assertEquals(listOf(32L, 16L), after.ledger.offsets())
        // The witness died before the sync step of the third checkpoint ran: two promises
        // were made, and only twice was storage asked to keep what it had taken.
        assertEquals(
            "one sync per promise, and never a promise before its sync",
            listOf("sync:clip.bin.part", "commit:16", "sync:clip.bin.part", "commit:32"),
            after.ledger.order,
        )
        // Kotlin unwinding still drains this side's buffer on the way out, so the tail is on
        // the file even though the sync never was. A hard kill could leave less; neither
        // answer changes, and that is the point of resuming from the promise.
        assertEquals(48L, after.length)
        resumable(
            Reconcile.reconcileStaged(StagedTransfer(after.staged, 64L, 8L, "a".repeat(64), after.ledger.checkpoints())),
            at = 32L, truncated = true,
        )
        assertEquals("and the file is now the length that was promised", 32L, after.staged.length())
    }

    @Test
    fun aDeathBetweenTheSyncAndTheCommitLeavesAnUncommittedTail() {
        val after = crash(Point.Synced, 3, 704)
        assertEquals("the bytes reached storage...", 48L, after.length)
        assertEquals(listOf(32L, 16L), after.ledger.offsets())
        assertFalse("...and the database was never told", after.ledger.offsets().contains(48L))
        resumable(
            Reconcile.reconcileStaged(StagedTransfer(after.staged, 64L, 8L, "a".repeat(64), after.ledger.checkpoints())),
            at = 32L, truncated = true,
        )
        assertEquals("and the file is now the length that was promised", 32L, after.staged.length())
    }

    @Test
    fun aDeathAfterTheCommitLeavesFileAndDatabaseInAgreement() {
        val after = crash(Point.Committed, 3, 705)
        assertEquals(48L, after.length)
        assertEquals(
            "the promise is the last thing written, so a death after it loses nothing",
            listOf(48L, 32L, 16L),
            after.ledger.offsets(),
        )
        resumable(
            Reconcile.reconcileStaged(StagedTransfer(after.staged, 64L, 8L, "a".repeat(64), after.ledger.checkpoints())),
            at = 48L, truncated = false,
        )
    }

    @Test
    fun aDeathBeforeTheFirstCommitLeavesNothingToResumeFrom() {
        val after = crash(Point.BeforeSync, 1, 706)
        assertEquals(emptyList<Long>(), after.ledger.offsets())
        assertEquals("no sync had been asked for yet", emptyList<String>(), after.ledger.order)
        assertEquals("bytes on disk, and no digest that covers them", 16L, after.length)
        val verdict = Reconcile.reconcileStaged(
            StagedTransfer(after.staged, 64L, 8L, "a".repeat(64), after.ledger.checkpoints())
        )
        assertTrue(verdict is StagedVerdict.Unusable)
        val unusable = verdict as StagedVerdict.Unusable
        assertTrue(unusable.reason, unusable.reason.contains("no committed checkpoint"))
        assertFalse("unprovable bytes are dropped, not kept to trust", after.staged.exists())
        // Had the kill been harder the file would be empty instead, and the answer would be
        // "continue from zero" - which trusts no stored number either. `ReconcileTest` covers
        // that shape on a real empty file.
    }

    // ---------------------------------------------------------------- the forced points

    @Test
    fun aCompletedTransferEndsWithOneCheckpointForTheWholeFile() {
        val dir = tempDir("whole")
        val payload = ByteArray(24) { (it % 29).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        var handed = 0
        val pieces = pieces(707, payload, 8)
        // An interval this size never fires, so the only promise is the one the final chunk
        // forces: the row that lets a restart tell "complete, not yet published" from
        // "half a file".
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(707, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(Long.MAX_VALUE),
        )
        assertTrue("$outcome", outcome is TransferOutcome.Verified)
        assertEquals(
            listOf(DurabilityEvent.BeforeSync(24L), DurabilityEvent.Synced(24L), DurabilityEvent.Committed(24L, shaHex(payload), 1L)).joinToString(", "),
            ledger.events.joinToString(", "),
        )
        assertEquals(listOf(24L), ledger.offsets())
    }

    @Test
    fun aConfirmedPauseIsPromisedBeforeTheSenderIsAnswered() {
        val dir = tempDir("pause")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        val out = CopyOnWriteArrayList<Protocol.Envelope>()
        var wish = SessionConnection.WISH_RUNNING
        var handed = 0
        var boundaryAnswered = false
        val pieces = pieces(710, payload, 8)

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(710, payload.size.toLong(), shaHex(payload)),
            poll = { _ ->
                if (out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }) {
                    wish = SessionConnection.WISH_RUNNING
                }
                val mayHand = handed < 2 || out.any {
                    it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT && member(it, "generation") == "2"
                }
                if (mayHand && handed < pieces.size) {
                    pieces[handed++].also { if (handed == 2) wish = SessionConnection.WISH_PAUSED }
                } else {
                    null
                }
            },
            out = { env ->
                if (env.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK) {
                    // Read the rows at the moment the sender is told this side is safe to
                    // stop. The answer must not be able to outrun the promise it describes.
                    ledger.order.add("pause_ok:" + ledger.offsets().joinToString("-"))
                }
                out.add(env)
            },
            idleTimeoutMillis = 1_000L,
            wish = { wish },
            setWish = { wish = it },
            awaitControl = {
                val asked = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE }
                when {
                    asked && !boundaryAnswered -> {
                        boundaryAnswered = true
                        ControlEvent.Paused(16L, 1)
                    }
                    else -> null
                }
            },
            durability = ledger.seam(Long.MAX_VALUE),
        )
        assertTrue("the paused-and-resumed file must verify: $outcome", outcome is TransferOutcome.Verified)
        val confirmed = out.first { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }
        assertEquals(16L, member(confirmed, "offset")?.toLong())
        assertTrue(
            "a pause the user can see is a pause that is already durable: ${ledger.order}",
            ledger.order.contains("pause_ok:16"),
        )
        assertEquals(listOf(48L, 16L), ledger.offsets())
        // The promise's digest comes from the running hash; the park record's from the disk.
        // They have to agree, or `MessageDigest.clone()` is not what this assumes.
        assertEquals(shaHex(payload.copyOf(16)), ledger.rows.first { it.offset == 16L }.prefixSha256)
        assertEquals("the epoch in force when those bytes arrived", 1L, ledger.rows.first { it.offset == 16L }.generation)
        assertEquals(
            "and after the resume the promise carries the new epoch",
            2L,
            ledger.rows.first { it.offset == 48L }.generation,
        )
    }

    @Test
    fun anInterruptionAfterAResumePromisesTheBytesItJustTook() {
        val dir = tempDir("interrupt")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        val out = CopyOnWriteArrayList<Protocol.Envelope>()
        var wish = SessionConnection.WISH_RUNNING
        var handed = 0
        var boundaryAnswered = false
        val pieces = pieces(711, payload, 8)

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(711, payload.size.toLong(), shaHex(payload)),
            poll = { _ ->
                if (out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK }) {
                    wish = SessionConnection.WISH_RUNNING
                }
                val mayHand = handed < 2 || out.any {
                    it.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT && member(it, "generation") == "2"
                }
                // After the resume, three chunks arrive and then nobody is left to send more.
                if (mayHand && handed < 5) {
                    pieces[handed++].also { if (handed == 2) wish = SessionConnection.WISH_PAUSED }
                } else {
                    null
                }
            },
            out = { out.add(it) },
            idleTimeoutMillis = 600L,
            wish = { wish },
            setWish = { wish = it },
            awaitControl = {
                val asked = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE }
                when {
                    asked && !boundaryAnswered -> {
                        boundaryAnswered = true
                        ControlEvent.Paused(16L, 1)
                    }
                    handed >= 5 -> ControlEvent.SessionLost
                    else -> null
                }
            },
            durability = ledger.seam(Long.MAX_VALUE),
        )

        assertTrue(
            "a dead session behind a confirmed pause is an interruption: $outcome",
            outcome is TransferOutcome.Interrupted,
        )
        val interrupted = outcome as TransferOutcome.Interrupted
        assertEquals("and the record hands on every byte it kept", 40L, interrupted.parked.written)
        assertEquals(shaHex(payload.copyOf(40)), interrupted.parked.prefixSha256)
        assertEquals(listOf(40L, 16L), ledger.offsets())
        assertEquals(
            "the row carries the epoch its bytes arrived in, so a stale resume cannot use it",
            2L,
            ledger.rows.first { it.offset == 40L }.generation,
        )
        assertTrue("the kept partial is the promised length", staged.length() == 40L)
        assertFalse("and nothing was published", File(dir, "clip.bin").exists())
    }

    @Test
    fun anInterruptionWhilePausedPromisesItsOffsetOnce() {
        // This is the state a restarted application is actually handed: the user paused, the
        // peer died, and the engine kept the partial. The pause had already promised those
        // bytes, so the interruption must not promise them a second time - and the one row
        // that exists has to be enough for recovery to continue from.
        val dir = tempDir("pause-died")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        val out = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        var wish = SessionConnection.WISH_RUNNING
        var handed = 0
        var boundaryAnswered = false
        val pieces = pieces(709, payload, 8)

        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(709, payload.size.toLong(), shaHex(payload)),
            poll = { _ ->
                if (handed < 2) {
                    pieces[handed++].also { if (handed == 2) wish = SessionConnection.WISH_PAUSED }
                } else {
                    null
                }
            },
            out = { out.add(it) },
            idleTimeoutMillis = 600L,
            wish = { wish },
            setWish = { wish = it },
            awaitControl = {
                val asked = out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE }
                when {
                    asked && !boundaryAnswered -> {
                        boundaryAnswered = true
                        ControlEvent.Paused(16L, 1)
                    }
                    out.any { it.normalizedType() == Protocol.TYPE_TRANSFER_PAUSE_OK } ->
                        ControlEvent.SessionLost
                    else -> null
                }
            },
            durability = ledger.seam(Long.MAX_VALUE),
        )

        assertTrue("a dead peer while paused is an interruption: $outcome", outcome is TransferOutcome.Interrupted)
        val interrupted = outcome as TransferOutcome.Interrupted
        assertEquals(16L, interrupted.parked.written)
        assertEquals(shaHex(payload.copyOf(16)), interrupted.parked.prefixSha256)
        assertEquals(
            "the interruption must not promise the paused offset a second time: ${ledger.events}",
            3,
            ledger.events.size,
        )
        assertEquals(listOf(16L), ledger.offsets())
        assertTrue("a partial with a promise behind it is kept for a deliberate resume", staged.exists())
        assertEquals(16L, staged.length())
        assertFalse("and still nothing is published", File(dir, "clip.bin").exists())

        val verdict = Reconcile.reconcileStaged(
            StagedTransfer(staged, payload.size.toLong(), 8L, shaHex(payload), ledger.checkpoints())
        )
        resumable(verdict, at = 16L, truncated = false)
    }

    // ---------------------------------------------------------------- refusal

    @Test
    fun aDatabaseThatRefusesACheckpointStopsTheTransferAndKeepsNothing() {
        val dir = tempDir("refused")
        val payload = ByteArray(48) { (it % 61).toByte() }
        val staged = File(dir, "clip.bin.part")
        val ledger = Ledger(staged)
        ledger.refuseOn = 2
        var handed = 0
        val pieces = pieces(712, payload, 8)
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(712, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(16),
        )
        // Continuing would mean accepting bytes this device cannot account for after a
        // restart. The honest answer is to stop, publish nothing, and keep nothing that
        // could be mistaken for progress.
        assertTrue("a refused promise ends the transfer: $outcome", outcome is TransferOutcome.Failed)
        val why = (outcome as TransferOutcome.Failed).reason
        assertTrue("refused must be the reason: $why", why.contains("refused"))
        assertFalse("nothing unaccounted-for is left behind to be trusted", staged.exists())
        assertFalse("and nothing is published", File(dir, "clip.bin").exists())
        assertEquals("the first checkpoint stands, the second one does not", listOf(16L), ledger.offsets())
        assertFalse(
            "and the refused offset was never marked committed",
            ledger.events.any { it is DurabilityEvent.Committed && it.offset == 32L },
        )
    }

    // ---------------------------------------------------------------- publication

    @Test
    fun aVerifiedFileIsRecordedCompletingBeforeItIsNamed() {
        // Publication is the commit point, so the row has to say `completing` while the
        // bytes are still staged. A death in that window is then recovered as "finish
        // publishing this" rather than as "resume from a number nobody can prove".
        val dir = tempDir("publishing")
        val payload = ByteArray(64) { (it % 251).toByte() }
        val staged = File(dir, "clip.bin.part")
        val final = File(dir, "clip.bin")
        val ledger = Ledger(staged)
        val seen = CopyOnWriteArrayList<String>()
        ledger.publishing = { proof ->
            assertTrue(
                "the hook must run while the bytes are still staged",
                staged.exists() && !final.exists(),
            )
            seen.add("publishing:${proof.size}:${proof.fileSha256.take(8)}")
            assertEquals("the epoch in force is vouched for too", 1L, proof.generation)
        }
        var handed = 0
        val pieces = pieces(713, payload, 8)
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(713, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(Long.MAX_VALUE),
        )
        assertTrue("a file that verifies is still delivered: $outcome", outcome is TransferOutcome.Verified)
        assertEquals(
            "exactly one publishing record, with the size and digest it is vouching for",
            listOf("publishing:64:${shaHex(payload).take(8)}"),
            seen.toList(),
        )
        assertTrue("and the delivery happened", payload.contentEquals(final.readBytes()))
        assertFalse("the staged name is gone, as it was before M5", staged.exists())
    }

    @Test
    fun aTransferThatCannotRecordCompletingPublishesNothing() {
        val dir = tempDir("publish-refused")
        val payload = ByteArray(64) { (it % 197).toByte() }
        val staged = File(dir, "clip.bin.part")
        val final = File(dir, "clip.bin")
        val ledger = Ledger(staged)
        ledger.publishing = { throw IllegalStateException("injected: the application cannot record completing") }
        var handed = 0
        val out = CopyOnWriteArrayList<Protocol.Envelope>()
        val pieces = pieces(714, payload, 8)
        val outcome = TransferReceiver(dir).receiveChunks(
            offer = offer(714, payload.size.toLong(), shaHex(payload)),
            poll = { _ -> pieces.getOrNull(handed++) },
            out = { out.add(it) },
            idleTimeoutMillis = 500L,
            durability = ledger.seam(Long.MAX_VALUE),
        )
        assertTrue("no record, no publication: $outcome", outcome is TransferOutcome.Failed)
        val why = (outcome as TransferOutcome.Failed).reason
        assertTrue("the refusal is the reason: $why", why.contains("completing"))
        assertFalse("a file no row will ever claim is not delivered in secret", final.exists())
        assertFalse("and its bytes are not left behind to be trusted later", staged.exists())
        assertEquals(
            "the checkpoint that proved the whole file arrived still stands",
            listOf(64L),
            ledger.offsets(),
        )
        val result = out.last { it.normalizedType() == Protocol.TYPE_TRANSFER_RESULT }
        val message = ((result.payload as? Protocol.JsonValue.Obj)?.members?.get("message") as? Protocol.JsonValue.Str)?.value ?: ""
        assertTrue("and the sender is told the same thing: $message", message.contains("could not be recorded"))
    }
}
