package app.udb.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * The receiving half of a file transfer - the rules this device applies before it
 * writes a single byte, while it writes, and before it publishes anything.
 *
 * A receiver cannot check the sender's arithmetic, so it checks its own: the
 * offset must continue the file, the sequence number must agree with that offset,
 * the chunk digest must match the chunk, the stream must be the one it accepted,
 * and the whole-file digest is computed from the bytes actually on disk. A
 * refusal, a truncation or a corruption leaves no file that could be mistaken
 * for a complete one.
 */
class TransferReceiverTest {

    /**
     * `SessionLog.sink` is one global, and its default writes to `android.util.Log`, which a
     * JVM test cannot reach. Every other suite here captures it in a `@Before`; this class did
     * not, so it passed only while some earlier class happened to leave the sink captured -
     * and the two tests that log a refusal failed the moment the order changed.
     */
    @Before
    fun captureSessionLog() {
        SessionLog.sink = { }
    }

    private fun dir(): File = Files.createTempDirectory("udb-recv").toFile().apply { deleteOnExit() }

    private fun offer(
        streamId: Long = 7,
        name: String = "photo.bin",
        size: Long,
        chunkSize: Int = 8,
        sha: String = "0".repeat(64),
        resumeFrom: Long = 0,
    ) = TransferOffer(streamId, name, size, chunkSize, sha, resumeFrom)

    private fun chunks(vararg pieces: Pair<Long, ByteArray>): List<Protocol.Chunk> =
        pieces.mapIndexed { i, (offset, data) ->
            Protocol.decodeChunk(
                Protocol.encodeChunk(7, i.toLong(), offset, i == pieces.size - 1, data)
            )
        }

    private fun shaHex(bytes: ByteArray): String = Protocol.hex(Protocol.sha256(bytes))

    // ---------------------------------------------------------------- names

    @Test
    fun sanitisesNamesThatTryToEscapeTheDirectory() {
        assertEquals("passwd", sanitizeTransferName("../../etc/passwd"))
        assertEquals("x.dll", sanitizeTransferName("..\\..\\windows\\system32\\x.dll"))
        assertEquals("c.txt", sanitizeTransferName("a/b/c.txt"))
        assertEquals("name.bin", sanitizeTransferName("/absolute/name.bin"))
        assertEquals("file.bin", sanitizeTransferName("."))
        assertEquals("file.bin", sanitizeTransferName(".."))
        assertEquals("file.bin", sanitizeTransferName(""))
        assertEquals("good name.txt", sanitizeTransferName("good name.txt"))
        val stripped = sanitizeTransferName("bad\tname\u0000.bin")
        assertFalse(stripped.contains('\t'))
        assertFalse(stripped.contains('\u0000'))
        // Never longer than the bound, whatever the sender sends.
        assertTrue(sanitizeTransferName("z".repeat(900)).length <= 200)
    }

    @Test
    fun parsesTheOfferFromTheWireEnvelope() {
        // Key names are Rust's serde field names; a rename on either side must
        // show up here rather than silently defaulting a field.
        val env = Protocol.Envelope(
            1,
            Protocol.TYPE_TRANSFER_BEGIN,
            "begin-7",
            0L,
            Protocol.JsonValue.Obj(
                mapOf(
                    "stream_id" to Protocol.JsonValue.of(7L),
                    "name" to Protocol.JsonValue.of("note.txt"),
                    "size" to Protocol.JsonValue.of(12L),
                    "chunk_size" to Protocol.JsonValue.of(4096),
                    "file_sha256" to Protocol.JsonValue.of("a".repeat(64)),
                    "resume_from" to Protocol.JsonValue.of(0L),
                    "mime" to Protocol.JsonValue.JsonNull,
                )
            ),
        )
        val parsed = TransferReceiver(dir()).offerFrom(env)
        assertNotNull(parsed)
        assertEquals(7L, parsed!!.streamId)
        assertEquals("note.txt", parsed.name)
        assertEquals(12L, parsed.size)
        assertEquals(4096, parsed.chunkSize)
        assertEquals("a".repeat(64), parsed.fileSha256)
        assertEquals(0L, parsed.resumeFrom)
    }

    @Test
    fun aMissingOrWrongTypePayloadIsNotAnOffer() {
        val receiver = TransferReceiver(dir())
        val wrongType = Protocol.Envelope(1, Protocol.TYPE_PING, "p", 0L, Protocol.JsonValue.JsonNull)
        assertNull(receiver.offerFrom(wrongType))
        val noFields = Protocol.Envelope(
            1, Protocol.TYPE_TRANSFER_BEGIN, "b", 0L, Protocol.JsonValue.Obj(emptyMap())
        )
        assertNull(receiver.offerFrom(noFields))
    }

    // ------------------------------------------------------------------ gate

    @Test
    fun refusesAResumedTransferBecauseRecoveryIsNotImplemented() {
        val reason = TransferReceiver(dir()).check(offer(size = 16, resumeFrom = 8))
        assertNotNull("a resume must be refused rather than half-done", reason)
        assertTrue(reason!!.contains("resume", ignoreCase = true))
    }

    @Test
    fun refusesAnImplausibleDeclaredSizeAndZeroChunkSize() {
        val receiver = TransferReceiver(dir())
        assertNotNull(receiver.check(offer(size = MAX_RECEIVE_BYTES + 1)))
        assertNotNull(receiver.check(offer(size = 0, chunkSize = 0)))
        assertNull(receiver.check(offer(size = 16)))
    }

    @Test
    fun refusesADeclaredDigestThatIsNotASha256() {
        val receiver = TransferReceiver(dir())
        assertNotNull(receiver.check(offer(size = 4, sha = "not-a-digest")))
        assertNotNull(receiver.check(offer(size = 4, sha = "a".repeat(63))))
        assertNull(receiver.check(offer(size = 4, sha = "a".repeat(64))))
    }

    // --------------------------------------------------------------- success

    @Test
    fun publishesOnlyAfterVerifyingAndComputesItsOwnDigest() {
        val directory = dir()
        val receiver = TransferReceiver(directory)
        val payload = "01234567".toByteArray()
        val outcome = receiver.receive(
            offer(size = payload.size.toLong(), sha = shaHex(payload)),
            chunks(0L to payload),
        )
        assertTrue("expected a verification, got $outcome", outcome is TransferOutcome.Verified)
        val verified = outcome as TransferOutcome.Verified
        assertEquals(shaHex(payload), verified.sha256)
        assertEquals(payload.size.toLong(), verified.bytes)
        assertArrayEquals(payload, verified.file.readBytes())
        // Only the published file exists: the staging file is gone.
        assertEquals(listOf("photo.bin"), directory.list()?.sorted())
    }

    @Test
    fun emptyFileIsVerifiedAndPublished() {
        val directory = dir()
        val receiver = TransferReceiver(directory)
        val empty = ByteArray(0)
        val outcome = receiver.receive(
            offer(size = 0, sha = shaHex(empty)),
            chunks(0L to empty),
        )
        assertTrue("$outcome", outcome is TransferOutcome.Verified)
        val verified = outcome as TransferOutcome.Verified
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", verified.sha256)
        assertEquals(0L, verified.bytes)
        assertTrue(verified.file.exists())
    }

    @Test
    fun aTwoHundredFiftySixKibBinaryFileVerifiesAcrossManyChunks() {
        val directory = dir()
        val receiver = TransferReceiver(directory)
        val payload = ByteArray(256 * 1024) { (it % 251).toByte() }
        val chunkSize = 64 * 1024
        val pieces = payload.asList().chunked(chunkSize).map { it.toByteArray() }
        val encoded = pieces.mapIndexed { i, piece ->
            Protocol.decodeChunk(
                Protocol.encodeChunk(
                    7,
                    i.toLong(),
                    (i.toLong() * chunkSize),
                    i == pieces.size - 1,
                    piece,
                )
            )
        }
        val outcome = receiver.receive(
            offer(size = payload.size.toLong(), chunkSize = chunkSize, sha = shaHex(payload)),
            encoded,
        )
        assertTrue("$outcome", outcome is TransferOutcome.Verified)
        val verified = outcome as TransferOutcome.Verified
        assertEquals(shaHex(payload), verified.sha256)
        assertArrayEquals(payload, verified.file.readBytes())
    }


    @Test
    fun doesNotOverwriteAnExistingFile() {
        val directory = dir()
        File(directory, "photo.bin").writeBytes("the original".toByteArray())
        val receiver = TransferReceiver(directory)
        val payload = "the incoming".toByteArray()
        val outcome = receiver.receive(
            offer(size = payload.size.toLong(), sha = shaHex(payload)),
            chunks(0L to payload),
        )
        val verified = outcome as TransferOutcome.Verified
        assertEquals("the original", File(directory, "photo.bin").readText())
        assertTrue("a collision must take a new name: ${verified.file}", verified.file.name != "photo.bin")
        assertEquals("the incoming", verified.file.readText())
    }

    // ---------------------------------------------------------------- refusal

    private fun expectFailure(directory: File, outcome: TransferOutcome, publishedName: String = "photo.bin") {
        assertTrue("expected a failure, got $outcome", outcome is TransferOutcome.Failed)
        assertFalse("a failed transfer must not publish", File(directory, publishedName).exists())
        assertEquals(
            "a failed transfer must not leave a staged file either",
            emptyList<String>(),
            directory.list()?.sorted(),
        )
    }

    @Test
    fun declaresFailureWhenTheDigestDoesNotMatchAndKeepsNoPartialFile() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val outcome = TransferReceiver(directory).receive(
            // The sender declared the digest of different content.
            offer(size = payload.size.toLong(), sha = shaHex("different".toByteArray())),
            chunks(0L to payload),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsATamperedChunk() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val tampered = Protocol.decodeChunk(Protocol.encodeChunk(7, 0, 0, true, payload))
            .let { Protocol.encodeChunk(7, 0, 0, true, it.data.copyOf().also { d -> d[2] = (d[2] + 1).toByte() }) }
        // The digest inside the frame no longer matches its payload.
        val chunk = Protocol.decodeChunk(tampered)
        val outcome = TransferReceiver(directory).receive(
            offer(size = payload.size.toLong(), sha = shaHex(payload)),
            listOf(chunk),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsADuplicateChunk() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val first = chunks(0L to payload.take(4).toByteArray())[0]
        val outcome = TransferReceiver(directory).receive(
            offer(size = 8, chunkSize = 4, sha = shaHex(payload)),
            listOf(first, first, Protocol.decodeChunk(Protocol.encodeChunk(7, 1, 4, true, payload.copyOfRange(4, 8)))),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsAWrongOffset() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val outcome = TransferReceiver(directory).receive(
            offer(size = 8, chunkSize = 4, sha = shaHex(payload)),
            listOf(
                Protocol.decodeChunk(Protocol.encodeChunk(7, 0, 0, false, payload.copyOfRange(0, 4))),
                // Correct sequence, but the offset skips a byte.
                Protocol.decodeChunk(Protocol.encodeChunk(7, 1, 5, true, payload.copyOfRange(4, 8))),
            ),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsAWrongSequenceNumber() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val outcome = TransferReceiver(directory).receive(
            offer(size = 8, chunkSize = 4, sha = shaHex(payload)),
            listOf(
                Protocol.decodeChunk(Protocol.encodeChunk(7, 0, 0, false, payload.copyOfRange(0, 4))),
                // Offset continues correctly; the sequence number jumps.
                Protocol.decodeChunk(Protocol.encodeChunk(7, 9, 4, true, payload.copyOfRange(4, 8))),
            ),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsAnUnexpectedStreamId() {
        val directory = dir()
        val payload = "0123".toByteArray()
        val foreignStream = Protocol.decodeChunk(Protocol.encodeChunk(8, 0, 0, true, payload))
        val outcome = TransferReceiver(directory).receive(
            offer(streamId = 7, size = payload.size.toLong(), sha = shaHex(payload)),
            listOf(foreignStream),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsFewerBytesThanDeclared() {
        val directory = dir()
        val payload = "0123".toByteArray()
        // Declares 64 bytes, sends 4.
        val outcome = TransferReceiver(directory).receive(
            offer(size = 64, sha = shaHex("x".repeat(64).toByteArray())),
            chunks(0L to payload),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun rejectsAChunkLargerThanTheAllowedMaximum() {
        val directory = dir()
        val big = ByteArray(MAX_CHUNK_BYTES + 1)
        val outcome = TransferReceiver(directory).receive(
            offer(size = big.size.toLong(), chunkSize = big.size, sha = shaHex(big)),
            chunks(0L to big),
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun aTransferTheSenderAbandonsLeavesNoFileBehind() {
        val directory = dir()
        val payload = "01234567".toByteArray()
        val receiver = TransferReceiver(directory)
        // The consumer reports the sender cancelled after the first chunk.
        val first = chunks(0L to payload.take(4).toByteArray())[0]
        var polls = 0
        val outcome = receiver.receiveChunks(
            offer(size = 8, chunkSize = 4, sha = shaHex(payload)),
            poll = {
                polls++
                if (polls == 1) first else null
            },
            cancelled = { polls > 1 },
            out = {}, idleTimeoutMillis = 300,
        )
        expectFailure(directory, outcome)
    }

    @Test
    fun aStalledTransferGivesUpInsteadOfWaitingForever() {
        val directory = dir()
        val receiver = TransferReceiver(directory)
        val outcome = receiver.receiveChunks(
            offer(size = 8, chunkSize = 4, sha = "0".repeat(64)),
            poll = { null },
            cancelled = { false },
            out = {}, idleTimeoutMillis = 300,
        )
        assertTrue("a stalled transfer must fail, got $outcome", outcome is TransferOutcome.Failed)
        assertEquals(emptyList<String>(), directory.list()?.sorted())
    }

    // ------------------------------------------------------- envelope builders

    @Test
    fun acceptanceAndResultEnvelopesCarryTheStreamAndDecodeBack() {
        val receiver = TransferReceiver(dir())
        val o = offer(size = 8, sha = "b".repeat(64))
        val accept = receiver.acceptEnvelope(o, true, null)
        assertEquals(Protocol.TYPE_TRANSFER_ACCEPT, accept.type)
        assertEquals("accept-7-0-0", accept.id)
        val payload = accept.payload as Protocol.JsonValue.Obj
        assertEquals(7L, (payload.members["stream_id"] as Protocol.JsonValue.Num).literal.toLong())
        assertEquals(true, (payload.members["accepted"] as Protocol.JsonValue.Bool).value)

        val declined = receiver.acceptEnvelope(o, false, "user declined")
        val dm = declined.payload as Protocol.JsonValue.Obj
        assertEquals(false, (dm.members["accepted"] as Protocol.JsonValue.Bool).value)
        assertEquals("user declined", (dm.members["reason"] as Protocol.JsonValue.Str).value)

        val result = receiver.resultEnvelope(o, true, "c".repeat(64), 8L, "verified")
        assertEquals(Protocol.TYPE_TRANSFER_RESULT, result.type)
        val rm = result.payload as Protocol.JsonValue.Obj
        assertEquals("c".repeat(64), (rm.members["actual_sha256"] as Protocol.JsonValue.Str).value)
        assertEquals(8L, (rm.members["received_bytes"] as Protocol.JsonValue.Num).literal.toLong())
    }

    @Test
    fun anAcceptanceIsWrittenBeforeAnyByteAndNothingIsWrittenBeforeIt() {
        // The receiver must not create a staged file while the user is still
        // deciding: `check` and the UI accept happen before any file exists.
        val directory = dir()
        val receiver = TransferReceiver(directory)
        val o = offer(size = 8, sha = "0".repeat(64))
        assertNull(receiver.check(o))
        assertEquals(emptyList<String>(), directory.list()?.sorted())
    }

    // ------------------------------------------------------------- flow control

    @Test
    fun acceptanceNamesItsWindowAndRefusalNamesNone() {
        val receiver = TransferReceiver(dir())
        val o = offer(size = 8, sha = "b".repeat(64))
        val accepted = (receiver.acceptEnvelope(o, true, null).payload as Protocol.JsonValue.Obj)
            .members
        assertEquals(
            "a yes must say how much this side can hold",
            TRANSFER_WINDOW_CHUNKS.toLong(),
            (accepted["window_chunks"] as Protocol.JsonValue.Num).literal.toLong(),
        )
        val refused = (receiver.acceptEnvelope(o, false, "no").payload as Protocol.JsonValue.Obj)
            .members
        assertEquals(0L, (refused["window_chunks"] as Protocol.JsonValue.Num).literal.toLong())
    }

    @Test
    fun theReceiverGrantsCreditAsItConsumesChunks() {
        val payload = ByteArray(32) { (it % 7).toByte() }
        val pieces = payload.toList().chunked(4).map { it.toByteArray() }
        val queue = ArrayDeque<Protocol.Chunk>()
        pieces.forEachIndexed { i, piece ->
            queue.add(
                Protocol.decodeChunk(
                    Protocol.encodeChunk(7, i.toLong(), (i * 4).toLong(), i == pieces.size - 1, piece)
                )
            )
        }
        val sent = java.util.concurrent.CopyOnWriteArrayList<Protocol.Envelope>()
        val outcome = TransferReceiver(dir()).receiveChunks(
            offer(size = 32, chunkSize = 4, sha = shaHex(payload)),
            poll = { queue.removeFirstOrNull() },
            cancelled = { false },
            out = { sent.add(it) },
        )
        assertTrue("the file must arrive: $outcome", outcome is TransferOutcome.Verified)
        val credits = sent.filter { it.normalizedType() == Protocol.TYPE_TRANSFER_CREDIT }
        assertEquals("one grant per  consumed chunks", 1, credits.size)
        val members = (credits.first().payload as Protocol.JsonValue.Obj).members
        assertEquals(7L, (members["stream_id"] as Protocol.JsonValue.Num).literal.toLong())
        assertEquals(
            CREDIT_GRANT_CHUNKS,
            (members["chunks"] as Protocol.JsonValue.Num).literal.toLong(),
        )
    }

    @Test
    fun aChunkFromAnotherStreamIsIgnoredAndTheFileStillCompletes() {
        val payload = ByteArray(8) { it.toByte() }
        val queue = ArrayDeque<Protocol.Chunk>()
        // A leftover from a transfer the sender abandoned, then this stream's bytes.
        queue.add(Protocol.decodeChunk(Protocol.encodeChunk(99, 0, 0, true, "XXXX".toByteArray())))
        payload.toList().chunked(4).map { it.toByteArray() }.forEachIndexed { i, piece ->
            queue.add(
                Protocol.decodeChunk(
                    Protocol.encodeChunk(7, i.toLong(), (i * 4).toLong(), i == 1, piece)
                )
            )
        }
        val directory = dir()
        val outcome = TransferReceiver(directory).receiveChunks(
            offer(name = "kept.bin", size = 8, chunkSize = 4, sha = shaHex(payload)),
            poll = { queue.removeFirstOrNull() },
            cancelled = { false },
            out = {},
        )
        val verified = outcome as? TransferOutcome.Verified
        assertNotNull("a foreign chunk must not fail this file: $outcome", verified)
        assertArrayEquals(payload, File(directory, "kept.bin").readBytes())
    }

    // ------------------------------------------------------ a peer that dies is not a cancel

    @Test
    fun aSenderWhoseProcessDiedIsAnInterruptionAndNotACancellation() {
        // The application's `cancelled` predicate answers true the moment the session state
        // drops, which is exactly what a killed sender does. #66's Test 3 caught this on the
        // receiving half: the phone wrote `ev=cancelled reason=cancelled by sender`, parked
        // nothing and left 8,388,608 proved bytes unresumable - while its own journal row said
        // `cancelled`, a state the sweep deletes the partial of. A dead process is not a person
        // who pressed cancel, and the sender side already asks `sessionGone` first for this
        // reason (`513c245`).
        val payload = ByteArray(32) { (it % 11).toByte() }
        val queue = ArrayDeque<Protocol.Chunk>()
        // Four of eight chunks arrive; then the sender is gone and nothing more ever comes.
        payload.toList().chunked(4).map { it.toByteArray() }.take(4).forEachIndexed { i, piece ->
            queue.add(
                Protocol.decodeChunk(
                    Protocol.encodeChunk(7, i.toLong(), (i * 4).toLong(), false, piece)
                )
            )
        }
        val directory = dir()
        val outcome = TransferReceiver(directory).receiveChunks(
            offer(name = "dying.bin", size = 32, chunkSize = 4, sha = shaHex(payload)),
            poll = { queue.removeFirstOrNull() },
            cancelled = { true },
            out = {},
            idleTimeoutMillis = 400,
            sessionGone = { true },
        )
        val interrupted = outcome as? TransferOutcome.Interrupted
        assertNotNull(
            "a peer whose process died must leave resumable bytes, not a cancellation: $outcome",
            interrupted,
        )
        interrupted!!
        assertEquals("the bytes that really arrived are the resume offset", 16L, interrupted.written)
        assertEquals(16L, interrupted.parked.written)
        assertEquals(
            "and the parked proof is the digest of exactly those bytes",
            shaHex(payload.sliceArray(0 until 16)),
            interrupted.parked.prefixSha256,
        )
        assertTrue(
            "the staged file stays, because a resume appends to it",
            interrupted.parked.partFile.isFile,
        )
        assertEquals(16L, interrupted.parked.partFile.length())
        assertFalse(
            "nothing is published from a half file",
            File(directory, "dying.bin").exists(),
        )
    }

    @Test
    fun aRealCancellationStillCancelsWhenTheSessionIsAlive() {
        // The other half of the same rule: a press on this screen, or a cancel frame from a
        // peer that is still connected, is a cancellation and keeps nothing. Ordering the two
        // facts wrongly in either direction costs the user either their choice or their bytes.
        val payload = ByteArray(32) { (it % 13).toByte() }
        val queue = ArrayDeque<Protocol.Chunk>()
        payload.toList().chunked(4).map { it.toByteArray() }.take(2).forEachIndexed { i, piece ->
            queue.add(
                Protocol.decodeChunk(
                    Protocol.encodeChunk(7, i.toLong(), (i * 4).toLong(), false, piece)
                )
            )
        }
        val outcome = TransferReceiver(dir()).receiveChunks(
            offer(name = "cancelled.bin", size = 32, chunkSize = 4, sha = shaHex(payload)),
            poll = { queue.removeFirstOrNull() },
            cancelled = { true },
            out = {},
            idleTimeoutMillis = 400,
            sessionGone = { false },
        )
        val failed = outcome as? TransferOutcome.Failed
        assertNotNull("a live session and a cancel wish is a cancellation: $outcome", failed)
        failed!!
        assertTrue(failed.reason, failed.reason.contains("cancel"))
    }
}
