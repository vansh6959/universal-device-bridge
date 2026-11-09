package app.udb.android

import android.content.Context
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File
import java.io.InterruptedIOException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** A nearby device as seen by NSD only. Never carries a state above `AVAILABLE`. */
data class NearbyDevice(
    val deviceId: String,
    val name: String,
    val platform: String,
    val endpoint: String?,
    val capabilities: List<String>,
    val protocolVersion: Int,
    val isPaired: Boolean,
)

/** What the pairing screen shows while a run is in flight. */
data class PairingProgress(
    /** The real phase, rendered as a step, never a fake percentage. */
    val phase: String,
    val state: DeviceState,
    val peer: PeerInfo? = null,
    val awaitingApproval: Boolean = false,
    val error: String? = null,
    val finished: Boolean = false,
)

/** The whole screen state, assembled from real sources only. */
data class RuntimeSnapshot(
    val paired: List<DeviceView> = emptyList(),
    val nearby: List<NearbyDevice> = emptyList(),
    val discoveryActive: Boolean = false,
    val pairing: PairingProgress? = null,
    val identityDeviceId: String = "",
    val pairingCryptoAvailable: Boolean = false,
    val pairingCryptoReason: String? = null,
    val message: String? = null,
    /** A file another device wants to send, waiting on this user's decision. */
    val incoming: List<IncomingTransfer> = emptyList(),
    /** Files this device received and verified, newest first. */
    val received: List<ReceivedFile> = emptyList(),
    /** The last transfer outcome, in words. Cleared when a new one starts. */
    val transferNote: String? = null,
    /** The file this device is sending right now, or the last one it tried. */
    val sending: SendingProgress? = null,
    /** The file this device is taking right now, with the same controls as a send. */
    val receiving: ReceivingProgress? = null,
    /** Sends this run can still resume, by stream id: interrupted, not forgotten. */
    val resumableSends: List<ParkedSendView> = emptyList(),
    /** This device's own transfer history, as the journal wrote it and startup recovery
     * decided it. Newest first, bounded: it is a page, not the table. */
    val history: List<HistoryEntry> = emptyList(),
    val clipboardPaused: Boolean = false,
    val clipboardForeground: Boolean = true,
    val hasPendingRemoteClip: Boolean = false,
    val clipboardActivity: List<ClipboardActivityItem> = emptyList(),
)

/** Recent clipboard activity row metadata. Text is strictly excluded. */
data class ClipboardActivityItem(
    val timestamp: Long,
    val direction: String,
    val peerDeviceId: String,
    val bytes: Long,
    val sha256Prefix: String,
)

/**
 * One row of transfer history. Every field is the stored one - `stage` included - so the
 * list cannot say `paused` about a transfer the database has already settled as
 * `recovery_required`, which is the disagreement a user would otherwise act on.
 */
data class HistoryEntry(
    val deviceId: String,
    val streamId: Long,
    val name: String,
    val direction: String,
    val stage: String,
    val size: Long,
    /** Bytes this side can account for: promised here for a receive, framed there for a send. */
    val proven: Long,
    val reason: String,
)

/**
 * A file this device is receiving. Every number is measured here: `bytesReceived` is
 * what has been written to this device's own storage, and `pausedOffset` is the offset
 * the pause was confirmed at - not a figure a sender asserted.
 */
data class ReceivingProgress(
    val deviceId: String,
    val streamId: Long,
    val name: String,
    val size: Long,
    val bytesReceived: Long,
    val stage: String,
    val sha256: String,
    val error: String? = null,
) {
    val percent: Int
        get() = if (size <= 0L) (if (stage == "done") 100 else 0)
        else ((bytesReceived * 100) / size).toInt().coerceAtMost(100)
}

/** A send this device can resume inside this run, offered to the screen by name. */
data class ParkedSendView(
    val streamId: Long,
    val deviceId: String,
    val name: String,
    val size: Long,
    val offset: Long,
)

/**
 * An incoming file the user has not decided about. Nothing has been written yet:
 * the size and digest here are the sender's claim, shown so the user can judge
 * it, not a fact this device has verified.
 */
data class IncomingTransfer(
    val deviceId: String,
    val deviceName: String,
    val streamId: Long,
    val name: String,
    val size: Long,
    val declaredSha256: String,
)

/** A file this device wrote, hashed and verified. */
data class ReceivedFile(val name: String, val bytes: Long, val sha256: String, val path: String)

/**
 * A file this device is sending. Every number is measured here: `bytesSent` is
 * what has been framed onto the session, `size` is the length the read pass
 * counted, and `rateKiBps` comes from real elapsed time. Nothing is estimated, and
 * the stage names what is actually happening - including waiting for the other
 * device to accept.
 */
data class SendingProgress(
    val deviceId: String,
    val name: String,
    val size: Long,
    val bytesSent: Long,
    val stage: String,
    /** Measured over the last couple of seconds, not since the transfer began. */
    val rateKiBps: Long,
    /** Measured across the whole transfer so far. */
    val avgKiBps: Long,
    /** Null until there are enough real bytes to base an estimate on. */
    val etaSeconds: Long?,
    val sha256: String,
    val error: String?,
    /** Which send this is, so a control can be addressed at it and not at "the last
     * one the screen saw". */
    val streamId: Long = 0L,
    /** The epoch the receiving device opened. Zero means it cannot pause. */
    val epoch: Long = 0L,
) {
    val percent: Int
        get() = if (size <= 0L) (if (stage == "verified") 100 else 0)
        else ((bytesSent * 100) / size).toInt().coerceAtMost(100)
}

/**
 * The runtime the UI reads. It owns the identity, the trust store, discovery and the
 * live sessions, and it is the only place device states are decided.
 *
 * Two rules it exists to enforce:
 *  - a state can only be raised by the thing that proves it. Discovery yields
 *    `AVAILABLE`; a completed, persisted pairing yields `CONNECTED` only after
 *    [SessionConnection] has a verified pinned TLS channel plus a successful
 *    identity binding plus a live heartbeat;
 *  - nothing here blocks the UI thread. Every socket operation runs on [io].
 */
class UdbRuntime(private val context: Context) {
    val appContext: Context = context.applicationContext

    init {
        UdbNotificationBridge.registerRuntime(this)
    }

    val identity: IdentityKeyPair = IdentityKeyPair.loadOrCreate(appContext.filesDir)
    val store: TrustStore = TrustStore.open(appContext)

    /** The rows a restart reads back, and the platform answers recovery asks about. Both are
     * used from the io pool; neither is ever consulted on the main thread. */
    private val journal = TransferJournal(store)
    private val documentSources = Documents(ResolverDocuments(appContext))

    /** The last page the journal read, cached so a screen refresh never touches the database. */
    @Volatile
    private var historyRows: List<HistoryEntry> = emptyList()

    private val io: ExecutorService = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "udb-io").apply { isDaemon = true }
    }

    /** The tasks that outlive the call that started them, so their death is a log line. */
    private val tasks = NamedTasks(io)

    /**
     * This device's TLS material, built on [io] rather than here.
     *
     * Building it means the bundled Bouncy Castle provider, two X.509 parses and an EC key
     * factory. Those used to run inside this constructor, which `MainActivity.onCreate` calls on
     * the main thread, and a system trace of a real ANR caught the main thread still in
     * `BouncyCastleProvider` setup 5,287 ms into the activity-launch message. See [OffMainThread].
     */
    private val material = OffMainThread(io) {
        val startedAt = android.os.SystemClock.elapsedRealtime()
        loadOrCreateCertificate().also {
            SessionLog.line(
                "udb-app ts=${System.currentTimeMillis()} ev=device_material " +
                    "thread=${Thread.currentThread().name} " +
                    "ms=${android.os.SystemClock.elapsedRealtime() - startedAt}",
            )
        }
    }

    /** The device certificate: read, not built, on whatever thread needs it. */
    val certificate: Tls.DeviceCertificate
        get() = material.current

    /** The thread that actually built the material, and how long it took. Null until it is built. */
    val materialPreparedOn: String?
        get() = material.preparedOn

    val materialPreparationMillis: Long
        get() = material.preparationMillis

    private val scheduler: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "udb-heartbeat").apply { isDaemon = true }
        }

    private val states = java.util.concurrent.ConcurrentHashMap<String, DeviceState>()
    private val notes = java.util.concurrent.ConcurrentHashMap<String, String>()
    private val endpoints = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** Offers waiting on the user, by stream id. One per session, so at most a few. */
    private val incoming = java.util.concurrent.ConcurrentHashMap<Long, IncomingTransfer>()

    /** The user's answer, read by the transfer worker. */
    private val decisions = java.util.concurrent.ConcurrentHashMap<Long, String>()

    private val receivedFiles = java.util.concurrent.CopyOnWriteArrayList<ReceivedFile>()

    /** Streams the user has asked to stop, by id. */
    private val cancels = java.util.concurrent.ConcurrentHashMap.newKeySet<Long>()

    @Volatile
    private var sending: SendingProgress? = null

    /** The stream the current send is using, so Cancel can name it. */
    @Volatile
    private var sendingStreamId: Long? = null

    @Volatile
    private var receiving: ReceivingProgress? = null

    /** A send this run can still resume: the document, and what had been framed. */
    private data class ParkedSend(
        val deviceId: String,
        val uri: android.net.Uri,
        val name: String,
        val size: Long,
        val sha256: String,
        val chunkSize: Int,
        val offset: Long,
    )

    /** Seeded from the clock so a stream id from a previous run is never reused. */
    private val streamSeq = java.util.concurrent.atomic.AtomicLong(
        (System.currentTimeMillis() / 1000L) % (1L shl 40) shl 20
    )

    @Volatile
    private var transferNote: String? = null
    private val live = java.util.concurrent.ConcurrentHashMap<String, SessionConnection>()
    private val runners = java.util.concurrent.ConcurrentHashMap<String, PairingRunner>()
    private val approvals = java.util.concurrent.ConcurrentHashMap<String, PairDecision>()

    private val snapshotBuilder = MutableStateFlow(
        RuntimeSnapshot(
            pairingCryptoAvailable = FfiSpake2Provider.isAvailable(),
            pairingCryptoReason = FfiSpake2Provider.unavailableReason(),
        ),
    )
    val snapshot: StateFlow<RuntimeSnapshot> = snapshotBuilder

    private var discovery: Discovery? = null

    val capabilities: List<String> = listOf("pairing", "clipboard", "files", "notifications")

    private val clipboardBridge = AndroidClipboardBridge(appContext)
    private val clipboardState = ClipboardState(identity.deviceId, clipboardBridge)
    @Volatile
    private var isForeground: Boolean = true
    private val clipboardActivity = ArrayDeque<ClipboardActivityItem>()
    @Volatile
    private var pendingRemoteClip: PendingRemoteClip? = null
    private val clipChangedListener = android.content.ClipboardManager.OnPrimaryClipChangedListener {
        io.execute { onLocalClipboardChanged() }
    }

    private data class PendingRemoteClip(
        val text: String,
        val bytes: Long,
        val sha256: String,
        val fromDeviceId: String,
        val timestamp: Long,
    )

    fun start() {
        // Ask for the device material now, on the io pool, so that whatever needs it first does
        // not have to wait for a cold provider build. Nothing here blocks waiting for it.
        material.prepare()
        if (isForeground) {
            clipboardBridge.registerListener(clipChangedListener)
        }
        publish()
        startDiscovery()
        // Reconciling a restart means reading files and hashing documents. It runs once, on
        // the io pool, and never on the thread that draws the screen. It is named because a
        // pass that threw part-way through would otherwise be indistinguishable from a restart
        // that found nothing to recover.
        tasks.start("recoverAtStartup") { recoverAtStartup() }
    }

    /**
     * Decide what a restart may honestly offer, then clean up what nobody owns any more.
     *
     * This is the only place [Recovery] is called. It never runs during a transfer, because
     * reconciliation cuts a staged file back to the offset the disk still proves, and a
     * receiver writing that same file would disagree.
     */
    private fun recoverAtStartup() {
        val now = System.currentTimeMillis() / 1000L
        val report = try {
            Recovery.run(store, now, documentSources)
        } catch (e: Exception) {
            SessionLog.line(
                "udb-restore ts=${System.currentTimeMillis()} ev=recovery_failed why=${e.message}",
            )
            null
        }
        report?.outcomes?.forEach { outcome ->
            when (outcome) {
                is Recovered.Resumable -> {
                    // Hand the proof to the receiver, which is the only thing that can answer a
                    // resume offer. A restart that proved 8 MiB and parked nothing refuses the
                    // sender's honest resume as an unknown transfer and loses the whole file.
                    val parked = outcome.parkable()
                    if (parked != null) parkedReceives[outcome.record.streamId] = parked
                    // The sender's half: a restarted app has the stream id, the document and
                    // the hint, which is exactly what its Resume control needs. Parking only the
                    // receiver's shape leaves a restarted sender with a row it can prove and no
                    // way to offer it, so the user re-sends bytes the peer already holds.
                    val offered = outcome.parkableSend()
                    if (offered != null) {
                        parkedSends[offered.streamId] = ParkedSend(
                            deviceId = offered.peerId,
                            uri = android.net.Uri.parse(offered.sourceRef),
                            name = offered.name,
                            size = offered.size,
                            sha256 = offered.fileSha256,
                            chunkSize = offered.chunkSize.toInt(),
                            offset = offered.hint,
                        )
                    }
                    SessionLog.line(
                        "udb-restore ts=${System.currentTimeMillis()} " +
                            (if (offered != null) "ev=resumable_send" else "ev=resumable") +
                            " stream=${outcome.record.streamId} peer=${outcome.record.peerId} " +
                            "offset=${outcome.offset} truncated=${outcome.truncated} " +
                            "parked=${if (offered != null) "yes" else if (parked != null) "yes" else "no"}",
                    )
                }

                is Recovered.Settled -> SessionLog.line(
                    "udb-restore ts=${System.currentTimeMillis()} ev=settled " +
                        "stream=${outcome.streamId} peer=${outcome.peerId} " +
                        "status=${outcome.status} reason=${outcome.reason}",
                )

                is Recovered.Skipped -> SessionLog.line(
                    "udb-restore ts=${System.currentTimeMillis()} ev=skipped " +
                        "stream=${outcome.streamId} peer=${outcome.peerId} " +
                        "reason=another recovery holds this row",
                )
            }
        }
        val sweep = try {
            Recovery.sweep(store, listOf(receivedDirectory()), now, Retention())
        } catch (e: Exception) {
            SessionLog.line(
                "udb-restore ts=${System.currentTimeMillis()} ev=cleanup_failed why=${e.message}",
            )
            null
        }
        if (sweep != null) {
            SessionLog.line(
                "udb-restore ts=${System.currentTimeMillis()} ev=cleanup deleted=${sweep.deleted.size} " +
                    "refused=${sweep.refused.size} failed=${sweep.failed.size} " +
                    "expired=${sweep.expired.size} pruned=${sweep.pruned.size} " +
                    "orphans=${sweep.orphans.size}",
            )
        }
        refreshHistory()
    }

    /** Read one page of the journal back. Called from the io pool only. */
    private fun refreshHistory() {
        historyRows = try {
            journal.page(HISTORY_PAGE, 0L).map { record ->
                HistoryEntry(
                    deviceId = record.peerId,
                    streamId = record.streamId,
                    name = record.name,
                    direction = record.direction,
                    stage = record.status,
                    size = record.size.coerceAtLeast(0L),
                    proven = record.durableOffset.coerceAtLeast(0L),
                    reason = record.reason,
                )
            }
        } catch (e: Exception) {
            SessionLog.line(
                "udb-restore ts=${System.currentTimeMillis()} ev=history_failed why=${e.message}",
            )
            historyRows
        }
        publish()
    }

    fun shutdown() {
        clipboardBridge.unregisterListener(clipChangedListener)
        discovery?.shutdown()
        discovery = null
        live.values.forEach { it.close() }
        live.clear()
        runners.values.forEach { it.stop() }
        runners.clear()
        store.close()
        io.shutdownNow()
        scheduler.shutdownNow()
    }

    /** Advertise this device and browse for peers, once the permissions allow it. */
    fun startDiscovery() {
        if (discovery != null) return
        val listener = Discovery(appContext) { event -> onDiscoveryEvent(event) }
        discovery = listener
        listener.startBrowse()
        listener.advertise(
            serviceName = identity.deviceId.take(12),
            host = localAddress() ?: "127.0.0.1",
            port = DEFAULT_PORT,
            attributes = txtRecord(
                protocolVersion = PairingEngine.PROTOCOL_VERSION,
                deviceId = identity.deviceId,
                name = deviceName(),
                platform = Platform.ANDROID.wire,
                capabilities = capabilities,
                port = DEFAULT_PORT,
            ),
        )
        scheduler.scheduleAtFixedRate({
            discovery?.prune(System.currentTimeMillis())
            publish()
        }, STALE_SWEEP_SECONDS, STALE_SWEEP_SECONDS, TimeUnit.SECONDS)
        publish()
    }

    fun stopDiscovery() {
        discovery?.stopBrowse()
        publish()
    }

    val isDiscovering: Boolean get() = discovery?.isBrowsing == true

    fun requiredPermissions(): List<String> =
        discovery?.requiredPermissions() ?: emptyList()

    /**
     * Discovery results only. This device's own advertisement is excluded, and so
     * is any peer already in "Your devices": one device must appear in exactly
     * one list, or the same phone reads `Available` here and `Connected` there.
     */
    fun nearbyDevices(): List<NearbyDevice> =
        (discovery?.seen() ?: emptyList())
            .filter { it.deviceId.isNotEmpty() && it.deviceId != identity.deviceId }
            .filter { store.getDevice(it.deviceId)?.trustStatus != TrustStatus.TRUSTED }
            .map { record ->
            NearbyDevice(
                deviceId = record.deviceId,
                name = record.name,
                platform = record.platform,
                endpoint = record.endpoint()?.let { "${it.first}:${it.second}" },
                capabilities = record.capabilities,
                protocolVersion = record.protocolVersion,
                isPaired = store.getDevice(record.deviceId)?.trustStatus == TrustStatus.TRUSTED,
            )
        }.sortedBy { it.name }

    /**
     * Begins pairing from a scanned or pasted `udb:` payload. This side is the
     * claimant: it holds the QR secret only as given and drives message 1.
     */
    fun pairWithQr(text: String) {
        val offer = try {
            PairQr.parse(text)
        } catch (e: PairQr.Invalid) {
            setMessage("That pairing code is not usable: ${e.message}")
            return
        }
        if (!FfiSpake2Provider.isAvailable()) {
            setMessage(FfiSpake2Provider.unavailableReason() ?: "pairing crypto unavailable")
            return
        }
        io.submit {
            runClaimantPairing(offer)
        }
    }

    /**
     * Publishes a pairing offer for another device to scan: this side is the
     * verifier and waits for an inbound claimant on [DEFAULT_PORT].
     */
    fun publishPairingOffer(): PairQr.Offer? {
        val host = localAddress() ?: run {
            setMessage("No usable Wi-Fi address to advertise, so no pairing offer can be published")
            return null
        }
        val (text, offer) = PairQr.generateNow(
            host = host,
            port = DEFAULT_PORT,
            deviceId = identity.deviceId,
            pinSha256 = certificate.pinSha256,
            name = deviceName(),
            platform = Platform.ANDROID.wire,
        )
        lastOfferText = text
        lastOffer = offer
        setMessage("Pairing offer ready. Connect to $host:$DEFAULT_PORT and present this code.")
        publish()
        return offer
    }

    var lastOfferText: String? = null
        private set
    var lastOffer: PairQr.Offer? = null
        private set

    /** Accepts an inbound claimant and runs the verifier half of the exchange. */
    fun awaitInboundPairing(timeoutMillis: Long = 60_000L) {
        val offer = lastOffer
        if (offer == null) {
            setMessage("Publish a pairing offer first")
            return
        }
        io.submit { runInboundPairing(offer, timeoutMillis) }
    }

    private fun runInboundPairing(offer: PairQr.Offer, timeoutMillis: Long) {
        try {
            val serverContext = Tls.serverContext(certificate)
            java.net.ServerSocket(DEFAULT_PORT).use { server ->
                server.soTimeout = timeoutMillis.toInt()
                val raw = try {
                    server.accept()
                } catch (e: InterruptedIOException) {
                    setMessage("No device connected to the pairing endpoint in time")
                    return
                }
                val socket = serverContext.socketFactory
                    .createSocket(raw, null, raw.port, true) as javax.net.ssl.SSLSocket
                socket.startHandshake()
                val binding = Tls.channelBinding(socket, offer.sid)
                val local = LocalMaterial(
                    identityPublicKey = identity.publicKey,
                    name = deviceName(),
                    platform = Platform.ANDROID,
                    caCertDer = certificate.caDer,
                    capabilities = capabilities,
                    pairingSecret = offer.secret,
                    sid = offer.sid,
                    channelBinding = binding,
                    nowEpochSecs = System.currentTimeMillis() / 1000L,
                    expiresAtEpochSecs = offer.expiresAt,
                )
                val engine = try {
                    PairingEngine.verifier(local, identity, FfiSpake2Provider.create())
                } catch (e: Spake2Unavailable) {
                    setMessage(e.message)
                    socket.close()
                    return
                }
                drive("inbound", engine, SocketPipe(socket), "inbound", verifiedEndpoint = null)
            }
        } catch (e: Tls.TlsProviderUnavailable) {
            setMessage(e.message)
        } catch (e: Exception) {
            setMessage("Inbound pairing failed: ${e.javaClass.simpleName}")
        }
    }

    private fun runClaimantPairing(offer: PairQr.Offer) {
        try {
            val capture = Tls.CapturingTrustManager()
            val socket = stage("tcp+tls connect to {offer.host}:${offer.port}") {
                Tls.connectPairing(offer.host, offer.port, capture)
            }
            val binding = stage("tls exporter channel binding") {
                Tls.channelBinding(socket, offer.sid)
            }
            val local = LocalMaterial(
                identityPublicKey = identity.publicKey,
                name = deviceName(),
                platform = Platform.ANDROID,
                caCertDer = certificate.caDer,
                capabilities = capabilities,
                pairingSecret = offer.secret,
                sid = offer.sid,
                channelBinding = binding,
                nowEpochSecs = System.currentTimeMillis() / 1000L,
                expiresAtEpochSecs = offer.expiresAt,
            )
            val engine = try {
                stage("spake2+ claimant setup") {
                    PairingEngine.claimant(local, identity, FfiSpake2Provider.create())
                }
            } catch (e: Spake2Unavailable) {
                setMessage(e.message)
                socket.close()
                return
            }
            stage("pairing exchange") { drive(offer.deviceId, engine, SocketPipe(socket), "outbound", verifiedEndpoint = "${offer.host}:${offer.port}") }
        } catch (e: Exception) {
            // The trace is already in logcat from stage(); the label the user
            // sees distinguishes "your network" from "our bug".
            val label = if (isExpectedNetworkFailure(e)) "Unreachable" else "Pairing failed"
            states[offer.deviceId] = DeviceState.CONNECTION_FAILED
            notes[offer.deviceId] = describe(e)
            setPairing(PairingProgress(label, DeviceState.CONNECTION_FAILED, error = describe(e), finished = true))
            publish()
        }
    }

    private fun drive(
        deviceKey: String,
        engine: PairingEngine,
        pipe: MessagePipe,
        direction: String,
        /** The address this device actually reached, for the claimant only. An
         * inbound run proves nothing about dialling back, so it passes null
         * rather than the observed (often NAT-private) peer address. */
        verifiedEndpoint: String?,
    ) {
        val trace = SessionTrace(engine.pairingSid, identity.deviceId, deviceKey, direction)
        trace.emit("pair_start")
        val runner = PairingRunner(
            engine = engine,
            pipe = pipe,
            commit = { outcome, now -> store.commitPaired(outcome, now) },
            onState = { state, note ->
                states[deviceKey] = state
                if (note != null) notes[deviceKey] = note
                setPairing(
                    PairingProgress(
                        phase = phaseLabel(engine.phase),
                        state = state,
                        peer = engine.peerInfo(),
                        awaitingApproval = state == DeviceState.AWAITING_APPROVAL,
                        error = note,
                        finished = state == DeviceState.CONNECTED || state == DeviceState.CONNECTION_FAILED ||
                            state == DeviceState.UNPAIRED,
                    ),
                )
                publish()
            },
            onApprovalRequired = { peer ->
                setPairing(
                    PairingProgress(
                        phase = phaseLabel(engine.phase),
                        state = DeviceState.AWAITING_APPROVAL,
                        peer = peer,
                        awaitingApproval = true,
                    ),
                )
                publish()
            },
            onCompleted = { outcome ->
                // The peer's identity proof verified and its row is stored. The
                // socket this run spoke on *is* the session now: adopt it instead
                // of dialling a second connection, because the peer is keeping its
                // half of this same socket alive and pinging it.
                val peerId = outcome.peer.id
                val connection = SessionConnection.adopted(
                    pipe = pipe,
                    peerDeviceId = peerId,
                    sessionId = outcome.sessionId,
                    trace = trace,
                )
                connection.onStateChanged { state, note ->
                    states[peerId] = state
                    if (note != null) notes[peerId] = note else notes.remove(peerId)
                    publish()
                }
                live[peerId] = connection
                states[peerId] = DeviceState.CONNECTED
                notes.remove(peerId)
                // Only an address this device actually reached counts as a
                // verified reconnect endpoint. An inbound run proves nothing about
                // dialling back - behind NAT the observed peer address is routinely
                // unreachable - so it is left unrecorded rather than guessed at.
                verifiedEndpoint?.let { ep ->
                    endpoints[peerId] = ep
                    store.markConnected(peerId, System.currentTimeMillis() / 1000L, ep)
                }
                startSessionTasks(connection)
                setPairing(null)
                publish()
            },
            onFailed = { code ->
                trace.closeReasonOf(code)
                trace.emit("pair_failed")
                setPairing(PairingProgress("Failed", DeviceState.CONNECTION_FAILED, error = code, finished = true))
                publish()
            },
            trace = trace,
        )
        runners[deviceKey] = runner
        runner.run { peer -> waitForDecision(peer) }
        runners.remove(deviceKey)
        if (engine.isDone && engine.peerInfo() != null) {
            val peerId = engine.peerInfo()!!.deviceId
            setPairing(PairingProgress(phaseLabel(engine.phase), DeviceState.CONNECTED, finished = true))
            if (peerId != deviceKey) states.remove(deviceKey)
        }    }

    /**
     * The approval screen blocks the runner until the user has decided. There is no
     * default: an unanswered prompt ends the run as a rejection, because a pairing
     * that nobody approved is not one that was approved.
     */
    private fun waitForDecision(peer: PeerInfo): PairDecision {
        val existing = approvals.remove(peer.deviceId)
        if (existing != null) return existing
        val deadline = System.currentTimeMillis() + APPROVAL_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            val decision = approvals.remove(peer.deviceId)
            if (decision != null) return decision
            try {
                Thread.sleep(120)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return PairDecision.REJECT("cancelled")
            }
        }
        return PairDecision.REJECT("no answer")
    }

    fun approvePeer(deviceId: String) {
        approvals[deviceId] = PairDecision.APPROVE
    }

    fun rejectPeer(deviceId: String, reason: String = "user declined") {
        approvals[deviceId] = PairDecision.REJECT(reason)
    }

    fun cancelPairing() {
        runners.values.forEach { it.stop() }
        setPairing(null)
        publish()
    }

    /** Opens a real, pinned, identity-bound session to a trusted device. */
    fun connect(deviceId: String) {
        val record = store.getDevice(deviceId) ?: run {
            setMessage("That device is not paired, so no trusted session can be opened")
            return
        }
        if (record.trustStatus != TrustStatus.TRUSTED) {
            states[deviceId] = DeviceState.UNPAIRED
            notes[deviceId] = "not trusted"
            publish()
            return
        }
        if (liveSession(deviceId) != null) return
        states[deviceId] = DeviceState.RECONNECTING
        publish()
        io.submit { openSession(record) }
    }

    /**
     * The session this device is speaking on right now, forgetting the entry when
     * the socket behind it is gone. Without this a closed session keeps its place
     * in [live] forever: Connect then finds one already there and does nothing, so
     * the app could only recover by being restarted.
     */
    private fun liveSession(deviceId: String): SessionConnection? {
        val current = live[deviceId] ?: return null
        if (current.socketOpen) return current
        live.remove(deviceId, current)
        return null
    }

    private fun openSession(record: DeviceRecord): SessionConnection? {
        val endpoint = endpoints[record.id] ?: record.reconnectEndpoint
        if (endpoint == null) {
            states[record.id] = DeviceState.OFFLINE
            notes[record.id] = "no known endpoint"
            publish()
            return null
        }
        val parts = endpoint.split(':')
        if (parts.size != 2) {
            states[record.id] = DeviceState.CONNECTION_FAILED
            notes[record.id] = "bad stored endpoint"
            publish()
            return null
        }
        try {
            val connection = SessionConnection.open(
                host = parts[0],
                port = parts[1].toIntOrNull() ?: DEFAULT_PORT,
                peer = record,
                identity = identity,
                localName = deviceName(),
                capabilities = capabilities,
            )
            connection.onStateChanged { state, note ->
                states[record.id] = state
                if (note != null) notes[record.id] = note else notes.remove(record.id)
                publish()
            }
            live[record.id] = connection
            states[record.id] = DeviceState.CONNECTED
            notes.remove(record.id)
            store.markConnected(record.id, System.currentTimeMillis() / 1000L, endpoint)
            startSessionTasks(connection)
            publish()
            return connection
        } catch (e: Exception) {
            states[record.id] = DeviceState.CONNECTION_FAILED
            notes[record.id] = describe(e)
            publish()
            return null
        }
    }

    /** Called when pairing finished, so the session starts on the same verified pin. */
    private fun startSession(deviceId: String) {
        val record = store.getDevice(deviceId) ?: return
        if (record.lastEndpoint == null) {
            val offer = lastOffer
            val discovered = discovery?.seen()?.firstOrNull { it.deviceId == deviceId }?.endpoint()
            val fromPairing = discovered?.let { "${it.first}:${it.second}" }
                ?: offer?.let { "${it.host}:${it.port}" }
            if (fromPairing != null) {
                store.touchDevice(deviceId, System.currentTimeMillis() / 1000L, fromPairing)
                endpoints[deviceId] = fromPairing
            }
        } else {
            endpoints[deviceId] = record.lastEndpoint
        }
        io.submit { openSession(store.getDevice(deviceId) ?: record) }
    }

    // ---------- incoming transfers ----------

    /**
     * Everything a live session has to keep running, started from one place.
     *
     * A session begins two ways on this device - dialling a peer from a stored endpoint, and
     * adopting the socket a completed pairing run was already speaking on - and all three tasks
     * belong to both. The reader fills the bounded hand-off queues and touches no UI; the
     * heartbeat keeps the session answerable; the pump consumes what the reader received. It
     * reads nothing from the socket itself, so heartbeats keep running while a file arrives.
     *
     * Starting a session without the pump is the worst of the three mistakes available: the
     * reader accepts an offer into its queue of one, so nothing is dropped and nothing is
     * logged, and the peer waits for an answer this device will never send. It looks, from
     * both screens, exactly like a device that had been told to ignore the transfer.
     */
    private fun startSessionTasks(connection: SessionConnection) {
        tasks.start("readLoop") { connection.readLoop() }
        tasks.start("heartbeatLoop") {
            connection.heartbeatLoop { live[connection.deviceId] !== connection }
        }
        tasks.start("transferPump") { transferPump(connection) }
        tasks.start("clipboardPump") { clipboardPump(connection) }
        tasks.start("notificationActionPump") { notificationActionPump(connection) }
    }

    /**
     * The per-session consumer of `transfer_begin`. It runs on the IO pool, never
     * on the UI thread, and it reads only what the session's single reader has
     * already put on the bounded hand-off queue.
     */
    private fun transferPump(connection: SessionConnection) {
        while (connection.state == DeviceState.CONNECTED) {
            val envelope = connection.takeTransferOffer(500) ?: continue
            handleTransferOffer(connection, envelope)
        }
    }

    /**
     * The per-session consumer of `clipboard_set`. It exists in the same commit as
     * the queue it reads, because a reader with no consumer is the exact defect
     * `41ecddb` fixed for transfer offers: nothing is dropped, nothing is logged,
     * and the peer waits for an answer this device will never send.
     *
     * It runs on the IO pool, never the UI thread, and reads only what the session's
     * single reader already put on the bounded hand-off queue.
     */
    private fun clipboardPump(connection: SessionConnection) {
        while (connection.state == DeviceState.CONNECTED) {
            val envelope = connection.takeClipboardItem(500) ?: continue
            handleClipboardItem(connection, envelope)
        }
    }

    private fun notificationActionPump(connection: SessionConnection) {
        while (connection.state == DeviceState.CONNECTED) {
            val envelope = connection.takeNotificationAction(500) ?: continue
            val payload = Protocol.notifyActionFrom(envelope)
            if (payload != null) {
                UdbNotificationBridge.handleRemoteAction(connection.deviceId, payload)
            } else {
                SessionLog.line("udb-notif ts=${System.currentTimeMillis()} peer=${connection.deviceId} ev=action_dropped reason=malformed")
            }
        }
    }

    fun sendNotificationEnvelopeToPeer(deviceId: String, envelope: Protocol.Envelope) {
        val connection = live[deviceId] ?: return
        if (connection.state == DeviceState.CONNECTED) {
            connection.sendNotificationPush(envelope)
        }
    }

    fun isNotificationSyncEnabled(deviceId: String): Boolean =
        store.setting("notification_sync:$deviceId") == "1"

    fun setNotificationSyncEnabled(deviceId: String, enabled: Boolean) {
        store.setSetting("notification_sync:$deviceId", if (enabled) "1" else "0", System.currentTimeMillis())
        publish()
    }

    fun setAppNotificationFilter(deviceId: String, pkg: String, allowed: Boolean?) {
        val key = "notif_filter:$deviceId:$pkg"
        if (allowed == null) {
            store.deleteSettingsUnder(key)
        } else {
            store.setSetting(key, if (allowed) "1" else "0", System.currentTimeMillis())
        }
        publish()
    }

    fun getAppNotificationFilter(deviceId: String, pkg: String): String? =
        store.setting("notif_filter:$deviceId:$pkg")

    fun onForeground(foreground: Boolean) {
        isForeground = foreground
        if (foreground) {
            clipboardBridge.registerListener(clipChangedListener)
        } else {
            clipboardBridge.unregisterListener(clipChangedListener)
        }
        publish()
    }

    fun setClipboardPaused(paused: Boolean) {
        store.setSetting("clipboard_paused", if (paused) "1" else "0", System.currentTimeMillis())
        publish()
    }

    fun setDeviceClipboardEnabled(deviceId: String, enabled: Boolean) {
        store.setSetting("clipboard_sync:$deviceId", if (enabled) "1" else "0", System.currentTimeMillis())
        publish()
    }

    fun sendClipboardToPc() {
        val connectedPeers = store.listDevices().filter { record ->
            val state = states[record.id] ?: record.stateOf()
            state.isConnected &&
                record.capabilities.contains("clipboard") &&
                store.setting("clipboard_sync:${record.id}") == "1"
        }
        if (connectedPeers.isEmpty()) {
            setMessage("No connected device with clipboard sync enabled.")
            return
        }
        io.execute { onLocalClipboardChanged() }
    }

    fun pastePendingRemoteClip() {
        val pending = pendingRemoteClip ?: return
        pendingRemoteClip = null
        clipboardBridge.write(pending.text, identity.deviceId)
        val shaPrefix = if (pending.sha256.length >= 8) pending.sha256.take(8) else pending.sha256
        recordClipboardActivity("in", pending.fromDeviceId, pending.bytes, shaPrefix)
        SessionLog.line(
            clipLogLine(System.currentTimeMillis(), "-", pending.fromDeviceId, "applied_from_pending", 0, pending.bytes, pending.sha256),
        )
        publish()
    }

    private fun onLocalClipboardChanged() {
        if (store.setting("clipboard_paused") == "1") return
        if (clipboardBridge.isSensitive()) {
            SessionLog.line("udb-clip ts=${System.currentTimeMillis()} ev=skipped reason=sensitive")
            return
        }
        val connectedPeers = store.listDevices().filter { record ->
            val state = states[record.id] ?: record.stateOf()
            state.isConnected &&
                record.capabilities.contains("clipboard") &&
                store.setting("clipboard_sync:${record.id}") == "1"
        }
        if (connectedPeers.isEmpty()) return

        clipboardState.setEnabled(true)
        val spec = clipboardState.noteLocalChange() ?: return
        val now = System.currentTimeMillis()
        val shaPrefix = if (spec.sha256.length >= 8) spec.sha256.take(8) else spec.sha256

        for (peer in connectedPeers) {
            val connection = live[peer.id] ?: continue
            val envelope = Protocol.clipboardSet(
                id = java.util.UUID.randomUUID().toString(),
                ts = now,
                rev = spec.rev,
                text = spec.text,
                sha256 = spec.sha256,
                sensitive = spec.sensitive,
            )
            connection.sendClipboard(envelope)
            SessionLog.line(
                clipLogLine(now, connection.sessionId, peer.id, "sent", spec.rev, spec.bytes, spec.sha256),
            )
            recordClipboardActivity("out", peer.id, spec.bytes, shaPrefix, now)
        }
        publish()
    }

    private fun recordClipboardActivity(
        direction: String,
        peerDeviceId: String,
        bytes: Long,
        sha256Prefix: String,
        timestamp: Long = System.currentTimeMillis(),
    ) {
        synchronized(clipboardActivity) {
            if (clipboardActivity.size >= 8) {
                clipboardActivity.removeFirst()
            }
            clipboardActivity.addLast(
                ClipboardActivityItem(
                    timestamp = timestamp,
                    direction = direction,
                    peerDeviceId = peerDeviceId,
                    bytes = bytes,
                    sha256Prefix = sha256Prefix,
                ),
            )
        }
    }

    fun clearClipboardActivity() {
        synchronized(clipboardActivity) {
            clipboardActivity.clear()
        }
        publish()
    }

    /**
     * Decide what a received clipboard payload may be logged and emitted as, and
     * say so. The shape check and the bound live in [classifyClipReceive] so a
     * refusal echoes nothing the peer wrote.
     */
    private fun handleClipboardItem(connection: SessionConnection, envelope: Protocol.Envelope) {
        val now = System.currentTimeMillis()
        val p = Protocol.clipboardSpecFrom(envelope)
        if (p == null) {
            SessionLog.line(
                "udb-clip ts=$now sid=${connection.sessionId} peer=${connection.deviceId} " +
                    "ev=refused reason=malformed",
            )
            return
        }
        when (val c = classifyClipReceive(now, connection.sessionId, connection.deviceId, p)) {
            is ClipReceive.Refused -> {
                SessionLog.line(c.line)
                return
            }
            is ClipReceive.Publish -> {
                SessionLog.line(
                    clipLogLine(now, connection.sessionId, connection.deviceId, "received", c.rev, c.bytes, c.sha256),
                )
            }
        }

        val isPaused = store.setting("clipboard_paused") == "1"
        val isGranted = store.setting("clipboard_sync:${connection.deviceId}") == "1"
        val shaPrefix = if (p.sha256.length >= 8) p.sha256.take(8) else p.sha256

        clipboardState.setEnabled(isGranted && !isPaused)
        if (!isGranted || isPaused) {
            val decision = clipboardState.acceptRemote(connection.deviceId, p)
            SessionLog.line(
                clipLogLine(now, connection.sessionId, connection.deviceId, "skipped", p.rev, p.bytes, p.sha256, decision.wireName()),
            )
            publish()
            return
        }

        if (isForeground) {
            val decision = clipboardState.acceptRemote(connection.deviceId, p)
            if (decision == RemoteDecision.APPLIED) {
                SessionLog.line(
                    clipLogLine(now, connection.sessionId, connection.deviceId, "applied", p.rev, p.bytes, p.sha256),
                )
                recordClipboardActivity("in", connection.deviceId, p.bytes, shaPrefix, now)
            } else {
                SessionLog.line(
                    clipLogLine(now, connection.sessionId, connection.deviceId, "skipped", p.rev, p.bytes, p.sha256, decision.wireName()),
                )
            }
        } else {
            // Degraded architecture (§5.2): background write is restricted on Android 10+, hold in memory
            pendingRemoteClip = PendingRemoteClip(
                text = p.text,
                bytes = p.bytes,
                sha256 = p.sha256,
                fromDeviceId = connection.deviceId,
                timestamp = now,
            )
            recordClipboardActivity("held", connection.deviceId, p.bytes, shaPrefix, now)
            SessionLog.line(
                clipLogLine(now, connection.sessionId, connection.deviceId, "held_background", p.rev, p.bytes, p.sha256),
            )
        }
        publish()
    }

    private fun handleTransferOffer(connection: SessionConnection, envelope: Protocol.Envelope) {
        val receiver = TransferReceiver(receivedDirectory())
        val offer = receiver.offerFrom(envelope)
        if (offer == null) {
            transferNote = "Ignored a malformed transfer offer."
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} ev=malformed_begin",
            )
            publish()
            return
        }
        // The record this device parked for this stream id is part of the validation:
        // a resume claim is only invalid when there is nothing to check it against, and
        // asking that question before the record is consulted refused every honest
        // resume, including one this device had just proved.
        val refusal = receiver.check(offer, parkedReceives[offer.streamId])
        if (refusal != null) {
            // Refused before the user is even asked: no file, no bytes on the wire.
            connection.sendTransferFrame(receiver.acceptEnvelope(offer, false, refusal))
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                    "stream=${offer.streamId} ev=refused reason=$refusal",
            )
            transferNote = "Refused incoming file: $refusal"
            publish()
            return
        }

        val deviceName = store.getDevice(connection.deviceId)?.name ?: connection.deviceId
        incoming[offer.streamId] = IncomingTransfer(
            deviceId = connection.deviceId,
            deviceName = deviceName,
            streamId = offer.streamId,
            name = sanitizeTransferName(offer.name),
            size = offer.size,
            declaredSha256 = offer.fileSha256,
        )
        transferNote = null
        publish()
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                "stream=${offer.streamId} ev=offered name=${offer.name} size=${offer.size}",
        )

        val decision = awaitDecision(offer.streamId, USER_DECISION_WAIT_MS)
        incoming.remove(offer.streamId)
        if (decision != ACCEPT) {
            val reason = if (decision == null) "no answer within ${USER_DECISION_WAIT_MS / 1000}s" else "user declined"
            connection.sendTransferFrame(receiver.acceptEnvelope(offer, false, reason))
            transferNote = "Declined ${offer.name}: $reason"
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                    "stream=${offer.streamId} ev=declined reason=$reason",
            )
            publish()
            return
        }

        // The user's yes is recorded here, but the acceptance that goes onto the
        // session is the receiver's own single answer: it names this device's window
        // and the epoch it opens, so nothing else may answer first with a weaker one.
        transferOwner[offer.streamId] = connection
        connection.postWish(offer.streamId, SessionConnection.WISH_RUNNING)
        val resumeOf = parkedReceives[offer.streamId]
        if (offer.resumeFrom == 0L) {
            // The sender chose to start over: whatever this device had staged for a
            // paused run of this id is no longer part of any transfer.
            parkedReceives.remove(offer.streamId)?.let { it.partFile.delete() }
        }
        val startedAt = System.currentTimeMillis()
        // The row is written before the first byte, and it names the two paths the receiver
        // will actually use - the same rule, asked of the same object, so the journal cannot
        // describe a file the engine never opens. A receive with no row behind it is a receive
        // this device would be unable to account for after a restart, so it is refused here
        // rather than begun and hoped about.
        val staged = if (offer.resumeFrom != 0L) {
            resumeOf?.partFile
        } else {
            val final = receiver.destinationFor(offer)
            File(final.parentFile, final.name + ".part")
        }
        if (offer.resumeFrom == 0L) {
            val refusalReason = runCatching {
                journal.accepted(
                    Accepted(
                        peerId = connection.deviceId,
                        streamId = offer.streamId,
                        name = sanitizeTransferName(offer.name),
                        size = offer.size,
                        chunkSize = offer.chunkSize.toLong(),
                        fileSha256 = offer.fileSha256,
                        partPath = requireNotNull(staged).absolutePath,
                        destPath = requireNotNull(staged).parentFile.let { parent ->
                            File(parent, staged.name.removeSuffix(".part")).absolutePath
                        },
                        generation = 0L,
                    ),
                )
            }.exceptionOrNull()
            if (refusalReason != null) {
                connection.sendTransferFrame(
                    receiver.acceptEnvelope(offer, false, "this device could not record the transfer"),
                )
                transferNote = "Refused ${offer.name}: it could not be recorded (${refusalReason.message})."
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=${offer.streamId} ev=no_journal_row why=${refusalReason.message}",
                )
                publish()
                return
            }
        }
        // Durability runs beside flow control. The stage words the receiver reports are the
        // ones written to the row - on a change only, because a status per chunk would be a
        // database transaction per 64 KiB for nothing a restart did not already have.
        var recordedStage: String? = null
        val durability = journal.checkpoints(
            offer.streamId,
            connection.deviceId,
            CHECKPOINT_BYTES,
            observe = { event ->
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=${offer.streamId} ev=durability $event",
                )
            },
        )
        val outcome = receiver.receiveChunks(
            offer,
            poll = { waitMillis -> connection.pollDataFrame(waitMillis) },
            cancelled = {
                connection.isTransferCancelled(offer.streamId) ||
                    connection.state != DeviceState.CONNECTED
            },
            // The receiver reports its own verdict on the session; this side only
            // records it for the screen.
            out = { connection.sendTransferFrame(it) },
            parked = if (offer.resumeFrom != 0L) resumeOf else null,
            wish = { connection.wishFor(offer.streamId) },
            setWish = { value -> connection.postWish(offer.streamId, value) },
            awaitControl = { wait -> awaitControl(connection, offer.streamId, wait) },
            sessionGone = { !connection.socketOpen },
            onStage = { stage, proved ->
                if (stage != recordedStage) {
                    recordedStage = stage
                    // Generation 0 means "keep what the row has": the epoch is recorded by the
                    // checkpoint beside the bytes that arrived in it, which is the only place
                    // this side ever learns it from.
                    journal.stage(offer.streamId, connection.deviceId, stage, proved, 0L, null)
                }
                receiving = ReceivingProgress(
                    deviceId = connection.deviceId,
                    streamId = offer.streamId,
                    name = sanitizeTransferName(offer.name),
                    size = offer.size,
                    bytesReceived = proved,
                    stage = stage,
                    sha256 = offer.fileSha256,
                )
                publish()
            },
            durability = durability,
        )
        transferOwner.remove(offer.streamId)
        connection.clearWish(offer.streamId)
        val tookMs = System.currentTimeMillis() - startedAt
        when (outcome) {
            is TransferOutcome.Verified -> {
                parkedReceives.remove(offer.streamId)
                journal.stage(offer.streamId, connection.deviceId, "done", outcome.bytes, 0L, null)
                receiving = ReceivingProgress(
                    deviceId = connection.deviceId, streamId = offer.streamId,
                    name = outcome.name, size = outcome.bytes, bytesReceived = outcome.bytes,
                    stage = "done", sha256 = outcome.sha256,
                )
                receivedFiles.add(
                    0,
                    ReceivedFile(outcome.name, outcome.bytes, outcome.sha256, outcome.file.absolutePath),
                )
                while (receivedFiles.size > MAX_RECEIVED_SHOWN) receivedFiles.removeAt(receivedFiles.size - 1)
                transferNote = "Received ${outcome.name}: ${outcome.bytes} bytes, digest verified."
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=${offer.streamId} ev=verified name=${outcome.name} bytes=${outcome.bytes} " +
                        "sha=${outcome.sha256} ms=$tookMs",
                )
            }

            is TransferOutcome.Interrupted -> {
                // The session died with a confirmed pause behind it. The staged file
                // stays, with the proof, and the screen says interrupted rather than
                // pretending the transfer is merely waiting.
                parkedReceives[offer.streamId] = outcome.parked
                journal.stage(
                    offer.streamId, connection.deviceId, "interrupted", outcome.written,
                    outcome.parked.generation, "the session ended; the other device can resume this transfer",
                )
                receiving = ReceivingProgress(
                    deviceId = connection.deviceId, streamId = offer.streamId,
                    name = outcome.name, size = offer.size, bytesReceived = outcome.written,
                    stage = "interrupted",
                    sha256 = offer.fileSha256,
                    error = "the session ended; the other device can resume this transfer",
                )
                transferNote =
                    "Receiving ${outcome.name} was interrupted at ${outcome.written} bytes."
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=${offer.streamId} ev=interrupted offset=${outcome.written} " +
                        "epoch=${outcome.parked.generation}",
                )
            }

            is TransferOutcome.Failed -> {
                parkedReceives.remove(offer.streamId)
                val endState = endStateOf(outcome.reason)
                journal.stage(
                    offer.streamId, connection.deviceId, endState,
                    // Nothing is reported as kept: the partial a failure leaves is deleted by
                    // the receiver, and a row must not describe bytes that no longer exist. Its
                    // durable offset stays, because that is what recovery reads back and
                    // settles against the disk.
                    0L,
                    0L,
                    outcome.reason,
                )
                receiving = ReceivingProgress(
                    deviceId = connection.deviceId, streamId = offer.streamId,
                    name = outcome.name, size = offer.size, bytesReceived = 0L,
                    stage = endState, sha256 = outcome.sha256,
                    error = outcome.reason,
                )
                transferNote = if (endState == "cancelled") {
                    "Transfer cancelled: ${outcome.reason}"
                } else {
                    "Transfer failed: ${outcome.reason}"
                }
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=${offer.streamId} ev=$endState name=${outcome.name} " +
                        "reason=${outcome.reason} ms=$tookMs",
                )
            }
        }
        // The screen is told, and then the page the history shows is re-read on this thread -
        // never on the one that draws.
        refreshHistory()
    }


    /**
     * What an ended transfer is *called*. A reason that names a cancellation is a
     * cancellation, not a fault: the person who pressed Cancel should read the same word
     * on both devices, and a cancelled transfer has nothing to investigate. The Rust
     * engine sorts its own outcomes the same way.
     */
    private fun endStateOf(reason: String): String =
        if (reason.contains("cancel")) "cancelled" else "failed"

    /** Where verified files live: app-private storage, no permission required. */
    private fun receivedDirectory(): File =
        File(appContext.filesDir, RECEIVED_DIR).apply { if (!exists()) mkdirs() }

    fun acceptTransfer(streamId: Long) {
        decisions[streamId] = ACCEPT
    }

    fun declineTransfer(streamId: Long) {
        decisions[streamId] = DECLINE
    }

    // ---------- outgoing transfers ----------

    /**
     * Send the document at [uri] to a connected device. It is called from the
     * system file picker's result, so the user has already chosen this exact file.
     *
     * The work runs on the IO pool: the document is hashed in bounded pieces, then
     * streamed, while the session's own reader keeps the connection alive and
     * answers heartbeats.
     */
    /**
     * Keep the read grant for a document the user chose, so a send this run does not finish
     * can still be revalidated after a restart. The platform hands out a persistable grant
     * only when the request asked for one, which is why the picker below asks.
     *
     * A refusal is reported, never swallowed: the transfer still goes over the session - the
     * grant this activity already holds is enough for that - but the user is told it will not
     * survive a restart, instead of being left to discover that from a row that says
     * `recovery_required` and no reason.
     *
     * @return null when the grant is kept, otherwise the words the screen shows.
     */
    fun persistDocumentGrant(uri: android.net.Uri): String? = try {
        appContext.contentResolver.takePersistableUriPermission(
            uri,
            android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION,
        )
        null
    } catch (e: Exception) {
        SessionLog.line(
            "udb-app ts=${System.currentTimeMillis()} ev=grant_persist_failed why=${e.message}",
        )
        "the document could not be kept for a restart: ${e.message}"
    }

    fun sendFile(deviceId: String, uri: android.net.Uri) {
        val busy = sending?.stage in listOf("awaiting accept", "streaming", "awaiting verdict")
        if (busy) {
            transferNote = "One transfer at a time per session."
            publish()
            return
        }
        io.submit {
            // Choosing the file puts another app in the foreground for as long as the
            // user takes, and on Android that can cost this session its socket. A dead
            // session must not be written to, so reopen on the same trusted pin first.
            val connection = liveSession(deviceId) ?: reopen(deviceId)
            if (connection == null) {
                transferNote = "No session could be opened to that device."
                publish()
                return@submit
            }
            runSend(connection, deviceId, uri)
        }
    }

    /** Reconnect a trusted device using the endpoint and pin already stored for it. */
    private fun reopen(deviceId: String): SessionConnection? {
        val record = store.getDevice(deviceId) ?: return null
        if (record.trustStatus != TrustStatus.TRUSTED) return null
        return openSession(record)
    }

    /** Stop the send in progress. The receiver is told, so it stops waiting. */
    fun cancelSend() {
        sendingStreamId?.let { cancelTransfer(it) }
    }

    private fun runSend(
        connection: SessionConnection,
        deviceId: String,
        uri: android.net.Uri,
        resumeStreamId: Long = 0L,
        resumeFrom: Long = 0L,
    ) {
        val resolver = appContext.contentResolver
        // A resume keeps the id the other device already knows this file by; a fresh
        // send takes the next one.
        val streamId = if (resumeStreamId != 0L) resumeStreamId else streamSeq.incrementAndGet()
        sendingStreamId = streamId
        transferOwner[streamId] = connection
        connection.postWish(streamId, SessionConnection.WISH_RUNNING)
        val displayName =
            queryName(uri) ?: (uri.lastPathSegment?.substringAfterLast('/') ?: "document.bin")
        val safeName = sanitizeTransferName(displayName)

        // One bounded pass gives the digest and the real length: a content URI is
        // not obliged to report a size, and the announcement must not guess one.
        val read = try {
            val stream = resolver.openInputStream(uri)
                ?: throw java.io.IOException("the document could not be opened")
            stream.use { TransferSender.digestOf(it) }
        } catch (e: Exception) {
            transferNote = "Could not read $safeName: ${e.message}"
            // Only a resumed send has a row to settle. A fresh one has nothing recorded yet,
            // and a resume whose document is unreadable must not leave that row `interrupted`
            // and offered again at every startup.
            if (resumeStreamId != 0L) {
                journal.refuse(streamId, deviceId, e.message ?: "the document could not be read")
            }
            sending = SendingProgress(
                deviceId = deviceId,
                name = safeName,
                size = 0L,
                bytesSent = 0L,
                stage = "failed",
                rateKiBps = 0L,
                avgKiBps = 0L,
                etaSeconds = null,
                sha256 = "",
                error = e.message,
            )
            sendingStreamId = null
            publish()
            return
        }

        sending = SendingProgress(
            deviceId = deviceId,
            name = safeName,
            size = read.bytes,
            bytesSent = 0L,
            stage = "awaiting accept",
            rateKiBps = 0L,
            avgKiBps = 0L,
            etaSeconds = null,
            sha256 = read.sha256,
            error = null,
        )
        // The row for an outgoing transfer, written now that this side has read the document
        // and can name it honestly: the digest it will announce, the length it measured, and
        // the URI the persistable grant covers. A send with no row is one a restart cannot
        // revalidate, so a failure here stops the send rather than starting it unaccounted.
        val rowRefused = runCatching {
            journal.sending(
                Sent(
                    peerId = deviceId,
                    streamId = streamId,
                    name = safeName,
                    size = read.bytes,
                    chunkSize = DEFAULT_SEND_CHUNK.toLong(),
                    fileSha256 = read.sha256,
                    sourceRef = uri.toString(),
                    destPath = "",
                    proven = resumeFrom,
                    // No epoch has been opened yet at the moment the row is written: the
                    // receiving device names the epoch, and it is recorded with the first
                    // checkpoint that arrives inside it.
                    generation = 0L,
                ),
            )
        }.exceptionOrNull()
        if (rowRefused != null) {
            transferNote = "Could not record $safeName: ${rowRefused.message}"
            sendingStreamId = null
            publish()
            return
        }
        transferNote = null
        publish()
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                "stream=$streamId ev=sending name=$safeName size=${read.bytes}",
        )

        val startedAt = System.currentTimeMillis()
        var lastPublishedAt = 0L
        var firstByteAt = 0L
        // The epoch the receiving device opened, so a credit grant can be checked
        // against it. Written when the acceptance arrives, read by the credit wait.
        var epoch = 0L
        var stage = "awaiting accept"
        var recordedSendStage: String? = null
        var recordedSendHint = 0L
        // (wall ms, bytes) samples kept only long enough to measure a rolling rate.
        val pace = ArrayDeque<Pair<Long, Long>>()
        val outcome = TransferSender.send(
            streamId = streamId,
            name = safeName,
            size = read.bytes,
            declaredSha = read.sha256,
            chunkSize = DEFAULT_SEND_CHUNK,
            open = {
                resolver.openInputStream(uri)
                    ?: throw java.io.IOException("the document is no longer available")
            },
            out = { connection.sendTransferFrame(it) },
            dataOut = { connection.sendTransferChunk(it) },
            awaitAccept = { wait -> awaitAnswer(connection, streamId, Protocol.TYPE_TRANSFER_ACCEPT, wait) },
            awaitResult = { wait -> awaitAnswer(connection, streamId, Protocol.TYPE_TRANSFER_RESULT, wait) },
            awaitCredit = { wait -> waitForCredit(connection, streamId, wait) { epoch } },
            cancelled = {
                cancels.remove(streamId) || connection.state != DeviceState.CONNECTED
            },
            wish = { connection.wishFor(streamId) },
            setWish = { value -> connection.postWish(streamId, value) },
            awaitControl = { wait -> awaitControl(connection, streamId, wait) },
            // The session ending is its own fact, asked before the cancellation wish: a peer
            // whose process was killed leaves provable bytes behind, and the send is then
            // something the user may choose to resume rather than something they cancelled.
            sessionGone = { !connection.socketOpen },
            resumeFrom = resumeFrom,
            onStage = { shown, proved ->
                stage = shown
                if (shown != recordedSendStage || proved >= recordedSendHint + CHECKPOINT_BYTES) {
                    recordedSendStage = shown
                    recordedSendHint = proved
                    // The sender's own row, on the same rule as the receiver's: state changes
                    // are written, progress ticks are not. `proven` is framed bytes - a claim
                    // toward the peer - and the peer's own resume offset stays the authority.
                    // The one exception is the cadence above: a `sent` row's hint is the only
                    // thing a restarted sender can offer, and a stage change alone wrote it at
                    // the first `transferring` call - before any byte had moved - so #66's
                    // Test 4 found a phone that had framed 12 MiB holding a hint of zero,
                    // which is not parkable and so had no stream to re-announce.
                    journal.stage(streamId, deviceId, shown, proved, epoch, null)
                }
                if (shown == "transferring" || shown == "resuming") {
                    if (firstByteAt == 0L) firstByteAt = System.currentTimeMillis()
                }
                // A stage is only useful to the screen if it is published. The bytes do
                // not move while a transfer is parked, so without this the card keeps
                // showing the last thing a byte caused - "streaming" with a rate - and
                // the Resume button stays disabled on a transfer that is already paused.
                val shownName = if (shown == "transferring") "streaming" else shown
                val stopped = shown == "paused" || shown == "pausing"
                val current = sending
                if (current != null && current.streamId == streamId) {
                    sending = current.copy(
                        bytesSent = proved,
                        stage = shownName,
                        rateKiBps = if (stopped) 0L else current.rateKiBps,
                        etaSeconds = if (stopped) null else current.etaSeconds,
                        epoch = epoch,
                    )
                    publish()
                }
            },
            onEpoch = { opened -> epoch = opened },
            progress = { done ->
                val now = System.currentTimeMillis()
                if (firstByteAt == 0L && done > 0L) firstByteAt = now
                pace.addLast(now to done)
                while (pace.size > 2 && pace.first().first < now - ROLLING_WINDOW_MS) pace.removeFirst()
                if (now - lastPublishedAt >= 250L || done == read.bytes) {
                    lastPublishedAt = now
                    // Rolling rate over the last couple of seconds, average over the
                    // transfer itself, and an estimate only once both exist to
                    // support one. Time spent waiting for the other side to accept is
                    // deliberately left out of all three, and a paused transfer has no
                    // rate at all: no byte moved.
                    val span = now - pace.first().first
                    val windowBytes = done - pace.first().second
                    val rolling = if (span > 100L) windowBytes * 1000 / 1024 / span else 0L
                    val ms = (now - firstByteAt).coerceAtLeast(1L)
                    val avg = done * 1000 / 1024 / ms
                    val eta = if (ms >= 1000L && done > 0L && done < read.bytes) {
                        ((read.bytes - done) * ms / done / 1000L).coerceAtMost(36_000L)
                    } else {
                        null
                    }
                    sending = SendingProgress(
                        deviceId = deviceId,
                        name = safeName,
                        size = read.bytes,
                        bytesSent = done,
                        stage = if (stage == "transferring") "streaming" else stage,
                        rateKiBps = if (stage == "paused" || stage == "pausing") 0L else rolling,
                        avgKiBps = avg,
                        etaSeconds = if (stage == "paused" || stage == "pausing") null else eta,
                        sha256 = read.sha256,
                        error = null,
                        streamId = streamId,
                        epoch = epoch,
                    )
                    publish()
                }
            },
        )
        sendingStreamId = null
        transferOwner.remove(streamId)
        connection.clearWish(streamId)
        val ms = System.currentTimeMillis() - startedAt
        when (outcome) {
            is SendOutcome.Verified -> {
                val avg = if (ms > 0) outcome.bytes * 1000 / 1024 / ms else 0L
                journal.stage(streamId, deviceId, "done", outcome.bytes, epoch, null)
                sending = SendingProgress(
                    deviceId = deviceId,
                    name = safeName,
                    size = outcome.bytes,
                    bytesSent = outcome.bytes,
                    stage = "verified",
                    rateKiBps = avg,
                    avgKiBps = avg,
                    etaSeconds = null,
                    sha256 = outcome.sha256,
                    error = null,
                    streamId = streamId,
                    epoch = epoch,
                )
                transferNote =
                    "Sent $safeName: ${outcome.bytes} bytes verified by the other device in $ms ms."
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=$streamId ev=verified name=$safeName bytes=${outcome.bytes} " +
                        "sha=${outcome.sha256} ms=$ms",
                )
            }

            is SendOutcome.Declined -> {
                journal.stage(streamId, deviceId, "cancelled", 0L, epoch, outcome.reason)
                sending = SendingProgress(
                    deviceId = deviceId,
                    name = safeName,
                    size = read.bytes,
                    bytesSent = 0L,
                    stage = "declined",
                    rateKiBps = 0L,
                    avgKiBps = 0L,
                    etaSeconds = null,
                    sha256 = read.sha256,
                    error = outcome.reason,
                    streamId = streamId,
                    epoch = epoch,
                )
                transferNote = "The other device declined $safeName: ${outcome.reason}"
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=$streamId ev=peer_declined reason=${outcome.reason}",
                )
            }

            is SendOutcome.Failed -> {
                // A send the session cut short is the one failure worth keeping: the
                // bytes already over there are provable, and a resume is a choice the
                // user can make in this run. A cancel or a digest refusal keeps nothing,
                // because there is nothing left to resume from.
                val sessionDied = !connection.socketOpen
                val endWord = if (sessionDied && outcome.bytesSent > 0L) "interrupted" else endStateOf(outcome.reason)
                // One classification, used by the row, the log and the resume offer alike. It
                // used to be three: the park was decided by whether the reason happened to
                // contain the word "cancel", which a dead session did, so the sender kept
                // nothing while the row went on to say `interrupted` - history and behaviour
                // disagreeing in the same breath.
                if (endWord == "interrupted") {
                    parkedSends[streamId] = ParkedSend(
                        deviceId = deviceId,
                        uri = uri,
                        name = safeName,
                        size = read.bytes,
                        sha256 = read.sha256,
                        chunkSize = DEFAULT_SEND_CHUNK,
                        offset = outcome.bytesSent,
                    )
                }
                journal.stage(streamId, deviceId, endWord, outcome.bytesSent, epoch, outcome.reason)
                sending = SendingProgress(
                    deviceId = deviceId,
                    name = safeName,
                    size = read.bytes,
                    bytesSent = outcome.bytesSent,
                    stage = endWord,
                    rateKiBps = 0L,
                    avgKiBps = 0L,
                    etaSeconds = null,
                    sha256 = read.sha256,
                    error = outcome.reason,
                    streamId = streamId,
                    epoch = epoch,
                )
                transferNote = if (sessionDied && parkedSends.containsKey(streamId)) {
                    "$safeName stopped after ${outcome.bytesSent} bytes; it can be resumed once " +
                        "the session is back."
                } else if (endStateOf(outcome.reason) == "cancelled") {
                    "Send cancelled: ${outcome.reason}"
                } else {
                    "Send failed: ${outcome.reason}"
                }
                SessionLog.line(
                    "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                        "stream=$streamId ev=${endWord}_send " +
                        "bytes=${outcome.bytesSent} reason=${outcome.reason}",
                )
            }
        }
        refreshHistory()
    }

    /** The document's own display name, as its provider reports it. */
    private fun queryName(uri: android.net.Uri): String? = try {
        appContext.contentResolver.query(
            uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (index >= 0 && !cursor.isNull(index)) cursor.getString(index) else null
            } else null
        }
    } catch (e: Exception) {
        null
    }

    /**
     * Wait for the peer's answer about *this* stream. A reply about another stream
     * is not ours to consume, so it is logged and skipped rather than mistaken for
     * an answer: a transfer must never be called delivered on someone else's
     * verdict.
     */
    /**
     * Room to keep sending, in chunks: 0 if none arrived in [waitMillis], and a
     * negative number if the user cancelled or the session went away in the middle.
     *
     * It waits in short slices rather than one long block precisely so that a
     * cancelled or dead transfer releases the sender instead of leaving it parked
     * for the whole timeout.
     */
    private fun waitForCredit(
        connection: SessionConnection,
        streamId: Long,
        waitMillis: Long,
        currentEpoch: () -> Long,
    ): Long {
        val deadline = System.currentTimeMillis() + waitMillis
        while (true) {
            if (cancels.contains(streamId) || connection.state != DeviceState.CONNECTED) return -1L
            // A wish to pause must release this wait immediately: the sender acts on it
            // at the boundary it is already parked at, and a credit that never comes is
            // exactly the case where pausing matters.
            when (connection.wishFor(streamId)) {
                SessionConnection.WISH_CANCELLED -> return -1L
                SessionConnection.WISH_PAUSED -> return 0L
            }
            val left = deadline - System.currentTimeMillis()
            if (left <= 0L) return 0L
            val grant = connection.takeTransferCredit(minOf(left, 500L))
            if (grant != null) {
                val chunks = TransferSender.parseCredit(grant, streamId)
                val epoch = TransferSender.creditGeneration(grant)
                // A grant from an epoch this side has left authorizes nothing, so a
                // pause followed by a resume cannot be undone by a credit that was in
                // the air before it. A peer that names no epoch predates all of this.
                if (chunks > 0L && (epoch == null || epoch == currentEpoch())) return chunks
            }
        }
    }

    /**
     * One thing from the session's control inbox, turned into the event a transfer
     * reacts to. A frame naming another stream is not this conversation's business and
     * comes back as null; a wish is level-triggered and read separately, so a wish
     * signal is simply consumed here.
     */
    private fun awaitControl(
        connection: SessionConnection,
        streamId: Long,
        waitMillis: Long,
    ): ControlEvent? {
        val deadline = System.currentTimeMillis() + waitMillis
        while (true) {
            val left = (deadline - System.currentTimeMillis()).coerceAtLeast(0L)
            // A zero budget is not "ask nothing": it is "whatever is already here",
            // which is how a pause marker that arrived between two chunks is seen.
            // Returning before looking made a parked sender look like a dead one.
            val signal = if (left == 0L) connection.pollTransferSignal()
            else connection.takeTransferSignal(minOf(left, 200L))
            if (signal is SessionConnection.TransferSignal.Frame) {
                controlEventOf(signal.envelope, streamId)?.let { return it }
            }
            // A cancel the reader already recorded, or a session that died, releases a
            // transfer parked in any wait.
            if (connection.isTransferCancelled(streamId)) {
                return ControlEvent.Cancelled("cancelled by the other device")
            }
            if (!connection.socketOpen) {
                // Not a cancellation. Whatever this side has proved stays proved, so a
                // deliberate resume after reconnecting has something to check against.
                return ControlEvent.SessionLost
            }
            // A sender also hears the receiver's resume answer on the reply queue,
            // which is where the reader puts every acceptance.
            val reply = connection.takeTransferReply(0L)
            if (reply != null && connection.streamIdOf(reply) == streamId) {
                if (reply.normalizedType() == Protocol.TYPE_TRANSFER_ACCEPT) {
                    TransferSender.parseAccept(reply)?.let { return ControlEvent.ResumeGranted(it) }
                }
                if (reply.normalizedType() == Protocol.TYPE_TRANSFER_RESULT) {
                    TransferSender.parseResult(reply)?.let { return ControlEvent.Cancelled(it.message) }
                }
            }
            if (left == 0L) return null
        }
    }

    private fun controlEventOf(env: Protocol.Envelope, streamId: Long): ControlEvent? {
        val seen = connectionStream(env) ?: return null
        if (seen != streamId) return null
        val generation = env.generationOf()
        return when (env.normalizedType()) {
            Protocol.TYPE_TRANSFER_PAUSE -> ControlEvent.PauseRequested(generation ?: 0L)
            Protocol.TYPE_TRANSFER_PAUSED -> ControlEvent.Paused(env.offsetOf(), generation ?: 0L)
            Protocol.TYPE_TRANSFER_PAUSE_OK ->
                ControlEvent.PauseConfirmed(env.offsetOf(), generation ?: 0L)
            Protocol.TYPE_TRANSFER_RESUME -> ControlEvent.ResumeRequested(generation ?: 0L)
            Protocol.TYPE_TRANSFER_ACCEPT ->
                TransferSender.parseAccept(env)?.let { ControlEvent.ResumeGranted(it) }
            Protocol.TYPE_TRANSFER_CANCEL -> ControlEvent.Cancelled(env.reasonOf())
            else -> null
        }
    }

    private fun connectionStream(env: Protocol.Envelope): Long? =
        ((env.payload as? Protocol.JsonValue.Obj)?.members?.get("stream_id")
            as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()

    private fun Protocol.Envelope.generationOf(): Long? =
        ((payload as? Protocol.JsonValue.Obj)?.members?.get("generation")
            as? Protocol.JsonValue.Num)?.literal?.toLongOrNull()

    private fun Protocol.Envelope.offsetOf(): Long =
        ((payload as? Protocol.JsonValue.Obj)?.members?.get("offset")
            as? Protocol.JsonValue.Num)?.literal?.toLongOrNull() ?: 0L

    private fun Protocol.Envelope.reasonOf(): String =
        ((payload as? Protocol.JsonValue.Obj)?.members?.get("reason")
            as? Protocol.JsonValue.Str)?.value ?: "cancelled by the other device"

    // ---------- pausing, resuming and cancelling ----------

    /**
     * Ask a running transfer - in either direction - to pause, resume or cancel. This
     * sets a wish, it does not declare a state: the screen keeps showing whatever the
     * protocol actually reached, which for a pause means an offset the other device
     * confirmed.
     */
    fun pauseTransfer(streamId: Long) = wishTransfer(streamId, SessionConnection.WISH_PAUSED)

    fun resumeTransfer(streamId: Long) = wishTransfer(streamId, SessionConnection.WISH_RUNNING)

    fun cancelTransfer(streamId: Long) = wishTransfer(streamId, SessionConnection.WISH_CANCELLED)

    private fun wishTransfer(streamId: Long, value: String) {
        val connection = transferOwner[streamId] ?: return
        connection.postWish(streamId, value)
        SessionLog.line(
            "udb-transfer ts=${System.currentTimeMillis()} stream=$streamId ev=wish wish=$value",
        )
    }

    /** The session each live transfer belongs to, so a control can find it by id. */
    private val transferOwner = java.util.concurrent.ConcurrentHashMap<Long, SessionConnection>()

    /**
     * Resume a send the session cut short, in this run. The offset this device had
     * reached is only a claim: the receiver answers with the offset it can prove, and
     * the document is hashed again before another byte of it goes out.
     */
    fun resumeSend(streamId: Long) {
        val parked = parkedSends[streamId] ?: run {
            transferNote = "There is no interrupted send here to resume."
            publish()
            return
        }
        io.submit {
            val connection = liveSession(parked.deviceId) ?: reopen(parked.deviceId)
            if (connection == null) {
                transferNote = "No session could be opened to that device; nothing was sent."
                publish()
                return@submit
            }
            parkedSends.remove(streamId)
            runSend(connection, parked.deviceId, parked.uri, streamId, parked.offset)
        }
    }

    private fun awaitAnswer(
        connection: SessionConnection,
        streamId: Long,
        wantType: String,
        waitMillis: Long,
    ): Protocol.Envelope? {
        val deadline = System.currentTimeMillis() + waitMillis
        while (System.currentTimeMillis() < deadline) {
            val left = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
            val envelope = connection.takeTransferReply(left) ?: continue
            if (envelope.normalizedType() == wantType && connection.streamIdOf(envelope) == streamId) {
                return envelope
            }
            SessionLog.line(
                "udb-transfer ts=${System.currentTimeMillis()} sid=${connection.sessionId} " +
                    "stream=$streamId ev=ignored_reply type=${envelope.normalizedType()}",
            )
        }
        return null
    }

    private fun awaitDecision(streamId: Long, timeoutMillis: Long): String? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            decisions.remove(streamId)?.let { return it }
            try {
                Thread.sleep(120)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return null
    }

    fun disconnect(deviceId: String) {
        live.remove(deviceId)?.disconnectGracefully()
        states[deviceId] = DeviceState.OFFLINE
        publish()
    }

    fun forget(deviceId: String) {
        live.remove(deviceId)?.close()
        store.removeDevice(deviceId)
        store.deleteSettingsUnder("clipboard_sync:$deviceId")
        store.deleteSettingsUnder("notification_sync:$deviceId")
        store.deleteSettingsUnder("notif_filter:$deviceId")
        states.remove(deviceId)
        notes.remove(deviceId)
        endpoints.remove(deviceId)
        discovery?.forget(deviceId)
        publish()
    }

    /** Keeps the row for history, drops the pin: it can never reconnect as trusted. */
    fun revoke(deviceId: String) {
        live.remove(deviceId)?.close()
        store.revokeDevice(deviceId, System.currentTimeMillis() / 1000L)
        store.deleteSettingsUnder("clipboard_sync:$deviceId")
        store.deleteSettingsUnder("notification_sync:$deviceId")
        store.deleteSettingsUnder("notif_filter:$deviceId")
        states[deviceId] = DeviceState.UNPAIRED
        notes[deviceId] = "trust revoked"
        publish()
    }

    fun rename(deviceId: String, name: String) {
        store.renameDevice(deviceId, name)
        publish()
    }

    fun retry(deviceId: String) = connect(deviceId)

    private fun onDiscoveryEvent(event: DiscoveryEvent) {
        when (event) {
            is DiscoveryEvent.Seen -> {
                // Discovery can only ever make a device Available. Trust is a property
                // of the store, not of having been seen.
                val record = store.getDevice(event.record.deviceId)
                if (record == null || record.trustStatus != TrustStatus.TRUSTED) {
                    states.putIfAbsent(event.record.deviceId, DeviceState.AVAILABLE)
                } else {
                    states[record.id] = record.stateOf()
                }
                event.record.endpoint()?.let { endpoints[event.record.deviceId] = "${it.first}:${it.second}" }
            }
            is DiscoveryEvent.Lost -> {
                if (live[event.deviceId] == null) {
                    states[event.deviceId] = DeviceState.OFFLINE
                }
            }
        }
        publish()
    }

    private fun DeviceRecord.stateOf(): DeviceState = when (trustStatus) {
        TrustStatus.TRUSTED -> states[id] ?: DeviceState.OFFLINE
        TrustStatus.REVOKED -> DeviceState.UNPAIRED
        TrustStatus.PENDING -> DeviceState.PAIRING
        TrustStatus.UNPAIRED -> DeviceState.UNPAIRED
    }

    private fun publish() {
        val isClipboardPaused = store.setting("clipboard_paused") == "1"
        val paired = store.listDevices().map { record ->
            DeviceView(
                deviceId = record.id,
                name = record.name,
                platform = record.platform,
                state = states[record.id] ?: record.stateOf(),
                endpoint = endpoints[record.id] ?: record.lastEndpoint,
                lastSeen = record.lastSeen,
                lastConnectedAt = record.lastConnectedAt,
                capabilities = record.capabilities,
                protocolVersion = record.protocolVersion,
                note = notes[record.id],
                clipboardEnabled = store.setting("clipboard_sync:${record.id}") == "1",
                notificationSyncEnabled = store.setting("notification_sync:${record.id}") == "1",
            )
        }.sortedWith(compareBy({ it.name.lowercase() }))

        snapshotBuilder.value = snapshotBuilder.value.copy(
            paired = paired,
            nearby = nearbyDevices(),
            discoveryActive = isDiscovering,
            identityDeviceId = identity.deviceId,
            pairingCryptoAvailable = FfiSpake2Provider.isAvailable(),
            pairingCryptoReason = FfiSpake2Provider.unavailableReason(),
            incoming = incoming.values.sortedBy { it.streamId },
            received = receivedFiles.toList(),
            transferNote = transferNote,
            sending = sending,
            receiving = receiving,
            resumableSends = parkedSends.entries.map { (streamId, parked) ->
                ParkedSendView(
                    streamId = streamId,
                    deviceId = parked.deviceId,
                    name = parked.name,
                    size = parked.size,
                    offset = parked.offset,
                )
            }.sortedBy { it.name },
            history = historyRows,
            clipboardPaused = isClipboardPaused,
            clipboardForeground = isForeground,
            hasPendingRemoteClip = (pendingRemoteClip != null),
            clipboardActivity = synchronized(clipboardActivity) { clipboardActivity.toList() },
        )
    }

    private fun setPairing(progress: PairingProgress?) {
        snapshotBuilder.value = snapshotBuilder.value.copy(pairing = progress)
    }

    private fun setMessage(text: String?) {
        snapshotBuilder.value = snapshotBuilder.value.copy(message = text)
    }

    private fun loadOrCreateCertificate(): Tls.DeviceCertificate {
        val file = java.io.File(appContext.filesDir, CERT_FILE)
        if (file.exists()) {
            try {
                val lines = file.readText().split('\n')
                val ca = B64.decodeStd(lines[0]) ?: error("bad ca")
                val leaf = B64.decodeStd(lines[1]) ?: error("bad leaf")
                val key = B64.decodeStd(lines[2]) ?: error("bad key")
                return Tls.DeviceCertificate(
                    caDer = ca,
                    leafDer = leaf,
                    leafKeyPkcs8 = key,
                    caCert = Tls.parseCertificate(ca),
                    leafCert = Tls.parseCertificate(leaf),
                    leafKey = java.security.KeyFactory.getInstance("EC")
                        .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(key)),
                )
            } catch (e: Exception) {
                // A corrupt certificate file is regenerated rather than half-trusted:
                // the old pin would no longer match anything on disk anyway.
            }
        }
        val fresh = Tls.generateDeviceCertificate()
        file.writeText(
            listOf(B64.encodeStd(fresh.caDer), B64.encodeStd(fresh.leafDer), B64.encodeStd(fresh.leafKeyPkcs8))
                .joinToString("\n"),
        )
        return fresh
    }

    private fun deviceName(): String = android.os.Build.MODEL ?: "Android device"

    /** The Wi-Fi address NSD advertises and pairing offers point at. */
    private fun localAddress(): String? {
        val wifi = appContext.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager
        val ip = wifi?.connectionInfo?.ipAddress ?: 0
        if (ip != 0) {
            return "%d.%d.%d.%d".format(ip and 0xFF, (ip shr 8) and 0xFF, (ip shr 16) and 0xFF, (ip shr 24) and 0xFF)
        }
        return try {
            java.net.NetworkInterface.getNetworkInterfaces().asSequence()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.asSequence() }
                .filter { it is java.net.Inet4Address && !it.isLoopbackAddress }
                .map { it.hostAddress }
                .firstOrNull()
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Failures the network can legitimately produce, and which the UI should
     * therefore describe as a connectivity problem. Anything else is a bug, and
     * reporting it as "unreachable" would send the reader hunting for a network
     * fault that does not exist.
     */
    private fun isExpectedNetworkFailure(e: Throwable): Boolean =
        e is java.net.SocketException ||
            e is java.io.IOException ||
            e is javax.net.ssl.SSLException ||
            e is InterruptedIOException

    /** Log where a pairing run actually died, with the stack, then rethrow. */
    private fun <R> stage(name: String, block: () -> R): R =
        try {
            block()
        } catch (e: Exception) {
            if (isExpectedNetworkFailure(e)) {
                Log.w(TAG, "pairing stage '$name' failed: " + e.javaClass.simpleName, e)
            } else {
                Log.e(TAG, "pairing stage '$name' failed unexpectedly: " + e.javaClass.name, e)
            }
            throw e
        }

    private fun describe(e: Throwable): String = when (e) {
        is Tls.PinMismatchException -> "the peer did not present the certificate we paired with"
        is Tls.TlsProviderUnavailable -> e.message ?: "TLS provider unavailable"
        is Spake2Unavailable -> e.message ?: "pairing crypto unavailable"
        is InterruptedIOException -> "the peer stopped responding"
        is java.net.ConnectException -> "no route to that address"
        is java.net.SocketTimeoutException -> "the peer did not answer in time"
        is java.net.UnknownHostException -> "unknown address"
        else -> "internal error (${e.javaClass.simpleName}); see logcat for the trace"
    }

            companion object {
        private const val TAG = "UdbRuntime"

        /**
         * Sends interrupted in this run, kept so a resume stays a deliberate act rather
         * than something that happens behind the user's back, and the staged files this
         * device *proved* before a session died, by stream id.
         *
         * Both are scoped to the process, not to the Activity. On Android a session dies
         * precisely because the app was backgrounded and its Activity destroyed while the
         * process - and the provable bytes on its disk - stayed alive; scoping these to
         * the Activity threw the proof away at the moment it became needed, so the
         * receiver had nothing to resume against and refused its own file. A process
         * restart still loses them, on purpose: surviving that is M5's restart recovery,
         * and nothing here pretends to offer it.
         */
        private val parkedSends = java.util.concurrent.ConcurrentHashMap<Long, ParkedSend>()
        private val parkedReceives =
            java.util.concurrent.ConcurrentHashMap<Long, ParkedStaged>()
        private const val CERT_FILE = "udb-device-cert.txt"
        private const val APPROVAL_TIMEOUT_MS = 120_000L
        private const val STALE_SWEEP_SECONDS = 15L

        /** Subdirectory of app-private storage that holds verified incoming files. */
        private const val RECEIVED_DIR = "received"

        /** How long an offer stays on screen before this side declines it. */
        private const val USER_DECISION_WAIT_MS = 120_000L
        private const val ACCEPT = "accept"
        private const val DECLINE = "decline"

        /** Only the newest files are listed; the rest stay on disk. */
        private const val MAX_RECEIVED_SHOWN = 20

        /** Rows of transfer history the screen is handed. Bounded, because a device that has
         * moved files for a year should not draw a year. */
        private const val HISTORY_PAGE = 50L

        /** Chunk size for outgoing files, matching the desktop's default. */
        private const val DEFAULT_SEND_CHUNK = 64 * 1024
        /** How far back the displayed "current rate" looks. A shorter window spikes,
         * a longer one is just the average under another name. */
        private const val ROLLING_WINDOW_MS = 2000L

        fun phaseLabel(phase: PairPhase): String = when (phase) {
            PairPhase.START -> "Ready"
            PairPhase.AWAIT_BEGIN -> "Waiting for the other device"
            PairPhase.AWAIT_OFFER -> "Exchanging identities"
            PairPhase.AWAIT_PEER_OFFER -> "Exchanging identities"
            PairPhase.AWAIT_PEER_APPROVE -> "Waiting for approval"
            PairPhase.AWAIT_PEER_APPROVE_B -> "Waiting for approval"
            PairPhase.AWAIT_CHALLENGE -> "Proving the pairing secret"
            PairPhase.AWAIT_RESPONSE -> "Proving the pairing secret"
            PairPhase.AWAIT_CONFIRM -> "Confirming keys"
            PairPhase.AWAIT_IDENTITY_AUTH -> "Binding identities"
            PairPhase.AWAIT_SESSION_OPEN -> "Opening session"
            PairPhase.AWAIT_SESSION_READY -> "Opening session"
            PairPhase.DONE -> "Paired"
            PairPhase.FAILED -> "Failed"
        }
    }
}
