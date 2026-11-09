package app.udb.android

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.Executors

/** The existing dark palette, extended rather than replaced. */
object Palette {
    val Background = Color(0xFF06070A)
    val Foreground = Color(0xFFE8EDE9)
    val Muted = Color(0xFF8A94A0)
    val Good = Color(0xFF8DF0AD)
    val Bad = Color(0xFFF472B6)
    val Warn = Color(0xFFF5D08F)
    val Field = Color(0xFF11151C)
    val Line = Color(0xFF1C2230)
}

/**
 * Colour carries meaning, never decoration: connected is green, anything awaiting
 * the user is amber, failures are pink, and a merely-discovered peer stays muted so
 * it cannot be mistaken for a live session.
 */
private fun stateColor(state: DeviceState): Color = when (state) {
    DeviceState.CONNECTED -> Palette.Good
    DeviceState.PAIRING, DeviceState.AWAITING_APPROVAL, DeviceState.AUTHENTICATING, DeviceState.RECONNECTING ->
        Palette.Warn
    DeviceState.CONNECTION_FAILED -> Palette.Bad
    DeviceState.OFFLINE, DeviceState.UNPAIRED, DeviceState.DISCOVERING, DeviceState.AVAILABLE -> Palette.Muted
}

/**
 * `ACTION_OPEN_DOCUMENT` with the one thing [ActivityResultContracts.OpenDocument] does not
 * ask for: a grant that outlives this activity.
 *
 * The framework hands out a persistable read grant only when the request says so, and the
 * document this device chose may be the one a paused send has to be revalidated against after
 * a restart. Nothing else about the picker changes - same openable filter, same single
 * document, same absence of any storage permission.
 */
private class PersistableOpenDocument :
    ActivityResultContract<Array<String>, android.net.Uri?>() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = if (input.firstOrNull()?.contains('*') == true) "*/*" else input.firstOrNull() ?: "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, input)
            addFlags(
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
            )
        }

    override fun parseResult(resultCode: Int, intent: Intent?): android.net.Uri? =
        if (resultCode == android.app.Activity.RESULT_OK) intent?.data else null
}

@Composable
fun UdbScreen(runtime: UdbRuntime) {
    val snapshot by runtime.snapshot.collectAsState()
    var showAddDevice by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    var pasted by remember { mutableStateOf("") }
    var diagnostics by remember { mutableStateOf("Not run yet") }

    // The system file picker, not a hand-rolled list: the user's own choice of
    // document is what makes an outgoing file a decision rather than a scan of
    // storage. No storage permission is requested for it.
    //
    // The grant is asked for as a *persistable* one, because a transfer the user pauses is a
    // transfer this device may have to talk about again after a restart - and recovery can
    // only revalidate a document it is still allowed to open. The take itself happens in the
    // result callback below, on the thread the platform delivers it on, while the temporary
    // grant is still alive.
    var sendTarget by remember { mutableStateOf<String?>(null) }
    var grantNote by remember { mutableStateOf<String?>(null) }
    val sendPicker = rememberLauncherForActivityResult(
        PersistableOpenDocument(),
    ) { uri ->
        val target = sendTarget
        sendTarget = null
        if (uri != null && target != null) {
            grantNote = runtime.persistDocumentGrant(uri)
            runtime.sendFile(target, uri)
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = Palette.Background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Header(snapshot.identityDeviceId)
            PermissionRow(runtime)
            CryptoAvailabilityRow(snapshot)
            PairingSection(runtime, snapshot)
            ActionRow(
                onAdd = { showAddDevice = !showAddDevice },
                onPublishOffer = { runtime.publishPairingOffer(); showAddDevice = true },
                onAwaitInbound = { runtime.awaitInboundPairing() },
            )
            if (showAddDevice) {
                AddDeviceSection(
                    scannerVisible = showScanner,
                    onScan = { showScanner = !showScanner },
                    pasted = pasted,
                    onPastedChange = { pasted = it },
                    onUsePayload = {
                        runtime.pairWithQr(pasted)
                        pasted = ""
                        showAddDevice = false
                    },
                )
            }
            if (showScanner) {
                QrScanner { text ->
                    showScanner = false
                    if (text != null) runtime.pairWithQr(text)
                }
            }
            PairedSection(
                runtime = runtime,
                devices = snapshot.paired,
                diagnostics = diagnostics,
                onRunDiagnostics = { diagnostics = runDiagnostics().joinToString("\n") },
                onSend = { deviceId ->
                    sendTarget = deviceId
                    sendPicker.launch(arrayOf("*/*"))
                },
            )
            TransfersSection(runtime, snapshot, grantNote)
            ClipboardSection(runtime, snapshot)
            HistorySection(snapshot)
            NearbySection(devices = snapshot.nearby, discovering = snapshot.discoveryActive)
            snapshot.message?.let { MessageLine(it) }
        }
    }
}

@Composable
private fun Header(deviceId: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Universal Device Bridge", color = Palette.Foreground, style = MaterialTheme.typography.headlineMedium)
        Text(
            "Android ⇄ Windows over local Wi-Fi and direct peer links.",
            color = Palette.Muted,
            style = MaterialTheme.typography.bodyMedium,
        )
        LabeledValue("This device", deviceId)
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, color = Palette.Foreground, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 6.dp))
}

@Composable
private fun Chip(text: String, color: Color) {
    Box(
        modifier = Modifier
            .background(Palette.Field, MaterialTheme.shapes.small)
            .padding(horizontal = 8.dp, vertical = 3.dp),
    ) {
        Text(text, color = color, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun MessageLine(text: String) {
    Text(text, color = Palette.Warn, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun PermissionRow(runtime: UdbRuntime) {
    val context = LocalContext.current
    val required = requiredDiscoveryPermissions()
    val missing = required.filter {
        ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        runtime.startDiscovery()
    }
    if (missing.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                "Discovery needs: ${missing.joinToString(", ") { readablePermission(it) }}",
                color = Palette.Warn,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(permissionRationale(missing), color = Palette.Muted, style = MaterialTheme.typography.bodySmall)
            Button(onClick = { launcher.launch(missing.toTypedArray()) }) {
                Text("Allow discovery", color = Palette.Background)
            }
        }
    }
}

private fun readablePermission(permission: String): String = when (permission) {
    Manifest.permission.ACCESS_FINE_LOCATION -> "nearby devices (Android folds LAN visibility into location before API 33)"
    Manifest.permission.NEARBY_WIFI_DEVICES -> "nearby devices"
    Manifest.permission.CHANGE_WIFI_MULTICAST_STATE -> "multicast (so mDNS replies are not filtered by the Wi-Fi driver)"
    Manifest.permission.CAMERA -> "camera"
    else -> permission.substringAfterLast('.')
}

private fun permissionRationale(permissions: List<String>): String = when {
    permissions.contains(Manifest.permission.NEARBY_WIFI_DEVICES) ||
        permissions.contains(Manifest.permission.ACCESS_FINE_LOCATION) ->
        "Android only delivers multicast service records to an app that may see nearby devices. UDB never reads your position."

    permissions.contains(Manifest.permission.CHANGE_WIFI_MULTICAST_STATE) ->
        "A multicast lock keeps mDNS replies reachable while discovery runs, and is released when it stops."

    else -> "Needed for local-network discovery only."
}

/**
 * Honest capability reporting: if the Rust pairing library is not reachable in this
 * build, pairing cannot complete, so the app says so up front rather than letting a
 * run die at the identity-binding step with an unexplained error.
 */
@Composable
private fun CryptoAvailabilityRow(snapshot: RuntimeSnapshot) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Chip(
            if (snapshot.pairingCryptoAvailable) "Pairing crypto: present" else "Pairing crypto: unavailable",
            if (snapshot.pairingCryptoAvailable) Palette.Good else Palette.Bad,
        )
        if (!snapshot.pairingCryptoAvailable) {
            Text(
                snapshot.pairingCryptoReason ?: "",
                color = Palette.Muted,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun PairingSection(runtime: UdbRuntime, snapshot: RuntimeSnapshot) {
    val progress = snapshot.pairing ?: return
    SectionTitle("Pairing")
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(progress.phase, color = stateColor(progress.state), style = MaterialTheme.typography.titleSmall)
        progress.peer?.let { peer ->
            ApprovalCard(
                peer = peer,
                onApprove = { runtime.approvePeer(peer.deviceId) },
                onReject = { runtime.rejectPeer(peer.deviceId) },
            )
        }
        progress.error?.let { Text(it, color = Palette.Bad, style = MaterialTheme.typography.bodyMedium) }
        if (!progress.finished) {
            OutlinedButton(onClick = { runtime.cancelPairing() }) { Text("Cancel", color = Palette.Foreground) }
        }
    }
}

/**
 * The approval screen: what the peer *claims*. The pin hash is the SHA-256 of the CA
 * it offered, shown so a user comparing two screens would notice a substitution.
 * Nothing is trusted until the identity proof over this channel verifies, which is
 * why the copy says "claims".
 */
@Composable
private fun ApprovalCard(peer: PeerInfo, onApprove: () -> Unit, onReject: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Palette.Field, MaterialTheme.shapes.medium)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text("Pair with this device?", color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
        LabeledValue("Claimed name", peer.name)
        LabeledValue("Platform", peer.platform.wire)
        LabeledValue("Device id", peer.deviceId)
        LabeledValue("Pin hash", peer.pinSha256)
        LabeledValue("Protocol", peer.protocolVersion.toString())
        LabeledValue("Capabilities", if (peer.capabilities.isEmpty()) "none advertised" else peer.capabilities.joinToString(", "))
        Text(
            "Approving lets this device pair with yours. Its certificate becomes trusted only after it proves it owns the identity key above.",
            color = Palette.Muted,
            style = MaterialTheme.typography.bodySmall,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 4.dp)) {
            Button(onClick = onApprove) { Text("Approve", color = Palette.Background) }
            OutlinedButton(onClick = onReject) { Text("Reject", color = Palette.Foreground) }
        }
    }
}

@Composable
private fun LabeledValue(label: String, value: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, color = Palette.Muted, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(104.dp))
        Text(value, color = Palette.Foreground, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun ActionRow(onAdd: () -> Unit, onPublishOffer: () -> Unit, onAwaitInbound: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(onClick = onAdd) { Text("Add device", color = Palette.Background) }
            OutlinedButton(onClick = onPublishOffer) { Text("Show pairing code", color = Palette.Foreground) }
        }
        OutlinedButton(onClick = onAwaitInbound) { Text("Listen for an inbound pairing", color = Palette.Foreground) }
    }
}

/**
 * Two entry points, labelled differently on purpose. The camera scanner is a scan.
 * The text field is the link/paste entry point - the same payload delivered by the
 * `udb:` deep link or typed in - and is never presented as a scan, because on a
 * device with no real camera scene that would be a lie.
 */
@Composable
private fun AddDeviceSection(
    scannerVisible: Boolean,
    onScan: () -> Unit,
    pasted: String,
    onPastedChange: (String) -> Unit,
    onUsePayload: () -> Unit,
) {
    SectionTitle("Add a device")
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
            "Scan the pairing code shown by the other device, or use the link entry point below.",
            color = Palette.Muted,
            style = MaterialTheme.typography.bodyMedium,
        )
        OutlinedButton(onClick = onScan) {
            Text(if (scannerVisible) "Hide camera" else "Open camera scanner", color = Palette.Foreground)
        }
        OutlinedTextField(
            value = pasted,
            onValueChange = onPastedChange,
            label = { Text("Link / paste entry point (udb:1:...)", color = Palette.Muted) },
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 96.dp),
            textStyle = MaterialTheme.typography.bodySmall,
            maxLines = 4,
        )
        Button(onClick = onUsePayload, enabled = pasted.isNotBlank()) {
            Text("Pair with this code", color = Palette.Background)
        }
    }
}

/** Real CameraX + ML Kit scanning. The camera permission is asked for, not assumed. */
@Composable
private fun QrScanner(onResult: (String?) -> Unit) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    var refused by remember { mutableStateOf(false) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        granted = allowed
        refused = !allowed
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (!granted) {
            Button(onClick = { request.launch(Manifest.permission.CAMERA) }) {
                Text("Allow camera", color = Palette.Background)
            }
            if (refused) {
                Text("Camera permission was refused. Use the link entry point instead.", color = Palette.Bad,
                    style = MaterialTheme.typography.bodySmall)
            }
        } else {
            CameraQrView(onResult)
        }
    }
}

@Composable
private fun CameraQrView(onResult: (String?) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { PreviewView(context) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    var failure by remember { mutableStateOf<String?>(null) }
    val scanner = remember {
        BarcodeScanning.getClient(BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
    }

    DisposableEffect(Unit) {
        val providerFuture = ProcessCameraProvider.getInstance(context)
        providerFuture.addListener({
            val provider = try {
                providerFuture.get()
            } catch (e: Exception) {
                failure = "The camera could not be opened: ${e.javaClass.simpleName}"
                return@addListener
            }
            try {
                val preview = Preview.Builder().build()
                    .also { it.setSurfaceProvider(previewView.surfaceProvider) }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { reader ->
                        reader.setAnalyzer(analysisExecutor) { image ->
                            val mediaImage = image.image
                            if (mediaImage == null) {
                                image.close()
                            } else {
                                // ML Kit decodes the YUV planes itself from android.media.Image,
                                // so no hand-rolled NV21 conversion is needed here.
                                scanner.process(InputImage.fromMediaImage(mediaImage, image.imageInfo.rotationDegrees))
                                    .addOnSuccessListener { codes ->
                                        codes.firstOrNull { !it.rawValue.isNullOrBlank() }?.rawValue?.let(onResult)
                                    }
                                image.close()
                            }
                        }
                    }
                provider.unbindAll()
                provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (e: Exception) {
                failure = "Camera binding failed: ${e.javaClass.simpleName}"
            }
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            scanner.close()
            analysisExecutor.shutdown()
            try {
                if (providerFuture.isDone) providerFuture.get().unbindAll()
            } catch (e: Exception) {
                // Teardown of an already-released camera is not worth reporting.
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(300.dp),
    ) {
        AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
        failure?.let {
            Text(it, color = Palette.Bad, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(8.dp))
        }
    }
}

@Composable
private fun PairedSection(
    runtime: UdbRuntime,
    devices: List<DeviceView>,
    diagnostics: String,
    onRunDiagnostics: () -> Unit,
    onSend: (String) -> Unit,
) {
    SectionTitle("Your devices")
    if (devices.isEmpty()) {
        Text(
            "Nothing is paired yet. Every device listed here has completed a pairing run whose identity proof verified.",
            color = Palette.Muted,
            style = MaterialTheme.typography.bodyMedium,
        )
    } else {
        // The whole list renders in the screen's own scroll container: no truncation,
        // no "and 3 more".
        devices.forEach { device ->
            DeviceCard(
                device = device,
                onConnect = { runtime.connect(device.deviceId) },
                onDisconnect = { runtime.disconnect(device.deviceId) },
                onRevoke = { runtime.revoke(device.deviceId) },
                onForget = { runtime.forget(device.deviceId) },
                onRetry = { runtime.retry(device.deviceId) },
                onSend = { onSend(device.deviceId) },
                onToggleClipboard = { runtime.setDeviceClipboardEnabled(device.deviceId, !device.clipboardEnabled) },
                onToggleNotification = { runtime.setNotificationSyncEnabled(device.deviceId, !device.notificationSyncEnabled) },
            )
        }
    }

    SectionTitle("Diagnostics")
    HorizontalDivider(color = Palette.Line)
    TextButton(onClick = onRunDiagnostics) { Text("Run protocol diagnostics", color = Palette.Foreground) }
    Text(diagnostics, color = Palette.Muted, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
}

@Composable
private fun DeviceCard(
    device: DeviceView,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRevoke: () -> Unit,
    onForget: () -> Unit,
    onRetry: () -> Unit,
    onSend: () -> Unit,
    onToggleClipboard: () -> Unit,
    onToggleNotification: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Palette.Field, MaterialTheme.shapes.medium)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(device.name, color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
            Chip(device.state.label, stateColor(device.state))
        }
        LabeledValue("Platform", device.platform)
        LabeledValue("Device id", device.deviceId)
        device.endpoint?.let { LabeledValue("Endpoint", it) }
        LabeledValue("Last connected", formatEpoch(device.lastConnectedAt))
        LabeledValue("Seen", formatEpoch(device.lastSeen))
        LabeledValue("Capabilities", if (device.capabilities.isEmpty()) "none advertised" else device.capabilities.joinToString(", "))
        LabeledValue("Protocol", device.protocolVersion.toString())
        device.note?.let { Text(it, color = Palette.Bad, style = MaterialTheme.typography.bodySmall) }
        if (device.capabilities.contains("clipboard")) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Clipboard sync",
                    color = Palette.Muted,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(onClick = onToggleClipboard) {
                    Text(
                        if (device.clipboardEnabled) "Clipboard: On" else "Clipboard: Off",
                        color = if (device.clipboardEnabled) Palette.Good else Palette.Muted,
                    )
                }
            }
        }
        if (device.capabilities.contains("notifications")) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Notification sync",
                    color = Palette.Muted,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(onClick = onToggleNotification) {
                    Text(
                        if (device.notificationSyncEnabled) "Notifications: On" else "Notifications: Off",
                        color = if (device.notificationSyncEnabled) Palette.Good else Palette.Muted,
                    )
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
            when {
                device.state.isConnected -> {
                    Button(onClick = onSend) { Text("Send file", color = Palette.Background) }
                    OutlinedButton(onClick = onDisconnect) {
                        Text("Disconnect", color = Palette.Foreground)
                    }
                }
                device.state == DeviceState.CONNECTION_FAILED -> Button(onClick = onRetry) {
                    Text("Retry", color = Palette.Background)
                }
                else -> Button(onClick = onConnect) { Text("Connect", color = Palette.Background) }
            }
            OutlinedButton(onClick = onRevoke) { Text("Revoke", color = Palette.Foreground) }
            OutlinedButton(onClick = onForget) { Text("Forget", color = Palette.Foreground) }
        }
    }
}

/**
 * Fed only by real NSD results. Nothing here can make a peer look trusted, paired or
 * connected: an advertisement is not an identity.
 */
@Composable
private fun NearbySection(devices: List<NearbyDevice>, discovering: Boolean) {
    SectionTitle(if (discovering) "Nearby devices" else "Nearby devices (discovery stopped)")
    if (devices.isEmpty()) {
        Text(
            "No UDB service seen on this network. An advertisement here proves presence only, never trust.",
            color = Palette.Muted,
            style = MaterialTheme.typography.bodyMedium,
        )
    } else {
        devices.forEach { device ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Field, MaterialTheme.shapes.medium)
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(device.name, color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
                    Chip(if (device.isPaired) "Paired" else "Available", Palette.Muted)
                }
                LabeledValue("Platform", device.platform)
                LabeledValue("Device id", device.deviceId)
                device.endpoint?.let { LabeledValue("Endpoint", it) }
                LabeledValue("Capabilities", if (device.capabilities.isEmpty()) "none advertised" else device.capabilities.joinToString(", "))
                LabeledValue("Protocol", device.protocolVersion.toString())
            }
        }
    }
}

private fun formatEpoch(seconds: Long): String {
    if (seconds <= 0L) return "never"
    return java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US)
        .format(java.util.Date(seconds * 1000L))
}

/**
 * Files the other device wants to send, and files this device has received.
 *
 * An incoming transfer is a decision, not a progress bar: the name and size here
 * are what the sender *claims*, shown so the user can judge them. Nothing is
 * written to storage, and no bytes are asked for, until Accept is pressed. A
 * received entry is a fact - the file exists, and the digest under it was
 * computed by this device from the bytes it actually wrote.
 */
@Composable
private fun TransfersSection(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
    grantNote: String?,
) {
    if (snapshot.incoming.isEmpty() && snapshot.received.isEmpty() &&
        snapshot.transferNote == null && snapshot.sending == null && grantNote == null &&
        snapshot.resumableSends.isEmpty()
    ) {
        return
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        SectionTitle("File transfers")
        grantNote?.let {
            Text(it, color = Palette.Warn, style = MaterialTheme.typography.bodySmall)
        }
        snapshot.incoming.forEach { offer ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Field, MaterialTheme.shapes.medium)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Incoming file", color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
                LabeledValue("From", offer.deviceName)
                LabeledValue("Name", offer.name)
                LabeledValue("Size", "${offer.size} bytes")
                LabeledValue("Declared digest", offer.declaredSha256)
                Text(
                    "Nothing is written until you accept. After it arrives, this device hashes what it received " +
                        "and only calls the file delivered if the two digests match.",
                    color = Palette.Muted,
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 4.dp)) {
                    Button(onClick = { runtime.acceptTransfer(offer.streamId) }) {
                        Text("Accept", color = Palette.Background)
                    }
                    OutlinedButton(onClick = { runtime.declineTransfer(offer.streamId) }) {
                        Text("Decline", color = Palette.Foreground)
                    }
                }
            }
        }
        snapshot.sending?.let { s ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Field, MaterialTheme.shapes.medium)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Sending", color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
                LabeledValue("To", snapshot.paired.firstOrNull { it.deviceId == s.deviceId }?.name ?: s.deviceId)
                LabeledValue("File", s.name)
                LabeledValue("Size", "${s.size} bytes")
                LabeledValue("Sent", "${s.bytesSent} bytes (${s.percent}%)")
                if (s.rateKiBps > 0L) {
                    LabeledValue("Rate", "${s.rateKiBps} KiB/s")
                }
                if (s.avgKiBps > 0L) {
                    LabeledValue("Average", "${s.avgKiBps} KiB/s")
                }
                s.etaSeconds?.let {
                    LabeledValue(
                        "Remaining",
                        if (it >= 60) "${it / 60}m ${it % 60}s" else "${it}s",
                    )
                }
                LabeledValue("Digest", s.sha256)
                Text(
                    s.error?.let { "${s.stage}: $it" } ?: s.stage,
                    color = if (s.error != null) Palette.Bad else Palette.Muted,
                    style = MaterialTheme.typography.bodySmall,
                )
                // The controls follow the protocol, not the other way round: Pause is
                // offered only once the other device has opened an epoch it can stop
                // at, Resume only while the pause is confirmed, and Cancel until the
                // transfer has reached an end it cannot leave.
                val moving = s.stage in setOf("awaiting accept", "streaming", "resuming", "pausing")
                val done = s.stage in setOf("verified", "declined", "failed", "cancelled", "interrupted")
                if (!done) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 4.dp)) {
                        OutlinedButton(
                            onClick = { runtime.pauseTransfer(s.streamId) },
                            enabled = s.epoch > 0L && moving,
                        ) {
                            Text("Pause", color = Palette.Foreground)
                        }
                        OutlinedButton(
                            onClick = { runtime.resumeTransfer(s.streamId) },
                            enabled = s.stage == "paused",
                        ) {
                            Text("Resume", color = Palette.Foreground)
                        }
                        OutlinedButton(onClick = { runtime.cancelTransfer(s.streamId) }) {
                            Text("Cancel", color = Palette.Foreground)
                        }
                    }
                }
            }
        }
        snapshot.receiving?.let { r ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Field, MaterialTheme.shapes.medium)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Receiving", color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
                LabeledValue(
                    "From",
                    snapshot.paired.firstOrNull { it.deviceId == r.deviceId }?.name ?: r.deviceId,
                )
                LabeledValue("File", r.name)
                LabeledValue("Size", "${r.size} bytes")
                LabeledValue("Received", "${r.bytesReceived} bytes (${r.percent}%)")
                if (r.stage == "paused") {
                    LabeledValue("Paused at", "${r.bytesReceived} bytes, confirmed here")
                }
                LabeledValue("Expected digest", r.sha256)
                Text(
                    r.error?.let { "${r.stage}: $it" } ?: r.stage,
                    color = if (r.error != null) Palette.Bad else Palette.Muted,
                    style = MaterialTheme.typography.bodySmall,
                )
                val live = r.stage in setOf("receiving", "resuming", "pausing", "paused")
                if (live) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 4.dp)) {
                        OutlinedButton(
                            onClick = { runtime.pauseTransfer(r.streamId) },
                            enabled = r.stage != "paused",
                        ) {
                            Text("Pause", color = Palette.Foreground)
                        }
                        OutlinedButton(
                            onClick = { runtime.resumeTransfer(r.streamId) },
                            enabled = r.stage == "paused",
                        ) {
                            Text("Resume", color = Palette.Foreground)
                        }
                        OutlinedButton(onClick = { runtime.cancelTransfer(r.streamId) }) {
                            Text("Cancel", color = Palette.Foreground)
                        }
                    }
                }
            }
        }
        if (snapshot.resumableSends.isNotEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Field, MaterialTheme.shapes.medium)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    "Interrupted sends",
                    color = Palette.Foreground,
                    style = MaterialTheme.typography.titleSmall,
                )
                snapshot.resumableSends.forEach { parked ->
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "${parked.name}: ${parked.offset} of ${parked.size} bytes",
                            color = Palette.Muted,
                            style = MaterialTheme.typography.bodySmall,
                            // The name and the two counts are longer than a narrow screen:
                            // unweighted, this text ran to the edge and pushed the Resume
                            // button past it, so the one action that continues an interrupted
                            // send could not be reached. It is the button that matters here,
                            // so the text gives way and the button stays.
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                        )
                        OutlinedButton(onClick = { runtime.resumeSend(parked.streamId) }) {
                            Text("Resume", color = Palette.Foreground)
                        }
                    }
                }
            }
        }
        snapshot.transferNote?.let { note ->
            Text(
                note,
                color = if (note.startsWith("Transfer failed") || note.startsWith("Refused")) Palette.Bad else Palette.Foreground,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (snapshot.received.isNotEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(180.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                snapshot.received.forEach { file ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(Palette.Field, MaterialTheme.shapes.small)
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(file.name, color = Palette.Foreground, style = MaterialTheme.typography.bodySmall)
                        Text(
                            "${file.bytes} bytes",
                            color = Palette.Muted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            file.sha256,
                            color = Palette.Muted,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
    }
}

private fun formatTime(millis: Long): String {
    if (millis <= 0L) return "-"
    return java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
        .format(java.util.Date(millis))
}

/**
 * Universal clipboard section.
 *
 * Implements M6 Spec §12.2:
 * 1. SectionTitle("Clipboard")
 * 2. Global Switch: checked = !snapshot.clipboardPaused, toggle pauses/resumes sync.
 * 3. Status line: "Capturing while UDB is open" in Muted vs
 *    "UDB is in the background — automatic capture is paused" in Warn.
 * 4. "Send clipboard to PC" button.
 * 5. "Paste from Windows" button when hasPendingRemoteClip is true.
 * 6. Recent activity list (up to 8 items, monospace tabular-nums).
 * 7. "Clear list" TextButton.
 */
@Composable
private fun ClipboardSection(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Palette.Field, MaterialTheme.shapes.medium)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Clipboard", color = Palette.Foreground, style = MaterialTheme.typography.titleSmall)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    if (snapshot.clipboardPaused) "Paused" else "Active",
                    color = if (snapshot.clipboardPaused) Palette.Warn else Palette.Good,
                    style = MaterialTheme.typography.bodySmall,
                )
                Switch(
                    checked = !snapshot.clipboardPaused,
                    onCheckedChange = { runtime.setClipboardPaused(!it) },
                )
            }
        }

        // Status line: tells the truth about Android 10+ background restriction
        if (snapshot.clipboardForeground) {
            Text(
                "Capturing while UDB is open",
                color = Palette.Muted,
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Text(
                "UDB is in the background — automatic capture is paused",
                color = Palette.Warn,
                style = MaterialTheme.typography.bodySmall,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val anyConnected = snapshot.paired.any { it.state.isConnected && it.capabilities.contains("clipboard") && it.clipboardEnabled }
            Button(
                onClick = { runtime.sendClipboardToPc() },
                enabled = anyConnected && !snapshot.clipboardPaused,
            ) {
                Text("Send clipboard to PC", color = Palette.Background)
            }

            if (snapshot.hasPendingRemoteClip) {
                Button(
                    onClick = { runtime.pastePendingRemoteClip() },
                ) {
                    Text("Paste from Windows", color = Palette.Background)
                }
            }
        }

        HorizontalDivider(color = Palette.Line)

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Recent activity", color = Palette.Foreground, style = MaterialTheme.typography.bodySmall)
            if (snapshot.clipboardActivity.isNotEmpty()) {
                TextButton(onClick = { runtime.clearClipboardActivity() }) {
                    Text("Clear list", color = Palette.Muted, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        if (snapshot.clipboardActivity.isEmpty()) {
            Text(
                "No recent clipboard activity",
                color = Palette.Muted,
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                snapshot.clipboardActivity.reversed().forEach { act ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                formatTime(act.timestamp),
                                color = Palette.Muted,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                            val dirColor = when (act.direction) {
                                "in" -> Palette.Good
                                "out" -> Palette.Foreground
                                "held" -> Palette.Warn
                                else -> Palette.Muted
                            }
                            val dirText = when (act.direction) {
                                "in" -> "↓ IN"
                                "out" -> "↑ OUT"
                                "held" -> "⏸ HELD"
                                else -> act.direction
                            }
                            Chip(dirText, dirColor)
                            Text(
                                act.peerDeviceId.take(8) + "…",
                                color = Palette.Muted,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                "${act.bytes} B",
                                color = Palette.Foreground,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(
                                act.sha256Prefix,
                                color = Palette.Muted,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * This device's own transfer history, as the journal wrote it and startup recovery decided it.
 *
 * The words in a row are the stored status, not a rendering of the last progress tick, so a
 * transfer the database has settled as `recovery_required` cannot be shown as resumable. The
 * byte count is what *this* side can account for: promised offsets for a receive, framed
 * bytes for a send - and a send's framed count is a claim toward the peer, which is why a
 * resume of one starts from the peer's own number rather than this one.
 */
@Composable
private fun HistorySection(snapshot: RuntimeSnapshot) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        SectionTitle("Transfer history")
        if (snapshot.history.isEmpty()) {
            Text(
                "No transfer has been recorded on this device yet.",
                color = Palette.Muted,
                style = MaterialTheme.typography.bodySmall,
            )
            return
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .height(220.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            snapshot.history.forEach { row ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Palette.Field, MaterialTheme.shapes.small)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(row.name, color = Palette.Foreground, style = MaterialTheme.typography.bodySmall)
                    Text(
                        "${if (row.direction == "sent") "to" else "from"} ${row.deviceId} · " +
                            "${row.proven} of ${row.size} bytes accounted for here",
                        color = Palette.Muted,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (row.reason.isNotEmpty()) {
                        Text(row.reason, color = Palette.Muted, style = MaterialTheme.typography.bodySmall)
                    }
                    Text(
                        row.stage,
                        color = when (row.stage) {
                            TrustSql.STATUS_COMPLETED -> Palette.Good
                            TrustSql.STATUS_FAILED, STATUS_RECOVERY_REQUIRED -> Palette.Bad
                            TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED, STATUS_COMPLETING -> Palette.Warn
                            else -> Palette.Muted
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }
}
