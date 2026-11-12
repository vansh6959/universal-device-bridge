package app.udb.android

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.Executors

/** Refined dark theme palette matching the desktop UDB styling. */
object Palette {
    val Background = Color(0xFF07090E)
    val Surface = Color(0xFF0E1219)
    val SurfaceRaised = Color(0xFF141A24)
    val SurfaceHighlight = Color(0xFF1C2432)
    val Field = Color(0xFF141A24)
    val Foreground = Color(0xFFF0F4F2)
    val Muted = Color(0xFF8D98A7)
    val Dim = Color(0xFF5C6778)
    val Accent = Color(0xFF7CF5C4)
    val AccentDim = Color(0xFF255D48)
    val Good = Color(0xFF8DF0AD)
    val Bad = Color(0xFFF472B6)
    val Warn = Color(0xFFF5D08F)
    val Line = Color(0xFF222B38)
    val BorderLight = Color(0x24FFFFFF)
}

private fun stateColor(state: DeviceState): Color = when (state) {
    DeviceState.CONNECTED -> Palette.Good
    DeviceState.PAIRING, DeviceState.AWAITING_APPROVAL, DeviceState.AUTHENTICATING, DeviceState.RECONNECTING ->
        Palette.Warn
    DeviceState.CONNECTION_FAILED -> Palette.Bad
    DeviceState.OFFLINE, DeviceState.UNPAIRED, DeviceState.DISCOVERING, DeviceState.AVAILABLE -> Palette.Muted
}

fun hasNotificationListenerPermission(context: Context): Boolean {
    val enabled = Settings.Secure.getString(
        context.contentResolver,
        "enabled_notification_listeners",
    ) ?: return false
    val pkg = context.packageName
    return enabled.contains("$pkg/app.udb.android.UdbNotificationListener") ||
        enabled.contains("$pkg/.UdbNotificationListener")
}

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

enum class AndroidTab(val title: String) {
    HOME("Home"),
    DEVICES("Devices"),
    TRANSFERS("Transfers"),
    CLIPBOARD("Clipboard"),
    NOTIFICATIONS("Notifications"),
    SETTINGS("Settings"),
}

@Composable
fun UdbScreen(runtime: UdbRuntime) {
    val snapshot by runtime.snapshot.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var sendTarget by remember { mutableStateOf<String?>(null) }
    var grantNote by remember { mutableStateOf<String?>(null) }
    var showAddDeviceSheet by remember { mutableStateOf(false) }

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

    val tabs = AndroidTab.values()

    Scaffold(
        containerColor = Palette.Background,
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Palette.Surface)
                    .border(width = 1.dp, color = Palette.Line),
            ) {
                // Top Branding Bar
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(
                                    Brush.linearGradient(
                                        listOf(Palette.Accent, Palette.AccentDim),
                                    ),
                                )
                                .border(1.dp, Palette.BorderLight, RoundedCornerShape(10.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                "U",
                                color = Palette.Background,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Black,
                            )
                        }
                        Column {
                            Text(
                                "UDB",
                                color = Palette.Foreground,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = (-0.5).sp,
                            )
                            Text(
                                "Universal Device Bridge",
                                color = Palette.Muted,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }

                    val connected = snapshot.paired.count { it.state == DeviceState.CONNECTED }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(16.dp))
                            .background(Palette.SurfaceRaised)
                            .border(
                                1.dp,
                                if (connected > 0) Palette.Good.copy(alpha = 0.35f) else Palette.BorderLight,
                                RoundedCornerShape(16.dp),
                            )
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(if (connected > 0) Palette.Good else Palette.Dim),
                            )
                            Text(
                                if (connected > 0) "$connected Online" else "Offline",
                                color = if (connected > 0) Palette.Good else Palette.Muted,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }

                // Modern Pill Tab Row
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    tabs.forEachIndexed { index, tab ->
                        val isSelected = selectedTab == index
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(20.dp))
                                .background(
                                    if (isSelected) Palette.Accent else Palette.SurfaceRaised,
                                )
                                .border(
                                    width = 1.dp,
                                    color = if (isSelected) Palette.Accent else Palette.Line,
                                    shape = RoundedCornerShape(20.dp),
                                )
                                .clickable { selectedTab = index }
                                .padding(horizontal = 15.dp, vertical = 7.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                tab.title,
                                fontSize = 13.sp,
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                color = if (isSelected) Palette.Background else Palette.Muted,
                            )
                        }
                    }
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (tabs[selectedTab]) {
                AndroidTab.HOME -> HomeView(
                    runtime = runtime,
                    snapshot = snapshot,
                    onNavigateTab = { selectedTab = it },
                    onSendFile = {
                        val firstConnected = snapshot.paired.firstOrNull { it.state == DeviceState.CONNECTED }
                        if (firstConnected != null) {
                            sendTarget = firstConnected.deviceId
                            sendPicker.launch(arrayOf("*/*"))
                        } else {
                            selectedTab = AndroidTab.DEVICES.ordinal
                        }
                    },
                    onOpenAddDevice = {
                        selectedTab = AndroidTab.DEVICES.ordinal
                        showAddDeviceSheet = true
                    },
                )
                AndroidTab.DEVICES -> DevicesView(
                    runtime = runtime,
                    snapshot = snapshot,
                    showAddDeviceInitial = showAddDeviceSheet,
                    onResetAddDevice = { showAddDeviceSheet = false },
                    onSendFile = { deviceId ->
                        sendTarget = deviceId
                        sendPicker.launch(arrayOf("*/*"))
                    },
                )
                AndroidTab.TRANSFERS -> TransfersView(
                    runtime = runtime,
                    snapshot = snapshot,
                    grantNote = grantNote,
                    onSendFile = { deviceId ->
                        sendTarget = deviceId
                        sendPicker.launch(arrayOf("*/*"))
                    },
                )
                AndroidTab.CLIPBOARD -> ClipboardView(
                    runtime = runtime,
                    snapshot = snapshot,
                )
                AndroidTab.NOTIFICATIONS -> NotificationsView(
                    runtime = runtime,
                    snapshot = snapshot,
                )
                AndroidTab.SETTINGS -> SettingsView(
                    runtime = runtime,
                    snapshot = snapshot,
                )
            }
        }
    }
}

/** 1. Home / Overview View */
@Composable
private fun HomeView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
    onNavigateTab: (Int) -> Unit,
    onSendFile: () -> Unit,
    onOpenAddDevice: () -> Unit,
) {
    val connected = snapshot.paired.filter { it.state == DeviceState.CONNECTED }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("System Status", color = Palette.Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    Text(
                        if (connected.isNotEmpty()) "${connected.size} Connected" else "Awaiting Peer",
                        color = if (connected.isNotEmpty()) Palette.Good else Palette.Muted,
                        fontSize = 12.sp,
                    )
                }
                Text(
                    "Universal Device Bridge",
                    color = Palette.Foreground,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    "Cross-platform transport for files, universal clipboard, and notification forwarding.",
                    color = Palette.Muted,
                    fontSize = 13.sp,
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onSendFile,
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        shape = RoundedCornerShape(20.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Send File", color = Palette.Background, fontWeight = FontWeight.Bold)
                    }
                    OutlinedButton(
                        onClick = onOpenAddDevice,
                        shape = RoundedCornerShape(20.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Add Device", color = Palette.Foreground)
                    }
                }
            }
        }

        // Quick Metrics Strip
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricPill(
                title = "Devices",
                value = "${snapshot.paired.size}",
                sub = "${connected.size} active",
                modifier = Modifier.weight(1f),
                onClick = { onNavigateTab(AndroidTab.DEVICES.ordinal) },
            )
            MetricPill(
                title = "Clipboard",
                value = if (snapshot.clipboardPaused) "Paused" else "Active",
                sub = if (snapshot.clipboardForeground) "In Focus" else "Background",
                modifier = Modifier.weight(1f),
                onClick = { onNavigateTab(AndroidTab.CLIPBOARD.ordinal) },
            )
            MetricPill(
                title = "History",
                value = "${snapshot.history.size}",
                sub = "Journaled",
                modifier = Modifier.weight(1f),
                onClick = { onNavigateTab(AndroidTab.TRANSFERS.ordinal) },
            )
        }

        // Active Transfer Banner (if any)
        snapshot.sending?.let { s ->
            ActiveTransferCard("Sending File", s.name, s.bytesSent, s.size, s.percent, s.rateKiBps, s.stage) {
                onNavigateTab(AndroidTab.TRANSFERS.ordinal)
            }
        }
        snapshot.receiving?.let { r ->
            ActiveTransferCard("Receiving File", r.name, r.bytesReceived, r.size, r.percent, 0L, r.stage) {
                onNavigateTab(AndroidTab.TRANSFERS.ordinal)
            }
        }

        // Incoming Transfer Prompt (if any)
        if (snapshot.incoming.isNotEmpty()) {
            val offer = snapshot.incoming.first()
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Accent),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Incoming File Offer", color = Palette.Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text("${offer.deviceName} wants to send:", color = Palette.Foreground, fontSize = 14.sp)
                    Text(offer.name, color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text("${offer.size} bytes · SHA-256 verified", color = Palette.Muted, fontSize = 12.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                        Button(
                            onClick = { runtime.acceptTransfer(offer.streamId) },
                            colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        ) {
                            Text("Accept & Save", color = Palette.Background)
                        }
                        OutlinedButton(onClick = { runtime.declineTransfer(offer.streamId) }) {
                            Text("Decline", color = Palette.Bad)
                        }
                    }
                }
            }
        }

        // Staged Remote Clipboard Banner (if staged)
        if (snapshot.hasPendingRemoteClip) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Good),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Staged Inbound Clipboard", color = Palette.Good, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text("Content received from Windows is ready to paste.", color = Palette.Muted, fontSize = 12.sp)
                    }
                    Button(
                        onClick = { runtime.pastePendingRemoteClip() },
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Good),
                    ) {
                        Text("Paste Now", color = Palette.Background, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Paired Devices Summary
        SectionHeader("Paired Devices", onAction = { onNavigateTab(AndroidTab.DEVICES.ordinal) })
        if (snapshot.paired.isEmpty()) {
            Text("No devices paired yet. Pair with Windows to start.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            snapshot.paired.forEach { dev ->
                DeviceSummaryRow(dev)
            }
        }
    }
}

/** 2. Devices View */
@Composable
private fun DevicesView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
    showAddDeviceInitial: Boolean,
    onResetAddDevice: () -> Unit,
    onSendFile: (String) -> Unit,
) {
    var showAddDevice by remember { mutableStateOf(showAddDeviceInitial) }
    var showScanner by remember { mutableStateOf(false) }
    var pastedCode by remember { mutableStateOf("") }

    if (showAddDeviceInitial && !showAddDevice) {
        showAddDevice = true
        onResetAddDevice()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Pairing Action Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text("Devices & Pairing", color = Palette.Foreground, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text("Manage mutual TLS trust and pairing", color = Palette.Muted, fontSize = 12.sp)
            }
            Button(
                onClick = { showAddDevice = !showAddDevice },
                colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                shape = RoundedCornerShape(20.dp),
            ) {
                Text(if (showAddDevice) "Hide Add" else "Add Device", color = Palette.Background)
            }
        }

        // Pairing Progress or Approval Dialog
        snapshot.pairing?.let { progress ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Warn),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Pairing in Progress", color = Palette.Warn, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    Text(progress.phase, color = Palette.Foreground, fontSize = 13.sp)
                    progress.peer?.let { peer ->
                        Text("Claimed Peer: ${peer.name} (${peer.platform.wire})", color = Palette.Muted, fontSize = 12.sp)
                        Text("Device ID: ${peer.deviceId.take(16)}…", color = Palette.Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                            Button(onClick = { runtime.approvePeer(peer.deviceId) }, colors = ButtonDefaults.buttonColors(containerColor = Palette.Good)) {
                                Text("Approve", color = Palette.Background)
                            }
                            OutlinedButton(onClick = { runtime.rejectPeer(peer.deviceId) }) {
                                Text("Reject", color = Palette.Bad)
                            }
                        }
                    }
                    if (!progress.finished) {
                        OutlinedButton(onClick = { runtime.cancelPairing() }) {
                            Text("Cancel", color = Palette.Muted)
                        }
                    }
                }
            }
        }

        // Add Device Drawer/Card
        if (showAddDevice) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Scan or Enter Pairing Code", color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Text("Scan the QR code displayed on Windows, or paste the link below.", color = Palette.Muted, fontSize = 12.sp)

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { showScanner = !showScanner },
                            colors = ButtonDefaults.buttonColors(containerColor = Palette.AccentDim),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (showScanner) "Close Camera" else "Open Camera Scanner", color = Palette.Foreground)
                        }
                        OutlinedButton(
                            onClick = { runtime.publishPairingOffer() },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Show My Code", color = Palette.Foreground)
                        }
                    }

                    if (showScanner) {
                        QrScanner { result ->
                            showScanner = false
                            if (result != null) runtime.pairWithQr(result)
                        }
                    }

                    OutlinedTextField(
                        value = pastedCode,
                        onValueChange = { pastedCode = it },
                        label = { Text("Pairing payload (udb:1:...)", color = Palette.Muted) },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 3,
                    )

                    Button(
                        onClick = {
                            runtime.pairWithQr(pastedCode)
                            pastedCode = ""
                            showAddDevice = false
                        },
                        enabled = pastedCode.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Connect with Code", color = Palette.Background, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Paired Devices List
        SectionHeader("Your Trusted Devices (${snapshot.paired.size})")
        if (snapshot.paired.isEmpty()) {
            Text("No trusted devices yet. Add a device above.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            snapshot.paired.forEach { dev ->
                FullDeviceCard(
                    device = dev,
                    onConnect = { runtime.connect(dev.deviceId) },
                    onDisconnect = { runtime.disconnect(dev.deviceId) },
                    onSend = { onSendFile(dev.deviceId) },
                    onToggleClipboard = { runtime.setDeviceClipboardEnabled(dev.deviceId, !dev.clipboardEnabled) },
                    onToggleNotifications = { runtime.setNotificationSyncEnabled(dev.deviceId, !dev.notificationSyncEnabled) },
                    onRevoke = { runtime.revoke(dev.deviceId) },
                    onForget = { runtime.forget(dev.deviceId) },
                )
            }
        }

        // Nearby LAN Devices
        SectionHeader("Nearby LAN Devices (mDNS Discovery)")
        if (snapshot.nearby.isEmpty()) {
            Text("No unpaired devices advertising on the network right now.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            snapshot.nearby.forEach { nb ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text(nb.name, color = Palette.Foreground, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text("${nb.platform} · ${nb.deviceId.take(16)}…", color = Palette.Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        Button(
                            onClick = { showAddDevice = true },
                            colors = ButtonDefaults.buttonColors(containerColor = Palette.AccentDim),
                            shape = RoundedCornerShape(16.dp),
                        ) {
                            Text("Pair", color = Palette.Foreground, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    }
}

/** 3. Transfers View */
@Composable
private fun TransfersView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
    grantNote: String?,
    onSendFile: (String) -> Unit,
) {
    var historyFilter by remember { mutableStateOf("all") }
    val connected = snapshot.paired.filter { it.state == DeviceState.CONNECTED }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Send Action Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Send Document", color = Palette.Foreground, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Text("Select a document with persistable grant to transfer to a connected peer.", color = Palette.Muted, fontSize = 12.sp)
                grantNote?.let { Text(it, color = Palette.Warn, fontSize = 11.sp) }

                if (connected.isEmpty()) {
                    Text("Connect to a paired Windows PC to send files.", color = Palette.Muted, fontSize = 12.sp)
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                        connected.forEach { dev ->
                            Button(
                                onClick = { onSendFile(dev.deviceId) },
                                colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                                shape = RoundedCornerShape(20.dp),
                            ) {
                                Text("Send to ${dev.name}", color = Palette.Background, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        }

        // Active Sending Card
        snapshot.sending?.let { s ->
            DetailedTransferCard(
                direction = "Sending",
                name = s.name,
                bytesCurrent = s.bytesSent,
                bytesTotal = s.size,
                percent = s.percent,
                rateKiBps = s.rateKiBps,
                avgKiBps = s.avgKiBps,
                etaSec = s.etaSeconds,
                stage = s.stage,
                sha256 = s.sha256,
                error = s.error,
                canPause = s.epoch > 0L && s.stage in setOf("streaming", "resuming", "pausing"),
                canResume = s.stage == "paused",
                canCancel = s.stage !in setOf("verified", "declined", "failed", "cancelled"),
                onPause = { runtime.pauseTransfer(s.streamId) },
                onResume = { runtime.resumeTransfer(s.streamId) },
                onCancel = { runtime.cancelTransfer(s.streamId) },
            )
        }

        // Active Receiving Card
        snapshot.receiving?.let { r ->
            DetailedTransferCard(
                direction = "Receiving",
                name = r.name,
                bytesCurrent = r.bytesReceived,
                bytesTotal = r.size,
                percent = r.percent,
                rateKiBps = 0L,
                avgKiBps = 0L,
                etaSec = null,
                stage = r.stage,
                sha256 = r.sha256,
                error = r.error,
                canPause = r.stage in setOf("receiving", "resuming") && r.stage != "paused",
                canResume = r.stage == "paused",
                canCancel = r.stage !in setOf("done", "cancelled", "failed"),
                onPause = { runtime.pauseTransfer(r.streamId) },
                onResume = { runtime.resumeTransfer(r.streamId) },
                onCancel = { runtime.cancelTransfer(r.streamId) },
            )
        }

        // Resumable Interrupted Sends
        if (snapshot.resumableSends.isNotEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Warn),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Interrupted Sends (Resumable)", color = Palette.Warn, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    snapshot.resumableSends.forEach { parked ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(parked.name, color = Palette.Foreground, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${parked.offset} of ${parked.size} bytes proved on disk", color = Palette.Muted, fontSize = 11.sp)
                            }
                            Button(
                                onClick = { runtime.resumeSend(parked.streamId) },
                                colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                                shape = RoundedCornerShape(16.dp),
                            ) {
                                Text("Resume", color = Palette.Background, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        // Transfer History (M5)
        SectionHeader("Persistent Transfer History (${snapshot.history.size})")

        // Filter Chips
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            val filters = listOf("all" to "All", "sent" to "Sending", "rcvd" to "Receiving", "interrupted" to "Interrupted", "completed" to "Completed")
            filters.forEach { (key, label) ->
                val selected = historyFilter == key
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (selected) Palette.AccentDim else Palette.SurfaceRaised)
                        .border(1.dp, if (selected) Palette.Accent else Palette.Line, RoundedCornerShape(16.dp))
                        .clickable { historyFilter = key }
                        .padding(horizontal = 10.dp, vertical = 5.dp),
                ) {
                    Text(label, color = if (selected) Palette.Accent else Palette.Muted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        val filtered = snapshot.history.filter { h ->
            when (historyFilter) {
                "sent" -> h.direction == "sent"
                "rcvd" -> h.direction != "sent"
                "completed" -> h.stage == TrustSql.STATUS_COMPLETED
                "interrupted" -> h.stage in setOf(TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED, STATUS_COMPLETING)
                else -> true
            }
        }

        if (filtered.isEmpty()) {
            Text("No transfers match filter.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            filtered.forEach { row ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(row.name, color = Palette.Foreground, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                row.stage,
                                color = when (row.stage) {
                                    TrustSql.STATUS_COMPLETED -> Palette.Good
                                    TrustSql.STATUS_PAUSED, TrustSql.STATUS_INTERRUPTED -> Palette.Warn
                                    else -> Palette.Bad
                                },
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        Text(
                            "${if (row.direction == "sent") "Sent to" else "Received from"} ${row.deviceId.take(12)}… · ${row.proven} / ${row.size} bytes proved",
                            color = Palette.Muted,
                            fontSize = 12.sp,
                        )
                        if (row.reason.isNotEmpty()) {
                            Text(row.reason, color = Palette.Warn, fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }
}

/** 4. Universal Clipboard View */
@Composable
private fun ClipboardView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero Sync Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("Universal Clipboard", color = Palette.Foreground, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                        Text(
                            if (snapshot.clipboardPaused) "Sync is paused" else "Sync is active",
                            color = if (snapshot.clipboardPaused) Palette.Warn else Palette.Good,
                            fontSize = 12.sp,
                        )
                    }
                    Switch(
                        checked = !snapshot.clipboardPaused,
                        onCheckedChange = { runtime.setClipboardPaused(!it) },
                        colors = SwitchDefaults.colors(checkedThumbColor = Palette.Accent),
                    )
                }

                // Android OS Honesty Banner
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Palette.Background, RoundedCornerShape(10.dp))
                        .padding(12.dp),
                ) {
                    Text(
                        if (snapshot.clipboardForeground)
                            "✓ App is in foreground: automatic clipboard capture is active."
                        else
                            "⚠️ App in background: Android 10+ restricts automatic background capture. Use 'Send clipboard to PC' below when returning.",
                        color = if (snapshot.clipboardForeground) Palette.Good else Palette.Warn,
                        fontSize = 12.sp,
                    )
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { runtime.sendClipboardToPc() },
                        enabled = !snapshot.clipboardPaused,
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        shape = RoundedCornerShape(20.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Send Clipboard to PC", color = Palette.Background, fontWeight = FontWeight.Bold)
                    }

                    if (snapshot.hasPendingRemoteClip) {
                        Button(
                            onClick = { runtime.pastePendingRemoteClip() },
                            colors = ButtonDefaults.buttonColors(containerColor = Palette.Good),
                            shape = RoundedCornerShape(20.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Paste from Windows", color = Palette.Background, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        // Privacy Guarantee Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Privacy & Ephemeral Security", color = Palette.Accent, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text("• Clipboard contents are 100% memory-only; never saved to disk or database.", color = Palette.Muted, fontSize = 12.sp)
                Text("• Exchanged digests prevent infinite loop echoes between devices.", color = Palette.Muted, fontSize = 12.sp)
                Text("• Device revocation immediately purges all pending and cached clipboard data.", color = Palette.Muted, fontSize = 12.sp)
            }
        }

        // Recent Activity Feed
        SectionHeader("Recent Clipboard Activity (${snapshot.clipboardActivity.size})", onAction = {
            if (snapshot.clipboardActivity.isNotEmpty()) runtime.clearClipboardActivity()
        })

        if (snapshot.clipboardActivity.isEmpty()) {
            Text("No clipboard activity recorded in this session.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            snapshot.clipboardActivity.reversed().forEach { act ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(
                                modifier = Modifier
                                    .background(
                                        when (act.direction) {
                                            "in" -> Palette.Good.copy(alpha = 0.15f)
                                            "out" -> Palette.Accent.copy(alpha = 0.15f)
                                            else -> Palette.Warn.copy(alpha = 0.15f)
                                        },
                                        RoundedCornerShape(6.dp),
                                    )
                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    when (act.direction) {
                                        "in" -> "↓ IN"
                                        "out" -> "↑ OUT"
                                        else -> "⏸ HELD"
                                    },
                                    color = when (act.direction) {
                                        "in" -> Palette.Good
                                        "out" -> Palette.Accent
                                        else -> Palette.Warn
                                    },
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                            Text("${act.bytes} B · digest ${act.sha256Prefix}…", color = Palette.Foreground, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text(formatEpochTime(act.timestamp), color = Palette.Muted, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

/** 5. Notifications View (M7 Bridge) */
@Composable
private fun NotificationsView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
) {
    val context = LocalContext.current
    var hasPermission by remember { mutableStateOf(hasNotificationListenerPermission(context)) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Notification Listener Permission Hero Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, if (hasPermission) Palette.Good.copy(alpha = 0.5f) else Palette.Warn),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        modifier = Modifier.weight(1f, fill = false),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("🔔", fontSize = 18.sp)
                        Text(
                            "Notif Bridge",
                            color = Palette.Foreground,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .background(
                                if (hasPermission) Palette.Good.copy(alpha = 0.15f) else Palette.Warn.copy(alpha = 0.15f),
                            )
                            .border(
                                1.dp,
                                if (hasPermission) Palette.Good.copy(alpha = 0.35f) else Palette.Warn.copy(alpha = 0.35f),
                                RoundedCornerShape(12.dp),
                            )
                            .padding(horizontal = 10.dp, vertical = 5.dp),
                    ) {
                        Text(
                            if (hasPermission) "Listener Active" else "Permission Required",
                            color = if (hasPermission) Palette.Good else Palette.Warn,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }

                Text(
                    if (hasPermission)
                        "UDB is actively listening for incoming notifications and will safely serialize and forward authorized apps to granted Windows peers."
                    else
                        "Android requires explicit user authorization to read notifications. Grant notification access to enable forwarding to Windows.",
                    color = Palette.Muted,
                    fontSize = 13.sp,
                )

                // Quick Security & Architecture Pills
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(Palette.Background)
                            .border(1.dp, Palette.Line, RoundedCornerShape(10.dp))
                            .padding(horizontal = 6.dp, vertical = 6.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            "🛡️ 5 Layers Defense",
                            color = Palette.Foreground,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(Palette.Background)
                            .border(1.dp, Palette.Line, RoundedCornerShape(10.dp))
                            .padding(horizontal = 6.dp, vertical = 6.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            "🔒 Memory-Only",
                            color = Palette.Good,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }

                if (!hasPermission) {
                    Button(
                        onClick = {
                            val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            context.startActivity(intent)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.padding(top = 4.dp),
                    ) {
                        Text("Open Android Notification Settings", color = Palette.Background, fontWeight = FontWeight.Bold)
                    }
                } else {
                    OutlinedButton(
                        onClick = { hasPermission = hasNotificationListenerPermission(context) },
                        shape = RoundedCornerShape(16.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
                    ) {
                        Text("Recheck Listener Status", color = Palette.Muted, fontSize = 12.sp)
                    }
                }
            }
        }

        // Per-Device Sync Grants
        SectionHeader("Forwarding Grants to Paired Devices")
        if (snapshot.paired.isEmpty()) {
            Text("No paired devices available.", color = Palette.Muted, fontSize = 13.sp)
        } else {
            snapshot.paired.forEach { dev ->
                val isWindows = dev.platform.contains("Windows", ignoreCase = true)
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
                    shape = RoundedCornerShape(14.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(Palette.Background)
                                    .border(1.dp, Palette.BorderLight, RoundedCornerShape(8.dp)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(if (isWindows) "🖥️" else "📱", fontSize = 16.sp)
                            }
                            Column {
                                Text(dev.name, color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                Text(dev.platform, color = Palette.Muted, fontSize = 11.sp)
                            }
                        }
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                if (dev.notificationSyncEnabled) "Enabled" else "Disabled",
                                color = if (dev.notificationSyncEnabled) Palette.Good else Palette.Muted,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            Switch(
                                checked = dev.notificationSyncEnabled,
                                onCheckedChange = { runtime.setNotificationSyncEnabled(dev.deviceId, it) },
                                colors = SwitchDefaults.colors(checkedThumbColor = Palette.Accent),
                            )
                        }
                    }
                }
            }
        }

        // Multi-Layer Sensitive App Defense Callout
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Multi-Layer Sensitive App Protection", color = Palette.Accent, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text("To safeguard confidential data, UDB enforces 5 defense layers on Android before any frame can be serialized:", color = Palette.Muted, fontSize = 12.sp)
                Text("• Layer 0 & 1: Authenticator apps (Google Auth, Microsoft Auth), password managers (1Password, Bitwarden, KeePass, LastPass), and payment services (Google Pay, PayPal) are blocked at the source.", color = Palette.Foreground, fontSize = 12.sp)
                Text("• Layer 2: Package names matching segment keywords (.bank., .wallet., .crypto., .auth.) are excluded.", color = Palette.Foreground, fontSize = 12.sp)
                Text("• Layer 3 & 4: Android system notices and persistent background service notifications are omitted.", color = Palette.Foreground, fontSize = 12.sp)
                Text("• Layer 5: Best-effort secondary OTP regex scanner automatically redacts verification codes into [REDACTED-CODE].", color = Palette.Foreground, fontSize = 12.sp)
                Text("• Memory-Only: Zero notification data is ever saved to SQLite or temporary files.", color = Palette.Good, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/** 6. Settings & Diagnostics View */
@Composable
private fun SettingsView(
    runtime: UdbRuntime,
    snapshot: RuntimeSnapshot,
) {
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    var copied by remember { mutableStateOf(false) }
    var diagnostics by remember { mutableStateOf("Diagnostics not executed yet.") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Identity Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Device Identity", color = Palette.Foreground, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Text("Ed25519 identity key used for mutual TLS authentication.", color = Palette.Muted, fontSize = 12.sp)

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Palette.Background, RoundedCornerShape(8.dp))
                        .padding(10.dp),
                ) {
                    Text(
                        snapshot.identityDeviceId.ifEmpty { "Generating device identity…" },
                        color = Palette.Foreground,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }

                Button(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(snapshot.identityDeviceId))
                        copied = true
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Palette.AccentDim),
                    shape = RoundedCornerShape(20.dp),
                ) {
                    Text(if (copied) "Copied to Clipboard" else "Copy Device ID", color = Palette.Foreground, fontSize = 12.sp)
                }
            }
        }

        // Crypto Availability Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("SPAKE2+ RFC 9383 JNI Bridge", color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Box(
                        modifier = Modifier
                            .background(
                                if (snapshot.pairingCryptoAvailable) Palette.Good.copy(alpha = 0.15f) else Palette.Bad.copy(alpha = 0.15f),
                                RoundedCornerShape(10.dp),
                            )
                            .padding(horizontal = 8.dp, vertical = 3.dp),
                    ) {
                        Text(
                            if (snapshot.pairingCryptoAvailable) "Verified" else "Unavailable",
                            color = if (snapshot.pairingCryptoAvailable) Palette.Good else Palette.Bad,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
                Text("Rust native pairing library (libudb_ffi.so) loaded via JNI.", color = Palette.Muted, fontSize = 12.sp)
                snapshot.pairingCryptoReason?.let { Text(it, color = Palette.Bad, fontSize = 11.sp) }
            }
        }

        // Protocol Diagnostics Runner
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
            shape = RoundedCornerShape(16.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Protocol Diagnostics", color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Text("Executes in-memory TLS handshake, framing roundtrip, and Ed25519 signing.", color = Palette.Muted, fontSize = 12.sp)

                Button(
                    onClick = {
                        diagnostics = runDiagnostics().joinToString("\n")
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                    shape = RoundedCornerShape(20.dp),
                ) {
                    Text("Run Diagnostics", color = Palette.Background, fontWeight = FontWeight.Bold)
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Palette.Background, RoundedCornerShape(8.dp))
                        .padding(10.dp),
                ) {
                    Text(diagnostics, color = Palette.Foreground, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                }
            }
        }
    }
}

/* Helper Composables */

@Composable
private fun MetricPill(title: String, value: String, sub: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Card(
        modifier = modifier.clickable { onClick() },
        colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
        shape = RoundedCornerShape(14.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = Palette.Muted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
            Text(value, color = Palette.Foreground, fontSize = 16.sp, fontWeight = FontWeight.Bold, maxLines = 1)
            Text(sub, color = Palette.Accent, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun SectionHeader(title: String, onAction: (() -> Unit)? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.Bold)
        if (onAction != null) {
            TextButton(onClick = onAction) {
                Text("View All", color = Palette.Accent, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun ActiveTransferCard(
    heading: String,
    fileName: String,
    bytes: Long,
    total: Long,
    percent: Int,
    rateKiBps: Long,
    stage: String,
    onClick: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() },
        colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
        shape = RoundedCornerShape(16.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Accent),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(heading, color = Palette.Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("$percent%", color = Palette.Foreground, fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
            Text(fileName, color = Palette.Foreground, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            LinearProgressIndicator(
                progress = { (percent / 100f).coerceIn(0f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp)),
                color = Palette.Accent,
                trackColor = Palette.Line,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${(bytes / (1024 * 1024f)).format(1)} / ${(total / (1024 * 1024f)).format(1)} MB", color = Palette.Muted, fontSize = 11.sp)
                Text(
                    if (rateKiBps > 0) "${rateKiBps} KiB/s · $stage" else stage,
                    color = Palette.Muted,
                    fontSize = 11.sp,
                )
            }
        }
    }
}

@Composable
private fun DetailedTransferCard(
    direction: String,
    name: String,
    bytesCurrent: Long,
    bytesTotal: Long,
    percent: Int,
    rateKiBps: Long,
    avgKiBps: Long,
    etaSec: Long?,
    stage: String,
    sha256: String,
    error: String?,
    canPause: Boolean,
    canResume: Boolean,
    canCancel: Boolean,
    onPause: () -> Unit,
    onResume: () -> Unit,
    onCancel: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
        shape = RoundedCornerShape(16.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Accent),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(direction, color = Palette.Accent, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Text("$percent%", color = Palette.Foreground, fontSize = 14.sp, fontWeight = FontWeight.Bold)
            }
            Text(name, color = Palette.Foreground, fontSize = 16.sp, fontWeight = FontWeight.Bold)

            LinearProgressIndicator(
                progress = { (percent / 100f).coerceIn(0f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp)
                    .clip(RoundedCornerShape(4.dp)),
                color = Palette.Accent,
                trackColor = Palette.Line,
            )

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${bytesCurrent} / ${bytesTotal} bytes", color = Palette.Foreground, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                if (rateKiBps > 0) {
                    Text("${rateKiBps} KiB/s (${avgKiBps} avg)", color = Palette.Accent, fontSize = 12.sp)
                }
            }

            etaSec?.let { Text("Estimated Remaining: ${it}s", color = Palette.Muted, fontSize = 11.sp) }
            Text(error?.let { "$stage: $it" } ?: "Status: $stage", color = if (error != null) Palette.Bad else Palette.Muted, fontSize = 12.sp)
            Text("SHA-256: ${sha256.ifEmpty { "Computing…" }}", color = Palette.Muted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 4.dp)) {
                if (canPause) {
                    OutlinedButton(onClick = onPause) { Text("Pause", color = Palette.Foreground) }
                }
                if (canResume) {
                    Button(onClick = onResume, colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent)) {
                        Text("Resume", color = Palette.Background)
                    }
                }
                if (canCancel) {
                    OutlinedButton(onClick = onCancel) { Text("Cancel", color = Palette.Bad) }
                }
            }
        }
    }
}

@Composable
private fun DeviceSummaryRow(dev: DeviceView) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
        shape = RoundedCornerShape(12.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(dev.name, color = Palette.Foreground, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text("${dev.platform} · ${dev.deviceId.take(12)}…", color = Palette.Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
            }
            Box(
                modifier = Modifier
                    .background(stateColor(dev.state).copy(alpha = 0.15f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 8.dp, vertical = 3.dp),
            ) {
                Text(dev.state.label, color = stateColor(dev.state), fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun FullDeviceCard(
    device: DeviceView,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onSend: () -> Unit,
    onToggleClipboard: () -> Unit,
    onToggleNotifications: () -> Unit,
    onRevoke: () -> Unit,
    onForget: () -> Unit,
) {
    val isWindows = device.platform.contains("Windows", ignoreCase = true)
    val isConnected = device.state == DeviceState.CONNECTED

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Palette.SurfaceRaised),
        shape = RoundedCornerShape(16.dp),
        border = androidx.compose.foundation.BorderStroke(
            1.dp,
            if (isConnected) Palette.Accent.copy(alpha = 0.35f) else Palette.Line,
        ),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            // Header: Device Name + Platform Icon + State Badge
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(Palette.Background)
                            .border(1.dp, Palette.BorderLight, RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            if (isWindows) "🖥️" else "📱",
                            fontSize = 18.sp,
                        )
                    }
                    Column {
                        Text(device.name, color = Palette.Foreground, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text(
                            device.platform,
                            color = Palette.Muted,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .background(stateColor(device.state).copy(alpha = 0.15f))
                        .border(1.dp, stateColor(device.state).copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(stateColor(device.state)),
                        )
                        Text(
                            device.state.label,
                            color = stateColor(device.state),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            // Connection Details
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(Palette.Background)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    "Device ID: ${device.deviceId}",
                    color = Palette.Muted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                )
                device.endpoint?.let {
                    Text(
                        "Endpoint: $it",
                        color = Palette.Accent,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }

            // Sync Capabilities Container
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Palette.Background)
                    .border(1.dp, Palette.Line, RoundedCornerShape(12.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clickable { onToggleClipboard() },
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("📋", fontSize = 14.sp)
                    Column {
                        Text("Clipboard Sync", color = Palette.Foreground, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (device.clipboardEnabled) "Active" else "Disabled",
                            color = if (device.clipboardEnabled) Palette.Good else Palette.Muted,
                            fontSize = 11.sp,
                        )
                    }
                }
                Box(modifier = Modifier.height(28.dp).width(1.dp).background(Palette.Line))
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clickable { onToggleNotifications() }
                        .padding(start = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("🔔", fontSize = 14.sp)
                    Column {
                        Text("Notif Bridge", color = Palette.Foreground, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (device.notificationSyncEnabled) "Granted" else "Revoked",
                            color = if (device.notificationSyncEnabled) Palette.Good else Palette.Muted,
                            fontSize = 11.sp,
                        )
                    }
                }
            }

            // Action Buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isConnected) {
                    Button(
                        onClick = onSend,
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Text("Send File", color = Palette.Background, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onDisconnect,
                        shape = RoundedCornerShape(14.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
                    ) {
                        Text("Disconnect", color = Palette.Foreground, fontSize = 12.sp)
                    }
                } else {
                    Button(
                        onClick = onConnect,
                        colors = ButtonDefaults.buttonColors(containerColor = Palette.AccentDim),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Text("Connect", color = Palette.Foreground, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                    }
                }

                Spacer(modifier = Modifier.weight(1f))

                OutlinedButton(
                    onClick = onRevoke,
                    shape = RoundedCornerShape(14.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Bad.copy(alpha = 0.4f)),
                ) {
                    Text("Revoke", color = Palette.Bad, fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = onForget,
                    shape = RoundedCornerShape(14.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, Palette.Line),
                ) {
                    Text("Forget", color = Palette.Muted, fontSize = 12.sp)
                }
            }
        }
    }
}

/** CameraX ML Kit Barcode Scanner */
@Composable
private fun QrScanner(onResult: (String?) -> Unit) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        granted = allowed
    }

    if (!granted) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Camera permission required to scan pairing QR code.", color = Palette.Muted, fontSize = 12.sp)
            Button(
                onClick = { request.launch(Manifest.permission.CAMERA) },
                colors = ButtonDefaults.buttonColors(containerColor = Palette.Accent),
            ) {
                Text("Allow Camera Access", color = Palette.Background)
            }
        }
    } else {
        CameraQrView(onResult)
    }
}

@Composable
private fun CameraQrView(onResult: (String?) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { PreviewView(context) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    val scanner = remember {
        BarcodeScanning.getClient(BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
    }

    DisposableEffect(Unit) {
        val providerFuture = ProcessCameraProvider.getInstance(context)
        providerFuture.addListener({
            val provider = try {
                providerFuture.get()
            } catch (e: Exception) {
                return@addListener
            }
            try {
                val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { reader ->
                        reader.setAnalyzer(analysisExecutor) { image ->
                            val mediaImage = image.image
                            if (mediaImage == null) {
                                image.close()
                            } else {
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
            } catch (_: Exception) {}
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            scanner.close()
            analysisExecutor.shutdown()
            try {
                if (providerFuture.isDone) providerFuture.get().unbindAll()
            } catch (_: Exception) {}
        }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(240.dp)
            .clip(RoundedCornerShape(12.dp)),
    ) {
        AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
    }
}

private fun formatEpochTime(millis: Long): String {
    if (millis <= 0L) return "now"
    return java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date(millis))
}

private fun Float.format(digits: Int) = String.format(java.util.Locale.US, "%.${digits}f", this)
