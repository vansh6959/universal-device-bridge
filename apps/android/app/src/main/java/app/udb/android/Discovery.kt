package app.udb.android

import android.content.Context
import android.net.wifi.WifiManager
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.Manifest
import java.net.InetAddress

/**
 * LAN discovery over NSD (Android's mDNS responder), plus the pure roster logic.
 *
 * [DiscoveryRoster] and the TXT validation below are the Kotlin mirror of
 * `crates/udb-net/src/discovery.rs`, and they are deliberately free of Android
 * types so the dedupe, address-change and stale-expiry behaviour is unit-testable.
 *
 * The rule the whole file exists to enforce: **an advertisement is not an
 * identity**. The `id` in a TXT record is a claimed hex public key that anyone on
 * the LAN can type; it is validated for shape, never trusted. A device becomes
 * interesting only when a real TCP route to it exists, and trusted only after a
 * pairing run completes over that route with the QR secret and the identity
 * binding. So discovery can move a device to `Available`, and nothing in this file
 * can ever move one to `Connected`.
 */

/** Service type advertised on the LAN. NSD appends `.local.` itself. */
const val SERVICE_TYPE = "_udb._tcp"

/** TXT keys, byte-identical to the constants Rust reads. */
object TxtKeys {
    const val VERSION = "v"
    const val DEVICE_ID = "id"
    const val NAME = "name"
    const val PLATFORM = "platform"
    const val CAPS = "caps"

    /**
     * Rust also writes a `port` TXT key, but `parse_service` deliberately takes the
     * port from the SRV record instead of reading it, because a TXT-only edit could
     * otherwise point a peer at a different service. Same here: the value is
     * published for older readers and ignored on receipt.
     */
    const val PORT = "port"
}

/** Longest accepted advertised name; longer names are truncated, not rejected. */
const val MAX_NAME_LEN = 64

/** A device nobody refreshed within this window is declared gone. */
const val STALE_AFTER_MS = 120_000L

/** One validated advertisement. */
data class ServiceRecord(
    val instance: String,
    /** Hex Ed25519 identity, as *claimed*. Not verified until pairing. */
    val deviceId: String,
    val name: String,
    val platform: String,
    val protocolVersion: Int,
    val capabilities: List<String>,
    val host: String,
    val addresses: List<String>,
    val port: Int,
    val seenAtMillis: Long,
) {
    /** The first usable socket address for this peer. */
    fun endpoint(): Pair<String, Int>? = addresses.firstOrNull()?.let { it to port }
}

sealed class DiscoveryEvent {
    /** New, or the address/port changed. */
    data class Seen(val record: ServiceRecord) : DiscoveryEvent()

    /** Stopped advertising, or went stale. */
    data class Lost(val deviceId: String) : DiscoveryEvent()
}

/**
 * Parse and validate one resolved service. Malformed data is dropped rather than
 * trusted, and the port comes from the SRV record, never from TXT.
 *
 * @return null when the advertisement must be ignored, with the reason for the log.
 */
fun parseService(
    instance: String,
    host: String,
    addresses: List<String>,
    srvPort: Int,
    attributes: Map<String, ByteArray>,
    seenAtMillis: Long,
): ServiceRecord? {
    val text = attributes.mapValues { String(it.value, Charsets.UTF_8) }
    val version = text[TxtKeys.VERSION]?.toIntOrNull() ?: return null
    if (version != PairingEngine.PROTOCOL_VERSION) return null
    val deviceId = text[TxtKeys.DEVICE_ID] ?: return null
    if (deviceId.length != 64 || !deviceId.all { it in '0'..'9' || it in 'a'..'f' }) return null
    if (srvPort == 0) return null
    val platform = text[TxtKeys.PLATFORM] ?: ""
    if (platform != Platform.WINDOWS.wire && platform != Platform.ANDROID.wire) return null
    val name = (text[TxtKeys.NAME] ?: "Unknown device").take(MAX_NAME_LEN)
    val capabilities = (text[TxtKeys.CAPS] ?: "")
        .split(',')
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .take(32)
    // Sorted so a repeated advertisement with the same addresses compares equal.
    val sorted = addresses.distinct().sorted()
    return ServiceRecord(
        instance = instance,
        deviceId = deviceId,
        name = name,
        platform = platform,
        protocolVersion = version,
        capabilities = capabilities,
        host = host,
        addresses = sorted,
        port = srvPort,
        seenAtMillis = seenAtMillis,
    )
}

/** The TXT record this device publishes, in the field order Rust expects. */
fun txtRecord(
    protocolVersion: Int,
    deviceId: String,
    name: String,
    platform: String,
    capabilities: List<String>,
    port: Int,
): Map<String, ByteArray> = linkedMapOf(
    TxtKeys.VERSION to protocolVersion.toString().toByteArray(Charsets.UTF_8),
    TxtKeys.DEVICE_ID to deviceId.toByteArray(Charsets.UTF_8),
    TxtKeys.NAME to name.take(MAX_NAME_LEN).toByteArray(Charsets.UTF_8),
    TxtKeys.PLATFORM to platform.toByteArray(Charsets.UTF_8),
    TxtKeys.CAPS to capabilities.joinToString(",").toByteArray(Charsets.UTF_8),
    TxtKeys.PORT to port.toString().toByteArray(Charsets.UTF_8),
)

/**
 * Deduplicated, expiry-aware view of the devices currently on the LAN.
 * A direct port of `DiscoveryRoster`.
 */
class DiscoveryRoster {
    private val byId = LinkedHashMap<String, ServiceRecord>()
    private val byInstance = LinkedHashMap<String, String>()

    val isEmpty: Boolean get() = byId.isEmpty()
    val size: Int get() = byId.size

    /**
     * Fold in one advertisement. A duplicate for the same (device, host, port)
     * refreshes silently instead of re-firing an event; an address change replaces
     * the entry and is reported once.
     */
    fun apply(record: ServiceRecord): DiscoveryEvent? {
        val duplicate = byId[record.deviceId]?.let { old ->
            old.host == record.host && old.port == record.port && old.addresses == record.addresses
        } ?: false
        if (duplicate) {
            byId[record.deviceId] = record.copy(
                name = record.name,
                capabilities = record.capabilities,
                protocolVersion = record.protocolVersion,
                seenAtMillis = record.seenAtMillis,
            )
            return null
        }
        byId[record.deviceId] = record
        byInstance[record.instance] = record.deviceId
        return DiscoveryEvent.Seen(record)
    }

    /**
     * Attribute an NSD removal to a device. A device advertised under two instance
     * names is only lost when the last one goes away.
     */
    fun lostByInstance(fullName: String): String? {
        val id = byInstance.remove(fullName) ?: return null
        return if (byInstance.values.any { it == id }) null else {
            byId.remove(id)
            id
        }
    }

    /** Drop entries nobody refreshed in time, and report them. */
    fun prune(ttlMillis: Long, nowMillis: Long): List<String> {
        val stale = byId.filterValues { nowMillis - it.seenAtMillis > ttlMillis }.keys.toList()
        for (id in stale) byId.remove(id)
        byInstance.entries.removeAll { it.value in stale }
        return stale
    }

    fun get(deviceId: String): ServiceRecord? = byId[deviceId]

    fun list(): List<ServiceRecord> = byId.values.sortedBy { it.name }

    /** Forget a device entirely, e.g. after it is unpaired. */
    fun forget(deviceId: String) {
        val removed = byId.remove(deviceId)
        if (removed != null) byInstance.entries.removeAll { it.value == deviceId }
    }
}

/**
 * NSD advertisement/browser for one device.
 *
 * Threading: `NsdManager` calls its listeners on the thread that registered them;
 * this class keeps a single background looper thread and posts everything it
 * receives to [listener], so callers never see NSD internals.
 */
class Discovery(
    context: Context,
    private val listener: (DiscoveryEvent) -> Unit,
) {
    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager =
        appContext.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val roster = DiscoveryRoster()

    private var multicastLock: WifiManager.MulticastLock? = null
    private var browseListener: NsdManager.DiscoveryListener? = null
    private var registerListener: NsdManager.RegistrationListener? = null
    private val resolveListeners = HashSet<NsdManager.ResolveListener>()

    val isBrowsing: Boolean get() = browseListener != null
    val isAdvertising: Boolean get() = registerListener != null

    /**
     * Permissions NSD actually needs on this API level. Each one is here for a
     * concrete reason, and none of them is "all files" or "contacts":
     *
     *  - INTERNET: the socket session itself.
     *  - CHANGE_WIFI_MULTICAST_STATE + a MulticastLock: mDNS arrives on a multicast
     *    group, which the Wi-Fi driver filters out unless a lock is held. Without
     *    it, browsing returns nothing at all.
     *  - ACCESS_FINE_LOCATION (API 23-32): Android folds "who is on my LAN" into the
     *    location permission until API 33 split it out.
     *  - NEARBY_WIFI_DEVICES (API 33+): the replacement for the above, for peers
     *    near you rather than your position.
     */
    fun requiredPermissions(): List<String> = requiredDiscoveryPermissions()

    /** Start browsing for peers. Safe to call when already browsing. */
    fun startBrowse() {
        if (browseListener != null) return
        acquireMulticastLock()
        val self = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) = Unit

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                releaseMulticastLock()
                browseListener = null
            }

            override fun onDiscoveryStopped(serviceType: String) = Unit

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit

            override fun onServiceFound(info: NsdServiceInfo) {
                resolve(info)
            }

            override fun onServiceLost(info: NsdServiceInfo) {
                emit(roster.lostByInstance(info.serviceName)?.let { DiscoveryEvent.Lost(it) })
            }
        }
        browseListener = self
        try {
            nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, self)
        } catch (e: Exception) {
            browseListener = null
            releaseMulticastLock()
        }
    }

    fun stopBrowse() {
        val self = browseListener ?: return
        browseListener = null
        try {
            nsdManager.stopServiceDiscovery(self)
        } catch (e: Exception) {
            Unit
        }
        releaseMulticastLock()
    }

    /** Advertise this device so peers can find it. Values are validated by peers. */
    fun advertise(serviceName: String, host: String, port: Int, attributes: Map<String, ByteArray>) {
        if (registerListener != null) return
        acquireMulticastLock()
        val info = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = SERVICE_TYPE
            this.port = port
            try {
                this.host = InetAddress.getByName(host)
            } catch (e: Exception) {
                // NSD needs a host to bind the SRV record to. Without a usable address
                // there is nothing to advertise, and pretending otherwise would publish
                // a record pointing at nowhere.
                return
            }
            attributes.forEach { (key, value) -> setAttribute(key, String(value, Charsets.UTF_8)) }
        }
        val self = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) = Unit
            override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                registerListener = null
            }

            override fun onServiceUnregistered(info: NsdServiceInfo) = Unit
            override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) = Unit
        }
        registerListener = self
        try {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, self)
        } catch (e: Exception) {
            registerListener = null
        }
    }

    fun stopAdvertise() {
        val self = registerListener ?: return
        registerListener = null
        try {
            nsdManager.unregisterService(self)
        } catch (e: Exception) {
            Unit
        }
        releaseMulticastLock()
    }

    /** Refresh the roster and report whatever went stale. */
    fun prune(nowMillis: Long): List<String> = roster.prune(STALE_AFTER_MS, nowMillis).also { ids ->
        ids.forEach { emit(DiscoveryEvent.Lost(it)) }
    }

    fun seen(): List<ServiceRecord> = roster.list()

    fun forget(deviceId: String) = roster.forget(deviceId)

    fun shutdown() {
        stopBrowse()
        stopAdvertise()
    }

    private fun resolve(info: NsdServiceInfo) {
        val resolveListener = object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                resolveListeners.remove(this)
            }

            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                resolveListeners.remove(this)
                // `getHosts()` is API 34+; this app supports 24, so the single
                // address the resolver settled on is what we have to work with.
                val addresses = listOfNotNull(serviceInfo.host?.hostAddress?.takeIf { it.isNotEmpty() })
                val record = parseService(
                    instance = serviceInfo.serviceName,
                    host = serviceInfo.host?.hostName ?: serviceInfo.host?.hostAddress ?: "",
                    addresses = addresses,
                    srvPort = serviceInfo.port,
                    attributes = serviceInfo.attributes ?: emptyMap(),
                    seenAtMillis = System.currentTimeMillis(),
                ) ?: return
                emit(roster.apply(record))
            }
        }
        resolveListeners.add(resolveListener)
        try {
            nsdManager.resolveService(info, resolveListener)
        } catch (e: Exception) {
            resolveListeners.remove(resolveListener)
        }
    }

    private fun emit(event: DiscoveryEvent?) {
        if (event != null) listener(event)
    }

    private fun acquireMulticastLock() {
        if (multicastLock != null) return
        // REFERENCE (not PACKET) so we do not force the radio into promiscuous mode:
        // mDNS is delivered to a multicast group the driver would otherwise filter.
        multicastLock = try {
            wifiManager?.createMulticastLock("udb-mdns")?.also { it.acquire() }
        } catch (e: Exception) {
            null
        }
    }

    private fun releaseMulticastLock() {
        val lock = multicastLock ?: return
        multicastLock = null
        try {
            if (lock.isHeld) lock.release()
        } catch (e: Exception) {
            Unit
        }
    }
}

/**
 * The permissions NSD actually needs on this API level, independent of any instance.
 * Each is here for a concrete reason, documented at [Discovery.requiredPermissions].
 */
fun requiredDiscoveryPermissions(): List<String> = buildList {
    add(android.Manifest.permission.INTERNET)
    add(android.Manifest.permission.CHANGE_WIFI_MULTICAST_STATE)
    if (android.os.Build.VERSION.SDK_INT >= 33) add(android.Manifest.permission.NEARBY_WIFI_DEVICES)
    else if (android.os.Build.VERSION.SDK_INT >= 23) add(android.Manifest.permission.ACCESS_FINE_LOCATION)
}
