//! LAN discovery over mDNS.
//!
//! Discovery is an *advertisement*, not an identity. Nothing here is trusted:
//! TXT values are validated and bounded, a device only becomes reachable after
//! a real TCP probe, and pairing never happens automatically as a consequence of
//! being seen.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

use crate::error::{NetError, Result};

/// IANA-style service type advertised on the LAN.
pub const SERVICE_TYPE: &str = "_udb._tcp.local.";

// TXT keys. Short, because mDNS TXT records are limited and every peer must
// parse them identically.
pub const TXT_VERSION: &str = "v";
pub const TXT_DEVICE_ID: &str = "id";
pub const TXT_NAME: &str = "name";
pub const TXT_PLATFORM: &str = "platform";
pub const TXT_CAPS: &str = "caps";
pub const TXT_PORT: &str = "port";

/// Longest accepted device name; anything longer is truncated, not rejected.
const MAX_NAME_LEN: usize = 64;
/// A device we stopped hearing about after this long is declared gone.
pub const STALE_AFTER_SECS: u64 = 120;

fn map_err<E: std::fmt::Display>(e: E) -> NetError {
    NetError::Io(std::io::Error::other(e.to_string()))
}

/// One validated advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub instance: String,
    /// Hex Ed25519 identity, as claimed. NOT verified until pairing.
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub protocol_version: u16,
    pub capabilities: Vec<String>,
    pub host: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub seen_at: Instant,
}

impl ServiceRecord {
    /// The first usable socket address for this peer.
    pub fn endpoint(&self) -> Option<(IpAddr, u16)> {
        self.addresses.first().copied().map(|ip| (ip, self.port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    /// New, or address/port changed.
    Seen(ServiceRecord),
    /// Stopped advertising, or went stale.
    Lost { device_id: String },
}

/// Parse and validate a TXT map. Malformed data is dropped rather than trusted.
pub fn parse_service(info: &ServiceInfo) -> Option<ServiceRecord> {
    let get = |k: &str| info.get_property_val_str(k).map(|s| s.to_string());
    let version: u16 = get(TXT_VERSION)?.parse().ok()?;
    let device_id = get(TXT_DEVICE_ID)?;
    if device_id.len() != 64 || !device_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // The advertised port comes from the SRV record, not TXT, so it cannot be
    // spoofed into a different service by a TXT-only edit.
    let port = info.get_port();
    if port == 0 {
        return None;
    }
    let platform = get(TXT_PLATFORM).unwrap_or_default();
    if platform != "windows" && platform != "android" {
        return None;
    }
    let name = get(TXT_NAME)
        .unwrap_or_else(|| "Unknown device".to_string())
        .chars()
        .take(MAX_NAME_LEN)
        .collect::<String>();
    let capabilities = get(TXT_CAPS)
        .map(|c| {
            c.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .take(32)
                .collect()
        })
        .unwrap_or_default();

    // Sorted so that a repeated advertisement with the same addresses compares
    // equal despite HashSet's unstable iteration order.
    let mut addresses: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
    addresses.sort_by_key(|a| match a {
        IpAddr::V4(v4) => (0, u128::from(v4.to_bits())),
        IpAddr::V6(v6) => (1, u128::from(*v6)),
    });

    Some(ServiceRecord {
        instance: info.get_fullname().to_string(),
        device_id,
        name,
        platform,
        protocol_version: version,
        capabilities,
        host: info.get_hostname().to_string(),
        addresses,
        port,
        seen_at: Instant::now(),
    })
}

/// Deduplicated, expiry-aware view of the devices currently on the LAN.
#[derive(Default)]
pub struct DiscoveryRoster {
    by_id: HashMap<String, ServiceRecord>,
    /// mDNS instance name -> device id, so a removal event can be attributed.
    by_instance: HashMap<String, String>,
}

impl DiscoveryRoster {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold in one advertisement. Duplicate advertisements for the same
    /// (device, host, port) refresh instead of re-emitting; an address change
    /// replaces the entry and is reported as an event.
    pub fn apply(&mut self, rec: ServiceRecord) -> Option<DiscoveryEvent> {
        let duplicate = self
            .by_id
            .get(&rec.device_id)
            .map(|old| old.host == rec.host && old.port == rec.port && old.addresses == rec.addresses)
            .unwrap_or(false);
        if duplicate {
            if let Some(existing) = self.by_id.get_mut(&rec.device_id) {
                existing.seen_at = rec.seen_at;
                existing.name = rec.name;
                existing.capabilities = rec.capabilities;
                existing.protocol_version = rec.protocol_version;
            }
            return None;
        }
        // New device, or the same device at a new address/port (a network
        // change): replace the entry and report it once.
        self.by_id.insert(rec.device_id.clone(), rec.clone());
        self.by_instance.insert(rec.instance.clone(), rec.device_id.clone());
        Some(DiscoveryEvent::Seen(rec))
    }

    /// Attribute an mDNS removal to a device. A device advertised under two
    /// instance names is only lost when the last one goes away.
    pub fn lost_by_instance(&mut self, fullname: &str) -> Option<String> {
        let id = self.by_instance.remove(fullname)?;
        if !self.by_instance.values().any(|v| *v == id) {
            self.by_id.remove(&id);
            Some(id)
        } else {
            None
        }
    }

    /// Drop entries nobody refreshed in time, and report them.
    pub fn prune(&mut self, ttl: Duration) -> Vec<String> {
        let stale: Vec<String> = self
            .by_id
            .iter()
            .filter(|(_, r)| r.seen_at.elapsed() > ttl)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale {
            self.by_id.remove(id);
        }
        self.by_instance.retain(|_, id| !stale.contains(id));
        stale
    }

    pub fn get(&self, device_id: &str) -> Option<&ServiceRecord> {
        self.by_id.get(device_id)
    }

    pub fn list(&self) -> Vec<ServiceRecord> {
        let mut v: Vec<ServiceRecord> = self.by_id.values().cloned().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Forget a device entirely, e.g. after it is unpaired.
    pub fn forget(&mut self, device_id: &str) {
        self.by_id.remove(device_id);
    }
}

/// mDNS publisher/browser for LAN discovery.
pub struct Discovery {
    daemon: ServiceDaemon,
}

impl Discovery {
    pub fn new() -> Result<Self> {
        Ok(Self {
            daemon: ServiceDaemon::new().map_err(map_err)?,
        })
    }

    /// Advertise this device on the local network.
    pub fn advertise(
        &self,
        instance: &str,
        hostname: &str,
        port: u16,
        txt: Vec<(String, String)>,
    ) -> Result<()> {
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            instance,
            hostname,
            "",
            port,
            HashMap::from_iter(txt),
        )
        .map_err(map_err)?;
        self.daemon.register(info).map_err(map_err)
    }

    /// Build the TXT record the spec requires: protocol version, identity,
    /// capabilities and endpoint information. Values are validated by peers.
    #[allow(clippy::too_many_arguments)]
    pub fn txt_record(
        protocol_version: u16,
        device_id: &str,
        name: &str,
        platform: &str,
        capabilities: &[String],
        port: u16,
    ) -> Vec<(String, String)> {
        vec![
            (TXT_VERSION.to_string(), protocol_version.to_string()),
            (TXT_DEVICE_ID.to_string(), device_id.to_string()),
            (TXT_NAME.to_string(), name.to_string()),
            (TXT_PLATFORM.to_string(), platform.to_string()),
            (TXT_CAPS.to_string(), capabilities.join(",")),
            (TXT_PORT.to_string(), port.to_string()),
        ]
    }

    /// Start browsing for peers. Returns a channel of raw service events; the
    /// caller validates them with [`parse_service`] and folds them into a
    /// [`DiscoveryRoster`].
    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>> {
        self.daemon.browse(SERVICE_TYPE).map_err(map_err)
    }

    pub fn shutdown(&self) {
        let _ = self.daemon.shutdown();
    }
}

/// A real TCP connect attempt: an advertised endpoint is only "available" once
/// something can actually reach it.
pub async fn probe_reachable(addr: IpAddr, port: u16, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((addr, port))).await {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id_byte: u8, host: &str, addr: &str, port: u16) -> ServiceRecord {
        ServiceRecord {
            instance: "UDB-Test".into(),
            device_id: format!("{:02x}", id_byte).repeat(32),
            name: "Pixel".into(),
            platform: "android".into(),
            protocol_version: 1,
            capabilities: vec!["files".into()],
            host: host.into(),
            addresses: vec![addr.parse().unwrap()],
            port,
            seen_at: Instant::now(),
        }
    }

    #[test]
    fn duplicate_advertisements_do_not_re_fire_events() {
        let mut roster = DiscoveryRoster::new();
        assert!(matches!(
            roster.apply(record(1, "a.local.", "192.168.1.5", 53120)),
            Some(DiscoveryEvent::Seen(_))
        ));
        assert!(roster
            .apply(record(1, "a.local.", "192.168.1.5", 53120))
            .is_none());
        assert_eq!(roster.len(), 1);
    }

    #[test]
    fn an_address_change_replaces_the_entry() {
        let mut roster = DiscoveryRoster::new();
        roster.apply(record(2, "b.local.", "192.168.1.9", 53120));
        let moved = roster.apply(record(2, "b.local.", "10.0.0.4", 53120));
        assert!(matches!(moved, Some(DiscoveryEvent::Seen(_))));
        assert_eq!(roster.len(), 1, "still one device");
        assert_eq!(
            roster.get(&format!("{:02x}", 2u8).repeat(32)).unwrap().addresses,
            vec!["10.0.0.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn stale_devices_are_dropped_and_reported() {
        let mut roster = DiscoveryRoster::new();
        let mut r = record(3, "c.local.", "192.168.1.11", 53120);
        r.seen_at = Instant::now() - Duration::from_secs(STALE_AFTER_SECS + 5);
        roster.apply(r);
        let lost = roster.prune(Duration::from_secs(STALE_AFTER_SECS));
        assert_eq!(lost.len(), 1);
        assert!(roster.is_empty(), "no stale entries may linger");
    }

    #[test]
    fn multiple_devices_are_tracked_independently() {
        let mut roster = DiscoveryRoster::new();
        roster.apply(record(4, "d.local.", "192.168.1.20", 53120));
        roster.apply(record(5, "e.local.", "192.168.1.21", 53120));
        assert_eq!(roster.len(), 2);
        roster.forget(&format!("{:02x}", 4u8).repeat(32));
        assert_eq!(roster.len(), 1);
    }

    #[test]
    fn service_type_is_valid() {
        assert!(SERVICE_TYPE.ends_with(".local."));
        assert!(SERVICE_TYPE.starts_with('_'));
    }

    #[test]
    fn txt_record_carries_the_required_fields() {
        let txt = Discovery::txt_record(
            1,
            &"ab".repeat(32),
            "Desktop",
            "windows",
            &["files".into(), "clipboard".into()],
            53120,
        );
        let map: HashMap<String, String> = HashMap::from_iter(txt);
        assert_eq!(map[TXT_VERSION], "1");
        assert_eq!(map[TXT_CAPS], "files,clipboard");
        assert_eq!(map[TXT_PORT], "53120");
    }

    #[test]
    fn probe_fails_fast_on_a_closed_port() {
        // 127.0.0.1:1 is not listening; the probe must not hang or pretend.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ok = rt.block_on(probe_reachable(
            "127.0.0.1".parse().unwrap(),
            1,
            Duration::from_millis(250),
        ));
        assert!(!ok);
    }
}
