use crate::error::{NetError, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;

/// IANA-style service type advertised on the LAN.
pub const SERVICE_TYPE: &str = "_udb._tcp.local.";

fn map_err<E: std::fmt::Display>(e: E) -> NetError {
    NetError::Io(std::io::Error::other(e.to_string()))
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
        let info = ServiceInfo::new(SERVICE_TYPE, instance, hostname, "", port, HashMap::from_iter(txt))
            .map_err(map_err)?;
        self.daemon.register(info).map_err(map_err)
    }

    /// Start browsing for peers. Returns a channel of service events.
    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>> {
        self.daemon.browse(SERVICE_TYPE).map_err(map_err)
    }

    pub fn shutdown(&self) {
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_type_is_valid() {
        assert!(SERVICE_TYPE.ends_with(".local."));
        assert!(SERVICE_TYPE.starts_with('_'));
    }
}
