use std::collections::HashMap;
use std::net::IpAddr;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use thiserror::Error;
use tokio::sync::mpsc;

pub const SERVICE_TYPE: &str = "_lanxfer._tcp.local.";
pub const PROTOCOL_VERSION: &str = "1";
pub const MAX_DEVICE_NAME_BYTES: usize = 64;
pub const MIN_RMEM_MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("mDNS daemon error: {0}")]
    Mdns(#[from] mdns_sd::Error),
    #[error("invalid device name: {0}")]
    InvalidDeviceName(String),
    #[error("invalid TXT record: {0}")]
    InvalidTxtRecord(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTxt {
    pub version: String,
    pub device_name: String,
    pub os: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub fullname: String,
    pub instance_name: String,
    pub host: String,
    pub address: IpAddr,
    pub port: u16,
    pub txt: ParsedTxt,
}

#[derive(Debug, Clone)]
pub struct ServiceAdvertisementConfig {
    pub instance_name: String,
    pub device_name: String,
    pub os: String,
    pub fingerprint: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    PeerFound(PeerInfo),
    PeerLost(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBufferDiagnostics {
    pub rmem_max: Option<u64>,
    pub warning: Option<String>,
}

/// Selects the preferred IP address from a list, prioritizing non-loopback IPv4,
/// then any IPv4, then non-loopback IPv6, then any IPv6.
pub fn select_preferred_ip(addrs: &[IpAddr]) -> Option<IpAddr> {
    addrs
        .iter()
        .find(|ip| ip.is_ipv4() && !ip.is_loopback())
        .or_else(|| addrs.iter().find(|ip| ip.is_ipv4()))
        .or_else(|| addrs.iter().find(|ip| ip.is_ipv6() && !ip.is_loopback()))
        .or_else(|| addrs.iter().find(|ip| ip.is_ipv6()))
        .copied()
}

/// Builds the mandatory TXT properties for `_lanxfer._tcp.local.` advertisement.
pub fn build_txt_properties(
    device_name: &str,
    os: &str,
    fingerprint: &str,
) -> Result<HashMap<String, String>, DiscoveryError> {
    if device_name.is_empty() || device_name.len() > MAX_DEVICE_NAME_BYTES {
        return Err(DiscoveryError::InvalidDeviceName(format!(
            "device name must be 1..={MAX_DEVICE_NAME_BYTES} UTF-8 bytes, got {}",
            device_name.len()
        )));
    }
    if os.is_empty() {
        return Err(DiscoveryError::InvalidTxtRecord("os cannot be empty".into()));
    }
    if fingerprint.is_empty() {
        return Err(DiscoveryError::InvalidTxtRecord(
            "fingerprint cannot be empty".into(),
        ));
    }

    let mut props = HashMap::with_capacity(4);
    props.insert("v".to_string(), PROTOCOL_VERSION.to_string());
    props.insert("name".to_string(), device_name.to_string());
    props.insert("os".to_string(), os.to_string());
    props.insert("fp".to_string(), fingerprint.to_string());
    Ok(props)
}

/// Parses and validates mandatory TXT properties from a discovered mDNS service.
pub fn parse_txt_properties(props: &HashMap<String, String>) -> Result<ParsedTxt, DiscoveryError> {
    let version = props
        .get("v")
        .ok_or_else(|| DiscoveryError::InvalidTxtRecord("missing 'v' key".into()))?;
    if version != PROTOCOL_VERSION {
        return Err(DiscoveryError::InvalidTxtRecord(format!(
            "unsupported protocol version '{version}', expected '{PROTOCOL_VERSION}'"
        )));
    }

    let device_name = props
        .get("name")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DiscoveryError::InvalidTxtRecord("missing or empty 'name' key".into()))?;

    let os = props
        .get("os")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DiscoveryError::InvalidTxtRecord("missing or empty 'os' key".into()))?;

    let fingerprint = props
        .get("fp")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DiscoveryError::InvalidTxtRecord("missing or empty 'fp' key".into()))?;

    Ok(ParsedTxt {
        version: version.clone(),
        device_name: device_name.clone(),
        os: os.clone(),
        fingerprint: fingerprint.clone(),
    })
}

/// Parses the integer value from `/proc/sys/net/core/rmem_max`.
pub fn parse_rmem_max(content: &str) -> Option<u64> {
    content.trim().parse::<u64>().ok()
}

/// Checks `/proc/sys/net/core/rmem_max` and returns a warning if it is below 2 MB.
pub fn check_kernel_rmem_max() -> KernelBufferDiagnostics {
    let content = std::fs::read_to_string("/proc/sys/net/core/rmem_max").ok();
    let rmem_max = content.as_deref().and_then(parse_rmem_max);
    let warning = match rmem_max {
        Some(val) if val < MIN_RMEM_MAX_BYTES => Some(format!(
            "Kernel /proc/sys/net/core/rmem_max is {val} bytes (< {MIN_RMEM_MAX_BYTES} bytes). \
             TCP 2 MB receive buffer tuning may be capped; consider: sudo sysctl -w net.core.rmem_max=2097152"
        )),
        None => Some(
            "Unable to read /proc/sys/net/core/rmem_max to verify kernel TCP buffer limits."
                .to_string(),
        ),
        _ => None,
    };

    KernelBufferDiagnostics { rmem_max, warning }
}

pub struct MdnsService {
    daemon: ServiceDaemon,
}

impl MdnsService {
    pub fn new() -> Result<Self, DiscoveryError> {
        let daemon = ServiceDaemon::new()?;
        Ok(Self { daemon })
    }

    pub fn advertise(&self, config: &ServiceAdvertisementConfig) -> Result<String, DiscoveryError> {
        let props = build_txt_properties(&config.device_name, &config.os, &config.fingerprint)?;
        let hostname = format!("{}.local.", config.instance_name);
        let service_info = ServiceInfo::new(
            SERVICE_TYPE,
            &config.instance_name,
            &hostname,
            "",
            config.port,
            props,
        )?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        self.daemon.register(service_info)?;
        Ok(fullname)
    }

    pub fn unadvertise(&self, fullname: &str) -> Result<(), DiscoveryError> {
        let receiver = self.daemon.unregister(fullname)?;
        drop(receiver);
        Ok(())
    }

    pub fn browse(&self) -> Result<mpsc::Receiver<DiscoveryEvent>, DiscoveryError> {
        let mdns_rx = self.daemon.browse(SERVICE_TYPE)?;
        let (tx, rx) = mpsc::channel(64);

        tokio::spawn(async move {
            while let Ok(event) = mdns_rx.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let addrs: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                        let Some(address) = select_preferred_ip(&addrs) else {
                            continue;
                        };

                        let mut props = HashMap::new();
                        for prop in info.get_properties().iter() {
                            props.insert(prop.key().to_string(), prop.val_str().to_string());
                        }
                        let Ok(txt) = parse_txt_properties(&props) else {
                            continue;
                        };

                        let peer = PeerInfo {
                            fullname: info.get_fullname().to_string(),
                            instance_name: info
                                .get_fullname()
                                .split('.')
                                .next()
                                .unwrap_or_default()
                                .to_string(),
                            host: info.get_hostname().to_string(),
                            address,
                            port: info.get_port(),
                            txt,
                        };
                        if tx.send(DiscoveryEvent::PeerFound(peer)).await.is_err() {
                            break;
                        }
                    }
                    ServiceEvent::ServiceRemoved(_ty, fullname) => {
                        if tx.send(DiscoveryEvent::PeerLost(fullname)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(rx)
    }

    pub fn shutdown(self) -> Result<(), DiscoveryError> {
        let _ = self.daemon.shutdown()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn select_preferred_ip_prioritizes_non_loopback_ipv4() {
        let addrs = vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
        ];
        assert_eq!(
            select_preferred_ip(&addrs),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)))
        );
    }

    #[test]
    fn select_preferred_ip_falls_back_to_ipv6_when_no_ipv4() {
        let addrs = vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)),
        ];
        assert_eq!(
            select_preferred_ip(&addrs),
            Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)))
        );
    }

    #[test]
    fn build_and_parse_txt_properties_roundtrip() {
        let props = build_txt_properties("Lenovo-IdeaPad", "linux", "abcdef0123456789")
            .expect("valid txt properties");
        let parsed = parse_txt_properties(&props).expect("valid parsed txt");
        assert_eq!(parsed.version, "1");
        assert_eq!(parsed.device_name, "Lenovo-IdeaPad");
        assert_eq!(parsed.os, "linux");
        assert_eq!(parsed.fingerprint, "abcdef0123456789");
    }

    #[test]
    fn build_txt_rejects_oversized_device_name() {
        let long_name = "a".repeat(MAX_DEVICE_NAME_BYTES + 1);
        let err = build_txt_properties(&long_name, "linux", "fp123").unwrap_err();
        assert!(matches!(err, DiscoveryError::InvalidDeviceName(_)));
    }

    #[test]
    fn parse_txt_rejects_invalid_version() {
        let mut props = HashMap::new();
        props.insert("v".to_string(), "2".to_string());
        props.insert("name".to_string(), "Peer".to_string());
        props.insert("os".to_string(), "android".to_string());
        props.insert("fp".to_string(), "abc".to_string());
        let err = parse_txt_properties(&props).unwrap_err();
        assert!(matches!(err, DiscoveryError::InvalidTxtRecord(_)));
    }

    #[test]
    fn parse_rmem_max_handles_whitespace() {
        assert_eq!(parse_rmem_max("2097152\n"), Some(2_097_152));
        assert_eq!(parse_rmem_max("not-a-number"), None);
    }

    #[test]
    fn check_kernel_rmem_max_runs_without_panicking() {
        let diag = check_kernel_rmem_max();
        if let Some(val) = diag.rmem_max {
            if val < MIN_RMEM_MAX_BYTES {
                assert!(diag.warning.is_some());
            } else {
                assert!(diag.warning.is_none());
            }
        }
    }
}
