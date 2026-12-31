use anyhow::{Context, Result};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::lookup_host;
use tracing::{debug, warn};

// Networks blocked unless the configuration allows them. `new_assert` in a const
// item is checked at compile time, so these cannot fail at run time.
/// Where a cloud gives the credentials of the machine to whoever asks: never allowed.
const METADATA: [IpNet; 3] = [
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 169, 254), 32)),
    // AWS and Google Cloud, in their IPv6 networks
    IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
        128,
    )),
    IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
        128,
    )),
];
const LOOPBACK_V4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8);
const LINK_LOCAL_V4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16);

/// SSRF protection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsrfConfig {
    /// Enable SSRF protection (default: true)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Allow private IP ranges (RFC 1918) - default: false
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Allow loopback addresses (127.0.0.0/8, ::1) - default: false
    #[serde(default)]
    pub allow_loopback: bool,
    /// Allow link-local addresses (169.254.0.0/16, fe80::/10) - default: false
    #[serde(default)]
    pub allow_link_local: bool,
    /// Allow multicast addresses - default: false
    #[serde(default)]
    pub allow_multicast: bool,
    /// Allow broadcast addresses - default: false
    #[serde(default)]
    pub allow_broadcast: bool,
    /// Additional allowed CIDR ranges (IPv4 or IPv6; a bare address is a /32 or /128)
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Additional allowed hostnames (exact match or suffix match with .)
    #[serde(default)]
    pub allowed_hostnames: Vec<String>,
    /// Blocked CIDR ranges, IPv4 or IPv6 (takes precedence over allowed)
    #[serde(default)]
    pub blocked_cidrs: Vec<String>,
    /// Maximum number of redirects to follow
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u32,
    /// Timeout for DNS resolution
    #[serde(default = "default_dns_timeout")]
    pub dns_timeout_ms: u64,
    /// Kept for compatibility, no effect: every probe connects to the addresses it
    /// validated (it never resolves the name a second time), so DNS rebinding between
    /// the check and the connection is not possible.
    #[serde(default = "default_true")]
    pub validate_dns_rebinding: bool,
    /// Allowed ports (empty = all ports allowed)
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    /// Blocked ports (takes precedence over allowed)
    #[serde(default)]
    pub blocked_ports: Vec<u16>,
}

fn default_true() -> bool {
    true
}

fn default_max_redirects() -> u32 {
    10
}

fn default_dns_timeout() -> u64 {
    5000
}

impl Default for SsrfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_private_ips: false,
            allow_loopback: false,
            allow_link_local: false,
            allow_multicast: false,
            allow_broadcast: false,
            allowed_cidrs: vec![],
            allowed_hostnames: vec![],
            blocked_cidrs: vec![],
            max_redirects: 10,
            dns_timeout_ms: 5000,
            validate_dns_rebinding: true,
            allowed_ports: vec![],
            blocked_ports: vec![],
        }
    }
}

/// Parsed and validated SSRF policy for fast runtime checks
#[derive(Debug, Clone)]
pub struct SsrfPolicy {
    config: SsrfConfig,
    allowed_networks: Vec<IpNet>,
    blocked_networks: Vec<IpNet>,
    allowed_hostnames: HashSet<String>,
    allowed_port_set: Option<HashSet<u16>>,
    blocked_port_set: Option<HashSet<u16>>,
}

impl SsrfPolicy {
    /// Create a new SSRF policy from configuration
    pub fn new(config: SsrfConfig) -> Result<Self> {
        let mut allowed_networks = Vec::new();
        let mut blocked_networks = Vec::new();

        // Parse allowed CIDRs
        for cidr in &config.allowed_cidrs {
            let network =
                parse_net(cidr).with_context(|| format!("Invalid allowed CIDR: {}", cidr))?;
            allowed_networks.push(network);
        }

        // Parse blocked CIDRs
        for cidr in &config.blocked_cidrs {
            let network =
                parse_net(cidr).with_context(|| format!("Invalid blocked CIDR: {}", cidr))?;
            blocked_networks.push(network);
        }

        blocked_networks.extend(METADATA);

        // Always block loopback by default unless explicitly allowed
        if !config.allow_loopback
            && !allowed_networks
                .iter()
                .any(|n| n.contains(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))))
        {
            blocked_networks.push(IpNet::V4(LOOPBACK_V4));
        }

        // Always block link-local by default unless explicitly allowed
        if !config.allow_link_local
            && !allowed_networks
                .iter()
                .any(|n| n.contains(&IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0))))
        {
            blocked_networks.push(IpNet::V4(LINK_LOCAL_V4));
        }

        let allowed_hostnames: HashSet<String> = config
            .allowed_hostnames
            .iter()
            .map(|h| h.to_lowercase())
            .collect();

        let allowed_port_set = if config.allowed_ports.is_empty() {
            None
        } else {
            Some(config.allowed_ports.iter().copied().collect())
        };

        let blocked_port_set = if config.blocked_ports.is_empty() {
            None
        } else {
            Some(config.blocked_ports.iter().copied().collect())
        };

        Ok(Self {
            config,
            allowed_networks,
            blocked_networks,
            allowed_hostnames,
            allowed_port_set,
            blocked_port_set,
        })
    }

    /// Check if an IP address is allowed. An IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) is judged as the IPv4 address it carries, and one that a network
    /// translates or tunnels to an IPv4 address (NAT64, 6to4), as both; the unspecified
    /// addresses (`0.0.0.0/8`, `::`), which reach the local host, count as loopback;
    /// IPv6 unique-local (`fc00::/7`), site-local (`fec0::/10`) and the NAT64 prefix for local
    /// use (`64:ff9b:1::/48`) count as private.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if !self.config.enabled {
            return true;
        }
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        let inside = match ip {
            IpAddr::V6(v6) => carried_v4(&v6).map(IpAddr::V4),
            IpAddr::V4(_) => None,
        };
        let is_in = |networks: &[IpNet]| {
            networks
                .iter()
                .find(|n| n.contains(&ip) || inside.is_some_and(|v4| n.contains(&v4)))
                .copied()
        };

        // Check blocked networks first (highest priority)
        if let Some(network) = is_in(&self.blocked_networks) {
            debug!("IP {} blocked by CIDR {}", ip, network);
            return false;
        }

        // Check if explicitly allowed
        if is_in(&self.allowed_networks).is_some() {
            return true;
        }

        self.is_kind_allowed(ip) && inside.is_none_or(|v4| self.is_kind_allowed(v4))
    }

    /// The rules about kinds of addresses: private, loopback, link-local...
    fn is_kind_allowed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ipv4) => {
                if ipv4.is_private() && !self.config.allow_private_ips {
                    debug!("Private IP {} blocked", ipv4);
                    return false;
                }
                if (ipv4.is_loopback() || ipv4.octets()[0] == 0) && !self.config.allow_loopback {
                    debug!("Loopback or unspecified IP {} blocked", ipv4);
                    return false;
                }
                if ipv4.is_link_local() && !self.config.allow_link_local {
                    debug!("Link-local IP {} blocked", ipv4);
                    return false;
                }
                if ipv4.is_multicast() && !self.config.allow_multicast {
                    debug!("Multicast IP {} blocked", ipv4);
                    return false;
                }
                if ipv4.is_broadcast() && !self.config.allow_broadcast {
                    debug!("Broadcast IP {} blocked", ipv4);
                    return false;
                }
            }
            IpAddr::V6(ipv6) => {
                if (ipv6.is_loopback() || ipv6.is_unspecified()) && !self.config.allow_loopback {
                    debug!("IPv6 loopback or unspecified {} blocked", ipv6);
                    return false;
                }
                if ipv6.is_unicast_link_local() && !self.config.allow_link_local {
                    debug!("IPv6 link-local {} blocked", ipv6);
                    return false;
                }
                if is_private_v6(&ipv6) && !self.config.allow_private_ips {
                    debug!("IPv6 private {} blocked", ipv6);
                    return false;
                }
                if ipv6.is_multicast() && !self.config.allow_multicast {
                    debug!("IPv6 multicast {} blocked", ipv6);
                    return false;
                }
            }
        }

        true
    }

    /// Check if a hostname is allowed
    pub fn is_hostname_allowed(&self, hostname: &str) -> bool {
        if !self.config.enabled {
            return true;
        }

        // If no hostname restrictions configured, allow all
        if self.allowed_hostnames.is_empty() {
            return true;
        }

        let hostname_lower = hostname.to_lowercase();

        // Check exact match or suffix match (for subdomain allowance)
        for allowed in &self.allowed_hostnames {
            if hostname_lower == *allowed || hostname_lower.ends_with(&format!(".{}", allowed)) {
                return true;
            }
        }

        false // Deny if not in allowed list
    }

    /// Check if a port is allowed
    pub fn is_port_allowed(&self, port: u16) -> bool {
        if !self.config.enabled {
            return true;
        }

        // Check blocked ports first
        if let Some(blocked) = &self.blocked_port_set {
            if blocked.contains(&port) {
                debug!("Port {} blocked", port);
                return false;
            }
        }

        // Check allowed ports (if configured)
        if let Some(allowed) = &self.allowed_port_set {
            if !allowed.contains(&port) {
                debug!("Port {} not in allowed list", port);
                return false;
            }
        }

        true
    }

    /// Validate a socket address (IP + port)
    pub fn validate_socket_addr(&self, addr: &SocketAddr) -> Result<()> {
        if !self.is_ip_allowed(addr.ip()) {
            anyhow::bail!("IP address {} is not allowed by SSRF policy", addr.ip());
        }
        if !self.is_port_allowed(addr.port()) {
            anyhow::bail!("Port {} is not allowed by SSRF policy", addr.port());
        }
        Ok(())
    }

    /// Resolve and validate a hostname, returning allowed IPs
    pub async fn resolve_and_validate(&self, hostname: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if !self.config.enabled {
            // Just resolve without validation
            let addrs = lookup_host(format!("{}:{}", hostname, port))
                .await
                .with_context(|| format!("Failed to resolve {}", hostname))?;
            return Ok(addrs.collect());
        }

        // Check hostname allowlist
        if !self.is_hostname_allowed(hostname) {
            anyhow::bail!("Hostname {} is not allowed by SSRF policy", hostname);
        }

        // Resolve with timeout
        let lookup_future = lookup_host(format!("{}:{}", hostname, port));
        let addrs = tokio::time::timeout(
            Duration::from_millis(self.config.dns_timeout_ms),
            lookup_future,
        )
        .await
        .context("DNS resolution timeout")?
        .with_context(|| format!("Failed to resolve {}", hostname))?;

        let mut valid_addrs = Vec::new();
        for addr in addrs {
            if self.is_ip_allowed(addr.ip()) && self.is_port_allowed(addr.port()) {
                valid_addrs.push(addr);
            } else {
                warn!("Resolved address {} rejected by SSRF policy", addr);
            }
        }

        if valid_addrs.is_empty() {
            anyhow::bail!("No allowed addresses resolved for {}", hostname);
        }

        Ok(valid_addrs)
    }

    /// Get the configuration
    pub fn config(&self) -> &SsrfConfig {
        &self.config
    }
}

/// A CIDR, or a bare address as a single-host network.
pub(crate) fn parse_net(s: &str) -> Result<IpNet> {
    s.parse::<IpNet>()
        .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| anyhow::anyhow!("not a CIDR or IP address"))
}

/// Unique-local `fc00::/7`, the deprecated site-local `fec0::/10` and `64:ff9b:1::/48`, where
/// each network puts its own NAT64 (RFC 8215): what IPv4 address it leads to is up to it.
fn is_private_v6(ip: &Ipv6Addr) -> bool {
    let [first, second, third, ..] = ip.segments();
    (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfec0
        || (first, second, third) == (0x64, 0xff9b, 1)
}

/// The IPv4 address that a network may reach when it is given this IPv6 one.
fn carried_v4(ip: &Ipv6Addr) -> Option<Ipv4Addr> {
    let v4 = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    match ip.segments() {
        // `::` and `::1` are not IPv4 addresses
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => None,
        // NAT64 (RFC 6052), and the old `::a.b.c.d`
        [0x64, 0xff9b, 0, 0, 0, 0, a, b] | [0, 0, 0, 0, 0, 0, a, b] => Some(v4(a, b)),
        // 6to4 (RFC 3056)
        [0x2002, a, b, ..] => Some(v4(a, b)),
        _ => None,
    }
}

/// Shared SSRF policy state
#[derive(Clone)]
pub struct SsrfState {
    policy: Arc<SsrfPolicy>,
}

impl SsrfState {
    pub fn new(config: SsrfConfig) -> Result<Self> {
        Ok(Self {
            policy: Arc::new(SsrfPolicy::new(config)?),
        })
    }

    pub fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    pub fn update_policy(&mut self, config: SsrfConfig) -> Result<()> {
        self.policy = Arc::new(SsrfPolicy::new(config)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_default_policy_blocks_loopback() {
        let config = SsrfConfig::default();
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!policy.is_ip_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_default_policy_blocks_metadata() {
        let config = SsrfConfig::default();
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    }

    #[test]
    fn test_default_policy_blocks_private() {
        let config = SsrfConfig::default();
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
    }

    #[test]
    fn test_allow_private_ips() {
        let config = SsrfConfig {
            allow_private_ips: true,
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn test_allow_loopback() {
        let config = SsrfConfig {
            allow_loopback: true,
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn test_allowed_cidrs() {
        let config = SsrfConfig {
            allowed_cidrs: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn test_blocked_cidrs_precedence() {
        let config = SsrfConfig {
            allowed_cidrs: vec!["10.0.0.0/8".to_string()],
            blocked_cidrs: vec!["10.0.0.0/24".to_string()],
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(!policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))));
    }

    #[test]
    fn test_port_filtering() {
        let config = SsrfConfig {
            allowed_ports: vec![80, 443, 8080],
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_port_allowed(80));
        assert!(policy.is_port_allowed(443));
        assert!(policy.is_port_allowed(8080));
        assert!(!policy.is_port_allowed(22));
        assert!(!policy.is_port_allowed(3306));
    }

    #[test]
    fn test_blocked_ports_precedence() {
        let config = SsrfConfig {
            allowed_ports: vec![80, 443, 8080],
            blocked_ports: vec![8080],
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_port_allowed(80));
        assert!(!policy.is_port_allowed(8080));
    }

    #[test]
    fn mapped_unspecified_and_unique_local_addresses_are_not_a_way_around() {
        let policy = SsrfPolicy::new(SsrfConfig::default()).unwrap();
        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "fd00::1",
            "fc12:3456::1",
            "fec0::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!policy.is_ip_allowed(ip), "{blocked} must be blocked");
        }
        for allowed in [
            "::ffff:93.184.216.34",
            "2001:4860:4860::8888",
            "93.184.216.34",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(policy.is_ip_allowed(ip), "{allowed} must be allowed");
        }

        let loopback = SsrfPolicy::new(SsrfConfig {
            allow_loopback: true,
            ..Default::default()
        })
        .unwrap();
        assert!(loopback.is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(loopback.is_ip_allowed("0.0.0.0".parse().unwrap()));
        let private = SsrfPolicy::new(SsrfConfig {
            allow_private_ips: true,
            ..Default::default()
        })
        .unwrap();
        assert!(private.is_ip_allowed("fd00::1".parse().unwrap()));
        assert!(private.is_ip_allowed("::ffff:192.168.1.1".parse().unwrap()));
        // The metadata addresses stay blocked even with private ranges allowed
        for metadata in [
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "fd00:ec2::254",
            "fd20:ce::254",
        ] {
            assert!(
                !private.is_ip_allowed(metadata.parse().unwrap()),
                "{metadata}"
            );
        }
    }

    #[test]
    fn an_ipv6_address_that_leads_to_an_ipv4_one_needs_both_allowed() {
        let allowed = |policy: &SsrfPolicy, ip: &str| policy.is_ip_allowed(ip.parse().unwrap());
        let policy = SsrfPolicy::new(SsrfConfig::default()).unwrap();
        for blocked in [
            "64:ff9b::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1.1.1.1",
            "2002:c0a8:101::1",
            "2002:7f00:1::",
            "::10.0.0.1",
            "::127.0.0.1",
        ] {
            assert!(!allowed(&policy, blocked), "{blocked} must be blocked");
        }
        // What a network with only IPv6 uses to reach the rest of the Internet
        for through in ["64:ff9b::1.1.1.1", "2002:101:101::1", "::1.1.1.1"] {
            assert!(allowed(&policy, through), "{through} must be allowed");
        }

        let internal = SsrfPolicy::new(SsrfConfig {
            allowed_cidrs: vec!["10.0.0.0/8".to_string()],
            blocked_cidrs: vec!["10.9.0.0/16".to_string()],
            ..Default::default()
        })
        .unwrap();
        assert!(allowed(&internal, "64:ff9b::10.0.0.1"));
        assert!(!allowed(&internal, "64:ff9b::10.9.0.1"));
        assert!(!allowed(&internal, "64:ff9b::192.168.1.1"));
        // `::1` is not the IPv4 address 0.0.0.1
        let loopback = SsrfPolicy::new(SsrfConfig {
            allowed_cidrs: vec!["::1".to_string()],
            ..Default::default()
        })
        .unwrap();
        assert!(allowed(&loopback, "::1"));
        assert!(!allowed(&loopback, "::"));
    }

    #[test]
    fn ipv6_cidrs_and_bare_addresses_are_accepted() {
        let policy = SsrfPolicy::new(SsrfConfig {
            allowed_cidrs: vec!["fd12::/16".to_string(), "10.9.9.9".to_string()],
            blocked_cidrs: vec!["fd12:1::/32".to_string()],
            ..Default::default()
        })
        .unwrap();
        assert!(policy.is_ip_allowed("fd12::1".parse().unwrap()));
        assert!(!policy.is_ip_allowed("fd12:1::1".parse().unwrap()));
        assert!(!policy.is_ip_allowed("fd13::1".parse().unwrap()));
        assert!(policy.is_ip_allowed("10.9.9.9".parse().unwrap()));
        assert!(!policy.is_ip_allowed("10.9.9.8".parse().unwrap()));
        assert!(SsrfPolicy::new(SsrfConfig {
            allowed_cidrs: vec!["not-a-network".to_string()],
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn test_hostname_allowlist() {
        let config = SsrfConfig {
            allowed_hostnames: vec!["example.com".to_string(), "api.internal".to_string()],
            ..Default::default()
        };
        let policy = SsrfPolicy::new(config).unwrap();

        assert!(policy.is_hostname_allowed("example.com"));
        assert!(policy.is_hostname_allowed("sub.example.com"));
        assert!(policy.is_hostname_allowed("api.internal"));
        assert!(!policy.is_hostname_allowed("evil.com"));
        assert!(!policy.is_hostname_allowed("example.com.evil.com"));
    }
}
