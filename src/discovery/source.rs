use crate::discovery::interfaces::LocalInterface;
use crate::discovery::routing::RouteEntry;
use anyhow::Result;
use async_trait::async_trait;
use std::net::IpAddr;

/// Trait for discovery source abstraction (allows mocking in tests)
#[async_trait]
pub trait DiscoverySource: Send + Sync {
    /// Discover local interfaces
    async fn discover_interfaces(&self) -> Result<Vec<LocalInterface>>;

    /// Discover routes
    async fn discover_routes(&self) -> Result<Vec<RouteEntry>>;

    /// Every address of each interface: `discover_interfaces` only gives one of each family
    async fn discover_addresses(&self) -> Result<Vec<(String, IpAddr)>> {
        let mut addresses = Vec::new();
        for interface in self.discover_interfaces().await? {
            for address in [&interface.ipv4, &interface.ipv6].into_iter().flatten() {
                addresses.push((interface.name.clone(), address.parse()?));
            }
        }
        Ok(addresses)
    }
}

/// Production implementation using system files
pub struct SystemDiscoverySource;

#[async_trait]
impl DiscoverySource for SystemDiscoverySource {
    async fn discover_interfaces(&self) -> Result<Vec<LocalInterface>> {
        crate::discovery::interfaces::discover_interfaces().await
    }

    async fn discover_routes(&self) -> Result<Vec<RouteEntry>> {
        crate::discovery::routing::discover_routes().await
    }

    async fn discover_addresses(&self) -> Result<Vec<(String, IpAddr)>> {
        let addresses = if_addrs::get_if_addrs()?;
        Ok(addresses
            .into_iter()
            .map(|a| (a.name.clone(), a.ip()))
            .collect())
    }
}

/// Mock implementation for testing (allows injecting failures)
#[derive(Default)]
pub struct MockDiscoverySource {
    pub should_fail_interfaces: bool,
    pub should_fail_routes: bool,
    pub interfaces: Vec<LocalInterface>,
    pub routes: Vec<RouteEntry>,
}

#[async_trait]
impl DiscoverySource for MockDiscoverySource {
    async fn discover_interfaces(&self) -> Result<Vec<LocalInterface>> {
        if self.should_fail_interfaces {
            anyhow::bail!("mock interface discovery failure");
        }
        Ok(self.interfaces.clone())
    }

    async fn discover_routes(&self) -> Result<Vec<RouteEntry>> {
        if self.should_fail_routes {
            anyhow::bail!("mock route discovery failure");
        }
        Ok(self.routes.clone())
    }
}
