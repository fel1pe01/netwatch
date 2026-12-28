//! SNMP collector (v2c and v3) for system info and IF-MIB interface data.
//!
//! Everything a device returns is untrusted: walks are bounded (`max_interfaces`), every request
//! has a timeout, and a whole poll is capped by [`POLL_DEADLINE`].

use anyhow::{anyhow, Context, Result};
use async_snmp::{
    oid, Auth, AuthProtocol, Client, Oid, PrivProtocol, Retry, UsmConfig, Value, WalkOptions,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Upper bound for one complete poll of one device.
pub const POLL_DEADLINE: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_INTERFACES: usize = 256;
const MAX_TEXT_LEN: usize = 512;
/// Rows of `entPhysicalTable` looked at to find the chassis, which comes first.
const MAX_PHYSICAL_ENTITIES: usize = 512;
/// How long the hardware of a device is taken as known.
const HARDWARE_TTL: Duration = Duration::from_secs(3600);
/// How long its LLDP neighbours are: a cable is not moved every minute.
const LLDP_TTL: Duration = Duration::from_secs(300);
/// Neighbours of a device: anything plugged to it can announce itself.
const MAX_LLDP_NEIGHBORS: usize = 512;
/// 802.1Q VLAN ids are 1-4094: no device can report more VLANs than this.
const MAX_VLANS: usize = 4094;
/// A Q-BRIDGE `PortList` longer than this (4096 ports) is cut.
const MAX_PORT_LIST_BYTES: usize = 512;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct SnmpCredentials {
    pub version: SnmpVersion,
    /// v3 only; defaults to `auth_priv`
    #[serde(default)]
    pub security_level: SnmpSecurityLevel,
    #[serde(skip_serializing)]
    pub community: Option<String>, // v1 / v2c
    pub username: Option<String>,      // v3
    pub auth_protocol: Option<String>, // v3: SHA, MD5
    #[serde(skip_serializing)]
    pub auth_password: Option<String>, // v3
    pub priv_protocol: Option<String>, // v3: AES, DES
    #[serde(skip_serializing)]
    pub priv_password: Option<String>, // v3
}

// Secrets never reach logs: Debug masks them.
impl fmt::Debug for SnmpCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mask = |s: &Option<String>| s.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("SnmpCredentials")
            .field("version", &self.version)
            .field("security_level", &self.security_level)
            .field("community", &mask(&self.community))
            .field("username", &self.username)
            .field("auth_protocol", &self.auth_protocol)
            .field("auth_password", &mask(&self.auth_password))
            .field("priv_protocol", &self.priv_protocol)
            .field("priv_password", &mask(&self.priv_password))
            .finish()
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SnmpVersion {
    /// Legacy: community string in clear text, no 64-bit counters
    V1,
    V2c,
    V3,
}

/// SNMPv3 security level. `auth_priv` is the default and the only one that protects the
/// payload; the weaker levels exist for devices that cannot do better.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnmpSecurityLevel {
    NoAuthNoPriv,
    AuthNoPriv,
    #[default]
    AuthPriv,
}

/// The names of `auth_protocol` in the configuration.
pub(crate) fn auth_protocol(name: &str) -> Result<AuthProtocol> {
    Ok(match name.to_uppercase().as_str() {
        "SHA" | "SHA1" => AuthProtocol::Sha1,
        "SHA256" => AuthProtocol::Sha256,
        "SHA384" => AuthProtocol::Sha384,
        "SHA512" => AuthProtocol::Sha512,
        "MD5" => AuthProtocol::Md5,
        _ => return Err(anyhow!("Unsupported auth protocol: {}", name)),
    })
}

/// The names of `priv_protocol` in the configuration.
pub(crate) fn priv_protocol(name: &str) -> Result<PrivProtocol> {
    Ok(match name.to_uppercase().as_str() {
        "AES" | "AES128" => PrivProtocol::Aes128,
        "AES192" => PrivProtocol::Aes192Blumenthal,
        "AES256" => PrivProtocol::Aes256Blumenthal,
        "DES" => PrivProtocol::Des,
        "3DES" | "DES3" => PrivProtocol::Des3,
        _ => return Err(anyhow!("Unsupported priv protocol: {}", name)),
    })
}

fn default_port() -> u16 {
    161
}

fn default_timeout_ms() -> u64 {
    2000
}

fn default_retries() -> u32 {
    1
}

/// A device to poll. Also the shape of `snmp.targets[]` in the config file (credentials fields
/// sit at the same level as `id`/`address`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SnmpTarget {
    pub id: String,
    pub address: IpAddr,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(flatten)]
    pub credentials: SnmpCredentials,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_retries")]
    pub retries: u32,
    /// Pacing: at most this many operations (a GET or a walk) per second against the device.
    /// A walk may use several UDP requests, so this bounds operations, not packets.
    #[serde(default)]
    pub max_requests_per_second: Option<u32>,
    /// Free-form inventory metadata
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl SnmpTarget {
    /// Checks the target without any network traffic.
    pub fn validate(&self) -> Result<()> {
        let id_ok = !self.id.is_empty()
            && self.id.len() <= 64
            && self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !id_ok {
            return Err(anyhow!(
                "snmp target id must be 1-64 characters of [A-Za-z0-9._-]: {:?}",
                self.id
            ));
        }
        if self.port == 0 {
            return Err(anyhow!("snmp target {}: port must be non-zero", self.id));
        }
        if !(100..=60_000).contains(&self.timeout_ms) {
            return Err(anyhow!(
                "snmp target {}: timeout_ms must be between 100 and 60000",
                self.id
            ));
        }
        if self.retries > 5 {
            return Err(anyhow!(
                "snmp target {}: retries must be at most 5",
                self.id
            ));
        }
        if self
            .max_requests_per_second
            .is_some_and(|r| !(1..=1000).contains(&r))
        {
            return Err(anyhow!(
                "snmp target {}: max_requests_per_second must be between 1 and 1000",
                self.id
            ));
        }
        let meta_ok = |s: &str| s.len() <= 64 && !s.chars().any(|c| c.is_control());
        if self.site.as_deref().is_some_and(|s| !meta_ok(s))
            || self.device_type.as_deref().is_some_and(|s| !meta_ok(s))
            || self.tags.len() > 16
            || self.tags.iter().any(|t| t.is_empty() || !meta_ok(t))
        {
            return Err(anyhow!(
                "snmp target {}: site/device_type/tags must be short (<= 64 chars, max 16 tags) and printable",
                self.id
            ));
        }
        SnmpCollector::build_auth(self)
            .map(|_| ())
            .map_err(|e| anyhow!("snmp target {}: {}", self.id, e))
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InterfaceMetrics {
    pub if_index: u32,
    pub if_name: String,
    pub if_descr: String,
    pub if_type: u32,
    pub if_mtu: u32,
    pub if_speed: u64,
    pub if_admin_status: u32,
    pub if_oper_status: u32,
    pub if_in_octets: u64,
    pub if_out_octets: u64,
    /// 64 when the HC counters (ifXTable) were available, otherwise 32.
    pub counter_bits: u8,
    pub if_in_errors: u64,
    pub if_out_errors: u64,
    pub if_in_discards: u64,
    pub if_out_discards: u64,
    pub if_high_speed: Option<u64>,
    /// Port VLAN id (Q-BRIDGE-MIB `dot1qPvid`): the VLAN untagged frames received on the port
    /// belong to. `None` when the device is not an 802.1Q bridge or the port is not bridged.
    pub pvid: Option<u16>,
}

impl InterfaceMetrics {
    /// Bits per second, 0 if the device does not say. `ifHighSpeed` is in Mbit/s, and is the one
    /// that is right above ~4 Gbit/s: `ifSpeed` does not reach further.
    pub fn speed_bps(&self) -> u64 {
        match self.if_high_speed {
            Some(mbps) if mbps > 0 => mbps.saturating_mul(1_000_000),
            _ => self.if_speed,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceSystemInfo {
    pub sys_descr: String,
    pub sys_object_id: String,
    /// sysUpTime in hundredths of a second
    pub sys_up_time: u64,
    pub sys_contact: Option<String>,
    pub sys_name: Option<String>,
    pub sys_location: Option<String>,
    pub sys_services: u32,
}

/// `hardware`, `vlans` and `lldp` are `None` when they could not be read, which is not the same as
/// a device without them: what was known of it is still the best there is.
#[derive(Debug, Clone)]
pub struct SnmpPoll {
    pub system: DeviceSystemInfo,
    pub hardware: Option<Hardware>,
    pub host: HostResources,
    pub interfaces: Vec<InterfaceMetrics>,
    /// The device has more interfaces than `max_interfaces`.
    pub interfaces_truncated: bool,
    /// 802.1Q VLANs configured on the device (empty if it does not implement Q-BRIDGE-MIB)
    pub vlans: Option<Vec<VlanInfo>>,
    pub lldp: Option<Lldp>,
}

/// What the device knows through LLDP (LLDP-MIB); empty if it does not implement it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lldp {
    /// It is not read at every poll
    pub observed_at: DateTime<Utc>,
    /// How the device calls itself: what its neighbours know it by
    pub chassis_id: Option<String>,
    pub neighbors: Vec<LldpNeighbor>,
}

/// A device that announces itself on a port of another (LLDP-MIB `lldpRemTable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LldpNeighbor {
    /// Number LLDP gives to the port, which need not be its ifIndex
    pub local_port_num: u32,
    pub remote_index: u32,
    /// `None` when the port matches no interface
    pub local_if_index: Option<u32>,
    pub local_port: String,
    pub chassis_id: String,
    pub port_id: String,
    pub port_descr: Option<String>,
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
}

/// An 802.1Q VLAN configured on a device (Q-BRIDGE-MIB `dot1qVlanStaticTable`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VlanInfo {
    pub vlan_id: u16,
    pub name: String,
    /// ifIndex of every port the VLAN leaves through, tagged or untagged
    pub egress_if_indexes: Vec<u32>,
    /// ifIndex of the ports where the VLAN leaves untagged (access ports)
    pub untagged_if_indexes: Vec<u32>,
}

/// Bridge ports set in a Q-BRIDGE `PortList`: the first octet holds ports 1-8, most significant
/// bit first. Input beyond [`MAX_PORT_LIST_BYTES`] is ignored.
pub fn port_list(bytes: &[u8]) -> Vec<u32> {
    bytes
        .iter()
        .take(MAX_PORT_LIST_BYTES)
        .enumerate()
        .flat_map(|(octet, bits)| {
            (0..8u32)
                .filter(move |bit| bits & (0x80 >> bit) != 0)
                .map(move |bit| octet as u32 * 8 + bit + 1)
        })
        .collect()
}

/// IANA enterprise numbers of common network vendors (sysObjectID 1.3.6.1.4.1.<n>...).
const ENTERPRISES: &[(u32, &str)] = &[
    (9, "Cisco"),
    (11, "HP"),
    (311, "Microsoft"),
    (674, "Dell"),
    (2011, "Huawei"),
    (2636, "Juniper"),
    (3375, "F5"),
    (4526, "Netgear"),
    (6574, "Synology"),
    (8072, "Net-SNMP"),
    (11863, "TP-Link"),
    (12356, "Fortinet"),
    (14823, "Aruba"),
    (14988, "MikroTik"),
    (25461, "Palo Alto Networks"),
    (30065, "Arista"),
    (41112, "Ubiquiti"),
];

/// Vendor name for a sysObjectID such as `1.3.6.1.4.1.9.1.2504`. The model comes from
/// ENTITY-MIB ([`Hardware`]).
pub fn vendor_from_object_id(sys_object_id: &str) -> Option<&'static str> {
    let enterprise: u32 = sys_object_id
        .trim_start_matches('.')
        .strip_prefix("1.3.6.1.4.1.")?
        .split('.')
        .next()?
        .parse()
        .ok()?;
    ENTERPRISES
        .iter()
        .find(|(n, _)| *n == enterprise)
        .map(|(_, name)| *name)
}

/// Spaces operations against one device by a minimum interval.
struct Pacer {
    interval: Option<Duration>,
    next: tokio::sync::Mutex<tokio::time::Instant>,
}

impl Pacer {
    fn new(max_per_second: Option<u32>) -> Self {
        Self {
            interval: max_per_second.map(|r| Duration::from_secs_f64(1.0 / f64::from(r.max(1)))),
            next: tokio::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    async fn wait(&self) {
        let Some(interval) = self.interval else {
            return;
        };
        let mut next = self.next.lock().await;
        tokio::time::sleep_until(*next).await;
        *next = tokio::time::Instant::now() + interval;
    }
}

/// A connected client plus its pacer.
struct Session {
    client: Client,
    pacer: Pacer,
}

/// CPU and memory from HOST-RESOURCES-MIB, or from UCD-SNMP-MIB (net-snmp) for what the device
/// does not report there. Devices that implement neither yield `None`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HostResources {
    /// Average of hrProcessorLoad over all processors
    pub cpu_load_percent: Option<f64>,
    pub memory_total_bytes: Option<u64>,
    pub memory_used_bytes: Option<u64>,
}

/// What the device says it is (ENTITY-MIB): the data of its chassis, or of the first unit of a
/// stack.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hardware {
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub software_version: Option<String>,
}

/// Tables that change so little that reading them at every poll is a waste: the last value of
/// each target, and when it was read.
struct Remembered<T>(tokio::sync::Mutex<HashMap<String, (Instant, T)>>);

impl<T: Clone> Remembered<T> {
    fn new() -> Self {
        Self(Default::default())
    }

    /// The value of the target, read again once it is older than `ttl`. Optional MIBs: what
    /// cannot be read stays as it was (`None` if it never was), without failing the poll.
    async fn get(
        &self,
        target_id: &str,
        ttl: Duration,
        read: impl std::future::Future<Output = Result<T>>,
    ) -> Option<T> {
        let known = self.0.lock().await.get(target_id).cloned();
        if let Some((_, value)) = known.as_ref().filter(|(at, _)| at.elapsed() < ttl) {
            return Some(value.clone());
        }
        match read.await {
            Ok(value) => {
                let entry = (Instant::now(), value.clone());
                self.0.lock().await.insert(target_id.to_string(), entry);
                Some(value)
            }
            Err(e) => {
                tracing::debug!("{target_id}: {e:#}");
                known.map(|(_, value)| value)
            }
        }
    }
}

/// SNMP collector with a concurrency limit shared by all targets.
pub struct SnmpCollector {
    semaphore: Arc<Semaphore>,
    max_interfaces: usize,
    hardware: Remembered<Hardware>,
    lldp: Remembered<Lldp>,
}

fn clean_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_LEN)
        .collect()
}

fn value_text(v: &Value) -> String {
    match v {
        Value::ObjectIdentifier(o) => o.to_string(),
        other => match other.as_bytes() {
            Some(b) => clean_text(&String::from_utf8_lossy(b)),
            None => clean_text(&other.to_string()),
        },
    }
}

/// Text of an optional column: `None` when it is empty.
fn some_text(v: Option<&Value>) -> Option<String> {
    let text = value_text(v?).trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// The identifier of a chassis or of a port in LLDP. Its subtype says what the bytes are, and
/// the one of MAC addresses, which network addresses follow, is not the same for both.
fn lldp_id(id: &Value, subtype: Option<&Value>, mac_subtype: u64) -> String {
    let bytes = id.as_bytes().unwrap_or_default();
    let hex = || {
        let parts: Vec<String> = bytes.iter().take(64).map(|b| format!("{b:02x}")).collect();
        parts.join(":")
    };
    let subtype = subtype.and_then(|v| v.as_u64());
    if subtype == Some(mac_subtype) {
        return hex();
    }
    if subtype == Some(mac_subtype + 1) {
        // Address family of IANA and address
        let address = match bytes {
            [1, v4 @ ..] => <[u8; 4]>::try_from(v4).ok().map(IpAddr::from),
            [2, v6 @ ..] => <[u8; 16]>::try_from(v6).ok().map(IpAddr::from),
            _ => None,
        };
        return address.map_or_else(hex, |a| a.to_string());
    }
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => clean_text(text.trim()),
        _ => hex(),
    }
}

fn is_missing(v: &Value) -> bool {
    matches!(
        v,
        Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView | Value::Null
    )
}

impl SnmpCollector {
    pub fn new(max_concurrent: usize, _rate_limit_per_second: u32) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            max_interfaces: DEFAULT_MAX_INTERFACES,
            hardware: Remembered::new(),
            lldp: Remembered::new(),
        }
    }

    pub fn with_max_interfaces(mut self, max_interfaces: usize) -> Self {
        self.max_interfaces = max_interfaces.max(1);
        self
    }

    fn build_auth(target: &SnmpTarget) -> Result<Auth> {
        let creds = &target.credentials;
        let community = || {
            creds
                .community
                .as_deref()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| anyhow!("Community string required for SNMPv1/v2c"))
        };
        match creds.version {
            SnmpVersion::V1 => Ok(Auth::v1(community()?)),
            SnmpVersion::V2c => Ok(Auth::v2c(community()?)),
            SnmpVersion::V3 => {
                let username = creds
                    .username
                    .as_deref()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("Username required for SNMPv3"))?;
                if creds.security_level == SnmpSecurityLevel::NoAuthNoPriv {
                    return Ok(Auth::usm(username));
                }
                let auth_password = creds
                    .auth_password
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("Auth password required for SNMPv3"))?;
                let auth_protocol =
                    auth_protocol(creds.auth_protocol.as_deref().unwrap_or("SHA256"))?;
                let usm = UsmConfig::new(username.to_string());
                if creds.security_level == SnmpSecurityLevel::AuthNoPriv {
                    let usm = usm
                        .auth(auth_protocol, auth_password)
                        .map_err(|e| anyhow!("Failed to create USM config: {}", e))?;
                    return Ok(Auth::from(usm));
                }
                let priv_password = creds
                    .priv_password
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("Priv password required for SNMPv3 authPriv"))?;
                let priv_protocol =
                    priv_protocol(creds.priv_protocol.as_deref().unwrap_or("AES128"))?;
                let usm = usm
                    .auth_priv(auth_protocol, auth_password, priv_protocol, priv_password)
                    .map_err(|e| anyhow!("Failed to create USM config: {}", e))?;
                Ok(Auth::from(usm))
            }
        }
    }

    async fn build_client(&self, target: &SnmpTarget) -> Result<Session> {
        let auth = Self::build_auth(target)?;
        let addr = match target.address {
            IpAddr::V4(a) => format!("{}:{}", a, target.port),
            IpAddr::V6(a) => format!("[{}]:{}", a, target.port),
        };
        let client = Client::builder(addr, auth)
            .request_timeout(Duration::from_millis(target.timeout_ms.max(1)))
            .retry(Retry::fixed(target.retries, Duration::from_millis(100))?)
            .connect()
            .await?;
        Ok(Session {
            client,
            pacer: Pacer::new(target.max_requests_per_second),
        })
    }

    /// System info plus interfaces in one session, bounded by [`POLL_DEADLINE`].
    pub async fn poll(&self, target: &SnmpTarget) -> Result<SnmpPoll> {
        let _permit = self.semaphore.acquire().await.map_err(|e| anyhow!(e))?;
        tokio::time::timeout(POLL_DEADLINE, async {
            let client = self.build_client(target).await?;
            let system = self.read_system(&client).await?;
            // Optional MIBs: a failure here must not fail the whole poll
            let mut host = self.read_host_resources(&client).await.unwrap_or_default();
            if host.cpu_load_percent.is_none() || host.memory_total_bytes.is_none() {
                let ucd = self.read_ucd(&client).await.unwrap_or_default();
                host.cpu_load_percent = host.cpu_load_percent.or(ucd.cpu_load_percent);
                if host.memory_total_bytes.is_none() {
                    host.memory_total_bytes = ucd.memory_total_bytes;
                    host.memory_used_bytes = ucd.memory_used_bytes;
                }
            }
            let read = self.read_hardware(&client);
            let hardware = self.hardware.get(&target.id, HARDWARE_TTL, read).await;
            let (mut interfaces, interfaces_truncated) = self.read_interfaces(&client).await?;
            let vlans = match self.read_vlans(&client).await {
                Ok((vlans, pvids)) => {
                    for interface in &mut interfaces {
                        interface.pvid = pvids.get(&interface.if_index).copied();
                    }
                    Some(vlans)
                }
                Err(e) => {
                    tracing::debug!("{}: VLANs not read: {e:#}", target.id);
                    None
                }
            };
            let read = self.read_lldp(&client, &interfaces);
            let lldp = self.lldp.get(&target.id, LLDP_TTL, read).await;
            Ok(SnmpPoll {
                system,
                hardware,
                host,
                interfaces,
                interfaces_truncated,
                vlans,
                lldp,
            })
        })
        .await
        .map_err(|_| anyhow!("SNMP poll exceeded {}s", POLL_DEADLINE.as_secs()))?
    }

    async fn get_value(&self, session: &Session, oid: Oid) -> Result<Option<Value>> {
        session.pacer.wait().await;
        let response = match session.client.get(&oid).await {
            Ok(r) => r,
            // SNMPv1 reports a missing object as an error instead of an exception value
            Err(e)
                if matches!(
                    *e,
                    async_snmp::Error::Snmp {
                        status: async_snmp::ErrorStatus::NoSuchName,
                        ..
                    }
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(anyhow!("SNMP get failed: {}", e)),
        };
        Ok(response
            .varbinds
            .first()
            .map(|b| b.value.clone())
            .filter(|v| !is_missing(v)))
    }

    async fn read_system(&self, client: &Session) -> Result<DeviceSystemInfo> {
        let text = |v: Option<Value>| v.map(|v| value_text(&v)).filter(|s| !s.is_empty());
        let sys_descr = text(
            self.get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
                .await?,
        )
        .ok_or_else(|| anyhow!("device did not return sysDescr"))?;
        let sys_object_id = text(
            self.get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 2, 0))
                .await?,
        )
        .unwrap_or_default();
        let sys_up_time = self
            .get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 3, 0))
            .await?
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let sys_contact = text(
            self.get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 4, 0))
                .await?,
        );
        let sys_name = text(
            self.get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 5, 0))
                .await?,
        );
        let sys_location = text(
            self.get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 6, 0))
                .await?,
        );
        let sys_services = self
            .get_value(client, oid!(1, 3, 6, 1, 2, 1, 1, 7, 0))
            .await?
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        Ok(DeviceSystemInfo {
            sys_descr,
            sys_object_id,
            sys_up_time,
            sys_contact,
            sys_name,
            sys_location,
            sys_services,
        })
    }

    /// Model, serial number and software of the chassis (ENTITY-MIB `entPhysicalTable`).
    async fn read_hardware(&self, session: &Session) -> Result<Hardware> {
        const CHASSIS: u64 = 3; // entPhysicalClass
        let column = |arcs: &[u32]| {
            let mut oid = vec![1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];
            oid.extend_from_slice(arcs);
            Oid::from(oid.as_slice())
        };
        let (classes, _) = self
            .walk_column(session, column(&[5]), MAX_PHYSICAL_ENTITIES)
            .await
            .context("ENTITY-MIB not read")?;
        let Some(chassis) = classes
            .iter()
            .find(|(_, class)| class.as_u64() == Some(CHASSIS))
            .map(|(index, _)| *index)
        else {
            return Ok(Hardware::default());
        };
        let value = |col: u32| self.get_value(session, column(&[col, chassis]));
        Ok(Hardware {
            model: some_text(value(13).await?.as_ref()),
            serial_number: some_text(value(11).await?.as_ref()),
            software_version: some_text(value(10).await?.as_ref()),
        })
    }

    /// CPU load (hrProcessorLoad) and RAM usage (hrStorage row of type hrStorageRam).
    async fn read_host_resources(&self, session: &Session) -> Result<HostResources> {
        let limit = 256;
        let (loads, _) = self
            .walk_column(session, oid!(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2), limit)
            .await?;
        let loads: Vec<f64> = loads
            .values()
            .filter_map(|v| v.as_u64())
            .filter(|v| *v <= 100)
            .map(|v| v as f64)
            .collect();
        let cpu_load_percent =
            (!loads.is_empty()).then(|| loads.iter().sum::<f64>() / loads.len() as f64);

        let storage = |col: u32| Oid::from(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, col][..]);
        let (types, _) = self.walk_column(session, storage(2), limit).await?;
        let ram_index = types.iter().find_map(|(idx, v)| match v {
            Value::ObjectIdentifier(o) if o.to_string() == "1.3.6.1.2.1.25.2.1.2" => Some(*idx),
            _ => None,
        });
        let (mut total, mut used) = (None, None);
        if let Some(idx) = ram_index {
            let get = |col: u32| {
                let mut arcs = vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, col];
                arcs.push(idx);
                self.get_value(session, Oid::from(arcs.as_slice()))
            };
            let unit = get(4).await?.and_then(|v| v.as_u64()).unwrap_or(0);
            let size = get(5).await?.and_then(|v| v.as_u64());
            let in_use = get(6).await?.and_then(|v| v.as_u64());
            total = size.map(|s| s.saturating_mul(unit));
            used = in_use.map(|u| u.saturating_mul(unit));
        }
        Ok(HostResources {
            cpu_load_percent,
            memory_total_bytes: total.filter(|t| *t > 0),
            memory_used_bytes: used,
        })
    }

    /// CPU and memory from UCD-SNMP-MIB (net-snmp agents without HOST-RESOURCES-MIB data).
    ///
    /// CPU is `100 - ssCpuIdle`. Memory is in KiB there: used is total minus free, buffers and
    /// cache (`memTotalReal - memAvailReal - memBuffer - memCached`), as `free` reports it.
    async fn read_ucd(&self, session: &Session) -> Result<HostResources> {
        let ucd = |arcs: &[u32]| {
            let mut oid = vec![1, 3, 6, 1, 4, 1, 2021];
            oid.extend_from_slice(arcs);
            Oid::from(oid.as_slice())
        };
        let number = |v: Option<Value>| v.and_then(|v| v.as_u64());
        let idle = number(self.get_value(session, ucd(&[11, 11, 0])).await?);
        let cpu_load_percent = idle.filter(|i| *i <= 100).map(|i| (100 - i) as f64);

        let kib = |v: Option<u64>| v.map(|k| k.saturating_mul(1024));
        let total = kib(number(self.get_value(session, ucd(&[4, 5, 0])).await?)).filter(|t| *t > 0);
        let mut used = None;
        if let Some(total) = total {
            let free = kib(number(self.get_value(session, ucd(&[4, 6, 0])).await?));
            let buffers = kib(number(self.get_value(session, ucd(&[4, 14, 0])).await?));
            let cached = kib(number(self.get_value(session, ucd(&[4, 15, 0])).await?));
            used = free.map(|free| {
                total
                    .saturating_sub(free)
                    .saturating_sub(buffers.unwrap_or(0))
                    .saturating_sub(cached.unwrap_or(0))
            });
        }
        Ok(HostResources {
            cpu_load_percent,
            memory_total_bytes: total,
            memory_used_bytes: used,
        })
    }

    /// 802.1Q VLANs (Q-BRIDGE-MIB `dot1qVlanStaticTable`) and the PVID of each interface
    /// (`dot1qPvid`). Q-BRIDGE numbers bridge ports, which BRIDGE-MIB `dot1dBasePortIfIndex`
    /// translates to ifIndex; ports without that mapping are left out. A device without static
    /// VLANs costs one walk.
    async fn read_vlans(&self, session: &Session) -> Result<(Vec<VlanInfo>, BTreeMap<u32, u16>)> {
        let q_bridge = |arcs: &[u32]| {
            let mut oid = vec![1, 3, 6, 1, 2, 1, 17, 7, 1, 4];
            oid.extend_from_slice(arcs);
            Oid::from(oid.as_slice())
        };
        let vlan_id = |id: u64| u16::try_from(id).ok().filter(|id| (1..=4094).contains(id));
        let (names, _) = self
            .walk_column(session, q_bridge(&[3, 1, 1]), MAX_VLANS)
            .await?;
        let configured: Vec<(u16, String)> = names
            .iter()
            .filter_map(|(id, name)| vlan_id(u64::from(*id)).map(|id| (id, value_text(name))))
            .collect();
        if configured.is_empty() {
            return Ok(Default::default());
        }

        let (base_ports, _) = self
            .walk_column(
                session,
                oid!(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2),
                self.max_interfaces,
            )
            .await?;
        let if_index_of: BTreeMap<u32, u32> = base_ports
            .iter()
            .filter_map(|(port, v)| {
                let if_index = u32::try_from(v.as_u64()?).ok().filter(|i| *i > 0)?;
                Some((*port, if_index))
            })
            .collect();
        let (egress, _) = self
            .walk_column(session, q_bridge(&[3, 1, 2]), MAX_VLANS)
            .await?;
        let (untagged, _) = self
            .walk_column(session, q_bridge(&[3, 1, 4]), MAX_VLANS)
            .await?;
        let (pvid_rows, _) = self
            .walk_column(session, q_bridge(&[5, 1, 1]), self.max_interfaces)
            .await?;

        let members = |column: &BTreeMap<u32, Value>, id: u16| -> Vec<u32> {
            let ports = column
                .get(&u32::from(id))
                .and_then(|v| v.as_bytes())
                .map(port_list)
                .unwrap_or_default();
            let mut if_indexes: Vec<u32> = ports
                .iter()
                .filter_map(|port| if_index_of.get(port).copied())
                .collect();
            if_indexes.sort_unstable();
            if_indexes.dedup();
            if_indexes
        };
        let vlans = configured
            .into_iter()
            .map(|(id, name)| VlanInfo {
                vlan_id: id,
                name,
                egress_if_indexes: members(&egress, id),
                untagged_if_indexes: members(&untagged, id),
            })
            .collect();
        let pvids = pvid_rows
            .iter()
            .filter_map(|(port, v)| Some((*if_index_of.get(port)?, vlan_id(v.as_u64()?)?)))
            .collect();
        Ok((vlans, pvids))
    }

    /// Who is at the other end of each port (LLDP-MIB `lldpRemTable`).
    async fn read_lldp(&self, session: &Session, interfaces: &[InterfaceMetrics]) -> Result<Lldp> {
        const CHASSIS_MAC: u64 = 4; // LldpChassisIdSubtype
        const PORT_MAC: u64 = 3; // LldpPortIdSubtype
        let lldp = |arcs: &[u32]| {
            let mut oid = vec![1, 0, 8802, 1, 1, 2, 1];
            oid.extend_from_slice(arcs);
            Oid::from(oid.as_slice())
        };
        // Rows are indexed by lldpRemTimeMark, local port and lldpRemIndex. The mark is when the
        // row changed, and an agent can list a row under several: the last one counts
        let remote = |column: u32| async move {
            let (rows, _) = self
                .walk_table(session, lldp(&[4, 1, 1, column]), 3, MAX_LLDP_NEIGHBORS)
                .await
                .context("LLDP-MIB not read")?;
            let rows = rows
                .into_iter()
                .filter_map(|(index, value)| match index[..] {
                    [_, port, remote] => Some(((port, remote), value)),
                    _ => None,
                });
            Ok::<BTreeMap<(u32, u32), Value>, anyhow::Error>(rows.collect())
        };
        let chassis = remote(5).await?;
        let own_subtype = self.get_value(session, lldp(&[3, 1, 0])).await?;
        let own_id = self.get_value(session, lldp(&[3, 2, 0])).await?;
        let chassis_id = own_id
            .map(|id| lldp_id(&id, own_subtype.as_ref(), CHASSIS_MAC))
            .filter(|id| !id.is_empty());
        let observed_at = Utc::now();
        if chassis.is_empty() {
            return Ok(Lldp {
                observed_at,
                chassis_id,
                neighbors: Vec::new(),
            });
        }
        let (chassis_subtype, port_subtype, port_id) =
            (remote(4).await?, remote(6).await?, remote(7).await?);
        let (port_descr, sys_name, sys_descr) =
            (remote(8).await?, remote(9).await?, remote(10).await?);

        let local =
            |column: u32| self.walk_column(session, lldp(&[3, 7, 1, column]), self.max_interfaces);
        let ((local_subtype, _), (local_id, _), (local_descr, _)) =
            (local(2).await?, local(3).await?, local(4).await?);
        // The name of a port is what LLDP and IF-MIB have in common: their numbers often agree,
        // but nothing says that they must
        let port = |number: u32| -> (Option<u32>, String) {
            let id = local_id.get(&number);
            let id = id.map(|id| lldp_id(id, local_subtype.get(&number), PORT_MAC));
            let descr = some_text(local_descr.get(&number));
            let names: Vec<&String> = [&id, &descr]
                .into_iter()
                .flatten()
                .filter(|name| !name.is_empty())
                .collect();
            let mut same = interfaces
                .iter()
                .filter(|i| names.iter().any(|n| **n == i.if_name || **n == i.if_descr))
                .map(|i| i.if_index);
            let if_index = same.next().filter(|_| same.next().is_none());
            let name = descr.or(id).filter(|name| !name.is_empty());
            (if_index, name.unwrap_or_else(|| format!("port {number}")))
        };
        let neighbors = chassis
            .iter()
            .map(|(key, chassis)| {
                let (local_if_index, local_port) = port(key.0);
                LldpNeighbor {
                    local_port_num: key.0,
                    remote_index: key.1,
                    local_if_index,
                    local_port,
                    chassis_id: lldp_id(chassis, chassis_subtype.get(key), CHASSIS_MAC),
                    port_id: port_id
                        .get(key)
                        .map(|id| lldp_id(id, port_subtype.get(key), PORT_MAC))
                        .unwrap_or_default(),
                    port_descr: some_text(port_descr.get(key)),
                    sys_name: some_text(sys_name.get(key)),
                    sys_descr: some_text(sys_descr.get(key)),
                }
            })
            .collect();
        Ok(Lldp {
            observed_at,
            chassis_id,
            neighbors,
        })
    }

    /// Walks one column of a table indexed by a number; returns `ifIndex -> value` (at most
    /// `limit` rows) and whether the walk was cut short.
    async fn walk_column(
        &self,
        session: &Session,
        base: Oid,
        limit: usize,
    ) -> Result<(BTreeMap<u32, Value>, bool)> {
        let (rows, truncated) = self.walk_table(session, base, 1, limit).await?;
        let rows = rows
            .into_iter()
            .filter_map(|(index, value)| Some((*index.first()?, value)))
            .collect();
        Ok((rows, truncated))
    }

    /// Like [`Self::walk_column`], for a table with `index_len` arcs in its index.
    async fn walk_table(
        &self,
        session: &Session,
        base: Oid,
        index_len: usize,
        limit: usize,
    ) -> Result<(BTreeMap<Vec<u32>, Value>, bool)> {
        session.pacer.wait().await;
        let options = WalkOptions {
            result_limit: None,
            ..session.client.walk_options()
        };
        let mut stream = session
            .client
            .walk_with(base.clone(), options)
            .map_err(|e| anyhow!("SNMP walk failed: {}", e))?;
        let mut rows = BTreeMap::new();
        let mut truncated = false;
        while let Some(item) = stream.next().await {
            let vb = item.map_err(|e| anyhow!("SNMP walk failed: {}", e))?;
            if !vb.oid.starts_with(&base) || is_missing(&vb.value) {
                continue;
            }
            let index = &vb.oid.arcs()[base.len()..];
            if index.len() != index_len {
                continue;
            }
            if rows.len() >= limit {
                truncated = true;
                break;
            }
            rows.insert(index.to_vec(), vb.value);
        }
        Ok((rows, truncated))
    }

    async fn read_interfaces(&self, client: &Session) -> Result<(Vec<InterfaceMetrics>, bool)> {
        let limit = self.max_interfaces;
        // ifDescr defines which interfaces exist (indices need not be contiguous)
        let (descr, truncated) = self
            .walk_column(client, oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2), limit)
            .await?;

        let if_table = |col: u32| Oid::from(&[1, 3, 6, 1, 2, 1, 2, 2, 1, col][..]);
        let ifx_table = |col: u32| Oid::from(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, col][..]);

        let mut columns: HashMap<&str, BTreeMap<u32, Value>> = HashMap::new();
        for (name, oid) in [
            ("type", if_table(3)),
            ("mtu", if_table(4)),
            ("speed", if_table(5)),
            ("admin", if_table(7)),
            ("oper", if_table(8)),
            ("in32", if_table(10)),
            ("in_discards", if_table(13)),
            ("in_errors", if_table(14)),
            ("out32", if_table(16)),
            ("out_discards", if_table(19)),
            ("out_errors", if_table(20)),
            ("name", ifx_table(1)),
            ("in64", ifx_table(6)),
            ("out64", ifx_table(10)),
            ("high_speed", ifx_table(15)),
        ] {
            // A column the device lacks is not an error, but transport failures are
            let (rows, _) = self.walk_column(client, oid, limit).await?;
            columns.insert(name, rows);
        }

        let num = |col: &str, idx: u32| -> u64 {
            columns
                .get(col)
                .and_then(|c| c.get(&idx))
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
        };
        let interfaces = descr
            .iter()
            .map(|(&idx, descr_value)| {
                let hc = columns.get("in64").is_some_and(|c| c.contains_key(&idx))
                    && columns.get("out64").is_some_and(|c| c.contains_key(&idx));
                InterfaceMetrics {
                    if_index: idx,
                    // Not every device has ifXTable, and some leave the name empty
                    if_name: columns
                        .get("name")
                        .and_then(|c| c.get(&idx))
                        .map(value_text)
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| value_text(descr_value)),
                    if_descr: value_text(descr_value),
                    if_type: num("type", idx) as u32,
                    if_mtu: num("mtu", idx) as u32,
                    if_speed: num("speed", idx),
                    if_admin_status: num("admin", idx) as u32,
                    if_oper_status: num("oper", idx) as u32,
                    if_in_octets: if hc {
                        num("in64", idx)
                    } else {
                        num("in32", idx)
                    },
                    if_out_octets: if hc {
                        num("out64", idx)
                    } else {
                        num("out32", idx)
                    },
                    counter_bits: if hc { 64 } else { 32 },
                    if_in_errors: num("in_errors", idx),
                    if_out_errors: num("out_errors", idx),
                    if_in_discards: num("in_discards", idx),
                    if_out_discards: num("out_discards", idx),
                    if_high_speed: columns
                        .get("high_speed")
                        .and_then(|c| c.get(&idx))
                        .and_then(|v| v.as_u64()),
                    pvid: None,
                }
            })
            .collect();
        Ok((interfaces, truncated))
    }
}

/// A counter as a device gives it. It starts again from 0 after 2^`bits` (32 or 64).
#[derive(Debug, Clone, Copy)]
pub struct Counter {
    pub value: u64,
    pub bits: u8,
}

/// Rate calculator for counter deltas.
pub struct RateCalculator {
    previous_values: HashMap<String, (Counter, DateTime<Utc>)>,
}

impl RateCalculator {
    pub fn new() -> Self {
        Self {
            previous_values: HashMap::new(),
        }
    }

    /// Forgets all samples whose key starts with `prefix` (e.g. after a device reboot).
    pub fn clear_prefix(&mut self, prefix: &str) {
        self.previous_values.retain(|k, _| !k.starts_with(prefix));
    }

    /// Increase per second of a counter. `None` when it cannot be known: the first sample of a
    /// key, no time elapsed, or a counter that is not the one of before.
    ///
    /// One that goes down has either reached its end or been set to 0. At 100 Gbit/s, 64 bits
    /// last 46 years: it is the second. With 32 bits it can be either, and it is the second if
    /// nothing could have counted that much: `fastest` is what the link can carry per second.
    pub fn rate(
        &mut self,
        key: String,
        counter: Counter,
        timestamp: DateTime<Utc>,
        fastest: Option<f64>,
    ) -> Option<f64> {
        let previous = self.previous_values.insert(key, (counter, timestamp));
        let (previous, prev_time) = previous?;
        let elapsed = (timestamp - prev_time).num_milliseconds() as f64 / 1000.0;
        if elapsed <= 0.0 || previous.bits != counter.bits {
            return None;
        }
        if let Some(delta) = counter.value.checked_sub(previous.value) {
            return Some(delta as f64 / elapsed);
        }
        let end = 1u64.checked_shl(u32::from(counter.bits))?;
        let delta = end.checked_sub(previous.value)? + counter.value;
        let rate = delta as f64 / elapsed;
        fastest
            .is_none_or(|fastest| rate <= fastest)
            .then_some(rate)
    }
}

impl Default for RateCalculator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn rate_first_sample_is_none_then_delta_over_time() {
        let mut r = RateCalculator::new();
        let t0 = Utc::now();
        assert_eq!(r.rate("k".into(), c64(1000), t0, None), None);
        let rate = r
            .rate("k".into(), c64(3000), t0 + Duration::seconds(10), None)
            .unwrap();
        assert!((rate - 200.0).abs() < 1e-9);
    }

    fn c32(value: u64) -> Counter {
        Counter { value, bits: 32 }
    }

    fn c64(value: u64) -> Counter {
        Counter { value, bits: 64 }
    }

    /// The rate one second after `before`, on a link of 100 Mbit/s.
    fn rate_after(before: Counter, now: Counter) -> Option<f64> {
        let mut r = RateCalculator::new();
        let t0 = Utc::now();
        r.rate("a".into(), before, t0, None);
        r.rate(
            "a".into(),
            now,
            t0 + Duration::seconds(1),
            Some(12_500_000.0),
        )
    }

    #[test]
    fn a_32_bit_counter_that_reaches_its_end_starts_again() {
        let near_the_end = c32(u64::from(u32::MAX) - 99);
        assert_eq!(rate_after(near_the_end, c32(100)), Some(200.0));
    }

    #[test]
    fn a_counter_that_was_set_to_zero_has_no_rate() {
        // Somebody clears the counters, or changes the module of the port
        assert_eq!(rate_after(c32(1_000_000), c32(100)), None);
        assert_eq!(rate_after(c64(9_000_000_000_000), c64(100)), None);
        assert_eq!(rate_after(c64(u64::MAX - 49), c64(50)), None);
    }

    #[test]
    fn two_different_counters_are_not_compared() {
        // The device did not answer to the 64-bit column this time
        assert_eq!(rate_after(c64(9_000_000_000_000), c32(100)), None);
        assert_eq!(rate_after(c32(100), c64(9_000_000_000_000)), None);
        // Nor has what a device invents to make sense
        assert_eq!(rate_after(c32(u64::MAX), c32(100)), None);
    }

    #[test]
    fn credentials_debug_and_json_hide_secrets() {
        let creds = SnmpCredentials {
            version: SnmpVersion::V3,
            security_level: SnmpSecurityLevel::AuthPriv,
            community: Some("public-secret".into()),
            username: Some("monitor".into()),
            auth_protocol: Some("SHA".into()),
            auth_password: Some("authpass123".into()),
            priv_protocol: Some("AES".into()),
            priv_password: Some("privpass123".into()),
        };
        let debug = format!("{creds:?}");
        let json = serde_json::to_string(&creds).unwrap();
        for secret in ["public-secret", "authpass123", "privpass123"] {
            assert!(
                !debug.contains(secret) && !json.contains(secret),
                "{secret}"
            );
        }
        assert!(debug.contains("monitor"));
    }

    #[tokio::test]
    async fn what_cannot_be_read_is_what_it_was() {
        let remembered = Remembered::new();
        let failure = || async { Err(anyhow!("no answer")) };
        let now = std::time::Duration::ZERO;
        assert_eq!(remembered.get("a", now, failure()).await, None);
        assert_eq!(remembered.get("a", now, async { Ok(1) }).await, Some(1));
        assert_eq!(remembered.get("a", now, failure()).await, Some(1));
        assert_eq!(remembered.get("b", now, failure()).await, None);
        // Not asked for again before its time
        let hour = std::time::Duration::from_secs(3600);
        assert_eq!(remembered.get("a", hour, async { Ok(2) }).await, Some(1));
        assert_eq!(remembered.get("a", now, async { Ok(2) }).await, Some(2));
    }

    #[tokio::test]
    async fn pacer_spaces_operations() {
        let pacer = Pacer::new(Some(20)); // 50 ms apart
        let start = std::time::Instant::now();
        for _ in 0..5 {
            pacer.wait().await;
        }
        assert!(start.elapsed() >= std::time::Duration::from_millis(190));
        let unlimited = Pacer::new(None);
        let start = std::time::Instant::now();
        for _ in 0..50 {
            unlimited.wait().await;
        }
        // At that pace they would take two seconds and a half
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn vendor_is_derived_from_enterprise_number() {
        assert_eq!(vendor_from_object_id("1.3.6.1.4.1.9.1.2504"), Some("Cisco"));
        assert_eq!(
            vendor_from_object_id(".1.3.6.1.4.1.14988.1"),
            Some("MikroTik")
        );
        assert_eq!(vendor_from_object_id("1.3.6.1.4.1.99999.1"), None);
        assert_eq!(vendor_from_object_id("1.3.6.1.2.1.1"), None);
        assert_eq!(vendor_from_object_id("not-an-oid"), None);
        assert_eq!(vendor_from_object_id("1.3.6.1.4.1."), None);
    }

    #[test]
    fn port_lists_are_read_most_significant_bit_first() {
        // 0x80 = port 1, 0x01 = port 8, second octet 0x40 = port 10
        assert_eq!(port_list(&[0x81, 0x40]), vec![1, 8, 10]);
        assert!(port_list(&[]).is_empty());
        assert!(port_list(&[0, 0]).is_empty());
        // Oversized lists are cut at 4096 ports
        let all = port_list(&[0xff; 600]);
        assert_eq!(all.len(), 4096);
        assert_eq!(all.last(), Some(&4096));
    }

    #[test]
    fn text_is_sanitised_and_bounded() {
        assert_eq!(clean_text("a\u{0}b\nc"), "abc");
        assert_eq!(clean_text(&"x".repeat(2000)).len(), MAX_TEXT_LEN);
    }
}
