//! SNMP collector (v2c and v3) for system info and IF-MIB interface data.
//!
//! Everything a device returns is untrusted: walks are bounded (`max_interfaces`), every request
//! has a timeout, and a whole poll is capped by [`POLL_DEADLINE`].

use anyhow::{anyhow, Result};
use async_snmp::{
    oid, Auth, AuthProtocol, Client, Oid, PrivProtocol, Retry, UsmConfig, Value, WalkOptions,
};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Upper bound for one complete poll of one device.
pub const POLL_DEADLINE: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_INTERFACES: usize = 256;
const MAX_TEXT_LEN: usize = 512;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct SnmpCredentials {
    pub version: SnmpVersion,
    #[serde(skip_serializing)]
    pub community: Option<String>, // v2c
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
    V2c,
    V3,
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

#[derive(Debug, Clone)]
pub struct SnmpPoll {
    pub system: DeviceSystemInfo,
    pub interfaces: Vec<InterfaceMetrics>,
    /// The device has more interfaces than `max_interfaces`.
    pub interfaces_truncated: bool,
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

/// Vendor name for a sysObjectID such as `1.3.6.1.4.1.9.1.2504`. Only the vendor is derived;
/// the model is not (sysDescr is the best source and is stored as-is).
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

/// SNMP collector with a concurrency limit shared by all targets.
pub struct SnmpCollector {
    semaphore: Arc<Semaphore>,
    max_interfaces: usize,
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
        }
    }

    pub fn with_max_interfaces(mut self, max_interfaces: usize) -> Self {
        self.max_interfaces = max_interfaces.max(1);
        self
    }

    fn build_auth(target: &SnmpTarget) -> Result<Auth> {
        let creds = &target.credentials;
        match creds.version {
            SnmpVersion::V2c => {
                let community = creds
                    .community
                    .as_deref()
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| anyhow!("Community string required for SNMPv2c"))?;
                Ok(Auth::v2c(community))
            }
            SnmpVersion::V3 => {
                let username = creds
                    .username
                    .as_deref()
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| anyhow!("Username required for SNMPv3"))?;
                let auth_password = creds
                    .auth_password
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("Auth password required for SNMPv3"))?;
                let priv_password = creds
                    .priv_password
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("Priv password required for SNMPv3"))?;

                let auth_name = creds.auth_protocol.as_deref().unwrap_or("SHA256");
                let auth_protocol = match auth_name.to_uppercase().as_str() {
                    "SHA" | "SHA1" => AuthProtocol::Sha1,
                    "SHA256" => AuthProtocol::Sha256,
                    "SHA384" => AuthProtocol::Sha384,
                    "SHA512" => AuthProtocol::Sha512,
                    "MD5" => AuthProtocol::Md5,
                    _ => return Err(anyhow!("Unsupported auth protocol: {}", auth_name)),
                };
                let priv_name = creds.priv_protocol.as_deref().unwrap_or("AES128");
                let priv_protocol = match priv_name.to_uppercase().as_str() {
                    "AES" | "AES128" => PrivProtocol::Aes128,
                    "AES192" => PrivProtocol::Aes192Blumenthal,
                    "AES256" => PrivProtocol::Aes256Blumenthal,
                    "DES" => PrivProtocol::Des,
                    "3DES" | "DES3" => PrivProtocol::Des3,
                    _ => return Err(anyhow!("Unsupported priv protocol: {}", priv_name)),
                };

                let usm = UsmConfig::new(username.to_string())
                    .auth_priv(auth_protocol, auth_password, priv_protocol, priv_password)
                    .map_err(|e| anyhow!("Failed to create USM config: {}", e))?;
                Ok(Auth::from(usm))
            }
        }
    }

    async fn build_client(&self, target: &SnmpTarget) -> Result<Client> {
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
        Ok(client)
    }

    /// System info plus interfaces in one session, bounded by [`POLL_DEADLINE`].
    pub async fn poll(&self, target: &SnmpTarget) -> Result<SnmpPoll> {
        let _permit = self.semaphore.acquire().await.map_err(|e| anyhow!(e))?;
        tokio::time::timeout(POLL_DEADLINE, async {
            let client = self.build_client(target).await?;
            let system = self.read_system(&client).await?;
            let (interfaces, interfaces_truncated) = self.read_interfaces(&client).await?;
            Ok(SnmpPoll {
                system,
                interfaces,
                interfaces_truncated,
            })
        })
        .await
        .map_err(|_| anyhow!("SNMP poll exceeded {}s", POLL_DEADLINE.as_secs()))?
    }

    pub async fn poll_device(&self, target: &SnmpTarget) -> Result<DeviceSystemInfo> {
        let _permit = self.semaphore.acquire().await.map_err(|e| anyhow!(e))?;
        tokio::time::timeout(POLL_DEADLINE, async {
            let client = self.build_client(target).await?;
            self.read_system(&client).await
        })
        .await
        .map_err(|_| anyhow!("SNMP poll exceeded {}s", POLL_DEADLINE.as_secs()))?
    }

    pub async fn poll_interfaces(&self, target: &SnmpTarget) -> Result<Vec<InterfaceMetrics>> {
        Ok(self.poll(target).await?.interfaces)
    }

    async fn get_value(&self, client: &Client, oid: Oid) -> Result<Option<Value>> {
        let response = client
            .get(&oid)
            .await
            .map_err(|e| anyhow!("SNMP get failed: {}", e))?;
        Ok(response
            .varbinds
            .first()
            .map(|b| b.value.clone())
            .filter(|v| !is_missing(v)))
    }

    async fn read_system(&self, client: &Client) -> Result<DeviceSystemInfo> {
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

    /// Walks one table column; returns `ifIndex -> value` (at most `limit` rows) and whether the
    /// walk was cut short.
    async fn walk_column(
        &self,
        client: &Client,
        base: Oid,
        limit: usize,
    ) -> Result<(BTreeMap<u32, Value>, bool)> {
        let options = WalkOptions {
            result_limit: None,
            ..client.walk_options()
        };
        let mut stream = client
            .walk_with(base.clone(), options)
            .map_err(|e| anyhow!("SNMP walk failed: {}", e))?;
        let mut rows = BTreeMap::new();
        let mut truncated = false;
        while let Some(item) = stream.next().await {
            let vb = item.map_err(|e| anyhow!("SNMP walk failed: {}", e))?;
            if !vb.oid.starts_with(&base) || vb.oid.len() != base.len() + 1 || is_missing(&vb.value)
            {
                continue;
            }
            let Some(index) = vb.oid.arcs().last().copied() else {
                continue;
            };
            if rows.len() >= limit {
                truncated = true;
                break;
            }
            rows.insert(index, vb.value);
        }
        Ok((rows, truncated))
    }

    async fn read_interfaces(&self, client: &Client) -> Result<(Vec<InterfaceMetrics>, bool)> {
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
                    if_name: columns
                        .get("name")
                        .and_then(|c| c.get(&idx))
                        .map(value_text)
                        .unwrap_or_default(),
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
                }
            })
            .collect();
        Ok((interfaces, truncated))
    }
}

/// Rate calculator for counter deltas.
pub struct RateCalculator {
    previous_values: HashMap<String, (u64, DateTime<Utc>)>,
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

    /// Per-second rate of a 64-bit counter.
    pub fn calculate_rate(
        &mut self,
        key: String,
        current_value: u64,
        timestamp: DateTime<Utc>,
    ) -> Option<f64> {
        self.calculate_rate_bits(key, current_value, timestamp, 64)
    }

    /// Per-second rate of a counter that wraps at 2^`bits` (32 or 64). `None` for the first
    /// sample of a key or when no time elapsed.
    pub fn calculate_rate_bits(
        &mut self,
        key: String,
        current_value: u64,
        timestamp: DateTime<Utc>,
        bits: u8,
    ) -> Option<f64> {
        let previous = self.previous_values.insert(key, (current_value, timestamp));
        let (prev_value, prev_time) = previous?;
        let elapsed = (timestamp - prev_time).num_milliseconds() as f64 / 1000.0;
        if elapsed <= 0.0 {
            return None;
        }
        let delta = if current_value >= prev_value {
            current_value - prev_value
        } else if bits >= 64 {
            (u64::MAX - prev_value) + current_value + 1
        } else {
            ((1u64 << bits) - prev_value) + current_value
        };
        Some(delta as f64 / elapsed)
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
        assert_eq!(r.calculate_rate("k".into(), 1000, t0), None);
        let rate = r
            .calculate_rate("k".into(), 3000, t0 + Duration::seconds(10))
            .unwrap();
        assert!((rate - 200.0).abs() < 1e-9);
    }

    #[test]
    fn rate_handles_32_and_64_bit_wrap() {
        let mut r = RateCalculator::new();
        let t0 = Utc::now();
        r.calculate_rate_bits("a".into(), u32::MAX as u64 - 99, t0, 32);
        let rate = r
            .calculate_rate_bits("a".into(), 100, t0 + Duration::seconds(1), 32)
            .unwrap();
        assert_eq!(rate, 200.0);

        r.calculate_rate_bits("b".into(), u64::MAX - 49, t0, 64);
        let rate = r
            .calculate_rate_bits("b".into(), 50, t0 + Duration::seconds(1), 64)
            .unwrap();
        assert_eq!(rate, 100.0);
    }

    #[test]
    fn credentials_debug_and_json_hide_secrets() {
        let creds = SnmpCredentials {
            version: SnmpVersion::V3,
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
    fn text_is_sanitised_and_bounded() {
        assert_eq!(clean_text("a\u{0}b\nc"), "abc");
        assert_eq!(clean_text(&"x".repeat(2000)).len(), MAX_TEXT_LEN);
    }
}
