//! On-demand packet captures (Objective 6), off by default.
//!
//! An administrator asks for one through the API, or whoever can run the binary through
//! `netwatch capture`. tcpdump does the capturing, as `ping` does the pinging: netwatch starts
//! it without a shell and with arguments made of parsed values, reads the packets from its
//! standard output, stops at a time and a size, and cuts each packet after its transport
//! header unless the payload is allowed (`capture.allow_payload`) and asked for.
//!
//! The files can be read by the user of the process alone and are deleted after
//! `capture.retention_hours`. The row of a capture (who, when, what, why) stays longer.

use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use once_cell::sync::Lazy;
use prometheus::IntCounterVec;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const NOT_ON_WINDOWS: &str = "packets are captured with tcpdump, which Windows does not have";
/// Longest capture, whatever the configuration says.
pub const MAX_SECONDS: u64 = 600;
/// Largest file, whatever the configuration says.
pub const MAX_BYTES: u64 = 1 << 30;
const MIN_BYTES: u64 = 1024;
/// Default of `capture.max_bytes` and of `netwatch capture --max-bytes`.
pub const DEFAULT_MAX_BYTES: u64 = 10 << 20;
/// Time for tcpdump to open the interface.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// Enough for the headers of any packet; what is left of the content is cut here.
const HEADERS_SNAPLEN: u32 = 256;
/// Largest packet tcpdump writes.
const MAX_SNAPLEN: u32 = 262_144;
/// Length of the file header and of the header of each packet in a pcap file.
const FILE_HEADER: usize = 24;
const PACKET_HEADER: usize = 16;
/// `deleted_by` of the files that expire.
const BY_RETENTION: &str = "retention";

static CAPTURES_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_captures_total",
        "Packet captures asked for through the API, by outcome",
        &["result"]
    )
    .expect("failed to create counter")
});

/// Exports every series from the start.
pub fn init_metrics() {
    for result in ["completed", "failed"] {
        CAPTURES_TOTAL.with_label_values(&[result]);
    }
}

fn default_directory() -> PathBuf {
    "captures".into()
}

fn default_max_duration() -> u64 {
    60
}

fn default_max_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}

fn default_retention_hours() -> u32 {
    24
}

fn default_max_files() -> u32 {
    20
}

fn default_tcpdump_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        "/usr/sbin/tcpdump".into()
    } else {
        "/usr/bin/tcpdump".into()
    }
}

/// `capture` in the configuration file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Interfaces an administrator may capture on. Required when enabled
    #[serde(default)]
    pub interfaces: Vec<String>,
    /// Where the files are; created with access for this user only
    #[serde(default = "default_directory")]
    pub directory: PathBuf,
    /// Longest capture that can be asked for
    #[serde(default = "default_max_duration")]
    pub max_duration_seconds: u64,
    /// Largest file that can be asked for
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    /// Hours until a file is deleted
    #[serde(default = "default_retention_hours")]
    pub retention_hours: u32,
    /// Files kept at the same time; with more, new captures are refused
    #[serde(default = "default_max_files")]
    pub max_files: u32,
    /// Whether a capture may keep the content of the packets, not only their headers
    #[serde(default)]
    pub allow_payload: bool,
    #[serde(default = "default_tcpdump_path")]
    pub tcpdump_path: PathBuf,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interfaces: Vec::new(),
            directory: default_directory(),
            max_duration_seconds: default_max_duration(),
            max_bytes: default_max_bytes(),
            retention_hours: default_retention_hours(),
            max_files: default_max_files(),
            allow_payload: false,
            tcpdump_path: default_tcpdump_path(),
        }
    }
}

impl CaptureConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(name) = self.interfaces.iter().find(|i| !valid_interface(i)) {
            return Err(format!("capture.interfaces: invalid name {name:?}"));
        }
        if self.enabled && self.interfaces.is_empty() {
            return Err("capture.interfaces must list the interfaces to capture on".into());
        }
        if !(1..=MAX_SECONDS).contains(&self.max_duration_seconds) {
            return Err(format!(
                "capture.max_duration_seconds must be between 1 and {MAX_SECONDS}"
            ));
        }
        if !(MIN_BYTES..=MAX_BYTES).contains(&self.max_bytes) {
            return Err(format!(
                "capture.max_bytes must be between {MIN_BYTES} and {MAX_BYTES}"
            ));
        }
        if !(1..=720).contains(&self.retention_hours) {
            return Err("capture.retention_hours must be between 1 and 720".into());
        }
        if !(1..=1000).contains(&self.max_files) {
            return Err("capture.max_files must be between 1 and 1000".into());
        }
        if self.directory.as_os_str().is_empty() {
            return Err("capture.directory must not be empty".into());
        }
        if cfg!(windows) {
            // The path of the others is not absolute there
            return match self.enabled {
                true => Err(format!("capture.enabled: {NOT_ON_WINDOWS}")),
                false => Ok(()),
            };
        }
        if !self.tcpdump_path.is_absolute() {
            return Err("capture.tcpdump_path must be an absolute path".into());
        }
        Ok(())
    }
}

/// Names Linux gives to interfaces. One that starts with `-` would be an option of tcpdump.
fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmp6,
    Arp,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmp6 => "icmp6",
            Self::Arp => "arp",
        }
    }
}

impl std::str::FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        [Self::Tcp, Self::Udp, Self::Icmp, Self::Icmp6, Self::Arp]
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| "must be tcp, udp, icmp, icmp6 or arp".into())
    }
}

/// Which packets. There is no free text: whoever asks never writes a tcpdump expression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub host: Option<IpAddr>,
    pub port: Option<u16>,
    pub protocol: Option<Protocol>,
}

impl Filter {
    /// The arguments for tcpdump, made of fixed words and parsed values.
    fn expression(&self) -> Vec<String> {
        let mut terms = Vec::new();
        if let Some(protocol) = self.protocol {
            terms.push(vec![protocol.as_str().to_string()]);
        }
        if let Some(host) = self.host {
            terms.push(vec!["host".into(), host.to_string()]);
        }
        if let Some(port) = self.port {
            terms.push(vec!["port".into(), port.to_string()]);
        }
        terms.join(&"and".to_string())
    }
}

/// What to capture and for how long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRequest {
    pub interface: String,
    pub filter: Filter,
    pub seconds: u64,
    pub max_bytes: u64,
    /// Whole packets instead of only their headers
    pub payload: bool,
}

impl CaptureRequest {
    fn validate(&self) -> Result<(), String> {
        if cfg!(windows) {
            return Err(NOT_ON_WINDOWS.into());
        }
        if !valid_interface(&self.interface) {
            return Err(format!("invalid interface name {:?}", self.interface));
        }
        if !(1..=MAX_SECONDS).contains(&self.seconds) {
            return Err(format!("the duration must be 1 to {MAX_SECONDS} seconds"));
        }
        if !(MIN_BYTES..=MAX_BYTES).contains(&self.max_bytes) {
            return Err(format!("the size must be {MIN_BYTES} to {MAX_BYTES} bytes"));
        }
        let ports = !matches!(
            self.filter.protocol,
            Some(Protocol::Icmp | Protocol::Icmp6 | Protocol::Arp)
        );
        if self.filter.port.is_some() && !ports {
            return Err("only tcp and udp have ports".into());
        }
        Ok(())
    }
}

/// What ended a capture that went well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StoppedBy {
    Duration,
    Size,
    Request,
}

impl StoppedBy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Duration => "duration",
            Self::Size => "size",
            Self::Request => "request",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Captured {
    pub packets: u64,
    /// Size of the file
    pub bytes: u64,
    pub stopped_by: StoppedBy,
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("{0}")]
    Invalid(String),
    #[error("cannot run {0}: {1}")]
    Spawn(PathBuf, std::io::Error),
    /// It ended by itself, which it is never asked to do
    #[error("tcpdump: {0}")]
    Tcpdump(String),
    #[error("unexpected output of tcpdump: {0}")]
    Output(&'static str),
    #[error("cannot write the capture: {0}")]
    Write(std::io::Error),
    #[error("stopped before it started")]
    NotStarted,
}

/// The link types tcpdump finds in Linux and macOS, and where the network protocol is in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    Ethernet,
    /// `any` and interfaces without a link header of their own
    Cooked,
    Cooked2,
    /// The packet starts with the IP header (tunnels)
    Raw,
    /// It has four bytes before, the family of its addresses (loopback and tunnels of macOS)
    Family,
}

impl Link {
    fn of(link_type: u32) -> Option<Self> {
        Some(match link_type {
            1 => Self::Ethernet,
            113 => Self::Cooked,
            276 => Self::Cooked2,
            101 | 228 | 229 => Self::Raw,
            0 | 108 => Self::Family,
            _ => return None,
        })
    }
}

/// Length of the headers of a packet, up to the transport one. What is not known to be a
/// header counts as content.
fn headers_len(link: Link, packet: &[u8]) -> usize {
    header_end(link, packet).unwrap_or(0).min(packet.len())
}

/// `None` if the packet ends before its headers do, which leaves nothing to keep.
fn header_end(link: Link, packet: &[u8]) -> Option<usize> {
    let byte = |at: usize| packet.get(at).copied();
    let word = |at: usize| Some(u16::from_be_bytes([byte(at)?, byte(at + 1)?]));
    let (mut at, mut kind) = match link {
        Link::Ethernet => (14, word(12)?),
        Link::Cooked => (16, word(14)?),
        Link::Cooked2 => (20, word(0)?),
        Link::Raw | Link::Family => {
            let at = if link == Link::Family { 4 } else { 0 };
            match byte(at)? >> 4 {
                4 => (at, 0x0800),
                6 => (at, 0x86dd),
                _ => return Some(at),
            }
        }
    };
    // VLAN tags
    while matches!(kind, 0x8100 | 0x88a8) {
        kind = word(at + 2)?;
        at += 4;
    }
    let protocol = match kind {
        0x0800 => {
            let protocol = byte(at + 9)?;
            let fragment = word(at + 6)? & 0x1fff;
            at += usize::from(byte(at)? & 0x0f).max(5) * 4;
            if fragment != 0 {
                return Some(at);
            }
            protocol
        }
        0x86dd => {
            let mut next = byte(at + 6)?;
            at += 40;
            loop {
                let size = match next {
                    // Hop-by-hop, routing, destination options
                    0 | 43 | 60 => (usize::from(byte(at + 1)?) + 1) * 8,
                    44 => 8,
                    _ => break,
                };
                let fragment = if next == 44 { word(at + 2)? >> 3 } else { 0 };
                next = byte(at)?;
                at += size;
                if fragment != 0 {
                    return Some(at);
                }
            }
            next
        }
        // ARP says who has an address; it carries nothing else
        0x0806 => return Some(at + 28),
        _ => return Some(at),
    };
    Some(match protocol {
        6 => at + usize::from(byte(at + 12)? >> 4).max(5) * 4,
        17 => at + 8,
        // Neighbour discovery is the ARP of IPv6
        58 if (133..=137).contains(&byte(at)?) => packet.len(),
        1 | 58 => at + 8,
        132 => at + 12,
        _ => at,
    })
}

/// The packets of a pcap stream, which tcpdump writes in the byte order of the machine.
struct PcapReader<R> {
    input: R,
    big_endian: bool,
    link_type: u32,
}

impl<R: AsyncRead + Unpin> PcapReader<R> {
    /// Reads the header of the file; `None` if the stream ends before.
    async fn open(mut input: R) -> Result<Option<([u8; FILE_HEADER], Self)>, CaptureError> {
        let mut header = [0; FILE_HEADER];
        if input.read_exact(&mut header).await.is_err() {
            return Ok(None);
        }
        let big_endian = match header[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => false,
            [0xa1, 0xb2, 0xc3, 0xd4] => true,
            _ => return Err(CaptureError::Output("not a pcap stream")),
        };
        let mut reader = Self {
            input,
            big_endian,
            link_type: 0,
        };
        // The upper bits are flags
        reader.link_type = reader.number(&header, 20) & 0x03ff_ffff;
        Ok(Some((header, reader)))
    }

    fn number(&self, header: &[u8], at: usize) -> u32 {
        let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
        match self.big_endian {
            true => u32::from_be_bytes(bytes),
            false => u32::from_le_bytes(bytes),
        }
    }

    /// The next packet into `data`, and its header; `None` at the end of the stream.
    async fn next(
        &mut self,
        data: &mut Vec<u8>,
    ) -> Result<Option<[u8; PACKET_HEADER]>, CaptureError> {
        let mut header = [0; PACKET_HEADER];
        if self.input.read_exact(&mut header).await.is_err() {
            return Ok(None);
        }
        let len = self.number(&header, 8);
        if len > MAX_SNAPLEN {
            return Err(CaptureError::Output("a packet is too large"));
        }
        data.resize(len as usize, 0);
        if self.input.read_exact(data).await.is_err() {
            return Ok(None);
        }
        Ok(Some(header))
    }

    /// Writes in the header of a packet that only `len` bytes of it follow.
    fn set_len(&self, header: &mut [u8; PACKET_HEADER], len: usize) {
        // At most MAX_SNAPLEN: it only gets shorter
        let len = len as u32;
        header[8..12].copy_from_slice(&match self.big_endian {
            true => len.to_be_bytes(),
            false => len.to_le_bytes(),
        });
    }
}

/// Runs tcpdump until the time or the size of the request is reached, or `stop` is cancelled,
/// and writes to `file` what it captures.
pub async fn capture(
    tcpdump: &Path,
    request: &CaptureRequest,
    file: std::fs::File,
    stop: &CancellationToken,
) -> Result<Captured, CaptureError> {
    request.validate().map_err(CaptureError::Invalid)?;
    let snaplen = match request.payload {
        true => MAX_SNAPLEN,
        false => HEADERS_SNAPLEN,
    };
    let mut child = tokio::process::Command::new(tcpdump)
        // Not promiscuous, no name lookups, every packet as soon as it arrives
        .args(["-p", "-n", "-U", "-w", "-", "-s"])
        .arg(snaplen.to_string())
        .args(["-i", &request.interface])
        .args(request.filter.expression())
        // It needs nothing of the environment, where the secrets of netwatch are
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| CaptureError::Spawn(tcpdump.to_path_buf(), e))?;
    let (Some(output), Some(messages)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(CaptureError::Output("nothing to read from"));
    };
    let captured = copy_packets(output, request, file, stop).await;
    // Every packet is written when it arrives: there is nothing to wait for
    let _ = child.start_kill();
    let (mut messages, mut text) = (messages.take(4096), Vec::new());
    let read = messages.read_to_end(&mut text);
    let _ = tokio::time::timeout(Duration::from_secs(1), read).await;
    let _ = child.wait().await;
    captured?.ok_or_else(|| CaptureError::Tcpdump(explain(&String::from_utf8_lossy(&text))))
}

/// Why tcpdump ended, from what it printed.
fn explain(messages: &str) -> String {
    let lines: Vec<&str> = messages
        .lines()
        .map(|line| line.trim().trim_start_matches("tcpdump: "))
        .filter(|line| !line.is_empty() && !line.starts_with("listening on"))
        .collect();
    match lines.is_empty() {
        true => "it ended without saying why".into(),
        false => lines.join(" ").chars().take(300).collect(),
    }
}

/// `None` if tcpdump ends by itself.
async fn copy_packets(
    output: impl AsyncRead + Unpin,
    request: &CaptureRequest,
    file: std::fs::File,
    stop: &CancellationToken,
) -> Result<Option<Captured>, CaptureError> {
    let open = PcapReader::open(BufReader::with_capacity(1 << 16, output));
    let opened = tokio::select! {
        _ = stop.cancelled() => return Err(CaptureError::NotStarted),
        opened = tokio::time::timeout(START_TIMEOUT, open) => opened,
    };
    let opened = opened.map_err(|_| CaptureError::Tcpdump("it does not start".into()))??;
    let Some((header, mut packets)) = opened else {
        return Ok(None);
    };
    let headers_of = match request.payload {
        true => None,
        // Without knowing where the headers end, nothing can be kept
        false => Some(Link::of(packets.link_type).ok_or(CaptureError::Output(
            "unknown type of link: ask for the payload",
        ))?),
    };
    let mut file = BufWriter::new(tokio::fs::File::from_std(file));
    file.write_all(&header).await.map_err(CaptureError::Write)?;
    let (mut count, mut bytes) = (0, FILE_HEADER as u64);
    let end = tokio::time::sleep(Duration::from_secs(request.seconds));
    tokio::pin!(end);
    let mut data = Vec::new();
    let stopped_by = loop {
        let packet = tokio::select! {
            biased;
            _ = stop.cancelled() => break StoppedBy::Request,
            _ = &mut end => break StoppedBy::Duration,
            packet = packets.next(&mut data) => packet?,
        };
        let Some(mut header) = packet else {
            return Ok(None);
        };
        if let Some(link) = headers_of {
            data.truncate(headers_len(link, &data));
            packets.set_len(&mut header, data.len());
        }
        let size = (PACKET_HEADER + data.len()) as u64;
        if bytes + size > request.max_bytes {
            break StoppedBy::Size;
        }
        file.write_all(&header).await.map_err(CaptureError::Write)?;
        file.write_all(&data).await.map_err(CaptureError::Write)?;
        count += 1;
        bytes += size;
    };
    file.flush().await.map_err(CaptureError::Write)?;
    let file = file.into_inner();
    file.sync_all().await.map_err(CaptureError::Write)?;
    Ok(Some(Captured {
        packets: count,
        bytes,
        stopped_by,
    }))
}

/// Creates a file only its owner can read; one that exists is never overwritten.
pub fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// The folder of the captures, which only its owner can open: whoever runs netwatch.
pub fn private_directory(directory: &Path) -> Result<()> {
    if !directory.exists() {
        let cannot = || format!("cannot create capture.directory {directory:?}");
        // The one it is in is not private: it may be that of the database
        if let Some(parent) = directory.parent() {
            std::fs::create_dir_all(parent).with_context(cannot)?;
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(directory).with_context(cannot)?;
    }
    let cannot = || format!("cannot read capture.directory {directory:?}");
    let known = std::fs::metadata(directory).with_context(cannot)?;
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&known.permissions()) & 0o077 != 0 {
        bail!("capture.directory {directory:?} must be private (chmod 700)");
    }
    if !known.is_dir() {
        bail!("capture.directory {directory:?} is not a directory");
    }
    std::fs::read_dir(directory).with_context(cannot)?;
    Ok(())
}

/// A capture as the API shows it. The path of its file is not part of it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CaptureRecord {
    pub id: String,
    /// `running`, `completed`, `failed` or `deleted` (the file is gone)
    pub state: String,
    pub interface: String,
    /// As tcpdump gets it; empty: every packet
    pub filter: String,
    pub payload: bool,
    pub duration_seconds: i64,
    pub max_bytes: i64,
    pub reason: String,
    pub requested_by: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    /// `duration`, `size`, `request` or `shutdown`
    pub stopped_by: Option<String>,
    pub packets: i64,
    pub bytes: i64,
    pub error: Option<String>,
    /// When the file is deleted
    pub expires_at: Option<String>,
    pub deleted_at: Option<String>,
    /// A user, or `retention`
    pub deleted_by: Option<String>,
}

fn ts(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Captures, newest first, and how many there are.
pub async fn list(
    pool: &SqlitePool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<CaptureRecord>, i64), sqlx::Error> {
    let total = sqlx::query_scalar("SELECT COUNT(*) FROM captures")
        .fetch_one(pool)
        .await?;
    let items =
        sqlx::query_as("SELECT * FROM captures ORDER BY started_at DESC, id LIMIT ? OFFSET ?")
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?;
    Ok((items, total))
}

pub async fn find(pool: &SqlitePool, id: &str) -> Result<Option<CaptureRecord>, sqlx::Error> {
    sqlx::query_as("SELECT * FROM captures WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

async fn mark_deleted(
    pool: &SqlitePool,
    id: &str,
    by: &str,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE captures SET state = 'deleted', deleted_at = ?, deleted_by = ? WHERE id = ?",
    )
    .bind(ts(now))
    .bind(by)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Deletes a file, if it is still there.
fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Deletes the files whose time has come, also if captures have been turned off since. One that
/// cannot be deleted does not keep the others; it is tried again the next time.
pub async fn expire(config: &CaptureConfig, pool: &SqlitePool, now: DateTime<Utc>) -> Result<()> {
    let due: Vec<String> =
        sqlx::query_scalar("SELECT id FROM captures WHERE state = 'completed' AND expires_at <= ?")
            .bind(ts(now))
            .fetch_all(pool)
            .await?;
    for id in due {
        match remove(&config.directory.join(format!("{id}.pcap"))) {
            Ok(()) => mark_deleted(pool, &id, BY_RETENTION, now).await?,
            Err(e) => tracing::error!("Cannot delete the capture {id}: {e}"),
        }
    }
    // Files no row will delete, by their own date: after restoring an older database, or if
    // the process died before it wrote that the file was ready. While captures are off, the
    // directory may not be ours
    if !config.enabled {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(&config.directory) else {
        return Ok(());
    };
    let oldest = now - chrono::Duration::hours(i64::from(config.retention_hours));
    for entry in entries.flatten() {
        let Some(id) = capture_id(&entry.path()) else {
            continue;
        };
        let modified = entry.metadata().and_then(|m| m.modified());
        if !modified.is_ok_and(|at| DateTime::<Utc>::from(at) <= oldest) {
            continue;
        }
        let row = find(pool, &id).await?;
        if !row.is_some_and(|r| r.state == "completed" || r.state == "running") {
            if let Err(e) = remove(&entry.path()) {
                tracing::error!("Cannot delete the capture {id}: {e}");
            }
        }
    }
    Ok(())
}

/// The id in the name of a file of ours (`<uuid>.pcap`, or `.part` while it is written).
fn capture_id(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let id = name.trim_end_matches(".part").strip_suffix(".pcap")?;
    Uuid::parse_str(id).ok().map(|_| id.to_string())
}

/// Deletes the rows of captures without a file older than `days`.
pub async fn prune(pool: &SqlitePool, now: DateTime<Utc>, days: u32) -> Result<u64, sqlx::Error> {
    let before = now - chrono::Duration::days(i64::from(days));
    let deleted =
        sqlx::query("DELETE FROM captures WHERE state IN ('failed', 'deleted') AND started_at < ?")
            .bind(ts(before))
            .execute(pool)
            .await?;
    Ok(deleted.rows_affected())
}

/// Why a capture is not started, stopped, read or deleted.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotAllowed(String),
    #[error("there is no such capture")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
}

impl From<sqlx::Error> for Refusal {
    fn from(e: sqlx::Error) -> Self {
        Self::Failed(e.into())
    }
}

struct Running {
    id: String,
    stop: CancellationToken,
    /// Cancelled when its row and its file are ready
    done: CancellationToken,
}

struct Shared {
    config: CaptureConfig,
    pool: SqlitePool,
    bus: Arc<EventBus>,
    running: Mutex<Option<Running>>,
    shutdown: CancellationToken,
}

/// The captures of the API: one at a time.
#[derive(Clone)]
pub struct Captures(Arc<Shared>);

impl Captures {
    /// Prepares the directory and tidies up what a previous run left half done.
    pub async fn open(
        config: &CaptureConfig,
        pool: SqlitePool,
        bus: Arc<EventBus>,
    ) -> Result<Self> {
        config.validate().map_err(|e| anyhow!(e))?;
        let directory = &config.directory;
        private_directory(directory)?;
        for entry in std::fs::read_dir(directory)?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "part") && capture_id(&path).is_some() {
                remove(&path)?;
            }
        }
        sqlx::query(
            "UPDATE captures SET state = 'failed', ended_at = ?, \
             error = 'netwatch stopped during the capture' WHERE state = 'running'",
        )
        .bind(ts(Utc::now()))
        .execute(&pool)
        .await?;
        if !config.tcpdump_path.exists() {
            tracing::warn!(
                "capture.tcpdump_path: {:?} does not exist; captures will fail",
                config.tcpdump_path
            );
        }
        Ok(Self(Arc::new(Shared {
            config: config.clone(),
            pool,
            bus,
            running: Mutex::new(None),
            shutdown: CancellationToken::new(),
        })))
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.0.config
    }

    /// Starts a capture and returns its row; it goes on in the background.
    pub async fn start(
        &self,
        request: CaptureRequest,
        reason: &str,
        user: &str,
    ) -> Result<CaptureRecord, Refusal> {
        let config = &self.0.config;
        request.validate().map_err(Refusal::Invalid)?;
        if request.seconds > config.max_duration_seconds {
            let max = config.max_duration_seconds;
            return Err(Refusal::Invalid(format!(
                "duration_seconds must be at most {max} (capture.max_duration_seconds)"
            )));
        }
        if request.max_bytes > config.max_bytes {
            let max = config.max_bytes;
            return Err(Refusal::Invalid(format!(
                "max_bytes must be at most {max} (capture.max_bytes)"
            )));
        }
        let reason = reason.trim();
        if reason.is_empty() || reason.chars().count() > 200 {
            return Err(Refusal::Invalid("reason must be 1-200 characters".into()));
        }
        if !config.interfaces.contains(&request.interface) {
            return Err(Refusal::NotAllowed(format!(
                "{} is not in capture.interfaces",
                request.interface
            )));
        }
        if request.payload && !config.allow_payload {
            return Err(Refusal::NotAllowed(
                "only headers can be captured (capture.allow_payload)".into(),
            ));
        }

        let mut running = self.0.running.lock().await;
        if let Some(running) = &*running {
            let id = &running.id;
            return Err(Refusal::Conflict(format!("capture {id} is still running")));
        }
        let files: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM captures WHERE state = 'completed'")
                .fetch_one(&self.0.pool)
                .await?;
        if files >= i64::from(config.max_files) {
            return Err(Refusal::Conflict(format!(
                "there are already {files} captures (capture.max_files): delete one"
            )));
        }
        let id = Uuid::new_v4().to_string();
        let part = config.directory.join(format!("{id}.pcap.part"));
        let file = create_private(&part)
            .with_context(|| format!("cannot create a file in {:?}", config.directory))?;
        sqlx::query(
            "INSERT INTO captures (id, state, interface, filter, payload, duration_seconds, \
             max_bytes, reason, requested_by, started_at) \
             VALUES (?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&request.interface)
        .bind(request.filter.expression().join(" "))
        .bind(request.payload)
        .bind(int(request.seconds))
        .bind(int(request.max_bytes))
        .bind(reason)
        .bind(user)
        .bind(ts(Utc::now()))
        .execute(&self.0.pool)
        .await?;
        let record = find(&self.0.pool, &id).await?.ok_or(Refusal::NotFound)?;

        tracing::warn!(
            user,
            capture = %id,
            interface = %request.interface,
            payload = request.payload,
            "Packet capture started"
        );
        self.announce(&record).await;
        let stop = self.0.shutdown.child_token();
        let done = CancellationToken::new();
        *running = Some(Running {
            id: id.clone(),
            stop: stop.clone(),
            done: done.clone(),
        });
        let captures = self.clone();
        tokio::spawn(async move {
            let result = capture(&captures.0.config.tcpdump_path, &request, file, &stop).await;
            if let Err(e) = captures.finish(&id, &part, result).await {
                tracing::error!("Failed to finish the capture {id}: {e:#}");
            }
            *captures.0.running.lock().await = None;
            done.cancel();
        });
        Ok(record)
    }

    /// Everybody who reads the events sees that there is a capture, by whom and where; what it
    /// looks for is for administrators.
    async fn announce(&self, record: &CaptureRecord) {
        let event = Event::new(
            EventType::PacketCapture,
            record.interface.clone(),
            EntityType::Interface,
            Severity::Info,
            "capture".to_string(),
            EventEvidence {
                raw: Some(serde_json::json!({
                    "capture_id": record.id,
                    "requested_by": record.requested_by,
                    "duration_seconds": record.duration_seconds,
                    "payload": record.payload,
                })),
                ..EventEvidence::default()
            },
        );
        if let Err(e) = self.0.bus.emit(event).await {
            tracing::debug!("No subscriber for the capture event: {e}");
        }
    }

    async fn finish(
        &self,
        id: &str,
        part: &Path,
        result: Result<Captured, CaptureError>,
    ) -> Result<()> {
        let now = Utc::now();
        let result = result.map_err(anyhow::Error::from).and_then(|captured| {
            std::fs::rename(part, part.with_extension(""))?;
            Ok(captured)
        });
        let outcome = match &result {
            Ok(captured) => {
                let stopped_by = match captured.stopped_by {
                    StoppedBy::Request if self.0.shutdown.is_cancelled() => "shutdown",
                    by => by.as_str(),
                };
                let hours = i64::from(self.0.config.retention_hours);
                sqlx::query(
                    "UPDATE captures SET state = 'completed', ended_at = ?, stopped_by = ?, \
                     packets = ?, bytes = ?, expires_at = ? WHERE id = ?",
                )
                .bind(ts(now))
                .bind(stopped_by)
                .bind(int(captured.packets))
                .bind(int(captured.bytes))
                .bind(ts(now + chrono::Duration::hours(hours)))
                .bind(id)
                .execute(&self.0.pool)
                .await?;
                "completed"
            }
            Err(e) => {
                tracing::error!("Capture {id} failed: {e:#}");
                remove(part)?;
                sqlx::query(
                    "UPDATE captures SET state = 'failed', ended_at = ?, error = ? WHERE id = ?",
                )
                .bind(ts(now))
                .bind(format!("{e:#}"))
                .bind(id)
                .execute(&self.0.pool)
                .await?;
                "failed"
            }
        };
        CAPTURES_TOTAL.with_label_values(&[outcome]).inc();
        Ok(())
    }

    /// Ends a capture before its time and keeps what it has.
    pub async fn stop(&self, id: &str) -> Result<CaptureRecord, Refusal> {
        let done = match &*self.0.running.lock().await {
            Some(running) if running.id == id => {
                running.stop.cancel();
                running.done.clone()
            }
            _ => {
                let record = find(&self.0.pool, id).await?.ok_or(Refusal::NotFound)?;
                let state = record.state;
                return Err(Refusal::Conflict(format!("the capture is {state}")));
            }
        };
        done.cancelled().await;
        find(&self.0.pool, id).await?.ok_or(Refusal::NotFound)
    }

    /// Ends the running capture, if there is one, and waits for its file.
    pub async fn shutdown(&self) {
        self.0.shutdown.cancel();
        let done = self.0.running.lock().await.as_ref().map(|r| r.done.clone());
        if let Some(done) = done {
            done.cancelled().await;
        }
    }

    /// The row of a capture that has a file, and where it is.
    async fn completed(&self, id: &str) -> Result<(CaptureRecord, PathBuf), Refusal> {
        let record = find(&self.0.pool, id).await?.ok_or(Refusal::NotFound)?;
        if record.state != "completed" {
            let state = record.state;
            return Err(Refusal::Conflict(format!("the capture is {state}")));
        }
        // The id is one of ours: it came from the database
        let path = self.0.config.directory.join(format!("{id}.pcap"));
        Ok((record, path))
    }

    pub async fn read(&self, id: &str) -> Result<(CaptureRecord, tokio::fs::File), Refusal> {
        let (record, path) = self.completed(id).await?;
        let file = tokio::fs::File::open(&path)
            .await
            .with_context(|| format!("cannot open the capture {id}"))?;
        Ok((record, file))
    }

    pub async fn delete(&self, id: &str, user: &str) -> Result<CaptureRecord, Refusal> {
        let (_, path) = self.completed(id).await?;
        remove(&path).with_context(|| format!("cannot delete the capture {id}"))?;
        mark_deleted(&self.0.pool, id, user, Utc::now()).await?;
        find(&self.0.pool, id).await?.ok_or(Refusal::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"user=alice&password=secret";

    fn ethernet(kind: u16, rest: &[&[u8]]) -> Vec<u8> {
        let mut packet = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
        packet.extend(kind.to_be_bytes());
        packet.extend(rest.concat());
        packet
    }

    /// `options`: words of 4 bytes after the fixed header
    fn ipv4(protocol: u8, options: u8, fragment: u16) -> Vec<u8> {
        let mut header = vec![0; 20 + 4 * usize::from(options)];
        header[0] = 0x45 + options;
        header[6..8].copy_from_slice(&fragment.to_be_bytes());
        header[9] = protocol;
        header
    }

    fn ipv6(next: u8) -> Vec<u8> {
        let mut header = vec![0; 40];
        header[0] = 0x60;
        header[6] = next;
        header
    }

    fn tcp(options: u8) -> Vec<u8> {
        let mut header = vec![0; 20 + 4 * usize::from(options)];
        header[12] = (5 + options) << 4;
        header
    }

    #[test]
    fn only_headers_are_kept() {
        let kept = |link, packet: &[u8]| {
            let len = headers_len(link, packet);
            assert!(!packet[..len].windows(4).any(|w| w == &SECRET[..4]));
            len
        };
        let udp = [0; 8];
        for (what, expected, packet) in [
            (
                "tcp",
                54,
                ethernet(0x0800, &[&ipv4(6, 0, 0), &tcp(0), SECRET]),
            ),
            (
                "options",
                78,
                ethernet(0x0800, &[&ipv4(6, 3, 0), &tcp(3), SECRET]),
            ),
            (
                "udp",
                42,
                ethernet(0x0800, &[&ipv4(17, 0, 0), &udp, SECRET]),
            ),
            (
                "icmp",
                42,
                ethernet(0x0800, &[&ipv4(1, 0, 0), &udp, SECRET]),
            ),
            (
                "first fragment",
                42,
                ethernet(0x0800, &[&ipv4(17, 0, 0x2000), &udp, SECRET]),
            ),
            // The rest of a fragmented datagram is all content
            (
                "fragment",
                34,
                ethernet(0x0800, &[&ipv4(17, 0, 0x2001), SECRET]),
            ),
            ("gre", 34, ethernet(0x0800, &[&ipv4(47, 0, 0), SECRET])),
            ("tcp6", 74, ethernet(0x86dd, &[&ipv6(6), &tcp(0), SECRET])),
            (
                "extension headers",
                78,
                ethernet(
                    0x86dd,
                    &[
                        &ipv6(0),
                        &[44, 0, 0, 0, 0, 0, 0, 0],
                        &[17, 0, 0, 0, 0, 0, 0, 0],
                        &udp,
                        SECRET,
                    ],
                ),
            ),
            (
                "fragment6",
                62,
                ethernet(0x86dd, &[&ipv6(44), &[17, 0, 0, 8, 0, 0, 0, 0], SECRET]),
            ),
            (
                "ping6",
                62,
                ethernet(0x86dd, &[&ipv6(58), &[128, 0, 0, 0, 0, 0, 0, 0], SECRET]),
            ),
            (
                "vlan",
                46,
                ethernet(0x8100, &[&[0, 10, 8, 0], &ipv4(17, 0, 0), &udp, SECRET]),
            ),
            ("unknown", 14, ethernet(0x88cc, &[SECRET])),
        ] {
            assert_eq!(kept(Link::Ethernet, &packet), expected, "{what}");
        }
        let arp = ethernet(0x0806, &[&[7; 28], SECRET]);
        assert_eq!(kept(Link::Ethernet, &arp), 42);
        let discovery = ethernet(0x86dd, &[&ipv6(58), &[135; 24]]);
        assert_eq!(headers_len(Link::Ethernet, &discovery), discovery.len());

        let mut cooked = vec![0; 16];
        cooked[14..].copy_from_slice(&[8, 0]);
        let cooked = [&cooked, &ipv4(6, 0, 0), &tcp(0), SECRET].concat();
        assert_eq!(kept(Link::Cooked, &cooked), 56);
        let mut cooked2 = vec![0; 20];
        cooked2[..2].copy_from_slice(&[0x86, 0xdd]);
        let cooked2 = [&cooked2, &ipv6(17), &udp[..], SECRET].concat();
        assert_eq!(kept(Link::Cooked2, &cooked2), 68);
        let raw = [&ipv4(6, 0, 0), &tcp(0), SECRET].concat();
        assert_eq!(kept(Link::Raw, &raw), 40);
        assert_eq!(kept(Link::Raw, SECRET), 0);
        let family = [&[2, 0, 0, 0], &raw[..]].concat();
        assert_eq!(kept(Link::of(0).unwrap(), &family), 44);
        assert_eq!(kept(Link::Family, &[&[30, 0, 0, 0], SECRET].concat()), 4);
    }

    /// Whatever arrives from the network, and cut anywhere.
    #[test]
    fn forged_packets_never_panic_nor_grow() {
        let packets = [
            ethernet(0x0800, &[&ipv4(6, 10, 0), &tcp(10), SECRET]),
            ethernet(0x86dd, &[&ipv6(0), &[0, 255, 0, 0, 0, 0, 0, 0], SECRET]),
            ethernet(
                0x8100,
                &[&[0, 1, 0x81, 0], &[0, 2, 0x88, 0xa8], &[0, 3, 8, 0]],
            ),
        ];
        use Link::*;
        for link in [Ethernet, Cooked, Cooked2, Raw, Family] {
            for packet in &packets {
                for len in 0..=packet.len() {
                    assert!(headers_len(link, &packet[..len]) <= len);
                }
                for at in 0..packet.len() {
                    let mut forged = packet.clone();
                    forged[at] = 0xff;
                    assert!(headers_len(link, &forged) <= forged.len());
                }
            }
        }
    }

    #[test]
    fn the_filter_is_made_of_parsed_values() {
        let filter = Filter {
            host: Some("2001:db8::1".parse().unwrap()),
            port: Some(53),
            protocol: Some(Protocol::Udp),
        };
        let words = ["udp", "and", "host", "2001:db8::1", "and", "port", "53"];
        assert_eq!(filter.expression(), words);
        assert!(Filter::default().expression().is_empty());
        assert_eq!("icmp6".parse(), Ok(Protocol::Icmp6));
        assert!("tcp or udp".parse::<Protocol>().is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_refuses_instead_of_failing_later() {
        CaptureConfig::default().validate().unwrap();
        let config = CaptureConfig {
            enabled: true,
            interfaces: vec!["eth0".into()],
            ..CaptureConfig::default()
        };
        assert!(config.validate().unwrap_err().contains(NOT_ON_WINDOWS));
    }

    #[cfg(unix)]
    #[test]
    fn requests_and_configuration_are_validated() {
        let good = CaptureRequest {
            interface: "eth0.10".into(),
            filter: Filter::default(),
            seconds: 600,
            max_bytes: DEFAULT_MAX_BYTES,
            payload: false,
        };
        good.validate().unwrap();
        let bad = |change: fn(&mut CaptureRequest)| {
            let mut request = good.clone();
            change(&mut request);
            assert!(request.validate().is_err(), "{request:?}");
        };
        bad(|r| r.interface = "-w/etc/passwd".into());
        bad(|r| r.interface = "eth0 or 1".into());
        bad(|r| r.interface.clear());
        bad(|r| r.seconds = 0);
        bad(|r| r.seconds = 601);
        bad(|r| r.max_bytes = 100);
        bad(|r| r.max_bytes = u64::MAX);
        bad(|r| {
            r.filter = Filter {
                port: Some(53),
                protocol: Some(Protocol::Arp),
                ..Filter::default()
            }
        });

        let good = CaptureConfig {
            enabled: true,
            interfaces: vec!["eth0".into(), "any".into()],
            ..CaptureConfig::default()
        };
        good.validate().unwrap();
        CaptureConfig::default().validate().unwrap();
        let bad = |change: fn(&mut CaptureConfig)| {
            let mut config = good.clone();
            change(&mut config);
            assert!(config.validate().is_err(), "{config:?}");
        };
        bad(|c| c.interfaces.clear());
        bad(|c| c.interfaces.push("--help".into()));
        bad(|c| c.max_duration_seconds = 0);
        bad(|c| c.max_duration_seconds = 601);
        bad(|c| c.max_bytes = 0);
        bad(|c| c.retention_hours = 0);
        bad(|c| c.max_files = 0);
        bad(|c| c.directory = PathBuf::new());
        bad(|c| c.tcpdump_path = "tcpdump".into());
    }

    #[test]
    fn errors_say_what_tcpdump_said() {
        let denied = "tcpdump: eth0: You don't have permission to capture on that device\n\
                      (socket: Operation not permitted)\n";
        let expected = "eth0: You don't have permission to capture on that device \
                        (socket: Operation not permitted)";
        assert_eq!(explain(denied), expected);
        let gone = "tcpdump: listening on tun0, link-type RAW\ntcpdump: pcap_loop: gone\n";
        assert_eq!(explain(gone), "pcap_loop: gone");
        assert_eq!(explain(""), "it ended without saying why");
        assert_eq!(explain(&"x".repeat(5000)).len(), 300);
    }

    #[test]
    fn only_our_files_are_recognised() {
        let id = "0b8ff9a4-6f3c-4d8e-9f0e-3f3a0c1d2e3f";
        let of = |name: &str| capture_id(&Path::new("/x").join(name));
        assert_eq!(of(&format!("{id}.pcap")).as_deref(), Some(id));
        assert_eq!(of(&format!("{id}.pcap.part")).as_deref(), Some(id));
        for other in ["evidence.pcap", "notes.txt", id, ".pcap"] {
            assert_eq!(of(other), None, "{other}");
        }
    }
}
