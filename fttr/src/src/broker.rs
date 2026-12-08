//! Process-owned MQTT 3.1.1 broker. rumqttd has no public shutdown handle:
//! after threads start, any startup/supervision failure must terminate the process.
//!
//! Security boundary: rumqttd binds ONLY to loopback listeners. Any non-loopback
//! LAN listener is fronted by `lan_guard`, an explicit IPv4-bound MQTT 3.1.1
//! filtering proxy that enforces FTTR bridge-port peer admission (ARP + FDB) and
//! strict sub-ONU topic/MAC isolation so arbitrary LAN hosts cannot publish
//! commands to sub-ONUs or eavesdrop on telemetry/command responses.
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rumqttc::{AsyncClient, Event, Packet, QoS, SubscribeReasonCode};
use rumqttd::protocol::v4::{FixedHeader, PacketType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};
use tokio::sync::Semaphore;

const MAX_REMAINING_BYTES: usize = crate::mqtt_limits::MAX_PACKET_BYTES - 5;
const MAX_LAN_CONNECTIONS: usize = 64;
const MAX_CONTROL_PACKET_BYTES: usize = 64 * 1024;
const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const LAN_FRAME_IO_TIMEOUT: Duration = Duration::from_secs(10);
const LAN_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const LAN_MIN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const LAN_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

pub struct EmbeddedBroker {
    handle: Option<JoinHandle<Result<(), String>>>,
    guard_handles: Vec<tokio::task::JoinHandle<Result<(), String>>>,
    addresses: Vec<SocketAddr>,
}

impl Drop for EmbeddedBroker {
    fn drop(&mut self) {
        for guard in self.guard_handles.drain(..) {
            guard.abort();
        }
    }
}

/// Production addresses are fixed to loopback and the current LAN IPv4.
pub fn lan_addresses(lan: &str) -> Result<Vec<SocketAddr>, String> {
    let ip: Ipv4Addr = lan
        .parse()
        .map_err(|_| "MQTT requires a LAN IPv4 address")?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return Err("MQTT requires a non-loopback unicast LAN IPv4 address".into());
    }
    Ok(vec![
        SocketAddr::from((Ipv4Addr::LOCALHOST, 1883)),
        SocketAddr::from((ip, 1883)),
    ])
}

fn configuration(addresses: &[SocketAddr]) -> rumqttd::Config {
    rumqttd::Config {
        router: rumqttd::RouterConfig {
            max_connections: 64,
            max_outgoing_packet_count: 16,
            max_segment_size: 4_194_304,
            max_segment_count: 2,
            // Probes only need a few recent messages, not hours of history.
            custom_segment: Some(HashMap::from([(
                "/fttr/health/#".into(),
                rumqttd::SegmentConfig {
                    max_segment_size: 1024,
                    max_segment_count: 2,
                },
            )])),
            ..Default::default()
        },
        v4: Some(
            addresses
                .iter()
                .enumerate()
                .map(|(i, addr)| {
                    let name = format!("fttr-mqtt-{i}");
                    (
                        name.clone(),
                        rumqttd::ServerSettings {
                            name,
                            listen: *addr,
                            tls: None,
                            next_connection_delay_ms: 1,
                            connections: rumqttd::ConnectionSettings {
                                connection_timeout_ms: 5000,
                                // Pinned v4::check compares REMAINING length, not frame length.
                                max_payload_size: MAX_REMAINING_BYTES,
                                max_inflight_count: 16,
                                auth: None,
                                external_auth: None,
                                dynamic_filters: false,
                            },
                        },
                    )
                })
                .collect::<HashMap<_, _>>(),
        ),
        // v5, WS, TLS, bridge, console, metrics and Prometheus are absent.
        ..Default::default()
    }
}

fn fatal(error: &str) -> ! {
    eprintln!("[-] Owned MQTT broker failed: {error}");
    std::process::exit(1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PeerAdmission {
    LocalProbe,
    SubOnu { bound_mac: String },
    Denied(&'static str),
}

fn parse_arp_macs(arp_table: &str, peer_ip: Ipv4Addr) -> Vec<String> {
    let mut macs = Vec::new();
    for line in arp_table.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(ip), Some(_hw_type), Some(flags), Some(hw_addr)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if ip.parse::<Ipv4Addr>().ok() != Some(peer_ip) {
            continue;
        }
        let Ok(flags_val) = u32::from_str_radix(flags.trim_start_matches("0x"), 16) else {
            continue;
        };
        // ATF_COM (0x2): completed ARP neighbor entry.
        if (flags_val & 0x2) == 0 {
            continue;
        }
        let Some(mac) = crate::mqtt_identity::normalize_target(hw_addr) else {
            continue;
        };
        let first_octet = u8::from_str_radix(&mac[..2], 16).unwrap_or(1);
        if mac == "000000000000" || (first_octet & 1) != 0 {
            continue;
        }
        if !macs.contains(&mac) {
            macs.push(mac);
        }
    }
    macs
}

fn lookup_arp_macs(peer_ip: Ipv4Addr) -> Vec<String> {
    std::fs::read_to_string("/proc/net/arp")
        .map(|table| parse_arp_macs(&table, peer_ip))
        .unwrap_or_default()
}

fn admit_lan_peer_in_registry(
    peer_ip: Ipv4Addr,
    listen_ip: Ipv4Addr,
    arp_lookup: impl FnOnce(Ipv4Addr) -> Vec<String>,
    registry: &crate::mqtt_identity::Registry,
) -> PeerAdmission {
    if peer_ip == listen_ip || peer_ip.is_loopback() {
        return PeerAdmission::LocalProbe;
    }
    if !registry.topology_active() {
        return PeerAdmission::Denied("FTTR topology not active yet");
    }
    let arp_macs = arp_lookup(peer_ip);
    let fttr_macs: Vec<String> = arp_macs
        .into_iter()
        .filter(|mac| registry.is_known_fttr_mac(mac))
        .collect();
    match fttr_macs.as_slice() {
        [only] => PeerAdmission::SubOnu {
            bound_mac: only.clone(),
        },
        [] => PeerAdmission::Denied("peer MAC is not on an active FTTR ONU bridge port"),
        _ => PeerAdmission::Denied("ambiguous ARP/FDB MAC binding for peer IP"),
    }
}

fn admit_lan_peer_with(
    peer_ip: Ipv4Addr,
    listen_ip: Ipv4Addr,
    arp_lookup: impl FnOnce(Ipv4Addr) -> Vec<String>,
) -> PeerAdmission {
    if peer_ip == listen_ip || peer_ip.is_loopback() {
        return PeerAdmission::LocalProbe;
    }
    let Ok(registry) = crate::mqtt_identity::shared().lock() else {
        return PeerAdmission::Denied("MQTT identity registry unavailable");
    };
    admit_lan_peer_in_registry(peer_ip, listen_ip, arp_lookup, &registry)
}

fn extract_exact_mac(segment: &str) -> Option<String> {
    if segment.is_empty() || segment.contains(['/', '\\', '+', '#', '\0']) || segment.contains("..")
    {
        return None;
    }
    crate::mqtt_identity::normalize_target(segment)
}

fn lan_publish_allowed(topic: &str, admission: &PeerAdmission, health_topic: &str) -> bool {
    if topic.is_empty() || topic.contains(['+', '#', '\0']) || topic.contains("..") {
        return false;
    }
    match admission {
        PeerAdmission::Denied(_) => false,
        PeerAdmission::LocalProbe => topic == health_topic,
        PeerAdmission::SubOnu { bound_mac } => {
            if let Some(rest) = topic.strip_prefix("/fttr/maindev/data/") {
                let Some(mac) = crate::mqtt_identity::normalize_target(rest) else {
                    return false;
                };
                return bound_mac.as_str() == mac;
            }
            if let Some(rest) = topic
                .strip_prefix("/fttr/subdev/exec/")
                .or_else(|| topic.strip_prefix("/fttr/subdev/cmd/"))
            {
                let Some(mac_part) = rest.strip_suffix("/resp") else {
                    return false;
                };
                let Some(mac) = extract_exact_mac(mac_part) else {
                    return false;
                };
                return bound_mac.as_str() == mac;
            }
            false
        }
    }
}

fn lan_subscribe_allowed(filter: &str, admission: &PeerAdmission) -> bool {
    if filter.is_empty() || filter.contains(['+', '#', '\0']) || filter.contains("..") {
        return false;
    }
    match admission {
        PeerAdmission::Denied(_) | PeerAdmission::LocalProbe => false,
        PeerAdmission::SubOnu { bound_mac } => {
            if filter == "/fttr/subdev/cmd/all" {
                return true;
            }
            if let Some(mac_part) = filter
                .strip_prefix("/fttr/subdev/exec/")
                .or_else(|| filter.strip_prefix("/fttr/subdev/cmd/"))
            {
                let Some(mac) = extract_exact_mac(mac_part) else {
                    return false;
                };
                return bound_mac.as_str() == mac;
            }
            false
        }
    }
}

fn read_mqtt_str<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a str, &'static str> {
    if input.len().saturating_sub(*pos) < 2 {
        return Err("truncated MQTT string length");
    }
    let len = u16::from_be_bytes([input[*pos], input[*pos + 1]]) as usize;
    *pos += 2;
    if input.len().saturating_sub(*pos) < len {
        return Err("truncated MQTT string bytes");
    }
    let text = std::str::from_utf8(&input[*pos..*pos + len]).map_err(|_| "invalid UTF-8")?;
    *pos += len;
    Ok(text)
}

fn lan_idle_timeout_for_keep_alive(keep_alive_secs: u16) -> Duration {
    if keep_alive_secs == 0 {
        return LAN_DEFAULT_IDLE_TIMEOUT;
    }
    // MQTT 3.1.1 §3.1.2.10 specifies 1.5x Keep Alive, clamped to avoid DoS pinning.
    let secs = (u64::from(keep_alive_secs).saturating_mul(3) / 2).clamp(
        LAN_MIN_IDLE_TIMEOUT.as_secs(),
        LAN_MAX_IDLE_TIMEOUT.as_secs(),
    );
    Duration::from_secs(secs)
}

fn validate_connect_packet(
    body: &[u8],
    admission: &PeerAdmission,
    health_topic: &str,
) -> Result<u16, &'static str> {
    let mut pos = 0;
    let _proto = read_mqtt_str(body, &mut pos)?;
    if body.len().saturating_sub(pos) < 4 {
        return Err("truncated CONNECT variable header");
    }
    let _level = body[pos];
    let flags = body[pos + 1];
    let keep_alive = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
    pos += 4; // level + flags + keep_alive(2)
    let _client_id = read_mqtt_str(body, &mut pos)?;
    if (flags & 0x04) != 0 {
        let will_topic = read_mqtt_str(body, &mut pos)?;
        if !lan_publish_allowed(will_topic, admission, health_topic) {
            return Err("disallowed LAN MQTT Last Will topic");
        }
    }
    Ok(keep_alive)
}

fn validate_subscribe_packet(body: &[u8], admission: &PeerAdmission) -> Result<(), &'static str> {
    if body.len() < 2 {
        return Err("truncated SUBSCRIBE packet identifier");
    }
    let mut pos = 2;
    let mut count = 0usize;
    while pos < body.len() {
        let filter = read_mqtt_str(body, &mut pos)?;
        if pos >= body.len() {
            return Err("truncated SUBSCRIBE QoS byte");
        }
        let qos = body[pos];
        if qos > 2 {
            return Err("invalid SUBSCRIBE QoS");
        }
        pos += 1;
        if !lan_subscribe_allowed(filter, admission) {
            return Err("disallowed LAN MQTT subscription topic");
        }
        count += 1;
    }
    if count == 0 {
        return Err("empty SUBSCRIBE payload");
    }
    Ok(())
}

async fn read_into_buf(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    buf: &mut Vec<u8>,
    needed: usize,
    deadline: Option<tokio::time::Instant>,
) -> Result<bool, &'static str> {
    let mut tmp = [0u8; 4096];
    while buf.len() < needed {
        let read_fut = reader.read(&mut tmp);
        let n = match deadline {
            Some(at) => tokio::time::timeout_at(at, read_fut)
                .await
                .map_err(|_| "LAN MQTT read timeout")?
                .map_err(|_| "LAN MQTT read error")?,
            None => read_fut.await.map_err(|_| "LAN MQTT read error")?,
        };
        if n == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(true)
}

async fn read_fixed_header(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    buf: &mut Vec<u8>,
    first_byte_deadline: Option<tokio::time::Instant>,
    frame_timeout: Duration,
) -> Result<Option<FixedHeader>, &'static str> {
    if buf.is_empty() && !read_into_buf(reader, buf, 1, first_byte_deadline).await? {
        return Ok(None);
    }
    // Once the first byte of a packet arrives, bound the remaining header bytes tightly
    // so half-frame trickling cannot pin a connection slot past frame_timeout.
    let hdr_deadline = Some(match first_byte_deadline {
        Some(at) => at.min(tokio::time::Instant::now() + frame_timeout),
        None => tokio::time::Instant::now() + frame_timeout,
    });
    let byte1 = buf[0];
    let mut remaining_len = 0usize;
    let mut shift = 0usize;
    let mut len_len = 0usize;
    loop {
        len_len += 1;
        if !read_into_buf(reader, buf, 1 + len_len, hdr_deadline).await? {
            return Err("unexpected EOF in MQTT fixed header");
        }
        let byte = buf[len_len];
        remaining_len |= ((byte & 0x7f) as usize) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        if len_len == 4 {
            return Err("malformed MQTT remaining length");
        }
        shift += 7;
    }
    if remaining_len > MAX_REMAINING_BYTES {
        return Err("MQTT packet exceeds maximum remaining length");
    }
    Ok(Some(FixedHeader::new(byte1, len_len, remaining_len)))
}

async fn proxy_lan_connection(
    client: TokioTcpStream,
    backend_addr: SocketAddr,
    admission: PeerAdmission,
    peer_addr: SocketAddr,
    health_topic: String,
) {
    proxy_lan_connection_with_timeouts(
        client,
        backend_addr,
        admission,
        peer_addr,
        health_topic,
        LAN_CONNECT_TIMEOUT,
        LAN_FRAME_IO_TIMEOUT,
    )
    .await;
}

async fn proxy_lan_connection_with_timeouts(
    client: TokioTcpStream,
    backend_addr: SocketAddr,
    admission: PeerAdmission,
    peer_addr: SocketAddr,
    health_topic: String,
    connect_timeout: Duration,
    frame_timeout: Duration,
) {
    let _ = client.set_nodelay(true);
    let Ok(upstream) = TokioTcpStream::connect(backend_addr).await else {
        return;
    };
    let _ = upstream.set_nodelay(true);
    let (mut client_rx, mut client_tx) = client.into_split();
    let (mut upstream_rx, mut upstream_tx) = upstream.into_split();

    let server_to_client = async move {
        let _ = tokio::io::copy(&mut upstream_rx, &mut client_tx).await;
        let _ = client_tx.shutdown().await;
    };

    let client_to_server = async move {
        let mut buf = Vec::with_capacity(4096);
        let mut connected = false;
        let connect_deadline = tokio::time::Instant::now() + connect_timeout;
        let mut idle_timeout = LAN_DEFAULT_IDLE_TIMEOUT;
        let mut stream_chunk = [0u8; 8192];

        loop {
            let first_byte_deadline = if connected {
                Some(tokio::time::Instant::now() + idle_timeout)
            } else {
                Some(connect_deadline)
            };
            let header = match read_fixed_header(
                &mut client_rx,
                &mut buf,
                first_byte_deadline,
                frame_timeout,
            )
            .await
            {
                Ok(Some(header)) => header,
                Ok(None) => break,
                Err(reason) => {
                    eprintln!("[!] LAN MQTT guard closed {peer_addr}: {reason}");
                    break;
                }
            };
            let Ok(packet_type) = header.packet_type() else {
                eprintln!("[!] LAN MQTT guard closed {peer_addr}: invalid packet type");
                break;
            };
            if !connected && packet_type != PacketType::Connect {
                eprintln!("[!] LAN MQTT guard closed {peer_addr}: expected CONNECT first");
                break;
            }
            if connected && packet_type == PacketType::Connect {
                eprintln!("[!] LAN MQTT guard closed {peer_addr}: duplicate CONNECT");
                break;
            }

            let frame_deadline = if connected {
                Some(tokio::time::Instant::now() + frame_timeout)
            } else {
                Some(connect_deadline)
            };
            let frame_len = header.frame_length();
            match packet_type {
                PacketType::Connect => {
                    if header.remaining_len > MAX_CONTROL_PACKET_BYTES {
                        eprintln!("[!] LAN MQTT guard closed {peer_addr}: oversized CONNECT");
                        break;
                    }
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, frame_len, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    let body = &buf[header.fixed_header_len..frame_len];
                    let keep_alive = match validate_connect_packet(body, &admission, &health_topic)
                    {
                        Ok(ka) => ka,
                        Err(reason) => {
                            eprintln!("[!] LAN MQTT guard blocked {peer_addr}: {reason}");
                            break;
                        }
                    };
                    if upstream_tx.write_all(&buf[..frame_len]).await.is_err() {
                        break;
                    }
                    buf.drain(..frame_len);
                    connected = true;
                    idle_timeout = lan_idle_timeout_for_keep_alive(keep_alive);
                }
                PacketType::Publish => {
                    let qos = (header.byte1 >> 1) & 0x03;
                    if qos == 3 || header.remaining_len < 2 {
                        eprintln!("[!] LAN MQTT guard closed {peer_addr}: malformed PUBLISH");
                        break;
                    }
                    let topic_len_end = header.fixed_header_len + 2;
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, topic_len_end, frame_deadline)
                            .await,
                        Ok(true)
                    ) {
                        break;
                    }
                    let topic_len = u16::from_be_bytes([
                        buf[header.fixed_header_len],
                        buf[header.fixed_header_len + 1],
                    ]) as usize;
                    let min_remaining = 2 + topic_len + if qos > 0 { 2 } else { 0 };
                    if header.remaining_len < min_remaining {
                        eprintln!("[!] LAN MQTT guard closed {peer_addr}: truncated PUBLISH topic");
                        break;
                    }
                    let topic_end = topic_len_end + topic_len;
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, topic_end, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    let Ok(topic) = std::str::from_utf8(&buf[topic_len_end..topic_end]) else {
                        eprintln!("[!] LAN MQTT guard closed {peer_addr}: non-UTF-8 PUBLISH topic");
                        break;
                    };
                    if !lan_publish_allowed(topic, &admission, &health_topic) {
                        eprintln!(
                            "[!] LAN MQTT guard blocked {peer_addr}: disallowed PUBLISH to '{topic}'"
                        );
                        break;
                    }
                    let in_buf = buf.len().min(frame_len);
                    if upstream_tx.write_all(&buf[..in_buf]).await.is_err() {
                        break;
                    }
                    buf.drain(..in_buf);
                    let mut left = frame_len - in_buf;
                    let mut io_failed = false;
                    while left > 0 {
                        let want = left.min(stream_chunk.len());
                        match tokio::time::timeout(
                            frame_timeout,
                            client_rx.read(&mut stream_chunk[..want]),
                        )
                        .await
                        {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                                io_failed = true;
                                break;
                            }
                            Ok(Ok(n)) => {
                                if upstream_tx.write_all(&stream_chunk[..n]).await.is_err() {
                                    io_failed = true;
                                    break;
                                }
                                left -= n;
                            }
                        }
                    }
                    if io_failed {
                        break;
                    }
                }
                PacketType::Subscribe => {
                    if header.byte1 != 0x82
                        || header.remaining_len < 2
                        || header.remaining_len > MAX_CONTROL_PACKET_BYTES
                    {
                        eprintln!("[!] LAN MQTT guard closed {peer_addr}: invalid SUBSCRIBE");
                        break;
                    }
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, frame_len, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    let body = &buf[header.fixed_header_len..frame_len];
                    if let Err(reason) = validate_subscribe_packet(body, &admission) {
                        eprintln!("[!] LAN MQTT guard blocked {peer_addr}: {reason}");
                        break;
                    }
                    if upstream_tx.write_all(&buf[..frame_len]).await.is_err() {
                        break;
                    }
                    buf.drain(..frame_len);
                }
                PacketType::Unsubscribe => {
                    if header.byte1 != 0xA2
                        || header.remaining_len < 2
                        || header.remaining_len > MAX_CONTROL_PACKET_BYTES
                    {
                        break;
                    }
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, frame_len, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    if upstream_tx.write_all(&buf[..frame_len]).await.is_err() {
                        break;
                    }
                    buf.drain(..frame_len);
                }
                PacketType::PubAck
                | PacketType::PubRec
                | PacketType::PubRel
                | PacketType::PubComp => {
                    if header.remaining_len != 2 {
                        break;
                    }
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, frame_len, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    if upstream_tx.write_all(&buf[..frame_len]).await.is_err() {
                        break;
                    }
                    buf.drain(..frame_len);
                }
                PacketType::PingReq | PacketType::Disconnect => {
                    if header.remaining_len != 0 {
                        break;
                    }
                    if !matches!(
                        read_into_buf(&mut client_rx, &mut buf, frame_len, frame_deadline).await,
                        Ok(true)
                    ) {
                        break;
                    }
                    if upstream_tx.write_all(&buf[..frame_len]).await.is_err() {
                        break;
                    }
                    buf.drain(..frame_len);
                    if packet_type == PacketType::Disconnect {
                        break;
                    }
                }
                _ => {
                    eprintln!("[!] LAN MQTT guard closed {peer_addr}: unexpected client packet {packet_type:?}");
                    break;
                }
            }
        }
        let _ = upstream_tx.shutdown().await;
    };

    tokio::select! {
        _ = client_to_server => {}
        _ = server_to_client => {}
    }
}

fn spawn_lan_guard(
    listener: TcpListener,
    listen_addr: SocketAddr,
    backend_addr: SocketAddr,
) -> Result<tokio::task::JoinHandle<Result<(), String>>, String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("LAN MQTT guard nonblocking setup for {listen_addr}: {e}"))?;
    let listener = TokioTcpListener::from_std(listener)
        .map_err(|e| format!("LAN MQTT guard listener for {listen_addr}: {e}"))?;
    let listen_ip = match listen_addr {
        SocketAddr::V4(v4) => *v4.ip(),
        SocketAddr::V6(_) => return Err("LAN MQTT guard requires IPv4 listener".into()),
    };
    let health_topic = format!("/fttr/health/{}", std::process::id());
    let permits = Arc::new(Semaphore::new(MAX_LAN_CONNECTIONS));
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    return Err(format!(
                        "LAN MQTT guard accept failed on {listen_addr}: {error}"
                    ));
                }
            };
            let peer_ip = match peer_addr {
                SocketAddr::V4(v4) => *v4.ip(),
                SocketAddr::V6(_) => continue,
            };
            let admission = admit_lan_peer_with(peer_ip, listen_ip, lookup_arp_macs);
            if let PeerAdmission::Denied(reason) = admission {
                eprintln!("[!] LAN MQTT guard rejected {peer_addr}: {reason}");
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                eprintln!("[!] LAN MQTT guard rejected {peer_addr}: connection limit reached");
                continue;
            };
            let health_topic = health_topic.clone();
            tokio::spawn(async move {
                let _permit = permit;
                proxy_lan_connection(stream, backend_addr, admission, peer_addr, health_topic)
                    .await;
            });
        }
    }))
}

impl EmbeddedBroker {
    #[cfg(test)]
    pub(crate) fn inject_finished_thread(&mut self) {
        // Used only inside a reaped lifecycle child. Its real broker threads
        // remain process-owned and are reclaimed by the expected fatal exit.
        self.handle = Some(thread::spawn(|| {
            Err("injected runtime broker failure".into())
        }));
    }

    /// Fixture callers may choose isolated ports/loopback aliases. Production
    /// must pass only `lan_addresses`. No caller may treat a failure as fallback.
    pub async fn start(listen_addrs: &[SocketAddr]) -> Result<Self, String> {
        Self::start_with(listen_addrs, |config| {
            let mut broker = rumqttd::Broker::new(config);
            broker.start().map_err(|e| format!("rumqttd start: {e:?}"))
        })
        .await
    }

    async fn start_with(
        listen_addrs: &[SocketAddr],
        run: impl FnOnce(rumqttd::Config) -> Result<(), String> + Send + 'static,
    ) -> Result<Self, String> {
        let mut addresses = listen_addrs.to_vec();
        // Always order loopback listeners first so addresses[0] is loopback even
        // when the LAN IPv4 is in 10.0.0.0/8 (which numerically sorts before 127.0.0.1).
        addresses.sort_unstable_by_key(|a| (!a.ip().is_loopback(), *a));
        addresses.dedup();
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|a| !a.is_ipv4() || a.ip().is_unspecified() || a.port() == 0)
        {
            return Err("MQTT requires explicit IPv4 listeners and nonzero ports".into());
        }
        let (broker_addrs, lan_addrs): (Vec<SocketAddr>, Vec<SocketAddr>) = addresses
            .iter()
            .copied()
            .partition(|a| a.ip().is_loopback());
        if broker_addrs.is_empty() {
            return Err("MQTT requires a loopback listener alongside any LAN listener".into());
        }
        // Hold every preflight bind together, so a conflict starts no threads.
        let broker_reservations = broker_addrs
            .iter()
            .map(|a| {
                TcpListener::bind(a).map_err(|e| format!("MQTT listener {a} unavailable: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let lan_listeners = lan_addrs
            .iter()
            .map(|a| {
                TcpListener::bind(a)
                    .map(|l| (*a, l))
                    .map_err(|e| format!("MQTT listener {a} unavailable: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let config = configuration(&broker_addrs);
        drop(broker_reservations);
        let handle = thread::Builder::new()
            .name("fttr-rumqttd".into())
            .spawn(move || run(config))
            .map_err(|e| format!("spawn MQTT broker: {e}"))?;
        let backend_addr = broker_addrs[0];
        let mut guard_handles = Vec::with_capacity(lan_listeners.len());
        for (listen_addr, listener) in lan_listeners {
            guard_handles.push(spawn_lan_guard(listener, listen_addr, backend_addr)?);
        }
        let mut broker = Self {
            handle: Some(handle),
            guard_handles,
            addresses,
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            broker.check_thread().unwrap_or_else(|e| fatal(&e));
            let attempt = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_millis(500));
            if attempt.is_zero() {
                fatal("startup readiness deadline exceeded");
            }
            match tokio::time::timeout(attempt, cross_listener_probe(&broker.addresses)).await {
                Ok(Ok(())) => break,
                _ if tokio::time::Instant::now() >= deadline => {
                    fatal("startup cross-listener readiness deadline exceeded")
                }
                _ => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
        broker.check_thread().unwrap_or_else(|e| fatal(&e));
        Ok(broker)
    }

    fn check_thread(&mut self) -> Result<(), String> {
        if self.guard_handles.iter().any(|guard| guard.is_finished()) {
            return Err("LAN MQTT guard task unexpectedly terminated".into());
        }
        match self.handle.as_ref() {
            Some(handle) if !handle.is_finished() => return Ok(()),
            None => return Err("broker thread already terminated".into()),
            _ => (),
        }
        match self.handle.take().unwrap().join() {
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => Err("broker thread unexpectedly returned".into()),
            Err(_) => Err("broker thread panicked".into()),
        }
    }

    /// A fresh exchange checks all listeners share the router. Thread liveness
    /// alone misses an individual listener failure in pinned Broker::start.
    pub async fn check_health(&mut self) -> Result<(), String> {
        self.check_thread()?;
        tokio::time::timeout(
            Duration::from_secs(2),
            cross_listener_probe(&self.addresses),
        )
        .await
        .map_err(|_| "MQTT cross-listener health deadline exceeded".to_string())??;
        self.check_thread()
    }
}

fn probe_client(addr: SocketAddr, id: &str) -> (AsyncClient, rumqttc::EventLoop) {
    AsyncClient::new(crate::mqtt::session::options(addr, id), 1)
}

async fn cross_listener_probe(addresses: &[SocketAddr]) -> Result<(), String> {
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos()
    );
    // Health traffic never reaches gateway command/report topics.
    // Reuse the process topic: generating a new topic per check would grow
    // rumqttd's topic registry even after subscribers disconnect.
    let topic = format!("/fttr/health/{}", std::process::id());
    // Checks are serialized by the broker owner. Stable IDs also reuse the
    // disconnected-client metrics; freshness belongs in the payload only.
    let (subscriber, mut receiving) = probe_client(addresses[0], "fttr-health-r");
    match receiving.poll().await.map_err(|e| e.to_string())? {
        Event::Incoming(Packet::ConnAck(_)) => (),
        _ => return Err("health subscriber missing CONNACK".into()),
    }
    subscriber
        .try_subscribe(&topic, QoS::AtMostOnce)
        .map_err(|e| e.to_string())?;
    let mut subscription = None;
    loop {
        match receiving.poll().await.map_err(|e| e.to_string())? {
            Event::Outgoing(rumqttc::Outgoing::Subscribe(id)) => subscription = Some(id),
            Event::Incoming(Packet::SubAck(ack)) => {
                if subscription != Some(ack.pkid)
                    || ack.return_codes != [SubscribeReasonCode::Success(QoS::AtMostOnce)]
                {
                    return Err("health subscription rejected/mismatched".into());
                }
                break;
            }
            _ => (),
        }
    }
    for (i, addr) in addresses.iter().enumerate() {
        let (publisher, mut sending) = probe_client(*addr, &format!("fttr-health-w-{i}"));
        match sending.poll().await.map_err(|e| e.to_string())? {
            Event::Incoming(Packet::ConnAck(_)) => (),
            _ => return Err("health publisher missing CONNACK".into()),
        }
        let payload = format!("{i}:{nonce}");
        publisher
            .try_publish(&topic, QoS::AtMostOnce, false, payload.as_bytes())
            .map_err(|e| e.to_string())?;
        loop {
            if matches!(
                sending.poll().await.map_err(|e| e.to_string())?,
                Event::Outgoing(rumqttc::Outgoing::Publish(_))
            ) {
                break;
            }
        }
        loop {
            if let Event::Incoming(Packet::Publish(report)) =
                receiving.poll().await.map_err(|e| e.to_string())?
            {
                if !report.retain
                    && report.topic == topic
                    && report.payload.as_ref() == payload.as_bytes()
                {
                    break;
                }
                return Err("health nonce mismatch".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reaped child helper for broker thread failure injection"]
    fn broker_failure_child() {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let _ = crate::runtime::block_on(EmbeddedBroker::start_with(&[address], |_| {
            Err("injected broker thread failure".into())
        }));
        panic!("failed broker unexpectedly returned ready");
    }

    #[test]
    fn broker_lifecycle_start_thread_failure() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "broker::tests::broker_failure_child",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("injected broker thread failure"));
    }

    #[test]
    fn lan_mqtt_policy_allows_subonu_and_blocks_lan_command_injection_and_eavesdropping() {
        let health = "/fttr/health/1234";
        let bound = PeerAdmission::SubOnu {
            bound_mac: "1A2B3C4DA111".into(),
        };

        // Real HL202 sub-ONU operations for its own MAC are permitted.
        assert!(lan_publish_allowed(
            "/fttr/maindev/data/1a:2b:3c:4d:a1:11/fttr_data.tar.gz",
            &bound,
            health
        ));
        assert!(lan_publish_allowed(
            "/fttr/maindev/data/1A2B3C4DA111",
            &bound,
            health
        ));
        assert!(lan_publish_allowed(
            "/fttr/subdev/exec/1A2B3C4DA111/resp",
            &bound,
            health
        ));
        assert!(lan_subscribe_allowed(
            "/fttr/subdev/exec/1A2B3C4DA111",
            &bound
        ));
        assert!(lan_subscribe_allowed(
            "/fttr/subdev/cmd/1a:2b:3c:4d:a1:11",
            &bound
        ));
        assert!(lan_subscribe_allowed("/fttr/subdev/cmd/all", &bound));

        // Command injection from LAN is always blocked, even for own MAC.
        for forbidden_pub in [
            "/fttr/subdev/exec/1A2B3C4DA111",
            "/fttr/subdev/cmd/1A2B3C4DA111",
            "/fttr/subdev/cmd/all",
            "/fttr/subdev/exec/020000000099/resp",
            "/fttr/maindev/data/020000000099/fttr_data.tar.gz",
            "/fttr/maindev/data/../../bad",
            health,
            "arbitrary/topic",
        ] {
            assert!(
                !lan_publish_allowed(forbidden_pub, &bound, health),
                "unexpectedly allowed LAN publish to {forbidden_pub}"
            );
        }

        // Eavesdropping and cross-ONU subscriptions are always blocked.
        for forbidden_sub in [
            "#",
            "/fttr/#",
            "/fttr/maindev/data/#",
            "/fttr/subdev/exec/+/resp",
            "/fttr/subdev/exec/1A2B3C4DA111/resp",
            "/fttr/subdev/exec/020000000099",
            "/fttr/subdev/cmd/020000000099",
            "/fttr/health/#",
        ] {
            assert!(
                !lan_subscribe_allowed(forbidden_sub, &bound),
                "unexpectedly allowed LAN subscribe to {forbidden_sub}"
            );
        }

        // Local router health probe may publish only to its own health topic.
        assert!(lan_publish_allowed(
            health,
            &PeerAdmission::LocalProbe,
            health
        ));
        assert!(!lan_publish_allowed(
            "/fttr/subdev/exec/1A2B3C4DA111",
            &PeerAdmission::LocalProbe,
            health
        ));
    }

    #[test]
    fn arp_parser_ignores_incomplete_and_multicast_entries() {
        let arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        br-lan
192.168.1.51     0x1         0x2         01:00:5e:00:00:01     *        br-lan
192.168.1.52     0x1         0x2         1a:2b:3c:4d:a1:11     *        br-lan
";
        assert!(parse_arp_macs(arp, Ipv4Addr::new(192, 168, 1, 50)).is_empty());
        assert!(parse_arp_macs(arp, Ipv4Addr::new(192, 168, 1, 51)).is_empty());
        assert_eq!(
            parse_arp_macs(arp, Ipv4Addr::new(192, 168, 1, 52)),
            vec!["1A2B3C4DA111".to_string()]
        );
    }

    #[test]
    fn lan_guard_proxy_allows_subonu_roundtrip_and_blocks_injected_commands_and_lwt() {
        use rumqttc::{Connect, LastWill, Publish, Subscribe};

        let encode = |packet: Packet| -> Vec<u8> {
            let mut out = Vec::new();
            let mut buf = bytes::BytesMut::new();
            packet.write(&mut buf, usize::MAX).unwrap();
            out.extend_from_slice(&buf);
            out
        };

        crate::runtime::block_on(async {
            // Mock upstream broker that simply echoes every forwarded frame length
            // or replies with a minimal CONNACK so we can verify what passes the guard.
            let backend = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            let forwarded = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
            let forwarded_bg = forwarded.clone();
            let backend_task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = backend.accept().await {
                    let forwarded = forwarded_bg.clone();
                    tokio::spawn(async move {
                        let mut tmp = [0u8; 4096];
                        let mut sent_connack = false;
                        while let Ok(n) = sock.read(&mut tmp).await {
                            if n == 0 {
                                break;
                            }
                            forwarded.lock().unwrap().push(tmp[..n].to_vec());
                            if !sent_connack {
                                sent_connack = true;
                                let _ = sock.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
                            }
                        }
                    });
                }
            });

            let guard_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
            let guard_addr = guard_listener.local_addr().unwrap();
            let guard_task = tokio::spawn(async move {
                while let Ok((stream, peer)) = guard_listener.accept().await {
                    let admission = PeerAdmission::SubOnu {
                        bound_mac: "1A2B3C4DA111".into(),
                    };
                    tokio::spawn(proxy_lan_connection(
                        stream,
                        backend_addr,
                        admission,
                        peer,
                        "/fttr/health/999".into(),
                    ));
                }
            });

            // 1. Valid HL202 sub-ONU: CONNECT -> SUBSCRIBE exec/MAC -> PUBLISH telemetry + resp.
            let mut ok_client = TokioTcpStream::connect(guard_addr).await.unwrap();
            ok_client
                .write_all(&encode(Packet::Connect(Connect::new("hl202-ok"))))
                .await
                .unwrap();
            let mut ack = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(2), ok_client.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ack, [0x20, 0x02, 0x00, 0x00]);
            ok_client
                .write_all(&encode(Packet::Subscribe(Subscribe::new(
                    "/fttr/subdev/exec/1A2B3C4DA111",
                    QoS::AtMostOnce,
                ))))
                .await
                .unwrap();
            ok_client
                .write_all(&encode(Packet::Publish(Publish::new(
                    "/fttr/maindev/data/1A2B3C4DA111/fttr_data.tar.gz",
                    QoS::AtMostOnce,
                    b"telemetry".to_vec(),
                ))))
                .await
                .unwrap();
            ok_client
                .write_all(&encode(Packet::Publish(Publish::new(
                    "/fttr/subdev/exec/1A2B3C4DA111/resp",
                    QoS::AtMostOnce,
                    b"ok".to_vec(),
                ))))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(ok_client);
            let passed = forwarded.lock().unwrap().concat();
            assert!(passed.windows(9).any(|w| w == b"telemetry"));
            assert!(passed.windows(2).any(|w| w == b"ok"));

            // 2. Attacker attempts to inject a command via PUBLISH -> dropped, never forwarded.
            forwarded.lock().unwrap().clear();
            let mut evil_pub = TokioTcpStream::connect(guard_addr).await.unwrap();
            evil_pub
                .write_all(&encode(Packet::Connect(Connect::new("lan-attacker"))))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), evil_pub.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            evil_pub
                .write_all(&encode(Packet::Publish(Publish::new(
                    "/fttr/subdev/exec/1A2B3C4DA111",
                    QoS::AtMostOnce,
                    b"INJECTED_SHELL_CMD".to_vec(),
                ))))
                .await
                .unwrap();
            let mut eof = [0u8; 1];
            let closed = tokio::time::timeout(Duration::from_secs(2), evil_pub.read(&mut eof))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            tokio::time::sleep(Duration::from_millis(50)).await;
            let evil_bytes = forwarded.lock().unwrap().concat();
            assert!(!evil_bytes.windows(18).any(|w| w == b"INJECTED_SHELL_CMD"));

            // 3. Attacker attempts LWT command injection on CONNECT -> dropped before upstream.
            forwarded.lock().unwrap().clear();
            let mut evil_lwt = TokioTcpStream::connect(guard_addr).await.unwrap();
            let mut conn = Connect::new("lwt-attacker");
            conn.last_will = Some(LastWill::new(
                "/fttr/subdev/exec/1A2B3C4DA111",
                "LWT_CMD",
                QoS::AtMostOnce,
                false,
            ));
            evil_lwt
                .write_all(&encode(Packet::Connect(conn)))
                .await
                .unwrap();
            let closed = tokio::time::timeout(Duration::from_secs(2), evil_lwt.read(&mut eof))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(forwarded.lock().unwrap().is_empty());

            // 4. Attacker attempts to subscribe to telemetry wildcard -> dropped.
            forwarded.lock().unwrap().clear();
            let mut evil_sub = TokioTcpStream::connect(guard_addr).await.unwrap();
            evil_sub
                .write_all(&encode(Packet::Connect(Connect::new("sub-attacker"))))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), evil_sub.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            evil_sub
                .write_all(&encode(Packet::Subscribe(Subscribe::new(
                    "/fttr/maindev/data/#",
                    QoS::AtMostOnce,
                ))))
                .await
                .unwrap();
            let closed = tokio::time::timeout(Duration::from_secs(2), evil_sub.read(&mut eof))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            tokio::time::sleep(Duration::from_millis(50)).await;
            let sub_bytes = forwarded.lock().unwrap().concat();
            assert!(!sub_bytes.windows(20).any(|w| w == b"/fttr/maindev/data/#"));

            // 5. Oversized frame on LAN guard is closed immediately after fixed header.
            let mut oversize = TokioTcpStream::connect(guard_addr).await.unwrap();
            oversize
                .write_all(&encode(Packet::Connect(Connect::new("oversize-lan"))))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), oversize.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            let mut big_hdr = bytes::BytesMut::new();
            Packet::Publish(Publish::new(
                "/fttr/maindev/data/1A2B3C4DA111/fttr_data.tar.gz",
                QoS::AtMostOnce,
                vec![0; MAX_REMAINING_BYTES],
            ))
            .write(&mut big_hdr, usize::MAX)
            .unwrap();
            for byte in &big_hdr[..5] {
                oversize.write_all(&[*byte]).await.unwrap();
            }
            let closed = tokio::time::timeout(Duration::from_secs(2), oversize.read(&mut eof))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));

            guard_task.abort();
            backend_task.abort();
        });
    }

    #[test]
    fn lan_peer_admission_fails_closed_before_topology_and_enforces_fttr_fdb() {
        let listen = Ipv4Addr::new(192, 168, 1, 1);
        let mut reg = crate::mqtt_identity::Registry::new("lan-guard-test".into());
        assert_eq!(
            admit_lan_peer_in_registry(listen, listen, |_| vec![], &reg),
            PeerAdmission::LocalProbe
        );
        assert_eq!(
            admit_lan_peer_in_registry(Ipv4Addr::LOCALHOST, listen, |_| vec![], &reg),
            PeerAdmission::LocalProbe
        );
        // Before FTTR topology becomes active, remote LAN peers MUST fail closed.
        assert!(matches!(
            admit_lan_peer_in_registry(
                Ipv4Addr::new(192, 168, 1, 52),
                listen,
                |_| vec!["1A2B3C4DA111".into()],
                &reg
            ),
            PeerAdmission::Denied(_)
        ));
        assert!(matches!(
            admit_lan_peer_in_registry(Ipv4Addr::new(192, 168, 1, 52), listen, |_| vec![], &reg),
            PeerAdmission::Denied(_)
        ));

        reg.update_topology(
            std::collections::BTreeMap::from([(1, "H3CT12345678".into())]),
            Ok(std::collections::BTreeMap::from([(
                "1A2B3C4DA111".into(),
                "H3CT12345678".into(),
            )])),
            1000,
        );

        assert_eq!(
            admit_lan_peer_in_registry(
                Ipv4Addr::new(192, 168, 1, 52),
                listen,
                |_| vec!["1A2B3C4DA111".into()],
                &reg
            ),
            PeerAdmission::SubOnu {
                bound_mac: "1A2B3C4DA111".into()
            }
        );
        assert!(matches!(
            admit_lan_peer_in_registry(
                Ipv4Addr::new(192, 168, 1, 99),
                listen,
                |_| vec!["DEADBEEFCAFE".into()],
                &reg
            ),
            PeerAdmission::Denied(_)
        ));
        assert!(matches!(
            admit_lan_peer_in_registry(Ipv4Addr::new(192, 168, 1, 99), listen, |_| vec![], &reg),
            PeerAdmission::Denied(_)
        ));
    }

    #[test]
    fn lan_guard_closes_stalled_half_frame_after_connect() {
        use rumqttc::Connect;

        let mut conn_bytes = bytes::BytesMut::new();
        Packet::Connect(Connect::new("slowloris-client"))
            .write(&mut conn_bytes, usize::MAX)
            .unwrap();

        assert_eq!(lan_idle_timeout_for_keep_alive(0), LAN_DEFAULT_IDLE_TIMEOUT);
        assert_eq!(lan_idle_timeout_for_keep_alive(10), LAN_MIN_IDLE_TIMEOUT);
        assert_eq!(lan_idle_timeout_for_keep_alive(60), Duration::from_secs(90));
        assert_eq!(lan_idle_timeout_for_keep_alive(65535), LAN_MAX_IDLE_TIMEOUT);

        crate::runtime::block_on(async {
            let backend = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            let backend_task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = backend.accept().await {
                    tokio::spawn(async move {
                        let mut tmp = [0u8; 256];
                        if sock.read(&mut tmp).await.unwrap_or(0) > 0 {
                            let _ = sock.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    });
                }
            });

            let guard_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
            let guard_addr = guard_listener.local_addr().unwrap();
            let guard_task = tokio::spawn(async move {
                if let Ok((stream, peer)) = guard_listener.accept().await {
                    proxy_lan_connection_with_timeouts(
                        stream,
                        backend_addr,
                        PeerAdmission::SubOnu {
                            bound_mac: "1A2B3C4DA111".into(),
                        },
                        peer,
                        "/fttr/health/999".into(),
                        Duration::from_secs(2),
                        Duration::from_millis(120),
                    )
                    .await;
                }
            });

            let mut cli = TokioTcpStream::connect(guard_addr).await.unwrap();
            cli.write_all(&conn_bytes).await.unwrap();
            let mut ack = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ack, [0x20, 0x02, 0x00, 0x00]);

            // Send only 2 bytes of a PUBLISH packet claiming 20 bytes remaining, then stall.
            cli.write_all(&[0x30, 20]).await.unwrap();
            let mut eof = [0u8; 1];
            let closed = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut eof))
                .await
                .expect("stalled half-frame was not closed before timeout");
            assert!(matches!(closed, Ok(0) | Err(_)));

            guard_task.abort();
            backend_task.abort();
        });
    }
}
