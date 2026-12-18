//! Bounded, target-limited native Rust TLS 38445 diagnostic.
//! Port 38445 (discovery capability 0x1, HiLink certificate class) is the only
//! K155 SmartLink channel verified in diagnostics. This binary deliberately fixes
//! its discovery declaration to 0x1 and never advertises 0x2/0x4, which could
//! make a peer prefer 38444/38443 where no listener exists.
//! Enforces CA chain, usage, and handshake signatures via `rustls` while
//! permitting expired certs per policy, and checks optical-port identity binding.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux is required");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use openwrt_fttr::devices::hwtc::k155::smartlink::{
        crc32,
        framing::{Address, Frame, FrameReader},
        hg_discovery_response, parse_discovery_frame, parse_mac,
        session::{
            execute_wlan_write_transaction, get_all_wlan_basic_cfg_request,
            get_device_info_request, get_wlan_configuration_request,
            get_wlc_index_for_cover_request, is_wifi_action_response, parse_action_status_response,
            parse_address_notify, parse_all_wlan_basic_cfg_response, parse_device_info_response,
            parse_wlan_configuration_response, parse_wlc_index_for_cover_response,
            rollback_transaction_request, start_transaction_request, AddressSession, Event,
            SmartLinkRpc, WlanConfigurationSummary, WlanWritePlan,
        },
        tls::{build_server_config, open_raw_discovery_socket, poll_inbound_discovery_frame},
        DiscoveryPeer, DISCOVERY_REQUEST,
    };
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        RootCertStore, ServerConnection, Stream,
    };
    use std::{
        fs,
        io::{self, Read, Write},
        net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
        sync::Arc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    use zeroize::Zeroizing;

    /// Only the 38445/HiLink class is verified with K155. Advertising `0x2`
    /// or `0x4` could make the peer choose 38444/38443, where this diagnostic
    /// has no listener; keep the declaration limited to this port.
    pub(super) const VERIFIED_DISCOVERY_CAPABILITY: u32 = 0x1;
    pub(super) const VERIFIED_TLS_PORT: u16 = 38_445;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum ExitOutcome {
        Success = 0,
        Failed = 1,
        Timeout = 2,
    }

    pub(super) enum Mode {
        ReadOnly,
        ProbeVlan,
        ProbeWlcIndex {
            query_type: Option<u32>,
            rf_band: Option<String>,
            ssid_source: Option<String>,
        },
        ProbeWlanTxn {
            inst: u32,
        },
        WriteTestSsid {
            inst: u32,
            ssid: String,
            key_source: String,
            standard: String,
            disable_after_write: bool,
            probe_wlc_band: Option<String>,
        },
    }

    pub(super) fn parse_mode(args: &[String]) -> Result<Mode, Box<dyn std::error::Error>> {
        match args.get(9).map(String::as_str) {
            None | Some("read-only") => {
                if args.len() > 10 {
                    return Err("unexpected extra arguments".into());
                }
                Ok(Mode::ReadOnly)
            }
            Some("probe-vlan") => {
                if args.len() > 10 {
                    return Err("unexpected extra arguments".into());
                }
                Ok(Mode::ProbeVlan)
            }
            Some("probe-wlan-txn") => {
                let inst = args.get(10).map(|s| s.parse()).transpose()?.unwrap_or(4);
                if args.len() > 11 {
                    return Err("unexpected extra arguments".into());
                }
                Ok(Mode::ProbeWlanTxn { inst })
            }
            Some("probe-wlc-index") => match args.len() {
                10 => Ok(Mode::ProbeWlcIndex {
                    query_type: None,
                    rf_band: None,
                    ssid_source: None,
                }),
                13 => Ok(Mode::ProbeWlcIndex {
                    query_type: Some(args[10].parse()?),
                    rf_band: Some(args[11].clone()),
                    ssid_source: Some(args[12].clone()),
                }),
                _ => Err(
                    "probe-wlc-index accepts no extra args or QUERY_TYPE RF_BAND SSID_FILE|-"
                        .into(),
                ),
            },
            Some("write-test-ssid") => {
                if !(13..=16).contains(&args.len()) {
                    return Err(
                        "write-test-ssid requires INST SSID KEY_FILE|- [STANDARD] [keep|disable] [wlc-2.4g|wlc-5g]"
                            .into(),
                    );
                }
                let inst: u32 = args[10].parse()?;
                let ssid = args[11].clone();
                let key_source = args[12].clone();
                let mut standard: Option<String> = None;
                let mut flag: Option<bool> = None;
                let mut probe_wlc_band: Option<String> = None;
                for extra in &args[13..] {
                    match extra.as_str() {
                        "keep" | "disable" => {
                            if flag.replace(extra == "disable").is_some() {
                                return Err("duplicate keep/disable flag".into());
                            }
                        }
                        "wlc-2.4g" | "wlc-5g" => {
                            let band = if extra == "wlc-2.4g" { "2.4G" } else { "5G" };
                            if probe_wlc_band.replace(band.to_string()).is_some() {
                                return Err("duplicate wlc band flag".into());
                            }
                        }
                        other => {
                            if standard.replace(other.to_string()).is_some() {
                                return Err(format!("unexpected extra argument: {other}").into());
                            }
                        }
                    }
                }
                Ok(Mode::WriteTestSsid {
                    inst,
                    ssid,
                    key_source,
                    standard: standard.unwrap_or_else(|| "11ax".to_string()),
                    disable_after_write: flag.unwrap_or(true),
                    probe_wlc_band,
                })
            }
            Some(other) => Err(format!("unknown mode: {other}").into()),
        }
    }

    fn load_passphrase(source: &str) -> io::Result<Zeroizing<String>> {
        let mut raw = if source == "-" {
            let mut s = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut s)?;
            s
        } else {
            Zeroizing::new(fs::read_to_string(source)?)
        };
        while raw.ends_with(['\n', '\r']) {
            raw.pop();
        }
        if raw.is_empty() || raw.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid passphrase length",
            ));
        }
        Ok(raw)
    }

    struct TlsRpcClient<'a, S: Read + Write> {
        tls_stream: &'a mut S,
        frame_reader: &'a mut FrameReader,
        session: &'a mut AddressSession,
        deadline: Instant,
        notifications: &'a mut u32,
    }

    impl<S: Read + Write> SmartLinkRpc for TlsRpcClient<'_, S> {
        fn call(&mut self, req: Frame, action_name: &str) -> io::Result<Frame> {
            req.write_to(self.tls_stream)?;
            self.tls_stream.flush()?;
            while Instant::now() < self.deadline {
                let frame = match self.frame_reader.read_frame(self.tls_stream) {
                    Ok(frame) => frame,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                match self.session.handle(frame) {
                    Event::Notification { message_id, length } => {
                        *self.notifications += 1;
                        println!("notification message_id={message_id:08x} length={length}");
                    }
                    Event::Response(resp) if is_wifi_action_response(&req, &resp, action_name) => {
                        return Ok(resp);
                    }
                    Event::Response(resp) => {
                        println!(
                            "unmatched_response seq={:08x} format={} len={}",
                            resp.header.sequence,
                            resp.header.format,
                            resp.payload.len()
                        );
                    }
                    Event::AddressResponse(_) => {
                        println!("unexpected_address_request_after_handshake")
                    }
                    Event::Unsupported => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unsupported frame during RPC",
                        ));
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timeout waiting for {action_name} response"),
            ))
        }
    }

    fn print_wlan_cfg_summary(label: &str, inst: u32, cfg: &WlanConfigurationSummary) {
        println!(
            "wlan_cfg_{label} inst={inst} ret={} reply_size={} root={} enable={:?} can_cover={:?} used_cover={:?} std={:?} beacon={:?} ieee11i_enc={:?} ieee11i_auth={:?} wpa_enc={:?} wpa_auth={:?} auto_ch={:?} ch={:?} adv={:?} pmf={:?} up_inst={:?} mng_ssid={:?} ssid_len={:?} has_bssid={} has_key={}",
            cfg.return_code,
            cfg.reply_size,
            cfg.root_tag,
            cfg.enable,
            cfg.can_used_for_cover,
            cfg.used_for_cover,
            cfg.standard,
            cfg.beacon_type,
            cfg.ieee11i_encryption,
            cfg.ieee11i_auth,
            cfg.wpa_encryption,
            cfg.wpa_auth,
            cfg.auto_channel,
            cfg.channel,
            cfg.ssid_advertised,
            cfg.pmf,
            cfg.up_ssid_inst,
            cfg.mng_ssid,
            cfg.ssid_len,
            cfg.has_bssid,
            cfg.has_key
        );
    }

    fn check_action_status(
        label: &str,
        expected_action: &str,
        resp: &Frame,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let status = parse_action_status_response(resp)?;
        println!(
            "action_{label} ret={} reply_size={} root={} error_code={:?} error_desc={:?}",
            status.return_code,
            status.reply_size,
            status.root_tag,
            status.error_code,
            status.error_description
        );
        Ok(status.is_success(expected_action))
    }

    fn parse_target_ip(
        arg: &str,
        local: Ipv4Addr,
    ) -> Result<Option<Ipv4Addr>, Box<dyn std::error::Error>> {
        if arg == "any" {
            return Ok(None);
        }
        let target: Ipv4Addr = arg.parse()?;
        if target.is_unspecified()
            || target.is_multicast()
            || target.is_broadcast()
            || target == local
        {
            return Err("invalid target IP".into());
        }
        Ok(Some(target))
    }

    pub fn run() -> Result<ExitOutcome, Box<dyn std::error::Error>> {
        let a: Vec<_> = std::env::args().collect();
        if a.len() < 9 {
            return Err("usage: fttr-k155-smartlink-38445 IFACE LOCAL_IP TARGET_IP|any LOCAL_MAC LEAF_DER CA_DER KEY_PKCS8_DER SECONDS [read-only | probe-wlc-index [QUERY_TYPE RF_BAND SSID_FILE|-] | probe-wlan-txn [INST] | write-test-ssid INST SSID KEY_FILE|- [STANDARD] [keep|disable] [wlc-2.4g|wlc-5g]]".into());
        }
        let mode = parse_mode(&a)?;
        let write_key = match &mode {
            Mode::WriteTestSsid { key_source, .. } => Some(load_passphrase(key_source)?),
            Mode::ProbeWlcIndex {
                ssid_source: Some(source),
                ..
            } => Some(load_passphrase(source)?),
            _ => None,
        };
        let local: Ipv4Addr = a[2].parse()?;
        let expected_target = parse_target_ip(&a[3], local)?;
        let mac = parse_mac(&a[4])?;
        let seconds: u64 = a[8].parse()?;
        if !(1..=300).contains(&seconds) {
            return Err("invalid duration".into());
        }
        let response = hg_discovery_response(
            &DISCOVERY_REQUEST,
            local,
            mac,
            VERIFIED_DISCOVERY_CAPABILITY,
        )?;
        let leaf_bytes = fs::read(&a[5])?;
        let certs = vec![CertificateDer::from(leaf_bytes.clone())];
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(fs::read(&a[6])?))?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(&a[7])?));
        let config = build_server_config(certs, key, Arc::new(roots), true)?;

        let listener = TcpListener::bind(SocketAddrV4::new(local, VERIFIED_TLS_PORT))?;
        listener.set_nonblocking(true)?;
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 38000))?;
        let mut raw = open_raw_discovery_socket(&a[1])?;
        println!(
            "listener_ready port={VERIFIED_TLS_PORT} capability=0x{VERIFIED_DISCOVERY_CAPABILITY:x}"
        );

        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut buf = [0u8; 2048];
        let mut bound_peer: Option<DiscoveryPeer> = None;

        while Instant::now() < deadline {
            let polled = match poll_inbound_discovery_frame(&raw, &mut buf, 100) {
                Ok(frame) => frame,
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(code)
                            if code == libc::ENETDOWN
                                || code == libc::ENODEV
                                || code == libc::ENXIO
                                || code == libc::EINTR
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(200));
                    if let Ok(reopened) = open_raw_discovery_socket(&a[1]) {
                        raw = reopened;
                    }
                    None
                }
                Err(err) => return Err(err.into()),
            };
            if let Some(frame) = polled {
                if let Some(peer) = parse_discovery_frame(frame, expected_target) {
                    let same_peer = match bound_peer {
                        None => {
                            bound_peer = Some(peer);
                            true
                        }
                        Some(locked) => locked.ip == peer.ip && locked.mac == peer.mac,
                    };
                    if same_peer {
                        udp.send_to(&response, SocketAddrV4::new(peer.ip, peer.port))?;
                        println!("discovery_reply_sent");
                    } else {
                        println!("discovery_peer_mismatch_ignored");
                    }
                }
            }
            match listener.accept() {
                Ok((mut stream, peer_addr)) => {
                    let Some(disc_peer) = bound_peer else {
                        println!("early_tcp_before_discovery_rejected");
                        continue;
                    };
                    if peer_addr.ip() != disc_peer.ip {
                        println!("non_target_connection_rejected");
                        continue;
                    }
                    println!("target_tcp_accepted");
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

                    let mut tls = ServerConnection::new(config.clone())?;
                    while tls.is_handshaking() {
                        match tls.complete_io(&mut stream) {
                            Ok(_) => {}
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) && Instant::now() < deadline => {}
                            Err(e) => return Err(e.into()),
                        }
                    }

                    let peer_certs = tls.peer_certificates().unwrap_or(&[]);
                    let leaf_match = peer_certs
                        .first()
                        .is_some_and(|c| c.as_ref() == leaf_bytes.as_slice());
                    println!(
                        "mutual_tls_established version={:?} peer_cert_count={} peer_leaf_matches_server_leaf={}",
                        tls.protocol_version(),
                        peer_certs.len(),
                        leaf_match
                    );

                    let hg_device_id = crc32(&mac);
                    let mut ap_device_id: Option<u32> = None;
                    let mut session = AddressSession::new(local, mac)?;
                    let mut frame_reader = FrameReader::new();
                    let observe_until = (Instant::now() + Duration::from_secs(60)).min(deadline);
                    let mut notifications = 0u32;
                    let mut identity_verified = false;
                    let mut address_answered = false;
                    let mut seq = 1u32;
                    let mut device_info_ok = false;
                    let mut wlan_cfg_ok = false;
                    let mut phase3_ok = matches!(mode, Mode::ReadOnly);

                    {
                        let mut tls_stream = Stream::new(&mut tls, &mut stream);
                        while Instant::now() < observe_until
                            && !(identity_verified && address_answered)
                        {
                            let frame = match frame_reader.read_frame(&mut tls_stream) {
                                Ok(frame) => frame,
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                    println!("tls_eof_without_close_notify");
                                    break;
                                }
                                Err(e) => return Err(e.into()),
                            };
                            if let Some(notify) = parse_address_notify(&frame) {
                                let mac_eq = notify.mac == disc_peer.mac;
                                let crc_ok = notify.crc_matches_mac();
                                let hdr_ok = notify.header_matches_descriptor();
                                identity_verified = mac_eq && crc_ok && hdr_ok;
                                if identity_verified {
                                    ap_device_id = Some(notify.header_device_id);
                                }
                                println!(
                                    "identity_0x10008 mac_eq_discovery={mac_eq} crc_matches_mac={crc_ok} header_eq_desc={hdr_ok}"
                                );
                            }
                            match session.handle(frame) {
                                Event::Notification { message_id, length } => {
                                    notifications += 1;
                                    println!(
                                        "notification message_id={message_id:08x} length={length}"
                                    );
                                }
                                Event::AddressResponse(reply) => {
                                    reply.write_to(&mut tls_stream)?;
                                    tls_stream.flush()?;
                                    address_answered = true;
                                    println!("address_response_sent");
                                }
                                Event::Response(_) => println!("unexpected_early_response"),
                                Event::Unsupported => {
                                    println!("unsupported_frame");
                                    break;
                                }
                            }
                        }

                        if identity_verified && address_answered {
                            if let Some(ap_id) = ap_device_id {
                                let src = Address {
                                    device: hg_device_id,
                                    service: openwrt_fttr::smartlink::session::HG_SERVICE_ID,
                                };
                                let dst = Address {
                                    device: ap_id,
                                    service: openwrt_fttr::smartlink::session::AP_WIFI_SERVICE_ID,
                                };
                                let mut rpc = TlsRpcClient {
                                    tls_stream: &mut tls_stream,
                                    frame_reader: &mut frame_reader,
                                    session: &mut session,
                                    deadline: observe_until,
                                    notifications: &mut notifications,
                                };

                                let req = get_device_info_request(src, dst, seq, 1)?;
                                seq += 1;
                                println!("device_info_request_sent");
                                let resp = rpc.call(req, "GetDeviceInfo")?;
                                let info = parse_device_info_response(&resp)?;
                                println!(
                                    "device_info_response ret={} reply_size={} root={} tags={} sync_code={:?} non_wifi_sync={:?} proto_ver={:?} uptime={:?} update_cert_cap={:?} wifi_bands={:?} std_cap={:?} has_sn={} has_mac={} tag_names={}",
                                    info.return_code,
                                    info.reply_size,
                                    info.root_tag,
                                    info.leaf_tags.len(),
                                    info.sync_code,
                                    info.non_wifi_sync_code,
                                    info.protocol_version,
                                    info.uptime,
                                    info.update_cert_cap,
                                    info.wifi_bands,
                                    info.standard_capability,
                                    info.has_serial_number,
                                    info.has_lan_mac,
                                    info.leaf_tags.join(",")
                                );
                                device_info_ok = info.return_code == 0;

                                let req = get_all_wlan_basic_cfg_request(src, dst, seq, 1)?;
                                seq += 1;
                                println!("wlan_basic_cfg_request_sent");
                                let resp = rpc.call(req, "GetAllWlanBasicCfg")?;
                                let basic_cfg = parse_all_wlan_basic_cfg_response(&resp)?;
                                println!(
                                    "wlan_basic_cfg_response ret={} reply_size={} root={} declared_instances={:?} parsed_entries={}",
                                    basic_cfg.return_code,
                                    basic_cfg.reply_size,
                                    basic_cfg.root_tag,
                                    basic_cfg.declared_instances,
                                    basic_cfg.entries.len()
                                );
                                for entry in &basic_cfg.entries {
                                    println!(
                                        "wlan_entry wl_inst={:?} status={:?} ssid_len={:?} has_bssid={}",
                                        entry.wl_inst,
                                        entry.status,
                                        entry.ssid_len,
                                        entry.has_bssid
                                    );
                                }
                                wlan_cfg_ok = basic_cfg.return_code == 0;

                                match &mode {
                                    Mode::ReadOnly => {}
                                    Mode::ProbeVlan => {
                                        for (label, req) in [
                                            (
                                                "GetProtocolCapability",
                                                openwrt_fttr::smartlink::session::rpc_xml_request(
                                                    src,
                                                    dst,
                                                    seq,
                                                    1,
                                                    0x4720_1050,
                                                    0,
                                                    "GetProtocolCapability",
                                                    0,
                                                    5130,
                                                    b"<GetProtocolCapability></GetProtocolCapability>",
                                                )?,
                                            ),
                                            (
                                                "GetDeviceCapability",
                                                openwrt_fttr::smartlink::session::rpc_xml_request(
                                                    src,
                                                    dst,
                                                    seq + 1,
                                                    1,
                                                    0x4760_350e,
                                                    0,
                                                    "GetDeviceCapability",
                                                    0,
                                                    1024,
                                                    b"<GetDeviceCapability></GetDeviceCapability>",
                                                )?,
                                            ),
                                            (
                                                "GetSlaveEthernetConfigInst",
                                                openwrt_fttr::smartlink::session::rpc_xml_request(
                                                    src,
                                                    dst,
                                                    seq + 2,
                                                    1,
                                                    0x4830_6833,
                                                    0,
                                                    "GetSlaveEthernetConfigInst",
                                                    0,
                                                    128,
                                                    b"<GetSlaveEthernetConfigInst></GetSlaveEthernetConfigInst>",
                                                )?,
                                            ),
                                            (
                                                "SetNativeVlan",
                                                openwrt_fttr::smartlink::session::set_native_vlan_request(
                                                    src,
                                                    dst,
                                                    seq + 3,
                                                    1,
                                                    "{}",
                                                )?,
                                            ),
                                            (
                                                "SetTemplate",
                                                openwrt_fttr::smartlink::session::set_template_request(
                                                    src,
                                                    dst,
                                                    seq + 4,
                                                    1,
                                                    "{}",
                                                )?,
                                            ),
                                        ] {
                                            seq += 1;
                                            match rpc.call(req, label) {
                                                Ok(resp) => {
                                                    let ret = resp.payload.get(20..24).map(|b| {
                                                        i32::from_le_bytes(b.try_into().unwrap())
                                                    });
                                                    let body = resp
                                                        .payload
                                                        .get(28..)
                                                        .map(|b| {
                                                            String::from_utf8_lossy(b)
                                                                .trim_end_matches('\0')
                                                                .to_owned()
                                                        })
                                                        .unwrap_or_default();
                                                    println!(
                                                        "probe_response action={label} ret={ret:?} body={body}"
                                                    );
                                                }
                                                Err(e) => {
                                                    println!("probe_error action={label} err={e}")
                                                }
                                            }
                                        }
                                        phase3_ok = true;
                                    }
                                    Mode::ProbeWlcIndex {
                                        query_type,
                                        rf_band,
                                        ssid_source,
                                    } => {
                                        let mut insts: Vec<u32> = basic_cfg
                                            .entries
                                            .iter()
                                            .filter_map(|e| e.wl_inst)
                                            .take(16)
                                            .collect();
                                        if insts.is_empty() {
                                            insts = (1..=basic_cfg
                                                .declared_instances
                                                .unwrap_or(8)
                                                .min(16))
                                                .collect();
                                        }
                                        let mut cfg_ok = true;
                                        for query_inst in insts {
                                            let r = get_wlan_configuration_request(
                                                src, dst, seq, 1, query_inst,
                                            )?;
                                            seq += 1;
                                            let cfg = parse_wlan_configuration_response(
                                                &rpc.call(r, "GetWlanConfiguration")?,
                                            )?;
                                            let label = format!("slot_{query_inst}");
                                            print_wlan_cfg_summary(&label, query_inst, &cfg);
                                            cfg_ok &=
                                                cfg.return_code == 0 && !cfg.root_tag.is_empty();
                                        }
                                        let mut wlc_ok = true;
                                        if let (Some(qt), Some(band), Some(_)) =
                                            (query_type, rf_band, ssid_source)
                                        {
                                            let ssid =
                                                write_key.as_deref().map_or("", String::as_str);
                                            let req = get_wlc_index_for_cover_request(
                                                src, dst, seq, 1, *qt, ssid, band,
                                            )?;
                                            println!("wlc_index_request_sent query_type={qt} band={band}");
                                            let (status, index) =
                                                parse_wlc_index_for_cover_response(
                                                    &rpc.call(req, "GetWLCIndexForCover")?,
                                                )?;
                                            println!(
                                                "wlc_index_response query_type={qt} band={band} ret={status} index={index:?}"
                                            );
                                            wlc_ok &= status == 0 && index.is_some();
                                        } else {
                                            for (qt, band) in [
                                                (1u32, "2.4G"),
                                                (2u32, "2.4G"),
                                                (3u32, "2.4G"),
                                                (1u32, "5G"),
                                                (2u32, "5G"),
                                            ] {
                                                let req = get_wlc_index_for_cover_request(
                                                    src,
                                                    dst,
                                                    seq,
                                                    1,
                                                    qt,
                                                    "fttr-probe-no-match-73a42f",
                                                    band,
                                                )?;
                                                seq += 1;
                                                println!("wlc_index_request_sent query_type={qt} band={band}");
                                                let (status, index) =
                                                    parse_wlc_index_for_cover_response(
                                                        &rpc.call(req, "GetWLCIndexForCover")?,
                                                    )?;
                                                println!(
                                                    "wlc_index_response query_type={qt} band={band} ret={status} index={index:?}"
                                                );
                                                wlc_ok &= status == 0 || index.is_none();
                                            }
                                        }
                                        phase3_ok = cfg_ok && wlc_ok;
                                    }
                                    Mode::ProbeWlanTxn { inst } => {
                                        let mut readback_ok = true;
                                        for (label, query_inst) in
                                            [("active_1", 1u32), ("target", *inst)]
                                        {
                                            let r = get_wlan_configuration_request(
                                                src, dst, seq, 1, query_inst,
                                            )?;
                                            seq += 1;
                                            let cfg = parse_wlan_configuration_response(
                                                &rpc.call(r, "GetWlanConfiguration")?,
                                            )?;
                                            print_wlan_cfg_summary(label, query_inst, &cfg);
                                            readback_ok &=
                                                cfg.return_code == 0 && !cfg.root_tag.is_empty();
                                        }
                                        let r = start_transaction_request(src, dst, seq, 1)?;
                                        seq += 1;
                                        let start_ok = check_action_status(
                                            "start",
                                            "Start",
                                            &rpc.call(r, "Start")?,
                                        )?;
                                        let r = rollback_transaction_request(src, dst, seq, 1)?;
                                        let rollback_ok = check_action_status(
                                            "rollback",
                                            "Rollback",
                                            &rpc.call(r, "Rollback")?,
                                        )?;
                                        phase3_ok = readback_ok && start_ok && rollback_ok;
                                    }
                                    Mode::WriteTestSsid {
                                        inst,
                                        ssid,
                                        standard,
                                        disable_after_write,
                                        probe_wlc_band,
                                        ..
                                    } => {
                                        let now_secs = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_secs()
                                            as i32;
                                        let key = write_key.as_deref().map_or("", String::as_str);
                                        let report = execute_wlan_write_transaction(
                                            &mut rpc,
                                            &basic_cfg,
                                            &WlanWritePlan {
                                                src,
                                                dst,
                                                caller: 1,
                                                wlan_index: *inst,
                                                ssid,
                                                key,
                                                standard,
                                                sync_time: now_secs,
                                                disable_after_write: *disable_after_write,
                                                probe_wlc_band: probe_wlc_band.as_deref(),
                                            },
                                            &mut seq,
                                        );
                                        if let Some(cfg) = &report.before {
                                            print_wlan_cfg_summary("before", *inst, cfg);
                                        }
                                        if let Some(cfg) = &report.after {
                                            print_wlan_cfg_summary("after", *inst, cfg);
                                        }
                                        for probe in &report.wlc_probes {
                                            println!(
                                                "wlc_index_txn_probe query_type={} band={} ret={} index={:?}",
                                                probe.query_type,
                                                probe.rf_band,
                                                probe.return_code,
                                                probe.index
                                            );
                                        }
                                        if let Some(status) = &report.after_status {
                                            println!(
                                                "wlan_entry_after wl_inst={inst} status={status}"
                                            );
                                        }
                                        if let Some(cfg) = &report.disabled {
                                            print_wlan_cfg_summary("disabled", *inst, cfg);
                                        }
                                        if let Some(status) = &report.disabled_status {
                                            println!(
                                                "wlan_entry_disabled wl_inst={inst} status={status}"
                                            );
                                        }
                                        println!(
                                            "txn_report outcome={:?} original_ssid_key_not_restored={} detail={}",
                                            report.outcome,
                                            report.original_ssid_key_not_restored,
                                            report.detail
                                        );
                                        phase3_ok = report.outcome.is_success();
                                    }
                                }
                            }
                        }
                    }

                    tls.send_close_notify();
                    let _ = tls.write_tls(&mut stream);
                    let all_ok = identity_verified
                        && address_answered
                        && device_info_ok
                        && wlan_cfg_ok
                        && phase3_ok;
                    println!(
                        "session_summary identity_verified={identity_verified} address_answered={address_answered} device_info_ok={device_info_ok} wlan_cfg_ok={wlan_cfg_ok} phase3_ok={phase3_ok} notifications={notifications} exit_ok={all_ok}"
                    );
                    return Ok(if all_ok {
                        ExitOutcome::Success
                    } else {
                        ExitOutcome::Failed
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        println!("observation_timeout");
        Ok(ExitOutcome::Timeout)
    }
}

#[cfg(target_os = "linux")]
fn main() {
    let code = match linux::run() {
        Ok(outcome) => outcome as i32,
        Err(error) => {
            eprintln!("diagnostic_failed: {error}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::{parse_mode, ExitOutcome, Mode};

    fn base_args() -> Vec<String> {
        vec![
            "bin",
            "fttr4",
            "192.0.2.1",
            "any",
            "02:00:00:00:00:01",
            "leaf",
            "ca",
            "key",
            "60",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    #[test]
    fn exit_outcomes_and_write_args_enforce_contract() {
        assert_eq!(ExitOutcome::Success as i32, 0);
        assert_eq!(ExitOutcome::Failed as i32, 1);
        assert_eq!(ExitOutcome::Timeout as i32, 2);
        assert_eq!(super::linux::VERIFIED_DISCOVERY_CAPABILITY, 0x1);
        assert_eq!(super::linux::VERIFIED_TLS_PORT, 38445);

        let mut args = base_args();
        assert!(matches!(parse_mode(&args).unwrap(), Mode::ReadOnly));

        args.extend(
            [
                "write-test-ssid",
                "4",
                "TestNet",
                "/tmp/psk",
                "11ax",
                "disable",
            ]
            .map(String::from),
        );
        match parse_mode(&args).unwrap() {
            Mode::WriteTestSsid {
                inst,
                ssid,
                key_source,
                standard,
                disable_after_write,
                probe_wlc_band,
            } => {
                assert_eq!(inst, 4);
                assert_eq!(ssid, "TestNet");
                assert_eq!(key_source, "/tmp/psk");
                assert_eq!(standard, "11ax");
                assert!(disable_after_write);
                assert_eq!(probe_wlc_band, None);
            }
            _ => panic!("expected WriteTestSsid"),
        }

        let mut wlc_default = base_args();
        wlc_default.push("probe-wlc-index".into());
        assert!(matches!(
            parse_mode(&wlc_default).unwrap(),
            Mode::ProbeWlcIndex {
                query_type: None,
                rf_band: None,
                ssid_source: None
            }
        ));

        let mut wlc_custom = base_args();
        wlc_custom.extend(["probe-wlc-index", "2", "5G", "-"].map(String::from));
        match parse_mode(&wlc_custom).unwrap() {
            Mode::ProbeWlcIndex {
                query_type,
                rf_band,
                ssid_source,
            } => {
                assert_eq!(query_type, Some(2));
                assert_eq!(rf_band.as_deref(), Some("5G"));
                assert_eq!(ssid_source.as_deref(), Some("-"));
            }
            _ => panic!("expected ProbeWlcIndex"),
        }

        let mut bad_wlc = base_args();
        bad_wlc.extend(["probe-wlc-index", "1"].map(String::from));
        assert!(parse_mode(&bad_wlc).is_err());

        let mut probe_default = base_args();
        probe_default.push("probe-wlan-txn".into());
        assert!(matches!(
            parse_mode(&probe_default).unwrap(),
            Mode::ProbeWlanTxn { inst: 4 }
        ));

        let mut probe_custom = base_args();
        probe_custom.extend(["probe-wlan-txn", "2"].map(String::from));
        assert!(matches!(
            parse_mode(&probe_custom).unwrap(),
            Mode::ProbeWlanTxn { inst: 2 }
        ));

        let mut write_keep = base_args();
        write_keep.extend(
            [
                "write-test-ssid",
                "3",
                "Guest",
                "-",
                "11n",
                "keep",
                "wlc-2.4g",
            ]
            .map(String::from),
        );
        match parse_mode(&write_keep).unwrap() {
            Mode::WriteTestSsid {
                inst,
                ssid,
                key_source,
                standard,
                disable_after_write,
                probe_wlc_band,
            } => {
                assert_eq!(inst, 3);
                assert_eq!(ssid, "Guest");
                assert_eq!(key_source, "-");
                assert_eq!(standard, "11n");
                assert!(!disable_after_write);
                assert_eq!(probe_wlc_band.as_deref(), Some("2.4G"));
            }
            _ => panic!("expected WriteTestSsid"),
        }

        let mut dup_band = base_args();
        dup_band
            .extend(["write-test-ssid", "3", "Guest", "-", "wlc-2.4g", "wlc-5g"].map(String::from));
        assert!(parse_mode(&dup_band).is_err());

        let mut extra_ro = base_args();
        extra_ro.extend(["read-only", "extra"].map(String::from));
        assert!(parse_mode(&extra_ro).is_err());

        let mut extra_probe = base_args();
        extra_probe.extend(["probe-wlan-txn", "4", "extra"].map(String::from));
        assert!(parse_mode(&extra_probe).is_err());

        let mut short_write = base_args();
        short_write.extend(["write-test-ssid", "4", "TestNet"].map(String::from));
        assert!(parse_mode(&short_write).is_err());

        let mut bad_flag = base_args();
        bad_flag
            .extend(["write-test-ssid", "4", "TestNet", "-", "11ax", "bogus"].map(String::from));
        assert!(parse_mode(&bad_flag).is_err());

        let mut unknown = base_args();
        unknown.push("unknown-mode".into());
        assert!(parse_mode(&unknown).is_err());
    }
}
