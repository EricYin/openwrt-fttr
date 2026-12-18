//! Bounded, target-limited diagnostic for capability 0x4 / TCP 38443 only.
//! This DEVICE_CERT/SDC certificate class is not yet verified with K155: no
//! target connection has been observed, so this is an unverified single-channel
//! probe, not a production capability declaration or provisioning service.
//! DER credentials are supplied externally; no RPC or writes are performed.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux is required");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use openwrt_fttr::devices::hwtc::k155::smartlink::{
        hg_discovery_response, parse_discovery_frame, parse_mac,
        tls::{open_raw_discovery_socket, poll_inbound_discovery_frame},
        DISCOVERY_REQUEST,
    };
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        server::WebPkiClientVerifier,
        RootCertStore, ServerConfig, ServerConnection,
    };
    use std::{
        fs, io,
        net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
        sync::Arc,
        time::{Duration, Instant},
    };

    /// Single-channel diagnostic declaration; K155 support for 0x4 remains
    /// unverified. Do not copy this as a broader multi-port capability mask.
    const DIAGNOSTIC_CAPABILITY: u32 = 0x4;
    const DIAGNOSTIC_TLS_PORT: u16 = 38_443;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum ExitOutcome {
        Success = 0,
        Timeout = 2,
    }

    pub fn run() -> Result<ExitOutcome, Box<dyn std::error::Error>> {
        let a: Vec<_> = std::env::args().collect();
        if a.len() != 10 {
            return Err("usage: fttr-k155-smartlink-38443 IFACE LOCAL_IP TARGET_IP LOCAL_MAC LEAF_DER INTERMEDIATE_DER CA_DER KEY_PKCS8_DER SECONDS".into());
        }
        let local: Ipv4Addr = a[2].parse()?;
        let target: Ipv4Addr = a[3].parse()?;
        let mac = parse_mac(&a[4])?;
        let seconds: u64 = a[9].parse()?;
        if !(1..=300).contains(&seconds)
            || target.is_unspecified()
            || target.is_multicast()
            || target.is_broadcast()
            || local == target
        {
            return Err("invalid target or duration".into());
        }
        let response =
            hg_discovery_response(&DISCOVERY_REQUEST, local, mac, DIAGNOSTIC_CAPABILITY)?;
        let certs = vec![
            CertificateDer::from(fs::read(&a[5])?),
            CertificateDer::from(fs::read(&a[6])?),
        ];
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(fs::read(&a[7])?))?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(&a[8])?));
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        let config = Arc::new(
            ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?,
        );
        let listener = TcpListener::bind(SocketAddrV4::new(local, DIAGNOSTIC_TLS_PORT))?;
        listener.set_nonblocking(true)?;
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 38000))?;
        let mut raw = open_raw_discovery_socket(&a[1])?;
        println!(
            "listener_ready port={DIAGNOSTIC_TLS_PORT} capability=0x{DIAGNOSTIC_CAPABILITY:x} unverified=true"
        );
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut buf = [0u8; 2048];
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
                if let Some(peer) = parse_discovery_frame(frame, Some(target)) {
                    udp.send_to(&response, SocketAddrV4::new(peer.ip, peer.port))?;
                    println!("discovery_reply_sent");
                }
            }
            match listener.accept() {
                Ok((mut stream, peer)) if peer.ip() == target => {
                    println!("target_tcp_accepted");
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(8)))?;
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
                    println!("mutual_tls_established");
                    return Ok(ExitOutcome::Success);
                }
                Ok(_) => println!("non_target_connection_rejected"),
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
