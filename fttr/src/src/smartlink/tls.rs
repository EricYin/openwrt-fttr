//! Mutual TLS helpers for K155 SmartLink diagnostics.
//! `38445` is the verified K155 path; `38443` is an unverified diagnostic only.
//! Enforces CA chain, key usage, and handshake signature checks via `rustls`
//! while allowing explicit opt-in tolerance for expired/not-yet-valid certs.

use rustls::{
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::{fmt, sync::Arc, time::Duration};

#[cfg(target_os = "linux")]
use std::{
    ffi::CString,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

const MAX_VALIDITY_CHAIN_STEPS: usize = 5;

#[cfg(target_os = "linux")]
pub fn open_raw_discovery_socket(interface: &str) -> io::Result<OwnedFd> {
    let interface = CString::new(interface).map_err(|_| io::Error::other("invalid interface"))?;
    let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    let protocol = (libc::ETH_P_ALL as u16).to_be();
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from(protocol),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = protocol;
    addr.sll_ifindex = index as i32;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
pub fn poll_inbound_discovery_frame<'a>(
    raw: &OwnedFd,
    buf: &'a mut [u8],
    timeout_ms: i32,
) -> io::Result<Option<&'a [u8]>> {
    let mut pfd = libc::pollfd {
        fd: raw.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result == 0 || pfd.revents & libc::POLLIN == 0 {
        return Ok(None);
    }
    let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    let mut from_len = std::mem::size_of_val(&from) as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(
            raw.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            &mut from as *mut _ as *mut libc::sockaddr,
            &mut from_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if from.sll_pkttype == libc::PACKET_OUTGOING {
        return Ok(None);
    }
    Ok(Some(&buf[..n as usize]))
}

/// `ClientCertVerifier` delegating all chain, usage, and signature checks to
/// `WebPkiClientVerifier`, optionally ignoring certificate validity windows.
pub struct SmartLinkClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    ignore_validity_window: bool,
}

impl fmt::Debug for SmartLinkClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartLinkClientVerifier")
            .field("ignore_validity_window", &self.ignore_validity_window)
            .finish()
    }
}

impl SmartLinkClientVerifier {
    pub fn new(
        roots: Arc<RootCertStore>,
        ignore_validity_window: bool,
    ) -> Result<Self, rustls::server::VerifierBuilderError> {
        let inner = WebPkiClientVerifier::builder(roots).build()?;
        Ok(Self {
            inner,
            ignore_validity_window,
        })
    }
}

impl ClientCertVerifier for SmartLinkClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        match self
            .inner
            .verify_client_cert(end_entity, intermediates, now)
        {
            Ok(verified) => Ok(verified),
            Err(Error::InvalidCertificate(CertificateError::ExpiredContext {
                not_after, ..
            })) if self.ignore_validity_window => {
                // Step strictly backward across expired chain certs without ever
                // stepping forward, so disjoint leaf/CA validity windows still fail.
                let mut cursor = now.as_secs();
                let mut candidate = not_after;
                for _ in 0..MAX_VALIDITY_CHAIN_STEPS {
                    let probe_secs = candidate.as_secs().saturating_sub(1);
                    if probe_secs >= cursor {
                        break;
                    }
                    cursor = probe_secs;
                    let probe = UnixTime::since_unix_epoch(Duration::from_secs(probe_secs));
                    match self
                        .inner
                        .verify_client_cert(end_entity, intermediates, probe)
                    {
                        Ok(verified) => return Ok(verified),
                        Err(Error::InvalidCertificate(CertificateError::ExpiredContext {
                            not_after: next,
                            ..
                        })) => candidate = next,
                        Err(other) => return Err(other),
                    }
                }
                Err(Error::InvalidCertificate(CertificateError::Expired))
            }
            Err(Error::InvalidCertificate(CertificateError::NotValidYetContext {
                not_before,
                ..
            })) if self.ignore_validity_window => {
                let mut cursor = now.as_secs();
                let mut candidate = not_before;
                for _ in 0..MAX_VALIDITY_CHAIN_STEPS {
                    let probe_secs = candidate.as_secs().saturating_add(1);
                    if probe_secs <= cursor {
                        break;
                    }
                    cursor = probe_secs;
                    let probe = UnixTime::since_unix_epoch(Duration::from_secs(probe_secs));
                    match self
                        .inner
                        .verify_client_cert(end_entity, intermediates, probe)
                    {
                        Ok(verified) => return Ok(verified),
                        Err(Error::InvalidCertificate(CertificateError::NotValidYetContext {
                            not_before: next,
                            ..
                        })) => candidate = next,
                        Err(other) => return Err(other),
                    }
                }
                Err(Error::InvalidCertificate(CertificateError::NotValidYet))
            }
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: Arc<RootCertStore>,
    ignore_validity_window: bool,
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let verifier = Arc::new(SmartLinkClientVerifier::new(roots, ignore_validity_window)?);
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

const SMARTLINK_CERT_DIR: &str = "/etc/fttr/smartlink";
const MAX_UPLOAD_BASE64_BYTES: usize = 65_536;

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn wrap_pkcs1_rsa_in_pkcs8(pkcs1: &[u8]) -> Vec<u8> {
    // PKCS#8 PrivateKeyInfo: SEQUENCE { version(0), rsaEncryption AlgId, OCTET STRING pkcs1 }
    const VERSION_0: &[u8] = &[0x02, 0x01, 0x00];
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut octet = Vec::with_capacity(4 + pkcs1.len());
    octet.push(0x04);
    der_len(pkcs1.len(), &mut octet);
    octet.extend_from_slice(pkcs1);

    let body_len = VERSION_0.len() + RSA_ALG_ID.len() + octet.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.push(0x30);
    der_len(body_len, &mut out);
    out.extend_from_slice(VERSION_0);
    out.extend_from_slice(RSA_ALG_ID);
    out.extend_from_slice(&octet);
    out
}

fn extract_pem_blocks(text: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
    use base64::Engine as _;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after_begin = &rest[start + begin.len()..];
        let Some(stop) = after_begin.find(&end) else {
            return Err(format!("malformed PEM: missing {end}"));
        };
        let b64: String = after_begin[..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("invalid PEM base64 ({label}): {e}"))?;
        blocks.push(der);
        rest = &after_begin[stop + end.len()..];
    }
    Ok(blocks)
}

pub fn normalize_uploaded_material(
    kind: fttr_api::SmartLinkCertKind,
    data_base64: &str,
) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let trimmed = data_base64.trim();
    if trimmed.is_empty() {
        return Err("uploaded file is empty".into());
    }
    if trimmed.len() > MAX_UPLOAD_BASE64_BYTES {
        return Err("uploaded file exceeds 64 KiB limit".into());
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|e| format!("invalid base64 payload: {e}"))?;
    if raw.is_empty() {
        return Err("uploaded file decoded to 0 bytes".into());
    }

    let as_text = std::str::from_utf8(&raw).ok();
    let is_pem = as_text.is_some_and(|t| t.contains("-----BEGIN "));

    match kind {
        fttr_api::SmartLinkCertKind::Leaf | fttr_api::SmartLinkCertKind::Ca => {
            let der = if let Some(text) = as_text.filter(|_| is_pem) {
                let certs = extract_pem_blocks(text, "CERTIFICATE")?;
                if certs.is_empty() {
                    return Err("no CERTIFICATE block found in PEM".into());
                }
                if kind == fttr_api::SmartLinkCertKind::Ca && certs.len() >= 2 {
                    certs[1].clone()
                } else {
                    certs[0].clone()
                }
            } else {
                raw
            };
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|e| format!("invalid X.509 certificate: {e}"))?;
            Ok(der)
        }
        fttr_api::SmartLinkCertKind::Key => {
            let der = if let Some(text) = as_text.filter(|_| is_pem) {
                if !extract_pem_blocks(text, "ENCRYPTED PRIVATE KEY")?.is_empty() {
                    return Err("encrypted private keys are not supported; decrypt first".into());
                }
                let pkcs8 = extract_pem_blocks(text, "PRIVATE KEY")?;
                if let Some(first) = pkcs8.into_iter().next() {
                    first
                } else {
                    let pkcs1 = extract_pem_blocks(text, "RSA PRIVATE KEY")?;
                    if let Some(first) = pkcs1.into_iter().next() {
                        wrap_pkcs1_rsa_in_pkcs8(&first)
                    } else {
                        return Err("no PRIVATE KEY or RSA PRIVATE KEY block found in PEM".into());
                    }
                }
            } else if rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(raw.clone()),
            ))
            .is_ok()
            {
                raw
            } else if rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs1(
                rustls::pki_types::PrivatePkcs1KeyDer::from(raw.clone()),
            ))
            .is_ok()
            {
                wrap_pkcs1_rsa_in_pkcs8(&raw)
            } else {
                return Err("invalid private key DER (expected PKCS#8 or PKCS#1 RSA)".into());
            };

            rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(der.clone()),
            ))
            .map_err(|_| "unsupported or invalid PKCS#8 private key".to_string())?;
            Ok(der)
        }
    }
}

pub fn install_uploaded_material(
    kind: fttr_api::SmartLinkCertKind,
    data_base64: &str,
) -> Result<(String, usize), String> {
    install_uploaded_material_to(std::path::Path::new(SMARTLINK_CERT_DIR), kind, data_base64)
}

fn install_uploaded_material_to(
    dir: &std::path::Path,
    kind: fttr_api::SmartLinkCertKind,
    data_base64: &str,
) -> Result<(String, usize), String> {
    use std::io::Write as _;
    let der = normalize_uploaded_material(kind, data_base64)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let filename = match kind {
        fttr_api::SmartLinkCertKind::Leaf => "leaf.der",
        fttr_api::SmartLinkCertKind::Ca => "ca.der",
        fttr_api::SmartLinkCertKind::Key => "key.der",
    };
    let target = dir.join(filename);
    let tmp = dir.join(format!(".{filename}.{}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if kind == fttr_api::SmartLinkCertKind::Key {
            0o600
        } else {
            0o644
        });
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    file.write_all(&der)
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &target)
        .map_err(|e| format!("failed to install {}: {e}", target.display()))?;
    Ok((target.to_string_lossy().into_owned(), der.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        der_tlv(0x30, &body)
    }

    fn der_int(val: u8) -> Vec<u8> {
        der_tlv(0x02, &[val])
    }

    fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(unused_bits);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn cn_name(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName)
        let oid = [0x06, 0x03, 0x55, 0x04, 0x03];
        let val = der_tlv(0x0c, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[&rdn])
    }

    fn validity_utc(nb: &str, na: &str) -> Vec<u8> {
        let nb_t = der_tlv(0x17, nb.as_bytes());
        let na_t = der_tlv(0x17, na.as_bytes());
        der_seq(&[&nb_t, &na_t])
    }

    fn ecdsa_sha256_alg() -> Vec<u8> {
        // 1.2.840.10045.4.3.2
        der_seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]])
    }

    fn spki_p256(pub_bytes: &[u8]) -> Vec<u8> {
        // id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
        let alg = der_seq(&[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ]);
        let bits = der_bit_string(pub_bytes, 0);
        der_seq(&[&alg, &bits])
    }

    fn ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let octet = der_tlv(0x04, value);
        if critical {
            der_seq(&[oid, &[0x01, 0x01, 0xff], &octet])
        } else {
            der_seq(&[oid, &octet])
        }
    }

    fn gen_p256_key() -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    }

    fn sign_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        nb: &str,
        na: &str,
        subject_key: &EcdsaKeyPair,
        issuer_key: &EcdsaKeyPair,
        is_ca: bool,
    ) -> CertificateDer<'static> {
        let version = der_tlv(0xa0, &der_int(2));
        let serial_der = der_int(serial);
        let sig_alg = ecdsa_sha256_alg();
        let issuer = cn_name(issuer_cn);
        let validity = validity_utc(nb, na);
        let subject = cn_name(subject_cn);
        let spki = spki_p256(subject_key.public_key().as_ref());

        // BasicConstraints (2.5.29.19) + KeyUsage (2.5.29.15)
        let bc_val = if is_ca {
            der_seq(&[&[0x01, 0x01, 0xff]])
        } else {
            der_seq(&[])
        };
        let bc = ext(&[0x06, 0x03, 0x55, 0x1d, 0x13], is_ca, &bc_val);
        let ku_val = if is_ca {
            // keyCertSign (bit 5) | cRLSign (bit 6) -> 0x06 with 1 unused bit
            der_bit_string(&[0x06], 1)
        } else {
            // digitalSignature (bit 0) -> 0x80 with 7 unused bits
            der_bit_string(&[0x80], 7)
        };
        let ku = ext(&[0x06, 0x03, 0x55, 0x1d, 0x0f], false, &ku_val);
        let exts_seq = der_seq(&[&bc, &ku]);
        let exts = der_tlv(0xa3, &exts_seq);

        let tbs = der_seq(&[
            &version,
            &serial_der,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);
        let rng = SystemRandom::new();
        let sig = issuer_key.sign(&rng, &tbs).unwrap();
        let sig_bits = der_bit_string(sig.as_ref(), 0);
        CertificateDer::from(der_seq(&[&tbs, &sig_alg, &sig_bits]))
    }

    #[test]
    fn verifier_ignores_only_validity_window_and_enforces_chain_and_signature() {
        let ca_key = gen_p256_key();
        let int_key = gen_p256_key();
        let leaf_key = gen_p256_key();
        let rogue_ca_key = gen_p256_key();

        let ca_cert = sign_cert(
            1,
            "root.home",
            "root.home",
            "140714091134Z",
            "240711091134Z",
            &ca_key,
            &ca_key,
            true,
        );
        // Intermediate expires 2s earlier than leaf, testing multi-step backward probing.
        let expired_int = sign_cert(
            2,
            "root.home",
            "int.home",
            "140714091134Z",
            "240711091134Z",
            &int_key,
            &ca_key,
            true,
        );
        let expired_leaf = sign_cert(
            3,
            "int.home",
            "mediarouter.home",
            "140714091136Z",
            "240711091136Z",
            &leaf_key,
            &int_key,
            false,
        );
        // Untrusted CA with identical CN
        let untrusted_leaf = sign_cert(
            4,
            "root.home",
            "mediarouter.home",
            "140714091136Z",
            "240711091136Z",
            &leaf_key,
            &rogue_ca_key,
            false,
        );
        // Disjoint window: leaf starts in 2025 after intermediate expired in 2024
        let disjoint_leaf = sign_cert(
            5,
            "int.home",
            "mediarouter.home",
            "250101000000Z",
            "260101000000Z",
            &leaf_key,
            &int_key,
            false,
        );

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert).unwrap();
        let roots = Arc::new(roots);

        let now_2026 = UnixTime::since_unix_epoch(Duration::from_secs(1_797_472_400));
        let now_2010 = UnixTime::since_unix_epoch(Duration::from_secs(1_262_304_000));

        let strict = SmartLinkClientVerifier::new(roots.clone(), false).unwrap();
        assert!(strict
            .verify_client_cert(&expired_leaf, std::slice::from_ref(&expired_int), now_2026)
            .is_err());

        let tolerant = SmartLinkClientVerifier::new(roots, true).unwrap();
        // Accepted when now is after expiration OR before notBefore
        assert!(tolerant
            .verify_client_cert(&expired_leaf, std::slice::from_ref(&expired_int), now_2026)
            .is_ok());
        assert!(tolerant
            .verify_client_cert(&expired_leaf, std::slice::from_ref(&expired_int), now_2010)
            .is_ok());
        // Still rejects untrusted issuer, disjoint intermediate/leaf validity, and tampered cert
        assert!(tolerant
            .verify_client_cert(&untrusted_leaf, &[], now_2026)
            .is_err());
        assert!(tolerant
            .verify_client_cert(&disjoint_leaf, &[expired_int], now_2026)
            .is_err());
        let mut tampered = expired_leaf.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(tolerant
            .verify_client_cert(&CertificateDer::from(tampered), &[], now_2026)
            .is_err());
    }

    #[test]
    fn upload_normalizes_pem_and_der_materials_and_rejects_bad_inputs() {
        use base64::Engine as _;
        let rng = SystemRandom::new();
        let root_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate pkcs8");
        let root_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, root_pkcs8.as_ref(), &rng)
                .expect("kp");
        let ca_der = sign_cert(
            1,
            "TestCA",
            "TestCA",
            "20220101000000Z",
            "20300101000000Z",
            &root_kp,
            &root_kp,
            true,
        );
        let leaf_der = sign_cert(
            2,
            "TestCA",
            "TestLeaf",
            "20220101000000Z",
            "20300101000000Z",
            &root_kp,
            &root_kp,
            false,
        );

        let pem_chain = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(leaf_der.as_ref()),
            base64::engine::general_purpose::STANDARD.encode(ca_der.as_ref()),
        );
        let chain_b64 = base64::engine::general_purpose::STANDARD.encode(pem_chain.as_bytes());

        assert_eq!(
            normalize_uploaded_material(fttr_api::SmartLinkCertKind::Leaf, &chain_b64).unwrap(),
            leaf_der.as_ref()
        );
        assert_eq!(
            normalize_uploaded_material(fttr_api::SmartLinkCertKind::Ca, &chain_b64).unwrap(),
            ca_der.as_ref()
        );

        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(root_pkcs8.as_ref()),
        );
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(key_pem.as_bytes());
        assert_eq!(
            normalize_uploaded_material(fttr_api::SmartLinkCertKind::Key, &key_b64).unwrap(),
            root_pkcs8.as_ref()
        );

        // Reject encrypted private keys and mismatched types
        let enc_pem =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let enc_b64 = base64::engine::general_purpose::STANDARD.encode(enc_pem.as_bytes());
        assert!(normalize_uploaded_material(fttr_api::SmartLinkCertKind::Key, &enc_b64).is_err());
        assert!(normalize_uploaded_material(fttr_api::SmartLinkCertKind::Leaf, &key_b64).is_err());
    }
}
