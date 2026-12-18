//! K155 FMCI mutual authentication, scoped to one optical registration.
//! F3 resource reassignment is intentionally separate from authentication.
use super::ploam_diagnostics::{
    auth_fragments, fmci_challenge_plaintext, fmci_f4_plaintext, fmci_verify_peer_f4, peer_ability,
    AuthFragments,
};
use crate::pon_engine::ploam::PloamFrame;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

// OpenWrt /var/run is backed by tmpfs. Keys must be provisioned again on boot.
const KEY_DIR: &str = "/var/run/fttr-k155-fmci";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Keys(Vec<LessSafeKey>);

impl Keys {
    fn from_bytes(bytes: &mut [u8]) -> io::Result<Self> {
        if bytes.len() != 320 {
            bytes.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FMCI key file length",
            ));
        }
        let result = bytes
            .chunks_exact(32)
            .map(|key| {
                UnboundKey::new(&aead::AES_256_GCM, key)
                    .map(LessSafeKey::new)
                    .map_err(|_| io::Error::other("FMCI key initialization failed"))
            })
            .collect::<io::Result<Vec<_>>>();
        bytes.zeroize();
        result.map(Self)
    }

    fn seal(&self, selector: usize, plaintext: &[u8; 16]) -> io::Result<[u8; 48]> {
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("FMCI random source failed"))?;
        let mut data = plaintext.to_vec();
        self.0[selector]
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
            .map_err(|_| io::Error::other("FMCI encryption failed"))?;
        let mut envelope = [0; 48];
        envelope[2..4].copy_from_slice(&(selector as u16).to_le_bytes());
        envelope[4..16].copy_from_slice(&nonce);
        envelope[16..].copy_from_slice(&data);
        data.zeroize();
        Ok(envelope)
    }

    fn open(&self, envelope: &[u8; 48]) -> io::Result<[u8; 16]> {
        let algorithm = u16::from_le_bytes(envelope[..2].try_into().unwrap());
        let selector = u16::from_le_bytes(envelope[2..4].try_into().unwrap()) as usize;
        if algorithm != 0 || selector >= self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported FMCI envelope",
            ));
        }
        let nonce = Nonce::assume_unique_for_key(envelope[4..16].try_into().unwrap());
        let mut data = envelope[16..].to_vec();
        let result = self.0[selector]
            .open_in_place(nonce, Aad::empty(), &mut data)
            .map(|plain| plain.try_into().unwrap())
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "FMCI GCM authentication failed")
            });
        data.zeroize();
        result
    }
}

/// Absence of a per-device key file disables FMCI; malformed or unsafe files
/// are reported without logging their path, contents, or registration identity.
pub(super) fn load(id: u8, serial: &[u8; 8], now: Instant) -> io::Result<Option<Session>> {
    if !serial[..4].iter().all(u8::is_ascii_alphanumeric) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid vendor identifier",
        ));
    }
    let directory = Path::new(KEY_DIR);
    let meta = match directory.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe FMCI key directory",
        ));
    }
    let name = format!(
        "{}{:02X}{:02X}{:02X}{:02X}",
        std::str::from_utf8(&serial[..4]).unwrap(),
        serial[4],
        serial[5],
        serial[6],
        serial[7]
    );
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(name))
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() != 320 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe FMCI key file",
        ));
    }
    let mut bytes = [0; 320];
    if let Err(e) = file.read_exact(&mut bytes) {
        bytes.zeroize();
        return Err(e);
    }
    let keys = Keys::from_bytes(&mut bytes)?;
    Session::new(id, serial[4..].try_into().unwrap(), keys, now).map(Some)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    SendAbility,
    WaitAbility,
    SendChallenge,
    WaitChallenge,
    SendResponse,
    WaitResponse,
    Complete,
    Failed,
}

pub(super) struct Session {
    id: u8,
    serial_suffix: [u8; 4],
    keys: Keys,
    phase: Phase,
    challenge: [u8; 8],
    envelope: [u8; 48],
    fragments: AuthFragments,
    next_fragment: usize,
    started: Instant,
}

impl Session {
    #[cfg(all(feature = "diagnostics", feature = "platform-fiberhome-an4475-g2"))]
    pub(super) fn verified(&self) -> bool {
        self.phase == Phase::Complete
    }

    fn new(id: u8, serial_suffix: [u8; 4], keys: Keys, now: Instant) -> io::Result<Self> {
        let mut challenge = [0; 8];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| io::Error::other("FMCI random source failed"))?;
        Ok(Self {
            id,
            serial_suffix,
            keys,
            phase: Phase::SendAbility,
            challenge,
            envelope: [0; 48],
            fragments: AuthFragments::default(),
            next_fragment: 0,
            started: now,
        })
    }

    fn fail(&mut self, reason: &str) {
        self.phase = Phase::Failed;
        self.challenge.zeroize();
        self.envelope.zeroize();
        eprintln!(
            "[-] ONU {} K155 FMCI authentication failed: {reason}",
            self.id
        );
    }

    pub(super) fn next(&mut self, now: Instant) -> Option<PloamFrame> {
        if !matches!(self.phase, Phase::Complete | Phase::Failed)
            && now.saturating_duration_since(self.started) >= TIMEOUT
        {
            self.fail("timeout");
        }
        if self.phase == Phase::SendAbility {
            self.phase = Phase::WaitAbility;
            let raw = super::ploam_diagnostics::fmci_ability(self.id);
            return Some(PloamFrame::new(self.id, 0xf1, raw[2..].try_into().unwrap()));
        }
        let message = match self.phase {
            Phase::SendChallenge => 0xf2,
            Phase::SendResponse => 0xf4,
            _ => return None,
        };
        let raw = auth_fragments(self.id, message, &self.envelope).unwrap()[self.next_fragment];
        self.next_fragment += 1;
        if self.next_fragment == 6 {
            self.phase = if message == 0xf2 {
                Phase::WaitChallenge
            } else {
                Phase::WaitResponse
            };
        }
        Some(PloamFrame::new(
            self.id,
            message,
            raw[2..].try_into().unwrap(),
        ))
    }

    pub(super) fn receive(&mut self, frame: &PloamFrame) {
        if frame.onu_id != self.id {
            return;
        }
        let mut raw = [0; 12];
        raw[0] = frame.onu_id;
        raw[1] = frame.message_id;
        raw[2..].copy_from_slice(&frame.payload);
        if self.phase == Phase::WaitAbility && frame.message_id == 0xf1 {
            match peer_ability(&raw, self.id) {
                Some(a) if a.algorithm_mask & 1 != 0 && a.min_selector == 0 => {
                    match self.keys.seal(0, &fmci_challenge_plaintext(self.challenge)) {
                        Ok(envelope) => {
                            self.envelope = envelope;
                            self.next_fragment = 0;
                            self.phase = Phase::SendChallenge;
                        }
                        Err(_) => self.fail("challenge construction"),
                    }
                }
                _ => self.fail("unsupported peer capability"),
            }
            return;
        }
        let is_f2 = matches!(self.phase, Phase::SendChallenge | Phase::WaitChallenge)
            && frame.message_id == 0xf2;
        let is_f4 = matches!(self.phase, Phase::SendResponse | Phase::WaitResponse)
            && frame.message_id == 0xf4;
        if !is_f2 && !is_f4 {
            return;
        }
        match self.fragments.push(&raw) {
            Ok(None) => (),
            Err(_) => self.fail("invalid fragments"),
            Ok(Some(envelope)) => match self.keys.open(&envelope) {
                Err(_) => self.fail("invalid authenticated envelope"),
                Ok(mut plaintext) => {
                    if is_f2 {
                        let mut response = fmci_f4_plaintext(&plaintext, self.serial_suffix);
                        match self.keys.seal(0, &response) {
                            Ok(envelope) => {
                                self.envelope = envelope;
                                self.next_fragment = 0;
                                self.phase = Phase::SendResponse;
                            }
                            Err(_) => self.fail("response construction"),
                        }
                        response.zeroize();
                    } else if fmci_verify_peer_f4(&plaintext, self.challenge, self.serial_suffix) {
                        self.phase = Phase::Complete;
                        self.challenge.zeroize();
                        self.envelope.zeroize();
                        println!(
                            "[+] ONU {} K155 FMCI mutual authentication verified",
                            self.id
                        );
                    } else {
                        self.fail("challenge or identity mismatch");
                    }
                    plaintext.zeroize();
                }
            },
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.challenge.zeroize();
        self.envelope.zeroize();
        self.serial_suffix.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::from_bytes(&mut [7; 320]).unwrap()
    }
    fn feed(session: &mut Session, message: u8, envelope: &[u8; 48]) {
        for raw in auth_fragments(session.id, message, envelope).unwrap() {
            session.receive(&PloamFrame::new(
                raw[0],
                raw[1],
                raw[2..].try_into().unwrap(),
            ));
        }
    }
    fn start(now: Instant) -> Session {
        let mut session = Session::new(2, [1, 2, 3, 4], keys(), now).unwrap();
        assert_eq!(session.next(now).unwrap().message_id, 0xf1);
        let mut ability = [0; 10];
        ability[6] = 1;
        ability[8] = 9;
        session.receive(&PloamFrame::new(2, 0xf1, ability));
        for _ in 0..6 {
            assert_eq!(session.next(now).unwrap().message_id, 0xf2);
        }
        session
    }

    #[test]
    fn authenticates_only_matching_peer_and_challenge() {
        let now = Instant::now();
        let mut session = start(now);
        let peer_challenge = fmci_challenge_plaintext([9; 8]);
        feed(
            &mut session,
            0xf2,
            &keys().seal(2, &peer_challenge).unwrap(),
        );
        for _ in 0..6 {
            assert_eq!(session.next(now).unwrap().message_id, 0xf4);
        }
        assert_eq!(
            keys().open(&session.envelope).unwrap(),
            fmci_f4_plaintext(&peer_challenge, [1, 2, 3, 4])
        );
        let mut response = [0; 16];
        response[..4].copy_from_slice(b"CcAa");
        response[4..8].copy_from_slice(&[1, 2, 3, 4]);
        response[8..].copy_from_slice(
            &u64::from_le_bytes(session.challenge)
                .wrapping_add(0x1234)
                .to_le_bytes(),
        );
        feed(&mut session, 0xf4, &keys().seal(2, &response).unwrap());
        assert!(session.phase == Phase::Complete);
        let mut bad = start(now);
        feed(&mut bad, 0xf2, &keys().seal(2, &peer_challenge).unwrap());
        for _ in 0..6 {
            bad.next(now);
        }
        feed(&mut bad, 0xf4, &keys().seal(2, &response).unwrap());
        assert!(bad.phase == Phase::Failed);
    }

    #[test]
    fn rejects_tampering_and_times_out() {
        let now = Instant::now();
        let mut session = start(now);
        let mut envelope = keys().seal(2, &[0; 16]).unwrap();
        envelope[30] ^= 1;
        feed(&mut session, 0xf2, &envelope);
        assert!(session.phase == Phase::Failed);
        let mut session = start(now);
        assert!(session.next(now + TIMEOUT).is_none());
        assert!(session.phase == Phase::Failed);
    }
}
