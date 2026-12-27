//! HM2004-DU activation resources and ranging evidence.
use crate::{
    controller::health::OmciEvidence,
    platform::h3c_hm2004_du::{fmcs as bosa, omci::leases::update_onu_enable},
    pon_engine::ploam::PloamFrame,
};
use std::{
    io,
    time::{Duration, Instant},
};

pub fn discovery_frames() -> [PloamFrame; 2] {
    use crate::pon_engine::ploam::{PLOAM_EXTENDED_BURST_LENGTH, PLOAM_UPSTREAM_OVERHEAD};
    [
        PloamFrame::new(
            0xff,
            PLOAM_UPSTREAM_OVERHEAD,
            [0x20, 0, 0, 0xaa, 0xab, 0x59, 0x83, 0, 0, 0],
        ),
        PloamFrame::new(
            0xff,
            PLOAM_EXTENDED_BURST_LENGTH,
            [0x40, 0x40, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ]
}

pub(crate) struct RangingSession {
    pub id: u8,
    pub serial: [u8; 8],
    pub started: Instant,
    pub armed: bool,
    pub matched: bool,
    pub measured: Option<u32>,
    pub ranged: Option<Instant>,
    pub allocated: bool,
    pub confirmed: bool,
    pub last_valid_rx: Instant,
    pub last_probe: Instant,
}
impl RangingSession {
    pub fn back_in_discovery(&self, serial: &[u8], now: Instant) -> bool {
        self.confirmed
            && self.serial == serial
            // Ignore broadcast responses still in flight at O5 confirmation.
            && now.duration_since(self.last_valid_rx) >= Duration::from_secs(1)
    }

    pub fn online_expired(&self, now: Instant, omci: OmciEvidence) -> bool {
        const LOSS_TIMEOUT: Duration = Duration::from_secs(30);
        let omci_fresh = omci
            .last_response
            .is_some_and(|response| now.saturating_duration_since(response) < LOSS_TIMEOUT);
        !omci_fresh
            && (self.expired(now)
                || (omci.watch_lost && now.duration_since(self.last_valid_rx) >= LOSS_TIMEOUT))
    }

    pub fn observe(&mut self, bytes: &[u8], now: Instant) {
        if bytes.first() == Some(&self.id) && PloamFrame::from_bytes(bytes).is_some() {
            self.last_valid_rx = now;
        }
    }
    pub fn probe_due(&self, now: Instant) -> bool {
        self.confirmed
            && now.duration_since(self.last_valid_rx) >= Duration::from_secs(5)
            && now.duration_since(self.last_probe) >= Duration::from_secs(5)
    }
    pub fn note_probe(&mut self, now: Instant) {
        self.last_probe = now;
    }
    pub fn expired(&self, now: Instant) -> bool {
        if self.confirmed {
            // Fallback when no monitor is available (e.g. provisioning or
            // unsupported adapter). Online expiry also considers OMCI evidence.
            now.duration_since(self.last_valid_rx) >= Duration::from_secs(120)
        } else {
            now.duration_since(self.started) >= Duration::from_secs(10)
        }
    }
}

pub(super) fn grant_target(
    active: Option<u8>,
    online: impl Iterator<Item = u8>,
    cycle: usize,
) -> u8 {
    let mut targets = vec![active.unwrap_or(0xfe)];
    targets.extend(online);
    targets[cycle % targets.len()]
}

pub(super) fn clear_offline_hardware(id: u8) -> io::Result<()> {
    // Caller holds this ONU's lock after cancellation and worker lease release.
    crate::platform::h3c_hm2004_du::omci::leases::forget_business_allocation(id);
    super::vport::set_port_up(id, false)?;
    for _ in 0..3 {
        bosa::send_ploam_msg(&PloamFrame::new(id, 5, [0; 10]).to_bytes())?;
    }
    update_onu_enable(id, false)?;
    for address in [
        0x0500009c + 16 * u32::from(id),
        0x050000a4 + 16 * u32::from(id),
    ] {
        bosa::write_fpga_reg(address, 0x01000000)?;
    }
    bosa::exchange_omci_channel(id, 0)?;
    // Do not drain the shared RX queue: it also contains other ONUs' fresh evidence.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovery_and_activation_preserve_each_online_onu_grant() {
        let targets: Vec<_> = (0..6)
            .map(|cycle| grant_target(None, [1, 2].into_iter(), cycle))
            .collect();
        assert_eq!(targets, [0xfe, 1, 2, 0xfe, 1, 2]);
        let targets: Vec<_> = (0..6)
            .map(|cycle| grant_target(Some(3), [1, 2].into_iter(), cycle))
            .collect();
        assert_eq!(targets, [3, 1, 2, 3, 1, 2]);
        assert_eq!(grant_target(None, [].into_iter(), 99), 0xfe);
    }
    #[test]
    fn anothers_valid_frames_do_not_extend_a_disconnected_onu_lifetime() {
        let start = Instant::now();
        let make = |id| RangingSession {
            id,
            serial: [0; 8],
            started: start,
            armed: true,
            matched: true,
            measured: Some(248248),
            ranged: Some(start),
            allocated: true,
            confirmed: true,
            last_valid_rx: start,
            last_probe: start,
        };
        let mut disconnected = make(1);
        let mut connected = make(2);
        let frame = PloamFrame::new(2, 4, [0; 10]).to_bytes();
        // 100s is comfortably below the 120s confirmed-evidence window.
        disconnected.observe(&frame, start + Duration::from_secs(100));
        connected.observe(&frame, start + Duration::from_secs(100));
        // Disconnected ONU's 120s last_valid_rx gap expires at start + 120s.
        assert!(disconnected.expired(start + Duration::from_secs(121)));
        // Connected ONU got fresh rx at 100s → still alive at 121s.
        assert!(!connected.expired(start + Duration::from_secs(121)));
    }

    #[test]
    fn online_keepalive_probes_are_idle_triggered_and_rate_limited() {
        let start = Instant::now();
        let mut session = RangingSession {
            id: 1,
            serial: [0; 8],
            started: start,
            armed: true,
            matched: true,
            measured: Some(248248),
            ranged: Some(start),
            allocated: true,
            confirmed: true,
            last_valid_rx: start,
            last_probe: start,
        };
        assert!(!session.probe_due(start + Duration::from_secs(4)));
        assert!(session.probe_due(start + Duration::from_secs(5)));
        session.note_probe(start + Duration::from_secs(5));
        assert!(!session.probe_due(start + Duration::from_secs(9)));
        assert!(session.probe_due(start + Duration::from_secs(10)));
        session.observe(
            &PloamFrame::new(1, 4, [0; 10]).to_bytes(),
            start + Duration::from_secs(10),
        );
        assert!(!session.probe_due(start + Duration::from_secs(14)));
        session.confirmed = false;
        assert!(!session.probe_due(start + Duration::from_secs(20)));
    }

    #[test]
    fn online_expiry_requires_loss_of_both_omci_and_directed_ploam() {
        let start = Instant::now();
        let mut session = RangingSession {
            id: 1,
            serial: *b"TESTabcd",
            started: start,
            armed: true,
            matched: true,
            measured: None,
            ranged: Some(start),
            allocated: true,
            confirmed: true,
            last_valid_rx: start,
            last_probe: start,
        };
        let mut omci = OmciEvidence::default();
        let now = start + Duration::from_secs(31);
        assert!(!session.online_expired(now, omci)); // no watch history yet
        omci.watch_lost = true;
        assert!(session.online_expired(now, omci));
        session.observe(&PloamFrame::new(1, 4, [0; 10]).to_bytes(), now);
        assert!(!session.online_expired(now, omci)); // PLOAM still responsive
        let later = start + Duration::from_secs(180);
        omci.responded(later);
        assert!(!session.online_expired(later, omci)); // quiet PLOAM, healthy OMCI
        assert!(session.online_expired(later + Duration::from_secs(30), omci));

        assert!(!session.back_in_discovery(b"TESTabcd", now)); // old RX can still be queued
        assert!(!session.back_in_discovery(b"TESTabcd", now + Duration::from_millis(999)));
        assert!(!session.back_in_discovery(b"TESTABCD", later));
        assert!(session.back_in_discovery(b"TESTabcd", later));
    }
}
