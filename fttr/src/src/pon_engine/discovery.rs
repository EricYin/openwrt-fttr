//! Software announcements for ONUs that listen on the GSPON symmetric broadcast ID.
use super::ploam::{PloamFrame, PLOAM_EXTENDED_BURST_LENGTH, PLOAM_UPSTREAM_OVERHEAD};
use std::time::{Duration, Instant};

const SYMMETRIC_BROADCAST_ONU_ID: u8 = 0xFE;
const ANNOUNCEMENT_INTERVAL: Duration = Duration::from_secs(2);
const REPEATS_PER_FRAME: usize = 3;

pub(crate) struct SymmetricDiscovery {
    frames: [PloamFrame; 2],
    next: Instant,
}

impl SymmetricDiscovery {
    /// Payloads must match the platform's programmed 2.5G burst profile.
    pub(crate) fn new(now: Instant, overhead: [u8; 10], extended_burst: [u8; 10]) -> Self {
        Self {
            frames: [
                PloamFrame::new(
                    SYMMETRIC_BROADCAST_ONU_ID,
                    PLOAM_UPSTREAM_OVERHEAD,
                    overhead,
                ),
                PloamFrame::new(
                    SYMMETRIC_BROADCAST_ONU_ID,
                    PLOAM_EXTENDED_BURST_LENGTH,
                    extended_burst,
                ),
            ],
            next: now,
        }
    }

    /// Run in the caller's PLOAM owner loop, only while downstream TX is active.
    pub(crate) fn announce_due(
        &mut self,
        now: Instant,
        mut send: impl FnMut(&PloamFrame) -> bool,
    ) -> usize {
        if now < self.next {
            return 0;
        }
        self.next = now + ANNOUNCEMENT_INTERVAL;
        let mut sent = 0;
        for frame in &self.frames {
            for _ in 0..REPEATS_PER_FRAME {
                sent += usize::from(send(frame));
            }
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_discovery_repeats_broadcast_pair_without_catchup() {
        let start = Instant::now();
        let mut discovery = SymmetricDiscovery::new(start, [1; 10], [2; 10]);
        let mut messages = Vec::new();
        assert_eq!(
            discovery.announce_due(start, |frame| {
                assert_eq!(frame.onu_id, 0xFE);
                messages.push((frame.message_id, frame.payload));
                messages.len() != 2
            }),
            5
        );
        assert_eq!(&messages[..3], &[(PLOAM_UPSTREAM_OVERHEAD, [1; 10]); 3]);
        assert_eq!(&messages[3..], &[(PLOAM_EXTENDED_BURST_LENGTH, [2; 10]); 3]);
        assert_eq!(
            discovery.announce_due(start + Duration::from_secs(1), |_| panic!("not due")),
            0
        );
        assert_eq!(
            discovery.announce_due(start + Duration::from_secs(20), |_| true),
            6
        );
        assert_eq!(
            discovery.announce_due(start + Duration::from_secs(21), |_| panic!("not due")),
            0
        );
    }
}
