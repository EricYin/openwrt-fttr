//! V152 F3 request and acknowledgement state machine. The caller owns DBA
//! preparation, transport and registration lifecycle.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    First,
    Second,
    Complete,
    Failed,
}

pub(super) enum Outcome {
    Send([u8; 12]),
    Complete([u8; 6]),
    Failed,
    Ignore,
}

/// V152 Recy request frames only. Sending these without authenticated state
/// and corresponding host resource preparation is not a complete Recy flow.
pub(super) fn recy_request(onu: u8, stage: u8) -> Option<[u8; 12]> {
    if onu > 31 || !matches!(stage, 1 | 2) {
        return None;
    }
    let mut frame = [0; 12];
    frame[..4].copy_from_slice(&[onu, 0xf3, 0, stage]);
    frame[4..6].copy_from_slice(&(onu as u16).to_le_bytes());
    if stage == 2 {
        frame[6..8].copy_from_slice(&(1024 + u16::from(onu)).to_le_bytes());
    }
    Some(frame)
}

pub(super) struct Recy {
    onu: u8,
    phase: Phase,
    retries: u8,
}

impl Recy {
    pub(super) fn stage(&self) -> u8 {
        match self.phase {
            Phase::First => 1,
            Phase::Second => 2,
            Phase::Complete | Phase::Failed => 0,
        }
    }

    /// Start after authenticated registration and host resource preparation.
    pub(super) fn new(onu: u8) -> Option<(Self, [u8; 12])> {
        let request = recy_request(onu, 1)?;
        Some((
            Self {
                onu,
                phase: Phase::First,
                retries: 1,
            },
            request,
        ))
    }

    /// `frame` is the full 12-byte software frame, not a raw optical frame.
    pub(super) fn receive(&mut self, frame: &[u8; 12]) -> Outcome {
        if frame[0] != self.onu
            || frame[1] != 0xf3
            || matches!(self.phase, Phase::Complete | Phase::Failed)
        {
            return Outcome::Ignore;
        }
        if frame[2] != 0 {
            if self.retries >= 3 {
                self.phase = Phase::Failed;
                return Outcome::Failed;
            }
            self.retries += 1;
            self.phase = Phase::First;
            return Outcome::Send(recy_request(self.onu, 1).unwrap());
        }
        if self.phase == Phase::First {
            self.phase = Phase::Second;
            return Outcome::Send(recy_request(self.onu, 2).unwrap());
        }
        self.phase = Phase::Complete;
        Outcome::Complete(frame[4..10].try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recy_layouts_match_encapsulator() {
        assert_eq!(
            recy_request(2, 1).unwrap(),
            [2, 0xf3, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            recy_request(2, 2).unwrap(),
            [2, 0xf3, 0, 2, 2, 0, 2, 4, 0, 0, 0, 0]
        );
        assert!(recy_request(32, 1).is_none());
    }

    #[test]
    fn models_two_phases_and_restarts_first_on_error() {
        let (mut recy, first) = Recy::new(2).unwrap();
        assert_eq!(recy.stage(), 1);
        assert_eq!(first, recy_request(2, 1).unwrap());
        let mut reply = [0; 12];
        reply[0] = 3;
        reply[1] = 0xf3;
        assert!(matches!(recy.receive(&reply), Outcome::Ignore));
        reply[0] = 2;
        assert!(
            matches!(recy.receive(&reply), Outcome::Send(frame) if frame == recy_request(2, 2).unwrap())
        );
        assert_eq!(recy.stage(), 2);
        reply[2] = 1;
        assert!(matches!(recy.receive(&reply), Outcome::Send(frame) if frame == first));
        assert_eq!(recy.stage(), 1);
        reply[2] = 0;
        assert!(
            matches!(recy.receive(&reply), Outcome::Send(frame) if frame == recy_request(2, 2).unwrap())
        );
        reply[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        assert!(matches!(
            recy.receive(&reply),
            Outcome::Complete([2, 0, 0, 0, 0, 1])
        ));
        assert_eq!(recy.stage(), 0);
        assert!(matches!(recy.receive(&reply), Outcome::Ignore));
    }

    #[test]
    fn errors_are_bounded_and_invalid_onu_is_rejected() {
        assert!(Recy::new(32).is_none());
        let (mut recy, first) = Recy::new(1).unwrap();
        let mut reply = [0; 12];
        reply[..3].copy_from_slice(&[1, 0xf3, 1]);
        for _ in 0..2 {
            assert!(matches!(recy.receive(&reply), Outcome::Send(frame) if frame == first));
        }
        assert!(matches!(recy.receive(&reply), Outcome::Failed));
        assert_eq!(recy.stage(), 0);
        assert!(matches!(recy.receive(&reply), Outcome::Ignore));
    }
}
