//! V152 F3 request and acknowledgement state machine. The caller owns DBA
//! preparation, transport and registration lifecycle.
#![allow(dead_code)]
use super::ploam_diagnostics::recy_request;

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
    #[allow(dead_code)]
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
    #[allow(dead_code)]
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
    fn models_two_phases_and_restarts_first_on_error() {
        let (mut recy, first) = Recy::new(2).unwrap();
        assert_eq!(first, recy_request(2, 1).unwrap());
        let mut reply = [0; 12];
        reply[0] = 3;
        reply[1] = 0xf3;
        assert!(matches!(recy.receive(&reply), Outcome::Ignore));
        reply[0] = 2;
        assert!(
            matches!(recy.receive(&reply), Outcome::Send(frame) if frame == recy_request(2, 2).unwrap())
        );
        reply[2] = 1;
        assert!(matches!(recy.receive(&reply), Outcome::Send(frame) if frame == first));
        reply[2] = 0;
        assert!(
            matches!(recy.receive(&reply), Outcome::Send(frame) if frame == recy_request(2, 2).unwrap())
        );
        reply[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        assert!(matches!(
            recy.receive(&reply),
            Outcome::Complete([2, 0, 0, 0, 0, 1])
        ));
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
        assert!(matches!(recy.receive(&reply), Outcome::Ignore));
    }
}
