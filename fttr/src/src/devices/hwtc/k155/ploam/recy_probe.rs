use super::super::recy::{Outcome, Recy};
use super::{Duration, Instant, PloamFrame, Session};

const WINDOW: Duration = Duration::from_secs(5);

pub(super) struct Attempt {
    protocol: Recy,
    queued: Option<[u8; 12]>,
    deadline: Instant,
    waiting: bool,
}

impl Attempt {
    pub(super) fn running(&self) -> bool {
        self.waiting || self.queued.is_some()
    }

    fn check_deadline(&mut self, now: Instant, id: u8) -> bool {
        if self.running() && now >= self.deadline {
            println!("[-] ONU {id} K155 Recy timed out");
            self.waiting = false;
            self.queued = None;
        }
        self.running()
    }

    pub(super) fn next(&mut self, now: Instant, id: u8) -> Option<PloamFrame> {
        if !self.check_deadline(now, id) {
            return None;
        }
        let raw = self.queued.take()?;
        self.waiting = true;
        Some(PloamFrame::new(
            raw[0],
            raw[1],
            raw[2..].try_into().unwrap(),
        ))
    }

    pub(super) fn receive(&mut self, now: Instant, frame: &PloamFrame) {
        let id = frame.onu_id;
        if !self.check_deadline(now, id) || !self.waiting {
            return;
        }
        let mut raw = [0; 12];
        raw[..2].copy_from_slice(&[id, frame.message_id]);
        raw[2..].copy_from_slice(&frame.payload);
        let stage = self.protocol.stage();
        let outcome = self.protocol.receive(&raw);
        if matches!(outcome, Outcome::Ignore) {
            return;
        }
        println!("[*] ONU {id} K155 Recy stage={stage} status={}", raw[2]);
        self.waiting = false;
        match outcome {
            Outcome::Send(raw) => self.queued = Some(raw),
            Outcome::Complete(mac) => {
                let wan_mac_present = mac != [0; 6] && mac[0] & 1 == 0;
                println!("[+] ONU {id} K155 Recy complete: wan_mac_present={wan_mac_present}");
            }
            Outcome::Failed => println!("[-] ONU {id} K155 Recy exhausted V152 retries"),
            Outcome::Ignore => {}
        }
    }
}

impl Session {
    pub(crate) fn can_start_recy(&self) -> bool {
        !self.failed
            && self.id < 32
            && self.recy.is_none()
            && self
                .fmci
                .as_ref()
                .is_some_and(super::super::fmci::Session::verified)
    }

    pub(crate) fn start_recy(&mut self, now: Instant) -> bool {
        if !self.can_start_recy() {
            return false;
        }
        let Some((protocol, first)) = Recy::new(self.id) else {
            return false;
        };
        self.recy = Some(Attempt {
            protocol,
            queued: Some(first),
            deadline: now + WINDOW,
            waiting: false,
        });
        true
    }

    pub(crate) fn recy_running(&self) -> bool {
        !self.failed && self.recy.as_ref().is_some_and(Attempt::running)
    }
}
