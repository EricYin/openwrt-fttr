//! GPON has no transaction ID for Password. Keep at most one directed request
//! per registration. Only the optical owner sends and consumes wire events;
//! replacing a worker drops its endpoint, including any outstanding request.
use crate::pon_engine::ploam::{PloamFrame, PLOAM_REQUEST_PASSWORD, PLOAM_UPSTREAM_PASSWORD};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(2);
struct Request {
    deadline: Instant,
    reply: mpsc::SyncSender<io::Result<[u8; 10]>>,
}
pub(crate) struct Client(mpsc::SyncSender<Request>);
pub(crate) struct Port {
    id: u8,
    token: Arc<AtomicBool>,
    requests: mpsc::Receiver<Request>,
    sent: Option<Request>,
}
pub(crate) fn channel(id: u8, token: Arc<AtomicBool>) -> (Port, Client) {
    let (tx, rx) = mpsc::sync_channel(1);
    (
        Port {
            id,
            token,
            requests: rx,
            sent: None,
        },
        Client(tx),
    )
}
impl Client {
    pub(super) fn request(&self) -> io::Result<[u8; 10]> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.0
            .try_send(Request {
                deadline: Instant::now() + WINDOW,
                reply,
            })
            .map_err(|_| io::Error::other("PLOAM request unavailable"))?;
        rx.recv_timeout(WINDOW).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => {
                io::Error::new(io::ErrorKind::TimedOut, "PLOAM password timeout")
            }
            mpsc::RecvTimeoutError::Disconnected => {
                io::Error::new(io::ErrorKind::Interrupted, "PLOAM registration retired")
            }
        })?
    }
}
impl Port {
    pub(crate) fn poll(&mut self, send: impl FnOnce(&PloamFrame) -> io::Result<()>) {
        if self.token.load(Ordering::Acquire) {
            self.sent = None;
            return;
        }
        if self
            .sent
            .as_ref()
            .is_some_and(|r| r.deadline <= Instant::now())
        {
            self.sent = None;
        }
        if self.sent.is_some() {
            return;
        }
        if let Ok(req) = self.requests.try_recv() {
            if req.deadline > Instant::now() {
                match send(&PloamFrame::new(self.id, PLOAM_REQUEST_PASSWORD, [0; 10])) {
                    Ok(()) => self.sent = Some(req),
                    Err(error) => {
                        let _ = req.reply.try_send(Err(error));
                    }
                }
            }
        }
    }
    pub(crate) fn observe(&mut self, frame: &PloamFrame) {
        if frame.onu_id != self.id
            || frame.message_id != PLOAM_UPSTREAM_PASSWORD
            || self.token.load(Ordering::Acquire)
        {
            return;
        }
        if let Some(req) = self.sent.take().filter(|r| r.deadline > Instant::now()) {
            let _ = req.reply.try_send(Ok(frame.payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, TryRecvError};

    fn queued(client: &Client) -> Receiver<io::Result<[u8; 10]>> {
        let (reply, rx) = mpsc::sync_channel(1);
        assert!(client
            .0
            .try_send(Request {
                deadline: Instant::now() + WINDOW,
                reply
            })
            .is_ok());
        rx
    }
    #[test]
    fn only_first_directed_password_after_successful_send_is_delivered() {
        let (mut port, client) = channel(1, Arc::new(AtomicBool::new(false)));
        let rx = queued(&client);
        let response = PloamFrame::new(1, PLOAM_UPSTREAM_PASSWORD, [0xa5; 10]);
        port.observe(&response); // unsolicited / activation evidence
        port.poll(|f| {
            assert_eq!(f.to_bytes(), PloamFrame::new(1, 9, [0; 10]).to_bytes());
            Ok(())
        });
        port.observe(&PloamFrame::new(1, 9, [0xa5; 10])); // ACK
        port.observe(&PloamFrame::new(2, 2, [0xa5; 10])); // another ONU
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        port.observe(&response);
        assert_eq!(rx.try_recv().unwrap().unwrap(), response.payload);
        let later = queued(&client);
        port.observe(&response); // duplicate must not carry forward
        port.poll(|_| Err(io::Error::other("test TX failure")));
        port.observe(&response);
        assert!(later.try_recv().unwrap().is_err());
    }
    #[test]
    fn expired_cancelled_and_replaced_registrations_cannot_supply_evidence() {
        let token = Arc::new(AtomicBool::new(false));
        let (mut port, client) = channel(3, token.clone());
        let rx = queued(&client);
        port.poll(|_| Ok(()));
        port.sent.as_mut().unwrap().deadline = Instant::now();
        let response = PloamFrame::new(3, 2, [0xb6; 10]);
        port.observe(&response);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
        let stale = queued(&client);
        port.poll(|_| Ok(()));
        token.store(true, Ordering::Release);
        port.observe(&response);
        drop(port);
        assert!(matches!(stale.try_recv(), Err(TryRecvError::Disconnected)));
        let (mut new, client) = channel(3, Arc::new(AtomicBool::new(false)));
        let new_rx = queued(&client);
        new.observe(&response);
        assert!(matches!(new_rx.try_recv(), Err(TryRecvError::Empty)));
    }
}
