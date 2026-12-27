//! Single-shot standard reboot dispatched through the owning ONU monitor.
use crate::pon_engine::omci::{
    session::{OmciTransport, SingleShotError},
    OmciSession,
};
use std::{
    os::unix::net::UnixStream,
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub onu_id: u8,
    pub serial: String,
    pub generation: u64,
}

pub(crate) struct Request {
    command: Command,
    states: super::service::States,
    peer: Option<UnixStream>,
    deadline: Instant,
    pub reply: std::sync::mpsc::Sender<serde_json::Value>,
}

fn not_sent(error: impl std::fmt::Display) -> serde_json::Value {
    serde_json::json!({"status":"not_sent", "error":error.to_string()})
}

pub(crate) fn handle_ipc(
    request: &str,
    states: &super::service::States,
    peer: &UnixStream,
) -> serde_json::Value {
    match serde_json::from_str::<Command>(request) {
        Ok(command) => dispatch(command, states, peer),
        Err(error) => not_sent(error),
    }
}

/// Close the data path before replying if the request may have reached the
/// ONU. Only an acknowledged reboot hands the registration back to its owner.
pub(crate) fn handle_worker(
    platform: crate::platform::context::PlatformContext,
    request: Request,
    cancellation: Arc<AtomicBool>,
    close_carrier: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let result = execute(platform, &request, cancellation.clone());
    let accepted = result["status"].as_str() == Some("success");
    if accepted {
        let mut states = request.states.lock().unwrap();
        if !cancellation.load(std::sync::atomic::Ordering::Acquire) {
            if let Some(state) = states.get_mut(&request.command.onu_id) {
                state.begin_reboot(request.command.generation, Instant::now());
            }
        }
    }
    let gate = if accepted || result["status"].as_str() == Some("unknown") {
        close_carrier()
    } else {
        Ok(())
    };
    let _ = request.reply.send(result);
    gate.map(|()| accepted)
}

pub(crate) fn dispatch(
    command: Command,
    states: &super::service::States,
    peer: &UnixStream,
) -> serde_json::Value {
    use std::os::fd::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            peer.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of_val(&cred) || cred.uid != 0 {
        return not_sent("OMCI reboot requires local root");
    }
    if !super::attribute_probe::peer_connected(peer) {
        return not_sent("client disconnected");
    }
    let peer = match peer.try_clone() {
        Ok(peer) => Some(peer),
        Err(error) => return not_sent(error),
    };
    dispatch_authorized(command, states, peer)
}

fn dispatch_authorized(
    command: Command,
    states: &super::service::States,
    peer: Option<UnixStream>,
) -> serde_json::Value {
    if !peer
        .as_ref()
        .is_none_or(super::attribute_probe::peer_connected)
        || !super::attribute_probe::identity_current(
            states,
            command.onu_id,
            &command.serial,
            command.generation,
        )
    {
        return not_sent("ONU identity/registration generation mismatch or client disconnected");
    }
    let (sender, wake) = match states.lock() {
        Ok(states) => match states
            .get(&command.onu_id)
            .and_then(|s| Some((s.mib.clone()?, s.wake.clone()?)))
        {
            Some(value) => value,
            None => return not_sent("ONU has no active monitor"),
        },
        Err(_) => return not_sent("ONU state lock poisoned"),
    };
    let (reply, receive) = std::sync::mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(20);
    let request = Request {
        command,
        states: states.clone(),
        peer,
        deadline,
        reply,
    };
    if let Err(error) = sender.try_send(super::inventory::WorkerRequest::Reboot(request)) {
        return not_sent(error);
    }
    wake.notify();
    match receive.recv_timeout(Duration::from_secs(22)) {
        Ok(result) => result,
        Err(error) => serde_json::json!({
            "status":"unknown",
            "error":format!("{error}; outcome unknown, do not retry blindly")
        }),
    }
}

/// Admit one reboot to the ONU monitor and return immediately with a job ID.
/// The ubus callback never waits for OMCI or for the monitor worker.
pub(crate) fn start_ubus(
    command: Command,
    states: &super::service::States,
    jobs: &fttr_jobs::Jobs,
) -> Result<fttr_api::JobStartReply, i32> {
    if !super::attribute_probe::identity_current(
        states,
        command.onu_id,
        &command.serial,
        command.generation,
    ) {
        return serde_json::from_value(fttr_jobs::error(
            "ONU identity/registration generation mismatch",
        ))
        .map_err(|_| crate::controller::ubus_mib::UBUS_ERROR_INTERNAL);
    }
    let (sender, wake) = match states.lock() {
        Ok(states) => match states
            .get(&command.onu_id)
            .and_then(|s| Some((s.mib.clone()?, s.wake.clone()?)))
        {
            Some(value) => value,
            None => {
                return serde_json::from_value(fttr_jobs::error("ONU has no active monitor"))
                    .map_err(|_| crate::controller::ubus_mib::UBUS_ERROR_INTERNAL)
            }
        },
        Err(_) => {
            return serde_json::from_value(fttr_jobs::error("ONU state lock poisoned"))
                .map_err(|_| crate::controller::ubus_mib::UBUS_ERROR_INTERNAL)
        }
    };
    let (reply, receive) = std::sync::mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(20);
    let start = jobs.start("onu_reboot", move || {
        receive
            .recv_timeout(Duration::from_secs(22))
            .unwrap_or_else(|error| {
                serde_json::json!({
                    "status":"unknown",
                    "error":format!("{error}; outcome unknown, do not retry blindly")
                })
            })
    });
    let start: fttr_api::JobStartReply = serde_json::from_value(start)
        .map_err(|_| crate::controller::ubus_mib::UBUS_ERROR_INTERNAL)?;
    if matches!(&start, fttr_api::JobStartReply::Pending(_)) {
        let request = Request {
            command,
            states: states.clone(),
            peer: None,
            deadline,
            reply,
        };
        if let Err(error) = sender.try_send(super::inventory::WorkerRequest::Reboot(request)) {
            // Complete the already-admitted job with a definite no-send result.
            // Nothing is queued and no later retry is performed here.
            // `reply` moved into Request, so recover it through the failed request.
            let request = match error {
                std::sync::mpsc::TrySendError::Full(request)
                | std::sync::mpsc::TrySendError::Disconnected(request) => request,
            };
            if let super::inventory::WorkerRequest::Reboot(request) = request {
                let _ = request
                    .reply
                    .send(not_sent("ONU monitor queue is unavailable"));
            }
        } else {
            wake.notify();
        }
    }
    Ok(start)
}

pub(crate) fn execute(
    platform: crate::platform::context::PlatformContext,
    work: &Request,
    cancellation: Arc<AtomicBool>,
) -> serde_json::Value {
    let command = &work.command;
    if Instant::now() >= work.deadline
        || !work
            .peer
            .as_ref()
            .is_none_or(super::attribute_probe::peer_connected)
        || !super::attribute_probe::identity_current(
            &work.states,
            command.onu_id,
            &command.serial,
            command.generation,
        )
    {
        return not_sent("request expired or ONU identity changed");
    }
    let transport = match platform.transport(command.onu_id) {
        Ok(transport) => transport,
        Err(error) => return not_sent(error),
    };
    let peer = work.peer.as_ref().and_then(|peer| peer.try_clone().ok());
    if work.peer.is_some() && peer.is_none() {
        return not_sent("could not retain request peer");
    }
    let states = work.states.clone();
    let id = command.onu_id;
    let serial = command.serial.clone();
    let generation = command.generation;
    execute_with_transport(transport, work.deadline, cancellation, move || {
        peer.as_ref()
            .is_none_or(super::attribute_probe::peer_connected)
            && super::attribute_probe::identity_current(&states, id, &serial, generation)
    })
}

fn execute_with_transport<T, G>(
    transport: T,
    deadline: Instant,
    cancellation: Arc<AtomicBool>,
    is_current: G,
) -> serde_json::Value
where
    T: OmciTransport + 'static,
    G: Fn() -> bool + Send + Sync + 'static,
{
    if Instant::now() >= deadline || !is_current() {
        return not_sent("request expired or ONU identity changed");
    }
    let mut session = OmciSession::new(transport);
    session.guard_registration(is_current);
    session.cancel_when(cancellation);
    session.finish_before(deadline);
    match session.reboot_once() {
        Ok(()) => serde_json::json!({"status":"success"}),
        Err(SingleShotError::NotSent(error)) => not_sent(error),
        Err(SingleShotError::Rejected(error)) => {
            serde_json::json!({"status":"rejected", "error":error.to_string()})
        }
        Err(SingleShotError::UncertainAfterSend(error)) => serde_json::json!({
            "status":"unknown",
            "error":format!("{}; outcome unknown, do not retry blindly", error)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pon_engine::omci::wire::BaselineFrame;
    use std::sync::Mutex;

    struct FakeTransport {
        sent: Arc<Mutex<Vec<BaselineFrame>>>,
        reply: Option<u8>,
        next: Option<BaselineFrame>,
    }

    impl OmciTransport for FakeTransport {
        fn send(&mut self, frame: &BaselineFrame) -> std::io::Result<()> {
            self.sent.lock().unwrap().push(*frame);
            if let Some(code) = self.reply {
                let mut payload = [0; 32];
                payload[0] = code;
                self.next = Some(BaselineFrame::new(
                    frame.transaction_id,
                    0x39,
                    frame.class_id,
                    frame.instance_id,
                    payload,
                ));
            }
            Ok(())
        }

        fn receive(&mut self) -> std::io::Result<Option<BaselineFrame>> {
            Ok(self.next.take())
        }
    }

    #[test]
    fn handle_ipc_rejects_malformed_json_as_not_sent() {
        let (peer, _other) = UnixStream::pair().unwrap();
        let states = super::super::service::States::default();
        let response = handle_ipc("{invalid", &states, &peer);
        assert_eq!(response["status"], "not_sent");
    }

    #[test]
    fn start_ubus_rejects_unconfirmed_identity() {
        let states = super::super::service::States::default();
        let jobs = fttr_jobs::Jobs::with_shutdown(Arc::new(AtomicBool::new(false)));
        let reply = start_ubus(
            Command {
                onu_id: 1,
                serial: "TEST00000001".into(),
                generation: 7,
            },
            &states,
            &jobs,
        )
        .unwrap();
        assert!(matches!(reply, fttr_api::JobStartReply::Error(_)));
    }

    #[test]
    fn execute_respects_deadline_identity_and_single_shot_outcomes() {
        let cancel = Arc::new(AtomicBool::new(false));

        // Expired deadline must not transmit anything.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let res = execute_with_transport(
            FakeTransport {
                sent: sent.clone(),
                reply: Some(0),
                next: None,
            },
            Instant::now() - Duration::from_secs(1),
            cancel.clone(),
            || true,
        );
        assert_eq!(res["status"], "not_sent");
        assert!(sent.lock().unwrap().is_empty());

        // Stale identity must not transmit anything.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let res = execute_with_transport(
            FakeTransport {
                sent: sent.clone(),
                reply: Some(0),
                next: None,
            },
            Instant::now() + Duration::from_secs(5),
            cancel.clone(),
            || false,
        );
        assert_eq!(res["status"], "not_sent");
        assert!(sent.lock().unwrap().is_empty());

        // Accepted response sends exactly once with ONU-G Reboot (0x59).
        let sent = Arc::new(Mutex::new(Vec::new()));
        let res = execute_with_transport(
            FakeTransport {
                sent: sent.clone(),
                reply: Some(0),
                next: None,
            },
            Instant::now() + Duration::from_secs(5),
            cancel.clone(),
            || true,
        );
        assert_eq!(res["status"], "success");
        assert_eq!(sent.lock().unwrap().len(), 1);
        assert_eq!(sent.lock().unwrap()[0].message_type, 0x59);

        // Non-zero OMCI result code is reported as rejected.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let res = execute_with_transport(
            FakeTransport {
                sent: sent.clone(),
                reply: Some(1),
                next: None,
            },
            Instant::now() + Duration::from_secs(5),
            cancel.clone(),
            || true,
        );
        assert_eq!(res["status"], "rejected");
        assert_eq!(sent.lock().unwrap().len(), 1);

        // Missing response is uncertain and must never retry.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let res = execute_with_transport(
            FakeTransport {
                sent: sent.clone(),
                reply: None,
                next: None,
            },
            Instant::now() + Duration::from_millis(80),
            cancel,
            || true,
        );
        assert_eq!(res["status"], "unknown");
        assert_eq!(sent.lock().unwrap().len(), 1);
    }
}
