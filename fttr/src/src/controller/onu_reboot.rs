//! Single-shot standard reboot dispatched through the owning ONU monitor.
use crate::pon_engine::omci::{session::SingleShotError, OmciSession};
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
    let mut session = OmciSession::new(transport);
    session.guard_registration(move || {
        peer.as_ref()
            .is_none_or(super::attribute_probe::peer_connected)
            && super::attribute_probe::identity_current(&states, id, &serial, generation)
    });
    session.cancel_when(cancellation);
    session.finish_before(work.deadline);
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
