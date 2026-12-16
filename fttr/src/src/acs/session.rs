//! CWMP session semantics, independent of HTTP framing and socket ownership.
use super::{
    connection_request_proof, error_result,
    http::{Reply, Request},
    now, soap, token, Device, Server, State, TaskState,
};
use std::io;
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;
use tokio::sync::Notify;

const FOLLOWUP_WINDOW: Duration = Duration::from_millis(600);
const CAPACITY_RETRY: Duration = Duration::from_millis(50);
const MAX_FOLLOWUPS: usize = 8;

pub(super) enum Action {
    Reply(Reply),
    Followup(Followup),
}

impl From<Reply> for Action {
    fn from(reply: Reply) -> Self {
        Self::Reply(reply)
    }
}

pub(super) struct Followup {
    device: String,
    cookie: String,
    endpoint: String,
    legacy: Option<Arc<Server>>,
    close: bool,
    ready: Arc<Notify>,
    deadline: tokio::time::Instant,
}

#[derive(Clone)]
pub(super) struct PendingFollowup {
    task: u64,
    ready: std::sync::Weak<Notify>,
}

impl Followup {
    pub(super) async fn wait(&self, waiting_capacity: bool) {
        let until = if waiting_capacity {
            self.deadline
                .min(tokio::time::Instant::now() + CAPACITY_RETRY)
        } else {
            self.deadline
        };
        tokio::select! {
            _ = self.ready.notified() => (),
            _ = tokio::time::sleep_until(until) => (),
            _ = crate::runtime::cancelled() => (),
        }
    }

    pub(super) fn resume(self, server: &Server) -> Action {
        let mut state = server.state.lock().unwrap();
        // A new Inform, endpoint change, or reset must not let an old HTTP
        // request dispatch into (or end) the replacement session.
        if !state
            .followups
            .get(&self.device)
            .and_then(|current| current.ready.upgrade())
            .is_some_and(|current| Arc::ptr_eq(&current, &self.ready))
        {
            return Reply::empty(204).into();
        }
        let stopping = server.stopping.load(Ordering::Acquire)
            || self
                .legacy
                .as_ref()
                .is_some_and(|s| s.stopping.load(Ordering::Acquire))
            || crate::runtime::is_stopping();
        let Some(known) = state
            .devices
            .get(&self.device)
            .filter(|d| d.endpoint_id == self.endpoint)
        else {
            state.followups.remove(&self.device);
            return Reply::empty(204).into();
        };
        if !state
            .sessions
            .get(&self.cookie)
            .is_some_and(|(device, _, _)| *device == self.device)
        {
            state.followups.remove(&self.device);
            return Reply::empty(204).into();
        }
        let namespace = known.namespace.clone();
        let head = state
            .tasks
            .values()
            .find(|task| task.device == self.device && task.state == TaskState::Queued)
            .map(|task| task.id);
        // Real queued work takes priority over both operation completion and timeout.
        let response = if stopping || head.is_none() {
            Ok(None)
        } else {
            state.next(&self.device, &namespace)
        };
        match response {
            Ok(Some(rpc)) => {
                if server.save(&state).is_err() {
                    rpc.undo.restore(&mut state);
                    state.close_cwmp_activity(&self.device);
                    return Reply::empty(503).into();
                }
                state.followups.remove(&self.device);
                state.note_rpc_dispatch(&self.device, &self.cookie, rpc.undo.id);
                state.note_cwmp_activity(&self.device, false);
                Reply {
                    code: 200,
                    body: rpc.xml,
                    cookie: None,
                    close: self.close,
                }
                .into()
            }
            Ok(None)
                if !stopping
                    && tokio::time::Instant::now() < self.deadline
                    && head.is_some_and(|id| state.waiting_capacity(id)) =>
            {
                Action::Followup(self)
            }
            result => {
                state.close_cwmp_activity(&self.device);
                Reply::empty(if result.is_ok() { 204 } else { 400 }).into()
            }
        }
    }
}

impl State {
    pub(super) fn notify_followup(&self, device: &str) {
        if let Some(ready) = self
            .followups
            .get(device)
            .and_then(|pending| pending.ready.upgrade())
        {
            ready.notify_one();
        }
    }

    pub(super) fn finish_followup(&self, device: &str, task: u64) -> bool {
        // A completed RPC ID belongs to at most one parked response. An old
        // operation cannot wake a later response after a new Inform or RPC.
        let Some(ready) = self
            .followups
            .get(device)
            .filter(|pending| pending.task == task)
            .and_then(|pending| pending.ready.upgrade())
        else {
            return false;
        };
        ready.notify_one();
        true
    }

    pub(super) fn cancel_followup(&mut self, device: &str) {
        self.notify_followup(device);
        self.followups.remove(device);
    }

    fn note_rpc_dispatch(&mut self, device: &str, session: &str, task: u64) {
        connection_request_proof::dispatched(self, device, session, task);
        super::recovery::dispatched(self, device, task, session);
    }
}

pub(super) struct Session {
    peer: String,
    device: Option<String>,
    cookie: Option<String>,
}

impl Session {
    pub(super) fn new(peer: String) -> Self {
        Self {
            peer,
            device: None,
            cookie: None,
        }
    }

    pub(super) fn handle(&mut self, server: &Server, req: Request) -> Action {
        match self.process(server, req) {
            Ok(reply) => reply,
            Err(error) => {
                eprintln!("[ACS] peer={} CWMP request rejected: {error}", self.peer);
                Reply::empty(400).into()
            }
        }
    }

    fn process(&mut self, server: &Server, req: Request) -> io::Result<Action> {
        server.requests.fetch_add(1, Ordering::Relaxed);
        let matches = |s: &Server| {
            super::path_allowed(s, &req.path)
                && super::http::auth_matches(
                    s.auth.as_deref(),
                    req.headers.get("authorization").map(String::as_str),
                )
        };
        let legacy = if matches(server) {
            None
        } else {
            server
                .legacy
                .lock()
                .unwrap()
                .iter()
                .find(|s| matches(s))
                .cloned()
        };
        let policy = legacy.as_deref().unwrap_or(server);
        if !super::path_allowed(policy, &req.path) {
            return Ok(Reply::empty(404).into());
        }
        if !matches(policy) {
            return Ok(Reply::empty(401).into());
        }
        let mut state = server.state.lock().unwrap();
        state.expire();
        // Revalidate even an established connection after reset/session expiry.
        if self
            .cookie
            .as_ref()
            .is_some_and(|key| !state.sessions.contains_key(key))
        {
            self.device = None;
            self.cookie = None;
        }
        if self.device.is_none() {
            let cookie = req.headers.get("cookie").and_then(|value| {
                value
                    .split(';')
                    .find_map(|part| part.trim().strip_prefix("fttr_session="))
            });
            self.device = cookie
                .and_then(|key| state.sessions.get_mut(key))
                .filter(|(_, peer, _)| *peer == self.peer)
                .map(|(device, _, at)| {
                    *at = now();
                    device.clone()
                });
            if self.device.is_some() {
                self.cookie = cookie.map(str::to_owned);
            }
        }
        if req
            .message
            .as_ref()
            .is_none_or(|message| message.method != "Inform")
            && self.device.as_ref().is_some_and(|id| {
                state
                    .devices
                    .get(id)
                    .is_none_or(|device| device.endpoint_id != policy.endpoint_id)
            })
        {
            return Ok(Reply::empty(400).into());
        }
        if req.message.as_ref().is_none_or(|m| m.method != "Inform") {
            if self.device.as_ref().is_some_and(|device| {
                state
                    .followups
                    .get(device)
                    .and_then(|pending| pending.ready.upgrade())
                    .is_some()
            }) {
                return Ok(Reply::empty(409).into());
            }
            if let Some((_, _, at)) = self
                .cookie
                .as_ref()
                .and_then(|key| state.sessions.get_mut(key))
            {
                *at = now();
            }
        }
        let mut cookie = None;
        let mut dispatch = None;
        let mut write_response = None;
        let mut dispatch_error = None;
        let mut followup = None;
        let mut changed = false;
        let response = if req.message.is_none() {
            let Some(device) = &self.device else {
                return Ok(Reply::empty(400).into());
            };
            let Some(known) = state.devices.get(device) else {
                return Ok(Reply::empty(400).into());
            };
            let namespace = known.namespace.clone();
            super::recovery::schedule(&mut state, device, self.cookie.as_deref());
            state.next(device, &namespace)?.map(|rpc| {
                dispatch = Some(rpc.undo);
                changed = true;
                rpc.xml
            })
        } else {
            let message = req.message.unwrap();
            match message.method.as_str() {
                "Inform" => {
                    if message.serial.is_empty() || message.serial.len() > 128
                        || message.oui.len() != 6 || !message.oui.bytes().all(|b| b.is_ascii_hexdigit())
                        || message.product.len() > 128
                    { return Ok(Reply::empty(400).into()); }
                    let device = format!("{}:{}:{}", message.oui.to_ascii_uppercase(), message.product, message.serial);
                    if state.devices.len() >= 64 && !state.devices.contains_key(&device) {
                        return Ok(Reply::empty(503).into());
                    }
                    if server.stopping.load(Ordering::Acquire) { return Ok(Reply::empty(503).into()); }
                    let key = token()?;
                    for task in state.tasks.values_mut().filter(|t| t.device == device && t.state == TaskState::Sent) {
                        task.state = TaskState::Unknown;
                        task.result = Some(error_result("new Inform before RPC response"));
                        task.release_request();
                    }
                    state.sessions.retain(|_, (id, _, _)| *id != device);
                    state.sessions.insert(key.clone(), (device.clone(), self.peer.clone(), now()));
                    state.cancel_followup(&device);
                    state.note_cwmp_activity(&device, true);
                    state.release_terminal_dispatches();
                    super::recovery::prune(&mut state);
                    cookie = Some(format!("fttr_session={key}; Path={}; HttpOnly; SameSite=Strict", super::cookie_path(policy)));
                    let tree_revision = state.devices.get(&device).map_or(0, |old| {
                        let changed = old.endpoint_id != policy.endpoint_id || old.peer != self.peer
                            || message.data["events"].as_array().is_some_and(|events| events.iter().any(|event| {
                                matches!(event.as_str(), Some("0 BOOTSTRAP" | "1 BOOT" | "4 VALUE CHANGE"))
                            }));
                        old.tree_revision + u64::from(changed)
                    });
                    state.devices.insert(device.clone(), Device {
                        serial: message.serial, oui: message.oui, product_class: message.product,
                        peer: self.peer.clone(), namespace: message.namespace.clone(), last_inform: now(),
                        endpoint_id: policy.endpoint_id.clone(), inform: serde_json::to_value(message.data).map_err(io::Error::other)?,
                        tree_revision,
                    });
                    if let Some(mut proof) = state.connection_request_proofs.remove(&device) {
                        if let Some(attempt) = proof.inform(&state.devices[&device], &key) {
                            state.note_connection_request_event(&device, attempt);
                        }
                        if proof.current(&state.devices[&device], &proof.config()) {
                            state.connection_request_proofs.insert(device.clone(), proof);
                        }
                    }
                    self.cookie = Some(key);
                    crate::provisioning::controller::wake_device(&device);
                    self.device = Some(device);
                    super::connection_request::wake();
                    changed = true;
                    Some(soap::envelope(&message.namespace, &message.id,
                        "<cwmp:InformResponse><MaxEnvelopes>1</MaxEnvelopes></cwmp:InformResponse>"))
                }
                "GetRPCMethods" => Some(soap::envelope(&message.namespace, &message.id,
                    "<cwmp:GetRPCMethodsResponse><MethodList soap-enc:arrayType=\"xsd:string[3]\"><string>Inform</string><string>GetRPCMethods</string><string>TransferComplete</string></MethodList></cwmp:GetRPCMethodsResponse>")),
                "TransferComplete" if self.device.is_some() => Some(soap::envelope(
                    &message.namespace, &message.id, "<cwmp:TransferCompleteResponse/>")),
                _ => {
                    let Some(device) = &self.device else { return Ok(Reply::empty(400).into()); };
                    let namespace = message.namespace.clone();
                     let recovery = super::recovery::consume(server, &mut state, device, self.cookie.as_deref(), &policy.endpoint_id, &message)?;
                     if matches!(recovery, super::recovery::Consumed::CheckpointFailed) {
                         state.close_cwmp_activity(device);
                         return Ok(Reply::empty(503).into());
                     }
                     if matches!(recovery, super::recovery::Consumed::No) {
                          let id = message.id.strip_prefix("fttr-").and_then(|id| id.parse::<u64>().ok());
                         write_response = id.and_then(|id| {
                            state.tasks.get(&id).filter(|task| task.device == *device && task.checkpoint_write())?;
                            Some((id, state.intents.get(&id).cloned()))
                          });
                          state.response(device, message)?;
                          if let Some((id, _)) = &write_response {
                              super::recovery::bind_receipt(&mut state, *id, device, self.cookie.as_deref());
                          }
                          changed = true;
                          followup = id.filter(|id| {
                              state.results.get(id).is_some_and(|info| info.protected)
                                  && state.tasks.get(id).is_some_and(|task| {
                                     matches!(task.state, TaskState::Completed | TaskState::Fault)
                                 })
                         });
                    }
                    if let Some(session) = &self.cookie {
                        connection_request_proof::completed(&mut state, device, session);
                    }
                     super::recovery::schedule(&mut state, device, self.cookie.as_deref());
                     match state.next(device, &namespace) {
                         Ok(rpc) => rpc.map(|rpc| { changed = true; dispatch = Some(rpc.undo); rpc.xml }),
                        Err(error) => { dispatch_error = Some(error); None }
                    }
                }
            }
        };
        if changed && server.save(&state).is_err() {
            if let Some(undo) = dispatch {
                undo.restore(&mut state);
            }
            if let Some((id, intent)) = write_response {
                if let Some(intent) = intent {
                    state.intents.insert(id, intent);
                }
                let task = state
                    .tasks
                    .get_mut(&id)
                    .expect("responding task retained under lock");
                task.state = TaskState::Unknown;
                task.result = Some(error_result(
                    "write response observed, but its checkpoint could not be committed",
                ));
                state
                    .results
                    .insert(id, super::retention::ResultInfo::protected());
                super::connection_request::wake();
            }
            return Ok(Reply::empty(503).into());
        }
        if let Some(error) = dispatch_error {
            return Err(error);
        }
        if let (Some(device), Some(session), Some(undo)) = (&self.device, &self.cookie, &dispatch) {
            state.note_rpc_dispatch(device, session, undo.id);
        }
        // Do not close a connection solely because it has carried many RPCs:
        // the response may contain another RPC, whose reply the CPE must send
        // in this same CWMP session. Idle sockets remain bounded by HTTP timeouts.
        let close_socket = req
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        if let Some(task) = followup.filter(|_| {
            response.is_none()
                && !server.stopping.load(Ordering::Acquire)
                && !policy.stopping.load(Ordering::Acquire)
        }) {
            state
                .followups
                .retain(|_, pending| pending.ready.strong_count() != 0);
            if let (Some(device), Some(session)) = (&self.device, &self.cookie) {
                if state.followups.len() < MAX_FOLLOWUPS {
                    let ready = Arc::new(Notify::new());
                    state.followups.insert(
                        device.clone(),
                        PendingFollowup {
                            task,
                            ready: Arc::downgrade(&ready),
                        },
                    );
                    if state
                        .tasks
                        .values()
                        .any(|t| t.device == *device && t.state == TaskState::Queued)
                    {
                        ready.notify_one();
                    }
                    state.note_cwmp_activity(device, false);
                    return Ok(Action::Followup(Followup {
                        device: device.clone(),
                        cookie: session.clone(),
                        endpoint: policy.endpoint_id.clone(),
                        legacy,
                        close: close_socket,
                        ready,
                        deadline: tokio::time::Instant::now() + FOLLOWUP_WINDOW,
                    }));
                }
            }
        }
        if let Some(device) = &self.device {
            if response.is_none() {
                state.close_cwmp_activity(device);
            } else {
                state.note_cwmp_activity(device, false);
            }
        }
        let close = response.is_none() || close_socket;
        Ok(Reply {
            code: if response.is_some() { 200 } else { 204 },
            body: response.unwrap_or_default(),
            cookie,
            close,
        }
        .into())
    }
}
