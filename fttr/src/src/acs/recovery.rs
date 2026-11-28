//! Bounded readback, and durable settlement when a deferred Set receipt is verified.
use super::{
    intent::{Action, Observation as Readback},
    now, soap, Server, State, Task, TaskState,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

const MAX_PROBES: usize = 8;
const MAX_ATTEMPTS: u8 = 4;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    AwaitingRead,
    UnsupportedIntent,
    NoReadback,
    Fault,
    KeyUnavailable,
    Observed(Readback),
    CheckpointFailed,
    Uncorrelated,
    Applied,
}

#[derive(Clone, Serialize)]
pub(super) struct Observation {
    evidence: Evidence,
    attempts: u8,
    observed_at: Option<u64>,
    #[serde(skip)]
    retry_at: Option<Instant>,
}

#[derive(Clone)]
struct Probe {
    original: u64,
    epoch: u64,
    endpoint: String,
    session: Option<String>,
    key_name: &'static str,
}

#[derive(Clone)]
struct Origin {
    session: String,
    endpoint: String,
    epoch: u64,
    peer: IpAddr,
    optical_binding_mac: Option<String>,
}

#[derive(Clone, Default)]
pub(super) struct Recovery {
    probes: BTreeMap<u64, Probe>,
    writes: BTreeMap<u64, Origin>,
    pub(super) observations: BTreeMap<u64, Observation>,
}

fn finish(state: &mut State, original: u64, evidence: Evidence, terminal: bool) {
    let Some(observation) = state.recovery.observations.get_mut(&original) else {
        return;
    };
    observation.evidence = evidence;
    observation.observed_at = Some(now());
    observation.retry_at = (!terminal && observation.attempts < MAX_ATTEMPTS)
        .then(|| Instant::now() + Duration::from_secs(15 * (1 << observation.attempts.min(4))));
}

#[cfg(test)]
pub(super) fn retry_now(state: &mut State, id: u64) {
    state.recovery.observations.get_mut(&id).unwrap().retry_at = Some(Instant::now());
}

fn key_name(parameters: &[super::intent::Parameter]) -> Option<&'static str> {
    let first = parameters.first()?.name.as_str();
    let (prefix, key) = if first.starts_with("Device.") {
        ("Device.", "Device.ManagementServer.ParameterKey")
    } else if first.starts_with("InternetGatewayDevice.") {
        (
            "InternetGatewayDevice.",
            "InternetGatewayDevice.ManagementServer.ParameterKey",
        )
    } else {
        return None;
    };
    parameters
        .iter()
        .all(|p| p.name.starts_with(prefix) && p.name != key && !p.name.ends_with('.'))
        .then_some(key)
}

pub(super) fn schedule(state: &mut State, device: &str, session: Option<&str>) {
    if state.load_failure.is_some()
        || state.recovery.probes.len() >= MAX_PROBES
        || state.tasks.len() >= 256
        || state
            .tasks
            .values()
            .any(|t| t.device == device && t.state.is_active())
    {
        return;
    }
    let Some(original) = state
        .tasks
        .values()
        .find(|t| t.device == device && t.unresolved_write())
        .map(|t| t.id)
    else {
        return;
    };
    if state
        .periodic_inform
        .get(device)
        .is_some_and(|policy| policy.checking_interval_write(original))
    {
        return;
    }
    // Status=1 can expose staged values in the original session. Let that
    // session end; the worker can still queue a read for a new Inform.
    if state
        .intents
        .get(&original)
        .and_then(|i| i.deferred.as_ref())
        .is_some()
        && state
            .recovery
            .writes
            .get(&original)
            .is_some_and(|origin| Some(origin.session.as_str()) == session)
    {
        return;
    }
    let Some(known) = state.devices.get(device) else {
        return;
    };
    let Some(epoch) = crate::omci_auth::cwmp_epoch(device) else {
        return;
    };
    let status = state
        .recovery
        .observations
        .entry(original)
        .or_insert(Observation {
            evidence: Evidence::AwaitingRead,
            attempts: 0,
            observed_at: None,
            retry_at: Some(Instant::now()),
        });
    if status.retry_at.is_none_or(|at| Instant::now() < at) {
        return;
    }
    let Some(Action::Set { parameters }) = state.intents.get(&original).map(|i| &i.action) else {
        finish(state, original, Evidence::UnsupportedIntent, true);
        return;
    };
    let Some(key_name) = key_name(parameters) else {
        finish(state, original, Evidence::UnsupportedIntent, true);
        return;
    };
    let Some(id) = state.next_id.checked_add(1) else {
        return;
    };
    let names: Vec<_> = std::iter::once(key_name)
        .chain(parameters.iter().map(|p| p.name.as_str()))
        .collect();
    state.next_id = id;
    status.attempts += 1;
    status.retry_at = None;
    status.evidence = Evidence::AwaitingRead;
    state.tasks.insert(
        id,
        Task {
            id,
            device: device.into(),
            method: "GetParameterValues".into(),
            args: serde_json::json!({"names":names}),
            state: TaskState::Queued,
            created: now(),
            sent: None,
            result: None,
        },
    );
    state.recovery.probes.insert(
        id,
        Probe {
            original,
            epoch,
            endpoint: known.endpoint_id.clone(),
            session: None,
            key_name,
        },
    );
}

pub(super) fn current(state: &State, id: u64, device: &str) -> bool {
    state.recovery.probes.get(&id).is_none_or(|probe| {
        state
            .devices
            .get(device)
            .is_some_and(|known| known.endpoint_id == probe.endpoint)
            && crate::omci_auth::cwmp_epoch(device) == Some(probe.epoch)
            && state
                .tasks
                .get(&probe.original)
                .is_some_and(|t| t.device == device && t.unresolved_write())
    })
}

pub(super) fn dispatched(state: &mut State, device: &str, id: u64, session: &str) {
    if let Some(probe) = state.recovery.probes.get_mut(&id) {
        probe.session = Some(session.into());
    } else if matches!(
        state.intents.get(&id).map(|i| &i.action),
        Some(Action::Set { .. })
    ) {
        if let Some((known, epoch, peer, optical_binding_mac)) =
            state.devices.get(device).and_then(|known| {
                let task = &state.tasks[&id];
                let (epoch, optical_binding_mac) = identity(device)?;
                if epoch != 0 && task.args["_omci_auth_epoch"].as_u64() != Some(epoch) {
                    return None;
                }
                Some((known, epoch, known.peer.parse().ok()?, optical_binding_mac))
            })
        {
            state.recovery.writes.insert(
                id,
                Origin {
                    session: session.into(),
                    endpoint: known.endpoint_id.clone(),
                    epoch,
                    peer,
                    optical_binding_mac,
                },
            );
        }
    }
}

/// A persisted source is added only while accepting a Status=1 response on
/// the same session and authorization as the original Set. Old receipts and
/// writes without a response remain observation-only after an upgrade.
pub(super) fn bind_receipt(state: &mut State, id: u64, device: &str, session: Option<&str>) {
    let Some(origin) = state.recovery.writes.get(&id).filter(|origin| {
        session == Some(origin.session.as_str())
            && state.devices.get(device).is_some_and(|known| {
                known.endpoint_id == origin.endpoint
                    && known.peer.parse::<IpAddr>() == Ok(origin.peer)
            })
            && identity(device).is_some_and(|(epoch, mac)| {
                epoch == origin.epoch && mac == origin.optical_binding_mac
            })
    }) else {
        return;
    };
    if let Some(receipt) = state
        .intents
        .get_mut(&id)
        .and_then(|intent| intent.deferred.as_mut())
    {
        receipt.source_peer = Some(origin.peer);
        receipt
            .optical_binding_mac
            .clone_from(&origin.optical_binding_mac);
    }
}

pub(super) enum Consumed {
    No,
    Yes,
    CheckpointFailed,
}

pub(super) fn consume(
    server: &Server,
    state: &mut State,
    device: &str,
    session: Option<&str>,
    endpoint: &str,
    message: &soap::Message,
) -> io::Result<Consumed> {
    let Some(id) = message
        .id
        .strip_prefix("fttr-")
        .and_then(|s| s.parse().ok())
    else {
        return Ok(Consumed::No);
    };
    let Some(probe) = state.recovery.probes.get(&id) else {
        return Ok(Consumed::No);
    };
    if session.is_none()
        || probe.session.as_deref() != session
        || probe.endpoint != endpoint
        || !state
            .tasks
            .get(&id)
            .is_some_and(|t| t.device == device && t.state == TaskState::Sent)
        || !matches!(
            message.method.as_str(),
            "GetParameterValuesResponse" | "Fault"
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected CWMP recovery response",
        ));
    }
    let Some(intent) = state.intents.get(&probe.original) else {
        return Ok(Consumed::No);
    };
    let evidence = if !current(state, id, device) {
        Evidence::NoReadback
    } else if message.method == "Fault" {
        Evidence::Fault
    } else {
        match intent.observe_set(probe.key_name, &message.data) {
            Ok(observation) => Evidence::Observed(observation),
            Err(_) => Evidence::KeyUnavailable,
        }
    };
    let original = probe.original;
    let source = intent
        .deferred
        .as_ref()
        .filter(|receipt| receipt.source_peer.is_some());
    let settle = matches!(evidence, Evidence::Observed(Readback::Matching))
        && source.is_some_and(|receipt| {
            let known = &state.devices[device];
            known.peer.parse::<IpAddr>().ok() == receipt.source_peer
                && state.recovery.writes.get(&original).is_none_or(|origin| {
                    session != Some(origin.session.as_str())
                        && origin.endpoint == probe.endpoint
                        && origin.epoch == probe.epoch
                })
                && inform_matches_key(&known.inform, probe.key_name, &intent.parameter_key)
                && identity(device).is_some_and(|(epoch, mac)| {
                    epoch == probe.epoch && mac == receipt.optical_binding_mac
                })
        });
    let qualified_receipt = source.is_some();
    state.recovery.probes.remove(&id);
    state.tasks.remove(&id);
    state.results.remove(&id);
    state.release_dispatch(id);
    if settle {
        // Update under the ACS lock, and publish only after saving. No next
        // task can be admitted before this barrier, even on this HTTP POST.
        if !settle_set(server, state, original) {
            finish(state, original, Evidence::CheckpointFailed, false);
            return Ok(Consumed::CheckpointFailed);
        }
        finish(state, original, Evidence::Applied, true);
        return Ok(Consumed::Yes);
    }
    finish(
        state,
        original,
        if qualified_receipt && matches!(evidence, Evidence::Observed(Readback::Matching)) {
            Evidence::Uncorrelated
        } else {
            evidence
        },
        matches!(evidence, Evidence::Observed(Readback::MatchingUnverifiable))
            || (!qualified_receipt && matches!(evidence, Evidence::Observed(Readback::Matching))),
    );
    Ok(Consumed::Yes)
}

fn identity(device: &str) -> Option<(u64, Option<String>)> {
    let (epoch, optical_serial) = crate::omci_auth::cwmp_recovery_identity(device)?;
    let mac = match optical_serial {
        Some(serial) => Some(
            crate::provisioning::runtime_store::SecretMacKey::load()
                .ok()?
                .sign("cwmp-deferred-set-optical-binding", &serial),
        ),
        None => None,
    };
    Some((epoch, mac))
}

fn inform_matches_key(inform: &serde_json::Value, key_name: &str, key: &str) -> bool {
    inform["parameters"].as_array().is_some_and(|rows| {
        let mut keys = rows.iter().filter(|row| row["name"] == key_name);
        keys.next()
            .is_some_and(|row| row["value"] == key && row["type"] == "xsd:string")
            && keys.next().is_none()
    })
}

fn settle_set(server: &Server, state: &mut State, id: u64) -> bool {
    let intent = state.intents.remove(&id).expect("matched recovery intent");
    let task = state.tasks.get_mut(&id).expect("matched unresolved write");
    let previous = task.clone();
    task.state = TaskState::Completed;
    // This is derived evidence, not a fabricated original Status=0 response.
    task.result = Some(super::resources::Response::uncharged(serde_json::json!({
        "recovery": "verified_deferred_set"
    })));
    let mut info = state.results.get(&id).cloned().unwrap_or_default();
    info.completed_at = Some(now());
    info.status = "available".into();
    info.reason.clear();
    let previous_info = state.results.insert(id, info);
    if server.save(state).is_err() {
        state.intents.insert(id, intent);
        state.tasks.insert(id, previous);
        state.results.remove(&id);
        state.results.extend(previous_info.map(|info| (id, info)));
        return false;
    }
    state.recovery.writes.remove(&id);
    crate::provisioning::controller::wake_device(&previous.device);
    super::connection_request::wake();
    true
}

pub(super) fn prune(state: &mut State) {
    let stale: Vec<_> = state
        .recovery
        .probes
        .iter()
        .filter(|(id, probe)| {
            !state.tasks.get(id).is_some_and(|t| t.state.is_active())
                || !state
                    .tasks
                    .get(&probe.original)
                    .is_some_and(Task::unresolved_write)
        })
        .map(|(&id, p)| (id, p.original))
        .collect();
    for (id, original) in stale {
        state.recovery.probes.remove(&id);
        state.tasks.remove(&id);
        state.results.remove(&id);
        state.release_dispatch(id);
        finish(state, original, Evidence::NoReadback, false);
    }
    state.recovery.observations.retain(|id, observation| {
        state.tasks.get(id).is_some_and(|task| {
            task.unresolved_write() || matches!(observation.evidence, Evidence::Applied)
        })
    });
    state
        .recovery
        .writes
        .retain(|id, _| state.tasks.get(id).is_some_and(Task::checkpoint_write));
}

pub(super) fn strip_probes(state: &mut State) {
    for id in state.recovery.probes.keys() {
        state.tasks.remove(id);
        state.results.remove(id);
    }
}
