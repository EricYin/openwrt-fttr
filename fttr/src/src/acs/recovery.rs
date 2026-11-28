//! Read-only observation of the original write. A read never releases the write gate.
use super::{intent::Action, now, soap, State, Task, TaskState};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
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
    Observed(super::intent::Observation),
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

#[derive(Clone, Default)]
pub(super) struct Recovery {
    probes: BTreeMap<u64, Probe>,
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

pub(super) fn schedule(state: &mut State, device: &str) {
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

pub(super) fn dispatched(state: &mut State, id: u64, session: &str) {
    if let Some(probe) = state.recovery.probes.get_mut(&id) {
        probe.session = Some(session.into());
    }
}

pub(super) fn consume(
    state: &mut State,
    device: &str,
    session: Option<&str>,
    endpoint: &str,
    message: &soap::Message,
) -> io::Result<bool> {
    let Some(id) = message
        .id
        .strip_prefix("fttr-")
        .and_then(|s| s.parse().ok())
    else {
        return Ok(false);
    };
    let Some(probe) = state.recovery.probes.get(&id) else {
        return Ok(false);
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
    let evidence = if !current(state, id, device) {
        Evidence::NoReadback
    } else if message.method == "Fault" {
        Evidence::Fault
    } else {
        match state.intents[&probe.original].observe_set(probe.key_name, &message.data) {
            Ok(observation) => Evidence::Observed(observation),
            Err(_) => Evidence::KeyUnavailable,
        }
    };
    let original = probe.original;
    state.recovery.probes.remove(&id);
    state.tasks.remove(&id);
    state.results.remove(&id);
    state.release_dispatch(id);
    finish(
        state,
        original,
        evidence,
        matches!(
            evidence,
            Evidence::Observed(super::intent::Observation::Matching)
        ),
    );
    Ok(true)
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
    state
        .recovery
        .observations
        .retain(|id, _| state.tasks.get(id).is_some_and(Task::unresolved_write));
}

pub(super) fn strip_probes(state: &mut State) {
    for id in state.recovery.probes.keys() {
        state.tasks.remove(id);
        state.results.remove(id);
    }
}
