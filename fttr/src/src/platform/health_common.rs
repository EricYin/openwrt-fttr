//! Shared serialized OMCI liveness monitor, `WorkerRequest` dispatcher, and
//! `PortGate` carrier controller reused across OLT platforms (AN4475-G2, TYFZA1,
//! and future backends).
//!
//! Keeping this monitor in one place eliminates drift between platform health loops
//! (such as request draining, reboot gate-closure, segmented telemetry scheduling,
//! and stale-registration checks).

use crate::{
    controller::{
        attribute_probe, fec,
        health::{mark_watch_lost, record_liveness, OmciEvidence},
        inventory, omci_mailbox, onu_reboot, service, telemetry,
    },
    platform::{
        context::PlatformContext,
        openwrt::{onu_lock::lock_onu, port_gate::PortGate, wake::Wake},
    },
    pon_engine::omci::OmciSession,
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Receiver,
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub(crate) const PORT_STALE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const WATCH_LOSS_TIMEOUT: Duration = Duration::from_secs(30);

/// Platform-specific hooks for [`watch_omci_liveness`].
pub(crate) struct WatchConfig<F>
where
    F: Fn(bool) -> io::Result<()> + Send + Sync + 'static,
{
    pub thread_name: &'static str,
    pub label: &'static str,
    pub supports_omci_mailbox: bool,
    pub set_port_up: F,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkerEffect {
    Probe,
    Responsive,
    RebootAccepted,
}

/// Shared diagnostic policy across health monitors: a successful read-only
/// exchange counts as fresh liveness evidence, while a failure triggers an
/// immediate probe. Only an accepted/uncertain reboot closes the port eagerly;
/// otherwise `PortGate`'s stale deadline remains the fail-closed backstop.
fn diagnostic_effect(ok: bool) -> WorkerEffect {
    if ok {
        WorkerEffect::Responsive
    } else {
        WorkerEffect::Probe
    }
}

/// Records fresh OMCI evidence only after `PortGate` accepts the response.
/// When the gate transitions from closed to open, logs `VERIFIED_LINK_ENABLED`
/// and initializes the telemetry schedule uniformly for both periodic GETs and
/// diagnostic exchanges.
///
/// Returns `Ok(false)` when `cancellation` fired during a failing gate switch
/// so callers exit cleanly without duplicating cancellation checks.
fn record_responsive(
    gate: &PortGate,
    evidence: Option<&Mutex<OmciEvidence>>,
    cancellation: &AtomicBool,
    iface: &str,
    last_response: &mut Instant,
    next_telemetry: &mut Option<Instant>,
    now: Instant,
) -> io::Result<bool> {
    let opened = match gate.responsive(now) {
        Ok(opened) => opened,
        Err(_) if cancellation.load(Ordering::Acquire) => return Ok(false),
        Err(error) => return Err(error),
    };
    *last_response = now;
    record_liveness(evidence, Some(now));
    if opened {
        println!(
            "VERIFIED_LINK_ENABLED interface={iface} OMCI_GET=true watch=true; management/Wi-Fi requires separate verification"
        );
    }
    if next_telemetry.is_none() {
        *next_telemetry = Some(now);
    }
    Ok(true)
}

/// Dispatch one request on the monitor that owns this ONU's OMCI transport.
fn dispatch_worker_request(
    platform: PlatformContext,
    id: u8,
    request: inventory::WorkerRequest,
    cancellation: &Arc<AtomicBool>,
    supports_omci_mailbox: bool,
    gate: &PortGate,
    collector: &mut telemetry::Collector,
) -> io::Result<WorkerEffect> {
    match request {
        inventory::WorkerRequest::Reboot(request) => {
            collector.interrupt_upload();
            if onu_reboot::handle_worker(platform, request, cancellation.clone(), || gate.close())?
            {
                Ok(WorkerEffect::RebootAccepted)
            } else {
                Ok(WorkerEffect::Probe)
            }
        }
        inventory::WorkerRequest::OmciMailbox(request) => {
            if !supports_omci_mailbox {
                let _ = request.reply.send(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "OMCI mailbox is unavailable on this platform",
                )));
                return Ok(WorkerEffect::Probe);
            }
            let result = omci_mailbox::execute(platform, &request, cancellation.clone());
            let ok = result.is_ok();
            let _ = request.reply.send(result);
            Ok(diagnostic_effect(ok))
        }
        inventory::WorkerRequest::Fec(request) => {
            collector.interrupt_upload();
            let result = fec::run(platform, &request, Some(cancellation.clone()));
            let ok = result.is_ok();
            let _ = request.reply.send(result);
            Ok(diagnostic_effect(ok))
        }
        inventory::WorkerRequest::Attribute(request) => {
            collector.interrupt_upload();
            let result = attribute_probe::run(platform, &request, Some(cancellation.clone()));
            let ok = result.is_ok();
            let _ = request.reply.send(result);
            Ok(diagnostic_effect(ok))
        }
        inventory::WorkerRequest::Mib(request) => {
            collector.interrupt_upload();
            let result = if Instant::now() >= request.deadline {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MIB request expired before monitor became ready",
                ))
            } else {
                inventory::read_owned(
                    platform,
                    id,
                    request.tables,
                    Some(cancellation.clone()),
                    request.deadline,
                    request.progress,
                    request.registration,
                )
            };
            let ok = result.is_ok();
            let _ = request.reply.send(result);
            Ok(diagnostic_effect(ok))
        }
    }
}

/// Shared OMCI liveness and VPORT carrier gating loop for platforms whose OMCI
/// transport runs through `PlatformContext::transport`.
///
/// Uses a read-only [`PlatformContext::omcc_session`] (never revokes business
/// forwarding on exit).
pub(crate) fn watch_omci_liveness<F>(
    platform: PlatformContext,
    id: u8,
    cancellation: Arc<AtomicBool>,
    requests: &Receiver<inventory::WorkerRequest>,
    wake: Arc<Wake>,
    evidence: &Mutex<OmciEvidence>,
    config: WatchConfig<F>,
) -> io::Result<()>
where
    F: Fn(bool) -> io::Result<()> + Send + Sync + 'static,
{
    let _owner = lock_onu(id)?;
    let serial = service::onu_serial(id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "ONU identity unavailable"))?;
    let _omcc = platform.omcc_session(id)?;
    let _channel = platform.channel(id, 0)?;
    let set_port_up = config.set_port_up;
    // Begin closed and reopen only after a fresh OMCI liveness GET succeeds.
    let gate = PortGate::new(
        config.thread_name,
        config.label,
        PORT_STALE_TIMEOUT,
        cancellation.clone(),
        move |up| {
            if up {
                crate::omci_auth::admit(id, || set_port_up(true))
            } else {
                set_port_up(false)
            }
        },
    )?;
    let management = crate::provisioning::health_watch::subscribe(&serial, wake.clone());
    let mut session = OmciSession::new(platform.transport(id)?);
    session.guard_registration(move || service::operation_confirmed(id));
    session.cancel_when(cancellation.clone());
    let mut collector = telemetry::Collector::new(platform, id, cancellation.clone());
    let mut next_get = Instant::now();
    let mut next_telemetry = None;
    let mut last_response = Instant::now();
    let iface = platform.resources().interface(id).unwrap_or("unmapped");

    loop {
        wake.drain();
        if cancellation.load(Ordering::Acquire) {
            return Ok(());
        }
        if !service::operation_confirmed(id)
            || service::onu_serial(id).as_deref() != Some(serial.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ONU registration changed",
            ));
        }
        if management.changed() {
            return Err(io::Error::other("OMCI management configuration changed"));
        }
        while let Ok(request) = requests.try_recv() {
            if cancellation.load(Ordering::Acquire) {
                return Ok(());
            }
            match dispatch_worker_request(
                platform,
                id,
                request,
                &cancellation,
                config.supports_omci_mailbox,
                &gate,
                &mut collector,
            )? {
                WorkerEffect::RebootAccepted => return Ok(()),
                WorkerEffect::Responsive => {
                    if !record_responsive(
                        &gate,
                        Some(evidence),
                        &cancellation,
                        iface,
                        &mut last_response,
                        &mut next_telemetry,
                        Instant::now(),
                    )? {
                        return Ok(());
                    }
                    next_get = last_response + Duration::from_secs(5);
                }
                WorkerEffect::Probe => next_get = Instant::now(),
            }
        }
        if Instant::now() >= next_get {
            match session.with_timeout(Duration::from_secs(4), |session| {
                session.get(256, 0, 0x8000)
            }) {
                Ok(_) => {
                    if !record_responsive(
                        &gate,
                        Some(evidence),
                        &cancellation,
                        iface,
                        &mut last_response,
                        &mut next_telemetry,
                        Instant::now(),
                    )? {
                        return Ok(());
                    }
                }
                Err(_) if cancellation.load(Ordering::Acquire) => return Ok(()),
                Err(error) if last_response.elapsed() < WATCH_LOSS_TIMEOUT => {
                    eprintln!("ONU {id} OMCI liveness sample unavailable: {error}");
                }
                Err(error) => {
                    mark_watch_lost(Some(evidence));
                    return Err(error);
                }
            }
            next_get = Instant::now() + Duration::from_secs(5);
        }
        if gate.is_open() && next_telemetry.is_some_and(|deadline| Instant::now() >= deadline) {
            if last_response.elapsed() < Duration::from_secs(1) {
                // All telemetry transactions share this deadline, including MIB
                // discovery. Never let an automatic poll outlive fresh evidence.
                collector.refresh_bounded(last_response + Duration::from_secs(8));
                let completed = Instant::now();
                next_get = completed;
                next_telemetry = Some(
                    completed
                        + Duration::from_secs(if collector.upload_pending() { 5 } else { 30 }),
                );
            } else {
                // Refresh liveness before spending its remaining budget.
                next_get = Instant::now();
            }
        }
        wake.wait(&[], next_get.min(Instant::now() + Duration::from_secs(1)))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_responsive_updates_liveness_and_telemetry_only_after_gate_accepts() {
        let fail_open = Arc::new(AtomicBool::new(true));
        let switch_flag = fail_open.clone();
        let cancellation = Arc::new(AtomicBool::new(false));
        let gate = PortGate::new(
            "test-health-common",
            "TEST",
            Duration::from_secs(5),
            cancellation.clone(),
            move |up| {
                if up && switch_flag.load(Ordering::Acquire) {
                    Err(io::Error::other("admit rejected"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();

        let evidence = Mutex::new(OmciEvidence::default());
        let initial = Instant::now() - Duration::from_secs(10);
        let mut last_response = initial;
        let mut next_telemetry = None;

        // Failed open must leave last_response, evidence, and telemetry schedule untouched.
        let attempt = Instant::now();
        assert!(record_responsive(
            &gate,
            Some(&evidence),
            &cancellation,
            "fttr1",
            &mut last_response,
            &mut next_telemetry,
            attempt,
        )
        .is_err());
        assert_eq!(last_response, initial);
        assert!(next_telemetry.is_none());
        assert!(evidence.lock().unwrap().last_response.is_none());

        // Failed open while cancelled exits cleanly without mutating state.
        cancellation.store(true, Ordering::Release);
        assert!(!record_responsive(
            &gate,
            Some(&evidence),
            &cancellation,
            "fttr1",
            &mut last_response,
            &mut next_telemetry,
            attempt,
        )
        .unwrap());
        assert_eq!(last_response, initial);
        assert!(next_telemetry.is_none());
        cancellation.store(false, Ordering::Release);

        // Successful open updates liveness, opens the gate, and seeds next_telemetry.
        fail_open.store(false, Ordering::Release);
        let ok_at = Instant::now();
        assert!(record_responsive(
            &gate,
            Some(&evidence),
            &cancellation,
            "fttr1",
            &mut last_response,
            &mut next_telemetry,
            ok_at,
        )
        .unwrap());
        assert!(gate.is_open());
        assert_eq!(last_response, ok_at);
        assert_eq!(next_telemetry, Some(ok_at));
        assert_eq!(evidence.lock().unwrap().last_response, Some(ok_at));
    }

    #[test]
    fn diagnostic_effect_treats_ok_as_responsive_and_err_as_probe() {
        assert_eq!(diagnostic_effect(true), WorkerEffect::Responsive);
        assert_eq!(diagnostic_effect(false), WorkerEffect::Probe);
    }
}
