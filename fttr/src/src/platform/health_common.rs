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

enum WorkerEffect {
    Probe,
    Responsive,
    RebootAccepted,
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
            Ok(if ok {
                WorkerEffect::Responsive
            } else {
                WorkerEffect::Probe
            })
        }
        inventory::WorkerRequest::Fec(request) => {
            // Explicit diagnostics can outlive the liveness deadline; close the VPORT
            // until the following liveness GET confirms the ONU is still responsive.
            collector.interrupt_upload();
            gate.close()?;
            let result = fec::run(platform, &request, Some(cancellation.clone()));
            let _ = request.reply.send(result);
            Ok(WorkerEffect::Probe)
        }
        inventory::WorkerRequest::Attribute(request) => {
            collector.interrupt_upload();
            gate.close()?;
            let result = attribute_probe::run(platform, &request, Some(cancellation.clone()));
            let _ = request.reply.send(result);
            Ok(WorkerEffect::Probe)
        }
        inventory::WorkerRequest::Mib(request) => {
            collector.interrupt_upload();
            gate.close()?;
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
            let _ = request.reply.send(result);
            Ok(WorkerEffect::Probe)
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
                    last_response = Instant::now();
                    record_liveness(Some(evidence), Some(last_response));
                    let _ = gate.responsive(last_response);
                }
                WorkerEffect::Probe => next_get = Instant::now(),
            }
        }
        if Instant::now() >= next_get {
            match session.with_timeout(Duration::from_secs(4), |session| {
                session.get(256, 0, 0x8000)
            }) {
                Ok(_) => {
                    last_response = Instant::now();
                    record_liveness(Some(evidence), Some(last_response));
                    if gate.responsive(last_response)? {
                        println!(
                            "VERIFIED_LINK_ENABLED interface={iface} OMCI_GET=true watch=true; management/Wi-Fi requires separate verification"
                        );
                    }
                    if next_telemetry.is_none() {
                        next_telemetry = Some(last_response);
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
