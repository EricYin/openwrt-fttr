//! Platform-selected evidence monitor. OMCI liveness is not GEM/CWMP readiness.
use crate::platform::{context::PlatformContext, openwrt::wake::Wake};
use std::{
    io,
    sync::mpsc::Receiver,
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::Instant,
};

#[derive(Clone, Copy, Default)]
pub(crate) struct OmciEvidence {
    pub last_response: Option<Instant>,
    pub watch_lost: bool,
}

impl OmciEvidence {
    pub fn responded(&mut self, now: Instant) {
        self.last_response = Some(now);
        self.watch_lost = false;
    }
}

/// Records validated OMCI liveness on a shared evidence slot, when present.
pub(crate) fn record_liveness(evidence: Option<&Mutex<OmciEvidence>>, response: Option<Instant>) {
    if let (Some(evidence), Some(response)) = (evidence, response) {
        if let Ok(mut evidence) = evidence.lock() {
            evidence.responded(response);
        }
    }
}

/// Marks the active watch as lost after the platform liveness deadline expires.
pub(crate) fn mark_watch_lost(evidence: Option<&Mutex<OmciEvidence>>) {
    if let Some(evidence) = evidence {
        if let Ok(mut evidence) = evidence.lock() {
            evidence.watch_lost = true;
        }
    }
}

/// Resumes a serialized liveness watchdog after a long OMCI operation.
/// Only a validated response resets `last_response`; any operation restarts the
/// watchdog budget from now, so a fresh GET is required when it returns.
#[allow(dead_code)] // Used by HM2004 health; shared for future platforms.
pub(crate) fn resume_after_omci(
    last_response: &mut Option<Instant>,
    watchdog_start: &mut Instant,
    responsive: bool,
    evidence: Option<&Mutex<OmciEvidence>>,
) -> Instant {
    let now = Instant::now();
    *last_response = responsive.then_some(now);
    *watchdog_start = now;
    record_liveness(evidence, *last_response);
    now
}

pub fn diagnostic() -> io::Result<()> {
    let platform = PlatformContext::detect().map_err(io::Error::other)?;
    platform.backend().health_diagnostic(platform)
}

pub(crate) fn watch(
    platform: PlatformContext,
    id: u8,
    cancellation: Arc<AtomicBool>,
    vendor: [u8; 4],
    requests: &Receiver<super::inventory::WorkerRequest>,
    wake: Arc<Wake>,
    evidence: &Mutex<OmciEvidence>,
) -> io::Result<()> {
    platform.resources().onu(id)?;
    platform
        .backend()
        .watch(platform, id, cancellation, vendor, requests, wake, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn transient_liveness_failures_do_not_mark_watch_lost() {
        let now = Instant::now();
        let evidence = Mutex::new(OmciEvidence::default());
        record_liveness(Some(&evidence), Some(now));
        assert_eq!(evidence.lock().unwrap().last_response, Some(now));
        assert!(!evidence.lock().unwrap().watch_lost);

        // A missing or failed sample never forges a response or loss flag.
        record_liveness(Some(&evidence), None);
        assert_eq!(evidence.lock().unwrap().last_response, Some(now));
        assert!(!evidence.lock().unwrap().watch_lost);

        // Only an explicit watchdog loss marks loss; a later response clears it.
        mark_watch_lost(Some(&evidence));
        assert!(evidence.lock().unwrap().watch_lost);
        record_liveness(Some(&evidence), Some(now + Duration::from_secs(1)));
        assert!(!evidence.lock().unwrap().watch_lost);
    }

    #[test]
    fn serialized_collection_resumes_watch_without_crediting_failed_reads() {
        // Given a collection longer than the health watchdog budget.
        let old = Instant::now() - Duration::from_secs(61);
        for responsive in [true, false] {
            let mut last_response = Some(old);
            let mut watchdog_start = old;
            // When the serialized OMCI operation returns.
            let next_get =
                resume_after_omci(&mut last_response, &mut watchdog_start, responsive, None);
            // Then a new health GET runs immediately with only validated liveness credited.
            assert_eq!(watchdog_start, next_get);
            assert_eq!(last_response, responsive.then_some(next_get));
            assert!(watchdog_start > old);
        }
    }
}
