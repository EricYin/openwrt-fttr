//! Per-registration workers. Cancellation precedes teardown; tokens are never reused.
use crate::model::{BusinessPhase, BusinessStatus};
use crate::pon_engine::ploam::OnuState;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const REBOOT_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
pub(crate) struct State {
    pub generation: u64,
    pub phase: BusinessPhase,
    pub error: Option<String>,
    pub identity: Option<crate::model::OnuIdentity>,
    pub identity_at: Option<std::time::Instant>,
    pub mib: Option<std::sync::mpsc::SyncSender<super::inventory::WorkerRequest>>,
    pub wake: Option<Arc<crate::platform::openwrt::wake::Wake>>,
    pub reboot_until: Option<Instant>,
    pub omci_evidence: Arc<Mutex<super::health::OmciEvidence>>,
    #[cfg(feature = "device-hwtc")]
    pub private_info: Option<crate::devices::hwtc::PrivateInfo>,
}
impl State {
    pub fn reboot_pending(&self, now: Instant) -> bool {
        self.reboot_until.is_some_and(|deadline| now < deadline)
    }

    pub fn accepts_operations(&self) -> bool {
        !matches!(
            self.phase,
            BusinessPhase::Offline | BusinessPhase::Rebooting
        )
    }

    pub fn begin_reboot(&mut self, generation: u64, now: Instant) -> bool {
        if self.generation != generation || !self.accepts_operations() {
            return false;
        }
        self.phase = BusinessPhase::Rebooting;
        self.error = None;
        self.reboot_until = Some(now + REBOOT_GRACE);
        true
    }

    pub fn registered_business_status(
        &self,
        registration: OnuState,
        carrier: bool,
        management_ready: bool,
    ) -> BusinessStatus {
        let mut status = self.business_status(carrier, management_ready);
        if status.phase != BusinessPhase::Rebooting && registration != OnuState::O5Operation {
            status.phase = if registration == OnuState::O1Initial {
                BusinessPhase::Offline
            } else {
                BusinessPhase::NotStarted
            };
            status.error = None;
        }
        status
    }

    pub fn business_status(&self, carrier: bool, management_ready: bool) -> BusinessStatus {
        self.business_status_at(carrier, management_ready, Instant::now())
    }

    fn business_status_at(
        &self,
        carrier: bool,
        management_ready: bool,
        now: Instant,
    ) -> BusinessStatus {
        let phase = match self.phase {
            _ if self.reboot_pending(now) => BusinessPhase::Rebooting,
            BusinessPhase::Rebooting => BusinessPhase::Verifying,
            BusinessPhase::WanBootstrapPending => match (management_ready, carrier) {
                (true, true) => BusinessPhase::Verified,
                (true, false) => BusinessPhase::Verifying,
                (false, _) => BusinessPhase::WanBootstrapPending,
            },
            BusinessPhase::Verifying => {
                if carrier {
                    BusinessPhase::Verified
                } else {
                    BusinessPhase::Verifying
                }
            }
            BusinessPhase::NotStarted
            | BusinessPhase::CollectingIdentity
            | BusinessPhase::RetryingIdentity
            | BusinessPhase::Unsupported
            | BusinessPhase::Configuring
            | BusinessPhase::Verified
            | BusinessPhase::Retrying
            | BusinessPhase::Offline => self.phase,
        };
        BusinessStatus {
            phase,
            generation: self.generation,
            error: if matches!(phase, BusinessPhase::Offline | BusinessPhase::Rebooting) {
                None
            } else {
                self.error.clone()
            },
        }
    }
}
pub(crate) type States = Arc<Mutex<BTreeMap<u8, State>>>;

// Selection policy can change while an ONU remains registered (config reload).
// Keep unsupported workers cancellable and re-evaluate without resetting PLOAM
// or restarting healthy ONUs. No OMCI writes occur while waiting for permission.
fn wait_for_adapter(
    cancellation: &AtomicBool,
    mut select: impl FnMut() -> crate::devices::Adapter,
    mut unsupported: impl FnMut(),
) -> Option<crate::devices::Adapter> {
    while !cancellation.load(Ordering::Acquire) {
        let adapter = select();
        if cancellation.load(Ordering::Acquire) {
            return None;
        }
        if adapter.capabilities().business {
            return Some(adapter);
        }
        unsupported();
        for _ in 0..10 {
            if cancellation.load(Ordering::Acquire) {
                return None;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    None
}

pub(crate) struct Services {
    platform: crate::platform::context::PlatformContext,
    pub states: States,
    tokens: BTreeMap<u8, Arc<AtomicBool>>,
    password_ports: BTreeMap<
        u8,
        (
            crate::platform::context::PlatformContext,
            crate::omci_auth::password_exchange::Port,
        ),
    >,
}
impl Services {
    pub fn new(platform: crate::platform::context::PlatformContext, states: States) -> Self {
        Self {
            platform,
            states,
            tokens: BTreeMap::new(),
            password_ports: BTreeMap::new(),
        }
    }
    /// IDs whose accepted OMCI reboot is still inside the platform retirement
    /// window. Platform owners must retire their live registration promptly so
    /// service workers do not re-provision the old generation during reboot.
    pub fn reboot_pending(&self, now: Instant) -> Vec<u8> {
        self.states
            .lock()
            .map(|states| {
                states
                    .iter()
                    .filter_map(|(&id, state)| state.reboot_pending(now).then_some(id))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(crate) fn registration_identity(&self, id: u8) -> Option<fttr_api::OnuIdentity> {
        // An offline state may retain identity for a previous occupant.
        self.tokens.get(&id)?;
        self.states.lock().ok()?.get(&id)?.identity.clone()
    }

    pub fn stop(&mut self, id: u8) {
        if let Some(token) = self.tokens.remove(&id) {
            token.store(true, Ordering::Release);
        }
        crate::omci_auth::forget(id);
        self.password_ports.remove(&id);
        if let Some(state) = self.states.lock().unwrap().get_mut(&id) {
            // Keep `reboot_until` intact: platform owners hold a reboot-retired
            // slot reserved until the accepted reboot grace window expires.
            state.phase = BusinessPhase::Offline;
            state.error = None;
            state.mib = None;
            #[cfg(feature = "device-hwtc")]
            {
                state.private_info = None;
            }
            if let Some(wake) = state.wake.take() {
                wake.notify();
            }
        }
    }
    /// Cancel workers even when the hardware ONU inventory cannot be read.
    pub fn stop_all(&mut self) {
        let ids: Vec<_> = self.tokens.keys().copied().collect();
        for id in ids {
            self.stop(id);
        }
    }
    pub fn refresh_auth(&mut self) {
        let stale: Vec<_> = self
            .tokens
            .iter()
            .filter(|(_, token)| token.load(Ordering::Acquire))
            .map(|(&id, _)| id)
            .collect();
        for id in stale {
            if let Some(serial) = onu_serial(id) {
                self.start(id, serial[..4].to_owned());
            }
        }
    }
    // Run on the PLOAM owner after handling received frames and retiring slots.
    pub fn poll_password_requests(&mut self) {
        for (platform, port) in self.password_ports.values_mut() {
            port.poll(|frame| platform.send_ploam(frame));
        }
    }
    pub fn observe_password(&mut self, frame: &crate::pon_engine::ploam::PloamFrame) {
        if let Some((_, port)) = self.password_ports.get_mut(&frame.onu_id) {
            port.observe(frame);
        }
    }
    pub fn start(&mut self, id: u8, vendor: String) {
        self.stop(id);
        let platform = match self.platform.for_registration(id) {
            Ok(platform) => platform,
            Err(error) => {
                eprintln!("[-] ONU {id}: cannot bind service worker to registration: {error}");
                return;
            }
        };
        let generation = self
            .states
            .lock()
            .unwrap()
            .get(&id)
            .map_or(1, |state| state.generation + 1);
        let (mib, requests) = std::sync::mpsc::sync_channel(1);
        let evidence = Arc::new(Mutex::new(super::health::OmciEvidence::default()));
        self.states.lock().unwrap().insert(
            id,
            State {
                generation,
                phase: BusinessPhase::CollectingIdentity,
                mib: Some(mib),
                omci_evidence: evidence.clone(),
                ..State::default()
            },
        );
        let token = Arc::new(AtomicBool::new(false));
        self.tokens.insert(id, token.clone());
        let (port, password_client) =
            crate::omci_auth::password_exchange::channel(id, token.clone());
        self.password_ports.insert(id, (platform, port));
        let states = self.states.clone();
        let _ = thread::Builder::new()
            .name(format!("onu-{id}-svc"))
            .stack_size(256 * 1024)
            .spawn(move || {
            // A transient equipment-ID GET failure must not permanently classify
            // an otherwise supported device as unsupported for this generation.
            let identity = loop {
                let identity = super::inventory::collect(platform, id, token.clone()).unwrap_or_else(|error| crate::model::OnuIdentity {
                    errors: vec![error.to_string()], ..Default::default()
                });
                if token.load(Ordering::Acquire) { return; }
                if identity.equipment_id.is_some() { break identity; }
                if let Some(state) = states.lock().unwrap().get_mut(&id).filter(|state| state.generation == generation && state.accepts_operations()) {
                    state.identity = Some(identity);
                    state.identity_at = Some(std::time::Instant::now());
                    state.phase = BusinessPhase::RetryingIdentity;
                }
                for _ in 0..100 {
                    if token.load(Ordering::Acquire) { return; }
                    thread::sleep(Duration::from_millis(100));
                }
            };
            if token.load(Ordering::Acquire) { return; }
            if let Some(state) = states.lock().unwrap().get_mut(&id).filter(|state| state.generation == generation) {
                state.identity = Some(identity.clone());
                state.identity_at = Some(std::time::Instant::now());
            }
            let mut reported_unsupported = false;
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let unsupported_telemetry = CancelOnDrop(Arc::new(AtomicBool::new(false)));
            let Some(adapter) = wait_for_adapter(&token, || {
                let serial = super::service::onu_serial(id);
                crate::devices::select_with_serial(&vendor, &identity, serial.as_deref())
            }, || {
                if let Some(state) = states.lock().unwrap().get_mut(&id).filter(|state| state.generation == generation && state.accepts_operations()) {
                    state.phase = BusinessPhase::Unsupported;
                }
                if !reported_unsupported {
                    println!("[!] ONU {id} generation={generation} vendor={vendor}: identity collected; business profile unsupported; waiting for adapter policy change");
                    super::telemetry::start(platform, id, unsupported_telemetry.0.clone());
                    reported_unsupported = true;
                }
            }) else { return; };
            drop(unsupported_telemetry);
            let set = |phase: BusinessPhase, error: Option<String>| {
                let mut states = states.lock().unwrap();
                if token.load(Ordering::Acquire) { return; }
                if let Some(state) = states.get_mut(&id).filter(|state| state.generation == generation) {
                    state.phase = phase; state.error = error;
                    state.reboot_until = None;
                }
            };
            let mut wake = None;
            let mut auth_failures = 0;
            while !token.load(Ordering::Acquire) {
                set(BusinessPhase::Configuring, None);
                let result = (|| {
                    // Notification allocation failures use the normal supervisor retry.
                    if wake.is_none() {
                        let notification = Arc::new(crate::platform::openwrt::wake::Wake::new()?);
                        let mut states = states.lock().unwrap();
                        if token.load(Ordering::Acquire) { return Ok(()); }
                        if let Some(state) = states.get_mut(&id).filter(|state| state.generation == generation) {
                            state.wake = Some(notification.clone());
                        }
                        wake = Some(notification);
                    }
                    adapter.configure(platform, id, token.clone(), &password_client)
                    .and_then(|()| {
                        if token.load(Ordering::Acquire) { return Ok(()); }
                        let phase = adapter.verification_status();
                        println!("[+] ONU {id} generation={generation}: OMCI profile readback complete; {phase}; starting evidence monitor");
                        set(phase, None);
                        super::health::watch(platform, id, token.clone(), vendor.as_bytes().try_into().map_err(|_| std::io::Error::other("invalid vendor ID"))?, &requests, wake.as_ref().unwrap().clone(), &evidence)
                    })
                })();
                if token.load(Ordering::Acquire) { break; }
                // Wait for the platform owner to retire the registration, rather
                // than provisioning the old generation during an accepted reboot.
                while !token.load(Ordering::Acquire) && states.lock().unwrap().get(&id)
                    .is_some_and(|s| s.generation == generation && s.reboot_pending(Instant::now())) {
                    thread::sleep(Duration::from_millis(100));
                }
                if token.load(Ordering::Acquire) { break; }
                if let Err(error) = result {
                    eprintln!("[-] ONU {id} generation={generation} service retry: {error}");
                    set(BusinessPhase::Retrying, Some(error.to_string()));
                    if crate::omci_auth::exchange_failed(id) { auth_failures += 1; }
                    if error.kind() == std::io::ErrorKind::PermissionDenied || auth_failures >= 3 {
                        // A mismatch is stable for this registration and policy.
                        // Keep the worker cancellable; reload creates a new generation.
                        while !token.load(Ordering::Acquire) { thread::sleep(Duration::from_millis(100)); }
                        break;
                    }
                }
                for _ in 0..100 {
                    if token.load(Ordering::Acquire) { break; }
                    thread::sleep(Duration::from_millis(100));
                }
            }
            println!("[*] ONU {id} generation={generation} worker resources released");
        });
    }
}
static PON_ENGINE: std::sync::OnceLock<Arc<Mutex<crate::pon_engine::PonEngine>>> =
    std::sync::OnceLock::new();

pub(crate) fn init_pon_engine(engine: Arc<Mutex<crate::pon_engine::PonEngine>>) {
    let _ = PON_ENGINE.set(engine);
}

pub(crate) fn operation_confirmed(id: u8) -> bool {
    if let Some(engine) = PON_ENGINE.get() {
        if let Ok(guard) = engine.lock() {
            return guard.active_onus.iter().any(|onu| {
                onu.onu_id == id && onu.state == crate::pon_engine::ploam::OnuState::O5Operation
            });
        }
    }
    false
}

pub(crate) fn onu_serial(id: u8) -> Option<String> {
    if let Some(engine) = PON_ENGINE.get() {
        if let Ok(guard) = engine.lock() {
            return guard
                .active_onus
                .iter()
                .find(|onu| onu.onu_id == id)
                .map(|onu| onu.full_sn_str());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::State;
    use crate::model::{BusinessPhase, BusinessStatus};

    #[test]
    fn unsupported_worker_observes_policy_change_without_reregistration() {
        use crate::devices::Adapter;
        use std::cell::Cell;
        use std::sync::atomic::AtomicBool;

        let cancellation = AtomicBool::new(false);
        let allowed = Cell::new(false);
        let selections = Cell::new(0);
        let adapter = super::wait_for_adapter(
            &cancellation,
            || {
                selections.set(selections.get() + 1);
                if allowed.get() {
                    Adapter::GenericBridge
                } else {
                    Adapter::Unavailable
                }
            },
            || allowed.set(true), // Reload enables the previously denied bridge.
        );
        assert_eq!(adapter, Some(Adapter::GenericBridge));
        assert_eq!(selections.get(), 2);
    }

    #[test]
    fn unsupported_worker_cancellation_prevents_later_configuration() {
        use crate::devices::Adapter;
        use std::sync::atomic::{AtomicBool, Ordering};

        let cancellation = AtomicBool::new(false);
        assert_eq!(
            super::wait_for_adapter(
                &cancellation,
                || Adapter::Unavailable,
                || cancellation.store(true, Ordering::Release),
            ),
            None
        );
        assert_eq!(
            super::wait_for_adapter(
                &cancellation,
                || panic!("a stopped registration must not select an adapter"),
                || unreachable!(),
            ),
            None
        );
    }

    #[test]
    fn supported_worker_does_not_wait_for_policy_change() {
        use crate::devices::Adapter;
        assert_eq!(
            super::wait_for_adapter(
                &std::sync::atomic::AtomicBool::new(false),
                || Adapter::GenericBridge,
                || panic!("healthy devices must not enter unsupported state"),
            ),
            Some(Adapter::GenericBridge)
        );
    }

    #[test]
    fn business_status_tracks_management_and_carrier_readiness() {
        // Given: a configured V152 waiting for management bootstrap.
        let state = State {
            phase: BusinessPhase::WanBootstrapPending,
            generation: 1,
            ..State::default()
        };
        for (carrier, management_ready, expected) in [
            (true, true, BusinessPhase::Verified),
            (false, true, BusinessPhase::Verifying),
            (true, false, BusinessPhase::WanBootstrapPending),
            (false, false, BusinessPhase::WanBootstrapPending),
        ] {
            // When: status is requested with current readiness evidence.
            let status = state.business_status(carrier, management_ready);
            // Then: neither CWMP nor carrier alone certifies V152 business readiness.
            assert_eq!(
                status,
                BusinessStatus {
                    phase: expected,
                    generation: 1,
                    error: None
                },
                "carrier={carrier}, management_ready={management_ready}"
            );
        }
    }

    #[test]
    fn business_status_preserves_other_worker_phases_and_errors() {
        // Given: worker states outside the V152 bootstrap gate.
        for (phase, carrier, error, expected) in [
            (
                BusinessPhase::Verifying,
                true,
                None,
                BusinessPhase::Verified,
            ),
            (
                BusinessPhase::Verifying,
                false,
                None,
                BusinessPhase::Verifying,
            ),
            (
                BusinessPhase::Configuring,
                true,
                None,
                BusinessPhase::Configuring,
            ),
            (
                BusinessPhase::Retrying,
                true,
                Some("readback failed"),
                BusinessPhase::Retrying,
            ),
            (BusinessPhase::Offline, true, None, BusinessPhase::Offline),
            (
                BusinessPhase::NotStarted,
                true,
                None,
                BusinessPhase::NotStarted,
            ),
            (
                BusinessPhase::CollectingIdentity,
                true,
                None,
                BusinessPhase::CollectingIdentity,
            ),
            (
                BusinessPhase::RetryingIdentity,
                true,
                None,
                BusinessPhase::RetryingIdentity,
            ),
            (
                BusinessPhase::Unsupported,
                true,
                None,
                BusinessPhase::Unsupported,
            ),
            (
                BusinessPhase::Verified,
                false,
                None,
                BusinessPhase::Verified,
            ),
        ] {
            let state = State {
                phase,
                generation: 2,
                error: error.map(str::to_owned),
                ..State::default()
            };
            // When: current CWMP readiness is available.
            let status = state.business_status(carrier, true);
            // Then: readiness does not hide worker transitions or errors.
            assert_eq!(
                status,
                BusinessStatus {
                    phase: expected,
                    generation: 2,
                    error: error.map(str::to_owned)
                }
            );
        }
    }

    #[test]
    fn stopping_worker_preserves_generation_but_clears_the_old_service_error() {
        let wake = std::sync::Arc::new(crate::platform::openwrt::wake::Wake::new().unwrap());
        let token = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, _requests) = std::sync::mpsc::sync_channel(1);
        let states =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::from([(
                1,
                State {
                    phase: BusinessPhase::Retrying,
                    generation: 7,
                    error: Some("readback failed".into()),
                    wake: Some(wake.clone()),
                    mib: Some(sender),
                    ..State::default()
                },
            )])));
        let mut services = super::Services::new(
            crate::platform::context::PlatformContext::test_context(),
            states.clone(),
        );
        services.tokens.insert(1, token.clone());
        services.stop(1);
        // A stopped worker wakes even with no packet traffic, and cannot accept new MIB work.
        wake.wait(
            &[],
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .unwrap();
        assert!(token.load(std::sync::atomic::Ordering::SeqCst));
        assert!(states.lock().unwrap()[&1].wake.is_none());
        assert!(states.lock().unwrap()[&1].mib.is_none());
        let status = states.lock().unwrap()[&1].business_status(true, true);
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            serde_json::json!({
                "phase": "offline", "generation": 7, "error": null
            })
        );
    }

    #[test]
    fn confirmed_reboot_survives_retirement_but_not_a_new_registration_or_grace_expiry() {
        let now = super::Instant::now();
        let states = super::States::default();
        let mut services = super::Services::new(
            crate::platform::context::PlatformContext::test_context(),
            states.clone(),
        );
        let mut old = State {
            generation: 7,
            phase: BusinessPhase::Retrying,
            error: Some("old failure".into()),
            ..State::default()
        };
        assert!(!old.begin_reboot(6, now));
        assert!(old.begin_reboot(7, now));
        assert!(!old.accepts_operations());
        states.lock().unwrap().insert(1, old);
        services.stop(1);
        let states = states.lock().unwrap();
        let stopped = &states[&1];
        let rebooting = stopped.business_status_at(false, false, now);
        assert_eq!(rebooting.phase, BusinessPhase::Rebooting);
        assert_eq!(rebooting.error, None);
        assert_eq!(
            stopped
                .business_status_at(false, false, now + super::REBOOT_GRACE)
                .phase,
            BusinessPhase::Offline
        );
        let next = State {
            generation: 8,
            phase: BusinessPhase::CollectingIdentity,
            ..State::default()
        };
        assert_eq!(
            next.business_status_at(false, false, now).phase,
            BusinessPhase::CollectingIdentity
        );
    }

    #[test]
    fn reboot_pending_lists_only_accepted_reboots_within_grace() {
        let now = super::Instant::now();
        let states: super::States = Default::default();
        {
            let mut map = states.lock().unwrap();
            let mut accepted = State {
                generation: 1,
                phase: BusinessPhase::Retrying,
                ..State::default()
            };
            assert!(accepted.begin_reboot(1, now));
            map.insert(1, accepted);
            let mut stale = State {
                generation: 2,
                phase: BusinessPhase::Retrying,
                ..State::default()
            };
            assert!(!stale.begin_reboot(1, now));
            map.insert(2, stale);
            map.insert(
                3,
                State {
                    generation: 3,
                    phase: BusinessPhase::Retrying,
                    ..State::default()
                },
            );
        }
        let services = super::Services::new(
            crate::platform::context::PlatformContext::test_context(),
            states,
        );
        assert_eq!(services.reboot_pending(now), vec![1]);
        assert_eq!(
            services.reboot_pending(now + super::REBOOT_GRACE),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn inactive_registration_does_not_inherit_the_active_workers_error_or_carrier() {
        use super::OnuState;
        let stale = State {
            generation: 2,
            phase: BusinessPhase::Retrying,
            error: Some("OMCI timed out".into()),
            ..State::default()
        };
        for (registration, phase, error) in [
            (OnuState::O1Initial, BusinessPhase::Offline, None),
            (OnuState::O4Ranging, BusinessPhase::NotStarted, None),
            (
                OnuState::O5Operation,
                BusinessPhase::Retrying,
                Some("OMCI timed out"),
            ),
        ] {
            let status = stale.registered_business_status(registration, true, true);
            assert_eq!(status.phase, phase);
            assert_eq!(status.error.as_deref(), error);
            assert_eq!(status.generation, 2);
        }
    }

    #[test]
    fn absent_worker_serializes_as_not_started_without_error() {
        let status = State::default().business_status(true, true);
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            serde_json::json!({
                "phase": "not_started", "generation": 0, "error": null
            })
        );
    }

    #[test]
    fn stop_all_cancels_every_worker_without_a_hardware_inventory() {
        let mut services = super::Services::new(
            crate::platform::context::PlatformContext::test_context(),
            Default::default(),
        );
        let tokens: Vec<_> = (0..3)
            .map(|id| {
                let token = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                services.tokens.insert(id, token.clone());
                token
            })
            .collect();
        services.stop_all();
        assert!(tokens
            .iter()
            .all(|token| token.load(std::sync::atomic::Ordering::Acquire)));
        assert!(services.tokens.is_empty());
        services.stop_all();
    }
}
