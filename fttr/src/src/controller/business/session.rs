//! Shared RAII business provisioning session (`ProvisionSession`).
//!
//! Unifies the common setup boilerplate previously repeated across every device
//! adapter (`generic`, `hl202`, `hwtc`, `scty/ty_fs803g`, `zte/g1612`, `realtek/tyfca1`)
//! while enforcing strict drop ordering and the standard ITU-T G.984.3 / G.988
//! provisioning lifecycle:
//!
//! 1. Acquire per-ONU mutex lock (`lock_onu`) — released LAST on drop.
//! 2. Open epoch-bound OMCI transport & [`OmciSession`] with registration/cancellation guards.
//! 3. Open epoch-bound [`BusinessTransaction`] (`prepare_business_alloc` -> OMCI -> `commit`).
//! 4. Open reversible OMCI channel guard (`channel(id, 0)`) — released FIRST on drop.

use crate::{
    controller::business::verify,
    platform::{
        context::{
            AllocPreparation, BusinessTransaction, ChannelGuard, GrantFloorEffect, PlatformContext,
        },
        openwrt::onu_lock::lock_onu,
        resources::OnuResources,
    },
    pon_engine::omci::OmciSession,
};
use std::{
    fs::File,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Owns the per-ONU lock, OMCI session, business transaction, and channel guard
/// in strict RAII drop order (channel -> business transaction -> OMCI session -> ONU lock).
///
/// The underlying [`BusinessTransaction`] is private so every business mutation
/// (`prepare_business_alloc`, `configure_grant_floors`, `commit`) is forced
/// through the same cancellation and active-registration guard as OMCI calls.
pub struct ProvisionSession {
    // Rust drops struct fields in declaration order:
    // 1. `_channel` restores the host OMCI channel mapping first.
    _channel: Box<dyn ChannelGuard>,
    // 2. `tx` rolls back any uncommitted business hardware mutations while `_lock` is still held.
    tx: Box<dyn BusinessTransaction>,
    // 3. `session` closes the OMCI transport.
    pub session: OmciSession,
    // 4. `_lock` releases the per-ONU hardware lock last.
    _lock: File,

    pub platform: PlatformContext,
    pub onu_id: u8,
    pub resources: OnuResources,
    supervised: bool,
    cancellation: Option<Arc<AtomicBool>>,
}

impl ProvisionSession {
    /// Opens a standard supervised provisioning session for `onu_id`.
    pub fn open(
        platform: PlatformContext,
        onu_id: u8,
        cancellation: Option<Arc<AtomicBool>>,
    ) -> io::Result<Self> {
        Self::open_with_guard(platform, onu_id, true, cancellation)
    }

    /// Opens a provisioning session, optionally omitting the daemon O5 registration
    /// guard for standalone CLI diagnostic runs (`supervised = false`).
    pub fn open_with_guard(
        platform: PlatformContext,
        onu_id: u8,
        supervised: bool,
        cancellation: Option<Arc<AtomicBool>>,
    ) -> io::Result<Self> {
        let resources = platform.resources().onu(onu_id)?;
        let lock = lock_onu(onu_id)?;
        check_active(onu_id, supervised, cancellation.as_ref())?;
        let mut session = OmciSession::new(platform.transport(onu_id)?);
        if supervised {
            session.guard_registration(move || {
                crate::controller::service::operation_confirmed(onu_id)
            });
        }
        if let Some(token) = cancellation.clone() {
            session.cancel_when(token);
        }
        check_active(onu_id, supervised, cancellation.as_ref())?;
        let tx = platform.begin_business(onu_id)?;
        let channel = platform.channel(onu_id, 0)?;
        Ok(Self {
            _channel: channel,
            tx,
            session,
            _lock: lock,
            platform,
            onu_id,
            resources,
            supervised,
            cancellation,
        })
    }

    /// Verifies neither the worker cancellation token nor daemon O5 registration
    /// has invalidated this provisioning attempt.
    pub fn ensure_active(&self) -> io::Result<()> {
        check_active(self.onu_id, self.supervised, self.cancellation.as_ref())
    }

    /// Sleeps up to `duration` in bounded slices, aborting promptly if the worker
    /// is cancelled or the ONU drops out of O5.
    pub fn sleep_while_active(&self, duration: Duration) -> io::Result<()> {
        let step = Duration::from_millis(25);
        let mut remaining = duration;
        while !remaining.is_zero() {
            self.ensure_active()?;
            let chunk = remaining.min(step);
            std::thread::sleep(chunk);
            remaining = remaining.saturating_sub(chunk);
        }
        self.ensure_active()
    }

    /// Step 1 (G.984.3 §5.5.3–§5.5.5, §9.2.3.10): prepare the slot's extra business
    /// Alloc-ID before OMCI binds ME 262 (`T-CONT`).
    pub fn prepare_business_alloc(&mut self) -> io::Result<AllocPreparation> {
        self.ensure_active()?;
        self.tx.prepare_business_alloc()
    }

    /// Applies optional model-scoped management/business grant floors (bytes).
    pub fn configure_grant_floors(
        &mut self,
        management: Option<u16>,
        business: Option<u16>,
    ) -> io::Result<GrantFloorEffect> {
        self.ensure_active()?;
        self.tx.configure_grant_floors(management, business)
    }

    /// Reads ME 256 (`ONU-G`) attr 1 (`VendorId`, mask `0x8000`, G.988 §9.1.1).
    pub fn read_vendor_id(&mut self) -> io::Result<[u8; 4]> {
        let frame = self.session.get(256, 0, 0x8000)?;
        let mut vendor = *b"UNKN";
        if let Some(slice) = frame.payload.get(3..7) {
            vendor.copy_from_slice(slice);
        }
        Ok(vendor)
    }

    /// Verifies ME 256 (`ONU-G`) attr 1 (`VendorId`) matches `expected`.
    pub fn verify_vendor_id(&mut self, expected: &[u8; 4]) -> io::Result<()> {
        verify(&mut self.session, 256, 0, 0x8000, expected)
    }

    /// Verifies ME 257 (`ONU2-G`) attr 1 (`EquipmentId`, mask `0x8000`, G.988 §9.1.2)
    /// trimmed of trailing NUL/`0xFF` padding and whitespace equals `expected`.
    pub fn verify_equipment_id(&mut self, expected: &str, label: &str) -> io::Result<()> {
        let equipment = self.session.get(257, 0, 0x8000)?;
        let bytes = &equipment.payload[3..23];
        let end = bytes
            .iter()
            .position(|b| *b == 0 || *b == 0xff)
            .unwrap_or(bytes.len());
        if std::str::from_utf8(&bytes[..end]).map(str::trim) != Ok(expected) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{label} identity required"),
            ));
        }
        Ok(())
    }

    /// Step 3: atomically commit and persist the platform business datapath.
    pub fn commit(&mut self) -> io::Result<()> {
        self.ensure_active()?;
        self.tx.commit()
    }
}

fn check_active(
    onu_id: u8,
    supervised: bool,
    cancellation: Option<&Arc<AtomicBool>>,
) -> io::Result<()> {
    if cancellation.is_some_and(|token| token.load(Ordering::Acquire)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "ONU provisioning cancelled",
        ));
    }
    if supervised && !crate::controller::service::operation_confirmed(onu_id) {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "ONU went offline during provisioning",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pon_engine::omci::{session::OmciTransport, wire::BaselineFrame};
    use std::sync::Mutex;

    struct DummyChannel;
    impl ChannelGuard for DummyChannel {}

    struct DummyTransport;
    impl OmciTransport for DummyTransport {
        fn send(&mut self, _frame: &BaselineFrame) -> io::Result<()> {
            Ok(())
        }
        fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
            Ok(None)
        }
    }

    struct RecordingTx(Arc<Mutex<Vec<&'static str>>>);
    impl BusinessTransaction for RecordingTx {
        fn prepare_business_alloc(&mut self) -> io::Result<AllocPreparation> {
            self.0.lock().unwrap().push("prepare");
            Ok(AllocPreparation::SoftwarePloamSent)
        }
        fn configure_grant_floors(
            &mut self,
            _management: Option<u16>,
            _business: Option<u16>,
        ) -> io::Result<GrantFloorEffect> {
            self.0.lock().unwrap().push("floors");
            Ok(GrantFloorEffect::UnsupportedByPlatform)
        }
        fn commit(&mut self) -> io::Result<()> {
            self.0.lock().unwrap().push("commit");
            Ok(())
        }
    }

    fn test_session(
        cancellation: Arc<AtomicBool>,
        events: Arc<Mutex<Vec<&'static str>>>,
    ) -> ProvisionSession {
        let lock = tempfile_like_lock();
        let mut session = OmciSession::new(DummyTransport);
        session.cancel_when(cancellation.clone());
        ProvisionSession {
            _channel: Box::new(DummyChannel),
            tx: Box::new(RecordingTx(events)),
            session,
            _lock: lock,
            platform: PlatformContext::test_context(),
            onu_id: 1,
            resources: OnuResources {
                onu_id: 1,
                alloc_id: 0x101,
                gem_id: 0x101,
                interface: None,
            },
            supervised: false,
            cancellation: Some(cancellation),
        }
    }

    fn tempfile_like_lock() -> File {
        let path = std::env::temp_dir().join(format!(
            "fttr-provision-session-test-{}-{}.lock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        file
    }

    #[test]
    fn cancellation_blocks_prepare_grant_floors_and_commit_without_calling_backend() {
        // Cancel immediately before prepare.
        let events = Arc::new(Mutex::new(Vec::new()));
        let cancel = Arc::new(AtomicBool::new(true));
        let mut session = test_session(cancel, events.clone());
        assert_eq!(
            session.prepare_business_alloc().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            session
                .configure_grant_floors(Some(60), Some(1300))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            session.commit().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(events.lock().unwrap().is_empty());

        // Cancel right after prepare, immediately before commit.
        let events = Arc::new(Mutex::new(Vec::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut session = test_session(cancel.clone(), events.clone());
        session.prepare_business_alloc().unwrap();
        cancel.store(true, Ordering::Release);
        assert_eq!(
            session
                .configure_grant_floors(Some(60), Some(1300))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            session.commit().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(*events.lock().unwrap(), vec!["prepare"]);
    }
}
