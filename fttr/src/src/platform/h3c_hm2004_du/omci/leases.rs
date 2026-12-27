//! H3C HM2004-DU FPGA slot enable, grant-floor programming, and business transaction.
//!
//! OMCC sessions ([`open_omcc_session`]) ensure the active slot can carry
//! management traffic before the first identity GET. Management access lasts
//! for the registration; it does not allocate the extra business T-CONT.
//!
//! Business provisioning uses [`Hm2004BusinessTransaction`] implementing the shared
//! [`BusinessTransaction`] contract (`prepare_business_alloc -> OMCI -> commit`),
//! guarded by HM2004-DU's [`super::super::runtime::slot_epochs`] registration epoch.

use super::super::{fmcs as bosa, runtime};
use crate::{
    platform::{
        business_tx::{
            AllocPreparation, BusinessTransaction, BusinessTxPhase, BusinessTxState,
            EpochOmccGuard, GrantFloorEffect, OmccSessionGuard,
        },
        slot_epoch::SlotEpochRegistry,
    },
    pon_engine::ploam::PloamFrame,
};
use std::{
    io,
    os::fd::AsRawFd,
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

// Daemon-owned business allocations outlive temporary OMCC reads.
// Access is serialized by lock_onu; offline cleanup clears ownership before reuse.
static BUSINESS_ALLOCATIONS: AtomicU16 = AtomicU16::new(0);
static BUSINESS_GRANT_FLOORS: [AtomicU16; 16] = [const { AtomicU16::new(0) }; 16];
const DEFAULT_MANAGEMENT_FLOOR: u16 = 60;
static MANAGEMENT_GRANT_FLOORS: [AtomicU16; 16] =
    [const { AtomicU16::new(DEFAULT_MANAGEMENT_FLOOR) }; 16];
const SLOT_ENABLE_REG: u32 = 0x01000008;
const MANAGEMENT_GRANT_BASE: u32 = 0x0500009c;
const BUSINESS_GRANT_BASE: u32 = 0x050000a4;

pub fn forget_business_allocation(id: u8) {
    if id < 16 {
        BUSINESS_ALLOCATIONS.fetch_and(!(1u16 << id), Ordering::SeqCst);
        BUSINESS_GRANT_FLOORS[id as usize].store(0, Ordering::SeqCst);
        MANAGEMENT_GRANT_FLOORS[id as usize].store(DEFAULT_MANAGEMENT_FLOOR, Ordering::SeqCst);
    }
}

fn allocation_enabled_after_lease(owned: u16, id: u8) -> bool {
    owned & (1u16 << id) != 0
}

fn business_grant_control(id: u8) -> u32 {
    grant_control(id, &BUSINESS_GRANT_FLOORS)
}

fn management_grant_control(id: u8) -> u32 {
    0x11000000 | u32::from(MANAGEMENT_GRANT_FLOORS[id as usize].load(Ordering::SeqCst))
}

fn grant_control(id: u8, floors: &[AtomicU16; 16]) -> u32 {
    let floor = if allocation_enabled_after_lease(BUSINESS_ALLOCATIONS.load(Ordering::SeqCst), id) {
        floors[id as usize].load(Ordering::SeqCst)
    } else {
        60
    };
    0x11000000 | u32::from(floor)
}

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Project hardware serialization; updates only the target slot's bit in `0x01000008`.
pub fn update_onu_enable(id: u8, enabled: bool) -> io::Result<()> {
    if id > 15 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "ONU slot"));
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open("/tmp/fttr-hardware.lock")?;
    if unsafe { flock(lock.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let value = bosa::read_fpga_reg(SLOT_ENABLE_REG)?;
    bosa::write_fpga_reg(SLOT_ENABLE_REG, enable_bit(value, id, enabled))
}

fn enable_bit(value: u32, id: u8, enabled: bool) -> u32 {
    if enabled {
        value | (1u32 << id)
    } else {
        value & !(1u32 << id)
    }
}

pub struct ChannelLease {
    id: u8,
    previous: u16,
}
impl crate::platform::context::ChannelGuard for ChannelLease {}
impl ChannelLease {
    pub fn open(id: u8, channel: u16) -> io::Result<Self> {
        Ok(Self {
            id,
            previous: bosa::exchange_omci_channel(id, channel)?,
        })
    }
}
impl Drop for ChannelLease {
    fn drop(&mut self) {
        if let Err(e) = bosa::exchange_omci_channel(self.id, self.previous) {
            eprintln!("OMCI channel restore failed: {e}");
        }
    }
}

/// Establishes management-only FPGA access for a daemon-owned ONU slot.
/// The caller serializes ONU operations with the per-ONU lock; the offline
/// cleanup disables the slot and clears the grants after releasing the worker.
pub(crate) fn open_omcc_session(
    id: u8,
    epoch: Option<u64>,
) -> io::Result<Box<dyn OmccSessionGuard>> {
    open_omcc_session_with_ops(runtime::slot_epochs(), id, epoch, &mut LiveHm2004Ops)?;
    Ok(Box::new(EpochOmccGuard))
}

fn open_omcc_session_with_ops(
    epochs: &SlotEpochRegistry,
    id: u8,
    expected: Option<u64>,
    ops: &mut impl Hm2004HardwareOps,
) -> io::Result<()> {
    if id > 15 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ONU has no verified hardware slot",
        ));
    }

    let addr = MANAGEMENT_GRANT_BASE + 16 * u32::from(id);
    let Some((epoch, changed)) = epochs.with_active(id, expected, |epoch| {
        let wanted = management_grant_control(id);
        let write_floor = ops.read_reg(addr)? != wanted;
        let enable_slot = ops.read_reg(SLOT_ENABLE_REG)? & (1 << id) == 0;
        if write_floor {
            ops.write_reg(addr, wanted)?;
        }
        if enable_slot {
            ops.update_onu_enable(id, true)?;
        }
        Ok((epoch, write_floor || enable_slot))
    })?
    else {
        // A standalone probe without a daemon registration doesn't own the FPGA slot.
        return Ok(());
    };

    if changed {
        // Allow the FPGA to start issuing management grants before the first GET.
        // Do not hold the registry lock during this wait: discovery and other
        // ONU registrations must continue.
        ops.settle(HM2004_OMCC_SETTLE);
        epochs.with_active(id, Some(epoch), |_| {
            if ops.read_reg(addr)? != management_grant_control(id)
                || ops.read_reg(SLOT_ENABLE_REG)? & (1 << id) == 0
            {
                return Err(io::Error::other(
                    "OMCC management grant did not take effect",
                ));
            }
            Ok(())
        })?;
        println!("HM2004_OMCC_READY ONU={id} epoch={epoch}");
    }
    Ok(())
}

fn send_business_alloc_ploam(id: u8, enable: bool) -> io::Result<()> {
    let alloc_id = 0x100u16 + u16::from(id);
    let frame = PloamFrame::assign_alloc_id(id, alloc_id, enable).to_bytes();
    for _ in 0..3 {
        bosa::send_ploam_msg(&frame)?;
    }
    Ok(())
}

/// Conservative settle window after enabling the HM2004-DU FPGA slot/grants
/// and transmitting G.984.3 `0x0A Assign_Alloc-ID`. Preserves the field-verified
/// 500 ms window from legacy `StockOmccLease::open` pending cold-boot testing.
const HM2004_PREPARE_SETTLE: Duration = Duration::from_millis(500);
// Keep the legacy startup window for the first management grant as well.
const HM2004_OMCC_SETTLE: Duration = Duration::from_millis(500);

/// Internal hardware abstraction so HM2004-DU prepare/floor/rollback invariants
/// (atomic snapshot, rollback armed before first write, partial-failure recovery)
/// are directly unit-testable with fault injection.
trait Hm2004HardwareOps {
    fn read_reg(&mut self, addr: u32) -> io::Result<u32>;
    fn write_reg(&mut self, addr: u32, value: u32) -> io::Result<()>;
    fn update_onu_enable(&mut self, id: u8, enabled: bool) -> io::Result<()>;
    fn send_alloc_ploam(&mut self, id: u8, enable: bool) -> io::Result<()>;
    fn settle(&mut self, duration: Duration);
}

struct LiveHm2004Ops;

impl Hm2004HardwareOps for LiveHm2004Ops {
    fn read_reg(&mut self, addr: u32) -> io::Result<u32> {
        bosa::read_fpga_reg(addr)
    }

    fn write_reg(&mut self, addr: u32, value: u32) -> io::Result<()> {
        bosa::write_fpga_reg(addr, value)
    }

    fn update_onu_enable(&mut self, id: u8, enabled: bool) -> io::Result<()> {
        update_onu_enable(id, enabled)
    }

    fn send_alloc_ploam(&mut self, id: u8, enable: bool) -> io::Result<()> {
        send_business_alloc_ploam(id, enable)
    }

    fn settle(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Epoch-guarded HM2004-DU business datapath transaction.
pub(crate) struct Hm2004BusinessTransaction {
    inner: Hm2004TxCore<LiveHm2004Ops>,
}

struct Hm2004TxCore<H: Hm2004HardwareOps> {
    id: u8,
    epoch: Option<u64>,
    state: BusinessTxState,
    /// Complete 3-register pre-transaction snapshot, populated atomically only
    /// once all 3 register reads succeed.
    saved: Option<[(u32, u32); 3]>,
    /// True once this transaction actually attempted `0x0A Assign_Alloc-ID`.
    ploam_attempted: bool,
    business_grant_floor: u16,
    management_grant_floor: u16,
    ops: H,
}

impl Hm2004BusinessTransaction {
    pub(crate) fn open(id: u8, epoch: Option<u64>) -> io::Result<Self> {
        Ok(Self {
            inner: Hm2004TxCore::open_with_ops(id, epoch, LiveHm2004Ops)?,
        })
    }
}

impl<H: Hm2004HardwareOps> Hm2004TxCore<H> {
    fn open_with_ops(id: u8, epoch: Option<u64>, ops: H) -> io::Result<Self> {
        if id > 15 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ONU has no verified hardware slot",
            ));
        }
        runtime::slot_epochs().check_optional(id, epoch)?;
        let already_owned_before_tx =
            allocation_enabled_after_lease(BUSINESS_ALLOCATIONS.load(Ordering::SeqCst), id);
        Ok(Self {
            id,
            epoch,
            state: BusinessTxState::with_existing_business(already_owned_before_tx),
            saved: None,
            ploam_attempted: false,
            business_grant_floor: (business_grant_control(id) & 0xffff) as u16,
            management_grant_floor: (management_grant_control(id) & 0xffff) as u16,
            ops,
        })
    }

    /// Reads all 3 slot registers into local variables BEFORE committing the
    /// snapshot, so a mid-read error never leaves a partial snapshot behind.
    fn snapshot_registers_once(&mut self) -> io::Result<[(u32, u32); 3]> {
        if let Some(snapshot) = self.saved {
            return Ok(snapshot);
        }
        let addr0 = SLOT_ENABLE_REG;
        let addr1 = MANAGEMENT_GRANT_BASE + 16 * u32::from(self.id);
        let addr2 = BUSINESS_GRANT_BASE + 16 * u32::from(self.id);
        let val0 = self.ops.read_reg(addr0)?;
        let val1 = self.ops.read_reg(addr1)?;
        let val2 = self.ops.read_reg(addr2)?;
        let snapshot = [(addr0, val0), (addr1, val1), (addr2, val2)];
        self.saved = Some(snapshot);
        Ok(snapshot)
    }

    fn write_and_verify_floor(&mut self, base: u32, bytes: u16) -> io::Result<()> {
        if !(1..=1300).contains(&bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "grant floor must be between 1 and 1300 bytes",
            ));
        }
        let addr = base + 16 * u32::from(self.id);
        let value = 0x11000000 | u32::from(bytes);
        let old = self.ops.read_reg(addr)?;
        println!("GRANT_FLOOR {addr:08x}: {old:08x}->{value:08x}");
        self.ops.write_reg(addr, value)?;
        let readback = self.ops.read_reg(addr)?;
        if readback != value {
            return Err(io::Error::other(format!(
                "grant floor readback {addr:08x}: {readback:08x} != {value:08x}"
            )));
        }
        Ok(())
    }

    fn prepare_business_alloc(&mut self) -> io::Result<AllocPreparation> {
        runtime::slot_epochs().check_optional(self.id, self.epoch)?;
        match self.state.phase() {
            BusinessTxPhase::AllocPrepared(prep) => return Ok(prep),
            BusinessTxPhase::Committed => return Ok(AllocPreparation::SoftwarePloamSent),
            BusinessTxPhase::RolledBack => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "business transaction already rolled back",
                ));
            }
            BusinessTxPhase::Idle | BusinessTxPhase::Committing => {}
        }
        // Step 1: Take the complete 3-register snapshot atomically before ANY write.
        let snapshot = self.snapshot_registers_once()?;
        // Step 2: Arm rollback BEFORE the first hardware write so any partial
        // failure during register programming or PLOAM transmission restores all
        // saved registers on Drop.
        self.state.mark_hardware_touched();
        for (i, &(addr, old)) in snapshot.iter().enumerate() {
            let value = match i {
                0 => old | (1u32 << self.id),
                2 => business_grant_control(self.id),
                _ => management_grant_control(self.id),
            };
            println!("HM2004_BUSINESS_PREPARE {addr:08x}: {old:08x}->{value:08x}");
            if i == 0 {
                self.ops.update_onu_enable(self.id, true)?;
            } else {
                self.ops.write_reg(addr, value)?;
            }
        }
        // Mark PLOAM attempted before transmitting so a mid-repeat error still
        // deallocates on Drop for fresh (not previously owned) slots.
        self.ploam_attempted = true;
        self.ops.send_alloc_ploam(self.id, true)?;
        self.ops.settle(HM2004_PREPARE_SETTLE);
        self.state
            .prepare_once(|| Ok(AllocPreparation::SoftwarePloamSent))
    }

    fn configure_grant_floors(
        &mut self,
        management: Option<u16>,
        business: Option<u16>,
    ) -> io::Result<GrantFloorEffect> {
        runtime::slot_epochs().check_optional(self.id, self.epoch)?;
        self.snapshot_registers_once()?;
        self.state.mark_hardware_touched();
        if let Some(bytes) = management {
            self.write_and_verify_floor(MANAGEMENT_GRANT_BASE, bytes)?;
            self.management_grant_floor = bytes;
        }
        if let Some(bytes) = business {
            self.write_and_verify_floor(BUSINESS_GRANT_BASE, bytes)?;
            self.business_grant_floor = bytes;
        }
        self.state.set_requested_floors(management, business);
        Ok(GrantFloorEffect::Applied {
            management,
            business,
        })
    }

    fn commit(&mut self) -> io::Result<()> {
        runtime::slot_epochs().check_optional(self.id, self.epoch)?;
        self.prepare_business_alloc()?;
        let id = self.id;
        let business_floor = self.business_grant_floor;
        let management_floor = self.management_grant_floor;
        self.state.commit_once(|| {
            BUSINESS_GRANT_FLOORS[id as usize].store(business_floor, Ordering::SeqCst);
            MANAGEMENT_GRANT_FLOORS[id as usize].store(management_floor, Ordering::SeqCst);
            BUSINESS_ALLOCATIONS.fetch_or(1u16 << id, Ordering::SeqCst);
            Ok(())
        })
    }
}

impl BusinessTransaction for Hm2004BusinessTransaction {
    fn prepare_business_alloc(&mut self) -> io::Result<AllocPreparation> {
        self.inner.prepare_business_alloc()
    }

    fn configure_grant_floors(
        &mut self,
        management: Option<u16>,
        business: Option<u16>,
    ) -> io::Result<GrantFloorEffect> {
        self.inner.configure_grant_floors(management, business)
    }

    fn commit(&mut self) -> io::Result<()> {
        self.inner.commit()
    }
}

impl<H: Hm2004HardwareOps> Drop for Hm2004TxCore<H> {
    fn drop(&mut self) {
        if !self.state.needs_snapshot_restore() {
            return;
        }
        // Never touch hardware if the slot's registration epoch has already moved on.
        if runtime::slot_epochs()
            .check_optional(self.id, self.epoch)
            .is_err()
        {
            self.state.mark_rolled_back();
            return;
        }
        if self.ploam_attempted && !self.state.already_committed_before_tx() {
            if let Err(e) = self.ops.send_alloc_ploam(self.id, false) {
                eprintln!("HM2004 business alloc rollback failed: {e}");
            }
        }
        if let Some(saved) = self.saved {
            for &(addr, value) in saved.iter().rev() {
                let result = if addr == SLOT_ENABLE_REG {
                    self.ops
                        .update_onu_enable(self.id, value & (1u32 << self.id) != 0)
                } else {
                    self.ops.write_reg(addr, value)
                };
                if let Err(e) = result {
                    eprintln!("HM2004 register restore {addr:08x} failed: {e}");
                }
            }
        }
        self.state.mark_rolled_back();
    }
}

/// Reversible standalone diagnostic lease used ONLY by `fttr-omci-probe --stock-omcc`.
/// Production OMCC sessions use [`open_omcc_session`] and leave business grants alone.
pub struct StockOmccLease {
    id: u8,
    saved: Vec<(u32, u32)>,
}

impl StockOmccLease {
    pub fn open(id: u8) -> io::Result<Self> {
        if id > 15 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ONU has no verified hardware slot",
            ));
        }
        let mut saved = Vec::new();
        for addr in [
            SLOT_ENABLE_REG,
            MANAGEMENT_GRANT_BASE + 16 * id as u32,
            BUSINESS_GRANT_BASE + 16 * id as u32,
        ] {
            saved.push((addr, bosa::read_fpga_reg(addr)?));
        }
        let lease = Self { id, saved };
        for (i, &(addr, old)) in lease.saved.iter().enumerate() {
            let value = match i {
                0 => old | (1 << id),
                2 => business_grant_control(id),
                _ => management_grant_control(id),
            };
            println!("STOCK_OMCC {addr:08x}: {old:08x}->{value:08x}");
            if i == 0 {
                update_onu_enable(id, true)?;
            } else {
                bosa::write_fpga_reg(addr, value)?;
            }
        }
        send_business_alloc_ploam(id, true)?;
        std::thread::sleep(Duration::from_millis(500));
        Ok(lease)
    }
}

impl Drop for StockOmccLease {
    fn drop(&mut self) {
        let enabled =
            allocation_enabled_after_lease(BUSINESS_ALLOCATIONS.load(Ordering::SeqCst), self.id);
        if let Err(e) = send_business_alloc_ploam(self.id, enabled) {
            eprintln!("OMCC allocation restore failed: {e}");
        }
        for &(addr, value) in self.saved.iter().rev() {
            let result = if addr == SLOT_ENABLE_REG {
                update_onu_enable(self.id, value & (1u32 << self.id) != 0)
            } else {
                bosa::write_fpga_reg(addr, value)
            };
            if let Err(e) = result {
                eprintln!("OMCC restore {addr:08x} failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    #[derive(Default)]
    struct FakeHardwareState {
        regs: BTreeMap<u32, u32>,
        fail_read_at: Option<usize>,
        fail_write_at: Option<usize>,
        fail_ploam: bool,
        reads: usize,
        writes: usize,
        ploams: Vec<(u8, bool)>,
        settles: Vec<Duration>,
    }

    struct FakeHm2004Ops(Arc<Mutex<FakeHardwareState>>);

    impl Hm2004HardwareOps for FakeHm2004Ops {
        fn read_reg(&mut self, addr: u32) -> io::Result<u32> {
            let mut st = self.0.lock().unwrap();
            st.reads += 1;
            if st.fail_read_at == Some(st.reads) {
                return Err(io::Error::other("injected register read failure"));
            }
            Ok(*st.regs.get(&addr).unwrap_or(&0))
        }

        fn write_reg(&mut self, addr: u32, value: u32) -> io::Result<()> {
            let mut st = self.0.lock().unwrap();
            st.writes += 1;
            if st.fail_write_at == Some(st.writes) {
                return Err(io::Error::other("injected register write failure"));
            }
            st.regs.insert(addr, value);
            Ok(())
        }

        fn update_onu_enable(&mut self, id: u8, enabled: bool) -> io::Result<()> {
            let mut st = self.0.lock().unwrap();
            st.writes += 1;
            if st.fail_write_at == Some(st.writes) {
                return Err(io::Error::other("injected enable write failure"));
            }
            let current = *st.regs.get(&0x01000008).unwrap_or(&0);
            st.regs.insert(0x01000008, enable_bit(current, id, enabled));
            Ok(())
        }

        fn send_alloc_ploam(&mut self, id: u8, enable: bool) -> io::Result<()> {
            let mut st = self.0.lock().unwrap();
            st.ploams.push((id, enable));
            if enable && st.fail_ploam {
                return Err(io::Error::other("injected PLOAM send failure"));
            }
            Ok(())
        }

        fn settle(&mut self, duration: Duration) {
            self.0.lock().unwrap().settles.push(duration);
        }
    }

    fn seed_slot_regs(
        id: u8,
        enable_reg: u32,
        mgmt: u32,
        biz: u32,
    ) -> Arc<Mutex<FakeHardwareState>> {
        let mut st = FakeHardwareState::default();
        st.regs.insert(0x01000008, enable_reg);
        st.regs.insert(0x0500009c + 16 * u32::from(id), mgmt);
        st.regs.insert(0x050000a4 + 16 * u32::from(id), biz);
        Arc::new(Mutex::new(st))
    }

    #[test]
    fn committed_business_persists_floors_and_forget_resets_defaults() {
        forget_business_allocation(15);
        assert!(!allocation_enabled_after_lease(
            BUSINESS_ALLOCATIONS.load(Ordering::SeqCst),
            15
        ));
        let hw = seed_slot_regs(15, 0x8000_0000, 0x1100_0002, 0x1100_0002);
        let mut tx = Hm2004TxCore::open_with_ops(15, None, FakeHm2004Ops(hw.clone())).unwrap();
        tx.business_grant_floor = 254;
        tx.management_grant_floor = 60;
        tx.commit().unwrap();
        assert!(!tx.state.needs_snapshot_restore());
        assert_eq!(hw.lock().unwrap().settles, vec![HM2004_PREPARE_SETTLE]);
        drop(tx);
        assert_eq!(business_grant_control(15), 0x110000fe);
        assert_eq!(management_grant_control(15), 0x1100003c);
        assert!(allocation_enabled_after_lease(
            BUSINESS_ALLOCATIONS.load(Ordering::SeqCst),
            15
        ));
        forget_business_allocation(15);
        assert_eq!(business_grant_control(15), 0x1100003c);
        assert_eq!(management_grant_control(15), 0x1100003c);
        assert!(!allocation_enabled_after_lease(
            BUSINESS_ALLOCATIONS.load(Ordering::SeqCst),
            15
        ));
    }

    #[test]
    fn partial_register_snapshot_is_discarded_and_retried_cleanly() {
        forget_business_allocation(13);
        let hw = seed_slot_regs(13, 0x8000_0000, 0x1100_0002, 0x1100_0003);
        hw.lock().unwrap().fail_read_at = Some(2);
        let mut tx = Hm2004TxCore::open_with_ops(13, None, FakeHm2004Ops(hw.clone())).unwrap();
        assert!(tx.prepare_business_alloc().is_err());
        assert!(tx.saved.is_none(), "partial read must not leave a snapshot");
        assert!(!tx.state.needs_snapshot_restore());

        // Clear fault: retry reads all 3 registers and completes cleanly.
        hw.lock().unwrap().fail_read_at = None;
        assert_eq!(
            tx.prepare_business_alloc().unwrap(),
            AllocPreparation::SoftwarePloamSent
        );
        assert_eq!(tx.saved.unwrap().len(), 3);
        drop(tx);
        // Uncommitted drop restores all 3 registers to original values.
        let st = hw.lock().unwrap();
        assert_eq!(st.regs[&0x01000008], 0x8000_0000);
        assert_eq!(st.regs[&(0x0500009c + 16 * 13)], 0x1100_0002);
        assert_eq!(st.regs[&(0x050000a4 + 16 * 13)], 0x1100_0003);
    }

    #[test]
    fn partial_prepare_failure_after_first_write_still_rolls_back_on_drop() {
        forget_business_allocation(12);
        let hw = seed_slot_regs(12, 0x8000_0000, 0x1100_0002, 0x1100_0003);
        // Fail on the 2nd register write (after 0x01000008 enable bit was already set).
        hw.lock().unwrap().fail_write_at = Some(2);
        {
            let mut tx = Hm2004TxCore::open_with_ops(12, None, FakeHm2004Ops(hw.clone())).unwrap();
            assert!(tx.prepare_business_alloc().is_err());
            assert!(tx.state.needs_snapshot_restore());
            assert!(!tx.ploam_attempted);
            // Enable bit is currently mutated in hardware before Drop.
            assert_eq!(
                hw.lock().unwrap().regs[&0x01000008],
                0x8000_0000 | (1 << 12)
            );
            // Allow rollback writes to succeed.
            hw.lock().unwrap().fail_write_at = None;
        }
        let st = hw.lock().unwrap();
        assert_eq!(st.regs[&0x01000008], 0x8000_0000);
        assert_eq!(st.regs[&(0x0500009c + 16 * 12)], 0x1100_0002);
        assert_eq!(st.regs[&(0x050000a4 + 16 * 12)], 0x1100_0003);
        assert!(
            st.ploams.is_empty(),
            "rollback must not send 0x0A deallocate when 0x0A was never attempted"
        );
    }

    #[test]
    fn ploam_failure_rolls_back_fresh_slot_but_preserves_already_owned_slot_alloc() {
        // Case A: fresh slot -> restores registers AND sends 0x0A deallocate.
        forget_business_allocation(11);
        let hw_fresh = seed_slot_regs(11, 0x8000_0000, 0x1100_0002, 0x1100_0003);
        hw_fresh.lock().unwrap().fail_ploam = true;
        {
            let mut tx =
                Hm2004TxCore::open_with_ops(11, None, FakeHm2004Ops(hw_fresh.clone())).unwrap();
            assert!(tx.prepare_business_alloc().is_err());
        }
        assert_eq!(
            hw_fresh.lock().unwrap().ploams,
            vec![(11, true), (11, false)]
        );
        assert_eq!(hw_fresh.lock().unwrap().regs[&0x01000008], 0x8000_0000);

        // Case B: already-owned slot -> restores registers WITHOUT sending 0x0A deallocate.
        BUSINESS_ALLOCATIONS.fetch_or(1u16 << 11, Ordering::SeqCst);
        let hw_owned = seed_slot_regs(11, 0x8000_0000 | (1 << 11), 0x1100_003c, 0x1100_0514);
        hw_owned.lock().unwrap().fail_ploam = true;
        {
            let mut tx =
                Hm2004TxCore::open_with_ops(11, None, FakeHm2004Ops(hw_owned.clone())).unwrap();
            assert!(tx.prepare_business_alloc().is_err());
        }
        assert_eq!(hw_owned.lock().unwrap().ploams, vec![(11, true)]);
        assert_eq!(
            hw_owned.lock().unwrap().regs[&0x01000008],
            0x8000_0000 | (1 << 11)
        );
        assert_eq!(
            hw_owned.lock().unwrap().regs[&(0x050000a4 + 16 * 11)],
            0x1100_0514
        );
        forget_business_allocation(11);
    }

    #[test]
    fn cold_omcc_session_sets_up_management_without_business_before_identity() {
        let id = 14;
        let epochs = SlotEpochRegistry::new();
        let epoch = epochs.activate(id);
        let other_slot = 1 << 2;
        let hw = seed_slot_regs(id, other_slot, 0x01000000, 0x01000000);
        let mut ops = FakeHm2004Ops(hw.clone());

        open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).unwrap();
        open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).unwrap();

        let st = hw.lock().unwrap();
        assert_eq!(st.regs[&SLOT_ENABLE_REG], other_slot | (1 << id));
        assert_eq!(
            st.regs[&(MANAGEMENT_GRANT_BASE + 16 * u32::from(id))],
            0x1100003c
        );
        assert_eq!(
            st.regs[&(BUSINESS_GRANT_BASE + 16 * u32::from(id))],
            0x01000000
        );
        assert_eq!(
            st.writes, 2,
            "repeat sessions must leave active grants alone"
        );
        assert_eq!(st.settles, vec![HM2004_OMCC_SETTLE]);
        assert!(st.ploams.is_empty());
    }

    #[test]
    fn omcc_setup_retries_a_partial_failure_without_touching_live_business() {
        let id = 14;
        let epochs = SlotEpochRegistry::new();
        let epoch = epochs.activate(id);
        let hw = seed_slot_regs(id, 1 << 2, 0x01000000, 0x11000514);
        hw.lock().unwrap().fail_write_at = Some(2);
        let mut ops = FakeHm2004Ops(hw.clone());

        assert!(open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).is_err());
        open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).unwrap();

        let st = hw.lock().unwrap();
        assert_eq!(st.regs[&SLOT_ENABLE_REG], (1 << 2) | (1 << id));
        assert_eq!(
            st.regs[&(BUSINESS_GRANT_BASE + 16 * u32::from(id))],
            0x11000514
        );
        assert_eq!(st.writes, 3, "retry only needs to enable the slot");
        assert!(st.ploams.is_empty());
    }

    #[test]
    fn omcc_session_cannot_program_a_reused_or_unregistered_slot() {
        let id = 14;
        let epochs = SlotEpochRegistry::new();
        let hw = seed_slot_regs(id, 0, 0x01000000, 0x01000000);
        let mut ops = FakeHm2004Ops(hw.clone());

        open_omcc_session_with_ops(&epochs, id, None, &mut ops).unwrap();
        let epoch = epochs.activate(id);
        epochs.deactivate(id);
        epochs.activate(id);
        let err = open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert_eq!(hw.lock().unwrap().reads, 0);
    }

    #[test]
    fn failed_business_prepare_keeps_omcc_available_for_retry() {
        let id = 14;
        let epochs = SlotEpochRegistry::new();
        let epoch = epochs.activate(id);
        let hw = seed_slot_regs(id, 0, 0x01000000, 0x01000000);
        let mut ops = FakeHm2004Ops(hw.clone());
        open_omcc_session_with_ops(&epochs, id, Some(epoch), &mut ops).unwrap();

        hw.lock().unwrap().fail_ploam = true;
        {
            let mut tx = Hm2004TxCore::open_with_ops(id, None, FakeHm2004Ops(hw.clone())).unwrap();
            assert!(tx.prepare_business_alloc().is_err());
        }

        let st = hw.lock().unwrap();
        assert_eq!(st.regs[&SLOT_ENABLE_REG], 1 << id);
        assert_eq!(
            st.regs[&(MANAGEMENT_GRANT_BASE + 16 * u32::from(id))],
            0x1100003c
        );
        assert_eq!(
            st.regs[&(BUSINESS_GRANT_BASE + 16 * u32::from(id))],
            0x01000000
        );
        assert_eq!(st.ploams, vec![(id, true), (id, false)]);
    }

    #[test]
    fn disabling_one_slot_preserves_other_live_slots() {
        let both = enable_bit(enable_bit(0x80000000, 1, true), 2, true);
        assert_eq!(enable_bit(both, 1, false), 0x80000004);
        assert_eq!(enable_bit(both, 2, false), 0x80000002);
    }
}
