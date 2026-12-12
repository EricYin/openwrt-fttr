//! Shared Cane FPGA driver and daemon-side test fixture.
pub use fttr_core::tianyi_fpga::*;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{collections::BTreeMap, io, time::Duration};

    #[derive(Default)]
    pub(crate) struct MockCaneBus {
        pub regs: BTreeMap<u32, u32>,
        pub reads: Vec<u32>,
        pub writes: Vec<(u32, u32)>,
        pub resets: Vec<(u32, u32)>,
    }

    impl MockCaneBus {
        pub(crate) fn new_ready() -> Self {
            let mut bus = Self::default();
            bus.regs.insert(REG_VERSION, EXPECTED_VERSION);
            bus.regs.insert(0x00c0_8008, 1 << 6);
            bus.regs
                .insert(0x00c0_c5c0, (1 << 25) | (1 << 24) | (1 << 23) | (1 << 22));
            bus.regs.insert(REG_SEED_SRC, 0x1234);
            bus
        }
    }

    impl CaneBus for MockCaneBus {
        fn read_reg(&mut self, addr: u32) -> io::Result<u32> {
            self.reads.push(addr);
            Ok(*self.regs.get(&addr).unwrap_or(&0))
        }
        fn write_reg(&mut self, addr: u32, val: u32) -> io::Result<()> {
            self.regs.insert(addr, val);
            self.writes.push((addr, val));
            Ok(())
        }
        fn reset_pulse(&mut self, low_ms: u32, settle_ms: u32) -> io::Result<()> {
            self.resets.push((low_ms, settle_ms));
            Ok(())
        }
        fn sleep(&mut self, _duration: Duration) {}
    }
}
