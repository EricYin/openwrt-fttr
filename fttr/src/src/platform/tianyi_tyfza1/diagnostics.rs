//! Tianyi TYFZA1 Cane 2.5G FPGA & UX3326S hardware diagnostics.
#[cfg(test)]
use super::fpga::{
    REG_ASIC_CHIP_ID, REG_DS_GEM_BASE, REG_GPON_CTRL, REG_PANGO_DBA_BASE, REG_SLOT_DBA_BASE,
    REG_SLOT_STATE_BASE, REG_US_GEM_BASE, REG_VERSION,
};
use super::{
    fpga::{is_valid_version, CaneBus, CaneDevice, CaneOlt, STATUS_ASIC, STATUS_DONE},
    optical,
};
use crate::platform::{backend::PlatformDiagnostics, diagnostics::BosaCalibrationEvidence};
use fttr_api::{FpgaDiagnosticRequest, FpgaSnapshot};
use std::{io, path::Path};

pub(crate) struct Tyfza1Diagnostics;

impl PlatformDiagnostics for Tyfza1Diagnostics {
    fn read_fpga_reg(&self, address: u32) -> io::Result<u32> {
        super::runtime::with_olt_or_open(|olt| olt.read_reg(address))
    }

    fn write_fpga_reg(&self, address: u32, value: u32) -> io::Result<()> {
        super::runtime::with_olt_or_open(|olt| olt.write_reg(address, value))
    }

    fn read_bosa_reg(&self, address: u32) -> io::Result<u32> {
        let reg = u8::try_from(address).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOSA register address must be within 0..=0xff",
            )
        })?;
        super::runtime::with_olt_or_open(|olt| optical::ux3326s_read_reg(olt, reg).map(u32::from))
    }

    fn write_bosa_reg(&self, address: u32, value: u32) -> io::Result<()> {
        let reg = u8::try_from(address).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOSA register address must be within 0..=0xff",
            )
        })?;
        let val = u8::try_from(value).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOSA register value must be within 0..=0xff",
            )
        })?;
        super::runtime::with_olt_or_open(|olt| optical::ux3326s_write_reg(olt, reg, val))
    }

    fn load_bitstream(&self, path: &Path) -> io::Result<()> {
        let mut dev = CaneDevice::open()?;
        let st = dev.status()?;
        if (st.flags & STATUS_ASIC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UMM1001M FTTR OLT ASIC does not use an SPI FPGA bitstream",
            ));
        }
        let end = dev.load_bitstream_path(path, true)?;
        if !is_valid_version(end.fpga_version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Cane FPGA loaded {} bytes but read invalid version 0x{:08x}",
                    end.bytes_loaded, end.fpga_version
                ),
            ));
        }
        Ok(())
    }

    fn firmware_status(&self) -> String {
        match CaneDevice::open().and_then(|dev| dev.status()) {
            Ok(st) if (st.flags & STATUS_ASIC) != 0 => {
                format!("asic_ready (UMM1001M 0x{:08x})", st.fpga_version)
            }
            Ok(st) if (st.flags & STATUS_DONE) != 0 && is_valid_version(st.fpga_version) => {
                format!("ready (0x{:08x})", st.fpga_version)
            }
            Ok(st) if (st.flags & STATUS_DONE) != 0 => {
                format!("loaded_unverified (0x{:08x})", st.fpga_version)
            }
            Ok(_) => "not_loaded".into(),
            Err(error) => format!("unavailable ({error})"),
        }
    }

    fn set_optical_tx_enable(&self, enabled: bool) -> io::Result<()> {
        let bosa = optical::load_factory_calibration().ok();
        super::runtime::with_olt_or_open(|olt| {
            olt.set_tx_enabled(enabled)?;
            if let Some(ref blob) = bosa {
                let _ =
                    optical::sync_laser_tx_state_for(olt, blob.chip_type, blob.i2c_addr, enabled);
            }
            Ok(())
        })
    }

    fn get_optical_tx_enable(&self) -> io::Result<bool> {
        super::runtime::with_olt_or_open(|olt| olt.is_tx_enabled())
    }

    fn calibrate_bosa(&self, source: &Path, offset: u64) -> io::Result<BosaCalibrationEvidence> {
        let blob = optical::load_calibration_file(source, offset)?;
        super::runtime::with_olt_or_open(|olt| {
            let was_tx_enabled = olt.is_tx_enabled()?;
            olt.set_tx_enabled(false)?;
            let _ = optical::sync_laser_tx_state_for(olt, blob.chip_type, blob.i2c_addr, false);
            let _receipt = optical::program_calibration(olt, &blob, || Ok(()))?;
            if was_tx_enabled {
                olt.set_tx_enabled(true)?;
                let _ = optical::sync_laser_tx_state_for(olt, blob.chip_type, blob.i2c_addr, true);
            }
            Ok(BosaCalibrationEvidence {
                chip_id: blob.chip_type,
                page: 0,
                table_bytes: blob.raw.len(),
            })
        })
    }
}

pub(crate) fn read_fpga_snapshot<B: CaneBus>(
    request: &FpgaDiagnosticRequest,
    olt: &mut CaneOlt<B>,
) -> io::Result<FpgaSnapshot> {
    fttr_core::tianyi_fpga::read_fpga_snapshot(request, olt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::tianyi_tyfza1::fpga::tests::MockCaneBus;

    #[test]
    fn fpga_snapshot_reads_cane_registers_and_slot_entries() {
        let mut bus = MockCaneBus::new_ready();
        bus.regs.insert(REG_GPON_CTRL, 5);
        bus.regs.insert(REG_SLOT_STATE_BASE + 3, 3);
        bus.regs.insert(REG_SLOT_DBA_BASE, 0x003c_003c);
        bus.regs.insert(REG_SLOT_DBA_BASE + 4, 0x0000_4bf0);
        bus.regs.insert(REG_DS_GEM_BASE, 0x100);
        bus.regs.insert(REG_US_GEM_BASE, 0x200);

        let mut olt = CaneOlt::new(bus);
        let snap =
            read_fpga_snapshot(&FpgaDiagnosticRequest { onu_id: Some(0) }, &mut olt).unwrap();
        assert_eq!(snap.schema_version, 2);
        assert!(snap.main_bandwidth_enabled);
        assert_eq!(snap.onus.len(), 1);
        assert_eq!(snap.onus[0].management.bandwidth_raw, 0x003c_003c);
        assert_eq!(snap.onus[0].business.bandwidth_raw, 0x0000_4bf0);
        assert_eq!(snap.counters.get("slot_00_ds_gem"), Some(&0x100));
        assert_eq!(snap.counters.get("slot_00_us_gem"), Some(&0x200));
    }

    #[test]
    fn fpga_snapshot_handles_pango_gen1_without_cane_apb_reads() {
        let mut bus = MockCaneBus::new_ready();
        bus.regs.insert(REG_VERSION, 0x2309_1441);
        bus.regs.insert(REG_GPON_CTRL, 0x3);
        let hw_slot =
            super::super::fpga::hw_slot_for(super::super::fpga::FpgaGeneration::PangoGen1, 0);
        bus.regs.insert(
            REG_SLOT_STATE_BASE + u32::from(hw_slot) * 4 + 3,
            0xc03f_0000,
        );
        bus.regs
            .insert(REG_SLOT_STATE_BASE + u32::from(hw_slot) * 4 + 2, 0x0953);
        bus.regs
            .insert(REG_PANGO_DBA_BASE + u32::from(hw_slot) * 2, 0x0010);
        bus.regs
            .insert(REG_PANGO_DBA_BASE + u32::from(hw_slot) * 2 + 1, 0x0200);

        let mut olt = CaneOlt::new(bus);
        let snap =
            read_fpga_snapshot(&FpgaDiagnosticRequest { onu_id: Some(0) }, &mut olt).unwrap();
        assert!(snap.main_bandwidth_enabled);
        assert!(snap.limitations.contains("Pango P2GL Gen1"));
        assert!(!snap.raw_registers.contains_key("wtg_serdes_sts"));
        assert!(!snap.raw_registers.contains_key("pon_serdes_sts"));
        assert_eq!(snap.onus[0].lob, 0xc03f);
        assert_eq!(snap.onus[0].bip, 0x0953);
    }

    #[test]
    fn fpga_snapshot_reads_umm1001m_asic_registers_and_high_status_bits() {
        let mut bus = MockCaneBus::default();
        bus.regs.insert(REG_ASIC_CHIP_ID, 0xa000_9690);
        bus.regs.insert(REG_GPON_CTRL, 0x4);
        bus.regs.insert(REG_SLOT_STATE_BASE + 3, 0x4008_0000); // O5 active
        bus.regs.insert(REG_SLOT_STATE_BASE + 2, 0x0555);
        bus.regs.insert(REG_SLOT_DBA_BASE, 0x003c_003c);
        bus.regs.insert(REG_SLOT_DBA_BASE + 4, 0x0000_4bf0);

        let mut olt = CaneOlt::new(bus);
        let snap =
            read_fpga_snapshot(&FpgaDiagnosticRequest { onu_id: Some(0) }, &mut olt).unwrap();
        assert!(snap.main_bandwidth_enabled);
        assert!(snap.limitations.contains("UMM1001M"));
        assert_eq!(snap.raw_registers.get("asic_chip_id"), Some(&0xa000_9690));
        assert_eq!(snap.onus[0].lob, 0x4008);
        assert_eq!(snap.onus[0].bip, 0x0555);
        assert_eq!(snap.onus[0].management.bandwidth_raw, 0x003c_003c);
        assert_eq!(snap.onus[0].business.bandwidth_raw, 0x0000_4bf0);
    }
}
