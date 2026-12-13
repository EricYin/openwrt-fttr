//! Offline Tianyi TYFZA1 diagnostics over the shared Cane FPGA/BOSA drivers.
use crate::{
    diagnostics::{BosaCalibrationEvidence, PlatformDiagnostics},
    tianyi_fpga::{is_valid_version, CaneDevice, CaneOlt, STATUS_ASIC, STATUS_DONE},
    tianyi_optical as optical,
};
use std::{io, path::Path};

/// Offline Tianyi TYFZA1 FPGA and BOSA diagnostics.
pub struct TianyiOffline;

fn with_olt<T>(f: impl FnOnce(&mut CaneOlt<CaneDevice>) -> io::Result<T>) -> io::Result<T> {
    let mut olt = CaneOlt::new(CaneDevice::open()?);
    f(&mut olt)
}

impl PlatformDiagnostics for TianyiOffline {
    fn read_fpga_reg(&self, address: u32) -> io::Result<u32> {
        with_olt(|olt| olt.read_reg(address))
    }

    fn write_fpga_reg(&self, address: u32, value: u32) -> io::Result<()> {
        with_olt(|olt| olt.write_reg(address, value))
    }

    fn read_bosa_reg(&self, address: u32) -> io::Result<u32> {
        let reg = u8::try_from(address).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "BOSA register address must be within 0..=0xff",
            )
        })?;
        with_olt(|olt| optical::ux3326s_read_reg(olt, reg).map(u32::from))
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
        with_olt(|olt| optical::ux3326s_write_reg(olt, reg, val))
    }

    fn load_bitstream(&self, path: &Path) -> io::Result<()> {
        let mut dev = CaneDevice::open()?;
        let status = dev.status()?;
        if (status.flags & STATUS_ASIC) != 0 {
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
            Ok(status) if (status.flags & STATUS_ASIC) != 0 => {
                format!("asic_ready (UMM1001M 0x{:08x})", status.fpga_version)
            }
            Ok(status)
                if (status.flags & STATUS_DONE) != 0 && is_valid_version(status.fpga_version) =>
            {
                format!("ready (0x{:08x})", status.fpga_version)
            }
            Ok(status) if (status.flags & STATUS_DONE) != 0 => {
                format!("loaded_unverified (0x{:08x})", status.fpga_version)
            }
            Ok(_) => "not_loaded".into(),
            Err(error) => format!("unavailable ({error})"),
        }
    }

    fn set_optical_tx_enable(&self, enabled: bool) -> io::Result<()> {
        let bosa = optical::load_factory_calibration().ok();
        with_olt(|olt| {
            olt.set_tx_enabled(enabled)?;
            if let Some(blob) = &bosa {
                let _ =
                    optical::sync_laser_tx_state_for(olt, blob.chip_type, blob.i2c_addr, enabled);
            }
            Ok(())
        })
    }

    fn get_optical_tx_enable(&self) -> io::Result<bool> {
        with_olt(|olt| olt.is_tx_enabled())
    }

    fn calibrate_bosa(&self, source: &Path, offset: u64) -> io::Result<BosaCalibrationEvidence> {
        let blob = optical::load_calibration_file(source, offset)?;
        with_olt(|olt| {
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
