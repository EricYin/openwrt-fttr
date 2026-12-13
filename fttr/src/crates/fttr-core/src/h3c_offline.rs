//! Direct, offline HM2004-DU hardware diagnostics.
//!
//! This adapter deliberately uses the same FMCS and firmware primitives as the
//! daemon backend, without invoking daemon calibration/runtime bookkeeping.
use crate::{diagnostics::PlatformDiagnostics, h3c_firmware, h3c_fmcs};
use std::{io, path::Path, thread};

/// H3C HM2004-DU diagnostics for commands which operate directly on hardware.
#[derive(Clone, Copy, Debug, Default)]
pub struct H3cOffline;

impl PlatformDiagnostics for H3cOffline {
    fn read_fpga_reg(&self, address: u32) -> io::Result<u32> {
        h3c_fmcs::read_fpga_reg(address)
    }

    fn write_fpga_reg(&self, address: u32, value: u32) -> io::Result<()> {
        h3c_fmcs::write_fpga_reg(address, value)
    }

    fn read_bosa_reg(&self, address: u32) -> io::Result<u32> {
        h3c_fmcs::read_bosa_reg(address)
    }

    fn write_bosa_reg(&self, address: u32, value: u32) -> io::Result<()> {
        h3c_fmcs::write_bosa_reg(address, value)
    }

    fn load_bitstream(&self, path: &Path) -> io::Result<()> {
        h3c_firmware::load_bitstream_with(path, h3c_fmcs::read_fpga_reg)
    }

    fn firmware_status(&self) -> String {
        h3c_firmware::get_fpga_status_with(h3c_fmcs::read_fpga_reg).to_string()
    }

    fn set_optical_tx_enable(&self, enabled: bool) -> io::Result<()> {
        if enabled {
            // Enabling TX in the daemon includes selecting/applying calibration and
            // publishing its runtime state. That transition is intentionally not
            // reproduced by this stateless offline adapter.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "offline optical TX enable requires daemon calibration state",
            ));
        }
        h3c_fmcs::disable_optical_tx_with(
            h3c_fmcs::write_fpga_reg,
            thread::sleep,
            h3c_fmcs::read_fpga_reg,
        )
    }

    fn get_optical_tx_enable(&self) -> io::Result<bool> {
        h3c_fmcs::parse_optical_reset_state(h3c_fmcs::read_fpga_reg(
            h3c_fmcs::FPGA_REG_OPTICAL_RESET,
        )?)
    }
}
