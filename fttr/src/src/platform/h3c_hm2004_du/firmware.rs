//! HM2004-DU FPGA firmware lifecycle.
use std::{io, path::Path};

pub use fttr_core::h3c_firmware::{is_driver_loaded, FpgaStatus};

pub fn get_fpga_status() -> FpgaStatus {
    fttr_core::h3c_firmware::get_fpga_status_with(super::fmcs::read_fpga_reg)
}

pub fn load_bitstream(path: &Path) -> io::Result<()> {
    fttr_core::h3c_firmware::load_bitstream_with(path, super::fmcs::read_fpga_reg)
}
