//! Local optical operations. Callers are responsible for optical ownership.
use super::{
    calibration_table::{CalibrationTable, TABLE_BYTES},
    optical::{i2c_dev::I2cDevice, OpticalBus},
    profile::{initialize_ux3326s, StockPacer, UX3326S_DEVICE_ADDRESS},
    protocol::Fsl,
    transport::Device,
};
use crate::diagnostics::BosaCalibrationEvidence;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::Duration,
};

const DOWNSTREAM_OPTICAL_I2C_DEV: &str = "/dev/i2c-0";
const FSL_DEVICE_PATH: &str = "/dev/fsl-1fbd4000.fsl";

pub fn read_bosa_reg(address: u32) -> io::Result<u32> {
    let reg = bosa_address(address)?;
    let mut bus = open_optical_bus()?;
    let mut val = [0u8; 1];
    bus.read(UX3326S_DEVICE_ADDRESS, reg, &mut val)?;
    Ok(u32::from(val[0]))
}

pub fn write_bosa_reg(address: u32, value: u32) -> io::Result<()> {
    let reg = bosa_address(address)?;
    let byte = u8::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UX3326S I2C register value must be within 0..=0xff",
        )
    })?;
    open_optical_bus()?.write(UX3326S_DEVICE_ADDRESS, reg, &[byte])
}

fn bosa_address(address: u32) -> io::Result<u8> {
    u8::try_from(address).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UX3326S I2C register address must be within 0..=0xff",
        )
    })
}

fn open_optical_bus() -> io::Result<OpticalBus<I2cDevice>> {
    Ok(OpticalBus::new(I2cDevice::open(Path::new(
        DOWNSTREAM_OPTICAL_I2C_DEV,
    ))?))
}

fn open_fsl() -> io::Result<Fsl<Device>> {
    Ok(Fsl::new(Device::open(Path::new(FSL_DEVICE_PATH))?))
}

pub fn set_optical_tx_enable(enabled: bool) -> io::Result<()> {
    open_fsl()?.set_tx_enabled(enabled)
}

pub fn get_optical_tx_enable() -> io::Result<bool> {
    open_fsl()?.is_tx_enabled()
}

/// Disable downstream TX before opening the table. If TX-off is refused, no
/// optical register writes are attempted. TX stays off afterwards.
pub fn calibrate_bosa(source: &Path, offset: u64) -> io::Result<BosaCalibrationEvidence> {
    set_optical_tx_enable(false)?;
    let mut file = File::open(source)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut raw = [0u8; TABLE_BYTES];
    file.read_exact(&mut raw)?;
    program_table(&raw, || Ok(()))
}

/// Program a validated table with the downstream transmitter already disabled.
pub fn program_table(
    raw: &[u8],
    mut checkpoint: impl FnMut() -> io::Result<()>,
) -> io::Result<BosaCalibrationEvidence> {
    checkpoint()?;
    let table = CalibrationTable::parse(raw)?;
    let mut bus = open_optical_bus()?;
    struct SleepPacer;
    impl StockPacer for SleepPacer {
        fn after_write(&mut self, _loop_iterations: u32) -> io::Result<()> {
            std::thread::sleep(Duration::from_micros(200));
            Ok(())
        }
    }
    let chip = initialize_ux3326s(&mut bus, &table, &mut SleepPacer, checkpoint)?;
    Ok(BosaCalibrationEvidence {
        chip_id: chip.discriminator(),
        page: chip.current_page(),
        table_bytes: raw.len(),
    })
}
