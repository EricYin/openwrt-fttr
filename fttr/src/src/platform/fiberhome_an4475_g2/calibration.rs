//! Validation of the stock 2 KiB optical table, not an optical programming recipe.
use fttr_api::{
    NativeCalibrationApplication, NativeCalibrationInfo, NativeCalibrationTable,
    PlatformCalibrationProfile,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

pub use fttr_core::fiberhome::calibration_table::{
    CalibrationTable, HEADER_BYTES, PAYLOAD_BYTES, TABLE_BYTES,
};

pub(super) const FACTORY_SOURCE: &str = "/dev/ubi0_3";
pub(super) const FACTORY_OFFSET: u64 = 0x1a5000;
static APPLICATION: OnceLock<Mutex<NativeCalibrationApplication>> = OnceLock::new();

fn application() -> &'static Mutex<NativeCalibrationApplication> {
    APPLICATION.get_or_init(|| Mutex::new(Default::default()))
}

pub(super) fn load_factory() -> io::Result<Vec<u8>> {
    let mut file = File::open(FACTORY_SOURCE)?;
    file.seek(SeekFrom::Start(FACTORY_OFFSET))?;
    let mut raw = vec![0; TABLE_BYTES];
    file.read_exact(&mut raw)?;
    validate_factory(&raw)?;
    Ok(raw)
}

fn validate_factory(raw: &[u8]) -> io::Result<()> {
    CalibrationTable::parse(raw)?.require_chip(super::profile::UX3326S_CHIP_ID)
}

fn table_info(raw: io::Result<Vec<u8>>) -> NativeCalibrationTable {
    let mut info = NativeCalibrationTable {
        source: FACTORY_SOURCE.into(),
        offset: FACTORY_OFFSET as u32,
        size: TABLE_BYTES as u32,
        payload_bytes: PAYLOAD_BYTES as u32,
        chip_id: None,
        sha256: None,
        valid: false,
        error: None,
    };
    match raw {
        Ok(bytes) => {
            info.sha256 = Some(format!("{:x}", Sha256::digest(&bytes)));
            match validate_factory(&bytes) {
                Ok(()) => {
                    info.valid = true;
                    info.chip_id = Some(super::profile::UX3326S_CHIP_ID);
                }
                Err(error) => info.error = Some(error.to_string()),
            }
        }
        Err(error) => info.error = Some(error.to_string()),
    }
    info
}

pub(super) fn info() -> NativeCalibrationInfo {
    let factory_table = table_info(load_factory());
    let mut applied = application()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    applied.applied &= factory_table.valid && applied.sha256 == factory_table.sha256;
    NativeCalibrationInfo {
        profile: PlatformCalibrationProfile::Ux3326sFactory,
        can_apply: factory_table.valid,
        can_upload: false,
        can_select: false,
        factory_table,
        application: applied,
    }
}

/// Called only by the optical owner, with downstream disabled and users quiesced.
pub(super) fn apply_factory(mut checkpoint: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    apply_with(
        application(),
        load_factory,
        |raw, checkpoint| {
            fttr_core::fiberhome::optical_diagnostics::program_table(raw, checkpoint).map(|_| ())
        },
        &mut checkpoint,
    )
}

// Inject only the hardware/source boundaries; tests exercise the same receipt
// invalidation and final-deadline policy without accessing calibration devices.
fn apply_with(
    state: &Mutex<NativeCalibrationApplication>,
    load: impl FnOnce() -> io::Result<Vec<u8>>,
    program: impl FnOnce(&[u8], &mut dyn FnMut() -> io::Result<()>) -> io::Result<()>,
    checkpoint: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    *state
        .lock()
        .map_err(|_| io::Error::other("calibration state poisoned"))? = Default::default();
    let result = load().and_then(|raw| {
        validate_factory(&raw)?;
        checkpoint()?;
        let sha256 = format!("{:x}", Sha256::digest(&raw));
        program(&raw, checkpoint)?;
        // The final pacing interval may have crossed cancellation/deadline.
        // Do not publish success or permit TX restoration in that case.
        checkpoint()?;
        Ok(NativeCalibrationApplication {
            applied: true,
            sha256: Some(sha256),
            applied_unix: Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .min(u32::MAX as u64) as u32,
            ),
            register_writes: super::profile::UX3326S_REGISTER_WRITES,
            live_signature_verified: true,
            error: None,
        })
    });
    let mut state = state
        .lock()
        .map_err(|_| io::Error::other("calibration state poisoned"))?;
    match result {
        Ok(receipt) => {
            *state = receipt;
            Ok(())
        }
        Err(error) => {
            state.error = Some(error.to_string());
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests;
