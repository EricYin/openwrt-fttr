//! GDBA scene selection and hardware slot layout.
use std::{io, ops::Range};

pub const MAX_DS_SLOT_ROWS: u16 = 64;
pub const GDBA_WORK_CFG: u32 = 0x500;
pub const GDBA_B_ALL_CFG: u32 = 0x521;

/// GDBA downstream T-CONT slot layout controlled by `g_gdba_config_sence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdbaScene {
    /// Scene 4: up to 64 ONUs, four slots per ONU.
    FourPerOnu,
    /// Scene 2: up to 128 ONUs, two slots packed per ONU.
    TwoPerOnu,
    /// Scene 8: up to 32 ONUs, eight slots across two rows per ONU.
    EightPerOnu,
}

impl GdbaScene {
    pub const fn stock_code(self) -> u8 {
        match self {
            Self::FourPerOnu => 4,
            Self::TwoPerOnu => 2,
            Self::EightPerOnu => 8,
        }
    }

    pub fn from_stock_code(code: u8) -> io::Result<Self> {
        match code {
            4 => Ok(Self::FourPerOnu),
            2 => Ok(Self::TwoPerOnu),
            8 => Ok(Self::EightPerOnu),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported GDBA scene selector",
            )),
        }
    }

    pub fn row_targets(self, onu_index: u16) -> io::Result<Vec<(u32, Range<usize>)>> {
        match self {
            Self::FourPerOnu if onu_index < MAX_DS_SLOT_ROWS => {
                Ok(vec![(u32::from(onu_index), 0..4)])
            }
            Self::TwoPerOnu if onu_index < MAX_DS_SLOT_ROWS * 2 => {
                let start = usize::from((onu_index & 1) * 2);
                Ok(vec![(u32::from(onu_index >> 1), start..start + 2)])
            }
            Self::EightPerOnu if onu_index < MAX_DS_SLOT_ROWS / 2 => {
                let base = u32::from(onu_index) * 2;
                Ok(vec![(base, 0..4), (base + 1, 0..4)])
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ONU index exceeds GDBA Active/Pending table capacity for scene",
            )),
        }
    }
}
