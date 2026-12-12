//! FiberHome packed GEM table access, shared by initialization and runtime.
use super::protocol::{Bus, Fsl, MAX_ROW};
use crate::diagnostics::RegisterSpace;
use std::io;

pub const MAX_ONU_INDEX: u16 = 127;
pub const ACTIVE_REG_WORDS: usize = 4;
/// 128-bit ONU active bitmap.
pub const BMP_CFG_ONU_ACTIVE: u32 = 0x602;
/// Packed GEM port configuration table.
pub const PORTID_CFG_TAB: u32 = 0x48a;
/// Packed GEM WMCI and AES enable table.
pub const UP_WMCI_AES_EN_CFG_TAB: u32 = 0x4a7;

/// Updates one packed GEM slot while preserving its neighbors.
pub fn configure_gem_port<B: Bus>(
    fsl: &mut Fsl<B>,
    onu_index: u16,
    flag: u8,
    gem_port_id: u16,
    enable: bool,
) -> io::Result<()> {
    if u32::from(gem_port_id) > MAX_ROW || onu_index > MAX_ONU_INDEX || flag > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid GEM Port-ID, ONU index, or flag",
        ));
    }
    let row = u32::from(gem_port_id >> 2);
    let shift = u32::from(gem_port_id & 0x3) * 8;
    let slot_mask = 0xffu32 << shift;
    let entry = if enable {
        u32::from((onu_index as u8 & 0x7f) | (flag << 7)) << shift
    } else {
        0
    };
    let mut words = fsl.read(RegisterSpace::Memory, PORTID_CFG_TAB, row, 1)?;
    words[0] = (words[0] & !slot_mask) | entry;
    fsl.write(RegisterSpace::Memory, PORTID_CFG_TAB, row, &words)
}

/// Updates one GEM's WMCI/AES bits while preserving the other seven.
pub fn set_gem_wmci_aes<B: Bus>(
    fsl: &mut Fsl<B>,
    gem_port_id: u16,
    wmci_enable: bool,
    aes_enable: bool,
) -> io::Result<()> {
    if u32::from(gem_port_id) > MAX_ROW {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "GEM Port-ID exceeds 12-bit GPON range",
        ));
    }
    let row = u32::from(gem_port_id >> 3);
    let bit = u32::from(gem_port_id & 0x7);
    let aes_mask = 1u32 << bit;
    let wmci_mask = 1u32 << (bit + 8);
    let mut words = fsl.read(RegisterSpace::Memory, UP_WMCI_AES_EN_CFG_TAB, row, 1)?;
    let mut val = words[0] & !(aes_mask | wmci_mask);
    if aes_enable {
        val |= aes_mask;
    }
    if wmci_enable {
        val |= wmci_mask;
    }
    words[0] = val;
    fsl.write(RegisterSpace::Memory, UP_WMCI_AES_EN_CFG_TAB, row, &words)
}
