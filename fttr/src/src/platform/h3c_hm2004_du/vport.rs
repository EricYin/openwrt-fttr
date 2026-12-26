//! Per-ONU IEEE 802.1Q (TPID 0x8100) VPORT Linux VLAN subinterfaces over shared `fttr0`.
//!
//! The HM2004-DU FPGA tags downstream/upstream ONU data frames on `fttr0` with
//! outer 802.1Q `VID = 0x100 + onu_id` (`256..271`) at `PCP=0`, while `h3c-fmcs`
//! intercepts only `PCP=1` OMCI frames in its `rx_handler`.
use super::active_resources;
use crate::platform::openwrt::vport::{self, VlanProtocol, VportProfile};
use std::{io, sync::atomic::AtomicBool};

pub use vport::NNI_MTU;

const PROFILE: VportProfile = VportProfile {
    nni: "fttr0",
    protocol: VlanProtocol::Dot1Q,
    alias: "fttrd:h3c-vport",
    nni_mtu: NNI_MTU,
};

fn gem_to_vid(gem_id: u16) -> io::Result<u16> {
    if (0x100..=0x10f).contains(&gem_id) {
        Ok(gem_id)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("HM2004-DU GEM/VID {gem_id:#x} is outside 0x100..=0x10f"),
        ))
    }
}

pub(super) fn is_downstream_port(iface: &str, number: u8) -> bool {
    vport::is_downstream_port(PROFILE, active_resources(), iface, number, gem_to_vid)
}

pub fn is_port_up(iface: &str) -> io::Result<bool> {
    vport::is_port_up(iface)
}

pub fn prepare_nni_and_ports(stopping: &AtomicBool) -> io::Result<()> {
    vport::prepare_nni_and_ports(
        PROFILE,
        PROFILE.nni,
        active_resources(),
        &super::RESOURCES,
        gem_to_vid,
        stopping,
    )
}

pub fn set_port_up(onu_id: u8, up: bool) -> io::Result<()> {
    vport::set_port_up(PROFILE, active_resources(), onu_id, up, gem_to_vid)
}

pub fn set_ports_down(onu_ids: &[u8]) -> io::Result<()> {
    vport::set_ports_down(PROFILE, active_resources(), onu_ids, gem_to_vid)
}

pub fn bring_all_ports_down() -> io::Result<()> {
    vport::bring_all_ports_down(PROFILE, active_resources(), gem_to_vid)
}

pub fn remove_ports() -> io::Result<()> {
    vport::remove_ports(PROFILE, active_resources(), gem_to_vid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gem_to_vid_accepts_hm2004_fpga_range() {
        assert_eq!(gem_to_vid(0x100).unwrap(), 256);
        assert_eq!(gem_to_vid(0x10f).unwrap(), 271);
        assert!(gem_to_vid(0x0ff).is_err());
        assert!(gem_to_vid(0x110).is_err());
    }
}
