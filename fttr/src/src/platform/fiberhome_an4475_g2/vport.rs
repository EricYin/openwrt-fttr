//! Per-ONU IEEE 802.1ad (TPID 0x88a8) VPORT Linux VLAN subinterfaces over shared `fttr0`.
//!
//! FSL maps upstream/downstream NNI outer VLAN IDs using `VID = gem_port_id - NNI_GEMPORT_OFFSET`.
//! Programming the FSL NNI TPID to `0x88a8` lets the standard Linux `8021q` stack demultiplex
//! each ONU onto its own `fttr1..fttr128` netdev while preserving inner `0x8100` business/TR-069 VLANs.
use super::active_resources;
use crate::platform::openwrt::vport::{self, VlanProtocol, VportProfile};
use std::{io, sync::atomic::AtomicBool};

pub use vport::NNI_MTU;

const PROFILE: VportProfile = VportProfile {
    nni: "fttr0",
    protocol: VlanProtocol::Dot1Ad,
    alias: "fttrd:fiberhome-vport",
    nni_mtu: NNI_MTU,
};

pub fn gem_to_vid(gem_id: u16, offset: u16) -> io::Result<u16> {
    let vid = gem_id.checked_sub(offset).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("GEM {gem_id} is below NNI offset {offset}"),
        )
    })?;
    if !(1..=4094).contains(&vid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mapped NNI VLAN ID {vid} is outside 1..=4094"),
        ));
    }
    Ok(vid)
}

fn default_vid(gem_id: u16) -> io::Result<u16> {
    gem_to_vid(
        gem_id,
        super::initialization::defaults::DEFAULT_NNI_GEMPORT_OFFSET,
    )
}

pub(super) fn is_downstream_port(iface: &str, number: u8) -> bool {
    vport::is_downstream_port(PROFILE, active_resources(), iface, number, default_vid)
}

pub fn prepare_nni_and_ports(nni: &str, gem_offset: u16, stopping: &AtomicBool) -> io::Result<()> {
    vport::prepare_nni_and_ports(
        PROFILE,
        nni,
        active_resources(),
        &super::RESOURCES,
        |gem_id| gem_to_vid(gem_id, gem_offset),
        stopping,
    )
}

pub fn set_port_up(onu_id: u8, up: bool) -> io::Result<()> {
    vport::set_port_up(PROFILE, active_resources(), onu_id, up, default_vid)
}

pub fn bring_all_ports_down() -> io::Result<()> {
    vport::bring_all_ports_down(PROFILE, active_resources(), default_vid)
}

pub fn remove_ports() -> io::Result<()> {
    vport::remove_ports(PROFILE, active_resources(), default_vid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::openwrt::network::network_references_interface;

    #[test]
    fn gem_to_vid_maps_fsl_slots_and_rejects_out_of_range() {
        assert_eq!(gem_to_vid(0x100, 255).unwrap(), 1);
        assert_eq!(gem_to_vid(0x101, 255).unwrap(), 2);
        assert_eq!(gem_to_vid(0x10f, 255).unwrap(), 16);
        assert_eq!(gem_to_vid(0x17f, 255).unwrap(), 128);
        assert!(gem_to_vid(255, 255).is_err());
        assert!(gem_to_vid(254, 255).is_err());
        assert!(gem_to_vid(4095, 0).is_err());
    }

    #[test]
    fn stale_port_network_references_include_vlan_children_but_not_other_slots() {
        assert!(network_references_interface(
            "list ports 'fttr128'",
            "fttr128"
        ));
        assert!(network_references_interface(
            "option device 'fttr128.46'",
            "fttr128"
        ));
        assert!(!network_references_interface(
            "list ports 'fttr128'",
            "fttr12"
        ));
    }
}
