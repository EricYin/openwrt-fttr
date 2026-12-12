//! HM2004-DU host resource assignments.
use crate::resources::{OnuResources, Resources};

/// Hardware slots, independent of the GPON protocol ONU-ID limit.
pub const ONU_COUNT: usize = 16;

const ONU_IDS: [u8; ONU_COUNT] = {
    let mut ids = [0; ONU_COUNT];
    let mut index = 0;
    while index < ONU_COUNT {
        ids[index] = index as u8;
        index += 1;
    }
    ids
};

const DOWNSTREAM_INTERFACES: [&str; ONU_COUNT] = [
    "fttr1", "fttr2", "fttr3", "fttr4", "fttr5", "fttr6", "fttr7", "fttr8", "fttr9", "fttr10",
    "fttr11", "fttr12", "fttr13", "fttr14", "fttr15", "fttr16",
];

pub const RESOURCES: Resources = Resources {
    onu_ids: &ONU_IDS,
    management_interfaces: &["molt_ploam", "molt_omci", "fttr0"],
    capture_interface: Some("fttr0"),
    downstream_interfaces: &DOWNSTREAM_INTERFACES,
    allocations: &allocations(),
};

const fn allocations() -> [OnuResources; ONU_COUNT] {
    let mut entries = [OnuResources {
        onu_id: 0,
        alloc_id: 0,
        gem_id: 0,
        interface: None,
    }; ONU_COUNT];
    let mut index = 0;
    while index < entries.len() {
        entries[index] = OnuResources {
            onu_id: index as u8,
            alloc_id: 0x100 + index as u16,
            gem_id: 0x100 + index as u16,
            interface: Some(DOWNSTREAM_INTERFACES[index]),
        };
        index += 1;
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_table_has_expected_assignments() {
        RESOURCES.validate().unwrap();
        assert_eq!(RESOURCES.onu_ids.len(), 16);
        for id in 0..16 {
            let entry = RESOURCES.onu(id).unwrap();
            assert_eq!(entry.alloc_id, 0x100 + u16::from(id));
            assert_eq!(entry.gem_id, 0x100 + u16::from(id));
            assert_eq!(entry.interface, Some(DOWNSTREAM_INTERFACES[id as usize]));
        }
    }
}
