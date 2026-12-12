//! AN4475-G2 static slot assignments; runtime may select a prefix.
use crate::resources::{OnuResources, Resources};

pub const ONU_COUNT: usize = 128;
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
    "fttr11", "fttr12", "fttr13", "fttr14", "fttr15", "fttr16", "fttr17", "fttr18", "fttr19",
    "fttr20", "fttr21", "fttr22", "fttr23", "fttr24", "fttr25", "fttr26", "fttr27", "fttr28",
    "fttr29", "fttr30", "fttr31", "fttr32", "fttr33", "fttr34", "fttr35", "fttr36", "fttr37",
    "fttr38", "fttr39", "fttr40", "fttr41", "fttr42", "fttr43", "fttr44", "fttr45", "fttr46",
    "fttr47", "fttr48", "fttr49", "fttr50", "fttr51", "fttr52", "fttr53", "fttr54", "fttr55",
    "fttr56", "fttr57", "fttr58", "fttr59", "fttr60", "fttr61", "fttr62", "fttr63", "fttr64",
    "fttr65", "fttr66", "fttr67", "fttr68", "fttr69", "fttr70", "fttr71", "fttr72", "fttr73",
    "fttr74", "fttr75", "fttr76", "fttr77", "fttr78", "fttr79", "fttr80", "fttr81", "fttr82",
    "fttr83", "fttr84", "fttr85", "fttr86", "fttr87", "fttr88", "fttr89", "fttr90", "fttr91",
    "fttr92", "fttr93", "fttr94", "fttr95", "fttr96", "fttr97", "fttr98", "fttr99", "fttr100",
    "fttr101", "fttr102", "fttr103", "fttr104", "fttr105", "fttr106", "fttr107", "fttr108",
    "fttr109", "fttr110", "fttr111", "fttr112", "fttr113", "fttr114", "fttr115", "fttr116",
    "fttr117", "fttr118", "fttr119", "fttr120", "fttr121", "fttr122", "fttr123", "fttr124",
    "fttr125", "fttr126", "fttr127", "fttr128",
];

pub const RESOURCES: Resources = Resources {
    onu_ids: &ONU_IDS,
    management_interfaces: &["fttr0"],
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
            // FSL alloc_offset_mode=0 data Alloc-IDs begin at 0x400.
            alloc_id: 0x400 + index as u16,
            gem_id: 0x100 + index as u16,
            interface: Some(DOWNSTREAM_INTERFACES[index]),
        };
        index += 1;
    }
    entries
}
