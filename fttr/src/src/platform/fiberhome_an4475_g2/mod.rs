// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

use super::adapter::{
    IdentificationStatus, PlatformAdapter, PlatformDescriptor, PlatformId, PlatformImplementation,
};

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod activation;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod backend;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod calibration;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) mod diagnostics;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod downstream;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod gdba;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod health;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod initialization;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod interrupts;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod management;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod olt;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod omci;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod optical;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod polling;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod port_gate;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod profile;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod protocol;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) mod runtime;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod serdes_apb;
#[cfg(all(test, feature = "platform-fiberhome-an4475-g2"))]
mod test_support;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod transceiver;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod transport;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
mod ubus;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub mod upstream;
#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) mod vport;

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub const ONU_COUNT: usize = 128;

#[cfg(feature = "platform-fiberhome-an4475-g2")]
const ONU_IDS: [u8; ONU_COUNT] = {
    let mut ids = [0; ONU_COUNT];
    let mut index = 0;
    while index < ONU_COUNT {
        ids[index] = index as u8;
        index += 1;
    }
    ids
};

#[cfg(feature = "platform-fiberhome-an4475-g2")]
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

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub const RESOURCES: super::resources::Resources = super::resources::Resources {
    onu_ids: &ONU_IDS,
    management_interfaces: &["fttr0"],
    capture_interface: Some("fttr0"),
    downstream_interfaces: &DOWNSTREAM_INTERFACES,
    allocations: &allocations(),
};

#[cfg(feature = "platform-fiberhome-an4475-g2")]
static ACTIVE_RESOURCES: std::sync::OnceLock<super::resources::Resources> =
    std::sync::OnceLock::new();

#[cfg(feature = "platform-fiberhome-an4475-g2")]
static STARTUP_RESOURCE_ERROR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) fn resources_for_count(count: usize) -> super::resources::Resources {
    super::resources::Resources {
        onu_ids: &RESOURCES.onu_ids[..count],
        downstream_interfaces: &RESOURCES.downstream_interfaces[..count],
        allocations: &RESOURCES.allocations[..count],
        ..RESOURCES
    }
}

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) fn active_resources() -> &'static super::resources::Resources {
    ACTIVE_RESOURCES.get().unwrap_or(&RESOURCES)
}

#[cfg(feature = "platform-fiberhome-an4475-g2")]
pub(crate) fn startup_resource_error() -> Option<&'static str> {
    STARTUP_RESOURCE_ERROR.get().and_then(|err| err.as_deref())
}

#[cfg(feature = "platform-fiberhome-an4475-g2")]
fn read_onu_count_from_view(view: &crate::config::View) -> Result<Option<u8>, String> {
    let fiberhome: Vec<_> = view
        .sections
        .iter()
        .filter(|s| s.kind == "fiberhome")
        .collect();
    if fiberhome.len() > 1
        || fiberhome
            .first()
            .is_some_and(|s| s.name.as_deref() != Some("fiberhome"))
    {
        return Err("fiberhome requires one named fiberhome section".into());
    }
    let Some(section) = fiberhome.first() else {
        return Ok(None);
    };
    let mut onu_counts = section.options.iter().filter(|o| o.key == "onu_count");
    let Some(option) = onu_counts.next() else {
        return Err("fiberhome onu_count must be 1..128".into());
    };
    if option.is_list || onu_counts.next().is_some() {
        return Err("fiberhome onu_count requires one scalar option".into());
    }
    let value = option.value.as_str();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("fiberhome onu_count must be 1..128".into());
    }
    value
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=128).contains(n))
        .map(Some)
        .ok_or_else(|| "fiberhome onu_count must be 1..128".into())
}

/// Configure active AN4475-G2 slot resources from `fiberhome.onu_count` without
/// failing closed on unrelated provisioning/template errors, matching H3C/TYFZA1
/// so the ubus diagnostic/repair surface always starts.
#[cfg(feature = "platform-fiberhome-an4475-g2")]
fn configure_resources() {
    let parsed = crate::config::load().and_then(|view| read_onu_count_from_view(&view));
    let (count, error) = match parsed {
        Ok(configured) => (
            usize::from(configured.unwrap_or(fttr_api::uci_defaults::fiberhome::ONU_COUNT)),
            None,
        ),
        Err(error) => (
            usize::from(fttr_api::uci_defaults::fiberhome::ONU_COUNT),
            Some(error),
        ),
    };
    let _ = STARTUP_RESOURCE_ERROR.set(error);
    let _ = ACTIVE_RESOURCES.set(resources_for_count(count));
}

#[cfg(feature = "platform-fiberhome-an4475-g2")]
const fn allocations() -> [super::resources::OnuResources; ONU_COUNT] {
    let mut entries = [super::resources::OnuResources {
        onu_id: 0,
        alloc_id: 0,
        gem_id: 0,
        interface: None,
    }; ONU_COUNT];
    let mut index = 0;
    while index < entries.len() {
        entries[index] = super::resources::OnuResources {
            onu_id: index as u8,
            // FSL hardware maps data Alloc-IDs in 0x400..(0x500 - max_onus) for alloc_offset_mode=0.
            alloc_id: 0x400 + index as u16,
            gem_id: 0x100 + index as u16,
            interface: Some(DOWNSTREAM_INTERFACES[index]),
        };
        index += 1;
    }
    entries
}

#[derive(Debug)]
pub struct An4475G2;

impl PlatformAdapter for An4475G2 {
    const DESCRIPTOR: PlatformDescriptor = PlatformDescriptor {
        id: PlatformId::FiberhomeAn4475G2,
        vendor: "FiberHome",
        model: "AN4475-G2",
        // Exact PonWrt board DTS identity, not the original generic AN7581 EVB ID.
        // This confirms source identity only, not live wiring or hardware readiness.
        device_tree_compatibles: &["fiberhome,an4475-g2"],
        board_names: &["fiberhome,an4475-g2"],
        identification: IdentificationStatus::Verified,
        implementation: PlatformImplementation::Runtime,
    };
}

#[cfg(all(test, feature = "platform-fiberhome-an4475-g2"))]
mod resource_tests {
    use super::*;

    #[test]
    fn configured_prefix_preserves_slot_mappings() {
        for count in [1, 31, 32, 127, 128] {
            let resources = resources_for_count(count);
            assert_eq!(resources.onu_ids.len(), count);
            assert_eq!(resources.downstream_interfaces.len(), count);
            assert_eq!(resources.allocations.len(), count);
            assert_eq!(
                resources.onu((count - 1) as u8).unwrap().alloc_id,
                0x400 + count as u16 - 1
            );
            assert!(resources.onu(count as u8).is_err());
            resources.validate().unwrap();
        }
    }

    #[test]
    fn all_slots_have_distinct_valid_allocations_and_interfaces() {
        for id in 0..128u8 {
            let entry = RESOURCES.onu(id).unwrap();
            assert_eq!(entry.alloc_id, 0x400 + u16::from(id));
            assert_eq!(entry.gem_id, 0x100 + u16::from(id));
            assert_eq!(
                entry.interface.unwrap(),
                format!("fttr{}", u16::from(id) + 1)
            );
        }
        assert!(RESOURCES.onu(128).is_err());
    }

    #[test]
    fn onu_count_reader_ignores_unrelated_provisioning_errors_and_validates_bounds() {
        let view = crate::config::View::parse(
            "package fttr\nconfig device 'cfg0d0f15'\n option openwrt_omci_managed '1'\n option bogus 'x'\nconfig fiberhome 'fiberhome'\n option onu_count '32'\n",
        )
        .unwrap();
        assert_eq!(read_onu_count_from_view(&view), Ok(Some(32)));

        let absent =
            crate::config::View::parse("package fttr\nconfig device 'cfg0d0f15'\n").unwrap();
        assert_eq!(read_onu_count_from_view(&absent), Ok(None));

        for invalid in [
            "package fttr\nconfig fiberhome 'other'\n option onu_count '32'\n",
            "package fttr\nconfig fiberhome 'fiberhome'\n option onu_count '0'\n",
            "package fttr\nconfig fiberhome 'fiberhome'\n option onu_count '129'\n",
            "package fttr\nconfig fiberhome 'fiberhome'\n list onu_count '32'\n",
        ] {
            let view = crate::config::View::parse(invalid).unwrap();
            assert!(read_onu_count_from_view(&view).is_err(), "{invalid}");
        }
    }
}
