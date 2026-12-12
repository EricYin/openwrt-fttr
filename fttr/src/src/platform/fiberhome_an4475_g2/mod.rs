// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

use super::adapter::{PlatformAdapter, PlatformDescriptor, PlatformId};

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
pub use fttr_core::fiberhome::resources::{ONU_COUNT, RESOURCES};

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

#[derive(Debug)]
pub struct An4475G2;

impl PlatformAdapter for An4475G2 {
    const DESCRIPTOR: PlatformDescriptor = PlatformId::FiberhomeAn4475G2.descriptor();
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
