use crate::cwmp::{
    contract::{
        connection, reference, tagged_only, unsigned, Capabilities, Contract,
        OperationRequirements, ReferenceEncoding, Support, WanContract, WlanContract,
    },
    vendor::cm,
};

// Live discovery established the unsigned Mark fields and tagged mode on this
// family. X_CMCC_LanInterface encodes comma-separated LANEthernetInterfaceConfig
// full paths (write/readback verified on P2Ng-CINp).
pub(crate) const CONTRACT: Contract = Contract {
    id: fttr_core::cwmp_ids::CMIOT_P2NG_CIN,
    supported_services: &["OTHER"],
    capability_groups: Capabilities {
        wan: Support::Supported,
        wlan: Support::Unsupported,
        binding: Support::Supported,
    },
    requirements: OperationRequirements {
        explicit_owned_wan: true,
        exclusive_wan_parent: false,
        parent_add_reuses_existing: true,
        ..cm::BASE.requirements
    },
    wan: WanContract {
        enabled: Some(tagged_only(connection("X_CMCC_VLANMode"), 2)),
        vlan: unsigned(connection("X_CMCC_VLANIDMark")),
        priority: unsigned(connection("X_CMCC_802-1pMark")),
        binding: Some(reference(connection("X_CMCC_LanInterface"))),
        ..cm::BASE.wan
    },
    wlan: WlanContract {
        // The observed firmware reports zero WLAN instances; no slot mapping.
        radio_slots: None,
        security: &[],
        ..cm::BASE.wlan
    },
    references: Some(ReferenceEncoding::FullPathsComma),
    ..cm::BASE
};
