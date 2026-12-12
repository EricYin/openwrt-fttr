//! Platform wrapper for shared synchronous PPE observations.
use std::path::Path;

pub use fttr_core::npu_ppe::{parse_ppe_entry, populate_optional_direction_mask, status_from};

pub fn status_from_direction_only(
    config_path: &Path,
    ppe_debug_path: &Path,
    airoha_params_path: &Path,
    net_path: &Path,
) -> fttr_api::NpuStatus {
    #[cfg(feature = "platform-fiberhome-an4475-g2")]
    let count = crate::platform::fiberhome_an4475_g2::active_resources()
        .onu_ids
        .len();
    #[cfg(not(feature = "platform-fiberhome-an4475-g2"))]
    let count = 128;
    fttr_core::npu_ppe::status_from_direction_only(
        config_path,
        ppe_debug_path,
        airoha_params_path,
        net_path,
        count,
    )
}
