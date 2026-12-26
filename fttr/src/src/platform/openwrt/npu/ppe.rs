//! Platform wrapper for shared synchronous PPE observations.
use std::path::Path;

pub use fttr_core::npu_ppe::parse_ppe_entry;

pub fn status_from_direction_only(
    config_path: &Path,
    ppe_debug_path: &Path,
    airoha_params_path: &Path,
    net_path: &Path,
) -> fttr_api::NpuStatus {
    fttr_core::npu_ppe::status_from_direction_only(
        config_path,
        ppe_debug_path,
        airoha_params_path,
        net_path,
        super::active_port_count(),
    )
}
