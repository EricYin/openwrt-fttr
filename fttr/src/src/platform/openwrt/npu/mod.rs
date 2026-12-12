//! Platform-aware Airoha NPU/PPE offload admission and diagnostics.
pub mod command;
pub mod ppe;
pub mod reconciler;
pub mod service;
pub mod settings;

use crate::model::NpuStatus;
use crate::platform::adapter::PlatformId;
use fttr_api::NpuAdmissionModel;

pub use ppe::{parse_ppe_entry, status_from, status_from_direction_only};
pub use reconciler::{
    hooks_ready, routed_hooks_ready, text_offload_flag, topology, Reconciler, Topology,
};
pub use service::{
    active_admission_model, admission_model_for, is_supported_platform, Service, ServiceHandle,
};

/// Synchronous NPU status query used by fttrctl, ubus, and snapshot telemetry.
pub fn status() -> NpuStatus {
    active_admission_model()
        .map(status_for_model)
        .unwrap_or_default()
}

pub(crate) fn status_for_platform(id: PlatformId) -> NpuStatus {
    admission_model_for(id)
        .map(status_for_model)
        .unwrap_or_default()
}

fn status_for_model(model: NpuAdmissionModel) -> NpuStatus {
    #[cfg(feature = "platform-fiberhome-an4475-g2")]
    let count = crate::platform::fiberhome_an4475_g2::active_resources()
        .onu_ids
        .len();
    #[cfg(not(feature = "platform-fiberhome-an4475-g2"))]
    let count = 128;
    fttr_core::npu_status::status_for_model(model, count)
}
