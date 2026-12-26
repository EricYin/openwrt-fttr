//! Platform-aware Airoha NPU/PPE offload admission and diagnostics.
pub mod command;
pub mod ppe;
pub mod reconciler;
pub mod service;
pub mod settings;

use crate::model::NpuStatus;
use crate::platform::adapter::PlatformId;

pub use ppe::{parse_ppe_entry, status_from_direction_only};
pub use reconciler::{
    hooks_ready, routed_hooks_ready, text_offload_flag, topology_for_ports, Reconciler, Topology,
};
pub use service::{
    active_admission_model, admission_model_for, is_supported_platform, Service, ServiceHandle,
};

pub(crate) fn port_count_for(id: PlatformId) -> usize {
    match id {
        #[cfg(feature = "platform-h3c-hm2004-du")]
        PlatformId::H3cHm2004Du => crate::platform::h3c_hm2004_du::active_resources()
            .onu_ids
            .len(),
        #[cfg(feature = "platform-fiberhome-an4475-g2")]
        PlatformId::FiberhomeAn4475G2 => crate::platform::fiberhome_an4475_g2::active_resources()
            .onu_ids
            .len(),
        _ => 128,
    }
}

pub(crate) fn active_port_count() -> usize {
    crate::platform::context::PlatformContext::detect()
        .ok()
        .map(|platform| port_count_for(platform.id()))
        .unwrap_or(128)
}

/// Synchronous NPU status query used by fttrctl, ubus, and snapshot telemetry.
pub fn status() -> NpuStatus {
    crate::platform::context::PlatformContext::detect()
        .ok()
        .map(|platform| status_for_platform(platform.id()))
        .unwrap_or_default()
}

pub(crate) fn status_for_platform(id: PlatformId) -> NpuStatus {
    admission_model_for(id)
        .map(|_| fttr_core::npu_status::status(port_count_for(id)))
        .unwrap_or_default()
}
