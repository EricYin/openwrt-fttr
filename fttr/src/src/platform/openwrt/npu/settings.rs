//! Persisted offload settings shared by the CLI and native controller.
use std::io;

pub fn set(
    enabled: bool,
    bridge: Option<&str>,
    wan_upstream: Option<bool>,
    wan_downstream: Option<bool>,
    onu_bridge: Option<bool>,
) -> io::Result<()> {
    let Some(model) = super::active_admission_model() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "selected platform has no NPU implementation",
        ));
    };
    fttr_core::npu_settings::set(
        model,
        enabled,
        bridge,
        wan_upstream,
        wan_downstream,
        onu_bridge,
    )
}
