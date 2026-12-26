pub(crate) use fttr_core::ppe_config::*;

/// Populate per-ONU data-path offload status from Airoha PPE direction gate and
/// debugfs engine attachment without claiming per-flow hardware hit proof.
#[cfg(any(
    feature = "platform-h3c-hm2004-du",
    feature = "platform-fiberhome-an4475-g2"
))]
pub(crate) fn collect_direction_offload(
    status: &mut fttr_api::DataPathStatus,
    directions_path: &std::path::Path,
    ppe_path: &std::path::Path,
) {
    let directions = std::fs::read_to_string(directions_path)
        .ok()
        .and_then(|raw| raw.trim().parse::<u8>().ok())
        .filter(|mask| *mask <= 7);
    let engine = std::fs::read_to_string(ppe_path)
        .ok()
        .and_then(|raw| parse_ppe_engine_config(&raw));
    let attached = engine.map(|cfg| cfg.attached);
    status.offload.routed_enabled = directions.map(|mask| mask & 3 != 0);
    status.offload.bridge_enabled = directions.map(|mask| mask & 4 != 0);
    status.offload.enabled = directions.map(|mask| mask != 0);
    status.offload.engine_attached = attached;
    status.offload.engine_path = engine.and_then(|cfg| cfg.path);
    for (field, value, path) in [
        (
            "offload_routed_enabled",
            status.offload.routed_enabled,
            directions_path,
        ),
        (
            "offload_bridge_enabled",
            status.offload.bridge_enabled,
            directions_path,
        ),
        ("offload_engine_attached", attached, ppe_path),
    ] {
        let evidence = match value {
            Some(value) => fttr_api::MeasurementEvidence::observed(
                path.display().to_string(),
                "boolean",
                value.to_string(),
            ),
            None => fttr_api::MeasurementEvidence::unavailable(
                path.display().to_string(),
                "boolean",
                "unreadable_or_invalid_offload_state",
            ),
        };
        status.measurements.insert(field.into(), evidence);
    }
    status.offload.forwarding_verified = None;
    status.measurements.insert(
        "offload_forwarding_proof".into(),
        fttr_api::MeasurementEvidence::unavailable(
            "per-flow PPE hardware hit evidence",
            "forwarding_proof",
            "not_verified; direction_gate_and_engine_attachment_do_not_prove_per_onu_hardware_forwarding",
        ),
    );
}
