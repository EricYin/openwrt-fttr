use fttr_core::{fec::Command, legacy_ipc};
use std::io;

/// Read live PM, optionally creating only a missing standard class 312 instance.
pub fn read(id: u8, create_pm: bool) -> io::Result<()> {
    let status: fttr_api::StatusReply =
        serde_json::from_str(&legacy_ipc::send_ipc_command("STATUS")?).map_err(io::Error::other)?;
    let onu = status
        .sub_gateways
        .iter()
        .find(|onu| onu.onu_id == id)
        .ok_or_else(|| io::Error::other("ONU not found"))?;
    let ani = onu
        .fec
        .as_ref()
        .and_then(|fec| fec.ani_entity_id)
        .ok_or_else(|| {
            io::Error::other("FEC disabled or awaiting current ANI-G discovery; check optical.fec_enabled and retry after telemetry poll")
        })?;
    let command = Command {
        onu_id: id,
        serial: onu.serial_number.clone(),
        generation: onu.business_status.generation,
        ani,
        create_pm,
    };
    let response = legacy_ipc::send_ipc_command(&format!(
        "FEC_PM {}",
        serde_json::to_string(&command).map_err(io::Error::other)?
    ))?;
    let value: serde_json::Value = serde_json::from_str(&response).map_err(io::Error::other)?;
    if let Some(error) = value.get("error") {
        return Err(io::Error::other(error.to_string()));
    }
    println!("{response}");
    Ok(())
}
