//! Legacy MIB client protocol and report presentation.
use std::io;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MibCommand {
    pub onu_id: u8,
    pub tables: bool,
    #[serde(default)]
    pub progress_id: Option<String>,
}

pub fn read(id: u8, summary: bool, tables: bool) -> io::Result<()> {
    read_with_progress(id, summary, tables, None)
}

pub fn read_with_progress(
    id: u8,
    summary: bool,
    tables: bool,
    progress_id: Option<String>,
) -> io::Result<()> {
    if !crate::onu_id::is_valid(u16::from(id)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "ONU_ID must be {}..{}; availability depends on the selected platform",
                crate::onu_id::MIN_ONU_ID,
                crate::onu_id::MAX_ONU_ID
            ),
        ));
    }
    let command = serde_json::to_string(&MibCommand {
        onu_id: id,
        tables,
        progress_id,
    })
    .map_err(io::Error::other)?;
    let response = crate::legacy_ipc::send_ipc_command(&format!("MIB {command}"))?;
    let value: serde_json::Value = serde_json::from_str(&response).map_err(io::Error::other)?;
    if let Some(error) = value.get("error") {
        return Err(io::Error::other(
            error["message"]
                .as_str()
                .unwrap_or("MIB operation failed")
                .to_string(),
        ));
    }
    if value["schema_version"] != 1 {
        return Err(io::Error::other("invalid MIB report schema"));
    }
    if !summary {
        println!("{response}");
        return Ok(());
    }
    println!(
        "MIB ONU={} upload_complete={} records={} decoded={} partial={} basic={}",
        id,
        value["uploaded_complete"],
        value["received_records"],
        value["decoded_records"],
        value["partial_records"],
        value["basic_records"]
    );
    if let Some(classes) = value["classes"].as_array() {
        for class in classes {
            println!(
                "CLASS {} {} entities={} records={} support={}",
                class["class_id"],
                class["name"].as_str().unwrap_or("vendor/unknown"),
                class["entities"],
                class["records"],
                class["support"]
            );
        }
    }
    if let Some(entities) = value["entities"].as_array() {
        for entity in entities.iter().filter(|e| {
            [7, 11, 171, 256, 257, 262, 266, 268, 329]
                .contains(&(e["class_id"].as_u64().unwrap_or(0) as u16))
        }) {
            println!(
                "ENTITY {}:{:04x} {}",
                entity["class_id"],
                entity["entity_id"].as_u64().unwrap_or(0),
                entity["name"].as_str().unwrap_or("unknown")
            );
            if let Some(attrs) = entity["attributes"].as_array() {
                for attr in attrs {
                    println!(
                        "  {} = {}",
                        attr["definition"]["name"].as_str().unwrap_or("unknown"),
                        attr["value"]
                    );
                }
            }
        }
    }
    println!(
        "TABLES requested={} collected={}; read-only",
        value["tables_requested"], value["tables_collected"]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_command_compatibility() {
        let command: MibCommand = serde_json::from_str(r#"{"onu_id":7,"tables":false}"#).unwrap();
        assert_eq!(command.progress_id, None);
        assert_eq!(
            serde_json::to_string(&command).unwrap(),
            r#"{"onu_id":7,"tables":false,"progress_id":null}"#
        );
        assert!(serde_json::from_str::<MibCommand>(
            r#"{"onu_id":7,"tables":false,"unexpected":true}"#
        )
        .is_err());
    }
}
