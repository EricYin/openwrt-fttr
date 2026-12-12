//! Pure fw4 flowtable validation shared by admission and status queries.
pub fn text_offload_flag(table: &str) -> bool {
    named_offload_flag(table, "bridge", "fb")
}

fn named_offload_flag(table: &str, family: &str, name: &str) -> bool {
    let lines: Vec<_> = table
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    lines.first().copied() == Some(format!("table {family} fw4 {{").as_str())
        && lines.get(1).copied() == Some(format!("flowtable {name} {{").as_str())
        && lines
            .iter()
            .any(|line| line.trim_end_matches(';') == "flags offload")
}

pub fn hooks_ready(table: &serde_json::Value, ports: &[(String, Vec<String>)], text: &str) -> bool {
    table["nftables"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            let flow = &entry["flowtable"];
            flow["family"] == "bridge"
                && flow["table"] == "fw4"
                && flow["name"] == "fb"
                && flow["hook"] == "ingress"
                && match flow.get("flags") {
                    Some(flags) => flags
                        .as_array()
                        .is_some_and(|flags| flags.iter().any(|flag| flag == "offload")),
                    None => text_offload_flag(text),
                }
                && flow["dev"].as_array().is_some_and(|devices| {
                    ports.iter().all(|(port, _)| {
                        devices
                            .iter()
                            .any(|device| device.as_str() == Some(port.as_str()))
                    })
                })
        })
    })
}

pub fn routed_hooks_ready(table: &serde_json::Value, text: &str) -> bool {
    table["nftables"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            let flow = &entry["flowtable"];
            flow["family"] == "inet"
                && flow["table"] == "fw4"
                && flow["name"] == "ft"
                && flow["hook"] == "ingress"
                && match flow.get("flags") {
                    Some(flags) => flags
                        .as_array()
                        .is_some_and(|flags| flags.iter().any(|flag| flag == "offload")),
                    None => named_offload_flag(text, "inet", "ft"),
                }
                && flow["dev"]
                    .as_array()
                    .is_some_and(|devices| devices.iter().any(|device| device == "fttr0"))
        })
    })
}
