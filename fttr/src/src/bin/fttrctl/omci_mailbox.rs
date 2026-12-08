use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

const USAGE: &str = "Usage: fttrctl omci-mailbox ONU_ID SERIAL GENERATION [--management-caps | --management-inventory | --echo TEXT | --uci-get PACKAGE SECTION OPTION INDEX | --uci-section PACKAGE INDEX | --uci-option PACKAGE SECTION INDEX | --uci-preview-set PACKAGE SECTION OPTION < VALUE_FILE | --uci-stage-raw < REQUEST_FILE]";

fn read_stdin_bounded(limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err(format!("input exceeds {limit} bytes"));
    }
    Ok(bytes)
}

fn identity(args: &[String]) -> Result<Value, String> {
    let [onu, serial, generation, ..] = args else {
        return Err(USAGE.into());
    };
    let onu_id = onu.parse::<u8>().map_err(|_| USAGE)?;
    if !openwrt_fttr::pon_engine::onu_id::is_valid(u16::from(onu_id)) || serial.is_empty() {
        return Err(USAGE.into());
    }
    let generation = generation.parse::<u64>().map_err(|_| USAGE)?;
    Ok(json!({"onu_id": onu_id, "serial": serial, "generation": generation}))
}

fn diagnostics(payload: &mut Value, args: &[String]) -> Result<(), String> {
    let index = |s: &str| s.parse::<u16>().map_err(|_| USAGE.to_string());
    match args.first().map(String::as_str) {
        None => {}
        Some("--uci-stage-raw") if args.len() == 1 => {
            let bytes = read_stdin_bounded(256)?;
            if bytes.len() < 5 || !(0x20..=0x27).contains(&bytes[0]) {
                return Err("invalid UCI staging request".into());
            }
            payload["uci_stage"] = json!(bytes);
        }
        Some("--echo") if args.len() == 2 && args[1].len() <= 255 => {
            payload["echo"] = json!(args[1].as_bytes())
        }
        Some("--uci-section") if args.len() == 3 => {
            payload["uci_section"] = json!({"package": args[1], "index": index(&args[2])?})
        }
        Some("--uci-option") if args.len() == 4 => {
            payload["uci_option"] =
                json!({"package": args[1], "section": args[2], "index": index(&args[3])?})
        }
        Some("--uci-get") if args.len() == 5 => {
            payload["uci_get"] = json!({"package": args[1], "section": args[2], "option": args[3], "index": index(&args[4])?})
        }
        Some("--uci-preview-set") if args.len() == 4 => {
            let value = String::from_utf8(read_stdin_bounded(255)?)
                .map_err(|_| "UCI preview value must be UTF-8")?;
            payload["uci_preview"] = json!({"operation":"set","package":args[1],"section":args[2],"option":args[3],"value":value});
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<i32, String> {
    let mut payload = identity(args)?;
    if let [flag] = &args[3..] {
        if matches!(
            flag.as_str(),
            "--management-caps" | "--management-inventory"
        ) {
            let mut exchange = |request: &[u8]| {
                payload["management"] = json!(request);
                let mut reply = send(&payload).map_err(io::Error::other)?;
                if reply["status"] != "success" {
                    return Err(io::Error::other(
                        reply["error"]
                            .as_str()
                            .unwrap_or("OMCI management exchange rejected")
                            .to_owned(),
                    ));
                }
                if let Some(code) = reply["management_result"].as_u64() {
                    return Err(io::Error::other(format!("OMCI management result {code}")));
                }
                serde_json::from_value(reply["management"].take()).map_err(io::Error::other)
            };
            let result = if flag == "--management-caps" {
                let caps = openwrt_fttr::omci_management::capabilities(&mut exchange)
                    .map_err(|e| e.to_string())?;
                json!({"capabilities": caps})
            } else {
                let (caps, inventory) = openwrt_fttr::omci_management::collect(&mut exchange)
                    .map_err(|e| e.to_string())?;
                json!({"capabilities": caps, "inventory": inventory})
            };
            println!("{result}");
            return Ok(0);
        }
    }
    diagnostics(&mut payload, &args[3..])?;
    let response = send(&payload)?;
    println!("{response}");
    Ok(i32::from(response["status"] != "success"))
}

fn send(payload: &Value) -> Result<Value, String> {
    let mut stream =
        UnixStream::connect(openwrt_fttr::ipc::SOCKET_PATH).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(40)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    writeln!(stream, "OMCI_MAILBOX {payload}").map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&response).map_err(|_| "invalid mailbox daemon response".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_identity_and_read_diagnostics() {
        let argv = [
            "1",
            "<ONU_A_SN>",
            "3",
            "--uci-get",
            "network",
            "loopback",
            "proto",
            "0",
        ]
        .map(String::from);
        let mut payload = identity(&argv).unwrap();
        diagnostics(&mut payload, &argv[3..]).unwrap();
        assert_eq!(payload["uci_get"]["option"], "proto");
        assert!(identity(&["255", "<ONU_A_SN>", "3"].map(String::from)).is_err());
        assert!(diagnostics(&mut payload, &["--echo".into(), "x".repeat(256)]).is_err());
        assert!(diagnostics(&mut payload, &["--wifi-apply".into()]).is_err());
    }
}
