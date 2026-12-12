use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

const USAGE: &str = "Usage: fttrctl omci-reboot ONU_ID SERIAL GENERATION [--json]";

pub fn run(args: &[String]) -> Result<i32, String> {
    let [onu, serial, generation, tail @ ..] = args else {
        return Err(USAGE.into());
    };
    let onu_id = onu.parse::<u8>().map_err(|_| USAGE)?;
    if !openwrt_fttr::pon_engine::onu_id::is_valid(u16::from(onu_id))
        || serial.is_empty()
        || tail.iter().any(|flag| flag != "--json")
    {
        return Err(USAGE.into());
    }
    let generation = generation.parse::<u64>().map_err(|_| USAGE)?;
    let request = json!({"onu_id":onu_id, "serial":serial, "generation":generation});
    let response = match send(&request) {
        Ok(response) => response,
        Err(error) => {
            let unknown = json!({"status":"unknown", "error":error.to_string(), "retry":"do_not_repeat_without_rechecking_live_identity_and_state"});
            if tail.iter().any(|flag| flag == "--json") {
                println!("{unknown}");
            } else {
                eprintln!("[-] ONU reboot outcome unknown: {error}; do not repeat without rechecking live identity and state");
            }
            return Ok(1);
        }
    };
    let status = response
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if tail.iter().any(|flag| flag == "--json") {
        println!("{response}");
    } else {
        match status {
            "success" => println!("[+] ONU {onu_id} reboot request accepted"),
            "not_sent" => eprintln!("[-] ONU {onu_id} reboot was not sent: {}", response["error"].as_str().unwrap_or("unknown error")),
            "rejected" => eprintln!("[-] ONU {onu_id} rejected reboot request: {}", response["error"].as_str().unwrap_or("unknown error")),
            _ => eprintln!("[?] ONU {onu_id} reboot outcome unknown: {}; do not repeat without rechecking live identity and state", response["error"].as_str().unwrap_or("invalid daemon response")),
        }
    }
    Ok(i32::from(status != "success"))
}

fn send(request: &Value) -> io::Result<Value> {
    let mut stream = UnixStream::connect(openwrt_fttr::ipc::SOCKET_PATH)?;
    stream.set_read_timeout(Some(Duration::from_secs(45)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    writeln!(stream, "OMCI_REBOOT {request}")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    serde_json::from_str(&response).map_err(io::Error::other)
}
