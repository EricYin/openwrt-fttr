//! Client for the existing local line-based fttrd protocol.
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

pub const SOCKET_PATH: &str = "/var/run/fttr/fttrd.sock";

pub fn send_ipc_command(cmd: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(SOCKET_PATH)?;
    if cmd.starts_with("OPTICAL ") || cmd.starts_with("FPGA_DIAG ") {
        stream.set_read_timeout(Some(Duration::from_secs(8)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    }
    stream.write_all(format!("{cmd}\n").as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}
