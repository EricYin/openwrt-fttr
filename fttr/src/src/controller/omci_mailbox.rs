//! Identity-bound OMCI private mailbox (`0xff98`) for OpenWrt sub-ONUs.
use crate::{omci_management, pon_engine::omci::OmciSession};
use std::{
    io::{self, Read},
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

const MAILBOX_ME_CLASS: u16 = 0xff98;
const MAILBOX_ME_INSTANCE: u16 = 0;
const COMMAND_ATTR_MASK: u16 = 0x8000;
const STATUS_ATTR_MASK: u16 = 0x4000;
const MAILBOX_MAGIC_VERSION: &[u8; 5] = b"FTUC\x01";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Command {
    pub onu_id: u8,
    pub serial: String,
    pub generation: u64,
    /// Omit for PING; provide bytes for ECHO (at most 255 bytes).
    #[serde(default)]
    pub echo: Option<Vec<u8>>,
    #[serde(default)]
    pub uci_get: Option<UciGet>,
    #[serde(default)]
    pub uci_section: Option<UciEnumerate>,
    #[serde(default)]
    pub uci_option: Option<UciEnumerate>,
    #[serde(default)]
    pub uci_preview: Option<UciPreview>,
    #[serde(default)]
    pub uci_stage: Option<Vec<u8>>,
    #[serde(default)]
    pub management: Option<Vec<u8>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UciPreview {
    operation: String,
    package: String,
    section: String,
    option: Option<String>,
    value: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UciGet {
    package: String,
    section: String,
    option: String,
    index: u16,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UciEnumerate {
    package: String,
    #[serde(default)]
    section: Option<String>,
    index: u16,
}

pub(crate) struct Request {
    pub command: Command,
    pub states: super::service::States,
    pub peer: UnixStream,
    pub deadline: Instant,
    pub reply: std::sync::mpsc::Sender<io::Result<serde_json::Value>>,
}

pub(crate) fn dispatch(
    command: Command,
    states: &super::service::States,
    stream: &UnixStream,
) -> io::Result<serde_json::Value> {
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of_val(&cred) || cred.uid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OMCI mailbox requires local root",
            ));
        }
    }
    if !super::attribute_probe::peer_connected(stream)
        || !super::attribute_probe::identity_current(
            states,
            command.onu_id,
            &command.serial,
            command.generation,
        )
    {
        return Err(io::Error::other(
            "ONU identity/registration generation mismatch or client disconnected",
        ));
    }
    let (sender, wake) = states
        .lock()
        .unwrap()
        .get(&command.onu_id)
        .and_then(|s| Some((s.mib.clone()?, s.wake.clone()?)))
        .ok_or_else(|| io::Error::other("ONU has no active monitor"))?;
    let (reply, receive) = std::sync::mpsc::channel();
    let mut pending = super::inventory::WorkerRequest::OmciMailbox(Request {
        command,
        states: states.clone(),
        peer: stream.try_clone()?,
        deadline: Instant::now() + Duration::from_secs(30),
        reply,
    });
    let enqueue_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match sender.try_send(pending) {
            Ok(()) => break,
            Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                if Instant::now() >= enqueue_deadline
                    || !super::attribute_probe::peer_connected(stream)
                {
                    return Err(io::Error::other("ONU OMCI mailbox queue busy or stopped"));
                }
                pending = returned;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                return Err(io::Error::other("ONU OMCI mailbox queue busy or stopped"));
            }
        }
    }
    wake.notify();
    receive
        .recv_timeout(Duration::from_secs(35))
        .map_err(io::Error::other)?
}

pub(crate) fn execute(
    platform: crate::platform::context::PlatformContext,
    work: &Request,
    cancellation: Arc<AtomicBool>,
) -> io::Result<serde_json::Value> {
    let command = &work.command;
    if Instant::now() >= work.deadline
        || !super::attribute_probe::peer_connected(&work.peer)
        || !super::attribute_probe::identity_current(
            &work.states,
            command.onu_id,
            &command.serial,
            command.generation,
        )
    {
        return Err(io::Error::other(
            "OMCI mailbox request expired or ONU identity changed",
        ));
    }

    let request = omci_management::SecretBytes(encode_request(command)?);

    // Called by the owning monitor while it holds the ONU and OMCC leases.
    let mut session = OmciSession::new(platform.transport(command.onu_id)?);
    let states = work.states.clone();
    let peer = work.peer.try_clone()?;
    let onu_id = command.onu_id;
    let serial = command.serial.clone();
    let generation = command.generation;
    session.guard_registration(move || {
        super::attribute_probe::peer_connected(&peer)
            && super::attribute_probe::identity_current(&states, onu_id, &serial, generation)
    });
    session.cancel_when(cancellation);
    session.finish_before(work.deadline);

    let result = exchange(&mut session, &request.0)?;
    decode_response(&request.0, &result)
}

fn is_valid_uci_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn encode_request(command: &Command) -> io::Result<Vec<u8>> {
    let selected = [
        command.echo.is_some(),
        command.uci_get.is_some(),
        command.uci_section.is_some(),
        command.uci_option.is_some(),
        command.uci_preview.is_some(),
        command.uci_stage.is_some(),
        command.management.is_some(),
    ]
    .into_iter()
    .filter(|flag| *flag)
    .count();
    if selected > 1 {
        return Err(io::Error::other("choose one mailbox operation"));
    }

    if let Some(request) = &command.management {
        if !omci_management::validate_request(request) {
            return Err(io::Error::other("invalid OMCI management request"));
        }
        return Ok(request.clone());
    }

    if let Some(stage) = &command.uci_stage {
        if stage.len() < 5 || stage.len() > 256 || !(0x20..=0x27).contains(&stage[0]) {
            return Err(io::Error::other("invalid UCI staging request"));
        }
        return Ok(stage.clone());
    }

    if let Some(item) = &command.uci_preview {
        let (op, value) = match (item.operation.as_str(), item.value.as_deref()) {
            ("set", Some(value)) => (0, value),
            ("delete", None) => (1, ""),
            ("add_list", Some(value)) => (2, value),
            ("del_list", Some(value)) => (3, value),
            ("rename", Some(value)) => (4, value),
            _ => return Err(io::Error::other("invalid UCI preview operation")),
        };
        let option = item.option.as_deref().unwrap_or("");
        if !is_valid_uci_name(&item.package)
            || !is_valid_uci_name(&item.section)
            || (item.option.is_some() && !is_valid_uci_name(option))
            || value.len() > 255
            || value.as_bytes().contains(&0)
            || ((op == 2 || op == 3) && option.is_empty())
        {
            return Err(io::Error::other("invalid UCI preview arguments"));
        }
        let mut request = vec![
            0x13,
            op,
            item.package.len() as u8,
            item.section.len() as u8,
            option.len() as u8,
            value.len() as u8,
        ];
        request.extend_from_slice(item.package.as_bytes());
        request.extend_from_slice(item.section.as_bytes());
        request.extend_from_slice(option.as_bytes());
        request.extend_from_slice(value.as_bytes());
        if request.len() > 256 {
            return Err(io::Error::other("UCI request too long"));
        }
        return Ok(request);
    }

    if let Some(item) = command.uci_section.as_ref().or(command.uci_option.as_ref()) {
        let option = command.uci_option.is_some();
        if option != item.section.is_some() {
            return Err(io::Error::other("invalid UCI enumeration selector"));
        }
        let section = item.section.as_deref().unwrap_or("");
        if !is_valid_uci_name(&item.package) || (option && !is_valid_uci_name(section)) {
            return Err(io::Error::other("invalid UCI name"));
        }
        let mut request = vec![
            if option { 0x12 } else { 0x11 },
            item.package.len() as u8,
            section.len() as u8,
        ];
        request.extend_from_slice(&item.index.to_be_bytes());
        request.extend_from_slice(item.package.as_bytes());
        request.extend_from_slice(section.as_bytes());
        if request.len() > 256 {
            return Err(io::Error::other("UCI request too long"));
        }
        return Ok(request);
    }

    if let Some(get) = &command.uci_get {
        let names = [&get.package, &get.section, &get.option];
        if names.iter().any(|name| !is_valid_uci_name(name)) {
            return Err(io::Error::other("invalid UCI name"));
        }
        let mut request = vec![
            0x10,
            names[0].len() as u8,
            names[1].len() as u8,
            names[2].len() as u8,
        ];
        request.extend_from_slice(&get.index.to_be_bytes());
        for name in names {
            request.extend_from_slice(name.as_bytes());
        }
        if request.len() > 256 {
            return Err(io::Error::other("UCI request too long"));
        }
        return Ok(request);
    }

    match &command.echo {
        None => Ok(vec![1]),
        Some(data) if data.len() <= 255 => {
            let mut request = vec![2];
            request.extend_from_slice(data);
            Ok(request)
        }
        Some(_) => Err(io::Error::other("ECHO exceeds 255 bytes")),
    }
}

fn read_status(session: &mut OmciSession) -> io::Result<[u8; 29]> {
    let frame = session.get(MAILBOX_ME_CLASS, MAILBOX_ME_INSTANCE, STATUS_ATTR_MASK)?;
    let mut status = [0u8; 29];
    status.copy_from_slice(&frame.payload[3..32]);
    if &status[..5] != MAILBOX_MAGIC_VERSION {
        return Err(io::Error::other("OMCI mailbox magic/version mismatch"));
    }
    Ok(status)
}

fn send_command(
    session: &mut OmciSession,
    id: [u8; 4],
    opcode: u8,
    value: u16,
    data: &[u8],
) -> io::Result<()> {
    let mut buf = [0u8; 30];
    buf[0] = opcode;
    buf[1..5].copy_from_slice(&id);
    buf[5..7].copy_from_slice(&value.to_be_bytes());
    buf[7] = data.len() as u8;
    buf[8..8 + data.len()].copy_from_slice(data);
    session.set(
        MAILBOX_ME_CLASS,
        MAILBOX_ME_INSTANCE,
        COMMAND_ATTR_MASK,
        &buf,
    )
}

fn exchange(session: &mut OmciSession, request: &[u8]) -> io::Result<Vec<u8>> {
    if read_status(session)?[5] != 0 {
        return Err(io::Error::other("OMCI mailbox is busy"));
    }

    let mut id = [0u8; 4];
    while id == [0; 4] {
        std::fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    }

    send_command(session, id, 1, request.len() as u16, &[])?;
    for (index, chunk) in request.chunks(20).enumerate() {
        send_command(session, id, 2, (index * 20) as u16, chunk)?;
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    let first = loop {
        let status = read_status(session)?;
        if status[7..11] != id {
            return Err(io::Error::other("OMCI mailbox request ID changed"));
        }
        if status[5] == 4 {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("OMCI mailbox timed out"));
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    if first[6] != 0 {
        let code = first[6];
        send_command(session, id, 4, 0, &[])?;
        return Err(io::Error::other(format!(
            "OMCI mailbox operation failed (code {code})"
        )));
    }

    let length = u16::from_be_bytes([first[13], first[14]]) as usize;
    if length > 256 {
        return Err(io::Error::other("invalid OMCI mailbox result length"));
    }

    let mut result = Vec::with_capacity(length);
    while result.len() < length {
        let offset = result.len();
        send_command(session, id, 3, offset as u16, &[])?;
        let status = read_status(session)?;
        let count = status[17] as usize;
        if status[5] != 4
            || status[7..11] != id
            || u16::from_be_bytes([status[15], status[16]]) as usize != offset
            || count == 0
            || count > 11
            || count > length - offset
        {
            return Err(io::Error::other("inconsistent OMCI mailbox result window"));
        }
        result.extend_from_slice(&status[18..18 + count]);
    }

    send_command(session, id, 4, 0, &[])?;
    Ok(result)
}

fn decode_response(request: &[u8], result: &[u8]) -> io::Result<serde_json::Value> {
    if matches!(
        request[0],
        omci_management::CAPS..=omci_management::TX_ABORT
    ) {
        if let Some(code) = omci_management::application_error(result) {
            return Ok(serde_json::json!({"status": "success", "management_result": code}));
        }
        let data = omci_management::response_body(request[0], result)?;
        return Ok(serde_json::json!({"status": "success", "management": data}));
    }
    if request[0] == 0x24 {
        if result.is_empty()
            || !result
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            return Err(io::Error::other("invalid UCI section name"));
        }
        let name = std::str::from_utf8(result).map_err(io::Error::other)?;
        return Ok(serde_json::json!({"status": "success", "name": name}));
    }

    if matches!(request[0], 0x13 | 0x20 | 0x21 | 0x23 | 0x25 | 0x26) {
        let staged = request[0] != 0x13;
        if !result.is_empty() {
            return Err(io::Error::other("unexpected UCI mutation payload"));
        }
        return Ok(serde_json::json!({"status": "success", "staged": staged, "preview": !staged}));
    }

    if matches!(request[0], 0x11 | 0x27) {
        if result.len() < 3
            || result[0] > 1
            || result.len() != 3 + result[1] as usize + result[2] as usize
        {
            return Err(io::Error::other("invalid UCI section result"));
        }
        let split = 3 + result[1] as usize;
        let name = std::str::from_utf8(&result[3..split]).map_err(io::Error::other)?;
        let section_type = std::str::from_utf8(&result[split..]).map_err(io::Error::other)?;
        return Ok(
            serde_json::json!({"status": "success", "anonymous": result[0] == 1, "name": name, "type": section_type}),
        );
    }

    if request[0] == 0x12 {
        if result.len() < 2 || result[0] > 1 || result.len() != 2 + result[1] as usize {
            return Err(io::Error::other("invalid UCI option result"));
        }
        let name = std::str::from_utf8(&result[2..]).map_err(io::Error::other)?;
        return Ok(
            serde_json::json!({"status": "success", "is_list": result[0] == 1, "name": name}),
        );
    }

    if matches!(request[0], 0x10 | 0x22) {
        if result.is_empty() || result[0] > 1 {
            return Err(io::Error::other("invalid UCI result"));
        }
        return Ok(
            serde_json::json!({"status": "success", "is_list": result[0] == 1, "value": &result[1..]}),
        );
    }

    let expected = if request[0] == 1 {
        b"PONG".as_slice()
    } else {
        &request[1..]
    };
    if result != expected {
        return Err(io::Error::other("OMCI mailbox result mismatch"));
    }
    Ok(serde_json::json!({"status": "success", "length": result.len()}))
}

#[cfg(test)]
mod tests {
    use super::decode_response;

    #[test]
    fn v0_status_preserves_the_body_and_only_accepts_v0_errors() {
        use crate::omci_management::TX_STATUS;
        let mut request = [1; 18];
        request[..2].copy_from_slice(&[TX_STATUS, 0]);
        let stopped = [10, 6, 2, 0, 0, 0, 5, 0, 0];
        let mut frame = vec![0, 0];
        frame.extend_from_slice(&stopped);
        let decoded = decode_response(&request, &frame).unwrap();
        assert_eq!(decoded["management"], serde_json::json!(stopped));
        assert_eq!(
            decode_response(&request, &[0, 6]).unwrap()["management_result"],
            6
        );
        assert!(decode_response(&request, &[1, 6]).is_err());
        assert!(decode_response(&request, &frame[..10]).is_err());
    }

    #[test]
    fn staged_section_enumeration_decodes_and_rejects_malformed_results() {
        let request = [0x27, 1, 2, 3, 4, 0, 0];
        let result = b"\x01\x04\x07cfg1service";
        let decoded = decode_response(&request, result).unwrap();
        assert_eq!(decoded["name"], "cfg1");
        assert_eq!(decoded["type"], "service");
        assert_eq!(decoded["anonymous"], true);
        assert!(decode_response(&request, &result[..result.len() - 1]).is_err());
        assert!(decode_response(&request, b"\x02\x00\x00").is_err());
    }
}
