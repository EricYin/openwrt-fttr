//! Bounded externally supervised SmartLink stream diagnostic; TLS is external.
use openwrt_fttr::devices::hwtc::k155::smartlink::{
    framing::{FrameReader, Kind},
    parse_mac,
    session::{AddressSession, Event},
};
use std::{
    io::{self, Write},
    net::Ipv4Addr,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: fttr-k155-smartlink-session LOCAL_IP LOCAL_MAC".into());
    }
    let ip: Ipv4Addr = args[1].parse()?;
    let mac = parse_mac(&args[2])?;
    let mut session = AddressSession::new(ip, mac)?;
    let mut input = io::stdin().lock();
    let mut reader = FrameReader::new();
    let mut output = io::stdout().lock();
    loop {
        let frame = reader.read_frame(&mut input)?;
        let kind = match frame.header.kind {
            Kind::Notify => 1,
            Kind::Request => 2,
            Kind::Response => 3,
        };
        let format = frame.header.format;
        let len = frame.payload.len();
        let offset = if kind == 1 { 8 } else { 12 };
        let id = frame
            .payload
            .get(offset..offset + 4)
            .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
            .unwrap_or(0);
        match session.handle(frame) {
            Event::Notification { message_id, length } => {
                eprintln!("notification message_id={message_id:08x} length={length}")
            }
            Event::AddressResponse(response) => {
                response.write_to(&mut output)?;
                output.flush()?;
                eprintln!("address_response_sent");
            }
            Event::Response(_) => {
                eprintln!(
                    "unexpected_response kind={kind} format={format} length={len} id={id:08x}"
                );
                break;
            }
            Event::Unsupported => {
                eprintln!("unsupported_frame kind={kind} format={format} length={len} id={id:08x}");
                break;
            }
        }
    }
    Ok(())
}
