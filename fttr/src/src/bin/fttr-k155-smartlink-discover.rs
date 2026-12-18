//! Read-only unicast protocol probe; does not authenticate or configure the ONU.
use std::{net::Ipv4Addr, time::Duration};

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "usage: fttr-k155-smartlink-discover IPV4",
        ));
    }
    let target: Ipv4Addr = args[1].parse().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid IPv4 address")
    })?;
    let response =
        openwrt_fttr::devices::hwtc::k155::smartlink::discover(target, Duration::from_secs(3))?;
    println!("discovery response: descriptor_version={} capabilities=0x{:08x}; identity and authentication unverified", response.descriptor_version, response.capabilities);
    Ok(())
}
