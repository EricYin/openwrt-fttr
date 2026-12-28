use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::Ipv4Addr,
};

const ETH_P_ARP: u16 = 0x0806;

pub(super) struct LanBridge {
    pub name: String,
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub addresses: Vec<(Ipv4Addr, u8)>,
}

pub(super) fn lan_bridges() -> Vec<LanBridge> {
    let addresses = ipv4_addresses();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut bridges = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = format!("/sys/class/net/{name}");
        if !std::path::Path::new(&format!("{base}/bridge")).is_dir() {
            continue;
        }
        if !interface_is_up(&base) || !has_fttr_member(&name) {
            continue;
        }
        let Some(ifindex) = read_u32(&format!("{base}/ifindex")) else {
            continue;
        };
        let Some(mac) = read_mac(&format!("{base}/address")) else {
            continue;
        };
        let Some(addresses) = addresses
            .get(&name)
            .filter(|list| !list.is_empty())
            .cloned()
        else {
            continue;
        };
        bridges.push(LanBridge {
            name,
            ifindex,
            mac,
            addresses,
        });
    }
    bridges.sort_by(|left, right| left.name.cmp(&right.name));
    bridges
}

fn interface_is_up(base: &str) -> bool {
    let Some(flags) = read_text(&format!("{base}/flags"))
        .and_then(|text| u32::from_str_radix(text.trim_start_matches("0x"), 16).ok())
    else {
        return false;
    };
    flags & 0x1 != 0
}

fn has_fttr_member(bridge: &str) -> bool {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("fttr") {
            return false;
        }
        fs::read_link(format!("/sys/class/net/{name}/master"))
            .ok()
            .and_then(|master| master.file_name().map(|name| name.to_os_string()))
            .is_some_and(|master| master == bridge)
    })
}

fn read_text(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn read_u32(path: &str) -> Option<u32> {
    read_text(path)?.trim().parse().ok()
}

fn read_mac(path: &str) -> Option<[u8; 6]> {
    let text = read_text(path)?;
    let parts: Vec<_> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

pub(super) fn arp_table() -> BTreeMap<String, BTreeSet<Ipv4Addr>> {
    let mut table: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let Ok(text) = fs::read_to_string("/proc/net/arp") else {
        return table;
    };
    for line in text.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16) else {
            continue;
        };
        if flags & 0x2 == 0 || fields[3] == "00:00:00:00:00:00" {
            continue;
        }
        let Ok(ip) = fields[0].parse::<Ipv4Addr>() else {
            continue;
        };
        table.entry(fields[5].to_string()).or_default().insert(ip);
    }
    table
}

pub(super) fn dhcp_leases() -> BTreeSet<Ipv4Addr> {
    let Ok(text) = fs::read_to_string("/tmp/dhcp.leases") else {
        return BTreeSet::new();
    };
    text.lines()
        .filter_map(|line| line.split_whitespace().nth(2)?.parse::<Ipv4Addr>().ok())
        .collect()
}

fn ipv4_addresses() -> BTreeMap<String, Vec<(Ipv4Addr, u8)>> {
    let mut addresses: BTreeMap<String, Vec<(Ipv4Addr, u8)>> = BTreeMap::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return addresses;
        }
        let mut current = head;
        while !current.is_null() {
            let interface = &*current;
            if !interface.ifa_addr.is_null()
                && (*interface.ifa_addr).sa_family == libc::AF_INET as libc::sa_family_t
                && !interface.ifa_netmask.is_null()
            {
                let address = &*(interface.ifa_addr as *const libc::sockaddr_in);
                let netmask = &*(interface.ifa_netmask as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                let prefix = netmask.sin_addr.s_addr.count_ones() as u8;
                if !ip.is_unspecified() {
                    let name = std::ffi::CStr::from_ptr(interface.ifa_name)
                        .to_string_lossy()
                        .into_owned();
                    addresses.entry(name).or_default().push((ip, prefix));
                }
            }
            current = interface.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    for list in addresses.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    addresses
}

pub(super) struct RawArp {
    fd: libc::c_int,
}

impl RawArp {
    pub(super) fn open() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                i32::from(ETH_P_ARP.to_be()),
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }

    pub(super) fn send(&self, ifindex: u32, frame: &[u8]) -> io::Result<()> {
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: ETH_P_ARP.to_be(),
            sll_ifindex: ifindex as libc::c_int,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
        };
        let written = unsafe {
            libc::sendto(
                self.fd,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if written < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for RawArp {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}
