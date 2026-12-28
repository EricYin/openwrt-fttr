//! Shared per-ONU Linux VLAN subinterface (802.1Q / 802.1ad) VPORT lifecycle
//! over a common physical FTTR NNI (`fttr0`).
use crate::platform::{
    openwrt::{
        command::{run_ip_batch, run_sync},
        network::{network_references_interface, owns_membership, remove_downstream_receipts},
    },
    resources::Resources,
};
use std::{
    fs, io,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// Enough room for 1500B payload + 4B inner 802.1Q tag + 4B outer FTTR VPORT tag.
pub const NNI_MTU: u16 = 1508;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
// Serialize all VPORT netlink/ip-link mutations so concurrent watchdogs
// and optical quiesce do not stampede kernel rtnl_lock / synchronize_net().
static VPORT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VlanProtocol {
    Dot1Q,
    Dot1Ad,
}

impl VlanProtocol {
    pub const fn ip_arg(self) -> &'static str {
        match self {
            Self::Dot1Q => "802.1q",
            Self::Dot1Ad => "802.1ad",
        }
    }

    pub fn matches_detail(self, token: &str) -> bool {
        token.eq_ignore_ascii_case(self.ip_arg())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct VportProfile {
    pub nni: &'static str,
    pub protocol: VlanProtocol,
    pub alias: &'static str,
    pub nni_mtu: u16,
}

fn run_ip_link(args: &[&str]) -> io::Result<()> {
    let mut command = vec!["link"];
    command.extend_from_slice(args);
    run_sync("ip", &command, COMMAND_TIMEOUT)
        .map(|_| ())
        .map_err(|error| {
            io::Error::new(error.kind(), format!("ip link {}: {error}", args.join(" ")))
        })
}

fn is_port_mtu_1500(iface: &str) -> bool {
    fs::read_to_string(format!("/sys/class/net/{iface}/mtu")).is_ok_and(|raw| raw.trim() == "1500")
}

fn matching_vlan_details(
    details: &str,
    vlan: &str,
    nni: &str,
    protocol: VlanProtocol,
    vid: u16,
) -> bool {
    let tokens: Vec<_> = details.split_whitespace().collect();
    let has_protocol = tokens
        .windows(2)
        .any(|w| w[0] == "protocol" && protocol.matches_detail(w[1]));
    let has_vid = tokens
        .windows(2)
        .any(|w| w[0] == "id" && w[1].parse::<u16>() == Ok(vid));
    let parent = vlan
        .lines()
        .any(|line| line.trim() == format!("Device: {nni}"));
    has_protocol && has_vid && parent
}

fn matching_proc_vlan(vlan: &str, iface: &str, nni: &str, vid: u16) -> bool {
    let expected_vid = vid.to_string();
    let has_header = vlan.lines().next().is_some_and(|line| {
        let tokens: Vec<_> = line.split_whitespace().collect();
        tokens.first() == Some(&iface)
            && tokens
                .windows(2)
                .any(|w| w[0] == "VID:" && w[1] == expected_vid)
    });
    let parent = vlan
        .lines()
        .any(|line| line.trim() == format!("Device: {nni}"));
    has_header && parent
}

fn verify_existing_port_fast(
    profile: VportProfile,
    iface: &str,
    nni: &str,
    vid: u16,
) -> io::Result<()> {
    let vlan = fs::read_to_string(format!("/proc/net/vlan/{iface}"))?;
    let alias = fs::read_to_string(format!("/sys/class/net/{iface}/ifalias"))?;
    if alias.trim() == profile.alias && matching_proc_vlan(&vlan, iface, nni, vid) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{iface} conflicts with expected {nni} VLAN {vid}"),
        ))
    }
}

pub fn is_port_flags_down(iface: &str) -> io::Result<bool> {
    let path = format!("/sys/class/net/{iface}/flags");
    match fs::read_to_string(path) {
        Ok(flags) => {
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                .map_err(io::Error::other)?;
            Ok(flags & 1 == 0)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

pub fn is_port_up(iface: &str) -> io::Result<bool> {
    Ok(!is_port_flags_down(iface)?)
}

fn verify_existing_port(profile: VportProfile, iface: &str, nni: &str, vid: u16) -> io::Result<()> {
    let output = run_sync("ip", &["-d", "link", "show", "dev", iface], COMMAND_TIMEOUT)?;
    let vlan = fs::read_to_string(format!("/proc/net/vlan/{iface}"))?;
    let alias = fs::read_to_string(format!("/sys/class/net/{iface}/ifalias"))?;
    if alias.trim() == profile.alias
        && matching_vlan_details(&output, &vlan, nni, profile.protocol, vid)
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{iface} conflicts with expected {nni} {} VLAN {vid}",
                profile.protocol.ip_arg()
            ),
        ))
    }
}

pub fn nni_present(nni: &str) -> bool {
    Path::new(&format!("/sys/class/net/{nni}")).exists()
}

pub fn is_owned_port(profile: VportProfile, iface: &str, vid: u16) -> bool {
    verify_existing_port_fast(profile, iface, profile.nni, vid).is_ok()
}

pub fn bring_nni_up(profile: VportProfile, stopping: &AtomicBool) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let nni = profile.nni;
    if !nni_present(nni) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("kernel interface {nni} is missing"),
        ));
    }
    let mtu = profile.nni_mtu.to_string();
    run_ip_link(&["set", nni, "mtu", &mtu, "up"])?;
    let carrier_path = format!("/sys/class/net/{nni}/carrier");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !stopping.load(Ordering::Acquire) {
        if fs::read_to_string(&carrier_path).is_ok_and(|val| val.trim() == "1") {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    if stopping.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
    }
    Ok(())
}

pub fn is_downstream_port(
    profile: VportProfile,
    resources: &Resources,
    iface: &str,
    number: u8,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> bool {
    resources.onu(number.saturating_sub(1)).is_ok_and(|entry| {
        vid_for_gem(entry.gem_id)
            .is_ok_and(|vid| verify_existing_port_fast(profile, iface, profile.nni, vid).is_ok())
    })
}

fn verify_no_link_children(net: &Path, iface: &str, index: &str) -> io::Result<()> {
    for entry in fs::read_dir(net)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == iface {
            continue;
        }
        // /sys/class/net also contains ordinary files, e.g. bonding_masters.
        // Follow interface symlinks, while tolerating an interface disappearing.
        match fs::metadata(entry.path()) {
            Ok(metadata) if !metadata.is_dir() => continue,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        let link = fs::read_to_string(entry.path().join("iflink"))?;
        if link.trim() == index.trim() {
            return Err(io::Error::other(format!(
                "{iface} has dependent interface {}",
                name.to_string_lossy()
            )));
        }
    }
    Ok(())
}

fn verify_no_dependencies(iface: &str) -> io::Result<()> {
    let network = fs::read_to_string("/etc/config/network")?;
    if network_references_interface(&network, iface) {
        return Err(io::Error::other(format!(
            "{iface} is referenced by network configuration"
        )));
    }
    let path = format!("/sys/class/net/{iface}");
    let index = fs::read_to_string(format!("{path}/ifindex"))?;
    verify_no_link_children(Path::new("/sys/class/net"), iface, &index)?;
    for entry in fs::read_dir(&path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(upper) = name.strip_prefix("upper_") {
            if !owns_membership(iface, upper) {
                return Err(io::Error::other(format!(
                    "{iface} has dependent interface {upper}"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExistingPortState {
    Match,
    MissingAlias,
    Conflict,
}

fn classify_port_state(
    alias: &str,
    expected_alias: &str,
    details_match: bool,
) -> ExistingPortState {
    if !details_match {
        return ExistingPortState::Conflict;
    }
    let trimmed = alias.trim();
    if trimmed == expected_alias {
        ExistingPortState::Match
    } else if trimmed.is_empty() {
        ExistingPortState::MissingAlias
    } else {
        ExistingPortState::Conflict
    }
}

fn classify_existing_port(
    profile: VportProfile,
    iface: &str,
    nni: &str,
    vid: u16,
) -> io::Result<ExistingPortState> {
    if verify_existing_port_fast(profile, iface, nni, vid).is_ok() {
        return Ok(ExistingPortState::Match);
    }
    let output = run_sync("ip", &["-d", "link", "show", "dev", iface], COMMAND_TIMEOUT)?;
    let vlan = fs::read_to_string(format!("/proc/net/vlan/{iface}"))?;
    let alias = fs::read_to_string(format!("/sys/class/net/{iface}/ifalias"))?;
    Ok(classify_port_state(
        &alias,
        profile.alias,
        matching_vlan_details(&output, &vlan, nni, profile.protocol, vid),
    ))
}

fn port_conflict_error(profile: VportProfile, iface: &str, nni: &str, vid: u16) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "{iface} conflicts with expected {nni} {} VLAN {vid}",
            profile.protocol.ip_arg()
        ),
    )
}

fn ensure_single_port(
    profile: VportProfile,
    nni: &str,
    iface: &str,
    vid: u16,
    stopping: &AtomicBool,
) -> io::Result<()> {
    if stopping.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
    }
    let exists = Path::new(&format!("/sys/class/net/{iface}")).exists();
    let state = if exists {
        classify_existing_port(profile, iface, nni, vid)?
    } else {
        let vid_str = vid.to_string();
        let proto = profile.protocol.ip_arg();
        run_ip_link(&[
            "add", "link", nni, "name", iface, "type", "vlan", "protocol", proto, "id", &vid_str,
        ])?;
        ExistingPortState::MissingAlias
    };
    match state {
        ExistingPortState::Match => {
            if !is_port_mtu_1500(iface) || !is_port_flags_down(iface)? {
                run_ip_link(&["set", iface, "mtu", "1500", "down"])?;
            }
            Ok(())
        }
        ExistingPortState::MissingAlias => {
            run_ip_link(&["set", iface, "alias", profile.alias])?;
            run_ip_link(&["set", iface, "mtu", "1500", "down"])?;
            Ok(())
        }
        ExistingPortState::Conflict => Err(port_conflict_error(profile, iface, nni, vid)),
    }
}

fn flush_port_batch(
    profile: VportProfile,
    nni: &str,
    batch: &mut Vec<String>,
    entries: &mut Vec<(&str, u16)>,
    stopping: &AtomicBool,
) -> io::Result<()> {
    if batch.is_empty() {
        entries.clear();
        return Ok(());
    }
    let result = run_ip_batch(batch, COMMAND_TIMEOUT);
    batch.clear();
    if result.is_ok() {
        entries.clear();
        return Ok(());
    }
    // Partial batch failure must not blindly replay `link add` on created ports.
    let pending = std::mem::take(entries);
    for (iface, vid) in pending {
        ensure_single_port(profile, nni, iface, vid, stopping)?;
    }
    Ok(())
}

pub fn prepare_nni_and_ports(
    profile: VportProfile,
    nni: &str,
    active: &Resources,
    all: &Resources,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
    stopping: &AtomicBool,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Reject a foreign or legacy port before changing the NNI or any sibling.
    // Allow empty-alias recovery only when parent, protocol, and VID all match.
    for entry in active.allocations {
        if stopping.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
        }
        let Some(iface) = entry.interface else {
            continue;
        };
        let vid = vid_for_gem(entry.gem_id)?;
        if Path::new(&format!("/sys/class/net/{iface}")).exists()
            && classify_existing_port(profile, iface, nni, vid)? == ExistingPortState::Conflict
        {
            return Err(port_conflict_error(profile, iface, nni, vid));
        }
    }
    // Inspect owned out-of-range ports; foreign interfaces are never removed.
    let mut stale = Vec::new();
    for entry in &all.allocations[active.allocations.len()..] {
        if stopping.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
        }
        let Some(iface) = entry.interface else {
            continue;
        };
        let path = format!("/sys/class/net/{iface}");
        if !Path::new(&path).exists() {
            continue;
        }
        let alias = fs::read_to_string(format!("{path}/ifalias"))?;
        if alias.trim() != profile.alias {
            continue;
        }
        verify_existing_port(profile, iface, nni, vid_for_gem(entry.gem_id)?)?;
        verify_no_dependencies(iface)?;
        stale.push(iface);
    }
    for iface in stale {
        let entry = all
            .allocations
            .iter()
            .find(|entry| entry.interface == Some(iface))
            .expect("VPORT port mapping");
        verify_existing_port(profile, iface, nni, vid_for_gem(entry.gem_id)?)?;
        verify_no_dependencies(iface)?;
        run_ip_link(&["delete", iface])?;
    }
    let mtu = profile.nni_mtu.to_string();
    run_ip_link(&["set", nni, "mtu", &mtu, "up"])?;
    let carrier_path = format!("/sys/class/net/{nni}/carrier");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut carrier_up = false;
    while Instant::now() < deadline && !stopping.load(Ordering::Acquire) {
        if fs::read_to_string(&carrier_path).is_ok_and(|val| val.trim() == "1") {
            carrier_up = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !carrier_up {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{nni} carrier did not come up within 5s"),
        ));
    }

    const BATCH_CHUNK: usize = 32;
    let mut batch = Vec::new();
    let mut batch_entries = Vec::new();
    let proto = profile.protocol.ip_arg();
    for entry in active.allocations {
        if stopping.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
        }
        let Some(iface) = entry.interface else {
            continue;
        };
        let vid = vid_for_gem(entry.gem_id)?;
        if Path::new(&format!("/sys/class/net/{iface}")).exists() {
            match classify_existing_port(profile, iface, nni, vid)? {
                ExistingPortState::Match => {
                    if !is_port_mtu_1500(iface) || !is_port_flags_down(iface)? {
                        batch.push(format!("link set {iface} mtu 1500 down"));
                        batch_entries.push((iface, vid));
                    }
                }
                ExistingPortState::MissingAlias => {
                    batch.push(format!("link set {iface} alias {}", profile.alias));
                    batch.push(format!("link set {iface} mtu 1500 down"));
                    batch_entries.push((iface, vid));
                }
                ExistingPortState::Conflict => {
                    return Err(port_conflict_error(profile, iface, nni, vid));
                }
            }
        } else {
            batch.push(format!(
                "link add link {nni} name {iface} type vlan protocol {proto} id {vid}"
            ));
            batch.push(format!("link set {iface} alias {}", profile.alias));
            batch.push(format!("link set {iface} mtu 1500 down"));
            batch_entries.push((iface, vid));
        }
        if batch_entries.len() >= BATCH_CHUNK {
            flush_port_batch(profile, nni, &mut batch, &mut batch_entries, stopping)?;
        }
    }
    flush_port_batch(profile, nni, &mut batch, &mut batch_entries, stopping)?;
    Ok(())
}

fn set_port_up_locked(
    profile: VportProfile,
    resources: &Resources,
    onu_id: u8,
    up: bool,
    vid_for_gem: &dyn Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let iface = resources.interface(onu_id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ONU {onu_id} has no assigned VPORT interface"),
        )
    })?;
    if !up && is_port_flags_down(iface)? {
        return Ok(());
    }
    if !Path::new(&format!("/sys/class/net/{iface}")).exists() {
        if !up {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("VPORT interface {iface} does not exist"),
        ));
    }
    let entry = resources.onu(onu_id)?;
    let vid = vid_for_gem(entry.gem_id)?;
    if up {
        verify_existing_port(profile, iface, profile.nni, vid)?;
        run_ip_link(&["set", iface, "up"])
    } else {
        verify_existing_port_fast(profile, iface, profile.nni, vid)?;
        run_ip_link(&["set", iface, "down"])
    }
}

pub fn set_port_up(
    profile: VportProfile,
    resources: &Resources,
    onu_id: u8,
    up: bool,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_port_up_locked(profile, resources, onu_id, up, &vid_for_gem)
}

/// On-demand variant for platforms that create per-ONU VLAN subinterfaces
/// when an ONU becomes active rather than pre-creating the full pool at boot.
pub fn ensure_and_set_port_up(
    profile: VportProfile,
    resources: &Resources,
    onu_id: u8,
    up: bool,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !nni_present(profile.nni) {
        if up {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("kernel interface {} is missing", profile.nni),
            ));
        }
        return Ok(());
    }
    let iface = resources.interface(onu_id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ONU {onu_id} has no assigned VPORT interface"),
        )
    })?;
    let entry = resources.onu(onu_id)?;
    let vid = vid_for_gem(entry.gem_id)?;
    if up && !Path::new(&format!("/sys/class/net/{iface}")).exists() {
        let vid_str = vid.to_string();
        run_ip_link(&[
            "add",
            "link",
            profile.nni,
            "name",
            iface,
            "type",
            "vlan",
            "protocol",
            profile.protocol.ip_arg(),
            "id",
            &vid_str,
        ])?;
        if let Err(err) = run_ip_link(&["set", iface, "mtu", "1500", "alias", profile.alias]) {
            let _ = run_ip_link(&["del", iface]);
            return Err(err);
        }
    }
    set_port_up_locked(profile, resources, onu_id, up, &vid_for_gem)
}

pub fn set_ports_down(
    profile: VportProfile,
    resources: &Resources,
    onu_ids: &[u8],
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut errors = Vec::new();
    for &onu_id in onu_ids {
        if let Err(error) = set_port_up_locked(profile, resources, onu_id, false, &vid_for_gem) {
            errors.push(format!("ONU {onu_id}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

pub fn bring_all_ports_down(
    profile: VportProfile,
    resources: &Resources,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut errors = Vec::new();
    for entry in resources.allocations {
        if let Err(error) =
            set_port_up_locked(profile, resources, entry.onu_id, false, &vid_for_gem)
        {
            errors.push(format!("ONU {}: {error}", entry.onu_id));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

pub fn remove_ports(
    profile: VportProfile,
    resources: &Resources,
    vid_for_gem: impl Fn(u16) -> io::Result<u16>,
) -> io::Result<()> {
    let _guard = VPORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut commands = Vec::new();
    let mut deleted = Vec::new();
    for entry in resources.allocations {
        let Some(iface) = entry.interface else {
            continue;
        };
        if !Path::new(&format!("/sys/class/net/{iface}")).exists() {
            continue;
        }
        let Ok(vid) = vid_for_gem(entry.gem_id) else {
            continue;
        };
        if verify_existing_port_fast(profile, iface, profile.nni, vid).is_ok()
            && verify_no_dependencies(iface).is_ok()
        {
            commands.push(format!("link del dev {iface}"));
            deleted.push(iface);
        }
    }
    if commands.is_empty() {
        return Ok(());
    }
    let result = if run_ip_batch(&commands, COMMAND_TIMEOUT).is_ok() {
        Ok(())
    } else {
        let mut errors = Vec::new();
        for &iface in &deleted {
            if !Path::new(&format!("/sys/class/net/{iface}")).exists() {
                continue;
            }
            if let Err(error) = run_ip_link(&["del", "dev", iface]) {
                errors.push(format!("{iface}: {error}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    };
    let actually_removed: Vec<&str> = deleted
        .into_iter()
        .filter(|iface| !Path::new(&format!("/sys/class/net/{iface}")).exists())
        .collect();
    if !actually_removed.is_empty() {
        remove_downstream_receipts(&actually_removed);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_scan_skips_non_interface_files_and_rejects_children() {
        let root =
            std::env::temp_dir().join(format!("fttr-vport-dependencies-{}", std::process::id()));
        fs::create_dir_all(root.join("fttr128.46")).unwrap();
        fs::write(root.join("bonding_masters"), "").unwrap();
        fs::write(root.join("fttr128.46/iflink"), "42\n").unwrap();
        assert!(verify_no_link_children(&root, "fttr128", "41").is_ok());
        assert!(verify_no_link_children(&root, "fttr128", "42").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_port_requires_matching_parent_protocol_and_vid() {
        let details_ad = "vlan protocol 802.1ad id 2 <REORDER_HDR>";
        assert!(matching_vlan_details(
            details_ad,
            "Device: fttr0\n",
            "fttr0",
            VlanProtocol::Dot1Ad,
            2
        ));
        assert!(!matching_vlan_details(
            details_ad,
            "Device: eth0\n",
            "fttr0",
            VlanProtocol::Dot1Ad,
            2
        ));
        assert!(!matching_vlan_details(
            "vlan protocol 802.1Q id 2",
            "Device: fttr0",
            "fttr0",
            VlanProtocol::Dot1Ad,
            2
        ));
        assert!(matching_vlan_details(
            "vlan protocol 802.1Q id 256 <REORDER_HDR>",
            "Device: fttr0\n",
            "fttr0",
            VlanProtocol::Dot1Q,
            256
        ));
        assert!(!matching_vlan_details(
            details_ad,
            "Device: fttr0",
            "fttr0",
            VlanProtocol::Dot1Q,
            2
        ));
        assert!(!matching_vlan_details(
            details_ad,
            "Device: fttr0",
            "fttr0",
            VlanProtocol::Dot1Ad,
            3
        ));
    }

    #[test]
    fn fast_proc_vlan_verification_checks_iface_vid_and_parent() {
        let proc_vlan = "\
fttr1  VID: 256\t REORDER_HDR: 1  dev->priv_flags: 1021
         total frames received        1200
Device: fttr0
INGRESS priority mappings: 0:0  1:0  2:0  3:0  4:0  5:0  6:0 7:0
";
        assert!(matching_proc_vlan(proc_vlan, "fttr1", "fttr0", 256));
        assert!(!matching_proc_vlan(proc_vlan, "fttr2", "fttr0", 256));
        assert!(!matching_proc_vlan(proc_vlan, "fttr1", "eth0", 256));
        assert!(!matching_proc_vlan(proc_vlan, "fttr1", "fttr0", 257));
    }

    #[test]
    fn port_state_allows_recovery_only_for_empty_alias_with_matching_vlan() {
        assert_eq!(
            classify_port_state("fttrd:h3c-vport\n", "fttrd:h3c-vport", true),
            ExistingPortState::Match
        );
        assert_eq!(
            classify_port_state("\n", "fttrd:h3c-vport", true),
            ExistingPortState::MissingAlias
        );
        assert_eq!(
            classify_port_state("foreign-owner\n", "fttrd:h3c-vport", true),
            ExistingPortState::Conflict
        );
        assert_eq!(
            classify_port_state("", "fttrd:h3c-vport", false),
            ExistingPortState::Conflict
        );
    }
}
