//! Unified Airoha NPU/PPE direction admission and fw4 hook reconciliation.
use super::command;
use std::{
    fs, io,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

pub use fttr_core::npu_admission::{Admission, DIRECTIONS};
pub const NET: &str = "/sys/class/net";
pub const POLL_FAST: Duration = Duration::from_secs(2);
pub const POLL_STEADY: Duration = Duration::from_secs(10);
const FULL_CHECK: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    pub bridge: String,
    pub routed: bool,
    pub onu_bridge: bool,
    pub direction_mask: u8,
    // Includes ifindex, MTU, MAC and learning: even same-mask changes must drain.
    pub ports: Vec<(String, Vec<String>)>,
}

pub(crate) fn text(path: impl AsRef<Path>) -> io::Result<String> {
    fs::read_to_string(path).map(|value| value.trim().to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub bridge: String,
    pub enabled: bool,
    pub wan_upstream: bool,
    pub wan_downstream: bool,
    pub onu_bridge: bool,
    pub firewall_offload: bool,
}

impl Default for Policy {
    fn default() -> Self {
        use fttr_api::uci_defaults::offload;
        Self {
            bridge: offload::BRIDGE.into(),
            enabled: offload::ENABLED,
            wan_upstream: offload::WAN_UPSTREAM,
            wan_downstream: offload::WAN_DOWNSTREAM,
            onu_bridge: offload::ONU_BRIDGE,
            firewall_offload: false,
        }
    }
}

impl Policy {
    /// Missing WAN options stay experimental/disabled; invalid flags stay disabled.
    pub fn directions(&self) -> u8 {
        if !self.enabled {
            return 0;
        }
        u8::from(self.wan_upstream)
            | (u8::from(self.wan_downstream) << 1)
            | (u8::from(self.onu_bridge) << 2)
    }

    fn load() -> io::Result<Self> {
        let fttr = crate::config::load().map_err(io::Error::other)?;
        let mut uci = openwrt_uci::Uci::new().map_err(io::Error::other)?;
        let mut get = |package, section, key| {
            uci.get(package, section, key)
                .map_err(|e| io::Error::other(format!("{package}.{section}.{key} read error: {e}")))
        };
        let defaults = Self::default();
        let flag = |option, fallback| {
            fttr.option("offload", option)
                .map_or(fallback, |value| value == "1")
        };
        Ok(Self {
            bridge: fttr.option("offload", "bridge").unwrap_or(defaults.bridge),
            enabled: flag("enabled", defaults.enabled),
            wan_upstream: flag("wan_upstream", defaults.wan_upstream),
            wan_downstream: flag("wan_downstream", defaults.wan_downstream),
            onu_bridge: flag("onu_bridge", defaults.onu_bridge),
            firewall_offload: {
                let software = get("firewall", "@defaults[0]", "flow_offloading")?;
                let hardware = get("firewall", "@defaults[0]", "flow_offloading_hw")?;
                software.as_deref() == Some("1") && hardware.as_deref() == Some("1")
            },
        })
    }
}

pub fn topology_for_ports(
    policy: &Policy,
    net: &Path,
    directions_path: &Path,
    max_port: usize,
) -> io::Result<Topology> {
    let bridge = policy.bridge.as_str();
    let requested_directions = policy.directions();
    let mut topology = Topology {
        bridge: bridge.into(),
        routed: requested_directions & 3 != 0,
        onu_bridge: requested_directions & 4 != 0,
        direction_mask: 0,
        ports: Vec::new(),
    };
    let valid_bridge = !bridge.is_empty()
        && bridge.len() <= 15
        && bridge
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
    if !valid_bridge || requested_directions == 0 || !policy.firewall_offload {
        return Ok(topology);
    }
    if !directions_path.exists()
        || text(net.join("fttr0/carrier")).ok().as_deref() != Some("1")
        || text(net.join(bridge).join("bridge/vlan_filtering"))
            .ok()
            .as_deref()
            != Some("0")
    {
        return Ok(topology);
    }
    for port in 1..=max_port {
        let name = format!("fttr{port}");
        let path = net.join(&name);
        if text(path.join("carrier")).ok().as_deref() != Some("1")
            || text(path.join("brport/state")).ok().as_deref() != Some("3")
            || fs::read_link(path.join("master")).ok().as_deref()
                != Some(Path::new(&format!("../{bridge}")))
        {
            continue;
        }
        let identity = ["ifindex", "mtu", "address", "brport/learning"]
            .iter()
            .map(|field| text(path.join(field)))
            .collect::<io::Result<Vec<_>>>()?;
        topology.ports.push((name, identity));
    }
    if !topology.ports.is_empty() {
        let mut effective = 0u8;
        if topology.routed {
            effective |= requested_directions & 3;
        }
        if topology.onu_bridge {
            effective |= 4;
        }
        topology.direction_mask = effective;
    }
    Ok(topology)
}

#[derive(Default)]
pub struct Reconciler {
    pub last: Option<Topology>,
    pub stable: u8,
    pub armed: bool,
    pub reload_requested: bool,
    cache: Option<PolicyCache>,
}

struct PolicyCache {
    policy: Policy,
    files: Vec<Option<Vec<u8>>>,
    verified: Instant,
}

fn policy_files(config: &Path, delta: &Path) -> io::Result<Vec<Option<Vec<u8>>>> {
    [config, delta]
        .into_iter()
        .flat_map(|dir| ["fttr", "firewall", "network"].map(|name| dir.join(name)))
        .map(|path| match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        })
        .collect()
}

impl Reconciler {
    /// Two unchanged observations after withdrawal, also on kernel invalidation.
    pub fn observe(&mut self, topology: Topology, current: u8) -> bool {
        let target = topology.direction_mask;
        if self.last.as_ref() != Some(&topology) || (self.armed && current != target) {
            self.last = Some(topology);
            self.stable = 0;
            self.armed = false;
            self.reload_requested = false;
            return false;
        }
        self.stable = self.stable.saturating_add(1);
        self.last.as_ref().unwrap().direction_mask != 0 && self.stable >= 2
    }

    fn can_skip(
        &self,
        topology: &Topology,
        current: u8,
        files: &[Option<Vec<u8>>],
        now: Instant,
    ) -> bool {
        let target = topology.direction_mask;
        self.armed
            && current != 0
            && current == target
            && self.last.as_ref() == Some(topology)
            && self.cache.as_ref().is_some_and(|cache| {
                cache.files == files && now.duration_since(cache.verified) < FULL_CHECK
            })
    }
}

pub use fttr_core::npu_hooks::{hooks_ready, routed_hooks_ready, text_offload_flag};

async fn check_nft_flowtables(topology: &Topology) -> bool {
    let mut ready = true;
    if topology.routed {
        let json_table = command::run_async(
            "nft",
            &["-j", "list", "flowtable", "inet", "fw4", "ft"],
            Duration::from_secs(5),
        )
        .await;
        let routed_ready = match json_table {
            Ok(ref json_str) => match serde_json::from_str::<serde_json::Value>(json_str) {
                Ok(ref table) => {
                    let has_flags = table["nftables"].as_array().is_some_and(|entries| {
                        entries
                            .iter()
                            .any(|entry| entry["flowtable"].get("flags").is_some())
                    });
                    let text_listing = if has_flags {
                        String::new()
                    } else {
                        command::run_async(
                            "nft",
                            &["list", "flowtable", "inet", "fw4", "ft"],
                            Duration::from_secs(5),
                        )
                        .await
                        .unwrap_or_default()
                    };
                    routed_hooks_ready(table, &text_listing)
                }
                Err(_) => false,
            },
            Err(_) => false,
        };
        if !routed_ready {
            ready = false;
        }
    }

    if topology.onu_bridge && !topology.ports.is_empty() {
        let json_table = command::run_async(
            "nft",
            &["-j", "list", "flowtable", "bridge", "fw4", "fb"],
            Duration::from_secs(5),
        )
        .await;
        let bridge_ready = match json_table {
            Ok(ref json_str) => match serde_json::from_str::<serde_json::Value>(json_str) {
                Ok(ref table) => {
                    let has_flags = table["nftables"].as_array().is_some_and(|entries| {
                        entries
                            .iter()
                            .any(|entry| entry["flowtable"].get("flags").is_some())
                    });
                    let text_listing = if has_flags {
                        String::new()
                    } else {
                        command::run_async(
                            "nft",
                            &["list", "flowtable", "bridge", "fw4", "fb"],
                            Duration::from_secs(5),
                        )
                        .await
                        .unwrap_or_default()
                    };
                    hooks_ready(table, &topology.ports, &text_listing)
                }
                Err(_) => false,
            },
            Err(_) => false,
        };
        if !bridge_ready {
            ready = false;
        }
    }
    ready
}

/// Reconcile NPU direction admission state for FTTR VLAN bridge/routed platforms.
pub async fn reconcile(
    admission: &Mutex<Admission>,
    state: &mut Reconciler,
    max_port: usize,
) -> io::Result<Duration> {
    let net = Path::new(NET);
    let directions_path = admission.lock().unwrap().directions_path.clone();
    let current_mask = admission.lock().unwrap().current_directions()?;
    let files = policy_files(Path::new("/etc/config"), Path::new("/tmp/.uci"))?;

    if let Some(cache) = &state.cache {
        let live = topology_for_ports(&cache.policy, net, &directions_path, max_port)?;
        if state.can_skip(&live, current_mask, &files, Instant::now()) {
            return Ok(POLL_STEADY);
        }
        if state.armed
            && (state.last.as_ref() != Some(&live)
                || current_mask != live.direction_mask
                || cache.files != files)
        {
            admission.lock().unwrap().withdraw()?;
        }
    }

    let policy = Policy::load()?;
    if policy_files(Path::new("/etc/config"), Path::new("/tmp/.uci"))? != files {
        admission.lock().unwrap().withdraw()?;
        *state = Reconciler::default();
        return Ok(POLL_FAST);
    }
    let topology = topology_for_ports(&policy, net, &directions_path, max_port)?;
    let verified = state
        .cache
        .as_ref()
        .map(|cache| cache.verified)
        .unwrap_or_else(Instant::now);
    state.cache = Some(PolicyCache {
        policy,
        files,
        verified,
    });
    let current = admission.lock().unwrap().current_directions()?;

    if !state.observe(topology.clone(), current) {
        admission.lock().unwrap().withdraw()?;
        return Ok(POLL_FAST);
    }

    let topology = state.last.as_ref().unwrap();
    if !check_nft_flowtables(topology).await {
        admission.lock().unwrap().withdraw()?;
        state.armed = false;
        if !state.reload_requested {
            state.reload_requested = true;
            eprintln!("[*] NPU refreshing fw4 hooks for live FTTR ports");
            if let Err(error) =
                command::run_async("/etc/init.d/firewall", &["reload"], Duration::from_secs(5))
                    .await
            {
                eprintln!("[-] NPU fw4 refresh failed: {error}");
            }
        }
        return Ok(POLL_FAST);
    }

    state.reload_requested = false;
    let cache = state.cache.as_ref().unwrap();
    let current_check = admission.lock().unwrap().current_directions()?;
    if policy_files(Path::new("/etc/config"), Path::new("/tmp/.uci"))? != cache.files
        || topology_for_ports(&cache.policy, net, &directions_path, max_port)? != *topology
        || current_check != current
    {
        admission.lock().unwrap().withdraw()?;
        state.last = None;
        state.armed = false;
        state.stable = 0;
        return Ok(POLL_FAST);
    }
    admission
        .lock()
        .unwrap()
        .set_directions(topology.direction_mask)?;
    state.armed = true;
    state.cache.as_mut().unwrap().verified = Instant::now();
    Ok(POLL_STEADY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_policy_defaults_disable_wan_and_coexistence_is_allowed() {
        let mut policy = Policy::default();
        assert_eq!(policy.directions(), 4);
        policy.wan_upstream = true;
        assert!(
            topology_for_ports(&policy, Path::new("/unused"), Path::new("/unused"), 16).is_ok()
        );
        policy.onu_bridge = false;
        assert_eq!(policy.directions(), 1);
        policy.wan_downstream = true;
        assert_eq!(policy.directions(), 3);
        policy.enabled = false;
        assert_eq!(policy.directions(), 0);
    }

    fn pair(identity: &str) -> Topology {
        Topology {
            bridge: "br-lan".into(),
            routed: false,
            onu_bridge: true,
            direction_mask: 4,
            ports: vec![
                ("fttr1".into(), vec![identity.into()]),
                ("fttr2".into(), vec![]),
            ],
        }
    }

    #[test]
    fn reconciler_settles_and_detects_kernel_revocation() {
        let mut state = Reconciler::default();
        let topo = Topology {
            bridge: "br-lan".into(),
            routed: true,
            onu_bridge: true,
            direction_mask: 7,
            ports: vec![
                ("fttr1".into(), vec!["11".into()]),
                ("fttr2".into(), vec!["12".into()]),
            ],
        };
        assert!(!state.observe(topo.clone(), 0));
        assert!(!state.observe(topo.clone(), 0));
        assert!(state.observe(topo.clone(), 0));
        state.armed = true;
        assert!(!state.observe(topo.clone(), 0));
        assert!(!state.observe(topo.clone(), 0));
        assert!(state.observe(topo.clone(), 0));
        state.armed = true;
        assert!(!state.observe(topo, 3));
    }

    #[test]
    fn steady_cache_requires_full_topology_policy_mask_and_periodic_hook_checks() {
        let now = Instant::now();
        let files = vec![Some(b"enabled".to_vec())];
        let state = Reconciler {
            last: Some(pair("old")),
            armed: true,
            cache: Some(PolicyCache {
                policy: Policy::default(),
                files: files.clone(),
                verified: now,
            }),
            ..Default::default()
        };
        assert!(state.can_skip(&pair("old"), 4, &files, now));
        for mask in [0, 1, 7] {
            assert!(!state.can_skip(&pair("old"), mask, &files, now));
        }
        assert!(!state.can_skip(&pair("new"), 4, &files, now));
        let mut added = pair("old");
        added.ports.push(("fttr3".into(), vec![]));
        assert!(!state.can_skip(&added, 4, &files, now));
        assert!(!state.can_skip(&pair("old"), 4, &[None], now));
        assert!(!state.can_skip(&pair("old"), 4, &files, now + FULL_CHECK));
    }

    #[test]
    fn policy_watch_includes_uncommitted_changes_and_removal() {
        let root = std::env::temp_dir().join(format!("fttr-npu-policy-{}", std::process::id()));
        let config = root.join("config");
        let delta = root.join("delta");
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(&delta).unwrap();
        let initial = policy_files(&config, &delta).unwrap();
        fs::write(config.join("fttr"), "enabled").unwrap();
        let committed = policy_files(&config, &delta).unwrap();
        assert_ne!(initial, committed);
        fs::write(delta.join("firewall"), "disabled").unwrap();
        assert_ne!(committed, policy_files(&config, &delta).unwrap());
        fs::remove_file(delta.join("firewall")).unwrap();
        assert_eq!(committed, policy_files(&config, &delta).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hook_validation_requires_exact_port_names_and_hardware_flag() {
        let mut table = serde_json::json!({"nftables": [{"flowtable": {
            "family": "bridge", "table": "fw4", "name": "fb", "hook": "ingress",
            "flags": ["offload"], "dev": ["fttr10", "fttr2"]
        }}]});
        assert!(!hooks_ready(&table, &pair("").ports, ""));
        table["nftables"][0]["flowtable"]["dev"][0] = "fttr1".into();
        assert!(hooks_ready(&table, &pair("").ports, ""));
        table["nftables"][0]["flowtable"]["hook"] = "egress".into();
        assert!(!hooks_ready(&table, &pair("").ports, ""));
        table["nftables"][0]["flowtable"]["hook"] = "ingress".into();
        table["nftables"][0]["flowtable"]["flags"] = serde_json::json!([]);
        let text = "table bridge fw4 {\n flowtable fb {\n flags offload\n counter\n }\n}";
        assert!(!hooks_ready(&table, &pair("").ports, text));
        table["nftables"][0]["flowtable"]
            .as_object_mut()
            .unwrap()
            .remove("flags");
        assert!(hooks_ready(&table, &pair("").ports, text));
        assert!(!hooks_ready(&table, &pair("").ports, ""));
        assert!(!hooks_ready(
            &table,
            &pair("").ports,
            &text.replace("fw4", "other")
        ));
        assert!(!hooks_ready(
            &table,
            &pair("").ports,
            &text.replace("flags offload", "counter")
        ));
    }

    #[test]
    fn routed_hooks_require_the_transport_and_the_named_inet_hardware_table() {
        let mut table = serde_json::json!({"nftables": [{"flowtable": {
            "family": "inet", "table": "fw4", "name": "ft", "hook": "ingress",
            "flags": ["offload"], "dev": ["fttr0", "lan1"]
        }}]});
        assert!(routed_hooks_ready(&table, ""));
        table["nftables"][0]["flowtable"]["dev"] = serde_json::json!(["fttr1", "lan1"]);
        assert!(!routed_hooks_ready(&table, ""));
        table["nftables"][0]["flowtable"]["dev"] = serde_json::json!(["fttr0", "lan1"]);
        let text = "table inet fw4 {\n flowtable ft {\n flags offload\n counter\n }\n}";
        table["nftables"][0]["flowtable"]["flags"] = serde_json::json!([]);
        assert!(!routed_hooks_ready(&table, text));
        table["nftables"][0]["flowtable"]
            .as_object_mut()
            .unwrap()
            .remove("flags");
        assert!(routed_hooks_ready(&table, text));
        assert!(!routed_hooks_ready(&table, &text.replace("inet", "bridge")));
    }

    #[test]
    fn discovery_respects_policy_topology_and_port_limits() {
        let root = std::env::temp_dir().join(format!("fttr-npu-topology-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let directions = root.join("fttr_offload_directions");
        for (name, value) in [
            ("fttr0/carrier", "1"),
            ("br-lan/bridge/vlan_filtering", "0"),
            ("fttr1/carrier", "1"),
            ("fttr2/carrier", "1"),
            ("fttr1/brport/state", "3"),
            ("fttr2/brport/state", "3"),
            ("fttr1/brport/learning", "1"),
            ("fttr2/brport/learning", "1"),
            ("fttr1/ifindex", "11"),
            ("fttr2/ifindex", "12"),
            ("fttr1/mtu", "1500"),
            ("fttr2/mtu", "1500"),
            ("fttr1/address", "00:00:00:00:00:01"),
            ("fttr2/address", "00:00:00:00:00:02"),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, value).unwrap();
        }
        for port in ["fttr1", "fttr2"] {
            #[cfg(unix)]
            std::os::unix::fs::symlink("../br-lan", root.join(port).join("master")).unwrap();
            #[cfg(not(unix))]
            let _ = fs::write(root.join(port).join("master"), "../br-lan");
        }
        fs::write(&directions, "0").unwrap();
        let all_policy = Policy {
            firewall_offload: true,
            wan_upstream: true,
            wan_downstream: true,
            onu_bridge: true,
            ..Default::default()
        };
        let d2 = topology_for_ports(&all_policy, &root, &directions, 16).unwrap();
        assert_eq!(d2.direction_mask, 7);
        #[cfg(unix)]
        assert_eq!(d2.ports.len(), 2);

        for (field, value) in [
            ("carrier", "1"),
            ("brport/state", "3"),
            ("brport/learning", "1"),
            ("ifindex", "128"),
            ("mtu", "1500"),
            ("address", "00:00:00:00:00:80"),
        ] {
            let path = root.join("fttr128").join(field);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, value).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("../br-lan", root.join("fttr128/master")).unwrap();
        #[cfg(unix)]
        {
            let high = topology_for_ports(&all_policy, &root, &directions, 128).unwrap();
            assert!(high.ports.iter().any(|(name, _)| name == "fttr128"));
            assert_eq!(
                topology_for_ports(&all_policy, &root, &directions, 16)
                    .unwrap()
                    .ports
                    .len(),
                2
            );
            fs::write(root.join("fttr128/brport/state"), "2").unwrap();
        }

        // A single forwarding port still permits both routed and bridge directions.
        fs::write(root.join("fttr2/brport/state"), "2").unwrap();
        let d1 = topology_for_ports(&all_policy, &root, &directions, 16).unwrap();
        assert_eq!(d1.direction_mask, 7);
        let bridge_only = topology_for_ports(
            &Policy {
                firewall_offload: true,
                ..Default::default()
            },
            &root,
            &directions,
            16,
        )
        .unwrap();
        assert_eq!(bridge_only.direction_mask, 4);
        fs::write(root.join("fttr2/brport/state"), "3").unwrap();

        #[cfg(unix)]
        {
            let before = topology_for_ports(&all_policy, &root, &directions, 16).unwrap();
            fs::write(root.join("fttr1/mtu"), "1400").unwrap();
            let after = topology_for_ports(&all_policy, &root, &directions, 16).unwrap();
            assert_eq!(before.direction_mask, after.direction_mask);
            assert_ne!(before, after);
            fs::write(root.join("fttr1/mtu"), "1500").unwrap();
        }
        let discover = |policy: &Policy| {
            topology_for_ports(policy, &root, &directions, 16)
                .unwrap()
                .direction_mask
        };
        assert_eq!(
            discover(&Policy {
                enabled: false,
                ..all_policy.clone()
            }),
            0
        );
        assert_eq!(
            discover(&Policy {
                bridge: "../br-lan".into(),
                ..all_policy.clone()
            }),
            0
        );
        assert_eq!(discover(&Policy::default()), 0);
        fs::write(root.join("br-lan/bridge/vlan_filtering"), "1").unwrap();
        assert_eq!(discover(&all_policy), 0);
        fs::write(root.join("br-lan/bridge/vlan_filtering"), "0").unwrap();
        fs::write(root.join("fttr0/carrier"), "0").unwrap();
        assert_eq!(discover(&all_policy), 0);

        let _ = fs::remove_dir_all(&root);
    }
}
