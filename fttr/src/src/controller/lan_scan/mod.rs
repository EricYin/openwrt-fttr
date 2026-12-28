//! Active ARP probe for refreshing bridge-learned downstream clients.
//!
//! This module is intentionally independent from topology snapshots, platform
//! adapters, PON state and OMCI. Callers only trigger a manual scan and receive
//! a small summary report.

mod arp;
mod sys;

use arp::{build_request, HostRange};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

const FULL_SCAN_LIMIT: u64 = 256;
const BUDGET_PER_BRIDGE: usize = 256;
const ROTATING_RESERVE: usize = 128;
const PACKET_INTERVAL: Duration = Duration::from_millis(5);
const REPLY_SETTLE: Duration = Duration::from_millis(500);
const HOT_TTL: Duration = Duration::from_secs(600);
const HOT_LIMIT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanReport {
    pub scanned_hosts: u32,
    pub bridges: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SubnetKey {
    bridge: String,
    local: Ipv4Addr,
    prefix: u8,
}

#[derive(Default)]
struct ScanState {
    running: bool,
    cursors: BTreeMap<SubnetKey, u64>,
    hot: BTreeMap<Ipv4Addr, Instant>,
}

fn state() -> &'static Mutex<ScanState> {
    static STATE: OnceLock<Mutex<ScanState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(ScanState::default()))
}

struct RunningGuard;

impl RunningGuard {
    fn acquire() -> Result<Self, String> {
        let mut state = state()
            .lock()
            .map_err(|_| "downstream scan state is poisoned".to_string())?;
        if state.running {
            return Err("a downstream scan is already running".into());
        }
        state.running = true;
        Ok(Self)
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = state().lock() {
            state.running = false;
        }
    }
}

struct SubnetPlan {
    bridge: String,
    ifindex: u32,
    source_mac: [u8; 6],
    source_ip: Ipv4Addr,
    targets: Vec<Ipv4Addr>,
}

pub(crate) fn scan() -> Result<ScanReport, String> {
    let _running = RunningGuard::acquire()?;
    let bridges = sys::lan_bridges();
    if bridges.is_empty() {
        return Err("no FTTR LAN bridge with an IPv4 address".into());
    }
    let arp = sys::arp_table();
    let leases = sys::dhcp_leases();

    let plans = {
        let mut state = state()
            .lock()
            .map_err(|_| "downstream scan state is poisoned".to_string())?;
        let ScanState { cursors, hot, .. } = &mut *state;
        let mut plans = Vec::new();
        for bridge in bridges {
            let known: BTreeSet<Ipv4Addr> = arp
                .get(&bridge.name)
                .into_iter()
                .flatten()
                .copied()
                .chain(leases.iter().copied())
                .collect();
            let exclude: BTreeSet<Ipv4Addr> = bridge.addresses.iter().map(|(ip, _)| *ip).collect();
            for (local, prefix) in &bridge.addresses {
                let Some(range) = HostRange::new(*local, *prefix) else {
                    continue;
                };
                let key = SubnetKey {
                    bridge: bridge.name.clone(),
                    local: *local,
                    prefix: *prefix,
                };
                let cursor = cursors.entry(key).or_default();
                let targets = plan_targets(&range, &known, hot, cursor, &exclude);
                if targets.is_empty() {
                    continue;
                }
                plans.push(SubnetPlan {
                    bridge: bridge.name.clone(),
                    ifindex: bridge.ifindex,
                    source_mac: bridge.mac,
                    source_ip: *local,
                    targets,
                });
            }
        }
        plans
    };

    if plans.is_empty() {
        return Ok(ScanReport {
            scanned_hosts: 0,
            bridges: Vec::new(),
        });
    }

    let sender =
        sys::RawArp::open().map_err(|error| format!("raw ARP socket unavailable: {error}"))?;
    let mut probed = BTreeSet::new();
    let mut scanned_bridges = BTreeSet::new();
    for plan in &plans {
        scanned_bridges.insert(plan.bridge.clone());
        for target in &plan.targets {
            let frame = build_request(plan.source_mac, plan.source_ip, *target);
            sender
                .send(plan.ifindex, &frame)
                .map_err(|error| format!("ARP probe failed on {}: {error}", plan.bridge))?;
            probed.insert(*target);
            thread::sleep(PACKET_INTERVAL);
        }
    }

    thread::sleep(REPLY_SETTLE);
    let replies: BTreeSet<Ipv4Addr> = sys::arp_table().into_values().flatten().collect();
    if let Ok(mut state) = state().lock() {
        let now = Instant::now();
        for ip in probed.intersection(&replies) {
            state.hot.insert(*ip, now);
        }
        state.hot.retain(|_, seen| seen.elapsed() < HOT_TTL);
        if state.hot.len() > HOT_LIMIT {
            let mut ordered: Vec<_> = state.hot.iter().map(|(ip, seen)| (*ip, *seen)).collect();
            ordered.sort_by_key(|(_, seen)| *seen);
            let excess = state.hot.len() - HOT_LIMIT;
            for (ip, _) in ordered.into_iter().take(excess) {
                state.hot.remove(&ip);
            }
        }
    }

    Ok(ScanReport {
        scanned_hosts: probed.len().try_into().unwrap_or(u32::MAX),
        bridges: scanned_bridges.into_iter().collect(),
    })
}

fn plan_targets(
    range: &HostRange,
    known: &BTreeSet<Ipv4Addr>,
    hot: &BTreeMap<Ipv4Addr, Instant>,
    cursor: &mut u64,
    exclude: &BTreeSet<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    if range.len() <= FULL_SCAN_LIMIT {
        return (0..range.len())
            .filter_map(|index| range.nth(index))
            .filter(|ip| !exclude.contains(ip))
            .collect();
    }
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    let known_cap = BUDGET_PER_BRIDGE.saturating_sub(ROTATING_RESERVE);
    for ip in known.iter().copied().chain(hot.keys().copied()) {
        if targets.len() >= known_cap {
            break;
        }
        if range.position(ip).is_none() || exclude.contains(&ip) || !seen.insert(ip) {
            continue;
        }
        targets.push(ip);
    }
    let len = range.len();
    let mut index = *cursor % len;
    let mut attempts = 0u64;
    while targets.len() < BUDGET_PER_BRIDGE && attempts < len {
        let Some(ip) = range.nth(index) else {
            break;
        };
        index = (index + 1) % len;
        attempts += 1;
        if exclude.contains(&ip) || !seen.insert(ip) {
            continue;
        }
        targets.push(ip);
    }
    *cursor = index;
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_subnet_is_fully_scanned_and_excludes_local_addresses() {
        let range = HostRange::new("192.168.22.1".parse().unwrap(), 24).unwrap();
        let exclude = BTreeSet::from(["192.168.22.1".parse().unwrap()]);
        let mut cursor = 0;
        let targets = plan_targets(
            &range,
            &BTreeSet::new(),
            &BTreeMap::new(),
            &mut cursor,
            &exclude,
        );
        assert_eq!(targets.len(), 253);
        assert!(!targets.contains(&"192.168.22.1".parse().unwrap()));
    }

    #[test]
    fn large_subnet_prioritizes_known_targets_and_rotates_unknown_budget() {
        let range = HostRange::new("10.0.0.1".parse().unwrap(), 16).unwrap();
        let known = BTreeSet::from(["10.0.5.10".parse().unwrap()]);
        let hot = BTreeMap::from([("10.0.7.20".parse::<Ipv4Addr>().unwrap(), Instant::now())]);
        let exclude = BTreeSet::from(["10.0.0.1".parse().unwrap()]);
        let mut cursor = 0;
        let first = plan_targets(&range, &known, &hot, &mut cursor, &exclude);
        assert_eq!(first.len(), BUDGET_PER_BRIDGE);
        assert!(first.contains(&"10.0.5.10".parse().unwrap()));
        assert!(first.contains(&"10.0.7.20".parse().unwrap()));
        assert!(cursor > 0);
        let second = plan_targets(&range, &known, &hot, &mut cursor, &exclude);
        assert_eq!(second.len(), BUDGET_PER_BRIDGE);
        assert_ne!(first, second);
        assert!(first.iter().copied().collect::<BTreeSet<_>>() != second.iter().copied().collect());
    }
}
