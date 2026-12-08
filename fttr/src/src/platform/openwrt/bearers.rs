//! Lock-coordinated host L2 service bearer owner (prepare / readback / release).
use super::{command::run_sync, network};
use crate::{
    controller::service,
    model::BusinessPhase,
    platform::context::PlatformContext,
    pon_engine::{ploam::OnuState, PonEngine},
    provisioning::{management_network, storage},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

const RECEIPT_DIR: &str = "/var/run/fttr-bearers";
static BEARER_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BearerAction {
    Prepare,
    Readback,
    Release,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BearerOwnership {
    Created,
    Borrowed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BearerScope {
    DownstreamBridge,
    BridgeVlan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceSpec {
    pub id: String,
    pub vid: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BearerRequest {
    pub action: BearerAction,
    pub serial: String,
    pub onu_id: u8,
    pub generation: u64,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BearerRecord {
    pub service_id: String,
    pub vid: u16,
    pub scope: BearerScope,
    pub bridge: String,
    pub vport: String,
    pub gem_id: u16,
    pub ownership: BearerOwnership,
    #[serde(default)]
    pub bridge_self_created: bool,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BearerReply {
    pub status: String,
    pub verified: bool,
    pub pending_cleanup: bool,
    pub bearers: Vec<BearerRecord>,
    pub released: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedBearers {
    serial: String,
    generation: u64,
    records: Vec<BearerRecord>,
}

struct VerifiedOnu {
    vport: String,
    gem_id: u16,
    bridge: String,
}

trait HostOps {
    fn vlan_filtering(&self, bridge: &str) -> io::Result<bool>;
    fn bridge_vlan_present(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<bool>;
    fn add_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()>;
    fn del_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()>;
    fn network_config(&self) -> io::Result<String>;
}

struct RealHostOps;

impl HostOps for RealHostOps {
    fn vlan_filtering(&self, bridge: &str) -> io::Result<bool> {
        let raw = fs::read_to_string(format!("/sys/class/net/{bridge}/bridge/vlan_filtering"))?;
        Ok(raw.trim() == "1")
    }

    fn bridge_vlan_present(&self, dev: &str, vid: u16, _is_self: bool) -> io::Result<bool> {
        let out = run_sync(
            "bridge",
            &["vlan", "show", "dev", dev],
            Duration::from_secs(2),
        )?;
        Ok(parse_bridge_vlan_present(&out, vid))
    }

    fn add_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()> {
        let vid_str = vid.to_string();
        let mut args = vec!["vlan", "add", "dev", dev, "vid", &vid_str];
        if is_self {
            args.push("self");
        }
        run_sync("bridge", &args, Duration::from_secs(2)).map(|_| ())
    }

    fn del_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()> {
        let vid_str = vid.to_string();
        let mut args = vec!["vlan", "del", "dev", dev, "vid", &vid_str];
        if is_self {
            args.push("self");
        }
        run_sync("bridge", &args, Duration::from_secs(2)).map(|_| ())
    }

    fn network_config(&self) -> io::Result<String> {
        fs::read_to_string("/etc/config/network")
    }
}

fn parse_bridge_vlan_present(output: &str, vid: u16) -> bool {
    for line in output.lines() {
        let mut tokens = line.split_whitespace();
        let first = match tokens.next() {
            Some(t) => t,
            None => continue,
        };
        let vid_token = if first.chars().all(|c| c.is_ascii_digit()) {
            first
        } else {
            match tokens.next() {
                Some(t) if t.chars().all(|c| c.is_ascii_digit()) => t,
                _ => continue,
            }
        };
        let parsed = if let Some((start, end)) = vid_token.split_once('-') {
            match (start.parse::<u16>(), end.parse::<u16>()) {
                (Ok(s), Ok(e)) => vid >= s && vid <= e,
                _ => false,
            }
        } else {
            vid_token.parse::<u16>().ok() == Some(vid)
        };
        if parsed {
            return true;
        }
    }
    false
}

fn receipt_path(dir: &Path, serial: &str) -> PathBuf {
    let clean: String = serial
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .map(char::from)
        .collect();
    dir.join(format!("{clean}.json"))
}

fn load_persisted(dir: &Path, serial: &str) -> io::Result<Option<PersistedBearers>> {
    let path = receipt_path(dir, serial);
    match storage::read(&path) {
        Ok(bytes) => {
            let parsed: PersistedBearers = serde_json::from_slice(&bytes)
                .map_err(|_| io::Error::other("invalid persisted host bearer record"))?;
            if parsed.serial != serial {
                return Err(io::Error::other("host bearer serial mismatch"));
            }
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn save_persisted(dir: &Path, serial: &str, data: &PersistedBearers) -> io::Result<()> {
    let path = receipt_path(dir, serial);
    if data.records.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    } else {
        fs::create_dir_all(dir)?;
        let encoded = serde_json::to_vec(data).map_err(io::Error::other)?;
        storage::write_atomic(&path.to_string_lossy(), &encoded, true)
    }
}

fn other_onus_vid_state(
    dir: &Path,
    serial: &str,
    bridge: &str,
    vid: u16,
) -> io::Result<(bool, bool)> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((false, false)),
        Err(err) => return Err(err),
    };
    let own = receipt_path(dir, serial);
    let mut used = false;
    let mut self_created = false;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path == own || path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let bytes = storage::read(&path)?;
        let parsed: PersistedBearers = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::other("corrupt sibling host bearer record"))?;
        for r in parsed
            .records
            .iter()
            .filter(|r| r.bridge == bridge && r.vid == vid)
        {
            used = true;
            self_created |= r.bridge_self_created;
        }
    }
    Ok((used, self_created))
}

fn verify_onu(
    request: &BearerRequest,
    pon_engine: &Arc<Mutex<PonEngine>>,
    services: &service::States,
    platform: PlatformContext,
    downstream: Option<fttr_api::DownstreamStatus>,
) -> io::Result<VerifiedOnu> {
    {
        let engine = pon_engine.lock().unwrap();
        let mut matches = engine.active_onus.iter().filter(|onu| {
            onu.onu_id == request.onu_id
                && onu.full_sn_str() == request.serial
                && onu.state == OnuState::O5Operation
        });
        if matches.next().is_none() || matches.next().is_some() {
            return Err(io::Error::other(
                "ONU registration is not uniquely established in O5",
            ));
        }
    }
    let resource = platform.resources().onu(request.onu_id)?;
    let vport = resource
        .interface
        .ok_or_else(|| io::Error::other("ONU has no assigned host vport interface"))?
        .to_string();
    let carrier = fs::read_to_string(format!("/sys/class/net/{vport}/carrier"))
        .is_ok_and(|val| val.trim() == "1");
    {
        let states = services.lock().unwrap();
        let state = states
            .get(&request.onu_id)
            .ok_or_else(|| io::Error::other("ONU business service state unavailable"))?;
        if state.generation != request.generation {
            return Err(io::Error::other("ONU registration generation changed"));
        }
        let status = state.business_status(carrier, true);
        if status.phase != BusinessPhase::Verified {
            return Err(io::Error::other(format!(
                "ONU business GEM/vport datapath not verified (phase={})",
                status.phase
            )));
        }
    }
    let downstream =
        downstream.ok_or_else(|| io::Error::other("host downstream bridge service unavailable"))?;
    if !downstream.bridge_available || downstream.apply_error.is_some() {
        return Err(io::Error::other(downstream.apply_error.unwrap_or_else(
            || format!("host bridge {} is unavailable", downstream.bridge),
        )));
    }
    let port = downstream
        .ports
        .iter()
        .find(|p| p.interface == vport)
        .ok_or_else(|| io::Error::other(format!("host vport {vport} is missing")))?;
    if !port.selected || !port.managed || port.master.as_deref() != Some(&downstream.bridge) {
        return Err(io::Error::other(format!(
            "host vport {vport} is not actively bridged onto {}",
            downstream.bridge
        )));
    }
    Ok(VerifiedOnu {
        vport,
        gem_id: resource.gem_id,
        bridge: downstream.bridge,
    })
}

fn reconcile_with(
    request: &BearerRequest,
    onu: &VerifiedOnu,
    management_vlans: &[u16],
    receipt_dir: &Path,
    host: &dyn HostOps,
) -> io::Result<BearerReply> {
    let mut seen_ids = BTreeSet::new();
    for svc in &request.services {
        if !(1..=4094).contains(&svc.vid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid service VID {}", svc.vid),
            ));
        }
        if management_vlans.contains(&svc.vid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("service VID {} collides with management VLAN", svc.vid),
            ));
        }
        if !seen_ids.insert(&svc.id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate service ID in host bearer request",
            ));
        }
    }

    let mut persisted = load_persisted(receipt_dir, &request.serial)?.unwrap_or(PersistedBearers {
        serial: request.serial.clone(),
        generation: request.generation,
        records: Vec::new(),
    });
    persisted.generation = request.generation;

    if request.action == BearerAction::Release {
        let net_cfg = host.network_config().unwrap_or_default();
        let active: BTreeSet<(&str, u16)> = request
            .services
            .iter()
            .map(|s| (s.id.as_str(), s.vid))
            .collect();
        let mut retained = Vec::new();
        let mut released = Vec::new();
        let mut pending_cleanup = false;
        for record in persisted.records {
            if active.contains(&(record.service_id.as_str(), record.vid)) {
                retained.push(record);
                continue;
            }
            if record.ownership == BearerOwnership::Borrowed {
                released.push(record.service_id);
                continue;
            }
            let same_vport_still_needed = retained
                .iter()
                .any(|r| r.vport == record.vport && r.vid == record.vid);
            if !same_vport_still_needed {
                if let Err(_) = host.del_bridge_vlan(&record.vport, record.vid, false) {
                    pending_cleanup = true;
                    retained.push(record);
                    continue;
                }
            }
            if record.bridge_self_created {
                let (sibling_uses, _) =
                    other_onus_vid_state(receipt_dir, &request.serial, &record.bridge, record.vid)
                        .unwrap_or((true, false));
                let bridge_vid_in_use = retained
                    .iter()
                    .any(|r| r.bridge == record.bridge && r.vid == record.vid)
                    || management_vlans.contains(&record.vid)
                    || sibling_uses
                    || network::network_references_interface(
                        &net_cfg,
                        &format!("{}.{}", record.bridge, record.vid),
                    );
                if !bridge_vid_in_use {
                    if let Err(_) = host.del_bridge_vlan(&record.bridge, record.vid, true) {
                        pending_cleanup = true;
                        retained.push(record);
                        continue;
                    }
                }
            }
            released.push(record.service_id);
        }
        persisted.records = retained.clone();
        save_persisted(receipt_dir, &request.serial, &persisted)?;
        return Ok(BearerReply {
            status: "success".into(),
            verified: !pending_cleanup,
            pending_cleanup,
            bearers: retained,
            released,
        });
    }

    let vlan_aware = host.vlan_filtering(&onu.bridge)?;
    let mut current: Vec<BearerRecord> = Vec::with_capacity(request.services.len());
    for svc in &request.services {
        let prev = persisted
            .records
            .iter()
            .find(|r| r.service_id == svc.id && r.vid == svc.vid && r.bridge == onu.bridge);
        let record = if !vlan_aware {
            BearerRecord {
                service_id: svc.id.clone(),
                vid: svc.vid,
                scope: BearerScope::DownstreamBridge,
                bridge: onu.bridge.clone(),
                vport: onu.vport.clone(),
                gem_id: onu.gem_id,
                ownership: BearerOwnership::Borrowed,
                bridge_self_created: false,
                verified: true,
            }
        } else {
            let mut ownership = prev
                .map(|p| p.ownership)
                .unwrap_or(BearerOwnership::Borrowed);
            let (_, sibling_self_created) =
                other_onus_vid_state(receipt_dir, &request.serial, &onu.bridge, svc.vid)?;
            let mut bridge_self_created = prev.is_some_and(|p| p.bridge_self_created)
                || sibling_self_created
                || current
                    .iter()
                    .any(|r| r.bridge == onu.bridge && r.vid == svc.vid && r.bridge_self_created);
            let mut vport_ok = host.bridge_vlan_present(&onu.vport, svc.vid, false)?;
            let mut bridge_ok = host.bridge_vlan_present(&onu.bridge, svc.vid, true)?;
            if request.action == BearerAction::Prepare {
                if !vport_ok {
                    host.add_bridge_vlan(&onu.vport, svc.vid, false)?;
                    ownership = BearerOwnership::Created;
                    vport_ok = host.bridge_vlan_present(&onu.vport, svc.vid, false)?;
                }
                if !bridge_ok {
                    host.add_bridge_vlan(&onu.bridge, svc.vid, true)?;
                    ownership = BearerOwnership::Created;
                    bridge_self_created = true;
                    bridge_ok = host.bridge_vlan_present(&onu.bridge, svc.vid, true)?;
                }
            }
            BearerRecord {
                service_id: svc.id.clone(),
                vid: svc.vid,
                scope: BearerScope::BridgeVlan,
                bridge: onu.bridge.clone(),
                vport: onu.vport.clone(),
                gem_id: onu.gem_id,
                ownership,
                bridge_self_created,
                verified: vport_ok && bridge_ok,
            }
        };
        current.push(record);
    }

    if request.action == BearerAction::Prepare {
        // Keep previous created bearers until child TX_CONFIRM succeeds.
        for old in &persisted.records {
            if old.ownership == BearerOwnership::Created
                && !current
                    .iter()
                    .any(|c| c.service_id == old.service_id && c.vid == old.vid)
            {
                current.push(old.clone());
            }
        }
        persisted.records = current.clone();
        save_persisted(receipt_dir, &request.serial, &persisted)?;
    }

    let active_records: Vec<BearerRecord> = current
        .into_iter()
        .filter(|r| {
            request
                .services
                .iter()
                .any(|s| s.id == r.service_id && s.vid == r.vid)
        })
        .collect();
    let verified = active_records.iter().all(|r| r.verified);
    Ok(BearerReply {
        status: "success".into(),
        verified,
        pending_cleanup: false,
        bearers: active_records,
        released: Vec::new(),
    })
}

pub(crate) fn handle_ipc(
    raw_request: &str,
    platform: PlatformContext,
    pon_engine: &Arc<Mutex<PonEngine>>,
    services: &service::States,
    stream: &UnixStream,
) -> io::Result<serde_json::Value> {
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
            "host bearer control requires local root",
        ));
    }
    let request: BearerRequest = serde_json::from_str(raw_request).map_err(io::Error::other)?;
    let _guard = BEARER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if request.action == BearerAction::Prepare {
        let _ = network::setup_bridge();
    }
    let downstream = network::status();
    let onu = verify_onu(&request, pon_engine, services, platform, downstream)?;
    let management_vlans: Vec<u16> = management_network::active()
        .map(|m| {
            m.vlans
                .into_iter()
                .filter_map(|v| u16::try_from(v).ok())
                .collect()
        })
        .unwrap_or_default();
    let reply = reconcile_with(
        &request,
        &onu,
        &management_vlans,
        Path::new(RECEIPT_DIR),
        &RealHostOps,
    )?;
    serde_json::to_value(reply).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct MockHost {
        vlan_filtering: bool,
        fail_del: bool,
        vlans: StdMutex<BTreeSet<(String, u16, bool)>>,
        net_cfg: String,
    }

    impl HostOps for MockHost {
        fn vlan_filtering(&self, _: &str) -> io::Result<bool> {
            Ok(self.vlan_filtering)
        }
        fn bridge_vlan_present(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<bool> {
            Ok(self
                .vlans
                .lock()
                .unwrap()
                .contains(&(dev.into(), vid, is_self)))
        }
        fn add_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()> {
            self.vlans
                .lock()
                .unwrap()
                .insert((dev.into(), vid, is_self));
            Ok(())
        }
        fn del_bridge_vlan(&self, dev: &str, vid: u16, is_self: bool) -> io::Result<()> {
            if self.fail_del {
                return Err(io::Error::other("simulated cleanup failure"));
            }
            self.vlans
                .lock()
                .unwrap()
                .remove(&(dev.into(), vid, is_self));
            Ok(())
        }
        fn network_config(&self) -> io::Result<String> {
            Ok(self.net_cfg.clone())
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fttr-bearer-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn transparent_bridge_borrows_vport_and_rejects_management_vlan() {
        let dir = temp_dir("transparent");
        let onu = VerifiedOnu {
            vport: "fttr1".into(),
            gem_id: 256,
            bridge: "br-lan".into(),
        };
        let host = MockHost {
            vlan_filtering: false,
            fail_del: false,
            vlans: StdMutex::new(BTreeSet::new()),
            net_cfg: String::new(),
        };
        let bad = BearerRequest {
            action: BearerAction::Prepare,
            serial: "H3CT00000001".into(),
            onu_id: 0,
            generation: 1,
            services: vec![ServiceSpec {
                id: "01".repeat(16),
                vid: 46,
            }],
        };
        assert!(reconcile_with(&bad, &onu, &[46], &dir, &host).is_err());

        let good = BearerRequest {
            services: vec![ServiceSpec {
                id: "01".repeat(16),
                vid: 4093,
            }],
            ..bad
        };
        let prepared = reconcile_with(&good, &onu, &[46], &dir, &host).unwrap();
        assert!(prepared.verified);
        assert_eq!(prepared.bearers[0].ownership, BearerOwnership::Borrowed);
        assert_eq!(prepared.bearers[0].scope, BearerScope::DownstreamBridge);

        let release = BearerRequest {
            action: BearerAction::Release,
            services: vec![],
            ..good
        };
        let rel = reconcile_with(&release, &onu, &[46], &dir, &host).unwrap();
        assert!(rel.verified && !rel.pending_cleanup);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vlan_aware_bridge_creates_protects_shared_and_tracks_pending_cleanup() {
        let dir = temp_dir("vlan-aware");
        let onu1 = VerifiedOnu {
            vport: "fttr1".into(),
            gem_id: 256,
            bridge: "br-lan".into(),
        };
        let onu2 = VerifiedOnu {
            vport: "fttr2".into(),
            gem_id: 257,
            bridge: "br-lan".into(),
        };
        let mut host = MockHost {
            vlan_filtering: true,
            fail_del: false,
            vlans: StdMutex::new(BTreeSet::new()),
            net_cfg: String::new(),
        };
        let req1 = BearerRequest {
            action: BearerAction::Prepare,
            serial: "H3CT00000001".into(),
            onu_id: 0,
            generation: 1,
            services: vec![ServiceSpec {
                id: "01".repeat(16),
                vid: 123,
            }],
        };
        let req2 = BearerRequest {
            serial: "H3CT00000002".into(),
            onu_id: 1,
            ..req1.clone()
        };
        assert!(
            reconcile_with(&req1, &onu1, &[46], &dir, &host)
                .unwrap()
                .verified
        );
        assert!(
            reconcile_with(&req2, &onu2, &[46], &dir, &host)
                .unwrap()
                .verified
        );
        assert!(host.bridge_vlan_present("fttr1", 123, false).unwrap());
        assert!(host.bridge_vlan_present("br-lan", 123, true).unwrap());

        // Releasing onu1 deletes fttr1 VID 123, but preserves br-lan self VID 123 while onu2 still uses it.
        let rel1 = BearerRequest {
            action: BearerAction::Release,
            services: vec![],
            ..req1
        };
        let reply1 = reconcile_with(&rel1, &onu1, &[46], &dir, &host).unwrap();
        assert!(!reply1.pending_cleanup);
        assert!(!host.bridge_vlan_present("fttr1", 123, false).unwrap());
        assert!(host.bridge_vlan_present("br-lan", 123, true).unwrap());

        // Simulated failure retains pending_cleanup; retry succeeds and clears shared br-lan VID.
        host.fail_del = true;
        let rel2 = BearerRequest {
            action: BearerAction::Release,
            services: vec![],
            ..req2
        };
        let failed = reconcile_with(&rel2, &onu2, &[46], &dir, &host).unwrap();
        assert!(failed.pending_cleanup && !failed.verified);
        host.fail_del = false;
        let retried = reconcile_with(&rel2, &onu2, &[46], &dir, &host).unwrap();
        assert!(!retried.pending_cleanup && retried.verified);
        assert!(!host.bridge_vlan_present("br-lan", 123, true).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
