//! Compile the complete template and inventory into a deterministic V0 plan.
use super::*;
use crate::{domain::WifiSecurity, provisioning::model::*};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Package {
    Network = 1,
    Wireless = 2,
    Topology = 5,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Source {
    Named,
    Anonymous,
    Observation = 3,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Check {
    Config = 1,
    Vlan,
    Bridge,
    Wlan,
    Management,
    Absent,
    Port,
    WlanSet,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Stage {
    Network = 1,
    Final,
}

#[derive(Clone, Copy)]
enum Kind {
    Device,
    Interface,
    AccessPoint,
}

impl Kind {
    fn locator(self) -> (Package, &'static str) {
        match self {
            Self::Device => (Package::Network, "device"),
            Self::Interface => (Package::Network, "interface"),
            Self::AccessPoint => (Package::Wireless, "wifi-iface"),
        }
    }
}

enum Field<'a> {
    Text(&'a str),
    OwnedText(String),
    Reference(Id),
    References(Vec<Id>),
    Clear,
    Secret(&'a str),
    Number(u16),
    Boolean(bool),
}

impl Field<'_> {
    fn kind(&self) -> u8 {
        match self {
            Self::Text(_) | Self::OwnedText(_) => 0,
            Self::Reference(_) => 3,
            Self::References(_) => 4,
            Self::Clear => 5,
            Self::Secret(_) => 6,
            Self::Number(_) => 9,
            Self::Boolean(_) => 10,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            Self::OwnedText(s) => Some(s),
            _ => None,
        }
    }

    fn write(&self, out: &mut Encoder<impl Write>) -> io::Result<()> {
        match self {
            Self::Text(s) | Self::Secret(s) => out.text(s),
            Self::OwnedText(s) => out.text(s),
            Self::Reference(id) => out.id(id),
            Self::References(ids) => {
                out.array(ids.len())?;
                ids.iter().try_for_each(|id| out.id(id))
            }
            Self::Clear => out.0.write_all(&[0xf6]),
            Self::Number(n) => out.integer(usize::from(*n)),
            Self::Boolean(b) => out.0.write_all(&[0xf4 + u8::from(*b)]),
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Create,
    Ensure,
    Remove,
}

#[derive(Serialize)]
pub(crate) struct ObjectDecision {
    package: u8,
    kind: String,
    pub(crate) name: Option<String>,
    decision: Decision,
}

struct Entry<'a> {
    view: ObjectDecision,
    source: Source,
    fields: BTreeMap<&'static str, Field<'a>>,
}

struct Plan<'a> {
    entries: BTreeMap<Id, Entry<'a>>,
    checks: BTreeSet<(u8, Id, u8)>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChecklistDisposition {
    Create,
    Ensure,
    Remove,
    KeepUnmanaged,
    OutOfScope,
}

#[derive(Serialize)]
pub(crate) struct ChecklistItem {
    pub package: u8,
    pub kind: String,
    pub selector: Option<String>,
    pub disposition: ChecklistDisposition,
    pub management_dependency: bool,
    pub referenced_by: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct Preflight {
    pub objects: Vec<ObjectDecision>,
    pub checklist: Vec<ChecklistItem>,
    encoded_bytes: usize,
    checks: usize,
    peak_objects: usize,
}

pub(crate) struct CompiledPlan {
    pub preflight: Preflight,
    pub bytes: SecretBytes,
    pub digest: [u8; 32],
    pub required_checks: BTreeSet<(u8, Id, u8)>,
    pub ensured_wlans: BTreeSet<Id>,
    pub removed_ids: BTreeSet<Id>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageOutcome {
    Ready,
    Pending,
}

const OBJECT_PROTECTED: u8 = 1;
const UNRESOLVED_REFERENCES: u8 = 4;
const AMBIGUOUS_OWNED_NETWORK: u8 = 8;
const CREATE: u8 = 1;
const UPDATE: u8 = 2;
const DELETE: u8 = 4;
const WRITE_READY: u16 = 1;
const OWNED_PREFIX: &str = "fttr_";

fn find_field<'a>(object: &'a Object, name: &str) -> Option<&'a FieldValue> {
    object
        .fields
        .iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn text_field<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    match find_field(object, name)? {
        FieldValue::Text(s) => Some(s),
        _ => None,
    }
}

fn has_flag(object: &Object, name: &str) -> bool {
    matches!(find_field(object, name), Some(FieldValue::Boolean(true)))
}

fn owns(object: &Object) -> bool {
    (object.package == Package::Wireless as u8 && object.kind == "wifi-iface")
        || (object.package == Package::Network as u8
            && object
                .selector
                .as_deref()
                .is_some_and(|name| name.starts_with(OWNED_PREFIX)))
}

fn named(id: BusinessId, role: u8, vid: Option<u16>) -> String {
    const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut hash = Sha256::new();
    hash.update(b"fttr-v0-name\0");
    hash.update(id.0);
    if let Some(vid) = vid {
        hash.update(vid.to_be_bytes());
    }
    let mut prefix = [0; 8];
    prefix[3..].copy_from_slice(&hash.finalize()[..5]);
    let bits = u64::from_be_bytes(prefix);
    let token: String = (0..8)
        .rev()
        .map(|i| char::from(BASE32[((bits >> (i * 5)) & 31) as usize]))
        .collect();
    format!("fttr_{}_{token}", char::from(role))
}

struct Planner<'a> {
    inventory: &'a Inventory,
    plan: Plan<'a>,
}

impl<'a> Planner<'a> {
    fn capability(&self, package: u8, kind: &str) -> io::Result<&'a Capability> {
        self.inventory
            .capabilities
            .iter()
            .find(|c| c.package == package && c.kind == kind)
            .ok_or_else(|| {
                io::Error::other(format!(
                    "missing V0 capability for package {package} / {kind}"
                ))
            })
    }

    fn checks(&mut self, cap: &Capability, id: Id, checks: &[(Stage, Check)]) -> io::Result<()> {
        for &(stage, check) in checks {
            if cap.check_mask & (1 << check as u8) == 0 {
                return Err(io::Error::other(format!(
                    "{} lacks required check {}",
                    cap.kind, check as u8
                )));
            }
            self.plan.checks.insert((stage as u8, id, check as u8));
        }
        Ok(())
    }

    fn ensure(
        &mut self,
        kind: Kind,
        name: String,
        fields: BTreeMap<&'static str, Field<'a>>,
        checks: &[(Stage, Check)],
    ) -> io::Result<Id> {
        let (package, section_type) = kind.locator();
        let package = package as u8;
        if self
            .plan
            .entries
            .values()
            .any(|e| e.view.package == package && e.view.name.as_ref() == Some(&name))
        {
            return Err(invalid("V0 generated section name collision"));
        }
        let existing = self.inventory.objects.iter().find(|o| {
            o.package == package
                && o.source == Source::Named as u8
                && o.selector.as_ref() == Some(&name)
        });
        if existing.is_some_and(|o| {
            o.kind != section_type || o.flags & (OBJECT_PROTECTED | UNRESOLVED_REFERENCES) != 0
        }) {
            return Err(invalid(
                "V0 generated name conflicts with a protected or incompatible section",
            ));
        }
        if let Some(old) = existing {
            for field in ["type", "proto"] {
                if fields
                    .get(field)
                    .and_then(Field::text)
                    .is_some_and(|expected| text_field(old, field) != Some(expected))
                {
                    return Err(invalid("V0 does not change an existing network role"));
                }
            }
        }
        let cap = self.capability(package, section_type)?;
        if cap.actions & if existing.is_some() { UPDATE } else { CREATE } == 0 {
            return Err(io::Error::other(format!(
                "{section_type} lacks the required create/update capability"
            )));
        }
        for (option, value) in &fields {
            let supported = cap.fields.iter().any(|f| {
                f.name == *option
                    && f.kind_mask & (1 << value.kind()) != 0
                    && f.allowed_text.as_ref().is_none_or(|choices| {
                        value
                            .text()
                            .is_some_and(|text| choices.iter().any(|s| s == text))
                    })
            });
            if !supported {
                return Err(io::Error::other(format!(
                    "unsupported V0 option {section_type}.{option}"
                )));
            }
        }
        let id = locator_id(package, section_type, Source::Named as u8, &name);
        if id == ZERO || self.plan.entries.contains_key(&id) {
            return Err(invalid("V0 object identifier collision"));
        }
        self.checks(cap, id, checks)?;
        self.plan.entries.insert(
            id,
            Entry {
                view: ObjectDecision {
                    package,
                    kind: section_type.into(),
                    name: Some(name),
                    decision: if existing.is_some() {
                        Decision::Ensure
                    } else {
                        Decision::Create
                    },
                },
                source: Source::Named,
                fields,
            },
        );
        Ok(id)
    }

    fn topology(&self, role: &str, kind: &str) -> io::Result<&'a Object> {
        self.inventory
            .objects
            .iter()
            .find(|o| {
                o.package == Package::Topology as u8
                    && o.kind == kind
                    && o.selector.as_deref() == Some(role)
            })
            .ok_or_else(|| io::Error::other(format!("missing V0 topology role {role}")))
    }

    fn vlan(&mut self, business: BusinessId, role: u8, parent: Id, vid: u16) -> io::Result<Id> {
        use Field::*;
        let name = named(business, role, Some(vid));
        if self.inventory.objects.iter().any(|o| {
            o.package == Package::Network as u8 && o.kind == "device"
                && o.selector.as_deref() != Some(name.as_str()) && text_field(o, "type") == Some("8021q")
                && (matches!(find_field(o, "vid"), Some(FieldValue::Number(v)) if *v == vid) || text_field(o, "vid").and_then(|v| v.parse().ok()) == Some(vid))
                && (!matches!(find_field(o, "ifname"), Some(FieldValue::Reference(id)) if *id != parent))
        }) {
            return Err(invalid("V0 VLAN has a conflicting existing lower device / VID"));
        }
        self.ensure(
            Kind::Device,
            name.clone(),
            BTreeMap::from([
                ("type", Text("8021q")),
                ("name", OwnedText(name)),
                ("ifname", Reference(parent)),
                ("vid", Number(vid)),
            ]),
            &both(Check::Vlan),
        )
    }

    fn l2(
        &mut self,
        target: &'a OpenwrtTarget,
        uplink: Id,
    ) -> io::Result<BTreeMap<BusinessId, Id>> {
        use Field::*;
        let mut bindings = BTreeMap::new();
        let mut usage = BTreeMap::<LanPort, (bool, bool)>::new();
        for network in &target.networks {
            for &(port, policy) in &network.ports {
                let (tagged, untagged) = usage.entry(port).or_default();
                match policy {
                    LanPolicy::Tagged => *tagged = true,
                    LanPolicy::UntaggedPvid => *untagged = true,
                }
            }
        }
        for network in &target.networks {
            let vid = network.vid.get();
            let mut members = vec![self.vlan(network.id, b'u', uplink, vid)?];
            for &(port, policy) in &network.ports {
                let (role, code) = match port {
                    LanPort::Lan1 => ("lan1", b'1'),
                    LanPort::Lan2 => ("lan2", b'2'),
                    LanPort::Lan3 => ("lan3", b'3'),
                    LanPort::Lan4 => ("lan4", b'4'),
                };
                let endpoint = self.topology(role, "port")?;
                let mode = match policy {
                    LanPolicy::Tagged => "tagged",
                    LanPolicy::UntaggedPvid => "untagged",
                };
                if !has_flag(endpoint, "available")
                    || !has_flag(endpoint, mode)
                    || (usage[&port] == (true, true) && !has_flag(endpoint, "mixed"))
                    || endpoint.flags & UNRESOLVED_REFERENCES != 0
                {
                    return Err(io::Error::other(format!(
                        "V0 port {role} does not support requested membership"
                    )));
                }
                let id = match policy {
                    LanPolicy::Tagged => self.vlan(network.id, code, endpoint.id, vid)?,
                    LanPolicy::UntaggedPvid => endpoint.id,
                };
                let cap = self.capability(Package::Topology as u8, "port")?;
                self.checks(cap, endpoint.id, &[(Stage::Final, Check::Port)])?;
                members.push(id);
            }
            let bridge_name = named(network.id, b'b', None);
            let bridge = self.ensure(
                Kind::Device,
                bridge_name.clone(),
                BTreeMap::from([
                    ("name", OwnedText(bridge_name)),
                    ("type", Text("bridge")),
                    ("ports", References(members)),
                ]),
                &both(Check::Bridge),
            )?;
            let id = self.ensure(
                Kind::Interface,
                named(network.id, b'i', None),
                BTreeMap::from([("device", Reference(bridge)), ("proto", Text("none"))]),
                &both(Check::Bridge),
            )?;
            for &wlan in &network.wlans {
                if bindings.insert(wlan, id).is_some() {
                    return Err(invalid("V0 WLAN has multiple L2 bindings"));
                }
            }
        }
        Ok(bindings)
    }

    fn wlan(&mut self, wlan: &'a OpenwrtWlan, network: Option<Id>) -> io::Result<()> {
        use Field::*;
        let band = match wlan.band {
            RadioBand::Ghz2 => "2g",
            RadioBand::Ghz5 => "5g",
        };
        let mut radios = self.inventory.objects.iter().filter(|o| {
            o.package == Package::Wireless as u8
                && o.kind == "wifi-device"
                && text_field(o, "band") == Some(band)
        });
        let radio = radios
            .next()
            .filter(|o| radios.next().is_none() && has_flag(o, "available"))
            .ok_or_else(|| {
                io::Error::other(format!("V0 radio {band} is unavailable or ambiguous"))
            })?;
        let default_network = locator_id(
            Package::Network as u8,
            "interface",
            Source::Named as u8,
            "lan",
        );
        if network.is_none()
            && !self
                .inventory
                .objects
                .iter()
                .any(|o| o.id == default_network)
        {
            return Err(invalid("V0 default LAN interface is unavailable"));
        }
        let mut fields = BTreeMap::from([
            ("mode", Text("ap")),
            ("device", Reference(radio.id)),
            ("ssid", Text(wlan.ssid.as_str())),
            ("disabled", Boolean(!wlan.enabled)),
            ("hidden", Boolean(!wlan.broadcast)),
            ("network", Reference(network.unwrap_or(default_network))),
        ]);
        if wlan.ssid.is_empty() || wlan.ssid.len() > 32 || wlan.ssid.chars().any(char::is_control) {
            return Err(invalid("invalid V0 SSID"));
        }
        let name = named(wlan.id, b'w', None);
        let mode = match &wlan.security {
            WlanSecurity::Keep => {
                if !self.inventory.objects.iter().any(|o| {
                    o.id == locator_id(
                        Package::Wireless as u8,
                        "wifi-iface",
                        Source::Named as u8,
                        &name,
                    ) && text_field(o, "mode") == Some("ap")
                }) {
                    return Err(invalid("new WLAN requires an explicit security policy"));
                }
                None
            }
            WlanSecurity::Open => {
                fields.insert("key", Clear);
                Some("none")
            }
            WlanSecurity::Keyed { mode, key } => {
                if !(8..=63).contains(&key.len())
                    || !key.bytes().all(|b| (0x20..=0x7e).contains(&b))
                {
                    return Err(invalid("invalid V0 WLAN key format"));
                }
                fields.insert("key", Secret(key));
                Some(match mode {
                    WifiSecurity::Wpa2Psk => "psk2",
                    WifiSecurity::Wpa3Sae => "sae",
                    WifiSecurity::Wpa2PskWpa3Sae => "sae-mixed",
                    WifiSecurity::WpaPskWpa2Psk => "psk-mixed",
                    WifiSecurity::None => return Err(invalid("open WLAN cannot specify a key")),
                })
            }
        };
        if let Some(mode) = mode {
            if !matches!(find_field(radio, "encryption"), Some(FieldValue::List(modes)) if modes.iter().any(|s| s == mode))
            {
                return Err(invalid(
                    "V0 security mode is not supported by the selected radio",
                ));
            }
            fields.insert("encryption", Text(mode));
        }
        self.ensure(
            Kind::AccessPoint,
            name,
            fields,
            &[(Stage::Final, Check::Config), (Stage::Final, Check::Wlan)],
        )?;
        Ok(())
    }

    fn removals(&mut self) -> io::Result<()> {
        for object in &self.inventory.objects {
            if object.flags & AMBIGUOUS_OWNED_NETWORK != 0 {
                return Err(invalid("ambiguous owned V0 network section"));
            }
            if !owns(object) || self.plan.entries.contains_key(&object.id) {
                continue;
            }
            if object.flags & (OBJECT_PROTECTED | UNRESOLVED_REFERENCES) != 0 {
                return Err(invalid(
                    "V0 removal has protected or unresolved dependencies",
                ));
            }
            let source = match object.source {
                0 => Source::Named,
                1 => Source::Anonymous,
                3 if object.package == Package::Wireless as u8 => Source::Observation,
                _ => return Err(invalid("no safe V0 removal locator")),
            };
            let cap = self.capability(object.package, &object.kind)?;
            if cap.actions & DELETE == 0 {
                return Err(invalid("unsupported V0 removal type"));
            }
            self.checks(cap, object.id, &[(Stage::Final, Check::Absent)])?;
            self.plan.entries.insert(
                object.id,
                Entry {
                    view: ObjectDecision {
                        package: object.package,
                        kind: object.kind.clone(),
                        name: object.selector.clone(),
                        decision: Decision::Remove,
                    },
                    source,
                    fields: BTreeMap::new(),
                },
            );
        }
        let removed: BTreeSet<_> = self
            .plan
            .entries
            .iter()
            .filter(|(_, e)| matches!(e.view.decision, Decision::Remove))
            .map(|(&id, _)| id)
            .collect();
        for object in &self.inventory.objects {
            if removed.contains(&object.id) {
                continue;
            }
            let proposed = self.plan.entries.get(&object.id);
            if object.flags & UNRESOLVED_REFERENCES != 0 && !removed.is_empty() {
                return Err(invalid(
                    "V0 removal cannot exclude a retained unresolved reference",
                ));
            }
            for (key, value) in &object.fields {
                if proposed.is_some_and(|e| e.fields.contains_key(key.as_str())) {
                    continue;
                }
                let blocked = match value {
                    FieldValue::Reference(id) => removed.contains(id),
                    FieldValue::References(ids) if object.kind != "wlan-set" => {
                        ids.iter().any(|id| removed.contains(id))
                    }
                    FieldValue::Ports(ids) => ids.iter().any(|(id, _)| removed.contains(id)),
                    _ => false,
                };
                if blocked {
                    return Err(invalid(
                        "V0 cannot remove a section referenced by a retained object",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn both(runtime: Check) -> [(Stage, Check); 4] {
    [
        (Stage::Network, Check::Config),
        (Stage::Network, runtime),
        (Stage::Final, Check::Config),
        (Stage::Final, runtime),
    ]
}

fn build<'a>(inventory: &'a Inventory, target: &'a OpenwrtTarget) -> io::Result<Plan<'a>> {
    if inventory.packages.contains(&PackageState::Unreadable) {
        return Err(invalid("V0 inventory is incomplete"));
    }
    let mut planner = Planner {
        inventory,
        plan: Plan {
            entries: BTreeMap::new(),
            checks: BTreeSet::new(),
        },
    };
    let uplink = planner.topology("uplink", "port")?;
    if !has_flag(uplink, "available")
        || uplink.flags & UNRESOLVED_REFERENCES != 0
        || (!target.networks.is_empty() && !has_flag(uplink, "tagged"))
    {
        return Err(invalid(
            "V0 uplink is unavailable or cannot preserve management",
        ));
    }
    let cap = planner.capability(Package::Topology as u8, "port")?;
    planner.checks(
        cap,
        uplink.id,
        &[
            (Stage::Network, Check::Management),
            (Stage::Final, Check::Management),
        ],
    )?;
    let bindings = planner.l2(target, uplink.id)?;
    for wlan in &target.wlans {
        planner.wlan(wlan, bindings.get(&wlan.id).copied())?;
    }
    let set = planner.topology("wlan", "wlan-set")?;
    let mut actual: Vec<_> = inventory
        .objects
        .iter()
        .filter(|object| object.package == Package::Wireless as u8 && object.kind == "wifi-iface")
        .map(|object| object.id)
        .collect();
    actual.sort_unstable();
    if !matches!(find_field(set, "members"), Some(FieldValue::References(members)) if *members == actual)
    {
        return Err(invalid(
            "V0 inventory does not account for all WLAN sections",
        ));
    }
    let cap = planner.capability(Package::Topology as u8, "wlan-set")?;
    planner.checks(cap, set.id, &[(Stage::Final, Check::WlanSet)])?;
    planner.removals()?;
    Ok(planner.plan)
}

fn object_label(object: &Object) -> String {
    let name = object.selector.as_deref().unwrap_or("<anonymous>");
    format!("{}.{}:{name}", object.package, object.kind)
}

pub(crate) fn inventory_checklist(inventory: &Inventory) -> Vec<ChecklistItem> {
    build_checklist(inventory, None)
}

fn build_checklist(inventory: &Inventory, plan: Option<&Plan<'_>>) -> Vec<ChecklistItem> {
    let mut referrers = BTreeMap::<Id, Vec<String>>::new();
    for holder in &inventory.objects {
        if holder.package == Package::Topology as u8 && holder.kind == "wlan-set" {
            continue;
        }
        let label = object_label(holder);
        for (_, value) in &holder.fields {
            match value {
                FieldValue::Reference(id) => {
                    referrers.entry(*id).or_default().push(label.clone());
                }
                FieldValue::References(ids) => {
                    for id in ids {
                        referrers.entry(*id).or_default().push(label.clone());
                    }
                }
                FieldValue::Ports(ports) => {
                    for (id, _) in ports {
                        referrers.entry(*id).or_default().push(label.clone());
                    }
                }
                _ => {}
            }
        }
    }
    inventory
        .objects
        .iter()
        .filter(|o| o.package != Package::Topology as u8)
        .map(|o| {
            let disposition = match plan.and_then(|p| p.entries.get(&o.id)) {
                Some(entry) => match entry.view.decision {
                    Decision::Create => ChecklistDisposition::Create,
                    Decision::Ensure => ChecklistDisposition::Ensure,
                    Decision::Remove => ChecklistDisposition::Remove,
                },
                None if o.package == 3 || o.package == 4 => ChecklistDisposition::OutOfScope,
                None => ChecklistDisposition::KeepUnmanaged,
            };
            ChecklistItem {
                package: o.package,
                kind: o.kind.clone(),
                selector: o.selector.clone(),
                disposition,
                management_dependency: o.flags & OBJECT_PROTECTED != 0,
                referenced_by: referrers.get(&o.id).cloned().unwrap_or_default(),
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn preflight(
    caps: &Capabilities,
    inventory: &Inventory,
    target: &OpenwrtTarget,
) -> io::Result<Preflight> {
    compile_plan(caps, inventory, target).map(|compiled| compiled.preflight)
}

pub(crate) fn compile_plan(
    caps: &Capabilities,
    inventory: &Inventory,
    target: &OpenwrtTarget,
) -> io::Result<CompiledPlan> {
    if caps.flags & WRITE_READY == 0 {
        return Err(io::Error::other(
            "ONU does not advertise V0 write and runtime capabilities",
        ));
    }
    let plan = build(inventory, target)?;
    let mut encoded = SecretBytes(Vec::new());
    plan.encode(&mut encoded.0)?;
    let encoded_len = encoded.0.len();
    let base = inventory.objects.len();
    let network_creates = plan
        .entries
        .values()
        .filter(|e| {
            e.view.package == Package::Network as u8 && matches!(e.view.decision, Decision::Create)
        })
        .count();
    let wlan_creates = plan
        .entries
        .values()
        .filter(|e| {
            e.view.package == Package::Wireless as u8 && matches!(e.view.decision, Decision::Create)
        })
        .count();
    let wlan_removes = plan
        .entries
        .values()
        .filter(|e| {
            e.view.package == Package::Wireless as u8 && matches!(e.view.decision, Decision::Remove)
        })
        .count();
    let after_network = base + network_creates;
    let after_wlan = after_network - wlan_removes + wlan_creates;
    let peak = after_network.max(after_wlan);
    for (label, used, limit) in [
        ("plan bytes", encoded_len, caps.max_plan as usize),
        (
            "plan entries",
            plan.entries.len(),
            caps.max_objects as usize,
        ),
        ("candidate objects", peak, caps.max_objects as usize),
        ("checks", plan.checks.len(), caps.max_checks as usize),
    ] {
        if used > limit {
            return Err(io::Error::other(format!(
                "V0 {label}: {used} exceeds {limit}"
            )));
        }
    }
    let digest: [u8; 32] = Sha256::digest(&encoded.0).into();
    let checklist = build_checklist(inventory, Some(&plan));
    let mut ensured_wlans = BTreeSet::new();
    let mut removed_ids = BTreeSet::new();
    for (&id, entry) in &plan.entries {
        match entry.view.decision {
            Decision::Remove => {
                removed_ids.insert(id);
            }
            Decision::Create | Decision::Ensure => {
                if entry.view.package == Package::Wireless as u8 && entry.view.kind == "wifi-iface"
                {
                    ensured_wlans.insert(id);
                }
            }
        }
    }
    let required_checks = plan.checks;
    let objects = plan.entries.into_values().map(|entry| entry.view).collect();
    Ok(CompiledPlan {
        preflight: Preflight {
            objects,
            checklist,
            encoded_bytes: encoded_len,
            checks: required_checks.len(),
            peak_objects: peak,
        },
        bytes: encoded,
        digest,
        required_checks,
        ensured_wlans,
        removed_ids,
    })
}

pub(crate) fn verify_stage_evidence(
    stage: u8,
    compiled: &CompiledPlan,
    evidence: &Inventory,
) -> io::Result<StageOutcome> {
    if evidence.packages.contains(&PackageState::Unreadable) {
        return Err(invalid("V0 stage evidence reports unreadable package"));
    }
    let mut expected = BTreeSet::new();
    for &(check_stage, id, check) in &compiled.required_checks {
        if check_stage == stage {
            expected.insert((id, check));
        }
    }
    expected.insert((
        locator_id(Package::Topology as u8, "port", 2, "uplink"),
        Check::Management as u8,
    ));
    if stage == Stage::Final as u8 {
        expected.insert((
            locator_id(Package::Topology as u8, "wlan-set", 2, "wlan"),
            Check::WlanSet as u8,
        ));
        for &id in &compiled.removed_ids {
            expected.insert((id, Check::Absent as u8));
        }
    }
    for (id, check) in expected {
        let Some(&(_, _, outcome)) = evidence
            .observations
            .iter()
            .find(|&&(obs_id, obs_check, _)| obs_id == id && obs_check == check)
        else {
            return Err(io::Error::other(format!(
                "missing V0 stage {stage} observation for check {check}"
            )));
        };
        match outcome {
            0 => {}
            2 => return Ok(StageOutcome::Pending),
            other => {
                return Err(io::Error::other(format!(
                    "V0 stage {stage} check {check} failed (outcome={other})"
                )));
            }
        }
    }
    if stage == Stage::Final as u8 {
        let wlan_set_id = locator_id(Package::Topology as u8, "wlan-set", 2, "wlan");
        let Some(wlan_set) = evidence.objects.iter().find(|o| o.id == wlan_set_id) else {
            return Err(invalid("V0 final evidence missing wlan-set"));
        };
        let actual_members: BTreeSet<Id> = match find_field(wlan_set, "members") {
            Some(FieldValue::References(ids)) => ids.iter().copied().collect(),
            _ => return Err(invalid("V0 final evidence invalid wlan-set members")),
        };
        if actual_members != compiled.ensured_wlans {
            return Err(invalid("V0 final wlan-set does not match target WLANs"));
        }
        if evidence
            .objects
            .iter()
            .any(|o| compiled.removed_ids.contains(&o.id))
        {
            return Err(invalid("V0 final evidence still contains removed object"));
        }
    }
    Ok(StageOutcome::Ready)
}

pub(crate) fn verify_full_readback(actual: &Inventory, target: &OpenwrtTarget) -> io::Result<()> {
    if actual.packages.contains(&PackageState::Unreadable) {
        return Err(invalid("V0 readback inventory is incomplete"));
    }
    let mut expected_networks = BTreeSet::new();
    let mut expected_bridge_names = BTreeMap::new();
    let mut expected_iface_names = BTreeMap::new();
    let mut expected_vlans = BTreeMap::new();
    for net in &target.networks {
        let vid = net.vid.get();
        let uplink_name = named(net.id, b'u', Some(vid));
        let uplink_id = locator_id(Package::Network as u8, "device", 0, &uplink_name);
        expected_networks.insert(uplink_id);
        expected_vlans.insert(uplink_id, (uplink_name, vid));
        for &(port, policy) in &net.ports {
            if matches!(policy, LanPolicy::Tagged) {
                let code = match port {
                    LanPort::Lan1 => b'1',
                    LanPort::Lan2 => b'2',
                    LanPort::Lan3 => b'3',
                    LanPort::Lan4 => b'4',
                };
                let lan_vlan = named(net.id, code, Some(vid));
                let lan_vlan_id = locator_id(Package::Network as u8, "device", 0, &lan_vlan);
                expected_networks.insert(lan_vlan_id);
                expected_vlans.insert(lan_vlan_id, (lan_vlan, vid));
            }
        }
        let bridge_name = named(net.id, b'b', None);
        let bridge_id = locator_id(Package::Network as u8, "device", 0, &bridge_name);
        expected_networks.insert(bridge_id);
        expected_bridge_names.insert(bridge_id, bridge_name);
        let iface_name = named(net.id, b'i', None);
        let iface_id = locator_id(Package::Network as u8, "interface", 0, &iface_name);
        expected_networks.insert(iface_id);
        expected_iface_names.insert(iface_id, (iface_name, bridge_id));
    }
    let actual_owned_networks: BTreeSet<Id> = actual
        .objects
        .iter()
        .filter(|o| {
            o.package == Package::Network as u8
                && o.selector
                    .as_deref()
                    .is_some_and(|s| s.starts_with(OWNED_PREFIX))
        })
        .map(|o| o.id)
        .collect();
    if actual_owned_networks != expected_networks
        || actual
            .objects
            .iter()
            .any(|o| o.flags & AMBIGUOUS_OWNED_NETWORK != 0)
    {
        return Err(invalid(
            "V0 readback owned network set does not match template target",
        ));
    }
    for (id, (name, vid)) in &expected_vlans {
        let obj = actual
            .objects
            .iter()
            .find(|o| o.id == *id)
            .ok_or_else(|| invalid("V0 readback missing VLAN device"))?;
        if text_field(obj, "type") != Some("8021q")
            || text_field(obj, "name") != Some(name.as_str())
            || find_field(obj, "vid").and_then(|v| match v {
                FieldValue::Number(n) => Some(*n),
                FieldValue::Text(t) => t.parse().ok(),
                _ => None,
            }) != Some(*vid)
        {
            return Err(invalid("V0 readback VLAN fields mismatch"));
        }
    }
    for (id, name) in &expected_bridge_names {
        let obj = actual
            .objects
            .iter()
            .find(|o| o.id == *id)
            .ok_or_else(|| invalid("V0 readback missing bridge device"))?;
        if text_field(obj, "type") != Some("bridge")
            || text_field(obj, "name") != Some(name.as_str())
        {
            return Err(invalid("V0 readback bridge fields mismatch"));
        }
    }
    for (id, (_, bridge_id)) in &expected_iface_names {
        let obj = actual
            .objects
            .iter()
            .find(|o| o.id == *id)
            .ok_or_else(|| invalid("V0 readback missing logical interface"))?;
        if text_field(obj, "proto") != Some("none")
            || !matches!(find_field(obj, "device"), Some(FieldValue::Reference(d)) if d == bridge_id)
        {
            return Err(invalid("V0 readback interface fields mismatch"));
        }
    }

    let mut expected_wlans = BTreeSet::new();
    for wlan in &target.wlans {
        let name = named(wlan.id, b'w', None);
        let id = locator_id(Package::Wireless as u8, "wifi-iface", 0, &name);
        expected_wlans.insert(id);
        let obj = actual
            .objects
            .iter()
            .find(|o| o.id == id)
            .ok_or_else(|| invalid("V0 readback missing target WLAN"))?;
        if text_field(obj, "mode") != Some("ap")
            || text_field(obj, "ssid") != Some(wlan.ssid.as_str())
            || has_flag(obj, "disabled") != !wlan.enabled
            || has_flag(obj, "hidden") != !wlan.broadcast
        {
            return Err(invalid("V0 readback WLAN fields mismatch"));
        }
        let network_name = target
            .networks
            .iter()
            .find(|net| net.wlans.contains(&wlan.id))
            .map(|net| named(net.id, b'i', None))
            .unwrap_or_else(|| "lan".into());
        let network_id = locator_id(Package::Network as u8, "interface", 0, &network_name);
        // The agent encodes this list-capable UCI field as a list even for one network.
        let matches_network = match find_field(obj, "network") {
            Some(FieldValue::Reference(id)) => *id == network_id,
            Some(FieldValue::References(ids)) => ids.as_slice() == [network_id],
            _ => false,
        };
        if !matches_network {
            return Err(invalid("V0 readback WLAN network mismatch"));
        }
        match &wlan.security {
            WlanSecurity::Keep => {}
            WlanSecurity::Open => {
                if text_field(obj, "encryption") != Some("none")
                    || matches!(
                        find_field(obj, "key"),
                        Some(FieldValue::SecretPresent(true))
                    )
                {
                    return Err(invalid("V0 readback open WLAN security mismatch"));
                }
            }
            WlanSecurity::Keyed { mode, .. } => {
                let expected_enc = match mode {
                    WifiSecurity::Wpa2Psk => "psk2",
                    WifiSecurity::Wpa3Sae => "sae",
                    WifiSecurity::Wpa2PskWpa3Sae => "sae-mixed",
                    WifiSecurity::WpaPskWpa2Psk => "psk-mixed",
                    WifiSecurity::None => return Err(invalid("invalid keyed security")),
                };
                if text_field(obj, "encryption") != Some(expected_enc)
                    || !matches!(
                        find_field(obj, "key"),
                        Some(FieldValue::SecretPresent(true))
                    )
                {
                    return Err(invalid("V0 readback keyed WLAN security mismatch"));
                }
            }
        }
    }
    let actual_wlans: BTreeSet<Id> = actual
        .objects
        .iter()
        .filter(|o| o.package == Package::Wireless as u8 && o.kind == "wifi-iface")
        .map(|o| o.id)
        .collect();
    if actual_wlans != expected_wlans {
        return Err(invalid("V0 readback WLAN set does not match template"));
    }
    let wlan_set_id = locator_id(Package::Topology as u8, "wlan-set", 2, "wlan");
    let set = actual
        .objects
        .iter()
        .find(|o| o.id == wlan_set_id)
        .ok_or_else(|| invalid("V0 readback missing wlan-set"))?;
    if !matches!(find_field(set, "members"), Some(FieldValue::References(m)) if m.iter().copied().collect::<BTreeSet<_>>() == expected_wlans)
    {
        return Err(invalid("V0 readback wlan-set members mismatch"));
    }
    Ok(())
}

impl Plan<'_> {
    fn encode(&self, writer: impl Write) -> io::Result<()> {
        let mut out = Encoder(writer);
        out.array(4)?;
        out.integer(0)?; // schema
        out.integer(usize::from(
            self.entries
                .values()
                .any(|e| !matches!(e.view.decision, Decision::Remove)),
        ))?;
        out.array(self.entries.len())?;
        for (id, entry) in &self.entries {
            out.array(7)?;
            out.id(id)?;
            out.integer(entry.view.package.into())?;
            out.text(&entry.view.kind)?;
            out.integer(entry.source as usize)?;
            if let Some(name) = &entry.view.name {
                out.text(name)?;
            } else {
                out.0.write_all(&[0xf6])?;
            }
            out.integer(if matches!(entry.view.decision, Decision::Remove) {
                2
            } else {
                1
            })?;
            out.array(entry.fields.len())?;
            for (&key, value) in &entry.fields {
                out.array(3)?;
                out.text(key)?;
                out.integer(value.kind().into())?;
                value.write(&mut out)?;
            }
        }
        out.array(self.checks.len())?;
        for (stage, id, check) in &self.checks {
            out.array(3)?;
            out.integer((*stage).into())?;
            out.id(id)?;
            out.integer((*check).into())?;
        }
        Ok(())
    }
}

struct Encoder<W>(W);
impl<W: Write> Encoder<W> {
    fn head(&mut self, major: u8, n: usize) -> io::Result<()> {
        match n {
            0..=23 => self.0.write_all(&[major | n as u8]),
            24..=255 => self.0.write_all(&[major | 24, n as u8]),
            256..=65_535 => {
                self.0.write_all(&[major | 25])?;
                self.0.write_all(&(n as u16).to_be_bytes())
            }
            _ => Err(invalid("V0 CBOR value exceeds schema bounds")),
        }
    }
    fn array(&mut self, n: usize) -> io::Result<()> {
        self.head(0x80, n)
    }
    fn integer(&mut self, n: usize) -> io::Result<()> {
        self.head(0, n)
    }
    fn id(&mut self, id: &Id) -> io::Result<()> {
        self.0.write_all(&[0x50])?;
        self.0.write_all(id)
    }
    fn text(&mut self, s: &str) -> io::Result<()> {
        self.head(0x60, s.len())?;
        self.0.write_all(s.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU16;

    fn object(package: u8, kind: &str, name: &str, fields: Vec<(&str, FieldValue)>) -> Object {
        let source = if package == 5 { 2 } else { 0 };
        Object {
            id: locator_id(package, kind, source, name),
            package,
            kind: kind.into(),
            source,
            selector: Some(name.into()),
            flags: 0,
            fields: fields
                .into_iter()
                .map(|(name, value)| (name.into(), value))
                .collect(),
        }
    }

    fn fixture() -> (Capabilities, Inventory, OpenwrtTarget) {
        use FieldValue::*;
        let mut objects = vec![
            object(1, "device", "fttr_old", vec![]),
            object(1, "interface", "lan", vec![]),
            object(
                2,
                "wifi-device",
                "radio0",
                vec![
                    ("band", Text("2g".into())),
                    ("available", Boolean(true)),
                    ("encryption", List(vec!["none".into(), "psk2".into()])),
                ],
            ),
            object(2, "wifi-iface", "default_radio0", vec![]),
            object(
                5,
                "port",
                "uplink",
                vec![("available", Boolean(true)), ("tagged", Boolean(true))],
            ),
            object(
                5,
                "port",
                "lan1",
                vec![("available", Boolean(true)), ("untagged", Boolean(true))],
            ),
        ];
        let residual = Object {
            id: [4; 16],
            selector: None,
            source: 3,
            ..object(2, "wifi-iface", "placeholder", vec![])
        };
        let mut wlan_ids = vec![objects[3].id, residual.id];
        wlan_ids.sort_unstable();
        objects.push(residual);
        objects.push(object(
            5,
            "wlan-set",
            "wlan",
            vec![("members", References(wlan_ids))],
        ));

        let capability = |package, kind: &str, actions, fields: &[(&str, u16)]| Capability {
            package,
            kind: kind.into(),
            actions,
            check_mask: 0x1fe,
            fields: fields
                .iter()
                .map(|&(name, kind_mask)| FieldCapability {
                    name: name.into(),
                    kind_mask,
                    allowed_text: None,
                })
                .collect(),
        };
        let inventory = Inventory {
            packages: [
                PackageState::Complete,
                PackageState::Complete,
                PackageState::Absent,
                PackageState::Absent,
            ],
            observations: vec![],
            objects,
            capabilities: vec![
                capability(
                    1,
                    "device",
                    7,
                    &[
                        ("type", 1),
                        ("name", 1),
                        ("ifname", 1 << 3),
                        ("vid", 1 << 9),
                        ("ports", 1 << 4),
                    ],
                ),
                capability(1, "interface", 7, &[("device", 1 << 3), ("proto", 1)]),
                capability(
                    2,
                    "wifi-iface",
                    7,
                    &[
                        ("mode", 1),
                        ("device", 1 << 3),
                        ("ssid", 1),
                        ("disabled", 1 << 10),
                        ("hidden", 1 << 10),
                        ("network", (1 << 3) | (1 << 5)),
                        ("key", (1 << 5) | (1 << 6)),
                        ("encryption", 1),
                    ],
                ),
                capability(5, "port", 0, &[]),
                capability(5, "wlan-set", 0, &[]),
            ],
        };
        let wlan_id = BusinessId([1; 16]);
        let target = OpenwrtTarget {
            wlans: vec![OpenwrtWlan {
                id: wlan_id,
                band: RadioBand::Ghz2,
                ssid: "Lab24".into(),
                enabled: true,
                broadcast: true,
                security: WlanSecurity::Keyed {
                    mode: WifiSecurity::Wpa2Psk,
                    key: "unit-test-key".into(),
                },
            }],
            networks: vec![OpenwrtNetwork {
                id: BusinessId([2; 16]),
                vid: NonZeroU16::new(123).unwrap(),
                classification: vec![],
                ports: vec![(LanPort::Lan1, LanPolicy::UntaggedPvid)],
                wlans: vec![wlan_id],
            }],
        };
        let caps = Capabilities {
            flags: 3,
            boot_id: [1; 16],
            max_snapshot: 65_536,
            max_plan: 65_536,
            apply_s: 120,
            packages: 15,
            schema: 0,
            max_objects: 512,
            max_checks: 8192,
        };
        (caps, inventory, target)
    }

    #[test]
    fn v0_plan_converges_owned_network_and_all_wlan_without_leaking_keys() {
        let (mut caps, inventory, target) = fixture();
        let view = preflight(&caps, &inventory, &target).unwrap();
        assert_eq!(view.objects.len(), 7);
        assert_eq!(view.peak_objects, inventory.objects.len() + 3);
        let names: BTreeSet<_> = view
            .objects
            .iter()
            .filter(|entry| matches!(entry.decision, Decision::Remove))
            .map(|entry| entry.name.as_deref())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from([None, Some("default_radio0"), Some("fttr_old")])
        );
        let plan = build(&inventory, &target).unwrap();
        let mut encoded = Vec::new();
        plan.encode(&mut encoded).unwrap();
        let vector =
            include_str!("../../../../fttr-omci-agent/src/testdata/management-v0-plan.hex");
        let expected: String = vector.split_whitespace().collect();
        let actual: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected);
        assert_eq!(encoded.len(), view.encoded_bytes);
        assert!(encoded
            .windows(b"unit-test-key".len())
            .any(|bytes| bytes == b"unit-test-key"));
        assert!(!serde_json::to_string(&view)
            .unwrap()
            .contains("unit-test-key"));
        caps.max_plan = (view.encoded_bytes - 1) as u32;
        assert!(preflight(&caps, &inventory, &target)
            .err()
            .unwrap()
            .to_string()
            .contains("plan bytes"));
    }

    #[test]
    fn v0_empty_target_checks_inventory_completeness_and_retained_dependencies() {
        let (caps, mut inventory, _) = fixture();
        let target = OpenwrtTarget {
            wlans: vec![],
            networks: vec![],
        };
        let view = preflight(&caps, &inventory, &target).unwrap();
        assert_eq!(view.objects.len(), 3);
        assert!(view
            .objects
            .iter()
            .all(|entry| matches!(entry.decision, Decision::Remove)));
        let removed = inventory.objects[0].id;
        inventory.objects[1]
            .fields
            .push(("device".into(), FieldValue::Reference(removed)));
        assert!(preflight(&caps, &inventory, &target)
            .err()
            .unwrap()
            .to_string()
            .contains("retained object"));
        inventory.objects[1].fields.clear();
        inventory.objects.last_mut().unwrap().fields[0].1 = FieldValue::References(vec![]);
        assert!(preflight(&caps, &inventory, &target)
            .err()
            .unwrap()
            .to_string()
            .contains("all WLAN"));
    }

    #[test]
    fn v0_generated_names_match_the_protocol_vector() {
        let id = BusinessId(std::array::from_fn(|i| i as u8));
        assert_eq!(named(id, b'b', None), "fttr_b_cs63tb33");
        assert_eq!(named(id, b'u', Some(123)), "fttr_u_x4u5nkql");
    }

    #[test]
    fn wlan_binding_switches_between_business_and_default_lan() {
        let (_, mut inventory, mut target) = fixture();
        let wlan_id = locator_id(2, "wifi-iface", 0, &named(target.wlans[0].id, b'w', None));
        let business_id = locator_id(1, "interface", 0, &named(target.networks[0].id, b'i', None));
        let lan_id = locator_id(1, "interface", 0, "lan");
        let plan = build(&inventory, &target).unwrap();
        assert!(
            matches!(plan.entries[&wlan_id].fields["network"], Field::Reference(id) if id == business_id)
        );
        target.networks[0].wlans.clear();
        let plan = build(&inventory, &target).unwrap();
        assert!(
            matches!(plan.entries[&wlan_id].fields["network"], Field::Reference(id) if id == lan_id)
        );
        inventory.objects.retain(|object| object.id != lan_id);
        assert!(build(&inventory, &target)
            .err()
            .unwrap()
            .to_string()
            .contains("default LAN"));
    }

    #[test]
    fn default_wlan_readback_requires_exactly_the_lan_reference() {
        use FieldValue::*;
        let (_, mut inventory, mut target) = fixture();
        target.networks.clear();
        inventory.objects.retain(|o| {
            !(o.package == 1 && o.selector.as_deref() == Some("fttr_old"))
                && !(o.package == 2 && o.kind == "wifi-iface")
        });
        let wlan = &target.wlans[0];
        let name = named(wlan.id, b'w', None);
        let lan_id = locator_id(1, "interface", 0, "lan");
        let wifi = object(
            2,
            "wifi-iface",
            &name,
            vec![
                ("mode", Text("ap".into())),
                ("ssid", Text(wlan.ssid.clone())),
                ("network", References(vec![lan_id])),
                ("encryption", Text("psk2".into())),
                ("key", SecretPresent(true)),
            ],
        );
        let wifi_id = wifi.id;
        inventory
            .objects
            .iter_mut()
            .find(|o| o.kind == "wlan-set")
            .unwrap()
            .fields[0]
            .1 = References(vec![wifi_id]);
        inventory.objects.push(wifi);
        verify_full_readback(&inventory, &target).unwrap();

        let other_id = locator_id(1, "interface", 0, "guest");
        inventory
            .objects
            .push(object(1, "interface", "guest", vec![]));
        let set_network = |inventory: &mut Inventory, value| {
            inventory
                .objects
                .iter_mut()
                .find(|o| o.id == wifi_id)
                .unwrap()
                .fields
                .iter_mut()
                .find(|(name, _)| name == "network")
                .unwrap()
                .1 = value;
        };
        set_network(&mut inventory, Reference(lan_id));
        verify_full_readback(&inventory, &target).unwrap();

        for binding in [
            Reference(other_id),
            References(vec![other_id]),
            References(vec![]),
            References(vec![lan_id, other_id]),
        ] {
            set_network(&mut inventory, binding);
            assert!(verify_full_readback(&inventory, &target)
                .unwrap_err()
                .to_string()
                .contains("WLAN network mismatch"));
        }
    }
}
