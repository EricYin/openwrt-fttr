//! Desired WLAN slot planning, security mapping, and item outcome helpers for SmartLink.

use super::{
    state::{ExpectedSlotState, Ownership, PendingTransaction},
    verify::{SlotInventory, WlanInventory},
};
use crate::{
    domain::WifiSecurity,
    provisioning::{
        model::{Device, EndpointRef, ItemKind, ItemOutcome, WlanIntent},
        runtime_store::SecretMacKey,
    },
    smartlink::rpc::WlanBaseConfigParams,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};
use zeroize::Zeroizing;

pub(crate) const SMARTLINK_WLAN_MODES: &[&str] = &[
    "none",
    "wpa-psk/wpa2-psk",
    "wpa2-psk",
    "wpa3-sae",
    "wpa2-psk/wpa3-sae",
];

pub(super) struct DesiredSlot<'a> {
    pub(super) item_id: Cow<'a, str>,
    pub(super) wlan_index: u32,
    pub(super) ssid: Zeroizing<String>,
    pub(super) key: Zeroizing<String>,
    pub(super) enable: bool,
    pub(super) used_for_cover: bool,
    pub(super) standard: String,
    pub(super) beacon_type: String,
    pub(super) basic_encryption: String,
    pub(super) basic_auth: String,
    pub(super) wpa_encryption: String,
    pub(super) wpa_auth: String,
    pub(super) ieee11i_encryption: String,
    pub(super) ieee11i_auth: String,
    pub(super) mix_encryption: String,
    pub(super) mix_auth: String,
    pub(super) up_ssid_inst: u32,
    pub(super) pmf: u32,
    pub(super) ssid_advertised: bool,
    pub(super) mng_ssid: u32,
    pub(super) cleanup_disable: bool,
    pub(super) original_key_preserved: bool,
}

impl DesiredSlot<'_> {
    pub(super) fn to_wire_params(&self, sync_time: i32) -> WlanBaseConfigParams<'_> {
        WlanBaseConfigParams {
            wlan_index: self.wlan_index,
            ssid: self.ssid.as_str(),
            enable: self.enable,
            used_for_cover: self.used_for_cover,
            standard: &self.standard,
            beacon_type: &self.beacon_type,
            basic_encryption: &self.basic_encryption,
            basic_auth: &self.basic_auth,
            wpa_encryption: &self.wpa_encryption,
            wpa_auth: &self.wpa_auth,
            ieee11i_encryption: &self.ieee11i_encryption,
            ieee11i_auth: &self.ieee11i_auth,
            mix_encryption: &self.mix_encryption,
            mix_auth: &self.mix_auth,
            wep_level: "Disabled",
            wep_key_index: 1,
            key: self.key.as_str(),
            up_ssid_inst: self.up_ssid_inst,
            pmf: self.pmf,
            mng_ssid: self.mng_ssid,
            sync_time,
            used_for_multilink: false,
        }
    }
}

pub(super) struct CompiledPlan<'a> {
    pub(super) desired: Vec<DesiredSlot<'a>>,
    pub(super) blocked: Vec<(String, ItemKind, String, String)>,
}

fn map_wlan_index(intent: &WlanIntent) -> Result<(u8, u32), String> {
    match intent.endpoint {
        EndpointRef::Ssid { radio: 2, slot } if (1..=4).contains(&slot) => Ok((2, slot)),
        EndpointRef::Ssid { radio: 5, slot } if (1..=4).contains(&slot) => Ok((5, slot + 4)),
        _ => Err("HWTC SmartLink requires radio 2/5 and slot 1..=4".into()),
    }
}

struct SecurityMapping<'a> {
    beacon_type: &'a str,
    basic_encryption: &'a str,
    basic_auth: &'a str,
    ieee11i_encryption: &'a str,
    ieee11i_auth: &'a str,
    mix_encryption: &'a str,
    mix_auth: &'a str,
    pmf: u32,
    key: &'a str,
}

fn require_psk<'a>(key: Option<&'a str>, mode: &str) -> Result<&'a str, String> {
    key.filter(|k| (8..=63).contains(&k.len()))
        .ok_or_else(|| format!("HWTC SmartLink requires an 8..=63-byte key for {mode}"))
}

fn map_security<'a>(
    security: Option<WifiSecurity>,
    key: Option<&'a str>,
    existing: Option<&'a SlotInventory>,
) -> Result<SecurityMapping<'a>, String> {
    match security {
        Some(WifiSecurity::None) => Ok(SecurityMapping {
            beacon_type: "Basic",
            basic_encryption: "None",
            basic_auth: "None",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "TKIPandAESEncryption",
            mix_auth: "PSKAuthentication",
            pmf: 0,
            key: "",
        }),
        Some(WifiSecurity::Wpa2Psk) => Ok(SecurityMapping {
            beacon_type: "11i",
            basic_encryption: "None",
            basic_auth: "None",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "TKIPandAESEncryption",
            mix_auth: "PSKAuthentication",
            pmf: 0,
            key: require_psk(key, "wpa2-psk")?,
        }),
        Some(WifiSecurity::WpaPskWpa2Psk) => Ok(SecurityMapping {
            beacon_type: "WPAand11i",
            basic_encryption: "None",
            basic_auth: "None",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "TKIPandAESEncryption",
            mix_auth: "PSKAuthentication",
            pmf: 0,
            key: require_psk(key, "wpa-psk/wpa2-psk")?,
        }),
        Some(WifiSecurity::Wpa3Sae) => Ok(SecurityMapping {
            beacon_type: "WPA3",
            basic_encryption: "None",
            basic_auth: "None",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "AESEncryption",
            mix_auth: "SAEAuthentication",
            pmf: 2,
            key: require_psk(key, "wpa3-sae")?,
        }),
        Some(WifiSecurity::Wpa2PskWpa3Sae) => Ok(SecurityMapping {
            beacon_type: "WPA2/WPA3",
            basic_encryption: "None",
            basic_auth: "None",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "AESEncryption",
            mix_auth: "PSKandSAEAuthentication",
            pmf: 1,
            key: require_psk(key, "wpa2-psk/wpa3-sae")?,
        }),
        None => preserve_existing_security(key, existing),
    }
}

fn preserve_existing_security<'a>(
    configured_key: Option<&'a str>,
    existing: Option<&'a SlotInventory>,
) -> Result<SecurityMapping<'a>, String> {
    if configured_key.is_some() {
        return Err(
            "HWTC SmartLink requires an explicit WLAN security mode when key is set".into(),
        );
    }
    let Some(slot) = existing else {
        return Err("HWTC SmartLink requires an explicit WLAN security mode".into());
    };
    let summary = &slot.summary;
    let beacon = summary.beacon_type.as_deref().ok_or_else(|| {
        "HWTC SmartLink cannot preserve WLAN security: device omitted NewBeaconType".to_string()
    })?;
    let key_source = slot.ephemeral.key.as_deref().map(|k| k.as_str());
    match beacon {
        "Basic" | "None" => {
            if summary
                .basic_encryption
                .as_deref()
                .is_some_and(|v| v != "None")
                || summary.basic_auth.as_deref().is_some_and(|v| v != "None")
            {
                return Err(format!(
                    "HWTC SmartLink cannot preserve unsupported open/legacy WLAN security ({beacon})"
                ));
            }
            Ok(SecurityMapping {
                beacon_type: beacon,
                basic_encryption: "None",
                basic_auth: "None",
                ieee11i_encryption: summary
                    .ieee11i_encryption
                    .as_deref()
                    .unwrap_or("AESEncryption"),
                ieee11i_auth: summary
                    .ieee11i_auth
                    .as_deref()
                    .unwrap_or("PSKAuthentication"),
                mix_encryption: summary
                    .mix_encryption
                    .as_deref()
                    .unwrap_or("TKIPandAESEncryption"),
                mix_auth: summary.mix_auth.as_deref().unwrap_or("PSKAuthentication"),
                pmf: summary.pmf.unwrap_or(0),
                key: "",
            })
        }
        "11i" | "WPA2" => {
            let ieee11i_encryption = summary.ieee11i_encryption.as_deref().ok_or_else(|| {
                format!("HWTC SmartLink cannot preserve {beacon} WLAN: missing encryption mode")
            })?;
            let ieee11i_auth = summary.ieee11i_auth.as_deref().ok_or_else(|| {
                format!("HWTC SmartLink cannot preserve {beacon} WLAN: missing authentication mode")
            })?;
            let key = key_source
                .filter(|k| (8..=63).contains(&k.len()))
                .ok_or_else(|| {
                    format!(
                        "HWTC SmartLink cannot preserve encrypted WLAN ({beacon}) without a readable or configured 8..=63-byte key"
                    )
                })?;
            Ok(SecurityMapping {
                beacon_type: beacon,
                basic_encryption: summary.basic_encryption.as_deref().unwrap_or("None"),
                basic_auth: summary.basic_auth.as_deref().unwrap_or("None"),
                ieee11i_encryption,
                ieee11i_auth,
                mix_encryption: summary
                    .mix_encryption
                    .as_deref()
                    .unwrap_or("TKIPandAESEncryption"),
                mix_auth: summary.mix_auth.as_deref().unwrap_or("PSKAuthentication"),
                pmf: summary.pmf.unwrap_or(0),
                key,
            })
        }
        "WPAand11i" | "WPA/WPA2" | "WPA3" | "WPA2/WPA3" => {
            let mix_encryption = summary.mix_encryption.as_deref().ok_or_else(|| {
                format!("HWTC SmartLink cannot preserve {beacon} WLAN: missing mix encryption mode")
            })?;
            let mix_auth = summary.mix_auth.as_deref().ok_or_else(|| {
                format!(
                    "HWTC SmartLink cannot preserve {beacon} WLAN: missing mix authentication mode"
                )
            })?;
            let key = key_source
                .filter(|k| (8..=63).contains(&k.len()))
                .ok_or_else(|| {
                    format!(
                        "HWTC SmartLink cannot preserve encrypted WLAN ({beacon}) without a readable or configured 8..=63-byte key"
                    )
                })?;
            let default_pmf = match beacon {
                "WPA3" => 2,
                "WPA2/WPA3" => 1,
                _ => 0,
            };
            Ok(SecurityMapping {
                beacon_type: beacon,
                basic_encryption: summary.basic_encryption.as_deref().unwrap_or("None"),
                basic_auth: summary.basic_auth.as_deref().unwrap_or("None"),
                ieee11i_encryption: summary
                    .ieee11i_encryption
                    .as_deref()
                    .unwrap_or("AESEncryption"),
                ieee11i_auth: summary
                    .ieee11i_auth
                    .as_deref()
                    .unwrap_or("PSKAuthentication"),
                mix_encryption,
                mix_auth,
                pmf: summary.pmf.unwrap_or(default_pmf),
                key,
            })
        }
        other => Err(format!(
            "HWTC SmartLink cannot preserve unsupported WLAN beacon type {other}"
        )),
    }
}

fn generate_ephemeral_disable_key() -> Result<Zeroizing<String>, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut raw = [0u8; 16];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| "failed to generate ephemeral key material".to_string())?;
    let mut out = Zeroizing::new(String::with_capacity(raw.len()));
    for byte in raw {
        let ch = ALPHABET[usize::from(byte) % ALPHABET.len()] as char;
        out.push(ch);
    }
    Ok(out)
}

pub(super) fn compile_plan<'a>(
    device: &'a Device,
    inventory: &WlanInventory,
    owned: &Ownership,
) -> CompiledPlan<'a> {
    let mut desired = Vec::new();
    let mut blocked = Vec::new();
    let mut claimed_slots = BTreeSet::new();

    if device.wifi_cleanup == "delete" {
        for item in &device.items {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                "SmartLink adapter does not support wifi_cleanup=delete; use preserve or disable"
                    .into(),
            ));
        }
        return CompiledPlan { desired, blocked };
    }

    for item in &device.items {
        if item.kind != ItemKind::Ssid {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                "HWTC SmartLink only provisions WLAN items; WAN/port-binding unsupported".into(),
            ));
            continue;
        }
        let Some(intent) = item.wlan_intent.as_ref() else {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                "missing WLAN intent".into(),
            ));
            continue;
        };
        let (radio, wlan_index) = match map_wlan_index(intent) {
            Ok(mapped) => mapped,
            Err(reason) => {
                blocked.push((
                    item.id.clone(),
                    item.kind,
                    item.service_type.clone(),
                    reason,
                ));
                continue;
            }
        };
        let _ = radio;
        if !inventory.slots.contains_key(&wlan_index) {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                format!("SmartLink device did not report WLAN instance {wlan_index}"),
            ));
            continue;
        }
        if device.wifi_preserve.contains(&wlan_index) {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                format!("WLAN instance {wlan_index} is protected by wifi_preserve"),
            ));
            continue;
        }
        if !claimed_slots.insert(wlan_index) {
            blocked.push((
                item.id.clone(),
                item.kind,
                item.service_type.clone(),
                format!("duplicate WLAN instance {wlan_index} mapping"),
            ));
            continue;
        }
        let sec = match map_security(
            intent.security,
            intent.key.as_deref(),
            inventory.slots.get(&wlan_index),
        ) {
            Ok(sec) => sec,
            Err(reason) => {
                blocked.push((
                    item.id.clone(),
                    item.kind,
                    item.service_type.clone(),
                    reason,
                ));
                continue;
            }
        };
        desired.push(DesiredSlot {
            item_id: Cow::Borrowed(&item.id),
            wlan_index,
            ssid: Zeroizing::new(intent.ssid.clone()),
            key: Zeroizing::new(sec.key.to_owned()),
            enable: intent.enabled.unwrap_or(true),
            used_for_cover: true,
            standard: "11ax".into(),
            beacon_type: sec.beacon_type.into(),
            basic_encryption: sec.basic_encryption.into(),
            basic_auth: sec.basic_auth.into(),
            wpa_encryption: "AESEncryption".into(),
            wpa_auth: "PSKAuthentication".into(),
            ieee11i_encryption: sec.ieee11i_encryption.into(),
            ieee11i_auth: sec.ieee11i_auth.into(),
            mix_encryption: sec.mix_encryption.into(),
            mix_auth: sec.mix_auth.into(),
            up_ssid_inst: 1,
            pmf: sec.pmf,
            ssid_advertised: intent.broadcast.unwrap_or(true),
            mng_ssid: 0,
            cleanup_disable: false,
            original_key_preserved: true,
        });
    }

    if device.wifi_cleanup == "disable" {
        for (&wlan_index, prev) in &owned.slots {
            if claimed_slots.contains(&wlan_index) || device.wifi_preserve.contains(&wlan_index) {
                continue;
            }
            let Some(slot) = inventory.slots.get(&wlan_index) else {
                blocked.push((
                    format!("cleanup_{wlan_index}"),
                    ItemKind::Ssid,
                    "wifi".into(),
                    format!("cannot safely disable unowned/missing WLAN instance {wlan_index}"),
                ));
                continue;
            };
            let current_enabled = slot.summary.enable.unwrap_or(prev.enabled)
                || inventory.slot_status(wlan_index) == Some("Up");
            if !current_enabled {
                continue;
            }
            if slot.ephemeral.ssid.is_empty() {
                blocked.push((
                    format!("cleanup_{wlan_index}"),
                    ItemKind::Ssid,
                    "wifi".into(),
                    format!("cannot safely disable WLAN instance {wlan_index}: readable NewSSID unavailable"),
                ));
                continue;
            }
            let (disable_key, original_key_preserved) = match &slot.ephemeral.key {
                Some(k) if !k.is_empty() => (k.clone(), true),
                _ => match generate_ephemeral_disable_key() {
                    Ok(k) => (k, false),
                    Err(reason) => {
                        blocked.push((
                            format!("cleanup_{wlan_index}"),
                            ItemKind::Ssid,
                            "wifi".into(),
                            reason,
                        ));
                        continue;
                    }
                },
            };
            desired.push(DesiredSlot {
                item_id: Cow::Owned(format!("cleanup_{wlan_index}")),
                wlan_index,
                ssid: slot.ephemeral.ssid.clone(),
                key: disable_key,
                enable: false,
                used_for_cover: false,
                standard: slot
                    .summary
                    .standard
                    .clone()
                    .unwrap_or_else(|| "11ax".into()),
                beacon_type: slot
                    .summary
                    .beacon_type
                    .clone()
                    .unwrap_or_else(|| "Basic".into()),
                basic_encryption: slot
                    .summary
                    .basic_encryption
                    .clone()
                    .unwrap_or_else(|| "None".into()),
                basic_auth: slot
                    .summary
                    .basic_auth
                    .clone()
                    .unwrap_or_else(|| "None".into()),
                wpa_encryption: slot
                    .summary
                    .wpa_encryption
                    .clone()
                    .unwrap_or_else(|| "AESEncryption".into()),
                wpa_auth: slot
                    .summary
                    .wpa_auth
                    .clone()
                    .unwrap_or_else(|| "PSKAuthentication".into()),
                ieee11i_encryption: slot
                    .summary
                    .ieee11i_encryption
                    .clone()
                    .unwrap_or_else(|| "AESEncryption".into()),
                ieee11i_auth: slot
                    .summary
                    .ieee11i_auth
                    .clone()
                    .unwrap_or_else(|| "PSKAuthentication".into()),
                mix_encryption: slot
                    .summary
                    .mix_encryption
                    .clone()
                    .unwrap_or_else(|| "TKIPandAESEncryption".into()),
                mix_auth: slot
                    .summary
                    .mix_auth
                    .clone()
                    .unwrap_or_else(|| "PSKAuthentication".into()),
                up_ssid_inst: slot.summary.up_ssid_inst.unwrap_or(1),
                pmf: slot.summary.pmf.unwrap_or(0),
                ssid_advertised: slot.summary.ssid_advertised.unwrap_or(true),
                mng_ssid: slot.summary.mng_ssid.unwrap_or(0),
                cleanup_disable: true,
                original_key_preserved,
            });
        }
    }

    CompiledPlan { desired, blocked }
}

pub(super) fn build_expected_state(
    slot: &DesiredSlot<'_>,
    mac_key: &SecretMacKey,
) -> ExpectedSlotState {
    let node = format!("slot_{}", slot.wlan_index);
    ExpectedSlotState {
        wlan_index: slot.wlan_index,
        item_id: slot.item_id.to_string(),
        enabled: slot.enable,
        standard: slot.standard.clone(),
        beacon_type: slot.beacon_type.clone(),
        basic_encryption: slot.basic_encryption.clone(),
        basic_auth: slot.basic_auth.clone(),
        ieee11i_encryption: slot.ieee11i_encryption.clone(),
        ieee11i_auth: slot.ieee11i_auth.clone(),
        mix_encryption: slot.mix_encryption.clone(),
        mix_auth: slot.mix_auth.clone(),
        pmf: slot.pmf,
        ssid_advertised: slot.ssid_advertised,
        ssid_len: slot.ssid.len(),
        ssid_mac: mac_key.sign(&format!("{node}_ssid"), slot.ssid.as_str()),
        key_mac: mac_key.sign(&format!("{node}_key"), slot.key.as_str()),
        cleanup_disable: slot.cleanup_disable,
        original_key_preserved: slot.original_key_preserved,
    }
}

pub(super) fn item_result(
    id: &str,
    kind: ItemKind,
    service_type: &str,
    state: ItemOutcome,
    reason: &str,
) -> Value {
    json!({
        "id": id,
        "kind": kind,
        "service_type": service_type,
        "state": state,
        "reason": reason,
    })
}

pub(super) fn active_item_map(device: &Device) -> BTreeMap<String, (ItemKind, String)> {
    device
        .items
        .iter()
        .map(|i| (i.id.clone(), (i.kind, i.service_type.clone())))
        .collect()
}

pub(super) fn unresolved_items(tx: &PendingTransaction, state: &str, reason: &str) -> Vec<Value> {
    tx.item_meta
        .iter()
        .map(|(id, (kind, service_type))| {
            json!({
                "id": id,
                "kind": kind,
                "service_type": service_type,
                "state": state,
                "reason": reason,
            })
        })
        .collect()
}
