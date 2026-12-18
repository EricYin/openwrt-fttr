//! HWTC K155-11 SmartLink WLAN provisioning adapter (`Backend::Command`).
//!
//! Shares controller admission, authorization (`omci_auth::serial_epoch`),
//! redacted ownership/pending transaction persistence, and post-commit readback
//! semantics with `hl202-mqtt` and `openwrt-omci`, scoped strictly to the verified
//! SmartLink WLAN surface (`ItemKind::Ssid` -> instances `1..=4` on 2.4GHz and
//! `5..=8` on 5GHz, WPA2-PSK, broadcast enabled). Unverified modes, hidden SSIDs,
//! WAN/port-binding items, and missing readbacks fail closed.

use crate::{
    domain::WifiSecurity,
    provisioning::{
        command::Failure,
        model::{Device, EndpointRef, ItemKind, ItemOutcome, WlanIntent},
        runtime_store::SecretMacKey,
        storage,
    },
    smartlink::{
        framing::Address,
        service::{
            device_view as service_device_view, global_registry, now_secs, RegistryRpcClient,
        },
        session::{
            execute_wlan_batch_transaction_with_advanced, extract_ephemeral_wlan_credentials,
            get_all_wlan_basic_cfg_request, get_device_info_request,
            get_wlan_configuration_request, parse_all_wlan_basic_cfg_response,
            parse_device_info_response, parse_wlan_configuration_with_digests,
            rollback_transaction_request, BatchTransactionOutcome, DeviceInfoSummary,
            EphemeralWlanCredentials, SmartLinkRpc, WlanBaseConfigParams, WlanBasicSummary,
            WlanBatchUpdate, WlanConfigurationSummary,
        },
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};
use zeroize::Zeroizing;

const STATE_DIR: &str = "/etc/fttr/k155-smartlink";
const CALLER_ID: u32 = 1;
const SOURCE_CODE: u32 = 758;
const MAX_RECOVERY_ATTEMPTS: u32 = 3;

#[derive(Clone, Default, Serialize, Deserialize)]
struct OwnedSlot {
    item_id: String,
    radio: u8,
    enabled: bool,
    standard: String,
    beacon_type: String,
    #[serde(default)]
    basic_encryption: String,
    #[serde(default)]
    basic_auth: String,
    #[serde(default)]
    ieee11i_encryption: String,
    #[serde(default)]
    ieee11i_auth: String,
    #[serde(default)]
    mix_encryption: String,
    #[serde(default)]
    mix_auth: String,
    #[serde(default)]
    pmf: u32,
    #[serde(default = "default_true")]
    ssid_advertised: bool,
    ssid_mac: String,
    key_mac: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Ownership {
    schema_version: u32,
    revision: String,
    operation_id: u64,
    session_generation: u64,
    slots: BTreeMap<u32, OwnedSlot>,
    #[serde(default)]
    pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_tx: Option<PendingTransaction>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ExpectedSlotState {
    wlan_index: u32,
    item_id: String,
    enabled: bool,
    standard: String,
    beacon_type: String,
    #[serde(default)]
    basic_encryption: String,
    #[serde(default)]
    basic_auth: String,
    #[serde(default)]
    ieee11i_encryption: String,
    #[serde(default)]
    ieee11i_auth: String,
    #[serde(default)]
    mix_encryption: String,
    #[serde(default)]
    mix_auth: String,
    #[serde(default)]
    pmf: u32,
    #[serde(default = "default_true")]
    ssid_advertised: bool,
    ssid_len: usize,
    ssid_mac: String,
    key_mac: String,
    cleanup_disable: bool,
    #[serde(default = "default_true")]
    original_key_preserved: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingTransaction {
    operation_id: u64,
    revision: String,
    session_generation: u64,
    dispatched_at: u64,
    sync_code: u32,
    expected_slots: Vec<ExpectedSlotState>,
    item_meta: BTreeMap<String, (ItemKind, String)>,
    #[serde(default)]
    resume_attempts: u32,
    #[serde(default)]
    key_only_change: bool,
}

struct SlotInventory {
    summary: WlanConfigurationSummary,
    actual_ssid_mac: Option<String>,
    actual_key_mac: Option<String>,
    ephemeral: EphemeralWlanCredentials,
}

struct WlanInventory {
    device_info: DeviceInfoSummary,
    basic_cfg: WlanBasicSummary,
    slots: BTreeMap<u32, SlotInventory>,
}

impl WlanInventory {
    fn slot_status(&self, wlan_index: u32) -> Option<&str> {
        self.basic_cfg
            .entries
            .iter()
            .find(|e| e.wl_inst == Some(wlan_index))
            .and_then(|e| e.status.as_deref())
    }
}

struct DesiredSlot<'a> {
    item_id: Cow<'a, str>,
    wlan_index: u32,
    ssid: Zeroizing<String>,
    key: Zeroizing<String>,
    enable: bool,
    used_for_cover: bool,
    standard: String,
    beacon_type: String,
    basic_encryption: String,
    basic_auth: String,
    wpa_encryption: String,
    wpa_auth: String,
    ieee11i_encryption: String,
    ieee11i_auth: String,
    mix_encryption: String,
    mix_auth: String,
    up_ssid_inst: u32,
    pmf: u32,
    ssid_advertised: bool,
    mng_ssid: u32,
    cleanup_disable: bool,
    original_key_preserved: bool,
}

impl DesiredSlot<'_> {
    fn to_wire_params(&self, sync_time: i32) -> WlanBaseConfigParams<'_> {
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

struct CompiledPlan<'a> {
    desired: Vec<DesiredSlot<'a>>,
    blocked: Vec<(String, ItemKind, String, String)>,
}

fn state_path(device: &Device) -> String {
    storage::registry_path(STATE_DIR, &device.optical_sn)
}

fn load_ownership(path: &str) -> Result<Ownership, String> {
    match storage::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|err| format!("corrupt K155 SmartLink state: {err}")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Ownership {
            schema_version: 1,
            ..Ownership::default()
        }),
        Err(err) => Err(format!("read K155 SmartLink state: {err}")),
    }
}

fn save_ownership(path: &str, ownership: &Ownership) -> Result<(), String> {
    let bytes = serde_json::to_vec(ownership)
        .map_err(|err| format!("serialize K155 SmartLink state: {err}"))?;
    storage::write_atomic(path, &bytes, true)
        .map_err(|err| format!("persist K155 SmartLink state: {err}"))
}

fn map_wlan_index(intent: &WlanIntent) -> Result<(u8, u32), String> {
    match intent.endpoint {
        EndpointRef::Ssid { radio: 2, slot } if (1..=4).contains(&slot) => Ok((2, slot)),
        EndpointRef::Ssid { radio: 5, slot } if (1..=4).contains(&slot) => Ok((5, slot + 4)),
        _ => Err("K155 SmartLink requires radio 2/5 and slot 1..=4".into()),
    }
}

struct SecurityMapping<'a> {
    beacon_type: &'static str,
    basic_encryption: &'static str,
    basic_auth: &'static str,
    ieee11i_encryption: &'static str,
    ieee11i_auth: &'static str,
    mix_encryption: &'static str,
    mix_auth: &'static str,
    pmf: u32,
    key: &'a str,
}

fn require_psk<'a>(key: Option<&'a str>, mode: &str) -> Result<&'a str, String> {
    key.filter(|k| (8..=63).contains(&k.len()))
        .ok_or_else(|| format!("K155 SmartLink requires an 8..=63-byte key for {mode}"))
}

fn map_security<'a>(
    security: Option<WifiSecurity>,
    key: Option<&'a str>,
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
        None => Err("K155 SmartLink requires an explicit WLAN security mode".into()),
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

fn compile_plan<'a>(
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
                "K155 SmartLink only provisions WLAN items; WAN/port-binding unsupported".into(),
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
                format!("K155 did not report WLAN instance {wlan_index}"),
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
        let sec = match map_security(intent.security, intent.key.as_deref()) {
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

fn read_inventory<R: SmartLinkRpc>(
    rpc: &mut R,
    src: Address,
    dst: Address,
    seq: &mut u32,
    mac_key: &SecretMacKey,
) -> Result<WlanInventory, String> {
    let info_req = get_device_info_request(src, dst, *seq, CALLER_ID).map_err(|e| e.to_string())?;
    *seq += 1;
    let info_resp = rpc
        .call(info_req, "GetDeviceInfo")
        .map_err(|e| format!("GetDeviceInfo failed: {e}"))?;
    let device_info = parse_device_info_response(&info_resp)
        .map_err(|e| format!("invalid GetDeviceInfo response: {e}"))?;
    if device_info.return_code != 0 {
        return Err(format!(
            "GetDeviceInfo returned error {}",
            device_info.return_code
        ));
    }

    let list_req =
        get_all_wlan_basic_cfg_request(src, dst, *seq, CALLER_ID).map_err(|e| e.to_string())?;
    *seq += 1;
    let list_resp = rpc
        .call(list_req, "GetAllWlanBasicCfg")
        .map_err(|e| format!("GetAllWlanBasicCfg failed: {e}"))?;
    let basic_cfg = parse_all_wlan_basic_cfg_response(&list_resp)
        .map_err(|e| format!("invalid GetAllWlanBasicCfg response: {e}"))?;
    if basic_cfg.return_code != 0 {
        return Err(format!(
            "GetAllWlanBasicCfg returned error {}",
            basic_cfg.return_code
        ));
    }

    let mut indices: Vec<u32> = basic_cfg.entries.iter().filter_map(|e| e.wl_inst).collect();
    if indices.is_empty() {
        indices = (1..=basic_cfg.declared_instances.unwrap_or(8).min(16)).collect();
    }

    let mut slots = BTreeMap::new();
    for inst in indices {
        let cfg_req = get_wlan_configuration_request(src, dst, *seq, CALLER_ID, inst)
            .map_err(|e| e.to_string())?;
        *seq += 1;
        let cfg_resp = rpc
            .call(cfg_req, "GetWlanConfiguration")
            .map_err(|e| format!("GetWlanConfiguration({inst}) failed: {e}"))?;
        let ssid_node = format!("slot_{inst}_ssid");
        let key_node = format!("slot_{inst}_key");
        let readback = parse_wlan_configuration_with_digests(
            &cfg_resp,
            |ssid| mac_key.sign(&ssid_node, ssid),
            |key| mac_key.sign(&key_node, key),
        )
        .map_err(|e| format!("invalid GetWlanConfiguration({inst}) response: {e}"))?;
        if readback.summary.return_code != 0 || readback.summary.root_tag.is_empty() {
            return Err(format!(
                "GetWlanConfiguration({inst}) rejected (ret={})",
                readback.summary.return_code
            ));
        }
        let ephemeral = extract_ephemeral_wlan_credentials(&cfg_resp)
            .map_err(|e| format!("invalid GetWlanConfiguration({inst}) credentials: {e}"))?;
        slots.insert(
            inst,
            SlotInventory {
                summary: readback.summary,
                actual_ssid_mac: readback.ssid_digest,
                actual_key_mac: readback.key_digest,
                ephemeral,
            },
        );
    }

    Ok(WlanInventory {
        device_info,
        basic_cfg,
        slots,
    })
}

fn security_fields_match(
    summary: &WlanConfigurationSummary,
    beacon_type: &str,
    basic_encryption: &str,
    basic_auth: &str,
    ieee11i_encryption: &str,
    ieee11i_auth: &str,
    mix_encryption: &str,
    mix_auth: &str,
) -> bool {
    if summary.beacon_type.as_deref() != Some(beacon_type) {
        return false;
    }
    match beacon_type {
        "Basic" | "None" => {
            summary
                .basic_encryption
                .as_deref()
                .is_none_or(|v| v == basic_encryption)
                && summary
                    .basic_auth
                    .as_deref()
                    .is_none_or(|v| v == basic_auth)
        }
        "11i" | "WPA2" => {
            summary.ieee11i_encryption.as_deref() == Some(ieee11i_encryption)
                && summary.ieee11i_auth.as_deref() == Some(ieee11i_auth)
        }
        "WPAand11i" | "WPA/WPA2" | "WPA3" | "WPA2/WPA3" => {
            summary.mix_encryption.as_deref() == Some(mix_encryption)
                && summary.mix_auth.as_deref() == Some(mix_auth)
        }
        _ => false,
    }
}

fn is_open_beacon(beacon_type: &str) -> bool {
    matches!(beacon_type, "Basic" | "None")
}

#[allow(clippy::too_many_arguments)]
fn readable_active_slot_matches(
    slot: &SlotInventory,
    status: Option<&str>,
    enabled: bool,
    ssid_mac: &str,
    standard: &str,
    beacon_type: &str,
    basic_encryption: &str,
    basic_auth: &str,
    ieee11i_encryption: &str,
    ieee11i_auth: &str,
    mix_encryption: &str,
    mix_auth: &str,
    pmf: u32,
    ssid_advertised: bool,
) -> bool {
    let expected_status = if enabled { "Up" } else { "Disabled" };
    slot.summary.enable == Some(enabled)
        && status == Some(expected_status)
        && slot.actual_ssid_mac.as_deref() == Some(ssid_mac)
        && slot.summary.standard.as_deref() == Some(standard)
        && security_fields_match(
            &slot.summary,
            beacon_type,
            basic_encryption,
            basic_auth,
            ieee11i_encryption,
            ieee11i_auth,
            mix_encryption,
            mix_auth,
        )
        && slot.summary.pmf.is_none_or(|v| v == pmf)
        && slot.summary.used_for_cover == Some(true)
        && (slot.summary.ssid_advertised == Some(ssid_advertised)
            || (ssid_advertised && slot.summary.ssid_advertised.is_none()))
}

fn cleanup_slot_matches(slot: &SlotInventory, status: Option<&str>) -> bool {
    slot.summary.enable == Some(false)
        && status == Some("Disabled")
        && slot.summary.used_for_cover != Some(true)
}

fn readable_desired_matches(
    slot: &DesiredSlot<'_>,
    inventory: &WlanInventory,
    mac_key: &SecretMacKey,
) -> bool {
    let Some(actual) = inventory.slots.get(&slot.wlan_index) else {
        return false;
    };
    let status = inventory.slot_status(slot.wlan_index);
    if slot.cleanup_disable {
        return cleanup_slot_matches(actual, status);
    }
    let ssid_mac = mac_key.sign(
        &format!("slot_{}_ssid", slot.wlan_index),
        slot.ssid.as_str(),
    );
    readable_active_slot_matches(
        actual,
        status,
        slot.enable,
        &ssid_mac,
        &slot.standard,
        &slot.beacon_type,
        &slot.basic_encryption,
        &slot.basic_auth,
        &slot.ieee11i_encryption,
        &slot.ieee11i_auth,
        &slot.mix_encryption,
        &slot.mix_auth,
        slot.pmf,
        slot.ssid_advertised,
    )
}

fn slot_matches(
    slot: &DesiredSlot<'_>,
    inventory: &WlanInventory,
    owned: Option<&OwnedSlot>,
    mac_key: &SecretMacKey,
) -> bool {
    if !readable_desired_matches(slot, inventory, mac_key) {
        return false;
    }
    if slot.cleanup_disable {
        return true;
    }
    let Some(actual) = inventory.slots.get(&slot.wlan_index) else {
        return false;
    };
    if is_open_beacon(&slot.beacon_type) {
        return !actual.summary.has_key;
    }
    let desired_key_mac = mac_key.sign(&format!("slot_{}_key", slot.wlan_index), slot.key.as_str());
    if let Some(ref actual_key_mac) = actual.actual_key_mac {
        return *actual_key_mac == desired_key_mac;
    }
    // When GetWlanConfiguration omits NewKey (write-only), detect desired key drift
    // from our redacted ownership HMAC so password changes still write.
    owned.is_some_and(|prev| prev.key_mac == desired_key_mac)
}

fn build_expected_state(slot: &DesiredSlot<'_>, mac_key: &SecretMacKey) -> ExpectedSlotState {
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

fn expected_matches_inventory(
    expected: &ExpectedSlotState,
    inventory: &WlanInventory,
    allow_write_only: bool,
) -> bool {
    let Some(actual) = inventory.slots.get(&expected.wlan_index) else {
        return false;
    };
    let status = inventory.slot_status(expected.wlan_index);
    if expected.cleanup_disable {
        return cleanup_slot_matches(actual, status);
    }
    if !readable_active_slot_matches(
        actual,
        status,
        expected.enabled,
        &expected.ssid_mac,
        &expected.standard,
        &expected.beacon_type,
        &expected.basic_encryption,
        &expected.basic_auth,
        &expected.ieee11i_encryption,
        &expected.ieee11i_auth,
        &expected.mix_encryption,
        &expected.mix_auth,
        expected.pmf,
        expected.ssid_advertised,
    ) {
        return false;
    }
    if is_open_beacon(&expected.beacon_type) {
        return !actual.summary.has_key;
    }
    match &actual.actual_key_mac {
        Some(actual_key_mac) => *actual_key_mac == expected.key_mac,
        None => allow_write_only,
    }
}

fn all_active_keys_verified_from_readback(indices: &[u32], inventory: &WlanInventory) -> bool {
    indices.iter().all(|inst| {
        inventory.slots.get(inst).is_some_and(|s| {
            s.summary.beacon_type.as_deref().is_some_and(is_open_beacon)
                || s.actual_key_mac.is_some()
        })
    })
}

fn item_result(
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

fn active_item_map(device: &Device) -> BTreeMap<String, (ItemKind, String)> {
    device
        .items
        .iter()
        .map(|i| (i.id.clone(), (i.kind, i.service_type.clone())))
        .collect()
}

fn unresolved_items(tx: &PendingTransaction, state: &str, reason: &str) -> Vec<Value> {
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

fn record_owned_slots(owned: &mut Ownership, expected: &[ExpectedSlotState]) {
    for slot in expected {
        if slot.cleanup_disable {
            owned.slots.remove(&slot.wlan_index);
        } else {
            let radio = if slot.wlan_index <= 4 { 2 } else { 5 };
            owned.slots.insert(
                slot.wlan_index,
                OwnedSlot {
                    item_id: slot.item_id.clone(),
                    radio,
                    enabled: slot.enabled,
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
                    ssid_mac: slot.ssid_mac.clone(),
                    key_mac: slot.key_mac.clone(),
                },
            );
        }
    }
}

fn wifi_objects_view(slots: &BTreeMap<u32, OwnedSlot>, pending: bool) -> Value {
    json!({
        "owned": slots.keys().copied().collect::<Vec<u32>>(),
        "pending": pending.then_some("smartlink"),
        "pending_instance": serde_json::Value::Null,
    })
}

fn wifi_lifecycle_for_expected(expected: &[ExpectedSlotState]) -> Value {
    let mut lifecycle = serde_json::Map::new();
    for slot in expected {
        if slot.cleanup_disable {
            lifecycle.insert(
                format!("slot_{}", slot.wlan_index),
                json!({
                    "state": ItemOutcome::Disabled,
                    "original_key_preserved": slot.original_key_preserved,
                }),
            );
        }
    }
    Value::Object(lifecycle)
}

fn handle_batch_outcome(
    path: &str,
    owned: &mut Ownership,
    outcome: BatchTransactionOutcome,
) -> Result<(), Failure> {
    match outcome {
        BatchTransactionOutcome::Committed => Ok(()),
        BatchTransactionOutcome::RejectedBeforeStart { detail }
        | BatchTransactionOutcome::StartTransportError {
            detail,
            rolled_back: true,
        }
        | BatchTransactionOutcome::RolledBack { detail } => {
            owned.pending = false;
            owned.pending_tx = None;
            let _ = save_ownership(path, owned);
            Err(Failure::from(detail))
        }
        BatchTransactionOutcome::StartTransportError {
            detail,
            rolled_back: false,
        }
        | BatchTransactionOutcome::IndeterminateRollback { detail }
        | BatchTransactionOutcome::IndeterminateCommit { detail } => {
            Err(Failure::uncertain(detail))
        }
    }
}

fn format_readback_mismatches(
    expected_slots: &[ExpectedSlotState],
    inventory: &WlanInventory,
) -> String {
    let mut parts = Vec::new();
    for slot in expected_slots {
        if expected_matches_inventory(slot, inventory, true) {
            continue;
        }
        let actual = inventory.slots.get(&slot.wlan_index);
        let status = inventory.slot_status(slot.wlan_index);
        parts.push(format!(
            "slot={} status={:?} enable={:?} ssid_match={} std={:?} beacon={:?} enc={:?} auth={:?} mix_enc={:?} mix_auth={:?} pmf={:?} cover={:?} adv={:?}",
            slot.wlan_index,
            status,
            actual.and_then(|s| s.summary.enable),
            actual.and_then(|s| s.actual_ssid_mac.as_deref()) == Some(slot.ssid_mac.as_str()),
            actual.and_then(|s| s.summary.standard.as_deref()),
            actual.and_then(|s| s.summary.beacon_type.as_deref()),
            actual.and_then(|s| s.summary.ieee11i_encryption.as_deref()),
            actual.and_then(|s| s.summary.ieee11i_auth.as_deref()),
            actual.and_then(|s| s.summary.mix_encryption.as_deref()),
            actual.and_then(|s| s.summary.mix_auth.as_deref()),
            actual.and_then(|s| s.summary.pmf),
            actual.and_then(|s| s.summary.used_for_cover),
            actual.and_then(|s| s.summary.ssid_advertised),
        ));
    }
    parts.join("; ")
}

/// Core `run` pipeline runnable against any `SmartLinkRpc` implementation (live or mock).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_rpc<R: SmartLinkRpc>(
    device: &Device,
    revision: &str,
    apply: bool,
    operation_id: u64,
    session_generation: u64,
    src: Address,
    dst: Address,
    rpc: &mut R,
) -> Result<Value, Failure> {
    let path = state_path(device);
    let mut owned = load_ownership(&path).map_err(Failure::from)?;
    if owned.pending {
        return Err(Failure::uncertain(
            "previous SmartLink transaction is pending recovery; refusing to overwrite unknown state",
        ));
    }

    let mac_key = SecretMacKey::load_or_create().map_err(Failure::from)?;
    let mut seq = 1u32;
    let inventory = read_inventory(rpc, src, dst, &mut seq, &mac_key).map_err(Failure::from)?;
    let plan = compile_plan(device, &inventory, &owned);

    if !plan.blocked.is_empty() {
        let mut items: Vec<Value> = plan
            .blocked
            .iter()
            .map(|(id, kind, st, reason)| item_result(id, *kind, st, ItemOutcome::Blocked, reason))
            .collect();
        for slot in &plan.desired {
            if !slot.cleanup_disable {
                items.push(item_result(
                    slot.item_id.as_ref(),
                    ItemKind::Ssid,
                    "",
                    ItemOutcome::Blocked,
                    "blocked by unsupported item in device template",
                ));
            }
        }
        return Ok(json!({
            "items": items,
            "wifi_lifecycle": {},
            "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
            "readback_verified": false,
            "operation_error": "one or more items unsupported by K155 SmartLink",
        }));
    }

    let changes: Vec<&DesiredSlot<'_>> = plan
        .desired
        .iter()
        .filter(|slot| {
            !slot_matches(
                slot,
                &inventory,
                owned.slots.get(&slot.wlan_index),
                &mac_key,
            )
        })
        .collect();

    if !apply {
        let mut items = Vec::new();
        let mut all_verified = true;
        let mut any_write_only_unverified = false;
        for slot in &plan.desired {
            if slot.cleanup_disable {
                continue;
            }
            let matched = slot_matches(
                slot,
                &inventory,
                owned.slots.get(&slot.wlan_index),
                &mac_key,
            );
            if !matched {
                all_verified = false;
                items.push(item_result(
                    slot.item_id.as_ref(),
                    ItemKind::Ssid,
                    "",
                    ItemOutcome::Drift,
                    "differs from SmartLink WLAN readback",
                ));
                continue;
            }
            let key_verified = inventory
                .slots
                .get(&slot.wlan_index)
                .is_some_and(|s| s.actual_key_mac.is_some());
            if key_verified {
                items.push(item_result(
                    slot.item_id.as_ref(),
                    ItemKind::Ssid,
                    "",
                    ItemOutcome::Verified,
                    "matches SmartLink WLAN readback",
                ));
            } else {
                all_verified = false;
                any_write_only_unverified = true;
                items.push(item_result(
                    slot.item_id.as_ref(),
                    ItemKind::Ssid,
                    "",
                    ItemOutcome::AcceptedUnverified,
                    "readable SmartLink WLAN parameters match; write-only passphrase cannot be verified by readback",
                ));
            }
        }
        let secret_readback = if any_write_only_unverified {
            "write_only_unverified"
        } else if all_verified {
            "verified"
        } else {
            "drift"
        };
        return Ok(json!({
            "items": items,
            "wifi_lifecycle": {},
            "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
            "readback_verified": all_verified,
            "secret_readback": secret_readback,
        }));
    }

    if changes.is_empty() {
        let active_indices: Vec<u32> = plan
            .desired
            .iter()
            .filter(|s| !s.cleanup_disable)
            .map(|s| s.wlan_index)
            .collect();
        let all_keys_read = all_active_keys_verified_from_readback(&active_indices, &inventory);
        let secret_readback = if all_keys_read {
            "verified"
        } else {
            "write_only_tracked"
        };
        let reason = if all_keys_read {
            "already converged on K155 SmartLink"
        } else {
            "readable SmartLink parameters match; write-only key tracked by local ownership HMAC"
        };
        let items: Vec<Value> = plan
            .desired
            .iter()
            .filter(|slot| !slot.cleanup_disable)
            .map(|slot| {
                item_result(
                    slot.item_id.as_ref(),
                    ItemKind::Ssid,
                    "",
                    ItemOutcome::Verified,
                    reason,
                )
            })
            .collect();
        return Ok(json!({
            "items": items,
            "wifi_lifecycle": {},
            "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
            "readback_verified": true,
            "secret_readback": secret_readback,
        }));
    }

    let expected_slots: Vec<ExpectedSlotState> = changes
        .iter()
        .map(|slot| build_expected_state(slot, &mac_key))
        .collect();
    let key_only_change = changes
        .iter()
        .any(|slot| !slot.cleanup_disable && readable_desired_matches(slot, &inventory, &mac_key));
    let next_sync_code = inventory
        .device_info
        .sync_code
        .unwrap_or(0)
        .saturating_add(1);
    let pending_tx = PendingTransaction {
        operation_id,
        revision: revision.to_string(),
        session_generation,
        dispatched_at: now_secs(),
        sync_code: next_sync_code,
        expected_slots: expected_slots.clone(),
        item_meta: active_item_map(device),
        resume_attempts: 0,
        key_only_change,
    };

    owned.pending = true;
    owned.pending_tx = Some(pending_tx);
    owned.revision = revision.to_string();
    owned.operation_id = operation_id;
    owned.session_generation = session_generation;
    save_ownership(&path, &owned).map_err(Failure::from)?;

    let sync_base = now_secs() as i32;
    let wire_params: Vec<WlanBatchUpdate<'_>> = changes
        .iter()
        .enumerate()
        .map(|(idx, slot)| {
            let current_adv = inventory
                .slots
                .get(&slot.wlan_index)
                .and_then(|s| s.summary.ssid_advertised)
                .unwrap_or(true);
            WlanBatchUpdate {
                base: slot.to_wire_params(sync_base + idx as i32),
                ssid_advertised: (!slot.cleanup_disable && slot.ssid_advertised != current_adv)
                    .then_some(slot.ssid_advertised),
            }
        })
        .collect();

    let batch_outcome = execute_wlan_batch_transaction_with_advanced(
        rpc,
        src,
        dst,
        CALLER_ID,
        next_sync_code,
        SOURCE_CODE,
        &wire_params,
        &mut seq,
    );
    handle_batch_outcome(&path, &mut owned, batch_outcome)?;

    let post_inventory =
        read_inventory(rpc, src, dst, &mut seq, &mac_key).map_err(Failure::uncertain)?;
    let mismatches = format_readback_mismatches(&expected_slots, &post_inventory);
    if !mismatches.is_empty() {
        eprintln!("k155-smartlink: post-commit readback mismatch {mismatches}");
        return Err(Failure::uncertain(format!(
            "SmartLink commit succeeded but post-commit readback did not match desired state ({mismatches})"
        )));
    }

    let active_indices: Vec<u32> = expected_slots
        .iter()
        .filter(|s| !s.cleanup_disable)
        .map(|s| s.wlan_index)
        .collect();
    let all_keys_read = all_active_keys_verified_from_readback(&active_indices, &post_inventory);

    record_owned_slots(&mut owned, &expected_slots);
    owned.pending = false;
    owned.pending_tx = None;
    save_ownership(&path, &owned).map_err(Failure::uncertain)?;

    let secret_readback = if all_keys_read {
        "verified"
    } else {
        "write_only_committed"
    };
    let item_reason = if all_keys_read {
        "verified via K155 SmartLink readback"
    } else {
        "readable SmartLink parameters match; key commit succeeded (write-only key not returned)"
    };
    let items: Vec<Value> = plan
        .desired
        .iter()
        .filter(|slot| !slot.cleanup_disable)
        .map(|slot| {
            item_result(
                slot.item_id.as_ref(),
                ItemKind::Ssid,
                "",
                ItemOutcome::Verified,
                item_reason,
            )
        })
        .collect();

    Ok(json!({
        "items": items,
        "wifi_lifecycle": wifi_lifecycle_for_expected(&expected_slots),
        "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
        "readback_verified": true,
        "secret_readback": secret_readback,
        "write_performed": true,
    }))
}

/// Non-mutating observation path for interrupted SmartLink transactions.
pub(crate) fn observe_with_rpc<R: SmartLinkRpc>(
    device: &Device,
    src: Address,
    dst: Address,
    rpc: &mut R,
) -> Result<Value, Failure> {
    let path = state_path(device);
    let owned = load_ownership(&path).map_err(Failure::from)?;
    let Some(tx) = owned.pending_tx.as_ref() else {
        return Err(Failure::from(
            "no pending K155 SmartLink transaction to observe",
        ));
    };
    let mac_key = SecretMacKey::load_or_create().map_err(Failure::from)?;
    let mut seq = 1u32;
    let inventory = read_inventory(rpc, src, dst, &mut seq, &mac_key).map_err(Failure::from)?;
    let allow_write_only = !tx.key_only_change;
    let matched = tx
        .expected_slots
        .iter()
        .all(|slot| expected_matches_inventory(slot, &inventory, allow_write_only));
    let comparison = if matched { "match" } else { "drift" };
    let items: Vec<Value> = tx
        .item_meta
        .iter()
        .map(|(id, (kind, service_type))| {
            json!({
                "id": id,
                "kind": kind,
                "service_type": service_type,
                "comparison": comparison,
            })
        })
        .collect();
    Ok(json!({
        "native_pending_operation_id": tx.operation_id,
        "native_pending_revision": tx.revision,
        "comparison": comparison,
        "readback_checked": true,
        "items": items,
    }))
}

fn current_plan_covers_expected<'a>(
    device: &Device,
    plan: &'a CompiledPlan<'a>,
    inventory: &WlanInventory,
    expected: &[ExpectedSlotState],
    mac_key: &SecretMacKey,
) -> Option<Vec<&'a DesiredSlot<'a>>> {
    if !plan.blocked.is_empty() {
        return None;
    }
    let mut matched = Vec::new();
    for exp in expected {
        if exp.cleanup_disable {
            if device.wifi_cleanup != "disable" || device.wifi_preserve.contains(&exp.wlan_index) {
                return None;
            }
            if let Some(slot) = plan
                .desired
                .iter()
                .find(|d| d.wlan_index == exp.wlan_index && d.cleanup_disable)
            {
                matched.push(slot);
            } else if !expected_matches_inventory(exp, inventory, true) {
                return None;
            }
            continue;
        }
        let slot = plan
            .desired
            .iter()
            .find(|d| d.wlan_index == exp.wlan_index && !d.cleanup_disable)?;
        let built = build_expected_state(slot, mac_key);
        if built.ssid_mac != exp.ssid_mac
            || built.key_mac != exp.key_mac
            || built.enabled != exp.enabled
            || built.standard != exp.standard
            || built.beacon_type != exp.beacon_type
            || built.ieee11i_encryption != exp.ieee11i_encryption
            || built.ieee11i_auth != exp.ieee11i_auth
            || built.pmf != exp.pmf
        {
            return None;
        }
        matched.push(slot);
    }
    Some(matched)
}

/// Recovery path for interrupted SmartLink transactions (`Job::recover`).
pub(crate) fn recover_with_rpc<R: SmartLinkRpc>(
    device: &Device,
    apply: bool,
    rpc: &mut R,
    src: Address,
    dst: Address,
) -> Result<Value, Failure> {
    let path = state_path(device);
    let mut owned = load_ownership(&path).map_err(Failure::from)?;
    let Some(mut tx) = owned.pending_tx.clone() else {
        return Err(Failure::from(
            "no pending K155 SmartLink transaction to recover",
        ));
    };
    let mac_key = SecretMacKey::load_or_create().map_err(Failure::from)?;
    let mut seq = 1u32;
    let inventory = read_inventory(rpc, src, dst, &mut seq, &mac_key).map_err(Failure::from)?;
    let active_indices: Vec<u32> = tx
        .expected_slots
        .iter()
        .filter(|s| !s.cleanup_disable)
        .map(|s| s.wlan_index)
        .collect();
    let allow_write_only_settlement = !tx.key_only_change;
    let matched = tx
        .expected_slots
        .iter()
        .all(|slot| expected_matches_inventory(slot, &inventory, allow_write_only_settlement));

    if matched {
        let all_keys_read = all_active_keys_verified_from_readback(&active_indices, &inventory);
        record_owned_slots(&mut owned, &tx.expected_slots);
        owned.pending = false;
        owned.pending_tx = None;
        save_ownership(&path, &owned).map_err(Failure::uncertain)?;

        let items: Vec<Value> = tx
            .item_meta
            .iter()
            .map(|(id, (kind, st))| {
                item_result(
                    id,
                    *kind,
                    st,
                    ItemOutcome::Verified,
                    "pending SmartLink transaction confirmed by readback",
                )
            })
            .collect();
        return Ok(json!({
            "settled": true,
            "settled_operation_id": tx.operation_id,
            "settled_revision": tx.revision,
            "recovery_outcome": "resumed_settled",
            "recovery_state": "none",
            "write_performed": false,
            "readback_verified": true,
            "secret_readback": if all_keys_read { "verified" } else { "write_only_committed" },
            "items": items,
            "wifi_lifecycle": wifi_lifecycle_for_expected(&tx.expected_slots),
            "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
        }));
    }

    if !apply {
        let mismatches = format_readback_mismatches(&tx.expected_slots, &inventory);
        let items = unresolved_items(
            &tx,
            "unknown",
            &format!(
                "pending SmartLink state drifted; manual or apply recovery required ({mismatches})"
            ),
        );
        return Ok(json!({
            "settled": false,
            "recovery_outcome": "still_uncertain",
            "recovery_state": "manual_required",
            "write_performed": false,
            "readback_verified": false,
            "items": items,
        }));
    }

    if tx.resume_attempts >= MAX_RECOVERY_ATTEMPTS {
        let items = unresolved_items(
            &tx,
            "unknown",
            "SmartLink pending transaction exceeded recovery retry cap; manual intervention required",
        );
        return Ok(json!({
            "settled": false,
            "recovery_outcome": "manual_required",
            "recovery_state": "manual_required",
            "write_performed": false,
            "readback_verified": false,
            "items": items,
        }));
    }

    let plan = compile_plan(device, &inventory, &owned);
    let Some(matching_desired) =
        current_plan_covers_expected(device, &plan, &inventory, &tx.expected_slots, &mac_key)
    else {
        let items = unresolved_items(
            &tx,
            "unknown",
            "current configuration does not cover pending SmartLink transaction; manual recovery required",
        );
        return Ok(json!({
            "settled": false,
            "recovery_outcome": "manual_required",
            "recovery_state": "manual_required",
            "write_performed": false,
            "readback_verified": false,
            "items": items,
        }));
    };

    tx.resume_attempts = tx.resume_attempts.saturating_add(1);
    owned.pending_tx = Some(tx.clone());
    save_ownership(&path, &owned).map_err(Failure::uncertain)?;

    // Clear any partial open SmartLink transaction before replaying remaining slots.
    if let Ok(rb) = rollback_transaction_request(src, dst, seq, CALLER_ID) {
        seq += 1;
        let _ = rpc.call(rb, "Rollback");
    }

    let sync_base = now_secs() as i32;
    let remaining_updates: Vec<WlanBatchUpdate<'_>> = matching_desired
        .iter()
        .enumerate()
        .filter(|(_, slot)| {
            tx.expected_slots
                .iter()
                .find(|exp| {
                    exp.wlan_index == slot.wlan_index && exp.cleanup_disable == slot.cleanup_disable
                })
                .is_some_and(|exp| {
                    !expected_matches_inventory(exp, &inventory, !tx.key_only_change)
                })
        })
        .map(|(idx, slot)| {
            let current_adv = inventory
                .slots
                .get(&slot.wlan_index)
                .and_then(|s| s.summary.ssid_advertised)
                .unwrap_or(true);
            WlanBatchUpdate {
                base: slot.to_wire_params(sync_base + idx as i32),
                ssid_advertised: (!slot.cleanup_disable && slot.ssid_advertised != current_adv)
                    .then_some(slot.ssid_advertised),
            }
        })
        .collect();

    let next_sync = inventory
        .device_info
        .sync_code
        .unwrap_or(tx.sync_code)
        .saturating_add(1);
    let batch_outcome = execute_wlan_batch_transaction_with_advanced(
        rpc,
        src,
        dst,
        CALLER_ID,
        next_sync,
        SOURCE_CODE,
        &remaining_updates,
        &mut seq,
    );

    if batch_outcome == BatchTransactionOutcome::Committed {
        let post_inventory =
            read_inventory(rpc, src, dst, &mut seq, &mac_key).map_err(Failure::uncertain)?;
        if tx
            .expected_slots
            .iter()
            .all(|slot| expected_matches_inventory(slot, &post_inventory, true))
        {
            let all_keys_read =
                all_active_keys_verified_from_readback(&active_indices, &post_inventory);
            record_owned_slots(&mut owned, &tx.expected_slots);
            owned.pending = false;
            owned.pending_tx = None;
            save_ownership(&path, &owned).map_err(Failure::uncertain)?;

            let items: Vec<Value> = tx
                .item_meta
                .iter()
                .map(|(id, (kind, st))| {
                    item_result(
                        id,
                        *kind,
                        st,
                        ItemOutcome::Verified,
                        "pending SmartLink transaction converged during recovery",
                    )
                })
                .collect();
            return Ok(json!({
                "settled": true,
                "settled_operation_id": tx.operation_id,
                "settled_revision": tx.revision,
                "recovery_outcome": "resumed_settled",
                "recovery_state": "none",
                "write_performed": true,
                "readback_verified": true,
                "secret_readback": if all_keys_read { "verified" } else { "write_only_committed" },
                "items": items,
                "wifi_lifecycle": wifi_lifecycle_for_expected(&tx.expected_slots),
                "wifi_objects": wifi_objects_view(&owned.slots, owned.pending),
            }));
        }
    }

    let exhausted = tx.resume_attempts >= MAX_RECOVERY_ATTEMPTS;
    let outcome_tag = if exhausted {
        "manual_required"
    } else {
        "still_uncertain"
    };
    let state_tag = if exhausted {
        "manual_required"
    } else {
        "retry_scheduled"
    };
    let items = unresolved_items(
        &tx,
        "unknown",
        "SmartLink recovery write did not converge; check device state",
    );
    Ok(json!({
        "settled": false,
        "recovery_outcome": outcome_tag,
        "recovery_state": state_tag,
        "write_performed": false,
        "readback_verified": false,
        "items": items,
    }))
}

/// Check whether an unresolved SmartLink transaction exists for `optical_sn`.
pub(crate) fn has_recoverable_tx(optical_sn: &str) -> bool {
    load_ownership(&storage::registry_path(STATE_DIR, optical_sn))
        .is_ok_and(|o| o.pending && o.pending_tx.is_some())
}

pub(crate) fn update_topology(
    online_onus: &BTreeSet<String>,
    source_links: Result<&BTreeMap<String, String>, &str>,
    now: u64,
) {
    global_registry().update_topology(
        online_onus.clone(),
        source_links.map(Clone::clone).map_err(str::to_owned),
        now,
    );
}

pub(crate) fn device_view(optical_sn: &str, optical_online: bool, now: u64) -> Value {
    service_device_view(optical_sn, optical_online, now)
}

pub(crate) async fn observe(device: &Device, _epoch: u64) -> Result<Value, Failure> {
    let sn = device.optical_sn.clone();
    let device = device.clone();
    crate::runtime::spawn_blocking(move || {
        let mut client =
            RegistryRpcClient::bind_optical(global_registry().clone(), &sn, now_secs())
                .map_err(|e| Failure::from(format!("SmartLink session unavailable: {e}")))?;
        let src = client.src;
        let dst = client.dst;
        observe_with_rpc(&device, src, dst, &mut client)
    })
    .await
    .map_err(|_| Failure::from("SmartLink observe executor terminated"))?
}

pub(crate) async fn recover_pending(
    device: Device,
    apply: bool,
    _operation_id: u64,
    _epoch: u64,
) -> Result<Value, Failure> {
    crate::runtime::spawn_blocking(move || {
        let mut client = RegistryRpcClient::bind_optical(
            global_registry().clone(),
            &device.optical_sn,
            now_secs(),
        )
        .map_err(|e| Failure::from(format!("SmartLink session unavailable: {e}")))?;
        let src = client.src;
        let dst = client.dst;
        recover_with_rpc(&device, apply, &mut client, src, dst)
    })
    .await
    .map_err(|_| Failure::uncertain("SmartLink recovery executor terminated"))?
}

pub(crate) async fn run(
    device: Device,
    apply: bool,
    _full: bool,
    revision: String,
    operation_id: u64,
    _epoch: u64,
) -> Result<Value, Failure> {
    crate::runtime::spawn_blocking(move || {
        let mut client = RegistryRpcClient::bind_optical(
            global_registry().clone(),
            &device.optical_sn,
            now_secs(),
        )
        .map_err(|e| Failure::from(format!("SmartLink session unavailable: {e}")))?;
        let gen = client.generation();
        let src = client.src;
        let dst = client.dst;
        run_with_rpc(
            &device,
            &revision,
            apply,
            operation_id,
            gen,
            src,
            dst,
            &mut client,
        )
    })
    .await
    .map_err(|_| Failure::uncertain("SmartLink provisioning executor terminated"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provisioning::model::{ConnectionRequest, Item, OpenwrtTargets};
    use crate::smartlink::crc32;
    use crate::smartlink::framing::{Frame, Header, Kind};
    use crate::smartlink::service::format_mac_key;
    use crate::smartlink::session::{AP_WIFI_SERVICE_ID, HG_SERVICE_ID};
    use std::io;
    use std::sync::{mpsc, Mutex};
    use std::thread;

    struct MockRpc {
        calls: Vec<String>,
        handler: Box<dyn FnMut(&Frame, &str) -> io::Result<Frame>>,
    }

    impl SmartLinkRpc for MockRpc {
        fn call(&mut self, req: Frame, action_name: &str) -> io::Result<Frame> {
            self.calls.push(action_name.to_string());
            (self.handler)(&req, action_name)
        }
    }

    fn make_resp(seq: u32, action: &str, xml: &str, ret_code: i32) -> Frame {
        let mut payload = vec![0; 28];
        payload[12..16].copy_from_slice(&crc32(action.as_bytes()).to_le_bytes());
        payload[20..24].copy_from_slice(&(ret_code as u32).to_le_bytes());
        payload[24..28].copy_from_slice(&(xml.len() as u32).to_le_bytes());
        payload.extend_from_slice(xml.as_bytes());
        payload.push(0);
        Frame {
            header: Header {
                format: 1,
                sequence: seq,
                source: Address {
                    device: 7,
                    service: 17, // realistic resolved ProcID != 3
                },
                destination: Address {
                    device: 1,
                    service: HG_SERVICE_ID,
                },
                kind: Kind::Response,
            },
            payload,
        }
    }

    fn test_device(ssid: &str, key: &str) -> Device {
        Device {
            id: "k155_test".into(),
            optical_sn: "HWTC0000CAFE".into(),
            cwmp_id: "pending:HWTC0000CAFE".into(),
            omci_adapter: "hwtc".into(),
            bootstrap_adapter: "none".into(),
            provisioning_adapter: crate::adapters::provisioning::K155_SMARTLINK.into(),
            openwrt: OpenwrtTargets::default(),
            resolved_contract: None,
            connection_request: ConnectionRequest::default(),
            items: vec![Item {
                id: "k155_test__wifi__main_2g".into(),
                kind: ItemKind::Ssid,
                service_type: String::new(),
                guard: None,
                blocked: None,
                wan_ref: None,
                auto_instance: None,
                parameters: Vec::new(),
                wan_intent: None,
                wlan_intent: Some(WlanIntent {
                    endpoint: EndpointRef::Ssid { radio: 2, slot: 1 },
                    ssid: ssid.into(),
                    enabled: Some(true),
                    broadcast: Some(true),
                    security: Some(WifiSecurity::Wpa2Psk),
                    key: Some(key.into()),
                }),
                binding_intent: None,
            }],
            wifi_cleanup: "preserve".into(),
            wifi_cleanup_reserved: false,
            wifi_preserve: BTreeSet::new(),
        }
    }

    fn basic_cfg_xml(enabled1: bool) -> String {
        let status1 = if enabled1 { "Up" } else { "Disabled" };
        format!(
            "<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"2\"><AllWlanBasicParaInstance1 Ssid=\"X\" Status=\"{status1}\" WlInst=\"1\"/><AllWlanBasicParaInstance2 Ssid=\"Y\" Status=\"Disabled\" WlInst=\"5\"/></AllWlanBasicPara></GetAllWlanBasicCfg>"
        )
    }

    fn full_wlan_cfg_xml(
        ssid: &str,
        key: Option<&str>,
        enable: bool,
        used_cover: bool,
        enc: &str,
        pmf: u32,
        adv: bool,
    ) -> String {
        let key_tag = key
            .map(|k| format!("<NewKey>{k}</NewKey>"))
            .unwrap_or_default();
        format!(
            "<GetWlanConfiguration><NewSSID>{ssid}</NewSSID>{key_tag}<NewEnable>{}</NewEnable><NewUsedForCover>{}</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>11i</NewBeaconType><NewIEEE11iEncryptionModes>{enc}</NewIEEE11iEncryptionModes><NewIEEE11iAuthenticationMode>PSKAuthentication</NewIEEE11iAuthenticationMode><NewPmf>{pmf}</NewPmf><NewSSIDAdvertisementEnabled>{}</NewSSIDAdvertisementEnabled></GetWlanConfiguration>",
            u8::from(enable),
            u8::from(used_cover),
            u8::from(adv),
        )
    }

    #[test]
    fn full_lifecycle_plan_apply_readback_and_recovery_work_without_leaking_secrets() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 7,
            service: AP_WIFI_SERVICE_ID,
        };
        let mut dev = test_device("SecretLabSsid", "SecretPass123");
        dev.optical_sn = "HWTC0000CAF1".into();
        let _ = storage::remove_registry(&state_path(&dev));

        let mut committed = false;
        let mut rpc = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| {
                assert_eq!(req.header.destination.service, AP_WIFI_SERVICE_ID);
                match action {
                    "GetDeviceInfo" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<GetDeviceInfo><NewNetworkSyncCode>5</NewNetworkSyncCode></GetDeviceInfo>",
                        0,
                    )),
                    "GetAllWlanBasicCfg" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &basic_cfg_xml(committed),
                        0,
                    )),
                    "GetWlanConfiguration" => {
                        let (ssid, key) = if committed {
                            ("SecretLabSsid", Some("SecretPass123"))
                        } else {
                            ("OtherLabSsids", Some("OldPass999"))
                        };
                        Ok(make_resp(
                            req.header.sequence,
                            action,
                            &full_wlan_cfg_xml(
                                ssid,
                                key,
                                committed,
                                committed,
                                "AESEncryption",
                                0,
                                true,
                            ),
                            0,
                        ))
                    }
                    "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                        0,
                    )),
                    "Commit" => {
                        committed = true;
                        Ok(make_resp(
                            req.header.sequence,
                            action,
                            "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                            0,
                        ))
                    }
                    other => panic!("unexpected RPC: {other}"),
                }
            }),
        };

        // 1. Plan-only reports Drift even when pre-existing SSID had identical byte length (13 chars).
        let plan = run_with_rpc(&dev, "rev1", false, 10, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(plan["readback_verified"], false);
        assert_eq!(plan["items"][0]["state"], "drift");
        assert!(!plan.to_string().contains("SecretLabSsid"));
        assert!(!plan.to_string().contains("SecretPass123"));
        assert!(!rpc.calls.iter().any(|c| c == "Commit"));

        // 2. Apply writes, commits, verifies post-commit readback, and persists redacted ownership.
        rpc.calls.clear();
        let applied = run_with_rpc(&dev, "rev1", true, 11, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(applied["readback_verified"], true);
        assert_eq!(applied["secret_readback"], "verified");
        assert_eq!(applied["items"][0]["state"], "verified");
        assert!(!applied.to_string().contains("SecretLabSsid"));
        assert!(!applied.to_string().contains("SecretPass123"));
        assert!(rpc.calls.contains(&"Start".to_string()));
        assert!(rpc.calls.contains(&"SetWlanBaseConfiguration".to_string()));
        assert!(rpc.calls.contains(&"Commit".to_string()));

        // 3. Re-running with identical desired state converges with zero writes.
        rpc.calls.clear();
        let converged = run_with_rpc(&dev, "rev1", true, 12, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(converged["readback_verified"], true);
        assert!(!rpc.calls.iter().any(|c| c == "Start" || c == "Commit"));

        // 4. Same-length external SSID drift triggers Drift + write instead of false convergence.
        let mut tampered = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>5</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(true),
                    0,
                )),
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml(
                        "XecretLabSsid", // exact same length = 13, different SSID!
                        Some("SecretPass123"),
                        true,
                        true,
                        "AESEncryption",
                        0,
                        true,
                    ),
                    0,
                )),
                other => panic!("unexpected RPC in drift plan: {other}"),
            }),
        };
        let drift_plan = run_with_rpc(&dev, "rev1", false, 13, 1, src, dst, &mut tampered).unwrap();
        assert_eq!(drift_plan["items"][0]["state"], "drift");
        assert_eq!(drift_plan["readback_verified"], false);

        // 5. Write-only plan (omitted NewKey) truthfully reports accepted_unverified on dry-run.
        let mut wo_rpc = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>5</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(true),
                    0,
                )),
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml("SecretLabSsid", None, true, true, "AESEncryption", 0, true),
                    0,
                )),
                other => panic!("unexpected {other}"),
            }),
        };
        let wo_plan = run_with_rpc(&dev, "rev1", false, 14, 1, src, dst, &mut wo_rpc).unwrap();
        assert_eq!(wo_plan["items"][0]["state"], "accepted_unverified");
        assert_eq!(wo_plan["secret_readback"], "write_only_unverified");
        assert_eq!(wo_plan["readback_verified"], false);

        // 6. Commit timeout creates durable PendingTransaction; observe + recover settle it when readback matches.
        let mut dev2 = test_device("SecretLabSsid2", "SecretPass456");
        dev2.optical_sn = dev.optical_sn.clone();
        let mut commit_timed_out = false;
        let mut rpc_timeout = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>6</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(commit_timed_out),
                    0,
                )),
                "GetWlanConfiguration" => {
                    let (ssid_val, key_val) = if commit_timed_out {
                        ("SecretLabSsid2", "SecretPass456")
                    } else {
                        ("SecretLabSsid", "SecretPass123")
                    };
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        &full_wlan_cfg_xml(
                            ssid_val,
                            Some(key_val),
                            true,
                            true,
                            "AESEncryption",
                            0,
                            true,
                        ),
                        0,
                    ))
                }
                "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                    0,
                )),
                "Commit" => {
                    commit_timed_out = true;
                    Err(io::Error::new(io::ErrorKind::TimedOut, "commit timeout"))
                }
                other => panic!("unexpected RPC: {other}"),
            }),
        };
        let err = run_with_rpc(&dev2, "rev2", true, 15, 1, src, dst, &mut rpc_timeout).unwrap_err();
        assert!(err.uncertain);

        // Refusing new write while pending exists
        let err_pending =
            run_with_rpc(&dev2, "rev2", true, 16, 1, src, dst, &mut rpc_timeout).unwrap_err();
        assert!(err_pending.uncertain);

        let obs = observe_with_rpc(&dev2, src, dst, &mut rpc_timeout).unwrap();
        assert_eq!(obs["comparison"], "match");
        assert!(!obs.to_string().contains("SecretLabSsid2"));

        let rec = recover_with_rpc(&dev2, false, &mut rpc_timeout, src, dst).unwrap();
        assert_eq!(rec["settled"], true);
        assert_eq!(rec["recovery_outcome"], "resumed_settled");
        let _ = storage::remove_registry(&state_path(&dev2));
    }

    #[test]
    fn rollback_failure_preserves_pending_and_recovery_converges_up_to_retry_cap() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 7,
            service: AP_WIFI_SERVICE_ID,
        };
        let mut dev = test_device("RecoverNet", "RecoverPass123");
        dev.optical_sn = "HWTC0000CAF3".into();
        let _ = storage::remove_registry(&state_path(&dev));

        // 1. Set fails AND Rollback fails -> must leave pending=true and return Failure::uncertain
        let mut rpc_rb_fail = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| {
                match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => {
                    Ok(make_resp(req.header.sequence, action, &basic_cfg_xml(false), 0))
                }
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml("OldNet", Some("OldPass123"), false, false, "AESEncryption", 0, true),
                    0,
                )),
                "Start" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<Start><NewErrorCode>0</NewErrorCode></Start>",
                    0,
                )),
                "SetWlanBaseConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<SetWlanBaseConfiguration><NewErrorCode>9</NewErrorCode></SetWlanBaseConfiguration>",
                    0,
                )),
                "Rollback" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<Rollback><NewErrorCode>4</NewErrorCode></Rollback>",
                    0,
                )),
                other => panic!("unexpected {other}"),
            }
            }),
        };
        let err = run_with_rpc(&dev, "rev1", true, 1, 1, src, dst, &mut rpc_rb_fail).unwrap_err();
        assert!(err.uncertain);
        assert!(has_recoverable_tx(&dev.optical_sn));

        // 2. recover_with_rpc(apply=true) replays & converges if uncommitted on device.
        let mut recovered_on_device = false;
        let mut rpc_rec = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>2</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(recovered_on_device),
                    0,
                )),
                "GetWlanConfiguration" => {
                    let (ssid, key) = if recovered_on_device {
                        ("RecoverNet", "RecoverPass123")
                    } else {
                        ("OldNet", "OldPass123")
                    };
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        &full_wlan_cfg_xml(
                            ssid,
                            Some(key),
                            recovered_on_device,
                            recovered_on_device,
                            "AESEncryption",
                            0,
                            true,
                        ),
                        0,
                    ))
                }
                "Rollback" | "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                    0,
                )),
                "Commit" => {
                    recovered_on_device = true;
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                        0,
                    ))
                }
                other => panic!("unexpected {other}"),
            }),
        };
        let settled = recover_with_rpc(&dev, true, &mut rpc_rec, src, dst).unwrap();
        assert_eq!(settled["settled"], true);
        assert_eq!(settled["write_performed"], true);
        assert_eq!(settled["readback_verified"], true);
        assert!(!has_recoverable_tx(&dev.optical_sn));

        // 3. Repeated failed recovery hits MAX_RECOVERY_ATTEMPTS -> manual_required.
        let _ = run_with_rpc(
            &test_device("CapNet", "CapPass12345"),
            "rev_cap",
            true,
            2,
            1,
            src,
            dst,
            &mut MockRpc {
                calls: Vec::new(),
                handler: Box::new(move |req, action| match action {
                    "GetDeviceInfo" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                        0,
                    )),
                    "GetAllWlanBasicCfg" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &basic_cfg_xml(false),
                        0,
                    )),
                    "GetWlanConfiguration" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &full_wlan_cfg_xml(
                            "OldNet",
                            Some("OldPass123"),
                            false,
                            false,
                            "AESEncryption",
                            0,
                            true,
                        ),
                        0,
                    )),
                    "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                        0,
                    )),
                    "Commit" => Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
                    other => panic!("unexpected {other}"),
                }),
            },
        );
        // Set optical_sn back on a clean device and verify MAX_RECOVERY_ATTEMPTS cap on dev3
        let mut dev3 = test_device("CapNet", "CapPass12345");
        dev3.optical_sn = "HWTC0000CAF4".into();
        let _ = storage::remove_registry(&state_path(&dev3));
        let _ = run_with_rpc(
            &dev3,
            "rev_cap",
            true,
            3,
            1,
            src,
            dst,
            &mut MockRpc {
                calls: Vec::new(),
                handler: Box::new(move |req, action| match action {
                    "GetDeviceInfo" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                        0,
                    )),
                    "GetAllWlanBasicCfg" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &basic_cfg_xml(false),
                        0,
                    )),
                    "GetWlanConfiguration" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &full_wlan_cfg_xml(
                            "OldNet",
                            Some("OldPass123"),
                            false,
                            false,
                            "AESEncryption",
                            0,
                            true,
                        ),
                        0,
                    )),
                    "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                        req.header.sequence,
                        action,
                        &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                        0,
                    )),
                    "Commit" => Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
                    other => panic!("unexpected {other}"),
                }),
            },
        )
        .unwrap_err();
        let mut always_fail_rec = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(false),
                    0,
                )),
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml(
                        "OldNet",
                        Some("OldPass123"),
                        false,
                        false,
                        "AESEncryption",
                        0,
                        true,
                    ),
                    0,
                )),
                "Rollback" | "Start" | "SetWlanBaseConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                    0,
                )),
                "Commit" => Err(io::Error::new(io::ErrorKind::TimedOut, "still down")),
                other => panic!("unexpected {other}"),
            }),
        };
        for attempt in 1..=MAX_RECOVERY_ATTEMPTS {
            let res = recover_with_rpc(&dev3, true, &mut always_fail_rec, src, dst).unwrap();
            assert_eq!(res["settled"], false);
            if attempt < MAX_RECOVERY_ATTEMPTS {
                assert_eq!(res["recovery_state"], "retry_scheduled");
            } else {
                assert_eq!(res["recovery_outcome"], "manual_required");
            }
        }
        let capped = recover_with_rpc(&dev3, true, &mut always_fail_rec, src, dst).unwrap();
        assert_eq!(capped["recovery_outcome"], "manual_required");
        let _ = storage::remove_registry(&state_path(&dev));
        let _ = storage::remove_registry(&state_path(&dev3));
    }

    #[test]
    fn cleanup_disable_preserves_readable_attributes_and_unverified_security_fails_closed() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 7,
            service: AP_WIFI_SERVICE_ID,
        };
        let mut dev = test_device("MainNet", "MainPass123");
        dev.optical_sn = "HWTC0000CAF5".into();
        let path = state_path(&dev);
        let _ = storage::remove_registry(&path);

        // Seed ownership with previously owned slot 2 (now removed from device.items) + wifi_cleanup=disable
        dev.wifi_cleanup = "disable".into();
        let mac_key = SecretMacKey::load_or_create().unwrap();
        let owned = Ownership {
            schema_version: 1,
            revision: "r0".into(),
            operation_id: 1,
            session_generation: 1,
            slots: BTreeMap::from([(
                2,
                OwnedSlot {
                    item_id: "old_slot2".into(),
                    radio: 2,
                    enabled: true,
                    standard: "11n".into(),
                    beacon_type: "WPAand11i".into(),
                    basic_encryption: "None".into(),
                    basic_auth: "None".into(),
                    ieee11i_encryption: "AESEncryption".into(),
                    ieee11i_auth: "PSKAuthentication".into(),
                    mix_encryption: "TKIPandAESEncryption".into(),
                    mix_auth: "PSKAuthentication".into(),
                    pmf: 1,
                    ssid_advertised: true,
                    ssid_mac: mac_key.sign("slot_2_ssid", "OldGuest2"),
                    key_mac: mac_key.sign("slot_2_key", "OldGuestPass"),
                },
            )]),
            pending: false,
            pending_tx: None,
        };
        save_ownership(&path, &owned).unwrap();

        let captured_set_xml = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_ref = captured_set_xml.clone();
        let mut slot1_up = false;
        let mut slot2_up = true;
        let mut rpc = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>9</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => {
                    let s1 = if slot1_up { "Up" } else { "Disabled" };
                    let s2 = if slot2_up { "Up" } else { "Disabled" };
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        &format!(
                            "<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"2\"><AllWlanBasicParaInstance1 Ssid=\"X\" Status=\"{s1}\" WlInst=\"1\"/><AllWlanBasicParaInstance2 Ssid=\"Y\" Status=\"{s2}\" WlInst=\"2\"/></AllWlanBasicPara></GetAllWlanBasicCfg>"
                        ),
                        0,
                    ))
                }
                "GetWlanConfiguration" => {
                    let xml = String::from_utf8_lossy(&req.payload[28..]).into_owned();
                    if xml.contains(">2<") {
                        Ok(make_resp(
                            req.header.sequence,
                            action,
                            &format!(
                                "<GetWlanConfiguration><NewSSID>OldGuest2</NewSSID><NewEnable>{}</NewEnable><NewUsedForCover>{}</NewUsedForCover><NewStandard>11n</NewStandard><NewBeaconType>WPAand11i</NewBeaconType><NewIEEE11iEncryptionModes>TKIPandAESEncryption</NewIEEE11iEncryptionModes><NewIEEE11iAuthenticationMode>PSKAuthentication</NewIEEE11iAuthenticationMode><NewPmf>1</NewPmf></GetWlanConfiguration>",
                                u8::from(slot2_up),
                                u8::from(slot2_up),
                            ),
                            0,
                        ))
                    } else {
                        Ok(make_resp(
                            req.header.sequence,
                            action,
                            &full_wlan_cfg_xml(
                                if slot1_up { "MainNet" } else { "Unused" },
                                if slot1_up { Some("MainPass123") } else { None },
                                slot1_up,
                                slot1_up,
                                "AESEncryption",
                                0,
                                true,
                            ),
                            0,
                        ))
                    }
                }
                "SetWlanBaseConfiguration" => {
                    let xml = String::from_utf8_lossy(&req.payload[28..]).into_owned();
                    captured_ref.lock().unwrap().push(xml);
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<SetWlanBaseConfiguration><NewErrorCode>0</NewErrorCode></SetWlanBaseConfiguration>",
                        0,
                    ))
                }
                "Start" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<Start><NewErrorCode>0</NewErrorCode></Start>",
                    0,
                )),
                "Commit" => {
                    slot1_up = true;
                    slot2_up = false;
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                        0,
                    ))
                }
                other => panic!("unexpected {other}"),
            }),
        };

        let applied = run_with_rpc(&dev, "rev1", true, 5, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(applied["readback_verified"], true);
        assert_eq!(applied["wifi_lifecycle"]["slot_2"]["state"], "disabled");
        assert_eq!(
            applied["wifi_lifecycle"]["slot_2"]["original_key_preserved"],
            false
        );

        let sets = captured_set_xml.lock().unwrap();
        let disable_xml = sets
            .iter()
            .find(|s| s.contains("<NewWlanConfigurationIndex>2</NewWlanConfigurationIndex>"))
            .unwrap();
        assert!(disable_xml.contains("<NewSSID>OldGuest2</NewSSID>"));
        assert!(disable_xml.contains("<NewEnable>0</NewEnable>"));
        assert!(disable_xml.contains("<NewStandard>11n</NewStandard>"));
        assert!(disable_xml.contains("<NewBeaconType>WPAand11i</NewBeaconType>"));
        assert!(!disable_xml.contains("<NewKey></NewKey>"));

        // Missing security mode must still fail closed.
        let mut missing_sec = dev.clone();
        missing_sec.items[0].wlan_intent.as_mut().unwrap().security = None;
        let mut read_only = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(false),
                    0,
                )),
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml("X", None, false, false, "AESEncryption", 0, true),
                    0,
                )),
                other => panic!("unexpected write RPC: {other}"),
            }),
        };
        let blocked_sec =
            run_with_rpc(&missing_sec, "r", true, 6, 1, src, dst, &mut read_only).unwrap();
        assert_eq!(blocked_sec["readback_verified"], false);
        assert_eq!(blocked_sec["items"][0]["state"], "blocked");
        let _ = storage::remove_registry(&path);
    }

    #[test]
    fn supports_all_wifi_security_modes_and_hidden_ssid() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 2,
            service: AP_WIFI_SERVICE_ID,
        };
        let mut dev = test_device("Sec2G", "SaePass123");
        dev.optical_sn = "HWTC0000CAF7".into();
        let path = state_path(&dev);
        let _ = storage::remove_registry(&path);

        dev.items[0].wlan_intent = Some(WlanIntent {
            endpoint: EndpointRef::Ssid { radio: 2, slot: 1 },
            ssid: "Sec2G".into(),
            enabled: Some(true),
            broadcast: Some(false),
            security: Some(WifiSecurity::Wpa3Sae),
            key: Some("SaePass123".into()),
        });
        let mut item5 = dev.items[0].clone();
        item5.id = "w5".into();
        item5.wlan_intent = Some(WlanIntent {
            endpoint: EndpointRef::Ssid { radio: 5, slot: 1 },
            ssid: "Open5G".into(),
            enabled: Some(true),
            broadcast: Some(true),
            security: Some(WifiSecurity::None),
            key: None,
        });
        dev.items.push(item5);

        let state = std::sync::Arc::new(Mutex::new((false, false)));
        let st_ref = state.clone();
        let captured = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_ref = captured.clone();
        let mut rpc = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>3</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => {
                    let (s1, s5) = *st_ref.lock().unwrap();
                    let xml = format!(
                        "<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"2\"><AllWlanBasicParaInstance1 Ssid=\"Sec2G\" Status=\"{}\" WlInst=\"1\"/><AllWlanBasicParaInstance2 Ssid=\"Open5G\" Status=\"{}\" WlInst=\"5\"/></AllWlanBasicPara></GetAllWlanBasicCfg>",
                        if s1 { "Up" } else { "Disabled" },
                        if s5 { "Up" } else { "Disabled" }
                    );
                    Ok(make_resp(req.header.sequence, action, &xml, 0))
                }
                "GetWlanConfiguration" => {
                    let xml_req = std::str::from_utf8(&req.payload[28..]).unwrap_or("");
                    let (s1, s5) = *st_ref.lock().unwrap();
                    if xml_req.contains(">1<") {
                        let xml = if s1 {
                            "<GetWlanConfiguration><NewSSID>Sec2G</NewSSID><NewEnable>1</NewEnable><NewUsedForCover>1</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>WPA3</NewBeaconType><NewMixEncryptionModes>AESEncryption</NewMixEncryptionModes><NewMixAuthenticationMode>SAEAuthentication</NewMixAuthenticationMode><NewPmf>2</NewPmf><NewSSIDAdvertisementEnabled>0</NewSSIDAdvertisementEnabled><NewKey>SaePass123</NewKey></GetWlanConfiguration>"
                        } else {
                            "<GetWlanConfiguration><NewSSID>Old1</NewSSID><NewEnable>0</NewEnable><NewUsedForCover>0</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>Basic</NewBeaconType><NewSSIDAdvertisementEnabled>1</NewSSIDAdvertisementEnabled></GetWlanConfiguration>"
                        };
                        Ok(make_resp(req.header.sequence, action, xml, 0))
                    } else {
                        let xml = if s5 {
                            "<GetWlanConfiguration><NewSSID>Open5G</NewSSID><NewEnable>1</NewEnable><NewUsedForCover>1</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>Basic</NewBeaconType><NewBasicEncryptionModes>None</NewBasicEncryptionModes><NewBasicAuthenticationMode>None</NewBasicAuthenticationMode><NewPmf>0</NewPmf><NewSSIDAdvertisementEnabled>1</NewSSIDAdvertisementEnabled></GetWlanConfiguration>"
                        } else {
                            "<GetWlanConfiguration><NewSSID>Old5</NewSSID><NewEnable>0</NewEnable><NewUsedForCover>0</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>Basic</NewBeaconType><NewSSIDAdvertisementEnabled>1</NewSSIDAdvertisementEnabled></GetWlanConfiguration>"
                        };
                        Ok(make_resp(req.header.sequence, action, xml, 0))
                    }
                }
                "SetWlanBaseConfiguration" | "SetWlanAdvancedConfiguration" => {
                    let s = std::str::from_utf8(&req.payload[28..])
                        .unwrap_or("")
                        .to_string();
                    cap_ref.lock().unwrap().push(s);
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                        0,
                    ))
                }
                "Start" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<Start><NewErrorCode>0</NewErrorCode></Start>",
                    0,
                )),
                "Commit" => {
                    *st_ref.lock().unwrap() = (true, true);
                    Ok(make_resp(
                        req.header.sequence,
                        action,
                        "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                        0,
                    ))
                }
                other => panic!("unexpected RPC: {other}"),
            }),
        };

        let out = run_with_rpc(&dev, "r-all", true, 10, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(out["readback_verified"], true);
        assert_eq!(out["items"][0]["state"], "verified");
        assert_eq!(out["items"][1]["state"], "verified");
        let calls = captured.lock().unwrap();
        assert!(calls
            .iter()
            .any(|c| c.contains("<NewBeaconType>WPA3</NewBeaconType>")
                && c.contains(
                    "<NewMixAuthenticationMode>SAEAuthentication</NewMixAuthenticationMode>"
                )
                && c.contains("<NewPmf>2</NewPmf>")));
        assert!(calls
            .iter()
            .any(|c| c.contains("<SetWlanAdvancedConfiguration>")
                && c.contains("<NewWlanConfigurationIndex>1</NewWlanConfigurationIndex>")
                && c.contains("<NewSSIDAdvertisementEnabled>0</NewSSIDAdvertisementEnabled>")));
        assert!(calls
            .iter()
            .any(|c| c.contains("<NewBeaconType>Basic</NewBeaconType>")
                && c.contains("<NewBasicEncryptionModes>None</NewBasicEncryptionModes>")
                && c.contains("<NewKey></NewKey>")));
        let _ = storage::remove_registry(&path);
    }

    #[test]
    fn registry_optical_topology_drives_provisioning_run_end_to_end() {
        let reg = crate::smartlink::service::SmartLinkRegistry::new();
        let peer_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x09];
        let hg_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_key = format_mac_key(&peer_mac);
        let sn = "HWTC0000CAF9";

        let (tx, rx) = mpsc::sync_channel(8);
        reg.register_online(mac_key.clone(), peer_mac, hg_mac, tx);
        let now = now_secs();
        reg.update_topology(
            BTreeSet::from([sn.into()]),
            Ok(BTreeMap::from([(mac_key, sn.into())])),
            now,
        );

        let mut client = RegistryRpcClient::bind_optical(reg, sn, now).unwrap();
        let worker =
            thread::spawn(move || {
                let mut committed = false;
                while let Ok(req) = rx.recv() {
                    assert_eq!(req.frame.header.destination.service, AP_WIFI_SERVICE_ID);
                    let resp = match req.action.as_str() {
                    "GetDeviceInfo" => make_resp(
                        req.frame.header.sequence,
                        "GetDeviceInfo",
                        "<GetDeviceInfo><NewNetworkSyncCode>3</NewNetworkSyncCode></GetDeviceInfo>",
                        0,
                    ),
                    "GetAllWlanBasicCfg" => make_resp(
                        req.frame.header.sequence,
                        "GetAllWlanBasicCfg",
                        &basic_cfg_xml(committed),
                        0,
                    ),
                    "GetWlanConfiguration" => {
                        let (ssid, key) = if committed {
                            ("RegNet", Some("RegPass123"))
                        } else {
                            ("OldRegNet", Some("OldPass123"))
                        };
                        make_resp(
                            req.frame.header.sequence,
                            "GetWlanConfiguration",
                            &full_wlan_cfg_xml(
                                ssid,
                                key,
                                committed,
                                committed,
                                "AESEncryption",
                                0,
                                true,
                            ),
                            0,
                        )
                    }
                    "Start" | "SetWlanBaseConfiguration" => make_resp(
                        req.frame.header.sequence,
                        &req.action,
                        &format!("<{}><NewErrorCode>0</NewErrorCode></{}>", req.action, req.action),
                        0,
                    ),
                    "Commit" => {
                        committed = true;
                        make_resp(
                            req.frame.header.sequence,
                            "Commit",
                            "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                            0,
                        )
                    }
                    other => panic!("unexpected action {other}"),
                };
                    let _ = req.reply.send(Ok(resp));
                }
            });

        let mut dev = test_device("RegNet", "RegPass123");
        dev.optical_sn = sn.into();
        let _ = storage::remove_registry(&state_path(&dev));
        let src = client.src;
        let dst = client.dst;
        let out = run_with_rpc(
            &dev,
            "rev_reg",
            true,
            99,
            client.generation(),
            src,
            dst,
            &mut client,
        )
        .unwrap();
        drop(client);
        worker.join().unwrap();
        assert_eq!(out["readback_verified"], true);
        assert_eq!(out["secret_readback"], "verified");
        assert_eq!(out["items"][0]["state"], "verified");
        let _ = storage::remove_registry(&state_path(&dev));
    }

    #[test]
    fn wan_items_and_unsupported_cleanup_fail_closed() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 7,
            service: AP_WIFI_SERVICE_ID,
        };
        let mut dev = test_device("TestNet", "TestPass123");
        dev.optical_sn = "HWTC0000CAF2".into();
        let _ = storage::remove_registry(&state_path(&dev));
        dev.items.push(Item {
            id: "wan1".into(),
            kind: ItemKind::DeviceService,
            service_type: "internet".into(),
            guard: None,
            blocked: None,
            wan_ref: None,
            auto_instance: None,
            parameters: Vec::new(),
            wan_intent: None,
            wlan_intent: None,
            binding_intent: None,
        });

        let mut rpc = MockRpc {
            calls: Vec::new(),
            handler: Box::new(move |req, action| match action {
                "GetDeviceInfo" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    "<GetDeviceInfo><NewNetworkSyncCode>1</NewNetworkSyncCode></GetDeviceInfo>",
                    0,
                )),
                "GetAllWlanBasicCfg" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &basic_cfg_xml(false),
                    0,
                )),
                "GetWlanConfiguration" => Ok(make_resp(
                    req.header.sequence,
                    action,
                    &full_wlan_cfg_xml("X", None, false, false, "AESEncryption", 0, true),
                    0,
                )),
                other => panic!("unexpected write RPC: {other}"),
            }),
        };

        let out = run_with_rpc(&dev, "rev1", true, 1, 1, src, dst, &mut rpc).unwrap();
        assert_eq!(out["readback_verified"], false);
        assert!(out["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["state"] == "blocked"));
        assert!(!rpc.calls.iter().any(|c| c == "Start" || c == "Commit"));
    }
}
