//! Sub-gateway management wire contracts shared by ubus and the LuCI SDK.
//!
//! Live SmartLink RPC data (`GetProtocolCapability`, `GetSlaveEthernetConfig`,
//! …) is returned from an on-demand job on every request; it is never cached in
//! process memory or persisted.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub enum SubGatewayAdapter {
    #[serde(rename = "hl202-mqtt")]
    Hl202Mqtt,
    #[serde(rename = "hwtc-smartlink")]
    HwtcSmartlink,
}

#[cfg(test)]
mod tests {
    use super::SubGatewayAdapter;

    #[test]
    fn hwtc_smartlink_uses_generic_wire_identifier() {
        let value = serde_json::to_string(&SubGatewayAdapter::HwtcSmartlink).unwrap();
        assert_eq!(value, "\"hwtc-smartlink\"");
        assert_eq!(
            serde_json::from_str::<SubGatewayAdapter>(&value).unwrap(),
            SubGatewayAdapter::HwtcSmartlink
        );
        assert!(serde_json::from_str::<SubGatewayAdapter>("\"k155-smartlink\"").is_err());
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayDevice {
    pub optical_sn: String,
    pub onu_id: u16,
    pub model: String,
    pub name: Option<String>,
    pub adapter: SubGatewayAdapter,
    pub optical_online: bool,
    // HL202 MQTT management fields (false/null for non-HL202 adapters).
    pub can_execute: bool,
    pub mqtt: Option<crate::MqttSource>,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub report_revision: Option<u64>,
    /// Persistent SmartLink reachability summary (omits MAC/IP/SN secrets).
    pub smartlink: Option<crate::DeviceSmartLinkStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub enum SubGatewayListReply {
    List {
        #[cfg_attr(feature = "codegen", ts(type = "1"))]
        #[serde(deserialize_with = "crate::results::version_one")]
        schema_version: u8,
        devices: Vec<SubGatewayDevice>,
        sources: Vec<crate::MqttSource>,
    },
    Error {
        schema_version: u8,
        error: crate::OpticalError,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewaySmartLinkRequest {
    pub optical_sn: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayRemoteAccessRequest {
    pub optical_sn: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub generation: u64,
    pub service: SubGatewayRemoteAccessService,
    pub enable: bool,
    pub source_ipv4: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub enum SubGatewayRemoteAccessService {
    Telnet,
    Ssh,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub enum SubGatewayRemoteAccessResult {
    NotSent,
    Rejected {
        return_code: i32,
        error_code: Option<u32>,
    },
    AcceptedUnverified,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayWebPasswordRequest {
    pub optical_sn: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub generation: u64,
    pub password: String,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayWebPasswordResult {
    pub iterate_code: SubGatewayRemoteAccessResult,
    pub web_code: SubGatewayRemoteAccessResult,
}

/// Ephemeral, read-only SmartLink snapshot collected per request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewaySmartLinkSnapshot {
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub sampled_at: u64,
    pub optical_sn: String,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub generation: Option<u64>,
    pub device_info: Option<SubGatewayDeviceInfo>,
    pub protocol_capability: Option<SubGatewayProtocolCapability>,
    pub advanced_status: Option<SubGatewayAdvancedStatus>,
    pub udm_telemetry: Option<SubGatewayUdmTelemetry>,
    pub device_capability: Vec<SubGatewayCapabilityField>,
    pub ethernet_ports: Vec<SubGatewayEthernetPort>,
    pub wlan_slots: Vec<SubGatewayWlanSlot>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayDeviceInfo {
    pub sync_code: Option<u32>,
    pub non_wifi_sync_code: Option<u32>,
    pub protocol_version: Option<u32>,
    pub uptime_seconds: Option<u32>,
    pub update_cert_cap: Option<u32>,
    pub wifi_bands: Option<String>,
    pub standard_capability: Option<String>,
    pub leaf_tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayProtocolCapability {
    pub supported_actions: Vec<String>,
    pub supported_events: Vec<String>,
}

/// Read-only UDM status; uptime_ticks and temperature retain their raw units.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayAdvancedStatus {
    pub equipment_id: Option<String>,
    pub main_ver: Option<String>,
    pub ap_mode: Option<String>,
    pub alias_name: Option<String>,
    pub listen_port: Option<String>,
    pub cpu_occupy: Option<u32>,
    pub mem_occupy: Option<u32>,
    pub temperature: Option<i32>,
    pub uptime_ticks: Option<u32>,
}

/// Read-only UDM telemetry. PON counters are strings to preserve precision.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayUdmTelemetry {
    pub soc_temperature: Option<i32>,
    pub optic_temperature: Option<i32>,
    pub wifi_2g_temperature: Option<i32>,
    pub wifi_5g_temperature: Option<i32>,
    pub eth1_stat: Option<u32>,
    pub eth2_stat: Option<u32>,
    pub eth3_stat: Option<u32>,
    pub eth4_stat: Option<u32>,
    pub pon_bytes_sent: Option<String>,
    pub pon_bytes_received: Option<String>,
    pub pon_packets_sent: Option<String>,
    pub pon_packets_received: Option<String>,
    pub pon_up_speed: Option<String>,
    pub pon_down_speed: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayCapabilityField {
    pub name: String,
    pub value: String,
}

/// Counters are carried as decimal strings to preserve 64-bit values exactly
/// beyond JavaScript's safe integer range.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayEthernetPort {
    pub port_id: u32,
    pub enabled: Option<bool>,
    pub status: Option<String>,
    pub mac: Option<String>,
    pub if_name: Option<String>,
    pub max_bit_rate: Option<u32>,
    pub bit_rate: Option<u32>,
    pub duplex_mode: Option<String>,
    pub bytes_sent: Option<String>,
    pub bytes_received: Option<String>,
    pub packets_sent: Option<String>,
    pub packets_received: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SubGatewayWlanSlot {
    pub wl_inst: Option<u32>,
    pub status: Option<String>,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub ssid_length: Option<usize>,
    pub has_bssid: bool,
}
