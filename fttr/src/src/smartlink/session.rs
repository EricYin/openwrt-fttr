//! Minimal observed K155 address exchange, independent of the TLS transport.
//! The caller must authenticate and associate the peer before using this codec.

use super::{
    crc32,
    framing::{xml_request_payload, Address, Frame, Header, Kind},
    hg_discovery_response, DISCOVERY_REQUEST,
};
use std::{io, net::Ipv4Addr};

const GET_HG_ADDRESS: u32 = 0x10003;
pub const HEARTBEAT_NOTIFY: u32 = 0x10002;
pub const HG_SERVICE_ID: u32 = 1;
pub const AP_WIFI_SERVICE_ID: u32 = 3;
const NOTIFY_ADDRESS_INFO: u32 = 0x10008;
const RPC_HEADER_LEN: usize = 28;
const ADDRESS_LEN: usize = 148;
const WIFI_RPC_ID: u32 = 0x4760_350e;
const GET_DEVICE_INFO_ACTION: &str = "GetDeviceInfo";
const GET_ALL_WLAN_BASIC_CFG_ACTION: &str = "GetAllWlanBasicCfg";
const GET_WLAN_CONFIGURATION_ACTION: &str = "GetWlanConfiguration";
const GET_WLC_INDEX_ACTION: &str = "GetWLCIndexForCover";
const START_ACTION: &str = "Start";
const ROLLBACK_ACTION: &str = "Rollback";
const COMMIT_ACTION: &str = "Commit";
const SET_WLAN_BASE_CONFIGURATION_ACTION: &str = "SetWlanBaseConfiguration";
const SET_WLAN_ADVANCED_CONFIGURATION_ACTION: &str = "SetWlanAdvancedConfiguration";
const GET_AP_NATIVE_VLAN_ACTION: &str = "GetApNativeVlan";
const GET_TEMPLATE_PORT_CFG_ACTION: &str = "GetTemplatePortCfg";
const SET_NATIVE_VLAN_ACTION: &str = "SetNativeVlan";
const SET_TEMPLATE_ACTION: &str = "SetTemplate";
const GET_PROTOCOL_CAPABILITY_ACTION: &str = "GetProtocolCapability";
const GET_DEVICE_CAPABILITY_ACTION: &str = "GetDeviceCapability";
const GET_SLAVE_ETHERNET_CONFIG_INST_ACTION: &str = "GetSlaveEthernetConfigInst";
const GET_SLAVE_ETHERNET_CONFIG_ACTION: &str = "GetSlaveEthernetConfig";
const BBSP_GET_AP_NATIVE_VLAN_RPC_ID: u32 = 0x4830_704e;
const BBSP_GET_TEMPLATE_PORT_CFG_RPC_ID: u32 = 0x4830_7061;
const BBSP_SET_NATIVE_VLAN_RPC_ID: u32 = 0x4761_7047;
const BBSP_SET_TEMPLATE_RPC_ID: u32 = 0x4830_7060;
const BBSP_GET_SLAVE_ETHERNET_CONFIG_RPC_ID: u32 = 0x4830_6831;
const BBSP_GET_SLAVE_ETHERNET_CONFIG_INST_RPC_ID: u32 = 0x4830_6833;
pub(crate) const UDM_RPC_ID: u32 = 0x4720_1050;
pub(crate) const SSMP_SET_WEB_CODE_RPC_ID: u32 = 0x4760_4293;
pub(crate) const SSMP_SET_ITERATE_CODE_RPC_ID: u32 = 0x4760_4294;
const GET_DEVICE_INFO: u32 = 0x5179_ddb4;

/// Unicast MAC and descriptor device ID extracted from an observed `0x10008`
/// notification; omits `Debug` so identifiers are not printed into logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NotifyIdentity {
    pub mac: [u8; 6],
    pub descriptor_device_id: u32,
    pub header_device_id: u32,
}

impl NotifyIdentity {
    pub fn crc_matches_mac(&self) -> bool {
        crc32(&self.mac) == self.descriptor_device_id
    }

    pub fn header_matches_descriptor(&self) -> bool {
        self.header_device_id == self.descriptor_device_id
    }
}

/// Extract the AP MAC and device ID from a valid `0x10008` address notification.
pub fn parse_address_notify(frame: &Frame) -> Option<NotifyIdentity> {
    if !matches!(frame.header.kind, Kind::Notify)
        || frame.header.format != 0
        || frame.payload.len() != 20 + ADDRESS_LEN
        || word(&frame.payload, 8) != NOTIFY_ADDRESS_INFO
        || word(&frame.payload, 16) as usize != ADDRESS_LEN
    {
        return None;
    }
    let desc = &frame.payload[20..];
    let mut mac = [0; 6];
    mac.copy_from_slice(&desc[136..142]);
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return None;
    }
    Some(NotifyIdentity {
        mac,
        descriptor_device_id: word(desc, 128),
        header_device_id: frame.header.source.device,
    })
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

/// Build a SmartLink v2 XML RPC request for an explicit RPC ID.
#[allow(clippy::too_many_arguments)]
pub fn rpc_xml_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    rpc_id: u32,
    mask: u32,
    action_name: &str,
    packed_len: u32,
    reply_capacity: u32,
    xml: &[u8],
) -> io::Result<Frame> {
    Ok(Frame {
        header: Header {
            format: 1,
            sequence,
            source,
            destination,
            kind: Kind::Request,
        },
        payload: xml_request_payload(
            mask,
            rpc_id,
            crc32(action_name.as_bytes()),
            caller,
            packed_len,
            reply_capacity,
            xml,
        )?,
    })
}

/// Build a V152-derived SmartLink v2 Wi-Fi XML RPC request.
#[allow(clippy::too_many_arguments)]
pub fn wifi_xml_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    mask: u32,
    action_name: &str,
    packed_len: u32,
    reply_capacity: u32,
    xml: &[u8],
) -> io::Result<Frame> {
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        WIFI_RPC_ID,
        mask,
        action_name,
        packed_len,
        reply_capacity,
        xml,
    )
}

/// Build the V152-derived read-only request. The caller must first authenticate
/// and uniquely associate the live peer, and supply its established RPC route.
pub fn get_device_info_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0,
        GET_DEVICE_INFO_ACTION,
        0,
        1303,
        b"<GetDeviceInfo/>",
    )
}

/// Build the V152-derived read-only WLAN basic instance listing request.
pub fn get_all_wlan_basic_cfg_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0,
        GET_ALL_WLAN_BASIC_CFG_ACTION,
        0,
        4096,
        b"<GetAllWlanBasicCfg/>",
    )
}

/// Build the V152-derived read-only single-instance `GetWlanConfiguration` request.
pub fn get_wlan_configuration_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    wlan_index: u32,
) -> io::Result<Frame> {
    let xml = format!(
        "<GetWlanConfiguration><NewWlanConfigurationIndex>{wlan_index}</NewWlanConfigurationIndex></GetWlanConfiguration>"
    );
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        1,
        GET_WLAN_CONFIGURATION_ACTION,
        4,
        548,
        xml.as_bytes(),
    )
}

/// V152-derived lookup. A returned index does not prove the SSID is unique;
/// query types and fallback behavior are device-specific.
pub fn get_wlc_index_for_cover_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    query_type: u32,
    ssid: &str,
    rf_band: &str,
) -> io::Result<Frame> {
    let mut xml = format!("<GetWLCIndexForCover><NewQueryType>{query_type}</NewQueryType>");
    push_escaped_xml_tag(&mut xml, "NewSSID", ssid, 32)?;
    push_escaped_xml_tag(&mut xml, "NewRFBand", rf_band, 16)?;
    xml.push_str("</GetWLCIndexForCover>");
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        7,
        GET_WLC_INDEX_ACTION,
        54,
        12,
        xml.as_bytes(),
    )
}

/// Build the SmartLink Wi-Fi configuration transaction `Start` request.
pub fn start_transaction_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0,
        START_ACTION,
        0,
        332,
        b"<Start/>",
    )
}

/// Build the SmartLink Wi-Fi configuration transaction `Rollback` request.
pub fn rollback_transaction_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0,
        ROLLBACK_ACTION,
        0,
        332,
        b"<Rollback/>",
    )
}

/// Build the SmartLink Wi-Fi configuration transaction `Commit` request.
pub fn commit_transaction_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    network_sync_code: u32,
    ap_online: bool,
    source_code: u32,
) -> io::Result<Frame> {
    let xml = format!(
        "<Commit><NewNetworkSyncCode>{network_sync_code}</NewNetworkSyncCode><ApOnlineFlag>{}</ApOnlineFlag><Source>{source_code}</Source></Commit>",
        u8::from(ap_online)
    );
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0x7,
        COMMIT_ACTION,
        12,
        332,
        xml.as_bytes(),
    )
}

/// Parameters for `SetWlanBaseConfiguration`; omits `Debug` so keys and SSIDs
/// are not accidentally printed into logs.
#[derive(Clone, Copy)]
pub struct WlanBaseConfigParams<'a> {
    pub wlan_index: u32,
    pub ssid: &'a str,
    pub enable: bool,
    pub used_for_cover: bool,
    pub standard: &'a str,
    pub beacon_type: &'a str,
    pub basic_encryption: &'a str,
    pub basic_auth: &'a str,
    pub wpa_encryption: &'a str,
    pub wpa_auth: &'a str,
    pub ieee11i_encryption: &'a str,
    pub ieee11i_auth: &'a str,
    pub mix_encryption: &'a str,
    pub mix_auth: &'a str,
    pub wep_level: &'a str,
    pub wep_key_index: u32,
    pub key: &'a str,
    pub up_ssid_inst: u32,
    pub pmf: u32,
    pub mng_ssid: u32,
    pub sync_time: i32,
    pub used_for_multilink: bool,
}

fn push_escaped_xml_tag(
    out: &mut String,
    tag: &str,
    value: &str,
    max_bytes: usize,
) -> io::Result<()> {
    if value.len() > max_bytes || value.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid XML field value",
        ));
    }
    out.push('<');
    out.push_str(tag);
    out.push('>');
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out.push_str("</");
    out.push_str(tag);
    out.push('>');
    Ok(())
}

/// Build the full-mask (`0x3fffff`, `packed_len=545`) `SetWlanBaseConfiguration` request.
pub fn set_wlan_base_configuration_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    params: &WlanBaseConfigParams<'_>,
) -> io::Result<Frame> {
    let mut xml = String::from("<SetWlanBaseConfiguration>");
    xml.push_str(&format!(
        "<NewWlanConfigurationIndex>{}</NewWlanConfigurationIndex>",
        params.wlan_index
    ));
    push_escaped_xml_tag(&mut xml, "NewSSID", params.ssid, 32)?;
    xml.push_str(&format!(
        "<NewEnable>{}</NewEnable><NewUsedForCover>{}</NewUsedForCover>",
        u8::from(params.enable),
        u8::from(params.used_for_cover)
    ));
    push_escaped_xml_tag(&mut xml, "NewStandard", params.standard, 16)?;
    push_escaped_xml_tag(&mut xml, "NewBeaconType", params.beacon_type, 32)?;
    push_escaped_xml_tag(
        &mut xml,
        "NewBasicEncryptionModes",
        params.basic_encryption,
        32,
    )?;
    push_escaped_xml_tag(
        &mut xml,
        "NewBasicAuthenticationMode",
        params.basic_auth,
        32,
    )?;
    push_escaped_xml_tag(&mut xml, "NewWPAEncryptionModes", params.wpa_encryption, 32)?;
    push_escaped_xml_tag(&mut xml, "NewWPAAuthenticationMode", params.wpa_auth, 32)?;
    push_escaped_xml_tag(
        &mut xml,
        "NewIEEE11iEncryptionModes",
        params.ieee11i_encryption,
        32,
    )?;
    push_escaped_xml_tag(
        &mut xml,
        "NewIEEE11iAuthenticationMode",
        params.ieee11i_auth,
        32,
    )?;
    push_escaped_xml_tag(&mut xml, "NewMixEncryptionModes", params.mix_encryption, 32)?;
    push_escaped_xml_tag(&mut xml, "NewMixAuthenticationMode", params.mix_auth, 32)?;
    push_escaped_xml_tag(&mut xml, "NewWEPEncryptionLevel", params.wep_level, 32)?;
    xml.push_str(&format!(
        "<NewWEPKeyIndex>{}</NewWEPKeyIndex>",
        params.wep_key_index
    ));
    push_escaped_xml_tag(&mut xml, "NewKey", params.key, 128)?;
    xml.push_str(&format!(
        "<NewUpSsidInst>{}</NewUpSsidInst><NewPmf>{}</NewPmf><NewMngSsid>{}</NewMngSsid><NewSyncTime>{}</NewSyncTime><NewUsedForMultilink>{}</NewUsedForMultilink></SetWlanBaseConfiguration>",
        params.up_ssid_inst,
        params.pmf,
        params.mng_ssid,
        params.sync_time,
        u8::from(params.used_for_multilink)
    ));
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0x003f_ffff,
        SET_WLAN_BASE_CONFIGURATION_ACTION,
        545,
        332,
        xml.as_bytes(),
    )
}

/// Build a masked `SetWlanAdvancedConfiguration` request updating only
/// `NewWlanConfigurationIndex` (bit 0) and `NewSSIDAdvertisementEnabled` (bit 5).
pub fn set_wlan_advanced_configuration_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    wlan_index: u32,
    ssid_advertised: bool,
) -> io::Result<Frame> {
    let xml = format!(
        "<SetWlanAdvancedConfiguration><NewWlanConfigurationIndex>{wlan_index}</NewWlanConfigurationIndex><NewSSIDAdvertisementEnabled>{}</NewSSIDAdvertisementEnabled></SetWlanAdvancedConfiguration>",
        u8::from(ssid_advertised)
    );
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0x0000_0021,
        SET_WLAN_ADVANCED_CONFIGURATION_ACTION,
        91,
        332,
        xml.as_bytes(),
    )
}

pub fn get_ap_native_vlan_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_GET_AP_NATIVE_VLAN_RPC_ID,
        0,
        GET_AP_NATIVE_VLAN_ACTION,
        0,
        2008,
        b"<GetApNativeVlan></GetApNativeVlan>",
    )
}

pub fn get_template_port_cfg_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_GET_TEMPLATE_PORT_CFG_RPC_ID,
        0,
        GET_TEMPLATE_PORT_CFG_ACTION,
        0,
        2808,
        b"<GetTemplatePortCfg></GetTemplatePortCfg>",
    )
}

pub fn set_native_vlan_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    vlan_json: &str,
) -> io::Result<Frame> {
    let mut xml = String::from("<SetNativeVlan>");
    push_escaped_xml_tag(&mut xml, "SetVlanInfo", vlan_json, 2800)?;
    xml.push_str("</SetNativeVlan>");
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_SET_NATIVE_VLAN_RPC_ID,
        0x1,
        SET_NATIVE_VLAN_ACTION,
        2800,
        260,
        xml.as_bytes(),
    )
}

pub fn set_template_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    vlan_json: &str,
) -> io::Result<Frame> {
    let mut xml = String::from("<SetTemplate>");
    push_escaped_xml_tag(&mut xml, "SetVlanInfo", vlan_json, 2800)?;
    xml.push_str("</SetTemplate>");
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_SET_TEMPLATE_RPC_ID,
        0x1,
        SET_TEMPLATE_ACTION,
        2800,
        260,
        xml.as_bytes(),
    )
}

/// Build a read-only `GetProtocolCapability` (UDM app) request.
pub fn get_protocol_capability_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        UDM_RPC_ID,
        0,
        GET_PROTOCOL_CAPABILITY_ACTION,
        0,
        5130,
        b"<GetProtocolCapability></GetProtocolCapability>",
    )
}

/// Build a read-only `GetDeviceCapability` request.
pub fn get_device_capability_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    wifi_xml_request(
        source,
        destination,
        sequence,
        caller,
        0,
        GET_DEVICE_CAPABILITY_ACTION,
        0,
        4096,
        b"<GetDeviceCapability></GetDeviceCapability>",
    )
}

/// Build a read-only `GetSlaveEthernetConfigInst` (BBSP app) request.
pub fn get_slave_ethernet_config_inst_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
) -> io::Result<Frame> {
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_GET_SLAVE_ETHERNET_CONFIG_INST_RPC_ID,
        0,
        GET_SLAVE_ETHERNET_CONFIG_INST_ACTION,
        0,
        512,
        b"<GetSlaveEthernetConfigInst></GetSlaveEthernetConfigInst>",
    )
}

/// Build a read-only `GetSlaveEthernetConfig` (BBSP app) request for one port.
pub fn get_slave_ethernet_config_request(
    source: Address,
    destination: Address,
    sequence: u32,
    caller: u32,
    port_id: u32,
) -> io::Result<Frame> {
    let xml =
        format!("<GetSlaveEthernetConfig><PortId>{port_id}</PortId></GetSlaveEthernetConfig>");
    rpc_xml_request(
        source,
        destination,
        sequence,
        caller,
        BBSP_GET_SLAVE_ETHERNET_CONFIG_RPC_ID,
        0,
        GET_SLAVE_ETHERNET_CONFIG_ACTION,
        0,
        4096,
        xml.as_bytes(),
    )
}

/// Correlate an RPC response envelope against its originating request.
/// When `request.header.destination.service == 3` (the SmartLink v2 AP wildcard),
/// the AP resolves the target service to its handler `ProcID`, so `response.header.source.service`
/// may differ from `3` while `source.device` and `destination` still match.
pub fn is_action_response(request: &Frame, response: &Frame, action_hash: u32) -> bool {
    let service_matches = response.header.source.service != 0
        && (request.header.destination.service == AP_WIFI_SERVICE_ID
            || response.header.source.service == request.header.destination.service);
    let req_rpc_id = if request.payload.len() >= RPC_HEADER_LEN {
        word(&request.payload, 8)
    } else {
        0
    };
    let known_rpc_id = matches!(
        req_rpc_id,
        WIFI_RPC_ID
            | UDM_RPC_ID
            | BBSP_GET_AP_NATIVE_VLAN_RPC_ID
            | BBSP_GET_TEMPLATE_PORT_CFG_RPC_ID
            | BBSP_SET_NATIVE_VLAN_RPC_ID
            | BBSP_SET_TEMPLATE_RPC_ID
            | BBSP_GET_SLAVE_ETHERNET_CONFIG_RPC_ID
            | BBSP_GET_SLAVE_ETHERNET_CONFIG_INST_RPC_ID
            | SSMP_SET_WEB_CODE_RPC_ID
            | SSMP_SET_ITERATE_CODE_RPC_ID
    );
    matches!(request.header.kind, Kind::Request)
        && request.header.format == 1
        && request.payload.len() >= RPC_HEADER_LEN
        && known_rpc_id
        && word(&request.payload, 12) == action_hash
        && matches!(response.header.kind, Kind::Response)
        && request.header.sequence == response.header.sequence
        && request.header.source == response.header.destination
        && request.header.destination.device == response.header.source.device
        && service_matches
        && response.header.format == request.header.format
        && response.payload.len() >= RPC_HEADER_LEN
        && word(&response.payload, 12) == action_hash
}

/// Only correlate the envelope; the response body can contain private identity
/// data and requires separate validation before any of its fields are used.
pub fn is_device_info_response(request: &Frame, response: &Frame) -> bool {
    is_action_response(request, response, GET_DEVICE_INFO)
}

/// Correlate a named Wi-Fi RPC response envelope against its request.
pub fn is_wifi_action_response(request: &Frame, response: &Frame, action_name: &str) -> bool {
    is_action_response(request, response, crc32(action_name.as_bytes()))
}

/// Correlate a `GetAllWlanBasicCfg` response envelope against its request.
pub fn is_all_wlan_basic_cfg_response(request: &Frame, response: &Frame) -> bool {
    is_action_response(
        request,
        response,
        crc32(GET_ALL_WLAN_BASIC_CFG_ACTION.as_bytes()),
    )
}

/// Non-identifying device capability and sync-state summary parsed from `GetDeviceInfo`.
pub struct DeviceInfoSummary {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub leaf_tags: Vec<String>,
    pub sync_code: Option<u32>,
    pub non_wifi_sync_code: Option<u32>,
    pub protocol_version: Option<u32>,
    pub uptime: Option<u32>,
    pub update_cert_cap: Option<u32>,
    pub wifi_bands: Option<String>,
    pub standard_capability: Option<String>,
    pub has_serial_number: bool,
    pub has_lan_mac: bool,
}

/// Non-identifying per-instance summary parsed from `GetAllWlanBasicCfg`.
pub struct WlanBasicEntrySummary {
    pub wl_inst: Option<u32>,
    pub status: Option<String>,
    pub ssid_len: Option<usize>,
    pub has_bssid: bool,
}

/// Non-identifying WLAN configuration list summary parsed from `GetAllWlanBasicCfg`.
pub struct WlanBasicSummary {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub declared_instances: Option<u32>,
    pub tag_paths: Vec<String>,
    pub entries: Vec<WlanBasicEntrySummary>,
}

/// Standard `NewErrorCode` / `NewErrorDescription` summary for control actions
/// (`Start`, `SetWlanBaseConfiguration`, `Commit`, `Rollback`).
pub struct ActionStatusResponse {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub error_code: Option<u32>,
    pub error_description: Option<String>,
    pub tag_names: Vec<String>,
}

/// Non-identifying single-instance configuration summary parsed from `GetWlanConfiguration`.
/// Redacts `NewSSID`, `NewBSSID`, and all key/password values.
pub struct WlanConfigurationSummary {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub ssid_len: Option<usize>,
    pub has_bssid: bool,
    pub has_key: bool,
    pub can_used_for_cover: Option<bool>,
    pub used_for_cover: Option<bool>,
    pub enable: Option<bool>,
    pub standard: Option<String>,
    pub beacon_type: Option<String>,
    pub basic_encryption: Option<String>,
    pub basic_auth: Option<String>,
    pub wpa_encryption: Option<String>,
    pub wpa_auth: Option<String>,
    pub ieee11i_encryption: Option<String>,
    pub ieee11i_auth: Option<String>,
    pub mix_encryption: Option<String>,
    pub mix_auth: Option<String>,
    pub auto_channel: Option<bool>,
    pub channel: Option<u32>,
    pub ssid_advertised: Option<bool>,
    pub regulatory_domain: Option<String>,
    pub max_assoc: Option<u32>,
    pub pmf: Option<u32>,
    pub up_ssid_inst: Option<u32>,
    pub mng_ssid: Option<u32>,
    pub tag_names: Vec<String>,
}

fn response_xml_body(response: &Frame) -> io::Result<(i32, u32, &[u8])> {
    if !matches!(response.header.kind, Kind::Response) || response.payload.len() < RPC_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RPC response frame",
        ));
    }
    let return_code = word(&response.payload, 20) as i32;
    let reply_size = word(&response.payload, 24);
    let raw = &response.payload[RPC_HEADER_LEN..];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok((return_code, reply_size, &raw[..end]))
}

/// Return the RPC status and raw index, without assuming zero means the same
/// thing on other firmware or that a match is unique. Correlate the frame first.
pub fn parse_wlc_index_for_cover_response(response: &Frame) -> io::Result<(i32, Option<u32>)> {
    let (status, _, xml) = response_xml_body(response)?;
    if xml.is_empty() && status != 0 {
        return Ok((status, None));
    }
    let mut index = None;
    let mut invalid = false;
    let root = scan_xml_tags(
        xml,
        |_, _, _| {},
        |parents, tag, value| {
            if parents.len() == 1 && tag == "NewWlanConfigurationIndex" {
                if index.is_some() {
                    invalid = true;
                }
                match value.trim().parse::<u32>() {
                    Ok(value) => index = Some(value),
                    Err(_) => invalid = true,
                }
            }
        },
    )?;
    if invalid
        || (root != GET_WLC_INDEX_ACTION && root != "GetWLCIndexForCoverResponse")
        || (status == 0 && index.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WLC index response",
        ));
    }
    Ok((status, index))
}

fn extract_xml_attr<'a>(raw_tag: &'a str, attr_name: &str) -> Option<&'a str> {
    let (_, rest) = raw_tag.split_once(char::is_whitespace)?;
    let mut s = rest.trim_start();
    while !s.is_empty() {
        let eq = s.find('=')?;
        let key = s[..eq].trim();
        let after_eq = s[eq + 1..].trim_start();
        let quote = after_eq.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let val_start = &after_eq[1..];
        let val_end = val_start.find(quote)?;
        let val = &val_start[..val_end];
        if key == attr_name {
            return Some(val);
        }
        s = val_start[val_end + 1..].trim_start();
    }
    None
}

fn unescape_xml_text(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some((entity, tail)) = after.split_once(';') {
            let mapped = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            };
            if let Some(ch) = mapped {
                out.push(ch);
                rest = tail;
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn scan_xml_tags(
    xml: &[u8],
    mut on_open: impl FnMut(&[&str], &str, &str),
    mut on_leaf: impl FnMut(&[&str], &str, &str),
) -> io::Result<String> {
    let text = std::str::from_utf8(xml)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 RPC XML"))?
        .trim();
    if text.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty RPC XML body",
        ));
    }
    let mut stack: Vec<(String, String)> = Vec::new();
    let mut root_tag: Option<String> = None;
    let mut rest = text;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            break;
        };
        let leading = &rest[..lt];
        if let Some((_, value)) = stack.last_mut() {
            if value.len() + leading.len() > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XML text node exceeds bound",
                ));
            }
            value.push_str(leading);
        }
        let after_lt = &rest[lt + 1..];
        if after_lt.starts_with("!--") {
            let Some(end) = after_lt.find("-->") else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed XML comment",
                ));
            };
            rest = &after_lt[end + 3..];
            continue;
        }
        if after_lt.starts_with('?') {
            let Some(end) = after_lt.find("?>") else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed XML PI",
                ));
            };
            rest = &after_lt[end + 2..];
            continue;
        }
        if after_lt.starts_with('!') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "disallowed XML declaration or entity",
            ));
        }
        let Some(gt) = after_lt.find('>') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unclosed XML tag",
            ));
        };
        let raw_tag = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];
        if let Some(name) = raw_tag.strip_prefix('/') {
            use zeroize::Zeroize;
            let close_name = name.trim();
            let Some((open_name, mut value)) = stack.pop() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected closing XML tag",
                ));
            };
            if open_name != close_name {
                value.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mismatched XML tag",
                ));
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_leaf(&parents, &open_name, &value);
            value.zeroize();
        } else if let Some(self_closed) = raw_tag.strip_suffix('/') {
            let tag_name = self_closed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if tag_name.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty XML tag"));
            }
            if root_tag.is_none() {
                root_tag = Some(tag_name.clone());
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_open(&parents, &tag_name, self_closed);
            on_leaf(&parents, &tag_name, "");
        } else {
            let tag_name = raw_tag.split_whitespace().next().unwrap_or("").to_string();
            if tag_name.is_empty() || stack.len() >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or deeply nested XML tag",
                ));
            }
            if root_tag.is_none() {
                root_tag = Some(tag_name.clone());
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_open(&parents, &tag_name, raw_tag);
            stack.push((tag_name, String::new()));
        }
    }
    if !stack.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unclosed XML elements",
        ));
    }
    root_tag.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing XML root"))
}

/// Extract strictly non-identifying metadata from a `GetDeviceInfo` response.
pub fn parse_device_info_response(response: &Frame) -> io::Result<DeviceInfoSummary> {
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut summary = DeviceInfoSummary {
        return_code,
        reply_size,
        root_tag: String::new(),
        leaf_tags: Vec::new(),
        sync_code: None,
        non_wifi_sync_code: None,
        protocol_version: None,
        uptime: None,
        update_cert_cap: None,
        wifi_bands: None,
        standard_capability: None,
        has_serial_number: false,
        has_lan_mac: false,
    };
    if xml.is_empty() {
        return Ok(summary);
    }
    summary.root_tag = scan_xml_tags(
        xml,
        |_, _, _| {},
        |parents, tag, value| {
            if parents.len() != 1 {
                return;
            }
            summary.leaf_tags.push(tag.to_string());
            let value = value.trim();
            match tag {
                "NewNetworkSyncCode" => summary.sync_code = value.parse().ok(),
                "GetNonWifiSyncCode" => summary.non_wifi_sync_code = value.parse().ok(),
                "NewProtocolVersion" => summary.protocol_version = value.parse().ok(),
                "NewUpTime" => summary.uptime = value.parse().ok(),
                "NewUpdateCertCap" => summary.update_cert_cap = value.parse().ok(),
                "NewWiFiBands" if !value.is_empty() => summary.wifi_bands = Some(value.to_string()),
                "NewStandardCapability" if !value.is_empty() => {
                    summary.standard_capability = Some(value.to_string())
                }
                "NewSerialNumber" => summary.has_serial_number = !value.is_empty(),
                "NewLanMac" => summary.has_lan_mac = !value.is_empty(),
                _ => {}
            }
        },
    )?;
    Ok(summary)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BbspValueResponse {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub value: Option<String>,
    pub error_code: Option<u32>,
    pub error_description: Option<String>,
}

pub fn parse_bbsp_value_response(response: &Frame) -> io::Result<BbspValueResponse> {
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut parsed = BbspValueResponse {
        return_code,
        reply_size,
        root_tag: String::new(),
        value: None,
        error_code: None,
        error_description: None,
    };
    if xml.is_empty() {
        return Ok(parsed);
    }
    parsed.root_tag = scan_xml_tags(
        xml,
        |_, _, _| {},
        |parents, tag, raw| {
            if parents.len() != 1 {
                return;
            }
            match tag {
                "value" => parsed.value = Some(unescape_xml_text(raw)),
                "NewErrorCode" => parsed.error_code = raw.trim().parse().ok(),
                "NewErrorDescription" if !raw.trim().is_empty() => {
                    parsed.error_description = Some(unescape_xml_text(raw))
                }
                _ => {}
            }
        },
    )?;
    Ok(parsed)
}

/// Extract non-identifying WLAN instance metadata (instance IDs, status, SSID length)
/// from `GetAllWlanBasicCfg` without storing or logging SSID strings or BSSIDs.
pub fn parse_all_wlan_basic_cfg_response(response: &Frame) -> io::Result<WlanBasicSummary> {
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut summary = WlanBasicSummary {
        return_code,
        reply_size,
        root_tag: String::new(),
        declared_instances: None,
        tag_paths: Vec::new(),
        entries: Vec::new(),
    };
    if xml.is_empty() {
        return Ok(summary);
    }
    let mut attr_instances: Option<u32> = None;
    let mut attr_entries: Vec<WlanBasicEntrySummary> = Vec::new();
    let mut current_group: Option<String> = None;
    let mut current_entry: Option<WlanBasicEntrySummary> = None;
    let mut paths: Vec<String> = Vec::new();
    summary.root_tag = scan_xml_tags(
        xml,
        |parents, tag, raw_tag| {
            if (parents.len() == 1 && tag == "AllWlanBasicPara") || parents.is_empty() {
                if let Some(n) = extract_xml_attr(raw_tag, "NumberOfInstances") {
                    attr_instances = n.parse().ok();
                }
            }
            if parents.len() == 2 && tag.contains("Instance") {
                let wl_inst = extract_xml_attr(raw_tag, "WlInst").and_then(|v| v.parse().ok());
                let status = extract_xml_attr(raw_tag, "Status")
                    .filter(|v| !v.is_empty())
                    .map(str::to_string);
                let ssid_len = extract_xml_attr(raw_tag, "Ssid").map(|v| {
                    use zeroize::Zeroize;
                    let mut decoded = unescape_xml_text(v);
                    let len = decoded.len();
                    decoded.zeroize();
                    len
                });
                let has_bssid = extract_xml_attr(raw_tag, "Bssid").is_some_and(|v| !v.is_empty());
                if wl_inst.is_some() || status.is_some() || ssid_len.is_some() || has_bssid {
                    attr_entries.push(WlanBasicEntrySummary {
                        wl_inst,
                        status,
                        ssid_len,
                        has_bssid,
                    });
                }
            }
        },
        |parents, tag, value| {
            if paths.len() < 32 {
                let path = if parents.is_empty() {
                    tag.to_string()
                } else {
                    format!("{}/{tag}", parents.join("/"))
                };
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            if parents.len() == 1 && tag == "NumberOfInstances" {
                summary.declared_instances = value.trim().parse().ok();
                return;
            }
            if let Some(&group) = parents.get(2) {
                if current_group.as_deref() != Some(group) {
                    if let Some(prev) = current_entry.take() {
                        summary.entries.push(prev);
                    }
                    current_group = Some(group.to_string());
                    current_entry = Some(WlanBasicEntrySummary {
                        wl_inst: None,
                        status: None,
                        ssid_len: None,
                        has_bssid: false,
                    });
                }
                if let Some(entry) = current_entry.as_mut() {
                    let trimmed = value.trim();
                    match tag {
                        "WlInst" => entry.wl_inst = trimmed.parse().ok(),
                        "Status" if !trimmed.is_empty() => entry.status = Some(trimmed.to_string()),
                        "Ssid" => {
                            use zeroize::Zeroize;
                            let mut decoded = unescape_xml_text(value);
                            entry.ssid_len = Some(decoded.len());
                            decoded.zeroize();
                        }
                        "Bssid" => entry.has_bssid = !trimmed.is_empty(),
                        _ => {}
                    }
                }
            }
        },
    )?;
    if let Some(last) = current_entry.take() {
        summary.entries.push(last);
    }
    if summary.entries.is_empty() && !attr_entries.is_empty() {
        summary.entries = attr_entries;
    }
    summary.tag_paths = paths;
    if let Some(n) = attr_instances {
        summary.declared_instances = Some(n);
    }
    Ok(summary)
}

fn parse_bool_flag(value: &str) -> Option<bool> {
    match value {
        "1" | "true" | "True" => Some(true),
        "0" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Extract `NewErrorCode` / `NewErrorDescription` from SmartLink control responses
/// (`Start`, `SetWlanBaseConfiguration`, `Commit`, `Rollback`).
pub fn parse_action_status_response(response: &Frame) -> io::Result<ActionStatusResponse> {
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut summary = ActionStatusResponse {
        return_code,
        reply_size,
        root_tag: String::new(),
        error_code: None,
        error_description: None,
        tag_names: Vec::new(),
    };
    if xml.is_empty() {
        return Ok(summary);
    }
    summary.root_tag = scan_xml_tags(
        xml,
        |_, _, _| {},
        |parents, tag, value| {
            if parents.len() != 1 {
                return;
            }
            summary.tag_names.push(tag.to_string());
            let value = value.trim();
            match tag {
                "NewErrorCode" | "ErrorCode" => summary.error_code = value.parse().ok(),
                "NewErrorDescription" | "ErrorDescription" if !value.is_empty() => {
                    summary.error_description = Some(value.to_string())
                }
                _ => {}
            }
        },
    )?;
    Ok(summary)
}

/// Generic leaf tag/attribute captured from a read-only SmartLink XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlFieldEntry {
    pub name: String,
    pub value: String,
}

/// Simple XML body summary for capability/traffic actions whose field names are
/// stable in the action schema.
pub struct SimpleXmlResponse {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub fields: Vec<XmlFieldEntry>,
}

fn extract_xml_attrs(raw_tag: &str, output: &mut Vec<XmlFieldEntry>) {
    let Some((_, mut rest)) = raw_tag.split_once(char::is_whitespace) else {
        return;
    };
    rest = rest.trim_start();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = rest[..eq].trim();
        let after_eq = rest[eq + 1..].trim_start();
        let Some(quote) = after_eq.chars().next().filter(|q| *q == '"' || *q == '\'') else {
            break;
        };
        let value_start = &after_eq[1..];
        let Some(value_end) = value_start.find(quote) else {
            break;
        };
        let value = &value_start[..value_end];
        if !key.is_empty() && output.len() < 128 {
            output.push(XmlFieldEntry {
                name: key.to_string(),
                value: unescape_xml_text(value),
            });
        }
        rest = value_start[value_end + 1..].trim_start();
    }
}

fn field_value<'a>(fields: &'a [XmlFieldEntry], names: &[&str]) -> Option<&'a str> {
    fields
        .iter()
        .rev()
        .find(|field| {
            names
                .iter()
                .any(|name| field.name.eq_ignore_ascii_case(name))
        })
        .map(|field| field.value.trim())
        .filter(|value| !value.is_empty())
}

fn parse_bool_value(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "True" | "TRUE" | "enabled" => Some(true),
        "0" | "false" | "False" | "FALSE" | "disabled" => Some(false),
        _ => None,
    }
}

pub fn parse_simple_xml_response(response: &Frame) -> io::Result<SimpleXmlResponse> {
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut parsed = SimpleXmlResponse {
        return_code,
        reply_size,
        root_tag: String::new(),
        fields: Vec::new(),
    };
    if xml.is_empty() {
        return Ok(parsed);
    }
    let mut attrs = Vec::new();
    let mut leaves = Vec::new();
    parsed.root_tag = scan_xml_tags(
        xml,
        |parents, _, raw_tag| {
            if parents.is_empty() || attrs.len() < 128 {
                extract_xml_attrs(raw_tag, &mut attrs);
            }
        },
        |_, tag, raw_value| {
            let value = unescape_xml_text(raw_value);
            let trimmed = value.trim();
            if !trimmed.is_empty() && leaves.len() < 128 {
                leaves.push(XmlFieldEntry {
                    name: tag.to_string(),
                    value: trimmed.to_string(),
                });
            }
        },
    )?;
    attrs.extend(leaves);
    attrs.truncate(128);
    parsed.fields = attrs;
    Ok(parsed)
}

/// Capability summary parsed from `GetProtocolCapability`.
pub struct ProtocolCapabilitySummary {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub supported_actions: Vec<String>,
    pub supported_events: Vec<String>,
}

fn split_capability_list(raw: &str) -> Vec<String> {
    let mut items = Vec::new();
    for token in raw.split(|c: char| matches!(c, ',' | ';' | '|') || c.is_whitespace()) {
        let token = token.trim();
        if !token.is_empty() && items.len() < 128 && !items.iter().any(|item| item == token) {
            items.push(token.to_string());
        }
    }
    items
}

pub fn parse_protocol_capability_response(
    response: &Frame,
) -> io::Result<ProtocolCapabilitySummary> {
    let simple = parse_simple_xml_response(response)?;
    let supported_actions = field_value(&simple.fields, &["SupportedActions"])
        .map(split_capability_list)
        .unwrap_or_default();
    let supported_events = field_value(&simple.fields, &["SupportedEvents"])
        .map(split_capability_list)
        .unwrap_or_default();
    Ok(ProtocolCapabilitySummary {
        return_code: simple.return_code,
        reply_size: simple.reply_size,
        root_tag: simple.root_tag,
        supported_actions,
        supported_events,
    })
}

/// Ethernet port instance list parsed from `GetSlaveEthernetConfigInst`.
pub struct SlaveEthernetInstancesSummary {
    pub return_code: i32,
    pub root_tag: String,
    pub instances: Vec<u32>,
}

pub fn parse_slave_ethernet_config_inst_response(
    response: &Frame,
) -> io::Result<SlaveEthernetInstancesSummary> {
    let simple = parse_simple_xml_response(response)?;
    let declared = field_value(&simple.fields, &["InstNum", "NewInstNum"])
        .and_then(|value| value.parse::<u32>().ok());
    let mut indexed: Vec<(u32, u32)> = Vec::new();
    for field in &simple.fields {
        let lower = field.name.to_ascii_lowercase();
        let Some(suffix) = lower.strip_prefix("instid") else {
            continue;
        };
        if let (Ok(index), Ok(value)) = (suffix.parse::<u32>(), field.value.trim().parse::<u32>()) {
            indexed.push((index, value));
        }
    }
    indexed.sort_by_key(|(index, _)| *index);
    indexed.dedup_by_key(|(index, _)| *index);
    let limit = declared.map(|n| n as usize).unwrap_or(indexed.len()).min(8);
    let mut instances = Vec::new();
    for (_, value) in indexed.into_iter().take(limit) {
        if !instances.contains(&value) {
            instances.push(value);
        }
    }
    Ok(SlaveEthernetInstancesSummary {
        return_code: simple.return_code,
        root_tag: simple.root_tag,
        instances,
    })
}

/// Ethernet port status and traffic counters parsed from `GetSlaveEthernetConfig`.
#[derive(Debug, Default)]
pub struct SlaveEthernetConfigSummary {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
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

fn non_empty_field(fields: &[XmlFieldEntry], names: &[&str]) -> Option<String> {
    field_value(fields, names).map(str::to_string)
}

fn numeric_counter(fields: &[XmlFieldEntry], names: &[&str]) -> Option<String> {
    let value = field_value(fields, names)?;
    if value.len() <= 32 && value.bytes().all(|b| b.is_ascii_digit()) {
        Some(value.to_string())
    } else {
        None
    }
}

fn parse_u32_field(fields: &[XmlFieldEntry], names: &[&str]) -> Option<u32> {
    field_value(fields, names).and_then(|value| value.parse::<u32>().ok())
}

pub fn parse_slave_ethernet_config_response(
    response: &Frame,
) -> io::Result<SlaveEthernetConfigSummary> {
    let simple = parse_simple_xml_response(response)?;
    Ok(SlaveEthernetConfigSummary {
        return_code: simple.return_code,
        reply_size: simple.reply_size,
        root_tag: simple.root_tag,
        enabled: field_value(&simple.fields, &["Enable", "NewEnable"]).and_then(parse_bool_value),
        status: non_empty_field(&simple.fields, &["Status", "NewStatus"]),
        mac: non_empty_field(&simple.fields, &["Mac", "NewMac"]),
        if_name: non_empty_field(&simple.fields, &["IfName", "NewIfName"]),
        max_bit_rate: parse_u32_field(&simple.fields, &["MaxBitRate", "NewMaxBitRate"]),
        bit_rate: parse_u32_field(&simple.fields, &["BitRate", "NewBitRate"]),
        duplex_mode: non_empty_field(&simple.fields, &["DuplexMode", "NewDuplexMode"]),
        bytes_sent: numeric_counter(&simple.fields, &["ByteSent", "NewByteSent"]),
        bytes_received: numeric_counter(&simple.fields, &["ByteRecv", "NewByteRecv"]),
        packets_sent: numeric_counter(&simple.fields, &["PktSent", "NewPktSent"]),
        packets_received: numeric_counter(&simple.fields, &["PktRecv", "NewPktRecv"]),
    })
}

/// `GetWlanConfiguration` readback paired with irreversible in-memory digests
/// of readback `NewSSID` and `NewKey` (no plaintext stored or returned).
pub struct WlanConfigurationDigestReadback {
    pub summary: WlanConfigurationSummary,
    pub ssid_digest: Option<String>,
    pub key_digest: Option<String>,
}

/// Ephemeral in-memory credentials read from `GetWlanConfiguration` strictly for
/// preserving existing attributes during `wifi_cleanup=disable`. Omits `Debug`
/// and zeroizes on drop; never persisted or logged.
pub struct EphemeralWlanCredentials {
    pub ssid: zeroize::Zeroizing<String>,
    pub key: Option<zeroize::Zeroizing<String>>,
}

/// Extract non-identifying per-instance configuration metadata from `GetWlanConfiguration`.
/// Redacts SSID, BSSID, and key/passphrase material.
pub fn parse_wlan_configuration_response(response: &Frame) -> io::Result<WlanConfigurationSummary> {
    parse_wlan_configuration_inner(response, None, None).map(|r| r.summary)
}

/// Extract `GetWlanConfiguration` metadata together with caller-computed digests
/// of the decoded `NewSSID` and `NewKey` values without retaining plaintext.
pub fn parse_wlan_configuration_with_digests(
    response: &Frame,
    mut digest_ssid: impl FnMut(&str) -> String,
    mut digest_key: impl FnMut(&str) -> String,
) -> io::Result<WlanConfigurationDigestReadback> {
    parse_wlan_configuration_inner(response, Some(&mut digest_ssid), Some(&mut digest_key))
}

fn parse_wlan_configuration_inner(
    response: &Frame,
    mut digest_ssid: Option<&mut dyn FnMut(&str) -> String>,
    mut digest_key: Option<&mut dyn FnMut(&str) -> String>,
) -> io::Result<WlanConfigurationDigestReadback> {
    use zeroize::Zeroize;
    let (return_code, reply_size, xml) = response_xml_body(response)?;
    let mut summary = WlanConfigurationSummary {
        return_code,
        reply_size,
        root_tag: String::new(),
        ssid_len: None,
        has_bssid: false,
        has_key: false,
        can_used_for_cover: None,
        used_for_cover: None,
        enable: None,
        standard: None,
        beacon_type: None,
        basic_encryption: None,
        basic_auth: None,
        wpa_encryption: None,
        wpa_auth: None,
        ieee11i_encryption: None,
        ieee11i_auth: None,
        mix_encryption: None,
        mix_auth: None,
        auto_channel: None,
        channel: None,
        ssid_advertised: None,
        regulatory_domain: None,
        max_assoc: None,
        pmf: None,
        up_ssid_inst: None,
        mng_ssid: None,
        tag_names: Vec::new(),
    };
    let mut ssid_digest = None;
    let mut key_digest = None;
    if xml.is_empty() {
        return Ok(WlanConfigurationDigestReadback {
            summary,
            ssid_digest,
            key_digest,
        });
    }
    summary.root_tag = scan_xml_tags(
        xml,
        |_, _, _| {},
        |parents, tag, raw| {
            if parents.len() != 1 {
                return;
            }
            summary.tag_names.push(tag.to_string());
            if tag == "NewSSID" {
                let mut decoded = unescape_xml_text(raw);
                summary.ssid_len = Some(decoded.len());
                if let Some(cb) = digest_ssid.as_deref_mut() {
                    ssid_digest = Some(cb(&decoded));
                }
                decoded.zeroize();
                return;
            }
            if matches!(tag, "NewKey" | "NewPreSharedKey") {
                let mut decoded = unescape_xml_text(raw);
                if !decoded.is_empty() {
                    summary.has_key = true;
                    if let Some(cb) = digest_key.as_deref_mut() {
                        if tag == "NewKey" || key_digest.is_none() {
                            key_digest = Some(cb(&decoded));
                        }
                    }
                }
                decoded.zeroize();
                return;
            }
            let value = raw.trim();
            match tag {
                "NewBSSID" => summary.has_bssid = !value.is_empty(),
                "NewCanUsedForCover" => summary.can_used_for_cover = parse_bool_flag(value),
                "NewUsedForCover" => summary.used_for_cover = parse_bool_flag(value),
                "NewEnable" => summary.enable = parse_bool_flag(value),
                "NewStandard" if !value.is_empty() => summary.standard = Some(value.to_string()),
                "NewBeaconType" if !value.is_empty() => {
                    summary.beacon_type = Some(value.to_string())
                }
                "NewBasicEncryptionModes" if !value.is_empty() => {
                    summary.basic_encryption = Some(value.to_string())
                }
                "NewBasicAuthenticationMode" if !value.is_empty() => {
                    summary.basic_auth = Some(value.to_string())
                }
                "NewWPAEncryptionModes" if !value.is_empty() => {
                    summary.wpa_encryption = Some(value.to_string())
                }
                "NewWPAAuthenticationMode" if !value.is_empty() => {
                    summary.wpa_auth = Some(value.to_string())
                }
                "NewIEEE11iEncryptionModes" if !value.is_empty() => {
                    summary.ieee11i_encryption = Some(value.to_string())
                }
                "NewIEEE11iAuthenticationMode" if !value.is_empty() => {
                    summary.ieee11i_auth = Some(value.to_string())
                }
                "NewMixEncryptionModes" if !value.is_empty() => {
                    summary.mix_encryption = Some(value.to_string())
                }
                "NewMixAuthenticationMode" if !value.is_empty() => {
                    summary.mix_auth = Some(value.to_string())
                }
                "NewAutoChannelEnable" => summary.auto_channel = parse_bool_flag(value),
                "NewChannel" => summary.channel = value.parse().ok(),
                "NewSSIDAdvertisementEnabled" => summary.ssid_advertised = parse_bool_flag(value),
                "NewRegulatoryDomain" if !value.is_empty() => {
                    summary.regulatory_domain = Some(value.to_string())
                }
                "NewMaxAssociateNum" => summary.max_assoc = value.parse().ok(),
                "NewPmf" => summary.pmf = value.parse().ok(),
                "NewUpSsidInst" => summary.up_ssid_inst = value.parse().ok(),
                "NewMngSsid" => summary.mng_ssid = value.parse().ok(),
                _ => {}
            }
        },
    )?;
    Ok(WlanConfigurationDigestReadback {
        summary,
        ssid_digest,
        key_digest,
    })
}

/// Extract `NewSSID` and optional `NewKey`/`NewPreSharedKey` strictly into
/// zeroizing memory containers for `wifi_cleanup=disable`.
pub fn extract_ephemeral_wlan_credentials(
    response: &Frame,
) -> io::Result<EphemeralWlanCredentials> {
    use zeroize::Zeroizing;
    let (_, _, xml) = response_xml_body(response)?;
    let mut ssid = None;
    let mut key = None;
    if !xml.is_empty() {
        scan_xml_tags(
            xml,
            |_, _, _| {},
            |parents, tag, raw| {
                if parents.len() != 1 {
                    return;
                }
                if tag == "NewSSID" {
                    ssid = Some(Zeroizing::new(unescape_xml_text(raw)));
                } else if matches!(tag, "NewKey" | "NewPreSharedKey") {
                    let decoded = Zeroizing::new(unescape_xml_text(raw));
                    if !decoded.is_empty() && (tag == "NewKey" || key.is_none()) {
                        key = Some(decoded);
                    }
                }
            },
        )?;
    }
    Ok(EphemeralWlanCredentials {
        ssid: ssid.unwrap_or_else(|| Zeroizing::new(String::new())),
        key,
    })
}

impl ActionStatusResponse {
    /// Strict check: requires `return_code == 0`, an explicit `Some(0)` error
    /// code (never defaulting missing error codes to success), and an expected root tag.
    pub fn is_success(&self, expected_action: &str) -> bool {
        self.return_code == 0
            && self.error_code == Some(0)
            && (self.root_tag == expected_action
                || self.root_tag == format!("{expected_action}Response"))
    }
}

/// Outcome of a multi-slot `Start -> SetWlanBaseConfiguration* -> Commit` transaction.
/// Distinguishes clean rejections/rollbacks from unknown remote states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchTransactionOutcome {
    /// No `Start` succeeded (pre-check failure, build failure, or explicit `Start` error).
    RejectedBeforeStart { detail: String },
    /// `Start` hit a transport/parse error; defensive `Rollback` was attempted.
    StartTransportError { detail: String, rolled_back: bool },
    /// Transaction aborted cleanly via `Rollback` (`ret=0, error_code=0`).
    RolledBack { detail: String },
    /// `Rollback` failed or timed out after `Set` or explicit `Commit` rejection.
    IndeterminateRollback { detail: String },
    /// `Commit` encountered a transport/parse error; remote commit state unknown.
    IndeterminateCommit { detail: String },
    /// `Start -> Set* -> Commit` completed with explicit `ret=0, error_code=0`.
    Committed,
}

/// Combined base + optional advanced (`SSIDAdvertisementEnabled`) update for one WLAN slot.
pub struct WlanBatchUpdate<'a> {
    pub base: WlanBaseConfigParams<'a>,
    pub ssid_advertised: Option<bool>,
}

/// Shared multi-slot SmartLink WLAN write transaction executor (`Start -> Set* -> Commit`)
/// with strict `ActionStatusResponse::is_success` checking and rollback handling.
#[allow(clippy::too_many_arguments)]
pub fn execute_wlan_batch_transaction<R: SmartLinkRpc>(
    rpc: &mut R,
    src: Address,
    dst: Address,
    caller: u32,
    sync_code: u32,
    source_code: u32,
    updates: &[WlanBaseConfigParams<'_>],
    seq: &mut u32,
) -> BatchTransactionOutcome {
    let wrapped: Vec<WlanBatchUpdate<'_>> = updates
        .iter()
        .copied()
        .map(|base| WlanBatchUpdate {
            base,
            ssid_advertised: None,
        })
        .collect();
    execute_wlan_batch_transaction_with_advanced(
        rpc,
        src,
        dst,
        caller,
        sync_code,
        source_code,
        &wrapped,
        seq,
    )
}

/// Execute a multi-slot SmartLink WLAN configuration transaction including optional
/// `SetWlanAdvancedConfiguration` updates for `NewSSIDAdvertisementEnabled`.
#[allow(clippy::too_many_arguments)]
pub fn execute_wlan_batch_transaction_with_advanced<R: SmartLinkRpc>(
    rpc: &mut R,
    src: Address,
    dst: Address,
    caller: u32,
    sync_code: u32,
    source_code: u32,
    updates: &[WlanBatchUpdate<'_>],
    seq: &mut u32,
) -> BatchTransactionOutcome {
    if updates.is_empty() {
        return BatchTransactionOutcome::RejectedBeforeStart {
            detail: "no WLAN updates to apply".into(),
        };
    }

    let start_req = match start_transaction_request(src, dst, *seq, caller) {
        Ok(r) => r,
        Err(e) => {
            return BatchTransactionOutcome::RejectedBeforeStart {
                detail: format!("build Start failed: {e}"),
            };
        }
    };
    *seq += 1;
    match send_status_action(rpc, start_req, START_ACTION) {
        Ok(s) if s.is_success(START_ACTION) => {}
        Ok(s) => {
            return BatchTransactionOutcome::RejectedBeforeStart {
                detail: format!(
                    "Start rejected: ret={} error_code={:?} root={}",
                    s.return_code, s.error_code, s.root_tag
                ),
            };
        }
        Err(e) => {
            let rolled_back = try_rollback(rpc, src, dst, seq, caller);
            return BatchTransactionOutcome::StartTransportError {
                detail: format!("Start transport error: {e}"),
                rolled_back,
            };
        }
    }

    for update in updates {
        let params = &update.base;
        let set_req = match set_wlan_base_configuration_request(src, dst, *seq, caller, params) {
            Ok(r) => r,
            Err(e) => {
                let detail = format!("build SetWlanBaseConfiguration failed: {e}");
                return if try_rollback(rpc, src, dst, seq, caller) {
                    BatchTransactionOutcome::RolledBack { detail }
                } else {
                    BatchTransactionOutcome::IndeterminateRollback { detail }
                };
            }
        };
        *seq += 1;
        match send_status_action(rpc, set_req, SET_WLAN_BASE_CONFIGURATION_ACTION) {
            Ok(s) if s.is_success(SET_WLAN_BASE_CONFIGURATION_ACTION) => {}
            Ok(s) => {
                let detail = format!(
                    "SetWlanBaseConfiguration({}) rejected: ret={} error_code={:?} root={}",
                    params.wlan_index, s.return_code, s.error_code, s.root_tag
                );
                return if try_rollback(rpc, src, dst, seq, caller) {
                    BatchTransactionOutcome::RolledBack { detail }
                } else {
                    BatchTransactionOutcome::IndeterminateRollback { detail }
                };
            }
            Err(e) => {
                let detail = format!(
                    "SetWlanBaseConfiguration({}) transport error: {e}",
                    params.wlan_index
                );
                return if try_rollback(rpc, src, dst, seq, caller) {
                    BatchTransactionOutcome::RolledBack { detail }
                } else {
                    BatchTransactionOutcome::IndeterminateRollback { detail }
                };
            }
        }

        if let Some(ssid_advertised) = update.ssid_advertised {
            let adv_req = match set_wlan_advanced_configuration_request(
                src,
                dst,
                *seq,
                caller,
                params.wlan_index,
                ssid_advertised,
            ) {
                Ok(r) => r,
                Err(e) => {
                    let detail = format!("build SetWlanAdvancedConfiguration failed: {e}");
                    return if try_rollback(rpc, src, dst, seq, caller) {
                        BatchTransactionOutcome::RolledBack { detail }
                    } else {
                        BatchTransactionOutcome::IndeterminateRollback { detail }
                    };
                }
            };
            *seq += 1;
            match send_status_action(rpc, adv_req, SET_WLAN_ADVANCED_CONFIGURATION_ACTION) {
                Ok(s) if s.is_success(SET_WLAN_ADVANCED_CONFIGURATION_ACTION) => {}
                Ok(s) => {
                    let detail = format!(
                        "SetWlanAdvancedConfiguration({}) rejected: ret={} error_code={:?} root={}",
                        params.wlan_index, s.return_code, s.error_code, s.root_tag
                    );
                    return if try_rollback(rpc, src, dst, seq, caller) {
                        BatchTransactionOutcome::RolledBack { detail }
                    } else {
                        BatchTransactionOutcome::IndeterminateRollback { detail }
                    };
                }
                Err(e) => {
                    let detail = format!(
                        "SetWlanAdvancedConfiguration({}) transport error: {e}",
                        params.wlan_index
                    );
                    return if try_rollback(rpc, src, dst, seq, caller) {
                        BatchTransactionOutcome::RolledBack { detail }
                    } else {
                        BatchTransactionOutcome::IndeterminateRollback { detail }
                    };
                }
            }
        }
    }

    let commit_req =
        match commit_transaction_request(src, dst, *seq, caller, sync_code, true, source_code) {
            Ok(r) => r,
            Err(e) => {
                let detail = format!("build Commit failed: {e}");
                return if try_rollback(rpc, src, dst, seq, caller) {
                    BatchTransactionOutcome::RolledBack { detail }
                } else {
                    BatchTransactionOutcome::IndeterminateRollback { detail }
                };
            }
        };
    *seq += 1;
    match send_status_action(rpc, commit_req, COMMIT_ACTION) {
        Ok(s) if s.is_success(COMMIT_ACTION) => BatchTransactionOutcome::Committed,
        Ok(s) => {
            let detail = format!(
                "Commit rejected: ret={} error_code={:?} root={}",
                s.return_code, s.error_code, s.root_tag
            );
            if try_rollback(rpc, src, dst, seq, caller) {
                BatchTransactionOutcome::RolledBack { detail }
            } else {
                BatchTransactionOutcome::IndeterminateRollback { detail }
            }
        }
        Err(e) => BatchTransactionOutcome::IndeterminateCommit {
            detail: format!("Commit transport error (state unknown): {e}"),
        },
    }
}

/// Transport abstraction so SmartLink write/commit/rollback/disable state transitions
/// can be verified deterministically in unit tests without live hardware.
pub trait SmartLinkRpc {
    fn call(&mut self, req: Frame, action_name: &str) -> io::Result<Frame>;
}

/// Outcome of a controlled single-instance SmartLink WLAN write transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionOutcome {
    /// Rejected pre-check or failed `Start`/`SetWlanBaseConfiguration`/`Commit` with no commit applied.
    Uncommitted,
    /// `SetWlanBaseConfiguration` or explicit `Commit` error was cleanly rolled back via `Rollback`.
    RolledBack,
    /// Committed and post-commit readbacks verified active state (`keep` mode).
    CommittedKept,
    /// Committed, verified active, disabled afterward, and post-disable readbacks confirmed `Disabled`.
    /// Original SSID and key of the slot are NOT restored (`disable_only`).
    CommittedAndDisabled,
    /// `Commit` encountered a transport error/timeout; remote commit state is unknown.
    IndeterminateCommit,
    /// `Rollback`, post-commit `keep` verification, or post-write `disable` cleanup failed.
    IndeterminateCleanup,
}

impl TransactionOutcome {
    pub fn is_success(self) -> bool {
        matches!(self, Self::CommittedKept | Self::CommittedAndDisabled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlcIndexProbeResult {
    pub query_type: u32,
    pub rf_band: String,
    pub return_code: i32,
    pub index: Option<u32>,
}

pub struct TransactionReport {
    pub outcome: TransactionOutcome,
    pub before: Option<WlanConfigurationSummary>,
    pub after: Option<WlanConfigurationSummary>,
    pub after_status: Option<String>,
    pub wlc_probes: Vec<WlcIndexProbeResult>,
    pub disabled: Option<WlanConfigurationSummary>,
    pub disabled_status: Option<String>,
    pub original_ssid_key_not_restored: bool,
    pub detail: String,
}

pub struct WlanWritePlan<'a> {
    pub src: Address,
    pub dst: Address,
    pub caller: u32,
    pub wlan_index: u32,
    pub ssid: &'a str,
    pub key: &'a str,
    pub standard: &'a str,
    pub sync_time: i32,
    pub disable_after_write: bool,
    pub probe_wlc_band: Option<&'a str>,
}

fn send_status_action<R: SmartLinkRpc>(
    rpc: &mut R,
    req: Frame,
    action: &str,
) -> io::Result<ActionStatusResponse> {
    let resp = rpc.call(req, action)?;
    parse_action_status_response(&resp)
}

fn try_rollback<R: SmartLinkRpc>(
    rpc: &mut R,
    src: Address,
    dst: Address,
    seq: &mut u32,
    caller: u32,
) -> bool {
    let Ok(req) = rollback_transaction_request(src, dst, *seq, caller) else {
        return false;
    };
    *seq += 1;
    match send_status_action(rpc, req, ROLLBACK_ACTION) {
        Ok(status) => status.is_success(ROLLBACK_ACTION),
        Err(_) => false,
    }
}

fn find_instance_status(cfg: &WlanBasicSummary, wlan_index: u32) -> Option<String> {
    cfg.entries
        .iter()
        .find(|e| e.wl_inst == Some(wlan_index))
        .and_then(|e| e.status.clone())
}

/// Execute a controlled single-instance WLAN write transaction (`Start -> Set -> Commit`),
/// distinguishing uncommitted, rolled-back, committed, and indeterminate states.
pub fn execute_wlan_write_transaction<R: SmartLinkRpc>(
    rpc: &mut R,
    basic_cfg: &WlanBasicSummary,
    plan: &WlanWritePlan<'_>,
    seq: &mut u32,
) -> TransactionReport {
    let mut report = TransactionReport {
        outcome: TransactionOutcome::Uncommitted,
        before: None,
        after: None,
        after_status: None,
        wlc_probes: Vec::new(),
        disabled: None,
        disabled_status: None,
        original_ssid_key_not_restored: false,
        detail: String::new(),
    };

    if find_instance_status(basic_cfg, plan.wlan_index).as_deref() != Some("Disabled") {
        report.detail = format!(
            "wl_inst={} is not Disabled in GetAllWlanBasicCfg",
            plan.wlan_index
        );
        return report;
    }

    let before_req = match get_wlan_configuration_request(
        plan.src,
        plan.dst,
        *seq,
        plan.caller,
        plan.wlan_index,
    ) {
        Ok(r) => r,
        Err(e) => {
            report.detail = format!("build pre-readback failed: {e}");
            return report;
        }
    };
    *seq += 1;
    let before = match rpc
        .call(before_req, GET_WLAN_CONFIGURATION_ACTION)
        .and_then(|f| parse_wlan_configuration_response(&f))
    {
        Ok(cfg) if cfg.return_code == 0 && cfg.enable == Some(false) => cfg,
        Ok(cfg) => {
            report.detail = format!(
                "pre-readback rejected: ret={} enable={:?}",
                cfg.return_code, cfg.enable
            );
            report.before = Some(cfg);
            return report;
        }
        Err(e) => {
            report.detail = format!("pre-readback failed: {e}");
            return report;
        }
    };
    let cleanup_used_cover = before.used_for_cover.unwrap_or(false);
    let cleanup_standard = before
        .standard
        .clone()
        .unwrap_or_else(|| plan.standard.to_string());
    let cleanup_beacon = before
        .beacon_type
        .clone()
        .unwrap_or_else(|| "Basic".to_string());
    let cleanup_basic_enc = before
        .basic_encryption
        .clone()
        .unwrap_or_else(|| "None".to_string());
    let cleanup_basic_auth = before
        .basic_auth
        .clone()
        .unwrap_or_else(|| "None".to_string());
    let cleanup_wpa_enc = before
        .wpa_encryption
        .clone()
        .unwrap_or_else(|| "AESEncryption".to_string());
    let cleanup_wpa_auth = before
        .wpa_auth
        .clone()
        .unwrap_or_else(|| "PSKAuthentication".to_string());
    let cleanup_11i_enc = before
        .ieee11i_encryption
        .clone()
        .unwrap_or_else(|| "AESEncryption".to_string());
    let cleanup_11i_auth = before
        .ieee11i_auth
        .clone()
        .unwrap_or_else(|| "PSKAuthentication".to_string());
    let cleanup_mix_enc = before
        .mix_encryption
        .clone()
        .unwrap_or_else(|| "TKIPandAESEncryption".to_string());
    let cleanup_mix_auth = before
        .mix_auth
        .clone()
        .unwrap_or_else(|| "PSKAuthentication".to_string());
    let cleanup_up_inst = before.up_ssid_inst.unwrap_or(1);
    let cleanup_pmf = before.pmf.unwrap_or(0);
    let cleanup_mng = before.mng_ssid.unwrap_or(0);
    report.before = Some(before);

    let start_req = match start_transaction_request(plan.src, plan.dst, *seq, plan.caller) {
        Ok(r) => r,
        Err(e) => {
            report.detail = format!("build Start failed: {e}");
            return report;
        }
    };
    *seq += 1;
    match send_status_action(rpc, start_req, START_ACTION) {
        Ok(s) if s.is_success(START_ACTION) => {}
        Ok(s) => {
            report.detail = format!(
                "Start rejected: ret={} error_code={:?} root={}",
                s.return_code, s.error_code, s.root_tag
            );
            return report;
        }
        Err(e) => {
            report.detail = format!("Start transport error: {e}");
            return report;
        }
    }

    let set_req = match set_wlan_base_configuration_request(
        plan.src,
        plan.dst,
        *seq,
        plan.caller,
        &WlanBaseConfigParams {
            wlan_index: plan.wlan_index,
            ssid: plan.ssid,
            enable: true,
            used_for_cover: true,
            standard: plan.standard,
            beacon_type: "11i",
            basic_encryption: "None",
            basic_auth: "None",
            wpa_encryption: "AESEncryption",
            wpa_auth: "PSKAuthentication",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "TKIPandAESEncryption",
            mix_auth: "PSKAuthentication",
            wep_level: "Disabled",
            wep_key_index: 1,
            key: plan.key,
            up_ssid_inst: 1,
            pmf: 0,
            mng_ssid: 0,
            sync_time: plan.sync_time,
            used_for_multilink: false,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            let rolled = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
            report.outcome = if rolled {
                TransactionOutcome::RolledBack
            } else {
                TransactionOutcome::IndeterminateCleanup
            };
            report.detail = format!("build SetWlanBaseConfiguration failed: {e}");
            return report;
        }
    };
    *seq += 1;
    match send_status_action(rpc, set_req, SET_WLAN_BASE_CONFIGURATION_ACTION) {
        Ok(s) if s.is_success(SET_WLAN_BASE_CONFIGURATION_ACTION) => {}
        Ok(s) => {
            let rolled = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
            report.outcome = if rolled {
                TransactionOutcome::RolledBack
            } else {
                TransactionOutcome::IndeterminateCleanup
            };
            report.detail = format!(
                "SetWlanBaseConfiguration rejected: ret={} error_code={:?} root={}",
                s.return_code, s.error_code, s.root_tag
            );
            return report;
        }
        Err(e) => {
            let rolled = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
            report.outcome = if rolled {
                TransactionOutcome::RolledBack
            } else {
                TransactionOutcome::IndeterminateCleanup
            };
            report.detail = format!("SetWlanBaseConfiguration transport error: {e}");
            return report;
        }
    }

    let commit_req =
        match commit_transaction_request(plan.src, plan.dst, *seq, plan.caller, 1, true, 758) {
            Ok(r) => r,
            Err(e) => {
                let rolled = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
                report.outcome = if rolled {
                    TransactionOutcome::RolledBack
                } else {
                    TransactionOutcome::IndeterminateCleanup
                };
                report.detail = format!("build Commit failed: {e}");
                return report;
            }
        };
    *seq += 1;
    match send_status_action(rpc, commit_req, COMMIT_ACTION) {
        Ok(s) if s.is_success(COMMIT_ACTION) => {
            report.original_ssid_key_not_restored = true;
        }
        Ok(s) => {
            let rolled = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
            report.outcome = if rolled {
                TransactionOutcome::RolledBack
            } else {
                TransactionOutcome::IndeterminateCommit
            };
            report.detail = format!(
                "Commit rejected: ret={} error_code={:?} root={}",
                s.return_code, s.error_code, s.root_tag
            );
            return report;
        }
        Err(e) => {
            // Transport timeout/EOF during Commit leaves device commit state unknown.
            if let Ok(check_req) = get_wlan_configuration_request(
                plan.src,
                plan.dst,
                *seq,
                plan.caller,
                plan.wlan_index,
            ) {
                *seq += 1;
                if let Ok(resp) = rpc.call(check_req, GET_WLAN_CONFIGURATION_ACTION) {
                    report.after = parse_wlan_configuration_response(&resp).ok();
                }
            }
            report.outcome = TransactionOutcome::IndeterminateCommit;
            report.detail = format!("Commit transport error (state unknown): {e}");
            return report;
        }
    }

    // Post-commit readback; errors here are recorded, never allowed to skip disable cleanup.
    if let Ok(after_req) =
        get_wlan_configuration_request(plan.src, plan.dst, *seq, plan.caller, plan.wlan_index)
    {
        *seq += 1;
        if let Ok(resp) = rpc.call(after_req, GET_WLAN_CONFIGURATION_ACTION) {
            report.after = parse_wlan_configuration_response(&resp).ok();
        }
    }
    if let Ok(list_req) = get_all_wlan_basic_cfg_request(plan.src, plan.dst, *seq, plan.caller) {
        *seq += 1;
        if let Ok(resp) = rpc.call(list_req, GET_ALL_WLAN_BASIC_CFG_ACTION) {
            if let Ok(cfg) = parse_all_wlan_basic_cfg_response(&resp) {
                report.after_status = find_instance_status(&cfg, plan.wlan_index);
            }
        }
    }
    let verified_active = report
        .after
        .as_ref()
        .is_some_and(|c| c.enable == Some(true))
        && report.after_status.as_deref() == Some("Up");

    if let Some(band) = plan.probe_wlc_band {
        let opposite_band = if band == "2.4G" { "5G" } else { "2.4G" };
        for (query_type, probe_band) in [(1u32, band), (2u32, band), (1u32, opposite_band)] {
            if let Ok(req) = get_wlc_index_for_cover_request(
                plan.src,
                plan.dst,
                *seq,
                plan.caller,
                query_type,
                plan.ssid,
                probe_band,
            ) {
                *seq += 1;
                if let Ok(resp) = rpc.call(req, GET_WLC_INDEX_ACTION) {
                    if let Ok((return_code, index)) = parse_wlc_index_for_cover_response(&resp) {
                        report.wlc_probes.push(WlcIndexProbeResult {
                            query_type,
                            rf_band: probe_band.to_string(),
                            return_code,
                            index,
                        });
                    }
                }
            }
        }
    }

    if !plan.disable_after_write {
        if verified_active {
            report.outcome = TransactionOutcome::CommittedKept;
            report.detail = "committed and verified active".to_string();
        } else {
            report.outcome = TransactionOutcome::IndeterminateCleanup;
            report.detail = "committed but post-commit readback failed or mismatched".to_string();
        }
        return report;
    }

    // Disable cleanup: restores readable pre-write attributes while setting Enable=0;
    // original NewSSID/NewKey cannot be restored via readback and remain overwritten.
    let dis_start = match start_transaction_request(plan.src, plan.dst, *seq, plan.caller) {
        Ok(r) => r,
        Err(e) => {
            report.outcome = TransactionOutcome::IndeterminateCleanup;
            report.detail = format!("build disable Start failed: {e}");
            return report;
        }
    };
    *seq += 1;
    if !matches!(send_status_action(rpc, dis_start, START_ACTION), Ok(s) if s.is_success(START_ACTION))
    {
        report.outcome = TransactionOutcome::IndeterminateCleanup;
        report.detail = "disable Start failed".to_string();
        return report;
    }

    let dis_set = match set_wlan_base_configuration_request(
        plan.src,
        plan.dst,
        *seq,
        plan.caller,
        &WlanBaseConfigParams {
            wlan_index: plan.wlan_index,
            ssid: plan.ssid,
            enable: false,
            used_for_cover: cleanup_used_cover,
            standard: &cleanup_standard,
            beacon_type: &cleanup_beacon,
            basic_encryption: &cleanup_basic_enc,
            basic_auth: &cleanup_basic_auth,
            wpa_encryption: &cleanup_wpa_enc,
            wpa_auth: &cleanup_wpa_auth,
            ieee11i_encryption: &cleanup_11i_enc,
            ieee11i_auth: &cleanup_11i_auth,
            mix_encryption: &cleanup_mix_enc,
            mix_auth: &cleanup_mix_auth,
            wep_level: "Disabled",
            wep_key_index: 1,
            key: plan.key,
            up_ssid_inst: cleanup_up_inst,
            pmf: cleanup_pmf,
            mng_ssid: cleanup_mng,
            sync_time: plan.sync_time + 1,
            used_for_multilink: false,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
            report.outcome = TransactionOutcome::IndeterminateCleanup;
            report.detail = format!("build disable SetWlanBaseConfiguration failed: {e}");
            return report;
        }
    };
    *seq += 1;
    if !matches!(
        send_status_action(rpc, dis_set, SET_WLAN_BASE_CONFIGURATION_ACTION),
        Ok(s) if s.is_success(SET_WLAN_BASE_CONFIGURATION_ACTION)
    ) {
        let _ = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
        report.outcome = TransactionOutcome::IndeterminateCleanup;
        report.detail = "disable SetWlanBaseConfiguration failed".to_string();
        return report;
    }

    let dis_commit =
        match commit_transaction_request(plan.src, plan.dst, *seq, plan.caller, 2, true, 758) {
            Ok(r) => r,
            Err(e) => {
                let _ = try_rollback(rpc, plan.src, plan.dst, seq, plan.caller);
                report.outcome = TransactionOutcome::IndeterminateCleanup;
                report.detail = format!("build disable Commit failed: {e}");
                return report;
            }
        };
    *seq += 1;
    if !matches!(send_status_action(rpc, dis_commit, COMMIT_ACTION), Ok(s) if s.is_success(COMMIT_ACTION))
    {
        report.outcome = TransactionOutcome::IndeterminateCleanup;
        report.detail = "disable Commit failed".to_string();
        return report;
    }

    if let Ok(req) =
        get_wlan_configuration_request(plan.src, plan.dst, *seq, plan.caller, plan.wlan_index)
    {
        *seq += 1;
        if let Ok(resp) = rpc.call(req, GET_WLAN_CONFIGURATION_ACTION) {
            report.disabled = parse_wlan_configuration_response(&resp).ok();
        }
    }
    if let Ok(req) = get_all_wlan_basic_cfg_request(plan.src, plan.dst, *seq, plan.caller) {
        *seq += 1;
        if let Ok(resp) = rpc.call(req, GET_ALL_WLAN_BASIC_CFG_ACTION) {
            if let Ok(cfg) = parse_all_wlan_basic_cfg_response(&resp) {
                report.disabled_status = find_instance_status(&cfg, plan.wlan_index);
            }
        }
    }

    let verified_disabled = report
        .disabled
        .as_ref()
        .is_some_and(|c| c.enable == Some(false))
        && report.disabled_status.as_deref() == Some("Disabled");
    if verified_active && verified_disabled {
        report.outcome = TransactionOutcome::CommittedAndDisabled;
        report.detail =
            "committed active, verified, and disabled afterward (original SSID/key not restored)"
                .to_string();
    } else {
        report.outcome = TransactionOutcome::IndeterminateCleanup;
        report.detail = format!(
            "cleanup verification incomplete: verified_active={verified_active} verified_disabled={verified_disabled}"
        );
    }
    report
}

/// One bounded session: only the observed, empty HG-address request is answered.
pub struct AddressSession {
    descriptor: [u8; ADDRESS_LEN],
    answered: bool,
}

pub enum Event {
    Notification { message_id: u32, length: usize },
    AddressResponse(Frame),
    Response(Frame),
    Unsupported,
}

impl AddressSession {
    pub fn new(address: Ipv4Addr, mac: [u8; 6]) -> io::Result<Self> {
        let discovery = hg_discovery_response(&DISCOVERY_REQUEST, address, mac, 1)?;
        Ok(Self {
            descriptor: discovery[16..164].try_into().unwrap(),
            answered: false,
        })
    }

    pub fn handle(&mut self, frame: Frame) -> Event {
        if matches!(frame.header.kind, Kind::Notify) {
            // XML conversion keeps a packed-data length in the notification
            // header; it does not necessarily equal the XML wire length.
            if frame.payload.len() < 20
                || frame.header.format > 1
                || (frame.header.format == 0
                    && word(&frame.payload, 16) as usize != frame.payload.len() - 20)
            {
                return Event::Unsupported;
            }
            return Event::Notification {
                message_id: word(&frame.payload, 8),
                length: frame.payload.len(),
            };
        }
        if matches!(frame.header.kind, Kind::Response) {
            return Event::Response(frame);
        }
        if self.answered
            || !matches!(frame.header.kind, Kind::Request)
            || frame.header.format != 0
            || frame.payload.len() != RPC_HEADER_LEN
            || word(&frame.payload, 12) != GET_HG_ADDRESS
            || word(&frame.payload, 20) != 0
            || word(&frame.payload, 24) < ADDRESS_LEN as u32
        {
            return Event::Unsupported;
        }
        let mut payload = vec![0; RPC_HEADER_LEN + ADDRESS_LEN];
        payload[12..16].copy_from_slice(&GET_HG_ADDRESS.to_le_bytes());
        payload[24..28].copy_from_slice(&(ADDRESS_LEN as u32).to_le_bytes());
        payload[RPC_HEADER_LEN..].copy_from_slice(&self.descriptor);
        self.answered = true;
        Event::AddressResponse(Frame {
            header: Header {
                format: frame.header.format,
                sequence: frame.header.sequence,
                source: frame.header.destination,
                destination: frame.header.source,
                kind: Kind::Response,
            },
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::framing::Address;
    use super::*;

    #[test]
    fn wlc_index_lookup_encodes_and_rejects_ambiguous_responses() {
        let address = Address {
            device: 1,
            service: 1,
        };
        let req =
            get_wlc_index_for_cover_request(address, address, 1, 1, 1, "a&b", "2.4G").unwrap();
        assert_eq!(word(&req.payload, 4), 7);
        assert_eq!(word(&req.payload, 20), 54);
        assert_eq!(word(&req.payload, 24), 12);
        assert!(req.payload.windows(7).any(|w| w == b"a&amp;b"));
        assert!(get_wlc_index_for_cover_request(
            address,
            address,
            1,
            1,
            1,
            &"x".repeat(33),
            "2.4G"
        )
        .is_err());
        let mut response = req;
        response.header.kind = Kind::Response;
        response.payload = vec![0; RPC_HEADER_LEN];
        response.payload.extend_from_slice(b"<GetWLCIndexForCover><NewWlanConfigurationIndex>0</NewWlanConfigurationIndex></GetWLCIndexForCover>");
        assert_eq!(
            parse_wlc_index_for_cover_response(&response).unwrap(),
            (0, Some(0))
        );
        response.payload = vec![0; RPC_HEADER_LEN];
        response.payload.extend_from_slice(b"<GetWLCIndexForCover><NewWlanConfigurationIndex>1</NewWlanConfigurationIndex><NewWlanConfigurationIndex>2</NewWlanConfigurationIndex></GetWLCIndexForCover>");
        assert!(parse_wlc_index_for_cover_response(&response).is_err());
    }

    fn request(capacity: u32) -> Frame {
        let mut payload = vec![0; RPC_HEADER_LEN];
        payload[12..16].copy_from_slice(&GET_HG_ADDRESS.to_le_bytes());
        payload[24..28].copy_from_slice(&capacity.to_le_bytes());
        Frame {
            header: Header {
                format: 0,
                sequence: 42,
                source: Address {
                    device: 2,
                    service: 3,
                },
                destination: Address {
                    device: 1,
                    service: 4,
                },
                kind: Kind::Request,
            },
            payload,
        }
    }

    #[test]
    fn replies_once_only_to_valid_address_request() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let mac = [2, 0, 0, 0, 0, 1];
        let mut session = AddressSession::new(ip, mac).unwrap();
        assert!(matches!(session.handle(request(147)), Event::Unsupported));
        let Event::AddressResponse(response) = session.handle(request(148)) else {
            panic!("missing response")
        };
        assert!(matches!(response.header.kind, Kind::Response));
        assert_eq!(response.header.sequence, 42);
        assert_eq!(response.header.source.device, 1);
        assert_eq!(response.header.destination.device, 2);
        assert_eq!(word(&response.payload, 12), GET_HG_ADDRESS);
        assert_eq!(word(&response.payload, 24), 148);
        let expected = hg_discovery_response(&DISCOVERY_REQUEST, ip, mac, 1).unwrap();
        assert_eq!(&response.payload[28..], &expected[16..164]);
        assert!(matches!(session.handle(request(148)), Event::Unsupported));
    }

    #[test]
    fn notification_header_identifies_message_and_checks_body_size() {
        let mut session =
            AddressSession::new(Ipv4Addr::new(192, 0, 2, 1), [2, 0, 0, 0, 0, 1]).unwrap();
        let mut frame = request(148);
        frame.header.kind = Kind::Notify;
        frame.payload = vec![0; 52];
        frame.payload[8..12].copy_from_slice(&0x10002u32.to_le_bytes());
        frame.payload[16..20].copy_from_slice(&32u32.to_le_bytes());
        assert!(matches!(
            session.handle(frame),
            Event::Notification {
                message_id: 0x10002,
                length: 52
            }
        ));
        let mut invalid = request(148);
        invalid.header.kind = Kind::Notify;
        assert!(matches!(session.handle(invalid), Event::Unsupported));
        let mut xml = request(148);
        xml.header.kind = Kind::Notify;
        xml.header.format = 1;
        xml.payload[8..12].copy_from_slice(&0x10013u32.to_le_bytes());
        xml.payload[16..20].copy_from_slice(&152u32.to_le_bytes());
        assert!(matches!(
            session.handle(xml),
            Event::Notification {
                message_id: 0x10013,
                ..
            }
        ));
    }

    #[test]
    fn device_info_request_and_response_require_matching_route_and_action() {
        let source = Address {
            device: 1,
            service: 2,
        };
        let destination = Address {
            device: 7,
            service: 3,
        };
        let request = get_device_info_request(source, destination, 42, 5).unwrap();
        assert_eq!(word(&request.payload, 4), 0);
        assert_eq!(word(&request.payload, 8), WIFI_RPC_ID);
        assert_eq!(word(&request.payload, 12), GET_DEVICE_INFO);
        assert_eq!(word(&request.payload, 16), 5);
        assert_eq!(word(&request.payload, 20), 0);
        assert_eq!(word(&request.payload, 24), 1303);
        assert_eq!(&request.payload[28..], b"<GetDeviceInfo/>\0");
        let mut response = Frame {
            header: Header {
                format: 1,
                sequence: 42,
                source: destination,
                destination: source,
                kind: Kind::Response,
            },
            payload: vec![0; RPC_HEADER_LEN],
        };
        response.payload[12..16].copy_from_slice(&GET_DEVICE_INFO.to_le_bytes());
        assert!(is_device_info_response(&request, &response));
        response.header.sequence += 1;
        assert!(!is_device_info_response(&request, &response));
        response.header.sequence -= 1;
        // AP wildcard service 3 translates to handler ProcID in response source.service.
        response.header.source.service = 0x408d_63c4;
        assert!(is_device_info_response(&request, &response));
        response.header.source.service = 0;
        assert!(!is_device_info_response(&request, &response));
        response.header.source = destination;
        response.payload[12] ^= 1;
        assert!(!is_device_info_response(&request, &response));
    }

    #[test]
    fn parses_redacted_device_info_and_wlan_basic_cfg_responses() {
        let mut dev_payload = vec![0; RPC_HEADER_LEN];
        dev_payload[12..16].copy_from_slice(&GET_DEVICE_INFO.to_le_bytes());
        dev_payload[24..28].copy_from_slice(&1303u32.to_le_bytes());
        dev_payload.extend_from_slice(
            b"<GetDeviceInfo><NewNetworkSyncCode>7</NewNetworkSyncCode><NewSerialNumber>SECRET_SN</NewSerialNumber><NewLanMac>02:00:00:00:00:01</NewLanMac><NewWiFiBands>2.4G,5G</NewWiFiBands></GetDeviceInfo>\0",
        );
        let dev_resp = Frame {
            header: Header {
                format: 1,
                sequence: 1,
                source: Address {
                    device: 7,
                    service: 0x408d_63c4,
                },
                destination: Address {
                    device: 1,
                    service: 1,
                },
                kind: Kind::Response,
            },
            payload: dev_payload,
        };
        let dev_summary = parse_device_info_response(&dev_resp).unwrap();
        assert_eq!(dev_summary.return_code, 0);
        assert_eq!(dev_summary.root_tag, "GetDeviceInfo");
        assert_eq!(dev_summary.sync_code, Some(7));
        assert_eq!(dev_summary.wifi_bands.as_deref(), Some("2.4G,5G"));
        assert!(dev_summary.has_serial_number);
        assert!(dev_summary.has_lan_mac);

        let wlan_req = get_all_wlan_basic_cfg_request(
            Address {
                device: 1,
                service: 1,
            },
            Address {
                device: 7,
                service: 3,
            },
            9,
            1,
        )
        .unwrap();
        assert_eq!(
            word(&wlan_req.payload, 12),
            crc32(GET_ALL_WLAN_BASIC_CFG_ACTION.as_bytes())
        );
        let mut wlan_payload = vec![0; RPC_HEADER_LEN];
        wlan_payload[12..16]
            .copy_from_slice(&crc32(GET_ALL_WLAN_BASIC_CFG_ACTION.as_bytes()).to_le_bytes());
        wlan_payload[24..28].copy_from_slice(&256u32.to_le_bytes());
        wlan_payload.extend_from_slice(
            b"<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"2\"><AllWlanBasicParaInstance1 Ssid=\"TestNet\" Bssid=\"02:00:00:00:00:02\" Status=\"Up\" WlInst=\"1\"/><AllWlanBasicParaInstance2 Ssid=\"TestNet5G\" Bssid=\"02:00:00:00:00:03\" Status=\"Up\" WlInst=\"5\"/></AllWlanBasicPara></GetAllWlanBasicCfg>\0",
        );
        let wlan_resp = Frame {
            header: Header {
                format: 1,
                sequence: 9,
                source: Address {
                    device: 7,
                    service: 0x408d_63c4,
                },
                destination: Address {
                    device: 1,
                    service: 1,
                },
                kind: Kind::Response,
            },
            payload: wlan_payload,
        };
        assert!(is_all_wlan_basic_cfg_response(&wlan_req, &wlan_resp));
        let wlan_summary = parse_all_wlan_basic_cfg_response(&wlan_resp).unwrap();
        assert_eq!(wlan_summary.declared_instances, Some(2));
        assert_eq!(wlan_summary.entries.len(), 2);
        assert_eq!(wlan_summary.entries[0].wl_inst, Some(1));
        assert_eq!(wlan_summary.entries[0].status.as_deref(), Some("Up"));
        assert_eq!(wlan_summary.entries[0].ssid_len, Some(7));
        assert!(wlan_summary.entries[0].has_bssid);
        assert_eq!(wlan_summary.entries[1].wl_inst, Some(5));
    }

    #[test]
    fn address_notify_validates_mac_and_crc32_device_id() {
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let desc = hg_discovery_response(&DISCOVERY_REQUEST, ip, mac, 1).unwrap();
        let expected_id = crc32(&mac);
        let mut payload = vec![0; 20 + ADDRESS_LEN];
        payload[8..12].copy_from_slice(&NOTIFY_ADDRESS_INFO.to_le_bytes());
        payload[16..20].copy_from_slice(&(ADDRESS_LEN as u32).to_le_bytes());
        payload[20..].copy_from_slice(&desc[16..164]);
        let mut frame = Frame {
            header: Header {
                format: 0,
                sequence: 1,
                source: Address {
                    device: expected_id,
                    service: 1,
                },
                destination: Address {
                    device: 0,
                    service: 1,
                },
                kind: Kind::Notify,
            },
            payload,
        };
        let parsed = parse_address_notify(&frame).expect("valid 0x10008");
        assert_eq!(parsed.mac, mac);
        assert!(parsed.crc_matches_mac());
        assert!(parsed.header_matches_descriptor());

        frame.header.source.device ^= 1;
        let mismatched_hdr = parse_address_notify(&frame).expect("still parses");
        assert!(!mismatched_hdr.header_matches_descriptor());

        frame.payload[20 + 136] = 0x03; // multicast MAC rejected
        assert!(parse_address_notify(&frame).is_none());
    }

    #[test]
    fn encodes_and_parses_wlan_transaction_and_config_readback() {
        let src = Address {
            device: 1,
            service: 1,
        };
        let dst = Address {
            device: 7,
            service: 3,
        };
        let get_cfg = get_wlan_configuration_request(src, dst, 10, 1, 4).unwrap();
        assert_eq!(word(&get_cfg.payload, 4), 1);
        assert_eq!(word(&get_cfg.payload, 20), 4);
        assert_eq!(word(&get_cfg.payload, 24), 548);
        assert_eq!(
            &get_cfg.payload[28..],
            b"<GetWlanConfiguration><NewWlanConfigurationIndex>4</NewWlanConfigurationIndex></GetWlanConfiguration>\0"
        );

        let start = start_transaction_request(src, dst, 11, 1).unwrap();
        assert_eq!(word(&start.payload, 12), crc32(b"Start"));
        assert_eq!(&start.payload[28..], b"<Start/>\0");

        let rollback = rollback_transaction_request(src, dst, 12, 1).unwrap();
        assert_eq!(word(&rollback.payload, 12), crc32(b"Rollback"));
        assert_eq!(&rollback.payload[28..], b"<Rollback/>\0");

        let commit = commit_transaction_request(src, dst, 13, 1, 99, true, 758).unwrap();
        assert_eq!(word(&commit.payload, 4), 7);
        assert_eq!(word(&commit.payload, 20), 12);
        assert_eq!(
            &commit.payload[28..],
            b"<Commit><NewNetworkSyncCode>99</NewNetworkSyncCode><ApOnlineFlag>1</ApOnlineFlag><Source>758</Source></Commit>\0"
        );

        let set_req = set_wlan_base_configuration_request(
            src,
            dst,
            14,
            1,
            &WlanBaseConfigParams {
                wlan_index: 4,
                ssid: "Test&SSID<1>",
                enable: true,
                used_for_cover: true,
                standard: "11ax",
                beacon_type: "11i",
                basic_encryption: "None",
                basic_auth: "None",
                wpa_encryption: "AESEncryption",
                wpa_auth: "PSKAuthentication",
                ieee11i_encryption: "AESEncryption",
                ieee11i_auth: "PSKAuthentication",
                mix_encryption: "TKIPandAESEncryption",
                mix_auth: "PSKAuthentication",
                wep_level: "Disabled",
                wep_key_index: 1,
                key: "Secret&Key",
                up_ssid_inst: 1,
                pmf: 0,
                mng_ssid: 0,
                sync_time: 12345,
                used_for_multilink: false,
            },
        )
        .unwrap();
        assert_eq!(word(&set_req.payload, 4), 0x003f_ffff);
        assert_eq!(word(&set_req.payload, 20), 545);
        assert_eq!(word(&set_req.payload, 24), 332);
        let xml_str = std::str::from_utf8(&set_req.payload[28..set_req.payload.len() - 1]).unwrap();
        assert!(xml_str.contains("<NewSSID>Test&amp;SSID&lt;1&gt;</NewSSID>"));
        assert!(xml_str.contains("<NewKey>Secret&amp;Key</NewKey>"));

        let mut status_payload = vec![0; RPC_HEADER_LEN];
        status_payload[12..16].copy_from_slice(&crc32(b"Commit").to_le_bytes());
        status_payload[24..28].copy_from_slice(&332u32.to_le_bytes());
        status_payload.extend_from_slice(
            b"<Commit><NewErrorCode>0</NewErrorCode><NewErrorDescription>Success</NewErrorDescription></Commit>\0",
        );
        let status_resp = Frame {
            header: Header {
                format: 1,
                sequence: 13,
                source: Address {
                    device: 7,
                    service: 0x408d_63c4,
                },
                destination: src,
                kind: Kind::Response,
            },
            payload: status_payload,
        };
        assert!(is_wifi_action_response(&commit, &status_resp, "Commit"));
        let status = parse_action_status_response(&status_resp).unwrap();
        assert_eq!(status.return_code, 0);
        assert_eq!(status.error_code, Some(0));
        assert_eq!(status.error_description.as_deref(), Some("Success"));

        let mut cfg_payload = vec![0; RPC_HEADER_LEN];
        cfg_payload[12..16].copy_from_slice(&crc32(b"GetWlanConfiguration").to_le_bytes());
        cfg_payload[24..28].copy_from_slice(&548u32.to_le_bytes());
        cfg_payload.extend_from_slice(
            b"<GetWlanConfiguration><NewSSID>MyTest</NewSSID><NewEnable>1</NewEnable><NewCanUsedForCover>1</NewCanUsedForCover><NewUsedForCover>1</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>11i</NewBeaconType><NewIEEE11iEncryptionModes>AESEncryption</NewIEEE11iEncryptionModes><NewIEEE11iAuthenticationMode>PSKAuthentication</NewIEEE11iAuthenticationMode><NewBSSID>02:00:00:00:00:04</NewBSSID><NewKey>PASS1234</NewKey></GetWlanConfiguration>\0",
        );
        let cfg_resp = Frame {
            header: Header {
                format: 1,
                sequence: 10,
                source: Address {
                    device: 7,
                    service: 0x408d_63c4,
                },
                destination: src,
                kind: Kind::Response,
            },
            payload: cfg_payload,
        };
        assert!(is_wifi_action_response(
            &get_cfg,
            &cfg_resp,
            "GetWlanConfiguration"
        ));
        let parsed_cfg = parse_wlan_configuration_response(&cfg_resp).unwrap();
        assert_eq!(parsed_cfg.ssid_len, Some(6));
        assert!(parsed_cfg.has_bssid);
        assert!(parsed_cfg.has_key);
        assert_eq!(parsed_cfg.enable, Some(true));
        assert_eq!(parsed_cfg.standard.as_deref(), Some("11ax"));
        assert_eq!(parsed_cfg.beacon_type.as_deref(), Some("11i"));
    }

    fn make_status_frame(seq: u32, action: &str, body_xml: &[u8], ret_code: i32) -> Frame {
        let mut payload = vec![0; RPC_HEADER_LEN];
        payload[12..16].copy_from_slice(&crc32(action.as_bytes()).to_le_bytes());
        payload[20..24].copy_from_slice(&(ret_code as u32).to_le_bytes());
        payload[24..28].copy_from_slice(&(body_xml.len() as u32).to_le_bytes());
        payload.extend_from_slice(body_xml);
        Frame {
            header: Header {
                format: 1,
                sequence: seq,
                source: Address {
                    device: 7,
                    service: 0x408d_63c4,
                },
                destination: Address {
                    device: 1,
                    service: 1,
                },
                kind: Kind::Response,
            },
            payload,
        }
    }

    fn make_wlan_cfg_frame(seq: u32, enabled: bool, beacon: &str) -> Frame {
        let xml = format!(
            "<GetWlanConfiguration><NewEnable>{}</NewEnable><NewUsedForCover>0</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>{beacon}</NewBeaconType></GetWlanConfiguration>\0",
            u8::from(enabled)
        );
        make_status_frame(seq, GET_WLAN_CONFIGURATION_ACTION, xml.as_bytes(), 0)
    }

    fn make_basic_list_frame(seq: u32, status4: &str) -> Frame {
        let xml = format!(
            "<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"1\"><AllWlanBasicParaInstance1 Ssid=\"Test\" Bssid=\"02:00:00:00:00:04\" Status=\"{status4}\" WlInst=\"4\"/></AllWlanBasicPara></GetAllWlanBasicCfg>\0"
        );
        make_status_frame(seq, GET_ALL_WLAN_BASIC_CFG_ACTION, xml.as_bytes(), 0)
    }

    struct MockRpc {
        calls: Vec<String>,
        responder: Box<dyn FnMut(&Frame, &str) -> io::Result<Frame>>,
    }

    impl SmartLinkRpc for MockRpc {
        fn call(&mut self, req: Frame, action_name: &str) -> io::Result<Frame> {
            self.calls.push(action_name.to_string());
            (self.responder)(&req, action_name)
        }
    }

    #[test]
    fn action_status_rejects_missing_empty_or_mismatched_error_code() {
        let empty = make_status_frame(1, "Commit", b"", 0);
        assert!(!parse_action_status_response(&empty)
            .unwrap()
            .is_success("Commit"));

        let missing_code = make_status_frame(
            1,
            "Commit",
            b"<Commit><NewErrorDescription>Success</NewErrorDescription></Commit>\0",
            0,
        );
        assert!(!parse_action_status_response(&missing_code)
            .unwrap()
            .is_success("Commit"));

        let wrong_root = make_status_frame(
            1,
            "Commit",
            b"<Start><NewErrorCode>0</NewErrorCode></Start>\0",
            0,
        );
        assert!(!parse_action_status_response(&wrong_root)
            .unwrap()
            .is_success("Commit"));

        let nonzero = make_status_frame(
            1,
            "Commit",
            b"<Commit><NewErrorCode>104</NewErrorCode></Commit>\0",
            0,
        );
        assert!(!parse_action_status_response(&nonzero)
            .unwrap()
            .is_success("Commit"));

        let valid = make_status_frame(
            1,
            "Commit",
            b"<Commit><NewErrorCode>0</NewErrorCode></Commit>\0",
            0,
        );
        assert!(parse_action_status_response(&valid)
            .unwrap()
            .is_success("Commit"));
    }

    #[test]
    fn transaction_distinguishes_rollback_indeterminate_commit_and_cleanup_failures() {
        let basic_disabled =
            parse_all_wlan_basic_cfg_response(&make_basic_list_frame(1, "Disabled")).unwrap();
        let src = Address {
            device: 1,
            service: 1,
        };
        let dst = Address {
            device: 7,
            service: 3,
        };
        let plan = WlanWritePlan {
            src,
            dst,
            caller: 1,
            wlan_index: 4,
            ssid: "TestNet",
            key: "ephemeral-secret",
            standard: "11ax",
            sync_time: 1000,
            disable_after_write: true,
            probe_wlc_band: None,
        };

        // 1. SetWlanBaseConfiguration fails -> Rollback succeeds => RolledBack
        let mut seq = 1;
        let mut rpc_rollback = MockRpc {
            calls: Vec::new(),
            responder: Box::new(|req, action| match action {
                "GetWlanConfiguration" => {
                    Ok(make_wlan_cfg_frame(req.header.sequence, false, "Basic"))
                }
                "Start" => Ok(make_status_frame(
                    req.header.sequence,
                    "Start",
                    b"<Start><NewErrorCode>0</NewErrorCode></Start>\0",
                    0,
                )),
                "SetWlanBaseConfiguration" => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "set timeout"))
                }
                "Rollback" => Ok(make_status_frame(
                    req.header.sequence,
                    "Rollback",
                    b"<Rollback><NewErrorCode>0</NewErrorCode></Rollback>\0",
                    0,
                )),
                other => panic!("unexpected call: {other}"),
            }),
        };
        let rep =
            execute_wlan_write_transaction(&mut rpc_rollback, &basic_disabled, &plan, &mut seq);
        assert_eq!(rep.outcome, TransactionOutcome::RolledBack);
        assert!(!rep.outcome.is_success());
        assert_eq!(
            rpc_rollback.calls,
            vec![
                "GetWlanConfiguration",
                "Start",
                "SetWlanBaseConfiguration",
                "Rollback"
            ]
        );

        // 2. Commit times out -> IndeterminateCommit (never treated as clean failure)
        let mut rpc_commit_timeout = MockRpc {
            calls: Vec::new(),
            responder: Box::new(|req, action| match action {
                "GetWlanConfiguration" => {
                    Ok(make_wlan_cfg_frame(req.header.sequence, false, "Basic"))
                }
                "Start" | "SetWlanBaseConfiguration" => Ok(make_status_frame(
                    req.header.sequence,
                    action,
                    format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>\0").as_bytes(),
                    0,
                )),
                "Commit" => Err(io::Error::new(io::ErrorKind::TimedOut, "commit timeout")),
                other => panic!("unexpected call: {other}"),
            }),
        };
        let rep2 = execute_wlan_write_transaction(
            &mut rpc_commit_timeout,
            &basic_disabled,
            &plan,
            &mut seq,
        );
        assert_eq!(rep2.outcome, TransactionOutcome::IndeterminateCommit);
        assert!(!rep2.outcome.is_success());

        // 3. Post-commit readback fails -> still attempts disable cleanup -> IndeterminateCleanup
        let mut seen_get = 0usize;
        let mut rpc_post_err = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "GetWlanConfiguration" => {
                    seen_get += 1;
                    match seen_get {
                        1 => Ok(make_wlan_cfg_frame(req.header.sequence, false, "Basic")),
                        2 => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "post readback timeout",
                        )),
                        _ => Ok(make_wlan_cfg_frame(req.header.sequence, false, "Basic")),
                    }
                }
                "GetAllWlanBasicCfg" => Ok(make_basic_list_frame(req.header.sequence, "Disabled")),
                "Start" | "SetWlanBaseConfiguration" | "Commit" => Ok(make_status_frame(
                    req.header.sequence,
                    action,
                    format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>\0").as_bytes(),
                    0,
                )),
                other => panic!("unexpected call: {other}"),
            }),
        };
        let rep3 =
            execute_wlan_write_transaction(&mut rpc_post_err, &basic_disabled, &plan, &mut seq);
        assert_eq!(rep3.outcome, TransactionOutcome::IndeterminateCleanup);
        assert!(rep3.original_ssid_key_not_restored);
        assert!(
            rpc_post_err
                .calls
                .iter()
                .filter(|c| c.as_str() == "Commit")
                .count()
                == 2
        );

        // 4. Disable Commit fails -> IndeterminateCleanup
        let mut commits = 0usize;
        let mut gets = 0usize;
        let mut rpc_dis_fail = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "GetWlanConfiguration" => {
                    gets += 1;
                    Ok(make_wlan_cfg_frame(req.header.sequence, gets == 2, "Basic"))
                }
                "GetAllWlanBasicCfg" => Ok(make_basic_list_frame(req.header.sequence, "Up")),
                "Start" | "SetWlanBaseConfiguration" => Ok(make_status_frame(
                    req.header.sequence,
                    action,
                    format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>\0").as_bytes(),
                    0,
                )),
                "Commit" => {
                    commits += 1;
                    if commits == 1 {
                        Ok(make_status_frame(
                            req.header.sequence,
                            "Commit",
                            b"<Commit><NewErrorCode>0</NewErrorCode></Commit>\0",
                            0,
                        ))
                    } else {
                        Ok(make_status_frame(
                            req.header.sequence,
                            "Commit",
                            b"<Commit><NewErrorCode>104</NewErrorCode></Commit>\0",
                            0,
                        ))
                    }
                }
                other => panic!("unexpected call: {other}"),
            }),
        };
        let rep4 =
            execute_wlan_write_transaction(&mut rpc_dis_fail, &basic_disabled, &plan, &mut seq);
        assert_eq!(rep4.outcome, TransactionOutcome::IndeterminateCleanup);
        assert!(!rep4.outcome.is_success());

        // 5. Successful write + in-transaction GetWLCIndexForCover probe + disable cleanup
        let mut ok_commits = 0usize;
        let mut ok_gets = 0usize;
        let mut rpc_wlc_ok = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "GetWlanConfiguration" => {
                    ok_gets += 1;
                    Ok(make_wlan_cfg_frame(
                        req.header.sequence,
                        ok_gets == 2,
                        "11i",
                    ))
                }
                "GetAllWlanBasicCfg" => {
                    let status = if ok_commits < 2 { "Up" } else { "Disabled" };
                    Ok(make_basic_list_frame(req.header.sequence, status))
                }
                "GetWLCIndexForCover" => {
                    let is_match = req.payload.windows(4).any(|w| w == b"2.4G");
                    let xml = if is_match {
                        "<GetWLCIndexForCover><NewWlanConfigurationIndex>4</NewWlanConfigurationIndex></GetWLCIndexForCover>\0"
                    } else {
                        "<GetWLCIndexForCover><NewWlanConfigurationIndex>0</NewWlanConfigurationIndex></GetWLCIndexForCover>\0"
                    };
                    Ok(make_status_frame(
                        req.header.sequence,
                        action,
                        xml.as_bytes(),
                        0,
                    ))
                }
                "Start" | "SetWlanBaseConfiguration" => Ok(make_status_frame(
                    req.header.sequence,
                    action,
                    format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>\0").as_bytes(),
                    0,
                )),
                "Commit" => {
                    ok_commits += 1;
                    Ok(make_status_frame(
                        req.header.sequence,
                        "Commit",
                        b"<Commit><NewErrorCode>0</NewErrorCode></Commit>\0",
                        0,
                    ))
                }
                other => panic!("unexpected call: {other}"),
            }),
        };
        let plan_with_wlc = WlanWritePlan {
            probe_wlc_band: Some("2.4G"),
            ..plan
        };
        let rep5 = execute_wlan_write_transaction(
            &mut rpc_wlc_ok,
            &basic_disabled,
            &plan_with_wlc,
            &mut seq,
        );
        assert_eq!(rep5.outcome, TransactionOutcome::CommittedAndDisabled);
        assert!(rep5.outcome.is_success());
        assert_eq!(
            rep5.wlc_probes,
            vec![
                WlcIndexProbeResult {
                    query_type: 1,
                    rf_band: "2.4G".to_string(),
                    return_code: 0,
                    index: Some(4),
                },
                WlcIndexProbeResult {
                    query_type: 2,
                    rf_band: "2.4G".to_string(),
                    return_code: 0,
                    index: Some(4),
                },
                WlcIndexProbeResult {
                    query_type: 1,
                    rf_band: "5G".to_string(),
                    return_code: 0,
                    index: Some(0),
                },
            ]
        );
    }

    #[test]
    fn wlan_cfg_digests_preserve_whitespace_unescape_entities_and_validate_service3_procid() {
        let src = Address {
            device: 0x1111_2222,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 0x3333_4444,
            service: AP_WIFI_SERVICE_ID,
        };
        let req = get_wlan_configuration_request(src, dst, 9, 1, 1).unwrap();
        assert_eq!(req.header.destination.service, AP_WIFI_SERVICE_ID);

        // AP resolves wildcard service=3 to handler ProcID (e.g. 17) in response.header.source.service.
        let xml = b"<GetWlanConfiguration><NewEnable>1</NewEnable><NewSSID>  Lab&amp;Guest  </NewSSID><NewKey>p@ss&lt;&gt;word</NewKey><NewStandard>11ax</NewStandard><NewBeaconType>11i</NewBeaconType></GetWlanConfiguration>\0";
        let mut resp_payload = Vec::from(&0i32.to_le_bytes()[..]);
        resp_payload.extend_from_slice(&(xml.len() as u32 - 1).to_le_bytes());
        resp_payload.extend_from_slice(xml);
        let mut resp =
            make_status_frame(req.header.sequence, GET_WLAN_CONFIGURATION_ACTION, b"", 0);
        resp.header.source = Address {
            device: dst.device,
            service: 17,
        };
        resp.header.destination = src;
        resp.payload.truncate(20);
        resp.payload.extend_from_slice(&resp_payload);
        assert!(is_wifi_action_response(
            &req,
            &resp,
            GET_WLAN_CONFIGURATION_ACTION
        ));

        let digest_read = parse_wlan_configuration_with_digests(
            &resp,
            |ssid| format!("ssid:{ssid}"),
            |key| format!("key:{key}"),
        )
        .unwrap();
        assert_eq!(digest_read.summary.ssid_len, Some("  Lab&Guest  ".len()));
        assert_eq!(
            digest_read.ssid_digest.as_deref(),
            Some("ssid:  Lab&Guest  ")
        );
        assert_eq!(digest_read.key_digest.as_deref(), Some("key:p@ss<>word"));

        let eph = extract_ephemeral_wlan_credentials(&resp).unwrap();
        assert_eq!(eph.ssid.as_str(), "  Lab&Guest  ");
        assert_eq!(eph.key.as_ref().map(|k| k.as_str()), Some("p@ss<>word"));
    }

    #[test]
    fn batch_transaction_engine_classifies_all_failure_modes() {
        let src = Address {
            device: 1,
            service: HG_SERVICE_ID,
        };
        let dst = Address {
            device: 2,
            service: AP_WIFI_SERVICE_ID,
        };
        let update = WlanBaseConfigParams {
            wlan_index: 1,
            ssid: "Test&SSID",
            enable: true,
            used_for_cover: true,
            standard: "11ax",
            beacon_type: "11i",
            basic_encryption: "None",
            basic_auth: "None",
            wpa_encryption: "AESEncryption",
            wpa_auth: "PSKAuthentication",
            ieee11i_encryption: "AESEncryption",
            ieee11i_auth: "PSKAuthentication",
            mix_encryption: "TKIPandAESEncryption",
            mix_auth: "PSKAuthentication",
            wep_level: "Disabled",
            wep_key_index: 1,
            key: "secret-pass",
            up_ssid_inst: 1,
            pmf: 0,
            mng_ssid: 0,
            sync_time: 1000,
            used_for_multilink: false,
        };

        fn status(seq: u32, action: &str, ret: i32, code: i32) -> io::Result<Frame> {
            Ok(make_status_frame(
                seq,
                action,
                format!("<{action}><NewErrorCode>{code}</NewErrorCode></{action}>\0").as_bytes(),
                ret,
            ))
        }

        // 1. Start rejected -> RejectedBeforeStart (no rollback)
        let mut seq = 1;
        let mut rpc = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "Start" => status(req.header.sequence, "Start", 0, 5),
                other => panic!("unexpected {other}"),
            }),
        };
        assert!(matches!(
            execute_wlan_batch_transaction(
                &mut rpc,
                src,
                dst,
                1,
                1,
                758,
                std::slice::from_ref(&update),
                &mut seq
            ),
            BatchTransactionOutcome::RejectedBeforeStart { .. }
        ));

        // 2. Start transport timeout -> StartTransportError(rolled_back=false if rollback also fails)
        let mut rpc = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |_, action| match action {
                "Start" => Err(io::Error::new(io::ErrorKind::TimedOut, "start timeout")),
                "Rollback" => Err(io::Error::new(io::ErrorKind::BrokenPipe, "eof")),
                other => panic!("unexpected {other}"),
            }),
        };
        assert!(matches!(
            execute_wlan_batch_transaction(
                &mut rpc,
                src,
                dst,
                1,
                1,
                758,
                std::slice::from_ref(&update),
                &mut seq
            ),
            BatchTransactionOutcome::StartTransportError {
                rolled_back: false,
                ..
            }
        ));

        // 3. Set rejected + Rollback fails -> IndeterminateRollback
        let mut rpc = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "Start" => status(req.header.sequence, "Start", 0, 0),
                "SetWlanBaseConfiguration" => status(req.header.sequence, action, 0, 99),
                "Rollback" => status(req.header.sequence, "Rollback", 0, 12),
                other => panic!("unexpected {other}"),
            }),
        };
        assert!(matches!(
            execute_wlan_batch_transaction(
                &mut rpc,
                src,
                dst,
                1,
                1,
                758,
                std::slice::from_ref(&update),
                &mut seq
            ),
            BatchTransactionOutcome::IndeterminateRollback { .. }
        ));

        // 4. Commit timeout -> IndeterminateCommit (never attempts Rollback)
        let mut rpc = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| match action {
                "Start" | "SetWlanBaseConfiguration" => status(req.header.sequence, action, 0, 0),
                "Commit" => Err(io::Error::new(io::ErrorKind::TimedOut, "commit timeout")),
                other => panic!("unexpected {other}"),
            }),
        };
        assert!(matches!(
            execute_wlan_batch_transaction(
                &mut rpc,
                src,
                dst,
                1,
                1,
                758,
                std::slice::from_ref(&update),
                &mut seq
            ),
            BatchTransactionOutcome::IndeterminateCommit { .. }
        ));

        // 5. Commit succeeds -> Committed
        let mut rpc = MockRpc {
            calls: Vec::new(),
            responder: Box::new(move |req, action| status(req.header.sequence, action, 0, 0)),
        };
        assert_eq!(
            execute_wlan_batch_transaction(
                &mut rpc,
                src,
                dst,
                1,
                1,
                758,
                std::slice::from_ref(&update),
                &mut seq
            ),
            BatchTransactionOutcome::Committed
        );
    }
}
