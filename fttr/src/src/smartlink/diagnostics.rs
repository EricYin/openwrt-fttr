//! Diagnostic-only SmartLink RPC probes (`probe-vlan`, `GetWLCIndexForCover`, and `execute_wlan_write_transaction`).

use super::{
    framing::{Address, Frame},
    rpc::{
        commit_transaction_request, get_all_wlan_basic_cfg_request, get_wlan_configuration_request,
        parse_all_wlan_basic_cfg_response, parse_wlan_configuration_response, response_xml_body,
        rpc_xml_request, set_wlan_base_configuration_request, start_transaction_request,
        wifi_xml_request, SmartLinkRpc, WlanBaseConfigParams, WlanBasicSummary,
        WlanConfigurationSummary, BBSP_SET_NATIVE_VLAN_RPC_ID, BBSP_SET_TEMPLATE_RPC_ID,
        COMMIT_ACTION, GET_ALL_WLAN_BASIC_CFG_ACTION, GET_WLAN_CONFIGURATION_ACTION,
        SET_WLAN_BASE_CONFIGURATION_ACTION, START_ACTION,
    },
    transaction::{send_status_action, try_rollback},
    xml::{push_escaped_xml_tag, scan_xml_tags},
};
use std::io;

const GET_WLC_INDEX_ACTION: &str = "GetWLCIndexForCover";
const SET_NATIVE_VLAN_ACTION: &str = "SetNativeVlan";
const SET_TEMPLATE_ACTION: &str = "SetTemplate";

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

#[cfg(test)]
mod tests {
    use super::super::framing::Kind;
    use super::super::rpc::{test_xml_response_frame_for_action, word, RPC_HEADER_LEN};
    use super::*;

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

    fn make_wlan_cfg_frame(seq: u32, enabled: bool, beacon: &str) -> Frame {
        let xml = format!(
            "<GetWlanConfiguration><NewEnable>{}</NewEnable><NewUsedForCover>0</NewUsedForCover><NewStandard>11ax</NewStandard><NewBeaconType>{beacon}</NewBeaconType></GetWlanConfiguration>",
            u8::from(enabled)
        );
        test_xml_response_frame_for_action(seq, GET_WLAN_CONFIGURATION_ACTION, 0, &xml)
    }

    fn make_basic_list_frame(seq: u32, status4: &str) -> Frame {
        let xml = format!(
            "<GetAllWlanBasicCfg><AllWlanBasicPara NumberOfInstances=\"1\"><AllWlanBasicParaInstance1 Ssid=\"Test\" Bssid=\"02:00:00:00:00:04\" Status=\"{status4}\" WlInst=\"4\"/></AllWlanBasicPara></GetAllWlanBasicCfg>"
        );
        test_xml_response_frame_for_action(seq, GET_ALL_WLAN_BASIC_CFG_ACTION, 0, &xml)
    }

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
                "Start" => Ok(test_xml_response_frame_for_action(
                    req.header.sequence,
                    "Start",
                    0,
                    "<Start><NewErrorCode>0</NewErrorCode></Start>",
                )),
                "SetWlanBaseConfiguration" => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "set timeout"))
                }
                "Rollback" => Ok(test_xml_response_frame_for_action(
                    req.header.sequence,
                    "Rollback",
                    0,
                    "<Rollback><NewErrorCode>0</NewErrorCode></Rollback>",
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
                "Start" | "SetWlanBaseConfiguration" => Ok(test_xml_response_frame_for_action(
                    req.header.sequence,
                    action,
                    0,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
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
                "Start" | "SetWlanBaseConfiguration" | "Commit" => {
                    Ok(test_xml_response_frame_for_action(
                        req.header.sequence,
                        action,
                        0,
                        &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                    ))
                }
                other => panic!("unexpected call: {other}"),
            }),
        };
        let rep3 =
            execute_wlan_write_transaction(&mut rpc_post_err, &basic_disabled, &plan, &mut seq);
        assert_eq!(rep3.outcome, TransactionOutcome::IndeterminateCleanup);
        assert!(rep3.original_ssid_key_not_restored);
        assert_eq!(
            rpc_post_err
                .calls
                .iter()
                .filter(|c| c.as_str() == "Commit")
                .count(),
            2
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
                "Start" | "SetWlanBaseConfiguration" => Ok(test_xml_response_frame_for_action(
                    req.header.sequence,
                    action,
                    0,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                )),
                "Commit" => {
                    commits += 1;
                    if commits == 1 {
                        Ok(test_xml_response_frame_for_action(
                            req.header.sequence,
                            "Commit",
                            0,
                            "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
                        ))
                    } else {
                        Ok(test_xml_response_frame_for_action(
                            req.header.sequence,
                            "Commit",
                            0,
                            "<Commit><NewErrorCode>104</NewErrorCode></Commit>",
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
                        "<GetWLCIndexForCover><NewWlanConfigurationIndex>4</NewWlanConfigurationIndex></GetWLCIndexForCover>"
                    } else {
                        "<GetWLCIndexForCover><NewWlanConfigurationIndex>0</NewWlanConfigurationIndex></GetWLCIndexForCover>"
                    };
                    Ok(test_xml_response_frame_for_action(
                        req.header.sequence,
                        action,
                        0,
                        xml,
                    ))
                }
                "Start" | "SetWlanBaseConfiguration" => Ok(test_xml_response_frame_for_action(
                    req.header.sequence,
                    action,
                    0,
                    &format!("<{action}><NewErrorCode>0</NewErrorCode></{action}>"),
                )),
                "Commit" => {
                    ok_commits += 1;
                    Ok(test_xml_response_frame_for_action(
                        req.header.sequence,
                        "Commit",
                        0,
                        "<Commit><NewErrorCode>0</NewErrorCode></Commit>",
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
}
