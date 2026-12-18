//! Multi-slot SmartLink WLAN configuration transaction engine (`Start -> Set* -> Commit / Rollback`).

use super::{
    framing::{Address, Frame},
    rpc::{
        commit_transaction_request, parse_action_status_response, rollback_transaction_request,
        set_wlan_advanced_configuration_request, set_wlan_base_configuration_request,
        start_transaction_request, ActionStatusResponse, SmartLinkRpc, WlanBaseConfigParams,
        COMMIT_ACTION, ROLLBACK_ACTION, SET_WLAN_ADVANCED_CONFIGURATION_ACTION,
        SET_WLAN_BASE_CONFIGURATION_ACTION, START_ACTION,
    },
};
use std::io;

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

pub(super) fn send_status_action<R: SmartLinkRpc>(
    rpc: &mut R,
    req: Frame,
    action: &str,
) -> io::Result<ActionStatusResponse> {
    let resp = rpc.call(req, action)?;
    parse_action_status_response(&resp)
}

pub(super) fn try_rollback<R: SmartLinkRpc>(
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

#[cfg(test)]
mod tests {
    use super::super::rpc::{
        test_xml_response_frame_for_action, AP_WIFI_SERVICE_ID, HG_SERVICE_ID,
    };
    use super::*;

    struct MockRpc {
        responder: Box<dyn FnMut(&Frame, &str) -> io::Result<Frame>>,
    }

    impl SmartLinkRpc for MockRpc {
        fn call(&mut self, req: Frame, action_name: &str) -> io::Result<Frame> {
            (self.responder)(&req, action_name)
        }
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
            Ok(test_xml_response_frame_for_action(
                seq,
                action,
                ret,
                &format!("<{action}><NewErrorCode>{code}</NewErrorCode></{action}>"),
            ))
        }

        // 1. Start rejected -> RejectedBeforeStart (no rollback)
        let mut seq = 1;
        let mut rpc = MockRpc {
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
