use serde_json::{json, Value};
use std::io;
use std::time::{Duration, Instant};
pub fn run(command: &str, args: &[String]) -> io::Result<i32> {
    let usage="fttrctl config check|reload\nfttrctl sync plan|apply|reconcile|recover|retry [DEVICE|all] [--item SECTION] [--wait SECONDS] [--management]\nfttrctl sync observe DEVICE [--wait SECONDS]\nfttrctl sync reset_state DEVICE\nfttrctl sync management_plan|management_apply\nfttrctl sync status|operation ID";
    let mut values = Vec::new();
    let mut wait = 0u64;
    let mut management = false;
    let mut item = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{usage}");
                return Ok(0);
            }
            "--json" => (),
            "--management" => management = true,
            "--item" => {
                i += 1;
                item = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "item section required")
                        })?
                        .clone(),
                );
            }
            "--wait" => {
                i += 1;
                wait = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .filter(|v| (1..=900).contains(v))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "wait must be 1..900")
                    })?;
            }
            s if s.starts_with('-') => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, usage))
            }
            _ => values.push(args[i].clone()),
        }
        i += 1;
    }
    let op = values.first().map(String::as_str).unwrap_or("");
    let request = match (command, op, values.len()) {
        ("config", "check" | "reload", 1) | ("sync", "status", 1) => json!({"op":op}),
        ("sync", "plan" | "apply" | "reconcile" | "retry", 1..=2) => {
            json!({"op":op,"target":values.get(1).map(String::as_str).unwrap_or("all"),"management":management,"item":item})
        }
        ("sync", "recover", 1..=2) if !management && item.is_none() => {
            json!({"op":op,"target":values.get(1).map(String::as_str).unwrap_or("all")})
        }
        ("sync", "observe" | "recover_reboot", 2) if !management && item.is_none() => {
            json!({"op":op,"target":values[1]})
        }
        ("sync", "reset_state", 2) if !management && item.is_none() && wait == 0 => {
            json!({"op":op,"target":values[1]})
        }
        ("sync", "management_plan" | "management_apply", 1..=2)
            if !management && item.is_none() && wait == 0 =>
        {
            json!({"op":op})
        }
        ("sync", "operation", 2) => {
            json!({"op":op,"id":values[1].parse::<u64>().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput,"invalid operation ID"))?})
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, usage)),
    };
    let mut reply = send(request)?;
    let mut timeout = false;
    if wait > 0 {
        if let Some(ids) = reply["operation_ids"].as_array().cloned() {
            let deadline = Instant::now() + Duration::from_secs(wait);
            loop {
                let mut operations = Vec::new();
                for id in &ids {
                    operations.push(send(json!({"op":"operation","id":id}))?);
                }
                let done = operations.iter().all(|o| o["state"] == "completed");
                reply = json!({"operations":operations});
                if done {
                    break;
                }
                if Instant::now() >= deadline {
                    timeout = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    annotate_sync_error(&mut reply);
    println!(
        "{}",
        serde_json::to_string_pretty(&reply)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    );
    let failed = reply.get("error").is_some_and(|v| !v.is_null())
        || reply["operations"].as_array().is_some_and(|a| {
            a.iter().any(|o| {
                o["observation_error"].is_string()
                    || ["wan_lifecycle", "wifi_lifecycle"].iter().any(|key| {
                        o[*key].as_object().is_some_and(|m| {
                            m.values().any(|i| {
                                matches!(
                                    i["state"].as_str(),
                                    Some("failed" | "blocked" | "unknown")
                                )
                            })
                        })
                    })
                    || o["items"].as_array().is_some_and(|items| {
                        items.iter().any(|i| {
                            matches!(
                                i["state"].as_str(),
                                Some(
                                    "failed"
                                        | "blocked"
                                        | "unknown"
                                        | "accepted_pending_apply"
                                        | "accepted_unverified"
                                )
                            )
                        })
                    })
            })
        });
    Ok(if failed {
        1
    } else if timeout {
        2
    } else {
        0
    })
}
fn send(v: Value) -> io::Result<Value> {
    let reply = fttr_core::legacy_ipc::send_ipc_command(&format!("PROVISIONING {v}"))?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn sync_error_message(code: fttr_api::SyncErrorCode, detail: Option<&str>) -> String {
    use fttr_api::SyncErrorCode as Code;
    let base = match code {
        Code::InvalidRequest => "invalid provisioning request",
        Code::UnknownOperation => "unknown provisioning operation",
        Code::ManagementNetworkUnconfigured => "configure the management IPv4 address/prefix first",
        Code::RecoveryStorageUnavailable => {
            "durable recovery state unavailable; repair snapshot storage before synchronization"
        }
        Code::ConfigReloadPending => {
            "configuration reload pending; new synchronization will use the latest configuration"
        }
        Code::ProvisioningDisabled => "provisioning disabled by UCI",
        Code::DeviceProvisioningDisabled => "business provisioning is disabled for this device",
        Code::OpenwrtFullSyncRequired => "OpenWrt OMCI requires full-device synchronization",
        Code::WanFullSyncRequired => {
            "ordered WAN reconciliation requires full-device synchronization"
        }
        Code::NoMatchingDevice => "no configured device matches target",
        Code::OpenwrtTemplateMissing => "no complete OpenWrt OMCI template is assigned",
        Code::OpenwrtManagementDisabled => "OpenWrt OMCI management is disabled for this device",
        Code::AcsBackendUnavailable => {
            "ACS backend not compiled; select an available per-device backend"
        }
        Code::DeviceResetPending => "device reset pending; retry reset before synchronization",
        Code::OmciAuthNotAuthorized => {
            "OMCI authentication is not authorized for the selected device"
        }
        Code::ManagementNetworkRequired => {
            "apply the host management network before ACS business synchronization"
        }
        Code::OperationActive => "device already has an active operation",
        Code::UnresolvedPriorWrite => {
            "unresolved prior write; transaction-aware recovery required before a new plan or apply"
        }
        Code::WriteAdmissionFailed => "record explicit write admission failed",
        Code::Unknown => "synchronization request failed",
    };
    match detail {
        Some(detail) if !detail.is_empty() => format!("{base}: {detail}"),
        _ => base.into(),
    }
}

fn auth_backend_label(auth: &fttr_api::OmciAuthStatus) -> Option<&'static str> {
    use fttr_api::OmciAuthBackend as Backend;
    match auth.backend_kind {
        Some(Backend::Hl202Private) => Some("HL202 private authentication (ME 65530)"),
        Some(Backend::OnuG) => Some("standard OMCI ONU-G (ME 256)"),
        Some(Backend::GponSn) => Some("GPON optical SN allowlist"),
        Some(Backend::GponPloam) => Some("GPON PLOAM password"),
        None => None,
    }
}

fn auth_reason_text(auth: &fttr_api::OmciAuthStatus) -> Option<(String, &'static str)> {
    use fttr_api::{OmciAuthMode as Mode, OmciAuthReason as Reason, OmciAuthState as State};
    let reason = auth.reason.or(match auth.state {
        State::Verified | State::Skipped => None,
        State::Checking => Some(Reason::InProgress),
        State::Pending => Some(Reason::NotStarted),
        State::Denied | State::Error => Some(Reason::Unknown),
    })?;
    let pair = match reason {
        Reason::NotStarted if auth.mode == Mode::Disabled => (
            "authentication check is disabled, but no authorization grant exists for the current registration yet".into(),
            "confirm the sub-gateway is online in O5 state and wait for registration to finish",
        ),
        Reason::NotStarted => (
            "authentication has not started for the current registration yet".into(),
            "confirm the sub-gateway is online in O5 state and inspect OMCI status",
        ),
        Reason::InProgress => (
            "authentication is currently in progress".into(),
            "wait for authentication to complete, then retry",
        ),
        Reason::IdentityUnavailable => (
            "optical identity for this registration is unavailable".into(),
            "wait for optical discovery to finish and verify the serial number",
        ),
        Reason::RegistrationChanged => (
            "ONU registration changed and invalidated the previous authorization".into(),
            "wait for the new registration to re-authenticate, then retry",
        ),
        Reason::PolicyChanged => (
            "authentication settings changed and invalidated the previous authorization".into(),
            if auth.mode == Mode::Disabled {
                "wait for the controller to issue a new skipped grant"
            } else {
                "wait for re-authentication with the updated policy, then retry"
            },
        ),
        Reason::AdapterChanged => (
            "device adapter selection changed and invalidated the previous authorization".into(),
            "wait for re-authentication with the selected adapter, then retry",
        ),
        Reason::SnAllowlistChanged => (
            "configured serial-number allowlist changed and invalidated the previous authorization".into(),
            "verify the serial number is configured and wait for re-authentication",
        ),
        Reason::RevocationFailed => (
            "failed to revoke prior business forwarding before updating authentication".into(),
            "check platform service logs and retry once forwarding recovers",
        ),
        Reason::SnNotConfigured => (
            "ONU serial number is not in the configured allowlist".into(),
            "add this serial number in FTTR configuration and reload",
        ),
        Reason::LoidExceedsBackendWidth => (
            match auth.loid_width {
                Some(w) => format!("configured LOID exceeds the authentication backend limit (max {w} bytes)"),
                None => "configured LOID exceeds the authentication backend width limit".into(),
            },
            "shorten the configured LOID to fit the authentication backend limit",
        ),
        Reason::PasswordExceedsBackendWidth => (
            match auth.password_width {
                Some(w) => format!("configured logical password exceeds the authentication backend limit (max {w} bytes)"),
                None => "configured logical password exceeds the authentication backend width limit".into(),
            },
            "shorten the configured logical password to fit the authentication backend limit",
        ),
        Reason::LoidMismatch => (
            "ONU-reported LOID does not match the configured LOID".into(),
            "compare the configured LOID with the ONU-reported value",
        ),
        Reason::PasswordMismatch => (
            "ONU-reported OMCI logical password does not match the configured password".into(),
            "check the configured OMCI logical password and sub-gateway credentials",
        ),
        Reason::PloamPasswordMismatch => (
            "ONU-reported GPON PLOAM password does not match the configured value".into(),
            "check the configured 10-byte GPON PLOAM password (ASCII or 20 hex digits)",
        ),
        Reason::ChannelUnavailable => (
            "OMCI management channel is currently unavailable".into(),
            "check the optical link and OMCI communication status",
        ),
        Reason::ChannelRecoveryFailed => (
            "failed to recover OMCI allocation channel before reading authentication state".into(),
            "check optical link stability and service logs, then re-register or retry",
        ),
        Reason::LoidReadTimeout => (
            "timed out reading the LOID attribute over OMCI".into(),
            "check OMCI communication status and verify the ONU responds",
        ),
        Reason::LoidReadFailed => (
            "failed to read the LOID attribute over OMCI".into(),
            "inspect the ONU MIB and verify firmware supports this backend",
        ),
        Reason::PasswordReadTimeout => (
            "timed out reading the OMCI logical password attribute".into(),
            "check OMCI communication status and verify the ONU responds",
        ),
        Reason::PasswordReadFailed => (
            "failed to read the OMCI logical password attribute".into(),
            "inspect the ONU MIB and verify firmware supports logical password authentication",
        ),
        Reason::StatusNotifyFailed => (
            "failed to send the authentication result notification over OMCI".into(),
            "check OMCI communication status and confirm status writes are accepted",
        ),
        Reason::StatusReadbackFailed => (
            "failed to read back authentication status after notification".into(),
            "check OMCI communication status and retry",
        ),
        Reason::StatusReadbackMismatch => (
            "ONU did not report an authorized status on readback".into(),
            "verify ONU firmware authentication behavior",
        ),
        Reason::PloamTimeout => (
            "timed out waiting for the GPON PLOAM password response".into(),
            "check the optical link and verify the ONU answers PLOAM password requests",
        ),
        Reason::PloamUnavailable => (
            "GPON PLOAM password request channel is unavailable".into(),
            "check optical registration state and service logs, then retry",
        ),
        Reason::ExchangeFailed => (
            "authentication exchange failed for an unspecified transport reason".into(),
            "check OMCI communication status and review service logs",
        ),
        Reason::Unknown => (
            "authentication failed and the specific cause has not been determined yet".into(),
            "check authentication state and OMCI communication status",
        ),
    };
    Some(pair)
}

fn annotate_sync_error(reply: &mut Value) {
    if reply.get("code").is_none() {
        return;
    }
    let Ok(parsed) = serde_json::from_value::<fttr_api::SyncErrorReply>(reply.clone()) else {
        return;
    };
    if let Some(obj) = reply.as_object_mut() {
        obj.insert(
            "message".into(),
            json!(sync_error_message(parsed.code, parsed.detail.as_deref())),
        );
    }
    if let (Some(parsed_devices), Some(json_devices)) = (
        parsed.blocked_devices.as_ref(),
        reply["blocked_devices"].as_array_mut(),
    ) {
        for (entry, item) in parsed_devices.iter().zip(json_devices.iter_mut()) {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            if let Some(label) = auth_backend_label(&entry.omci_auth) {
                obj.insert("backend_label".into(), json!(label));
            }
            if let Some((reason, next)) = auth_reason_text(&entry.omci_auth) {
                obj.insert("reason_message".into(), json!(reason));
                obj.insert("next_step".into(), json!(next));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annotate_sync_error_formats_hl202_and_disabled_pending_in_cli() {
        let mut reply = json!({
            "error": "omci_auth_not_authorized",
            "code": "omci_auth_not_authorized",
            "blocked_devices": [
                {
                    "device": "hl202_a",
                    "optical_sn": "TEST00000001",
                    "omci_auth": {
                        "mode": "loid_password",
                        "source": "global",
                        "state": "denied",
                        "backend": "hl202-private",
                        "backend_kind": "hl202_private",
                        "reason": "loid_exceeds_backend_width",
                        "loid_width": 10,
                        "password_width": 10,
                        "reported_loid": null,
                        "reported_password": null
                    }
                },
                {
                    "device": "hl202_b",
                    "optical_sn": "TEST00000002",
                    "omci_auth": {
                        "mode": "disabled",
                        "source": "device",
                        "state": "pending",
                        "backend": null,
                        "reason": "not_started",
                        "reported_loid": null,
                        "reported_password": null
                    }
                }
            ]
        });
        annotate_sync_error(&mut reply);
        assert_eq!(
            reply["message"],
            "OMCI authentication is not authorized for the selected device"
        );
        assert_eq!(
            reply["blocked_devices"][0]["backend_label"],
            "HL202 private authentication (ME 65530)"
        );
        assert!(reply["blocked_devices"][0]["reason_message"]
            .as_str()
            .unwrap()
            .contains("max 10 bytes"));
        assert!(reply["blocked_devices"][1]["reason_message"]
            .as_str()
            .unwrap()
            .contains("disabled"));
    }
}
