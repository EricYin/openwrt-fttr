//! K155-11 remote access control over its authenticated SmartLink session.

use crate::smartlink::{
    rpc::{
        classify_remote_access_reply, parse_simple_xml_response, rpc_xml_request,
        set_ap_telnet_enable_request, RemoteAccessReply, RemoteAccessService,
        SET_AP_TELNET_ENABLE_ACTION, UDM_RPC_ID,
    },
    service::{global_registry, now_secs, GuardedRpcFailure, RegistryRpcClient},
};
use fttr_api::{
    SubGatewayRemoteAccessRequest, SubGatewayRemoteAccessResult as Result,
    SubGatewayRemoteAccessService,
};
use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicU32, Ordering},
};

const VERSION: &str = "GetApVersion";
const CALLER: u32 = 1;
// Keep these sequences distinct from the fixed ranges used by existing readers.
static SEQUENCE: AtomicU32 = AtomicU32::new(0x1000_0000);

pub(crate) fn set(request: SubGatewayRemoteAccessRequest) -> Result {
    let sn = request.optical_sn.trim().to_ascii_uppercase();
    let Ok(ip) = request.source_ipv4.parse::<Ipv4Addr>() else {
        return Result::NotSent;
    };
    if ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || crate::provisioning::controller::smartlink_subgateways()
            .iter()
            .filter(|device| device.optical_sn == sn)
            .count()
            != 1
    {
        return Result::NotSent;
    }

    let Ok(client) = RegistryRpcClient::bind_optical(global_registry().clone(), &sn, now_secs())
    else {
        return Result::NotSent;
    };
    if client.generation() != request.generation {
        return Result::NotSent;
    }
    let sequence = SEQUENCE.fetch_add(2, Ordering::Relaxed);
    let version = rpc_xml_request(
        client.src,
        client.dst,
        sequence,
        CALLER,
        UDM_RPC_ID,
        0,
        VERSION,
        0,
        4096,
        b"<GetApVersion></GetApVersion>",
    )
    .ok()
    .and_then(|frame| client.call_guarded(&sn, frame, VERSION).ok())
    .and_then(|frame| parse_simple_xml_response(&frame).ok());
    if !version.is_some_and(|reply| {
        reply.return_code == 0
            && matches!(
                reply.root_tag.as_str(),
                "GetApVersion" | "GetApVersionResponse"
            )
            && reply
                .fields
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case("equipmentId"))
                .map(|field| field.value.trim())
                .eq(["K155-11"])
    }) {
        return Result::NotSent;
    }

    let service = match request.service {
        SubGatewayRemoteAccessService::Telnet => RemoteAccessService::Telnet,
        SubGatewayRemoteAccessService::Ssh => RemoteAccessService::Ssh,
    };
    let Ok(frame) = set_ap_telnet_enable_request(
        client.src,
        client.dst,
        sequence.wrapping_add(1),
        CALLER,
        request.enable,
        ip,
        service,
    ) else {
        return Result::NotSent;
    };
    match client.call_guarded(&sn, frame.clone(), SET_AP_TELNET_ENABLE_ACTION) {
        Err(GuardedRpcFailure::NotSent) => Result::NotSent,
        Err(GuardedRpcFailure::Unknown) => Result::Unknown,
        Ok(reply) => match classify_remote_access_reply(&frame, &reply) {
            RemoteAccessReply::AcceptedUnverified => Result::AcceptedUnverified,
            RemoteAccessReply::Rejected {
                return_code,
                error_code,
            } => Result::Rejected {
                return_code,
                error_code,
            },
            RemoteAccessReply::Unknown => Result::Unknown,
        },
    }
}
