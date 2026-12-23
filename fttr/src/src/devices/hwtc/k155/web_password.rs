//! K155-11 unified Web management password sync over its authenticated SmartLink session.
//!
//! Uses the V152-derived SSMP password sync actions (`SetIterateCode` and `SetWEBCode`)
//! with PBKDF2-HMAC-SHA256 digests encoded as 64-character lowercase hex. Plaintext
//! passwords, salts, and derived hashes are never logged or returned.

use crate::smartlink::{
    rpc::{
        classify_binary_web_password_reply, parse_simple_xml_response, rpc_xml_request,
        set_iterate_code_binary_request, set_web_code_binary_request, RemoteAccessReply,
        SET_ITERATE_CODE_ACTION, SET_WEB_CODE_ACTION, SSMP_SET_ITERATE_CODE_RPC_ID,
        SSMP_SET_WEB_CODE_RPC_ID, UDM_RPC_ID,
    },
    service::{global_registry, now_secs, GuardedRpcFailure, RegistryRpcClient},
};
use base64::Engine as _;
use fttr_api::{
    SubGatewayRemoteAccessResult as StepResult, SubGatewayWebPasswordRequest,
    SubGatewayWebPasswordResult,
};
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fmt::Write as _,
    num::NonZeroU32,
    sync::atomic::{AtomicU32, Ordering},
};
use zeroize::Zeroizing;

const VERSION: &str = "GetApVersion";
const CALLER: u32 = 1;
const WEB_MODE_PBKDF2: u32 = 3;
const LEGACY_PBKDF2_ITERATIONS: u32 = 5000;
const ITERATE_PBKDF2_ITERATIONS: u32 = 10000;
const ITERATE_HASH_TYPE_SHA256: u32 = 0;
const K155_WEB_ADMIN_INDEX: u32 = 2;
const MAX_PASSWORD_BYTES: usize = 128;

// Distinct sequence range from remote_access (0x1000_0000) and read-only readers.
static SEQUENCE: AtomicU32 = AtomicU32::new(0x2000_0000);

fn generate_salt_24() -> Result<Zeroizing<String>, ()> {
    let rng = SystemRandom::new();
    let mut raw = [0u8; 18];
    rng.fill(&mut raw).map_err(|_| ())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    if encoded.len() != 24 {
        return Err(());
    }
    Ok(Zeroizing::new(encoded))
}

fn derive_pbkdf2_sha256_hex(password: &str, salt: &str, iterations: u32) -> Zeroizing<String> {
    let mut out = Zeroizing::new([0u8; 32]);
    let iters = NonZeroU32::new(iterations).expect("PBKDF2 iterations must be non-zero");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt.as_bytes(),
        password.as_bytes(),
        &mut *out,
    );
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for byte in out.iter() {
        let _ = write!(&mut *hex, "{byte:02x}");
    }
    hex
}

fn map_step_reply(
    result: Result<crate::smartlink::framing::Frame, GuardedRpcFailure>,
    request: &crate::smartlink::framing::Frame,
    rpc_id: u32,
    action_name: &str,
) -> StepResult {
    match result {
        Err(GuardedRpcFailure::NotSent) => StepResult::NotSent,
        Err(GuardedRpcFailure::Unknown) => StepResult::Unknown,
        Ok(reply) => {
            match classify_binary_web_password_reply(request, &reply, rpc_id, action_name) {
                RemoteAccessReply::AcceptedUnverified => StepResult::AcceptedUnverified,
                RemoteAccessReply::Rejected {
                    return_code,
                    error_code,
                } => StepResult::Rejected {
                    return_code,
                    error_code,
                },
                RemoteAccessReply::Unknown => StepResult::Unknown,
            }
        }
    }
}

fn not_sent_both() -> SubGatewayWebPasswordResult {
    SubGatewayWebPasswordResult {
        iterate_code: StepResult::NotSent,
        web_code: StepResult::NotSent,
    }
}

pub(crate) fn set(request: SubGatewayWebPasswordRequest) -> SubGatewayWebPasswordResult {
    let password = Zeroizing::new(request.password);
    if password.is_empty()
        || password.len() > MAX_PASSWORD_BYTES
        || password.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return not_sent_both();
    }

    let sn = request.optical_sn.trim().to_ascii_uppercase();
    if crate::provisioning::controller::smartlink_subgateways()
        .iter()
        .filter(|device| device.optical_sn == sn)
        .count()
        != 1
    {
        return not_sent_both();
    }

    let Ok(client) = RegistryRpcClient::bind_optical(global_registry().clone(), &sn, now_secs())
    else {
        return not_sent_both();
    };
    if client.generation() != request.generation {
        return not_sent_both();
    }

    let sequence = SEQUENCE.fetch_add(3, Ordering::Relaxed);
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
        return not_sent_both();
    }

    let (Ok(iter_salt), Ok(web_salt)) = (generate_salt_24(), generate_salt_24()) else {
        return not_sent_both();
    };
    let iter_hash = derive_pbkdf2_sha256_hex(&password, &iter_salt, ITERATE_PBKDF2_ITERATIONS);
    let web_hash = derive_pbkdf2_sha256_hex(&password, &web_salt, LEGACY_PBKDF2_ITERATIONS);

    let web_code = match set_web_code_binary_request(
        client.src,
        client.dst,
        sequence.wrapping_add(1),
        CALLER,
        &web_hash,
        WEB_MODE_PBKDF2,
        &web_salt,
        "",
        K155_WEB_ADMIN_INDEX,
    ) {
        Ok(frame) => {
            let res = client.call_guarded(&sn, frame.clone(), SET_WEB_CODE_ACTION);
            map_step_reply(res, &frame, SSMP_SET_WEB_CODE_RPC_ID, SET_WEB_CODE_ACTION)
        }
        Err(_) => StepResult::NotSent,
    };

    let iterate_code = match set_iterate_code_binary_request(
        client.src,
        client.dst,
        sequence.wrapping_add(2),
        CALLER,
        &iter_hash,
        &iter_salt,
        ITERATE_PBKDF2_ITERATIONS,
        ITERATE_HASH_TYPE_SHA256,
    ) {
        Ok(frame) => {
            let res = client.call_guarded(&sn, frame.clone(), SET_ITERATE_CODE_ACTION);
            map_step_reply(
                res,
                &frame,
                SSMP_SET_ITERATE_CODE_RPC_ID,
                SET_ITERATE_CODE_ACTION,
            )
        }
        Err(_) => StepResult::NotSent,
    };

    SubGatewayWebPasswordResult {
        iterate_code,
        web_code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smartlink::{
        framing::{Address, Frame, Header, Kind},
        rpc::{classify_web_password_reply, set_iterate_code_request, set_web_code_request},
    };

    #[test]
    fn generates_24_char_ascii_salts_and_lowercase_64_hex_pbkdf2_digests() {
        let salt = generate_salt_24().unwrap();
        assert_eq!(salt.len(), 24);
        assert!(salt.is_ascii());

        // RFC 6070-style deterministic sanity check against PBKDF2-HMAC-SHA256 ("password", "salt", 1)
        let derived = derive_pbkdf2_sha256_hex("password", "salt", 1);
        assert_eq!(
            derived.as_str(),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn web_password_requests_and_replies_match_ssmp_contracts() {
        let src = Address {
            device: 1,
            service: 1,
        };
        let dst = Address {
            device: 2,
            service: 3,
        };
        let salt = "AbCdEfGhIjKlMnOpQrStUvWx";
        let digest = derive_pbkdf2_sha256_hex("example-pass", salt, 10000);
        let iter_req = set_iterate_code_request(src, dst, 7, 1, &digest, salt, 10000, 0).unwrap();
        let web_req = set_web_code_request(src, dst, 8, 1, &digest, 3, salt, "", 2).unwrap();

        let make_reply = |req: &Frame, rc: i32, xml: &[u8]| {
            let mut payload = vec![0; 28];
            payload[8..12].copy_from_slice(&req.payload[8..12]);
            payload[12..16].copy_from_slice(&req.payload[12..16]);
            payload[20..24].copy_from_slice(&rc.to_le_bytes());
            payload[24..28].copy_from_slice(&(xml.len() as u32 + 1).to_le_bytes());
            payload.extend_from_slice(xml);
            payload.push(0);
            Frame {
                header: Header {
                    format: 1,
                    sequence: req.header.sequence,
                    source: dst,
                    destination: src,
                    kind: Kind::Response,
                },
                payload,
            }
        };

        assert_eq!(
            classify_web_password_reply(
                &iter_req,
                &make_reply(
                    &iter_req,
                    0,
                    b"<SetIterateCode><NewErrorCode>0</NewErrorCode></SetIterateCode>"
                ),
                SSMP_SET_ITERATE_CODE_RPC_ID,
                SET_ITERATE_CODE_ACTION
            ),
            RemoteAccessReply::AcceptedUnverified
        );
        assert_eq!(
            classify_web_password_reply(
                &web_req,
                &make_reply(
                    &web_req,
                    0,
                    b"<SetWEBCode><NewErrorCode>5</NewErrorCode></SetWEBCode>"
                ),
                SSMP_SET_WEB_CODE_RPC_ID,
                SET_WEB_CODE_ACTION
            ),
            RemoteAccessReply::Rejected {
                return_code: 0,
                error_code: Some(5)
            }
        );
        assert_eq!(
            classify_web_password_reply(
                &web_req,
                &make_reply(&web_req, 1, b""),
                SSMP_SET_WEB_CODE_RPC_ID,
                SET_WEB_CODE_ACTION
            ),
            RemoteAccessReply::Rejected {
                return_code: 1,
                error_code: None
            }
        );
        assert_eq!(
            classify_web_password_reply(
                &web_req,
                &make_reply(&web_req, -232325079, b""),
                SSMP_SET_WEB_CODE_RPC_ID,
                SET_WEB_CODE_ACTION
            ),
            RemoteAccessReply::Unknown
        );
        assert_eq!(
            classify_web_password_reply(
                &web_req,
                &make_reply(&web_req, 0, b"<SetWEBCode></SetWEBCode>"),
                SSMP_SET_WEB_CODE_RPC_ID,
                SET_WEB_CODE_ACTION
            ),
            RemoteAccessReply::Unknown
        );
    }
}
