//! Verified HL202 service configuration; verify each accepted write by GET.
use crate::controller::business as me;
use crate::controller::business::{
    assign_tcont, create_gem, create_verified, verify, ProvisionSession,
};
use crate::platform::context::PlatformContext;
use crate::pon_engine::omci::attributes::AttributeValue as V;
use crate::pon_engine::omci::OmciSession;
use crate::pon_engine::ploam::PloamFrame;
use std::io;

// Do not enable the FPGA ONU/OMCC mapping while discovery/ranging owns it.
// Query the live daemon, never the CLI's cached status-file fallback.
fn wait_for_operation(id: u8) {
    use crate::{ipc, model::FttrSystemStatus};
    let mut attempts = 0u64;
    loop {
        let ready = ipc::send_ipc_command("STATUS")
            .ok()
            .and_then(|reply| serde_json::from_str::<FttrSystemStatus>(&reply).ok())
            .is_some_and(|status| {
                status.sub_gateways.iter().any(|onu| {
                    onu.onu_id == id
                        && onu.vendor == "H3CT"
                        && onu.state == crate::pon_engine::ploam::OnuState::O5Operation
                })
            });
        if ready {
            println!("ONU_OPERATION_CONFIRMED id={id}; starting OMCI service");
            return;
        }
        if attempts % 10 == 0 {
            println!("WAITING_FOR_O5 id={id}; OMCC mapping untouched");
        }
        attempts += 1;
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn collect_previous_ani_candidates(
    session: &mut OmciSession,
    known_gems: impl IntoIterator<Item = u16>,
    current: u16,
) -> io::Result<std::collections::BTreeSet<u16>> {
    let mut candidates: std::collections::BTreeSet<u16> = known_gems
        .into_iter()
        .filter(|&old| old != current)
        .collect();
    // Discover stale ANI bridge ports retained from other OLT platforms (e.g.
    // FiberHome AN4475-G2's 0x017f on fttr128) outside this platform's pool.
    let report = session.upload_mib()?;
    if !report.uploaded_complete {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "incomplete MIB upload ({}/{}); cannot verify stale ANI bridge ports",
                report.received_records, report.expected_records
            ),
        ));
    }
    for entity in report.entities {
        if entity.class_id != 47 || entity.entity_id == current {
            continue;
        }
        let attr = |index: u8| {
            entity
                .attributes
                .iter()
                .find(|a| a.definition.index == index)
                .and_then(|a| a.value.as_ref()?.unsigned())
        };
        if attr(1) == Some(1) && attr(2) == Some(6) && attr(3) == Some(5) {
            candidates.insert(entity.entity_id);
        }
    }
    Ok(candidates)
}

fn retire_previous_ani_from(
    session: &mut OmciSession,
    known_gems: impl IntoIterator<Item = u16>,
    current: u16,
) -> io::Result<()> {
    // ONU-ID can change across daemon/main restarts or OLT migrations while
    // the child retains its MIB. Two ANI bridge entries with the same port
    // number leave the old GEM selected. Retire ONLY entities matching our
    // verified profile.
    for old in collect_previous_ani_candidates(session, known_gems, current)? {
        let ani = me::EntityProof::new(47, old, &me::bridge_port(1, 6, 5, old), &[1, 2, 3, 4])?;
        match ani.read(session)?.state {
            me::ProofState::Missing => continue,
            me::ProofState::Owned => {}
            me::ProofState::Zero | me::ProofState::Foreign => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("foreign ANI bridge profile {old:04x}; migration blocked"),
                ));
            }
        }
        let mut entities = vec![(47, old)];
        for (class, proof) in [
            (
                266,
                me::EntityProof::new(266, old, &me::gem_iw(old, 1, 1), &[1, 2, 3, 4, 7])?,
            ),
            (
                268,
                me::EntityProof::new(268, old, &me::gem_ctp(old, 0x8000, 0), &[1, 2, 3])?,
            ),
            (
                84,
                me::EntityProof::new(84, old, &me::vlan_filter(), &[1, 2])?,
            ),
        ] {
            match proof.read(session)?.state {
                me::ProofState::Missing => {}
                me::ProofState::Owned => entities.push((class, old)),
                me::ProofState::Zero | me::ProofState::Foreign => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "foreign entity class={class} instance={old:04x}; migration blocked"
                        ),
                    ));
                }
            }
        }
        for (class, instance) in entities {
            let confirm = if class == 84 { &[1, 2][..] } else { &[1][..] };
            me::delete_and_confirm_absent(session, class, instance, confirm)?;
            println!(
                "PREVIOUS_ANI_RETIRED class={class} instance={instance:04x} new={current:04x}"
            );
        }
    }
    Ok(())
}

fn retire_previous_ani(
    platform: PlatformContext,
    session: &mut OmciSession,
    current: u16,
) -> io::Result<()> {
    retire_previous_ani_from(
        session,
        platform.all_allocations().iter().map(|entry| entry.gem_id),
        current,
    )
}
pub fn configure(
    platform: PlatformContext,
    id: u8,
    seconds: Option<u64>,
    transparent: bool,
    supervised: bool,
    restore_initial: bool,
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> io::Result<()> {
    platform.resources().onu(id)?;
    if seconds.is_some_and(|s| s > 600) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hold seconds must be <=600",
        ));
    }
    if supervised && cancellation.is_none() {
        wait_for_operation(id);
    }
    if cancellation
        .as_ref()
        .is_some_and(|token| token.load(std::sync::atomic::Ordering::Acquire))
    {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "registration cancelled before configuration",
        ));
    }
    let mut provision = ProvisionSession::open_with_guard(platform, id, supervised, cancellation)?;
    let port = provision.resources.gem_id;
    let alloc = provision.resources.alloc_id;
    provision.prepare_business_alloc()?;
    if restore_initial {
        // Re-activate default OMCC GEM Port-ID (G.984.3 §9.2.3.14 Configure_Port-ID 0x0E),
        // not the data T-CONT Alloc-ID. Explicit recovery of earlier diagnostics;
        // require a real GET below.
        for _ in 0..3 {
            platform.send_ploam(&PloamFrame::configure_omcc_port_id(id))?;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let mut channel = 0;
    // Alloc-ID is retained by the ONU when a diagnostic lease exits, while
    // the host mapping is restored. Recover the existing channel before SET.
    match provision.session.get(256, 0, 0x8000) {
        Ok(frame) if &frame.payload[3..7] == b"H3CT" => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ONU vendor",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            platform.exchange_channel(id, port)?;
            channel = port;
            provision.verify_vendor_id(b"H3CT")?;
            println!("EXISTING_ALLOC_CHANNEL_RECOVERED channel={port:04x}");
        }
        Err(e) => return Err(e),
    }
    provision.verify_equipment_id("HL202-DU-C", "HL202-DU-C")?;
    let session = &mut provision.session;
    // Authorization is performed by the adapter entry before business writes.
    crate::omci_auth::admit(id, || Ok(()))?;
    // Assign the platform-owned Alloc-ID to the model's T-CONT 0x8000.
    // Create GAL profile 1 and bridge profile 1 first.
    me::ensure_bridge_profiles_verified(session, 1, 1)?;
    assign_tcont(session, 0x8000, alloc)?;
    // Use the platform-owned GEM-ID, bidirectional, with queue pointers 0.
    // Bind MAC-bridged GEM interworking option 1 to bridge 1/GAL 1.
    create_gem(session, port, port, 0x8000, 1, 1)?;
    retire_previous_ani(platform, session, port)?;
    // First Ethernet UNI from the actual MIB is 0x0101, not ONU-ID.
    create_verified(
        session,
        47,
        1,
        &me::bridge_port(1, 1, 1, 0x101),
        &[1, 2, 3, 4],
    )?;
    if session.get(47, port, 0x4000).is_ok() {
        session.set_attributes(47, port, &[(2, V::number(6))])?;
    }
    create_verified(
        session,
        47,
        port,
        &me::bridge_port(1, 6, 5, port),
        &[1, 2, 3, 4],
    )?;
    for index in 2..=4u16 {
        let pointer = 0x100 + index;
        create_verified(
            session,
            47,
            index,
            &me::bridge_port(1, index as u8, 1, pointer),
            &[1, 2, 3, 4],
        )?;
    }
    // Bridge the MIB-discovered VEIP using TP type 11.
    session.set_attributes(47, port, &[(2, V::number(6))])?;
    verify(session, 47, port, 0x4000, &[6])?;
    create_verified(
        session,
        47,
        5,
        &me::bridge_port(1, 5, 11, 0x401),
        &[1, 2, 3, 4],
    )?;
    for index in 1..=5u16 {
        let association = if index == 5 { 10 } else { 2 };
        let pointer = if index == 5 { 0x401u16 } else { 0x100 + index };
        // Use downstream transparent forwarding; do not guess a VLAN rule.
        let table = transparent.then_some(me::EvtoTablePolicy::PreserveExisting);
        if let Some(outcome) = me::evto::ensure_transparent_evto(
            session,
            index,
            association,
            pointer,
            me::ProfileProtection::Exact,
            table,
        )? {
            match outcome {
                me::EvtoOutcome::AppliedTransparent { bytes }
                | me::EvtoOutcome::MergedTransparent { bytes, .. } => {
                    println!(
                        "EVTO_TRANSPARENT_DEFAULTS_READBACK_OK instance={index} bytes={bytes}"
                    );
                }
                me::EvtoOutcome::PreservedExisting { bytes } => {
                    println!("EVTO_EXISTING_TABLE_PRESERVED instance={index} bytes={bytes}");
                }
            }
        }
    }
    // Complete the ANI bridge with class 84, using the selected GEM instance:
    // zero VLAN entries and forward operation 0.
    // Preserve any existing profile that differs rather than replacing it.
    // This HL202 rejects GET of the entry-count attribute (mask 0x2000,
    // result 9 with unsupported-mask 0x2000). Validate the supported list
    // and forward-operation attributes; do not treat the rejected GET as success.
    create_verified(session, 84, port, &me::vlan_filter(), &[1, 2])?;
    println!("STOCK_ANI_VLAN_FILTER_READBACK_OK instance={port:04x}; entry-count GET unsupported");
    println!("RESULT OMCI_service_entities_readback=true data_plane_verified=false");
    crate::controller::management::bootstrap(session, id, 0x401);
    for (class, instance, mask) in [
        (329, 0x401, 0xc000),
        (11, 0x101, 0x0c00),
        (11, 0x102, 0x0c00),
        (171, 5, 0x0400),
        (65530, 0, 0x8000),
    ] {
        match session.get(class, instance, mask) {
            Ok(frame) => println!(
                "SERVICE_STATE class={class} instance={instance:04x} mask={mask:04x} data={:02X?}",
                &frame.payload[3..]
            ),
            Err(e) => eprintln!("SERVICE_STATE class={class} instance={instance:04x}: {e}"),
        }
    }
    if let Some(seconds) = seconds {
        // T-CONT 0x8000 has already been verified above. Do not reassign the
        // initial/OMCC Alloc-ID to the business Alloc-ID just to hold the lease.
        verify(session, 256, 0, 0x8000, b"H3CT")?;
        println!("SERVICE_OMCI_READBACK_OK channel={channel:04x}");
        println!("STOCK_DATA_ALLOC_ID {port:04x}; holding verified OMCC setup for {seconds}s");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
        while std::time::Instant::now() < until {
            std::thread::sleep(
                std::time::Duration::from_secs(5)
                    .min(until.saturating_duration_since(std::time::Instant::now())),
            );
            verify(session, 256, 0, 0x8000, b"H3CT")?;
            println!("OMCC_HEARTBEAT_OK channel={channel:04x}; data plane still requires packet evidence");
        }
    }
    provision.commit()?;
    println!("HL202_LEASE_PERSISTED id={id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pon_engine::omci::{messages::Action, session::OmciTransport, wire::BaselineFrame};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct Script {
        replies: VecDeque<(u8, u16, u16, [u8; 32])>,
        pending: Option<BaselineFrame>,
        deleted: Arc<Mutex<Vec<(u16, u16)>>>,
    }

    impl OmciTransport for Script {
        fn send(&mut self, req: &BaselineFrame) -> io::Result<()> {
            if req.message_type == Action::Delete.request_type() {
                self.deleted
                    .lock()
                    .unwrap()
                    .push((req.class_id, req.instance_id));
            }
            let (expected_action, expected_class, expected_instance, payload) = self
                .replies
                .pop_front()
                .expect("unexpected OMCI request in hl202 test");
            assert_eq!(req.message_type, expected_action);
            assert_eq!(req.class_id, expected_class);
            assert_eq!(req.instance_id, expected_instance);
            self.pending = Some(BaselineFrame::new(
                req.transaction_id,
                (expected_action & !0x40) | 0x20,
                req.class_id,
                req.instance_id,
                payload,
            ));
            Ok(())
        }
        fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
            Ok(self.pending.take())
        }
    }

    fn get_reply(mask: u16, attrs: &[u8]) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[1..3].copy_from_slice(&mask.to_be_bytes());
        p[3..3 + attrs.len()].copy_from_slice(attrs);
        p
    }

    fn absent_reply(mask: u16) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[0] = 5;
        p[1..3].copy_from_slice(&mask.to_be_bytes());
        p
    }

    fn ok_reply() -> [u8; 32] {
        [0u8; 32]
    }

    fn mib_me47_payload(
        instance: u16,
        bridge: u16,
        port: u8,
        tp_type: u8,
        tp_ptr: u16,
    ) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[0..2].copy_from_slice(&47u16.to_be_bytes());
        p[2..4].copy_from_slice(&instance.to_be_bytes());
        p[4..6].copy_from_slice(&0xf000u16.to_be_bytes());
        p[6..8].copy_from_slice(&bridge.to_be_bytes());
        p[8] = port;
        p[9] = tp_type;
        p[10..12].copy_from_slice(&tp_ptr.to_be_bytes());
        p
    }

    #[test]
    fn retires_cross_platform_ani_matching_verified_profile() {
        let old = 0x017fu16;
        let current = 0x0100u16;
        let mut count_payload = [0u8; 32];
        count_payload[0..2].copy_from_slice(&1u16.to_be_bytes());
        let mut replies = VecDeque::from([
            (Action::MibUpload.request_type(), 2, 0, count_payload),
            (
                Action::MibUploadNext.request_type(),
                2,
                0,
                mib_me47_payload(old, 1, 6, 5, old),
            ),
            // EntityProof reads for 47, 266, 268, 84
            (
                Action::Get.request_type(),
                47,
                old,
                get_reply(0xf000, &[0x00, 0x01, 6, 5, 0x01, 0x7f]),
            ),
            (
                Action::Get.request_type(),
                266,
                old,
                get_reply(0xf200, &[0x01, 0x7f, 1, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01]),
            ),
            (
                Action::Get.request_type(),
                268,
                old,
                get_reply(0xe000, &[0x01, 0x7f, 0x80, 0x00, 3]),
            ),
            (
                Action::Get.request_type(),
                84,
                old,
                get_reply(0xc000, &[0u8; 25]),
            ),
            // Delete and confirm absent for 47, 266, 268, 84
            (Action::Delete.request_type(), 47, old, ok_reply()),
            (Action::Get.request_type(), 47, old, absent_reply(0x8000)),
            (Action::Delete.request_type(), 266, old, ok_reply()),
            (Action::Get.request_type(), 266, old, absent_reply(0x8000)),
            (Action::Delete.request_type(), 268, old, ok_reply()),
            (Action::Get.request_type(), 268, old, absent_reply(0x8000)),
            (Action::Delete.request_type(), 84, old, ok_reply()),
            (Action::Get.request_type(), 84, old, absent_reply(0xc000)),
        ]);
        let _ = &mut replies;
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let mut session = OmciSession::new(Script {
            replies,
            pending: None,
            deleted: Arc::clone(&deleted),
        });
        retire_previous_ani_from(&mut session, [], current).unwrap();
        assert_eq!(
            *deleted.lock().unwrap(),
            vec![(47, old), (266, old), (268, old), (84, old)]
        );
    }

    #[test]
    fn blocks_foreign_cross_platform_ani_without_deleting() {
        let old = 0x017fu16;
        let current = 0x0100u16;
        let mut count_payload = [0u8; 32];
        count_payload[0..2].copy_from_slice(&1u16.to_be_bytes());
        let replies = VecDeque::from([
            (Action::MibUpload.request_type(), 2, 0, count_payload),
            (
                Action::MibUploadNext.request_type(),
                2,
                0,
                mib_me47_payload(old, 1, 6, 5, old),
            ),
            // Foreign TpPointer != old
            (
                Action::Get.request_type(),
                47,
                old,
                get_reply(0xf000, &[0x00, 0x01, 6, 5, 0x02, 0x00]),
            ),
        ]);
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let mut session = OmciSession::new(Script {
            replies,
            pending: None,
            deleted: Arc::clone(&deleted),
        });
        let err = retire_previous_ani_from(&mut session, [], current).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("foreign ANI bridge profile 017f"));
        assert!(deleted.lock().unwrap().is_empty());
    }
}
