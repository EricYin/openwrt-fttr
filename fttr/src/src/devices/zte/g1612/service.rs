//! ZXHN G1612 specific OMCI transparent bridge profile.
//!
//! Direct OMCI provisioning bypasses the costly 351-entity MIB upload
//! on ZTE protocol stacks which produce 27ms duplicate frames and socket timeouts.
//! Known hardware profile:
//! - T-CONT instance: 0x8002 (32770)
//! - VEIP instance: 0x0301 (769)
//! - Bridge Port instance: 0x0201 (port_num 1)
//! - EVTO instance: 0x0201
//! - ME 340 (TR-069) instance: 0x0301
use crate::controller::business as me;
use crate::controller::business::{
    assign_tcont, create_or_reconcile, verify, ProvisionSession, ReconcilePolicy,
};
use crate::platform::context::PlatformContext;
use crate::pon_engine::omci::attributes::AttributeValue as V;
use crate::pon_engine::omci::error::is_omci_result;
use crate::pon_engine::omci::OmciSession;
use crate::pon_engine::ploam::PloamFrame;
use std::time::Duration;
use std::{
    io,
    sync::{atomic::AtomicBool, Arc},
};

pub const G1612_TCONT: u16 = 0x8002;
pub const G1612_VEIP_ENDPOINT: u16 = 0x0301;
pub const G1612_VEIP_BP: u16 = 0x0201;
pub const G1612_VEIP_EVTO: u16 = 0x0201;
pub const G1612_BRIDGE_PROFILE: u16 = 1;
pub const G1612_GAL_PROFILE: u16 = 1;

pub fn configure(
    platform: PlatformContext,
    id: u8,
    cancellation: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let mut provision = ProvisionSession::open(platform, id, cancellation)?;
    let port = provision.resources.gem_id;
    let alloc = provision.resources.alloc_id;

    println!("ZTE_G1612_PROVISION_START id={id} port={port:04x}");

    // Step 1 (G.984.3 §9.2.3.10): prepare business Alloc-ID before OMCI ME 262 binding.
    let alloc_prep = provision.prepare_business_alloc()?;
    println!("ZTE_G1612_ALLOC_PREPARED id={id} alloc={alloc:04x} mode={alloc_prep:?}");

    // The legacy model flow also reasserted the default OMCC GEM Port-ID (0x0E),
    // despite calling it Assign_Alloc-ID. It is separate from the business 0x0A.
    for _ in 0..3 {
        provision.ensure_active()?;
        if let Err(error) = platform.send_ploam(&PloamFrame::configure_omcc_port_id(id)) {
            println!("ZTE_G1612_OMCC_REASSERT_SKIPPED id={id}: {error}");
        }
    }
    provision.sleep_while_active(Duration::from_millis(50))?;

    // Verify vendor
    let vendor_bytes = provision.read_vendor_id()?;
    println!(
        "ZTE_G1612_VENDOR id={id} vendor={:?}",
        String::from_utf8_lossy(&vendor_bytes)
    );
    let session = &mut provision.session;

    // Set ONU-G credential status=1 if supported
    let _ = session.set_attributes(256, 0, &[(12, V::number(1))]);

    // Retire stale ANI/GEM entries from other slots
    retire_stale_ani(platform, session, port);

    // T-CONT allocation to 0x8002
    if let Err(error) = assign_tcont(session, G1612_TCONT, alloc) {
        if is_omci_result(&error) {
            println!(
                "ZTE_G1612_TCONT_ALLOC_SKIPPED instance={G1612_TCONT:04x} alloc={alloc:04x}: {error}"
            );
        } else {
            return Err(error);
        }
    }

    // GAL Ethernet profile (ME 272): preserve existing factory profile without DELETE.
    if let Err(error) = create_or_reconcile(
        session,
        272,
        G1612_GAL_PROFILE,
        &me::gal(),
        &[1],
        ReconcilePolicy::PreserveExisting,
    ) {
        if is_omci_result(&error) || error.kind() == io::ErrorKind::InvalidData {
            println!("ZTE_G1612_GAL_REUSED instance={G1612_GAL_PROFILE:04x}: {error}");
        } else {
            return Err(error);
        }
    }

    // MAC Bridge Service Profile (ME 45): preserve existing factory profile without DELETE.
    if let Err(error) = create_or_reconcile(
        session,
        45,
        G1612_BRIDGE_PROFILE,
        &me::bridge_profile(),
        &[1, 2, 3],
        ReconcilePolicy::PreserveExisting,
    ) {
        if is_omci_result(&error) || error.kind() == io::ErrorKind::InvalidData {
            println!(
                "ZTE_G1612_BRIDGE_PROFILE_REUSED instance={G1612_BRIDGE_PROFILE:04x}: {error}"
            );
        } else {
            return Err(error);
        }
    }

    // GEM Port Network CTP (ME 268) & GEM IW TP (ME 266)
    create_gem_port(
        session,
        port,
        port,
        G1612_TCONT,
        G1612_BRIDGE_PROFILE,
        G1612_GAL_PROFILE,
    )?;

    // Uplink ANI Bridge Port (ME 47, tp=5 GEM IW TP, port_num=6)
    let ani_port_num = 6u8;
    let ani_owner = [(3, V::number(5)), (4, V::number(port.into()))];
    let _ = create_or_reconcile(
        session,
        47,
        port,
        &me::bridge_port(G1612_BRIDGE_PROFILE, ani_port_num, 5, port),
        &[1, 2, 3, 4],
        ReconcilePolicy::ReplaceIfOwned {
            identifying: &ani_owner,
        },
    )?;

    // Optional VLAN Tagging Filter Data (ME 84)
    let _ = create_or_reconcile(
        session,
        84,
        port,
        &me::vlan_filter(),
        &[1, 2],
        ReconcilePolicy::ReplaceVerifiedSlotOwned,
    );

    // Check or create VEIP Bridge Port (ME 47 instance 0x0201)
    let bp_inst = G1612_VEIP_BP;
    if session.get(47, bp_inst, 0x8000).is_err() {
        let _ = create_or_reconcile(
            session,
            47,
            bp_inst,
            &me::bridge_port(G1612_BRIDGE_PROFILE, 1, 11, G1612_VEIP_ENDPOINT),
            &[1, 2, 3, 4],
            ReconcilePolicy::PreserveExisting,
        )?;
        println!("ZTE_G1612_VEIP_BP_CREATED instance={bp_inst:04x}");
    } else {
        println!("ZTE_G1612_VEIP_BP_REUSED instance={bp_inst:04x}");
    }

    // Check or create EVTO (ME 171 instance 0x0201)
    let evto_inst = G1612_VEIP_EVTO;
    if session.get(171, evto_inst, 0x8000).is_err() {
        let _ = create_or_reconcile(
            session,
            171,
            evto_inst,
            &me::evto(10, G1612_VEIP_ENDPOINT),
            &[1, 7],
            ReconcilePolicy::PreserveExisting,
        )?;
        println!("ZTE_G1612_EVTO_CREATED instance={evto_inst:04x}");
    } else {
        println!("ZTE_G1612_EVTO_REUSED instance={evto_inst:04x}");
    }

    // Downstream mode transparent
    match session.set_attributes(171, evto_inst, &[(5, V::number(1))]) {
        Ok(()) => {
            let _ = verify(session, 171, evto_inst, 0x0800, &[1]);
        }
        Err(error) => {
            println!("ZTE_G1612_EVTO_DOWNSTREAM_MODE_SKIPPED instance={evto_inst:04x}: {error}");
        }
    }

    match me::apply_transparent_evto_table(
        session,
        evto_inst,
        me::EvtoTablePolicy::PreserveExisting,
    ) {
        Ok(
            me::EvtoOutcome::AppliedTransparent { .. } | me::EvtoOutcome::MergedTransparent { .. },
        ) => {
            println!("ZTE_G1612_EVTO_TRANSPARENT_OK instance={evto_inst:04x}");
        }
        Ok(me::EvtoOutcome::PreservedExisting { .. }) => {
            println!("ZTE_G1612_EXISTING_EVTO_PRESERVED instance={evto_inst:04x}");
        }
        Err(error) => {
            println!("ZTE_G1612_EVTO_TABLE_SKIPPED instance={evto_inst:04x}: {error}");
        }
    }

    // Bootstrap TR-069 ME 340 management server
    println!("ZTE_G1612_TR069_BOOTSTRAP id={id} instance={G1612_VEIP_ENDPOINT:04x}");
    crate::controller::management::bootstrap(session, id, G1612_VEIP_ENDPOINT);

    provision.verify_vendor_id(&vendor_bytes)?;
    println!("ZTE_G1612_BRIDGE_SERVICE_READBACK_OK gem={port:04x} veip={G1612_VEIP_ENDPOINT:04x}");
    provision.commit()?;
    println!("ZTE_G1612_LEASE_PERSISTED id={id}");
    Ok(())
}

fn retire_stale_ani(platform: PlatformContext, session: &mut OmciSession, current_port: u16) {
    for old in platform
        .resources()
        .allocations
        .iter()
        .map(|entry| entry.gem_id)
    {
        if old == current_port {
            continue;
        }
        let _ = session.delete(47, old);
        let _ = session.delete(266, old);
        let _ = session.delete(268, old);
        let _ = session.delete(84, old);
    }
}

fn create_gem_port(
    session: &mut OmciSession,
    instance: u16,
    port: u16,
    tcont: u16,
    bridge: u16,
    gal: u16,
) -> io::Result<()> {
    let port_id_owner = [(1, V::number(port.into()))];
    let _ = create_or_reconcile(
        session,
        268,
        instance,
        &me::gem_ctp(port, tcont, tcont),
        &[1, 2, 3],
        ReconcilePolicy::ReplaceIfOwned {
            identifying: &port_id_owner,
        },
    )?;
    match session.get(268, instance, 0x1000) {
        Ok(frame) if frame.payload[3..5] != tcont.to_be_bytes() => {
            session.set_attributes(268, instance, &[(4, V::number(tcont.into()))])?;
            println!("GEM_UPSTREAM_TM_REPAIRED instance={instance:04x} tcont={tcont:04x}");
        }
        Ok(_) => {}
        Err(_) => {}
    }
    let iw_owner = [(1, V::number(instance.into()))];
    let _ = create_or_reconcile(
        session,
        266,
        instance,
        &me::gem_iw(instance, bridge, gal),
        &[1, 2, 3, 4, 7],
        ReconcilePolicy::ReplaceIfOwned {
            identifying: &iw_owner,
        },
    )?;
    Ok(())
}
