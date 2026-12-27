//! Realtek TYFCA1 profile and transparent bridge provisioning.
use crate::controller::business as me;
use crate::controller::business::{
    assign_tcont, create_or_reconcile, ProvisionSession, ReconcilePolicy,
};
use crate::platform::context::PlatformContext;
use crate::pon_engine::omci::attributes::AttributeValue as V;
use std::{
    io,
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};

pub const TYFCA1_TCONT: u16 = 0x8000;
pub const TYFCA1_BRIDGE_PROFILE: u16 = 1;
pub const TYFCA1_GAL_PROFILE: u16 = 1;
pub const TYFCA1_VEIP_ENDPOINT: u16 = 0x0601;
pub const TYFCA1_VEIP_BP: u16 = 0x0201;
pub const TYFCA1_LAN_PORTS: [u16; 2] = [0x0101, 0x0102];

pub(super) fn configure(
    platform: PlatformContext,
    id: u8,
    cancellation: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let mut provision = ProvisionSession::open(platform, id, cancellation)?;
    let port = provision.resources.gem_id;
    let alloc = provision.resources.alloc_id;

    println!("REALTEK_TYFCA1_START id={id} port={port:04x}");

    // Step 1 (G.984.3 §9.2.3.10): prepare business Alloc-ID before OMCI ME 262 binding.
    let alloc_prep = provision.prepare_business_alloc()?;
    // Preserve the model's allocation settle window before grant/OMCI changes.
    provision.sleep_while_active(Duration::from_millis(50))?;
    println!("REALTEK_TYFCA1_ALLOC_PREPARED id={id} alloc={alloc:04x} mode={alloc_prep:?}");

    // Apply bounded OMCC and business grant floors on platforms that support numeric floors.
    let floor_effect = provision.configure_grant_floors(Some(60), Some(1300))?;
    println!("REALTEK_TYFCA1_GRANT_FLOORS id={id} effect={floor_effect:?}");
    let session = &mut provision.session;

    for old in platform.all_allocations() {
        if old.gem_id != port {
            me::retire_slot_bridge(session, old.gem_id, old.alloc_id, TYFCA1_BRIDGE_PROFILE)?;
        }
    }

    // 1. Assign business Alloc-ID to T-CONT 0x8000
    println!("REALTEK_TYFCA1_ASSIGN_TCONT id={id} tcont={TYFCA1_TCONT:04x} alloc={alloc:04x}");
    assign_tcont(session, TYFCA1_TCONT, alloc)?;

    // 2. GAL Ethernet profile (ME 272): never delete factory profile on mismatch.
    me::ensure_bridge_profile(session, 272, TYFCA1_GAL_PROFILE, &me::gal(), &[1])?;

    // 3. MAC Bridge Service Profile (ME 45): never delete factory profile on mismatch.
    me::ensure_bridge_profile(
        session,
        45,
        TYFCA1_BRIDGE_PROFILE,
        &me::bridge_profile(),
        &[1, 2, 3],
    )?;

    // 4. GEM Port Network CTP (ME 268) & GEM IW TP (ME 266)
    println!("REALTEK_TYFCA1_CREATE_GEM id={id} gem={port:04x}");
    create_or_reconcile(
        session,
        268,
        port,
        &me::gem_ctp(port, TYFCA1_TCONT, TYFCA1_TCONT),
        &[1, 2, 3],
        ReconcilePolicy::PreserveExisting,
    )?
    .require_readback(268, port, 0xe000)?;
    create_or_reconcile(
        session,
        266,
        port,
        &me::gem_iw(port, TYFCA1_BRIDGE_PROFILE, TYFCA1_GAL_PROFILE),
        &[1, 2, 3],
        ReconcilePolicy::PreserveExisting,
    )?
    .require_readback(266, port, 0xe000)?;

    // 5. Uplink ANI Bridge Port (ME 47, tp_type=5 GEM IW TP, port_num=6)
    let ani_port_num = 6u8;
    create_or_reconcile(
        session,
        47,
        port,
        &me::bridge_port(TYFCA1_BRIDGE_PROFILE, ani_port_num, 5, port),
        &[1, 3, 4],
        ReconcilePolicy::PreserveExisting,
    )?
    .require_readback(47, port, 0xb000)?;

    // 6. VEIP Interface (ME 329 instance 0x0601)
    // Unlock VEIP: AdministrativeState = 0
    println!("REALTEK_TYFCA1_UNLOCK_VEIP id={id} instance={TYFCA1_VEIP_ENDPOINT:04x}");
    match session.set_attributes(329, TYFCA1_VEIP_ENDPOINT, &[(1, V::number(0))]) {
        Ok(()) => println!("REALTEK_TYFCA1_VEIP_UNLOCKED instance={TYFCA1_VEIP_ENDPOINT:04x}"),
        Err(e) => {
            println!("REALTEK_TYFCA1_VEIP_UNLOCK_FAILED instance={TYFCA1_VEIP_ENDPOINT:04x}: {e}")
        }
    }

    // Create VEIP Bridge Port (ME 47, tp_type=11 VEIP, port_num=1)
    let veip_port_num = 1u8;
    let veip_bp_inst = TYFCA1_VEIP_BP;
    create_or_reconcile(
        session,
        47,
        veip_bp_inst,
        &me::bridge_port(
            TYFCA1_BRIDGE_PROFILE,
            veip_port_num,
            11,
            TYFCA1_VEIP_ENDPOINT,
        ),
        &[1, 3, 4],
        ReconcilePolicy::PreserveExisting,
    )?
    .require_readback(47, veip_bp_inst, 0xb000)?;

    // Create VEIP EVTO (ME 171, association_type=10 VEIP)
    create_or_reconcile(
        session,
        171,
        veip_bp_inst,
        &me::evto(10, TYFCA1_VEIP_ENDPOINT),
        &[1, 7],
        ReconcilePolicy::PreserveExisting,
    )?
    .require_readback(171, veip_bp_inst, 0x8200)?;

    if let Err(e) = me::evto::configure_transparent_evto_if_empty(session, veip_bp_inst) {
        println!("REALTEK_TYFCA1_VEIP_EVTO_TABLE_SKIPPED instance={veip_bp_inst:04x}: {e}");
    }

    // Bootstrap TR-069
    println!("REALTEK_TYFCA1_TR069_BOOTSTRAP id={id} instance={TYFCA1_VEIP_ENDPOINT:04x}");
    crate::controller::management::bootstrap(session, id, TYFCA1_VEIP_ENDPOINT);

    // 7. Downlink PPTP Ethernet UNI Bridge Ports & EVTOs
    for (idx, &endpoint) in TYFCA1_LAN_PORTS.iter().enumerate() {
        let uni_port_num = (idx as u8) + 2; // 2 for LAN1, 3 for LAN2
        let bp_inst = 0x0200 + u16::from(uni_port_num);

        // Unlock physical LAN UNI
        let _ = session.set_attributes(11, endpoint, &[(1, V::number(0))]);

        // Create UNI Bridge Port (ME 47, tp_type=1 PPTP UNI)
        create_or_reconcile(
            session,
            47,
            bp_inst,
            &me::bridge_port(TYFCA1_BRIDGE_PROFILE, uni_port_num, 1, endpoint),
            &[1, 3, 4],
            ReconcilePolicy::PreserveExisting,
        )?
        .require_readback(47, bp_inst, 0xb000)?;

        // Create EVTO (ME 171, association_type=2 PPTP Ethernet UNI)
        create_or_reconcile(
            session,
            171,
            bp_inst,
            &me::evto(2, endpoint),
            &[1, 7],
            ReconcilePolicy::PreserveExisting,
        )?
        .require_readback(171, bp_inst, 0x8200)?;

        if let Err(e) = me::evto::configure_transparent_evto_if_empty(session, bp_inst) {
            println!("REALTEK_TYFCA1_EVTO_TABLE_SKIPPED instance={bp_inst:04x}: {e}");
        }

        println!("REALTEK_TYFCA1_UNI_PORT_READY id={id} port={uni_port_num} endpoint={endpoint:04x} bp={bp_inst:04x}");
    }

    provision.commit()?;
    println!("REALTEK_TYFCA1_PROVISION_OK id={id} port={port:04x} business=1300 management=60");
    Ok(())
}
