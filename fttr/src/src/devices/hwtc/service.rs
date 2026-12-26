//! HWTC standard OMCI bridge profile, initially verified on K155-11.
use crate::controller::business::ProvisionSession;
use crate::platform::context::PlatformContext;
use std::{
    io,
    sync::{atomic::AtomicBool, Arc},
};

pub fn configure(
    platform: PlatformContext,
    id: u8,
    cancellation: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    configure_profile(platform, id, cancellation, super::Profile::Standard)
}

/// First-stage V152 provisioning: a transparent, untagged Ethernet path to
/// the non-OMCI domain. Internal WAN allocation still requires device evidence.
pub(super) fn configure_profile(
    platform: PlatformContext,
    id: u8,
    cancellation: Option<Arc<AtomicBool>>,
    profile: super::Profile,
) -> io::Result<()> {
    let mut provision = ProvisionSession::open(platform, id, cancellation)?;
    provision.prepare_business_alloc()?;
    provision.verify_vendor_id(b"HWTC")?;
    match profile {
        super::Profile::V152 => provision.verify_equipment_id("V152", "V152")?,
        super::Profile::K155 => provision.verify_equipment_id("K155-11", "K155-11")?,
        super::Profile::Standard => {}
    }
    let session = &mut provision.session;
    // FTTR edge ONUs (K153-class) close the optic and stay silent for five
    // minutes unless the OLT writes their OLT-type state (proprietary ME
    // 65423). Probe once here; devices without the entity are a clean no-op.
    let edge_olt_type = super::edge_olt_type::negotiate(session)?;
    // Dispatch is vendor-wide by request. Confirm the live ONU-G vendor before
    // any profile writes; per-model topology still requires validation.
    // The live MIB exposes these ONU-created endpoints and priority queues.
    for (class, instance) in [
        (262, 0x8000),
        (277, 0x8000),
        (11, 0x101),
        (11, 0x102),
        (329, 0x601),
    ] {
        session.get(class, instance, 0x8000)?;
    }
    crate::omci_auth::admit(id, || Ok(()))?;
    let port = provision.resources.gem_id;
    let alloc = provision.resources.alloc_id;
    super::bridge::configure(session, port, alloc)?;
    if profile == super::Profile::V152 {
        super::v152::service::after_bridge(session)?;
    }
    // The master repeats the OLT-type write after provisioning.
    if edge_olt_type.is_some() {
        super::edge_olt_type::apply(session)?;
    }
    provision.verify_vendor_id(b"HWTC")?;
    println!("HWTC_SERVICE_READBACK_OK gem={port:04x}; data evidence still required");
    crate::controller::management::bootstrap(&mut provision.session, id, 0x601);
    provision.commit()?;
    println!("HWTC_LEASE_PERSISTED id={id}");
    Ok(())
}
