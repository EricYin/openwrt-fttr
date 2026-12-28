//! TY-FS803G bridge profiles, fixed uplink and Broadcom CMS GET/readback behavior.

use super::service::{
    TY_FS803G_BRIDGE_PROFILE, TY_FS803G_GAL_PROFILE, TY_FS803G_PRIO_QUEUE, TY_FS803G_TCONT,
};
use crate::controller::business as me;
use crate::controller::business::{EntityProof, ProfileProtection, ProofState};
use crate::pon_engine::omci::{
    attributes::AttributeValue as V,
    error::{invalid, is_absent},
    OmciSession,
};
use std::io;

#[cfg(test)]
const BRIDGE_PROFILE: u16 = 45;
const ANI: u16 = 47;
const FILTER: u16 = 84;
const IW: u16 = 266;
const CTP: u16 = 268;
#[cfg(test)]
const GAL_PROFILE: u16 = 272;
const ANI_PORT_NUM: u8 = 6;

pub(super) fn ensure_profiles(session: &mut OmciSession) -> io::Result<()> {
    me::ensure_bridge_profiles(
        session,
        TY_FS803G_GAL_PROFILE,
        TY_FS803G_BRIDGE_PROFILE,
        ProfileProtection::ExactZeroAbsent,
    )
}

pub(super) fn verify_profiles(session: &mut OmciSession) -> io::Result<()> {
    me::verify_bridge_profiles(session, TY_FS803G_GAL_PROFILE, TY_FS803G_BRIDGE_PROFILE)
}

fn ctp(port: u16) -> io::Result<EntityProof> {
    EntityProof::new(
        CTP,
        port,
        &me::gem_ctp(port, TY_FS803G_TCONT, TY_FS803G_PRIO_QUEUE),
        &[1, 2, 3],
    )
}

fn iw(port: u16) -> io::Result<EntityProof> {
    EntityProof::new(
        IW,
        port,
        &me::gem_iw(port, TY_FS803G_BRIDGE_PROFILE, TY_FS803G_GAL_PROFILE),
        &[1, 2, 3, 4, 7],
    )
}

fn ani(port: u16) -> io::Result<EntityProof> {
    EntityProof::new(
        ANI,
        port,
        &me::bridge_port(TY_FS803G_BRIDGE_PROFILE, ANI_PORT_NUM, 5, port),
        &[1, 2, 3, 4],
    )
}

struct Retirement {
    port: u16,
    ani: bool,
    iw: bool,
    ctp: bool,
    default_filter: bool,
}

pub(super) fn retire_previous(
    session: &mut OmciSession,
    current: u16,
    ports: impl IntoIterator<Item = u16>,
) -> io::Result<()> {
    let mut plan = Vec::new();
    // Preflight the current slot and any previous slot linked to this bridge.
    // Check the dependent ME, not just its index or the parent's pointer.
    for port in std::iter::once(current).chain(ports.into_iter().filter(|&p| p != current)) {
        let ani_rule = ani(port)?;
        let actual = ani_rule.read(session)?;
        let owned_ani = match ani_rule.owned(&actual) {
            Ok(owned) => owned,
            Err(error) => {
                if port == current || actual.data.get(..3) == Some(&ani_rule.expected()[..3]) {
                    return Err(error);
                }
                continue; // unrelated bridge/port; preserve it
            }
        };
        if !owned_ani && port != current {
            continue;
        }
        let iw_rule = iw(port)?;
        let ctp_rule = ctp(port)?;
        let owned_iw = iw_rule.owned(&iw_rule.read(session)?)?;
        let owned_ctp = ctp_rule.owned(&ctp_rule.read(session)?)?;
        let default_filter = if owned_ani {
            let filter = EntityProof::new(FILTER, port, &me::vlan_filter(), &[1, 2, 3])?;
            match filter.read(session) {
                // ME 84 uses the ANI bridge-port instance. A default filter
                // can be retired only after proving that parent is ours.
                Ok(read) if read.state == ProofState::Owned => true,
                Ok(read) if read.state == ProofState::Missing => false,
                Ok(_) => {
                    return Err(invalid(format!(
                        "TY-FS803G nondefault ANI filter {port:04x}"
                    )))
                }
                Err(error) if is_absent(&error) => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        plan.push(Retirement {
            port,
            ani: owned_ani,
            iw: owned_iw,
            ctp: owned_ctp,
            default_filter,
        });
    }

    for Retirement {
        port,
        ani: remove_ani,
        iw: remove_iw,
        ctp: remove_ctp,
        default_filter,
    } in plan
    {
        if default_filter {
            me::delete_if_present(session, FILTER, port)?;
        }
        if remove_ani {
            ani(port)?.retire(session)?;
        }
        if remove_iw {
            iw(port)?.retire(session)?;
        }
        if remove_ctp {
            ctp(port)?.retire(session)?;
        }
    }
    Ok(())
}

pub(super) fn configure(session: &mut OmciSession, port: u16) -> io::Result<()> {
    ctp(port)?.ensure(session, ProfileProtection::ExactZeroAbsent)?;
    // Upstream TM read is optional on this firmware. If readable and repaired,
    // verify the repair. Do not change the factory priority-queue scheduler.
    if let Ok(frame) = session.get(CTP, port, 0x1000) {
        if frame.payload[3..5] != TY_FS803G_PRIO_QUEUE.to_be_bytes() {
            session.set_attributes(CTP, port, &[(4, V::number(TY_FS803G_PRIO_QUEUE.into()))])?;
            me::verify(
                session,
                CTP,
                port,
                0x1000,
                &TY_FS803G_PRIO_QUEUE.to_be_bytes(),
            )?;
        }
    }
    iw(port)?.ensure(session, ProfileProtection::ExactZeroAbsent)?;
    ani(port)?.ensure(session, ProfileProtection::ExactZeroAbsent)?;
    Ok(())
}

#[cfg(test)]
#[path = "uplink_tests.rs"]
mod tests;
