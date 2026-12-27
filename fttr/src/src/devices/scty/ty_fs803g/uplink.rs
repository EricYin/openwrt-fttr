//! TY-FS803G bridge profiles, fixed uplink and Broadcom CMS GET/readback behavior.

use super::service::{
    TY_FS803G_BRIDGE_PROFILE, TY_FS803G_GAL_PROFILE, TY_FS803G_PRIO_QUEUE, TY_FS803G_TCONT,
};
use crate::controller::business as me;
pub(super) use crate::devices::bcm68252::create_and_check;
use crate::devices::bcm68252::{self, ZeroReply};
use crate::pon_engine::omci::{
    attributes::AttributeValue as V,
    error::{invalid, is_unknown_instance},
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

struct Binding<const N: usize> {
    class: u16,
    mask: u16,
    expected: [u8; N],
}

impl<const N: usize> Binding<N> {
    fn read(&self, session: &mut OmciSession, instance: u16) -> io::Result<Option<[u8; N]>> {
        match session.get(self.class, instance, self.mask) {
            Ok(frame) => Ok(Some(frame.payload[3..3 + N].try_into().unwrap())),
            Err(error) if is_unknown_instance(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn conflict(&self, instance: u16) -> io::Error {
        invalid(format!(
            "TY-FS803G foreign or unverified binding class={} instance={instance:04x}",
            self.class
        ))
    }

    fn owned(&self, instance: u16, data: Option<[u8; N]>) -> io::Result<bool> {
        match data {
            None => Ok(false),
            // On this ONU a lookup miss may reply SUCCESS with the exact requested
            // mask and all-zero attributes. Never use this as ownership evidence.
            // E.g. ME 268/e000: Port-ID=0, T-CONT=0, Direction=0 (not a valid direction).
            Some(data) if data == [0; N] => Ok(false),
            Some(data) if data == self.expected => Ok(true),
            Some(_) => Err(self.conflict(instance)),
        }
    }

    fn ensure(
        &self,
        session: &mut OmciSession,
        instance: u16,
        values: &[(u8, V)],
    ) -> io::Result<()> {
        if self.owned(instance, self.read(session, instance)?)? {
            return Ok(());
        }
        create_and_check(session, self.class, instance, values, |session| {
            self.verify(session, instance)
        })
    }

    fn verify(&self, session: &mut OmciSession, instance: u16) -> io::Result<()> {
        if self.read(session, instance)? == Some(self.expected) {
            Ok(())
        } else {
            Err(self.conflict(instance))
        }
    }

    fn retire(&self, session: &mut OmciSession, instance: u16) -> io::Result<()> {
        delete_if_present(session, self.class, instance)?;
        if self.owned(instance, self.read(session, instance)?)? {
            return Err(invalid(format!(
                "TY-FS803G retirement did not remove class={} instance={instance:04x}",
                self.class
            )));
        }
        Ok(())
    }
}

pub(super) fn ensure_profiles(session: &mut OmciSession) -> io::Result<()> {
    bcm68252::ensure_profiles(
        session,
        TY_FS803G_GAL_PROFILE,
        TY_FS803G_BRIDGE_PROFILE,
        ZeroReply::ProbeWithCreate,
    )
}

pub(super) fn verify_profiles(session: &mut OmciSession) -> io::Result<()> {
    bcm68252::verify_profiles(session, TY_FS803G_GAL_PROFILE, TY_FS803G_BRIDGE_PROFILE)
}

fn ctp(port: u16) -> Binding<5> {
    let [hi, lo] = port.to_be_bytes();
    let [t_hi, t_lo] = TY_FS803G_TCONT.to_be_bytes();
    Binding {
        class: CTP,
        mask: 0xe000,
        expected: [hi, lo, t_hi, t_lo, 3],
    }
}

fn iw(port: u16) -> Binding<9> {
    let [hi, lo] = port.to_be_bytes();
    let [b_hi, b_lo] = TY_FS803G_BRIDGE_PROFILE.to_be_bytes();
    let [g_hi, g_lo] = TY_FS803G_GAL_PROFILE.to_be_bytes();
    Binding {
        class: IW,
        mask: 0xf200,
        expected: [hi, lo, 1, b_hi, b_lo, 0, 0, g_hi, g_lo],
    }
}

fn ani(port: u16) -> Binding<6> {
    let [hi, lo] = port.to_be_bytes();
    let [b_hi, b_lo] = TY_FS803G_BRIDGE_PROFILE.to_be_bytes();
    Binding {
        class: ANI,
        mask: 0xf000,
        expected: [b_hi, b_lo, ANI_PORT_NUM, 5, hi, lo],
    }
}

fn delete_if_present(session: &mut OmciSession, class: u16, instance: u16) -> io::Result<()> {
    match session.delete(class, instance) {
        Ok(()) => Ok(()),
        Err(error) if is_unknown_instance(&error) => Ok(()),
        Err(error) => Err(error),
    }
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
        let ani = ani(port);
        let actual = ani.read(session, port)?;
        let owned_ani = match ani.owned(port, actual) {
            Ok(owned) => owned,
            Err(error) => {
                if port == current || actual.is_some_and(|p| p[..3] == ani.expected[..3]) {
                    return Err(error);
                }
                continue; // unrelated bridge/port; preserve it
            }
        };
        if !owned_ani && port != current {
            continue;
        }
        let iw = iw(port);
        let ctp = ctp(port);
        let owned_iw = iw.owned(port, iw.read(session, port)?)?;
        let owned_ctp = ctp.owned(port, ctp.read(session, port)?)?;
        let default_filter = if owned_ani {
            match session.get(FILTER, port, 0xe000) {
                // ME 84 uses the ANI bridge-port instance. A default filter
                // can be retired only after proving that parent is ours.
                Ok(frame) if frame.payload[3..29] == [0; 26] => true,
                Ok(_) => {
                    return Err(invalid(format!(
                        "TY-FS803G nondefault ANI filter {port:04x}"
                    )))
                }
                Err(error) if crate::pon_engine::omci::error::is_absent(&error) => false,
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
            delete_if_present(session, FILTER, port)?;
        }
        if remove_ani {
            ani(port).retire(session, port)?;
        }
        if remove_iw {
            iw(port).retire(session, port)?;
        }
        if remove_ctp {
            ctp(port).retire(session, port)?;
        }
    }
    Ok(())
}

pub(super) fn configure(session: &mut OmciSession, port: u16) -> io::Result<()> {
    ctp(port).ensure(
        session,
        port,
        &me::gem_ctp(port, TY_FS803G_TCONT, TY_FS803G_PRIO_QUEUE),
    )?;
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
    iw(port).ensure(
        session,
        port,
        &me::gem_iw(port, TY_FS803G_BRIDGE_PROFILE, TY_FS803G_GAL_PROFILE),
    )?;
    ani(port).ensure(
        session,
        port,
        &me::bridge_port(TY_FS803G_BRIDGE_PROFILE, ANI_PORT_NUM, 5, port),
    )
}

#[cfg(test)]
#[path = "uplink_tests.rs"]
mod tests;
