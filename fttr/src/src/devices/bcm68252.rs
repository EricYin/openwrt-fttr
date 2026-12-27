//! BCM68252 family primitives. Discovery never assumes a TY endpoint or T-CONT.
use crate::controller::business as me;
use crate::pon_engine::omci::{
    attributes::AttributeValue as V,
    error::{invalid, is_instance_exists, is_unknown_instance},
    OmciSession,
};
use std::io;

#[cfg(any(feature = "device-fiberhome", feature = "device-bcm68252"))]
pub(super) fn discover(
    platform: crate::platform::context::PlatformContext,
    id: u8,
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    floors: Option<(u16, u16)>,
) -> io::Result<()> {
    use super::generic::service::{configure_with_profiles, ProfilePolicy};
    configure_with_profiles(
        platform,
        id,
        cancellation,
        floors,
        ProfilePolicy {
            ensure: |session, mib| {
                // Prefer the uploaded bridge over a single-attribute GET: STP off and
                // a zero-filled lookup miss are indistinguishable in that reply.
                let bridge = [1, 0x200]
                    .into_iter()
                    .find(|&id| {
                        mib.entities
                            .iter()
                            .any(|e| e.class_id == 45 && e.entity_id == id)
                    })
                    .unwrap_or(1);
                ensure_profiles(session, 1, bridge, ZeroReply::Reject)?;
                Ok(bridge)
            },
            verify: |session, bridge| verify_profiles(session, 1, bridge),
        },
    )
}

pub(super) enum ZeroReply {
    #[cfg(any(feature = "device-fiberhome", feature = "device-bcm68252"))]
    Reject,
    #[cfg(feature = "device-scty")]
    ProbeWithCreate,
}

struct Profile {
    class: u16,
    mask: u16,
    expected: &'static [u8],
}
const GAL: Profile = Profile {
    class: 272,
    mask: 0x8000,
    expected: &[0, 48],
};
const BRIDGE: Profile = Profile {
    class: 45,
    mask: 0xe000,
    expected: &[0, 1, 0],
};

#[derive(PartialEq, Eq)]
enum Readback {
    Exact,
    Missing,
    Zero,
    Conflict,
}
impl Profile {
    fn read(&self, session: &mut OmciSession, id: u16) -> io::Result<Readback> {
        match session.get(self.class, id, self.mask) {
            Ok(frame) => {
                let data = &frame.payload[3..3 + self.expected.len()];
                Ok(if data == self.expected {
                    Readback::Exact
                } else if data.iter().all(|b| *b == 0) {
                    Readback::Zero
                } else {
                    Readback::Conflict
                })
            }
            Err(e) if is_unknown_instance(&e) => Ok(Readback::Missing),
            Err(e) => Err(e),
        }
    }
    fn conflict(&self, id: u16) -> io::Error {
        invalid(format!(
            "BCM68252 profile readback mismatch class={} instance={id:04x}",
            self.class
        ))
    }
    fn verify(&self, session: &mut OmciSession, id: u16) -> io::Result<()> {
        if self.read(session, id)? == Readback::Exact {
            Ok(())
        } else {
            Err(self.conflict(id))
        }
    }
    fn ensure(
        &self,
        session: &mut OmciSession,
        id: u16,
        values: &[(u8, V)],
        zero: &ZeroReply,
    ) -> io::Result<()> {
        match (self.read(session, id)?, zero) {
            (Readback::Exact, _) => return Ok(()),
            (Readback::Missing, _) => {}
            #[cfg(feature = "device-scty")]
            (Readback::Zero, ZeroReply::ProbeWithCreate) => {}
            _ => return Err(self.conflict(id)),
        }
        create_and_check(session, self.class, id, values, |s| self.verify(s, id))
    }
}

pub(super) fn ensure_profiles(
    session: &mut OmciSession,
    gal: u16,
    bridge: u16,
    zero: ZeroReply,
) -> io::Result<()> {
    GAL.ensure(session, gal, &me::gal(), &zero)?;
    BRIDGE.ensure(session, bridge, &me::bridge_profile(), &zero)
}
pub(super) fn verify_profiles(session: &mut OmciSession, gal: u16, bridge: u16) -> io::Result<()> {
    GAL.verify(session, gal)?;
    BRIDGE.verify(session, bridge)
}

/// CREATE never replaces. A lost reply or collision requires exact readback.
pub(crate) fn create_and_check(
    session: &mut OmciSession,
    class: u16,
    instance: u16,
    values: &[(u8, V)],
    check: impl FnOnce(&mut OmciSession) -> io::Result<()>,
) -> io::Result<()> {
    match session.create_attributes_once(class, instance, values) {
        Ok(()) => check(session),
        Err(e) if is_instance_exists(&e) || e.kind() == io::ErrorKind::TimedOut => check(session),
        Err(e) => Err(e),
    }
}
