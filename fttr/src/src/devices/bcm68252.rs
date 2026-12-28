//! BCM68252 family primitives. Discovery never assumes a TY endpoint or T-CONT.
use crate::controller::business as me;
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
                me::ensure_bridge_profiles(session, 1, bridge, me::ProfileProtection::Exact)?;
                Ok(bridge)
            },
            verify: |session, bridge| me::verify_bridge_profiles(session, 1, bridge),
        },
    )
}
