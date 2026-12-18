use std::{
    io,
    sync::{atomic::AtomicBool, Arc},
};

pub fn configure(
    platform: crate::platform::context::PlatformContext,
    id: u8,
    cancellation: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    super::super::service::configure_profile(
        platform,
        id,
        cancellation,
        super::super::Profile::K155,
    )
}
