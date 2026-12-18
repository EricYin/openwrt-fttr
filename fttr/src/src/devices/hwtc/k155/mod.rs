//! K155-11 initialization profile.
mod fmci;
#[cfg(all(feature = "device-hwtc", feature = "smartlink"))]
pub(crate) mod inspect;
pub(super) mod ploam;
mod ploam_diagnostics;
#[cfg(all(feature = "device-hwtc", feature = "smartlink"))]
pub mod provisioning;
#[cfg(any(test, feature = "diagnostics"))]
mod recy;
pub mod service;
#[cfg(any(
    feature = "smartlink",
    feature = "smartlink-diagnostics",
    all(feature = "diagnostics", feature = "device-hwtc")
))]
pub mod smartlink;
pub use super::cwmp::K155_CONTRACT;
