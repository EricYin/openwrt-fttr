//! Compatibility re-export of the independent `crate::smartlink` subsystem.
#[cfg(any(
    feature = "smartlink",
    feature = "smartlink-diagnostics",
    all(feature = "diagnostics", feature = "device-hwtc")
))]
pub use crate::smartlink::*;
