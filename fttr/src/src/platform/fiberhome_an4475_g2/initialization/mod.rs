//! FiberHome initialization primitives and daemon-owned GPON defaults.
pub use fttr_core::fiberhome::initialization::*;
pub mod defaults;
pub mod serdes_profiles;

#[cfg(test)]
mod tests;
