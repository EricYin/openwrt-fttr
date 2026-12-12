// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

use super::adapter::{PlatformAdapter, PlatformDescriptor, PlatformId};

#[derive(Debug)]
pub struct Hm2004Du;

#[cfg(feature = "platform-h3c-hm2004-du")]
mod backend;

#[cfg(all(feature = "platform-h3c-hm2004-du", feature = "device-hl202"))]
use crate::controller::hl202;
#[cfg(feature = "platform-h3c-hm2004-du")]
use crate::controller::{attribute_probe, fec, inventory, lifetime, pon_mac, service, telemetry};
#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod activation;
#[cfg(feature = "platform-h3c-hm2004-du")]
mod dataplane;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub(crate) mod health;
#[cfg(feature = "platform-h3c-hm2004-du")]
mod mac;
#[cfg(all(feature = "npu", feature = "platform-h3c-hm2004-du"))]
pub mod offload;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub(crate) mod runtime;
#[cfg(feature = "platform-h3c-hm2004-du")]
mod status;

#[cfg(feature = "platform-h3c-hm2004-du")]
pub use fttr_core::h3c_resources::{ONU_COUNT, RESOURCES};

#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod calibration;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod diagnostic_cli;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod diagnostics;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod firmware;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub mod fmcs;
#[cfg(feature = "platform-h3c-hm2004-du")]
pub(crate) mod omci;

impl PlatformAdapter for Hm2004Du {
    const DESCRIPTOR: PlatformDescriptor = PlatformId::H3cHm2004Du.descriptor();
}
