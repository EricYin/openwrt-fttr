//! Serialized OMCI liveness, diagnostic work, and per-ONU VPORT carrier gating
//! on Tianyi TYFZA1 (`fttr1..fttr16` 802.1Q ports over `fttr0`).
//!
//! Delegates to the shared multi-platform monitor in [`crate::platform::health_common`].

use super::vport;
use crate::{
    controller::{health::OmciEvidence, inventory},
    platform::{
        context::PlatformContext,
        health_common::{watch_omci_liveness, WatchConfig},
        openwrt::wake::Wake,
    },
};
use std::{
    io,
    sync::{atomic::AtomicBool, mpsc::Receiver, Arc},
};

pub(super) fn watch(
    platform: PlatformContext,
    id: u8,
    cancellation: Arc<AtomicBool>,
    requests: &Receiver<inventory::WorkerRequest>,
    wake: Arc<Wake>,
    evidence: &std::sync::Mutex<OmciEvidence>,
) -> io::Result<()> {
    watch_omci_liveness(
        platform,
        id,
        cancellation,
        requests,
        wake,
        evidence,
        WatchConfig {
            thread_name: "tyfza1-port-watch",
            label: "TYFZA1",
            supports_omci_mailbox: false,
            set_port_up: move |up| vport::set_port_up(id, up),
        },
    )
}
