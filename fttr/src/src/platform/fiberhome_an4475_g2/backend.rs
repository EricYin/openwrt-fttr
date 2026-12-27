//! FiberHome AN4475-G2 implementation of the shared platform operation boundary.
use super::{diagnostics::FslDiagnostics, health, runtime, An4475G2};
use crate::{
    platform::{
        adapter::{PlatformAdapter, PlatformDescriptor},
        backend::{PlatformBackend, PlatformDiagnostics},
        business_tx::{BusinessTransaction, OmccSessionGuard},
        context::{ChannelGuard, PlatformContext},
        resources::Resources,
        runtime::SelectionError,
    },
    pon_engine::{omci::session::OmciTransport, ploam::PloamFrame},
};
use std::io;

impl PlatformBackend for An4475G2 {
    fn descriptor(&self) -> PlatformDescriptor {
        Self::DESCRIPTOR
    }

    fn resources(&self) -> &'static Resources {
        super::active_resources()
    }

    fn all_allocations(&self) -> &'static [crate::platform::resources::OnuResources] {
        &super::RESOURCES.allocations
    }

    fn operations(&self) -> fttr_api::PlatformOperations {
        fttr_core::platform::operations(
            fttr_core::platform::adapter::PlatformId::FiberhomeAn4475G2,
            cfg!(feature = "npu"),
            false,
        )
    }

    fn registration_epoch(&self, id: u8) -> io::Result<Option<u64>> {
        runtime::open_epoch(id, None).map(Some)
    }

    fn transport(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmciTransport>> {
        Ok(Box::new(runtime::FslOmciTransport::new(id, epoch)?))
    }

    fn omcc_session(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmccSessionGuard>> {
        runtime::open_omcc_session(id, epoch)
    }

    fn begin_business(
        &self,
        id: u8,
        epoch: Option<u64>,
    ) -> io::Result<Box<dyn BusinessTransaction>> {
        Ok(Box::new(runtime::FslBusinessTransaction::open(id, epoch)?))
    }

    fn channel(&self, _id: u8, _channel: u16) -> io::Result<Box<dyn ChannelGuard>> {
        Ok(Box::new(runtime::FslChannelGuard))
    }

    fn exchange_channel(&self, _id: u8, channel: u16) -> io::Result<u16> {
        Ok(channel)
    }

    fn send_ploam(&self, frame: &PloamFrame, epoch: Option<u64>) -> io::Result<()> {
        runtime::send_ploam(frame, epoch)
    }

    fn revoke_business(&self, id: u8, epoch: Option<u64>) -> io::Result<()> {
        runtime::revoke_business_for_epoch(id, epoch)
    }

    fn watch(
        &self,
        platform: PlatformContext,
        id: u8,
        cancellation: std::sync::Arc<std::sync::atomic::AtomicBool>,
        _vendor: [u8; 4],
        requests: &std::sync::mpsc::Receiver<crate::controller::inventory::WorkerRequest>,
        wake: std::sync::Arc<crate::platform::openwrt::wake::Wake>,
        _evidence: &std::sync::Mutex<crate::controller::health::OmciEvidence>,
    ) -> io::Result<()> {
        health::watch(platform, id, cancellation, requests, wake)
    }

    fn run(&self, platform: PlatformContext) -> Result<(), SelectionError> {
        super::configure_resources();
        runtime::run(platform);
        Ok(())
    }

    fn diagnostics(&self) -> Option<&dyn PlatformDiagnostics> {
        Some(&FslDiagnostics)
    }
}
