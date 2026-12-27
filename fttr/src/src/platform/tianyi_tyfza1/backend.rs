//! Tianyi TYFZA1 implementation of the shared `PlatformBackend` boundary.
use super::{diagnostics::Tyfza1Diagnostics, health, omci, runtime, Tyfza1};
use crate::{
    controller::inventory::WorkerRequest,
    platform::{
        adapter::{PlatformAdapter, PlatformDescriptor},
        backend::{PlatformBackend, PlatformDiagnostics, PlatformHardwareIdentity},
        business_tx::{BusinessTransaction, OmccSessionGuard},
        context::{ChannelGuard, PlatformContext},
        openwrt::wake::Wake,
        resources::Resources,
        runtime::SelectionError,
    },
    pon_engine::{omci::session::OmciTransport, ploam::PloamFrame},
};
use std::{
    io,
    sync::{atomic::AtomicBool, mpsc::Receiver, Arc},
};

impl PlatformBackend for Tyfza1 {
    fn descriptor(&self) -> PlatformDescriptor {
        Self::DESCRIPTOR
    }

    fn resources(&self) -> &'static Resources {
        super::active_resources()
    }

    fn operations(&self) -> fttr_api::PlatformOperations {
        fttr_core::platform::operations(
            fttr_core::platform::adapter::PlatformId::TianyiTyfza1,
            cfg!(feature = "npu"),
            super::optical::detected_calibration_profile()
                == fttr_api::PlatformCalibrationProfile::Gn25l99Factory,
        )
    }

    fn hardware_identity(&self) -> PlatformHardwareIdentity {
        let board_name = std::fs::read_to_string("/tmp/sysinfo/board_name")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let generation = super::fpga::detected_generation();
        PlatformHardwareIdentity {
            board_name,
            olt_hardware_type: generation.map(|g| g.hardware_type().to_owned()),
            olt_hardware_label: generation.map(|g| g.hardware_label().to_owned()),
            is_asic: generation.map(|g| g.is_asic()),
        }
    }

    fn registration_epoch(&self, id: u8) -> io::Result<Option<u64>> {
        runtime::open_epoch(id, None).map(Some)
    }

    fn transport(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmciTransport>> {
        Ok(Box::new(omci::CaneOmciTransport::new(id, epoch)?))
    }

    fn omcc_session(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmccSessionGuard>> {
        runtime::open_omcc_session(id, epoch)
    }

    fn begin_business(
        &self,
        id: u8,
        epoch: Option<u64>,
    ) -> io::Result<Box<dyn BusinessTransaction>> {
        Ok(Box::new(runtime::CaneBusinessTransaction::open(id, epoch)?))
    }

    fn channel(&self, _id: u8, _channel: u16) -> io::Result<Box<dyn ChannelGuard>> {
        Ok(Box::new(runtime::CaneChannelGuard))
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
        cancellation: Arc<AtomicBool>,
        _vendor: [u8; 4],
        requests: &Receiver<WorkerRequest>,
        wake: Arc<Wake>,
        _evidence: &std::sync::Mutex<crate::controller::health::OmciEvidence>,
    ) -> io::Result<()> {
        health::watch(platform, id, cancellation, requests, wake)
    }

    fn run(&self, platform: PlatformContext) -> Result<(), SelectionError> {
        runtime::run(platform);
        Ok(())
    }

    fn diagnostics(&self) -> Option<&dyn PlatformDiagnostics> {
        Some(&Tyfza1Diagnostics)
    }
}
