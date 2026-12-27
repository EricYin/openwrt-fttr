//! H3C implementation of the shared platform operation boundary.
use super::{active_resources, firmware, fmcs, health, omci, runtime, Hm2004Du};
use crate::{
    controller::inventory::WorkerRequest,
    platform::{
        adapter::{PlatformAdapter, PlatformDescriptor},
        backend::{PlatformBackend, PlatformDiagnostics},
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
    path::Path,
    sync::{atomic::AtomicBool, mpsc::Receiver, Arc},
};

impl PlatformBackend for Hm2004Du {
    fn descriptor(&self) -> PlatformDescriptor {
        Self::DESCRIPTOR
    }
    fn resources(&self) -> &'static Resources {
        active_resources()
    }
    fn operations(&self) -> fttr_api::PlatformOperations {
        fttr_core::platform::operations(
            fttr_core::platform::adapter::PlatformId::H3cHm2004Du,
            cfg!(feature = "npu"),
            false,
        )
    }
    fn registration_epoch(&self, id: u8) -> io::Result<Option<u64>> {
        Ok(runtime::slot_epochs().current(id))
    }
    fn transport(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmciTransport>> {
        runtime::slot_epochs().check_optional(id, epoch)?;
        Ok(Box::new(omci::fmcs::FmcsTransport::open(id)?))
    }
    fn omcc_session(&self, id: u8, epoch: Option<u64>) -> io::Result<Box<dyn OmccSessionGuard>> {
        omci::leases::open_omcc_session(id, epoch)
    }
    fn begin_business(
        &self,
        id: u8,
        epoch: Option<u64>,
    ) -> io::Result<Box<dyn BusinessTransaction>> {
        Ok(Box::new(omci::leases::Hm2004BusinessTransaction::open(
            id, epoch,
        )?))
    }
    fn channel(&self, id: u8, channel: u16) -> io::Result<Box<dyn ChannelGuard>> {
        Ok(Box::new(omci::leases::ChannelLease::open(id, channel)?))
    }
    fn exchange_channel(&self, id: u8, channel: u16) -> io::Result<u16> {
        fmcs::exchange_omci_channel(id, channel)
    }
    fn send_ploam(&self, frame: &PloamFrame, epoch: Option<u64>) -> io::Result<()> {
        runtime::slot_epochs().check_optional(frame.onu_id, epoch)?;
        fmcs::send_ploam_msg(&frame.to_bytes())
    }
    fn run(&self, platform: PlatformContext) -> Result<(), SelectionError> {
        runtime::run(platform);
        Ok(())
    }
    fn diagnostics(&self) -> Option<&dyn PlatformDiagnostics> {
        Some(self)
    }
    fn health_diagnostic(&self, platform: PlatformContext) -> io::Result<()> {
        health::diagnostic(platform)
    }
    fn revoke_business(&self, id: u8, epoch: Option<u64>) -> io::Result<()> {
        if epoch.is_some() && runtime::slot_epochs().check_optional(id, epoch).is_err() {
            return Ok(());
        }
        super::vport::set_port_up(id, false)
    }
    fn watch(
        &self,
        platform: PlatformContext,
        id: u8,
        cancellation: Arc<AtomicBool>,
        vendor: [u8; 4],
        requests: &Receiver<WorkerRequest>,
        wake: Arc<Wake>,
        evidence: &std::sync::Mutex<crate::controller::health::OmciEvidence>,
    ) -> io::Result<()> {
        health::watch(platform, id, cancellation, vendor, requests, wake, evidence)
    }
}

impl PlatformDiagnostics for Hm2004Du {
    fn read_fpga_reg(&self, address: u32) -> io::Result<u32> {
        fmcs::read_fpga_reg(address)
    }
    fn write_fpga_reg(&self, address: u32, value: u32) -> io::Result<()> {
        fmcs::write_fpga_reg(address, value)
    }
    fn read_bosa_reg(&self, address: u32) -> io::Result<u32> {
        fmcs::read_bosa_reg(address)
    }
    fn write_bosa_reg(&self, address: u32, value: u32) -> io::Result<()> {
        fmcs::write_bosa_reg(address, value)
    }
    fn load_bitstream(&self, path: &Path) -> io::Result<()> {
        firmware::load_bitstream(path)
    }
    fn firmware_status(&self) -> String {
        firmware::get_fpga_status().to_string()
    }
    fn set_optical_tx_enable(&self, enabled: bool) -> io::Result<()> {
        fmcs::set_optical_tx_enable(enabled)
    }
    fn get_optical_tx_enable(&self) -> io::Result<bool> {
        fmcs::get_optical_tx_enable()
    }
}
