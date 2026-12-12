//! Local FiberHome hardware diagnostics, independent of the runtime backend.
use super::{
    initialization::{self, InitConfig, RAM_INIT_STATUS, SERDES_STATUS},
    initialization_defaults::{
        apply_gpon_defaults, configure_nni_vport, DEFAULT_NNI_ETH_TPID, DEFAULT_NNI_GEMPORT_OFFSET,
        NNI_ETH_TPID_CFG, NNI_GEMPORT_OFFSET_CFG, VLAN_TYPE_CFG,
    },
    optical_diagnostics,
    protocol::{self, Fsl},
    transport::Device,
};
use crate::diagnostics::{
    BosaCalibrationEvidence, OltInitEvidence, PlatformDiagnostics, PonMacReadback, RegisterSession,
    RegisterSpace,
};
use std::{io, path::Path};

pub struct FslDiagnostics;

impl PlatformDiagnostics for FslDiagnostics {
    fn validate_register_access(
        &self,
        space: RegisterSpace,
        address: u32,
        row: u32,
        words: usize,
    ) -> io::Result<()> {
        protocol::validate(space, address, row, words)
    }
    fn open_registers(&self, endpoint: &Path) -> io::Result<Box<dyn RegisterSession>> {
        Ok(Box::new(FslRegisterSession(Fsl::new(Device::open(
            endpoint,
        )?))))
    }
    fn read_bosa_reg(&self, address: u32) -> io::Result<u32> {
        optical_diagnostics::read_bosa_reg(address)
    }
    fn write_bosa_reg(&self, address: u32, value: u32) -> io::Result<()> {
        optical_diagnostics::write_bosa_reg(address, value)
    }
    fn calibrate_bosa(&self, source: &Path, offset: u64) -> io::Result<BosaCalibrationEvidence> {
        optical_diagnostics::calibrate_bosa(source, offset)
    }
    fn set_optical_tx_enable(&self, enabled: bool) -> io::Result<()> {
        optical_diagnostics::set_optical_tx_enable(enabled)
    }
    fn get_optical_tx_enable(&self) -> io::Result<bool> {
        optical_diagnostics::get_optical_tx_enable()
    }
}

struct FslRegisterSession(Fsl<Device>);
impl RegisterSession for FslRegisterSession {
    fn read(
        &mut self,
        space: RegisterSpace,
        address: u32,
        row: u32,
        words: usize,
    ) -> io::Result<Vec<u32>> {
        self.0.read(space, address, row, words)
    }
    fn write(
        &mut self,
        space: RegisterSpace,
        address: u32,
        row: u32,
        words: &[u32],
    ) -> io::Result<()> {
        self.0.write(space, address, row, words)
    }
    fn pon_mac_readback(&mut self) -> io::Result<PonMacReadback> {
        self.0.pon_mac_readback()
    }
    fn set_optical_tx_enable(&mut self, enabled: bool) -> io::Result<()> {
        self.0.set_tx_enabled(enabled)
    }
    fn set_downstream_fec_enable(&mut self, enabled: bool) -> io::Result<()> {
        self.0.set_fec_enabled(enabled)
    }
    fn initialize_olt(&mut self) -> io::Result<OltInitEvidence> {
        let init = InitConfig::default();
        initialization::release_reset(&mut self.0, &init, &mut |delay| {
            std::thread::sleep(delay);
            Ok(())
        })?;
        let onu_id_offset = apply_gpon_defaults(&mut self.0, init.max_onu_id)?;
        configure_nni_vport(
            &mut self.0,
            DEFAULT_NNI_GEMPORT_OFFSET,
            DEFAULT_NNI_ETH_TPID,
        )?;
        Ok(OltInitEvidence {
            onu_id_offset,
            serdes_status: self.0.read_register(SERDES_STATUS)?,
            ram_init_status: self.0.read_register(RAM_INIT_STATUS)?,
            nni_eth_tpid: self.0.read_register(NNI_ETH_TPID_CFG)? & 0xffff,
            nni_gem_port_offset: self.0.read_register(NNI_GEMPORT_OFFSET_CFG)? & 0x0fff,
            vlan_type_cfg: self.0.read_register(VLAN_TYPE_CFG)? & 0xffff,
        })
    }
}
