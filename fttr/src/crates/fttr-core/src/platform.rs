// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

use std::{error::Error, fmt, fs, str};

pub mod adapter;
use adapter::{IdentificationStatus, PlatformDescriptor, PlatformId, PlatformImplementation};

const DEVICE_TREE_COMPATIBLE: &str = "/proc/device-tree/compatible";
const BOARD_NAME: &str = "/tmp/sysinfo/board_name";

pub const fn descriptors() -> [PlatformDescriptor; 3] {
    [
        PlatformId::H3cHm2004Du.descriptor(),
        PlatformId::FiberhomeAn4475G2.descriptor(),
        PlatformId::TianyiTyfza1.descriptor(),
    ]
}

pub fn is_compiled(id: PlatformId) -> bool {
    match id {
        PlatformId::H3cHm2004Du => cfg!(feature = "platform-h3c-hm2004-du"),
        PlatformId::FiberhomeAn4475G2 => cfg!(feature = "platform-fiberhome-an4475-g2"),
        PlatformId::TianyiTyfza1 => cfg!(feature = "platform-tianyi-tyfza1"),
    }
}

/// Shared platform capability declaration. Tianyi's calibration profile depends
/// on the detected OLT BOSA chip (`GN25L99` on ASIC or newer FPGA boards) or
/// ASIC hardware generation when called by the runtime.
pub fn operations(id: PlatformId, npu: bool, tianyi_gn25l99: bool) -> fttr_api::PlatformOperations {
    use fttr_api::PlatformCalibrationProfile as Profile;
    match id {
        PlatformId::H3cHm2004Du => fttr_api::PlatformOperations {
            optical_control: true,
            transceiver_telemetry: true,
            fpga_diagnostics: true,
            bosa_diagnostics: true,
            calibration_profile: Some(Profile::Ux3326),
            gspon_symmetric_discovery: None,
            npu_offload: npu,
            omci_mib: true,
            downstream_fec: true,
            onu_pinning: true,
            onu_reboot: true,
        },
        PlatformId::FiberhomeAn4475G2 => fttr_api::PlatformOperations {
            optical_control: true,
            transceiver_telemetry: true,
            fpga_diagnostics: false,
            bosa_diagnostics: true,
            calibration_profile: Some(Profile::Ux3326sFactory),
            gspon_symmetric_discovery: Some(true),
            npu_offload: npu,
            omci_mib: true,
            downstream_fec: true,
            onu_pinning: true,
            onu_reboot: true,
        },
        PlatformId::TianyiTyfza1 => fttr_api::PlatformOperations {
            optical_control: true,
            transceiver_telemetry: true,
            fpga_diagnostics: true,
            bosa_diagnostics: true,
            calibration_profile: Some(if tianyi_gn25l99 {
                Profile::Gn25l99Factory
            } else {
                Profile::Ux3326sFactory
            }),
            npu_offload: false,
            gspon_symmetric_discovery: None,
            omci_mib: true,
            downstream_fec: false,
            onu_pinning: false,
            onu_reboot: true,
        },
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SelectionError {
    UnknownPlatform,
    Ambiguous(Vec<PlatformId>),
    PlatformNotCompiled(PlatformId),
    IdentificationPending(PlatformId),
    BackendNotImplemented(PlatformId),
    InvalidResources(PlatformId, String),
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPlatform => {
                write!(f, "device identity does not match a supported platform")
            }
            Self::Ambiguous(ids) => {
                write!(f, "device identity matches multiple platforms: {ids:?}")
            }
            Self::PlatformNotCompiled(id) => {
                write!(
                    f,
                    "platform {} was identified but not compiled into this image",
                    id.as_str()
                )
            }
            Self::IdentificationPending(id) => {
                write!(
                    f,
                    "runtime identifiers for platform {} are not verified",
                    id.as_str()
                )
            }
            Self::BackendNotImplemented(id) => {
                write!(
                    f,
                    "platform {} is recognized but has no hardware backend",
                    id.as_str()
                )
            }
            Self::InvalidResources(id, reason) => {
                write!(
                    f,
                    "platform {} has invalid resources: {reason}",
                    id.as_str()
                )
            }
        }
    }
}

impl Error for SelectionError {}

/// Resolve exact OpenWrt board name and device-tree compatible values.
/// Values from the two sources must agree if both identify a known platform.
pub fn identify_from_values(
    board_name: Option<&str>,
    device_tree_compatible: &[u8],
) -> Result<PlatformId, SelectionError> {
    identify_with_descriptors(board_name, device_tree_compatible, &descriptors())
}

fn identify_with_descriptors(
    board_name: Option<&str>,
    device_tree_compatible: &[u8],
    descriptors: &[PlatformDescriptor],
) -> Result<PlatformId, SelectionError> {
    identify_for_purpose(board_name, device_tree_compatible, descriptors, false)
}

/// Same exact identity/compilation checks as runtime selection, but permits a
/// diagnostic-only implementation. This never authorizes starting the daemon.
pub fn identify_diagnostics_from_values(
    board_name: Option<&str>,
    device_tree_compatible: &[u8],
) -> Result<PlatformId, SelectionError> {
    identify_for_purpose(board_name, device_tree_compatible, &descriptors(), true)
}

fn identify_for_purpose(
    board_name: Option<&str>,
    device_tree_compatible: &[u8],
    descriptors: &[PlatformDescriptor],
    diagnostics: bool,
) -> Result<PlatformId, SelectionError> {
    let board_name =
        board_name.map(|value| value.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()));
    let compatible_values: Vec<&str> = device_tree_compatible
        .split(|byte| *byte == 0)
        .filter_map(|value| str::from_utf8(value).ok())
        .collect();

    let matches: Vec<PlatformDescriptor> = descriptors
        .iter()
        .copied()
        .filter(|descriptor| {
            board_name.is_some_and(|name| descriptor.board_names.contains(&name))
                || compatible_values
                    .iter()
                    .any(|value| descriptor.device_tree_compatibles.contains(value))
        })
        .collect();

    let [descriptor] = matches.as_slice() else {
        return if matches.is_empty() {
            Err(SelectionError::UnknownPlatform)
        } else {
            Err(SelectionError::Ambiguous(
                matches.iter().map(|descriptor| descriptor.id).collect(),
            ))
        };
    };

    if !is_compiled(descriptor.id) {
        return Err(SelectionError::PlatformNotCompiled(descriptor.id));
    }
    if descriptor.identification != IdentificationStatus::Verified {
        return Err(SelectionError::IdentificationPending(descriptor.id));
    }
    if descriptor.implementation != PlatformImplementation::Runtime
        && !(diagnostics && descriptor.implementation == PlatformImplementation::DiagnosticsOnly)
    {
        return Err(SelectionError::BackendNotImplemented(descriptor.id));
    }

    Ok(descriptor.id)
}

pub fn detect() -> Result<PlatformId, SelectionError> {
    detect_for_purpose(false)
}

pub fn detect_diagnostics() -> Result<PlatformId, SelectionError> {
    detect_for_purpose(true)
}

fn detect_for_purpose(diagnostics: bool) -> Result<PlatformId, SelectionError> {
    let board = fs::read(BOARD_NAME).ok();
    let compatible = fs::read(DEVICE_TREE_COMPATIBLE).unwrap_or_default();
    let board_name = board
        .as_deref()
        .and_then(|bytes| str::from_utf8(bytes).ok());
    if diagnostics {
        identify_diagnostics_from_values(board_name, &compatible)
    } else {
        identify_from_values(board_name, &compatible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onu_operation_capabilities_match_current_platform_handlers() {
        for (platform, pinning) in [
            (PlatformId::H3cHm2004Du, true),
            (PlatformId::FiberhomeAn4475G2, true),
            (PlatformId::TianyiTyfza1, false),
        ] {
            let supported = operations(platform, false, false);
            assert!(supported.onu_reboot, "{platform:?}");
            assert_eq!(supported.onu_pinning, pinning, "{platform:?}");
        }
    }

    #[test]
    fn symmetric_discovery_capability_is_advertised_only_by_supported_platforms() {
        assert_eq!(
            operations(PlatformId::FiberhomeAn4475G2, false, false).gspon_symmetric_discovery,
            Some(true)
        );
        assert_eq!(
            operations(PlatformId::H3cHm2004Du, false, false).gspon_symmetric_discovery,
            None
        );
        assert_eq!(
            operations(PlatformId::TianyiTyfza1, false, false).gspon_symmetric_discovery,
            None
        );
    }

    #[test]
    fn exact_h3c_board_and_device_tree_identity_select_existing_runtime() {
        let expected = if cfg!(feature = "platform-h3c-hm2004-du") {
            Ok(PlatformId::H3cHm2004Du)
        } else {
            Err(SelectionError::PlatformNotCompiled(PlatformId::H3cHm2004Du))
        };
        assert_eq!(
            identify_from_values(Some("h3c,hm2004-du\n"), b"vendor,chip\0h3c,hm2004-du\0"),
            expected
        );
        assert_eq!(identify_from_values(Some("h3c,hm2004-du"), b""), expected);
        assert_eq!(
            identify_from_values(None, b"vendor,chip\0h3c,hm2004-du\0"),
            expected
        );
    }

    #[test]
    fn unknown_and_substring_identities_fail_closed() {
        assert_eq!(
            identify_from_values(Some("vendor,hm2004-du-rev2"), b"vendor,hm2004-du"),
            Err(SelectionError::UnknownPlatform)
        );
        assert_eq!(
            identify_from_values(None, b"h3c,hm2004-du-extra\0"),
            Err(SelectionError::UnknownPlatform)
        );
    }

    #[test]
    fn conflicting_identity_sources_are_ambiguous() {
        let mut fiberhome = PlatformId::FiberhomeAn4475G2.descriptor();
        // Synthetic identity to isolate ambiguity handling from board metadata.
        fiberhome.device_tree_compatibles = &["fiberhome,test-board"];
        assert_eq!(
            identify_with_descriptors(
                Some("h3c,hm2004-du"),
                b"vendor,chip\0fiberhome,test-board\0",
                &[PlatformId::H3cHm2004Du.descriptor(), fiberhome],
            ),
            Err(SelectionError::Ambiguous(vec![
                PlatformId::H3cHm2004Du,
                PlatformId::FiberhomeAn4475G2,
            ]))
        );
    }

    #[test]
    fn recognized_stub_never_dispatches_to_h3c_runtime() {
        let mut fiberhome = PlatformId::FiberhomeAn4475G2.descriptor();
        // Synthetic stub to test rejection independently of diagnostic support.
        fiberhome.board_names = &["fiberhome,test-board"];
        fiberhome.identification = IdentificationStatus::Verified;
        fiberhome.implementation = PlatformImplementation::CompileableStub;
        let expected = if cfg!(feature = "platform-fiberhome-an4475-g2") {
            Err(SelectionError::BackendNotImplemented(
                PlatformId::FiberhomeAn4475G2,
            ))
        } else {
            Err(SelectionError::PlatformNotCompiled(
                PlatformId::FiberhomeAn4475G2,
            ))
        };
        assert_eq!(
            identify_with_descriptors(Some("fiberhome,test-board"), b"", &[fiberhome]),
            expected
        );
    }

    #[test]
    fn fiberhome_diagnostics_never_authorize_generic_evb() {
        let id = PlatformId::FiberhomeAn4475G2;
        let expected = if cfg!(feature = "platform-fiberhome-an4475-g2") {
            Ok(id)
        } else {
            Err(SelectionError::PlatformNotCompiled(id))
        };
        assert_eq!(
            identify_diagnostics_from_values(None, b"fiberhome,an4475-g2\0"),
            expected
        );
        assert_eq!(
            identify_from_values(Some("fiberhome,an4475-g2"), b""),
            expected
        );
        assert_eq!(
            identify_diagnostics_from_values(None, b"airoha,an7581-evb\0airoha,an7581\0"),
            Err(SelectionError::UnknownPlatform)
        );
    }

    #[test]
    fn compile_feature_sets_allow_arbitrary_platform_subsets() {
        let h3c = identify_from_values(Some("h3c,hm2004-du"), b"");
        if cfg!(feature = "platform-h3c-hm2004-du") {
            assert_eq!(h3c, Ok(PlatformId::H3cHm2004Du));
        } else {
            assert_eq!(
                h3c,
                Err(SelectionError::PlatformNotCompiled(PlatformId::H3cHm2004Du))
            );
        }
    }

    #[test]
    fn exact_tianyi_tyfza1_identity_selects_runtime_and_rejects_generic_soc() {
        let id = PlatformId::TianyiTyfza1;
        let expected = if cfg!(feature = "platform-tianyi-tyfza1") {
            Ok(id)
        } else {
            Err(SelectionError::PlatformNotCompiled(id))
        };
        assert_eq!(
            identify_from_values(
                Some("tianyi,tyfza1-2p5g"),
                b"tianyi,tyfza1-2p5g\0realtek,rtl9617c\0",
            ),
            expected
        );
        assert_eq!(
            identify_from_values(None, b"realtek,rtl9617c\0"),
            Err(SelectionError::UnknownPlatform)
        );
    }
}
