//! ITU-T G.988 OMCI result codes and structured error/diagnostic types.
//!
//! Reference: ITU-T G.988 (11/2022) + Amd.2 (05/2025)
//! <https://www.itu.int/rec/T-REC-G.988-202505-I!Amd2/en>
//! - Annex A.1 / Table A.1.1: Common result, reason codes (`0..=9`)
//! - §A.3.2 (CREATE): `result=3` carries attribute execution mask; `result=7` = instance exists
//! - §A.3.6 (SET): `result=9` carries optional-attribute unsupported mask & attribute failed mask
//! - §A.3.8 (GET): `result=9` carries unsupported mask (bytes 28..30) & failed mask (bytes 30..32)

use std::{fmt, io};

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Standard ITU-T G.988 Annex A.1 (Table A.1.1) OMCI command result/reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OmciResultCode {
    /// `0000`: Command processed successfully.
    Success = 0,
    /// `0001`: Command processing error.
    ProcessingError = 1,
    /// `0010`: Command not supported.
    NotSupported = 2,
    /// `0011`: Parameter error (on CREATE, accompanied by attribute execution mask).
    ParameterError = 3,
    /// `0100`: Unknown managed entity class.
    UnknownEntity = 4,
    /// `0101`: Unknown managed entity instance.
    UnknownInstance = 5,
    /// `0110`: Device busy.
    DeviceBusy = 6,
    /// `0111`: Instance exists (CREATE attempted on an already existing ME instance).
    InstanceExists = 7,
    /// `1001`: Attribute(s) failed or unknown (GET/SET carries unsupported & failed masks).
    AttributeFailedOrUnknown = 9,
}

impl OmciResultCode {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Success),
            1 => Some(Self::ProcessingError),
            2 => Some(Self::NotSupported),
            3 => Some(Self::ParameterError),
            4 => Some(Self::UnknownEntity),
            5 => Some(Self::UnknownInstance),
            6 => Some(Self::DeviceBusy),
            7 => Some(Self::InstanceExists),
            9 => Some(Self::AttributeFailedOrUnknown),
            _ => None,
        }
    }
}

/// Preserved G.988 OMCI non-zero result code and its accompanying error masks.
///
/// Reference: ITU-T G.988 Annex A.1 / §A.3.2 / §A.3.6 / §A.3.8;
/// <https://github.com/opencord/omci-lib-go/blob/v2.2.4/get.go#L134-L138>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmciResultError {
    pub result: u8,
    pub unsupported_mask: u16,
    pub failed_mask: u16,
    pub execution_mask: u16,
}

impl OmciResultError {
    pub const fn code(&self) -> Option<OmciResultCode> {
        OmciResultCode::from_raw(self.result)
    }

    /// Union of unsupported and failed attribute masks reported on G.988 `result=9`.
    pub const fn problem_mask(&self) -> u16 {
        self.unsupported_mask | self.failed_mask
    }
}

impl fmt::Display for OmciResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OMCI result={} unsupported_mask={:04x} failed_mask={:04x} execution_mask={:04x}",
            self.result, self.unsupported_mask, self.failed_mask, self.execution_mask
        )
    }
}
impl std::error::Error for OmciResultError {}

/// Extracts the structured [`OmciResultError`] when `error` wraps an ONU OMCI reply.
pub fn omci_result(error: &io::Error) -> Option<&OmciResultError> {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<OmciResultError>())
}

/// Result 4 (`UnknownEntity`) and 5 (`UnknownInstance`) both report "no such entity
/// instance here" on GET/DELETE probes. Result 9 (`AttributeFailedOrUnknown`) is
/// deliberately excluded: shipping ONUs also return 9 for an existing entity when
/// one or more attributes in the GET mask are unsupported or unreadable.
pub fn is_absent(error: &io::Error) -> bool {
    omci_result(error).is_some_and(|e| matches!(e.result, 4 | 5))
}

/// Raw G.988 result code of an OMCI result error, for caller-side policy.
pub fn result_code(error: &io::Error) -> Option<u8> {
    omci_result(error).map(|e| e.result)
}

/// True when the ONU actively replied with a non-zero G.988 OMCI result code
/// (as opposed to a transport timeout, disconnection, or cancellation).
pub fn is_omci_result(error: &io::Error) -> bool {
    result_code(error).is_some()
}

/// True when the ONU replied with G.988 result `4` (`UnknownEntity`).
pub fn is_unknown_entity(error: &io::Error) -> bool {
    result_code(error) == Some(OmciResultCode::UnknownEntity as u8)
}

/// True when the ONU replied with G.988 result `5` (`UnknownInstance`).
pub fn is_unknown_instance(error: &io::Error) -> bool {
    result_code(error) == Some(OmciResultCode::UnknownInstance as u8)
}

/// True when the ONU replied with G.988 result `6` (`DeviceBusy`).
pub fn is_device_busy(error: &io::Error) -> bool {
    result_code(error) == Some(OmciResultCode::DeviceBusy as u8)
}

/// True when the ONU replied with G.988 result `7` (`InstanceExists`).
pub fn is_instance_exists(error: &io::Error) -> bool {
    result_code(error) == Some(OmciResultCode::InstanceExists as u8)
}

/// True when the ONU replied with G.988 result `9` (`AttributeFailedOrUnknown`).
pub fn is_attribute_failed_or_unknown(error: &io::Error) -> bool {
    result_code(error) == Some(OmciResultCode::AttributeFailedOrUnknown as u8)
}

/// True when the ONU explicitly replied that an entity class, instance, or
/// requested attribute is unsupported/absent (`UnknownEntity=4`, `UnknownInstance=5`,
/// or `AttributeFailedOrUnknown=9` with a non-zero `unsupported_mask`).
///
/// Transient or processing errors such as `DeviceBusy` (6) and
/// `ProcessingError` (1) return `false` so callers never conflate them with absence
/// or an explicit null pointer.
pub fn is_explicitly_unsupported(error: &io::Error) -> bool {
    omci_result(error).is_some_and(|res| {
        matches!(
            res.code(),
            Some(OmciResultCode::UnknownEntity | OmciResultCode::UnknownInstance)
        ) || (res.code() == Some(OmciResultCode::AttributeFailedOrUnknown)
            && res.unsupported_mask != 0)
    })
}

/// Project diagnostic format; offsets refer to the attribute data, not the frame.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    pub offset: usize,
    pub mask: u16,
}
impl Diagnostic {
    pub fn new(code: &str, message: impl Into<String>, offset: usize, mask: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            offset,
            mask,
        }
    }
}
