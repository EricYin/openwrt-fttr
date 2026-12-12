use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct OnuRebootRequest {
    pub onu_id: u8,
    pub serial: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OnuRebootStatus {
    Success,
    NotSent,
    Rejected,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct OnuRebootReply {
    pub status: OnuRebootStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub error: Option<String>,
}
