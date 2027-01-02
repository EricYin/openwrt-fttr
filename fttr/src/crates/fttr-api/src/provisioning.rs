//! Provisioning snapshots. Optional fields distinguish observations not yet made.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! wire_enum {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
        pub enum $name { $(#[serde(rename = $wire)] $variant),+ }
        impl $name {
            pub const fn as_str(self) -> &'static str { match self { $(Self::$variant => $wire),+ } }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) }
        }
    };
}

wire_enum!(OperationPhase {
    Disabled => "disabled",
    Waiting => "waiting", WanReconciling => "wan_reconciling",
    WanVerifying => "wan_verifying", WifiReconciling => "wifi_reconciling",
    Discovering => "discovering", Reading => "reading", Disabling => "disabling",
    DisablingRead => "disabling_read", Writing => "writing", Verifying => "verifying",
    Settling => "settling", Completed => "completed", NotStarted => "not_started",
    ResetPending => "reset_pending", Interrupted => "interrupted", Recovering => "recovering",
    WaitingManagement => "waiting_management", WaitingTask => "waiting_task",
});
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[derive(Debug, Clone, Copy, Default)]
pub enum WifiSync {
    Disabled,
    #[default]
    NotConfigured,
    StaleRevision,
    StaleManagement,
    Verified,
    AttentionRequired,
    AcceptedUnverified,
    Pending,
    Recovering,
    WaitingManagement,
}
wire_enum!(SyncItemKind {
    DeviceService => "device_service", Ssid => "ssid",
    PortBinding => "port_binding", WanActivation => "wan_activation",
});

wire_enum!(SyncItemState {
    NotStarted => "not_started",
    Pending => "pending",
    Verified => "verified",
    Drift => "drift",
    ReconcileRequired => "reconcile_required",
    AcceptedPendingApply => "accepted_pending_apply",
    AcceptedUnverified => "accepted_unverified",
    Created => "created",
    Deleted => "deleted",
    Disabled => "disabled",
    Blocked => "blocked",
    Failed => "failed",
    Unknown => "unknown",
});

impl SyncItemState {
    pub const fn is_failure(self) -> bool {
        matches!(self, Self::Blocked | Self::Failed | Self::Unknown)
    }

    pub const fn needs_attention(self) -> bool {
        matches!(
            self,
            Self::Drift | Self::ReconcileRequired | Self::Blocked | Self::Failed | Self::Unknown
        )
    }

    pub const fn blocks_cli_exit(self) -> bool {
        matches!(
            self,
            Self::Failed
                | Self::Blocked
                | Self::Unknown
                | Self::AcceptedPendingApply
                | Self::AcceptedUnverified
        )
    }
}

wire_enum!(RecoveryState {
    None => "none",
    CheckingExecution => "checking_execution",
    WaitingTransport => "waiting_transport",
    RetryScheduled => "retry_scheduled",
    ManualRequired => "manual_required",
});

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct SyncChange {
    pub name: String,
    pub desired: String,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct SyncItem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub name: Option<String>,
    pub kind: SyncItemKind,
    pub service_type: String,
    pub state: SyncItemState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub current_revision: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub management_fresh: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub operation_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub task_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub updated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub changes: Option<Vec<SyncChange>>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct Lifecycle {
    pub state: SyncItemState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub task_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub instance: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub cwmp_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementState {
    Disabled,
    Online,
    WaitingInform,
    OfflineOrStale,
    WaitingTransport,
}
wire_enum!(AcsWakeState {
    MissingCredentials => "missing_credentials",
    AddressUnresolved => "address_unresolved",
    InvalidUrl => "invalid_url",
    AuthenticationRejected => "authentication_rejected",
    DigestChallengeUnavailable => "digest_challenge_unavailable",
    HttpRejected => "http_rejected",
    Unauthenticated => "unauthenticated",
    TransportError => "transport_error",
    ResponseTooLarge => "response_too_large",
    Requesting => "requesting",
    WaitingCallback => "waiting_callback",
    CallbackNotObserved => "callback_not_observed",
    CallbackObserved => "callback_observed",
});

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct AcsWakeStatus {
    pub state: AcsWakeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub http_status: Option<u16>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct ManagementStatus {
    pub cwmp_id: String,
    pub state: ManagementState,
    pub optical_online: bool,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub last_inform: Option<u64>,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub age_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub acs_wake: Option<AcsWakeStatus>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct MqttStatus {
    pub state: ManagementState,
    pub optical_online: bool,
}
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ManagementDesired {
    pub vlan: u32,
    pub vlans: Vec<u32>,
    pub priority: u32,
    pub acs_url: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct AcsListener {
    pub enabled: bool,
    pub listen: Option<String>,
    pub path: Option<String>,
    pub error: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootstrapPhase {
    #[default]
    WaitingTransport,
    WaitingIdentity,
    Reading,
    Configuring,
    Verifying,
    WaitingInform,
    Ready,
    RetryWait,
    ManualRequired,
    NotConfigured,
    WaitingAcs,
    AwaitingApply,
    DiscoveringManagementWan,
    ConfiguringManagementWan,
    VerifyingManagementWan,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct BootstrapSnapshot {
    pub state: BootstrapPhase,
    pub optical_sn: String,
    pub cwmp_id: String,
    pub mqtt_target: Option<String>,
    pub binding_source: String,
    pub method: String,
    pub desired_version: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub generation: u64,
    pub reason: String,
    pub attempts: u32,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub next_retry_at: u64,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub updated_at: u64,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub settings_verified_at: Option<u64>,
    pub selected_vlan: Option<u32>,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub last_inform: Option<u64>,
    pub expected_acs_url: String,
    pub last_error: Option<String>,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub transport_epoch: u64,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub completed_authorization: u64,
    pub connection_request_enabled: Option<bool>,
    pub inflight: bool,
    pub persistence_error: Option<String>,
    pub link_identity_error: Option<String>,
    pub listener: AcsListener,
    #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
    pub mqtt_last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub desired: Option<ManagementDesired>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub endpoint_notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub manual_steps: Option<Vec<String>>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BootstrapUnavailablePhase {
    NotRequired,
    Pending,
    Unavailable,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum AcsBootstrap {
    Snapshot(BootstrapSnapshot),
    Unavailable {
        state: BootstrapUnavailablePhase,
        reason: String,
    },
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct BackendStatus {
    pub configured: String,
    pub effective: String,
    pub available: Vec<String>,
    pub reason: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CwmpCapabilitySupport {
    Supported,
    Unverified,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CwmpContractState {
    Pending,
    Names,
    Values,
    Retrying,
    Resolved,
    Blocked,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct CwmpCapabilities {
    pub wan: CwmpCapabilitySupport,
    pub wlan: CwmpCapabilitySupport,
    pub binding: CwmpCapabilitySupport,
    /// Encryption modes the resolved contract has verified, in offer order.
    #[serde(default)]
    pub wlan_modes: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct CwmpContract {
    pub state: CwmpContractState,
    pub requested: String,
    pub contract: Option<String>,
    pub reason: String,
    pub cache_hit: bool,
    pub schema: String,
    pub capabilities: Option<CwmpCapabilities>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct WanOwned {
    pub parent: u32,
    pub connection: u32,
    pub state: String,
    pub service_list: String,
    pub kind: String,
    pub baseline: Option<Vec<u32>>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct WifiOwned {
    pub owned: Vec<u32>,
    pub pending: Option<String>,
    pub pending_instance: Option<u32>,
}
wire_enum!(WanStage {
    Waiting => "waiting", Inventory => "inventory", Classifying => "classifying",
    AddingParent => "adding_parent", ChildNames => "child_names", AddingChild => "adding_child",
    VerifyChild => "verify_child",
    DeleteGuard => "delete_guard", Deleting => "deleting", VerifyDelete => "verify_delete",
    EmptyParent => "empty_parent", DeletingParent => "deleting_parent",
    VerifyParentDelete => "verify_parent_delete", Next => "next", Done => "done",
});
wire_enum!(WifiStage {
    Waiting => "waiting", Inventory => "inventory", Adding => "adding", VerifyAdd => "verify_add",
    Deleting => "deleting", VerifyDelete => "verify_delete", ReadingDisable => "reading_disable",
    Disabling => "disabling", VerifyingDisable => "verifying_disable", Next => "next", Done => "done",
});
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[derive(Debug, Clone)]
pub enum WifiCleanup {
    Disable,
    Preserve,
    Delete,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct OpenwrtChecklistItem {
    pub package: u8,
    pub kind: String,
    pub selector: Option<String>,
    pub disposition: String,
    pub management_dependency: bool,
    pub referenced_by: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct OpenwrtObjectDecision {
    pub package: u8,
    pub kind: String,
    pub name: Option<String>,
    pub decision: String,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct OpenwrtPreflight {
    pub objects: Vec<OpenwrtObjectDecision>,
    pub checklist: Vec<OpenwrtChecklistItem>,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub encoded_bytes: usize,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub checks: usize,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub peak_objects: usize,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct OpenwrtBearerRecord {
    pub service_id: String,
    pub vid: u16,
    pub scope: String,
    pub bridge: String,
    pub vport: String,
    pub gem_id: u16,
    pub ownership: String,
    pub bridge_self_created: bool,
    pub verified: bool,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct OpenwrtBearerReply {
    pub status: String,
    pub verified: bool,
    pub pending_cleanup: bool,
    pub bearers: Vec<OpenwrtBearerRecord>,
    pub released: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct ProvisioningStatus {
    pub state: OperationPhase,
    pub items: Vec<SyncItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub omci_adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub bootstrap_adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub provisioning_adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub backend: Option<BackendStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub operation_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub optical_sn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub cwmp_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub mode: Option<crate::OperationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub completed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub current_revision: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub management_fresh: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub attempts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub next_retry_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub reconcile_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub cwmp_contract: Option<CwmpContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wan_objects: Option<BTreeMap<String, WanOwned>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wan_lifecycle: Option<BTreeMap<String, Lifecycle>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wan_stage: Option<WanStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wifi_objects: Option<WifiOwned>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wifi_lifecycle: Option<BTreeMap<String, Lifecycle>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wifi_stage: Option<WifiStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub wifi_cleanup: Option<WifiCleanup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub native_ownership: Option<BTreeMap<String, NativeWanOwned>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub write_performed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub readback_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub recovery_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub error_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub manual_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number", optional))]
    pub last_verified_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub verified_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub publication_state: Option<PublicationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub remote_execution_state: Option<RemoteExecutionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub write_attempted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub terminal_received: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub write_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub affected_items: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub automatic_write_admission: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub preflight: Option<OpenwrtPreflight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub checklist: Option<Vec<OpenwrtChecklistItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub bearers: Option<OpenwrtBearerReply>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub pending_cleanup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub operation_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub effect_uncertain: Option<bool>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[derive(Debug, Clone)]
pub struct NativeWanOwned {
    pub parent: u32,
    pub child: u32,
    pub service: String,
    pub vlan: String,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct NetworkConfig {
    pub enabled: bool,
    pub mode: crate::SyncMode,
    pub vlan: Vec<u32>,
    pub priority: u32,
    pub address: String,
    pub acs_url: String,
    pub port: u16,
    pub path: String,
    pub dhcp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub dns_redirect: Option<ManagementDnsRedirect>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ManagementDnsRedirect {
    pub enabled: bool,
    pub advertise_dns: bool,
    pub rule_count: u32,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[derive(Clone, Copy)]
pub enum NetworkPhase {
    Discovering,
    Comparing,
    Planning,
    Applying,
    Verifying,
    ConfiguringListener,
    CleaningPrevious,
    WaitingDevices,
    Ready,
    AwaitingApply,
    Verified,
    Blocked,
    RetryWait,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct NetworkPlan {
    pub operation: String,
    pub key: String,
    pub value: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ManagementNetwork {
    pub state: NetworkPhase,
    pub error: Option<String>,
    pub inflight: bool,
    pub ready: bool,
    pub desired_version: Option<String>,
    pub applied_version: Option<String>,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub next_retry_at: u64,
    pub attempts: u32,
    pub desired: Option<NetworkConfig>,
    pub applied: Option<NetworkConfig>,
    pub previous: Option<NetworkConfig>,
    pub plan: Vec<NetworkPlan>,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OmciManagementState {
    #[default]
    NotVerified,
    Disabled,
    Pending,
    Verified,
    AssociationVerified,
    Failed,
    Error,
    Blocked,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct OmciManagement {
    pub desired: Option<ManagementDesired>,
    pub state: OmciManagementState,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceOmciManagement {
    pub state: OmciManagementState,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub vlan: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional, type = "number"))]
    pub updated_at: Option<u64>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OmciAuthMode {
    Disabled,
    Sn,
    Loid,
    LoidPassword,
    PloamPassword,
    SnPloamPassword,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OmciAuthSource {
    Global,
    Device,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OmciAuthState {
    Pending,
    Checking,
    Verified,
    Skipped,
    Denied,
    Error,
}
wire_enum!(OmciAuthBackend {
    OnuG => "onu_g",
    Hl202Private => "hl202_private",
    GponSn => "gpon_sn",
    GponPloam => "gpon_ploam",
});
wire_enum!(OmciAuthReason {
    NotStarted => "not_started",
    InProgress => "in_progress",
    IdentityUnavailable => "identity_unavailable",
    RegistrationChanged => "registration_changed",
    PolicyChanged => "policy_changed",
    AdapterChanged => "adapter_changed",
    SnAllowlistChanged => "sn_allowlist_changed",
    RevocationFailed => "revocation_failed",
    SnNotConfigured => "sn_not_configured",
    LoidExceedsBackendWidth => "loid_exceeds_backend_width",
    PasswordExceedsBackendWidth => "password_exceeds_backend_width",
    LoidMismatch => "loid_mismatch",
    PasswordMismatch => "password_mismatch",
    PloamPasswordMismatch => "ploam_password_mismatch",
    ChannelUnavailable => "channel_unavailable",
    ChannelRecoveryFailed => "channel_recovery_failed",
    LoidReadTimeout => "loid_read_timeout",
    LoidReadFailed => "loid_read_failed",
    PasswordReadTimeout => "password_read_timeout",
    PasswordReadFailed => "password_read_failed",
    StatusNotifyFailed => "status_notify_failed",
    StatusReadbackFailed => "status_readback_failed",
    StatusReadbackMismatch => "status_readback_mismatch",
    PloamTimeout => "ploam_timeout",
    PloamUnavailable => "ploam_unavailable",
    ExchangeFailed => "exchange_failed",
    Unknown => "unknown",
});
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct OmciAuthStatus {
    pub mode: OmciAuthMode,
    pub source: OmciAuthSource,
    pub state: OmciAuthState,
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub backend_kind: Option<OmciAuthBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub reason: Option<OmciAuthReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub loid_width: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional))]
    pub password_width: Option<u8>,
    /// Actual ONU-reported credentials, never the configured comparison values.
    pub reported_loid: Option<String>,
    pub reported_password: Option<String>,
    /// Exact ten GPON PLOAM octets (hex), separate from the OMCI logical password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reported_ploam_password_hex: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct MqttBridgeRule {
    pub interface: String,
    pub client_mac: String,
    pub client_ip: String,
    pub target_gw: String,
    pub broker_ip: String,
    pub bridge_mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub optical_sn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub state: Option<MqttBridgeDeviceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub binding_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub evidence_source: Option<String>,
    pub bridge_rule: String,
    pub ip_rule: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LanOrigin {
    Local,
    Upstream,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AcsPathMode {
    #[default]
    None,
    Exact,
    Wildcard,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AcsRuleScope {
    #[default]
    Lan,
    Management,
    Both,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PublicationState {
    NotEnqueued,
    Enqueued,
    FlushConfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RemoteExecutionState {
    Running,
    Finished,
    Rebooted,
    Aborted,
    Missing,
    Unknown,
    Legacy,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MqttBridgeGlobalState {
    #[default]
    Disabled,
    CleanupFailed,
    Waiting,
    Active,
    Error,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MqttBridgeDeviceState {
    #[default]
    Disabled,
    CleanupFailed,
    Waiting,
    Active,
    Error,
    NotApplicable,
    WaitingOptical,
    TrialCooldown,
    WaitingIdentity,
    LocalNat,
    WaitingEvidence,
    WaitingBroker,
    Direct,
    DirectVerified,
    Trial,
    Verified,
    Redirected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MqttBridgeDeviceMode {
    #[default]
    Direct,
    Redirected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AcsBridgeState {
    #[default]
    Disabled,
    Waiting,
    Active,
    Error,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SmartLinkGlobalState {
    #[default]
    Disabled,
    WaitingInterface,
    Listening,
    Error,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct MqttBridgeStatus {
    pub enabled: bool,
    pub state: MqttBridgeGlobalState,
    pub lan_origin: LanOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub broker_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub upstream_gateway: Option<String>,
    pub active_rules: u32,
    #[serde(default)]
    pub rules: Vec<MqttBridgeRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct AcsBridgeRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub name: Option<String>,
    pub scope: AcsRuleScope,
    pub target_ip: String,
    pub target_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub path: Option<String>,
    pub path_mode: AcsPathMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub optical_sn: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub acs_target: Option<String>,
    #[serde(default)]
    pub bridge_rules: Vec<String>,
    #[serde(default)]
    pub ip_rules: Vec<String>,
    pub state: AcsBridgeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct AcsBridgeStatus {
    pub enabled: bool,
    pub management_gateway: bool,
    pub state: AcsBridgeState,
    pub lan_origin: LanOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub lan_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub management_listen: Option<String>,
    pub path_mode: AcsPathMode,
    #[serde(default)]
    pub accepted_paths: Vec<String>,
    pub active_rules: u32,
    #[serde(default)]
    pub rules: Vec<AcsBridgeRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceMqttBridgeStatus {
    pub state: MqttBridgeDeviceState,
    pub address_origin: LanOrigin,
    pub mode: MqttBridgeDeviceMode,
    pub rule_installed: bool,
    pub telemetry_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub client_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub target_broker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub binding_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub evidence_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub evidence_updated_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub mqtt_last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct SmartLinkStatus {
    pub enabled: bool,
    pub state: SmartLinkGlobalState,
    pub port: u16,
    pub capability: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub active_sessions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceSmartLinkStatus {
    pub state: String,
    pub optical_online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub heartbeat_age_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub peer_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ChannelRole {
    Provisioning,
    Bootstrap,
    Telemetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CwmpChannelState {
    Online,
    WaitingInform,
    Stale,
    HostNetworkNotReady,
    OpticalOffline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MqttChannelState {
    Online,
    WaitingTransport,
    OpticalOffline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SmartLinkChannelState {
    Online,
    WaitingTransport,
    OpticalOffline,
    AmbiguousOrUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OmciChannelState {
    Online,
    OpticalOffline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportChannel {
    Cwmp {
        roles: Vec<ChannelRole>,
        state: CwmpChannelState,
        ready: bool,
        cwmp_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        product_class: Option<String>,
        #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
        last_inform: Option<u64>,
        #[cfg_attr(feature = "codegen", ts(type = "number | null"))]
        age_seconds: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional))]
        acs_wake: Option<AcsWakeStatus>,
    },
    Mqtt {
        roles: Vec<ChannelRole>,
        state: MqttChannelState,
        ready: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        bridge: Option<DeviceMqttBridgeStatus>,
    },
    SmartLink {
        roles: Vec<ChannelRole>,
        state: SmartLinkChannelState,
        ready: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
        generation: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
        heartbeat_age_seconds: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        peer_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        reason: Option<String>,
    },
    OpenwrtOmci {
        roles: Vec<ChannelRole>,
        state: OmciChannelState,
        ready: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceAssignment {
    pub group_id: String,
    pub group_name: Option<String>,
    pub template_id: String,
    pub template_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceAdapters {
    pub omci: String,
    pub bootstrap: String,
    pub provisioning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ResetFenceStatus {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceLinkState {
    pub optical_online: bool,
    pub onu_id: Option<u16>,
    pub interface: Option<String>,
    pub omci_auth: OmciAuthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reset: Option<ResetFenceStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningTransport {
    Acs,
    Mqtt,
    SmartLink,
    Omci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ComplianceState {
    Empty,
    NeverSynced,
    InSync,
    Drifted,
    Unverified,
    Uncertain,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ComplianceStatus {
    pub state: ComplianceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub verified_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(type = "number | null", optional = nullable))]
    pub verified_at: Option<u64>,
    pub stale_revision: bool,
    #[serde(default)]
    pub affected_items: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum WriteAdmission {
    Approved,
    ExplicitApplyRequired,
    ManagementDisabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ProvisioningBlocker {
    GlobalProvisioningDisabled,
    ConfigReloadPending,
    RecoveryStorageBlocked {
        error: String,
    },
    OpticalOffline,
    OmciAuthNotAuthorized {
        auth_state: OmciAuthState,
    },
    ResetPending {
        reason: String,
    },
    TransportNotReady {
        channel: ProvisioningTransport,
        detail: String,
    },
    ManagementNetworkNotReady,
    UnresolvedPriorWrite {
        #[cfg_attr(feature = "codegen", ts(type = "number"))]
        operation_id: u64,
    },
    WriteAdmissionRequired,
    OpenwrtTemplateMissing,
    OpenwrtManagementDisabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ProvisioningReadiness {
    pub can_plan: bool,
    pub can_apply: bool,
    pub write_admission: WriteAdmission,
    #[serde(default)]
    pub blockers: Vec<ProvisioningBlocker>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Plan,
    Apply,
    Observe,
    Recover,
    RecoverReboot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum OperationOutcome {
    Verified,
    Drifted,
    Unverified,
    Blocked,
    Interrupted,
    Uncertain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ActiveOperation {
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub operation_id: u64,
    pub kind: OperationKind,
    pub stage: OperationPhase,
    pub revision: String,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub started_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct CompletedOperation {
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub operation_id: u64,
    pub kind: OperationKind,
    pub revision: String,
    pub outcome: OperationOutcome,
    pub write_performed: bool,
    pub readback_verified: bool,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub started_at: u64,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub completed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub error_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub reconcile_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct RetrySchedule {
    pub attempts: u32,
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub next_retry_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct RecoveryStatus {
    #[cfg_attr(feature = "codegen", ts(type = "number"))]
    pub unresolved_operation_id: u64,
    pub state: RecoveryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub manual_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct ExecutionStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub active: Option<ActiveOperation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub last: Option<CompletedOperation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub retry: Option<RetrySchedule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub recovery: Option<RecoveryStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SyncDomain {
    Wifi,
    Wan,
    PortBinding,
    OpenwrtNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DomainSummary {
    pub domain: SyncDomain,
    pub state: ComplianceState,
    pub total: u32,
    pub verified: u32,
    pub drifted: u32,
    pub failed: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackendTelemetry {
    Acs {
        cwmp_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        contract: Option<CwmpContract>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        wan_stage: Option<WanStage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        wifi_stage: Option<WifiStage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        wifi_cleanup: Option<WifiCleanup>,
        #[serde(default)]
        wan_objects: BTreeMap<String, WanOwned>,
        #[serde(default)]
        wan_lifecycle: BTreeMap<String, Lifecycle>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        wifi_objects: Option<WifiOwned>,
        #[serde(default)]
        wifi_lifecycle: BTreeMap<String, Lifecycle>,
    },
    Command {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        publication_state: Option<PublicationState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        remote_execution_state: Option<RemoteExecutionState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        write_attempted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        terminal_received: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        write_verified: Option<bool>,
        effect_uncertain: bool,
        #[serde(default)]
        native_ownership: BTreeMap<String, NativeWanOwned>,
    },
    OpenwrtOmci {
        managed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        preflight: Option<OpenwrtPreflight>,
        #[serde(default)]
        checklist: Vec<OpenwrtChecklistItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "codegen", ts(optional = nullable))]
        bearers: Option<OpenwrtBearerReply>,
        pending_cleanup: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct EnabledProvisioning {
    pub transport: ProvisioningTransport,
    pub desired_revision: String,
    pub compliance: ComplianceStatus,
    pub readiness: ProvisioningReadiness,
    pub execution: ExecutionStatus,
    #[serde(default)]
    pub domains: Vec<DomainSummary>,
    #[serde(default)]
    pub items: Vec<SyncItem>,
    #[serde(default)]
    pub wlan_modes: Vec<String>,
    pub backend: BackendTelemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceProvisioning {
    Disabled { reason: String },
    Enabled(Box<EnabledProvisioning>),
}

/// Lightweight sync summary embedded in high-frequency status and topology endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceSyncSummary {
    pub adapters: DeviceAdapters,
    #[serde(default)]
    pub channels: Vec<TransportChannel>,
    pub provisioning_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub compliance: Option<ComplianceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub active: Option<ActiveOperation>,
    #[serde(default)]
    pub domains: Vec<DomainSummary>,
    #[serde(default)]
    pub items: Vec<SyncItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "codegen", derive(ts_rs::TS))]
pub struct DeviceSync {
    pub device: String,
    pub name: Option<String>,
    pub optical_sn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub assignment: Option<DeviceAssignment>,
    pub adapters: DeviceAdapters,
    pub link: DeviceLinkState,
    #[serde(default)]
    pub channels: Vec<TransportChannel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub bootstrap: Option<AcsBootstrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "codegen", ts(optional = nullable))]
    pub omci_management: Option<DeviceOmciManagement>,
    pub provisioning: DeviceProvisioning,
}

impl DeviceSync {
    pub fn summary(&self) -> DeviceSyncSummary {
        match &self.provisioning {
            DeviceProvisioning::Disabled { .. } => DeviceSyncSummary {
                adapters: self.adapters.clone(),
                channels: self.channels.clone(),
                provisioning_enabled: false,
                compliance: None,
                active: None,
                domains: Vec::new(),
                items: Vec::new(),
            },
            DeviceProvisioning::Enabled(enabled) => DeviceSyncSummary {
                adapters: self.adapters.clone(),
                channels: self.channels.clone(),
                provisioning_enabled: true,
                compliance: Some(enabled.compliance.state),
                active: enabled.execution.active.clone(),
                domains: enabled.domains.clone(),
                items: enabled.items.clone(),
            },
        }
    }

    pub fn cwmp_online(&self) -> bool {
        self.channels.iter().any(|ch| {
            matches!(
                ch,
                TransportChannel::Cwmp {
                    state: CwmpChannelState::Online,
                    ..
                }
            )
        })
    }
}
