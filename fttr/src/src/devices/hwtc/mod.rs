//! HWTC standard OMCI bridge service; proprietary shell management unavailable.
mod bridge;
pub mod cwmp;
pub mod k155;
pub mod service;
pub mod v152;
pub(crate) use k155::ploam::PrivateInfo;
pub(crate) use k155::ploam::Session as PrivatePloamSession;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Standard,
    K155,
    V152,
}

pub fn profile(equipment: Option<&str>) -> Profile {
    match equipment {
        Some("K155-11") => Profile::K155,
        Some("V152") => Profile::V152,
        _ => Profile::Standard,
    }
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_configure(cfg: &crate::provisioning::model::SmartLinkConfig) {
    crate::smartlink::service::configure(cfg);
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_update_topology(
    online_onus: &std::collections::BTreeSet<String>,
    source_links: Result<&std::collections::BTreeMap<String, String>, &str>,
    now: u64,
) {
    k155::provisioning::update_topology(online_onus, source_links, now);
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_device_view(
    optical_sn: &str,
    optical_online: bool,
    now: u64,
) -> serde_json::Value {
    k155::provisioning::device_view(optical_sn, optical_online, now)
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_global_view() -> serde_json::Value {
    crate::smartlink::service::global_view()
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_upload_cert(
    kind: fttr_api::SmartLinkCertKind,
    data_base64: &str,
) -> fttr_api::SmartLinkCertUploadReply {
    match crate::smartlink::tls::install_uploaded_material(kind, data_base64) {
        Ok((path, bytes)) => fttr_api::SmartLinkCertUploadReply::Uploaded { kind, path, bytes },
        Err(error) => fttr_api::SmartLinkCertUploadReply::Error(fttr_api::CommandError { error }),
    }
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_inspect(optical_sn: &str) -> fttr_api::SubGatewaySmartLinkSnapshot {
    k155::inspect::query_smartlink(optical_sn)
}

#[cfg(feature = "smartlink")]
pub(crate) fn smartlink_has_recoverable_tx(optical_sn: &str) -> bool {
    k155::provisioning::has_recoverable_tx(optical_sn)
}

#[cfg(feature = "smartlink")]
pub(crate) async fn observe_smartlink(
    device: &crate::provisioning::model::Device,
    epoch: u64,
) -> Result<serde_json::Value, crate::provisioning::command::Failure> {
    k155::provisioning::observe(device, epoch).await
}

#[cfg(feature = "smartlink")]
pub(crate) async fn recover_smartlink(
    device: crate::provisioning::model::Device,
    apply: bool,
    operation_id: u64,
    epoch: u64,
) -> Result<serde_json::Value, crate::provisioning::command::Failure> {
    k155::provisioning::recover_pending(device, apply, operation_id, epoch).await
}

#[cfg(feature = "smartlink")]
pub(crate) async fn run_smartlink(
    device: crate::provisioning::model::Device,
    apply: bool,
    full: bool,
    revision: String,
    operation_id: u64,
    epoch: u64,
) -> Result<serde_json::Value, crate::provisioning::command::Failure> {
    k155::provisioning::run(device, apply, full, revision, operation_id, epoch).await
}
