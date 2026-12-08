//! Fresh MQTT source identities, independent of ACS configuration and Inform readiness.
mod registry;
#[cfg(feature = "mqtt")]
pub(crate) use registry::LanMacAdmission;
pub use registry::Registry;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const FRESHNESS: u64 = 60;

#[derive(Clone, Default)]
pub(crate) struct Transport {
    pub last_seen: u64,
    pub epoch: u64,
}

pub use fttr_api::HlOpticalSelection as Selection;

pub use fttr_api::MqttSource as Snapshot;

pub(crate) fn normalize_target(topic: &str) -> Option<String> {
    let value = topic.strip_suffix("/fttr_data.tar.gz").unwrap_or(topic);
    let valid = match value.len() {
        12 => value.bytes().all(|b| b.is_ascii_hexdigit()),
        17 => value.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_hexdigit()
            }
        }),
        _ => false,
    };
    valid.then(|| value.replace(':', "").to_ascii_uppercase())
}

fn automatic_target<'a>(
    transport: &'a BTreeMap<String, Transport>,
    links: &BTreeMap<String, String>,
    selection: (&str, u64),
) -> Result<Option<(&'a str, &'a Transport)>, &'static str> {
    let (serial, time) = selection;
    let mut matches = transport.iter().filter(|(mac, observation)| {
        observation.last_seen <= time
            && time - observation.last_seen <= FRESHNESS
            && links.get(*mac).is_some_and(|sn| sn == serial)
    });
    match (matches.next(), matches.next()) {
        (None, _) => Ok(None),
        (Some((mac, source)), None) => Ok(Some((mac.as_str(), source))),
        _ => Err(
            "multiple fresh MQTT targets originate from this ONU; automatic identity is ambiguous",
        ),
    }
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
pub(crate) fn shared() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Mutex::new(Registry::new(format!("{}-{epoch:x}", std::process::id())))
    })
}

/// Seed previously verified HL202 sub-ONU management MACs from the private
/// warm-seed cache so `lan_guard` locks out downstream bridged clients on restart
/// even before the sub-ONU sends its first post-restart telemetry report.
#[cfg(all(feature = "mqtt", feature = "device-hl202"))]
pub(crate) fn seed_verified_reports_from_disk() {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let subdev_root = std::path::Path::new(crate::ipc::SUBDEV_DIR);
    if crate::ipc::verify_private_dir(subdev_root).is_err() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(subdev_root) else {
        return;
    };
    for entry in entries.flatten().take(64) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let dir_name = entry.file_name();
        let Some(topic_mac) = dir_name.to_str() else {
            continue;
        };
        if !normalize_target(topic_mac).is_some_and(|v| v == topic_mac) {
            continue;
        }
        if crate::ipc::verify_private_dir(&entry.path()).is_err() {
            continue;
        }
        let bin_path = entry.path().join("telemetry.bin");
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&bin_path)
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        if file.take(64 * 1024 + 1).read_to_end(&mut bytes).is_err() || bytes.len() > 64 * 1024 {
            continue;
        }
        if let Ok(report) = crate::devices::hl202::telemetry::parse(&bytes) {
            if let Some((serial, mac)) =
                crate::devices::hl202::telemetry::identity_claim(&report, topic_mac)
            {
                if let Ok(mut reg) = shared().lock() {
                    reg.seed_verified_report(&serial, &mac);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "mqtt_identity/tests.rs"]
mod tests;
