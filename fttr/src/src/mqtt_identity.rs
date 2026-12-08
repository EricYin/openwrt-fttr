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

/// Persistent private directory under `/etc/fttr/` (preserved across reboots and
/// sysupgrade via `/lib/upgrade/keep.d/fttr`) storing verified `(serial -> mac)`
/// sub-ONU management bindings so a reboot never re-opens a cold-start onboarding
/// hijack window for bridged LAN clients.
#[cfg_attr(
    any(test, not(any(feature = "mqtt", feature = "device-hl202"))),
    allow(dead_code)
)]
pub(crate) const PERSISTENT_VERIFIED_DIR: &str = "/etc/fttr/mqtt-identity";
#[cfg_attr(not(any(feature = "mqtt", feature = "device-hl202")), allow(dead_code))]
pub(crate) const PERSISTENT_VERIFIED_FILE: &str = "verified-subdevs.json";
const MAX_PERSISTENT_VERIFIED_BYTES: u64 = 64 * 1024;
const MAX_PERSISTENT_VERIFIED_ENTRIES: usize = 64;

#[cfg_attr(not(all(feature = "mqtt", feature = "device-hl202")), allow(dead_code))]
fn read_persisted_verified_reports_from(dir: &std::path::Path) -> BTreeMap<String, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if crate::ipc::verify_private_dir(dir).is_err() {
        return BTreeMap::new();
    }
    let path = dir.join(PERSISTENT_VERIFIED_FILE);
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    else {
        return BTreeMap::new();
    };
    let Ok(meta) = file.metadata() else {
        return BTreeMap::new();
    };
    let expected_uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o0077) != 0
        || meta.len() > MAX_PERSISTENT_VERIFIED_BYTES
    {
        return BTreeMap::new();
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    if file
        .take(MAX_PERSISTENT_VERIFIED_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_PERSISTENT_VERIFIED_BYTES
    {
        return BTreeMap::new();
    }
    let Ok(parsed) = serde_json::from_slice::<BTreeMap<String, String>>(&bytes) else {
        return BTreeMap::new();
    };
    parsed
        .into_iter()
        .take(MAX_PERSISTENT_VERIFIED_ENTRIES)
        .collect()
}

#[cfg_attr(not(any(feature = "mqtt", feature = "device-hl202")), allow(dead_code))]
fn persist_verified_reports_to(
    dir: &std::path::Path,
    reports: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    crate::ipc::ensure_private_dir(dir)?;
    let bounded: BTreeMap<&String, &String> = reports
        .iter()
        .take(MAX_PERSISTENT_VERIFIED_ENTRIES)
        .collect();
    let payload = serde_json::to_vec_pretty(&bounded)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if payload.len() as u64 > MAX_PERSISTENT_VERIFIED_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "verified sub-ONU persistence snapshot exceeds limit",
        ));
    }
    let target = dir.join(PERSISTENT_VERIFIED_FILE);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{PERSISTENT_VERIFIED_FILE}.{}.{seq}.tmp",
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(&payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg_attr(not(any(feature = "mqtt", feature = "device-hl202")), allow(dead_code))]
pub(crate) fn persist_verified_reports_from_shared() {
    #[cfg(not(test))]
    {
        static PERSIST_LOCK: Mutex<()> = Mutex::new(());
        let Ok(_guard) = PERSIST_LOCK.lock() else {
            return;
        };
        let Ok(snapshot) = shared().lock().map(|reg| reg.verified_reports_snapshot()) else {
            return;
        };
        let dir = std::path::Path::new(PERSISTENT_VERIFIED_DIR);
        if let Err(err) = persist_verified_reports_to(dir, &snapshot) {
            eprintln!(
                "[!] Failed to persist verified sub-ONU bindings to {}: {err}",
                dir.display()
            );
        }
    }
}

/// Seed previously verified HL202 sub-ONU management MACs from persistent flash
/// storage (`/etc/fttr/mqtt-identity/verified-subdevs.json`) first, then from the
/// private tmpfs warm-seed cache so `lan_guard` locks out downstream bridged
/// clients immediately after both daemon restarts and full reboots.
#[cfg(all(feature = "mqtt", feature = "device-hl202"))]
pub(crate) fn seed_verified_reports_from_disk() {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let persistent_dir = std::path::Path::new(PERSISTENT_VERIFIED_DIR);
    let persisted = read_persisted_verified_reports_from(persistent_dir);
    if !persisted.is_empty() {
        if let Ok(mut reg) = shared().lock() {
            for (serial, mac) in &persisted {
                reg.seed_verified_report(serial, mac);
            }
        }
    }

    let subdev_root = std::path::Path::new(crate::ipc::SUBDEV_DIR);
    if crate::ipc::verify_private_dir(subdev_root).is_err() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(subdev_root) else {
        return;
    };
    let mut newly_seeded_from_tmpfs = false;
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
                    if !reg.has_verified_binding(&serial, &mac)
                        && reg.seed_verified_report(&serial, &mac)
                    {
                        newly_seeded_from_tmpfs = true;
                    }
                }
            }
        }
    }
    if newly_seeded_from_tmpfs {
        persist_verified_reports_from_shared();
    }
}

#[cfg(test)]
#[path = "mqtt_identity/tests.rs"]
mod tests;
