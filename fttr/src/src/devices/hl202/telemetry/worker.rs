use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
};

pub(super) const WARM_SEED_LIMIT: usize = 64 * 1024;
const ARCHIVE_BYTES: usize = 1024 * 1024;
const ARCHIVE_SOURCES: usize = 64;
static ARCHIVED_BYTES: AtomicUsize = AtomicUsize::new(0);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn validate_subdev_name(mac: &str) -> io::Result<()> {
    if mac.is_empty()
        || mac.len() > 64
        || !mac
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid telemetry source directory name",
        ));
    }
    Ok(())
}

pub(super) fn archive_usage() -> (usize, usize) {
    (ARCHIVED_BYTES.load(Relaxed), ARCHIVE_BYTES)
}

struct Archive {
    root: PathBuf,
    files: BTreeMap<String, (u64, usize)>,
    bytes: usize,
}

impl Archive {
    fn open(root: &Path) -> io::Result<Self> {
        crate::ipc::ensure_private_dir(root)?;
        let mut archive = Self {
            root: root.into(),
            files: BTreeMap::new(),
            bytes: 0,
        };
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(mac) = name.to_str() else {
                continue;
            };
            if validate_subdev_name(mac).is_err()
                || !crate::mqtt_identity::normalize_target(mac).is_some_and(|v| v == mac)
            {
                continue;
            }
            if crate::ipc::ensure_private_dir(&entry.path()).is_err() {
                continue;
            }
            let file = entry.path().join("telemetry.bin");
            let metadata = match fs::symlink_metadata(&file) {
                Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_file() => {
                    metadata
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let len = metadata.len();
            if len > WARM_SEED_LIMIT as u64 {
                fs::remove_file(file)?;
                continue;
            }
            let at = metadata
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            archive.files.insert(mac.into(), (at, len as usize));
            archive.bytes += len as usize;
            archive.trim(0, 0, None)?;
        }
        ARCHIVED_BYTES.store(archive.bytes, Relaxed);
        Ok(archive)
    }

    fn trim(
        &mut self,
        extra_files: usize,
        extra_bytes: usize,
        keep: Option<&str>,
    ) -> io::Result<()> {
        while self.files.len() + extra_files > ARCHIVE_SOURCES
            || self.bytes + extra_bytes > ARCHIVE_BYTES
        {
            let (mac, &(_, bytes)) = self
                .files
                .iter()
                .filter(|(mac, _)| Some(mac.as_str()) != keep)
                .min_by_key(|(_, (at, _))| *at)
                .ok_or_else(|| io::Error::other("telemetry archive capacity exhausted"))?;
            match fs::remove_file(self.root.join(mac).join("telemetry.bin")) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let mac = mac.clone();
            self.bytes -= bytes;
            self.files.remove(&mac);
            let _ = fs::remove_dir(self.root.join(mac));
        }
        ARCHIVED_BYTES.store(self.bytes, Relaxed);
        Ok(())
    }

    fn save(&mut self, mac: &str, payload: &[u8], at: u64) -> io::Result<()> {
        validate_subdev_name(mac)?;
        if payload.len() > WARM_SEED_LIMIT {
            return Ok(());
        }
        let existing = self.files.get(mac).copied();
        // Reserve space for the replacement while the old file still exists.
        self.trim(usize::from(existing.is_none()), payload.len(), Some(mac))?;
        save(&self.root.join(mac), payload)?;
        self.bytes = self.bytes - existing.map_or(0, |(_, bytes)| bytes) + payload.len();
        self.files.insert(mac.into(), (at, payload.len()));
        ARCHIVED_BYTES.store(self.bytes, Relaxed);
        Ok(())
    }
}

fn save(dir: &Path, payload: &[u8]) -> io::Result<()> {
    let name = dir.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "missing telemetry source name")
    })?;
    validate_subdev_name(name)?;
    if let Some(parent) = dir.parent() {
        crate::ipc::ensure_private_dir(parent)?;
    }
    crate::ipc::ensure_private_dir(dir)?;
    let seq = TEMP_SEQ.fetch_add(1, Relaxed);
    let temporary = dir.join(format!("telemetry.{}.{seq}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(payload)?;
        file.flush()?;
        drop(file);
        fs::rename(&temporary, dir.join("telemetry.bin"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
#[test]
fn warm_seed_archive_limits_existing_and_new_files_without_dropping_the_newest() {
    let root = PathBuf::from(crate::provisioning::storage::test_io::registry_directory(
        "/tmp/fttr/warm-seed-test",
    ));
    fs::create_dir_all(&root).unwrap();
    save(&root.join("0200000000FF"), &vec![1; WARM_SEED_LIMIT + 1]).unwrap();
    let mut archive = Archive::open(&root).unwrap();
    assert!(!root.join("0200000000FF/telemetry.bin").exists());
    let payload = vec![7; WARM_SEED_LIMIT];
    for id in 0..40 {
        archive
            .save(&format!("02000000{id:04X}"), &payload, id)
            .unwrap();
    }
    assert_eq!(archive.bytes, ARCHIVE_BYTES);
    assert_eq!(archive.files.len(), ARCHIVE_BYTES / WARM_SEED_LIMIT);
    assert!(!root.join("020000000000/telemetry.bin").exists());
    assert_eq!(
        fs::read(root.join("020000000027/telemetry.bin")).unwrap(),
        payload
    );
}

#[cfg(test)]
#[test]
fn warm_seed_archive_rejects_traversal_names_and_symlink_directories() {
    let root = PathBuf::from(crate::provisioning::storage::test_io::registry_directory(
        "/tmp/fttr/warm-seed-hardening-test",
    ));
    fs::create_dir_all(&root).unwrap();
    let mut archive = Archive::open(&root).unwrap();
    for bad in [
        "",
        ".",
        "..",
        "../escape",
        "02/00",
        "02:00:00:00:00:01",
        "a.b",
    ] {
        assert!(archive.save(bad, b"data", 1).is_err(), "accepted {bad}");
    }
    let outside = root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("0200000000AA")).unwrap();
    assert!(archive.save("0200000000AA", b"data", 1).is_err());
    assert!(!outside.join("telemetry.bin").exists());
}

pub(super) async fn run() {
    let mut archive = None;
    while let Some((mac, payload, received)) = super::store::next().await {
        let work = crate::runtime::spawn_blocking(move || {
            let result = match payload.as_deref() {
                Some(payload) => super::parse_measured(payload)
                    .map_err(|_| "invalid or oversized gzip/tar telemetry".to_owned()),
                None => Err("compressed telemetry limit exceeded".to_owned()),
            };
            if let Ok((report, _)) = &result {
                if let Some((serial, claimed_mac)) = super::identity_claim(report, &mac) {
                    let snapshot_to_persist = if let Ok(mut identities) =
                        crate::mqtt_identity::shared().lock()
                    {
                        let eval_time = received.max(identities.clock());
                        let already_bound = identities.has_verified_binding(&serial, &claimed_mac);
                        let had_serial = identities.has_verified_serial(&serial);
                        let ok =
                            identities.record_verified_report(&serial, &claimed_mac, eval_time);
                        ((ok && !already_bound) || (!ok && had_serial))
                            .then(|| identities.verified_reports_snapshot())
                    } else {
                        None
                    };
                    if let Some(snapshot) = snapshot_to_persist {
                        crate::mqtt_identity::persist_verified_reports(&snapshot);
                    }
                    if let Some(payload) = payload.as_deref() {
                        // A warm seed is optional. Live identity and decoded reports
                        // must continue to work when this private cache is unavailable.
                        if archive.is_none() {
                            archive = Archive::open(Path::new(crate::ipc::SUBDEV_DIR)).ok();
                        }
                        if let Some(archive) = &mut archive {
                            let _ = archive.save(&mac, payload, received);
                        }
                    }
                }
            }
            super::store::complete(mac, received, result);
            archive
        })
        .await;
        archive = match work {
            Ok(archive) => archive,
            Err(error) => {
                eprintln!("[-] Telemetry parser failed: {error}");
                break;
            }
        };
    }
    eprintln!("[-] Telemetry worker stopped: state unavailable");
}
