use std::ffi::CString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const RUNTIME_DIR: &str = "/var/run/fttr";
pub const SOCKET_PATH: &str = "/var/run/fttr/fttrd.sock";
pub const STATUS_FILE: &str = "/tmp/fttr_status.json";
pub const SUBDEV_DIR: &str = "/var/run/fttr/subdev";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubDevice {
    pub id: String,
    pub last_seen: u64,
    pub payload_bytes: usize,
}

#[derive(Serialize)]
struct StatusCacheDev {
    id: String,
    last_seen_sec_ago: u64,
    last_payload_bytes: usize,
}

#[derive(Serialize)]
struct StatusCache {
    updated_at: u64,
    devices: Vec<StatusCacheDev>,
}

fn expected_owner_uid() -> libc::uid_t {
    #[cfg(test)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(test))]
    {
        // In production fttrd runs as root; in host integration tests (non-root)
        // the current effective UID owns test directories.
        unsafe { libc::geteuid() }
    }
}

fn open_verified_private_dir(path: &Path, enforce_mode: bool) -> io::Result<fs::File> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened owned descriptor.
    let dir = unsafe { fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime path is not a directory",
        ));
    }
    let expected_uid = expected_owner_uid();
    if st.st_uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runtime directory {} owned by uid {}, expected {}",
                path.display(),
                st.st_uid,
                expected_uid
            ),
        ));
    }
    if enforce_mode {
        if (st.st_mode & 0o7777) != 0o700 && unsafe { libc::fchmod(fd, 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
    } else if (st.st_mode & 0o0077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runtime directory {} has group/world permissions",
                path.display()
            ),
        ));
    }
    Ok(dir)
}

/// Ensures `path` exists as a non-symlink directory owned by the current effective
/// UID with mode `0700`. If `path` lives under `RUNTIME_DIR`, `RUNTIME_DIR` is
/// secured first.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let runtime = Path::new(RUNTIME_DIR);
    if path != runtime && path.starts_with(runtime) {
        ensure_private_dir(runtime)?;
    }
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    let _dir = open_verified_private_dir(path, true)?;
    Ok(())
}

/// Verifies `path` already exists as a non-symlink `0700` directory owned by
/// the current effective UID without modifying permissions.
pub fn verify_private_dir(path: &Path) -> io::Result<()> {
    let runtime = Path::new(RUNTIME_DIR);
    if path != runtime && path.starts_with(runtime) {
        verify_private_dir(runtime)?;
    }
    let _dir = open_verified_private_dir(path, false)?;
    Ok(())
}

fn create_socket_listener_at(path: &Path) -> io::Result<UnixListener> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "IPC socket path has no parent")
    })?;
    ensure_private_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_dir() => {
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "IPC socket path is a directory",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(listener)
}

pub fn create_socket_listener() -> io::Result<UnixListener> {
    create_socket_listener_at(Path::new(SOCKET_PATH))
}

pub fn send_ipc_command(cmd: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(SOCKET_PATH)?;
    if cmd.starts_with("OPTICAL ") || cmd.starts_with("FPGA_DIAG ") {
        stream.set_read_timeout(Some(std::time::Duration::from_secs(8)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(1)))?;
    }
    stream.write_all(format!("{cmd}\n").as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn write_status_file_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "status file has no parent"))?;
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid status filename"))?;
    let pid = std::process::id();

    let (mut file, temp_path) = (|| {
        for _ in 0..32 {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let candidate = parent.join(format!(".{base}.{pid}.{seq}.{nanos:x}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(file) => return Ok((file, candidate)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unable to allocate unique temporary status file",
        ))
    })()?;

    let result = (|| -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.flush()?;
        drop(file);
        fs::rename(&temp_path, path)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

pub fn update_status_file(devices: &[SubDevice]) -> io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let cache = StatusCache {
        updated_at: now,
        devices: devices
            .iter()
            .map(|dev| StatusCacheDev {
                id: dev.id.clone(),
                last_seen_sec_ago: now.saturating_sub(dev.last_seen),
                last_payload_bytes: dev.payload_bytes,
            })
            .collect(),
    };

    let json = serde_json::to_string_pretty(&cache)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    write_status_file_atomic(Path::new(STATUS_FILE), json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sandbox(tag: &str) -> Cleanup {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fttr-ipc-hardening-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Cleanup(dir)
    }

    #[test]
    fn ensure_private_dir_enforces_mode_and_rejects_symlinks() {
        let root = sandbox("dir");
        let target = root.0.join("private");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

        ensure_private_dir(&target).unwrap();
        assert_eq!(
            fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        verify_private_dir(&target).unwrap();

        let link = root.0.join("symlink-dir");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
        assert!(verify_private_dir(&link).is_err());
    }

    #[test]
    fn create_socket_listener_uses_private_parent_and_0600_socket() {
        let root = sandbox("sock");
        let sock_dir = root.0.join("run");
        let sock_path = sock_dir.join("fttrd.sock");

        let listener = create_socket_listener_at(&sock_path).unwrap();
        assert_eq!(
            fs::symlink_metadata(&sock_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&sock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(listener);
    }

    #[test]
    fn atomic_status_write_sets_0600_and_never_follows_destination_symlink() {
        let root = sandbox("status");
        let victim = root.0.join("victim");
        fs::write(&victim, b"original").unwrap();
        let status_path = root.0.join("fttr_status.json");
        std::os::unix::fs::symlink(&victim, &status_path).unwrap();

        write_status_file_atomic(&status_path, b"{\"ok\":true}").unwrap();

        // Symlink was atomically replaced; victim was never overwritten.
        assert_eq!(fs::read(&victim).unwrap(), b"original");
        let meta = fs::symlink_metadata(&status_path).unwrap();
        assert!(meta.is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&status_path).unwrap(), b"{\"ok\":true}");
    }
}
