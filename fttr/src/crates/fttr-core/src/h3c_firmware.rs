//! HM2004-DU FPGA firmware lifecycle.
//! Userspace owns source selection and streams bitstreams through `/dev/fmcs_mci`.
use std::io;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

const SYSFS_STATUS_PATHS: &[&str] = &[
    "/sys/devices/platform/1fa10000.fmcs/fpga_status",
    "/sys/devices/platform/fmcs/fpga_status",
];

const SYSFS_SOURCE_PATHS: &[&str] = &[
    "/sys/devices/platform/1fa10000.fmcs/fpga_source",
    "/sys/devices/platform/fmcs/fpga_source",
];

const SYSFS_SHA256_PATHS: &[&str] = &[
    "/sys/devices/platform/1fa10000.fmcs/fpga_sha256",
    "/sys/devices/platform/fmcs/fpga_sha256",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FpgaStatus {
    NotStarted,
    Programming,
    Ready,
    Failed,
    Unknown,
}

impl std::fmt::Display for FpgaStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FpgaStatus::NotStarted => write!(f, "not_started"),
            FpgaStatus::Programming => write!(f, "programming"),
            FpgaStatus::Ready => write!(f, "ready"),
            FpgaStatus::Failed => write!(f, "failed"),
            FpgaStatus::Unknown => write!(f, "unknown"),
        }
    }
}

pub fn get_fpga_status_with(read_fpga_reg: impl Fn(u32) -> io::Result<u32>) -> FpgaStatus {
    for path in SYSFS_STATUS_PATHS {
        if let Ok(content) = std::fs::read_to_string(path) {
            match content.trim() {
                "programming" => return FpgaStatus::Programming,
                "ready" => return FpgaStatus::Ready,
                "failed" => return FpgaStatus::Failed,
                "not_started" => return FpgaStatus::NotStarted,
                _ => {}
            }
        }
    }

    if Path::new("/dev/fmcs_mci").exists() {
        if let Ok(ts) = read_fpga_reg(0x00000008) {
            if ts != 0 && ts != 0xFFFFFFFF {
                return FpgaStatus::Ready;
            }
        }
    }

    FpgaStatus::Unknown
}

pub fn is_driver_loaded() -> bool {
    Path::new("/dev/fmcs_mci").exists()
}

pub fn get_fpga_source() -> Option<crate::h3c_firmware_source::Source> {
    for path in SYSFS_SOURCE_PATHS {
        if let Ok(content) = std::fs::read_to_string(path) {
            return match content.trim() {
                "factory" => Some(crate::h3c_firmware_source::Source::Factory),
                "file" => Some(crate::h3c_firmware_source::Source::File),
                _ => None,
            };
        }
    }
    None
}

pub fn get_fpga_sha256() -> Option<String> {
    for path in SYSFS_SHA256_PATHS {
        if let Ok(content) = std::fs::read_to_string(path) {
            let trimmed = content.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(trimmed.to_ascii_lowercase());
            }
            return None;
        }
    }
    None
}

pub fn wait_for_driver(timeout: Duration) -> io::Result<()> {
    let start = std::time::Instant::now();
    loop {
        if Path::new("/dev/fmcs_mci").exists() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "h3c-fmcs device /dev/fmcs_mci is unavailable",
            ));
        }
        sleep(Duration::from_millis(100));
    }
}

pub fn load_bitstream_with(
    path: &Path,
    read_fpga_reg: impl Fn(u32) -> io::Result<u32>,
) -> io::Result<()> {
    if !path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Bitstream file not found: {}", path.display()),
        ));
    }

    let cur_status = get_fpga_status_with(&read_fpga_reg);
    if cur_status == FpgaStatus::Programming {
        println!("[*] FPGA bitstream is already being programmed, please wait.");
        return Ok(());
    }

    if let Ok(ts) = read_fpga_reg(0x00000008) {
        if ts != 0 && ts != 0xFFFFFFFF {
            println!(
                "[+] FPGA bitstream already active (timestamp: 0x{:08X}), skipping reload.",
                ts
            );
            return Ok(());
        }
    }

    wait_for_driver(Duration::from_secs(5))?;
    let mut stream = match crate::h3c_fmcs::FpgaStream::begin(
        crate::h3c_fmcs::FMCS_FPGA_SOURCE_FILE,
    ) {
        Ok(stream) => stream,
        Err(error) if legacy::is_unsupported_stream_ioctl(&error) => {
            if path == Path::new(crate::h3c_firmware_source::FILE_IMAGE)
                && legacy::has_reload_sysfs()
            {
                return legacy::trigger_file_reload_and_wait(
                    read_fpga_reg,
                    Duration::from_secs(90),
                    || false,
                );
            }
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy h3c-fmcs driver does not support streaming arbitrary FPGA paths; upgrade h3c-fmcs",
            ));
        }
        Err(error) => return Err(error),
    };
    crate::h3c_firmware_source::stream_file_path(path, |chunk| stream.write_chunk(chunk))?;
    stream.finish().map(|_| ())
}

/// LEGACY COMPATIBILITY: pre-streaming `h3c-fmcs` drivers that auto-load
/// `FTTR_TOP.sbit` via `request_firmware` and expose `reload_fpga` sysfs.
/// Safe to delete wholesale once all deployed devices run the streaming driver.
pub mod legacy {
    use super::{get_fpga_status_with, FpgaStatus};
    use std::fs::OpenOptions;
    use std::io::{self, Write};
    use std::path::Path;
    use std::thread::sleep;
    use std::time::{Duration, Instant};

    const SYSFS_RELOAD_PATHS: &[&str] = &[
        "/sys/devices/platform/1fa10000.fmcs/reload_fpga",
        "/sys/devices/platform/fmcs/reload_fpga",
    ];

    pub fn is_unsupported_stream_ioctl(error: &io::Error) -> bool {
        #[cfg(unix)]
        {
            matches!(
                error.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::ENOTTY)
            )
        }
        #[cfg(not(unix))]
        {
            let _ = error;
            false
        }
    }

    pub fn has_reload_sysfs() -> bool {
        SYSFS_RELOAD_PATHS
            .iter()
            .any(|path| Path::new(path).exists())
    }

    pub fn wait_while_programming(
        read_fpga_reg: impl Fn(u32) -> io::Result<u32>,
        timeout: Duration,
        mut is_stopping: impl FnMut() -> bool,
    ) -> io::Result<FpgaStatus> {
        let start = Instant::now();
        loop {
            if is_stopping() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "controller stopping",
                ));
            }
            let status = get_fpga_status_with(&read_fpga_reg);
            if status != FpgaStatus::Programming {
                return Ok(status);
            }
            if start.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "legacy h3c-fmcs FPGA programming timed out",
                ));
            }
            sleep(Duration::from_millis(100));
        }
    }

    pub fn trigger_file_reload_and_wait(
        read_fpga_reg: impl Fn(u32) -> io::Result<u32>,
        timeout: Duration,
        mut is_stopping: impl FnMut() -> bool,
    ) -> io::Result<()> {
        let reload_path = SYSFS_RELOAD_PATHS
            .iter()
            .find(|path| Path::new(path).exists())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "legacy h3c-fmcs reload_fpga sysfs is unavailable",
                )
            })?;
        let mut file = OpenOptions::new().write(true).open(reload_path)?;
        file.write_all(b"1\n")?;
        // Pre-fix drivers enqueue work before updating fpga_status.
        sleep(Duration::from_millis(50));
        match wait_while_programming(read_fpga_reg, timeout, &mut is_stopping)? {
            FpgaStatus::Ready => Ok(()),
            FpgaStatus::Failed => Err(io::Error::other("legacy FPGA programming failed")),
            other => Err(io::Error::other(format!(
                "unexpected legacy FPGA status after reload: {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::legacy;
    use std::io;

    #[cfg(unix)]
    #[test]
    fn legacy_detects_missing_stream_ioctl_errors() {
        assert!(legacy::is_unsupported_stream_ioctl(
            &io::Error::from_raw_os_error(libc::EINVAL)
        ));
        assert!(legacy::is_unsupported_stream_ioctl(
            &io::Error::from_raw_os_error(libc::ENOTTY)
        ));
        assert!(!legacy::is_unsupported_stream_ioctl(
            &io::Error::from_raw_os_error(libc::EBUSY)
        ));
    }
}
