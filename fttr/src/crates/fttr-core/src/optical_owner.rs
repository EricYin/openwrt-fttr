//! Hardware exclusion shared by the daemon and offline tools.
use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
    path::Path,
};

pub const OWNER_LOCK: &str = "/var/run/fttr-optical.lock";

/// Keep the returned file open for the entire hardware ownership interval.
pub fn claim_owner() -> io::Result<File> {
    claim_owner_at(Path::new(OWNER_LOCK))
}

fn claim_owner_at(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "optical hardware is owned by fttrd; shutdown outcome unknown",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_shutdown_cannot_claim_live_owner_and_drop_releases_lock() {
        let path =
            std::env::temp_dir().join(format!("fttr-optical-lock-test-{}", std::process::id()));
        let owner = claim_owner_at(&path).unwrap();
        assert_eq!(
            claim_owner_at(&path).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(owner);
        drop(claim_owner_at(&path).unwrap());
        std::fs::remove_file(path).unwrap();
    }
}
