//! Common live-protocol admission, including standalone CLI processes.
//! Four fixed 8 MiB working-set reservations; the ACS response budget remains
//! separately charged to its consumer. These are reservations, not RSS limits.
use std::io;
#[cfg(test)]
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
#[cfg(not(test))]
use std::{
    fs::{File, OpenOptions},
    os::fd::AsRawFd,
};

pub(crate) const SLOTS: usize = 4;
pub(crate) const SLOT_BYTES: usize = 8 * 1024 * 1024;
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Command,
    Rpc,
}
#[cfg(test)]
struct TestLanes([AtomicU8; SLOTS]);
#[cfg(test)]
fn new_test_lanes() -> Arc<TestLanes> {
    Arc::new(TestLanes([const { AtomicU8::new(0) }; SLOTS]))
}
#[cfg(test)]
thread_local! {
    static LANES: Arc<TestLanes> = new_test_lanes();
}
#[cfg(test)]
fn test_lanes() -> Arc<TestLanes> {
    LANES.with(Arc::clone)
}
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Scope(Arc<TestLanes>);
#[cfg(test)]
impl Default for Scope {
    fn default() -> Self {
        Self(new_test_lanes())
    }
}
#[cfg(test)]
impl Scope {
    // ACS tests use a per-dispatcher pool; production always uses process-wide file locks.
    pub(crate) fn acquire(&self, kind: Kind) -> io::Result<Permit> {
        Permit::acquire_test(kind, self.0.clone())
    }
}
enum Lease {
    #[cfg(not(test))]
    File(File),
    #[cfg(test)]
    Slot(Arc<TestLanes>, usize),
}
impl Drop for Lease {
    fn drop(&mut self) {
        match self {
            #[cfg(not(test))]
            Lease::File(file) => unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            },
            #[cfg(test)]
            Lease::Slot(lanes, lane) => lanes.0[*lane].store(0, Ordering::Release),
        }
        crate::provisioning::controller::wake();
    }
}
#[derive(Clone)]
pub(crate) struct Permit(Arc<Lease>);
impl Permit {
    pub(crate) fn acquire(kind: Kind) -> io::Result<Self> {
        if crate::runtime::is_stopping() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "effect admission stopped",
            ));
        }
        // Commands cannot consume the two response-first CWMP lanes. RPCs may
        // borrow idle command lanes; their FIFO/byte arbiter remains authoritative.
        #[cfg(test)]
        {
            Self::acquire_test(kind, test_lanes())
        }
        #[cfg(not(test))]
        {
            Self::acquire_file(kind)
        }
    }
    #[cfg(not(test))]
    fn acquire_file(kind: Kind) -> io::Result<Self> {
        let lanes: &[usize] = match kind {
            Kind::Command => &[0, 1],
            Kind::Rpc => &[2, 3, 0, 1],
        };
        for lane in lanes {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(format!("/tmp/fttr-effect-{lane}.lock"))?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self(Arc::new(Lease::File(file))));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "protocol effect capacity exhausted",
        ))
    }
    #[cfg(test)]
    fn acquire_test(kind: Kind, lanes_pool: Arc<TestLanes>) -> io::Result<Self> {
        if crate::runtime::is_stopping() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "effect admission stopped",
            ));
        }
        let lanes: &[usize] = match kind {
            Kind::Command => &[0, 1],
            Kind::Rpc => &[2, 3, 0, 1],
        };
        for lane in lanes {
            if lanes_pool.0[*lane]
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(Self(Arc::new(Lease::Slot(lanes_pool, *lane))));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "protocol effect capacity exhausted",
        ))
    }
    pub(crate) fn bytes(&self) -> usize {
        SLOT_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_capacity_preserves_rpc_lanes_and_releases_only_the_last_owner() {
        let a = Permit::acquire(Kind::Command).unwrap();
        let b = Permit::acquire(Kind::Command).unwrap();
        assert!(Permit::acquire(Kind::Command).is_err());
        let c = Permit::acquire(Kind::Rpc).unwrap();
        let d = Permit::acquire(Kind::Rpc).unwrap();
        assert_eq!(
            a.bytes() + b.bytes() + c.bytes() + d.bytes(),
            SLOTS * SLOT_BYTES
        );
        assert!(Permit::acquire(Kind::Rpc).is_err());
        let retained = a.clone();
        drop(a);
        assert!(Permit::acquire(Kind::Command).is_err());
        drop(retained);
        Permit::acquire(Kind::Command).unwrap();
        drop((b, c, d));
    }
}
