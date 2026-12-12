//! Low-level HM2004-DU FMCS register access.
use std::io;

pub const FPGA_REG_OPTICAL_RESET: u32 = 0x84;

pub fn parse_optical_reset_state(val: u32) -> io::Result<bool> {
    match val {
        1 => Ok(true),
        0 => Ok(false),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unexpected FPGA reset line state 0x{other:08X} (expected 0 or 1)"),
        )),
    }
}

/// Assert the optical reset line and verify it after the hardware settle time.
/// The caller owns the optical lock and any runtime transition bookkeeping.
pub fn disable_optical_tx_with(
    mut write: impl FnMut(u32, u32) -> io::Result<()>,
    mut sleep: impl FnMut(std::time::Duration),
    mut read: impl FnMut(u32) -> io::Result<u32>,
) -> io::Result<()> {
    write(FPGA_REG_OPTICAL_RESET, 0)?;
    sleep(std::time::Duration::from_millis(10));
    let verify = read(FPGA_REG_OPTICAL_RESET)?;
    if verify != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "Optical TX disable verification failed: expected 0x00000000, got 0x{verify:08X}"
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
pub fn mci_file() -> io::Result<&'static std::fs::File> {
    static MCI_DEV: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();
    if let Some(file) = MCI_DEV.get() {
        return Ok(file);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fmcs_mci")?;
    let _ = MCI_DEV.set(file);
    Ok(MCI_DEV.get().unwrap())
}

#[cfg(unix)]
#[repr(C)]
struct RegOp {
    addr: u32,
    val: u32,
}

#[cfg(unix)]
extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

#[cfg(unix)]
fn register(request: u64, addr: u32, val: u32) -> io::Result<u32> {
    let mut op = RegOp { addr, val };
    let ret = unsafe { ioctl(mci_file()?.as_raw_fd(), request, &mut op as *mut _) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(op.val)
}

pub fn write_fpga_reg(addr: u32, val: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        register(0x4008A500, addr, val).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        let _ = (addr, val);
        Ok(())
    }
}

pub fn read_fpga_reg(addr: u32) -> io::Result<u32> {
    #[cfg(unix)]
    {
        register(0xC008A501, addr, 0)
    }
    #[cfg(not(unix))]
    {
        let _ = addr;
        Ok(0)
    }
}

fn bosa_addr(reg: u32) -> u32 {
    if reg < 0x10000 {
        0x06006300 | reg
    } else {
        reg
    }
}

pub fn write_bosa_reg(reg: u32, val: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        register(0x4008A502, bosa_addr(reg), val).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        let _ = (reg, val);
        Ok(())
    }
}

pub fn read_bosa_reg(reg: u32) -> io::Result<u32> {
    #[cfg(unix)]
    {
        register(0xC008A503, bosa_addr(reg), 0)
    }
    #[cfg(not(unix))]
    {
        let _ = reg;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bosa_register_address_preserves_raw_address_boundary() {
        assert_eq!(bosa_addr(0), 0x06006300);
        assert_eq!(bosa_addr(0xffff), 0x0600ffff);
        assert_eq!(bosa_addr(0x10000), 0x10000);
        assert_eq!(bosa_addr(0x06006301), 0x06006301);
    }

    #[test]
    fn disable_asserts_reset_then_waits_and_verifies() {
        let calls = std::cell::RefCell::new(Vec::new());
        disable_optical_tx_with(
            |addr, value| {
                calls.borrow_mut().push(("write", addr, value));
                Ok(())
            },
            |delay| {
                calls
                    .borrow_mut()
                    .push(("sleep", delay.as_millis() as u32, 0));
            },
            |addr| {
                calls.borrow_mut().push(("read", addr, 0));
                Ok(0)
            },
        )
        .unwrap();
        assert_eq!(
            *calls.borrow(),
            [("write", 0x84, 0), ("sleep", 10, 0), ("read", 0x84, 0)]
        );
        let error = disable_optical_tx_with(|_, _| Ok(()), |_| {}, |_| Ok(1)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Optical TX disable verification failed: expected 0x00000000, got 0x00000001"
        );
        assert!(disable_optical_tx_with(
            |_, _| Err(io::Error::other("write failed")),
            |_| panic!("must not wait after a failed write"),
            |_| panic!("must not read after a failed write"),
        )
        .is_err());
        assert_eq!(parse_optical_reset_state(0).unwrap(), false);
        assert_eq!(parse_optical_reset_state(1).unwrap(), true);
        assert_eq!(
            parse_optical_reset_state(2).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
