//! Opt-in comparison of V152's pre-F3 OMCC DBA change on FiberHome GPON.
use super::super::gdba::{GDBA_PARA_H_TAB, GDBA_PARA_L_TAB};
use super::{
    alloc_to_tcont, checked_epoch, live_registration, registration_mismatch, require_usable,
    service, with_session, GdbaAllocConfig, OnuUpstreamRate,
};
use crate::devices::hwtc::PrivatePloamSession;
use crate::platform::diagnostics::RegisterSpace;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::{Duration, Instant};

const REQUEST: &str = "/var/run/fttr-k155-fmci/recy-request";

#[derive(Default)]
pub(super) struct Probe {
    active: Option<(u8, u64, GdbaAllocConfig)>,
    last_request_poll: Option<Instant>,
}

// Only accept a request for the exact current serial and service generation.
fn request() -> Option<(u8, String, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(REQUEST)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 || meta.len() > 96 {
        return None;
    }
    let mut text = String::new();
    file.take(97).read_to_string(&mut text).ok()?;
    // The same root-only directory holds the authenticated registration's keys.
    std::fs::remove_file(REQUEST).ok()?;
    let mut words = text.split_ascii_whitespace();
    let id = words.next()?.parse().ok()?;
    let serial = words.next()?.to_owned();
    let generation = words.next()?.parse().ok()?;
    words.next().is_none().then_some((id, serial, generation))
}

fn read_rate_fields(
    fsl: &mut super::super::protocol::Fsl<impl super::super::protocol::Bus>,
    tcont: u8,
) -> io::Result<(u32, u32, u32, u8, bool)> {
    let read = |fsl: &mut super::super::protocol::Fsl<_>, addr| -> io::Result<u64> {
        let words = fsl.read(RegisterSpace::Memory, addr, u32::from(tcont), 2)?;
        let [lo, hi] = words.as_slice() else {
            return Err(io::Error::other("short GDBA readback"));
        };
        Ok(u64::from(*lo) | (u64::from(*hi) << 32))
    };
    let h = read(fsl, GDBA_PARA_H_TAB)?;
    let l = read(fsl, GDBA_PARA_L_TAB)?;
    let mask = (1 << 22) - 1;
    Ok((
        ((h >> 22) & mask) as u32,
        (h & mask) as u32,
        ((l >> 14) & mask) as u32,
        ((l >> 11) & 7) as u8,
        l & (1 << 36) != 0,
    ))
}

fn expected(cfg: &GdbaAllocConfig) -> (u32, u32, u32, u8, bool) {
    (
        cfg.fixed_bw,
        cfg.assured_bw,
        cfg.max_bw,
        cfg.alloc_type,
        cfg.enable,
    )
}

fn prepare(
    id: u8,
    serial: &str,
    generation: u64,
    epoch: u64,
    states: &service::States,
) -> io::Result<GdbaAllocConfig> {
    with_session(|session| {
        require_usable(session)?;
        checked_epoch(session, id, Some(epoch))?;
        let states = states.lock().map_err(|_| registration_mismatch())?;
        let onu = live_registration(session, id, serial, generation, &states)?;
        if onu.rate != OnuUpstreamRate::Rate1p25G {
            return Err(io::Error::other(
                "V152 DBA comparison requires 1.25G upstream",
            ));
        }
        let max_onus = session.config().init.max_onu_id.min(128) as u8;
        let tcont = alloc_to_tcont(u16::from(id), 0, max_onus, 0)?;
        let granularity = session.dba_granularity_8x();
        let stock =
            GdbaAllocConfig::omcc(tcont, onu.onu_index, granularity, onu.rate.stock_onu_type())?;
        if read_rate_fields(session.fsl_mut(), tcont)? != expected(&stock) {
            return Err(io::Error::other(
                "OMCC GDBA row differs from activation profile",
            ));
        }
        let fec = *session
            .read_onu_us_fec_states()?
            .get(&id)
            .ok_or_else(|| io::Error::other("target upstream FEC unavailable"))?;
        // V152 uses profile 16 (including fallback), applies upstream FEC
        // correction and truncates by 64 in ADP_DRV_GponModifyBW. Translate
        // the original API bandwidth as kbps; cap it for the FiberHome line.
        // Its scheduler type/period are local and are not V152 register codes.
        let cfg = v152_rate_profile(stock, granularity, fec);
        let apply = session.configure_tcont_alloc(&cfg).and_then(|()| {
            if read_rate_fields(session.fsl_mut(), tcont)? != expected(&cfg) {
                return Err(io::Error::other(
                    "experimental OMCC GDBA readback does not match",
                ));
            }
            Ok(())
        });
        if let Err(error) = apply {
            if let Err(restore) = session.configure_tcont_alloc(&stock) {
                eprintln!("[-] ONU {id} K155 Recy OMCC profile reset failed: {restore}");
            }
            return Err(error);
        }
        println!("[+] ONU {id} K155 Recy DBA ready: alloc={id} tcont={tcont} fec={fec} fixed={} assured={} max={} type={}",
            cfg.fixed_bw, cfg.assured_bw, cfg.max_bw, cfg.alloc_type);
        Ok(stock)
    })
}

fn v152_rate_profile(stock: GdbaAllocConfig, granularity: u32, fec: bool) -> GdbaAllocConfig {
    let assured_kbps = if fec { 61_200 } else { 68_000 };
    let to_fsl = |kbps: u32| (16 * kbps).div_ceil(granularity);
    GdbaAllocConfig {
        fixed_bw: 0,
        assured_bw: to_fsl((assured_kbps >> 6) << 6),
        max_bw: to_fsl(1_250_000),
        alloc_type: 1,
        ..stock
    }
}

impl Probe {
    pub(super) fn poll(
        &mut self,
        sessions: &mut BTreeMap<u8, (([u8; 8], u64), PrivatePloamSession)>,
        states: &service::States,
    ) {
        let now = Instant::now();
        if let Some((id, epoch, stock)) = self.active {
            if sessions
                .get(&id)
                .is_some_and(|((_, current), s)| *current == epoch && s.recy_running())
            {
                return;
            }
            self.active = None;
            let result = with_session(|session| {
                require_usable(session)?;
                // Never touch a row after its registration has been retired/replaced.
                if checked_epoch(session, id, Some(epoch)).is_err() {
                    return Ok(false);
                }
                session.configure_tcont_alloc(&stock)?;
                Ok(read_rate_fields(session.fsl_mut(), stock.tcont)? == expected(&stock))
            });
            match result {
                Ok(true) => println!("[+] ONU {id} K155 Recy standard OMCC DBA restored"),
                Ok(false) => eprintln!("[-] ONU {id} K155 Recy standard OMCC DBA not verified"),
                Err(error) => {
                    eprintln!("[-] ONU {id} K155 Recy OMCC profile reset failed: {error}")
                }
            }
        }
        if self
            .last_request_poll
            .is_some_and(|at| now.duration_since(at) < Duration::from_millis(200))
        {
            return;
        }
        self.last_request_poll = Some(now);
        if let Some((id, serial, generation)) = request() {
            if let Some(((_, epoch), s)) = sessions
                .get_mut(&id)
                .filter(|(_, s)| s.can_start_recy() && s.generation == generation)
            {
                match prepare(id, &serial, generation, *epoch, states) {
                    Ok(stock) => {
                        self.active = Some((id, *epoch, stock));
                        s.start_recy(Instant::now());
                    }
                    Err(error) => {
                        eprintln!("[-] ONU {id} K155 Recy DBA preparation failed: {error}")
                    }
                }
            } else {
                eprintln!(
                    "[-] ONU {id} K155 Recy requires a fresh FMCI-authenticated registration"
                );
            }
        }
    }
}
