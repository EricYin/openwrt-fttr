use std::collections::{BTreeMap, BTreeSet};

// No Debug/Serialize: comparison credentials stay out of configuration diagnostics.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Disabled,
    Sn,
    Loid(Vec<u8>),
    LoidPassword {
        loid: Vec<u8>,
        password: Vec<u8>,
    },
    PloamPassword([u8; 10]),
    SnPloamPassword([u8; 10]),
}
impl Policy {
    pub(super) fn mode(&self) -> fttr_api::OmciAuthMode {
        use fttr_api::OmciAuthMode as Mode;
        match self {
            Self::Disabled => Mode::Disabled,
            Self::Sn => Mode::Sn,
            Self::Loid(_) => Mode::Loid,
            Self::LoidPassword { .. } => Mode::LoidPassword,
            Self::PloamPassword(_) => Mode::PloamPassword,
            Self::SnPloamPassword(_) => Mode::SnPloamPassword,
        }
    }
    pub(super) fn allows_sn(&self, configured: bool) -> bool {
        configured || !matches!(self, Self::Sn | Self::SnPloamPassword(_))
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub global: Policy,
    pub devices: BTreeMap<String, Policy>,
    pub selections: BTreeMap<String, String>,
    // Membership changes apply immediately, independently of adapter reconciliation.
    pub configured_sns: BTreeSet<String>,
}
impl Config {
    pub fn effective(&self, serial: &str) -> &Policy {
        self.devices.get(serial).unwrap_or(&self.global)
    }
    pub(super) fn allows_sn(&self, serial: &str) -> bool {
        self.effective(serial)
            .allows_sn(self.configured_sns.contains(serial))
    }
}

fn printable(v: &str, max: usize) -> bool {
    !v.is_empty() && v.len() <= max && v.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn ploam_field(text: &str, hex: &str) -> Result<[u8; 10], String> {
    let mut bytes = [0; 10];
    if hex.is_empty() && printable(text, 10) {
        bytes[..text.len()].copy_from_slice(text.as_bytes());
    } else if text.is_empty() && hex.len() == 20 && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
    } else {
        return Err("configure one GPON PLOAM password: 1–10 printable ASCII bytes or exactly 20 hex digits".into());
    }
    Ok(bytes)
}

pub(crate) fn parse_policy(
    mode: &str,
    loid: &str,
    password: &str,
    ploam: &str,
    hex: &str,
    device: bool,
) -> Result<Option<Policy>, String> {
    Ok(Some(match mode {
        "" | "inherit" if device => return Ok(None),
        "disabled" => Policy::Disabled,
        "sn" => Policy::Sn,
        "loid" | "loid_password" => {
            if !printable(loid, 24) {
                return Err("authentication requires a printable ASCII LOID (1–24 bytes)".into());
            }
            if mode == "loid" {
                Policy::Loid(loid.as_bytes().into())
            } else {
                if !printable(password, 12) {
                    return Err("OMCI logical password must be 1–12 printable ASCII bytes".into());
                }
                Policy::LoidPassword {
                    loid: loid.as_bytes().into(),
                    password: password.as_bytes().into(),
                }
            }
        }
        "ploam_password" => Policy::PloamPassword(ploam_field(ploam, hex)?),
        "sn_ploam_password" => Policy::SnPloamPassword(ploam_field(ploam, hex)?),
        _ => return Err("invalid ONU auth_mode".into()),
    }))
}
