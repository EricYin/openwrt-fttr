//! Committed optical settings shared by local diagnostics and the daemon.
use crate::config::{self, UciSession, View};
use std::{io, path::Path};

const CONFIG: &str = "/etc/config/fttr";

pub fn load_enabled() -> io::Result<bool> {
    load_settings_from(Path::new(CONFIG)).map(|settings| settings.enabled)
}

pub fn load_settings_from(path: &Path) -> io::Result<fttr_api::OpticalSettings> {
    if !path.exists() {
        return parse_settings("");
    }
    load_session(&mut UciSession::new(path)?)
}

pub fn load_session(session: &mut UciSession) -> io::Result<fttr_api::OpticalSettings> {
    let view = config::export(&mut session.uci, &session.package).map_err(io::Error::other)?;
    settings_from_view(&view)
}

pub fn parse_settings(text: &str) -> io::Result<fttr_api::OpticalSettings> {
    settings_from_view(&View::parse(text).map_err(io::Error::other)?)
}

pub fn settings_from_view(view: &View) -> io::Result<fttr_api::OpticalSettings> {
    let mut seen = false;
    use fttr_api::uci_defaults::optical;
    let mut settings = fttr_api::OpticalSettings {
        enabled: optical::ENABLED,
        downstream_tx_enabled: optical::DOWNSTREAM_TX_ENABLED,
        fec_enabled: optical::FEC_ENABLED,
    };
    for section in &view.sections {
        let name = section.name.as_deref();
        if section.kind == "optical" {
            if seen || name != Some("optical") {
                return Err(io::Error::other(
                    "expected one named config optical 'optical' section",
                ));
            }
            seen = true;
        } else if name == Some("optical") {
            return Err(io::Error::other("fttr.optical has the wrong section type"));
        }
        for option in &section.options {
            if section.kind == "provisioning"
                && matches!(
                    option.key.as_str(),
                    "fec_enabled" | "downstream_tx_enabled" | "downstream_fec_enabled"
                )
            {
                return Err(io::Error::other(
                    "optical controls must be configured in fttr.optical, not provisioning",
                ));
            }
            if section.kind == "optical" {
                let key = option.key.as_str();
                if key == "fpga_firmware_source" {
                    if option.is_list
                        || !matches!(option.value.as_str(), "auto" | "file" | "factory")
                    {
                        return Err(io::Error::other(
                            "fttr.optical.fpga_firmware_source must be auto, file, or factory",
                        ));
                    }
                    continue;
                }
                if key == "fpga_ciphertext" {
                    if option.is_list {
                        return Err(io::Error::other(
                            "fttr.optical.fpga_ciphertext must be a single string option",
                        ));
                    }
                    continue;
                }
                let value = match (option.is_list, option.value.as_str()) {
                    (false, "1") => true,
                    (false, "0") => false,
                    _ => {
                        return Err(io::Error::other(format!(
                            "fttr.optical.{key} must be 0 or 1"
                        )))
                    }
                };
                match key {
                    "enabled" => settings.enabled = value,
                    "downstream_tx_enabled" => settings.downstream_tx_enabled = value,
                    "fec_enabled" => settings.fec_enabled = value,
                    _ => {
                        return Err(io::Error::other(format!(
                            "unsupported optical option {key}"
                        )))
                    }
                }
            }
        }
    }
    Ok(settings)
}
