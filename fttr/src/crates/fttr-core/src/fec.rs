//! Wire request for the legacy downstream FEC diagnostic.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub onu_id: u8,
    pub serial: String,
    pub generation: u64,
    pub ani: u16,
    #[serde(default)]
    pub create_pm: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_create_is_explicit_and_unknown_fields_rejected() {
        let raw = r#"{"onu_id":7,"serial":"<ONU_A_SN>","generation":3,"ani":1}"#;
        let command: Command = serde_json::from_str(raw).unwrap();
        assert!(!command.create_pm);
        assert_eq!(
            serde_json::to_string(&command).unwrap(),
            r#"{"onu_id":7,"serial":"<ONU_A_SN>","generation":3,"ani":1,"create_pm":false}"#
        );
        assert!(serde_json::from_str::<Command>(
            r#"{"onu_id":7,"serial":"<ONU_A_SN>","generation":3,"ani":1,"unknown":1}"#
        )
        .is_err());
    }
}
