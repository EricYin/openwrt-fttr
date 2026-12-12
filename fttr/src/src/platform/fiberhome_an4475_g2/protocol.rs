//! FSL protocol shared with local diagnostic clients.
pub use fttr_core::fiberhome::protocol::*;

#[cfg(test)]
mod tests {
    use super::super::test_support::{read, write, Mock, Script};
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    #[test]
    fn downstream_uses_separate_registers_and_disables_tx_before_fec_failure() {
        let steps = vec![
            read(DS_FEC_CONFIG, 0xa0),
            write(DS_FEC_CONFIG, &[0xa1]),
            read(DS_FEC_CONFIG, 0xa1),
            read(OPT_CONFIG, 0x90),
            write(OPT_CONFIG, &[0x80]),
            read(OPT_CONFIG, 0x80),
            read(OPT_CONFIG, 0x80),
            read(DS_FEC_CONFIG, 0xa1),
            read(OPT_CONFIG, 0x80),
            write(OPT_CONFIG, &[0x90]),
            read(OPT_CONFIG, 0x90),
            read(DS_FEC_CONFIG, 0xa1),
        ];
        let script = Rc::new(RefCell::new(Script {
            steps: steps.into(),
            fail_at: 12,
            ..Script::default()
        }));
        let mut fsl = Fsl::new(Mock(script.clone()));
        let actual = fsl.set_downstream(true, true).unwrap();
        assert_eq!(
            (actual.tx_enabled, actual.fec_enabled, actual.raw),
            (Some(true), Some(true), Some(0x80))
        );
        assert!(fsl.set_downstream(false, false).is_err());
        assert!(script.borrow().steps.is_empty());
    }
}
