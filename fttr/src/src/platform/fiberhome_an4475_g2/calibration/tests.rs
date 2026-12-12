use super::*;

// Synthetic fixtures with header and payload CRCs calculated independently.
fn fixture(native: bool) -> Vec<u8> {
    let (chip, crc): (u8, u32) = if native {
        (0x27, 0x697c_4aff)
    } else {
        (0x26, 0xe73e_fbc1)
    };
    let mut bytes = vec![0; TABLE_BYTES];
    bytes[0x30] = chip;
    bytes[0x70..0x74].copy_from_slice(&(PAYLOAD_BYTES as u32).to_le_bytes());
    bytes[0x74..0x78].copy_from_slice(&0x9380_eb30_u32.to_le_bytes());
    bytes[0x78..0x7c].copy_from_slice(&(HEADER_BYTES as u32).to_le_bytes());
    bytes[0x7c..0x80].copy_from_slice(&crc.to_le_bytes());
    for (index, byte) in bytes[HEADER_BYTES..].iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    bytes
}

#[test]
fn native_metadata_rejects_wrong_chip_and_corruption_without_exposing_payload() {
    let wrong_chip = table_info(Ok(fixture(false)));
    assert!(!wrong_chip.valid);
    assert!(wrong_chip.error.unwrap().contains("discriminator mismatch"));
    let mut bytes = fixture(true);
    let metadata = table_info(Ok(bytes.clone()));
    assert!(metadata.valid);
    assert_eq!(metadata.chip_id, Some(0x27));
    assert_eq!(metadata.size, 2048);
    let json = serde_json::to_value(&metadata).unwrap();
    assert!(json.get("data").is_none());
    assert!(json.get("payload").is_none());
    bytes[0x100] ^= 1;
    let corrupt = table_info(Ok(bytes));
    assert!(!corrupt.valid);
    assert!(corrupt.error.unwrap().contains("payload CRC"));
    let missing = table_info(Err(io::Error::new(
        io::ErrorKind::NotFound,
        "missing source",
    )));
    assert!(!missing.valid);
    assert!(missing.sha256.is_none());
}

#[test]
fn source_programming_and_final_cancellation_failures_invalidate_previous_success() {
    use std::cell::Cell;
    let state = Mutex::new(NativeCalibrationApplication::default());
    for failure in 0..4 {
        // Establish a real successful receipt before each failure, then ensure
        // neither stale success nor its hash/write count survives the attempt.
        apply_with(
            &state,
            || Ok(fixture(true)),
            |_, check| check(),
            &mut || Ok(()),
        )
        .unwrap();
        assert!(state.lock().unwrap().applied);
        let cancelled = Cell::new(false);
        let programmed = Cell::new(false);
        let result = apply_with(
            &state,
            || {
                if failure == 0 {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "source unavailable",
                    ))
                } else {
                    Ok(fixture(failure != 3))
                }
            },
            |_, check| {
                programmed.set(true);
                check()?;
                if failure == 1 {
                    Err(io::Error::other("I2C write failed"))
                } else {
                    cancelled.set(true);
                    Ok(())
                }
            },
            &mut || {
                if cancelled.get() {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "stopping after last write",
                    ))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(programmed.get(), matches!(failure, 1 | 2));
        let receipt = state.lock().unwrap();
        assert!(!receipt.applied);
        assert!(receipt.sha256.is_none());
        assert_eq!(receipt.register_writes, 0);
        assert!(!receipt.live_signature_verified);
        assert!(receipt.error.is_some());
    }
}
