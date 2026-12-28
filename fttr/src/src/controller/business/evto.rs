//! Shared ITU-T G.988 §9.3.13 ME 171 (`ExtendedVlanTaggingOperationConfigurationData`)
//! transparent pass-through table helpers.
//!
//! Each entry in attribute 6 (`ReceivedFrameVlanTaggingOperationTable`, mask `0x0400`)
//! is 16 bytes (four big-endian `u32` words: outer filter, inner filter, outer treatment,
//! inner treatment):
//! - Untagged frames (`0xF800_0000`, `0xF800_0000`) -> remove 0 tags, do not add (`0x000F_0000`, `0x000F_0000`)
//! - Single-tagged frames (`0xF800_0000`, `0xE800_0000`) -> pass through unchanged
//! - Double-tagged frames (`0xE800_0000`, `0xE800_0000`) -> pass through unchanged

use super::{EntityProof, ProfileProtection, WriteOutcome};
use crate::pon_engine::omci::{
    attributes::AttributeValue as V,
    error::{omci_result, result_code},
    OmciSession,
};
use std::io;

/// Policy for applying the three standard G.988 §9.3.13 transparent pass-through rules
/// to ME 171 attribute 6 (`ReceivedFrameVlanTaggingOperationTable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvtoTablePolicy {
    /// Only write the 3 transparent rows when the existing table is completely empty;
    /// preserve any pre-existing factory/OLT table untouched.
    PreserveExisting,
    /// Preserve unrelated existing rows and append any missing transparent rows,
    /// then read back the full table and confirm all 3 rules are present.
    MergeMissing,
}

/// Verified outcome of [`apply_transparent_evto_table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvtoOutcome {
    /// Existing non-empty table was preserved under [`EvtoTablePolicy::PreserveExisting`].
    PreservedExisting { bytes: usize },
    /// Empty table was populated with the 3 standard transparent rows and verified by readback.
    AppliedTransparent { bytes: usize },
    /// Missing transparent rows were added (or already present) and verified by readback.
    MergedTransparent { bytes: usize, rows_written: usize },
}

/// Returns the 3 canonical 16-byte transparent pass-through rows for ME 171 attr 6
/// per ITU-T G.988 §9.3.13 (untagged, single-tagged, and double-tagged pass-through).
pub fn transparent_evto_rules() -> [[u8; 16]; 3] {
    let specs = [
        (0xf800_0000u32, 0xf800_0000u32),
        (0xf800_0000, 0xe800_0000),
        (0xe800_0000, 0xe800_0000),
    ];
    let mut out = [[0u8; 16]; 3];
    for (slot, (outer, inner)) in out.iter_mut().zip(specs) {
        slot[0..4].copy_from_slice(&outer.to_be_bytes());
        slot[4..8].copy_from_slice(&inner.to_be_bytes());
        slot[8..12].copy_from_slice(&0x000f_0000u32.to_be_bytes());
        slot[12..16].copy_from_slice(&0x000f_0000u32.to_be_bytes());
    }
    out
}

fn validate_row_alignment(table: &[u8]) -> io::Result<()> {
    if table.len() % 16 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ME 171 EVTO table length {} is not a multiple of 16-byte rows",
                table.len()
            ),
        ));
    }
    Ok(())
}

/// Configure downstream mode and transparent rows only for an empty EVTO.
/// The downstream mode is part of an existing VLAN policy too.
pub(crate) fn configure_transparent_evto_if_empty(
    session: &mut OmciSession,
    instance: u16,
) -> io::Result<EvtoOutcome> {
    let before = session.get_table(171, instance, 0x0400)?;
    if !before.is_empty() {
        return Ok(EvtoOutcome::PreservedExisting {
            bytes: before.len(),
        });
    }

    let mode = [(5, V::number(1))];
    let unsupported = |error: &io::Error| {
        matches!(result_code(error), Some(2 | 3))
            || omci_result(error).is_some_and(|r| r.result == 9 && r.unsupported_mask == 0x0800)
    };
    let result = session
        .set_attributes(171, instance, &mode)
        .and_then(|()| session.verify_attributes(171, instance, &mode));
    match result {
        Ok(()) => {}
        Err(error) if unsupported(&error) => {
            println!("EVTO_DOWNSTREAM_MODE_UNSUPPORTED instance={instance:04x}: {error}");
        }
        Err(error) => return Err(error),
    }
    populate_empty_table(session, instance, &transparent_evto_rules())
}

fn populate_empty_table(
    session: &mut OmciSession,
    instance: u16,
    rules: &[[u8; 16]; 3],
) -> io::Result<EvtoOutcome> {
    for (index, row) in rules.iter().enumerate() {
        session
            .set_attributes(171, instance, &[(6, V::octets(row))])
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("EVTO SET instance={instance:04x} row={index}: {error}"),
                )
            })?;
    }
    let after = session.get_table(171, instance, 0x0400)?;
    if after.as_slice() != rules.as_flattened() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("EVTO transparent table readback differs instance={instance:04x}"),
        ));
    }
    Ok(EvtoOutcome::AppliedTransparent { bytes: after.len() })
}

/// Applies the standard G.988 §9.3.13 transparent pass-through rules to ME 171
/// `instance` according to `policy` and verifies full table readback via GET NEXT.
pub fn apply_transparent_evto_table(
    session: &mut OmciSession,
    instance: u16,
    policy: EvtoTablePolicy,
) -> io::Result<EvtoOutcome> {
    let before = session.get_table(171, instance, 0x0400)?;
    let rules = transparent_evto_rules();

    match policy {
        EvtoTablePolicy::PreserveExisting => {
            if !before.is_empty() {
                return Ok(EvtoOutcome::PreservedExisting {
                    bytes: before.len(),
                });
            }
            populate_empty_table(session, instance, &rules)
        }
        EvtoTablePolicy::MergeMissing => {
            validate_row_alignment(&before)?;
            let mut rows_written = 0usize;
            for (index, row) in rules.iter().enumerate() {
                if before.chunks_exact(16).any(|existing| existing == row) {
                    continue;
                }
                session
                    .set_attributes(171, instance, &[(6, V::octets(row))])
                    .map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("EVTO SET instance={instance:04x} row={index}: {error}"),
                        )
                    })?;
                rows_written += 1;
            }
            let after = session.get_table(171, instance, 0x0400)?;
            validate_row_alignment(&after)?;
            if !rules
                .iter()
                .all(|row| after.chunks_exact(16).any(|existing| existing == row))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("EVTO readback missing transparent rules instance={instance:04x}"),
                ));
            }
            Ok(EvtoOutcome::MergedTransparent {
                bytes: after.len(),
                rows_written,
            })
        }
    }
}

/// Ensure an ME 171 EVTO instance with the requested protection semantics.
pub(crate) fn ensure_evto(
    session: &mut OmciSession,
    instance: u16,
    association: u8,
    pointer: u16,
    protection: ProfileProtection,
) -> io::Result<WriteOutcome> {
    let attributes = super::evto(association, pointer);
    EntityProof::new(171, instance, &attributes, &[1, 7])?.ensure(session, protection)
}

/// Enable downstream transparent mode on a verified EVTO and verify readback.
pub(crate) fn set_evto_downstream_transparent(
    session: &mut OmciSession,
    instance: u16,
) -> io::Result<()> {
    let mode = [(5, V::number(1))];
    session.set_attributes(171, instance, &mode)?;
    session.verify_attributes(171, instance, &mode)
}

/// Ensure a transparent ME 171 EVTO, enable downstream transparent mode, and
/// optionally apply a transparent table policy.
pub(crate) fn ensure_transparent_evto(
    session: &mut OmciSession,
    instance: u16,
    association: u8,
    pointer: u16,
    protection: ProfileProtection,
    table_policy: Option<EvtoTablePolicy>,
) -> io::Result<Option<EvtoOutcome>> {
    ensure_evto(session, instance, association, pointer, protection)?;
    set_evto_downstream_transparent(session, instance)?;
    match table_policy {
        Some(policy) => apply_transparent_evto_table(session, instance, policy).map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pon_engine::omci::{session::OmciTransport, wire::BaselineFrame};
    use std::collections::VecDeque;

    struct Script {
        replies: VecDeque<(u8, [u8; 32])>,
        pending: Option<BaselineFrame>,
    }

    impl OmciTransport for Script {
        fn send(&mut self, request: &BaselineFrame) -> io::Result<()> {
            let (kind, payload) = self.replies.pop_front().expect("unexpected OMCI operation");
            assert_eq!(request.message_type, kind);
            self.pending = Some(BaselineFrame::new(
                request.transaction_id,
                (kind & !0x40) | 0x20,
                request.class_id,
                request.instance_id,
                payload,
            ));
            Ok(())
        }
        fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
            Ok(self.pending.take())
        }
    }

    fn table_replies(table: &[u8]) -> Vec<(u8, [u8; 32])> {
        let mut payload = [0u8; 32];
        payload[1..3].copy_from_slice(&0x0400u16.to_be_bytes());
        payload[3..7].copy_from_slice(&(table.len() as u32).to_be_bytes());
        let mut replies = vec![(0x49, payload)];
        for chunk in table.chunks(29) {
            let mut payload = [0u8; 32];
            payload[1..3].copy_from_slice(&0x0400u16.to_be_bytes());
            payload[3..3 + chunk.len()].copy_from_slice(chunk);
            replies.push((0x5a, payload));
        }
        replies
    }

    fn session(replies: Vec<(u8, [u8; 32])>) -> OmciSession {
        OmciSession::new(Script {
            replies: replies.into(),
            pending: None,
        })
    }

    #[test]
    fn preserve_existing_leaves_non_empty_table_untouched() {
        let existing = [0xAAu8; 16];
        let outcome = apply_transparent_evto_table(
            &mut session(table_replies(&existing)),
            0x0201,
            EvtoTablePolicy::PreserveExisting,
        )
        .unwrap();
        assert_eq!(outcome, EvtoOutcome::PreservedExisting { bytes: 16 });
        let outcome =
            configure_transparent_evto_if_empty(&mut session(table_replies(&existing)), 0x0201)
                .unwrap();
        assert_eq!(outcome, EvtoOutcome::PreservedExisting { bytes: 16 });
    }

    #[test]
    fn configure_empty_table_tolerates_unsupported_mode_but_not_busy() {
        for result in [2, 6] {
            let mut replies = table_replies(&[]);
            let mut mode = [0; 32];
            mode[0] = result;
            replies.push((0x48, mode));
            if result == 2 {
                replies.extend([(0x48, [0; 32]); 3]);
                replies.extend(table_replies(transparent_evto_rules().as_flattened()));
            }
            let outcome = configure_transparent_evto_if_empty(&mut session(replies), 0x0201);
            if result == 2 {
                assert_eq!(
                    outcome.unwrap(),
                    EvtoOutcome::AppliedTransparent { bytes: 48 }
                );
            } else {
                assert_eq!(result_code(&outcome.unwrap_err()), Some(6));
            }
        }
    }

    #[test]
    fn merge_missing_skips_present_rows_and_verifies_readback() {
        let all: Vec<u8> = transparent_evto_rules().concat();
        let mut replies = table_replies(&all);
        replies.extend(table_replies(&all));
        let outcome = apply_transparent_evto_table(
            &mut session(replies),
            0x0201,
            EvtoTablePolicy::MergeMissing,
        )
        .unwrap();
        assert_eq!(
            outcome,
            EvtoOutcome::MergedTransparent {
                bytes: 48,
                rows_written: 0
            }
        );

        // Missing all 3 rows, ONU accepts SETs but returns empty readback -> fails.
        let mut replies = table_replies(&[]);
        replies.extend([(0x48, [0; 32]); 3]);
        replies.extend(table_replies(&[]));
        let err = apply_transparent_evto_table(
            &mut session(replies),
            0x0201,
            EvtoTablePolicy::MergeMissing,
        )
        .unwrap_err();
        assert!(err.to_string().contains("missing transparent rules"));
    }
}
