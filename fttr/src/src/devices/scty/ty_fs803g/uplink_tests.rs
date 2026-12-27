use super::*;
use crate::pon_engine::omci::{error::result_code, session::OmciTransport, wire::BaselineFrame};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

const PORT: u16 = 0x0100;
const OLD: u16 = 0x0103;
const GET_CTP: &[u8] = &[0xe0, 0];
const CTP_STUB: &[u8] = &[0, 0xe0, 0, 0, 0, 0, 0, 0];
const CTP_OWNED: &[u8] = &[0, 0xe0, 0, 1, 0, 0x80, 0, 3];
const CTP_FOREIGN: &[u8] = &[0, 0xe0, 0, 2, 0, 0x80, 0, 3];
const CREATE_CTP: &[u8] = &[1, 0, 0x80, 0, 3, 0x80, 0];

type Exchange = (u8, u16, u16, &'static [u8], &'static [u8]);

struct Script {
    steps: Arc<Mutex<VecDeque<Exchange>>>,
    pending: Option<BaselineFrame>,
}

impl OmciTransport for Script {
    fn send(&mut self, request: &BaselineFrame) -> io::Result<()> {
        let (action, class, instance, prefix, response) = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected OMCI request");
        assert_eq!(
            (request.message_type, request.class_id, request.instance_id),
            (action, class, instance)
        );
        assert!(request.payload.starts_with(prefix));
        let mut payload = [0; 32];
        payload[..response.len()].copy_from_slice(response);
        self.pending = Some(BaselineFrame::new(
            request.transaction_id,
            action - 0x20,
            class,
            instance,
            payload,
        ));
        Ok(())
    }

    fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
        Ok(self.pending.take())
    }
}

fn run(
    steps: &[Exchange],
    operation: impl FnOnce(&mut OmciSession) -> io::Result<()>,
) -> io::Result<()> {
    let steps = Arc::new(Mutex::new(steps.iter().copied().collect::<VecDeque<_>>()));
    let mut session = OmciSession::new(Script {
        steps: steps.clone(),
        pending: None,
    });
    let result = operation(&mut session);
    assert!(steps.lock().unwrap().is_empty(), "missing OMCI request");
    result
}

fn ctp_only(session: &mut OmciSession) -> io::Result<()> {
    ctp(PORT).ensure(
        session,
        PORT,
        &me::gem_ctp(PORT, TY_FS803G_TCONT, TY_FS803G_PRIO_QUEUE),
    )
}

#[test]
fn captured_zero_success_leads_to_one_create_and_verified_uplink() {
    const IW_OK: &[u8] = &[0, 0xf2, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1];
    const ANI_OK: &[u8] = &[0, 0xf0, 0, 0, 1, 6, 5, 1, 0];
    run(
        &[
            (0x49, ANI, PORT, &[0xf0, 0], &[0, 0xf0, 0]),
            (0x49, IW, PORT, &[0xf2, 0], &[0, 0xf2, 0]),
            (0x49, CTP, PORT, GET_CTP, CTP_STUB),
            (0x49, CTP, PORT, GET_CTP, CTP_STUB),
            (0x44, CTP, PORT, CREATE_CTP, &[0]),
            (0x49, CTP, PORT, GET_CTP, CTP_OWNED),
            (0x49, CTP, PORT, &[0x10, 0], &[0, 0x10, 0, 0x80, 0]),
            (0x49, IW, PORT, &[0xf2, 0], &[5]),
            (0x44, IW, PORT, &[1, 0, 1, 0, 1, 0, 0, 0, 1], &[0]),
            (0x49, IW, PORT, &[0xf2, 0], IW_OK),
            (0x49, ANI, PORT, &[0xf0, 0], &[0, 0xf0, 0]),
            (0x44, ANI, PORT, &[0, 1, 6, 5, 1, 0], &[0]),
            (0x49, ANI, PORT, &[0xf0, 0], ANI_OK),
        ],
        |session| {
            retire_previous(session, PORT, [PORT])?;
            configure(session, PORT)
        },
    )
    .unwrap();
}

#[test]
fn zero_profile_replies_are_recreated_and_verified() {
    const GAL_OK: &[u8] = &[0, 0x80, 0, 0, 48];
    const BRIDGE_OK: &[u8] = &[0, 0xe0, 0, 0, 1, 0];
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], &[0, 0x80, 0]),
            (0x44, GAL_PROFILE, 1, &[], &[0]),
            (0x49, GAL_PROFILE, 1, &[0x80, 0], GAL_OK),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], &[0, 0xe0, 0]),
            (0x44, BRIDGE_PROFILE, 1, &[], &[0]),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], BRIDGE_OK),
        ],
        ensure_profiles,
    )
    .unwrap();
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], GAL_OK),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], BRIDGE_OK),
        ],
        verify_profiles,
    )
    .unwrap();
}

#[test]
fn matching_profiles_are_reused_without_create() {
    const GAL_OK: &[u8] = &[0, 0x80, 0, 0, 48];
    const BRIDGE_OK: &[u8] = &[0, 0xe0, 0, 0, 1, 0];
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], GAL_OK),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], BRIDGE_OK),
        ],
        ensure_profiles,
    )
    .unwrap();
}

#[test]
fn foreign_profile_or_missing_readback_blocks_commit() {
    // A non-zero profile that differs from the legacy definition is foreign:
    // do not create over or delete it.
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], &[0, 0x80, 0, 0, 48]),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], &[0, 0xe0, 0, 0, 1, 1]),
        ],
        ensure_profiles,
    )
    .unwrap_err();
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], &[0, 0x80, 0]),
            (0x44, GAL_PROFILE, 1, &[], &[0]),
            (0x49, GAL_PROFILE, 1, &[0x80, 0], &[0, 0x80, 0]),
        ],
        ensure_profiles,
    )
    .unwrap_err();
    run(
        &[
            (0x49, GAL_PROFILE, 1, &[0x80, 0], &[0, 0x80, 0, 0, 48]),
            (0x49, BRIDGE_PROFILE, 1, &[0xe0, 0], &[0, 0xe0, 0]),
        ],
        verify_profiles,
    )
    .unwrap_err();
}

#[test]
fn create_collision_requires_fresh_exact_binding_and_never_deletes() {
    for (readback, accepted) in [(CTP_OWNED, true), (CTP_STUB, false), (CTP_FOREIGN, false)] {
        let result = run(
            &[
                (0x49, CTP, PORT, GET_CTP, &[5]),
                (0x44, CTP, PORT, CREATE_CTP, &[7]),
                (0x49, CTP, PORT, GET_CTP, readback),
            ],
            ctp_only,
        );
        assert_eq!(result.is_ok(), accepted);
    }
}

#[test]
fn successful_create_with_stub_readback_stops_before_iw() {
    run(
        &[
            (0x49, CTP, PORT, GET_CTP, CTP_STUB),
            (0x44, CTP, PORT, CREATE_CTP, &[0]),
            (0x49, CTP, PORT, GET_CTP, CTP_STUB),
        ],
        |session| configure(session, PORT),
    )
    .unwrap_err();
}

#[test]
fn foreign_and_partial_ctps_or_mask_errors_never_authorize_create() {
    for reply in [
        CTP_FOREIGN,
        &[0, 0xe0, 0, 0, 0, 0x80, 0, 0],
        &[0, 0x80, 0],
        &[4],
        &[6],
        &[9],
    ] {
        let error = run(&[(0x49, CTP, PORT, GET_CTP, reply)], ctp_only).unwrap_err();
        if reply[0] != 0 {
            assert_eq!(result_code(&error), Some(reply[0]));
        }
    }
}

#[test]
fn slot_move_checks_ownership_then_deletes_dependencies_in_order() {
    const GET_ANI: &[u8] = &[0xf0, 0];
    const GET_IW: &[u8] = &[0xf2, 0];
    const GET_FILTER: &[u8] = &[0xe0, 0];
    let preflight = [
        (0x49, ANI, PORT, GET_ANI, &[5][..]),
        (0x49, IW, PORT, GET_IW, &[0, 0xf2, 0]),
        (0x49, CTP, PORT, GET_CTP, CTP_STUB),
        (0x49, ANI, OLD, GET_ANI, &[0, 0xf0, 0, 0, 1, 6, 5, 1, 3]),
        (
            0x49,
            IW,
            OLD,
            GET_IW,
            &[0, 0xf2, 0, 1, 3, 1, 0, 1, 0, 0, 0, 1],
        ),
    ];
    let retire = |session: &mut OmciSession| retire_previous(session, PORT, [PORT, OLD]);
    let mut foreign = preflight.to_vec();
    foreign.push((0x49, CTP, OLD, GET_CTP, CTP_FOREIGN));
    run(&foreign, retire).unwrap_err(); // No DELETE, not even for the proven ANI.

    let mut owned = preflight.to_vec();
    owned.push((0x49, CTP, OLD, GET_CTP, &[0, 0xe0, 0, 1, 3, 0x80, 0, 3]));
    const NONDEFAULT_FILTER: [u8; 29] = {
        let mut reply = [0; 29];
        reply[1] = 0xe0;
        reply[28] = 1; // NumberOfEntries alone is sufficient to block retirement.
        reply
    };
    let mut protected = owned.clone();
    protected.push((0x49, FILTER, OLD, GET_FILTER, &NONDEFAULT_FILTER));
    run(&protected, retire).unwrap_err();

    owned.extend([
        (0x49, FILTER, OLD, GET_FILTER, &[0, 0xe0, 0][..]),
        (0x46, FILTER, OLD, &[][..], &[0]),
        (0x46, ANI, OLD, &[], &[0]),
        (0x49, ANI, OLD, GET_ANI, &[0, 0xf0, 0]),
        (0x46, IW, OLD, &[], &[0]),
        (0x49, IW, OLD, GET_IW, &[5]),
        (0x46, CTP, OLD, &[], &[0]),
        (0x49, CTP, OLD, GET_CTP, CTP_STUB),
    ]);
    run(&owned, retire).unwrap();
}
