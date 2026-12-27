//! ITU-T G.988 QoS & Priority Queue pointer resolution for GEM Port Network CTP (ME 268).
//!
//! References:
//! - ITU-T G.988 (11/2022) + Amd.2 (05/2025)
//!   <https://www.itu.int/rec/T-REC-G.988-202505-I!Amd2/en>
//!   - §9.1.1 (ME 256 ONU-G, attr 4 `TrafficManagementOption`):
//!     - `0`: Priority controlled → ME 268 attr 4 points to an upstream ME 277 Priority Queue.
//!     - `1`: Rate controlled → ME 268 attr 4 points to the ME 262 T-CONT.
//!     - `2`: Priority and rate controlled → ME 268 attr 4 points to an upstream ME 277 Priority Queue.
//!   - §9.2.2 (ME 262 T-CONT): binds an Alloc-ID (`0x00FF` / `0xFFFF` = unassigned).
//!   - §9.2.3 (ME 268 GEM port network CTP):
//!     - attr 2 `TContPointer` → ME 262 instance
//!     - attr 4 `TrafficManagementPointerForUpstream` → ME 277 or ME 262 depending on ME 256 attr 4
//!     - attr 7 `PriorityQueuePointerForDownStream` → downstream ME 277 or null (`0x0000`) when
//!       the ONU determines downstream queuing via another mechanism (e.g. bridge / VEIP / p-bits).
//!   - §9.2.10 (ME 277 Priority queue):
//!     - Upstream queues have entity ID MSB = 1 (`entity_id >= 0x8000`); downstream queues have MSB = 0.
//!     - If attr 7 `TrafficSchedulerPointer` is non-null (`!= 0x0000 && != 0xFFFF`), T-CONT ownership
//!       is determined by walking ME 278 (`TrafficScheduler`) rather than `RelatedPort` alone.
//!     - Otherwise, `RelatedPort[31:16]` carries the owning T-CONT ME ID (upstream) or UNI ME ID
//!       (downstream), and `RelatedPort[15:0]` carries the relative priority.
//!   - §9.2.11 (ME 278 Traffic scheduler):
//!     - attr 1 `TContPointer`, attr 2 `TrafficSchedulerPointer` (hierarchical scheduling).

use super::{
    attributes::AttributeValue,
    error::is_explicitly_unsupported,
    mib::{DecodedEntity, MibReport},
    OmciSession,
};
use std::{collections::BTreeSet, io};

/// Null pointer sentinel values in G.988 pointer attributes (§9.2.10, §9.2.11).
pub const NULL_POINTER_ZERO: u16 = 0x0000;
pub const NULL_POINTER_FFFF: u16 = 0xFFFF;

/// Maximum ME 278 hierarchical scheduler chain depth before declaring a cycle/invalid chain.
const MAX_SCHEDULER_DEPTH: usize = 8;

#[inline]
pub const fn is_null_pointer(ptr: u16) -> bool {
    ptr == NULL_POINTER_ZERO || ptr == NULL_POINTER_FFFF
}

/// Tri-state attribute lookup distinguishing a decoded value from an explicit
/// ONU "unsupported/absent" reply vs an unqueried attribute (never conflating
/// transient OMCI errors like `DeviceBusy` with a null pointer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrRead<T> {
    Present(T),
    /// ONU explicitly reported `UnknownEntity` (4), `UnknownInstance` (5), or
    /// `AttributeFailedOrUnknown` (9) with `unsupported_mask != 0`.
    Unsupported,
    /// Not present in MIB and no live session was provided to query it.
    NotQueried,
}

/// ITU-T G.988 §9.1.1 ME 256 (`ONU-G`) attribute 4: `TrafficManagementOption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrafficManagementOption {
    /// `0`: Priority controlled (ME 268 attr 4 points to upstream ME 277 Priority Queue).
    PriorityControlled = 0,
    /// `1`: Rate controlled (ME 268 attr 4 points to ME 262 T-CONT).
    RateControlled = 1,
    /// `2`: Priority and rate controlled (ME 268 attr 4 points to upstream ME 277 Priority Queue).
    PriorityAndRateControlled = 2,
}

impl TrafficManagementOption {
    pub fn from_raw(raw: u32) -> io::Result<Self> {
        match raw {
            0 => Ok(Self::PriorityControlled),
            1 => Ok(Self::RateControlled),
            2 => Ok(Self::PriorityAndRateControlled),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported G.988 ME 256 TrafficManagementOption={other}"),
            )),
        }
    }

    /// True when ME 268 attr 4 must point to an upstream ME 277 Priority Queue (modes 0 and 2).
    pub const fn uses_upstream_priority_queue(self) -> bool {
        matches!(
            self,
            Self::PriorityControlled | Self::PriorityAndRateControlled
        )
    }
}

/// How ME 268 attr 4 (`TrafficManagementPointerForUpstream`) was derived from the ONU MIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTmResolution {
    /// G.988 §9.1.1 mode 1 (`RateControlled`): attr 4 points directly to the T-CONT.
    RateControlledTcont(u16),
    /// G.988 §9.2.10: attr 4 points to an upstream ME 277 whose `RelatedPort[31:16] == tcont_id`.
    PriorityQueueDirectRelatedPort { queue_id: u16, priority: u16 },
    /// G.988 §9.2.10–§9.2.11: attr 4 points to an upstream ME 277 linked via ME 278 scheduler(s).
    PriorityQueueViaScheduler {
        queue_id: u16,
        scheduler_chain: Vec<u16>,
        priority: u16,
    },
}

/// How ME 268 attr 7 (`PriorityQueuePointerForDownStream`) was selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownstreamQueueResolution {
    /// G.988 §9.2.3 & §9.2.10: null pointer (`0x0000`) when the ONU selects downstream queuing
    /// via MAC bridging / p-bit mapping or when a VEIP does not expose downstream queues.
    NullBridged { reason: &'static str },
    /// Explicit downstream ME 277 (`entity_id < 0x8000`) bound to a single PPTP UNI.
    DedicatedUniQueue {
        uni_id: u16,
        queue_id: u16,
        priority: u16,
    },
}

/// Resolved ITU-T G.988 §9.2.3 ME 268 traffic-management and queue pointers.
///
/// Tracks BOTH the preferred pointer for new creations/repairs AND the full set of
/// compatible pointers for the same T-CONT / UNI so existing valid GEM CTPs are
/// preserved without unnecessary attribute churn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GemQueuePlan {
    pub traffic_management_option: TrafficManagementOption,
    pub tcont_id: u16,
    pub upstream_tm_pointer: u16,
    pub compatible_upstream_tm_pointers: BTreeSet<u16>,
    pub upstream_resolution: UpstreamTmResolution,
    pub downstream_queue_pointer: u16,
    pub compatible_downstream_queue_pointers: BTreeSet<u16>,
    /// Live or uploaded RelatedPort positively identifies a different UNI.
    pub other_uni_queue_pointers: BTreeSet<u16>,
    pub downstream_resolution: DownstreamQueueResolution,
}

impl GemQueuePlan {
    /// True when `current` is already a valid ME 268 attr 4 pointer for this T-CONT.
    pub fn is_compatible_upstream_tm(&self, current: u16) -> bool {
        self.compatible_upstream_tm_pointers.contains(&current)
    }

    /// True when `current` is already a valid ME 268 attr 7 downstream queue pointer.
    pub fn is_compatible_downstream_queue(&self, current: u16) -> bool {
        self.compatible_downstream_queue_pointers.contains(&current)
    }

    pub fn should_replace_downstream_queue(&self, current: u16) -> bool {
        self.downstream_queue_pointer != NULL_POINTER_ZERO
            && !self.is_compatible_downstream_queue(current)
            && (current & 0x8000 != 0 && current != 0xffff
                || self.other_uni_queue_pointers.contains(&current))
    }
}

fn mib_unsigned(entity: &DecodedEntity, index: u8) -> Option<u32> {
    entity
        .attributes
        .iter()
        .find(|attr| attr.definition.index == index)
        .and_then(|attr| attr.value.as_ref())
        .and_then(AttributeValue::unsigned)
}

fn find_entity(mib: &MibReport, class_id: u16, entity_id: u16) -> Option<&DecodedEntity> {
    mib.entities
        .iter()
        .find(|e| e.class_id == class_id && e.entity_id == entity_id)
}

/// Reads a single unsigned attribute via OMCI GET.
///
/// Only explicit absence/unsupported result codes (`UnknownEntity=4`,
/// `UnknownInstance=5`, or `AttributeFailedOrUnknown=9` with `unsupported_mask != 0`)
/// map to [`AttrRead::Unsupported`]. Transient or processing errors such as
/// `DeviceBusy` (6) or `CommandProcessingError` (1) are propagated instead of being
/// conflated with an absent/null pointer.
fn read_single_unsigned(
    session: &mut OmciSession,
    class_id: u16,
    entity_id: u16,
    index: u8,
) -> io::Result<AttrRead<u32>> {
    match session.read_attributes(class_id, entity_id, &[index]) {
        Ok(block) => match block
            .attributes
            .first()
            .and_then(|attr| attr.value.unsigned())
        {
            Some(value) => Ok(AttrRead::Present(value)),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "OMCI GET class={class_id} instance={entity_id:04x} attr={index} missing value"
                ),
            )),
        },
        Err(err) if is_explicitly_unsupported(&err) => Ok(AttrRead::Unsupported),
        Err(err) => Err(err),
    }
}

fn lookup_unsigned(
    mib: &MibReport,
    session: Option<&mut OmciSession>,
    class_id: u16,
    entity_id: u16,
    index: u8,
) -> io::Result<AttrRead<u32>> {
    if let Some(raw) = find_entity(mib, class_id, entity_id).and_then(|e| mib_unsigned(e, index)) {
        return Ok(AttrRead::Present(raw));
    }
    match session {
        Some(sess) => read_single_unsigned(sess, class_id, entity_id, index),
        None => Ok(AttrRead::NotQueried),
    }
}

fn lookup_u16(
    mib: &MibReport,
    session: Option<&mut OmciSession>,
    class_id: u16,
    entity_id: u16,
    index: u8,
) -> io::Result<AttrRead<u16>> {
    match lookup_unsigned(mib, session, class_id, entity_id, index)? {
        AttrRead::Present(v) => Ok(AttrRead::Present(u16::try_from(v).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("OMCI pointer overflow class={class_id} attr={index} val={v}"),
            )
        })?)),
        AttrRead::Unsupported => Ok(AttrRead::Unsupported),
        AttrRead::NotQueried => Ok(AttrRead::NotQueried),
    }
}

/// Reads ME 256 (`ONU-G`) attr 4 (`TrafficManagementOption`) from the uploaded MIB,
/// falling back to a targeted OMCI GET when the MIB upload omitted that attribute.
pub fn read_traffic_management_option(
    mib: &MibReport,
    session: Option<&mut OmciSession>,
) -> io::Result<TrafficManagementOption> {
    match lookup_unsigned(mib, session, 256, 0, 4)? {
        AttrRead::Present(raw) => TrafficManagementOption::from_raw(raw),
        AttrRead::Unsupported | AttrRead::NotQueried => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "ME 256 (ONU-G) TrafficManagementOption (attr 4) unavailable in MIB and GET",
        )),
    }
}

/// Resolves the owning T-CONT ME ID of a ME 278 (`TrafficScheduler`) by walking
/// its `TContPointer` (attr 1) and parent `TrafficSchedulerPointer` (attr 2)
/// per ITU-T G.988 §9.2.11.
fn resolve_scheduler_tcont(
    mib: &MibReport,
    mut session: Option<&mut OmciSession>,
    start_scheduler: u16,
) -> io::Result<Option<(u16, Vec<u16>)>> {
    let mut visited = BTreeSet::new();
    let mut chain = Vec::new();
    let mut current = start_scheduler;

    while !is_null_pointer(current) {
        if chain.len() >= MAX_SCHEDULER_DEPTH || !visited.insert(current) {
            return Ok(None);
        }
        chain.push(current);

        let tcont_ptr = lookup_u16(mib, session.as_deref_mut(), 278, current, 1)?;
        if let AttrRead::Present(tcont) = tcont_ptr {
            if !is_null_pointer(tcont) {
                return Ok(Some((tcont, chain)));
            }
        }

        let parent_ptr = lookup_u16(mib, session.as_deref_mut(), 278, current, 2)?;
        match parent_ptr {
            AttrRead::Present(next) if !is_null_pointer(next) => current = next,
            AttrRead::Present(_) | AttrRead::Unsupported | AttrRead::NotQueried => {
                return Ok(None);
            }
        }
    }

    Ok(None)
}

/// Resolves ITU-T G.988 §9.1.1 / §9.2.3 / §9.2.10–§9.2.11 upstream and downstream
/// ME 268 pointers for `tcont_id` using the uploaded MIB (with targeted GET
/// fallbacks when an ONU omits queue/scheduler attributes from MIB upload).
///
/// Key invariants:
/// - Never conflates transient OMCI errors (`DeviceBusy`) or unqueried attributes
///   with an explicit null `TrafficSchedulerPointer`.
/// - Never guesses an unrelated queue and never overwrites a mode 0/2 priority-queue
///   pointer with `tcont_id`.
/// - Collects ALL compatible upstream/downstream pointers so existing valid GEM CTPs
///   keep their current compatible queue assignment.
/// - For a single PPTP Ethernet UNI (`endpoints == &[(uni_id, false)]`), resolves
///   dedicated downstream ME 277 queues when exposed, otherwise uses legal `0x0000`.
pub fn resolve_gem_queues(
    mib: &MibReport,
    mut session: Option<&mut OmciSession>,
    tcont_id: u16,
    endpoints: &[(u16, bool)],
) -> io::Result<GemQueuePlan> {
    let tm_option = read_traffic_management_option(mib, session.as_deref_mut())?;

    let mut compatible_upstream_tm_pointers = BTreeSet::new();
    let (upstream_tm_pointer, upstream_resolution) = if !tm_option.uses_upstream_priority_queue() {
        compatible_upstream_tm_pointers.insert(tcont_id);
        (
            tcont_id,
            UpstreamTmResolution::RateControlledTcont(tcont_id),
        )
    } else {
        // Upstream Priority Queue MEs have entity_id MSB = 1 (G.988 §9.2.10).
        let mut upstream_ids: Vec<u16> = mib
            .entities
            .iter()
            .filter(|e| e.class_id == 277 && (e.entity_id & 0x8000) != 0)
            .map(|e| e.entity_id)
            .collect();
        upstream_ids.sort_unstable();
        upstream_ids.dedup();

        let mut best: Option<(u16, u16, UpstreamTmResolution)> = None;

        for queue_id in upstream_ids {
            let related_port = lookup_unsigned(mib, session.as_deref_mut(), 277, queue_id, 6)?;
            let scheduler_ptr = lookup_u16(mib, session.as_deref_mut(), 277, queue_id, 7)?;

            let priority = match related_port {
                AttrRead::Present(rp) => (rp & 0xFFFF) as u16,
                _ => u16::MAX,
            };

            // G.988 §9.2.10:
            // - Non-null TrafficSchedulerPointer -> follow ME 278 chain.
            // - Explicit null pointer OR ONU explicitly declares attr 7 unsupported ->
            //   determine ownership from RelatedPort[31:16].
            // - AttrRead::NotQueried (unknown) -> NEVER assume null; skip this queue.
            let candidate = match scheduler_ptr {
                AttrRead::Present(sched_id) if !is_null_pointer(sched_id) => {
                    match resolve_scheduler_tcont(mib, session.as_deref_mut(), sched_id)? {
                        Some((owner_tcont, chain)) if owner_tcont == tcont_id => {
                            Some(UpstreamTmResolution::PriorityQueueViaScheduler {
                                queue_id,
                                scheduler_chain: chain,
                                priority,
                            })
                        }
                        _ => None,
                    }
                }
                AttrRead::Present(_) | AttrRead::Unsupported => match related_port {
                    AttrRead::Present(rp) if (rp >> 16) as u16 == tcont_id => {
                        Some(UpstreamTmResolution::PriorityQueueDirectRelatedPort {
                            queue_id,
                            priority,
                        })
                    }
                    _ => None,
                },
                AttrRead::NotQueried => None,
            };

            if let Some(resolution) = candidate {
                compatible_upstream_tm_pointers.insert(queue_id);
                let key = (priority, queue_id);
                if best
                    .as_ref()
                    .is_none_or(|(best_prio, best_id, _)| key < (*best_prio, *best_id))
                {
                    best = Some((priority, queue_id, resolution));
                }
            }
        }

        let (_, queue_id, resolution) = best.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "G.988 TrafficManagementOption={tm_option:?} requires an upstream ME 277 priority queue for T-CONT {tcont_id:04x}, but none matched"
                ),
            )
        })?;
        (queue_id, resolution)
    };

    // G.988 §9.2.3 & §9.2.10:
    // - For a single dedicated PPTP Ethernet UNI, prefer an exposed downstream ME 277
    //   queue bound to that UNI (while still treating 0x0000 as compatible when already
    //   used by a bridged ONU).
    // - For multi-endpoint MAC-bridged GEMs or VEIP endpoints (which need not expose
    //   downstream ME 277 queues), use legal null pointer 0x0000.
    let mut compatible_downstream_queue_pointers = BTreeSet::from([NULL_POINTER_ZERO]);
    let mut other_uni_queue_pointers = BTreeSet::new();
    let (downstream_queue_pointer, downstream_resolution) = match endpoints {
        [(uni_id, false)] => {
            let (preferred, all_uni_queues) = resolve_downstream_uni_queues(
                mib,
                session.as_deref_mut(),
                *uni_id,
                &mut other_uni_queue_pointers,
            )?;
            compatible_downstream_queue_pointers.extend(all_uni_queues);
            match preferred {
                Some(res @ DownstreamQueueResolution::DedicatedUniQueue { queue_id, .. }) => {
                    (queue_id, res)
                }
                _ => (
                    NULL_POINTER_ZERO,
                    DownstreamQueueResolution::NullBridged {
                        reason: "single_uni_without_exposed_downstream_queue_uses_null",
                    },
                ),
            }
        }
        _ => {
            let reason = if endpoints.len() > 1 {
                "bridged_multi_endpoint_gem_uses_null_downstream_queue"
            } else if endpoints.iter().any(|&(_, is_veip)| is_veip) {
                "veip_endpoint_uses_null_downstream_queue"
            } else {
                "bridged_uni_uses_null_downstream_queue"
            };
            (
                NULL_POINTER_ZERO,
                DownstreamQueueResolution::NullBridged { reason },
            )
        }
    };

    Ok(GemQueuePlan {
        traffic_management_option: tm_option,
        tcont_id,
        upstream_tm_pointer,
        compatible_upstream_tm_pointers,
        upstream_resolution,
        downstream_queue_pointer,
        compatible_downstream_queue_pointers,
        other_uni_queue_pointers,
        downstream_resolution,
    })
}

fn resolve_downstream_uni_queues(
    mib: &MibReport,
    mut session: Option<&mut OmciSession>,
    uni_id: u16,
    other_uni_queue_pointers: &mut BTreeSet<u16>,
) -> io::Result<(Option<DownstreamQueueResolution>, BTreeSet<u16>)> {
    let mut downstream_ids: Vec<u16> = mib
        .entities
        .iter()
        .filter(|e| e.class_id == 277 && (e.entity_id & 0x8000) == 0)
        .map(|e| e.entity_id)
        .collect();
    downstream_ids.sort_unstable();
    downstream_ids.dedup();

    let mut all_matching = BTreeSet::new();
    let mut best: Option<(u16, u16)> = None;
    for queue_id in downstream_ids {
        if let AttrRead::Present(rp) =
            lookup_unsigned(mib, session.as_deref_mut(), 277, queue_id, 6)?
        {
            if (rp >> 16) as u16 == uni_id {
                all_matching.insert(queue_id);
                let priority = (rp & 0xFFFF) as u16;
                if best.is_none_or(|(bp, bi)| (priority, queue_id) < (bp, bi)) {
                    best = Some((priority, queue_id));
                }
            } else if rp >> 16 != 0 && rp >> 16 != 0xffff {
                other_uni_queue_pointers.insert(queue_id);
            }
        }
    }

    let preferred = best.map(
        |(priority, queue_id)| DownstreamQueueResolution::DedicatedUniQueue {
            uni_id,
            queue_id,
            priority,
        },
    );
    Ok((preferred, all_matching))
}

/// Resolves an explicit downstream ME 277 (`entity_id < 0x8000`) bound to a single
/// PPTP Ethernet UNI (`RelatedPort[31:16] == uni_id`) per ITU-T G.988 §9.2.10.
///
/// Returns `Ok(None)` when the ONU does not expose downstream queues for `uni_id`
/// (which is valid per G.988 §9.2.3/§9.2.10 when the ONU uses internal queuing).
pub fn resolve_downstream_uni_queue(
    mib: &MibReport,
    session: Option<&mut OmciSession>,
    uni_id: u16,
) -> io::Result<Option<DownstreamQueueResolution>> {
    resolve_downstream_uni_queues(mib, session, uni_id, &mut BTreeSet::new())
        .map(|(preferred, _)| preferred)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pon_engine::omci::{
        mib::{MibAssembler, MibRecord},
        session::OmciTransport,
        wire::BaselineFrame,
    };
    use std::collections::VecDeque;

    fn build_mib(records: Vec<(u16, u16, u16, Vec<u8>)>) -> MibReport {
        let mut mib = MibAssembler::new(u16::try_from(records.len()).unwrap());
        for (sequence, (class_id, entity_id, attribute_mask, bytes)) in
            records.into_iter().enumerate()
        {
            let mut data = [0u8; 26];
            data[..bytes.len()].copy_from_slice(&bytes);
            mib.push(MibRecord {
                sequence: u16::try_from(sequence).unwrap(),
                class_id,
                entity_id,
                attribute_mask,
                data,
            });
        }
        mib.finish()
    }

    fn me256_tm_option(mode: u8) -> (u16, u16, u16, Vec<u8>) {
        // ME 256 attr 4 (TrafficManagementOption) mask = 0x1000, size 1
        (256, 0, 0x1000, vec![mode])
    }

    fn me277_related_and_sched(
        entity_id: u16,
        related_port: u32,
        scheduler_ptr: u16,
    ) -> (u16, u16, u16, Vec<u8>) {
        // ME 277 attr 6 (RelatedPort, mask 0x0400, 4B) + attr 7 (TrafficSchedulerPointer, mask 0x0200, 2B)
        let mut data = Vec::new();
        data.extend_from_slice(&related_port.to_be_bytes());
        data.extend_from_slice(&scheduler_ptr.to_be_bytes());
        (277, entity_id, 0x0600, data)
    }

    fn me278_scheduler(
        entity_id: u16,
        tcont_ptr: u16,
        parent_sched_ptr: u16,
    ) -> (u16, u16, u16, Vec<u8>) {
        // ME 278 attr 1 (TContPointer, mask 0x8000, 2B) + attr 2 (TrafficSchedulerPointer, mask 0x4000, 2B)
        let mut data = Vec::new();
        data.extend_from_slice(&tcont_ptr.to_be_bytes());
        data.extend_from_slice(&parent_sched_ptr.to_be_bytes());
        (278, entity_id, 0xC000, data)
    }

    #[test]
    fn sg631z_c_layout_resolves_priority_queue_0x8000_for_tcont_0x8001_in_mode_0_and_2() {
        for mode in [0u8, 2u8] {
            let mib = build_mib(vec![
                me256_tm_option(mode),
                (262, 0x8001, 0x8000, 0x00ffu16.to_be_bytes().to_vec()),
                // Queue 0x8001 has higher priority number (1); queue 0x8000 has priority 0.
                me277_related_and_sched(0x8001, 0x8001_0001, 0x0000),
                me277_related_and_sched(0x8000, 0x8001_0000, 0x0000),
                // Queue belonging to a different T-CONT 0x8002 must never be chosen.
                me277_related_and_sched(0x8008, 0x8002_0000, 0x0000),
            ]);
            let plan =
                resolve_gem_queues(&mib, None, 0x8001, &[(0x0101, false), (0x0501, true)]).unwrap();
            assert_eq!(plan.tcont_id, 0x8001);
            assert_eq!(
                plan.upstream_tm_pointer, 0x8000,
                "mode={mode}: ME 268 attr 4 must point to ME 277 queue 0x8000, not T-CONT 0x8001"
            );
            assert_eq!(
                plan.upstream_resolution,
                UpstreamTmResolution::PriorityQueueDirectRelatedPort {
                    queue_id: 0x8000,
                    priority: 0,
                }
            );
            assert_eq!(plan.downstream_queue_pointer, 0x0000);
        }
    }

    #[test]
    fn rate_controlled_mode_1_points_upstream_tm_directly_to_tcont() {
        let mib = build_mib(vec![
            me256_tm_option(1),
            (262, 0x8001, 0x8000, 0x00ffu16.to_be_bytes().to_vec()),
        ]);
        let plan = resolve_gem_queues(&mib, None, 0x8001, &[(0x0501, true)]).unwrap();
        assert_eq!(
            plan.traffic_management_option,
            TrafficManagementOption::RateControlled
        );
        assert_eq!(plan.upstream_tm_pointer, 0x8001);
        assert_eq!(
            plan.upstream_resolution,
            UpstreamTmResolution::RateControlledTcont(0x8001)
        );
    }

    #[test]
    fn non_null_scheduler_pointer_follows_me_278_chain_instead_of_related_port() {
        let mib = build_mib(vec![
            me256_tm_option(2),
            // RelatedPort points to 0x8000, but non-null TrafficSchedulerPointer 0x8100
            // leads through 0x8100 -> 0x8101 -> T-CONT 0x8002.
            me277_related_and_sched(0x8004, 0x8000_0003, 0x8100),
            me278_scheduler(0x8100, 0x0000, 0x8101),
            me278_scheduler(0x8101, 0x8002, 0x0000),
        ]);
        let plan = resolve_gem_queues(&mib, None, 0x8002, &[(0x0101, false)]).unwrap();
        assert_eq!(plan.upstream_tm_pointer, 0x8004);
        assert_eq!(
            plan.upstream_resolution,
            UpstreamTmResolution::PriorityQueueViaScheduler {
                queue_id: 0x8004,
                scheduler_chain: vec![0x8100, 0x8101],
                priority: 3,
            }
        );
        // Because TrafficSchedulerPointer is non-null, queue 0x8004 does NOT belong to 0x8000.
        assert_eq!(
            resolve_gem_queues(&mib, None, 0x8000, &[(0x0101, false)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn cyclic_me_278_schedulers_terminate_without_looping() {
        let mib = build_mib(vec![
            me256_tm_option(0),
            me277_related_and_sched(0x8000, 0x8001_0000, 0x8100),
            me278_scheduler(0x8100, 0x0000, 0x8101),
            me278_scheduler(0x8101, 0x0000, 0x8100),
        ]);
        assert_eq!(
            resolve_gem_queues(&mib, None, 0x8001, &[(0x0101, false)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn missing_mib_attributes_fall_back_to_targeted_omci_get() {
        struct Scripted {
            replies: VecDeque<(u16, u16, u16, Vec<u8>)>,
            pending: Option<BaselineFrame>,
        }
        impl OmciTransport for Scripted {
            fn send(&mut self, req: &BaselineFrame) -> io::Result<()> {
                let (class, inst, mask, data) =
                    self.replies.pop_front().expect("unexpected OMCI GET");
                assert_eq!(req.message_type, 0x49);
                assert_eq!((req.class_id, req.instance_id), (class, inst));
                assert_eq!(u16::from_be_bytes([req.payload[0], req.payload[1]]), mask);
                let mut payload = [0u8; 32];
                payload[0] = 0;
                payload[1..3].copy_from_slice(&mask.to_be_bytes());
                payload[3..3 + data.len()].copy_from_slice(&data);
                self.pending = Some(BaselineFrame::new(
                    req.transaction_id,
                    0x29,
                    req.class_id,
                    req.instance_id,
                    payload,
                ));
                Ok(())
            }
            fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
                Ok(self.pending.take())
            }
        }

        // MIB upload has ME 256 without attr 4 and ME 277 without attr 6/7.
        let mib = build_mib(vec![
            (256, 0, 0x8000, b"STAR".to_vec()),
            (277, 0x8000, 0x8000, vec![0]),
        ]);
        let mut session = OmciSession::new(Scripted {
            replies: VecDeque::from([
                (256, 0, 0x1000, vec![0]), // TrafficManagementOption = 0
                (277, 0x8000, 0x0400, 0x8001_0000u32.to_be_bytes().to_vec()), // RelatedPort
                (277, 0x8000, 0x0200, 0x0000u16.to_be_bytes().to_vec()), // TrafficSchedulerPointer
            ]),
            pending: None,
        });
        let plan =
            resolve_gem_queues(&mib, Some(&mut session), 0x8001, &[(0x0101, false)]).unwrap();
        assert_eq!(plan.upstream_tm_pointer, 0x8000);
    }

    #[test]
    fn resolves_downstream_uni_queue_and_returns_none_when_absent() {
        let mib = build_mib(vec![
            me277_related_and_sched(0x0001, 0x0101_0001, 0x0000),
            me277_related_and_sched(0x0000, 0x0101_0000, 0x0000),
            me277_related_and_sched(0x8000, 0x0101_0000, 0x0000), // upstream, ignored
        ]);
        assert_eq!(
            resolve_downstream_uni_queue(&mib, None, 0x0101).unwrap(),
            Some(DownstreamQueueResolution::DedicatedUniQueue {
                uni_id: 0x0101,
                queue_id: 0x0000,
                priority: 0,
            })
        );
        assert_eq!(
            resolve_downstream_uni_queue(&mib, None, 0x0501).unwrap(),
            None
        );
    }

    #[test]
    fn single_pptp_uni_resolves_downstream_queue_and_preserves_compatible_set() {
        let mib = build_mib(vec![
            me256_tm_option(0),
            me277_related_and_sched(0x8000, 0x8001_0000, 0x0000),
            me277_related_and_sched(0x8002, 0x8001_0001, 0x0000),
            me277_related_and_sched(0x0001, 0x0101_0000, 0x0000),
            me277_related_and_sched(0x0003, 0x0101_0001, 0x0000),
        ]);
        let plan = resolve_gem_queues(&mib, None, 0x8001, &[(0x0101, false)]).unwrap();
        assert_eq!(plan.upstream_tm_pointer, 0x8000);
        assert!(plan.is_compatible_upstream_tm(0x8000));
        assert!(plan.is_compatible_upstream_tm(0x8002));
        assert!(!plan.is_compatible_upstream_tm(0x8001));
        assert_eq!(plan.downstream_queue_pointer, 0x0001);
        assert!(plan.is_compatible_downstream_queue(0x0000));
        assert!(plan.is_compatible_downstream_queue(0x0001));
        assert!(plan.is_compatible_downstream_queue(0x0003));
        assert!(!plan.is_compatible_downstream_queue(0x0009));
    }

    #[test]
    fn unknown_scheduler_pointer_is_not_treated_as_null_and_device_busy_propagates() {
        // Without a live session, missing TrafficSchedulerPointer (attr 7) stays
        // NotQueried and must NOT fall back to RelatedPort.
        let mib_missing_sched = build_mib(vec![
            me256_tm_option(0),
            (277, 0x8000, 0x0400, 0x8001_0000u32.to_be_bytes().to_vec()),
        ]);
        assert_eq!(
            resolve_gem_queues(&mib_missing_sched, None, 0x8001, &[(0x0101, false)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        // With a live session returning result=6 (DeviceBusy), propagate the error.
        struct BusyTransport {
            pending: Option<BaselineFrame>,
        }
        impl OmciTransport for BusyTransport {
            fn send(&mut self, req: &BaselineFrame) -> io::Result<()> {
                let mut payload = [0u8; 32];
                payload[0] = 6; // DeviceBusy
                self.pending = Some(BaselineFrame::new(
                    req.transaction_id,
                    0x29,
                    req.class_id,
                    req.instance_id,
                    payload,
                ));
                Ok(())
            }
            fn receive(&mut self) -> io::Result<Option<BaselineFrame>> {
                Ok(self.pending.take())
            }
        }
        let mut session = OmciSession::new(BusyTransport { pending: None });
        let err = resolve_gem_queues(
            &mib_missing_sched,
            Some(&mut session),
            0x8001,
            &[(0x0101, false)],
        )
        .unwrap_err();
        assert_eq!(crate::pon_engine::omci::error::result_code(&err), Some(6));
    }
}
