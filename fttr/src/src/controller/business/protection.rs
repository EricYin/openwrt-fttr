//! Shared protection semantics for factory/OLT-owned OMCI entities.
//!
//! Consolidates the three previously separate profile policies:
//! - [`ProfileProtection::Exact`]: strict template match, no DELETE;
//! - [`ProfileProtection::ExactZeroAbsent`]: strict match, all-zero GET treated as absent;
//! - [`ProfileProtection::PreserveFactory`]: preserve differing factory profiles once proven.
//!
//! Also provides fixed-mask binding proofs used by bridge/uplink retirement and creation.

use super::{
    bridge_profile, create_or_reconcile, create_verified, gal, validate_create_with_def,
    ReconcilePolicy, WriteOutcome,
};
use crate::pon_engine::omci::{
    attributes::{AttributeCodec, AttributeValue},
    error::{invalid, is_instance_exists, result_code},
    OmciSession,
};
use std::io;

/// Protection semantics for profiles and factory/OLT-owned entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileProtection {
    /// Require an exact template readback; differing or zero replies block setup.
    Exact,
    /// Like `Exact`, but an all-zero successful GET reply is treated as absent and recreated.
    ExactZeroAbsent,
    /// Preserve a differing factory profile once its existence can be proven.
    PreserveFactory,
}

/// Result of ensuring a protected profile/entity.
#[derive(Debug)]
pub enum ProfileEnsure {
    /// Normal creation/reconciliation outcome from [`super::create_or_reconcile`].
    Outcome(WriteOutcome),
    /// The existing factory profile differed but was proven readable and preserved.
    FactoryPreserved(io::Error),
}

/// Readback classification for a fixed entity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofState {
    /// GET returned UnknownInstance.
    Missing,
    /// GET succeeded with all expected bytes zero (Broadcom CMS lookup miss).
    Zero,
    /// GET matched the expected template bytes.
    Owned,
    /// GET returned non-zero bytes that differ from the expected template.
    Foreign,
}

/// Result of reading an entity proof, retaining the wire bytes for prefix checks.
#[derive(Debug, Clone)]
pub struct Readback {
    pub state: ProofState,
    pub data: Vec<u8>,
}

/// Fixed-mask ownership proof for a profile or bridge binding.
#[derive(Debug, Clone)]
pub struct EntityProof {
    class: u16,
    instance: u16,
    attributes: Vec<(u8, AttributeValue)>,
    mask: u16,
    expected: Vec<u8>,
    compare: Vec<bool>,
}

impl EntityProof {
    pub fn new(
        class: u16,
        instance: u16,
        attributes: &[(u8, AttributeValue)],
        indices: &[u8],
    ) -> io::Result<Self> {
        Self::new_with_wildcards(class, instance, attributes, indices, &[])
    }

    /// Builds a proof where `wildcard_indices` stay in the GET mask but are
    /// ignored during template comparison (for example a reusable port number).
    pub fn new_with_wildcards(
        class: u16,
        instance: u16,
        attributes: &[(u8, AttributeValue)],
        indices: &[u8],
        wildcard_indices: &[u8],
    ) -> io::Result<Self> {
        let (def, _) = validate_create_with_def(class, attributes, indices)?;
        let mask = AttributeCodec::read_mask(def, indices)?;
        let mut expected = Vec::new();
        let mut compare = Vec::new();
        for attr in def.attributes.iter().filter(|attr| attr.index != 0) {
            if !indices.contains(&attr.index) {
                continue;
            }
            let (_, value) = attributes
                .iter()
                .find(|(index, _)| *index == attr.index)
                .ok_or_else(|| invalid("missing readback value"))?;
            let encoded = AttributeCodec::encode_value(attr, value)?;
            compare.extend(
                std::iter::repeat(!wildcard_indices.contains(&attr.index)).take(encoded.len()),
            );
            expected.extend(encoded);
        }
        Ok(Self {
            class,
            instance,
            attributes: attributes.to_vec(),
            mask,
            expected,
            compare,
        })
    }

    pub fn evaluate(&self, data: &[u8]) -> ProofState {
        if data.len() != self.expected.len() {
            return ProofState::Foreign;
        }
        if data
            .iter()
            .zip(&self.expected)
            .zip(&self.compare)
            .all(|((actual, expected), compare)| !compare || actual == expected)
        {
            ProofState::Owned
        } else if data.iter().all(|byte| *byte == 0) {
            ProofState::Zero
        } else {
            ProofState::Foreign
        }
    }

    pub fn class(&self) -> u16 {
        self.class
    }

    pub fn instance(&self) -> u16 {
        self.instance
    }

    pub fn expected(&self) -> &[u8] {
        &self.expected
    }

    pub fn conflict_error(&self) -> io::Error {
        invalid(format!(
            "foreign or unverified OMCI entity class={} instance={:04x}",
            self.class, self.instance
        ))
    }

    pub fn read(&self, session: &mut OmciSession) -> io::Result<Readback> {
        match session.get(self.class, self.instance, self.mask) {
            Ok(frame) => {
                let data = frame
                    .payload
                    .get(3..3 + self.expected.len())
                    .ok_or_else(|| {
                        invalid(format!(
                            "GET response shorter than expected class={} instance={:04x}",
                            self.class, self.instance
                        ))
                    })?
                    .to_vec();
                let state = self.evaluate(&data);
                Ok(Readback { state, data })
            }
            Err(error) if crate::pon_engine::omci::error::is_unknown_instance(&error) => {
                Ok(Readback {
                    state: ProofState::Missing,
                    data: Vec::new(),
                })
            }
            Err(error) => Err(error),
        }
    }

    pub fn owned(&self, read: &Readback) -> io::Result<bool> {
        match read.state {
            ProofState::Owned => Ok(true),
            ProofState::Missing | ProofState::Zero => Ok(false),
            ProofState::Foreign => Err(self.conflict_error()),
        }
    }

    pub fn ensure(
        &self,
        session: &mut OmciSession,
        protection: ProfileProtection,
    ) -> io::Result<WriteOutcome> {
        match (self.read(session)?.state, protection) {
            (ProofState::Owned, _) => {
                println!(
                    "EXISTING_READBACK_OK class={} instance={:04x}",
                    self.class, self.instance
                );
                Ok(WriteOutcome::ExistingVerified)
            }
            (
                ProofState::Missing,
                ProfileProtection::Exact
                | ProfileProtection::ExactZeroAbsent
                | ProfileProtection::PreserveFactory,
            )
            | (ProofState::Zero, ProfileProtection::ExactZeroAbsent) => {
                self.create_and_verify(session)
            }
            _ => Err(self.conflict_error()),
        }
    }

    fn create_and_verify(&self, session: &mut OmciSession) -> io::Result<WriteOutcome> {
        match session.create_attributes_once(self.class, self.instance, &self.attributes) {
            Ok(()) => {}
            Err(error) if is_instance_exists(&error) || error.kind() == io::ErrorKind::TimedOut => {
            }
            Err(error) => return Err(error),
        }
        self.verify(session)?;
        Ok(WriteOutcome::CreatedVerified)
    }

    pub fn verify(&self, session: &mut OmciSession) -> io::Result<()> {
        if self.read(session)?.state == ProofState::Owned {
            Ok(())
        } else {
            Err(self.conflict_error())
        }
    }

    pub fn retire(&self, session: &mut OmciSession) -> io::Result<()> {
        delete_if_present(session, self.class, self.instance)?;
        match self.read(session)?.state {
            ProofState::Missing | ProofState::Zero => Ok(()),
            ProofState::Owned => Err(invalid(format!(
                "OMCI retirement did not remove class={} instance={:04x}",
                self.class, self.instance
            ))),
            ProofState::Foreign => Err(self.conflict_error()),
        }
    }
}

/// Unified profile/entity protection entry point.
pub fn ensure_profile(
    session: &mut OmciSession,
    class: u16,
    instance: u16,
    attributes: &[(u8, AttributeValue)],
    read_indices: &[u8],
    protection: ProfileProtection,
) -> io::Result<ProfileEnsure> {
    if protection == ProfileProtection::PreserveFactory {
        return ensure_factory_preserved(session, class, instance, attributes, read_indices);
    }
    let proof = EntityProof::new(class, instance, attributes, read_indices)?;
    Ok(ProfileEnsure::Outcome(proof.ensure(session, protection)?))
}

fn ensure_factory_preserved(
    session: &mut OmciSession,
    class: u16,
    instance: u16,
    attributes: &[(u8, AttributeValue)],
    read_indices: &[u8],
) -> io::Result<ProfileEnsure> {
    match create_or_reconcile(
        session,
        class,
        instance,
        attributes,
        read_indices,
        ReconcilePolicy::PreserveExisting,
    ) {
        Ok(outcome) if outcome != WriteOutcome::AcceptedWithoutReadback => {
            Ok(ProfileEnsure::Outcome(outcome))
        }
        Ok(_) => {
            session.read_attributes(class, instance, &[read_indices[0]])?;
            Ok(ProfileEnsure::Outcome(
                WriteOutcome::AcceptedWithoutReadback,
            ))
        }
        Err(error)
            if error.kind() == io::ErrorKind::InvalidData
                || matches!(result_code(&error), Some(2 | 3 | 7 | 9)) =>
        {
            session.read_attributes(class, instance, &[read_indices[0]])?;
            Ok(ProfileEnsure::FactoryPreserved(error))
        }
        Err(error) => Err(error),
    }
}

pub fn verify_profile(
    session: &mut OmciSession,
    class: u16,
    instance: u16,
    attributes: &[(u8, AttributeValue)],
    read_indices: &[u8],
) -> io::Result<()> {
    EntityProof::new(class, instance, attributes, read_indices)?.verify(session)
}

/// Ensure the GAL (ME 272) and MAC bridge service profile (ME 45) with the
/// requested protection semantics.
pub fn ensure_bridge_profiles(
    session: &mut OmciSession,
    gal_instance: u16,
    bridge_instance: u16,
    protection: ProfileProtection,
) -> io::Result<()> {
    ensure_profile(session, 272, gal_instance, &gal(), &[1], protection)?;
    ensure_profile(
        session,
        45,
        bridge_instance,
        &bridge_profile(),
        &[1, 2, 3],
        protection,
    )?;
    Ok(())
}

/// Ensure the GAL (ME 272) and MAC bridge service profile (ME 45) through
/// [`create_verified`], keeping session-level readback verification.
///
/// Unlike [`ensure_bridge_profiles`], this preserves `verify_attributes`
/// tolerance for vendor-locked attributes (ME 45 `PortBridgingInd`) and the
/// retrying CREATE path used by legacy adapters (HL202/HWTC).
pub fn ensure_bridge_profiles_verified(
    session: &mut OmciSession,
    gal_instance: u16,
    bridge_instance: u16,
) -> io::Result<()> {
    create_verified(session, 272, gal_instance, &gal(), &[1])?;
    create_verified(session, 45, bridge_instance, &bridge_profile(), &[1, 2, 3])
}

pub fn verify_bridge_profiles(
    session: &mut OmciSession,
    gal_instance: u16,
    bridge_instance: u16,
) -> io::Result<()> {
    verify_profile(session, 272, gal_instance, &gal(), &[1])?;
    verify_profile(session, 45, bridge_instance, &bridge_profile(), &[1, 2, 3])
}

/// Delete an entity, tolerating an already-absent instance.
pub fn delete_if_present(session: &mut OmciSession, class: u16, instance: u16) -> io::Result<()> {
    match session.delete(class, instance) {
        Ok(()) => Ok(()),
        Err(error) if crate::pon_engine::omci::error::is_unknown_instance(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Delete an entity and confirm absence by reading the given attributes.
pub fn delete_and_confirm_absent(
    session: &mut OmciSession,
    class: u16,
    instance: u16,
    confirm_indices: &[u8],
) -> io::Result<()> {
    delete_if_present(session, class, instance)?;
    match session.read_attributes(class, instance, confirm_indices) {
        Err(error) if crate::pon_engine::omci::error::is_unknown_instance(&error) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(invalid(format!(
            "OMCI DELETE not confirmed class={class} instance={instance:04x}"
        ))),
    }
}
