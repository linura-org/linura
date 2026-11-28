//! Current protective admission for a candidate kept-intent lifetime. This is
//! comparison evidence, never a review, executor grant or completed ownership.
use crate::display::{number, text};
use crate::{DisplayEvidenceError, ObservationAuthority, ObservationEnvelope, ObservedValue};
use linura_core::{DisplayProtectionInvocationId, DisplayTopologyId, ResourceId, SessionLockId};
use std::collections::BTreeMap;

pub const DISPLAY_KEPT_PROTECTION_CAPABILITY: &str = "display.kept-protection.observe";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisplayKeptProtectionBasis {
    StartupRecovery,
    ReplacementRecovery,
}
impl DisplayKeptProtectionBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StartupRecovery => "startup-recovery",
            Self::ReplacementRecovery => "replacement-recovery",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayKeptProtectionFacts {
    topology: DisplayTopologyId,
    lock: SessionLockId,
    root: DisplayProtectionInvocationId,
    basis: DisplayKeptProtectionBasis,
    source_guard: String,
    security_epoch: u64,
    sampled_boot_ms: u64,
}
impl DisplayKeptProtectionFacts {
    pub fn new(
        topology: DisplayTopologyId,
        lock: SessionLockId,
        root: DisplayProtectionInvocationId,
        basis: DisplayKeptProtectionBasis,
        source_guard: impl Into<String>,
        security_epoch: u64,
        sampled_boot_ms: u64,
    ) -> Result<Self, DisplayEvidenceError> {
        lock.resource_id()
            .map_err(|_| DisplayEvidenceError::Shape)?;
        let source_guard = source_guard.into();
        if lock.epoch() != topology.session()
            || source_guard.len() != 64
            || !source_guard.bytes().any(|byte| byte != b'0')
            || !source_guard
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || security_epoch == 0
            || security_epoch == u64::MAX
            || sampled_boot_ms == 0
        {
            return Err(DisplayEvidenceError::Shape);
        }
        Ok(Self {
            topology,
            lock,
            root,
            basis,
            source_guard,
            security_epoch,
            sampled_boot_ms,
        })
    }
    pub fn resource(topology: &DisplayTopologyId) -> Result<ResourceId, DisplayEvidenceError> {
        let resource = topology
            .resource_id()
            .map_err(|_| DisplayEvidenceError::Identity)?;
        let suffix = resource
            .as_str()
            .strip_prefix("display:topology:")
            .ok_or(DisplayEvidenceError::Identity)?;
        ResourceId::new(format!("display:kept-protection:{suffix}"))
            .map_err(|_| DisplayEvidenceError::Identity)
    }
    pub fn topology_from_resource(
        resource: &ResourceId,
    ) -> Result<DisplayTopologyId, DisplayEvidenceError> {
        let suffix = resource
            .as_str()
            .strip_prefix("display:kept-protection:")
            .ok_or(DisplayEvidenceError::Identity)?;
        let original = ResourceId::new(format!("display:topology:{suffix}"))
            .map_err(|_| DisplayEvidenceError::Identity)?;
        let topology = DisplayTopologyId::from_resource(&original)
            .map_err(|_| DisplayEvidenceError::Identity)?;
        if Self::resource(&topology)? != *resource {
            return Err(DisplayEvidenceError::Identity);
        }
        Ok(topology)
    }
    pub fn attributes(&self) -> BTreeMap<String, ObservedValue> {
        BTreeMap::from([
            ("kept_protection_schema".into(), ObservedValue::U64(1)),
            (
                "lock".into(),
                ObservedValue::Text(
                    self.lock
                        .resource_id()
                        .unwrap_or_else(|_| unreachable!("validated lock identity"))
                        .as_str()
                        .into(),
                ),
            ),
            (
                "protection_invocation".into(),
                ObservedValue::Text(self.root.as_str().into()),
            ),
            (
                "protection_basis".into(),
                ObservedValue::Text(self.basis.as_str().into()),
            ),
            (
                "source_guard".into(),
                ObservedValue::Text(self.source_guard.clone()),
            ),
            (
                "security_epoch".into(),
                ObservedValue::U64(self.security_epoch),
            ),
            (
                "sampled_boot_ms".into(),
                ObservedValue::U64(self.sampled_boot_ms),
            ),
        ])
    }
    pub fn from_envelope(
        sample: &ObservationEnvelope,
        topology: &DisplayTopologyId,
        now: u64,
    ) -> Result<Self, DisplayEvidenceError> {
        if sample.provider.as_str() != "session-locker"
            || sample.capability.as_str() != DISPLAY_KEPT_PROTECTION_CAPABILITY
            || sample.resource != Self::resource(topology)?
            || sample.authority != ObservationAuthority::NativeApi
            || sample.sequence == 0
        {
            return Err(DisplayEvidenceError::Identity);
        }
        if sample.observed_at_unix_ms == 0
            || sample.valid_for_ms == 0
            || sample.valid_for_ms > 2000
            || sample
                .observed_at_unix_ms
                .checked_add(sample.valid_for_ms)
                .is_none()
            || now
                .checked_sub(sample.observed_at_unix_ms)
                .is_none_or(|age| age >= sample.valid_for_ms)
        {
            return Err(DisplayEvidenceError::Freshness);
        }
        let attributes = &sample.attributes;
        if attributes.len() != 7 || number(attributes, "kept_protection_schema")? != 1 {
            return Err(DisplayEvidenceError::Shape);
        }
        let basis = match text(attributes, "protection_basis")? {
            "startup-recovery" => DisplayKeptProtectionBasis::StartupRecovery,
            "replacement-recovery" => DisplayKeptProtectionBasis::ReplacementRecovery,
            _ => return Err(DisplayEvidenceError::Shape),
        };
        let result = Self::new(
            topology.clone(),
            SessionLockId::from_resource(
                &ResourceId::new(text(attributes, "lock")?)
                    .map_err(|_| DisplayEvidenceError::Shape)?,
            )
            .map_err(|_| DisplayEvidenceError::Shape)?,
            DisplayProtectionInvocationId::new(text(attributes, "protection_invocation")?)
                .map_err(|_| DisplayEvidenceError::Shape)?,
            basis,
            text(attributes, "source_guard")?,
            number(attributes, "security_epoch")?,
            number(attributes, "sampled_boot_ms")?,
        )?;
        if result.attributes() != *attributes {
            return Err(DisplayEvidenceError::Shape);
        }
        Ok(result)
    }
    pub const fn topology(&self) -> &DisplayTopologyId {
        &self.topology
    }
    pub const fn lock(&self) -> &SessionLockId {
        &self.lock
    }
    pub const fn root(&self) -> &DisplayProtectionInvocationId {
        &self.root
    }
    pub const fn basis(&self) -> DisplayKeptProtectionBasis {
        self.basis
    }
    pub fn source_guard(&self) -> &str {
        &self.source_guard
    }
    pub const fn security_epoch(&self) -> u64 {
        self.security_epoch
    }
    pub const fn sampled_boot_ms(&self) -> u64 {
        self.sampled_boot_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{CapabilityId, DisplayKeptAdoptionMaterial, ProviderId};
    fn value<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
        value.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    fn sample(basis: DisplayKeptProtectionBasis) -> ObservationEnvelope {
        let material = value(DisplayKeptAdoptionMaterial::decode(
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt")
                .trim_end(),
        ));
        let facts = value(DisplayKeptProtectionFacts::new(
            material.current().topology().clone(),
            material.current().lock().clone(),
            material.protection().clone(),
            basis,
            material.current_source_guard(),
            7,
            100,
        ));
        ObservationEnvelope {
            provider: value(ProviderId::new("session-locker")),
            capability: value(CapabilityId::new(DISPLAY_KEPT_PROTECTION_CAPABILITY)),
            resource: value(DisplayKeptProtectionFacts::resource(facts.topology())),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: 1000,
            valid_for_ms: 2000,
            sequence: 1,
            attributes: facts.attributes(),
        }
    }
    #[test]
    fn protective_bases_round_trip_without_asserting_review_or_current_ownership() {
        for basis in [
            DisplayKeptProtectionBasis::StartupRecovery,
            DisplayKeptProtectionBasis::ReplacementRecovery,
        ] {
            let sample = sample(basis);
            let topology = value(DisplayKeptProtectionFacts::topology_from_resource(
                &sample.resource,
            ));
            let facts = value(DisplayKeptProtectionFacts::from_envelope(
                &sample, &topology, 2999,
            ));
            assert_eq!(facts.basis(), basis);
            assert_eq!(facts.attributes(), sample.attributes);
            assert!(DisplayKeptProtectionFacts::from_envelope(&sample, &topology, 999).is_err());
            assert!(DisplayKeptProtectionFacts::from_envelope(&sample, &topology, 3000).is_err());
        }
    }
    #[test]
    fn old_admission_unknown_bases_stale_sources_and_foreign_identity_refuse() {
        let sample = sample(DisplayKeptProtectionBasis::ReplacementRecovery);
        let topology = value(DisplayKeptProtectionFacts::topology_from_resource(
            &sample.resource,
        ));
        for fault in 0..13 {
            let mut other = sample.clone();
            match fault {
                0 => other.provider = value(ProviderId::new(crate::DISPLAY_RECOVERY_PROVIDER)),
                1 => {
                    other.capability = value(CapabilityId::new(
                        crate::DISPLAY_PROTECTION_GENERATION_CAPABILITY,
                    ))
                }
                2 => other.authority = ObservationAuthority::SyntheticTest,
                3 => other.sequence = 0,
                4 => other.valid_for_ms = 2001,
                5 => other.observed_at_unix_ms = 0,
                6 => {
                    other.attributes.insert(
                        "protection_basis".into(),
                        ObservedValue::Text("ordinary".into()),
                    );
                }
                7 => {
                    other
                        .attributes
                        .insert("source_guard".into(), ObservedValue::Text("0".repeat(64)));
                }
                8 => {
                    other
                        .attributes
                        .insert("security_epoch".into(), ObservedValue::U64(0));
                }
                9 => {
                    other
                        .attributes
                        .insert("sampled_boot_ms".into(), ObservedValue::U64(0));
                }
                10 => {
                    other.attributes.insert(
                        "protection_invocation".into(),
                        ObservedValue::Text("00000000-0000-0000-0000-000000000000".into()),
                    );
                }
                11 => {
                    other
                        .attributes
                        .insert("review".into(), ObservedValue::Bool(true));
                }
                _ => {
                    other.attributes.insert(
                        "lock".into(),
                        ObservedValue::Text("session:lock:current".into()),
                    );
                }
            }
            assert!(
                DisplayKeptProtectionFacts::from_envelope(&other, &topology, 1000).is_err(),
                "{fault}"
            );
        }
        for resource in [
            "display:kept-protection:current",
            "display:kept-protection:auto",
            "display:protection:11111111-1111-4111-8111-111111111111",
        ] {
            assert!(
                DisplayKeptProtectionFacts::topology_from_resource(&value(ResourceId::new(
                    resource
                )))
                .is_err()
            );
        }
    }
}
