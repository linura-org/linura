//! S21-4: strict storage effect contract, never a native execution permit.
//!
//! The existing Control registry intentionally does not register storage.
//! The generation digest must eventually be derived from trusted physical
//! media, source owner, original session, namespace and operation scope.
//! A well-formed resource is *not* proof of that attestation or authorization.

use linura_core::{ProviderId, ResourceId, RiskClass};
use linura_provider_sdk::EffectDescriptor;

use crate::operation_registry::{STORAGE_CANDIDATE_ROUTES, STORAGE_PROVIDER};

pub const STORAGE_GENERATION_DIGEST_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageOperation {
    Mount,
    Unmount,
    Eject,
    PowerOff,
    Admit,
}

impl StorageOperation {
    pub const ALL: [Self; 5] = [
        Self::Mount,
        Self::Unmount,
        Self::Eject,
        Self::PowerOff,
        Self::Admit,
    ];

    #[must_use]
    pub const fn provider(self) -> &'static str {
        match self {
            Self::Admit => crate::operation_registry::ADMISSION_PROVIDER,
            _ => STORAGE_PROVIDER,
        }
    }

    #[must_use]
    pub const fn capability(self) -> &'static str {
        match self {
            Self::Admit => crate::operation_registry::ADMISSION_CAPABILITY,
            _ => crate::operation_registry::STORAGE_OBSERVATION_CAPABILITY,
        }
    }

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Mount => 0,
            Self::Unmount => 1,
            Self::Eject => 2,
            Self::PowerOff => 3,
            Self::Admit => 4,
        }
    }

    #[must_use]
    pub const fn operation_id(self) -> &'static str {
        STORAGE_CANDIDATE_ROUTES[self.index()].0
    }

    #[must_use]
    pub const fn resource_prefix(self) -> &'static str {
        STORAGE_CANDIDATE_ROUTES[self.index()].1
    }

    #[must_use]
    pub const fn change_key(self) -> &'static str {
        STORAGE_CANDIDATE_ROUTES[self.index()].2
    }

    #[must_use]
    pub const fn desired_value(self) -> &'static str {
        STORAGE_CANDIDATE_ROUTES[self.index()].3
    }

    #[must_use]
    pub const fn risk_floor(self) -> RiskClass {
        STORAGE_CANDIDATE_ROUTES[self.index()].4
    }

    pub(crate) const fn floor_rule(self) -> &'static str {
        match self {
            Self::Admit => "operation-registry.storage.admit.security-sensitive",
            Self::Mount => "operation-registry.storage.mount.security-sensitive",
            Self::Unmount => "operation-registry.storage.unmount.destructive",
            Self::Eject => "operation-registry.storage.eject.destructive",
            Self::PowerOff => "operation-registry.storage.power-off.destructive",
        }
    }

    /// The production registry must independently install this exact descriptor.
    pub(crate) fn proposed_descriptor(self) -> Option<linura_capability_sdk::OperationDescriptor> {
        use linura_capability_sdk::{OperationDescriptor, OperationEffectBinding};
        use linura_core::{CapabilityId, OperationClass, OperationId};
        let binding = OperationEffectBinding::try_new(
            ProviderId::new(self.provider()).ok()?,
            CapabilityId::new(self.capability()).ok()?,
            self.resource_prefix(),
            vec![self.change_key().into()],
        )
        .ok()?;
        OperationDescriptor::try_new(
            OperationId::new(self.operation_id()).ok()?,
            OperationClass::ManagedExternalEffect,
            Some(self.risk_floor()),
            Some(binding),
        )
        .ok()
    }

    /// Method identity is not read from any caller-supplied payload.
    #[must_use]
    pub const fn fixed_method(self) -> &'static str {
        match self {
            Self::Admit => "admit-confined-probe",
            Self::Mount => "filesystem-mount",
            Self::Unmount => "filesystem-unmount",
            Self::Eject => "drive-eject",
            Self::PowerOff => "drive-power-off",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageContractError {
    InvalidResource,
    UnknownOperation,
    InvalidEffect,
}

/// Canonically encoded proposal only; it cannot be used as a native permit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposedStorageEffect {
    operation: StorageOperation,
    resource: ResourceId,
}

impl ProposedStorageEffect {
    /// The 64-character digest is syntax-bound, not self-attesting. Control
    /// must derive the real identity and bind it to a durable authorized plan.
    pub fn new(
        operation: StorageOperation,
        generation_digest: &str,
    ) -> Result<Self, StorageContractError> {
        if generation_digest.len() != STORAGE_GENERATION_DIGEST_BYTES
            || generation_digest
                .bytes()
                .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            || generation_digest.bytes().all(|byte| byte == b'0')
        {
            return Err(StorageContractError::InvalidResource);
        }
        let resource = ResourceId::new(format!(
            "{}{}",
            operation.resource_prefix(),
            generation_digest
        ))
        .map_err(|_| StorageContractError::InvalidResource)?;
        Ok(Self {
            operation,
            resource,
        })
    }

    #[must_use]
    pub const fn operation(&self) -> StorageOperation {
        self.operation
    }

    #[must_use]
    pub const fn resource(&self) -> &ResourceId {
        &self.resource
    }

    /// Bind an admission review to the original login, the pre-exposure
    /// generation and the same independent confinement deployment throughout.
    /// This digest conveys neither approval nor execution authority.
    pub fn admission_lineage(
        &self,
        epoch: &linura_core::SessionEpoch,
        confinement: &linura_transaction::ContentDigest,
    ) -> Option<linura_transaction::ContentDigest> {
        if self.operation != StorageOperation::Admit
            || epoch.uid() == 0
            || *confinement == linura_transaction::ContentDigest::zero()
        {
            return None;
        }
        let login = epoch.resource_id().ok()?;
        Some(linura_transaction::digest_parts(
            "linura.storage.admission.v1",
            [
                login.as_str().as_bytes(),
                self.resource.as_str().as_bytes(),
                confinement.as_str().as_bytes(),
            ],
        ))
    }

    /// Fixed semantic data only. Arbitrary D-Bus methods, device paths,
    /// mountpoints, options, uid overrides and force flags cannot be encoded.
    pub fn descriptor(&self) -> Result<EffectDescriptor, StorageContractError> {
        EffectDescriptor::new(
            ProviderId::new(self.operation.provider())
                .map_err(|_| StorageContractError::InvalidEffect)?,
            self.resource.clone(),
            self.operation.fixed_method(),
            format!(
                "resource={}\n{}={}\n",
                self.resource.as_str(),
                self.operation.change_key(),
                self.operation.desired_value()
            )
            .into_bytes(),
        )
        .map_err(|_| StorageContractError::InvalidEffect)
    }

    pub(crate) fn parse(resource: &ResourceId) -> Option<Self> {
        StorageOperation::ALL.into_iter().find_map(|op| {
            let hash = resource.as_str().strip_prefix(op.resource_prefix())?;
            Self::new(op, hash).ok()
        })
    }

    /// The entire native-effect encoding must round-trip *exactly*.
    pub fn from_descriptor(effect: &EffectDescriptor) -> Result<Self, StorageContractError> {
        if !crate::operation_registry::storage_provider(effect.provider.as_str())
            || effect.canonical_payload.len() > linura_provider_sdk::MAX_EFFECT_PAYLOAD_BYTES
        {
            return Err(StorageContractError::InvalidEffect);
        }
        for operation in StorageOperation::ALL {
            if let Some(digest) = effect
                .resource
                .as_str()
                .strip_prefix(operation.resource_prefix())
            {
                let candidate = Self::new(operation, digest)?;
                return if candidate.descriptor()? == *effect {
                    Ok(candidate)
                } else {
                    Err(StorageContractError::InvalidEffect)
                };
            }
        }
        Err(StorageContractError::UnknownOperation)
    }
}

pub(crate) fn review_plan(
    plan: &linura_planner::ReconciliationPlan,
) -> Option<ProposedStorageEffect> {
    let proposal = ProposedStorageEffect::parse(&plan.resource)?;
    let op = proposal.operation();
    let [change] = plan.changes.as_slice() else {
        return None;
    };
    let original = if op.desired_value() == "true" {
        "false"
    } else {
        "true"
    };
    (plan.provider.as_str() == op.provider()
        && plan.observation_capability.as_str() == op.capability()
        && plan.status == linura_planner::PlanStatus::ChangeProposed
        && change.key == op.change_key()
        && change.current.as_deref() == Some(original)
        && change.desired == op.desired_value())
    .then_some(proposal)
}

/// Fields that must survive a fresh observation, revalidation and restart.
/// Independent recovery evidence. The verifier obtains its own login and
/// lineage from the retained native observation and fresh postcondition.
/// Control compares both with the signed transaction anchor.
pub struct RecoveredStorageObservation {
    pub epoch: linura_core::SessionEpoch,
    pub lineage: linura_transaction::ContentDigest,
    pub outcome: linura_provider_sdk::VerificationOutcome,
}

impl std::fmt::Debug for RecoveredStorageObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredStorageObservation")
            .field("disposition", &self.outcome.disposition)
            .finish_non_exhaustive()
    }
}

/// The immutable scope is committed separately from the mutable postcondition.
/// The private registry gate is still mandatory even for a well-formed sample.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StorageScope {
    pub epoch: linura_core::SessionEpoch,
    pub lineage: linura_transaction::ContentDigest,
    pub mounted_target: Option<ResourceId>,
}

impl StorageScope {
    pub(crate) fn read(
        plan: &linura_planner::ReconciliationPlan,
        observation: &linura_observation::ObservationEnvelope,
    ) -> Option<Self> {
        use linura_observation::{ObservationAuthority, ObservedValue};
        use linura_transaction::ContentDigest;
        let proposal = ProposedStorageEffect::parse(&plan.resource)?;
        let op = proposal.operation();
        let fields = &observation.attributes;
        let ObservedValue::Text(login) = fields.get("original_login")? else {
            return None;
        };
        let epoch =
            linura_core::SessionEpoch::from_resource(&ResourceId::new(login.as_str()).ok()?)
                .ok()?;
        let ObservedValue::Text(scope) = fields.get("storage_lineage")? else {
            return None;
        };
        let lineage = ContentDigest::new(scope.as_str()).ok()?;
        let ObservedValue::Bool(current) = fields.get(op.change_key())? else {
            return None;
        };
        if op == StorageOperation::Admit {
            let ObservedValue::Text(fence) = fields.get("confinement_generation")? else {
                return None;
            };
            let fence = ContentDigest::new(fence.as_str()).ok()?;
            if proposal.admission_lineage(&epoch, &fence)? != lineage {
                return None;
            }
        }
        // A post-Mount observation always names the precise lifetime.
        // Control distinguishes acknowledged dispatch from recovery.
        let mounted_target = if op == StorageOperation::Mount && *current {
            let ObservedValue::Text(resource) = fields.get("mounted_target")? else {
                return None;
            };
            let target = ResourceId::new(resource.as_str()).ok()?;
            if ProposedStorageEffect::parse(&target)?.operation() != StorageOperation::Unmount {
                return None;
            }
            Some(target)
        } else {
            None
        };
        if observation.provider.as_str() != op.provider()
            || observation.capability.as_str() != op.capability()
            || observation.resource != plan.resource
            || observation.provider != plan.provider
            || observation.capability != plan.observation_capability
            || observation.authority != ObservationAuthority::NativeApi
            || observation.sequence == 0
            || !(1..=2000).contains(&observation.valid_for_ms)
            || epoch.uid() == 0
            || lineage == ContentDigest::zero()
            || fields.len()
                != 5 + usize::from(mounted_target.is_some())
                    + 2 * usize::from(op == StorageOperation::Admit)
            || (op == StorageOperation::Admit
                && fields.get("probe_confined")? != &ObservedValue::Bool(true))
            || fields.get("kernel_provider_agree")? != &ObservedValue::Bool(true)
            || fields.get("complete_scope")? != &ObservedValue::Bool(true)
        {
            return None;
        }
        if *current == (op.desired_value() == "true") {
            if plan.status != linura_planner::PlanStatus::NoChange || !plan.changes.is_empty() {
                return None;
            }
        } else {
            review_plan(plan)?;
        }
        Some(Self {
            epoch,
            lineage,
            mounted_target,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StorageReservation {
    pub proposal: ProposedStorageEffect,
    pub scope: StorageScope,
    pub issued: u64,
    pub expires: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> String {
        "8af490c1".repeat(8)
    }

    fn valid(kind: StorageOperation) -> EffectDescriptor {
        ProposedStorageEffect::new(kind, &digest())
            .unwrap_or_else(|e| unreachable!("{e:?}"))
            .descriptor()
            .unwrap_or_else(|e| unreachable!("{e:?}"))
    }

    #[test]
    fn storage_methods_and_admission_are_noninterchangeable() {
        let cases = [
            (
                StorageOperation::Admit,
                "probe_ready",
                "true",
                RiskClass::SecuritySensitive,
            ),
            (
                StorageOperation::Mount,
                "mounted",
                "true",
                RiskClass::SecuritySensitive,
            ),
            (
                StorageOperation::Unmount,
                "mounted",
                "false",
                RiskClass::Destructive,
            ),
            (
                StorageOperation::Eject,
                "ejected",
                "true",
                RiskClass::Destructive,
            ),
            (
                StorageOperation::PowerOff,
                "powered_off",
                "true",
                RiskClass::Destructive,
            ),
        ];
        for (kind, key, value, risk) in cases {
            let effect = valid(kind);
            assert_eq!(kind.risk_floor(), risk);
            assert_eq!(effect.operation, kind.fixed_method());
            assert_eq!(
                effect.canonical_payload,
                format!("resource={}\n{key}={value}\n", effect.resource.as_str()).as_bytes()
            );
            assert_eq!(
                ProposedStorageEffect::from_descriptor(&effect).map(|change| change.operation()),
                Ok(kind),
            );
            for other in StorageOperation::ALL {
                if other == kind {
                    continue;
                }
                let mut substituted = effect.clone();
                substituted.operation = other.fixed_method().into();
                assert_eq!(
                    ProposedStorageEffect::from_descriptor(&substituted),
                    Err(StorageContractError::InvalidEffect)
                );
                substituted = effect.clone();
                substituted.resource = valid(other).resource;
                assert_eq!(
                    ProposedStorageEffect::from_descriptor(&substituted),
                    Err(StorageContractError::InvalidEffect)
                );
            }
        }
    }

    #[test]
    fn no_paths_options_aliases_or_unreviewed_arguments() {
        let effect = valid(StorageOperation::Mount);
        let data = String::from_utf8(effect.canonical_payload.clone())
            .unwrap_or_else(|e| unreachable!("{e}"));
        for payload in [
            format!("{data}options=rw\n"),
            "method=Filesystem.Mount\n".into(),
            format!("resource={}\nmounted=TRUE\n", effect.resource.as_str()),
            format!("resource={}\nmounted=true", effect.resource.as_str()),
            format!(
                "resource={}\nmounted=true\nforce=true\n",
                effect.resource.as_str()
            ),
            format!(
                "resource={}\nmounted=true\nmounted=true\n",
                effect.resource.as_str()
            ),
        ] {
            let mut tampered = effect.clone();
            tampered.canonical_payload = payload.into_bytes();
            assert_eq!(
                ProposedStorageEffect::from_descriptor(&tampered),
                Err(StorageContractError::InvalidEffect)
            );
        }
        let mut other_provider = effect.clone();
        other_provider.provider =
            ProviderId::new("systemd").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            ProposedStorageEffect::from_descriptor(&other_provider),
            Err(StorageContractError::InvalidEffect)
        );
        let mut invalid_utf8 = effect;
        invalid_utf8.canonical_payload = vec![0xff];
        assert_eq!(
            ProposedStorageEffect::from_descriptor(&invalid_utf8),
            Err(StorageContractError::InvalidEffect)
        );
    }

    #[test]
    fn malformed_resource_generation_cannot_select_any_disk() {
        let bad_generations = [
            "".to_owned(),
            "0".repeat(64),
            "AF".repeat(32),
            "z".repeat(64),
            "8af490c1".repeat(7),
            "8af490c1".repeat(9),
        ];
        for digest in &bad_generations {
            assert_eq!(
                ProposedStorageEffect::new(StorageOperation::Mount, digest),
                Err(StorageContractError::InvalidResource)
            );
        }
        let mut malformed = valid(StorageOperation::Unmount);
        malformed.resource = ResourceId::new("storage:filesystem:unmount:/dev/sda1")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            ProposedStorageEffect::from_descriptor(&malformed),
            Err(StorageContractError::InvalidResource)
        );
    }

    #[test]
    fn neither_admission_nor_any_storage_method_is_live() {
        let registry = crate::operation_registry::trusted_builtin_operation_registry()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(registry.len(), 13);
        for operation in StorageOperation::ALL {
            let id = linura_core::OperationId::new(operation.operation_id())
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert!(registry.descriptor(&id).is_none());
        }
    }
}
