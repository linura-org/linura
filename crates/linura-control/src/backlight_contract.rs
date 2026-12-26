//! Proposed S21-3 managed backlight effect, intentionally NOT registered.
//!
//! The only authoritative live operation registry is owned by Control. This
//! module describes its reviewable future binding without permitting a native
//! mutation, privilege escalation or policy bypass. A candidate descriptor is
//! not an executable permit and must never be registered until the entire
//! subject-bound executor and physical release gates have been accepted.

mod enrollment;
pub(crate) use enrollment::BacklightTrust;
#[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
pub(crate) use enrollment::software;
pub use enrollment::{BacklightEnrollment, BacklightRecovery, BacklightSample};

use linura_capability_sdk::{OperationDescriptor, OperationEffectBinding};
use linura_core::{
    BACKLIGHT_RESOURCE_PREFIX, BacklightResourceId, CapabilityId, OperationClass, OperationId,
    ProviderId, RiskClass,
};
use linura_provider_sdk::EffectDescriptor;

pub const OPERATION_ID: &str = "operation:display.backlight.set-brightness";
pub const PROVIDER: &str = "logind-backlight";
pub const OBSERVATION: &str = "display.backlight.observe";
pub const RESOURCE_PREFIX: &str = BACKLIGHT_RESOURCE_PREFIX;
pub const EFFECT_OPERATION: &str = "set-native-brightness";
pub const NATIVE_CHANGE_KEY: &str = "native_value";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BacklightContractError {
    NoncanonicalNativeValue,
    UnqualifiedMinimum,
    UnsafeNativeValue,
    InvalidEffect,
}

/// Exact effect data for the proposed managed route. This is neither an
/// approved plan nor a dispatch permit. In particular, supplying numeric bounds
/// does not qualify a panel: Control must bind independent current qualification
/// evidence in its canonical observation and policy review before any handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposedBacklightChange {
    target: BacklightResourceId,
    native_value: u32,
}

impl ProposedBacklightChange {
    // Exact request projection only. Never infer a safety floor from the request.
    pub(crate) fn project(target: BacklightResourceId, value: &str) -> Option<Self> {
        let native_value = canonical_value(value).ok()?;
        (native_value != 0).then_some(Self {
            target,
            native_value,
        })
    }

    pub fn new(
        target: BacklightResourceId,
        native_value: &str,
        qualified_minimum: u32,
        maximum: u32,
    ) -> Result<Self, BacklightContractError> {
        Ok(Self {
            target,
            native_value: parse_native_change(native_value, qualified_minimum, maximum)?,
        })
    }

    #[must_use]
    pub const fn target(&self) -> &BacklightResourceId {
        &self.target
    }

    #[must_use]
    pub const fn native_value(&self) -> u32 {
        self.native_value
    }

    /// Encode fixed semantic data only. Native paths, kernel names, methods,
    /// subsystem choices and untrusted commands are absent. A future qualified
    /// adapter must resolve this exact resource against attested inventory.
    pub fn effect_descriptor(&self) -> Result<EffectDescriptor, BacklightContractError> {
        let resource = self
            .target
            .resource_id()
            .map_err(|_| BacklightContractError::InvalidEffect)?;
        EffectDescriptor::new(
            ProviderId::new(PROVIDER).map_err(|_| BacklightContractError::InvalidEffect)?,
            resource.clone(),
            EFFECT_OPERATION,
            format!(
                "resource={}\nnative_value={}\n",
                resource.as_str(),
                self.native_value
            )
            .into_bytes(),
        )
        .map_err(|_| BacklightContractError::InvalidEffect)
    }

    /// Strictly decode the same proposed effect, never execution authority.
    /// Re-encoding equality excludes aliases, duplicate keys, extra arguments,
    /// alternate target strings and unreviewed payload changes.
    pub fn from_effect(
        effect: &EffectDescriptor,
        qualified_minimum: u32,
        maximum: u32,
    ) -> Result<Self, BacklightContractError> {
        if effect.provider.as_str() != PROVIDER
            || effect.operation != EFFECT_OPERATION
            || effect.canonical_payload.len() > linura_provider_sdk::MAX_EFFECT_PAYLOAD_BYTES
        {
            return Err(BacklightContractError::InvalidEffect);
        }
        let target = BacklightResourceId::from_resource(&effect.resource)
            .map_err(|_| BacklightContractError::InvalidEffect)?;
        let payload = std::str::from_utf8(&effect.canonical_payload)
            .map_err(|_| BacklightContractError::InvalidEffect)?;
        let value = payload
            .split_once("\nnative_value=")
            .and_then(|(_, suffix)| suffix.strip_suffix('\n'))
            .ok_or(BacklightContractError::InvalidEffect)?;
        let change = Self::new(target, value, qualified_minimum, maximum)?;
        if change.effect_descriptor()? != *effect {
            return Err(BacklightContractError::InvalidEffect);
        }
        Ok(change)
    }
}

/// Syntactic original-subject binding for Control's canonical authority path.
/// Actor provenance cannot substitute for the transport-derived principal.
/// This does not attest the session or qualify the physical generation.
pub(crate) fn original_subject_matches(
    principal: &crate::AuthenticatedPrincipal,
    resource: &linura_core::ResourceId,
) -> bool {
    BacklightResourceId::from_resource(resource)
        .is_ok_and(|target| principal.as_str() == format!("unix:uid:{}", target.epoch().uid()))
}

/// A typed conservative managed descriptor for contract testing and review.
/// It is not installed by trusted_builtin_operation_registry().
pub fn proposed_descriptor() -> Result<OperationDescriptor, String> {
    let binding = OperationEffectBinding::try_new(
        ProviderId::new(PROVIDER).map_err(|error| error.to_string())?,
        CapabilityId::new(OBSERVATION).map_err(|error| error.to_string())?,
        RESOURCE_PREFIX,
        vec![NATIVE_CHANGE_KEY.into()],
    )
    .map_err(|error| format!("{error:?}"))?;
    OperationDescriptor::try_new(
        OperationId::new(OPERATION_ID).map_err(|error| error.to_string())?,
        OperationClass::ManagedExternalEffect,
        Some(RiskClass::SecuritySensitive),
        Some(binding),
    )
    .map_err(|error| format!("{error:?}"))
}

/// Validate only the canonical requested value, not a physical panel, a
/// hardware-qualified minimum or an approval. Min/max must come from
/// independently authenticated Control-owned hardware qualification; no UI,
/// agent or provider may choose an artificially reduced safety floor.
pub fn parse_native_change(
    value: &str,
    qualified_minimum: u32,
    maximum: u32,
) -> Result<u32, BacklightContractError> {
    let native = canonical_value(value)?;
    if qualified_minimum == 0 || maximum == 0 || qualified_minimum > maximum {
        return Err(BacklightContractError::UnqualifiedMinimum);
    }
    if native < qualified_minimum || native > maximum {
        return Err(BacklightContractError::UnsafeNativeValue);
    }
    Ok(native)
}

fn canonical_value(value: &str) -> Result<u32, BacklightContractError> {
    if value.is_empty()
        || value.len() > 10
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(BacklightContractError::NoncanonicalNativeValue);
    }
    value
        .parse::<u32>()
        .map_err(|_| BacklightContractError::NoncanonicalNativeValue)
}

/// Facts supplied only by the enrolled observation adapter, never request
/// fields. The two commitments identify the physical enrollment (including
/// driver, calibration and independent recovery) and live generation
/// (including seat, native owners, display topology and lock epochs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BacklightSafety {
    pub(crate) enrollment: linura_transaction::ContentDigest,
    pub(crate) scope: linura_transaction::ContentDigest,
    pub(crate) owner: linura_core::BacklightDisplayScope,
    pub(crate) hardware: linura_provider_sdk::ComponentDigest,
    pub(crate) recovery: linura_transaction::ContentDigest,
    pub(crate) minimum: u32,
    pub(crate) maximum: u32,
    pub(crate) original: u32,
    pub(crate) current: u32,
}

impl BacklightSafety {
    pub(crate) fn read(observation: &linura_observation::ObservationEnvelope) -> Option<Self> {
        use linura_observation::{ObservationAuthority, ObservedValue};
        use linura_transaction::ContentDigest;
        let fields = &observation.attributes;
        let number = |name: &str| match fields.get(name)? {
            ObservedValue::U64(value) => u32::try_from(*value).ok(),
            _ => None,
        };
        let commitment = |name: &str| match fields.get(name)? {
            ObservedValue::Text(value) => ContentDigest::new(value.as_str())
                .ok()
                .filter(|digest| *digest != ContentDigest::zero()),
            _ => None,
        };
        let resource = |name: &str| match fields.get(name)? {
            ObservedValue::Text(value) => linura_core::ResourceId::new(value.as_str()).ok(),
            _ => None,
        };
        let target = BacklightResourceId::from_resource(&observation.resource).ok()?;
        let ObservedValue::Text(raw) = fields.get("hardware_digest")? else {
            return None;
        };
        let hardware = linura_provider_sdk::ComponentDigest::parse_hex(raw).ok()?;
        let ObservedValue::U64(security_epoch) = fields.get("security_epoch")? else {
            return None;
        };
        let ObservedValue::Bool(secure) = fields.get("secure")? else {
            return None;
        };
        let owner = linura_core::BacklightDisplayScope {
            lock: linura_core::SessionLockId::from_resource(&resource("lock_resource")?).ok()?,
            topology: linura_core::DisplayTopologyId::from_resource(&resource(
                "topology_resource",
            )?)
            .ok()?,
            security_epoch: *security_epoch,
            secure: *secure,
        };
        let safety = Self {
            hardware,
            owner,
            recovery: commitment("recovery_digest")?,
            enrollment: commitment("enrollment_digest")?,
            scope: commitment("scope_digest")?,
            minimum: number("qualified_minimum")?,
            maximum: number("maximum")?,
            original: number("original_value")?,
            current: number(NATIVE_CHANGE_KEY)?,
        };
        if observation.provider.as_str() != PROVIDER
            || observation.capability.as_str() != OBSERVATION
            || observation.authority != ObservationAuthority::NativeApi
            || safety.owner.lock.epoch() != target.epoch()
            || safety.owner.topology.session() != target.epoch()
            || matches!(safety.owner.security_epoch, 0 | u64::MAX)
            || safety.owner.secure
            || safety.hardware == linura_provider_sdk::ComponentDigest::from_bytes([0; 32])
            || safety.hardware.to_hex() != *raw
            || !(1..=2000).contains(&observation.valid_for_ms)
            || observation.sequence == 0
            || fields.len() != 16
            || safety.minimum == 0
            || safety.minimum >= safety.maximum
            || !(safety.minimum..=safety.maximum).contains(&safety.original)
            || !(safety.minimum..=safety.maximum).contains(&safety.current)
            || number("requested_value")? != safety.current
            || fields.get("recovery_accessible")? != &ObservedValue::Bool(true)
            || fields.get("calibration_current")? != &ObservedValue::Bool(true)
            || fields.get("display_safe")? != &ObservedValue::Bool(true)
        {
            return None;
        }
        Some(safety)
    }

    pub(crate) fn change(
        &self,
        plan: &linura_planner::ReconciliationPlan,
    ) -> Option<ProposedBacklightChange> {
        let [change] = plan.changes.as_slice() else {
            return None;
        };
        if change.key != NATIVE_CHANGE_KEY
            || plan.provider.as_str() != PROVIDER
            || plan.observation_capability.as_str() != OBSERVATION
            || self.original != self.current
            || canonical_value(change.current.as_deref()?).ok()? != self.original
        {
            return None;
        }
        ProposedBacklightChange::new(
            BacklightResourceId::from_resource(&plan.resource).ok()?,
            &change.desired,
            self.minimum,
            self.maximum,
        )
        .ok()
        .filter(|change| change.native_value != self.original)
    }
}

/// Retained inside the one-shot permit. Project the exact canonical plan
/// before spending, without assigning a minimum or trusting an adapter's
/// proposed effect. Physical admission is a separate, mandatory check.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct BacklightReservation {
    effect: linura_provider_sdk::ComponentDigest,
    safety: BacklightSafety,
    issued: u64,
    expires: u64,
}

impl BacklightReservation {
    pub(crate) fn review(
        plan: &linura_planner::ReconciliationPlan,
        observation: &linura_observation::ObservationEnvelope,
        risk: RiskClass,
        issued: u64,
        expires: u64,
    ) -> Option<Self> {
        if plan.has_blockers()
            || risk < RiskClass::SecuritySensitive
            || observation.resource != plan.resource
            || issued == 0
            || issued >= expires
        {
            return None;
        }
        let safety = BacklightSafety::read(observation)?;
        let projected = safety.change(plan)?;
        Some(Self {
            effect: projected.effect_descriptor().ok()?.digest(),
            safety,
            issued,
            expires,
        })
    }

    pub(crate) fn owner(&self) -> &linura_core::BacklightDisplayScope {
        &self.safety.owner
    }

    pub(crate) fn enrollment(&self) -> &linura_transaction::ContentDigest {
        &self.safety.enrollment
    }

    pub(crate) fn scope(&self) -> &linura_transaction::ContentDigest {
        &self.safety.scope
    }

    pub(crate) fn bounds(&self) -> (u32, u32) {
        (self.safety.minimum, self.safety.maximum)
    }

    pub(crate) fn matches(&self, effect: &EffectDescriptor) -> bool {
        self.effect == effect.digest()
    }

    pub(crate) fn expiry_for(&self, original: u32, now: u64) -> Option<u64> {
        (self.safety.original == original && (self.issued..self.expires).contains(&now))
            .then_some(self.expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> BacklightResourceId {
        use linura_core::{BacklightDeviceGeneration, BootId, SessionEpoch};
        BacklightResourceId::new(
            SessionEpoch::new(
                BootId::new("abcd1234-1234-4567-89ab-0123456789ab")
                    .unwrap_or_else(|e| unreachable!("{e}")),
                1000,
                "c2",
                42,
            )
            .unwrap_or_else(|e| unreachable!("{e}")),
            BacklightDeviceGeneration::new("98765432-1234-4567-89ab-0123456789ab")
                .unwrap_or_else(|e| unreachable!("{e}")),
        )
        .unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn change() -> ProposedBacklightChange {
        ProposedBacklightChange::new(target(), "50", 20, 100)
            .unwrap_or_else(|e| unreachable!("{e:?}"))
    }

    #[test]
    fn proposed_effect_binds_one_exact_resource_and_native_value() {
        let change = change();
        let effect = change
            .effect_descriptor()
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(
            ProposedBacklightChange::from_effect(&effect, 20, 100),
            Ok(change.clone())
        );
        assert_eq!(change.native_value(), 50);
        assert_eq!(change.target(), &target());
        assert_eq!(effect.operation, EFFECT_OPERATION);
        assert_eq!(
            effect.canonical_payload,
            format!("resource={}\nnative_value=50\n", effect.resource.as_str()).as_bytes()
        );
        let next = ProposedBacklightChange::new(target(), "51", 20, 100)
            .unwrap_or_else(|e| unreachable!("{e:?}"))
            .effect_descriptor()
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_ne!(effect.digest(), next.digest());
    }

    #[test]
    fn effect_decoder_rejects_widened_methods_routes_and_payloads() {
        let effect = change()
            .effect_descriptor()
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        for payload in [
            b"native_value=50\n".to_vec(),
            format!("resource={}\nnative_value=050\n", effect.resource.as_str()).into_bytes(),
            format!(
                "resource={}\nnative_value=50\nnative_value=51\n",
                effect.resource.as_str()
            )
            .into_bytes(),
            format!(
                "resource={}\nnative_value=50\nsubsystem=leds\n",
                effect.resource.as_str()
            )
            .into_bytes(),
            format!("resource={}\nnative_value=50", effect.resource.as_str()).into_bytes(),
            b"resource=backlight:physical:intel_backlight\nnative_value=50\n".to_vec(),
            vec![0xff],
            vec![b'a'; linura_provider_sdk::MAX_EFFECT_PAYLOAD_BYTES + 1],
        ] {
            let mut altered = effect.clone();
            altered.canonical_payload = payload;
            assert!(ProposedBacklightChange::from_effect(&altered, 20, 100).is_err());
        }
        for method in [
            "SetBrightness",
            "set-secure",
            "write-sysfs",
            "set-native-brightness ",
        ] {
            let mut altered = effect.clone();
            altered.operation = method.into();
            assert!(ProposedBacklightChange::from_effect(&altered, 20, 100).is_err());
        }
        let mut altered = effect.clone();
        altered.provider = ProviderId::new("systemd").unwrap_or_else(|e| unreachable!("{e}"));
        assert!(ProposedBacklightChange::from_effect(&altered, 20, 100).is_err());
        altered = effect.clone();
        altered.resource =
            linura_core::ResourceId::new(effect.resource.as_str().replace(":1000:", ":1001:"))
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(ProposedBacklightChange::from_effect(&altered, 20, 100).is_err());
        assert_eq!(
            ProposedBacklightChange::from_effect(&effect, 51, 100),
            Err(BacklightContractError::UnsafeNativeValue)
        );
        assert_eq!(
            ProposedBacklightChange::from_effect(&effect, 20, 49),
            Err(BacklightContractError::UnsafeNativeValue)
        );
        assert_eq!(
            ProposedBacklightChange::from_effect(&effect, 0, 100),
            Err(BacklightContractError::UnqualifiedMinimum)
        );
    }

    #[test]
    fn candidate_descriptor_matches_exact_s21_contract_but_is_not_live() {
        let descriptor = proposed_descriptor().unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(descriptor.class(), OperationClass::ManagedExternalEffect);
        assert_eq!(descriptor.risk_floor(), Some(RiskClass::SecuritySensitive));
        let binding = descriptor
            .effect_binding()
            .unwrap_or_else(|| unreachable!("the proposed backlight effect must be bound"));
        assert_eq!(binding.provider().as_str(), PROVIDER);
        assert_eq!(binding.observation_capability().as_str(), OBSERVATION);
        assert_eq!(binding.resource_prefix(), RESOURCE_PREFIX);
        assert_eq!(
            binding
                .change_keys()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec![NATIVE_CHANGE_KEY]
        );
        assert!(
            binding.matches_resource(
                target()
                    .resource_id()
                    .unwrap_or_else(|error| unreachable!("{error}"))
                    .as_str()
            )
        );
        assert!(!binding.matches_resource("session:lock:foreign"));
        assert!(!binding.matches_resource("backlight:virtual:gamma"));

        let active = crate::operation_registry::trusted_builtin_operation_registry()
            .unwrap_or_else(|error| unreachable!("{error}"));
        let id = OperationId::new(OPERATION_ID).unwrap_or_else(|error| unreachable!("{error}"));
        assert!(
            active.descriptor(&id).is_none(),
            "unqualified backlight mutation must remain absent from Control"
        );
    }

    #[test]
    fn native_decimal_is_strict_and_preserves_minimum() {
        assert_eq!(parse_native_change("1", 1, 100), Ok(1));
        assert_eq!(parse_native_change("100", 1, 100), Ok(100));
        assert_eq!(
            parse_native_change("4294967295", 20, u32::MAX),
            Ok(u32::MAX)
        );
        for invalid in [
            "",
            "00",
            "01",
            " 20",
            "+20",
            "20 ",
            "20\n",
            "-1",
            "1.5",
            "０",
            "4294967296",
        ] {
            assert_eq!(
                parse_native_change(invalid, 20, 100),
                Err(BacklightContractError::NoncanonicalNativeValue),
            );
        }
        assert_eq!(
            parse_native_change("0", 20, 100),
            Err(BacklightContractError::UnsafeNativeValue),
        );
        assert_eq!(
            parse_native_change("101", 20, 100),
            Err(BacklightContractError::UnsafeNativeValue),
        );
    }

    #[test]
    fn no_fabricated_minimum_or_unsupported_hardware_can_open_the_gate() {
        for (minimum, maximum) in [(0, 100), (1, 0), (101, 100)] {
            assert_eq!(
                parse_native_change("50", minimum, maximum),
                Err(BacklightContractError::UnqualifiedMinimum)
            );
        }
        assert_eq!(
            parse_native_change("19", 20, 100),
            Err(BacklightContractError::UnsafeNativeValue),
        );
        assert_eq!(parse_native_change("20", 20, 100), Ok(20));
    }
}
