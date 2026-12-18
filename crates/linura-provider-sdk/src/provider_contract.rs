#![forbid(unsafe_code)]

use std::fmt::{Display, Formatter};
use std::time::Instant;

use linura_core::{Capability, CapabilityId, ProviderId, ResourceId};
use linura_observation::{ObservationEnvelope, ProviderHealth};
use sha2::{Digest, Sha256};

pub const MAX_COMPONENT_TOKEN_BYTES: usize = 256;
pub const MAX_EFFECT_PAYLOAD_BYTES: usize = 1024;
pub const SHA256_HEX_BYTES: usize = 64;
// These domains identify the component-contract schema introduced during v0.5.
// They remain stable in v0.6 so the now-integrated handoff is compatible with
// the independently qualified executor/verifier correlation format.
const EFFECT_DOMAIN: &[u8] = b"linura:v0.5:effect:v1";
const DISPATCH_DOMAIN: &[u8] = b"linura:v0.5:dispatch-binding:v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderError {
    Unsupported(String),
    Unavailable(String),
    InvalidState(String),
    Internal(String),
}

impl Display for ProviderError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let (kind, detail) = match self {
            Self::Unsupported(detail) => ("unsupported", detail),
            Self::Unavailable(detail) => ("unavailable", detail),
            Self::InvalidState(detail) => ("invalid state", detail),
            Self::Internal(detail) => ("internal error", detail),
        };
        write!(f, "provider {kind}: {detail}")
    }
}

impl std::error::Error for ProviderError {}

/// Read-only authoritative observation provider.
///
/// Implementing `Observer` grants no planning, policy, approval, execution or
/// verification authority. One call is a bounded provider-backed probe that
/// returns Linura's canonical authoritative [`ObservationEnvelope`].
///
/// Cross-provider fan-out, global retry policy, deadlines, cancellation, query
/// coalescing, cache policy, backpressure and aggregate resource budgets belong
/// to Linura's control-plane orchestration rather than to an individual observer.
/// Transport-specific handles and values must not escape through this trait.
pub trait Observer: Send + Sync {
    fn observer_id(&self) -> ProviderId;
    fn observation_capabilities(&self) -> Vec<Capability>;
    fn health(&self) -> ProviderHealth;
    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError>;

    /// Whether Control must run a live health probe before an authoritative read.
    ///
    /// The default preserves the fail-closed provider-health gate. An observer may
    /// opt out only when `observe_authoritative` independently checks every
    /// readiness condition needed for the requested observation and reports loss
    /// of provider readiness as `ProviderError::Unavailable`.
    fn requires_live_health_preflight(&self) -> bool {
        true
    }

    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError>;

    /// Deadline-aware read mechanisms cancel pending transport work when the
    /// original monotonic deadline expires. The coordinator bounds waiting and
    /// limits outstanding work for synchronous observers.
    fn observe_authoritative_before(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
        deadline: Instant,
    ) -> Result<ObservationEnvelope, ProviderError> {
        if Instant::now() >= deadline {
            return Err(ProviderError::Unavailable(
                "observation deadline expired".into(),
            ));
        }
        self.observe_authoritative(resource, capability)
    }

    fn supports_observation(&self, capability: &CapabilityId) -> bool {
        self.observation_capabilities()
            .iter()
            .any(|candidate| &candidate.id == capability)
    }
}

/// Fixed-size content identity used by the isolated executor/verifier component
/// contract introduced in v0.5 and consumed by the v0.6 managed handoff.
///
/// A digest is correlation and integrity material. It is never a credential,
/// approval, durable dispatch permit, or independent source of authority.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ComponentDigest([u8; 32]);

impl ComponentDigest {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse_hex(value: &str) -> Result<Self, ComponentContractError> {
        if value.len() != SHA256_HEX_BYTES {
            return Err(ComponentContractError::MalformedDigest);
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = decode_hex_nibble(pair[0]).ok_or(ComponentContractError::MalformedDigest)?;
            let low = decode_hex_nibble(pair[1]).ok_or(ComponentContractError::MalformedDigest)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(SHA256_HEX_BYTES);
        for byte in self.0 {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        output
    }
}

impl Display for ComponentDigest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn decode_hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ComponentContractError {
    Empty(&'static str),
    TooLong(&'static str),
    ControlCharacter(&'static str),
    MalformedDigest,
    ZeroStateVersion,
    BindingMismatch,
}

impl Display for ComponentContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty(label) => write!(f, "{label} cannot be empty"),
            Self::TooLong(label) => write!(f, "{label} exceeds the component bound"),
            Self::ControlCharacter(label) => write!(f, "{label} contains control characters"),
            Self::MalformedDigest => f.write_str("digest must be exactly 32 bytes / 64 hex digits"),
            Self::ZeroStateVersion => f.write_str("durable state version must be non-zero"),
            Self::BindingMismatch => {
                f.write_str("dispatch binding does not match its exact material")
            }
        }
    }
}

impl std::error::Error for ComponentContractError {}

fn validate_component_token(
    label: &'static str,
    value: &str,
) -> Result<(), ComponentContractError> {
    if value.is_empty() {
        return Err(ComponentContractError::Empty(label));
    }
    if value.len() > MAX_COMPONENT_TOKEN_BYTES {
        return Err(ComponentContractError::TooLong(label));
    }
    if value.chars().any(char::is_control) {
        return Err(ComponentContractError::ControlCharacter(label));
    }
    Ok(())
}

pub(super) fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> ComponentDigest {
    let mut hasher = Sha256::new();
    hasher.update((domain.len() as u64).to_be_bytes());
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    ComponentDigest::from_bytes(hasher.finalize().into())
}

/// Canonical typed effect description used to bind a narrow executor request.
///
/// `canonical_payload` must be an operation-specific deterministic encoding,
/// not shell text, a generic command line, or arbitrary executable input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectDescriptor {
    pub provider: ProviderId,
    pub resource: ResourceId,
    pub operation: String,
    pub canonical_payload: Vec<u8>,
}

/// A content-bound description, never a permit or a native validity assertion.
/// The complete bounded intent travels as typed private adapter material; the
/// receiver must validate it against fresh native facts and recompute this exact
/// descriptor before accepting the separately prepared ExecutionBinding.
/// This preserves the established component payload bound for complete layouts.
pub fn display_layout_effect(material: &str) -> Result<EffectDescriptor, String> {
    let decoded =
        linura_core::DisplayLayoutMaterial::decode(material).map_err(|e| e.to_string())?;
    let resource = decoded
        .topology()
        .resource_id()
        .map_err(|e| e.to_string())?;
    let digest = hash_parts(b"linura.display.layout-intent.v1", &[material.as_bytes()]);
    EffectDescriptor::new(
        ProviderId::new("hyprland").map_err(|e| e.to_string())?,
        resource,
        "apply-display-layout",
        format!("LNDI-SHA256:1:{}", digest.to_hex()).into_bytes(),
    )
    .map_err(|e| e.to_string())
}

/// Correlate a fresh original-restoration effect, distinct from Apply and old
/// confirmation. Candidate bytes, checkpoint hashes and an ExecutionBinding
/// remain insufficient authority: Control must validate history/continuity,
/// derive the canonical plan and durably prepare a fresh one-use handoff.
pub fn display_restoration_effect(material: &str) -> Result<EffectDescriptor, String> {
    let decoded = linura_core::DisplayRestorationMaterial::decode(material)
        .map_err(|error| error.to_string())?;
    let resource = decoded
        .recovery_scope()
        .map_err(|error| error.to_string())?
        .resource_id()
        .map_err(|error| error.to_string())?;
    let digest = hash_parts(
        b"linura.display.original-restoration-intent.v1",
        &[material.as_bytes()],
    );
    EffectDescriptor::new(
        ProviderId::new("hyprland-recovery").map_err(|error| error.to_string())?,
        resource,
        "restore-original-display-layout",
        format!("LNRI-SHA256:1:{}", digest.to_hex()).into_bytes(),
    )
    .map_err(|error| error.to_string())
}

/// Correlation for a separately authorized terminal operation, never a release
/// credential. The canonical managed path must freshly review linked history
/// and current proof, durably prepare and consume its own sealed one-use port.
/// Neither the restoration effect nor its old ExecutionBinding can substitute.
pub fn display_finalization_effect(material: &str) -> Result<EffectDescriptor, String> {
    let decoded = linura_core::DisplayFinalizationMaterial::decode(material)
        .map_err(|error| error.to_string())?;
    let resource = decoded
        .recovery_scope()
        .map_err(|error| error.to_string())?
        .resource_id()
        .map_err(|error| error.to_string())?;
    let digest = hash_parts(
        b"linura.display.original-finalization-intent.v1",
        &[material.as_bytes()],
    );
    display_finalization_effect_for_payload(
        &resource,
        &format!("LNRF-SHA256:1:{}", digest.to_hex()),
    )
}

/// Reconstruct the same non-executable comparison descriptor from a canonical
/// plan's bounded digest value. This does not prove possession, provenance or
/// validity of complete terminal material. Control's private planning context
/// and the prepared receiver must independently recompute it from that material.
pub fn display_finalization_effect_for_payload(
    resource: &ResourceId,
    payload: &str,
) -> Result<EffectDescriptor, String> {
    linura_core::DisplayRecoveryScope::from_resource(resource).map_err(|e| e.to_string())?;
    let text = payload
        .strip_prefix("LNRF-SHA256:1:")
        .ok_or("terminal intent digest domain differs")?;
    let digest = ComponentDigest::parse_hex(text).map_err(|e| e.to_string())?;
    if digest.to_hex() != text || text == "0".repeat(64) {
        return Err("terminal intent digest is not canonical and nonzero".into());
    }
    EffectDescriptor::new(
        ProviderId::new("hyprland-recovery").map_err(|error| error.to_string())?,
        resource.clone(),
        "finalize-original-display-restoration",
        payload.as_bytes().to_vec(),
    )
    .map_err(|error| error.to_string())
}

/// Purpose-separated ordinary post-commit release correlation. Complete typed
/// material still needs Control-derived canonical review, durable prepare and
/// the actual original Root/native one-use exchange; this grants no execution.
pub fn display_ordinary_release_effect(material: &str) -> Result<EffectDescriptor, String> {
    let material_decoded =
        linura_core::DisplayOrdinaryReleaseMaterial::decode(material).map_err(|e| e.to_string())?;
    let resource = material_decoded
        .release_scope()
        .map_err(|e| e.to_string())?
        .resource_id()
        .map_err(|e| e.to_string())?;
    let digest = hash_parts(
        b"linura.display.ordinary-release-intent.v1",
        &[material.as_bytes()],
    );
    display_ordinary_release_effect_for_payload(
        &resource,
        &format!("LNOR-SHA256:1:{}", digest.to_hex()),
    )
}
/// Non-executable canonical-plan correlation only. Decoding this digest cannot
/// reconstruct complete intent, authenticated terminal history or a live grant.
pub fn display_ordinary_release_effect_for_payload(
    resource: &ResourceId,
    payload: &str,
) -> Result<EffectDescriptor, String> {
    linura_core::DisplayOrdinaryReleaseScope::from_resource(resource).map_err(|e| e.to_string())?;
    let raw = payload
        .strip_prefix("LNOR-SHA256:1:")
        .ok_or("ordinary release intent digest domain differs")?;
    let digest = ComponentDigest::parse_hex(raw).map_err(|e| e.to_string())?;
    if digest.to_hex() != raw || raw == "0".repeat(64) {
        return Err("ordinary release intent digest is not canonical and nonzero".into());
    }
    EffectDescriptor::new(
        ProviderId::new("hyprland").map_err(|e| e.to_string())?,
        resource.clone(),
        "release-ordinary-display-terminal",
        payload.as_bytes().to_vec(),
    )
    .map_err(|e| e.to_string())
}

/// Content-bound replacement-adoption description, never a current observation,
/// approval or native lifetime. Complete material must independently survive
/// Control's historical/current join and canonical managed prepare/revalidation.
/// Its digest cannot stand in for the full material at the bounded receiver.
pub fn display_kept_adoption_effect(material: &str) -> Result<EffectDescriptor, String> {
    let decoded = linura_core::DisplayKeptAdoptionMaterial::decode(material)
        .map_err(|error| error.to_string())?;
    let resource = decoded
        .scope()
        .and_then(|scope| scope.resource_id())
        .map_err(|error| error.to_string())?;
    let digest = hash_parts(
        b"linura.display.kept-adoption-intent.v1",
        &[material.as_bytes()],
    );
    display_kept_adoption_effect_for_payload(
        &resource,
        &format!("LNKA-SHA256:1:{}", digest.to_hex()),
    )
}

/// Reconstruct only a canonical plan's non-executable correlation. A valid
/// scope and digest do not authenticate old Keep, actual Root replacement,
/// current native protection or permission to detach any shared reference.
pub fn display_kept_adoption_effect_for_payload(
    resource: &ResourceId,
    payload: &str,
) -> Result<EffectDescriptor, String> {
    linura_core::DisplayKeptAdoptionScope::from_resource(resource)
        .map_err(|error| error.to_string())?;
    let raw = payload
        .strip_prefix("LNKA-SHA256:1:")
        .ok_or("kept adoption intent digest domain differs")?;
    let digest = ComponentDigest::parse_hex(raw).map_err(|error| error.to_string())?;
    if digest.to_hex() != raw || raw == "0".repeat(64) {
        return Err("kept adoption intent digest is not canonical and nonzero".into());
    }
    EffectDescriptor::new(
        ProviderId::new("hyprland").map_err(|error| error.to_string())?,
        resource.clone(),
        "adopt-kept-display-layout",
        payload.as_bytes().to_vec(),
    )
    .map_err(|error| error.to_string())
}

pub const KEPT_PREDECESSOR_RETIREMENT_RESOURCE_PREFIX: &str = "display:retire-kept-predecessor:";
pub const KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX: &str = "LNKR-SHA256:1:";

/// A named predecessor within the exact replacement topology. The scope
/// carries correlation only and must be joined to current proof by Control.
pub fn kept_predecessor_retirement_scope(
    resource: &ResourceId,
) -> Result<linura_core::DisplayKeptAdoptionScope, String> {
    let suffix = resource
        .as_str()
        .strip_prefix(KEPT_PREDECESSOR_RETIREMENT_RESOURCE_PREFIX)
        .ok_or("kept predecessor retirement resource domain differs")?;
    let adoption = ResourceId::new(format!("display:adopt-kept:{suffix}"))
        .map_err(|error| error.to_string())?;
    linura_core::DisplayKeptAdoptionScope::from_resource(&adoption)
        .map_err(|error| error.to_string())
}

pub fn display_kept_predecessor_retirement_effect(
    resource: &ResourceId,
    payload: &str,
) -> Result<EffectDescriptor, String> {
    kept_predecessor_retirement_scope(resource)?;
    let raw = payload
        .strip_prefix(KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX)
        .ok_or("kept predecessor retirement digest domain differs")?;
    let digest = ComponentDigest::parse_hex(raw).map_err(|error| error.to_string())?;
    if digest.to_hex() != raw || digest == ComponentDigest::from_bytes([0; 32]) {
        return Err("kept predecessor retirement digest must be canonical and nonzero".into());
    }
    EffectDescriptor::new(
        ProviderId::new("hyprland").map_err(|error| error.to_string())?,
        resource.clone(),
        "retire-kept-display-predecessor",
        payload.as_bytes().to_vec(),
    )
    .map_err(|error| error.to_string())
}

impl EffectDescriptor {
    pub fn new(
        provider: ProviderId,
        resource: ResourceId,
        operation: impl Into<String>,
        canonical_payload: Vec<u8>,
    ) -> Result<Self, ComponentContractError> {
        let operation = operation.into();
        validate_component_token("operation", &operation)?;
        if canonical_payload.len() > MAX_EFFECT_PAYLOAD_BYTES {
            return Err(ComponentContractError::TooLong("canonical effect payload"));
        }
        Ok(Self {
            provider,
            resource,
            operation,
            canonical_payload,
        })
    }

    pub fn digest(&self) -> ComponentDigest {
        hash_parts(
            EFFECT_DOMAIN,
            &[
                self.provider.as_str().as_bytes(),
                self.resource.as_str().as_bytes(),
                self.operation.as_bytes(),
                &self.canonical_payload,
            ],
        )
    }
}

/// Exact executor correlation material.
///
/// This structure intentionally does not depend on `linura-transaction`: the
/// one-shot `DispatchPermit` remains sealed inside Linura Control and cannot be
/// serialized, persisted, cloned, or reconstructed. v0.5 qualified this
/// integrity shape; v0.6 consumes the real permit into a one-shot authorized
/// effect before this correlation material can cross the executor transport.
///
/// Durable transaction generation zero is valid and is the first SQLite-backed
/// generation. `state_version` remains strictly non-zero.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionBinding {
    pub transaction_id: String,
    pub generation: u64,
    pub state_version: u64,
    pub authority_binding_digest: ComponentDigest,
    pub authority_use_digest: ComponentDigest,
    pub effect_digest: ComponentDigest,
    pub dispatch_digest: ComponentDigest,
}

impl ExecutionBinding {
    pub fn new(
        transaction_id: impl Into<String>,
        generation: u64,
        state_version: u64,
        authority_binding_digest: ComponentDigest,
        authority_use_digest: ComponentDigest,
        effect: &EffectDescriptor,
    ) -> Result<Self, ComponentContractError> {
        let transaction_id = transaction_id.into();
        validate_component_token("transaction id", &transaction_id)?;
        if state_version == 0 {
            return Err(ComponentContractError::ZeroStateVersion);
        }
        let effect_digest = effect.digest();
        let dispatch_digest = derive_dispatch_digest(
            &transaction_id,
            generation,
            state_version,
            authority_binding_digest,
            authority_use_digest,
            effect,
            effect_digest,
        );
        Ok(Self {
            transaction_id,
            generation,
            state_version,
            authority_binding_digest,
            authority_use_digest,
            effect_digest,
            dispatch_digest,
        })
    }

    pub fn validate_for(&self, effect: &EffectDescriptor) -> Result<(), ComponentContractError> {
        validate_component_token("transaction id", &self.transaction_id)?;
        if self.state_version == 0 {
            return Err(ComponentContractError::ZeroStateVersion);
        }
        let effect_digest = effect.digest();
        let dispatch_digest = derive_dispatch_digest(
            &self.transaction_id,
            self.generation,
            self.state_version,
            self.authority_binding_digest,
            self.authority_use_digest,
            effect,
            effect_digest,
        );
        if self.effect_digest != effect_digest || self.dispatch_digest != dispatch_digest {
            return Err(ComponentContractError::BindingMismatch);
        }
        Ok(())
    }
}

fn derive_dispatch_digest(
    transaction_id: &str,
    generation: u64,
    state_version: u64,
    authority_binding_digest: ComponentDigest,
    authority_use_digest: ComponentDigest,
    effect: &EffectDescriptor,
    effect_digest: ComponentDigest,
) -> ComponentDigest {
    let generation_bytes = generation.to_be_bytes();
    let state_version_bytes = state_version.to_be_bytes();
    let authority_binding_hex = authority_binding_digest.to_hex();
    let authority_use_hex = authority_use_digest.to_hex();
    let effect_hex = effect_digest.to_hex();
    hash_parts(
        DISPATCH_DOMAIN,
        &[
            transaction_id.as_bytes(),
            &generation_bytes,
            &state_version_bytes,
            authority_binding_hex.as_bytes(),
            authority_use_hex.as_bytes(),
            effect.provider.as_str().as_bytes(),
            effect.resource.as_str().as_bytes(),
            effect.operation.as_bytes(),
            effect_hex.as_bytes(),
        ],
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionDisposition {
    RejectedBeforeDispatch,
    Dispatched,
    Indeterminate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionOutcome {
    pub disposition: ExecutionDisposition,
    pub dispatch_digest: ComponentDigest,
    pub detail: String,
}

impl ExecutionOutcome {
    pub fn new(
        disposition: ExecutionDisposition,
        dispatch_digest: ComponentDigest,
        detail: impl Into<String>,
    ) -> Result<Self, ComponentContractError> {
        let detail = detail.into();
        validate_component_token("execution outcome detail", &detail)?;
        Ok(Self {
            disposition,
            dispatch_digest,
            detail,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationDisposition {
    Satisfied,
    NotSatisfied,
    Inconclusive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationOutcome {
    pub disposition: VerificationDisposition,
    pub detail: String,
}

impl VerificationOutcome {
    pub fn new(
        disposition: VerificationDisposition,
        detail: impl Into<String>,
    ) -> Result<Self, ComponentContractError> {
        let detail = detail.into();
        validate_component_token("verification outcome detail", &detail)?;
        Ok(Self {
            disposition,
            detail,
        })
    }
}

/// Transport-neutral shape for a deliberately narrow privileged component.
/// Implementors still require a separate authenticated authority handoff; this
/// trait does not make `ExecutionBinding` sufficient authorization.
pub trait PrivilegedExecutor: Send + Sync {
    type Request;

    fn execute_qualified(&self, request: Self::Request) -> ExecutionOutcome;
}

/// Independent verifier contract. Verification consumes expected postcondition
/// material plus fresh authoritative observation; executor receipts are not an
/// input and cannot prove machine state.
pub trait IndependentVerifier: Send + Sync {
    type Expectation;

    fn verify(
        &self,
        expectation: &Self::Expectation,
        observation: &ObservationEnvelope,
    ) -> VerificationOutcome;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
        match value {
            Ok(value) => value,
            Err(error) => unreachable!("{error:?}"),
        }
    }

    fn digest(byte: u8) -> ComponentDigest {
        ComponentDigest::from_bytes([byte; 32])
    }

    fn effect(unit: &str) -> EffectDescriptor {
        id(EffectDescriptor::new(
            id(ProviderId::new("systemd")),
            id(ResourceId::new(format!("systemd:unit:{unit}"))),
            "restart-unit",
            unit.as_bytes().to_vec(),
        ))
    }

    #[test]
    fn digest_hex_round_trip_is_canonical() {
        let value = digest(0xab);
        assert_eq!(id(ComponentDigest::parse_hex(&value.to_hex())), value);
        assert_eq!(
            id(ComponentDigest::parse_hex(&value.to_hex().to_uppercase())),
            value
        );
        assert!(ComponentDigest::parse_hex("00").is_err());
        assert!(ComponentDigest::parse_hex(&"g".repeat(64)).is_err());
    }

    #[test]
    fn kept_adoption_binds_complete_material_and_cannot_reuse_an_old_effect_binding() {
        for fixture in [
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"),
            include_str!(
                "../../linura-core/src/display_recovery/fixtures/kept-adoption-compositor.txt"
            ),
        ] {
            // Synthetic comparison fixtures, never current native/Root proof.
            let text = fixture.strip_suffix('\n').unwrap_or_else(|| unreachable!());
            let material = id(linura_core::DisplayKeptAdoptionMaterial::decode(text));
            let adoption = id(display_kept_adoption_effect(text));
            assert_eq!(adoption.provider.as_str(), "hyprland");
            assert_eq!(adoption.operation, "adopt-kept-display-layout");
            assert_eq!(adoption.resource, id(id(material.scope()).resource_id()));
            assert!(adoption.canonical_payload.starts_with(b"LNKA-SHA256:1:"));
            assert!(adoption.canonical_payload.len() < MAX_EFFECT_PAYLOAD_BYTES);
            let payload =
                std::str::from_utf8(&adoption.canonical_payload).unwrap_or_else(|_| unreachable!());
            assert_eq!(
                id(display_kept_adoption_effect_for_payload(
                    &adoption.resource,
                    payload
                )),
                adoption
            );
            let binding = id(ExecutionBinding::new(
                "transaction:kept-adoption-comparison",
                0,
                1,
                digest(1),
                digest(2),
                &adoption,
            ));
            assert!(binding.validate_for(&adoption).is_ok());
            let layout = id(display_layout_effect(material.current_text()));
            let release = id(display_ordinary_release_effect(material.release_text()));
            for other in [&layout, &release] {
                assert_ne!(adoption.digest(), other.digest());
                assert!(binding.validate_for(other).is_err());
            }
            assert!(display_layout_effect(text).is_err());
            assert!(display_restoration_effect(text).is_err());
            assert!(display_ordinary_release_effect(text).is_err());
            assert!(display_kept_adoption_effect(material.release_text()).is_err());
            let changed_root = text.replace(
                "77777777-7777-4777-8777-777777777777",
                "88888888-8888-4888-8888-888888888888",
            );
            assert_ne!(changed_root, text);
            let changed_lineage = text.replacen(&"a".repeat(64), &"c".repeat(64), 1);
            for changed in [changed_root, changed_lineage] {
                let other = id(display_kept_adoption_effect(&changed));
                assert_eq!(other.resource, adoption.resource);
                assert_ne!(other.digest(), adoption.digest());
                assert!(binding.validate_for(&other).is_err());
            }
            for raw in [
                "0".repeat(64),
                "A".repeat(64),
                "a".repeat(63),
                "g".repeat(64),
            ] {
                assert!(
                    display_kept_adoption_effect_for_payload(
                        &adoption.resource,
                        &format!("LNKA-SHA256:1:{raw}")
                    )
                    .is_err()
                );
            }
            for prefix in [
                "LNDI-SHA256:1:",
                "LNOR-SHA256:1:",
                "LNRI-SHA256:1:",
                "LNKA-SHA256:2:",
            ] {
                assert!(
                    display_kept_adoption_effect_for_payload(
                        &adoption.resource,
                        &format!("{prefix}{}", "a".repeat(64))
                    )
                    .is_err()
                );
            }
            for resource in [&layout.resource, &release.resource] {
                assert!(display_kept_adoption_effect_for_payload(resource, payload).is_err());
            }
        }
    }

    #[test]
    fn original_restoration_has_distinct_effect_identity_and_cannot_reuse_apply_binding() {
        // Candidate comparison fixture, not a live/native authority grant.
        let boot = "11111111-1111-4111-8111-111111111111";
        let owner = "22222222-2222-4222-8222-222222222222";
        let old = format!(
            "display:topology:{boot}:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:8"
        );
        let new = format!(
            "display:topology:{boot}:1000:c3:99:seat0:44444444-4444-4444-8444-444444444444:1"
        );
        let layout = |scope: &str, key: &str, x| {
            format!("LNDL:1;{scope};{key}:enabled:1920:1080:60000:1000:0:{x}:0:-;")
        };
        let original = format!(
            "LNDI:1;session:lock:{boot}:1000:c2:42:{owner}:1;{}{}",
            layout(&old, "1:2", 0),
            layout(&old, "1:2", 100)
        );
        let replacement = format!(
            "LNDI:1;session:lock:{boot}:1000:c3:99:{owner}:1;{}{}",
            layout(&new, "9:10", 100),
            layout(&new, "9:10", 0)
        );
        let material = |checkpoint: &str| {
            let mut out = "LNRI:1;".to_owned();
            for field in [
                "request:original",
                &"a".repeat(64),
                checkpoint,
                &"c".repeat(64),
                &original,
                &replacement,
                "1:2:9:10;",
            ] {
                out.push_str(&format!("{}:{field};", field.len()));
            }
            out
        };
        let encoded = material(&"b".repeat(64));
        let restored = id(display_restoration_effect(&encoded));
        let apply = id(display_layout_effect(&replacement));
        assert_eq!(restored.operation, "restore-original-display-layout");
        assert_eq!(restored.provider.as_str(), "hyprland-recovery");
        let scope = id(linura_core::DisplayRecoveryScope::from_resource(
            &restored.resource,
        ));
        assert_eq!(
            scope
                .replacement()
                .resource_id()
                .map(|id| id.as_str().to_owned()),
            Ok(new)
        );
        assert_eq!(scope.original_dispatch(), "a".repeat(64));
        assert!(restored.canonical_payload.starts_with(b"LNRI-SHA256:1:"));
        assert!(restored.canonical_payload.len() < MAX_EFFECT_PAYLOAD_BYTES);
        assert_ne!(restored.digest(), apply.digest());
        assert_ne!(
            restored.digest(),
            id(display_restoration_effect(&material(&"c".repeat(64)))).digest()
        );
        let binding = id(ExecutionBinding::new(
            "transaction:restoration",
            0,
            1,
            digest(1),
            digest(2),
            &restored,
        ));
        assert!(binding.validate_for(&restored).is_ok());
        assert!(binding.validate_for(&apply).is_err());
        assert!(display_restoration_effect(&replacement).is_err());
        let lock = id(linura_core::DisplayLayoutMaterial::decode(&replacement))
            .lock()
            .clone();
        let finalization = |guard: &str, epoch| {
            id(linura_core::DisplayFinalizationMaterial::encode(
                &id(linura_core::RequestId::new(
                    "request:restoration-for-terminal",
                )),
                &binding.dispatch_digest.to_hex(),
                &"d".repeat(64),
                guard,
                epoch,
                &lock,
                &encoded,
            ))
        };
        let terminal_text = finalization(&"e".repeat(64), 2);
        let terminal = id(display_finalization_effect(&terminal_text));
        assert_eq!(terminal.resource, restored.resource);
        assert_eq!(terminal.operation, "finalize-original-display-restoration");
        assert!(terminal.canonical_payload.starts_with(b"LNRF-SHA256:1:"));
        let payload = std::str::from_utf8(&terminal.canonical_payload)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            id(display_finalization_effect_for_payload(
                &terminal.resource,
                payload
            )),
            terminal
        );
        for bad in [
            payload.replace("LNRF", "LNRI"),
            payload.replace(":1:", ":2:"),
            payload.to_uppercase(),
            format!("{payload};"),
            "LNRF-SHA256:1:".into(),
            format!("LNRF-SHA256:1:{}", "0".repeat(64)),
        ] {
            assert!(display_finalization_effect_for_payload(&terminal.resource, &bad).is_err());
        }
        assert!(
            display_finalization_effect_for_payload(
                &id(ResourceId::new("display:topology:foreign")),
                payload
            )
            .is_err()
        );
        assert_ne!(terminal.digest(), restored.digest());
        assert_ne!(terminal.digest(), apply.digest());
        assert!(binding.validate_for(&terminal).is_err());
        let terminal_binding = id(ExecutionBinding::new(
            "transaction:finalization",
            0,
            1,
            digest(3),
            digest(4),
            &terminal,
        ));
        assert!(terminal_binding.validate_for(&terminal).is_ok());
        assert!(terminal_binding.validate_for(&restored).is_err());
        for changed in [
            finalization(&"f".repeat(64), 2),
            finalization(&"e".repeat(64), 3),
        ] {
            assert_ne!(
                terminal.digest(),
                id(display_finalization_effect(&changed)).digest()
            );
        }
        assert!(display_finalization_effect(&encoded).is_err());
        assert!(display_restoration_effect(&terminal_text).is_err());
        assert!(display_layout_effect(&encoded).is_err());
    }

    #[test]
    fn effect_identity_changes_with_provider_resource_operation_and_payload() {
        let base = effect("linura-v05-qualification-a.service");
        let provider = id(EffectDescriptor::new(
            id(ProviderId::new("different")),
            base.resource.clone(),
            base.operation.clone(),
            base.canonical_payload.clone(),
        ));
        let resource = effect("linura-v05-qualification-b.service");
        let operation = id(EffectDescriptor::new(
            base.provider.clone(),
            base.resource.clone(),
            "different-operation",
            base.canonical_payload.clone(),
        ));
        let payload = id(EffectDescriptor::new(
            base.provider.clone(),
            base.resource.clone(),
            base.operation.clone(),
            b"different".to_vec(),
        ));
        assert_ne!(base.digest(), provider.digest());
        assert_ne!(base.digest(), resource.digest());
        assert_ne!(base.digest(), operation.digest());
        assert_ne!(base.digest(), payload.digest());
    }

    #[test]
    fn durable_generation_zero_is_valid_executor_correlation_material() {
        let effect = effect("linura-v05-qualification-a.service");
        let binding = id(ExecutionBinding::new(
            "tx:test",
            0,
            1,
            digest(1),
            digest(2),
            &effect,
        ));
        assert_eq!(binding.generation, 0);
        assert_eq!(binding.validate_for(&effect), Ok(()));
    }

    #[test]
    fn execution_binding_rejects_effect_substitution() {
        let effect_a = effect("linura-v05-qualification-a.service");
        let effect_b = effect("linura-v05-qualification-b.service");
        let binding = id(ExecutionBinding::new(
            "tx:test",
            1,
            2,
            digest(1),
            digest(2),
            &effect_a,
        ));
        assert_eq!(
            binding.validate_for(&effect_b),
            Err(ComponentContractError::BindingMismatch)
        );
    }

    #[test]
    fn execution_binding_rejects_authority_use_substitution() {
        let effect = effect("linura-v05-qualification-a.service");
        let binding = id(ExecutionBinding::new(
            "tx:test",
            1,
            2,
            digest(1),
            digest(2),
            &effect,
        ));
        let substituted = id(ExecutionBinding::new(
            "tx:test",
            1,
            2,
            digest(1),
            digest(3),
            &effect,
        ));
        assert_ne!(binding.dispatch_digest, substituted.dispatch_digest);
    }
}

#[cfg(test)]
mod ordinary_release_effect_tests {
    use super::*;
    use linura_core::{
        DisplayOrdinaryReleaseLineage, DisplayOrdinaryReleaseMaterial,
        DisplayOrdinaryReleaseOutcome, DisplayRestorationMaterial,
    };
    fn value<T, E: std::fmt::Debug>(v: Result<T, E>) -> T {
        v.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    #[test]
    fn ordinary_release_correlation_cannot_alias_apply_original_restoration_or_outcome() {
        let old = value(DisplayRestorationMaterial::decode(
            include_str!("../../linura-core/src/display_recovery/fixtures/original-baseline.txt")
                .trim_end(),
        ));
        // Extract the exact framed original intent; fixture-only comparison.
        let text =
            include_str!("../../linura-core/src/display_recovery/fixtures/original-baseline.txt")
                .trim_end();
        let start = text.find("LNDI:1;").unwrap_or_else(|| unreachable!());
        let length = text[..start]
            .rsplit(';')
            .next()
            .and_then(|v| v.strip_suffix(':'))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or_else(|| unreachable!());
        let original = &text[start..start + length];
        let lineage = DisplayOrdinaryReleaseLineage {
            original_request: old.original_request().clone(),
            original_dispatch: old.original_dispatch(),
            terminal_record: &"1".repeat(64),
            original_checkpoint: old.original_checkpoint(),
            signed_binding: &"2".repeat(64),
            generation: 0,
            state_version: 9,
            current_source_guard: &"3".repeat(64),
        };
        let mut digests = std::collections::BTreeSet::new();
        for outcome in [
            DisplayOrdinaryReleaseOutcome::Keep,
            DisplayOrdinaryReleaseOutcome::Revert,
            DisplayOrdinaryReleaseOutcome::Expired,
        ] {
            let text = value(DisplayOrdinaryReleaseMaterial::encode(
                &lineage,
                outcome,
                old.original().lock(),
                original,
            ));
            let effect = value(display_ordinary_release_effect(&text));
            assert_eq!(effect.operation, "release-ordinary-display-terminal");
            assert_eq!(effect.provider.as_str(), "hyprland");
            assert!(digests.insert(effect.digest().to_hex()));
            let payload = std::str::from_utf8(&effect.canonical_payload)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(
                value(display_ordinary_release_effect_for_payload(
                    &effect.resource,
                    payload
                )),
                effect
            );
            for prefix in ["LNDI-SHA256:1:", "LNRF-SHA256:1:", "LNRI-SHA256:1:"] {
                assert!(
                    display_ordinary_release_effect_for_payload(
                        &effect.resource,
                        &format!("{prefix}{}", "1".repeat(64))
                    )
                    .is_err()
                );
            }
            for bad in [
                "0".repeat(64),
                "a".repeat(63),
                "A".repeat(64),
                "sha256:denied".into(),
            ] {
                assert!(
                    display_ordinary_release_effect_for_payload(
                        &effect.resource,
                        &format!("LNOR-SHA256:1:{bad}")
                    )
                    .is_err()
                );
            }
            assert!(
                display_finalization_effect_for_payload(
                    &effect.resource,
                    &format!("LNRF-SHA256:1:{}", "1".repeat(64))
                )
                .is_err()
            );
            assert!(
                display_ordinary_release_effect_for_payload(
                    &value(old.recovery_scope())
                        .resource_id()
                        .unwrap_or_else(|e| unreachable!("{e}")),
                    payload
                )
                .is_err()
            );
        }
        assert!(display_ordinary_release_effect(original).is_err());
        assert!(display_ordinary_release_effect(text).is_err());
    }
}
