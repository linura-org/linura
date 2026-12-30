//! S18-3: Control-owned, non-authorizing NetworkManager operation semantics.
//!
//! No candidate in this module is registered for execution. The typed table
//! refines review and denial only: it cannot create an approval, durable
//! prepare, native grant, executor payload, or recovery replay. The inherited
//! managed lifecycle is the *only* future durable-authority route.

use linura_core::{
    ActorKind, NetworkAccessPointId, NetworkActiveConnectionId, NetworkDeviceId,
    NetworkManagerEpoch, NetworkObservationId, NetworkProfileRevision, OperationClass, RiskClass,
};
use linura_observation::{ObservationAuthority, ObservationEnvelope, ObservedValue};
use linura_planner::{PlanStatus, ReconciliationPlan};
use linura_transaction::ContentDigest;

mod evidence;
pub use evidence::{NetworkEvidence, NetworkReadWindow};
use linura_transaction::TransactionState;

use crate::AuthenticatedPrincipal;

pub const NETWORK_PROVIDER: &str = "networkmanager";
const MAX_EVIDENCE_BYTES: usize = 1024;
const MAX_OBSERVATION_AGE_US: u64 = 5_000_000;
const MAX_IMPACT_ENTRIES: u32 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkOperation {
    WifiScan,
    NetworkingEnabled,
    WifiEnabled,
    ConnectionActivate,
    ConnectionDeactivate,
    WifiJoin,
    ProfileCreate,
    ProfileUpdate,
    ProfileDelete,
}

impl NetworkOperation {
    pub const ALL: [Self; 9] = [
        Self::WifiScan,
        Self::NetworkingEnabled,
        Self::WifiEnabled,
        Self::ConnectionActivate,
        Self::ConnectionDeactivate,
        Self::WifiJoin,
        Self::ProfileCreate,
        Self::ProfileUpdate,
        Self::ProfileDelete,
    ];

    pub const fn operation_id(self) -> &'static str {
        match self {
            Self::WifiScan => "operation:network.wifi.scan",
            Self::NetworkingEnabled => "operation:network.networking.set-enabled",
            Self::WifiEnabled => "operation:network.wifi.set-enabled",
            Self::ConnectionActivate => "operation:network.connection.activate",
            Self::ConnectionDeactivate => "operation:network.connection.deactivate",
            Self::WifiJoin => "operation:network.wifi.join",
            Self::ProfileCreate => "operation:network.profile.create",
            Self::ProfileUpdate => "operation:network.profile.update",
            Self::ProfileDelete => "operation:network.profile.delete",
        }
    }

    pub const fn class(self) -> OperationClass {
        OperationClass::ManagedExternalEffect
    }

    pub const fn floor(self) -> RiskClass {
        match self {
            Self::WifiScan => RiskClass::UserState,
            Self::ProfileDelete => RiskClass::Destructive,
            _ => RiskClass::SecuritySensitive,
        }
    }

    pub const fn observation_capability(self) -> &'static str {
        match self {
            Self::WifiScan => "networkmanager.wifi.observe",
            Self::NetworkingEnabled | Self::WifiEnabled => "networkmanager.manager.observe",
            _ => "networkmanager.connections.observe",
        }
    }

    pub const fn change_key(self) -> &'static str {
        match self {
            Self::WifiScan => "scan_requested",
            Self::NetworkingEnabled => "networking_enabled",
            Self::WifiEnabled => "wireless_enabled",
            Self::ConnectionActivate | Self::ConnectionDeactivate | Self::WifiJoin => "active",
            Self::ProfileCreate | Self::ProfileUpdate => "typed_profile",
            Self::ProfileDelete => "removed",
        }
    }

    pub const fn impacts_connectivity(self) -> bool {
        !matches!(self, Self::WifiScan)
    }

    pub const fn always_requires_local_recovery(self) -> bool {
        matches!(
            self,
            Self::NetworkingEnabled
                | Self::WifiEnabled
                | Self::ConnectionActivate
                | Self::ConnectionDeactivate
                | Self::WifiJoin
                | Self::ProfileDelete
        )
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.operation_id() == id)
    }
}

/// An exact typed native target is correlation only, *never* effect authority.
/// It must match the same provider epoch as the fresh observation.
#[derive(Clone, Copy, Debug)]
pub enum NetworkTarget<'a> {
    Manager(&'a NetworkManagerEpoch),
    WifiDevice(&'a NetworkDeviceId),
    Profile {
        device: Option<&'a NetworkDeviceId>,
        profile: &'a NetworkProfileRevision,
    },
    WifiJoin {
        access_point: &'a NetworkAccessPointId,
        profile: &'a NetworkProfileRevision,
    },
    Activation(&'a NetworkActiveConnectionId),
    Settings(&'a NetworkManagerEpoch),
}

impl NetworkTarget<'_> {
    fn epoch(&self) -> &NetworkManagerEpoch {
        match self {
            Self::Manager(epoch) | Self::Settings(epoch) => epoch,
            Self::WifiDevice(device) => device.epoch(),
            Self::Profile { profile, .. } | Self::WifiJoin { profile, .. } => profile.epoch(),
            Self::Activation(activation) => activation.device().epoch(),
        }
    }
}

/// Fingerprints of independently collected effective configuration, including
/// route tables, DNS priority, VPN and link membership. Counts alone cannot
/// identify a changed default gateway or resolver. No addresses enter audit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPaths {
    pub ipv4: ContentDigest,
    pub ipv6: ContentDigest,
    pub dns: ContentDigest,
    pub links_and_vpn: ContentDigest,
}

/// A bounded preview of possible network disruption. These values are *not*
/// independently authenticated native facts. They can reject a review, but
/// never grant permission, prove local fallback, or authorize a dispatch.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct NetworkImpact {
    pub ipv4_default_routes_at_risk: u32,
    pub ipv6_default_routes_at_risk: u32,
    pub dns_servers_at_risk: u32,
    pub remote_control_path_at_risk: bool,
    pub offline_local_recovery_reviewed: bool,
    pub native_impact_complete: bool,
    pub before: Option<NetworkPaths>,
    pub expected: Option<NetworkPaths>,
    pub last_link_at_risk: bool,
    pub exclusive_profile_ownership: bool,
    pub inactive_on_selected_device: bool,
}

impl NetworkImpact {
    fn significant(&self) -> bool {
        self.ipv4_default_routes_at_risk > 0
            || self.ipv6_default_routes_at_risk > 0
            || self.dns_servers_at_risk > 0
    }

    fn require_safe_preview(&self, operation: NetworkOperation) -> Result<(), NetworkReviewError> {
        if self.ipv4_default_routes_at_risk > MAX_IMPACT_ENTRIES
            || self.ipv6_default_routes_at_risk > MAX_IMPACT_ENTRIES
            || self.dns_servers_at_risk > MAX_IMPACT_ENTRIES
        {
            return Err(NetworkReviewError::ImpactTooLarge);
        }
        if operation.impacts_connectivity() && !self.native_impact_complete {
            return Err(NetworkReviewError::UnknownNativeImpact);
        }
        if self.remote_control_path_at_risk {
            return Err(NetworkReviewError::RemoteControlPathAtRisk);
        }
        if (operation.always_requires_local_recovery()
            || self.significant()
            || self.last_link_at_risk)
            && !self.offline_local_recovery_reviewed
        {
            return Err(NetworkReviewError::OfflineLocalRecoveryUnproven);
        }
        if operation.impacts_connectivity() && (self.before.is_none() || self.expected.is_none()) {
            return Err(NetworkReviewError::UnknownNativeImpact);
        }
        if operation == NetworkOperation::ProfileDelete && !self.exclusive_profile_ownership {
            return Err(NetworkReviewError::SharedOrUnknownOwnership);
        }
        if matches!(
            operation,
            NetworkOperation::ConnectionActivate | NetworkOperation::WifiJoin
        ) && !self.inactive_on_selected_device
        {
            return Err(NetworkReviewError::UnknownNativeImpact);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkReviewError {
    UnauthenticatedPrincipal,
    NonInteractiveActor,
    NoncanonicalPlan,
    PlanBlocked,
    NoChange,
    InvalidEvidence,
    InvalidObservation,
    IdentityEpochChanged,
    TargetMismatch,
    UnexpectedProvider,
    UnexpectedCapability,
    UnexpectedResource,
    UnexpectedPostcondition,
    RiskDowngrade,
    ImpactTooLarge,
    UnknownNativeImpact,
    RemoteControlPathAtRisk,
    OfflineLocalRecoveryUnproven,
    ProtectedProfilePayloadUnavailable,
    SharedOrUnknownOwnership,
    ReviewChanged,
    UncorroboratedPostcondition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkReviewDisposition {
    /// All nine operations remain unregistered and impossible to dispatch.
    AwaitingSeparateNativeQualification,
}

#[derive(Clone, Eq, PartialEq)]
pub struct NetworkAuthorityAssessment {
    operation: NetworkOperation,
    risk: RiskClass,
    disposition: NetworkReviewDisposition,
    review_digest: ContentDigest,
    observation: NetworkObservationId,
    source_digest: ContentDigest,
    device_digest: Option<ContentDigest>,
    access_point_digest: Option<ContentDigest>,
    selected_access_point: Option<NetworkAccessPointId>,
    activation_generation: Option<u64>,
    activation_profile_digest: Option<ContentDigest>,
    sample_unix_ms: u64,
    selected_device: Option<NetworkDeviceId>,
    selected_profile: Option<NetworkProfileRevision>,
    impact: NetworkImpact,
    desired: bool,
    last_scan: Option<i64>,
}

impl std::fmt::Debug for NetworkAuthorityAssessment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkAuthorityAssessment")
            .field("operation", &self.operation)
            .field("risk", &self.risk)
            .field("disposition", &self.disposition)
            .finish_non_exhaustive()
    }
}

impl NetworkAuthorityAssessment {
    /// Compare a freshly reconstructed review with the retained original.
    /// No approval, grant or dispatch permit can result from equality.
    fn require_unchanged(&self, current: &Self) -> Result<(), NetworkReviewError> {
        if self != current {
            return Err(NetworkReviewError::ReviewChanged);
        }
        Ok(())
    }

    pub const fn risk(&self) -> RiskClass {
        self.risk
    }

    pub const fn disposition(&self) -> NetworkReviewDisposition {
        self.disposition
    }

    pub const fn operation(&self) -> NetworkOperation {
        self.operation
    }
}

/// A recovery decision does not issue a dispatch permit. It is only a
/// description of the existing durable TransactionStore state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkRecoveryRule {
    NeverDispatch,
    ObserveOnly,
    AwaitOriginalDurableCommit,
    TerminalNoReplay,
}

pub const fn recovery_rule(state: TransactionState) -> NetworkRecoveryRule {
    match state {
        TransactionState::Prepared => NetworkRecoveryRule::NeverDispatch,
        TransactionState::Indeterminate | TransactionState::RecoveryBlocked => {
            NetworkRecoveryRule::ObserveOnly
        }
        TransactionState::Verified => NetworkRecoveryRule::AwaitOriginalDurableCommit,
        TransactionState::Committed | TransactionState::Aborted => {
            NetworkRecoveryRule::TerminalNoReplay
        }
    }
}

fn expected_resource(
    operation: NetworkOperation,
    target: NetworkTarget<'_>,
) -> Result<String, NetworkReviewError> {
    match (operation, target) {
        (NetworkOperation::WifiScan, NetworkTarget::WifiDevice(device)) => Ok(format!(
            "networkmanager:wifi:{}",
            device.interface().as_str()
        )),
        (
            NetworkOperation::NetworkingEnabled | NetworkOperation::WifiEnabled,
            NetworkTarget::Manager(_),
        ) => Ok("networkmanager:manager".into()),
        (NetworkOperation::WifiJoin, NetworkTarget::WifiJoin { profile, .. })
        | (
            NetworkOperation::ConnectionActivate,
            NetworkTarget::Profile {
                device: Some(_),
                profile,
            },
        )
        | (
            NetworkOperation::ProfileUpdate | NetworkOperation::ProfileDelete,
            NetworkTarget::Profile {
                device: None,
                profile,
            },
        ) => Ok(format!(
            "networkmanager:profile:{}",
            profile.object().sequence()
        )),
        (NetworkOperation::ConnectionDeactivate, NetworkTarget::Activation(activation)) => Ok(
            format!("networkmanager:active:{}", activation.object().sequence()),
        ),
        (NetworkOperation::ProfileCreate, NetworkTarget::Settings(_)) => {
            Ok("networkmanager:connections".into())
        }
        _ => Err(NetworkReviewError::TargetMismatch),
    }
}

/// Read-only, non-granting Control review. These facts are correlation; future
/// executors must independently re-attest exact native identity *and* source
/// before a durable prepare or native dispatch can ever be added by S18-4+.
pub fn assess_network_candidate(
    principal: &AuthenticatedPrincipal,
    plan: &ReconciliationPlan,
    operation: NetworkOperation,
    target: NetworkTarget<'_>,
    evidence: NetworkEvidence<'_>,
    window: NetworkReadWindow<'_>,
    impact: NetworkImpact,
) -> Result<NetworkAuthorityAssessment, NetworkReviewError> {
    let uid = principal
        .as_str()
        .strip_prefix("unix:uid:")
        .ok_or(NetworkReviewError::UnauthenticatedPrincipal)?;
    if uid.is_empty()
        || (uid.len() > 1 && uid.starts_with('0'))
        || !uid.bytes().all(|byte| byte.is_ascii_digit())
        || matches!(uid.parse::<u32>(), Err(_) | Ok(0 | u32::MAX))
    {
        return Err(NetworkReviewError::UnauthenticatedPrincipal);
    }
    if plan.actor.kind != ActorKind::Human || !plan.actor.interactive {
        return Err(NetworkReviewError::NonInteractiveActor);
    }
    if plan.execution_authorized() {
        return Err(NetworkReviewError::NoncanonicalPlan);
    }
    let observation = evidence.observation;
    let current_epoch = window.epoch;
    if !matches!(
        plan.status,
        PlanStatus::ChangeProposed | PlanStatus::NoChange
    ) || plan.has_blockers()
    {
        return Err(NetworkReviewError::PlanBlocked);
    }
    if plan.observed_evidence_id.trim().is_empty()
        || plan.observed_evidence_id.len() > MAX_EVIDENCE_BYTES
        || plan.observed_evidence_id.chars().any(char::is_control)
    {
        return Err(NetworkReviewError::InvalidEvidence);
    }
    observation
        .require_fresh(
            current_epoch,
            window.now_monotonic_us,
            MAX_OBSERVATION_AGE_US,
        )
        .map_err(|_| NetworkReviewError::InvalidObservation)?;
    current_epoch
        .require_same(target.epoch())
        .map_err(|_| NetworkReviewError::IdentityEpochChanged)?;
    if let NetworkTarget::Profile {
        device: Some(device),
        profile,
    } = target
    {
        current_epoch
            .require_same(device.epoch())
            .map_err(|_| NetworkReviewError::IdentityEpochChanged)?;
        current_epoch
            .require_same(profile.epoch())
            .map_err(|_| NetworkReviewError::IdentityEpochChanged)?;
    }
    if let NetworkTarget::WifiJoin { access_point, .. } = target
        && evidence
            .access_point
            .is_none_or(|ap| ap.sequence != access_point.observation_generation())
    {
        return Err(NetworkReviewError::InvalidObservation);
    }
    if plan.provider.as_str() != NETWORK_PROVIDER {
        return Err(NetworkReviewError::UnexpectedProvider);
    }
    if plan.observation_capability.as_str() != operation.observation_capability() {
        return Err(NetworkReviewError::UnexpectedCapability);
    }
    if plan.resource.as_str() != expected_resource(operation, target)? {
        return Err(NetworkReviewError::UnexpectedResource);
    }
    if plan.status == PlanStatus::NoChange {
        // A no-op is a refusal, never an audited success or a shortcut around
        // contemporary identity, source and policy checks.
        if !plan.changes.is_empty()
            || plan.prospective_risk != RiskClass::ReadOnly
            || !matches!(
                operation,
                NetworkOperation::NetworkingEnabled | NetworkOperation::WifiEnabled
            )
        {
            return Err(NetworkReviewError::NoncanonicalPlan);
        }
        let current = evidence.current(plan, operation, target, window)?;
        evidence.require_canonical(plan, operation, current, current)?;
        crate::policy_review::review_plan(principal, plan)
            .map_err(|_| NetworkReviewError::NoncanonicalPlan)?;
        return Err(NetworkReviewError::NoChange);
    }
    if plan.changes.len() != 1 || plan.changes[0].key != operation.change_key() {
        return Err(NetworkReviewError::UnexpectedPostcondition);
    }
    let desired = plan.changes[0].desired.as_str();
    match operation {
        NetworkOperation::WifiScan
        | NetworkOperation::ConnectionActivate
        | NetworkOperation::WifiJoin
        | NetworkOperation::ProfileDelete
            if desired != "true" =>
        {
            return Err(NetworkReviewError::UnexpectedPostcondition);
        }
        NetworkOperation::ConnectionDeactivate if desired != "false" => {
            return Err(NetworkReviewError::UnexpectedPostcondition);
        }
        NetworkOperation::NetworkingEnabled | NetworkOperation::WifiEnabled
            if !matches!(desired, "true" | "false") =>
        {
            return Err(NetworkReviewError::UnexpectedPostcondition);
        }
        // Typed profile requests in S18-8 must never be collapsed into an
        // opaque string, JSON, arbitrary settings map, or credential-bearing
        // canonical PlanDesiredStateRequest. Classify, then reject here.
        NetworkOperation::ProfileCreate | NetworkOperation::ProfileUpdate => {
            return Err(NetworkReviewError::ProtectedProfilePayloadUnavailable);
        }
        _ => {}
    }
    // The canonical planner classifies changed resources as SystemMutation.
    // The trusted S18 operation table *raises* that baseline to the fixed
    // reviewed floor. A forged plan reporting a lesser-than-mutation risk
    // for an actual change is denied; never accept a client-provided low
    // risk as an override, and never turn this assessment into a permit.
    if plan.prospective_risk < RiskClass::SystemMutation {
        return Err(NetworkReviewError::RiskDowngrade);
    }
    let current = plan.changes[0].current.as_deref();
    if !matches!(current, Some("true" | "false")) || current == Some(desired) {
        return Err(NetworkReviewError::UnexpectedPostcondition);
    }
    impact.require_safe_preview(operation)?;
    let actual = evidence.current(plan, operation, target, window)?;
    if current != Some(if actual { "true" } else { "false" }) {
        return Err(NetworkReviewError::UnexpectedPostcondition);
    }
    evidence.require_canonical(plan, operation, actual, desired == "true")?;
    // Reuse Control's canonical subject validation, including semantic lineage,
    // findings and authenticated principal. While unregistered, even a valid
    // assessment must stay blocked by trusted policy. A classification drift
    // to allow or approval cannot silently convert a preview into permission.
    let mut classified = plan.clone();
    classified.prospective_risk = plan.prospective_risk.max(operation.floor());
    let review = crate::policy_review::review_plan(principal, &classified)
        .map_err(|_| NetworkReviewError::NoncanonicalPlan)?;
    if review.subject().prospective_risk() != classified.prospective_risk
        || !matches!(
            review.decision(),
            linura_policy::PolicyDecision::Blocked { .. }
        )
    {
        return Err(NetworkReviewError::NoncanonicalPlan);
    }
    Ok(NetworkAuthorityAssessment {
        operation,
        risk: review.subject().prospective_risk(),
        review_digest: crate::durable_authority::digest_review(&review)
            .map_err(|_| NetworkReviewError::InvalidEvidence)?,
        observation: observation.clone(),
        source_digest: evidence::digest(evidence.source)?,
        device_digest: evidence.device.map(evidence::digest).transpose()?,
        access_point_digest: evidence.access_point.map(evidence::digest).transpose()?,
        selected_access_point: match target {
            NetworkTarget::WifiJoin { access_point, .. } => Some(access_point.clone()),
            _ => None,
        },
        activation_generation: match target {
            NetworkTarget::Activation(active) => Some(active.activation_generation()),
            _ => None,
        },
        activation_profile_digest: evidence.saved_profile.map(evidence::digest).transpose()?,
        sample_unix_ms: evidence.latest_timestamp(),
        selected_profile: match target {
            NetworkTarget::Profile { profile, .. } | NetworkTarget::WifiJoin { profile, .. } => {
                Some(profile.clone())
            }
            _ => None,
        },
        selected_device: match target {
            NetworkTarget::WifiJoin { access_point, .. } => Some(access_point.device().clone()),
            NetworkTarget::WifiDevice(device)
            | NetworkTarget::Profile {
                device: Some(device),
                ..
            } => Some(device.clone()),
            _ => None,
        },
        desired: desired == "true",
        last_scan: evidence.last_scan(),
        impact,
        disposition: NetworkReviewDisposition::AwaitingSeparateNativeQualification,
    })
}

pub(crate) fn require_inactive_route_excluded(
    provider: &str,
    resource: &str,
    capability: &str,
) -> Result<(), &'static str> {
    require_network_effect_inactive(provider)?;
    require_non_network_target(resource, capability)
}

// A provider substitution must not move any reserved network resource or
// observation capability into a registered effect belonging to another domain.
pub(crate) fn require_non_network_target(
    resource: &str,
    capability: &str,
) -> Result<(), &'static str> {
    if resource.starts_with("networkmanager:") || capability.starts_with("networkmanager.") {
        return Err("unqualified NetworkManager target is reserved for observation");
    }
    Ok(())
}

/// No speculative source, client, observation, or policy receipt can promote
/// one of the candidate network operations to the managed execution route.
pub(crate) fn require_network_effect_inactive(provider: &str) -> Result<(), &'static str> {
    if provider == NETWORK_PROVIDER {
        return Err("S18 network mutations are not natively qualified or registered");
    }
    Ok(())
}

// Transient registrations are untrusted for S18: passive discovery is a
// query, while RequestScan emits radio traffic and is a managed candidate.
// An arbitrary provider label cannot launder an operation:network.* request
// into the audio/transient executor, and neither may a network provider
// borrow a different operation ID to bypass source classification.
pub(crate) fn require_network_transient_inactive(
    provider: &str,
    operation_id: &str,
) -> Result<(), &'static str> {
    if provider == NETWORK_PROVIDER || operation_id.starts_with("operation:network.") {
        return Err("S18 network mutations cannot enter the transient executor");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
