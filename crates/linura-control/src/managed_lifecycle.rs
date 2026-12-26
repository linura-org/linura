use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display, Formatter};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod backlight;
#[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
mod backlight_fixture;
#[cfg(feature = "s21-backlight-storage-fixture")]
pub use backlight_fixture::qualify_backlight_storage;

mod display;
pub(crate) use display::CheckedKeptPredecessorPlan;
pub use display::{
    AuthorizedDisplayApplication, AuthorizedDisplayContinuation, AuthorizedKeptAdoptionCompletion,
    AuthorizedKeptDisplayAdoption, AuthorizedKeptPredecessorRetirement,
    AuthorizedOrdinaryDisplayCompletion, AuthorizedOrdinaryDisplayCurrentCommit,
    AuthorizedOrdinaryDisplayFinalRetirement, AuthorizedOrdinaryDisplayNativePowerRetirement,
    AuthorizedOrdinaryDisplayRelease, AuthorizedOrdinaryDisplayRootPowerRetirement,
    AuthorizedOriginalDisplayCompletion, AuthorizedOriginalDisplayCurrentCommit,
    AuthorizedOriginalDisplayFinalRetirement, AuthorizedOriginalDisplayFinalization,
    AuthorizedOriginalDisplayNativePowerRetirement,
    AuthorizedOriginalDisplayNativeReleaseReservation, AuthorizedOriginalDisplayNativeReleaseSpend,
    AuthorizedOriginalDisplayRestoration, AuthorizedOriginalDisplayRetirementPreparation,
    AuthorizedOriginalDisplayRootPowerRetirement, DISPLAY_CONFIRMATION_WINDOW_MS,
    DisplayAttemptQuery, DisplayContinuationAction, DisplayDecisionAuthorizer,
    DisplayDecisionChallenge, DisplaySuccessorPredecessor, DisplayTransactionPort,
    DisplayVerificationTarget, IndependentDisplayVerifier, IndependentKeptAdoptionVerifier,
    IndependentKeptPredecessorRetirementVerifier, KeptAdoptionCheckpointInventory,
    KeptAdoptionCompletionPort, KeptAdoptionEvidence, KeptDisplayAdoptionAuthorizer,
    KeptDisplayAdoptionHandoff, KeptDisplayAdoptionPort, KeptDisplayAdoptionRequest,
    KeptDisplayAdoptionReview, KeptPredecessorArchivalPort, KeptPredecessorComparison,
    KeptPredecessorRetirementApproval, KeptPredecessorRetirementAuthorizer,
    KeptPredecessorRetirementEvidence, KeptPredecessorRetirementHandoff,
    KeptPredecessorRetirementPort, KeptPredecessorRetirementRequest,
    KeptPredecessorRetirementReview, OrdinaryDisplayCommittedAdoption,
    OrdinaryDisplayCompletionPort, OrdinaryDisplayCompletionReceipt, OrdinaryDisplayCurrentCommit,
    OrdinaryDisplayCurrentCommitPort, OrdinaryDisplayCurrentInspection,
    OrdinaryDisplayFinalRetirementPort, OrdinaryDisplayFinalRetirementVerification,
    OrdinaryDisplayHandoffInspection, OrdinaryDisplayHandoffVerification,
    OrdinaryDisplayNativePowerInspection, OrdinaryDisplayNativePowerRetirementPort,
    OrdinaryDisplayOriginalInspection, OrdinaryDisplayQualifiedCurrent,
    OrdinaryDisplayReleaseAuthorizer, OrdinaryDisplayReleaseChallenge,
    OrdinaryDisplayReleaseInspection, OrdinaryDisplayReleasePort, OrdinaryDisplayReleaseReceipt,
    OrdinaryDisplayReleaseRequest, OrdinaryDisplayReleasedCurrent,
    OrdinaryDisplayReleasedCurrentCompletion, OrdinaryDisplayReleasedCurrentPort,
    OrdinaryDisplayRootPowerInspection, OrdinaryDisplayRootPowerRetirementPort,
    OriginalDisplayCompletionPort, OriginalDisplayCompletionReceipt, OriginalDisplayCurrentCommit,
    OriginalDisplayCurrentCommitPort, OriginalDisplayCurrentInspection,
    OriginalDisplayCurrentVerification, OriginalDisplayFinalRetirementPort,
    OriginalDisplayFinalRetirementVerification, OriginalDisplayFinalizationAuthorizer,
    OriginalDisplayFinalizationChallenge, OriginalDisplayFinalizationInspection,
    OriginalDisplayFinalizationPort, OriginalDisplayFinalizationReceipt,
    OriginalDisplayFinalizationRequest, OriginalDisplayNativeHandoffInspection,
    OriginalDisplayNativeHandoffVerification, OriginalDisplayNativePowerInspection,
    OriginalDisplayNativePowerRetirementPort, OriginalDisplayNativeReleaseReservationPort,
    OriginalDisplayNativeReleaseSpendPort, OriginalDisplayQualifiedCurrent,
    OriginalDisplayQuiescenceInspection, OriginalDisplayReleasedCurrent,
    OriginalDisplayReleasedCurrentCompletion, OriginalDisplayReleasedCurrentPort,
    OriginalDisplayRestorationPort, OriginalDisplayRestorationReceipt,
    OriginalDisplayRestorationRequest, OriginalDisplayRestorationTerminalReceipt,
    OriginalDisplayRetirementPreparationPort, OriginalDisplayRootPowerInspection,
    OriginalDisplayRootPowerRetirementPort, RetainedOrdinaryDisplayKeptIntent,
    TrustedDisplayDecision, VerifiedKeptPredecessorArchival,
};

use linura_core::{
    Actor, ActorKind, ApprovalRequestId, OperationClass, OperationId, PlanId, PrincipalId,
    ProviderId, RequestId, ResourceId, RiskClass, SessionLockId, SessionTransition,
    SessionTransitionId,
};
use linura_lifecycle::{MutationProgress, MutationStage};
use linura_policy::{ApprovalClass, PolicyDecision};
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::{
    ComponentDigest, EffectDescriptor, ExecutionBinding, ExecutionDisposition, ExecutionOutcome,
    VerificationDisposition, VerificationOutcome,
};
use linura_transaction::{
    ApprovedRequestJournal, TransactionId, TransactionState, TransactionStore,
};

use crate::approval_review::PolicyAuthenticatedApprover;
use crate::durable_authority::TrustedRiskFloor;
use crate::operation_registry::{
    MANAGED_DISPLAY_LAYOUT_OPERATION_ID, MANAGED_DISPLAY_LAYOUT_RISK_FLOOR_RULE_ID,
    MANAGED_SESSION_LOCK_RISK_FLOOR_RULE_ID, MANAGED_SESSION_TRANSITION_CAPABILITY,
    MANAGED_SESSION_TRANSITION_PROVIDER, MANAGED_SYSTEMD_CHANGE_KEY,
    MANAGED_SYSTEMD_RESOURCE_PREFIX, MANAGED_SYSTEMD_RESOURCE_SUFFIX,
    MANAGED_SYSTEMD_RISK_FLOOR_RULE_ID, SESSION_TRANSITION_ROUTES,
    trusted_builtin_operation_registry,
};
pub use crate::operation_registry::{
    MANAGED_SESSION_LOCK_CAPABILITY, MANAGED_SESSION_LOCK_OPERATION_ID,
    MANAGED_SESSION_LOCK_PROVIDER, MANAGED_SYSTEMD_CAPABILITY, MANAGED_SYSTEMD_PROVIDER,
    MANAGED_SYSTEMD_REGISTERED_OPERATION_ID, MANAGED_SYSTEMD_UNIT_PREFIX,
};
use crate::policy_review::TrustedPolicyReview;
use crate::{
    AuthenticatedPrincipal, DispatchPermit, DurableAuthorityCandidate, DurableAuthorityControl,
    DurableAuthorityError, DurableRecoveryOutcome, FreshRecoveryApproval,
    OperationSemanticsControl, PlanPreviewControl, PreparedDurableAuthority,
};

pub const MANAGED_SYSTEMD_OPERATION: &str = "set-active-state";
pub const MANAGED_SYSTEMD_INTENT_ORIGIN: &str = "intent:v06:managed-systemd-active-state";
const MANAGED_APPROVAL_TTL_SECONDS: u64 = 300;
const MANAGED_REQUEST_PREFIX: &str = "request:v06:";
const SESSION_REQUEST_PREFIX: &str = "request:v010:session-lock:";
const TRANSITION_REQUEST_PREFIX: &str = "request:v010:session-transition:";
const DISPLAY_REQUEST_PREFIX: &str = "request:v010:display-layout:";
const DISPLAY_RESTORATION_REQUEST_PREFIX: &str = "request:v010:display-restoration:";
const DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX: &str = "request:v010:display-ordinary-release:";
const DISPLAY_KEPT_ADOPTION_REQUEST_PREFIX: &str = "request:v010:display-kept-adoption:";
const DISPLAY_PREDECESSOR_RETIREMENT_REQUEST_PREFIX: &str =
    "request:v010:display-kept-predecessor-retirement:";
const DISPLAY_FINALIZATION_REQUEST_PREFIX: &str = "request:v010:display-finalization:";
const RADIO_REQUEST_PREFIX: &str = "request:v010:network-radio:";
const MAX_OPERATION_ID_BYTES: usize = 64;
const MAX_POST_DISPATCH_VERIFY_ATTEMPTS: usize = 64;
const MAX_POST_DISPATCH_VERIFY_INTERVAL: Duration = Duration::from_millis(250);

/// S18 radio and other NetworkManager effects must never inherit v0.6's
/// administrative recovery path, which can reprepare and redispatch an
/// independently observed unsatisfied systemd operation. A network timeout
/// can mean that the original effect succeeded and removed the caller's own
/// connectivity; absence of a reply is not a safe retry signal.
fn requires_native_observe_only_recovery(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == crate::network_authority::NETWORK_PROVIDER
        || request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER
        || is_session_transition(request)
}

fn is_reserved_network_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == crate::network_authority::NETWORK_PROVIDER
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ManagedApprovalBinding {
    backlight_scope: Option<Box<linura_core::BacklightDisplayScope>>,
    backlight_levels: Option<(u32, u32, u32)>,
    plan_id: String,
    request_digest: String,
    observation_digest: String,
    review_digest: String,
}

/// Interaction requested by Control after policy review. This projection is
/// neither a policy decision nor proof of approval; adapters cannot manufacture
/// a challenge by selecting one of these values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedApprovalClass {
    InteractiveUser,
    SessionOwnerAuthentication,
    Administrator,
    DestructiveAction,
}

impl From<ApprovalClass> for ManagedApprovalClass {
    fn from(class: ApprovalClass) -> Self {
        match class {
            ApprovalClass::InteractiveUser => Self::InteractiveUser,
            ApprovalClass::SessionOwnerAuthentication => Self::SessionOwnerAuthentication,
            ApprovalClass::Administrator => Self::Administrator,
            ApprovalClass::DestructiveAction => Self::DestructiveAction,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedApprovalChallenge {
    backlight_scope: Option<Box<linura_core::BacklightDisplayScope>>,
    backlight_levels: Option<(u32, u32, u32)>,
    principal: PrincipalId,
    request_id: RequestId,
    plan_id: PlanId,
    request_digest: String,
    observation_digest: String,
    review_digest: String,
    resource: ResourceId,
    change_key: String,
    approval_class: ApprovalClass,
    desired_value: String,
    reason: String,
}

impl ManagedApprovalChallenge {
    /// Linura-owned policy enrollment, NOT an external-effect plan or permit.
    /// The caller is the S17 settings controller after fresh owner/coverage
    /// validation; the distinct purpose cannot reuse lock/unlock/power proof.
    pub(crate) fn protective_setting(
        principal: PrincipalId,
        request: RequestId,
        lock: &SessionLockId,
        enabled: bool,
        digests: (&str, &str, &str),
    ) -> Result<Self, String> {
        Ok(Self {
            backlight_scope: None,
            backlight_levels: None,
            principal,
            plan_id: PlanId::new(request.as_str()).map_err(|e| e.to_string())?,
            request_id: request,
            request_digest: digests.0.into(),
            observation_digest: digests.1.into(),
            review_digest: digests.2.into(),
            resource: lock.resource_id().map_err(|e| e.to_string())?,
            change_key: "protective_lock.enabled".into(),
            approval_class: ApprovalClass::SessionOwnerAuthentication,
            desired_value: enabled.to_string(),
            reason: if enabled {
                "Allow protective locking before trusted native suspend during this login. Does not allow unlock or power actions. Protection failure may prevent sleep."
            } else {
                "Revoke protective-lock permission for this login. This does not unlock the session or authorize sleep."
            }.into(),
        })
    }
    fn from_candidate(
        candidate: &DurableAuthorityCandidate,
        request: &PlanDesiredStateRequest,
    ) -> Result<Self, ManagedLifecycleError> {
        let principal = PrincipalId::new(candidate.principal().as_str().to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        if candidate.plan_id().as_str() != request.request_id.as_str() {
            return Err(ManagedLifecycleError::Contract(
                "canonical planner changed the request-derived plan identity".into(),
            ));
        }
        let (change_key, desired_value) = managed_desired_attribute(request)?;
        let approval_class = required_approval_for_request(request)?;
        if !matches!(candidate.review().decision(), PolicyDecision::RequireApproval { class, .. } if *class == approval_class)
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "registered effect review has an unexpected approval purpose".into(),
            ));
        }
        let (backlight_levels, backlight_scope) = if backlight::is_request(request) {
            let safety = candidate.backlight_safety().ok_or_else(|| {
                ManagedLifecycleError::ApprovalBoundary("missing reviewed backlight safety".into())
            })?;
            (
                Some((safety.original, safety.minimum, safety.maximum)),
                Some(Box::new(safety.owner)),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            backlight_levels,
            backlight_scope,
            principal,
            request_id: request.request_id.clone(),
            plan_id: candidate.plan_id().clone(),
            request_digest: digest_managed_request(request)?,
            observation_digest: candidate.observation_digest().as_str().to_owned(),
            review_digest: candidate.review_digest().as_str().to_owned(),
            resource: request.resource.clone(),
            change_key,
            approval_class,
            desired_value,
            reason: request.reason.summary.clone(),
        })
    }

    fn recovery(
        principal: PrincipalId,
        request: &PlanDesiredStateRequest,
        plan_id: &str,
    ) -> Result<Self, ManagedLifecycleError> {
        let plan_id = PlanId::new(plan_id.to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        if plan_id.as_str() != request.request_id.as_str() {
            return Err(ManagedLifecycleError::Contract(
                "durable recovery plan identity differs from the stable request identity".into(),
            ));
        }
        let (change_key, desired_value) = managed_desired_attribute(request)?;
        let approval_class = required_approval_for_request(request)?;
        Ok(Self {
            backlight_scope: None,
            backlight_levels: None,
            principal,
            request_id: request.request_id.clone(),
            plan_id,
            request_digest: digest_managed_request(request)?,
            observation_digest: "recovery:fresh-control-revalidation-required".into(),
            review_digest: "recovery:fresh-policy-revalidation-required".into(),
            resource: request.resource.clone(),
            change_key,
            approval_class,
            desired_value,
            reason: request.reason.summary.clone(),
        })
    }

    fn binding(&self) -> ManagedApprovalBinding {
        ManagedApprovalBinding {
            backlight_levels: self.backlight_levels,
            backlight_scope: self.backlight_scope.clone(),
            plan_id: self.plan_id.as_str().to_owned(),
            request_digest: self.request_digest.clone(),
            observation_digest: self.observation_digest.clone(),
            review_digest: self.review_digest.clone(),
        }
    }

    /// Exact unlocked owner, login and topology shown at review.
    #[must_use]
    pub fn backlight_scope(&self) -> Option<&linura_core::BacklightDisplayScope> {
        self.backlight_scope.as_deref()
    }

    /// Native original level, qualified visibility floor and maximum from
    /// the reviewed observation. No client input supplies these values.
    #[must_use]
    pub const fn backlight_levels(&self) -> Option<(u32, u32, u32)> {
        self.backlight_levels
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    #[must_use]
    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    #[must_use]
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }

    #[must_use]
    pub fn observation_digest(&self) -> &str {
        &self.observation_digest
    }

    #[must_use]
    pub fn review_digest(&self) -> &str {
        &self.review_digest
    }

    #[must_use]
    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    #[must_use]
    pub fn desired_value(&self) -> &str {
        &self.desired_value
    }

    #[must_use]
    pub fn change_key(&self) -> &str {
        &self.change_key
    }

    #[must_use]
    pub fn approval_class(&self) -> ManagedApprovalClass {
        self.approval_class.into()
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedHumanApproval {
    principal: PrincipalId,
    binding: Option<ManagedApprovalBinding>,
}

impl TrustedHumanApproval {
    /// Construct a trusted local test/embedding authorizer. Production D-Bus
    /// calls use the candidate-bound Polkit authorizer and never mint this token
    /// before Control has produced a canonical approval challenge.
    #[must_use]
    pub fn from_privileged_local_boundary(principal: PrincipalId) -> Self {
        Self {
            principal,
            binding: None,
        }
    }

    #[must_use]
    pub fn from_authorized_challenge(
        principal: PrincipalId,
        challenge: &ManagedApprovalChallenge,
    ) -> Self {
        Self {
            principal,
            binding: Some(challenge.binding()),
        }
    }

    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    pub(crate) fn matches_challenge(&self, challenge: &ManagedApprovalChallenge) -> bool {
        self.principal == *challenge.principal()
            && self.binding.as_ref() == Some(&challenge.binding())
    }
}

pub trait ManagedApprovalAuthorizer: Debug + Send {
    fn authorize(
        &self,
        challenge: &ManagedApprovalChallenge,
    ) -> Result<TrustedHumanApproval, String>;
}

impl ManagedApprovalAuthorizer for TrustedHumanApproval {
    fn authorize(
        &self,
        challenge: &ManagedApprovalChallenge,
    ) -> Result<TrustedHumanApproval, String> {
        // A backlight review requires a new protected interaction. Neither
        // a principal-only embedding token nor an earlier response can act
        // as the authorizer, including across operation boundaries.
        if challenge.backlight_scope.is_some()
            || challenge.backlight_levels.is_some()
            || challenge.change_key() == crate::backlight_contract::NATIVE_CHANGE_KEY
            || self.binding.as_ref().is_some_and(|binding| {
                binding.backlight_scope.is_some() || binding.backlight_levels.is_some()
            })
        {
            return Err("backlight requires a fresh protected approval".into());
        }
        if self.principal != *challenge.principal() {
            return Err(
                "trusted local approval principal does not match candidate principal".into(),
            );
        }
        Ok(TrustedHumanApproval::from_authorized_challenge(
            self.principal.clone(),
            challenge,
        ))
    }
}

#[derive(Debug)]
pub struct AuthorizedEffect {
    effect: EffectDescriptor,
    binding: ExecutionBinding,
    permit: DispatchPermit,
}

impl AuthorizedEffect {
    /// Recompute the scope from the independently pinned live panel and
    /// display before opening the worker exchange. No caller-provided digest.
    #[must_use]
    pub fn matches_backlight_scope(
        &self,
        display: &crate::BacklightDisplayReview,
        kernel: ComponentDigest,
        sender: &str,
    ) -> bool {
        self.permit.backlight().is_some_and(|reservation| {
            reservation.owner() == display.scope()
                && reservation.scope() == &display.scope_digest(kernel, sender)
        })
    }

    /// Compare the live qualification record to the one committed to the
    /// dispatch reservation, including its independent recovery channel.
    #[must_use]
    pub fn matches_backlight_enrollment(
        &self,
        enrollment: &crate::backlight_contract::BacklightEnrollment,
    ) -> bool {
        self.permit
            .backlight()
            .is_some_and(|reserved| reserved.enrollment() == &enrollment.digest())
    }

    /// Bounds retained from the reviewed observation. Never accept an
    /// independently supplied safety minimum at the dispatch boundary.
    #[must_use]
    pub fn backlight_bounds(&self) -> Option<(u32, u32)> {
        Some(self.permit.backlight()?.bounds())
    }

    /// Only the reserved backlight change has a matching original level
    /// and signed authority window. This timestamp conveys no permission.
    #[must_use]
    pub fn backlight_expiry_for(&self, original: u32, now: u64) -> Option<u64> {
        self.permit.backlight()?.expiry_for(original, now)
    }

    #[must_use]
    pub fn effect(&self) -> &EffectDescriptor {
        &self.effect
    }

    #[must_use]
    pub fn binding(&self) -> &ExecutionBinding {
        &self.binding
    }

    #[must_use]
    pub fn into_executor_request(self) -> (EffectDescriptor, ExecutionBinding) {
        let Self {
            effect,
            binding,
            permit: _permit,
        } = self;
        (effect, binding)
    }

    /// The sole trusted radio extraction route. This consumes the original
    /// durable-CAS-minted permit instead of constructing a handoff from client
    /// descriptors, a historical journal entry, or an ExecutionBinding alone.
    /// Extraction cannot enable an unregistered operation or claim native
    /// dispatch/safety verification.
    pub fn into_radio_control_handoff(
        self,
        principal: PrincipalId,
        request: RequestId,
    ) -> Result<crate::network_radio_effect::SpentRadioControlHandoff, String> {
        crate::network_radio_effect::SpentRadioControlHandoff::from_authorized(
            self, principal, request,
        )
    }

    /// Control's original process-local grant is moved, never cloned. Neither
    /// `Debug` output nor serialized transport material is a replay permit.
    pub(crate) fn into_radio_components(
        self,
    ) -> (EffectDescriptor, ExecutionBinding, DispatchPermit) {
        (self.effect, self.binding, self.permit)
    }
}

pub trait AuthorizedEffectExecutor: Debug + Send {
    fn execute_authorized(
        &mut self,
        authorization: AuthorizedEffect,
    ) -> Result<ExecutionOutcome, String>;
}

pub trait IndependentManagedVerifier: Debug + Send {
    fn verify_effect(&mut self, effect: &EffectDescriptor) -> Result<VerificationOutcome, String>;

    /// Restart-only observation. Only a backlight verifier can compare
    /// the authenticated original with a new native acquisition.
    fn verify_recovered_backlight(
        &mut self,
        _effect: &EffectDescriptor,
        _original: u32,
    ) -> Result<VerificationOutcome, String> {
        Err("backlight recovery observation unavailable".into())
    }

    /// Control owns bounded post-dispatch settling. Implementations may request
    /// more than one fresh independent observation for asynchronous native APIs;
    /// Control clamps both values to prevent an adapter from creating an
    /// unbounded authority stall.
    fn post_dispatch_settle_attempts(&self) -> usize {
        1
    }

    fn post_dispatch_settle_interval(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedMutationReceipt {
    pub transaction_id: String,
    pub plan_id: String,
    pub resource: String,
    pub change_key: String,
    pub desired_value: String,
    pub effect_digest: String,
    pub dispatch_digest: Option<String>,
    pub execution_disposition: Option<String>,
    pub verification_disposition: String,
    pub final_state: String,
    pub recovered: bool,
    pub stages: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagedLifecycleError {
    UnsupportedEffect(String),
    InvalidRequestIdentity(String),
    ApprovalBoundary(String),
    Authority(String),
    Executor(String),
    ExecutionRejected(String),
    Verification(String),
    VerificationNotSatisfied(String),
    Indeterminate(String),
    TerminalState(String),
    Reconciliation(String),
    Contract(String),
}

impl Display for ManagedLifecycleError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedEffect(detail) => {
                write!(formatter, "unsupported v0.6 effect: {detail}")
            }
            Self::InvalidRequestIdentity(detail) => {
                write!(formatter, "invalid v0.6 request identity: {detail}")
            }
            Self::ApprovalBoundary(detail) => {
                write!(formatter, "trusted approval boundary failed: {detail}")
            }
            Self::Authority(detail) => write!(formatter, "durable authority failed: {detail}"),
            Self::Executor(detail) => write!(formatter, "privileged executor failed: {detail}"),
            Self::ExecutionRejected(detail) => {
                write!(formatter, "effect was rejected before dispatch: {detail}")
            }
            Self::Verification(detail) => {
                write!(formatter, "independent verification failed: {detail}")
            }
            Self::VerificationNotSatisfied(detail) => write!(
                formatter,
                "independent verification did not prove intended state: {detail}"
            ),
            Self::Indeterminate(detail) => write!(
                formatter,
                "managed mutation remains indeterminate: {detail}"
            ),
            Self::TerminalState(detail) => write!(
                formatter,
                "durable transaction is terminal and cannot be replayed: {detail}"
            ),
            Self::Reconciliation(detail) => {
                write!(formatter, "post-commit reconciliation failed: {detail}")
            }
            Self::Contract(detail) => {
                write!(formatter, "managed lifecycle contract failed: {detail}")
            }
        }
    }
}

impl std::error::Error for ManagedLifecycleError {}

impl From<DurableAuthorityError> for ManagedLifecycleError {
    fn from(error: DurableAuthorityError) -> Self {
        Self::Authority(error.to_string())
    }
}

pub fn managed_request_id(
    operation_id: &str,
    request: &PlanDesiredStateRequest,
) -> Result<RequestId, ManagedLifecycleError> {
    validate_operation_id(operation_id)?;
    let prefix = if backlight::is_request(request) {
        backlight::PREFIX.to_owned()
    } else if request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER {
        SESSION_REQUEST_PREFIX.to_owned()
    } else if is_session_transition(request) {
        TRANSITION_REQUEST_PREFIX.to_owned()
    } else if is_display_request(request) {
        DISPLAY_REQUEST_PREFIX.to_owned()
    } else if is_display_restoration_request(request) {
        DISPLAY_RESTORATION_REQUEST_PREFIX.to_owned()
    } else if is_display_ordinary_release_request(request) {
        DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX.to_owned()
    } else if is_display_kept_adoption_request(request) {
        DISPLAY_KEPT_ADOPTION_REQUEST_PREFIX.to_owned()
    } else if is_display_predecessor_retirement_request(request) {
        DISPLAY_PREDECESSOR_RETIREMENT_REQUEST_PREFIX.to_owned()
    } else if is_display_finalization_request(request) {
        DISPLAY_FINALIZATION_REQUEST_PREFIX.to_owned()
    } else if is_reserved_network_request(request) {
        format!(
            "{RADIO_REQUEST_PREFIX}{}",
            exact_radio_request_slug(request)?
        )
    } else {
        MANAGED_REQUEST_PREFIX.to_owned()
    };
    RequestId::new(format!("{prefix}{operation_id}"))
        .map_err(|error| ManagedLifecycleError::InvalidRequestIdentity(error.to_string()))
}

#[derive(Debug)]
pub struct ManagedLifecycleControl<S>
where
    S: TransactionStore,
{
    previews: PlanPreviewControl,
    operation_semantics: OperationSemanticsControl,
    authority: DurableAuthorityControl<S>,
    request_journal: Option<Box<dyn ApprovedRequestJournal>>,
    protective_settings: Option<crate::ProtectiveLockSettingsControl>,
    display_reviews: BTreeMap<TransactionId, display::RetainedDisplayReview>,
}

impl<S> ManagedLifecycleControl<S>
where
    S: TransactionStore,
{
    pub fn new(
        previews: PlanPreviewControl,
        store: S,
        authority_signer: linura_transaction::TransactionAuthoritySigner,
    ) -> Result<Self, ManagedLifecycleError> {
        let registry = trusted_builtin_operation_registry()
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let operation_semantics = OperationSemanticsControl::from_trusted_registry(registry);
        validate_managed_systemd_registration(&operation_semantics)?;

        Ok(Self {
            previews,
            operation_semantics,
            authority: DurableAuthorityControl::new(store, authority_signer)?,
            request_journal: None,
            protective_settings: None,
            display_reviews: BTreeMap::new(),
        })
    }

    /// Install a validated request-retention port at the trusted composition
    /// root. Required for S17; this does not alter released v0.6 recovery state.
    pub fn with_request_journal(
        mut self,
        journal: Box<dyn ApprovedRequestJournal>,
    ) -> Result<Self, ManagedLifecycleError> {
        journal
            .integrity_check()
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        self.request_journal = Some(journal);
        Ok(self)
    }

    /// Trusted composition installs the separate owner-policy store. Merely
    /// installing it does not activate protective locking or bypass manual policy.
    #[must_use]
    pub fn with_protective_lock_settings(
        mut self,
        settings: crate::ProtectiveLockSettingsControl,
    ) -> Self {
        self.protective_settings = Some(settings);
        self
    }

    pub fn configure_protective_lock(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &linura_protocol::ProtectiveLockSettingRequest,
        authorizer: &dyn ManagedApprovalAuthorizer,
    ) -> Result<linura_protocol::ProtectiveLockSettingReceipt, String> {
        self.protective_settings
            .as_mut()
            .ok_or("protective-lock policy store is unavailable")?
            .configure(
                &mut self.previews,
                principal,
                &crate::ProtectiveLockConfigurationRequest {
                    operation_id: request.operation_id.clone(),
                    lock: request.lock.clone(),
                    enabled: request.enabled,
                },
                authorizer,
            )?
            .public_receipt()
    }

    pub fn recorded_protective_lock_setting(
        &self,
        principal: &AuthenticatedPrincipal,
        epoch: &linura_core::SessionEpoch,
    ) -> Result<Option<linura_protocol::ProtectiveLockSettingReceipt>, String> {
        self.protective_settings
            .as_ref()
            .ok_or("protective-lock policy store is unavailable")?
            .recorded_for_epoch(principal, epoch)?
            .map(|receipt| receipt.public_receipt())
            .transpose()
    }

    pub fn protective_lock_setting_request_status(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &RequestId,
    ) -> Result<linura_protocol::ProtectiveLockSettingReceipt, String> {
        self.protective_settings
            .as_ref()
            .ok_or("protective-lock policy store is unavailable")?
            .request_status(principal, request)?
            .public_receipt()
    }

    fn load_anchored_request(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<PlanDesiredStateRequest, ManagedLifecycleError> {
        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let journal = self.request_journal.as_ref().ok_or_else(|| {
            ManagedLifecycleError::Authority(
                "recovery requires a durable approved structured request journal".into(),
            )
        })?;
        let record = journal
            .load(&principal_id, request_id)
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        if record.principal() != &principal_id || record.request_id() != request_id {
            return Err(ManagedLifecycleError::Authority(
                "retained request namespace mismatch".into(),
            ));
        }
        let request = crate::retained_request::decode(&record)?;
        self.authority.assert_request_matches(principal, &request)?;
        Ok(request)
    }

    /// Read historical structured intent only after authenticating both the
    /// journal record and its exact transaction anchor. This method observes
    /// no current state, creates no approval and cannot dispatch or reprepare.
    pub fn retained_session_request(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<PlanDesiredStateRequest, ManagedLifecycleError> {
        let request = self.load_anchored_request(principal, request_id)?;
        validate_public_request(&request)?;
        let protective =
            crate::protective_lock_execution::retained_protective_request(principal, &request);
        if !protective {
            validate_request_identity(&request)?;
        }
        let lock = if is_session_transition(&request) {
            SessionTransitionId::from_resource(&request.resource)
                .map(|target| target.lock().clone())
                .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?
        } else if request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER {
            SessionLockId::from_resource(&request.resource)
                .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?
        } else {
            return Err(ManagedLifecycleError::Authority(
                "retained request is not an S17 request".into(),
            ));
        };
        if !protective && principal.as_str() != format!("unix:uid:{}", lock.epoch().uid()) {
            return Err(ManagedLifecycleError::Authority(
                "retained request is not owned by this session principal".into(),
            ));
        }
        Ok(request)
    }

    /// Read authenticated historical S18-6 radio attempt state only. The
    /// write-once retained request and durable transaction anchor must agree
    /// byte-for-byte on the original principal, operation and requested state.
    /// No native observer/approval/executor is accepted; a historical
    /// Committed/Verified state is NOT current network health or permission to
    /// replay. Absent, corrupt, foreign or orphaned requests fail closed.
    pub fn retained_network_radio_attempt_status(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<TransactionState, ManagedLifecycleError> {
        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        self.authority.integrity_check()?;
        let journal = self.request_journal.as_ref().ok_or_else(|| {
            ManagedLifecycleError::Authority("S18 radio request journal is unavailable".into())
        })?;
        journal
            .integrity_check()
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        let record = journal
            .load(&principal_id, request_id)
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        let retained = validate_retained_radio_record(&principal_id, request_id, &record)?;
        self.authority
            .assert_request_matches(principal, &retained)?;
        let transaction = TransactionId::for_namespace(&principal_id, request_id);
        let snapshot = self.authority.snapshot(&transaction)?;
        if snapshot.principal != principal_id
            || snapshot.request_id != *request_id
            || snapshot.transaction_id != transaction
        {
            return Err(ManagedLifecycleError::Authority(
                "retained S18 radio transaction identity was replaced".into(),
            ));
        }
        Ok(snapshot.state)
    }

    /// Historical status remains readable after native generation rotation or
    /// owner/session replacement. No observer, approver, verifier or executor
    /// is accepted. Never report this as fresh completion/reconciliation.
    pub fn session_lock_request_status(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<linura_protocol::SessionLockRequestStatus, ManagedLifecycleError> {
        let request = self.retained_session_request(principal, request_id)?;
        self.authority.integrity_check()?;
        self.request_journal
            .as_ref()
            .ok_or_else(|| ManagedLifecycleError::Authority("S17 journal is unavailable".into()))?
            .integrity_check()
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        let principal_id = PrincipalId::new(principal.as_str())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, request_id);
        let snapshot = self.authority.snapshot(&transaction_id)?;
        let (_, desired) = managed_desired_attribute(&request)?;
        Ok(linura_protocol::SessionLockRequestStatus {
            request_id: request_id.clone(),
            transaction_id: transaction_id.as_str().into(),
            lock: SessionLockId::from_resource(&request.resource)
                .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?,
            secure: match desired.as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(ManagedLifecycleError::Contract(
                        "retained session desired state is unsupported".into(),
                    ));
                }
            },
            state: snapshot.state.as_str().into(),
        })
    }

    /// Read authenticated historical power/session intent and transaction state.
    /// No live observer or executor is invoked and no completion is inferred.
    pub fn session_transition_request_status(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<linura_protocol::SessionTransitionRequestStatus, ManagedLifecycleError> {
        let request = self.retained_session_request(principal, request_id)?;
        if !is_session_transition(&request) {
            return Err(ManagedLifecycleError::Contract(
                "retained request is not a session transition".into(),
            ));
        }
        self.authority.integrity_check()?;
        self.request_journal
            .as_ref()
            .ok_or_else(|| ManagedLifecycleError::Authority("S17 journal is unavailable".into()))?
            .integrity_check()
            .map_err(|e| ManagedLifecycleError::Authority(e.to_string()))?;
        let principal_id = PrincipalId::new(principal.as_str())
            .map_err(|e| ManagedLifecycleError::Contract(e.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, request_id);
        let snapshot = self.authority.snapshot(&transaction_id)?;
        Ok(linura_protocol::SessionTransitionRequestStatus {
            request_id: request_id.clone(),
            transaction_id: transaction_id.as_str().into(),
            target: SessionTransitionId::from_resource(&request.resource)
                .map_err(|e| ManagedLifecycleError::Contract(e.to_string()))?,
            state: snapshot.state.as_str().into(),
        })
    }

    /// Finish an already-dispatched S17 request from authenticated retained
    /// material and fresh independent native observations only. No approval or
    /// executor port is accepted. Absent/unknown state stays indeterminate; it
    /// can never turn into an automatic request retry or recovered credential.
    pub fn recover_session_request_without_replay<V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        let request = self.retained_session_request(&principal, request_id)?;
        let effect = effect_from_request(&request)?;
        self.recover_observed_request(principal, actor, request, effect, verifier)
    }

    fn recover_observed_request<V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        effect: EffectDescriptor,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        let request_id = &request.request_id;
        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, request_id);
        let snapshot = self.authority.snapshot(&transaction_id)?;
        if matches!(snapshot.state, TransactionState::Prepared) {
            return Err(ManagedLifecycleError::Indeterminate(
                "prepared request must be retired by trusted restart recovery; it cannot be dispatched".into()));
        }
        if matches!(
            snapshot.state,
            TransactionState::Aborted | TransactionState::RecoveryBlocked
        ) {
            return Err(ManagedLifecycleError::TerminalState(
                "retained request is terminal; no replay is permitted".into(),
            ));
        }

        let verification = if backlight::is_request(&request) {
            let committed = self
                .authority
                .backlight_precondition(&principal, &request)?;
            let digest = crate::durable_authority::digest_request(&request)?;
            let key = crate::retained_request::backlight_key(&digest)?;
            let baseline = self
                .request_journal
                .as_ref()
                .ok_or_else(|| {
                    ManagedLifecycleError::Authority("missing backlight journal".into())
                })?
                .load(&principal_id, &key)
                .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
            let original = crate::retained_request::backlight_original(
                &baseline,
                &principal_id,
                &digest,
                &committed,
            )?;
            verifier.verify_recovered_backlight(&effect, original)
        } else {
            verifier.verify_effect(&effect)
        }
        .map_err(ManagedLifecycleError::Verification)?;
        if verification.disposition != VerificationDisposition::Satisfied {
            if backlight::is_request(&request) && snapshot.state == TransactionState::Indeterminate
            {
                self.authority.record_backlight_disagreement(
                    &mut self.previews,
                    principal,
                    actor,
                    request,
                )?;
            }
            return Err(ManagedLifecycleError::Indeterminate(
                "independent observation did not prove the retained request; no replay was attempted".into()));
        }
        let final_state = match snapshot.state {
            TransactionState::Indeterminate => {
                let risk_floor = self.registered_managed_risk_floor(&request)?;
                match self.authority.recover_indeterminate_without_replay(
                    &mut self.previews, principal.clone(), actor.clone(), request.clone(), risk_floor,
                )? {
                    DurableRecoveryOutcome::Verified(verified) => self.authority.commit_verified(&principal, verified)?.state,
                    DurableRecoveryOutcome::Blocked(_) => return Err(ManagedLifecycleError::TerminalState("fresh native recovery found conflicting state; no replay was attempted".into())),
                    DurableRecoveryOutcome::StillIndeterminate(_) => return Err(ManagedLifecycleError::Indeterminate("fresh Control observation did not prove completion; no replay was attempted".into())),
                    DurableRecoveryOutcome::Reprepared(_) => return Err(ManagedLifecycleError::Authority("observe-only recovery unexpectedly produced prepared authority".into())),
                }
            }
            TransactionState::Verified => {
                if backlight::is_request(&request) {
                    self.reconcile(&principal, &actor, &request, &effect, verifier)?;
                }
                let verified = self
                    .authority
                    .resume_verified(&principal, &transaction_id)?;
                self.authority.commit_verified(&principal, verified)?.state
            }
            TransactionState::Committed => TransactionState::Committed,
            TransactionState::Prepared
            | TransactionState::Aborted
            | TransactionState::RecoveryBlocked => {
                return Err(ManagedLifecycleError::Authority(
                    "recovery state changed unexpectedly".into(),
                ));
            }
        };
        let mut progress = progress_through(MutationStage::Commit)?;
        self.authority.integrity_check()?;
        self.request_journal
            .as_ref()
            .ok_or_else(|| {
                ManagedLifecycleError::Authority(
                    "request journal disappeared during recovery".into(),
                )
            })?
            .integrity_check()
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        advance(&mut progress, MutationStage::Audit)?;
        self.reconcile(&principal, &actor, &request, &effect, verifier)?;
        advance(&mut progress, MutationStage::Reconcile)?;
        Ok(receipt(ReceiptContext {
            transaction_id: &transaction_id,
            plan_id: request_id.as_str(),
            effect: &effect,
            execution: None,
            verification: &verification,
            final_state: &final_state,
            recovered: true,
            progress: &progress,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn converge_systemd_active_state<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        if request.provider.as_str() != MANAGED_SYSTEMD_PROVIDER {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "systemd entry point accepts only its registered systemd route".into(),
            ));
        }
        self.converge_registered_effect(
            principal,
            actor,
            request,
            approval_authorizer,
            executor,
            verifier,
            None,
        )
    }

    /// Full durable lifecycle for one exact native compositor-lock generation.
    /// Callers cannot select a risk class, approval purpose, or executor payload.
    /// Native ownership/coverage is independently revalidated by the adapters;
    /// this entry point is not a generic effect or authentication bypass.
    #[allow(clippy::too_many_arguments)]
    pub fn converge_session_lock<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        let lock = SessionLockId::from_resource(&request.resource).map_err(|_| {
            ManagedLifecycleError::UnsupportedEffect("native lock identity is not canonical".into())
        })?;
        if request.provider.as_str() != MANAGED_SESSION_LOCK_PROVIDER
            || principal.as_str() != format!("unix:uid:{}", lock.epoch().uid())
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "session-lock caller is not the exact native session owner".into(),
            ));
        }
        if self.request_journal.is_none() {
            return Err(ManagedLifecycleError::Authority(
                "S17 requires a durable approved structured request journal".into(),
            ));
        }
        self.converge_registered_effect(
            principal,
            actor,
            request,
            approval_authorizer,
            executor,
            verifier,
            None,
        )
    }

    /// Protective locking is a distinct authenticated service action, not an
    /// owner impersonation or an approval bypass for ordinary manual actions.
    /// The fixed request is derived from current durable owner consent and one
    /// exact native sleep invocation. An existing transaction is observe-only:
    /// revocation, event completion and owner restart can never cause replay.
    pub fn converge_protective_session_lock<
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    >(
        &mut self,
        principal: AuthenticatedPrincipal,
        event: linura_core::SleepInvocationId,
        lock: SessionLockId,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if principal.as_str() != linura_policy::PROTECTIVE_SLEEP_PRINCIPAL {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "protective locking requires the authenticated sleep service".into(),
            ));
        }
        let actor = crate::protective_lock_execution::protective_actor()
            .map_err(ManagedLifecycleError::Contract)?;
        let request_id = event
            .protective_request_id(lock.epoch())
            .map_err(|e| ManagedLifecycleError::Contract(e.to_string()))?;
        let principal_id = PrincipalId::new(principal.as_str())
            .map_err(|e| ManagedLifecycleError::Contract(e.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, &request_id);
        match self.authority.snapshot(&transaction_id) {
            Ok(_) => {
                let retained = self.retained_session_request(&principal, &request_id)?;
                if retained.resource
                    != lock
                        .resource_id()
                        .map_err(|e| ManagedLifecycleError::Contract(e.to_string()))?
                {
                    return Err(ManagedLifecycleError::Authority(
                        "protective retry cannot replace the retained native lock generation"
                            .into(),
                    ));
                }
                return self.recover_session_request_without_replay(
                    principal,
                    actor,
                    &request_id,
                    verifier,
                );
            }
            Err(DurableAuthorityError::Transaction(detail))
                if detail == "durable transaction not found" => {}
            Err(error) => return Err(error.into()),
        }
        if self.request_journal.is_none() {
            return Err(ManagedLifecycleError::Authority(
                "S17 requires a durable approved structured request journal".into(),
            ));
        }
        let settings = self.protective_settings.as_ref().ok_or_else(|| {
            ManagedLifecycleError::Authority("protective-lock policy store is unavailable".into())
        })?;
        let context = crate::protective_lock_execution::ProtectiveLockContext::from_current(
            settings, event, lock,
        )
        .map_err(ManagedLifecycleError::Authority)?;
        let request = context.request().map_err(ManagedLifecycleError::Contract)?;
        self.converge_registered_effect(
            principal,
            actor,
            request,
            &crate::protective_lock_execution::NoInteractiveProtectiveApproval,
            executor,
            verifier,
            Some(context),
        )
    }

    /// A one-shot exact transition uses the same durable authority lifecycle.
    /// No resume/retry path may redispatch a possibly executed power operation.
    #[allow(clippy::too_many_arguments)]
    pub fn converge_session_transition<
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    >(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        let target = SessionTransitionId::from_resource(&request.resource)
            .map_err(|error| ManagedLifecycleError::UnsupportedEffect(error.to_string()))?;
        if !is_session_transition(&request)
            || principal.as_str() != format!("unix:uid:{}", target.lock().epoch().uid())
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "transition requires the exact authenticated session owner".into(),
            ));
        }
        if self.request_journal.is_none() {
            return Err(ManagedLifecycleError::Authority(
                "S17 requires a durable approved structured request journal".into(),
            ));
        }
        self.converge_registered_effect(
            principal,
            actor,
            request,
            approval_authorizer,
            executor,
            verifier,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn converge_registered_effect<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
        protective: Option<crate::protective_lock_execution::ProtectiveLockContext>,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        require_non_network_route(
            request.provider.as_str(),
            request.observation_capability.as_str(),
            &request.resource,
        )?;
        let backlight = backlight::is_request(&request);
        let effect = if backlight {
            self.backlight_effect(&principal, &request)?
        } else {
            validate_public_request(&request)?;
            effect_from_request(&request)?
        };
        if let Some(context) = &protective {
            context
                .require_request(&principal, &actor, &request)
                .map_err(ManagedLifecycleError::ApprovalBoundary)?;
        } else {
            validate_request_identity(&request)?;
            if actor.kind != ActorKind::Human || !actor.interactive {
                return Err(ManagedLifecycleError::ApprovalBoundary(
                    "v0.6 managed mutation requires an authenticated interactive human actor"
                        .into(),
                ));
            }
        }

        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, &request.request_id);

        match self.authority.snapshot(&transaction_id) {
            Ok(_) => {
                if backlight {
                    self.authority
                        .assert_request_matches(&principal, &request)?;
                    return self.recover_backlight_without_replay(
                        principal,
                        actor,
                        &request.request_id,
                        verifier,
                    );
                }
                if protective.is_some() {
                    return self.recover_session_request_without_replay(
                        principal,
                        actor,
                        &request.request_id,
                        verifier,
                    );
                }
                return self.resume_existing(
                    principal,
                    actor,
                    request,
                    approval_authorizer,
                    effect,
                    transaction_id,
                    executor,
                    verifier,
                );
            }
            Err(DurableAuthorityError::Transaction(detail))
                if detail == "durable transaction not found" => {}
            Err(error) => return Err(error.into()),
        }

        let risk_floor = self.registered_managed_risk_floor(&request)?;
        let candidate_result = if let Some(context) = &protective {
            self.authority.protective_candidate(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                context.clone(),
                risk_floor,
            )
        } else {
            self.authority.candidate_with_risk_floor(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                request.clone(),
                risk_floor,
            )
        };
        let candidate = match candidate_result {
            Ok(candidate) => candidate,
            Err(DurableAuthorityError::CandidateNotMutation) => {
                return Err(ManagedLifecycleError::UnsupportedEffect(
                    "requested state already holds; no external effect is necessary".into(),
                ));
            }
            Err(error) => return Err(error.into()),
        };
        self.validate_registered_managed_candidate(&candidate)?;
        let canonical_effect = effect_from_candidate(&candidate)?;
        if canonical_effect != effect {
            return Err(ManagedLifecycleError::Contract(
                "trusted plan effect differs from the exact public request effect".into(),
            ));
        }
        if candidate.plan_id().as_str() != request.request_id.as_str() {
            return Err(ManagedLifecycleError::Contract(
                "canonical planner changed the request-derived plan identity".into(),
            ));
        }

        let human_approver = if protective.is_some() && candidate.is_protective() {
            if candidate.review().decision() != &PolicyDecision::Allow {
                return Err(ManagedLifecycleError::ApprovalBoundary(
                    "protective lock policy did not authorize the exact current invocation".into(),
                ));
            }
            None
        } else {
            self.authorize_candidate(&candidate, &request, approval_authorizer)?
        };
        let (candidate, approval_evidence_id) = if let Some(approver) = human_approver {
            let refreshed = self.refresh_candidate_after_approval(
                &candidate,
                principal.clone(),
                actor.clone(),
                request.clone(),
                &effect,
            )?;
            let approval_request =
                ApprovalRequestId::new(format!("approval:v06:{}", refreshed.plan_id().as_str()))
                    .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
            let expires_at = now_unix_seconds()?
                .checked_add(MANAGED_APPROVAL_TTL_SECONDS)
                .ok_or_else(|| ManagedLifecycleError::Contract("approval clock overflow".into()))?;
            let evidence = self.authority.issue_approval(
                approval_request,
                &refreshed,
                &approver,
                expires_at,
            )?;
            (refreshed, Some(evidence.id().clone()))
        } else {
            (candidate, None)
        };
        if request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER
            || backlight
            || is_reserved_network_request(&request)
            || is_session_transition(&request)
        {
            let retained = crate::retained_request::encode(principal_id, &request)?;
            if retained.digest() != &crate::durable_authority::digest_request(&request)? {
                return Err(ManagedLifecycleError::Authority(
                    "retained request digest drift".into(),
                ));
            }
            let journal = self.request_journal.as_mut().ok_or_else(|| {
                ManagedLifecycleError::Authority("approved request journal is unavailable".into())
            })?;
            if backlight {
                let baseline = candidate.backlight_baseline(retained.principal().clone())?;
                journal
                    .retain(&baseline)
                    .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
                let stored = journal
                    .load(baseline.principal(), baseline.request_id())
                    .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
                if stored != baseline {
                    return Err(ManagedLifecycleError::Authority(
                        "backlight baseline readback mismatch".into(),
                    ));
                }
            }
            journal
                .retain(&retained)
                .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))?;
        }
        let mut prepared = if protective.is_some() {
            let settings = self.protective_settings.as_ref().ok_or_else(|| {
                ManagedLifecycleError::Authority(
                    "protective-lock policy store is unavailable".into(),
                )
            })?;
            self.authority
                .prepare_protective(candidate, &mut self.previews, settings)?
        } else {
            self.authority.prepare(candidate, approval_evidence_id)?
        };

        let mut progress = MutationProgress::new();
        advance(&mut progress, MutationStage::Observe)?;
        advance(&mut progress, MutationStage::Plan)?;
        advance(&mut progress, MutationStage::Validate)?;
        advance(&mut progress, MutationStage::Authorize)?;
        advance(&mut progress, MutationStage::Prepare)?;

        let plan_id = prepared.binding().plan_id().as_str().to_owned();
        let permit = if protective.is_some() {
            self.validate_registered_managed_plan(
                prepared.plan(),
                prepared.binding().trusted_risk(),
            )?;
            let settings = self.protective_settings.as_ref().ok_or_else(|| {
                ManagedLifecycleError::Authority(
                    "protective-lock policy store is unavailable".into(),
                )
            })?;
            self.authority.handoff_protective(
                &principal,
                &mut prepared,
                &mut self.previews,
                settings,
            )?
        } else {
            self.handoff_registered_managed(&principal, &mut prepared)?
        };
        let authorization = authorized_effect(effect.clone(), permit)?;
        let dispatch_digest = authorization.binding().dispatch_digest.to_hex();
        let execution = executor
            .execute_authorized(authorization)
            .map_err(ManagedLifecycleError::Executor)?;
        if execution.dispatch_digest.to_hex() != dispatch_digest {
            return Err(ManagedLifecycleError::Contract(
                "executor returned a dispatch digest different from the authorized handoff".into(),
            ));
        }
        match execution.disposition {
            ExecutionDisposition::RejectedBeforeDispatch => {
                return Err(ManagedLifecycleError::ExecutionRejected(execution.detail));
            }
            ExecutionDisposition::Dispatched | ExecutionDisposition::Indeterminate => {
                advance(&mut progress, MutationStage::Execute)?;
            }
        }

        let verification = verify_after_dispatch(verifier, &effect)?;
        if backlight && verification.disposition != VerificationDisposition::Satisfied {
            self.authority.record_backlight_disagreement(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                request.clone(),
            )?;
        }
        match verification.disposition {
            VerificationDisposition::Satisfied => advance(&mut progress, MutationStage::Verify)?,
            VerificationDisposition::NotSatisfied => {
                return Err(ManagedLifecycleError::VerificationNotSatisfied(
                    verification.detail,
                ));
            }
            VerificationDisposition::Inconclusive => {
                return Err(ManagedLifecycleError::Indeterminate(verification.detail));
            }
        }

        let recovery = if request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER
            || backlight
            || is_session_transition(&request)
        {
            self.authority.recover_indeterminate_without_replay(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                request.clone(),
                risk_floor,
            )?
        } else {
            self.authority.recover_indeterminate_with_risk_floor(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                request.clone(),
                None,
                risk_floor,
            )?
        };
        let verified = match recovery {
            DurableRecoveryOutcome::Verified(verified) => verified,
            DurableRecoveryOutcome::Reprepared(_) => {
                return Err(ManagedLifecycleError::Indeterminate(
                    "state changed after independent verification; authority was reprepared and requires a new explicit invocation"
                        .into(),
                ));
            }
            DurableRecoveryOutcome::Blocked(snapshot) => {
                return Err(ManagedLifecycleError::TerminalState(format!(
                    "recovery blocked transaction {}",
                    snapshot.transaction_id.as_str()
                )));
            }
            DurableRecoveryOutcome::StillIndeterminate(snapshot) => {
                return Err(ManagedLifecycleError::Indeterminate(format!(
                    "transaction {} remains indeterminate after verification",
                    snapshot.transaction_id.as_str()
                )));
            }
        };
        let committed = self.authority.commit_verified(&principal, verified)?;
        advance(&mut progress, MutationStage::Commit)?;
        self.authority.integrity_check()?;
        if backlight {
            self.audit_backlight_journal()?;
        }
        advance(&mut progress, MutationStage::Audit)?;
        self.reconcile(&principal, &actor, &request, &effect, verifier)?;
        advance(&mut progress, MutationStage::Reconcile)?;

        Ok(receipt(ReceiptContext {
            transaction_id: &transaction_id,
            plan_id: &plan_id,
            effect: &effect,
            execution: Some(&execution),
            verification: &verification,
            final_state: &committed.state,
            recovered: false,
            progress: &progress,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn resume_existing<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        effect: EffectDescriptor,
        transaction_id: TransactionId,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        self.authority
            .assert_request_matches(&principal, &request)?;
        if (request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER
            || is_session_transition(&request))
            && self.retained_session_request(&principal, &request.request_id)? != request
        {
            return Err(ManagedLifecycleError::Authority(
                "retained request differs from retry".into(),
            ));
        }
        let snapshot = self.authority.snapshot(&transaction_id)?;
        let plan_id = request.request_id.as_str().to_owned();
        if is_reserved_network_request(&request) {
            // No native S18-specific recovery can yet verify durable effect
            // causality, route/DNS continuity and original-session recovery.
            // Never enter the generic systemd reprepare/re-dispatch branch.
            return Err(ManagedLifecycleError::Indeterminate(
                "S18 network transaction requires native observe-only recovery; generic managed retry and redispatch are forbidden".into(),
            ));
        }
        match snapshot.state {
            TransactionState::Prepared => Err(ManagedLifecycleError::Indeterminate(format!(
                "{} is still prepared after a failed pre-dispatch authority use; restart the trusted control composition root so restart recovery can retire it before retry",
                transaction_id.as_str()
            ))),
            // A client repeating Converge is not a different recovery policy.
            // Session lock/unlock/power can never enter the older systemd recovery
            // path that may reprepare and dispatch an approved retry.
            TransactionState::Indeterminate if requires_native_observe_only_recovery(&request) => {
                self.recover_session_request_without_replay(
                    principal,
                    actor,
                    &request.request_id,
                    verifier,
                )
            }
            TransactionState::Indeterminate => self.finish_indeterminate(
                principal,
                actor,
                request,
                approval_authorizer,
                effect,
                transaction_id,
                plan_id,
                executor,
                verifier,
            ),
            TransactionState::Verified => {
                let verification = verifier
                    .verify_effect(&effect)
                    .map_err(ManagedLifecycleError::Verification)?;
                if verification.disposition != VerificationDisposition::Satisfied {
                    return Err(ManagedLifecycleError::Indeterminate(format!(
                        "verified durable state is not independently re-proven: {}",
                        verification.detail
                    )));
                }
                let verified = self
                    .authority
                    .resume_verified(&principal, &transaction_id)?;
                let committed = self.authority.commit_verified(&principal, verified)?;
                let mut progress = progress_through(MutationStage::Commit)?;
                self.authority.integrity_check()?;
                advance(&mut progress, MutationStage::Audit)?;
                self.reconcile(&principal, &actor, &request, &effect, verifier)?;
                advance(&mut progress, MutationStage::Reconcile)?;
                Ok(receipt(ReceiptContext {
                    transaction_id: &transaction_id,
                    plan_id: &plan_id,
                    effect: &effect,
                    execution: None,
                    verification: &verification,
                    final_state: &committed.state,
                    recovered: true,
                    progress: &progress,
                }))
            }
            TransactionState::Committed => {
                let verification = verifier
                    .verify_effect(&effect)
                    .map_err(ManagedLifecycleError::Verification)?;
                if verification.disposition != VerificationDisposition::Satisfied {
                    return Err(ManagedLifecycleError::Reconciliation(format!(
                        "committed state no longer satisfies its managed postcondition: {}. Use a new operation id to authorize a new convergence.",
                        verification.detail
                    )));
                }
                let mut progress = progress_through(MutationStage::Commit)?;
                self.authority.integrity_check()?;
                advance(&mut progress, MutationStage::Audit)?;
                self.reconcile(&principal, &actor, &request, &effect, verifier)?;
                advance(&mut progress, MutationStage::Reconcile)?;
                Ok(receipt(ReceiptContext {
                    transaction_id: &transaction_id,
                    plan_id: &plan_id,
                    effect: &effect,
                    execution: None,
                    verification: &verification,
                    final_state: &snapshot.state,
                    recovered: true,
                    progress: &progress,
                }))
            }
            TransactionState::Aborted | TransactionState::RecoveryBlocked => {
                Err(ManagedLifecycleError::TerminalState(format!(
                    "{} is {}; use a new operation id after reviewing durable evidence",
                    transaction_id.as_str(),
                    snapshot.state.as_str()
                )))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_indeterminate<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
        effect: EffectDescriptor,
        transaction_id: TransactionId,
        plan_id: String,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        // A future registry entry must not silently inherit the old systemd
        // "not satisfied => fresh approval => reprepare => redispatch" path.
        // The root composition must supply a separately reviewed, strictly
        // observe-only network recovery entrypoint before radio activation.
        if is_reserved_network_request(&request) {
            return Err(ManagedLifecycleError::Indeterminate(
                "network effect remains indeterminate: no generic recovery re-dispatch".into(),
            ));
        }
        let verification = verifier
            .verify_effect(&effect)
            .map_err(ManagedLifecycleError::Verification)?;

        if verification.disposition == VerificationDisposition::Inconclusive {
            return Err(ManagedLifecycleError::Indeterminate(verification.detail));
        }

        let recovery = if verification.disposition == VerificationDisposition::NotSatisfied {
            let principal_id = PrincipalId::new(principal.as_str().to_owned())
                .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
            let challenge = ManagedApprovalChallenge::recovery(principal_id, &request, &plan_id)?;
            let approval = approval_authorizer
                .authorize(&challenge)
                .map_err(ManagedLifecycleError::ApprovalBoundary)?;
            if !approval.matches_challenge(&challenge) {
                return Err(ManagedLifecycleError::ApprovalBoundary(
                    "recovery administrator approval is not bound to the exact durable request"
                        .into(),
                ));
            }
            let approver = PolicyAuthenticatedApprover::new(
                approval.principal().clone(),
                ActorKind::Human,
                BTreeSet::from([challenge.approval_class]),
            );
            let approval_request = ApprovalRequestId::new(format!(
                "approval:v06:recovery:{}",
                request.request_id.as_str()
            ))
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
            let expires_at = now_unix_seconds()?
                .checked_add(MANAGED_APPROVAL_TTL_SECONDS)
                .ok_or_else(|| ManagedLifecycleError::Contract("approval clock overflow".into()))?;
            let risk_floor = self.registered_managed_risk_floor(&request)?;
            self.authority
                .recover_indeterminate_with_approver_and_risk_floor(
                    &mut self.previews,
                    principal.clone(),
                    actor.clone(),
                    request.clone(),
                    FreshRecoveryApproval::new(approval_request, approver, expires_at),
                    risk_floor,
                )?
        } else {
            let risk_floor = self.registered_managed_risk_floor(&request)?;
            self.authority.recover_indeterminate_with_risk_floor(
                &mut self.previews,
                principal.clone(),
                actor.clone(),
                request.clone(),
                None,
                risk_floor,
            )?
        };

        match recovery {
            DurableRecoveryOutcome::Verified(verified) => {
                if verification.disposition != VerificationDisposition::Satisfied {
                    return Err(ManagedLifecycleError::Indeterminate(
                        "fresh Control observation reached intended state after the independent verifier did not; durable state is verified but commit is withheld until a later independent re-verification"
                            .into(),
                    ));
                }
                let committed = self.authority.commit_verified(&principal, verified)?;
                let mut progress = progress_through(MutationStage::Commit)?;
                self.authority.integrity_check()?;
                advance(&mut progress, MutationStage::Audit)?;
                self.reconcile(&principal, &actor, &request, &effect, verifier)?;
                advance(&mut progress, MutationStage::Reconcile)?;
                Ok(receipt(ReceiptContext {
                    transaction_id: &transaction_id,
                    plan_id: &plan_id,
                    effect: &effect,
                    execution: None,
                    verification: &verification,
                    final_state: &committed.state,
                    recovered: true,
                    progress: &progress,
                }))
            }
            DurableRecoveryOutcome::Reprepared(prepared) => self.execute_reprepared(
                principal,
                actor,
                request,
                effect,
                transaction_id,
                prepared,
                executor,
                verifier,
            ),
            DurableRecoveryOutcome::Blocked(snapshot) => {
                Err(ManagedLifecycleError::TerminalState(format!(
                    "recovery found conflicting state and blocked {}",
                    snapshot.transaction_id.as_str()
                )))
            }
            DurableRecoveryOutcome::StillIndeterminate(snapshot) => {
                Err(ManagedLifecycleError::Indeterminate(format!(
                    "{} remains indeterminate; no replay was attempted",
                    snapshot.transaction_id.as_str()
                )))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_reprepared<E, V>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        effect: EffectDescriptor,
        transaction_id: TransactionId,
        mut prepared: Box<PreparedDurableAuthority>,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError>
    where
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    {
        if is_reserved_network_request(&request) {
            // Even a freshly approved recovery of this prepared request is
            // not a new radio authority. Reversal requires a separate,
            // independently qualified and durably reviewed transaction.
            return Err(ManagedLifecycleError::Indeterminate(
                "native network recovery cannot dispatch a reprepared effect".into(),
            ));
        }
        let plan_id = prepared.binding().plan_id().as_str().to_owned();
        if plan_id != request.request_id.as_str() {
            return Err(ManagedLifecycleError::Contract(
                "reprepared authority changed the stable request-derived plan identity".into(),
            ));
        }

        let mut progress = progress_through(MutationStage::Prepare)?;
        let permit = self.handoff_registered_managed(&principal, prepared.as_mut())?;
        let authorization = authorized_effect(effect.clone(), permit)?;
        let dispatch_digest = authorization.binding().dispatch_digest.to_hex();
        let execution = executor
            .execute_authorized(authorization)
            .map_err(ManagedLifecycleError::Executor)?;
        if execution.dispatch_digest.to_hex() != dispatch_digest {
            return Err(ManagedLifecycleError::Contract(
                "executor returned a dispatch digest different from the reprepared authorized handoff"
                    .into(),
            ));
        }
        match execution.disposition {
            ExecutionDisposition::RejectedBeforeDispatch => {
                return Err(ManagedLifecycleError::ExecutionRejected(execution.detail));
            }
            ExecutionDisposition::Dispatched | ExecutionDisposition::Indeterminate => {
                advance(&mut progress, MutationStage::Execute)?;
            }
        }

        let verification = verify_after_dispatch(verifier, &effect)?;
        match verification.disposition {
            VerificationDisposition::Satisfied => advance(&mut progress, MutationStage::Verify)?,
            VerificationDisposition::NotSatisfied => {
                return Err(ManagedLifecycleError::VerificationNotSatisfied(
                    verification.detail,
                ));
            }
            VerificationDisposition::Inconclusive => {
                return Err(ManagedLifecycleError::Indeterminate(verification.detail));
            }
        }

        let risk_floor = self.registered_managed_risk_floor(&request)?;
        let verified = match self.authority.recover_indeterminate_with_risk_floor(
            &mut self.previews,
            principal.clone(),
            actor.clone(),
            request.clone(),
            None,
            risk_floor,
        )? {
            DurableRecoveryOutcome::Verified(verified) => verified,
            DurableRecoveryOutcome::Reprepared(_) => {
                return Err(ManagedLifecycleError::Indeterminate(
                    "fresh Control evidence changed again after the recovery dispatch; no further dispatch was attempted"
                        .into(),
                ));
            }
            DurableRecoveryOutcome::Blocked(snapshot) => {
                return Err(ManagedLifecycleError::TerminalState(format!(
                    "recovery dispatch was blocked for transaction {}",
                    snapshot.transaction_id.as_str()
                )));
            }
            DurableRecoveryOutcome::StillIndeterminate(snapshot) => {
                return Err(ManagedLifecycleError::Indeterminate(format!(
                    "transaction {} remains indeterminate after recovery dispatch",
                    snapshot.transaction_id.as_str()
                )));
            }
        };

        let committed = self.authority.commit_verified(&principal, verified)?;
        advance(&mut progress, MutationStage::Commit)?;
        self.authority.integrity_check()?;
        advance(&mut progress, MutationStage::Audit)?;
        self.reconcile(&principal, &actor, &request, &effect, verifier)?;
        advance(&mut progress, MutationStage::Reconcile)?;

        Ok(receipt(ReceiptContext {
            transaction_id: &transaction_id,
            plan_id: &plan_id,
            effect: &effect,
            execution: Some(&execution),
            verification: &verification,
            final_state: &committed.state,
            recovered: true,
            progress: &progress,
        }))
    }

    fn authorize_candidate(
        &mut self,
        candidate: &DurableAuthorityCandidate,
        request: &PlanDesiredStateRequest,
        approval_authorizer: &dyn ManagedApprovalAuthorizer,
    ) -> Result<Option<PolicyAuthenticatedApprover>, ManagedLifecycleError> {
        match candidate.review().decision() {
            PolicyDecision::Allow => Err(ManagedLifecycleError::ApprovalBoundary(
                "registered protected effect requires purpose-bound human approval".into(),
            )),
            PolicyDecision::RequireApproval { class, .. } => {
                if *class != required_approval_for_request(request)? {
                    return Err(ManagedLifecycleError::ApprovalBoundary(format!(
                        "v0.6 narrow effect requires unsupported approval class {class:?}"
                    )));
                }
                let challenge = ManagedApprovalChallenge::from_candidate(candidate, request)?;
                let approval = approval_authorizer
                    .authorize(&challenge)
                    .map_err(ManagedLifecycleError::ApprovalBoundary)?;
                if !approval.matches_challenge(&challenge) {
                    return Err(ManagedLifecycleError::ApprovalBoundary(
                        "administrator approval is not bound to the exact reviewed candidate"
                            .into(),
                    ));
                }
                Ok(Some(PolicyAuthenticatedApprover::new(
                    approval.principal().clone(),
                    ActorKind::Human,
                    BTreeSet::from([*class]),
                )))
            }
            PolicyDecision::Deny { reason } | PolicyDecision::Blocked { reason } => {
                Err(ManagedLifecycleError::ApprovalBoundary(reason.clone()))
            }
        }
    }

    fn refresh_candidate_after_approval(
        &mut self,
        approved: &DurableAuthorityCandidate,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        effect: &EffectDescriptor,
    ) -> Result<DurableAuthorityCandidate, ManagedLifecycleError> {
        let approved_challenge = ManagedApprovalChallenge::from_candidate(approved, &request)?;
        let risk_floor = self.registered_managed_risk_floor(&request)?;
        let refreshed = match self.authority.candidate_with_risk_floor(
            &mut self.previews,
            principal,
            actor,
            request.clone(),
            risk_floor,
        ) {
            Ok(candidate) => candidate,
            Err(DurableAuthorityError::CandidateNotMutation) => {
                return Err(ManagedLifecycleError::ApprovalBoundary(
                    "approved mutation is no longer required after administrator interaction"
                        .into(),
                ));
            }
            Err(error) => return Err(error.into()),
        };
        self.validate_registered_managed_candidate(&refreshed)?;
        let refreshed_challenge = ManagedApprovalChallenge::from_candidate(&refreshed, &request)?;
        let semantics_unchanged = approved_challenge.principal == refreshed_challenge.principal
            && approved_challenge.request_id == refreshed_challenge.request_id
            && approved_challenge.plan_id == refreshed_challenge.plan_id
            && approved_challenge.request_digest == refreshed_challenge.request_digest
            && approved_challenge.resource == refreshed_challenge.resource
            && approved_challenge.backlight_levels == refreshed_challenge.backlight_levels
            && approved_challenge.backlight_scope == refreshed_challenge.backlight_scope
            && approved_challenge.change_key == refreshed_challenge.change_key
            && approved_challenge.approval_class == refreshed_challenge.approval_class
            && approved_challenge.desired_value == refreshed_challenge.desired_value
            && approved_challenge.reason == refreshed_challenge.reason
            && review_semantics_unchanged(approved.review(), refreshed.review())
            && (!backlight::is_request(&request) || refreshed.refreshes_backlight(approved))
            && effect_from_candidate(&refreshed)? == *effect;
        if !semantics_unchanged {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "authority semantics changed during administrator interaction; a fresh explicit approval is required"
                    .into(),
            ));
        }
        Ok(refreshed)
    }

    fn registered_managed_risk_floor(
        &self,
        request: &PlanDesiredStateRequest,
    ) -> Result<TrustedRiskFloor, ManagedLifecycleError> {
        if backlight::is_request(request) {
            self.require_backlight_registration()?;
            backlight::project(request)?;
        } else {
            effect_from_request(request)?;
        }
        let (registered_id, floor_rule) = registered_route(
            request.provider.as_str(),
            request.observation_capability.as_str(),
            &request.resource,
        )?;
        let operation_id = OperationId::new(registered_id)
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let risk = self
            .operation_semantics
            .descriptor(&operation_id)
            .and_then(|descriptor| descriptor.risk_floor())
            .ok_or_else(|| {
                ManagedLifecycleError::Contract(
                    "registered managed-systemd operation is missing its trusted risk floor".into(),
                )
            })?;
        Ok(TrustedRiskFloor::new(risk, floor_rule))
    }

    fn validate_registered_managed_candidate(
        &self,
        candidate: &DurableAuthorityCandidate,
    ) -> Result<(), ManagedLifecycleError> {
        self.validate_registered_managed_plan(
            candidate.plan(),
            candidate.review().subject().prospective_risk(),
        )
    }

    fn validate_registered_managed_plan(
        &self,
        plan: &linura_planner::ReconciliationPlan,
        bound_risk: RiskClass,
    ) -> Result<(), ManagedLifecycleError> {
        let (registered_id, _) = registered_route(
            plan.provider.as_str(),
            plan.observation_capability.as_str(),
            &plan.resource,
        )?;
        let operation_id = OperationId::new(registered_id)
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        let semantics = self
            .operation_semantics
            .resolve_external(&operation_id, plan)
            .map_err(|error| {
                ManagedLifecycleError::Contract(format!(
                    "registered managed-systemd operation rejected canonical plan: {error:?}"
                ))
            })?;
        if semantics.risk() != bound_risk {
            return Err(ManagedLifecycleError::Contract(format!(
                "registered managed-systemd risk {:?} is not bound into reviewed/durable authority risk {:?}",
                semantics.risk(),
                bound_risk
            )));
        }
        if !semantics.requires_durable_managed_lifecycle()
            || !semantics.permits_privileged_executor()
        {
            return Err(ManagedLifecycleError::Contract(
                "registered managed-systemd operation is not bound to the managed privileged lifecycle"
                    .into(),
            ));
        }
        Ok(())
    }

    fn handoff_registered_managed(
        &mut self,
        principal: &AuthenticatedPrincipal,
        prepared: &mut PreparedDurableAuthority,
    ) -> Result<DispatchPermit, ManagedLifecycleError> {
        self.validate_registered_managed_plan(prepared.plan(), prepared.binding().trusted_risk())?;
        self.authority
            .handoff(principal, prepared)
            .map_err(Into::into)
    }

    fn reconcile<V>(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: &Actor,
        request: &PlanDesiredStateRequest,
        effect: &EffectDescriptor,
        verifier: &mut V,
    ) -> Result<(), ManagedLifecycleError>
    where
        V: IndependentManagedVerifier,
    {
        let verification = verifier
            .verify_effect(effect)
            .map_err(ManagedLifecycleError::Verification)?;
        if verification.disposition != VerificationDisposition::Satisfied {
            return Err(ManagedLifecycleError::Reconciliation(verification.detail));
        }
        let candidate =
            if crate::protective_lock_execution::retained_protective_request(principal, request) {
                self.previews.protective_recovery_candidate(
                    principal.clone(),
                    actor.clone(),
                    request.clone(),
                )
            } else if backlight::is_request(request) {
                let (plan, observation) = self.authority.current_candidate(
                    &mut self.previews,
                    principal.clone(),
                    actor.clone(),
                    request.clone(),
                )?;
                self.authority
                    .check_backlight_scope(principal, request, &plan, &observation)?;
                Ok((plan, observation))
            } else {
                self.previews
                    .authority_candidate(principal.clone(), actor.clone(), request.clone())
            };
        let (plan, observation) =
            candidate.map_err(|error| ManagedLifecycleError::Reconciliation(error.to_string()))?;
        observation
            .validate(&plan.provider, &plan.resource, &plan.observation_capability)
            .map_err(|error| ManagedLifecycleError::Reconciliation(error.to_string()))?;
        if plan.status != linura_planner::PlanStatus::NoChange || !plan.changes.is_empty() {
            return Err(ManagedLifecycleError::Reconciliation(
                "fresh authoritative planning does not converge to no-change".into(),
            ));
        }
        Ok(())
    }
}

/// Compare the approval-relevant semantics of two trusted policy reviews while
/// deliberately excluding only the ephemeral observation-evidence identifier.
/// The exact fresh observation remains independently bound into durable authority
/// through its observation digest; human approval is transferable across the
/// interaction boundary only when the reviewed mutation itself is unchanged.
pub(crate) fn review_semantics_unchanged(
    left: &TrustedPolicyReview,
    right: &TrustedPolicyReview,
) -> bool {
    let left_subject = left.subject();
    let right_subject = right.subject();
    let left_binding = left.binding();
    let right_binding = right.binding();

    left_subject.principal() == right_subject.principal()
        && left_subject.plan_id() == right_subject.plan_id()
        && left_subject.request_id() == right_subject.request_id()
        && left_subject.actor() == right_subject.actor()
        && left_subject.provider() == right_subject.provider()
        && left_subject.resource() == right_subject.resource()
        && left_subject.capability() == right_subject.capability()
        && left_subject.reason() == right_subject.reason()
        && left_subject.prospective_risk() == right_subject.prospective_risk()
        && left_subject.status() == right_subject.status()
        && left_subject.changes() == right_subject.changes()
        && review_findings_unchanged(left_subject, right_subject)
        && left_binding.principal == right_binding.principal
        && left_binding.plan_id == right_binding.plan_id
        && left_binding.request_id == right_binding.request_id
        && left_binding.provider == right_binding.provider
        && left_binding.resource == right_binding.resource
        && left_binding.capability == right_binding.capability
        && left_binding.policy_id == right_binding.policy_id
        && left_binding.policy_revision_id == right_binding.policy_revision_id
        && left.decision() == right.decision()
}

fn review_findings_unchanged(
    left: &linura_policy::PolicySubject,
    right: &linura_policy::PolicySubject,
) -> bool {
    left.findings().len() == right.findings().len()
        && left
            .findings()
            .iter()
            .zip(right.findings())
            .all(|(left_finding, right_finding)| {
                if left_finding.code != right_finding.code
                    || left_finding.level != right_finding.level
                {
                    return false;
                }
                if left_finding.code == "authoritative-observation" {
                    left_finding
                        .message
                        .replace(left.observed_evidence_id(), "<observation-evidence>")
                        == right_finding
                            .message
                            .replace(right.observed_evidence_id(), "<observation-evidence>")
                } else {
                    left_finding.message == right_finding.message
                }
            })
}

fn verify_after_dispatch<V>(
    verifier: &mut V,
    effect: &EffectDescriptor,
) -> Result<VerificationOutcome, ManagedLifecycleError>
where
    V: IndependentManagedVerifier,
{
    let attempts = verifier
        .post_dispatch_settle_attempts()
        .clamp(1, MAX_POST_DISPATCH_VERIFY_ATTEMPTS);
    let interval = std::cmp::min(
        verifier.post_dispatch_settle_interval(),
        MAX_POST_DISPATCH_VERIFY_INTERVAL,
    );
    let mut fallback: Option<VerificationOutcome> = None;

    for attempt in 0..attempts {
        let outcome = verifier
            .verify_effect(effect)
            .map_err(ManagedLifecycleError::Verification)?;
        match outcome.disposition {
            VerificationDisposition::Satisfied => return Ok(outcome),
            VerificationDisposition::NotSatisfied => fallback = Some(outcome),
            VerificationDisposition::Inconclusive if fallback.is_none() => fallback = Some(outcome),
            VerificationDisposition::Inconclusive => {}
        }
        if attempt + 1 < attempts && !interval.is_zero() {
            thread::sleep(interval);
        }
    }

    fallback.ok_or_else(|| {
        ManagedLifecycleError::Verification(
            "post-dispatch verifier produced no bounded observation".into(),
        )
    })
}

fn validate_managed_systemd_registration(
    operation_semantics: &OperationSemanticsControl,
) -> Result<(), ManagedLifecycleError> {
    let operation_id = OperationId::new(MANAGED_SYSTEMD_REGISTERED_OPERATION_ID)
        .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
    let descriptor = operation_semantics
        .descriptor(&operation_id)
        .ok_or_else(|| {
            ManagedLifecycleError::Contract(
                "trusted registry is missing the qualified managed-systemd operation".into(),
            )
        })?;
    if descriptor.class() != OperationClass::ManagedExternalEffect
        || descriptor.risk_floor() != Some(RiskClass::SecuritySensitive)
    {
        return Err(ManagedLifecycleError::Contract(
            "qualified managed-systemd operation class or risk floor drifted".into(),
        ));
    }
    let binding = descriptor.effect_binding().ok_or_else(|| {
        ManagedLifecycleError::Contract(
            "qualified managed-systemd operation is missing its effect binding".into(),
        )
    })?;
    if binding.provider().as_str() != MANAGED_SYSTEMD_PROVIDER
        || binding.observation_capability().as_str() != MANAGED_SYSTEMD_CAPABILITY
        || binding.resource_prefix() != MANAGED_SYSTEMD_RESOURCE_PREFIX
        || binding.resource_suffix() != Some(MANAGED_SYSTEMD_RESOURCE_SUFFIX)
        || binding.change_keys().len() != 1
        || !binding.change_keys().contains(MANAGED_SYSTEMD_CHANGE_KEY)
    {
        return Err(ManagedLifecycleError::Contract(
            "qualified managed-systemd operation effect binding drifted".into(),
        ));
    }
    Ok(())
}

fn validate_public_request(request: &PlanDesiredStateRequest) -> Result<(), ManagedLifecycleError> {
    if is_display_predecessor_retirement_request(request) {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "kept predecessor retirement uses a dedicated Control lifecycle".into(),
        ));
    }
    let _ = effect_from_request(request)?;
    Ok(())
}

// Keep the public prepare path and retained candidate reconstruction on
// the same side of the S18 registration boundary. A substituted provider
// cannot borrow a reserved network resource or observation capability.
fn require_non_network_route(
    provider: &str,
    capability: &str,
    resource: &ResourceId,
) -> Result<(), ManagedLifecycleError> {
    crate::network_authority::require_network_effect_inactive(provider)
        .and_then(|()| {
            crate::network_authority::require_non_network_target(resource.as_str(), capability)
        })
        .map_err(|reason| ManagedLifecycleError::UnsupportedEffect(reason.into()))
}

fn registered_route(
    provider: &str,
    capability: &str,
    resource: &ResourceId,
) -> Result<(&'static str, &'static str), ManagedLifecycleError> {
    require_non_network_route(provider, capability, resource)?;
    if provider == crate::backlight_contract::PROVIDER
        && capability == crate::backlight_contract::OBSERVATION
        && linura_core::BacklightResourceId::from_resource(resource).is_ok()
    {
        return Ok((
            crate::backlight_contract::OPERATION_ID,
            "operation-registry.backlight.security-sensitive",
        ));
    }
    if provider == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && capability == crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY
    {
        linura_provider_sdk::kept_predecessor_retirement_scope(resource)
            .map_err(ManagedLifecycleError::UnsupportedEffect)?;
        return Ok((
            crate::operation_registry::MANAGED_DISPLAY_PREDECESSOR_RETIREMENT_OPERATION_ID,
            crate::operation_registry::MANAGED_DISPLAY_PREDECESSOR_RETIREMENT_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && capability == crate::display_kept_adoption_plan::CAPABILITY
    {
        linura_core::DisplayKeptAdoptionScope::from_resource(resource)
            .map_err(|e| ManagedLifecycleError::UnsupportedEffect(e.to_string()))?;
        return Ok((
            crate::operation_registry::MANAGED_DISPLAY_KEPT_ADOPTION_OPERATION_ID,
            crate::operation_registry::MANAGED_DISPLAY_KEPT_ADOPTION_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && capability == linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY
    {
        linura_core::DisplayOrdinaryReleaseScope::from_resource(resource)
            .map_err(|e| ManagedLifecycleError::UnsupportedEffect(e.to_string()))?;
        return Ok((
            crate::operation_registry::MANAGED_DISPLAY_ORDINARY_RELEASE_OPERATION_ID,
            crate::operation_registry::MANAGED_DISPLAY_ORDINARY_RELEASE_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && capability == linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY
    {
        linura_core::DisplayRecoveryScope::from_resource(resource)
            .map_err(|e| ManagedLifecycleError::UnsupportedEffect(e.to_string()))?;
        return Ok((
            crate::operation_registry::MANAGED_DISPLAY_FINALIZATION_OPERATION_ID,
            crate::operation_registry::MANAGED_DISPLAY_FINALIZATION_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && capability == linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY
    {
        linura_core::DisplayRecoveryScope::from_resource(resource)
            .map_err(|e| ManagedLifecycleError::UnsupportedEffect(e.to_string()))?;
        return Ok((
            crate::operation_registry::MANAGED_DISPLAY_RESTORATION_OPERATION_ID,
            crate::operation_registry::MANAGED_DISPLAY_RESTORATION_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == linura_observation::DISPLAY_PROVIDER
        && capability == linura_observation::DISPLAY_OUTPUTS_CAPABILITY
    {
        linura_core::DisplayTopologyId::from_resource(resource)
            .map_err(|e| ManagedLifecycleError::UnsupportedEffect(e.to_string()))?;
        return Ok((
            MANAGED_DISPLAY_LAYOUT_OPERATION_ID,
            MANAGED_DISPLAY_LAYOUT_RISK_FLOOR_RULE_ID,
        ));
    }
    if provider == MANAGED_SESSION_TRANSITION_PROVIDER
        && capability == MANAGED_SESSION_TRANSITION_CAPABILITY
    {
        let target = SessionTransitionId::from_resource(resource)
            .map_err(|error| ManagedLifecycleError::UnsupportedEffect(error.to_string()))?;
        return SESSION_TRANSITION_ROUTES
            .into_iter()
            .find(|(action, _, _, _, _)| *action == target.transition().as_str())
            .map(|(_, operation, _, rule, _)| (operation, rule))
            .ok_or_else(|| {
                ManagedLifecycleError::UnsupportedEffect("unknown transition action".into())
            });
    }
    match (provider, capability) {
        (MANAGED_SYSTEMD_PROVIDER, MANAGED_SYSTEMD_CAPABILITY) => Ok((
            MANAGED_SYSTEMD_REGISTERED_OPERATION_ID,
            MANAGED_SYSTEMD_RISK_FLOOR_RULE_ID,
        )),
        (MANAGED_SESSION_LOCK_PROVIDER, MANAGED_SESSION_LOCK_CAPABILITY) => Ok((
            MANAGED_SESSION_LOCK_OPERATION_ID,
            MANAGED_SESSION_LOCK_RISK_FLOOR_RULE_ID,
        )),
        _ => Err(ManagedLifecycleError::UnsupportedEffect(
            "route is not a sealed registered managed effect".into(),
        )),
    }
}

fn managed_desired_attribute(
    request: &PlanDesiredStateRequest,
) -> Result<(String, String), ManagedLifecycleError> {
    if backlight::is_request(request) {
        backlight::project(request)?;
    } else {
        effect_from_request(request)?;
    }
    let (key, value) = request
        .desired_state
        .first_key_value()
        .ok_or_else(|| ManagedLifecycleError::UnsupportedEffect("desired state is empty".into()))?;
    Ok((key.clone(), value.clone()))
}

fn required_approval_for_request(
    request: &PlanDesiredStateRequest,
) -> Result<ApprovalClass, ManagedLifecycleError> {
    let (key, value) = managed_desired_attribute(request)?;
    if is_session_transition(request) {
        let target = SessionTransitionId::from_resource(&request.resource)
            .map_err(|error| ManagedLifecycleError::UnsupportedEffect(error.to_string()))?;
        return Ok(match target.transition() {
            SessionTransition::Suspend { .. } => ApprovalClass::Administrator,
            SessionTransition::Logout | SessionTransition::Reboot | SessionTransition::PowerOff => {
                ApprovalClass::DestructiveAction
            }
        });
    }
    match (request.provider.as_str(), key.as_str(), value.as_str()) {
        (crate::backlight_contract::PROVIDER, crate::backlight_contract::NATIVE_CHANGE_KEY, _) => {
            Ok(ApprovalClass::Administrator)
        }
        (
            linura_observation::DISPLAY_RECOVERY_PROVIDER,
            "restore_original"
            | "finalize_original"
            | "release_ordinary"
            | "adopt_kept"
            | crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_KEY,
            _,
        ) => Ok(ApprovalClass::Administrator),
        (linura_observation::DISPLAY_PROVIDER, "layout", _) => Ok(ApprovalClass::Administrator),
        (MANAGED_SYSTEMD_PROVIDER, "active_state", "active" | "inactive") => {
            Ok(ApprovalClass::Administrator)
        }
        (MANAGED_SESSION_LOCK_PROVIDER, "secure", "true") => Ok(ApprovalClass::InteractiveUser),
        (MANAGED_SESSION_LOCK_PROVIDER, "secure", "false") => {
            Ok(ApprovalClass::SessionOwnerAuthentication)
        }
        _ => Err(ManagedLifecycleError::UnsupportedEffect(
            "effect has no exact approval purpose".into(),
        )),
    }
}

fn effect_from_request(
    request: &PlanDesiredStateRequest,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    let _ = registered_route(
        request.provider.as_str(),
        request.observation_capability.as_str(),
        &request.resource,
    )?;
    effect_from_parts(
        request.provider.clone(),
        request.observation_capability.as_str(),
        request.resource.clone(),
        &request.desired_state,
    )
}

fn effect_from_candidate(
    candidate: &DurableAuthorityCandidate,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    let subject = candidate.review().subject();
    let _ = registered_route(
        subject.provider().as_str(),
        subject.capability().as_str(),
        subject.resource(),
    )?;
    if subject.changes().len() != 1 {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "trusted plan is outside the single systemd active-state capability".into(),
        ));
    }
    if subject.provider().as_str() == crate::backlight_contract::PROVIDER {
        return backlight::reviewed(candidate);
    }
    let change = &subject.changes()[0];
    let expected_key = if subject.provider().as_str()
        == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && subject.capability().as_str()
            == crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY
    {
        crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_KEY
    } else if subject.provider().as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && subject.capability().as_str() == crate::display_kept_adoption_plan::CAPABILITY
    {
        "adopt_kept"
    } else if subject.provider().as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && subject.capability().as_str() == linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY
    {
        "release_ordinary"
    } else if subject.provider().as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && subject.capability().as_str()
            == linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY
    {
        "finalize_original"
    } else if subject.provider().as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER {
        "restore_original"
    } else if subject.provider().as_str() == linura_observation::DISPLAY_PROVIDER {
        "layout"
    } else if subject.provider().as_str() == MANAGED_SESSION_LOCK_PROVIDER {
        "secure"
    } else if subject.provider().as_str() == MANAGED_SESSION_TRANSITION_PROVIDER {
        "completed"
    } else {
        "active_state"
    };
    if change.key != expected_key {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "trusted plan contains a mutation other than active_state".into(),
        ));
    }
    let desired = BTreeMap::from([(change.key.clone(), change.desired.clone())]);
    effect_from_parts(
        subject.provider().clone(),
        subject.capability().as_str(),
        subject.resource().clone(),
        &desired,
    )
}

fn effect_from_parts(
    provider: ProviderId,
    capability: &str,
    resource: ResourceId,
    desired_state: &BTreeMap<String, String>,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    if provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER {
        if desired_state.len() != 1 {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "original restoration requires one complete material".into(),
            ));
        }
        if capability == crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY {
            let value = desired_state
                .get(crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_KEY)
                .ok_or_else(|| {
                    ManagedLifecycleError::UnsupportedEffect(
                        "kept predecessor retirement subject is absent".into(),
                    )
                })?;
            return linura_provider_sdk::display_kept_predecessor_retirement_effect(
                &resource, value,
            )
            .map_err(ManagedLifecycleError::UnsupportedEffect);
        }
        if capability == crate::display_kept_adoption_plan::CAPABILITY {
            return linura_provider_sdk::display_kept_adoption_effect_for_payload(
                &resource,
                desired_state.get("adopt_kept").ok_or_else(|| {
                    ManagedLifecycleError::UnsupportedEffect(
                        "kept adoption intent is absent".into(),
                    )
                })?,
            )
            .map_err(ManagedLifecycleError::UnsupportedEffect);
        }
        if capability == linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY {
            return linura_provider_sdk::display_ordinary_release_effect_for_payload(
                &resource,
                desired_state.get("release_ordinary").ok_or_else(|| {
                    ManagedLifecycleError::UnsupportedEffect(
                        "ordinary release intent is absent".into(),
                    )
                })?,
            )
            .map_err(ManagedLifecycleError::UnsupportedEffect);
        }
        let terminal = capability == linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY;
        let key = if terminal {
            "finalize_original"
        } else {
            "restore_original"
        };
        let material = desired_state.get(key).ok_or_else(|| {
            ManagedLifecycleError::UnsupportedEffect("original restoration intent is absent".into())
        })?;
        let effect = if terminal {
            linura_provider_sdk::display_finalization_effect_for_payload(&resource, material)
        } else {
            linura_provider_sdk::display_restoration_effect(material)
        }
        .map_err(ManagedLifecycleError::UnsupportedEffect)?;
        if effect.resource != resource {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "original restoration refers to another recovery scope".into(),
            ));
        }
        return Ok(effect);
    }
    if provider.as_str() == linura_observation::DISPLAY_PROVIDER {
        if desired_state.len() != 1 {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "display layout requires one complete intent".into(),
            ));
        }
        let material = desired_state.get("layout").ok_or_else(|| {
            ManagedLifecycleError::UnsupportedEffect("display layout intent is absent".into())
        })?;
        let effect = linura_provider_sdk::display_layout_effect(material)
            .map_err(ManagedLifecycleError::UnsupportedEffect)?;
        if effect.resource != resource {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "display effect refers to another topology".into(),
            ));
        }
        return Ok(effect);
    }
    if provider.as_str() == MANAGED_SESSION_TRANSITION_PROVIDER {
        let _ = SessionTransitionId::from_resource(&resource)
            .map_err(|error| ManagedLifecycleError::UnsupportedEffect(error.to_string()))?;
        if desired_state.len() != 1
            || desired_state.get("completed").map(String::as_str) != Some("true")
        {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "transition requires exactly completed=true".into(),
            ));
        }
        return EffectDescriptor::new(
            provider,
            resource.clone(),
            "execute-session-transition",
            format!("transition={}\n", resource.as_str()).into_bytes(),
        )
        .map_err(|error| ManagedLifecycleError::Contract(error.to_string()));
    }
    if provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER {
        let lock = SessionLockId::from_resource(&resource).map_err(|_| {
            ManagedLifecycleError::UnsupportedEffect("native lock identity is not canonical".into())
        })?;
        if desired_state.len() != 1 {
            return Err(ManagedLifecycleError::UnsupportedEffect(
                "secure-lock accepts exactly one desired attribute".into(),
            ));
        }
        let secure = desired_state
            .get("secure")
            .filter(|value| matches!(value.as_str(), "true" | "false"))
            .ok_or_else(|| {
                ManagedLifecycleError::UnsupportedEffect(
                    "secure must be exactly true or false".into(),
                )
            })?;
        let canonical = lock
            .resource_id()
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        return EffectDescriptor::new(
            provider,
            resource,
            "set-secure",
            format!("lock={}\nsecure={secure}\n", canonical.as_str()).into_bytes(),
        )
        .map_err(|error| ManagedLifecycleError::Contract(error.to_string()));
    }
    if provider.as_str() == crate::network_authority::NETWORK_PROVIDER {
        // The descriptor is sealed, but it cannot be used: registered_route
        // and the public network-effect guard deny before durable preparation.
        return crate::network_radio_effect::ExactRadioEffect::from_desired_state(
            provider.as_str(),
            resource.as_str(),
            desired_state,
        )
        .map_err(|reason| ManagedLifecycleError::UnsupportedEffect(reason.into()))?
        .descriptor()
        .map_err(ManagedLifecycleError::Contract);
    }
    if provider.as_str() != MANAGED_SYSTEMD_PROVIDER {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "provider has no sealed managed effect factory".into(),
        ));
    }
    let unit = managed_unit_from_resource(resource.as_str())?.to_owned();
    if desired_state.len() != 1 {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "v0.6 accepts exactly one desired-state attribute".into(),
        ));
    }
    let desired = desired_state.get("active_state").ok_or_else(|| {
        ManagedLifecycleError::UnsupportedEffect("active_state is required".into())
    })?;
    if !matches!(desired.as_str(), "active" | "inactive") {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "active_state must be exactly active or inactive".into(),
        ));
    }
    EffectDescriptor::new(
        provider,
        resource,
        MANAGED_SYSTEMD_OPERATION,
        format!("unit={unit}\nactive_state={desired}\n").into_bytes(),
    )
    .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))
}

fn managed_unit_from_resource(resource: &str) -> Result<&str, ManagedLifecycleError> {
    let unit = resource.strip_prefix("systemd:unit:").ok_or_else(|| {
        ManagedLifecycleError::UnsupportedEffect("resource is not a systemd unit".into())
    })?;
    if unit.is_empty() || unit.len() > 255 || !unit.ends_with(".service") || !unit.is_ascii() {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "unit must be a bounded ASCII .service name".into(),
        ));
    }
    let suffix = unit
        .strip_prefix(MANAGED_SYSTEMD_UNIT_PREFIX)
        .ok_or_else(|| {
            ManagedLifecycleError::UnsupportedEffect(
                "unit is outside the linura-managed- namespace".into(),
            )
        })?;
    let slug = suffix.strip_suffix(".service").ok_or_else(|| {
        ManagedLifecycleError::UnsupportedEffect("managed unit suffix is not canonical".into())
    })?;
    if slug.is_empty()
        || slug.len() > 96
        || !slug.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
        || slug.starts_with('-')
        || slug.ends_with('-')
        || slug.contains("--")
    {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "managed unit name is not canonical".into(),
        ));
    }
    Ok(unit)
}

fn authorized_effect(
    effect: EffectDescriptor,
    permit: DispatchPermit,
) -> Result<AuthorizedEffect, ManagedLifecycleError> {
    // ExecutionBinding correlates the supplied effect. For a backlight
    // reservation, first compare it to the plan that actually won the CAS.
    if !match permit.backlight() {
        Some(reservation) => reservation.matches(&effect),
        None => effect.provider.as_str() != crate::backlight_contract::PROVIDER,
    } {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "effect differs from the reserved backlight plan".into(),
        ));
    }
    let binding = ExecutionBinding::new(
        permit.transaction_id().as_str(),
        permit.generation(),
        permit.state_version(),
        ComponentDigest::parse_hex(permit.binding_digest().hex())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?,
        ComponentDigest::parse_hex(permit.authority_use_digest().hex())
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?,
        &effect,
    )
    .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
    Ok(AuthorizedEffect {
        effect,
        binding,
        permit,
    })
}

fn validate_operation_id(operation_id: &str) -> Result<(), ManagedLifecycleError> {
    if operation_id.is_empty()
        || operation_id.len() > MAX_OPERATION_ID_BYTES
        || !operation_id.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
        || operation_id.starts_with('-')
        || operation_id.ends_with('-')
        || operation_id.contains("--")
    {
        return Err(ManagedLifecycleError::InvalidRequestIdentity(
            "operation id must be 1..64 lowercase ASCII letters/digits/hyphens in canonical form"
                .into(),
        ));
    }
    Ok(())
}

/// Authenticate a historical radio request without using the unqualified
/// registered managed-effect factory. A retained journal record cannot become
/// a durable dispatch permit, even when the stored operation is well formed.
fn validate_retained_radio_record(
    principal: &PrincipalId,
    request_id: &RequestId,
    record: &linura_transaction::RetainedRequest,
) -> Result<PlanDesiredStateRequest, ManagedLifecycleError> {
    if record.principal() != principal || record.request_id() != request_id {
        return Err(ManagedLifecycleError::Authority(
            "retained radio principal or request identity mismatch".into(),
        ));
    }
    let request = crate::retained_request::decode(record)?;
    if !is_reserved_network_request(&request) {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "retained request is not an S18 radio operation".into(),
        ));
    }
    validate_request_identity(&request)?;
    if crate::durable_authority::digest_request(&request)? != *record.digest() {
        return Err(ManagedLifecycleError::Authority(
            "retained radio request digest does not match the Control record".into(),
        ));
    }
    Ok(request)
}

fn validate_request_identity(
    request: &PlanDesiredStateRequest,
) -> Result<(), ManagedLifecycleError> {
    let prefix = if backlight::is_request(request) {
        backlight::PREFIX.to_owned()
    } else if request.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER {
        SESSION_REQUEST_PREFIX.to_owned()
    } else if is_session_transition(request) {
        TRANSITION_REQUEST_PREFIX.to_owned()
    } else if is_display_request(request) {
        DISPLAY_REQUEST_PREFIX.to_owned()
    } else if is_display_restoration_request(request) {
        DISPLAY_RESTORATION_REQUEST_PREFIX.to_owned()
    } else if is_display_ordinary_release_request(request) {
        DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX.to_owned()
    } else if is_display_kept_adoption_request(request) {
        DISPLAY_KEPT_ADOPTION_REQUEST_PREFIX.to_owned()
    } else if is_display_predecessor_retirement_request(request) {
        DISPLAY_PREDECESSOR_RETIREMENT_REQUEST_PREFIX.to_owned()
    } else if is_display_finalization_request(request) {
        DISPLAY_FINALIZATION_REQUEST_PREFIX.to_owned()
    } else if is_reserved_network_request(request) {
        format!(
            "{RADIO_REQUEST_PREFIX}{}",
            exact_radio_request_slug(request)?
        )
    } else {
        MANAGED_REQUEST_PREFIX.to_owned()
    };
    let operation_id = request
        .request_id
        .as_str()
        .strip_prefix(prefix.as_str())
        .ok_or_else(|| {
            ManagedLifecycleError::InvalidRequestIdentity(format!(
                "request id must begin with {prefix}"
            ))
        })?;
    validate_operation_id(operation_id)
}

fn exact_radio_request_slug(
    request: &PlanDesiredStateRequest,
) -> Result<&'static str, ManagedLifecycleError> {
    if request.observation_capability.as_str() != "networkmanager.manager.observe" {
        return Err(ManagedLifecycleError::UnsupportedEffect(
            "radio request must use the native NetworkManager manager observation".into(),
        ));
    }
    crate::network_radio_effect::ExactRadioEffect::from_desired_state(
        request.provider.as_str(),
        request.resource.as_str(),
        &request.desired_state,
    )
    .map(|radio| radio.request_slug())
    .map_err(|error| ManagedLifecycleError::UnsupportedEffect(error.into()))
}

fn is_session_transition(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == MANAGED_SESSION_TRANSITION_PROVIDER
        && request.observation_capability.as_str() == MANAGED_SESSION_TRANSITION_CAPABILITY
}
fn is_display_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_PROVIDER
        && request.observation_capability.as_str() == linura_observation::DISPLAY_OUTPUTS_CAPABILITY
}
fn is_display_restoration_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && request.observation_capability.as_str()
            == linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY
}
fn is_display_ordinary_release_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && request.observation_capability.as_str()
            == linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY
}
fn is_display_kept_adoption_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && request.observation_capability.as_str() == crate::display_kept_adoption_plan::CAPABILITY
}
fn is_display_predecessor_retirement_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && request.observation_capability.as_str()
            == crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY
}

#[cfg(test)]
mod kept_adoption_identity_tests {
    use super::*;
    fn value<T, E: Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    #[test]
    fn adoption_creation_validation_and_effect_use_the_same_separate_identity() {
        let text =
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt")
                .trim_end();
        let effect = value(linura_provider_sdk::display_kept_adoption_effect(text));
        let mut request = PlanDesiredStateRequest {
            request_id: value(RequestId::new(
                "request:v010:display-kept-adoption:new-owner",
            )),
            provider: value(ProviderId::new(
                linura_observation::DISPLAY_RECOVERY_PROVIDER,
            )),
            observation_capability: value(linura_core::CapabilityId::new(
                crate::display_kept_adoption_plan::CAPABILITY,
            )),
            resource: effect.resource.clone(),
            desired_state: BTreeMap::from([(
                "adopt_kept".into(),
                value(String::from_utf8(effect.canonical_payload.clone())),
            )]),
            reason: linura_core::SemanticReason {
                summary: "Adopt kept intent".into(),
                intent_ids: vec![],
                requirement_ids: vec![],
                capability_ids: vec![value(linura_core::CapabilityId::new(
                    crate::display_kept_adoption_plan::CAPABILITY,
                ))],
            },
        };
        assert_eq!(
            value(managed_request_id("new-owner", &request)),
            request.request_id
        );
        value(validate_request_identity(&request));
        assert_eq!(value(effect_from_request(&request)), effect);
        assert_eq!(
            value(required_approval_for_request(&request)),
            ApprovalClass::Administrator
        );
        for prefix in [
            MANAGED_REQUEST_PREFIX,
            DISPLAY_REQUEST_PREFIX,
            DISPLAY_RESTORATION_REQUEST_PREFIX,
            DISPLAY_FINALIZATION_REQUEST_PREFIX,
            DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX,
        ] {
            request.request_id = value(RequestId::new(format!("{prefix}new-owner")));
            assert!(validate_request_identity(&request).is_err());
        }
        request.request_id = value(RequestId::new(
            "request:v010:display-kept-adoption:new-owner",
        ));
        for capability in [
            linura_observation::DISPLAY_OUTPUTS_CAPABILITY,
            linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY,
            linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY,
            linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY,
        ] {
            request.observation_capability = value(linura_core::CapabilityId::new(capability));
            assert!(effect_from_request(&request).is_err());
            assert!(validate_request_identity(&request).is_err());
        }
    }
}
fn is_display_finalization_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER
        && request.observation_capability.as_str()
            == linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY
}

fn now_unix_seconds() -> Result<u64, ManagedLifecycleError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| ManagedLifecycleError::Contract("system clock is before unix epoch".into()))
}

fn digest_managed_request(
    request: &PlanDesiredStateRequest,
) -> Result<String, ManagedLifecycleError> {
    Ok(crate::durable_authority::digest_request(request)?
        .as_str()
        .to_owned())
}

fn advance(
    progress: &mut MutationProgress,
    stage: MutationStage,
) -> Result<(), ManagedLifecycleError> {
    progress.advance(stage).map_err(|error| {
        ManagedLifecycleError::Contract(format!("invalid lifecycle transition: {error:?}"))
    })
}

fn progress_through(last: MutationStage) -> Result<MutationProgress, ManagedLifecycleError> {
    let mut progress = MutationProgress::new();
    for stage in linura_lifecycle::MUTATION_STAGES.iter().copied().skip(1) {
        advance(&mut progress, stage)?;
        if stage == last {
            break;
        }
    }
    Ok(progress)
}

struct ReceiptContext<'a> {
    transaction_id: &'a TransactionId,
    plan_id: &'a str,
    effect: &'a EffectDescriptor,
    execution: Option<&'a ExecutionOutcome>,
    verification: &'a VerificationOutcome,
    final_state: &'a TransactionState,
    recovered: bool,
    progress: &'a MutationProgress,
}

fn receipt(context: ReceiptContext<'_>) -> ManagedMutationReceipt {
    let ReceiptContext {
        transaction_id,
        plan_id,
        effect,
        execution,
        verification,
        final_state,
        recovered,
        progress,
    } = context;
    let transition = effect.provider.as_str() == MANAGED_SESSION_TRANSITION_PROVIDER
        && effect.operation == "execute-session-transition";
    let change_key = if effect.provider.as_str() == crate::backlight_contract::PROVIDER {
        crate::backlight_contract::NATIVE_CHANGE_KEY
    } else if transition {
        "completed"
    } else if effect.provider.as_str() == MANAGED_SESSION_LOCK_PROVIDER {
        "secure"
    } else {
        "active_state"
    };
    let desired_value = if transition {
        "true".to_owned()
    } else {
        String::from_utf8_lossy(&effect.canonical_payload)
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{change_key}=")))
            .unwrap_or("unknown")
            .to_owned()
    };
    ManagedMutationReceipt {
        transaction_id: transaction_id.as_str().to_owned(),
        plan_id: plan_id.to_owned(),
        resource: effect.resource.as_str().to_owned(),
        change_key: change_key.into(),
        desired_value,
        effect_digest: effect.digest().to_hex(),
        dispatch_digest: execution.map(|value| value.dispatch_digest.to_hex()),
        execution_disposition: execution.map(|value| execution_name(value.disposition).to_owned()),
        verification_disposition: verification_name(verification.disposition).to_owned(),
        final_state: final_state.as_str().to_owned(),
        recovered,
        stages: progress
            .completed()
            .iter()
            .map(|stage| stage.as_str().to_owned())
            .collect(),
    }
}

const fn execution_name(disposition: ExecutionDisposition) -> &'static str {
    match disposition {
        ExecutionDisposition::RejectedBeforeDispatch => "rejected-before-dispatch",
        ExecutionDisposition::Dispatched => "dispatched",
        ExecutionDisposition::Indeterminate => "indeterminate",
    }
}

const fn verification_name(disposition: VerificationDisposition) -> &'static str {
    match disposition {
        VerificationDisposition::Satisfied => "satisfied",
        VerificationDisposition::NotSatisfied => "not-satisfied",
        VerificationDisposition::Inconclusive => "inconclusive",
    }
}

#[cfg(test)]
mod tests {
    use linura_core::{CapabilityId, SemanticReason};

    use super::*;

    #[test]
    fn terminal_digest_request_cannot_alias_restoration_capability_key_or_request_identity() {
        let value = |text| RequestId::new(text).unwrap_or_else(|e| unreachable!("{e}"));
        let original =
            include_str!("../../linura-core/src/display_recovery/fixtures/original-baseline.txt")
                .trim_end();
        let old = linura_core::DisplayRestorationMaterial::decode(original)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let material = linura_core::DisplayFinalizationMaterial::encode(
            &value("request:restoration"),
            &"1".repeat(64),
            &"2".repeat(64),
            &"3".repeat(64),
            29,
            old.replacement().lock(),
            original,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        let effect = linura_provider_sdk::display_finalization_effect(&material)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let payload = String::from_utf8(effect.canonical_payload.clone())
            .unwrap_or_else(|e| unreachable!("{e}"));
        let mut request = PlanDesiredStateRequest {
            request_id: value("request:v010:display-finalization:exact"),
            provider: effect.provider.clone(),
            resource: effect.resource.clone(),
            observation_capability: CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY,
            )
            .unwrap_or_else(|e| unreachable!("{e}")),
            desired_state: BTreeMap::from([("finalize_original".into(), payload)]),
            reason: SemanticReason {
                summary: "Complete qualified original restoration".into(),
                intent_ids: vec![],
                requirement_ids: vec![],
                capability_ids: vec![
                    CapabilityId::new(linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY)
                        .unwrap_or_else(|e| unreachable!("{e}")),
                ],
            },
        };
        assert_eq!(
            effect_from_request(&request).unwrap_or_else(|e| unreachable!("{e}")),
            effect
        );
        assert!(validate_request_identity(&request).is_ok());
        assert_eq!(
            required_approval_for_request(&request).unwrap_or_else(|e| unreachable!("{e}")),
            ApprovalClass::Administrator
        );
        let valid = request.clone();
        // Registration/risk tests only: this synthetic planning input grants no
        // authoritative evidence, protected approval or executor capability.
        let observed = linura_planner::PlanningObservation {
            provider: request.provider.clone(),
            resource: request.resource.clone(),
            observation_capability: request.observation_capability.clone(),
            authority: "fixture".into(),
            evidence_id: "fixture:terminal-registration".into(),
            freshness: linura_planner::PlanningFreshness::Current,
            attributes: BTreeMap::from([(
                "finalize_original".into(),
                "protection retained".into(),
            )]),
        };
        let plan = linura_planner::DeterministicPlanner
            .plan_resource(
                request.request_id.clone(),
                Actor {
                    id: linura_core::ActorId::new("actor:terminal-registration")
                        .unwrap_or_else(|e| unreachable!("{e}")),
                    kind: ActorKind::Human,
                    interactive: true,
                },
                linura_planner::DesiredResource {
                    provider: request.provider.clone(),
                    resource: request.resource.clone(),
                    observation_capability: request.observation_capability.clone(),
                    state: request.desired_state.clone(),
                    reason: request.reason.clone(),
                },
                &observed,
            )
            .unwrap_or_else(|e| unreachable!("{e}"));
        let registry = OperationSemanticsControl::from_trusted_registry(
            trusted_builtin_operation_registry().unwrap_or_else(|e| unreachable!("{e}")),
        );
        let operation =
            OperationId::new(crate::operation_registry::MANAGED_DISPLAY_FINALIZATION_OPERATION_ID)
                .unwrap_or_else(|e| unreachable!("{e}"));
        let semantics = registry
            .resolve_external(&operation, &plan)
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(semantics.class(), OperationClass::ManagedExternalEffect);
        assert_eq!(semantics.risk(), RiskClass::SecuritySensitive);
        assert!(semantics.requires_durable_managed_lifecycle());
        for case in 0..3 {
            let mut substituted = plan.clone();
            match case {
                0 => {
                    substituted.observation_capability = CapabilityId::new(
                        linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY,
                    )
                    .unwrap_or_else(|e| unreachable!("{e}"))
                }
                1 => substituted.changes[0].key = "restore_original".into(),
                _ => {
                    substituted.provider = ProviderId::new(linura_observation::DISPLAY_PROVIDER)
                        .unwrap_or_else(|e| unreachable!("{e}"))
                }
            }
            assert!(registry.resolve_external(&operation, &substituted).is_err());
        }
        request.observation_capability =
            CapabilityId::new(linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY)
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(effect_from_request(&request).is_err());
        request.desired_state = BTreeMap::from([("restore_original".into(), original.into())]);
        assert!(effect_from_request(&request).is_ok());
        assert!(validate_request_identity(&request).is_err());
        request = valid.clone();
        request.desired_state = BTreeMap::from([("restore_original".into(), original.into())]);
        assert!(effect_from_request(&request).is_err());
        request = valid.clone();
        request
            .desired_state
            .insert("restore_original".into(), original.into());
        assert!(effect_from_request(&request).is_err());
        request = valid;
        request.request_id = value("request:v010:display-restoration:exact");
        assert!(validate_request_identity(&request).is_err());
    }

    fn request(resource: &str, desired: &str) -> PlanDesiredStateRequest {
        let mut request = PlanDesiredStateRequest {
            request_id: RequestId::new("request:v06:placeholder")
                .unwrap_or_else(|error| unreachable!("{error}")),
            provider: ProviderId::new("systemd").unwrap_or_else(|error| unreachable!("{error}")),
            resource: ResourceId::new(resource).unwrap_or_else(|error| unreachable!("{error}")),
            observation_capability: CapabilityId::new("systemd.unit.observe")
                .unwrap_or_else(|error| unreachable!("{error}")),
            reason: SemanticReason {
                summary: "v0.6 test".into(),
                intent_ids: vec![],
                requirement_ids: vec![],
                capability_ids: vec![],
            },
            desired_state: BTreeMap::from([("active_state".into(), desired.into())]),
        };
        request.request_id = managed_request_id("test-operation", &request)
            .unwrap_or_else(|error| unreachable!("{error}"));
        request
    }

    #[test]
    fn managed_routes_reject_reserved_network_fields_independently() {
        let baseline = request("systemd:unit:linura-managed-example.service", "active");
        assert!(effect_from_request(&baseline).is_ok());
        for field in 0..3 {
            let mut changed = baseline.clone();
            match field {
                0 => {
                    changed.provider =
                        ProviderId::new("networkmanager").unwrap_or_else(|e| unreachable!("{e}"))
                }
                1 => {
                    changed.observation_capability =
                        CapabilityId::new("networkmanager.manager.observe")
                            .unwrap_or_else(|e| unreachable!("{e}"))
                }
                _ => {
                    changed.resource = ResourceId::new("networkmanager:manager")
                        .unwrap_or_else(|e| unreachable!("{e}"))
                }
            }
            assert!(matches!(
                effect_from_request(&changed),
                Err(ManagedLifecycleError::UnsupportedEffect(_))
            ));
        }
    }

    #[test]
    fn proposed_backlight_cannot_enter_the_live_managed_effect_factory() {
        let mut request = request("systemd:unit:linura-managed-example.service", "active");
        request.provider = ProviderId::new(crate::backlight_contract::PROVIDER)
            .unwrap_or_else(|e| unreachable!("{e}"));
        request.observation_capability = CapabilityId::new(crate::backlight_contract::OBSERVATION)
            .unwrap_or_else(|e| unreachable!("{e}"));
        request.resource = ResourceId::new(
            "backlight:physical:abcd1234-1234-4567-89ab-0123456789ab:1000:c2:42:98765432-1234-4567-89ab-0123456789ab"
        ).unwrap_or_else(|e| unreachable!("{e}"));
        request.desired_state = BTreeMap::from([("native_value".into(), "50".into())]);
        assert!(matches!(
            effect_from_request(&request),
            Err(ManagedLifecycleError::UnsupportedEffect(_))
        ));
        assert!(matches!(
            effect_from_parts(
                request.provider,
                request.observation_capability.as_str(),
                request.resource,
                &request.desired_state
            ),
            Err(ManagedLifecycleError::UnsupportedEffect(_))
        ));
    }

    #[test]
    fn reserved_network_provider_cannot_inherit_systemd_retry_authority() {
        let mut request = request("systemd:unit:linura-managed-a.service", "active");
        assert!(!requires_native_observe_only_recovery(&request));
        assert!(!is_reserved_network_request(&request));
        request.provider =
            ProviderId::new("networkmanager").unwrap_or_else(|e| unreachable!("{e}"));
        for operation in crate::network_authority::NetworkOperation::ALL {
            assert!(requires_native_observe_only_recovery(&request));
            assert!(is_reserved_network_request(&request));
            assert!(
                crate::network_authority::require_network_effect_inactive(
                    request.provider.as_str()
                )
                .is_err()
            );
            assert_eq!(
                crate::network_authority::NetworkOperation::from_id(operation.operation_id()),
                Some(operation),
            );
        }
        // Only exact provider classification receives the no-replay network
        // rule; a forged near-match cannot become a registered effect route.
        request.provider =
            ProviderId::new("networkmanager-alias").unwrap_or_else(|e| unreachable!("{e}"));
        assert!(!is_reserved_network_request(&request));
        assert!(!requires_native_observe_only_recovery(&request));
    }

    #[test]
    fn radio_historical_request_never_inherits_replay_or_implicit_authority() {
        let principal = PrincipalId::new("unix:uid:1000").unwrap_or_else(|e| unreachable!("{e}"));
        let other = PrincipalId::new("unix:uid:1001").unwrap_or_else(|e| unreachable!("{e}"));
        let mut radio = request("networkmanager:manager", "false");
        radio.provider = ProviderId::new("networkmanager").unwrap_or_else(|e| unreachable!("{e}"));
        radio.observation_capability = CapabilityId::new("networkmanager.manager.observe")
            .unwrap_or_else(|e| unreachable!("{e}"));
        radio.desired_state = BTreeMap::from([("wireless_enabled".into(), "false".into())]);
        // Retained canonical requests require a concrete semantic provenance.
        radio.reason.capability_ids = vec![
            CapabilityId::new("networkmanager.manager.observe")
                .unwrap_or_else(|e| unreachable!("{e}")),
        ];
        radio.request_id =
            managed_request_id("historical-radio", &radio).unwrap_or_else(|e| unreachable!("{e}"));
        let original = crate::retained_request::encode(principal.clone(), &radio)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            validate_retained_radio_record(&principal, &radio.request_id, &original)
                .unwrap_or_else(|e| unreachable!("{e:?}")),
            radio
        );
        assert!(validate_retained_radio_record(&other, &radio.request_id, &original).is_err());
        let foreign_request = RequestId::new("request:v010:network-radio:wifi-disable-other")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(validate_retained_radio_record(&principal, &foreign_request, &original).is_err());
        let mut changed = radio.clone();
        changed.desired_state = BTreeMap::from([("networking_enabled".into(), "false".into())]);
        let substituted = crate::retained_request::encode(principal.clone(), &changed)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            validate_retained_radio_record(&principal, &radio.request_id, &substituted).is_err()
        );
        changed = radio.clone();
        changed.observation_capability = CapabilityId::new("networkmanager.wifi.observe")
            .unwrap_or_else(|e| unreachable!("{e}"));
        let substituted = crate::retained_request::encode(principal.clone(), &changed)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            validate_retained_radio_record(&principal, &radio.request_id, &substituted).is_err()
        );
        changed = radio;
        changed.provider = ProviderId::new("systemd").unwrap_or_else(|e| unreachable!("{e}"));
        let substituted = crate::retained_request::encode(principal.clone(), &changed)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            validate_retained_radio_record(&principal, &changed.request_id, &substituted).is_err()
        );
        assert!(
            crate::network_authority::require_network_effect_inactive("networkmanager").is_err()
        );
    }

    #[test]
    fn public_effect_is_exactly_one_reserved_systemd_active_state() {
        let effect = effect_from_request(&request(
            "systemd:unit:linura-managed-example.service",
            "active",
        ))
        .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(effect.operation, MANAGED_SYSTEMD_OPERATION);
        assert_eq!(
            effect.canonical_payload,
            b"unit=linura-managed-example.service\nactive_state=active\n"
        );
        assert!(effect_from_request(&request("systemd:unit:sshd.service", "active")).is_err());
        assert!(
            effect_from_request(&request(
                "systemd:unit:linura-managed-example.service",
                "failed",
            ))
            .is_err()
        );
    }

    #[test]
    fn request_id_is_stable_operation_namespace_and_plan_identity() {
        let request = request("systemd:unit:linura-managed-example.service", "active");
        assert!(validate_request_identity(&request).is_ok());
        assert!(PlanId::new(request.request_id.as_str().to_owned()).is_ok());

        let mut substituted = request.clone();
        substituted
            .desired_state
            .insert("active_state".into(), "inactive".into());
        assert_eq!(
            request.request_id,
            managed_request_id("test-operation", &substituted)
                .unwrap_or_else(|error| unreachable!("{error}"))
        );

        let mut other_operation = request.clone();
        other_operation.request_id = managed_request_id("other-operation", &other_operation)
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_ne!(request.request_id, other_operation.request_id);
        assert_ne!(
            digest_managed_request(&request).unwrap_or_default(),
            digest_managed_request(&substituted).unwrap_or_default()
        );
    }

    #[test]
    fn radio_request_identity_is_scoped_to_exact_action_and_postcondition() {
        let mut request = request("systemd:unit:linura-managed-example.service", "active");
        request.provider =
            ProviderId::new("networkmanager").unwrap_or_else(|e| unreachable!("{e}"));
        request.resource =
            ResourceId::new("networkmanager:manager").unwrap_or_else(|e| unreachable!("{e}"));
        request.observation_capability = CapabilityId::new("networkmanager.manager.observe")
            .unwrap_or_else(|e| unreachable!("{e}"));
        for (key, value, expected) in [
            ("networking_enabled", "true", "networking-enable-"),
            ("networking_enabled", "false", "networking-disable-"),
            ("wireless_enabled", "true", "wifi-enable-"),
            ("wireless_enabled", "false", "wifi-disable-"),
        ] {
            request.desired_state = BTreeMap::from([(key.into(), value.into())]);
            request.request_id = managed_request_id("radio-test", &request)
                .unwrap_or_else(|error| unreachable!("{error}"));
            assert_eq!(
                request.request_id.as_str(),
                format!("{RADIO_REQUEST_PREFIX}{expected}radio-test")
            );
            assert!(validate_request_identity(&request).is_ok());
            let mut substituted = request.clone();
            let opposite = if value == "true" { "false" } else { "true" };
            substituted.desired_state = BTreeMap::from([(key.into(), opposite.into())]);
            assert!(validate_request_identity(&substituted).is_err());
            substituted = request.clone();
            substituted.request_id = RequestId::new("request:v06:radio-test")
                .unwrap_or_else(|error| unreachable!("{error}"));
            assert!(validate_request_identity(&substituted).is_err());
            substituted = request.clone();
            substituted.observation_capability = CapabilityId::new("networkmanager.wifi.observe")
                .unwrap_or_else(|error| unreachable!("{error}"));
            assert!(validate_request_identity(&substituted).is_err());
        }
        request.desired_state = BTreeMap::from([("wireless_enabled".into(), "unknown".into())]);
        assert!(managed_request_id("radio-test", &request).is_err());
    }

    #[test]
    fn lifecycle_progress_helper_never_skips_canonical_order() {
        let progress = progress_through(MutationStage::Reconcile)
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert!(progress.is_complete());
        assert_eq!(
            progress.completed(),
            linura_lifecycle::MUTATION_STAGES.as_slice()
        );
    }
}
