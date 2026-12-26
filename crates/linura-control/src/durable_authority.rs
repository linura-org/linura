mod storage_mount;
use std::fmt::{Display, Formatter};
use std::time::{SystemTime, UNIX_EPOCH};

use linura_core::{
    Actor, ActorKind, ApprovalEvidenceId, ApprovalRequestId, PrincipalId, RiskClass,
};
use linura_observation::{ObservationEnvelope, ObservedValue};
use linura_policy::{ApprovalClass, PolicyDecision, ReviewFindingLevel, ReviewPlanStatus};
use linura_protocol::PlanDesiredStateRequest;
use linura_transaction::{
    AbortRequest, ApprovalAuthority, AuthorityBinding, AuthorizationBasis, CommitRequest,
    ContentDigest, HandoffCommit, PrepareOutcome, RecoveryOutcome, RecoveryResolution,
    TransactionAuthoritySigner, TransactionId, TransactionSnapshot, TransactionState,
    TransactionStore, TransactionStoreError, TransactionValidationError, digest_parts,
};
use sha2::{Digest, Sha256};

use crate::approval::ApprovalValidation;
use crate::approval_review::{ApprovalControlError, PolicyAuthenticatedApprover};
use crate::policy_review::{TrustedPolicyReview, review_plan_with_classification};
use crate::risk_classification::{
    RiskClassification, classify_plan_risk, classify_plan_risk_with_floor,
};
use crate::{AuthenticatedPrincipal, PlanPreviewControl, PlanPreviewControlError};

const MAX_CANONICAL_DIGEST_FIELD_BYTES: usize = 256 * 1024;

/// Process-local capability minted only by `DurableAuthorityControl` after its
/// fresh authority-use critical section wins the durable CAS. Persistence stores
/// no reconstructible credential. This type intentionally is not `Clone`.
///
/// ```compile_fail
/// use linura_control::DispatchPermit;
///
/// fn duplicate(permit: DispatchPermit) {
///     let _copy = permit.clone();
/// }
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct DispatchPermit {
    transaction_id: TransactionId,
    generation: u64,
    state_version: u64,
    binding_digest: ContentDigest,
    authority_use_digest: ContentDigest,
    backlight: Option<Box<crate::backlight_contract::BacklightReservation>>,
    storage: Option<Box<crate::storage_contract::StorageReservation>>,
}

impl DispatchPermit {
    fn from_commit(
        commit: HandoffCommit,
        backlight: Option<Box<crate::backlight_contract::BacklightReservation>>,
        storage: Option<Box<crate::storage_contract::StorageReservation>>,
    ) -> Self {
        Self {
            transaction_id: commit.transaction_id,
            generation: commit.generation,
            state_version: commit.state_version,
            binding_digest: commit.binding_digest,
            authority_use_digest: commit.authority_use_digest,
            backlight,
            storage,
        }
    }

    pub(crate) fn storage(&self) -> Option<&crate::storage_contract::StorageReservation> {
        self.storage.as_deref()
    }

    pub(crate) fn backlight(&self) -> Option<&crate::backlight_contract::BacklightReservation> {
        self.backlight.as_deref()
    }

    #[must_use]
    pub fn transaction_id(&self) -> &TransactionId {
        &self.transaction_id
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn state_version(&self) -> u64 {
        self.state_version
    }

    #[must_use]
    pub fn binding_digest(&self) -> &ContentDigest {
        &self.binding_digest
    }

    #[must_use]
    pub fn authority_use_digest(&self) -> &ContentDigest {
        &self.authority_use_digest
    }
}

#[derive(Debug)]
pub struct VerifiedDurableAuthority {
    snapshot: TransactionSnapshot,
    principal: PrincipalId,
    desired_state_digest: ContentDigest,
    graph_digest: ContentDigest,
    provenance_digest: ContentDigest,
}

impl VerifiedDurableAuthority {
    #[must_use]
    pub fn snapshot(&self) -> &TransactionSnapshot {
        &self.snapshot
    }
}

#[derive(Debug)]
pub enum DurableRecoveryOutcome {
    Verified(VerifiedDurableAuthority),
    Reprepared(Box<PreparedDurableAuthority>),
    Blocked(TransactionSnapshot),
    StillIndeterminate(TransactionSnapshot),
}

#[derive(Debug)]
pub struct FreshRecoveryApproval {
    request_id: ApprovalRequestId,
    approver: PolicyAuthenticatedApprover,
    expires_at_unix_seconds: u64,
}

impl FreshRecoveryApproval {
    #[must_use]
    pub fn new(
        request_id: ApprovalRequestId,
        approver: PolicyAuthenticatedApprover,
        expires_at_unix_seconds: u64,
    ) -> Self {
        Self {
            request_id,
            approver,
            expires_at_unix_seconds,
        }
    }
}

enum RecoveryApproval<'a> {
    Existing(Option<ApprovalEvidenceId>),
    OnDemand(FreshRecoveryApproval),
    ObserveOnly(Option<storage_mount::AcknowledgedMount<'a>>),
    InconclusiveDevice,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RiskProvenance {
    risk: RiskClass,
    revision: String,
    rule_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrustedRiskFloor {
    risk: RiskClass,
    rule_id: &'static str,
}

impl TrustedRiskFloor {
    #[must_use]
    pub(crate) const fn new(risk: RiskClass, rule_id: &'static str) -> Self {
        Self { risk, rule_id }
    }
}

#[derive(Debug)]
pub struct DurableAuthorityCandidate {
    principal: AuthenticatedPrincipal,
    plan: linura_planner::ReconciliationPlan,
    observation: ObservationEnvelope,
    review: TrustedPolicyReview,
    risk: RiskProvenance,
    risk_floor: Option<TrustedRiskFloor>,
    request_digest: ContentDigest,
    precondition_digest: ContentDigest,
    observation_digest: ContentDigest,
    review_digest: ContentDigest,
    protective: Option<crate::protective_lock_execution::ProtectiveLockContext>,
}

impl DurableAuthorityCandidate {
    pub(crate) fn refreshes_storage(&self, before: &Self) -> bool {
        self.observation.sequence > before.observation.sequence
            && self.observation.observed_at_unix_ms >= before.observation.observed_at_unix_ms
            && self.precondition_digest == before.precondition_digest
            && self.observation.attributes == before.observation.attributes
    }

    pub(crate) fn refreshes_backlight(&self, before: &Self) -> bool {
        self.observation.sequence > before.observation.sequence
            && self.observation.observed_at_unix_ms >= before.observation.observed_at_unix_ms
            && self
                .backlight_safety()
                .is_some_and(|safety| Some(safety) == before.backlight_safety())
    }

    pub(crate) fn backlight_baseline(
        &self,
        principal: PrincipalId,
    ) -> Result<linura_transaction::RetainedRequest, DurableAuthorityError> {
        let (facts, original) = backlight_precondition_material(&self.plan, &self.observation)?;
        let record = crate::retained_request::backlight_record(
            principal,
            &self.request_digest,
            &facts,
            original,
        )
        .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        if record.digest() != &self.precondition_digest {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(record)
    }

    pub(crate) fn backlight_safety(&self) -> Option<crate::backlight_contract::BacklightSafety> {
        crate::backlight_contract::BacklightSafety::read(&self.observation)
    }

    pub(crate) fn display_checkpoint_observation(&self) -> &ObservationEnvelope {
        &self.observation
    }
    pub(crate) fn is_protective(&self) -> bool {
        self.protective.is_some()
    }
    #[must_use]
    pub fn principal(&self) -> &AuthenticatedPrincipal {
        &self.principal
    }

    #[must_use]
    pub fn plan_id(&self) -> &linura_core::PlanId {
        &self.plan.id
    }

    #[must_use]
    pub(crate) fn plan(&self) -> &linura_planner::ReconciliationPlan {
        &self.plan
    }

    #[must_use]
    pub fn review(&self) -> &TrustedPolicyReview {
        &self.review
    }

    #[must_use]
    pub fn observation_digest(&self) -> &ContentDigest {
        &self.observation_digest
    }

    #[must_use]
    pub fn review_digest(&self) -> &ContentDigest {
        &self.review_digest
    }
}

#[derive(Debug)]
pub struct PreparedDurableAuthority {
    candidate: DurableAuthorityCandidate,
    binding: AuthorityBinding,
    snapshot: TransactionSnapshot,
    approval_evidence_id: Option<ApprovalEvidenceId>,
    handed_off: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DisplayReviewPurpose {
    Keep,
    OriginalFinalization,
    OrdinaryRelease,
}
impl DisplayReviewPurpose {
    fn matches(self, plan: &linura_planner::ReconciliationPlan) -> bool {
        let (provider, capability, key) = match self {
            Self::Keep => (
                linura_observation::DISPLAY_PROVIDER,
                linura_observation::DISPLAY_OUTPUTS_CAPABILITY,
                "layout",
            ),
            Self::OrdinaryRelease => (
                linura_observation::DISPLAY_RECOVERY_PROVIDER,
                linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY,
                "release_ordinary",
            ),
            Self::OriginalFinalization => (
                linura_observation::DISPLAY_RECOVERY_PROVIDER,
                linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY,
                "finalize_original",
            ),
        };
        plan.provider.as_str() == provider
            && plan.observation_capability.as_str() == capability
            && plan.status == linura_planner::PlanStatus::ChangeProposed
            && matches!(plan.changes.as_slice(), [change] if change.key == key)
    }
}

/// Historical canonical review material after its dispatch permit was spent.
/// This owns no observation envelope, permit, signer or effect handle. It can
/// only refuse a purpose-bound continuation when CURRENT policy/risk/approval
/// no longer matches the original canonical mutation. Losing it at restart cannot reconstruct review authority.
#[derive(Debug)]
pub(crate) struct DisplayRetainedReview {
    purpose: DisplayReviewPurpose,
    plan: linura_planner::ReconciliationPlan,
    binding: AuthorityBinding,
    risk_floor: TrustedRiskFloor,
    approval_evidence_id: ApprovalEvidenceId,
    transaction_id: TransactionId,
    generation: u64,
}
impl DisplayRetainedReview {
    fn revalidate(
        &self,
        principal: &AuthenticatedPrincipal,
        floor: TrustedRiskFloor,
        approvals: &crate::ApprovalReviewControl,
    ) -> Result<(), DurableAuthorityError> {
        if principal.as_str() != self.binding.principal().as_str()
            || self.risk_floor != floor
            || !self.purpose.matches(&self.plan)
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let classification = classify_plan_risk_with_floor(&self.plan, floor.risk, floor.rule_id);
        let risk = risk_provenance_for_plan(&self.plan, &classification)?;
        if risk.risk != self.binding.trusted_risk()
            || risk.revision != self.binding.risk_policy_revision()
            || risk.rule_ids != self.binding.risk_rule_ids()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let review = review_plan_with_classification(principal, &self.plan, classification)
            .map_err(|error| DurableAuthorityError::Preview(format!("{error:?}")))?;
        if digest_review(&review)? != *self.binding.review_digest()
            || review.binding().policy_id != *self.binding.policy_id()
            || review.binding().policy_revision_id != *self.binding.policy_revision_id()
            || !matches!(
                review.decision(),
                PolicyDecision::RequireApproval {
                    class: ApprovalClass::Administrator,
                    ..
                }
            )
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let validation = approvals
            .validate(&self.approval_evidence_id, &review)
            .map_err(map_approval_error)?;
        if validation != ApprovalValidation::Satisfied {
            return Err(DurableAuthorityError::ApprovalUnsatisfied(validation));
        }
        Ok(())
    }

    pub(crate) fn estimated_bytes(prepared: &PreparedDurableAuthority) -> usize {
        crate::plan_preview::estimate_plan_bytes(prepared.plan())
            .saturating_add(prepared.binding().canonical_bytes().len().saturating_mul(2))
            .saturating_add(1024)
    }

    pub(crate) fn from_spent(
        prepared: PreparedDurableAuthority,
        purpose: DisplayReviewPurpose,
    ) -> Result<Self, DurableAuthorityError> {
        if !prepared.handed_off
            || prepared.candidate.protective.is_some()
            || !purpose.matches(&prepared.candidate.plan)
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(Self {
            purpose,
            plan: prepared.candidate.plan,
            binding: prepared.binding,
            risk_floor: prepared
                .candidate
                .risk_floor
                .ok_or(DurableAuthorityError::AuthorityChanged)?,
            approval_evidence_id: prepared
                .approval_evidence_id
                .ok_or(DurableAuthorityError::MissingApproval)?,
            transaction_id: prepared.snapshot.transaction_id,
            generation: prepared.snapshot.current_generation,
        })
    }
    pub(crate) fn plan(&self) -> &linura_planner::ReconciliationPlan {
        &self.plan
    }
    pub(crate) fn risk(&self) -> RiskClass {
        self.binding.trusted_risk()
    }
    pub(crate) fn purpose(&self) -> DisplayReviewPurpose {
        self.purpose
    }
}

impl PreparedDurableAuthority {
    pub(crate) fn display_checkpoint_observation(&self) -> &ObservationEnvelope {
        &self.candidate.observation
    }
    #[must_use]
    pub fn snapshot(&self) -> &TransactionSnapshot {
        &self.snapshot
    }

    #[must_use]
    pub fn binding(&self) -> &AuthorityBinding {
        &self.binding
    }

    #[must_use]
    pub(crate) fn plan(&self) -> &linura_planner::ReconciliationPlan {
        &self.candidate.plan
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableAuthorityError {
    Preview(String),
    CandidateNotMutation,
    CandidateBlocked,
    RiskNotClassified,
    MissingApproval,
    UnexpectedApproval,
    Approval(String),
    ApprovalUnsatisfied(ApprovalValidation),
    AuthorityChanged,
    ClockUnavailable,
    ClockRollback,
    DigestFieldTooLarge,
    Transaction(String),
    AlreadyHandedOff,
    RecoveryRequestMismatch,
    RecoveryNotIndeterminate,
}

impl Display for DurableAuthorityError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Preview(reason) => write!(formatter, "durable authority planning failed: {reason}"),
            Self::CandidateNotMutation => {
                formatter.write_str("durable authority requires a change-proposed mutation plan")
            }
            Self::CandidateBlocked => {
                formatter.write_str("deny/blocked review cannot become durable authority")
            }
            Self::RiskNotClassified => formatter.write_str(
                "mutation plan does not have complete trusted risk-policy provenance",
            ),
            Self::MissingApproval => {
                formatter.write_str("current exact-bound approval evidence is required")
            }
            Self::UnexpectedApproval => formatter.write_str(
                "approval evidence was supplied for a policy-allow authority subject",
            ),
            Self::Approval(reason) => write!(formatter, "approval authority failed: {reason}"),
            Self::ApprovalUnsatisfied(validation) => write!(
                formatter,
                "approval authority is not currently satisfied: {validation:?}"
            ),
            Self::AuthorityChanged => formatter.write_str(
                "current observation/review/policy/risk/approval no longer matches prepared authority",
            ),
            Self::ClockUnavailable => formatter.write_str("authority clock is unavailable"),
            Self::ClockRollback => formatter.write_str("authority clock moved backwards"),
            Self::DigestFieldTooLarge => formatter.write_str(
                "canonical authority digest input exceeds the per-field bound",
            ),
            Self::Transaction(reason) => {
                write!(formatter, "durable transaction operation failed: {reason}")
            }
            Self::AlreadyHandedOff => formatter.write_str(
                "this process-local prepared authority has already crossed the handoff boundary",
            ),
            Self::RecoveryRequestMismatch => formatter.write_str(
                "recovery request does not match the durable original request namespace/material",
            ),
            Self::RecoveryNotIndeterminate => formatter.write_str(
                "recovery requires the exact current indeterminate generation",
            ),
        }
    }
}

impl std::error::Error for DurableAuthorityError {}

impl From<PlanPreviewControlError> for DurableAuthorityError {
    fn from(error: PlanPreviewControlError) -> Self {
        Self::Preview(error.to_string())
    }
}

impl From<TransactionStoreError> for DurableAuthorityError {
    fn from(error: TransactionStoreError) -> Self {
        Self::Transaction(error.to_string())
    }
}

impl From<TransactionValidationError> for DurableAuthorityError {
    fn from(error: TransactionValidationError) -> Self {
        Self::Transaction(error.to_string())
    }
}

/// Control-owned durable authority orchestrator.
///
/// This type deliberately owns both mutable approval state and the durable
/// transaction coordinator. Every approval issue/revocation and every prepare /
/// handoff authority use therefore serializes through one `&mut self` boundary.
/// Persistence receives only Control-derived canonical bindings; callers never
/// supply policy decisions, risk classifications or transaction permits.
#[derive(Debug)]
pub struct DurableAuthorityControl<S>
where
    S: TransactionStore,
{
    approvals: crate::ApprovalReviewControl,
    transactions: S,
    authority_signer: TransactionAuthoritySigner,
    last_authority_unix_ms: u64,
    backlight_trust: crate::backlight_contract::BacklightTrust,
}

impl<S> DurableAuthorityControl<S>
where
    S: TransactionStore,
{
    /// Re-review ONLY the original canonical mutation. Its historical evidence
    /// is not marked current, re-observed, re-prepared or converted into a new
    /// permit. The display controller separately requires newer native attempt,
    /// layout/coverage and protected-decision facts before any continuation.
    pub(crate) fn revalidate_display_review(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
        original: &DisplayRetainedReview,
        floor: TrustedRiskFloor,
        expected: &TransactionSnapshot,
    ) -> Result<(), DurableAuthorityError> {
        let _now = self.authority_now_unix_ms()?;
        let current = self.transactions.snapshot(&original.transaction_id)?;
        if current != *expected
            || current.state != TransactionState::Indeterminate
            || current.current_generation != original.generation
            || current.binding_digest != *original.binding.digest()
            || principal.as_str() != original.binding.principal().as_str()
            || current.principal != *original.binding.principal()
            || current.request_id != request.request_id
            || digest_request(request)? != *original.binding.request_digest()
            || original.risk_floor != floor
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        original.revalidate(principal, floor, &self.approvals)
    }

    /// The original process-local finalization review may continue only after
    /// the same signed transaction advanced exactly twice to Committed. The
    /// caller must independently validate the retained completion record; this
    /// method never accepts a reconstructed review or manufactures an approval.
    pub(crate) fn revalidate_committed_display_review(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
        original: &DisplayRetainedReview,
        floor: TrustedRiskFloor,
        committed: &TransactionSnapshot,
        before: &TransactionSnapshot,
    ) -> Result<(), DurableAuthorityError> {
        let _now = self.authority_now_unix_ms()?;
        let current = self.transactions.snapshot(&original.transaction_id)?;
        if current != *committed
            || current.state != TransactionState::Committed
            || before.state != TransactionState::Indeterminate
            || current.transaction_id != before.transaction_id
            || before.state_version.checked_add(2) != Some(current.state_version)
            || current.current_generation != before.current_generation
            || current.binding_digest != before.binding_digest
            || current.current_generation != original.generation
            || current.binding_digest != *original.binding.digest()
            || principal.as_str() != original.binding.principal().as_str()
            || current.principal != *original.binding.principal()
            || current.request_id != request.request_id
            || digest_request(request)? != *original.binding.request_digest()
            || original.risk_floor != floor
            || original.purpose != DisplayReviewPurpose::OriginalFinalization
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        original.revalidate(principal, floor, &self.approvals)
    }

    pub(crate) fn revalidate_committed_ordinary_display_review(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
        original: &DisplayRetainedReview,
        floor: TrustedRiskFloor,
        committed: &TransactionSnapshot,
        before: &TransactionSnapshot,
    ) -> Result<(), DurableAuthorityError> {
        let _now = self.authority_now_unix_ms()?;
        let current = self.transactions.snapshot(&original.transaction_id)?;
        if current != *committed
            || current.state != TransactionState::Committed
            || before.state != TransactionState::Indeterminate
            || current.transaction_id != before.transaction_id
            || before.state_version.checked_add(2) != Some(current.state_version)
            || current.current_generation != before.current_generation
            || current.binding_digest != before.binding_digest
            || current.current_generation != original.generation
            || current.binding_digest != *original.binding.digest()
            || principal.as_str() != original.binding.principal().as_str()
            || current.principal != *original.binding.principal()
            || current.request_id != request.request_id
            || digest_request(request)? != *original.binding.request_digest()
            || original.risk_floor != floor
            || original.purpose != DisplayReviewPurpose::OrdinaryRelease
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        original.revalidate(principal, floor, &self.approvals)
    }

    pub fn new(
        store: S,
        authority_signer: TransactionAuthoritySigner,
    ) -> Result<Self, DurableAuthorityError> {
        let mut control = Self {
            approvals: crate::ApprovalReviewControl::default(),
            transactions: store,
            authority_signer,
            last_authority_unix_ms: 0,
            backlight_trust: Default::default(),
        };
        control.abort_prepared_after_restart()?;
        Ok(control)
    }

    /// Build fresh trusted authority material entirely inside Control.
    ///
    /// The desired-state request is public input, but the authoritative
    /// observation, canonical plan, trusted risk classification and policy review
    /// are all derived internally before the candidate is returned.
    pub fn candidate(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        // Storage can enter only through the dedicated managed operation registry.
        if crate::operation_registry::storage_provider(request.provider.as_str()) {
            return Err(DurableAuthorityError::CandidateBlocked);
        }
        self.candidate_inner(previews, principal, actor, request, None, None)
    }

    pub(crate) fn candidate_with_risk_floor(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        self.candidate_inner(previews, principal, actor, request, Some(risk_floor), None)
    }

    pub(crate) fn protective_candidate(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        context: crate::protective_lock_execution::ProtectiveLockContext,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        let request = context.request().map_err(DurableAuthorityError::Preview)?;
        self.candidate_inner(
            previews,
            principal,
            actor,
            request,
            Some(risk_floor),
            Some(context),
        )
    }

    // A cached envelope can still be within its general freshness window
    // after approval or dispatch. Require a sample from this read as well.
    pub(crate) fn current_candidate(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<(linura_planner::ReconciliationPlan, ObservationEnvelope), DurableAuthorityError>
    {
        if request.provider.as_str() != crate::backlight_contract::PROVIDER
            && !crate::operation_registry::storage_provider(request.provider.as_str())
        {
            return Ok(previews.authority_candidate(principal, actor, request)?);
        }
        let started = self.authority_now_unix_ms()?;
        let (plan, observation) =
            previews.authority_candidate(principal.clone(), actor, request)?;
        if crate::operation_registry::storage_provider(plan.provider.as_str()) {
            let scope = crate::storage_contract::StorageScope::read(&plan, &observation)
                .ok_or(DurableAuthorityError::AuthorityChanged)?;
            if principal.as_str() != format!("unix:uid:{}", scope.epoch.uid())
                || self.authority_now_unix_ms()? > observation_expires_at_unix_ms(&observation)?
            {
                return Err(DurableAuthorityError::AuthorityChanged);
            }
        }
        if observation.observed_at_unix_ms < started {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        observation
            .require_current(self.authority_now_unix_ms()?)
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        Ok((plan, observation))
    }

    #[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
    pub(crate) fn install_backlight_fixture_trust(&mut self) {
        self.backlight_trust = crate::backlight_contract::BacklightTrust::fixture();
    }

    // Policy and an observer cannot enroll hardware. Resolve the generation
    // and independently re-probe recovery before each durable transition.
    fn require_backlight_enrollment(
        &mut self,
        observation: &ObservationEnvelope,
    ) -> Result<(), DurableAuthorityError> {
        if observation.provider.as_str() != crate::backlight_contract::PROVIDER {
            return Ok(());
        }
        let now = self.authority_now_unix_ms()?;
        if !self.backlight_trust.check(observation, now)
            || self.authority_now_unix_ms()? > observation_expires_at_unix_ms(observation)?
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(())
    }

    fn candidate_inner(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        risk_floor: Option<TrustedRiskFloor>,
        protective: Option<crate::protective_lock_execution::ProtectiveLockContext>,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        if request.provider.as_str() == crate::backlight_contract::PROVIDER
            && !crate::backlight_contract::original_subject_matches(&principal, &request.resource)
        {
            return Err(DurableAuthorityError::CandidateBlocked);
        }
        let request_digest = digest_request(&request)?;
        let (plan, observation) = if let Some(context) = &protective {
            previews.protective_authority_candidate(principal.clone(), actor, request, context)?
        } else {
            self.current_candidate(previews, principal.clone(), actor, request)?
        };
        self.require_backlight_enrollment(&observation)?;
        Self::review_candidate(
            principal,
            request_digest,
            plan,
            observation,
            risk_floor,
            protective,
        )
    }

    pub(crate) fn review_kept_predecessor_retirement(
        input: crate::managed_lifecycle::CheckedKeptPredecessorPlan,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        let (principal, request, plan, observation) = input.into_parts();
        Self::review_candidate(
            principal,
            digest_request(&request)?,
            plan,
            observation,
            Some(risk_floor),
            None,
        )
    }

    fn review_candidate(
        principal: AuthenticatedPrincipal,
        request_digest: ContentDigest,
        plan: linura_planner::ReconciliationPlan,
        observation: ObservationEnvelope,
        risk_floor: Option<TrustedRiskFloor>,
        protective: Option<crate::protective_lock_execution::ProtectiveLockContext>,
    ) -> Result<DurableAuthorityCandidate, DurableAuthorityError> {
        if plan.status != linura_planner::PlanStatus::ChangeProposed
            || plan.changes.is_empty()
            || plan.execution_authorized()
        {
            return Err(DurableAuthorityError::CandidateNotMutation);
        }

        let classification = classify_candidate_risk(&plan, risk_floor);
        let risk = risk_provenance_for_plan(&plan, &classification)?;
        let review = if let Some(context) = &protective {
            crate::policy_review::review_protective_plan(&principal, &plan, classification, context)
        } else {
            review_plan_with_classification(&principal, &plan, classification)
        }
        .map_err(|error| DurableAuthorityError::Preview(format!("{error:?}")))?;
        if review.subject().prospective_risk() != risk.risk {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        if matches!(
            review.decision(),
            PolicyDecision::Deny { .. } | PolicyDecision::Blocked { .. }
        ) || review.subject().status() != ReviewPlanStatus::ChangeProposed
            || review.subject().has_blockers()
        {
            return Err(DurableAuthorityError::CandidateBlocked);
        }
        let precondition_digest = digest_plan_precondition(&plan, &observation)?;
        if plan.provider.as_str() == crate::backlight_contract::PROVIDER {
            crate::backlight_contract::BacklightSafety::read(&observation)
                .and_then(|safety| safety.change(&plan))
                .ok_or(DurableAuthorityError::AuthorityChanged)?;
        }
        let observation_digest = digest_observation(&observation)?;
        let review_digest = digest_review(&review)?;

        Ok(DurableAuthorityCandidate {
            principal,
            plan,
            observation,
            review,
            risk,
            risk_floor,
            request_digest,
            precondition_digest,
            observation_digest,
            review_digest,
            protective,
        })
    }

    pub fn issue_approval(
        &mut self,
        request_id: ApprovalRequestId,
        candidate: &DurableAuthorityCandidate,
        approver: &PolicyAuthenticatedApprover,
        expires_at_unix_seconds: u64,
    ) -> Result<crate::PolicyApprovalEvidence, DurableAuthorityError> {
        self.require_backlight_enrollment(&candidate.observation)?;
        self.approvals
            .issue(
                request_id,
                &candidate.review,
                approver,
                expires_at_unix_seconds,
            )
            .map_err(map_approval_error)
    }

    pub fn revoke_approval(
        &mut self,
        evidence_id: &ApprovalEvidenceId,
        revoker: &PolicyAuthenticatedApprover,
    ) -> Result<(), DurableAuthorityError> {
        self.approvals
            .revoke(evidence_id, revoker)
            .map_err(map_approval_error)
    }

    pub fn prepare(
        &mut self,
        candidate: DurableAuthorityCandidate,
        approval_evidence_id: Option<ApprovalEvidenceId>,
    ) -> Result<PreparedDurableAuthority, DurableAuthorityError> {
        self.prepare_inner(candidate, approval_evidence_id, None)
    }

    pub(crate) fn prepare_protective(
        &mut self,
        candidate: DurableAuthorityCandidate,
        previews: &mut PlanPreviewControl,
        settings: &crate::ProtectiveLockSettingsControl,
    ) -> Result<PreparedDurableAuthority, DurableAuthorityError> {
        self.validate_protective_now(&candidate, previews, settings)?;
        self.prepare_inner(candidate, None, Some(settings))
    }

    fn prepare_inner(
        &mut self,
        candidate: DurableAuthorityCandidate,
        approval_evidence_id: Option<ApprovalEvidenceId>,
        settings: Option<&crate::ProtectiveLockSettingsControl>,
    ) -> Result<PreparedDurableAuthority, DurableAuthorityError> {
        self.require_backlight_enrollment(&candidate.observation)?;
        let now_unix_ms = self.authority_now_unix_ms()?;
        let binding = self.revalidate_and_bind(
            &candidate,
            approval_evidence_id.as_ref(),
            now_unix_ms,
            settings,
        )?;
        let snapshot = match self.transactions.prepare(&binding)? {
            PrepareOutcome::Created(snapshot) | PrepareOutcome::Existing(snapshot) => snapshot,
        };
        if snapshot.binding_digest != *binding.digest()
            || snapshot.principal != *binding.principal()
            || snapshot.request_id != *binding.request_id()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(PreparedDurableAuthority {
            candidate,
            binding,
            snapshot,
            approval_evidence_id,
            handed_off: false,
        })
    }

    /// Revalidate all mutable authority immediately before the durable
    /// `Prepared -> Indeterminate` CAS. Only a successful CAS returns a permit.
    pub(crate) fn handoff(
        &mut self,
        principal: &AuthenticatedPrincipal,
        prepared: &mut PreparedDurableAuthority,
    ) -> Result<DispatchPermit, DurableAuthorityError> {
        self.handoff_inner(principal, prepared, None)
    }

    pub(crate) fn handoff_protective(
        &mut self,
        principal: &AuthenticatedPrincipal,
        prepared: &mut PreparedDurableAuthority,
        previews: &mut PlanPreviewControl,
        settings: &crate::ProtectiveLockSettingsControl,
    ) -> Result<DispatchPermit, DurableAuthorityError> {
        self.validate_protective_now(&prepared.candidate, previews, settings)?;
        self.handoff_inner(principal, prepared, Some(settings))
    }

    fn validate_protective_now(
        &mut self,
        candidate: &DurableAuthorityCandidate,
        previews: &mut PlanPreviewControl,
        settings: &crate::ProtectiveLockSettingsControl,
    ) -> Result<(), DurableAuthorityError> {
        let context = candidate
            .protective
            .as_ref()
            .ok_or(DurableAuthorityError::AuthorityChanged)?;
        context
            .require_current(settings)
            .map_err(DurableAuthorityError::Preview)?;
        let fresh = self.protective_candidate(
            previews,
            candidate.principal.clone(),
            candidate.plan.actor.clone(),
            context.clone(),
            candidate
                .risk_floor
                .ok_or(DurableAuthorityError::AuthorityChanged)?,
        )?;
        if !crate::managed_lifecycle::review_semantics_unchanged(&candidate.review, &fresh.review)
            || fresh.risk != candidate.risk
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(())
    }

    fn handoff_inner(
        &mut self,
        principal: &AuthenticatedPrincipal,
        prepared: &mut PreparedDurableAuthority,
        settings: Option<&crate::ProtectiveLockSettingsControl>,
    ) -> Result<DispatchPermit, DurableAuthorityError> {
        if prepared.handed_off {
            return Err(DurableAuthorityError::AlreadyHandedOff);
        }
        if principal.as_str() != prepared.candidate.principal.as_str()
            || principal.as_str() != prepared.binding.principal().as_str()
            || principal.as_str() != prepared.snapshot.principal.as_str()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        self.require_backlight_enrollment(&prepared.candidate.observation)?;
        let now_unix_ms = self.authority_now_unix_ms()?;
        let current = self.revalidate_and_bind(
            &prepared.candidate,
            prepared.approval_evidence_id.as_ref(),
            now_unix_ms,
            settings,
        )?;
        if current.digest() != prepared.binding.digest() {
            return Err(DurableAuthorityError::AuthorityChanged);
        }

        let durable = self
            .transactions
            .snapshot(&prepared.snapshot.transaction_id)?;
        if durable != prepared.snapshot {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let authority_use_digest = digest_authority_use(&durable, now_unix_ms)?;
        let expires_at_unix_ms =
            authority_expires_at_unix_ms(&prepared.candidate.observation, &current)?;
        let handoff = self.authority_signer.authorize_handoff(
            &durable,
            authority_use_digest,
            now_unix_ms,
            expires_at_unix_ms,
        )?;
        let backlight =
            if prepared.candidate.plan.provider.as_str() == crate::backlight_contract::PROVIDER {
                Some(Box::new(
                    crate::backlight_contract::BacklightReservation::review(
                        &prepared.candidate.plan,
                        &prepared.candidate.observation,
                        current.trusted_risk(),
                        now_unix_ms,
                        expires_at_unix_ms,
                    )
                    .ok_or(DurableAuthorityError::AuthorityChanged)?,
                ))
            } else {
                None
            };
        let storage = if crate::operation_registry::storage_provider(
            prepared.candidate.plan.provider.as_str(),
        ) {
            let proposal = crate::storage_contract::review_plan(&prepared.candidate.plan)
                .ok_or(DurableAuthorityError::AuthorityChanged)?;
            let scope = crate::storage_contract::StorageScope::read(
                &prepared.candidate.plan,
                &prepared.candidate.observation,
            )
            .ok_or(DurableAuthorityError::AuthorityChanged)?;
            if proposal.operation().risk_floor() != current.trusted_risk()
                || principal.as_str() != format!("unix:uid:{}", scope.epoch.uid())
                || now_unix_ms >= expires_at_unix_ms
            {
                return Err(DurableAuthorityError::AuthorityChanged);
            }
            Some(Box::new(crate::storage_contract::StorageReservation {
                proposal,
                scope,
                issued: now_unix_ms,
                expires: expires_at_unix_ms,
            }))
        } else {
            None
        };
        // A store error can mean loss of the acknowledgement after durable
        // reservation. Burn this local attempt before crossing that boundary.
        if backlight.is_some() || storage.is_some() {
            prepared.handed_off = true;
        }
        let commit = self.transactions.handoff(&handoff)?;
        prepared.handed_off = true;
        if backlight.is_some() || storage.is_some() {
            let spent = TransactionSnapshot {
                state: TransactionState::Indeterminate,
                state_version: durable
                    .state_version
                    .checked_add(1)
                    .ok_or(DurableAuthorityError::AuthorityChanged)?,
                ..durable
            };
            if commit.transaction_id != spent.transaction_id
                || commit.state_version != spent.state_version
                || commit.generation != spent.current_generation
                || commit.binding_digest != spent.binding_digest
                || &commit.authority_use_digest != handoff.authority_use_digest()
                || self.transactions.indeterminate_handoff_digest(&spent)?
                    != commit.authority_use_digest
                || !(now_unix_ms..expires_at_unix_ms).contains(&self.authority_now_unix_ms()?)
            {
                return Err(DurableAuthorityError::AuthorityChanged);
            }
        }
        Ok(DispatchPermit::from_commit(commit, backlight, storage))
    }

    /// Fail closed across a process restart before the ambiguity boundary.
    ///
    /// v0.4 approval/revocation state is process-local, so a fresh Control
    /// instance cannot safely resume a prior `Prepared` authority-use section.
    /// The durable exact binding remains auditable, but every prepared generation
    /// is deterministically retired before the new process accepts handoff work.
    pub fn abort_prepared_after_restart(
        &mut self,
    ) -> Result<Vec<TransactionSnapshot>, DurableAuthorityError> {
        let prepared = self.transactions.list_state(TransactionState::Prepared)?;
        let reason = digest_parts(
            "linura.control.restart-prepared-abort.v1",
            [b"process-local mutable authority state was lost at restart".as_slice()],
        );
        let mut retired = Vec::with_capacity(prepared.len());
        for snapshot in prepared {
            retired.push(self.transactions.abort_prepared(&AbortRequest {
                transaction_id: snapshot.transaction_id.clone(),
                expected_generation: snapshot.current_generation,
                expected_state_version: snapshot.state_version,
                reason_digest: reason.clone(),
            })?);
        }
        Ok(retired)
    }

    /// Classify and serialize recovery from the exact current indeterminate
    /// generation using fresh authoritative observation inside Control. Public
    /// callers may resupply desired-state request bytes, but a durable request
    /// digest prevents request substitution. Recovery resolutions themselves are
    /// never accepted from callers.
    pub fn recover_indeterminate(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_evidence_id: Option<ApprovalEvidenceId>,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::Existing(approval_evidence_id),
            None,
        )
    }

    pub(crate) fn recover_indeterminate_with_risk_floor(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval_evidence_id: Option<ApprovalEvidenceId>,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::Existing(approval_evidence_id),
            Some(risk_floor),
        )
    }

    /// Recovery observation is structurally unable to reconstruct dispatch:
    /// even a policy-allow candidate cannot enter IntendedEffectAbsent/reprepare.
    pub(crate) fn recover_indeterminate_without_replay(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::ObserveOnly(None),
            Some(risk_floor),
        )
    }

    /// Persist disagreement with independent readback even if the current
    /// control observation happens to match. Never upgrade it to verification.
    pub(crate) fn record_device_disagreement(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<(), DurableAuthorityError> {
        if request.provider.as_str() != crate::backlight_contract::PROVIDER
            && !crate::operation_registry::storage_provider(request.provider.as_str())
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        match self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::InconclusiveDevice,
            None,
        )? {
            DurableRecoveryOutcome::StillIndeterminate(_) => Ok(()),
            _ => Err(DurableAuthorityError::AuthorityChanged),
        }
    }

    fn retain_ambiguity(
        &mut self,
        snapshot: &TransactionSnapshot,
        observation: &ObservationEnvelope,
        observation_digest: ContentDigest,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        let authorized_at_unix_ms = self.authority_now_unix_ms()?;
        observation
            .require_current(authorized_at_unix_ms)
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        let recovery = self.authority_signer.authorize_recovery(
            snapshot,
            RecoveryResolution::Ambiguous { observation_digest },
            authorized_at_unix_ms,
            observation_expires_at_unix_ms(observation)?,
        )?;
        match self.transactions.recover(&recovery)? {
            RecoveryOutcome::StillIndeterminate(snapshot) => {
                Ok(DurableRecoveryOutcome::StillIndeterminate(snapshot))
            }
            _ => Err(DurableAuthorityError::AuthorityChanged),
        }
    }

    /// Recover using approval authority bound to the exact fresh recovery candidate.
    pub fn recover_indeterminate_with_approver(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval: FreshRecoveryApproval,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::OnDemand(approval),
            None,
        )
    }

    pub(crate) fn recover_indeterminate_with_approver_and_risk_floor(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval: FreshRecoveryApproval,
        risk_floor: TrustedRiskFloor,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::OnDemand(approval),
            Some(risk_floor),
        )
    }

    /// Close the original desired-state transaction after independently proven
    /// display compensation. The requested desired layout did not commit: its
    /// existing RecoveryBlocked state forbids reprepare/replay, while the
    /// separate immutable display journal records the verified restored baseline.
    /// This creates no permit and changes no released persistence format.
    pub(crate) fn retire_restored_display_without_replay(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: &PlanDesiredStateRequest,
        native_baseline_guard: &linura_provider_sdk::ComponentDigest,
    ) -> Result<TransactionSnapshot, DurableAuthorityError> {
        self.assert_request_matches(&principal, request)?;
        let principal_id = PrincipalId::new(principal.as_str())
            .map_err(|e| DurableAuthorityError::Preview(e.to_string()))?;
        let transaction = TransactionId::for_namespace(&principal_id, &request.request_id);
        let anchor = self.transactions.recovery_anchor(&transaction)?;
        if !matches!(
            anchor.snapshot.state,
            TransactionState::Indeterminate | TransactionState::RecoveryBlocked
        ) {
            return Err(DurableAuthorityError::RecoveryNotIndeterminate);
        }
        // Re-enter the same canonical display factory; a verifier result or a
        // native attempt flag alone cannot close durable authority history.
        let (plan, observation) = previews.build_fresh_display_plan(&principal, actor, request)?;
        if plan.status != linura_planner::PlanStatus::ChangeProposed || plan.execution_authorized()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let material = linura_core::DisplayLayoutMaterial::decode(
            request
                .desired_state
                .get("layout")
                .ok_or(DurableAuthorityError::AuthorityChanged)?,
        )
        .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        let mut native = observation.clone();
        native.attributes.remove("control.display_session_digest");
        native.attributes.remove("control.display_coverage_digest");
        let facts = linura_observation::DisplayObservationFacts::from_envelope(
            &native,
            material.topology(),
            self.authority_now_unix_ms()?,
        )
        .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        let intent = material
            .validate_native(facts.inventory(), facts.capabilities())
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        if facts.layout() != intent.baseline() || facts.layout() == intent.desired() {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        if linura_provider_sdk::display_baseline_guard(&facts)
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?
            != *native_baseline_guard
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let at = self.authority_now_unix_ms()?;
        observation
            .require_current(at)
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        if anchor.snapshot.state == TransactionState::RecoveryBlocked {
            return Ok(anchor.snapshot);
        }
        let recovery = self.authority_signer.authorize_recovery(
            &anchor.snapshot,
            RecoveryResolution::ConflictingState {
                observation_digest: digest_observation(&observation)?,
            },
            at,
            observation_expires_at_unix_ms(&observation)?,
        )?;
        match self.transactions.recover(&recovery)? {
            RecoveryOutcome::Blocked(snapshot) => Ok(snapshot),
            _ => Err(DurableAuthorityError::AuthorityChanged),
        }
    }

    /// Linked replacement compensation closes original authority, not its old
    /// desired state. The private authenticated planning context must still
    /// produce the exact fresh canonical restoration NoChange after the link
    /// was durably retained. This creates no effect or fence-release capability.
    pub(crate) fn retire_replaced_display_without_replay(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        original_request: &PlanDesiredStateRequest,
        restoration_request: &PlanDesiredStateRequest,
        link: &crate::display_restoration_link::RestorationLink,
    ) -> Result<TransactionSnapshot, DurableAuthorityError> {
        self.assert_request_matches(principal, original_request)?;
        self.assert_request_matches(principal, restoration_request)?;
        if link.original().principal.as_str() != principal.as_str()
            || link.original().request_id != original_request.request_id
            || link.restoration().request_id != restoration_request.request_id
            || self.snapshot(&link.restoration().transaction_id)? != *link.restoration()
            || link.restoration().state != TransactionState::Committed
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let original = self.snapshot(&link.original().transaction_id)?;
        let retired = link
            .retired_original()
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        if original != *link.original() && original != retired {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let (plan, observation) = previews.build_fresh_original_display_restoration_plan(
            principal,
            actor,
            restoration_request,
        )?;
        if plan.status != linura_planner::PlanStatus::NoChange
            || !plan.changes.is_empty()
            || plan.execution_authorized()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let at = self.authority_now_unix_ms()?;
        observation
            .require_current(at)
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        if original == retired {
            return Ok(original);
        }
        let observed = digest_observation(&observation)?;
        let expires = observation_expires_at_unix_ms(&observation)?;
        let recovery = match original.state {
            TransactionState::Indeterminate => self.authority_signer.authorize_recovery(
                &original,
                RecoveryResolution::ConflictingState {
                    observation_digest: digest_parts(
                        "linura.display.linked-original-compensation.v1",
                        [
                            observed.as_str().as_bytes(),
                            link.digest().as_str().as_bytes(),
                        ],
                    ),
                },
                at,
                expires,
            )?,
            TransactionState::Verified => self.authority_signer.authorize_verified_compensation(
                &original,
                observed,
                link.digest().clone(),
                at,
                expires,
            )?,
            _ => return Err(DurableAuthorityError::AuthorityChanged),
        };
        if !matches!(self.transactions.recover(&recovery)?, RecoveryOutcome::Blocked(ref result) if result == &retired)
            || self.snapshot(&retired.transaction_id)? != retired
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(retired)
    }

    fn recover_indeterminate_inner(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        mut approval: RecoveryApproval<'_>,
        risk_floor: Option<TrustedRiskFloor>,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, &request.request_id);
        let anchor = self.transactions.recovery_anchor(&transaction_id)?;
        if anchor.snapshot.state != TransactionState::Indeterminate {
            return Err(DurableAuthorityError::RecoveryNotIndeterminate);
        }
        if anchor.snapshot.principal != principal_id
            || anchor.snapshot.request_id != request.request_id
            || anchor.request_digest != digest_request(&request)?
        {
            return Err(DurableAuthorityError::RecoveryRequestMismatch);
        }

        let request_digest = anchor.request_digest.clone();
        let protective_recovery =
            crate::protective_lock_execution::retained_protective_request(&principal, &request);
        let backlight_recovery = request.provider.as_str() == crate::backlight_contract::PROVIDER;
        if backlight_recovery
            && !crate::backlight_contract::original_subject_matches(&principal, &request.resource)
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let device_recovery = backlight_recovery
            || crate::operation_registry::storage_provider(request.provider.as_str());
        if (protective_recovery || device_recovery)
            && !matches!(
                &approval,
                RecoveryApproval::ObserveOnly(_) | RecoveryApproval::InconclusiveDevice
            )
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let (plan, observation) = if protective_recovery {
            previews.protective_recovery_candidate(principal.clone(), actor, request)?
        } else {
            self.current_candidate(previews, principal.clone(), actor, request)?
        };
        observation
            .validate(&plan.provider, &plan.resource, &plan.observation_capability)
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        let observation_digest = digest_observation(&observation)?;

        if device_recovery {
            let mismatch = match self
                .require_backlight_enrollment(&observation)
                .and_then(|()| digest_plan_precondition(&plan, &observation))
            {
                Ok(digest) => {
                    plan.status == linura_planner::PlanStatus::NoChange
                        && digest != anchor.precondition_digest
                }
                Err(DurableAuthorityError::AuthorityChanged) => true,
                Err(error) => return Err(error),
            };
            if mismatch || matches!(approval, RecoveryApproval::InconclusiveDevice) {
                // A fresh but unsafe read consumes the direct handoff tail.
                // A subsequent matching value must not erase the disagreement.
                self.indeterminate_handoff_digest(&anchor.snapshot)?;
                return self.retain_ambiguity(&anchor.snapshot, &observation, observation_digest);
            }
        }
        match plan.status {
            linura_planner::PlanStatus::NoChange => {
                // A later matching value cannot erase an intervening
                // ambiguous observation. Only a direct, authenticated
                // handoff -> verification transition retains that lineage.
                let device_spend = if device_recovery {
                    let digest = self
                        .transactions
                        .indeterminate_handoff_digest(&anchor.snapshot)?;
                    if digest == ContentDigest::zero() {
                        return Err(DurableAuthorityError::AuthorityChanged);
                    }
                    Some((anchor.snapshot.state_version, digest))
                } else {
                    None
                };
                observation
                    .require_current(self.authority_now_unix_ms()?)
                    .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                let (desired_state_digest, graph_digest, mut provenance_digest) =
                    verified_commit_digests(&anchor, &plan, &observation_digest)?;
                if crate::operation_registry::storage_provider(plan.provider.as_str()) {
                    let scope = crate::storage_contract::StorageScope::read(&plan, &observation)
                        .ok_or(DurableAuthorityError::AuthorityChanged)?;
                    let RecoveryApproval::ObserveOnly(ref mut live) = approval else {
                        return Err(DurableAuthorityError::AuthorityChanged);
                    };
                    if let Some(sealed) = storage_mount::verify_and_index(
                        live.as_mut(),
                        &anchor,
                        &graph_digest,
                        device_spend.as_ref(),
                        &scope,
                    )? {
                        provenance_digest = sealed;
                    }
                }
                let authorized_at_unix_ms = self.authority_now_unix_ms()?;
                observation
                    .require_current(authorized_at_unix_ms)
                    .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                let recovery = self.authority_signer.authorize_recovery(
                    &anchor.snapshot,
                    RecoveryResolution::IntendedStateVerified {
                        observation_digest: observation_digest.clone(),
                        desired_state_digest: desired_state_digest.clone(),
                        graph_digest: graph_digest.clone(),
                        provenance_digest: provenance_digest.clone(),
                    },
                    authorized_at_unix_ms,
                    observation_expires_at_unix_ms(&observation)?,
                )?;
                let outcome = self.transactions.recover(&recovery)?;
                match outcome {
                    RecoveryOutcome::Verified(snapshot) => {
                        if let Some(spend) = device_spend {
                            let expected = TransactionSnapshot {
                                state: TransactionState::Verified,
                                state_version: spend
                                    .0
                                    .checked_add(1)
                                    .ok_or(DurableAuthorityError::AuthorityChanged)?,
                                ..anchor.snapshot.clone()
                            };
                            if snapshot != expected
                                || self.transactions.verified_handoff_digest(&snapshot)? != spend
                            {
                                return Err(DurableAuthorityError::AuthorityChanged);
                            }
                        }
                        let material = self
                            .transactions
                            .verified_commit_material(&snapshot.transaction_id)?;
                        if material.snapshot != snapshot
                            || material.desired_state_digest != desired_state_digest
                            || material.graph_digest != graph_digest
                            || material.provenance_digest != provenance_digest
                        {
                            return Err(DurableAuthorityError::AuthorityChanged);
                        }
                        Ok(DurableRecoveryOutcome::Verified(VerifiedDurableAuthority {
                            principal: material.snapshot.principal.clone(),
                            snapshot: material.snapshot,
                            desired_state_digest: material.desired_state_digest,
                            graph_digest: material.graph_digest,
                            provenance_digest: material.provenance_digest,
                        }))
                    }
                    _ => Err(DurableAuthorityError::AuthorityChanged),
                }
            }
            linura_planner::PlanStatus::ChangeProposed => {
                let precondition_digest = digest_plan_precondition(&plan, &observation)?;
                if precondition_digest != anchor.precondition_digest {
                    observation
                        .require_current(self.authority_now_unix_ms()?)
                        .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                    let authorized_at_unix_ms = self.authority_now_unix_ms()?;
                    observation
                        .require_current(authorized_at_unix_ms)
                        .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                    let recovery = self.authority_signer.authorize_recovery(
                        &anchor.snapshot,
                        RecoveryResolution::ConflictingState {
                            observation_digest: observation_digest.clone(),
                        },
                        authorized_at_unix_ms,
                        observation_expires_at_unix_ms(&observation)?,
                    )?;
                    let outcome = self.transactions.recover(&recovery)?;
                    return match outcome {
                        RecoveryOutcome::Blocked(snapshot) => {
                            Ok(DurableRecoveryOutcome::Blocked(snapshot))
                        }
                        _ => Err(DurableAuthorityError::AuthorityChanged),
                    };
                }

                if matches!(&approval, RecoveryApproval::ObserveOnly(_)) {
                    return self.retain_ambiguity(
                        &anchor.snapshot,
                        &observation,
                        observation_digest,
                    );
                }

                let classification = classify_candidate_risk(&plan, risk_floor);
                let risk = risk_provenance_for_plan(&plan, &classification)?;
                let review = review_plan_with_classification(&principal, &plan, classification)
                    .map_err(|error| DurableAuthorityError::Preview(format!("{error:?}")))?;
                if review.subject().prospective_risk() != risk.risk {
                    return Err(DurableAuthorityError::AuthorityChanged);
                }
                if matches!(
                    review.decision(),
                    PolicyDecision::Deny { .. } | PolicyDecision::Blocked { .. }
                ) || review.subject().status() != ReviewPlanStatus::ChangeProposed
                    || review.subject().has_blockers()
                {
                    let authorized_at_unix_ms = self.authority_now_unix_ms()?;
                    observation
                        .require_current(authorized_at_unix_ms)
                        .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                    let recovery = self.authority_signer.authorize_recovery(
                        &anchor.snapshot,
                        RecoveryResolution::Ambiguous {
                            observation_digest: observation_digest.clone(),
                        },
                        authorized_at_unix_ms,
                        observation_expires_at_unix_ms(&observation)?,
                    )?;
                    let outcome = self.transactions.recover(&recovery)?;
                    return match outcome {
                        RecoveryOutcome::StillIndeterminate(snapshot) => {
                            Ok(DurableRecoveryOutcome::StillIndeterminate(snapshot))
                        }
                        _ => Err(DurableAuthorityError::AuthorityChanged),
                    };
                }
                let review_digest = digest_review(&review)?;
                let candidate = DurableAuthorityCandidate {
                    principal,
                    plan,
                    observation,
                    review,
                    risk,
                    risk_floor,
                    request_digest,
                    precondition_digest,
                    observation_digest: observation_digest.clone(),
                    review_digest,
                    protective: None,
                };
                let approval_evidence_id = match &approval {
                    RecoveryApproval::ObserveOnly(_) | RecoveryApproval::InconclusiveDevice => {
                        return Err(DurableAuthorityError::AuthorityChanged);
                    }
                    RecoveryApproval::Existing(existing) => existing.clone(),
                    RecoveryApproval::OnDemand(approval) => match candidate.review.decision() {
                        PolicyDecision::Allow => None,
                        PolicyDecision::RequireApproval { .. } => Some(
                            self.issue_approval(
                                approval.request_id.clone(),
                                &candidate,
                                &approval.approver,
                                approval.expires_at_unix_seconds,
                            )?
                            .id()
                            .clone(),
                        ),
                        PolicyDecision::Deny { .. } | PolicyDecision::Blocked { .. } => {
                            return Err(DurableAuthorityError::CandidateBlocked);
                        }
                    },
                };
                let now_unix_ms = self.authority_now_unix_ms()?;
                let next_binding = self.revalidate_and_bind(
                    &candidate,
                    approval_evidence_id.as_ref(),
                    now_unix_ms,
                    None,
                )?;
                let authorized_at_unix_ms = self.authority_now_unix_ms()?;
                candidate
                    .observation
                    .require_current(authorized_at_unix_ms)
                    .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                let expires_at_unix_ms =
                    authority_expires_at_unix_ms(&candidate.observation, &next_binding)?;
                let recovery = self.authority_signer.authorize_recovery(
                    &anchor.snapshot,
                    RecoveryResolution::IntendedEffectAbsent {
                        observation_digest,
                        next_binding: Box::new(next_binding.clone()),
                    },
                    authorized_at_unix_ms,
                    expires_at_unix_ms,
                )?;
                let outcome = self.transactions.recover(&recovery)?;
                match outcome {
                    RecoveryOutcome::Reprepared(snapshot) => Ok(
                        DurableRecoveryOutcome::Reprepared(Box::new(PreparedDurableAuthority {
                            candidate,
                            binding: next_binding,
                            snapshot,
                            approval_evidence_id,
                            handed_off: false,
                        })),
                    ),
                    _ => Err(DurableAuthorityError::AuthorityChanged),
                }
            }
            linura_planner::PlanStatus::Blocked => {
                let authorized_at_unix_ms = self.authority_now_unix_ms()?;
                observation
                    .require_current(authorized_at_unix_ms)
                    .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
                let recovery = self.authority_signer.authorize_recovery(
                    &anchor.snapshot,
                    RecoveryResolution::Ambiguous { observation_digest },
                    authorized_at_unix_ms,
                    observation_expires_at_unix_ms(&observation)?,
                )?;
                let outcome = self.transactions.recover(&recovery)?;
                match outcome {
                    RecoveryOutcome::StillIndeterminate(snapshot) => {
                        Ok(DurableRecoveryOutcome::StillIndeterminate(snapshot))
                    }
                    _ => Err(DurableAuthorityError::AuthorityChanged),
                }
            }
        }
    }

    pub(crate) fn recovery_snapshots_in_namespace(
        &self,
        state: TransactionState,
        prefix: &str,
        maximum: usize,
    ) -> Result<Vec<TransactionSnapshot>, DurableAuthorityError> {
        self.transactions
            .list_state_in_namespace(state, prefix, maximum)
            .map_err(Into::into)
    }

    pub fn snapshot(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<TransactionSnapshot, DurableAuthorityError> {
        self.transactions
            .snapshot(transaction_id)
            .map_err(Into::into)
    }

    /// Prove that a stable request namespace still carries the exact
    /// canonical request material sealed into durable authority.
    pub fn assert_request_matches(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<(), DurableAuthorityError> {
        self.matching_request_snapshot(principal, request)
            .map(|_| ())
    }

    // A current authenticated comparison snapshot, never approval or effect
    // authority. Callers must still revalidate after independent boundaries.
    pub(crate) fn matching_request_snapshot(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<TransactionSnapshot, DurableAuthorityError> {
        let principal_id = PrincipalId::new(principal.as_str().to_owned())
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        let transaction_id = TransactionId::for_namespace(&principal_id, &request.request_id);
        let anchor = self.transactions.recovery_anchor(&transaction_id)?;
        if anchor.snapshot.transaction_id != transaction_id
            || anchor.snapshot.principal != principal_id
            || anchor.snapshot.request_id != request.request_id
            || anchor.request_digest != digest_request(request)?
        {
            return Err(DurableAuthorityError::RecoveryRequestMismatch);
        }
        Ok(anchor.snapshot)
    }

    pub(crate) fn device_precondition(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<ContentDigest, DurableAuthorityError> {
        let snapshot = self.matching_request_snapshot(principal, request)?;
        let anchor = self
            .transactions
            .recovery_anchor(&snapshot.transaction_id)?;
        if anchor.snapshot != snapshot || anchor.request_digest != digest_request(request)? {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(anchor.precondition_digest)
    }

    pub(crate) fn check_device_scope(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
        plan: &linura_planner::ReconciliationPlan,
        observation: &ObservationEnvelope,
    ) -> Result<(), DurableAuthorityError> {
        self.require_backlight_enrollment(observation)?;
        let snapshot = self.matching_request_snapshot(principal, request)?;
        let anchor = self
            .transactions
            .recovery_anchor(&snapshot.transaction_id)?;
        let spend = self.verified_handoff_digest(&snapshot)?;
        if crate::operation_registry::storage_provider(plan.provider.as_str())
            && crate::ProposedStorageEffect::parse(&plan.resource)
                .ok_or(DurableAuthorityError::AuthorityChanged)?
                .operation()
                == crate::StorageOperation::Mount
        {
            let scope = crate::storage_contract::StorageScope::read(plan, observation)
                .ok_or(DurableAuthorityError::AuthorityChanged)?;
            self.check_mounted_lifetime(&anchor, &spend, &scope)?;
        }
        if anchor.snapshot != snapshot
            || anchor.precondition_digest != digest_plan_precondition(plan, observation)?
            || spend.1 == ContentDigest::zero()
            || self.authority_now_unix_ms()? > observation_expires_at_unix_ms(observation)?
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(())
    }

    pub(crate) fn indeterminate_handoff_digest(
        &self,
        expected: &TransactionSnapshot,
    ) -> Result<ContentDigest, DurableAuthorityError> {
        self.transactions
            .indeterminate_handoff_digest(expected)
            .map_err(Into::into)
    }
    pub(crate) fn verified_handoff_digest(
        &self,
        expected: &TransactionSnapshot,
    ) -> Result<(u64, ContentDigest), DurableAuthorityError> {
        self.transactions
            .verified_handoff_digest(expected)
            .map_err(Into::into)
    }
    pub fn integrity_check(&self) -> Result<(), DurableAuthorityError> {
        self.transactions.integrity_check().map_err(Into::into)
    }

    /// Reconstruct the process-local verified commit capability from the exact
    /// durable, signer-bound verification material after restart or a retryable
    /// persistence failure. No policy/approval authority is reconstructed.
    pub fn resume_verified(
        &self,
        principal: &AuthenticatedPrincipal,
        transaction_id: &TransactionId,
    ) -> Result<VerifiedDurableAuthority, DurableAuthorityError> {
        let material = self.transactions.verified_commit_material(transaction_id)?;
        if material.snapshot.state != TransactionState::Verified
            || principal.as_str() != material.snapshot.principal.as_str()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(VerifiedDurableAuthority {
            principal: material.snapshot.principal.clone(),
            snapshot: material.snapshot,
            desired_state_digest: material.desired_state_digest,
            graph_digest: material.graph_digest,
            provenance_digest: material.provenance_digest,
        })
    }

    /// Verify the already performed original-display handoff from the canonical
    /// post-effect factory. This cannot dispatch, reprepare or recreate approval.
    pub(crate) fn verify_original_display_current_without_replay(
        &mut self,
        previews: &PlanPreviewControl,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request: &PlanDesiredStateRequest,
        inspection: &crate::OriginalDisplayRootPowerInspection,
    ) -> Result<VerifiedDurableAuthority, DurableAuthorityError> {
        let (plan, observation) = previews
            .build_verified_original_display_current_plan(principal, actor, request, inspection)?;
        self.verify_display_current_plan_without_replay(
            principal,
            request,
            inspection.current().terminal(),
            plan,
            observation,
        )
    }
    pub(crate) fn verify_ordinary_display_current_without_replay(
        &mut self,
        previews: &PlanPreviewControl,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request: &PlanDesiredStateRequest,
        inspection: &crate::OrdinaryDisplayRootPowerInspection,
    ) -> Result<VerifiedDurableAuthority, DurableAuthorityError> {
        let (plan, observation) = previews
            .build_verified_ordinary_display_current_plan(principal, actor, request, inspection)?;
        self.verify_display_current_plan_without_replay(
            principal,
            request,
            inspection.power().current().comparison_release(),
            plan,
            observation,
        )
    }
    pub(crate) fn verify_display_current_plan_without_replay(
        &mut self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
        expected: &TransactionSnapshot,
        plan: linura_planner::ReconciliationPlan,
        observation: ObservationEnvelope,
    ) -> Result<VerifiedDurableAuthority, DurableAuthorityError> {
        self.assert_request_matches(principal, request)?;
        let anchor = self
            .transactions
            .recovery_anchor(&expected.transaction_id)?;
        if anchor.snapshot != *expected
            || anchor.snapshot.state != TransactionState::Indeterminate
            || anchor.snapshot.principal.as_str() != principal.as_str()
            || anchor.request_digest != digest_request(request)?
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        if plan.status != linura_planner::PlanStatus::NoChange
            || !plan.changes.is_empty()
            || plan.execution_authorized()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        observation
            .validate(&plan.provider, &plan.resource, &plan.observation_capability)
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        let observed = digest_observation(&observation)?;
        let (desired_state_digest, graph_digest, provenance_digest) =
            verified_commit_digests(&anchor, &plan, &observed)?;
        let at = self.authority_now_unix_ms()?;
        observation
            .require_current(at)
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?;
        let recovery = self.authority_signer.authorize_recovery(
            &anchor.snapshot,
            RecoveryResolution::IntendedStateVerified {
                observation_digest: observed,
                desired_state_digest: desired_state_digest.clone(),
                graph_digest: graph_digest.clone(),
                provenance_digest: provenance_digest.clone(),
            },
            at,
            observation_expires_at_unix_ms(&observation)?,
        )?;
        let RecoveryOutcome::Verified(snapshot) = self.transactions.recover(&recovery)? else {
            return Err(DurableAuthorityError::AuthorityChanged);
        };
        let material = self
            .transactions
            .verified_commit_material(&snapshot.transaction_id)?;
        if material.snapshot != snapshot
            || material.desired_state_digest != desired_state_digest
            || material.graph_digest != graph_digest
            || material.provenance_digest != provenance_digest
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(VerifiedDurableAuthority {
            principal: material.snapshot.principal.clone(),
            snapshot: material.snapshot,
            desired_state_digest: material.desired_state_digest,
            graph_digest: material.graph_digest,
            provenance_digest: material.provenance_digest,
        })
    }

    pub(crate) fn display_verified_material(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<linura_transaction::VerifiedCommitMaterial, DurableAuthorityError> {
        let snapshot = self.matching_request_snapshot(principal, request)?;
        if snapshot.state != TransactionState::Verified {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let material = self
            .transactions
            .verified_commit_material(&snapshot.transaction_id)?;
        if material.snapshot != snapshot
            || material.desired_state_digest != digest_request(request)?
            || material.graph_digest == ContentDigest::zero()
            || material.provenance_digest == ContentDigest::zero()
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(material)
    }

    /// Retained committed lineage is comparison data, never a reconstructed
    /// review, verified commit capability or executor credential.
    pub(crate) fn display_committed_material(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<linura_transaction::CommittedStateMaterial, DurableAuthorityError> {
        let snapshot = self.matching_request_snapshot(principal, request)?;
        if snapshot.state != TransactionState::Committed {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let material = self
            .transactions
            .committed_state_material(&snapshot.transaction_id)?;
        if material.snapshot != snapshot
            || material.desired_state_digest != digest_request(request)?
            || material.graph_digest == ContentDigest::zero()
            || material.provenance_digest == ContentDigest::zero()
            || self.matching_request_snapshot(principal, request)? != snapshot
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        Ok(material)
    }

    pub fn commit_verified(
        &mut self,
        principal: &AuthenticatedPrincipal,
        verified: VerifiedDurableAuthority,
    ) -> Result<TransactionSnapshot, DurableAuthorityError> {
        if principal.as_str() != verified.principal.as_str()
            || principal.as_str() != verified.snapshot.principal.as_str()
            || verified.snapshot.state != TransactionState::Verified
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let durable = self
            .transactions
            .snapshot(&verified.snapshot.transaction_id)?;
        if durable != verified.snapshot {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let request: CommitRequest = self.authority_signer.authorize_commit(
            &durable,
            verified.desired_state_digest,
            verified.graph_digest,
            verified.provenance_digest,
        )?;
        self.transactions.commit(&request).map_err(Into::into)
    }

    fn authority_now_unix_ms(&mut self) -> Result<u64, DurableAuthorityError> {
        let sampled = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DurableAuthorityError::ClockUnavailable)?
            .as_millis();
        let sampled =
            u64::try_from(sampled).map_err(|_| DurableAuthorityError::ClockUnavailable)?;
        if sampled < self.last_authority_unix_ms {
            return Err(DurableAuthorityError::ClockRollback);
        }
        self.last_authority_unix_ms = sampled;
        Ok(sampled)
    }

    fn revalidate_and_bind(
        &self,
        candidate: &DurableAuthorityCandidate,
        approval_evidence_id: Option<&ApprovalEvidenceId>,
        now_unix_ms: u64,
        settings: Option<&crate::ProtectiveLockSettingsControl>,
    ) -> Result<AuthorityBinding, DurableAuthorityError> {
        match (&candidate.protective, settings) {
            (Some(context), Some(settings)) => context
                .require_current(settings)
                .map_err(DurableAuthorityError::Preview)?,
            (None, None) => {}
            _ => return Err(DurableAuthorityError::AuthorityChanged),
        }
        candidate
            .observation
            .require_current(now_unix_ms)
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        candidate
            .observation
            .validate(
                &candidate.plan.provider,
                &candidate.plan.resource,
                &candidate.plan.observation_capability,
            )
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        if digest_observation(&candidate.observation)? != candidate.observation_digest {
            return Err(DurableAuthorityError::AuthorityChanged);
        }

        let classification = classify_candidate_risk(&candidate.plan, candidate.risk_floor);
        let risk = risk_provenance_for_plan(&candidate.plan, &classification)?;
        if risk != candidate.risk {
            return Err(DurableAuthorityError::AuthorityChanged);
        }
        let review = if let Some(context) = &candidate.protective {
            crate::policy_review::review_protective_plan(
                &candidate.principal,
                &candidate.plan,
                classification,
                context,
            )
        } else {
            review_plan_with_classification(&candidate.principal, &candidate.plan, classification)
        }
        .map_err(|error| DurableAuthorityError::Preview(format!("{error:?}")))?;
        if review.subject().prospective_risk() != risk.risk
            || digest_review(&review)? != candidate.review_digest
            || review != candidate.review
        {
            return Err(DurableAuthorityError::AuthorityChanged);
        }

        let authorization = match review.decision() {
            PolicyDecision::Allow => {
                if approval_evidence_id.is_some() {
                    return Err(DurableAuthorityError::UnexpectedApproval);
                }
                AuthorizationBasis::PolicyAllow
            }
            PolicyDecision::RequireApproval { class, .. } => {
                let evidence_id =
                    approval_evidence_id.ok_or(DurableAuthorityError::MissingApproval)?;
                let validation = self
                    .approvals
                    .validate(evidence_id, &review)
                    .map_err(map_approval_error)?;
                if validation != ApprovalValidation::Satisfied {
                    return Err(DurableAuthorityError::ApprovalUnsatisfied(validation));
                }
                let evidence = self
                    .approvals
                    .get(evidence_id)
                    .ok_or(DurableAuthorityError::MissingApproval)?;
                AuthorizationBasis::Approval(ApprovalAuthority::try_new(
                    evidence.id().clone(),
                    evidence.request_id().clone(),
                    evidence.approver().clone(),
                    approval_class_name(*class),
                    evidence.issued_at_unix_seconds(),
                    evidence.expires_at_unix_seconds(),
                )?)
            }
            PolicyDecision::Deny { .. } | PolicyDecision::Blocked { .. } => {
                return Err(DurableAuthorityError::CandidateBlocked);
            }
        };

        let subject = review.subject();
        let binding = review.binding();
        let principal = PrincipalId::new(candidate.principal.as_str().to_owned())
            .map_err(|error| DurableAuthorityError::Preview(error.to_string()))?;
        AuthorityBinding::try_new(
            principal,
            subject.request_id().clone(),
            subject.plan_id().clone(),
            candidate.request_digest.clone(),
            candidate.precondition_digest.clone(),
            candidate.observation_digest.clone(),
            subject.provider().clone(),
            subject.resource().clone(),
            subject.capability().clone(),
            binding.policy_id.clone(),
            binding.policy_revision_id.clone(),
            candidate.risk.risk,
            candidate.risk.revision.clone(),
            candidate.risk.rule_ids.clone(),
            candidate.review_digest.clone(),
            authorization,
        )
        .map_err(Into::into)
    }
}

fn map_approval_error(error: ApprovalControlError) -> DurableAuthorityError {
    DurableAuthorityError::Approval(format!("{error:?}"))
}

fn classify_candidate_risk(
    plan: &linura_planner::ReconciliationPlan,
    risk_floor: Option<TrustedRiskFloor>,
) -> RiskClassification {
    risk_floor.map_or_else(
        || classify_plan_risk(plan),
        |floor| classify_plan_risk_with_floor(plan, floor.risk, floor.rule_id),
    )
}

fn risk_provenance_for_plan(
    plan: &linura_planner::ReconciliationPlan,
    classification: &RiskClassification,
) -> Result<RiskProvenance, DurableAuthorityError> {
    let mut risk = risk_provenance(classification)?;
    if plan.provider.as_str() == linura_observation::DISPLAY_PROVIDER
        && risk.revision == crate::risk_classification::REGISTERED_OPERATION_RISK_POLICY_REVISION
    {
        // Preserve the actual source classifier revision as well as the
        // registered-floor revision, even when risk/rule names do not change.
        let source = risk_provenance(&classify_plan_risk(plan))?;
        risk.revision = format!("{}/{}", risk.revision, source.revision);
    }
    Ok(risk)
}

fn risk_provenance(
    classification: &RiskClassification,
) -> Result<RiskProvenance, DurableAuthorityError> {
    match classification {
        RiskClassification::Classified {
            risk,
            revision,
            rule_ids,
        } => Ok(RiskProvenance {
            risk: *risk,
            revision: (*revision).to_owned(),
            rule_ids: rule_ids.iter().map(|value| (*value).to_owned()).collect(),
        }),
        RiskClassification::NotApplicable { .. }
        | RiskClassification::Unclassified { .. }
        | RiskClassification::DowngradeRejected { .. } => {
            Err(DurableAuthorityError::RiskNotClassified)
        }
    }
}

fn approval_class_name(class: ApprovalClass) -> &'static str {
    match class {
        ApprovalClass::InteractiveUser => "interactive-user",
        ApprovalClass::SessionOwnerAuthentication => "session-owner-authentication",
        ApprovalClass::Administrator => "administrator",
        ApprovalClass::DestructiveAction => "destructive-action",
    }
}

fn risk_name(risk: RiskClass) -> &'static str {
    match risk {
        RiskClass::ReadOnly => "read-only",
        RiskClass::UserState => "user-state",
        RiskClass::SystemMutation => "system-mutation",
        RiskClass::SecuritySensitive => "security-sensitive",
        RiskClass::Destructive => "destructive",
    }
}

fn actor_kind_name(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Human => "human",
        ActorKind::Service => "service",
        ActorKind::Agent => "agent",
        ActorKind::Remote => "remote",
    }
}

fn review_status_name(status: ReviewPlanStatus) -> &'static str {
    match status {
        ReviewPlanStatus::NoChange => "no-change",
        ReviewPlanStatus::ChangeProposed => "change-proposed",
        ReviewPlanStatus::Blocked => "blocked",
    }
}

fn finding_level_name(level: ReviewFindingLevel) -> &'static str {
    match level {
        ReviewFindingLevel::Pass => "pass",
        ReviewFindingLevel::Warning => "warning",
        ReviewFindingLevel::Blocker => "blocker",
    }
}

struct CanonicalHasher {
    hasher: Sha256,
}

impl CanonicalHasher {
    fn new(domain: &str) -> Result<Self, DurableAuthorityError> {
        let mut value = Self {
            hasher: Sha256::new(),
        };
        value.field(domain.as_bytes())?;
        Ok(value)
    }

    fn field(&mut self, bytes: &[u8]) -> Result<(), DurableAuthorityError> {
        if bytes.len() > MAX_CANONICAL_DIGEST_FIELD_BYTES {
            return Err(DurableAuthorityError::DigestFieldTooLarge);
        }
        let len =
            u64::try_from(bytes.len()).map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?;
        self.hasher.update(len.to_be_bytes());
        self.hasher.update(bytes);
        Ok(())
    }

    fn text(&mut self, value: &str) -> Result<(), DurableAuthorityError> {
        self.field(value.as_bytes())
    }

    fn number(&mut self, value: u64) -> Result<(), DurableAuthorityError> {
        self.field(&value.to_be_bytes())
    }

    fn finish(self) -> Result<ContentDigest, DurableAuthorityError> {
        ContentDigest::new(format!("sha256:{}", hex::encode(self.hasher.finalize())))
            .map_err(Into::into)
    }
}

pub(crate) fn digest_request(
    request: &PlanDesiredStateRequest,
) -> Result<ContentDigest, DurableAuthorityError> {
    let mut digest = CanonicalHasher::new("linura.control.desired-request.v1")?;
    digest.text(request.request_id.as_str())?;
    digest.text(request.provider.as_str())?;
    digest.text(request.resource.as_str())?;
    digest.text(request.observation_capability.as_str())?;
    digest.text(&request.reason.summary)?;
    digest.number(
        u64::try_from(request.reason.intent_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &request.reason.intent_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(request.reason.requirement_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &request.reason.requirement_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(request.reason.capability_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &request.reason.capability_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(request.desired_state.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for (key, value) in &request.desired_state {
        digest.text(key)?;
        digest.text(value)?;
    }
    digest.finish()
}

fn backlight_precondition_material(
    plan: &linura_planner::ReconciliationPlan,
    observation: &ObservationEnvelope,
) -> Result<(ContentDigest, u32), DurableAuthorityError> {
    let safety = crate::backlight_contract::BacklightSafety::read(observation)
        .ok_or(DurableAuthorityError::AuthorityChanged)?;
    let mut digest = CanonicalHasher::new("linura.control.backlight-precondition.v2")?;
    digest.text(plan.provider.as_str())?;
    digest.text(plan.resource.as_str())?;
    digest.text(plan.observation_capability.as_str())?;
    digest.text(safety.enrollment.as_str())?;
    digest.text(&safety.hardware.to_hex())?;
    digest.text(safety.recovery.as_str())?;
    digest.text(
        safety
            .owner
            .lock
            .resource_id()
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?
            .as_str(),
    )?;
    digest.text(
        safety
            .owner
            .topology
            .resource_id()
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?
            .as_str(),
    )?;
    digest.number(safety.owner.security_epoch)?;
    digest.number(u64::from(safety.owner.secure))?;
    digest.text(safety.scope.as_str())?;
    digest.number(u64::from(safety.minimum))?;
    digest.number(u64::from(safety.maximum))?;
    digest.number(u64::from(safety.original))?;
    // A no-change plan proves the exact requested value. Only in that
    // case may the live level differ from the original baseline.
    if plan.status != linura_planner::PlanStatus::NoChange && safety.current != safety.original {
        digest.number(u64::from(safety.current))?;
    }
    Ok((digest.finish()?, safety.original))
}

pub(crate) fn storage_precondition(
    resource: &linura_core::ResourceId,
    epoch: &linura_core::SessionEpoch,
    lineage: &ContentDigest,
) -> Result<ContentDigest, DurableAuthorityError> {
    let mut digest = CanonicalHasher::new("linura.control.storage-precondition.v1")?;
    digest.text(resource.as_str())?;
    digest.text(
        epoch
            .resource_id()
            .map_err(|_| DurableAuthorityError::AuthorityChanged)?
            .as_str(),
    )?;
    digest.text(lineage.as_str())?;
    digest.finish()
}

fn digest_plan_precondition(
    plan: &linura_planner::ReconciliationPlan,
    observation: &ObservationEnvelope,
) -> Result<ContentDigest, DurableAuthorityError> {
    if plan.provider.as_str() == crate::backlight_contract::PROVIDER {
        let (facts, original) = backlight_precondition_material(plan, observation)?;
        return Ok(crate::retained_request::backlight_commitment(
            &facts, original,
        ));
    }
    if crate::operation_registry::storage_provider(plan.provider.as_str()) {
        let scope = crate::storage_contract::StorageScope::read(plan, observation)
            .ok_or(DurableAuthorityError::AuthorityChanged)?;
        return storage_precondition(&plan.resource, &scope.epoch, &scope.lineage);
    }
    let mut digest = CanonicalHasher::new("linura.control.plan-precondition.v1")?;
    digest.text(plan.provider.as_str())?;
    digest.text(plan.resource.as_str())?;
    digest.text(plan.observation_capability.as_str())?;
    digest.number(
        u64::try_from(plan.changes.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for change in &plan.changes {
        digest.text(&change.key)?;
        match &change.current {
            Some(value) => {
                digest.text("some")?;
                digest.text(value)?;
            }
            None => digest.text("none")?,
        }
    }
    digest.finish()
}

pub(crate) fn digest_observation(
    observation: &ObservationEnvelope,
) -> Result<ContentDigest, DurableAuthorityError> {
    digest_envelope(observation, true)
}

/// Compare material facts across fresh reads while retaining the complete
/// timestamped, sequenced digest for durable authority.
pub(crate) fn digest_backlight_facts(
    observation: &ObservationEnvelope,
) -> Result<ContentDigest, DurableAuthorityError> {
    digest_envelope(observation, false)
}

fn digest_envelope(
    observation: &ObservationEnvelope,
    include_sample: bool,
) -> Result<ContentDigest, DurableAuthorityError> {
    let mut digest = CanonicalHasher::new(if include_sample {
        "linura.control.observation.v1"
    } else {
        "linura.control.backlight-display-facts.v1"
    })?;
    digest.text(observation.provider.as_str())?;
    digest.text(observation.resource.as_str())?;
    digest.text(observation.capability.as_str())?;
    digest.text(observation.authority.as_str())?;
    if include_sample {
        digest.number(observation.observed_at_unix_ms)?;
        digest.number(observation.valid_for_ms)?;
        digest.number(observation.sequence)?;
    }
    digest.number(
        u64::try_from(observation.attributes.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for (key, value) in &observation.attributes {
        digest.text(key)?;
        match value {
            ObservedValue::Text(value) => {
                digest.text("text")?;
                digest.text(value)?;
            }
            ObservedValue::Bool(value) => {
                digest.text("bool")?;
                digest.text(if *value { "true" } else { "false" })?;
            }
            ObservedValue::U64(value) => {
                digest.text("u64")?;
                digest.field(&value.to_be_bytes())?;
            }
            ObservedValue::I64(value) => {
                digest.text("i64")?;
                digest.field(&value.to_be_bytes())?;
            }
        }
    }
    digest.finish()
}

fn digest_review(review: &TrustedPolicyReview) -> Result<ContentDigest, DurableAuthorityError> {
    let subject = review.subject();
    let binding = review.binding();
    let mut digest = CanonicalHasher::new("linura.control.trusted-review.v1")?;
    digest.text(subject.principal().as_str())?;
    digest.text(subject.plan_id().as_str())?;
    digest.text(subject.request_id().as_str())?;
    digest.text(subject.actor().id.as_str())?;
    digest.text(actor_kind_name(subject.actor().kind))?;
    digest.text(if subject.actor().interactive {
        "interactive"
    } else {
        "non-interactive"
    })?;
    digest.text(subject.provider().as_str())?;
    digest.text(subject.resource().as_str())?;
    digest.text(subject.capability().as_str())?;
    digest.text(subject.observed_evidence_id())?;
    digest.text(risk_name(subject.prospective_risk()))?;
    digest.text(review_status_name(subject.status()))?;
    digest.text(&subject.reason().summary)?;
    digest.number(
        u64::try_from(subject.reason().intent_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &subject.reason().intent_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(subject.reason().requirement_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &subject.reason().requirement_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(subject.reason().capability_ids.len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for id in &subject.reason().capability_ids {
        digest.text(id.as_str())?;
    }
    digest.number(
        u64::try_from(subject.changes().len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for change in subject.changes() {
        digest.text(&change.key)?;
        match &change.current {
            Some(value) => {
                digest.text("some")?;
                digest.text(value)?;
            }
            None => digest.text("none")?,
        }
        digest.text(&change.desired)?;
    }
    digest.number(
        u64::try_from(subject.findings().len())
            .map_err(|_| DurableAuthorityError::DigestFieldTooLarge)?,
    )?;
    for finding in subject.findings() {
        digest.text(&finding.code)?;
        digest.text(finding_level_name(finding.level))?;
        digest.text(&finding.message)?;
    }
    digest.text(binding.policy_id.as_str())?;
    digest.text(binding.policy_revision_id.as_str())?;
    match review.decision() {
        PolicyDecision::Allow => digest.text("allow")?,
        PolicyDecision::Deny { reason } => {
            digest.text("deny")?;
            digest.text(reason)?;
        }
        PolicyDecision::RequireApproval { class, reason } => {
            digest.text("require-approval")?;
            digest.text(approval_class_name(*class))?;
            digest.text(reason)?;
        }
        PolicyDecision::Blocked { reason } => {
            digest.text("blocked")?;
            digest.text(reason)?;
        }
    }
    digest.finish()
}

fn digest_authority_use(
    snapshot: &TransactionSnapshot,
    now_unix_ms: u64,
) -> Result<ContentDigest, DurableAuthorityError> {
    let mut digest = CanonicalHasher::new("linura.control.authority-use.v1")?;
    digest.text(snapshot.transaction_id.as_str())?;
    digest.number(snapshot.current_generation)?;
    digest.number(snapshot.state_version)?;
    digest.text(snapshot.binding_digest.as_str())?;
    digest.number(now_unix_ms)?;
    digest.finish()
}

fn observation_expires_at_unix_ms(
    observation: &ObservationEnvelope,
) -> Result<u64, DurableAuthorityError> {
    let end = observation
        .observed_at_unix_ms
        .checked_add(observation.valid_for_ms)
        .ok_or(DurableAuthorityError::ClockUnavailable)?;
    // The transaction store accepts the last millisecond inclusively.
    // Hardware and storage samples expire exclusively.
    if observation.provider.as_str() == crate::backlight_contract::PROVIDER
        || crate::operation_registry::storage_provider(observation.provider.as_str())
    {
        return end
            .checked_sub(1)
            .filter(|last| *last >= observation.observed_at_unix_ms)
            .ok_or(DurableAuthorityError::AuthorityChanged);
    }
    Ok(end)
}

fn exclusive_seconds_to_last_valid_unix_ms(
    exclusive_unix_seconds: u64,
) -> Result<u64, DurableAuthorityError> {
    exclusive_unix_seconds
        .checked_mul(1_000)
        .and_then(|exclusive_ms| exclusive_ms.checked_sub(1))
        .ok_or(DurableAuthorityError::ClockUnavailable)
}

fn authority_expires_at_unix_ms(
    observation: &ObservationEnvelope,
    binding: &AuthorityBinding,
) -> Result<u64, DurableAuthorityError> {
    let observation_expiry = observation_expires_at_unix_ms(observation)?;
    match binding.authorization() {
        AuthorizationBasis::PolicyAllow => Ok(observation_expiry),
        AuthorizationBasis::Approval(approval) => {
            let approval_expiry =
                exclusive_seconds_to_last_valid_unix_ms(approval.expires_at_unix_seconds())?;
            Ok(observation_expiry.min(approval_expiry))
        }
    }
}

fn verified_commit_digests(
    anchor: &linura_transaction::RecoveryAnchor,
    plan: &linura_planner::ReconciliationPlan,
    observation_digest: &ContentDigest,
) -> Result<(ContentDigest, ContentDigest, ContentDigest), DurableAuthorityError> {
    let desired_state_digest = anchor.request_digest.clone();
    let graph_digest = digest_parts(
        "linura.control.verified-graph.v1",
        [
            plan.id.as_str().as_bytes(),
            plan.provider.as_str().as_bytes(),
            plan.resource.as_str().as_bytes(),
            anchor.precondition_digest.as_str().as_bytes(),
            observation_digest.as_str().as_bytes(),
        ],
    );
    let provenance_digest = digest_parts(
        "linura.control.verified-provenance.v1",
        [
            anchor.snapshot.transaction_id.as_str().as_bytes(),
            anchor.snapshot.binding_digest.as_str().as_bytes(),
            anchor.request_digest.as_str().as_bytes(),
            anchor.precondition_digest.as_str().as_bytes(),
            observation_digest.as_str().as_bytes(),
        ],
    );
    Ok((desired_state_digest, graph_digest, provenance_digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backlight_recovery_ends_before_the_exclusive_hardware_deadline() {
        use crate::backlight_contract::{OBSERVATION, PROVIDER, software};
        let mut observation = ObservationEnvelope {
            provider: linura_core::ProviderId::new(PROVIDER)
                .unwrap_or_else(|e| unreachable!("{e}")),
            resource: software::target()
                .resource_id()
                .unwrap_or_else(|e| unreachable!("{e}")),
            capability: linura_core::CapabilityId::new(OBSERVATION)
                .unwrap_or_else(|e| unreachable!("{e}")),
            authority: linura_observation::ObservationAuthority::SyntheticTest,
            observed_at_unix_ms: 100,
            valid_for_ms: 20,
            sequence: 1,
            attributes: Default::default(),
        };
        assert_eq!(observation_expires_at_unix_ms(&observation).ok(), Some(119));
        observation.valid_for_ms = 0;
        assert!(observation_expires_at_unix_ms(&observation).is_err());
        observation.valid_for_ms = 20;
        observation.provider =
            linura_core::ProviderId::new("other-provider").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(observation_expires_at_unix_ms(&observation).ok(), Some(120));
    }

    #[test]
    fn approval_expiry_seconds_remain_exclusive_when_sealed_as_milliseconds() {
        assert_eq!(
            exclusive_seconds_to_last_valid_unix_ms(42)
                .unwrap_or_else(|error| unreachable!("{error}")),
            41_999
        );
    }
}

#[cfg(test)]
#[path = "durable_authority/display_keep_tests.rs"]
mod display_keep_tests;
