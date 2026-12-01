//! Canonical authorization for a new kept-display ownership lifetime.
use super::*;
use crate::DisplayLayoutSafetyReview;
use crate::display_kept_adoption_plan::KeptAdoptionPlanningContext;
use linura_core::{
    CapabilityId, DisplayKeptAdoptionMapping, DisplayKeptAdoptionMaterial, SemanticReason,
};
use linura_observation::{DISPLAY_OUTPUTS_CAPABILITY, DISPLAY_PROVIDER, DISPLAY_RECOVERY_PROVIDER};
use linura_planner::{
    DesiredResource, DeterministicPlanner, PlanningFreshness, PlanningObservation,
};
use linura_protocol::ObservationRequest;
use linura_transaction::{
    ContentDigest, RetainedRequest, TransactionSnapshot, TransactionStoreError, digest_bytes,
};
use std::sync::Arc;

mod reference_claims;
pub(crate) use reference_claims::CheckedKeptPredecessorPlan;
pub use reference_claims::{
    AuthorizedKeptPredecessorRetirement, IndependentKeptPredecessorRetirementVerifier,
    KeptPredecessorArchivalPort, KeptPredecessorComparison, KeptPredecessorRetirementApproval,
    KeptPredecessorRetirementAuthorizer, KeptPredecessorRetirementEvidence,
    KeptPredecessorRetirementHandoff, KeptPredecessorRetirementPort,
    KeptPredecessorRetirementRequest, KeptPredecessorRetirementReview,
    VerifiedKeptPredecessorArchival,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeptDisplayAdoptionRequest {
    pub operation_id: String,
    pub release_request: RequestId,
    pub mapping: DisplayKeptAdoptionMapping,
    pub lock: SessionLockId,
    pub reason: SemanticReason,
}

/// Input for a future protected adoption interaction. Only Control constructs
/// it from current, authenticated sources. It contains no approval, permit,
/// executor handle or claim to the old display's ownership.
#[derive(Debug)]
pub struct KeptDisplayAdoptionReview {
    plan: linura_planner::ReconciliationPlan,
    challenge: ManagedApprovalChallenge,
    material: String,
}

impl KeptDisplayAdoptionReview {
    pub const fn plan(&self) -> &linura_planner::ReconciliationPlan {
        &self.plan
    }

    pub const fn challenge(&self) -> &ManagedApprovalChallenge {
        &self.challenge
    }

    pub fn material(&self) -> &str {
        &self.material
    }
}

/// The protected owner must review the complete replacement material and use
/// this operation's own administrator interaction. Old native receipts and
/// generic approval paths cannot satisfy this port.
pub trait KeptDisplayAdoptionAuthorizer: Debug + Send {
    fn authorize_kept_adoption(
        &self,
        review: &KeptDisplayAdoptionReview,
    ) -> Result<TrustedHumanApproval, String>;
}

/// The new managed handoff. This is consumed by the dedicated executor
/// transport, whose native boundary must revalidate the live replacement lease
/// and redeem the matching one-use protected interaction.
pub struct AuthorizedKeptDisplayAdoption {
    authorization: AuthorizedEffect,
    material: String,
    expires_at_unix_ms: u64,
}

impl Debug for AuthorizedKeptDisplayAdoption {
    fn fmt(&self, out: &mut Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("AuthorizedKeptDisplayAdoption")
            .field("binding", self.authorization.binding())
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl AuthorizedKeptDisplayAdoption {
    pub fn into_executor_request(self) -> (AuthorizedEffect, String, u64) {
        (self.authorization, self.material, self.expires_at_unix_ms)
    }
}

pub trait KeptDisplayAdoptionPort: Debug + Send {
    fn dispatch_kept_adoption(
        &mut self,
        request: AuthorizedKeptDisplayAdoption,
    ) -> Result<ExecutionOutcome, String>;
}

pub trait IndependentKeptAdoptionVerifier: Debug + Send {
    fn observe_kept_adoption(
        &mut self,
        principal: &AuthenticatedPrincipal,
        material: &DisplayKeptAdoptionMaterial<'_>,
        dispatch_digest: &str,
        after_unix_ms: u64,
    ) -> Result<KeptAdoptionEvidence, String>;

    fn observe_root_reference_inventory(
        &self,
        _material: &DisplayKeptAdoptionMaterial<'_>,
        _dispatch_digest: &str,
    ) -> Result<KeptAdoptionCheckpointInventory, String> {
        Err("live Root predecessor inventory unavailable".into())
    }
}

/// Root mechanism membership observed while the matching finished witness is
/// live. The inventory confirms the exact retained state of native files.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeptAdoptionCheckpointInventory {
    pub reservation: ComponentDigest,
    pub predecessor_dispatch: ComponentDigest,
    pub membership: ComponentDigest,
}

/// Joined evidence from the supervised Root witness and actual protected DRM
/// presentation, followed by the authoritative display and lock comparison.
#[derive(Debug)]
pub struct KeptAdoptionEvidence {
    pub reservation: ComponentDigest,
    pub native_proof: ComponentDigest,
    pub retained_native_predecessor: Option<ComponentDigest>,
    pub finished: bool,
    pub sampled_from_unix_ms: u64,
    pub sampled_from_boot_ms: u64,
    pub display: ObservationEnvelope,
    pub session: ObservationEnvelope,
    pub coverage: ObservationEnvelope,
}

/// This token is produced only while Control holds a freshly verified pending
/// comparison for the original authenticated transaction. It is consumed by
/// the fixed Root and native continuation, never a general execution permit.
#[derive(Debug)]
pub struct AuthorizedKeptAdoptionCompletion<'a> {
    material: &'a str,
    handoff: &'a KeptDisplayAdoptionHandoff,
    reservation: ComponentDigest,
    deadline_unix_ms: u64,
    expires_at_unix_ms: u64,
    expires_at_boot_ms: u64,
}

impl<'a> AuthorizedKeptAdoptionCompletion<'a> {
    pub fn into_native_request(
        self,
    ) -> (
        &'a str,
        &'a KeptDisplayAdoptionHandoff,
        ComponentDigest,
        u64,
        (u64, u64),
    ) {
        (
            self.material,
            self.handoff,
            self.reservation,
            self.deadline_unix_ms,
            (self.expires_at_unix_ms, self.expires_at_boot_ms),
        )
    }
}

pub trait KeptAdoptionCompletionPort: Debug + Send {
    fn finish_kept_adoption(
        &mut self,
        completion: AuthorizedKeptAdoptionCompletion<'_>,
    ) -> Result<(), String>;
}

/// A durable spent handoff awaiting independent verification. Returned even
/// after an ambiguous transport response. This carries no native success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeptDisplayAdoptionHandoff {
    pub request_id: RequestId,
    pub transaction_id: TransactionId,
    pub dispatch_digest: String,
}

#[derive(PartialEq)]
struct KeptAdoptionHistory {
    handoff: KeptDisplayAdoptionHandoff,
    text: String,
    dispatched_at: u64,
    deadline: u64,
    request: PlanDesiredStateRequest,
    snapshot: TransactionSnapshot,
}

impl KeptAdoptionEvidence {
    fn confirms_same_protection(&self, earlier: &Self) -> bool {
        self.finished
            && self.reservation == earlier.reservation
            && self.retained_native_predecessor == earlier.retained_native_predecessor
    }

    fn envelope(
        &self,
        principal: &AuthenticatedPrincipal,
        history: &KeptAdoptionHistory,
        material: &DisplayKeptAdoptionMaterial<'_>,
        started_at: u64,
        now: u64,
    ) -> Result<ObservationEnvelope, ManagedLifecycleError> {
        self.protection_envelope(principal, history, material, started_at, now, false)
    }

    fn protection_envelope(
        &self,
        principal: &AuthenticatedPrincipal,
        history: &KeptAdoptionHistory,
        material: &DisplayKeptAdoptionMaterial<'_>,
        started_at: u64,
        now: u64,
        predecessor_retired: bool,
    ) -> Result<ObservationEnvelope, ManagedLifecycleError> {
        let current = material.current();
        let zero = ComponentDigest::from_bytes([0; 32]);
        if self.reservation == zero || self.native_proof == zero || self.sampled_from_boot_ms == 0 {
            return Err(contract_error(
                "kept adoption comparison omitted native evidence",
            ));
        }
        let expected_predecessor = match (predecessor_retired, material.mapping().replacement()) {
            (false, linura_core::DisplayKeptAdoptionReplacement::ProtectionReplacement) => Some(
                ComponentDigest::parse_hex(material.release().lineage().original_dispatch)
                    .map_err(contract_error)?,
            ),
            _ => None,
        };
        if self.retained_native_predecessor != expected_predecessor {
            return Err(contract_error(
                "native kept adoption predecessor attachment differs",
            ));
        }
        let facts = linura_observation::DisplayObservationFacts::from_envelope(
            &self.display,
            current.topology(),
            now,
        )
        .map_err(contract_error)?;
        if facts
            .recovery_metadata()
            .is_none_or(|metadata| metadata.values().any(|output| !output.linura_owned()))
        {
            return Err(contract_error(
                "kept adoption lacks complete native output ownership",
            ));
        }
        let desired = current
            .validate_native(facts.inventory(), facts.capabilities())
            .map_err(contract_error)?;
        DisplayLayoutSafetyReview::review_current_postcondition(
            principal,
            desired.desired(),
            current.lock(),
            &self.display,
            &self.session,
            &self.coverage,
            history.dispatched_at,
            now,
        )
        .map_err(contract_error)?;
        let mut end = started_at
            .checked_add(2000)
            .ok_or_else(|| contract_error("kept adoption clock overflow"))?;
        let mut attributes = BTreeMap::from([
            (
                "control.kept_adoption.dispatch".into(),
                ObservedValue::Text(history.handoff.dispatch_digest.clone()),
            ),
            (
                "control.kept_adoption.root".into(),
                ObservedValue::Text(material.protection().as_str().into()),
            ),
            (
                "control.kept_adoption.reservation".into(),
                ObservedValue::Text(self.reservation.to_hex()),
            ),
            (
                "control.kept_adoption.native_proof".into(),
                ObservedValue::Text(self.native_proof.to_hex()),
            ),
            (
                "control.kept_adoption.retained_native_predecessor".into(),
                ObservedValue::Text(
                    self.retained_native_predecessor
                        .map_or_else(|| "none".into(), |digest| digest.to_hex()),
                ),
            ),
            (
                "control.kept_adoption.finished".into(),
                ObservedValue::Bool(self.finished),
            ),
            (
                "control.kept_adoption.started_boot_ms".into(),
                ObservedValue::U64(self.sampled_from_boot_ms),
            ),
        ]);
        for (name, source) in [
            ("display", &self.display),
            ("session", &self.session),
            ("coverage", &self.coverage),
        ] {
            let deadline = source
                .observed_at_unix_ms
                .checked_add(source.valid_for_ms)
                .ok_or_else(|| contract_error("kept adoption source clock overflow"))?;
            end = end.min(deadline);
            attributes.insert(
                format!("control.kept_adoption.{name}_digest"),
                ObservedValue::Text(
                    crate::durable_authority::digest_observation(source)?
                        .as_str()
                        .into(),
                ),
            );
        }
        if !self.finished {
            end = end.min(history.deadline);
        }
        let valid_for_ms = end
            .checked_sub(started_at)
            .and_then(|window| window.checked_sub(1))
            .ok_or_else(|| contract_error("kept adoption verification window expired"))?;
        let observation = ObservationEnvelope {
            provider: history.request.provider.clone(),
            resource: history.request.resource.clone(),
            capability: history.request.observation_capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: started_at,
            valid_for_ms,
            sequence: self.display.sequence,
            attributes,
        };
        observation.require_current(now).map_err(contract_error)?;
        Ok(observation)
    }
}

fn kept_adoption_postcondition_plan(
    actor: Actor,
    request: &PlanDesiredStateRequest,
    observation: &ObservationEnvelope,
) -> Result<linura_planner::ReconciliationPlan, ManagedLifecycleError> {
    let desired = DesiredResource {
        provider: request.provider.clone(),
        resource: request.resource.clone(),
        observation_capability: request.observation_capability.clone(),
        state: request.desired_state.clone(),
        reason: request.reason.clone(),
    };
    let current = PlanningObservation {
        provider: observation.provider.clone(),
        resource: observation.resource.clone(),
        observation_capability: observation.capability.clone(),
        authority: observation.authority.as_str().into(),
        evidence_id: observation.evidence_id(),
        freshness: PlanningFreshness::Current,
        attributes: request.desired_state.clone(),
    };
    DeterministicPlanner
        .plan_resource(request.request_id.clone(), actor, desired, &current)
        .map_err(contract_error)
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    pub(super) fn retained_kept_adoption_topology(
        &self,
        principal: &AuthenticatedPrincipal,
        expected: &TransactionSnapshot,
    ) -> Result<linura_core::DisplayTopologyId, ManagedLifecycleError> {
        let history =
            self.retained_kept_display_adoption_handoff(principal, &expected.request_id)?;
        if history.snapshot != *expected {
            return Err(contract_error("kept display ownership snapshot changed"));
        }
        let material =
            DisplayKeptAdoptionMaterial::decode(&history.text).map_err(contract_error)?;
        Ok(material.current().topology().clone())
    }

    /// Read the exact authenticated handoff after restart or a lost response.
    /// This uses only authenticated history and cannot rearm dispatch, renew an
    /// approval or establish the current native result.
    pub fn inspect_kept_display_adoption_handoff(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        self.retained_kept_display_adoption_handoff(principal, request_id)
            .map(|history| history.handoff)
    }

    /// Observe the exact pending dispatch. This comparison cannot authorize
    /// Keep, admit ordinary presentation, or change reference ownership.
    pub fn verify_pending_kept_display_adoption(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        let history = self.retained_kept_display_adoption_handoff(principal, request_id)?;
        let (evidence, _) = self.observe_kept_adoption(principal, &history, verifier)?;
        if history.snapshot.state != TransactionState::Indeterminate
            || evidence.finished
            || now_ms()? >= history.deadline
        {
            return Err(contract_error("kept adoption pending window expired"));
        }
        Ok(history.handoff)
    }

    fn observe_kept_adoption(
        &self,
        principal: &AuthenticatedPrincipal,
        history: &KeptAdoptionHistory,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<(KeptAdoptionEvidence, ObservationEnvelope), ManagedLifecycleError> {
        self.observe_kept_adoption_with_recheck(principal, history, verifier, |_| {
            if self
                .retained_kept_display_adoption_handoff(principal, &history.handoff.request_id)?
                != *history
            {
                return Err(contract_error("kept adoption history changed"));
            }
            Ok(())
        })
    }

    fn observe_kept_adoption_with_recheck(
        &self,
        principal: &AuthenticatedPrincipal,
        history: &KeptAdoptionHistory,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
        recheck: impl FnOnce(
            &mut dyn IndependentKeptAdoptionVerifier,
        ) -> Result<(), ManagedLifecycleError>,
    ) -> Result<(KeptAdoptionEvidence, ObservationEnvelope), ManagedLifecycleError> {
        let started = std::time::Instant::now();
        let start_wall = now_ms()?;
        let material =
            DisplayKeptAdoptionMaterial::decode(&history.text).map_err(contract_error)?;
        let evidence = verifier
            .observe_kept_adoption(
                principal,
                &material,
                &history.handoff.dispatch_digest,
                history.dispatched_at,
            )
            .map_err(contract_error)?;
        recheck(verifier)?;
        let now = now_ms()?;
        if !((start_wall..=now).contains(&evidence.sampled_from_unix_ms))
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(contract_error("kept adoption observation window changed"));
        }
        let observation = evidence.envelope(principal, history, &material, start_wall, now)?;
        Ok((evidence, observation))
    }

    /// Finish only the exact live adoption. Missing or mismatched postconditions
    /// leave the transaction indeterminate. Subsequent calls can reconcile a
    /// lost reply from the same live witnesses without repeating the effect.
    pub fn complete_kept_display_adoption(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        port: &mut dyn KeptAdoptionCompletionPort,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        if actor.kind != ActorKind::Human || !actor.interactive {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "kept adoption completion requires the authenticated interactive human".into(),
            ));
        }
        let mut history = self.retained_kept_display_adoption_handoff(principal, request_id)?;
        let (evidence, mut observation) =
            self.observe_kept_adoption(principal, &history, verifier)?;
        if !evidence.finished {
            let expires_at_unix_ms = observation
                .observed_at_unix_ms
                .checked_add(observation.valid_for_ms)
                .ok_or_else(|| contract_error("kept adoption freshness overflow"))?
                .min(history.deadline);
            if history.snapshot.state != TransactionState::Indeterminate
                || now_ms()? >= expires_at_unix_ms
            {
                return Err(contract_error("kept adoption completion window expired"));
            }
            let outcome = port.finish_kept_adoption(AuthorizedKeptAdoptionCompletion {
                material: &history.text,
                handoff: &history.handoff,
                reservation: evidence.reservation,
                deadline_unix_ms: history.deadline,
                expires_at_unix_ms,
                expires_at_boot_ms: evidence
                    .sampled_from_boot_ms
                    .checked_add(2000)
                    .ok_or_else(|| contract_error("kept adoption BOOTTIME overflow"))?,
            });
            let (terminal, fresh) = self.observe_kept_adoption(principal, &history, verifier)?;
            if !terminal.confirms_same_protection(&evidence) {
                outcome.map_err(contract_error)?;
                return Err(contract_error(
                    "native kept adoption completion is not verified",
                ));
            }
            observation = fresh;
        }
        if history.snapshot.state == TransactionState::Committed {
            return Ok(history.handoff);
        }
        let verified = if history.snapshot.state == TransactionState::Indeterminate {
            let plan = kept_adoption_postcondition_plan(actor, &history.request, &observation)?;
            let verified = self.authority.verify_display_current_plan_without_replay(
                principal,
                &history.request,
                &history.snapshot,
                plan,
                observation,
            )?;
            history = self.retained_kept_display_adoption_handoff(principal, request_id)?;
            let (current, fresh) = self.observe_kept_adoption(principal, &history, verifier)?;
            if !current.confirms_same_protection(&evidence) {
                return Err(contract_error(
                    "verified kept adoption has lost its live protection",
                ));
            }
            observation = fresh;
            verified
        } else {
            self.authority
                .resume_verified(principal, &history.handoff.transaction_id)?
        };
        observation
            .require_current(now_ms()?)
            .map_err(contract_error)?;
        self.authority.commit_verified(principal, verified)?;
        let committed = self.retained_kept_display_adoption_handoff(principal, request_id)?;
        let (current, _) = self.observe_kept_adoption(principal, &committed, verifier)?;
        if committed.snapshot.state != TransactionState::Committed
            || committed.handoff != history.handoff
            || !current.confirms_same_protection(&evidence)
        {
            return Err(contract_error(
                "committed kept adoption has lost its live protection",
            ));
        }
        Ok(committed.handoff)
    }

    fn retained_kept_display_adoption_handoff(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<KeptAdoptionHistory, ManagedLifecycleError> {
        let checked = self.checked_display_history()?;
        self.retained_kept_display_adoption_handoff_checked(&checked, principal, request_id)
    }

    fn retained_kept_display_adoption_handoff_checked(
        &self,
        checked: &CheckedDisplayHistoryRead<'_>,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<KeptAdoptionHistory, ManagedLifecycleError> {
        let pid = PrincipalId::new(principal.as_str()).map_err(contract_error)?;
        let row = checked
            .journal
            .load(&pid, request_id)
            .map_err(contract_error)?;
        if row.principal() != &pid || row.request_id() != request_id {
            return Err(contract_error(
                "kept adoption request readback has another owner",
            ));
        }
        let request = crate::retained_request::decode(&row)?;
        validate_public_request(&request)?;
        validate_request_identity(&request)?;
        if !is_display_kept_adoption_request(&request)
            || row.digest() != &crate::durable_authority::digest_request(&request)?
        {
            return Err(contract_error("kept adoption request has another purpose"));
        }
        let snapshot = self
            .authority
            .matching_request_snapshot(principal, &request)?;
        let key = material_key(row.digest())?;
        let full = checked.journal.load(&pid, &key).map_err(contract_error)?;
        if full.principal() != &pid || full.request_id() != &key {
            return Err(contract_error(
                "kept adoption material readback has another owner",
            ));
        }
        let text = std::str::from_utf8(full.canonical()).map_err(contract_error)?;
        let material = DisplayKeptAdoptionMaterial::decode(text).map_err(contract_error)?;
        let effect =
            linura_provider_sdk::display_kept_adoption_effect(text).map_err(contract_error)?;
        if principal.as_str() != format!("unix:uid:{}", material.current().lock().epoch().uid())
            || effect != effect_from_request(&request)?
        {
            return Err(contract_error(
                "kept adoption material differs from the signed effect",
            ));
        }
        let claim = adoption_claim(&pid, &material.lineage().release_request, row.digest())?;
        if checked
            .journal
            .load(&pid, claim.request_id())
            .map_err(contract_error)?
            != claim
        {
            return Err(contract_error("kept adoption predecessor claim differs"));
        }
        self.retained_ordinary_display_kept_intent_checked(
            checked,
            principal,
            &material.lineage().release_request,
        )?
        .validate_retained_replacement_lineage(&material)?;
        let reserved = Record::load(checked.journal, &pid, row.digest(), Phase::Reserved)?
            .ok_or_else(|| contract_error("kept adoption reservation absent"))?;
        reserved.validate_after(None)?;
        let spent = Record::load(checked.journal, &pid, row.digest(), Phase::Dispatched)?
            .ok_or_else(|| contract_error("kept adoption dispatch publication absent"))?;
        spent.validate_after(Some(&reserved))?;
        let (handoff_version, authority_use) = match snapshot.state {
            TransactionState::Indeterminate => (
                snapshot.state_version,
                self.authority.indeterminate_handoff_digest(&snapshot)?,
            ),
            TransactionState::Verified | TransactionState::Committed => {
                self.authority.verified_handoff_digest(&snapshot)?
            }
            _ => return Err(contract_error("kept adoption has no signed spent handoff")),
        };
        let binding = ExecutionBinding::new(
            snapshot.transaction_id.as_str(),
            snapshot.current_generation,
            handoff_version,
            ComponentDigest::parse_hex(snapshot.binding_digest.hex()).map_err(contract_error)?,
            ComponentDigest::parse_hex(authority_use.hex()).map_err(contract_error)?,
            &effect,
        )
        .map_err(contract_error)?;
        let dispatch_digest = binding.dispatch_digest.to_hex();
        if spent.transaction_id != snapshot.transaction_id
            || spent.dispatch_digest.as_ref() != Some(&dispatch_digest)
        {
            return Err(contract_error(
                "kept adoption dispatch differs from the authenticated handoff",
            ));
        }
        Ok(KeptAdoptionHistory {
            handoff: KeptDisplayAdoptionHandoff {
                request_id: request_id.clone(),
                transaction_id: spent.transaction_id,
                dispatch_digest,
            },
            text: text.to_owned(),
            dispatched_at: spent.recorded_at_unix_ms,
            deadline: spent.deadline_unix_ms,
            request,
            snapshot,
        })
    }

    /// Authenticates full historical kept/release lineage, separately observes
    /// current sources, and derives the same non-executable canonical plan used
    /// by policy. Equal geometry cannot skip the new ownership operation.
    pub fn plan_kept_display_adoption(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        input: KeptDisplayAdoptionRequest,
    ) -> Result<linura_planner::ReconciliationPlan, ManagedLifecycleError> {
        self.review_kept_display_adoption(principal, actor, input)
            .map(|review| review.plan)
    }

    /// Resolve policy on the same plan as the preview. Project the exact
    /// administrator challenge only when the registered effect and the complete
    /// input agree. The caller must not treat this projection as an approval.
    pub fn review_kept_display_adoption(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        input: KeptDisplayAdoptionRequest,
    ) -> Result<KeptDisplayAdoptionReview, ManagedLifecycleError> {
        let (context, request) = self.kept_adoption_input(&principal, &actor, &input)?;
        let candidate =
            self.kept_adoption_candidate(&principal, actor, context.clone(), &request)?;
        self.require_unchanged_kept_intent(&principal, &input.release_request, &context)?;
        Self::kept_review(&candidate, &request, context.material)
    }

    fn kept_adoption_input(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: &Actor,
        input: &KeptDisplayAdoptionRequest,
    ) -> Result<(KeptAdoptionPlanningContext, PlanDesiredStateRequest), ManagedLifecycleError> {
        validate_operation_id(&input.operation_id)?;
        let topology = input.mapping.current().topology();
        if actor.kind != ActorKind::Human
            || !actor.interactive
            || principal.as_str() != format!("unix:uid:{}", topology.session().uid())
            || input.lock.epoch() != topology.session()
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "kept adoption requires the authenticated interactive current-session human".into(),
            ));
        }
        // A retained inspection is not accepted from a client. Reload the exact
        // principal's entire authenticated signed history before any probe.
        let kept = Arc::new(
            self.retained_ordinary_display_kept_intent(principal.clone(), &input.release_request)?,
        );
        let display = self
            .previews
            .observe(&ObservationRequest {
                provider: ProviderId::new(DISPLAY_PROVIDER).map_err(contract_error)?,
                capability: CapabilityId::new(DISPLAY_OUTPUTS_CAPABILITY)
                    .map_err(contract_error)?,
                resource: topology.resource_id().map_err(contract_error)?,
            })
            .map_err(contract_error)?
            .observation;
        let protection = self
            .previews
            .kept_adoption_root_generation(topology.session().boot())
            .map_err(contract_error)?;
        let material = kept.replacement_candidate_material(
            &input.mapping,
            &display,
            &protection,
            input.lock.clone(),
            now_ms()?,
        )?;
        let effect =
            linura_provider_sdk::display_kept_adoption_effect(&material).map_err(contract_error)?;
        let mut reason = input.reason.clone();
        crate::display_restoration_plan::inherit_original_reason(
            &mut reason,
            &kept.original_request().reason,
        )
        .map_err(ManagedLifecycleError::Contract)?;
        let request = PlanDesiredStateRequest {
            request_id: RequestId::new(format!(
                "{DISPLAY_KEPT_ADOPTION_REQUEST_PREFIX}{}",
                input.operation_id
            ))
            .map_err(contract_error)?,
            provider: ProviderId::new(DISPLAY_RECOVERY_PROVIDER).map_err(contract_error)?,
            observation_capability: CapabilityId::new(
                crate::display_kept_adoption_plan::CAPABILITY,
            )
            .map_err(contract_error)?,
            resource: effect.resource.clone(),
            desired_state: BTreeMap::from([(
                "adopt_kept".into(),
                std::str::from_utf8(&effect.canonical_payload)
                    .map_err(contract_error)?
                    .into(),
            )]),
            reason,
        };
        validate_public_request(&request)?;
        validate_request_identity(&request)?;
        let context = KeptAdoptionPlanningContext {
            principal: principal.clone(),
            kept,
            material,
        };
        Ok((context, request))
    }

    fn kept_adoption_candidate(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        context: KeptAdoptionPlanningContext,
        request: &PlanDesiredStateRequest,
    ) -> Result<DurableAuthorityCandidate, ManagedLifecycleError> {
        let candidate = {
            let _context = self
                .previews
                .enter_kept_display_adoption_context(context, request)
                .map_err(contract_error)?;
            let floor = self.registered_managed_risk_floor(request)?;
            self.authority.candidate_with_risk_floor(
                &mut self.previews,
                principal.clone(),
                actor,
                request.clone(),
                floor,
            )?
        };
        self.validate_registered_managed_candidate(&candidate)?;
        if effect_from_candidate(&candidate)? != effect_from_request(request)? {
            return Err(contract_error(
                "kept adoption canonical effect differs from its material",
            ));
        }
        Ok(candidate)
    }

    fn require_unchanged_kept_intent(
        &self,
        principal: &AuthenticatedPrincipal,
        release: &RequestId,
        context: &KeptAdoptionPlanningContext,
    ) -> Result<(), ManagedLifecycleError> {
        // No storage read scope crosses an external probe. Authenticate again
        // after the join and each durable boundary.
        if *context.kept
            != self.retained_ordinary_display_kept_intent(principal.clone(), release)?
        {
            return Err(contract_error(
                "kept adoption history changed during planning",
            ));
        }
        Ok(())
    }

    fn kept_review(
        candidate: &DurableAuthorityCandidate,
        request: &PlanDesiredStateRequest,
        material: String,
    ) -> Result<KeptDisplayAdoptionReview, ManagedLifecycleError> {
        candidate
            .display_checkpoint_observation()
            .require_current(now_ms()?)
            .map_err(contract_error)?;
        Ok(KeptDisplayAdoptionReview {
            plan: candidate.plan().clone(),
            challenge: ManagedApprovalChallenge::from_candidate(candidate, request)?,
            material,
        })
    }

    fn require_published_kept_handoff(
        &self,
        principal: &AuthenticatedPrincipal,
        release: &RequestId,
        context: &KeptAdoptionPlanningContext,
        rows: [&RetainedRequest; 3],
        record: &Record,
    ) -> Result<(), ManagedLifecycleError> {
        let checked = self.checked_display_history()?;
        require_intent_rows(checked.journal, rows)?;
        if Record::load(
            checked.journal,
            rows[0].principal(),
            &record.request_digest,
            record.phase,
        )?
        .as_ref()
            != Some(record)
        {
            return Err(contract_error("kept adoption phase readback differs"));
        }
        if *context.kept
            != self.retained_ordinary_display_kept_intent_checked(&checked, principal, release)?
        {
            return Err(contract_error(
                "kept predecessor changed around the durable handoff",
            ));
        }
        Ok(())
    }

    /// Spend the authorization for a new replacement lifetime once. All
    /// durable records are comparison/recovery material and cannot be used to
    /// restart this path. Independent verification owns completion.
    pub fn begin_kept_display_adoption<P: KeptDisplayAdoptionPort>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        input: KeptDisplayAdoptionRequest,
        authorizer: &dyn KeptDisplayAdoptionAuthorizer,
        port: &mut P,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        let (context, request) = self.kept_adoption_input(&principal, &actor, &input)?;
        let pid = PrincipalId::new(principal.as_str()).map_err(contract_error)?;
        let transaction = TransactionId::for_namespace(&pid, &request.request_id);
        match self.authority.snapshot(&transaction) {
            Err(DurableAuthorityError::Transaction(detail))
                if detail == "durable transaction not found" => {}
            Ok(_) => {
                return Err(contract_error(
                    "existing kept adoption requires reconciliation",
                ));
            }
            Err(error) => return Err(error.into()),
        }
        let claim_id = successor::ordinary_successor_owner_key(&input.release_request)?;
        require_unclaimed(self.display_journal()?, &pid, &claim_id)?;
        let candidate =
            self.kept_adoption_candidate(&principal, actor.clone(), context.clone(), &request)?;
        self.require_unchanged_kept_intent(&principal, &input.release_request, &context)?;
        let review = Self::kept_review(&candidate, &request, context.material.clone())?;
        let approval = authorizer
            .authorize_kept_adoption(&review)
            .map_err(ManagedLifecycleError::ApprovalBoundary)?;
        if !approval.matches_challenge(review.challenge()) {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "kept adoption approval has another principal or review".into(),
            ));
        }
        let approved_at = now_unix_seconds()?;
        let retained = crate::retained_request::encode(pid.clone(), &request)?;
        let retained_material = RetainedRequest::new(
            pid.clone(),
            material_key(retained.digest())?,
            context.material.as_bytes().to_vec(),
        )
        .map_err(contract_error)?;
        let expected_claim = adoption_claim(&pid, &input.release_request, retained.digest())?;
        {
            let journal = self
                .request_journal
                .as_mut()
                .ok_or_else(|| contract_error("kept adoption journal unavailable"))?;
            journal.retain(&retained).map_err(contract_error)?;
            journal.retain(&retained_material).map_err(contract_error)?;
        }
        let (fresh, fresh_request) = self.kept_adoption_input(&principal, &actor, &input)?;
        if fresh_request != request
            || fresh.material != context.material
            || fresh.kept != context.kept
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "kept adoption changed during protected interaction".into(),
            ));
        }
        let effect = effect_from_request(&request)?;
        let refreshed = {
            let _scope = self
                .previews
                .enter_kept_display_adoption_context(fresh, &request)
                .map_err(contract_error)?;
            self.refresh_candidate_after_approval(
                &candidate,
                principal.clone(),
                actor,
                request.clone(),
                &effect,
            )?
        };
        self.require_unchanged_kept_intent(&principal, &input.release_request, &context)?;
        for property in [
            "control.kept_adoption.protection_epoch",
            "control.kept_adoption.protection_basis",
        ] {
            let approved = candidate
                .display_checkpoint_observation()
                .attributes
                .get(property);
            if approved.is_none()
                || refreshed
                    .display_checkpoint_observation()
                    .attributes
                    .get(property)
                    != approved
            {
                return Err(ManagedLifecycleError::ApprovalBoundary(
                    "native protection changed during kept-adoption approval".into(),
                ));
            }
        }
        let expiry = display_approval_expiry(approved_at, now_unix_seconds()?)?;
        refreshed
            .display_checkpoint_observation()
            .require_current(now_ms()?)
            .map_err(contract_error)?;
        let approver = PolicyAuthenticatedApprover::new(
            approval.principal().clone(),
            ActorKind::Human,
            BTreeSet::from([ApprovalClass::Administrator]),
        );
        let evidence = self.authority.issue_approval(
            ApprovalRequestId::new(format!(
                "approval:v010:display-kept-adoption:{}",
                input.operation_id
            ))
            .map_err(contract_error)?,
            &refreshed,
            &approver,
            expiry,
        )?;
        {
            let journal = self
                .request_journal
                .as_mut()
                .ok_or_else(|| contract_error("kept adoption journal unavailable"))?;
            // Both adoption and ordinary succession use this write-once slot.
            // An orphaned claim never becomes retry authority.
            require_unclaimed(journal.as_ref(), &pid, expected_claim.request_id())?;
            journal.retain(&expected_claim).map_err(contract_error)?;
        }
        require_intent_rows(
            self.display_journal()?,
            [&retained, &retained_material, &expected_claim],
        )?;
        let mut prepared = self
            .authority
            .prepare(refreshed, Some(evidence.id().clone()))?;
        let observation = prepared.display_checkpoint_observation();
        let deadline = observation
            .observed_at_unix_ms
            .checked_add(observation.valid_for_ms)
            .ok_or_else(|| contract_error("kept adoption deadline overflow"))?
            .min(
                expiry
                    .checked_mul(1000)
                    .ok_or_else(|| contract_error("kept adoption approval deadline overflow"))?,
            );
        let reserved = Record::new(
            retained.digest().clone(),
            transaction.clone(),
            Phase::Reserved,
            deadline,
            now_ms()?,
            None,
            None,
            None,
        )?;
        self.append_display_record(&reserved, pid.clone(), None)?;
        self.require_published_kept_handoff(
            &principal,
            &input.release_request,
            &context,
            [&retained, &retained_material, &expected_claim],
            &reserved,
        )?;
        let permit = self.handoff_registered_managed(&principal, &mut prepared)?;
        let authorization = authorized_effect(effect, permit)?;
        let dispatch_digest = authorization.binding().dispatch_digest.to_hex();
        let dispatched = Record::new(
            retained.digest().clone(),
            transaction.clone(),
            Phase::Dispatched,
            deadline,
            now_ms()?,
            Some(dispatch_digest.clone()),
            Some(reserved.digest().clone()),
            None,
        )?;
        self.append_display_record(&dispatched, pid.clone(), Some(&reserved))?;
        self.require_published_kept_handoff(
            &principal,
            &input.release_request,
            &context,
            [&retained, &retained_material, &expected_claim],
            &dispatched,
        )?;
        let now = now_ms()?;
        if now < deadline
            && prepared
                .display_checkpoint_observation()
                .require_current(now)
                .is_ok()
        {
            // No transport response can commit ownership. A refusal or lost
            // ACK leaves the signed indeterminate state and the spent claim.
            let _ = port.dispatch_kept_adoption(AuthorizedKeptDisplayAdoption {
                authorization,
                material: context.material,
                expires_at_unix_ms: deadline,
            });
        }
        Ok(KeptDisplayAdoptionHandoff {
            request_id: request.request_id,
            transaction_id: transaction,
            dispatch_digest,
        })
    }
}

const MATERIAL_PREFIX: &str = "request:v010:display-kept-adoption-material:";
pub(super) const ADOPTION_CLAIM_PREFIX: &str = "LNKA-CLAIM:1;";

fn material_key(request: &ContentDigest) -> Result<RequestId, ManagedLifecycleError> {
    let digest = digest_bytes(
        "linura.display.kept-adoption-material.v1",
        request.as_str().as_bytes(),
    );
    RequestId::new(format!("{MATERIAL_PREFIX}{}", digest.hex())).map_err(contract_error)
}

fn adoption_claim(
    principal: &PrincipalId,
    predecessor: &RequestId,
    request: &ContentDigest,
) -> Result<RetainedRequest, ManagedLifecycleError> {
    // The common slot authenticates this distinct purpose and the exact
    // new request. The Apply successor's claim has a different format.
    RetainedRequest::new(
        principal.clone(),
        successor::ordinary_successor_owner_key(predecessor)?,
        format!("{ADOPTION_CLAIM_PREFIX}{}", request.as_str()).into_bytes(),
    )
    .map_err(contract_error)
}

fn require_unclaimed(
    journal: &dyn ApprovedRequestJournal,
    principal: &PrincipalId,
    id: &RequestId,
) -> Result<(), ManagedLifecycleError> {
    match journal.load(principal, id) {
        Err(TransactionStoreError::NotFound) => Ok(()),
        Ok(_) => Err(contract_error(
            "kept predecessor already has an adoption claim",
        )),
        Err(e) => Err(contract_error(e)),
    }
}

fn require_intent_rows(
    journal: &dyn ApprovedRequestJournal,
    rows: [&RetainedRequest; 3],
) -> Result<(), ManagedLifecycleError> {
    for row in rows {
        if journal
            .load(row.principal(), row.request_id())
            .map_err(contract_error)?
            != *row
        {
            return Err(contract_error(
                "kept adoption retained intent readback differs",
            ));
        }
    }
    Ok(())
}

fn contract_error(error: impl ToString) -> ManagedLifecycleError {
    ManagedLifecycleError::Authority(error.to_string())
}
