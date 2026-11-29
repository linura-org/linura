//! Canonical authorization for a new kept-display ownership lifetime.
use super::*;
use crate::display_kept_adoption_plan::KeptAdoptionPlanningContext;
use linura_core::{
    CapabilityId, DisplayKeptAdoptionMapping, DisplayKeptAdoptionMaterial, SemanticReason,
};
use linura_observation::{DISPLAY_OUTPUTS_CAPABILITY, DISPLAY_PROVIDER, DISPLAY_RECOVERY_PROVIDER};
use linura_protocol::ObservationRequest;
use linura_transaction::{RetainedRequest, TransactionStoreError, digest_bytes};
use std::sync::Arc;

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

/// A durable spent handoff awaiting independent verification. Returned even
/// after an ambiguous transport response. This carries no native success.
#[derive(Debug, Eq, PartialEq)]
pub struct KeptDisplayAdoptionHandoff {
    pub request_id: RequestId,
    pub transaction_id: TransactionId,
    pub dispatch_digest: String,
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    /// Read the exact indeterminate handoff after restart or a lost response.
    /// This uses only authenticated history and cannot rearm dispatch, renew an
    /// approval or establish the current native result.
    pub fn inspect_kept_display_adoption_handoff(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        let pid = PrincipalId::new(principal.as_str()).map_err(contract_error)?;
        let checked = self.checked_display_history()?;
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
        if snapshot.state != TransactionState::Indeterminate {
            return Err(contract_error("kept adoption handoff is not indeterminate"));
        }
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
            &checked,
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
        let authority_use = self.authority.indeterminate_handoff_digest(&snapshot)?;
        let binding = ExecutionBinding::new(
            snapshot.transaction_id.as_str(),
            snapshot.current_generation,
            snapshot.state_version,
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
        Ok(KeptDisplayAdoptionHandoff {
            request_id: request_id.clone(),
            transaction_id: spent.transaction_id,
            dispatch_digest,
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

fn material_key(
    request: &linura_transaction::ContentDigest,
) -> Result<RequestId, ManagedLifecycleError> {
    let digest = digest_bytes(
        "linura.display.kept-adoption-material.v1",
        request.as_str().as_bytes(),
    );
    RequestId::new(format!(
        "request:v010:display-kept-adoption-material:{}",
        digest.hex()
    ))
    .map_err(contract_error)
}

fn adoption_claim(
    principal: &PrincipalId,
    predecessor: &RequestId,
    request: &linura_transaction::ContentDigest,
) -> Result<RetainedRequest, ManagedLifecycleError> {
    // The common slot authenticates this distinct purpose and the exact
    // new request. The Apply successor's claim has a different format.
    RetainedRequest::new(
        principal.clone(),
        successor::ordinary_successor_owner_key(predecessor)?,
        format!("LNKA-CLAIM:1;{}", request.as_str()).into_bytes(),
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
