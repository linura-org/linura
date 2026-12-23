//! Spend one exact, protected approval for the predecessor-retirement dispatch.
use super::*;

const CLAIM_PREFIX: &str = "request:v010:display-kept-predecessor-retirement-owner:";

#[derive(PartialEq)]
struct RetainedRetirement {
    handoff: KeptPredecessorRetirementHandoff,
    request: PlanDesiredStateRequest,
    snapshot: TransactionSnapshot,
    replacement: KeptAdoptionHistory,
    root: KeptAdoptionCheckpointInventory,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeptPredecessorRetirementRequest {
    pub replacement: RequestId,
    pub operation_id: String,
}

/// Native approval input for the exact replacement, comparison and reviewed
/// plan. Only Control constructs this after independently observing ownership.
pub struct KeptPredecessorRetirementApproval<'a> {
    challenge: &'a ManagedApprovalChallenge,
    material: &'a str,
    replacement: &'a KeptDisplayAdoptionHandoff,
    root: KeptAdoptionCheckpointInventory,
}

impl Debug for KeptPredecessorRetirementApproval<'_> {
    fn fmt(&self, output: &mut Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("KeptPredecessorRetirementApproval")
            .field("request_id", self.challenge.request_id())
            .field("replacement", self.replacement)
            .finish_non_exhaustive()
    }
}

impl<'a> KeptPredecessorRetirementApproval<'a> {
    pub const fn challenge(&self) -> &'a ManagedApprovalChallenge {
        self.challenge
    }
    pub const fn replacement_material(&self) -> &'a str {
        self.material
    }
    pub const fn replacement(&self) -> &'a KeptDisplayAdoptionHandoff {
        self.replacement
    }
    pub const fn root_inventory(&self) -> KeptAdoptionCheckpointInventory {
        self.root
    }
}

pub trait KeptPredecessorRetirementAuthorizer: Debug + Send {
    fn authorize_predecessor_retirement(
        &self,
        approval: &KeptPredecessorRetirementApproval<'_>,
    ) -> Result<TrustedHumanApproval, String>;
}

/// Scoped storage continuation of an already committed retirement. Only
/// Control constructs it within a fresh independent ownership window.
pub struct VerifiedKeptPredecessorArchival<'a> {
    protection: &'a linura_core::DisplayProtectionInvocationId,
    scope: [ComponentDigest; 3],
    deadline: (u64, u64),
}

impl Debug for VerifiedKeptPredecessorArchival<'_> {
    fn fmt(&self, output: &mut Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("VerifiedKeptPredecessorArchival")
            .finish_non_exhaustive()
    }
}

impl VerifiedKeptPredecessorArchival<'_> {
    pub const fn protection(&self) -> &linura_core::DisplayProtectionInvocationId {
        self.protection
    }

    pub const fn scope(&self) -> [ComponentDigest; 3] {
        self.scope
    }

    pub const fn deadline(&self) -> (u64, u64) {
        self.deadline
    }
}

pub trait KeptPredecessorArchivalPort: Debug + Send {
    fn archive_kept_predecessor(
        &mut self,
        archive: VerifiedKeptPredecessorArchival<'_>,
    ) -> Result<ComponentDigest, String>;
}

/// Correlation for independent verification and recovery of a spent attempt.
/// A dispatch acknowledgement has no terminal meaning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeptPredecessorRetirementHandoff {
    pub request_id: RequestId,
    pub transaction_id: TransactionId,
    pub dispatch_digest: ComponentDigest,
}

/// A one-use post-prepare effect and the exact live replacement scope sampled
/// for it. Only Control can construct this value.
pub struct AuthorizedKeptPredecessorRetirement<'a> {
    effect: AuthorizedEffect,
    replacement_material: &'a str,
    replacement: &'a KeptDisplayAdoptionHandoff,
    root: KeptAdoptionCheckpointInventory,
    wall_deadline_ms: u64,
    boot_deadline_ms: u64,
    replacement_deadline_unix_ms: u64,
}

impl Debug for AuthorizedKeptPredecessorRetirement<'_> {
    fn fmt(&self, output: &mut Formatter<'_>) -> std::fmt::Result {
        output
            .debug_struct("AuthorizedKeptPredecessorRetirement")
            .field("binding", self.effect.binding())
            .field("wall_deadline_ms", &self.wall_deadline_ms)
            .field("boot_deadline_ms", &self.boot_deadline_ms)
            .finish_non_exhaustive()
    }
}

impl<'a> AuthorizedKeptPredecessorRetirement<'a> {
    pub const fn replacement_material(&self) -> &'a str {
        self.replacement_material
    }

    pub const fn replacement(&self) -> &'a KeptDisplayAdoptionHandoff {
        self.replacement
    }

    pub const fn root_inventory(&self) -> KeptAdoptionCheckpointInventory {
        self.root
    }

    pub const fn deadline_unix_ms(&self) -> u64 {
        self.wall_deadline_ms
    }

    pub const fn deadline_boot_ms(&self) -> u64 {
        self.boot_deadline_ms
    }

    pub const fn replacement_deadline_unix_ms(&self) -> u64 {
        self.replacement_deadline_unix_ms
    }

    pub fn into_effect(self) -> AuthorizedEffect {
        self.effect
    }
}

/// The native port must recheck the indicated live Root inventory and the
/// original deadlines, and use its own one-use detachment grant.
pub trait KeptPredecessorRetirementPort: Debug + Send {
    fn dispatch_kept_predecessor_retirement(
        &mut self,
        retirement: AuthorizedKeptPredecessorRetirement<'_>,
    ) -> Result<(), String>;
}

#[derive(Debug)]
pub struct KeptPredecessorRetirementEvidence {
    pub protection: KeptAdoptionEvidence,
    pub root_inventory: KeptAdoptionCheckpointInventory,
    pub retirement_dispatch: ComponentDigest,
    pub root_receipt: ComponentDigest,
}

/// Read the detached native scene and actual Root spend independently of the
/// effect port. The Root receipt must belong to the still-live replacement.
pub trait IndependentKeptPredecessorRetirementVerifier: Debug + Send {
    fn observe_retired_kept_predecessor(
        &mut self,
        principal: &AuthenticatedPrincipal,
        replacement: &DisplayKeptAdoptionMaterial<'_>,
        replacement_handoff: &KeptDisplayAdoptionHandoff,
        retirement_handoff: &KeptPredecessorRetirementHandoff,
        replacement_dispatched_at_unix_ms: u64,
    ) -> Result<KeptPredecessorRetirementEvidence, String>;
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    /// Authenticate a retained spend for observation-only recovery. Current
    /// native ownership and retirement are established by independent sources.
    pub fn inspect_kept_predecessor_retirement(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<KeptPredecessorRetirementHandoff, ManagedLifecycleError> {
        self.retained_retirement(principal, request_id)
            .map(|retirement| retirement.handoff)
    }

    fn retained_retirement(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
    ) -> Result<RetainedRetirement, ManagedLifecycleError> {
        self.read_retirement(principal, request_id, false)
    }

    fn read_retirement(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        check_current_references: bool,
    ) -> Result<RetainedRetirement, ManagedLifecycleError> {
        let owner = PrincipalId::new(principal.as_str()).map_err(contract_error)?;
        let checked = self.checked_display_history()?;
        let retained = checked
            .journal
            .load(&owner, request_id)
            .map_err(contract_error)?;
        let request = crate::retained_request::decode(&retained)?;
        validate_request_identity(&request)?;
        if retained.principal() != &owner
            || retained.request_id() != request_id
            || &request.request_id != request_id
            || !is_display_predecessor_retirement_request(&request)
            || retained.digest() != &crate::durable_authority::digest_request(&request)?
        {
            return Err(contract_error(
                "retained predecessor retirement has another scope",
            ));
        }
        let scope = linura_provider_sdk::kept_predecessor_retirement_scope(&request.resource)
            .map_err(contract_error)?;
        let id = retirement_claim_key(&owner, scope.original_dispatch())?;
        let claim = checked.journal.load(&owner, &id).map_err(contract_error)?;
        if claim.principal() != &owner || claim.request_id() != &id || claim.canonical().len() > 512
        {
            return Err(contract_error("retained retirement owner claim differs"));
        }
        let fields: Vec<_> = std::str::from_utf8(claim.canonical())
            .map_err(contract_error)?
            .splitn(7, ';')
            .collect();
        let [
            "LNKR-CLAIM:1",
            digest,
            replacement_id,
            replacement_dispatch,
            reservation,
            membership,
        ] = fields.as_slice()
        else {
            return Err(contract_error(
                "retained retirement owner claim is malformed",
            ));
        };
        if *digest != retained.digest().as_str() {
            return Err(contract_error(
                "retained retirement owner claim binds another request",
            ));
        }
        for encoded in [replacement_dispatch, reservation, membership] {
            let component = ComponentDigest::parse_hex(encoded).map_err(contract_error)?;
            if component == ComponentDigest::from_bytes([0; 32])
                || component.to_hex().as_str() != *encoded
            {
                return Err(contract_error(
                    "retained retirement owner claim contains another digest",
                ));
            }
        }
        let replacement_id = RequestId::new(*replacement_id).map_err(contract_error)?;
        let replacement = self.retained_kept_display_adoption_handoff_checked(
            &checked,
            principal,
            &replacement_id,
        )?;
        let material =
            DisplayKeptAdoptionMaterial::decode(&replacement.text).map_err(contract_error)?;
        if replacement.snapshot.state != TransactionState::Committed
            || replacement.handoff.dispatch_digest != *replacement_dispatch
            || material.release().lineage().original_dispatch != scope.original_dispatch()
            || material.current().topology() != scope.current()
        {
            return Err(contract_error(
                "retained retirement does not match its signed replacement",
            ));
        }
        let snapshot = self
            .authority
            .matching_request_snapshot(principal, &request)?;
        let (version, authority_use) = match snapshot.state {
            TransactionState::Indeterminate => (
                snapshot.state_version,
                self.authority.indeterminate_handoff_digest(&snapshot)?,
            ),
            TransactionState::Verified | TransactionState::Committed => {
                self.authority.verified_handoff_digest(&snapshot)?
            }
            _ => {
                return Err(contract_error(
                    "predecessor retirement has no signed spent handoff",
                ));
            }
        };
        let effect = effect_from_request(&request)?;
        let binding = ExecutionBinding::new(
            snapshot.transaction_id.as_str(),
            snapshot.current_generation,
            version,
            ComponentDigest::parse_hex(snapshot.binding_digest.hex()).map_err(contract_error)?,
            ComponentDigest::parse_hex(authority_use.hex()).map_err(contract_error)?,
            &effect,
        )
        .map_err(contract_error)?;
        if check_current_references {
            // Exclude only the exact signed retirement's two rows. Another
            // reference can appear after dispatch, before recovery or cleanup.
            kept_predecessor_inventory(checked.journal, &replacement, &[&retained, &claim])?;
        }
        Ok(RetainedRetirement {
            handoff: KeptPredecessorRetirementHandoff {
                request_id: request.request_id.clone(),
                transaction_id: snapshot.transaction_id.clone(),
                dispatch_digest: binding.dispatch_digest,
            },
            root: KeptAdoptionCheckpointInventory {
                predecessor_dispatch: ComponentDigest::parse_hex(scope.original_dispatch())
                    .map_err(contract_error)?,
                reservation: ComponentDigest::parse_hex(reservation).map_err(contract_error)?,
                membership: ComponentDigest::parse_hex(membership).map_err(contract_error)?,
            },
            request,
            snapshot,
            replacement,
        })
    }

    pub fn begin_kept_predecessor_retirement(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        input: &KeptPredecessorRetirementRequest,
        authorizer: &dyn KeptPredecessorRetirementAuthorizer,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
        port: &mut dyn KeptPredecessorRetirementPort,
    ) -> Result<KeptPredecessorRetirementHandoff, ManagedLifecycleError> {
        let replacement = &input.replacement;
        let operation_id = &input.operation_id;
        require_interactive_retirement(&actor, operation_id)?;
        let initial = self.current_kept_predecessor(principal, replacement, verifier)?;
        let (request, reviewed) =
            self.kept_predecessor_candidate(principal, actor.clone(), operation_id, &initial)?;
        let owner = &initial.history.snapshot.principal;
        let transaction = TransactionId::for_namespace(owner, &request.request_id);
        let request_row = crate::retained_request::encode(owner.clone(), &request)?;
        let claim = retirement_claim(owner, &initial, &request_row)?;
        match self.authority.snapshot(&transaction) {
            Err(DurableAuthorityError::Transaction(detail))
                if detail == "durable transaction not found" => {}
            Ok(_) => {
                return Err(contract_error(
                    "spent predecessor retirement requires reconciliation",
                ));
            }
            Err(error) => return Err(error.into()),
        }
        for row in [&request_row, &claim] {
            require_retirement_slot(self.display_journal()?, row)?;
        }
        let challenge = ManagedApprovalChallenge::from_candidate(&reviewed, &request)?;
        initial.require_current(now_ms()?)?;
        let approval = authorizer
            .authorize_predecessor_retirement(&KeptPredecessorRetirementApproval {
                challenge: &challenge,
                material: &initial.history.text,
                replacement: &initial.comparison.handoff,
                root: initial.root,
            })
            .map_err(ManagedLifecycleError::ApprovalBoundary)?;
        let approved_at = now_unix_seconds()?;
        if !approval.matches_challenge(&challenge) {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "retirement approval has another principal or review".into(),
            ));
        }
        let fresh = self.current_kept_predecessor(principal, replacement, verifier)?;
        let (fresh_request, refreshed) =
            self.kept_predecessor_candidate(principal, actor, operation_id, &fresh)?;
        if fresh.comparison != initial.comparison
            || fresh_request != request
            || !review_semantics_unchanged(reviewed.review(), refreshed.review())
            || effect_from_candidate(&reviewed)? != effect_from_candidate(&refreshed)?
        {
            return Err(ManagedLifecycleError::ApprovalBoundary(
                "kept predecessor references changed during protected approval".into(),
            ));
        }
        let effect = effect_from_candidate(&refreshed)?;
        let expiry = display_approval_expiry(approved_at, now_unix_seconds()?)?;
        let observation = refreshed.display_checkpoint_observation();
        // ObservationEnvelope's valid-for bound is inclusive. Dispatch uses
        // the exclusive end of the original comparison and approval windows.
        let wall_deadline_ms = observation
            .observed_at_unix_ms
            .checked_add(observation.valid_for_ms)
            .ok_or_else(|| contract_error("retirement wall deadline overflow"))?
            .min(
                expiry
                    .checked_mul(1000)
                    .ok_or_else(|| contract_error("retirement approval deadline overflow"))?,
            );
        let boot_deadline_ms = fresh
            .sampled_from_boot_ms
            .checked_add(2000)
            .ok_or_else(|| contract_error("retirement BOOTTIME deadline overflow"))?;
        fresh.require_current(now_ms()?)?;
        let approver = PolicyAuthenticatedApprover::new(
            approval.principal().clone(),
            ActorKind::Human,
            BTreeSet::from([ApprovalClass::Administrator]),
        );
        let evidence = self.authority.issue_approval(
            ApprovalRequestId::new(format!(
                "approval:v010:display-kept-predecessor-retirement:{operation_id}"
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
                .ok_or_else(|| contract_error("retirement journal unavailable"))?;
            for row in [&request_row, &claim] {
                require_retirement_slot(journal.as_ref(), row)?;
                journal.retain(row).map_err(contract_error)?;
            }
        }
        // Persist the structured request and reject another claimant before
        // signing. A stranded record can never issue a new permit.
        self.require_retirement_publications(
            principal,
            replacement,
            &fresh,
            [&request_row, &claim],
        )?;
        let mut prepared = self
            .authority
            .prepare(refreshed, Some(evidence.id().clone()))?;
        let permit = self.handoff_registered_managed(principal, &mut prepared)?;
        let authorization = authorized_effect(effect, permit)?;
        let handoff = KeptPredecessorRetirementHandoff {
            request_id: request.request_id,
            transaction_id: transaction,
            dispatch_digest: authorization.binding().dispatch_digest,
        };
        // Recheck after the last durable write. Retained records supply no
        // renewal of the original live comparison or its wall/boot window.
        if self
            .require_retirement_publications(principal, replacement, &fresh, [&request_row, &claim])
            .is_ok()
            && now_ms()? < wall_deadline_ms
            && fresh.require_current(now_ms()?).is_ok()
        {
            // Both a refusal and an ambiguous reply leave the signed handoff
            // Indeterminate. Recovery must observe the outcome without replay.
            let _ =
                port.dispatch_kept_predecessor_retirement(AuthorizedKeptPredecessorRetirement {
                    effect: authorization,
                    replacement_material: &fresh.history.text,
                    replacement: &fresh.comparison.handoff,
                    root: fresh.root,
                    wall_deadline_ms,
                    boot_deadline_ms,
                    replacement_deadline_unix_ms: fresh.history.deadline,
                });
        }
        Ok(handoff)
    }

    fn require_retirement_publications(
        &self,
        principal: &AuthenticatedPrincipal,
        replacement: &RequestId,
        current: &CurrentKeptPredecessor,
        publications: [&RetainedRequest; 2],
    ) -> Result<(), ManagedLifecycleError> {
        let checked = self.checked_display_history()?;
        let history =
            self.retained_kept_display_adoption_handoff_checked(&checked, principal, replacement)?;
        if history != current.history
            || kept_predecessor_inventory(checked.journal, &history, &publications)?
                != current.journal_membership
        {
            return Err(contract_error(
                "kept predecessor history changed around retirement preparation",
            ));
        }
        current.require_current(now_ms()?)
    }

    /// Complete or reconcile an already-spent retirement. This path holds no
    /// effect port and cannot create, renew, or replay a native grant.
    pub fn reconcile_kept_predecessor_retirement(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptPredecessorRetirementVerifier,
    ) -> Result<KeptPredecessorRetirementHandoff, ManagedLifecycleError> {
        let initial = self.retained_retirement(principal, request_id)?;
        let (receipt, observation, _) =
            self.retirement_postcondition(principal, &initial, verifier)?;
        if initial.snapshot.state == TransactionState::Committed {
            return Ok(initial.handoff);
        }
        let verified = if initial.snapshot.state == TransactionState::Indeterminate {
            let plan = kept_adoption_postcondition_plan(actor, &initial.request, &observation)?;
            self.authority.verify_display_current_plan_without_replay(
                principal,
                &initial.request,
                &initial.snapshot,
                plan,
                observation,
            )?
        } else {
            self.authority
                .resume_verified(principal, &initial.snapshot.transaction_id)?
        };
        let current = self.retained_retirement(principal, request_id)?;
        if current.snapshot.state != TransactionState::Verified
            || current.handoff != initial.handoff
        {
            return Err(contract_error(
                "verified predecessor retirement handoff changed",
            ));
        }
        let (fresh_receipt, fresh, _) =
            self.retirement_postcondition(principal, &current, verifier)?;
        if fresh_receipt != receipt {
            return Err(contract_error(
                "verified predecessor retirement lost its Root receipt",
            ));
        }
        fresh.require_current(now_ms()?).map_err(contract_error)?;
        self.authority.commit_verified(principal, verified)?;
        let committed = self.retained_retirement(principal, request_id)?;
        let (committed_receipt, _, _) =
            self.retirement_postcondition(principal, &committed, verifier)?;
        if committed.snapshot.state != TransactionState::Committed
            || committed.handoff != initial.handoff
            || committed_receipt != receipt
        {
            return Err(contract_error(
                "committed predecessor retirement lost its live ownership proof",
            ));
        }
        Ok(committed.handoff)
    }

    pub fn archive_kept_predecessor(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptPredecessorRetirementVerifier,
        port: &mut dyn KeptPredecessorArchivalPort,
    ) -> Result<ComponentDigest, ManagedLifecycleError> {
        let retained = self.retained_retirement(principal, request_id)?;
        if retained.snapshot.state != TransactionState::Committed {
            return Err(contract_error(
                "archival requires signed committed predecessor retirement",
            ));
        }
        let material = DisplayKeptAdoptionMaterial::decode(&retained.replacement.text)
            .map_err(contract_error)?;
        let adoption = ComponentDigest::parse_hex(&retained.replacement.handoff.dispatch_digest)
            .map_err(contract_error)?;
        let (receipt, observation, boot_deadline) =
            self.retirement_postcondition(principal, &retained, verifier)?;
        let wall_deadline = observation
            .observed_at_unix_ms
            .checked_add(observation.valid_for_ms)
            .ok_or_else(|| contract_error("retirement archive window overflow"))?;
        if now_ms()? >= wall_deadline {
            return Err(contract_error(
                "retirement archive ownership evidence expired",
            ));
        }
        port.archive_kept_predecessor(VerifiedKeptPredecessorArchival {
            protection: material.protection(),
            scope: [adoption, retained.handoff.dispatch_digest, receipt],
            deadline: (wall_deadline, boot_deadline),
        })
        .map_err(contract_error)
    }

    fn retirement_postcondition(
        &self,
        principal: &AuthenticatedPrincipal,
        retained: &RetainedRetirement,
        verifier: &mut dyn IndependentKeptPredecessorRetirementVerifier,
    ) -> Result<(ComponentDigest, ObservationEnvelope, u64), ManagedLifecycleError> {
        let started = std::time::Instant::now();
        let wall = now_ms()?;
        let replacement = DisplayKeptAdoptionMaterial::decode(&retained.replacement.text)
            .map_err(contract_error)?;
        let evidence = verifier
            .observe_retired_kept_predecessor(
                principal,
                &replacement,
                &retained.replacement.handoff,
                &retained.handoff,
                retained.replacement.dispatched_at,
            )
            .map_err(contract_error)?;
        let rechecked = self.read_retirement(principal, &retained.handoff.request_id, true)?;
        let now = now_ms()?;
        if rechecked != *retained
            || evidence.root_inventory != retained.root
            || evidence.retirement_dispatch != retained.handoff.dispatch_digest
            || evidence.root_receipt == ComponentDigest::from_bytes([0; 32])
            || !evidence.protection.finished
            || evidence.protection.reservation != retained.root.reservation
            || !(wall..=now).contains(&evidence.protection.sampled_from_unix_ms)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(contract_error(
                "live predecessor retirement evidence differs or has expired",
            ));
        }
        let boot_deadline = evidence
            .protection
            .sampled_from_boot_ms
            .checked_add(2000)
            .ok_or_else(|| contract_error("retirement BOOTTIME evidence window overflow"))?;
        let mut observation = evidence.protection.protection_envelope(
            principal,
            &retained.replacement,
            &replacement,
            wall,
            now,
            true,
        )?;
        observation.resource = retained.request.resource.clone();
        observation.capability = retained.request.observation_capability.clone();
        observation.attributes.insert(
            "control.kept_predecessor_retirement.root_receipt".into(),
            ObservedValue::Text(evidence.root_receipt.to_hex()),
        );
        observation.attributes.insert(
            "control.kept_predecessor_retirement.dispatch".into(),
            ObservedValue::Text(evidence.retirement_dispatch.to_hex()),
        );
        if started.elapsed() >= Duration::from_secs(2) {
            return Err(contract_error(
                "live predecessor retirement comparison expired",
            ));
        }
        observation
            .require_current(now_ms()?)
            .map_err(contract_error)?;
        Ok((evidence.root_receipt, observation, boot_deadline))
    }
}

fn retirement_claim(
    principal: &PrincipalId,
    current: &CurrentKeptPredecessor,
    retained: &RetainedRequest,
) -> Result<RetainedRequest, ManagedLifecycleError> {
    let id = retirement_claim_key(principal, &current.root.predecessor_dispatch.to_hex())?;
    let content = format!(
        "LNKR-CLAIM:1;{};{};{};{};{}",
        retained.digest().as_str(),
        current.comparison.handoff.request_id.as_str(),
        current.comparison.handoff.dispatch_digest,
        current.root.reservation.to_hex(),
        current.root.membership.to_hex()
    );
    RetainedRequest::new(principal.clone(), id, content.into_bytes()).map_err(contract_error)
}

fn retirement_claim_key(
    principal: &PrincipalId,
    predecessor: &str,
) -> Result<RequestId, ManagedLifecycleError> {
    let owner = digest_parts(
        "linura.display.kept-predecessor-retirement-owner.v1",
        [principal.as_str().as_bytes(), predecessor.as_bytes()],
    );
    RequestId::new(format!("{CLAIM_PREFIX}{}", owner.hex())).map_err(contract_error)
}

pub(super) fn require_no_retirement_claim(
    rows: &[RetainedRequest],
    predecessor: &str,
) -> Result<(), ManagedLifecycleError> {
    for row in rows {
        let identity = row.request_id().as_str();
        if identity.starts_with(CLAIM_PREFIX)
            && row.request_id() == &retirement_claim_key(row.principal(), predecessor)?
        {
            return Err(contract_error(
                "kept predecessor already has a retirement owner claim",
            ));
        }
        if !identity.starts_with(DISPLAY_PREDECESSOR_RETIREMENT_REQUEST_PREFIX) {
            continue;
        }
        // An approved request can be stranded before its exclusive claim is
        // synchronized. Such a record also blocks a competing retirement.
        let request = crate::retained_request::decode(row)?;
        validate_request_identity(&request)?;
        if !is_display_predecessor_retirement_request(&request)
            || request.request_id != *row.request_id()
            || row.digest() != &crate::durable_authority::digest_request(&request)?
        {
            return Err(contract_error(
                "retained retirement request has another identity or purpose",
            ));
        }
        let scope = linura_provider_sdk::kept_predecessor_retirement_scope(&request.resource)
            .map_err(contract_error)?;
        if scope.original_dispatch() == predecessor {
            return Err(contract_error(
                "another retained retirement references the kept predecessor",
            ));
        }
    }
    Ok(())
}

fn require_retirement_slot(
    journal: &dyn ApprovedRequestJournal,
    row: &RetainedRequest,
) -> Result<(), ManagedLifecycleError> {
    match journal.load(row.principal(), row.request_id()) {
        Err(TransactionStoreError::NotFound) => Ok(()),
        Ok(_) => Err(contract_error(
            "kept predecessor retirement already retained",
        )),
        Err(error) => Err(contract_error(error)),
    }
}
