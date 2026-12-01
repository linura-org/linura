//! Predecessor reference comparisons and retirement authority over a live replacement.
use super::*;
use crate::operation_registry::{
    DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY, DISPLAY_PREDECESSOR_RETIREMENT_KEY,
};
use linura_transaction::{
    MAX_RETAINED_INVENTORY_BYTES, MAX_RETAINED_INVENTORY_RECORDS, digest_parts,
};

mod retirement;
pub use retirement::{
    AuthorizedKeptPredecessorRetirement, IndependentKeptPredecessorRetirementVerifier,
    KeptPredecessorArchivalPort, KeptPredecessorRetirementApproval,
    KeptPredecessorRetirementAuthorizer, KeptPredecessorRetirementEvidence,
    KeptPredecessorRetirementHandoff, KeptPredecessorRetirementPort,
    KeptPredecessorRetirementRequest, VerifiedKeptPredecessorArchival,
};

/// The exact signed predecessor and independently checked inventories that
/// a separate retirement review would have to approve. This is a comparison
/// identity. It carries no approval or effect permit.
#[derive(Debug, Eq, PartialEq)]
pub struct KeptPredecessorComparison {
    pub handoff: KeptDisplayAdoptionHandoff,
    pub review_subject: ContentDigest,
}

/// Non-executable canonical plan and its single administrator challenge.
#[derive(Debug)]
pub struct KeptPredecessorRetirementReview {
    pub comparison: KeptPredecessorComparison,
    pub plan: linura_planner::ReconciliationPlan,
    pub challenge: ManagedApprovalChallenge,
}

struct CurrentKeptPredecessor {
    comparison: KeptPredecessorComparison,
    observation: ObservationEnvelope,
    history: KeptAdoptionHistory,
    root: KeptAdoptionCheckpointInventory,
    journal_membership: ContentDigest,
    sampled_from_boot_ms: u64,
    started: std::time::Instant,
}

impl CurrentKeptPredecessor {
    fn require_current(&self, now: u64) -> Result<(), ManagedLifecycleError> {
        if self.started.elapsed() >= Duration::from_secs(2) {
            return Err(contract_error("kept predecessor comparison window expired"));
        }
        self.observation
            .require_current(now)
            .map_err(contract_error)
    }
}

/// Created solely from a live comparison in Control. The durable review
/// engine consumes this value to classify the same canonical plan as policy.
pub(crate) struct CheckedKeptPredecessorPlan {
    principal: AuthenticatedPrincipal,
    request: PlanDesiredStateRequest,
    plan: linura_planner::ReconciliationPlan,
    observation: ObservationEnvelope,
}

impl CheckedKeptPredecessorPlan {
    pub(crate) fn into_parts(
        self,
    ) -> (
        AuthenticatedPrincipal,
        PlanDesiredStateRequest,
        linura_planner::ReconciliationPlan,
        ObservationEnvelope,
    ) {
        (self.principal, self.request, self.plan, self.observation)
    }
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    /// Compare the complete sealed request inventory across a fresh read of
    /// the committed replacement's actual protection. This verifies the
    /// kept-adoption claim on the predecessor and refuses any additional kept
    /// adoption that references the same checkpoint, including orphans.
    pub fn verify_kept_predecessor_claims(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<KeptPredecessorComparison, ManagedLifecycleError> {
        self.current_kept_predecessor(principal, request_id, verifier)
            .map(|current| current.comparison)
    }

    /// Derive a separate retirement review from signed kept intent and a
    /// fresh, independently verified predecessor/reference comparison.
    pub fn review_kept_predecessor_retirement(
        &self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        operation_id: &str,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<KeptPredecessorRetirementReview, ManagedLifecycleError> {
        require_interactive_retirement(&actor, operation_id)?;
        let current = self.current_kept_predecessor(principal, request_id, verifier)?;
        let (request, candidate) =
            self.kept_predecessor_candidate(principal, actor, operation_id, &current)?;
        let challenge = ManagedApprovalChallenge::from_candidate(&candidate, &request)?;
        current.require_current(now_ms()?)?;
        Ok(KeptPredecessorRetirementReview {
            comparison: current.comparison,
            plan: candidate.plan().clone(),
            challenge,
        })
    }

    fn kept_predecessor_candidate(
        &self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        operation_id: &str,
        current: &CurrentKeptPredecessor,
    ) -> Result<(PlanDesiredStateRequest, DurableAuthorityCandidate), ManagedLifecycleError> {
        let mut observation = current.observation.clone();
        let mut reason = current.history.request.reason.clone();
        let scope = observation
            .resource
            .as_str()
            .strip_prefix("display:adopt-kept:")
            .ok_or_else(|| contract_error("kept predecessor comparison resource differs"))?;
        observation.resource = ResourceId::new(format!(
            "{}{scope}",
            linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_RESOURCE_PREFIX,
        ))
        .map_err(contract_error)?;
        observation.capability =
            CapabilityId::new(DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY).map_err(contract_error)?;
        observation.attributes.insert(
            DISPLAY_PREDECESSOR_RETIREMENT_KEY.into(),
            ObservedValue::Text("retained".into()),
        );
        reason.summary = "Retire the predecessor references and preserve the adopted display layout and its recovery protection".into();
        let request = PlanDesiredStateRequest {
            request_id: RequestId::new(format!(
                "{DISPLAY_PREDECESSOR_RETIREMENT_REQUEST_PREFIX}{operation_id}"
            ))
            .map_err(contract_error)?,
            provider: observation.provider.clone(),
            resource: observation.resource.clone(),
            observation_capability: observation.capability.clone(),
            desired_state: BTreeMap::from([(
                DISPLAY_PREDECESSOR_RETIREMENT_KEY.into(),
                format!(
                    "{}{}",
                    linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX,
                    current.comparison.review_subject.hex(),
                ),
            )]),
            reason,
        };
        validate_request_identity(&request)?;
        let planning_observation = PlanningObservation {
            provider: observation.provider.clone(),
            resource: observation.resource.clone(),
            observation_capability: observation.capability.clone(),
            authority: observation.authority.as_str().into(),
            evidence_id: observation.evidence_id(),
            freshness: PlanningFreshness::Current,
            attributes: BTreeMap::from([(
                DISPLAY_PREDECESSOR_RETIREMENT_KEY.into(),
                "retained".into(),
            )]),
        };
        let plan = DeterministicPlanner
            .plan_resource(
                request.request_id.clone(),
                actor,
                DesiredResource {
                    provider: request.provider.clone(),
                    resource: request.resource.clone(),
                    observation_capability: request.observation_capability.clone(),
                    state: request.desired_state.clone(),
                    reason: request.reason.clone(),
                },
                &planning_observation,
            )
            .map_err(contract_error)?;
        let floor = self.registered_managed_risk_floor(&request)?;
        let candidate = DurableAuthorityControl::<S>::review_kept_predecessor_retirement(
            CheckedKeptPredecessorPlan {
                principal: principal.clone(),
                request: request.clone(),
                plan,
                observation,
            },
            floor,
        )?;
        self.validate_registered_managed_candidate(&candidate)?;
        if effect_from_candidate(&candidate)? != effect_from_request(&request)? {
            return Err(contract_error(
                "retirement review differs from the exact managed effect",
            ));
        }
        Ok((request, candidate))
    }

    fn current_kept_predecessor(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<CurrentKeptPredecessor, ManagedLifecycleError> {
        let (history, before) = {
            let checked = self.checked_display_history()?;
            let history = self
                .retained_kept_display_adoption_handoff_checked(&checked, principal, request_id)?;
            if history.snapshot.state != TransactionState::Committed {
                return Err(contract_error("kept replacement has no signed commitment"));
            }
            let inventory = kept_predecessor_inventory(checked.journal, &history, &[])?;
            (history, inventory)
        };
        let material =
            DisplayKeptAdoptionMaterial::decode(&history.text).map_err(contract_error)?;
        let digest = crate::durable_authority::digest_request(&history.request)?;
        let dispatch = history.handoff.dispatch_digest.as_str();
        let root = verifier
            .observe_root_reference_inventory(&material, dispatch)
            .map_err(contract_error)?;
        let predecessor =
            ComponentDigest::parse_hex(material.release().lineage().original_dispatch)
                .map_err(contract_error)?;
        if root.predecessor_dispatch != predecessor
            || root.membership == ComponentDigest::from_bytes([0; 32])
        {
            return Err(contract_error(
                "Root inventory refers to another predecessor",
            ));
        }
        let comparison_started = std::time::Instant::now();
        let (evidence, live) =
            self.observe_kept_adoption_with_recheck(principal, &history, verifier, |verifier| {
                thread::scope(|workers| {
                    let material = &material;
                    let native = workers.spawn(move || {
                        verifier.observe_root_reference_inventory(material, dispatch)
                    });
                    let checked = self.checked_display_history()?;
                    let current = self.retained_kept_display_adoption_handoff_checked(
                        &checked, principal, request_id,
                    )?;
                    let journal = kept_predecessor_inventory(checked.journal, &current, &[])?;
                    // Release the read scope before joining the independent Root reader.
                    drop(checked);
                    let after = native
                        .join()
                        .map_err(|_| contract_error("Root reference inventory reader failed"))?
                        .map_err(contract_error)?;
                    if current != history || journal != before || after != root {
                        return Err(contract_error(
                            "kept replacement or predecessor claim membership changed",
                        ));
                    }
                    if comparison_started.elapsed() >= Duration::from_secs(2) {
                        return Err(contract_error("kept predecessor comparison window expired"));
                    }
                    Ok(())
                })
            })?;
        if !evidence.finished || evidence.reservation != root.reservation {
            return Err(contract_error(
                "replacement protection differs from Root reference inventory",
            ));
        }
        // The subject stays stable across a fresh revalidation of the same
        // lifetime and reference set. The actual sample and clocks still
        // have to be observed again before a separate retirement can begin.
        let snapshot = &history.snapshot;
        let subject = digest_parts(
            "linura.display.kept-predecessor-retirement-subject.v1",
            [
                snapshot.principal.as_str().as_bytes(),
                snapshot.request_id.as_str().as_bytes(),
                snapshot.transaction_id.as_str().as_bytes(),
                digest.as_str().as_bytes(),
                snapshot.binding_digest.as_str().as_bytes(),
                &snapshot.current_generation.to_be_bytes(),
                &snapshot.state_version.to_be_bytes(),
                history.handoff.dispatch_digest.as_bytes(),
                material.release().lineage().original_dispatch.as_bytes(),
                material.lineage().release_dispatch.as_bytes(),
                material.protection().as_str().as_bytes(),
                root.reservation.to_hex().as_bytes(),
                root.membership.to_hex().as_bytes(),
                before.as_str().as_bytes(),
            ],
        );
        if comparison_started.elapsed() >= Duration::from_secs(2) {
            return Err(contract_error("kept predecessor comparison window expired"));
        }
        live.require_current(now_ms()?).map_err(contract_error)?;
        Ok(CurrentKeptPredecessor {
            comparison: KeptPredecessorComparison {
                handoff: history.handoff.clone(),
                review_subject: subject,
            },
            observation: live,
            history,
            root,
            journal_membership: before,
            sampled_from_boot_ms: evidence.sampled_from_boot_ms,
            started: comparison_started,
        })
    }
}

fn require_interactive_retirement(
    actor: &Actor,
    operation_id: &str,
) -> Result<(), ManagedLifecycleError> {
    validate_operation_id(operation_id)?;
    if actor.kind != ActorKind::Human || !actor.interactive {
        return Err(ManagedLifecycleError::ApprovalBoundary(
            "kept predecessor retirement requires an authenticated interactive human".into(),
        ));
    }
    Ok(())
}

fn kept_predecessor_inventory(
    journal: &dyn ApprovedRequestJournal,
    history: &KeptAdoptionHistory,
    publications: &[&RetainedRequest],
) -> Result<ContentDigest, ManagedLifecycleError> {
    let material = DisplayKeptAdoptionMaterial::decode(&history.text).map_err(contract_error)?;
    let digest = crate::durable_authority::digest_request(&history.request)?;
    let principal = &history.snapshot.principal;
    let claim = adoption_claim(principal, &material.lineage().release_request, &digest)?;
    let key = material_key(&digest)?;
    let mut rows = journal
        .retained_inventory(MAX_RETAINED_INVENTORY_RECORDS, MAX_RETAINED_INVENTORY_BYTES)
        .map_err(contract_error)?;
    // The complete sealed inventory is checked before projecting out the
    // exact publications written by this same live retirement attempt. No
    // request namespace or client-supplied selector can omit records.
    for publication in publications {
        let index = rows
            .iter()
            .position(|row| row == *publication)
            .ok_or_else(|| {
                contract_error("retirement publication is absent from the sealed inventory")
            })?;
        rows.remove(index);
    }
    require_no_other_recovery_claim(journal, &rows, principal, &material)?;
    retirement::require_no_retirement_claim(&rows, material.release().lineage().original_dispatch)?;
    kept_predecessor_claim_inventory(&rows, &claim, &key, &material)
}

fn require_no_other_recovery_claim(
    journal: &dyn ApprovedRequestJournal,
    rows: &[RetainedRequest],
    principal: &PrincipalId,
    adoption: &DisplayKeptAdoptionMaterial<'_>,
) -> Result<(), ManagedLifecycleError> {
    let protected = adoption.release().lineage().original_dispatch;
    for row in rows {
        if successor::retained_ordinary_successor_scope(journal, row)?
            .is_some_and(|scope| scope.original_dispatch() == protected)
            || finalization::retained_restoration_successor_scope(journal, row)?
                .is_some_and(|scope| scope.original_dispatch() == protected)
        {
            return Err(contract_error(
                "successor claim references the kept predecessor",
            ));
        }
        let id = row.request_id().as_str();
        let ordinary = id.starts_with(DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX);
        let restoration = id.starts_with(DISPLAY_RESTORATION_REQUEST_PREFIX);
        let finalization = id.starts_with(DISPLAY_FINALIZATION_REQUEST_PREFIX);
        if !(ordinary || restoration || finalization) {
            continue;
        }
        // These structured requests can retain a reference without a signed
        // transaction, for example after incomplete durable preparation.
        let request = crate::retained_request::decode(row)?;
        validate_public_request(&request)?;
        validate_request_identity(&request)?;
        if row.digest() != &crate::durable_authority::digest_request(&request)? {
            return Err(contract_error(
                "retained recovery reference does not match its request",
            ));
        }
        let references = if ordinary {
            let intent = crate::display_ordinary_release_intent::OrdinaryReleaseIntent::load(
                journal,
                row.principal(),
                &request,
            )?;
            let material = linura_core::DisplayOrdinaryReleaseMaterial::decode(intent.material())
                .map_err(contract_error)?;
            let predecessor = row.principal() == principal
                && row.request_id() == &adoption.lineage().release_request
                && intent.material() == adoption.release_text();
            !predecessor && material.lineage().original_dispatch == protected
        } else if restoration {
            let text = request
                .desired_state
                .get("restore_original")
                .ok_or_else(|| contract_error("retained restoration reference is unavailable"))?;
            let material =
                linura_core::DisplayRestorationMaterial::decode(text).map_err(contract_error)?;
            material.original_dispatch() == protected
        } else {
            let intent = crate::display_finalization_intent::FinalizationIntent::load(
                journal,
                row.principal(),
                &request,
            )?;
            let material = linura_core::DisplayFinalizationMaterial::decode(intent.material())
                .map_err(contract_error)?;
            material.restoration().original_dispatch() == protected
        };
        if references {
            return Err(contract_error(
                "another retained recovery request references the kept predecessor",
            ));
        }
    }
    Ok(())
}

fn kept_predecessor_claim_inventory(
    rows: &[RetainedRequest],
    claim: &RetainedRequest,
    expected_material: &RequestId,
    adoption: &DisplayKeptAdoptionMaterial<'_>,
) -> Result<ContentDigest, ManagedLifecycleError> {
    let mut comparison = BTreeMap::new();
    let mut have_claim = false;
    let mut have_material = false;
    for row in rows {
        if comparison
            .insert((row.principal(), row.request_id()), row)
            .is_some()
        {
            return Err(contract_error(
                "duplicate retained display inventory identity",
            ));
        }
        if row.principal() == claim.principal() && row.request_id() == claim.request_id() {
            if row != claim {
                return Err(contract_error(
                    "kept predecessor claim differs from signed adoption",
                ));
            }
            have_claim = true;
        }
        if row.request_id().as_str().starts_with(MATERIAL_PREFIX) {
            let text = std::str::from_utf8(row.canonical()).map_err(contract_error)?;
            let candidate = DisplayKeptAdoptionMaterial::decode(text).map_err(contract_error)?;
            if row.principal() == claim.principal() && row.request_id() == expected_material {
                if &candidate != adoption {
                    return Err(contract_error(
                        "kept predecessor material changed in inventory",
                    ));
                }
                have_material = true;
            } else if candidate.release().lineage().original_dispatch
                == adoption.release().lineage().original_dispatch
            {
                return Err(contract_error(
                    "another retained adoption references the kept predecessor",
                ));
            }
        }
    }
    if !have_claim || !have_material {
        return Err(contract_error(
            "kept predecessor claim or material missing from sealed inventory",
        ));
    }
    for row in comparison.values() {
        if let Some(digest) = row
            .canonical()
            .strip_prefix(ADOPTION_CLAIM_PREFIX.as_bytes())
        {
            let digest = ContentDigest::new(std::str::from_utf8(digest).map_err(contract_error)?)
                .map_err(contract_error)?;
            let key = material_key(&digest)?;
            let dependency = comparison
                .get(&(row.principal(), &key))
                .ok_or_else(|| contract_error("retained adoption claim has no material"))?;
            let text = std::str::from_utf8(dependency.canonical()).map_err(contract_error)?;
            let dependent = DisplayKeptAdoptionMaterial::decode(text).map_err(contract_error)?;
            if **row
                != adoption_claim(
                    row.principal(),
                    &dependent.lineage().release_request,
                    &digest,
                )?
            {
                return Err(contract_error(
                    "retained adoption claim and material disagree",
                ));
            }
        }
    }
    Ok(digest_parts(
        "linura.display.kept-predecessor-claim-inventory.v1",
        comparison.into_values().flat_map(|row| {
            [
                row.principal().as_str().as_bytes(),
                row.request_id().as_str().as_bytes(),
                row.digest().as_str().as_bytes(),
            ]
        }),
    ))
}

#[cfg(test)]
mod claim_inventory_tests {
    use super::*;

    fn value<T, E: Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| unreachable!("{error:?}"))
    }

    #[test]
    fn sealed_claim_comparison_requires_the_exact_owner_and_excludes_orphan_shares() {
        let text = include_str!(
            "../../../../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"
        )
        .trim_end();
        let material = value(DisplayKeptAdoptionMaterial::decode(text));
        let principal = value(PrincipalId::new("unix:uid:1000"));
        let digest = digest_bytes("fixture", b"exact adoption request");
        let key = value(material_key(&digest));
        let owner = value(adoption_claim(
            &principal,
            &material.lineage().release_request,
            &digest,
        ));
        let own = value(RetainedRequest::new(
            principal.clone(),
            key.clone(),
            text.as_bytes().to_vec(),
        ));
        let foreign = value(PrincipalId::new("unix:uid:1001"));
        let orphan = value(RetainedRequest::new(
            foreign.clone(),
            key.clone(),
            text.as_bytes().to_vec(),
        ));
        let orphan_claim = value(adoption_claim(
            &foreign,
            &material.lineage().release_request,
            &digest,
        ));
        let unrelated = value(RetainedRequest::new(
            foreign,
            value(RequestId::new("request:another-purpose")),
            b"retained unrelated data".to_vec(),
        ));
        let compare = |rows: &[RetainedRequest]| {
            kept_predecessor_claim_inventory(rows, &owner, &key, &material)
        };
        let initial = value(compare(&[owner.clone(), own.clone()]));
        assert_eq!(value(compare(&[own.clone(), owner.clone()])), initial);
        assert_ne!(
            value(compare(&[owner.clone(), own.clone(), unrelated])),
            initial
        );
        assert!(compare(&[owner.clone(), own.clone(), orphan]).is_err());
        assert!(compare(&[owner.clone(), own.clone(), orphan_claim]).is_err());
        assert!(compare(&[owner.clone(), own.clone(), own.clone()]).is_err());
        assert!(compare(std::slice::from_ref(&own)).is_err());
        assert!(compare(std::slice::from_ref(&owner)).is_err());
        let substitute = value(RetainedRequest::new(
            principal,
            owner.request_id().clone(),
            b"another purpose".to_vec(),
        ));
        assert!(compare(&[substitute, own]).is_err());
    }
}
