//! Level A only: proposed backlight data through the canonical planner, policy
//! and a recording transaction-store port. Process reconstruction is simulated;
//! this is not SQLite crash/durability, native execution or physical evidence.
//! The live managed route stays unregistered; concrete persistence remains an
//! adapter/composition concern, covered separately by inherited qualification.

use super::*;
use crate::durable_authority::TrustedRiskFloor;
use crate::{
    DurableAuthorityControl, DurableAuthorityError, DurableRecoveryOutcome,
    PolicyAuthenticatedApprover,
};
use linura_core::{ApprovalRequestId, RiskClass};
use linura_policy::{ApprovalClass, PolicyDecision};
use linura_transaction::{
    AbortRequest, AuthorityBinding, CommitRequest, CommittedStateMaterial, ContentDigest,
    HandoffCommit, HandoffRequest, PrepareOutcome, RecoveryAnchor, RecoveryOutcome,
    RecoveryRequest, RecoveryResolution, TransactionAuthorityVerifier, TransactionId,
    TransactionSnapshot, TransactionState, TransactionStore, TransactionStoreError,
    VerifiedCommitMaterial,
};
use std::collections::BTreeSet;

fn floor() -> TrustedRiskFloor {
    TrustedRiskFloor::new(
        RiskClass::SecuritySensitive,
        "test.backlight.managed-risk-floor",
    )
}

// This spy records Control's signed decisions; it deliberately refuses any
// IntendedEffectAbsent/reprepare resolution instead of implementing that path.
// It is not a persistence engine or a substitute for SQLite qualification.
#[derive(Debug, Default)]
struct Stored {
    binding: Option<AuthorityBinding>,
    snapshot: Option<TransactionSnapshot>,
    verified: Option<VerifiedCommitMaterial>,
    spend: Option<(u64, ContentDigest)>,
    handoffs: usize,
    lose_ack: bool,
    substitute_ack: bool,
    suppress_spend: bool,
    reprepares: usize,
}

#[derive(Debug)]
struct RecordingStore {
    shared: Arc<Mutex<Stored>>,
    verifier: TransactionAuthorityVerifier,
}

impl TransactionStore for RecordingStore {
    fn prepare(
        &mut self,
        binding: &AuthorityBinding,
    ) -> Result<PrepareOutcome, TransactionStoreError> {
        let mut stored = valid(self.shared.lock());
        if stored.snapshot.is_some() {
            return Err(TransactionStoreError::IdempotencyConflict);
        }
        let snapshot = TransactionSnapshot {
            transaction_id: binding.transaction_id(),
            principal: binding.principal().clone(),
            request_id: binding.request_id().clone(),
            current_generation: 0,
            state_version: 1,
            state: TransactionState::Prepared,
            binding_digest: binding.digest().clone(),
        };
        stored.binding = Some(binding.clone());
        stored.snapshot = Some(snapshot.clone());
        Ok(PrepareOutcome::Created(snapshot))
    }
    fn handoff(
        &mut self,
        request: &HandoffRequest,
    ) -> Result<HandoffCommit, TransactionStoreError> {
        assert!(self.verifier.verify_handoff(request));
        let mut stored = valid(self.shared.lock());
        let snapshot = stored
            .snapshot
            .as_mut()
            .ok_or(TransactionStoreError::NotFound)?;
        assert_eq!(snapshot.state, TransactionState::Prepared);
        assert_eq!(snapshot.transaction_id, *request.transaction_id());
        assert_eq!(snapshot.state_version, request.expected_state_version());
        assert_eq!(snapshot.current_generation, request.expected_generation());
        assert_eq!(snapshot.binding_digest, *request.expected_binding_digest());
        snapshot.state = TransactionState::Indeterminate;
        snapshot.state_version += 1;
        let mut handoff = HandoffCommit {
            transaction_id: snapshot.transaction_id.clone(),
            generation: snapshot.current_generation,
            state_version: snapshot.state_version,
            binding_digest: snapshot.binding_digest.clone(),
            authority_use_digest: request.authority_use_digest().clone(),
        };
        stored.spend = Some((handoff.state_version, handoff.authority_use_digest.clone()));
        stored.handoffs += 1;
        if stored.lose_ack {
            return Err(TransactionStoreError::StateConflict);
        }
        if stored.substitute_ack {
            handoff.state_version += 1;
        }
        if stored.suppress_spend {
            stored.spend = None;
        }
        Ok(handoff)
    }
    fn recover(
        &mut self,
        request: &RecoveryRequest,
    ) -> Result<RecoveryOutcome, TransactionStoreError> {
        assert!(self.verifier.verify_recovery(request));
        let mut stored = valid(self.shared.lock());
        let snapshot = stored
            .snapshot
            .as_mut()
            .ok_or(TransactionStoreError::NotFound)?;
        assert_eq!(snapshot.state, TransactionState::Indeterminate);
        assert_eq!(snapshot.transaction_id, *request.transaction_id());
        assert_eq!(snapshot.state_version, request.expected_state_version());
        assert_eq!(snapshot.current_generation, request.expected_generation());
        assert_eq!(snapshot.binding_digest, *request.expected_binding_digest());
        snapshot.state_version += 1;
        match request.resolution() {
            RecoveryResolution::Ambiguous { .. } => {
                Ok(RecoveryOutcome::StillIndeterminate(snapshot.clone()))
            }
            RecoveryResolution::ConflictingState { .. } => {
                snapshot.state = TransactionState::RecoveryBlocked;
                Ok(RecoveryOutcome::Blocked(snapshot.clone()))
            }
            RecoveryResolution::IntendedStateVerified {
                desired_state_digest,
                graph_digest,
                provenance_digest,
                ..
            } => {
                snapshot.state = TransactionState::Verified;
                let snapshot = snapshot.clone();
                stored.verified = Some(VerifiedCommitMaterial {
                    snapshot: snapshot.clone(),
                    desired_state_digest: desired_state_digest.clone(),
                    graph_digest: graph_digest.clone(),
                    provenance_digest: provenance_digest.clone(),
                });
                Ok(RecoveryOutcome::Verified(snapshot))
            }
            // Display compensation cannot resolve a brightness transaction.
            RecoveryResolution::VerifiedCompensated { .. } => {
                Err(TransactionStoreError::StateConflict)
            }
            RecoveryResolution::IntendedEffectAbsent { .. } => {
                stored.reprepares += 1;
                Err(TransactionStoreError::StateConflict)
            }
        }
    }
    fn commit(
        &mut self,
        request: &CommitRequest,
    ) -> Result<TransactionSnapshot, TransactionStoreError> {
        assert!(self.verifier.verify_commit(request));
        let mut stored = valid(self.shared.lock());
        let verified = stored
            .verified
            .as_ref()
            .ok_or(TransactionStoreError::NotFound)?;
        assert_eq!(
            verified.desired_state_digest,
            *request.desired_state_digest()
        );
        assert_eq!(verified.graph_digest, *request.graph_digest());
        assert_eq!(verified.provenance_digest, *request.provenance_digest());
        let snapshot = stored
            .snapshot
            .as_mut()
            .ok_or(TransactionStoreError::NotFound)?;
        assert_eq!(snapshot.state, TransactionState::Verified);
        assert_eq!(snapshot.transaction_id, *request.transaction_id());
        assert_eq!(snapshot.state_version, request.expected_state_version());
        assert_eq!(snapshot.current_generation, request.expected_generation());
        assert_eq!(snapshot.binding_digest, *request.expected_binding_digest());
        snapshot.state = TransactionState::Committed;
        snapshot.state_version += 1;
        Ok(snapshot.clone())
    }
    fn abort_prepared(
        &mut self,
        request: &AbortRequest,
    ) -> Result<TransactionSnapshot, TransactionStoreError> {
        let mut stored = valid(self.shared.lock());
        let snapshot = stored
            .snapshot
            .as_mut()
            .ok_or(TransactionStoreError::NotFound)?;
        assert_eq!(snapshot.state, TransactionState::Prepared);
        assert_eq!(snapshot.transaction_id, request.transaction_id);
        assert_eq!(snapshot.state_version, request.expected_state_version);
        assert_eq!(snapshot.current_generation, request.expected_generation);
        snapshot.state = TransactionState::Aborted;
        snapshot.state_version += 1;
        Ok(snapshot.clone())
    }
    fn snapshot(&self, id: &TransactionId) -> Result<TransactionSnapshot, TransactionStoreError> {
        valid(self.shared.lock())
            .snapshot
            .as_ref()
            .filter(|s| s.transaction_id == *id)
            .cloned()
            .ok_or(TransactionStoreError::NotFound)
    }
    fn recovery_anchor(&self, id: &TransactionId) -> Result<RecoveryAnchor, TransactionStoreError> {
        let snapshot = self.snapshot(id)?;
        let stored = valid(self.shared.lock());
        let binding = stored
            .binding
            .as_ref()
            .ok_or(TransactionStoreError::NotFound)?;
        Ok(RecoveryAnchor {
            snapshot,
            request_digest: binding.request_digest().clone(),
            precondition_digest: binding.precondition_digest().clone(),
        })
    }
    fn indeterminate_handoff_digest(
        &self,
        expected: &TransactionSnapshot,
    ) -> Result<ContentDigest, TransactionStoreError> {
        let stored = valid(self.shared.lock());
        if stored.snapshot.as_ref() != Some(expected)
            || expected.state != TransactionState::Indeterminate
        {
            return Err(TransactionStoreError::StateConflict);
        }
        stored
            .spend
            .as_ref()
            .filter(|(version, _)| *version == expected.state_version)
            .map(|(_, digest)| digest.clone())
            .ok_or(TransactionStoreError::StateConflict)
    }
    fn verified_handoff_digest(
        &self,
        expected: &TransactionSnapshot,
    ) -> Result<(u64, ContentDigest), TransactionStoreError> {
        let stored = valid(self.shared.lock());
        if stored.snapshot.as_ref() != Some(expected)
            || !matches!(
                expected.state,
                TransactionState::Verified | TransactionState::Committed
            )
        {
            return Err(TransactionStoreError::StateConflict);
        }
        stored
            .spend
            .clone()
            .ok_or(TransactionStoreError::StateConflict)
    }
    fn committed_state_material(
        &self,
        id: &TransactionId,
    ) -> Result<CommittedStateMaterial, TransactionStoreError> {
        let stored = valid(self.shared.lock());
        let snapshot = stored
            .snapshot
            .as_ref()
            .filter(|s| &s.transaction_id == id && s.state == TransactionState::Committed)
            .ok_or(TransactionStoreError::StateConflict)?;
        let verified = stored
            .verified
            .as_ref()
            .ok_or(TransactionStoreError::StateConflict)?;
        Ok(CommittedStateMaterial {
            snapshot: snapshot.clone(),
            desired_state_digest: verified.desired_state_digest.clone(),
            graph_digest: verified.graph_digest.clone(),
            provenance_digest: verified.provenance_digest.clone(),
        })
    }
    fn list_state_in_namespace(
        &self,
        state: TransactionState,
        prefix: &str,
        maximum: usize,
    ) -> Result<Vec<TransactionSnapshot>, TransactionStoreError> {
        if !(1..=4096).contains(&maximum)
            || prefix.is_empty()
            || prefix.len() > 256
            || prefix.chars().any(char::is_control)
        {
            return Err(TransactionStoreError::CapacityExceeded);
        }
        // This fixture stores at most one authenticated transaction.
        Ok(self
            .list_state(state)?
            .into_iter()
            .filter(|s| s.request_id.as_str().starts_with(prefix))
            .collect())
    }
    fn verified_commit_material(
        &self,
        id: &TransactionId,
    ) -> Result<VerifiedCommitMaterial, TransactionStoreError> {
        valid(self.shared.lock())
            .verified
            .as_ref()
            .filter(|v| v.snapshot.transaction_id == *id)
            .cloned()
            .ok_or(TransactionStoreError::NotFound)
    }
    fn list_state(
        &self,
        state: TransactionState,
    ) -> Result<Vec<TransactionSnapshot>, TransactionStoreError> {
        Ok(valid(self.shared.lock())
            .snapshot
            .iter()
            .filter(|s| s.state == state)
            .cloned()
            .collect())
    }
    fn integrity_check(&self) -> Result<(), TransactionStoreError> {
        Ok(())
    }
}

struct Fixture {
    authority_key: Vec<u8>,
    state: Arc<Mutex<ReadState>>,
    stored: Arc<Mutex<Stored>>,
}

impl Fixture {
    fn new() -> Self {
        let authority_key = fresh_key();
        Self {
            authority_key,
            state: initial_state(),
            stored: Arc::new(Mutex::new(Stored::default())),
        }
    }

    fn open(&self) -> DurableAuthorityControl<RecordingStore> {
        let mut control = self.unenrolled();
        control.install_backlight_fixture_trust();
        control
    }

    fn unenrolled(&self) -> DurableAuthorityControl<RecordingStore> {
        let (signer, verifier) =
            valid(TransactionAuthorityKey::new(self.authority_key.clone())).split();
        let store = RecordingStore {
            shared: self.stored.clone(),
            verifier,
        };
        valid(DurableAuthorityControl::new(store, signer))
    }

    fn previews(&self) -> PlanPreviewControl {
        previews(&self.state)
    }

    fn prepare(
        &self,
        control: &mut DurableAuthorityControl<RecordingStore>,
        previews: &mut PlanPreviewControl,
    ) -> crate::PreparedDurableAuthority {
        let candidate = valid(control.candidate_with_risk_floor(
            previews,
            principal(),
            actor(),
            request(),
            floor(),
        ));
        assert!(matches!(
            candidate.review().decision(),
            PolicyDecision::RequireApproval {
                class: ApprovalClass::Administrator,
                ..
            }
        ));
        let admin = PolicyAuthenticatedApprover::new(
            valid(PrincipalId::new("unix:uid:1001")),
            ActorKind::Human,
            BTreeSet::from([ApprovalClass::Administrator]),
        );
        let evidence = valid(control.issue_approval(
            valid(ApprovalRequestId::new("approval:backlight-level-a")),
            &candidate,
            &admin,
            now_ms() / 1000 + 60,
        ));
        valid(control.prepare(candidate, Some(evidence.id().clone())))
    }
}

fn transaction() -> TransactionId {
    TransactionId::for_namespace(
        &valid(PrincipalId::new(principal().as_str())),
        &request().request_id,
    )
}

// Exercise the public durable candidate entry with the same recording store
// and observer used by the positive fixture below. No network registration.
#[test]
fn s18_network_substitution_cannot_borrow_a_qualified_durable_route() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    for field in 0..3 {
        let mut substituted = request();
        match field {
            0 => substituted.provider = valid(ProviderId::new("networkmanager")),
            1 => substituted.resource = valid(ResourceId::new("networkmanager:manager")),
            _ => {
                substituted.observation_capability =
                    valid(CapabilityId::new("networkmanager.manager.observe"))
            }
        }
        assert!(matches!(
            control.candidate(&mut previews, principal(), actor(), substituted),
            Err(DurableAuthorityError::CandidateBlocked)
        ));
    }
    let store = valid(fixture.stored.lock());
    assert!(store.binding.is_none());
    assert!(store.snapshot.is_none());
    assert_eq!(store.handoffs, 0);
}

#[test]
fn reservation_retains_the_original_plan_level_and_exclusive_authority_window() {
    use crate::backlight_contract::{BacklightReservation, ProposedBacklightChange};

    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let candidate = valid(control.candidate_with_risk_floor(
        &mut previews,
        principal(),
        actor(),
        request(),
        floor(),
    ));
    let plan = candidate.plan();
    let review = |plan: &linura_planner::ReconciliationPlan| {
        BacklightReservation::review(
            plan,
            candidate.display_checkpoint_observation(),
            RiskClass::SecuritySensitive,
            10,
            20,
        )
    };
    let reviewed = review(plan).unwrap_or_else(|| unreachable!());
    assert_eq!(reviewed.expiry_for(30, 10), Some(20));
    assert_eq!(reviewed.expiry_for(30, 19), Some(20));
    for now in [0, 9, 20, u64::MAX] {
        assert_eq!(reviewed.expiry_for(30, now), None);
    }
    assert_eq!(reviewed.expiry_for(31, 11), None);
    assert!(
        BacklightReservation::review(
            plan,
            candidate.display_checkpoint_observation(),
            RiskClass::UserState,
            10,
            20
        )
        .is_none()
    );
    assert!(
        BacklightReservation::review(
            plan,
            candidate.display_checkpoint_observation(),
            RiskClass::SecuritySensitive,
            10,
            10
        )
        .is_none()
    );
    for value in ["0", "30", "070", "4294967296"] {
        let mut changed = plan.clone();
        changed.changes[0].desired = value.into();
        assert!(review(&changed).is_none());
    }
    let mut extra = plan.clone();
    extra.changes.push(plan.changes[0].clone());
    assert!(review(&extra).is_none());
    let mut missing = plan.clone();
    missing.changes[0].current = None;
    assert!(review(&missing).is_none());

    let effect = |value| {
        valid(
            valid(ProposedBacklightChange::new(
                valid(BacklightResourceId::from_resource(&resource())),
                value,
                20,
                100,
            ))
            .effect_descriptor(),
        )
    };
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let permit = valid(control.handoff(&principal(), &mut prepared));
    let reserved = permit.backlight().unwrap_or_else(|| unreachable!());
    assert_eq!(reserved.owner(), &software::owner());
    assert_eq!(
        reserved.enrollment(),
        &software::enrollment(now_ms())
            .unwrap_or_else(|| unreachable!())
            .digest()
    );
    assert!(reserved.matches(&effect("70")));
    assert!(!reserved.matches(&effect("71")));
    let mut changed = effect("70");
    changed.provider = valid(ProviderId::new("other-provider"));
    assert!(!reserved.matches(&changed));
    assert!(reserved.expiry_for(30, now_ms()).is_some());
    assert!(reserved.expiry_for(29, now_ms()).is_none());
}

#[test]
fn reconstructed_control_aborts_prepared_backlight_before_any_attempt() {
    let fixture = Fixture::new();
    {
        let mut control = fixture.open();
        let mut previews = fixture.previews();
        let _prepared = fixture.prepare(&mut control, &mut previews);
        assert_eq!(
            valid(control.snapshot(&transaction())).state,
            TransactionState::Prepared
        );
    }
    let reopened = fixture.open();
    assert_eq!(
        valid(reopened.snapshot(&transaction())).state,
        TransactionState::Aborted
    );
}

#[test]
fn missing_or_substituted_reservation_never_yields_a_permit_or_second_attempt() {
    for fault in 0..3 {
        let fixture = Fixture::new();
        let mut control = fixture.open();
        let mut prepared = fixture.prepare(&mut control, &mut fixture.previews());
        {
            let mut store = valid(fixture.stored.lock());
            match fault {
                0 => store.lose_ack = true,
                1 => store.substitute_ack = true,
                _ => store.suppress_spend = true,
            }
        }
        assert!(control.handoff(&principal(), &mut prepared).is_err());
        assert_eq!(
            control.handoff(&principal(), &mut prepared),
            Err(DurableAuthorityError::AlreadyHandedOff)
        );
        let reopened = fixture.open();
        assert_eq!(
            valid(reopened.snapshot(&transaction())).state,
            TransactionState::Indeterminate
        );
        assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
    }
}

#[test]
fn later_match_cannot_promote_an_intervening_ambiguous_observation_after_restart() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let _spent = valid(control.handoff(&principal(), &mut prepared));
    let DurableRecoveryOutcome::StillIndeterminate(ambiguous) =
        valid(control.recover_indeterminate_without_replay(
            &mut previews,
            principal(),
            actor(),
            request(),
            floor(),
        ))
    else {
        unreachable!("original reading must leave the transaction unresolved")
    };
    drop(control);
    valid(fixture.state.lock()).native_value = 70;
    let mut reopened = fixture.open();
    assert!(
        reopened
            .recover_indeterminate_without_replay(
                &mut fixture.previews(),
                principal(),
                actor(),
                request(),
                floor()
            )
            .is_err()
    );
    assert_eq!(valid(reopened.snapshot(&transaction())), ambiguous);
    assert!(
        reopened
            .resume_verified(&principal(), &transaction())
            .is_err()
    );
    assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
    assert_eq!(valid(fixture.stored.lock()).reprepares, 0);
}

#[test]
fn retained_attempt_survives_control_reconstruction_without_repreparing_original_state() {
    let fixture = Fixture::new();
    let reserved = {
        let mut control = fixture.open();
        let mut previews = fixture.previews();
        let mut prepared = fixture.prepare(&mut control, &mut previews);
        // Reserving an attempt is not performing a native operation in this test.
        let _consumed = valid(control.handoff(&principal(), &mut prepared));
        assert_eq!(
            control.handoff(&principal(), &mut prepared),
            Err(DurableAuthorityError::AlreadyHandedOff)
        );
        valid(control.snapshot(&transaction()))
    };
    assert_eq!(reserved.state, TransactionState::Indeterminate);
    let mut reopened = fixture.open();
    let mut previews = fixture.previews();
    for _ in 0..3 {
        assert!(matches!(
            valid(reopened.recover_indeterminate_without_replay(
                &mut previews,
                principal(),
                actor(),
                request(),
                floor()
            )),
            DurableRecoveryOutcome::StillIndeterminate(_)
        ));
        let current = valid(reopened.snapshot(&transaction()));
        assert_eq!(current.state, TransactionState::Indeterminate);
        assert_eq!(current.current_generation, reserved.current_generation);
        assert_eq!(current.binding_digest, reserved.binding_digest);
        assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
        assert_eq!(valid(fixture.stored.lock()).reprepares, 0);
    }
}

#[test]
fn uncertain_desired_observation_can_verify_but_never_mint_another_dispatch() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let _consumed = valid(control.handoff(&principal(), &mut prepared));
    let spent = valid(control.snapshot(&transaction()));
    let digest = valid(control.indeterminate_handoff_digest(&spent));
    assert!(control.verified_handoff_digest(&spent).is_err());
    valid(fixture.state.lock()).native_value = 70;
    let verified = match valid(control.recover_indeterminate_without_replay(
        &mut previews,
        principal(),
        actor(),
        request(),
        floor(),
    )) {
        DurableRecoveryOutcome::Verified(verified) => verified,
        other => unreachable!("unexpected recovery {other:?}"),
    };
    assert_eq!(
        verified.snapshot().current_generation,
        prepared.snapshot().current_generation
    );
    assert_eq!(
        control.handoff(&principal(), &mut prepared),
        Err(DurableAuthorityError::AlreadyHandedOff)
    );
    assert!(control.indeterminate_handoff_digest(&spent).is_err());
    assert_eq!(
        valid(control.verified_handoff_digest(verified.snapshot())),
        (spent.state_version, digest.clone())
    );
    let snapshot = valid(control.commit_verified(&principal(), verified));
    assert_eq!(
        valid(control.verified_handoff_digest(&snapshot)),
        (spent.state_version, digest)
    );
    assert_eq!(snapshot.state, TransactionState::Committed);
    drop(control);
    assert_eq!(
        valid(fixture.open().snapshot(&transaction())).state,
        TransactionState::Committed
    );
}

#[test]
fn observer_outage_and_foreign_recovery_cannot_reset_a_consumed_attempt() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let _consumed = valid(control.handoff(&principal(), &mut prepared));
    let reserved = valid(control.snapshot(&transaction()));
    valid(fixture.state.lock()).unavailable = true;
    assert!(
        control
            .recover_indeterminate_without_replay(
                &mut previews,
                principal(),
                actor(),
                request(),
                floor()
            )
            .is_err()
    );
    assert_eq!(valid(control.snapshot(&transaction())), reserved);
    valid(fixture.state.lock()).unavailable = false;
    let mut changed = request();
    changed
        .desired_state
        .insert(NATIVE_CHANGE_KEY.into(), "71".into());
    assert!(matches!(
        control.recover_indeterminate_without_replay(
            &mut previews,
            principal(),
            actor(),
            changed,
            floor()
        ),
        Err(DurableAuthorityError::RecoveryRequestMismatch)
    ));
    assert!(
        control
            .recover_indeterminate_without_replay(
                &mut previews,
                valid(AuthenticatedPrincipal::new("unix:uid:1001")),
                actor(),
                request(),
                floor()
            )
            .is_err()
    );
    assert_eq!(valid(control.snapshot(&transaction())), reserved);
}

#[test]
fn neither_existing_nor_fresh_approval_can_reprepare_an_uncertain_backlight_attempt() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let _consumed = valid(control.handoff(&principal(), &mut prepared));
    let reserved = valid(control.snapshot(&transaction()));
    assert!(matches!(
        control.recover_indeterminate(&mut previews, principal(), actor(), request(), None),
        Err(DurableAuthorityError::AuthorityChanged)
    ));
    let admin = PolicyAuthenticatedApprover::new(
        valid(PrincipalId::new("unix:uid:1001")),
        ActorKind::Human,
        BTreeSet::from([ApprovalClass::Administrator]),
    );
    let approval = crate::FreshRecoveryApproval::new(
        valid(ApprovalRequestId::new(
            "approval:backlight-level-a:fresh-retry",
        )),
        admin,
        now_ms() / 1000 + 60,
    );
    assert!(matches!(
        control.recover_indeterminate_with_approver(
            &mut previews,
            principal(),
            actor(),
            request(),
            approval,
        ),
        Err(DurableAuthorityError::AuthorityChanged)
    ));
    assert_eq!(valid(control.snapshot(&transaction())), reserved);
    assert_eq!(valid(fixture.stored.lock()).reprepares, 0);
    assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
}

#[test]
fn changed_native_state_blocks_recovery_without_repreparing_or_dispatching() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let mut prepared = fixture.prepare(&mut control, &mut previews);
    let _consumed = valid(control.handoff(&principal(), &mut prepared));
    valid(fixture.state.lock()).native_value = 40;
    assert!(matches!(
        valid(control.recover_indeterminate_without_replay(
            &mut previews,
            principal(),
            actor(),
            request(),
            floor(),
        )),
        DurableRecoveryOutcome::Blocked(_)
    ));
    assert_eq!(
        valid(control.snapshot(&transaction())).state,
        TransactionState::RecoveryBlocked
    );
    assert_eq!(valid(fixture.stored.lock()).reprepares, 0);
    assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
}

#[test]
fn conservative_risk_review_cannot_downgrade_or_register_a_backlight_effect() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    let candidate = valid(control.candidate_with_risk_floor(
        &mut previews,
        principal(),
        actor(),
        request(),
        TrustedRiskFloor::new(RiskClass::UserState, "test.attempted-lower-floor"),
    ));
    assert_eq!(
        candidate.review().subject().prospective_risk(),
        RiskClass::SecuritySensitive
    );
    assert!(matches!(
        candidate.review().decision(),
        PolicyDecision::RequireApproval {
            class: ApprovalClass::Administrator,
            ..
        }
    ));
    let semantics = crate::OperationSemanticsControl::from_trusted_registry(valid(
        crate::operation_registry::trusted_builtin_operation_registry(),
    ));
    let id = valid(linura_core::OperationId::new(
        crate::backlight_contract::OPERATION_ID,
    ));
    assert_eq!(
        semantics.resolve_external(&id, candidate.plan()),
        Err(crate::OperationSemanticsError::UnknownOperation(id))
    );
    assert!(matches!(
        control.prepare(candidate, None),
        Err(DurableAuthorityError::MissingApproval)
    ));
    assert!(valid(fixture.stored.lock()).snapshot.is_none());
}

#[test]
fn wrong_resource_capability_and_extra_material_changes_are_not_classified() {
    let fixture = Fixture::new();
    for case in 0..3 {
        let mut control = fixture.open();
        let mut previews = fixture.previews();
        let mut changed = request();
        match case {
            0 => changed.resource = valid(ResourceId::new("backlight:physical:intel_backlight")),
            1 => {
                changed.observation_capability =
                    valid(CapabilityId::new("session.transition.observe"))
            }
            _ => {
                changed
                    .desired_state
                    .insert("subsystem".into(), "leds".into());
            }
        }
        assert!(
            control
                .candidate_with_risk_floor(&mut previews, principal(), actor(), changed, floor(),)
                .is_err()
        );
        assert!(valid(fixture.stored.lock()).snapshot.is_none());
    }
}

#[test]
fn foreign_or_root_principal_cannot_borrow_the_actor_or_resource_owner() {
    let fixture = Fixture::new();
    let mut control = fixture.open();
    let mut previews = fixture.previews();
    for identity in ["unix:uid:1001", "unix:uid:0", "uid:1000", "unix:uid:01000"] {
        assert!(matches!(
            control.candidate_with_risk_floor(
                &mut previews,
                valid(AuthenticatedPrincipal::new(identity)),
                actor(),
                request(),
                floor(),
            ),
            Err(DurableAuthorityError::CandidateBlocked)
        ));
    }
    assert_eq!(valid(fixture.state.lock()).sequence, 0);
    assert!(valid(fixture.stored.lock()).snapshot.is_none());
}

mod lifecycle {
    use super::*;
    use crate::managed_lifecycle::{ManagedApprovalAuthorizer, ManagedApprovalChallenge};
    use linura_transaction::{ApprovedRequestJournal, RetainedRequest};

    #[derive(Debug, Clone, Default)]
    struct Journal(Arc<Mutex<Vec<RetainedRequest>>>);

    impl ApprovedRequestJournal for Journal {
        fn retain(&mut self, record: &RetainedRequest) -> Result<(), TransactionStoreError> {
            let mut slot = valid(self.0.lock());
            if slot.iter().any(|r| r.request_id() == record.request_id()) {
                return Err(TransactionStoreError::AuthorityRejected);
            }
            slot.push(record.clone());
            Ok(())
        }

        fn load(
            &self,
            principal: &PrincipalId,
            request: &RequestId,
        ) -> Result<RetainedRequest, TransactionStoreError> {
            valid(self.0.lock())
                .iter()
                .find(|record| record.principal() == principal && record.request_id() == request)
                .cloned()
                .ok_or(TransactionStoreError::NotFound)
        }

        fn integrity_check(&self) -> Result<(), TransactionStoreError> {
            Ok(())
        }
    }

    fn open(
        fixture: &Fixture,
        journal: &Journal,
        registered: bool,
    ) -> ManagedLifecycleControl<RecordingStore> {
        let (signer, verifier) =
            valid(TransactionAuthorityKey::new(fixture.authority_key.clone())).split();
        let store = RecordingStore {
            shared: fixture.stored.clone(),
            verifier,
        };
        let mut control = valid(
            valid(ManagedLifecycleControl::new(
                fixture.previews(),
                store,
                signer,
            ))
            .with_request_journal(Box::new(journal.clone())),
        );
        if registered {
            valid(control.install_backlight_fixture());
        }
        control
    }

    fn ports(fixture: &Fixture) -> (FixtureApproval, Executor, Verifier) {
        fixture_ports(&fixture.state)
    }

    #[test]
    fn backlight_local_principal_and_retained_responses_cannot_authorize() {
        #[derive(Debug, Default)]
        struct Capture(std::cell::RefCell<Option<TrustedHumanApproval>>);
        impl ManagedApprovalAuthorizer for Capture {
            fn authorize(
                &self,
                challenge: &ManagedApprovalChallenge,
            ) -> Result<TrustedHumanApproval, String> {
                let response = FixtureApproval::default().authorize(challenge)?;
                assert!(response.matches_challenge(challenge));
                assert!(response.authorize(challenge).is_err());
                self.0.replace(Some(response));
                Err("stop after review".into())
            }
        }
        let fixture = Fixture::new();
        let journal = Journal::default();
        let mut control = open(&fixture, &journal, true);
        let (_, mut executor, mut verifier) = ports(&fixture);
        let capture = Capture::default();
        let local = TrustedHumanApproval::from_privileged_local_boundary(valid(PrincipalId::new(
            principal().as_str(),
        )));
        let mut run = |authorizer: &dyn ManagedApprovalAuthorizer| {
            assert!(matches!(
                control.converge_backlight(
                    principal(),
                    actor(),
                    desired(),
                    authorizer,
                    &mut executor,
                    &mut verifier
                ),
                Err(ManagedLifecycleError::ApprovalBoundary(_))
            ));
        };
        run(&local);
        run(&capture);
        let retained = capture.0.into_inner().unwrap_or_else(|| unreachable!());
        run(&retained);
        assert!(valid(fixture.stored.lock()).snapshot.is_none());
        assert_eq!((executor.calls, verifier.1), (0, 0));
    }

    #[test]
    fn production_registry_refuses_before_observation_or_approval() {
        let fixture = Fixture::new();
        let mut control = open(&fixture, &Journal::default(), false);
        let (approval, mut executor, mut verifier) = ports(&fixture);
        assert!(matches!(
            control.converge_backlight(
                principal(),
                actor(),
                desired(),
                &approval,
                &mut executor,
                &mut verifier
            ),
            Err(ManagedLifecycleError::UnsupportedEffect(_))
        ));
        assert_eq!(valid(fixture.state.lock()).sequence, 0);
        assert_eq!((executor.calls, verifier.1), (0, 0));
        assert!(valid(fixture.stored.lock()).snapshot.is_none());
    }

    #[test]
    fn synthetic_registry_completes_all_stages_and_never_redispatches_after_restart() {
        for lost_reply in [false, true] {
            let fixture = Fixture::new();
            let journal = Journal::default();
            let mut control = open(&fixture, &journal, true);
            let (approval, mut executor, mut verifier) = ports(&fixture);
            executor.lost_reply = lost_reply;
            let result = control.converge_backlight(
                principal(),
                actor(),
                desired(),
                &approval,
                &mut executor,
                &mut verifier,
            );
            if lost_reply {
                assert!(
                    matches!(result, Err(ManagedLifecycleError::Executor(_))),
                    "{result:?}"
                );
                assert_eq!(verifier.1, 0);
            } else {
                let receipt = valid(result);
                assert_eq!(receipt.stages.len(), 11);
                assert_eq!(receipt.change_key, NATIVE_CHANGE_KEY);
                assert_eq!(receipt.desired_value, "70");
                assert_eq!(verifier.1, 2);
                assert!(!receipt.recovered);
            }
            drop(control);
            let mut restarted = open(&fixture, &journal, true);
            let mut altered = desired();
            altered
                .desired_state
                .insert(NATIVE_CHANGE_KEY.into(), "71".into());
            assert!(
                restarted
                    .converge_backlight(
                        principal(),
                        actor(),
                        altered,
                        &approval,
                        &mut executor,
                        &mut verifier
                    )
                    .is_err()
            );
            let recovered = valid(restarted.converge_backlight(
                principal(),
                actor(),
                desired(),
                &approval,
                &mut executor,
                &mut verifier,
            ));
            assert!(recovered.recovered);
            assert_eq!(recovered.stages.len(), 11);
            assert_eq!(recovered.final_state, TransactionState::Committed.as_str());
            assert!(recovered.dispatch_digest.is_none());
            assert_eq!(executor.calls, 1);
            assert_eq!(valid(fixture.stored.lock()).handoffs, 1);
            assert_eq!(valid(fixture.stored.lock()).reprepares, 0);
            valid(journal.0.lock()).clear();
            assert!(
                restarted
                    .recover_backlight_without_replay(
                        principal(),
                        actor(),
                        &desired().request_id,
                        &mut verifier
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn lost_or_replaced_baseline_blocks_recovery_before_verification() {
        for missing in [true, false] {
            let fixture = Fixture::new();
            let journal = Journal::default();
            let mut control = open(&fixture, &journal, true);
            let (approval, mut executor, mut verifier) = ports(&fixture);
            executor.lost_reply = true;
            assert!(matches!(
                control.converge_backlight(
                    principal(),
                    actor(),
                    desired(),
                    &approval,
                    &mut executor,
                    &mut verifier
                ),
                Err(ManagedLifecycleError::Executor(_))
            ));
            drop(control);
            {
                let mut records = valid(journal.0.lock());
                assert_eq!(records.len(), 2);
                let key = valid(crate::retained_request::backlight_key(&valid(
                    crate::durable_authority::digest_request(&desired()),
                )));
                let index = records
                    .iter()
                    .position(|row| row.request_id() == &key)
                    .unwrap_or_else(|| unreachable!());
                let baseline = records.remove(index);
                if !missing {
                    let mut bytes = baseline.canonical().to_vec();
                    let n = bytes.len();
                    bytes[n - 4..].copy_from_slice(&31_u32.to_be_bytes());
                    records.push(valid(RetainedRequest::new(
                        baseline.principal().clone(),
                        key,
                        bytes,
                    )));
                }
            }
            let mut reopened = open(&fixture, &journal, true);
            assert!(matches!(
                reopened.recover_backlight_without_replay(
                    principal(),
                    actor(),
                    &desired().request_id,
                    &mut verifier
                ),
                Err(ManagedLifecycleError::Authority(_))
            ));
            assert_eq!(verifier.1, 0);
            assert_eq!(executor.calls, 1);
            let store = valid(fixture.stored.lock());
            assert_eq!(
                store.snapshot.as_ref().map(|s| s.state),
                Some(TransactionState::Indeterminate)
            );
            assert_eq!(store.handoffs, 1);
            assert_eq!(store.reprepares, 0);
        }
    }

    #[test]
    fn in_window_cached_observation_cannot_verify_a_lost_acknowledgement() {
        let fixture = Fixture::new();
        let journal = Journal::default();
        let mut control = open(&fixture, &journal, true);
        let (approval, mut executor, mut verifier) = ports(&fixture);
        executor.lost_reply = true;
        assert!(matches!(
            control.converge_backlight(
                principal(),
                actor(),
                desired(),
                &approval,
                &mut executor,
                &mut verifier
            ),
            Err(ManagedLifecycleError::Executor(_))
        ));
        valid(fixture.state.lock()).cached = true;
        assert!(
            control
                .recover_backlight_without_replay(
                    principal(),
                    actor(),
                    &desired().request_id,
                    &mut verifier
                )
                .is_err()
        );
        assert_eq!(
            valid(fixture.stored.lock())
                .snapshot
                .as_ref()
                .map(|s| s.state),
            Some(TransactionState::Indeterminate)
        );
        assert_eq!(executor.calls, 1);
    }

    #[test]
    fn inconclusive_verifier_cannot_be_erased_by_a_later_matching_readback() {
        let fixture = Fixture::new();
        let journal = Journal::default();
        let mut control = open(&fixture, &journal, true);
        let (approval, mut executor, mut verifier) = ports(&fixture);
        let mut dissent = Verifier(Fixture::new().state, 0);
        assert!(matches!(
            control.converge_backlight(
                principal(),
                actor(),
                desired(),
                &approval,
                &mut executor,
                &mut dissent
            ),
            Err(ManagedLifecycleError::Indeterminate(_))
        ));
        assert_eq!(dissent.1, 1);
        assert_eq!(valid(fixture.state.lock()).native_value, 70);
        let mut restarted = open(&fixture, &journal, true);
        assert!(
            restarted
                .recover_backlight_without_replay(
                    principal(),
                    actor(),
                    &desired().request_id,
                    &mut verifier
                )
                .is_err()
        );
        assert_eq!(
            valid(fixture.stored.lock())
                .snapshot
                .as_ref()
                .map(|s| s.state),
            Some(TransactionState::Indeterminate)
        );
        assert_eq!(executor.calls, 1);
    }

    #[derive(Debug)]
    struct RotateDuringApproval(Arc<Mutex<ReadState>>);
    impl ManagedApprovalAuthorizer for RotateDuringApproval {
        fn authorize(
            &self,
            challenge: &ManagedApprovalChallenge,
        ) -> Result<TrustedHumanApproval, String> {
            assert_eq!(challenge.backlight_levels(), Some((30, 20, 100)));
            assert_eq!(challenge.backlight_scope(), Some(&software::owner()));
            valid(self.0.lock()).overrides.insert(
                "scope_digest".into(),
                ObservedValue::Text(format!("sha256:{}", "c".repeat(64))),
            );
            Ok(TrustedHumanApproval::from_authorized_challenge(
                challenge.principal().clone(),
                challenge,
            ))
        }
    }

    #[test]
    fn safety_drift_cannot_inherit_approval_or_verify_a_matching_integer() {
        for (field, value) in [
            (
                "scope_digest",
                ObservedValue::Text(format!("sha256:{}", "c".repeat(64))),
            ),
            (
                "enrollment_digest",
                ObservedValue::Text(format!("sha256:{}", "d".repeat(64))),
            ),
            ("hardware_digest", ObservedValue::Text("e".repeat(64))),
            (
                "recovery_digest",
                ObservedValue::Text(format!("sha256:{}", "f".repeat(64))),
            ),
            ("security_epoch", ObservedValue::U64(8)),
            ("secure", ObservedValue::Bool(true)),
            ("qualified_minimum", ObservedValue::U64(21)),
            ("maximum", ObservedValue::U64(101)),
            ("original_value", ObservedValue::U64(31)),
            ("display_safe", ObservedValue::Bool(false)),
            ("recovery_accessible", ObservedValue::Bool(false)),
            ("calibration_current", ObservedValue::Bool(false)),
            ("requested_value", ObservedValue::U64(69)),
        ] {
            let fixture = Fixture::new();
            let journal = Journal::default();
            let mut control = open(&fixture, &journal, true);
            let (approval, mut executor, mut verifier) = ports(&fixture);
            executor.lost_reply = true;
            assert!(matches!(
                control.converge_backlight(
                    principal(),
                    actor(),
                    desired(),
                    &approval,
                    &mut executor,
                    &mut verifier
                ),
                Err(ManagedLifecycleError::Executor(_))
            ));
            valid(fixture.state.lock())
                .overrides
                .insert(field.into(), value);
            let mut restarted = open(&fixture, &journal, true);
            assert!(
                restarted
                    .recover_backlight_without_replay(
                        principal(),
                        actor(),
                        &desired().request_id,
                        &mut verifier
                    )
                    .is_err(),
                "{field}"
            );
            assert_eq!(
                valid(fixture.stored.lock())
                    .snapshot
                    .as_ref()
                    .map(|s| s.state),
                Some(TransactionState::Indeterminate)
            );
            valid(fixture.state.lock()).overrides.clear();
            let mut later = open(&fixture, &journal, true);
            assert!(
                later
                    .recover_backlight_without_replay(
                        principal(),
                        actor(),
                        &desired().request_id,
                        &mut verifier
                    )
                    .is_err(),
                "late match after {field}"
            );
            assert_eq!(executor.calls, 1);
        }
    }

    #[test]
    fn admission_rejects_missing_safety_and_scope_rotation_at_approval() {
        for (name, value) in [
            ("hardware_digest", ObservedValue::Text("e".repeat(64))),
            (
                "recovery_digest",
                ObservedValue::Text(format!("sha256:{}", "f".repeat(64))),
            ),
            ("qualified_minimum", ObservedValue::U64(21)),
            ("security_epoch", ObservedValue::U64(0)),
            ("secure", ObservedValue::Bool(true)),
            ("qualified_minimum", ObservedValue::U64(0)),
            ("qualified_minimum", ObservedValue::U64(31)),
            ("maximum", ObservedValue::U64(69)),
            ("recovery_accessible", ObservedValue::Bool(false)),
            ("calibration_current", ObservedValue::Bool(false)),
            ("display_safe", ObservedValue::Bool(false)),
            (
                "scope_digest",
                ObservedValue::Text(ContentDigest::zero().as_str().into()),
            ),
            ("unexpected", ObservedValue::Bool(true)),
            ("requested_value", ObservedValue::U64(29)),
            ("rotate", ObservedValue::Bool(true)),
        ] {
            let fixture = Fixture::new();
            let mut control = open(&fixture, &Journal::default(), true);
            let (approval, mut executor, mut verifier) = ports(&fixture);
            let drift = RotateDuringApproval(fixture.state.clone());
            let authorizer: &dyn ManagedApprovalAuthorizer = if name == "rotate" {
                &drift
            } else {
                valid(fixture.state.lock())
                    .overrides
                    .insert(name.into(), value);
                &approval
            };
            let result = control.converge_backlight(
                principal(),
                actor(),
                desired(),
                authorizer,
                &mut executor,
                &mut verifier,
            );
            if name == "rotate" {
                assert!(
                    matches!(result, Err(ManagedLifecycleError::ApprovalBoundary(_))),
                    "{result:?}"
                );
            }
            assert!(result.is_err(), "{name}");
            assert!(valid(fixture.stored.lock()).snapshot.is_none());
            assert_eq!((executor.calls, verifier.1), (0, 0));
        }
    }
}

#[test]
fn synthetic_profile_cannot_authorize_an_ordinary_control_or_cross_its_handoff() {
    let fixture = Fixture::new();
    let mut control = fixture.unenrolled();
    let mut previews = fixture.previews();
    assert!(matches!(
        control.candidate_with_risk_floor(&mut previews, principal(), actor(), request(), floor()),
        Err(DurableAuthorityError::AuthorityChanged)
    ));
    let mut prepared = fixture.prepare(&mut fixture.open(), &mut previews);
    assert!(matches!(
        control.handoff(&principal(), &mut prepared),
        Err(DurableAuthorityError::AuthorityChanged)
    ));
    assert!(valid(fixture.stored.lock()).spend.is_none());
}
