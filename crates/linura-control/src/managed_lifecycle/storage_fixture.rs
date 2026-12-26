//! Closed, software-only exercise of the real managed lifecycle and store.
//! Never accepts an externally supplied plan, permission, observer or actuator.
use super::fixture_key::fresh_key;
use super::*;
use crate::operation_registry::{
    STORAGE_OBSERVATION_CAPABILITY as CAP, STORAGE_PROVIDER as PROVIDER,
};
use crate::{ProposedStorageEffect, StorageOperation};
use linura_core::{
    ActorId, Capability, CapabilityId, ProviderId, SemanticReason, SessionEpoch, SupportLevel,
};
use linura_observation::{
    ObservationAuthority, ObservationEnvelope, ObservedValue, ProviderAvailability, ProviderHealth,
};
use linura_observation_control::ObservationCoordinator;
use linura_provider_sdk::{Observer, ProviderError};
use linura_transaction::{ContentDigest, TransactionAuthorityKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

fn valid<T, E: Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| unreachable!("{e:?}"))
}
fn now() -> u64 {
    valid(
        valid(SystemTime::now().duration_since(UNIX_EPOCH))
            .as_millis()
            .try_into(),
    )
}
fn login() -> SessionEpoch {
    valid(SessionEpoch::from_resource(&valid(ResourceId::new(
        "session:epoch:abcd1234-1234-4567-89ab-0123456789ab:1000:c2:42",
    ))))
}
fn lineage(changed: bool) -> ContentDigest {
    valid(ContentDigest::new(format!(
        "sha256:{}",
        if changed { "b" } else { "c" }.repeat(64)
    )))
}
fn principal() -> AuthenticatedPrincipal {
    valid(AuthenticatedPrincipal::new("unix:uid:1000"))
}
fn actor() -> Actor {
    Actor {
        id: valid(ActorId::new("human:removable-test")),
        kind: ActorKind::Human,
        interactive: true,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    VerifierLoginChange,
    VerifierSubstitution,
    ReplyWithoutEffect,
    Normal,
    ReplyLost,
    Replacement,
    Disagreement,
    ChangedDuringReview,
    Stale,
    Incomplete,
}
#[derive(Debug)]
struct Sample {
    proposal: ProposedStorageEffect,
    case: Case,
    reads: u64,
    calls: usize,
    approvals: usize,
    replaced: bool,
    first_reopen: bool,
}
impl Sample {
    fn request(&self) -> PlanDesiredStateRequest {
        let op = self.proposal.operation();
        let mut r = PlanDesiredStateRequest {
            request_id: valid(RequestId::new("request:storage:test")),
            provider: valid(ProviderId::new(PROVIDER)),
            resource: self.proposal.resource().clone(),
            observation_capability: valid(CapabilityId::new(CAP)),
            desired_state: BTreeMap::from([(op.change_key().into(), op.desired_value().into())]),
            reason: SemanticReason {
                summary: "Exercise a fixed synthetic removable-media transaction".into(),
                intent_ids: vec![valid(linura_core::IntentId::new("intent:storage-test"))],
                requirement_ids: vec![],
                capability_ids: vec![valid(CapabilityId::new(CAP))],
            },
        };
        r.request_id = valid(managed_request_id(
            &format!("storage-{}-{}", op.index(), self.case as u8),
            &r,
        ));
        r
    }
}

#[derive(Clone, Debug)]
struct Fixture(Arc<Mutex<Sample>>);
impl Observer for Fixture {
    fn observer_id(&self) -> ProviderId {
        valid(ProviderId::new(PROVIDER))
    }
    fn observation_capabilities(&self) -> Vec<Capability> {
        vec![Capability {
            id: valid(CapabilityId::new(CAP)),
            support: SupportLevel::Supported,
            provider: Some(self.observer_id()),
            reason: None,
        }]
    }
    fn health(&self) -> ProviderHealth {
        ProviderHealth {
            provider: self.observer_id(),
            availability: ProviderAvailability::Available,
            reason: None,
        }
    }
    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError> {
        Ok(vec![valid(self.0.lock()).proposal.resource().clone()])
    }
    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let mut state = valid(self.0.lock());
        state.reads += 1;
        let op = state.proposal.operation();
        let after = state.calls == 1 && state.case != Case::ReplyWithoutEffect;
        let actual = after == (op.desired_value() == "true");
        Ok(ObservationEnvelope {
            provider: self.observer_id(),
            resource: resource.clone(),
            capability: capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now() - if state.case == Case::Stale { 1000 } else { 0 },
            valid_for_ms: 2000,
            sequence: state.reads,
            attributes: BTreeMap::from([
                (
                    "original_login".into(),
                    ObservedValue::Text(valid(login().resource_id()).as_str().into()),
                ),
                (
                    "storage_lineage".into(),
                    ObservedValue::Text(lineage(state.replaced).as_str().into()),
                ),
                (
                    "complete_scope".into(),
                    ObservedValue::Bool(state.case != Case::Incomplete),
                ),
                ("kernel_provider_agree".into(), ObservedValue::Bool(true)),
                (op.change_key().into(), ObservedValue::Bool(actual)),
            ]),
        })
    }
}
impl ManagedApprovalAuthorizer for Fixture {
    fn authorize(&self, c: &ManagedApprovalChallenge) -> Result<TrustedHumanApproval, String> {
        let mut state = valid(self.0.lock());
        state.approvals += 1;
        assert_eq!(state.approvals, 1);
        let op = state.proposal.operation();
        assert_eq!(
            c.approval_class(),
            if op == StorageOperation::Mount {
                ManagedApprovalClass::Administrator
            } else {
                ManagedApprovalClass::DestructiveAction
            }
        );
        assert_eq!(c.principal().as_str(), principal().as_str());
        assert_eq!(c.resource(), state.proposal.resource());
        assert_eq!(c.change_key(), op.change_key());
        assert_eq!(c.desired_value(), op.desired_value());
        assert!(
            TrustedHumanApproval::from_privileged_local_boundary(c.principal().clone())
                .authorize(c)
                .is_err()
        );
        state.replaced = state.case == Case::ChangedDuringReview;
        Ok(TrustedHumanApproval::from_authorized_challenge(
            c.principal().clone(),
            c,
        ))
    }
}
impl AuthorizedEffectExecutor for Fixture {
    fn execute_authorized(&mut self, auth: AuthorizedEffect) -> Result<ExecutionOutcome, String> {
        let mut state = valid(self.0.lock());
        assert_eq!(auth.effect(), &valid(state.proposal.descriptor()));
        let expires = auth
            .storage_expiry_for(&login(), &lineage(false), now())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            auth.storage_expiry_for(&login(), &lineage(false), expires),
            None
        );
        assert_eq!(
            auth.storage_expiry_for(&login(), &lineage(true), now()),
            None
        );
        state.calls += 1;
        assert_eq!(state.calls, 1);
        if !matches!(state.case, Case::Normal | Case::ReplyWithoutEffect) {
            return Err("lost storage reply".into());
        }
        Ok(ExecutionOutcome {
            disposition: ExecutionDisposition::Dispatched,
            dispatch_digest: auth.binding().dispatch_digest,
            detail: "software dispatch".into(),
        })
    }
}
#[derive(Debug)]
struct LiveOnly;
impl IndependentManagedVerifier for LiveOnly {
    fn verify_effect(&mut self, _: &EffectDescriptor) -> Result<VerificationOutcome, String> {
        unreachable!("recovery must never use live-only verification")
    }
}

impl IndependentManagedVerifier for Fixture {
    fn verify_recovered_storage(
        &mut self,
        effect: &EffectDescriptor,
    ) -> Result<crate::RecoveredStorageObservation, String> {
        let outcome = self.verify_effect(effect)?;
        let state = valid(self.0.lock());
        Ok(crate::RecoveredStorageObservation {
            epoch: if state.first_reopen && state.case == Case::VerifierLoginChange {
                valid(SessionEpoch::from_resource(&valid(ResourceId::new(
                    "session:epoch:abcd1234-1234-4567-89ab-0123456789ab:1000:c2:43",
                ))))
            } else {
                login()
            },
            lineage: lineage(state.first_reopen && state.case == Case::VerifierSubstitution),
            outcome,
        })
    }

    fn verify_effect(&mut self, effect: &EffectDescriptor) -> Result<VerificationOutcome, String> {
        let state = valid(self.0.lock());
        assert_eq!(effect, &valid(state.proposal.descriptor()));
        assert_eq!(state.calls, 1);
        Ok(VerificationOutcome {
            disposition: if state.case == Case::ReplyWithoutEffect {
                VerificationDisposition::NotSatisfied
            } else if state.case == Case::Disagreement && state.replaced {
                VerificationDisposition::Inconclusive
            } else {
                VerificationDisposition::Satisfied
            },
            detail: "software readback".into(),
        })
    }
}

/// Reopens a caller-supplied persistence adapter with a private ephemeral
/// key. The only effect implementation is the in-process recording fixture.
pub fn qualify_storage_restart<S, J>(
    mut open: impl FnMut(linura_transaction::TransactionAuthorityVerifier) -> (S, J),
) where
    S: TransactionStore,
    J: ApprovedRequestJournal + 'static,
{
    let key = fresh_key();
    for op in StorageOperation::ALL {
        let proposal = valid(ProposedStorageEffect::new(op, &"a".repeat(64)));
        for case in [
            Case::Stale,
            Case::Incomplete,
            Case::ChangedDuringReview,
            Case::Normal,
            Case::ReplyLost,
            Case::VerifierLoginChange,
            Case::VerifierSubstitution,
            Case::ReplyWithoutEffect,
            Case::Replacement,
            Case::Disagreement,
        ] {
            let fixture = Fixture(Arc::new(Mutex::new(Sample {
                proposal: proposal.clone(),
                case,
                reads: 0,
                calls: 0,
                approvals: 0,
                replaced: false,
                first_reopen: false,
            })));
            let request = valid(fixture.0.lock()).request();
            let id = TransactionId::for_namespace(
                &valid(PrincipalId::new(principal().as_str())),
                &request.request_id,
            );
            for phase in 0..3 {
                let (signer, verifier) = valid(TransactionAuthorityKey::new(key.clone())).split();
                let (store, journal) = open(verifier);
                valid(store.integrity_check());
                valid(journal.integrity_check());
                if phase != 0 {
                    let snapshot = valid(store.snapshot(&id));
                    assert_eq!(snapshot.current_generation, 0);
                    if case == Case::Normal || (case == Case::ReplyLost && phase == 2) {
                        assert_eq!(snapshot.state, TransactionState::Committed);
                        valid(store.verified_handoff_digest(&snapshot));
                    } else {
                        assert_eq!(snapshot.state, TransactionState::Indeterminate);
                        if phase == 1 && case != Case::ReplyWithoutEffect {
                            valid(store.indeterminate_handoff_digest(&snapshot));
                        } else {
                            assert!(store.indeterminate_handoff_digest(&snapshot).is_err());
                        }
                    }
                }
                let mut coordinator = ObservationCoordinator::new();
                valid(coordinator.register_observer(Box::new(fixture.clone())));
                let mut control = valid(
                    valid(ManagedLifecycleControl::new(
                        PlanPreviewControl::new(coordinator),
                        store,
                        signer,
                    ))
                    .with_request_journal(Box::new(journal)),
                );
                let converge = |control: &mut ManagedLifecycleControl<S>, who| {
                    control.converge_storage(
                        who,
                        actor(),
                        request.clone(),
                        &fixture,
                        &mut fixture.clone(),
                        &mut fixture.clone(),
                    )
                };
                if phase == 0 {
                    assert!(matches!(
                        converge(&mut control, principal()),
                        Err(ManagedLifecycleError::UnsupportedEffect(_))
                    ));
                    assert_eq!(valid(fixture.0.lock()).reads, 0);
                }
                let mut registry = valid(trusted_builtin_operation_registry());
                valid(
                    registry.register(op.proposed_descriptor().unwrap_or_else(|| unreachable!())),
                );
                control.operation_semantics =
                    OperationSemanticsControl::from_trusted_registry(registry);
                if phase == 0 {
                    assert!(
                        converge(
                            &mut control,
                            valid(AuthenticatedPrincipal::new("unix:uid:1001"))
                        )
                        .is_err()
                    );
                    assert_eq!(valid(fixture.0.lock()).approvals, 0);
                }
                if phase != 0 {
                    let mut state = valid(fixture.0.lock());
                    // Restore matching facts on the second restart. An earlier
                    // conflict must not be erased by that later agreement.
                    state.first_reopen = phase == 1;
                    state.replaced = state.first_reopen
                        && matches!(case, Case::Replacement | Case::Disagreement);
                }
                let result = if phase == 1 {
                    if case == Case::ReplyLost {
                        assert!(matches!(
                            control.recover_storage_without_replay(
                                principal(),
                                actor(),
                                &request.request_id,
                                &mut LiveOnly
                            ),
                            Err(ManagedLifecycleError::Verification(_))
                        ));
                    }
                    control.recover_storage_without_replay(
                        principal(),
                        actor(),
                        &request.request_id,
                        &mut fixture.clone(),
                    )
                } else {
                    converge(&mut control, principal())
                };
                if matches!(
                    case,
                    Case::Incomplete | Case::Stale | Case::ChangedDuringReview
                ) {
                    assert!(result.is_err());
                    let state = valid(fixture.0.lock());
                    assert_eq!(
                        state.approvals,
                        usize::from(case == Case::ChangedDuringReview)
                    );
                    assert_eq!(state.calls, 0);
                    break;
                }
                if case == Case::ReplyWithoutEffect {
                    if phase == 0 {
                        assert!(
                            matches!(
                                result,
                                Err(ManagedLifecycleError::VerificationNotSatisfied(_))
                            ),
                            "{result:?}"
                        );
                    } else {
                        assert!(result.is_err());
                    }
                } else if phase == 0 && case != Case::Normal {
                    assert!(
                        matches!(&result, Err(ManagedLifecycleError::Executor(_))),
                        "{result:?}"
                    );
                } else if matches!(
                    case,
                    Case::Replacement
                        | Case::Disagreement
                        | Case::VerifierSubstitution
                        | Case::VerifierLoginChange
                ) {
                    assert!(result.is_err());
                } else {
                    let receipt = valid(result);
                    assert_eq!(receipt.transaction_id, id.as_str());
                    assert_eq!(receipt.stages.len(), 11);
                    assert_eq!(receipt.recovered, phase != 0);
                    assert_eq!(receipt.dispatch_digest.is_none(), phase != 0);
                    assert_eq!(receipt.change_key, op.change_key());
                    assert_eq!(receipt.desired_value, op.desired_value());
                }
                assert_eq!(valid(fixture.0.lock()).calls, 1);
                assert_eq!(valid(fixture.0.lock()).approvals, 1);
            }
        }
    }
}
