//! Closed, software-only exercise of the real managed lifecycle and store.
//! Never accepts an externally supplied plan, permission, observer or actuator.
use super::fixture_key::fresh_key;
use super::*;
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
    Unconfined,
    ChangedFence,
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
    instance: u8,
}
impl Sample {
    fn scope(&self, changed: bool) -> ContentDigest {
        let value = lineage(changed);
        if self.proposal.operation() == StorageOperation::Admit {
            self.proposal
                .admission_lineage(&login(), &value)
                .unwrap_or_else(|| unreachable!())
        } else {
            value
        }
    }

    fn request(&self) -> PlanDesiredStateRequest {
        let op = self.proposal.operation();
        let mut r = PlanDesiredStateRequest {
            request_id: valid(RequestId::new("request:storage:test")),
            provider: valid(ProviderId::new(op.provider())),
            resource: self.proposal.resource().clone(),
            observation_capability: valid(CapabilityId::new(op.capability())),
            desired_state: BTreeMap::from([(op.change_key().into(), op.desired_value().into())]),
            reason: SemanticReason {
                summary: "Exercise a fixed synthetic removable-media transaction".into(),
                intent_ids: vec![valid(linura_core::IntentId::new("intent:storage-test"))],
                requirement_ids: vec![],
                capability_ids: vec![valid(CapabilityId::new(op.capability()))],
            },
        };
        let operation_id = if matches!(op, StorageOperation::Unmount | StorageOperation::Admit) {
            format!("{:064x}", self.instance)
        } else {
            format!(
                "storage-{}-{}-{}",
                op.index(),
                self.case as u8,
                self.instance
            )
        };
        r.request_id = valid(managed_request_id(&operation_id, &r));
        r
    }
}

#[derive(Clone, Debug)]
struct Fixture(Arc<Mutex<Sample>>, StorageOperation);
impl Observer for Fixture {
    fn observer_id(&self) -> ProviderId {
        valid(ProviderId::new(self.1.provider()))
    }
    fn observation_capabilities(&self) -> Vec<Capability> {
        vec![Capability {
            id: valid(CapabilityId::new(self.1.capability())),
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
        let mut envelope = ObservationEnvelope {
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
                    ObservedValue::Text(state.scope(state.replaced).as_str().into()),
                ),
                (
                    "complete_scope".into(),
                    ObservedValue::Bool(state.case != Case::Incomplete),
                ),
                ("kernel_provider_agree".into(), ObservedValue::Bool(true)),
                (op.change_key().into(), ObservedValue::Bool(actual)),
            ]),
        };
        if op == StorageOperation::Admit {
            envelope.attributes.insert(
                "confinement_generation".into(),
                ObservedValue::Text(
                    lineage(state.replaced || state.case == Case::ChangedFence)
                        .as_str()
                        .into(),
                ),
            );
            envelope.attributes.insert(
                "probe_confined".into(),
                ObservedValue::Bool(state.case != Case::Unconfined),
            );
        }
        if op == StorageOperation::Mount && after {
            let target = valid(ProposedStorageEffect::new(
                StorageOperation::Unmount,
                &format!("{:064x}", state.instance),
            ));
            let observed = ObservedValue::Text(target.resource().as_str().into());
            envelope
                .attributes
                .insert("mounted_target".into(), observed);
        }
        Ok(envelope)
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
            if matches!(op, StorageOperation::Mount | StorageOperation::Admit) {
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
        let admission = state.proposal.operation() == StorageOperation::Admit;
        let check = |changed, time| {
            let scope = state.scope(changed);
            let generation = valid(ComponentDigest::parse_hex(&format!(
                "{:064x}",
                state.instance
            )));
            let usb = auth.admission_expiry_for(&login(), generation, &lineage(changed), time);
            assert!(
                auth.admission_expiry_for(
                    &login(),
                    ComponentDigest::from_bytes([1; 32]),
                    &lineage(changed),
                    time
                )
                .is_none()
            );
            let native = auth.storage_expiry_for(&login(), &scope, time);
            if admission {
                assert!(native.is_none());
                usb
            } else {
                assert!(usb.is_none());
                native
            }
        };
        let expires = check(false, now()).unwrap_or_else(|| unreachable!());
        assert_eq!(check(false, expires), None);
        assert_eq!(check(true, now()), None);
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
            lineage: state.scope(state.first_reopen && state.case == Case::VerifierSubstitution),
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
    let mut committed_mount: Option<RequestId> = None;
    let mut other_mount: Option<RequestId> = None;
    let mut recovered_mount: Option<RequestId> = None;
    let mut trials = Vec::new();
    for op in StorageOperation::ALL {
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
            // Each Unmount starts from its own previously committed Mount.
            // Reopen the real store and journal between both lifecycles.
            let instance = if op == StorageOperation::Unmount {
                let instance = case as u8 + 2;
                trials.push((StorageOperation::Mount, Case::Normal, instance));
                instance
            } else if op == StorageOperation::Admit {
                101 + case as u8
            } else if op == StorageOperation::Mount && case == Case::ReplyLost {
                99
            } else {
                1
            };
            trials.push((op, case, instance));
        }
    }
    trials.push((StorageOperation::Admit, Case::Unconfined, 120));
    trials.push((StorageOperation::Admit, Case::ChangedFence, 121));
    for (op, case, instance) in trials {
        let proposal = valid(ProposedStorageEffect::new(op, &format!("{instance:064x}")));
        let fixture = Fixture(
            Arc::new(Mutex::new(Sample {
                proposal: proposal.clone(),
                case,
                reads: 0,
                calls: 0,
                approvals: 0,
                replaced: false,
                first_reopen: false,
                instance,
            })),
            op,
        );
        let request = valid(fixture.0.lock()).request();
        let id = TransactionId::for_namespace(
            &valid(PrincipalId::new(principal().as_str())),
            &request.request_id,
        );
        for phase in 0..3 {
            let (signer, verifier) = valid(TransactionAuthorityKey::new(key.clone())).split();
            let (store, mut journal) = open(verifier);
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
            // Simulate interruption between index retention and signed
            // verification. Even successful observation-only recovery must
            // leave this orphan unusable on the next full database reopen.
            let interrupted =
                op == StorageOperation::Mount && case == Case::ReplyLost && phase != 0;
            let orphan = valid(ProposedStorageEffect::new(
                StorageOperation::Unmount,
                &format!("{instance:064x}"),
            ));
            if interrupted {
                let uid = valid(PrincipalId::new(principal().as_str()));
                let record = valid(crate::retained_request::mounted_record(
                    uid.clone(),
                    orphan.resource(),
                    &request.request_id,
                ));
                if phase == 1 {
                    valid(journal.retain(&record));
                } else {
                    let replacement = valid(crate::retained_request::mounted_record(
                        uid.clone(),
                        orphan.resource(),
                        &valid(RequestId::new("request:v010:storage:other")),
                    ));
                    assert!(journal.retain(&replacement).is_err());
                }
                assert_eq!(valid(journal.load(&uid, record.request_id())), record);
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
            if interrupted {
                assert!(
                    control
                        .require_mount_history(&principal(), &login(), orphan.resource())
                        .is_err()
                );
            }
            let converge = |control: &mut ManagedLifecycleControl<S>, who| {
                if op == StorageOperation::Admit {
                    return control
                        .converge_storage_admission(
                            who,
                            actor(),
                            request.clone(),
                            &fixture,
                            &mut fixture.clone(),
                            &mut fixture.clone(),
                        )
                        .map(|(receipt, history)| {
                            assert_eq!(history.is_some(), phase == 0 && case == Case::Normal);
                            if let Some(history) = history {
                                let generation =
                                    valid(ComponentDigest::parse_hex(&format!("{instance:064x}")));
                                assert!(history.matches(&login(), generation, &lineage(false)));
                                assert!(!history.matches(&login(), generation, &lineage(true)));
                                assert!(!history.matches(
                                    &login(),
                                    ComponentDigest::from_bytes([1; 32]),
                                    &lineage(false)
                                ));
                            }
                            receipt
                        });
                }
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
            valid(registry.register(op.proposed_descriptor().unwrap_or_else(|| unreachable!())));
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
            if phase == 0 && op == StorageOperation::Admit {
                assert!(managed_request_id("alternate", &request).is_err());
                let mut wrong = request.clone();
                wrong.provider = valid(ProviderId::new(StorageOperation::Mount.provider()));
                assert!(storage::project(&wrong).is_err());
                wrong = request.clone();
                wrong.desired_state = BTreeMap::from([("mounted".into(), "true".into())]);
                assert!(storage::project(&wrong).is_err());
            }
            if phase == 0 && op == StorageOperation::Unmount && case == Case::Normal {
                assert!(committed_mount.is_some() && recovered_mount.is_some());
                // Neither missing history, the current request, nor a
                // committed observation after a lost reply proves origin.
                assert!(other_mount.is_some());
                assert!(managed_request_id("alternate", &request).is_err());
                let mut relabelled = request.clone();
                relabelled.request_id = valid(RequestId::new("request:v010:storage:alternate"));
                assert!(validate_request_identity(&relabelled).is_err());
                for id in [other_mount.as_ref(), recovered_mount.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    let prior = valid(control.load_anchored_request(&principal(), id));
                    assert!(
                        control
                            .authority
                            .require_mount_origin(&principal(), &login(), &request.resource, &prior)
                            .is_err()
                    );
                }
                let absent = valid(ProposedStorageEffect::new(op, &"f".repeat(64)));
                assert!(
                    control
                        .require_mount_history(&principal(), &login(), absent.resource())
                        .is_err()
                );
                assert!(
                    control
                        .require_mount_history(
                            &valid(AuthenticatedPrincipal::new("unix:uid:1001")),
                            &login(),
                            &request.resource
                        )
                        .is_err()
                );
                let later = valid(SessionEpoch::from_resource(&valid(ResourceId::new(
                    "session:epoch:abcd1234-1234-4567-89ab-0123456789ab:1000:c2:43",
                ))));
                assert!(
                    control
                        .require_mount_history(&principal(), &later, &request.resource)
                        .is_err()
                );
                valid(control.require_mount_history(&principal(), &login(), &request.resource));
                let state = valid(fixture.0.lock());
                assert_eq!((state.calls, state.approvals), (0, 0));
            }
            if phase != 0 {
                let mut state = valid(fixture.0.lock());
                // Restore matching facts on the second restart. An earlier
                // conflict must not be erased by that later agreement.
                state.first_reopen = phase == 1;
                state.replaced =
                    state.first_reopen && matches!(case, Case::Replacement | Case::Disagreement);
            }
            if phase == 2
                && op == StorageOperation::Mount
                && matches!(case, Case::Normal | Case::ReplyLost)
            {
                // All other facts match but the mounted lifetime changed.
                valid(fixture.0.lock()).instance = 100;
                assert!(
                    control
                        .recover_storage_without_replay(
                            principal(),
                            actor(),
                            &request.request_id,
                            &mut fixture.clone()
                        )
                        .is_err()
                );
                valid(fixture.0.lock()).instance = instance;
                assert_eq!(valid(fixture.0.lock()).calls, 1);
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
                Case::Incomplete
                    | Case::Stale
                    | Case::ChangedDuringReview
                    | Case::Unconfined
                    | Case::ChangedFence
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
                if op == StorageOperation::Mount && phase == 2 {
                    match case {
                        Case::Normal => {
                            other_mount = committed_mount.replace(request.request_id.clone());
                        }
                        Case::ReplyLost => recovered_mount = Some(request.request_id.clone()),
                        _ => unreachable!(),
                    }
                }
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
