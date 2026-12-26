//! Closed software fixture for the authority runtime's storage tests.
//! No caller-selected request, key, approval, observer or executor. Only the
//! storage adapters receive the ephemeral verifier. Control never leaves here.
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use linura_core::{
    Actor, ActorId, ActorKind, BacklightResourceId, Capability, CapabilityId, PrincipalId,
    ProviderId, RequestId, ResourceId, SemanticReason, SupportLevel,
};
use linura_observation::{
    ObservationEnvelope, ObservedValue, ProviderAvailability, ProviderHealth,
};
use linura_observation_control::ObservationCoordinator;
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::{
    EffectDescriptor, ExecutionDisposition, ExecutionOutcome, Observer, ProviderError,
    VerificationDisposition, VerificationOutcome,
};
use linura_transaction::TransactionAuthorityKey;

use crate::backlight_contract::{
    BacklightSample, NATIVE_CHANGE_KEY, OBSERVATION, PROVIDER, software,
};
use crate::managed_lifecycle::{
    AuthorizedEffect, AuthorizedEffectExecutor, IndependentManagedVerifier,
    ManagedLifecycleControl, ManagedLifecycleError, TrustedHumanApproval, managed_request_id,
};
use crate::{AuthenticatedPrincipal, PlanPreviewControl};
// Only this module can install the synthetic descriptor. The qualification
// entry never accepts an existing Control instance or a live executor.
impl<S: linura_transaction::TransactionStore> ManagedLifecycleControl<S> {
    fn install_backlight_fixture(&mut self) -> Result<(), ManagedLifecycleError> {
        let mut registry = super::trusted_builtin_operation_registry()
            .map_err(|error| ManagedLifecycleError::Contract(error.to_string()))?;
        registry
            .register(
                crate::backlight_contract::proposed_descriptor()
                    .map_err(ManagedLifecycleError::Contract)?,
            )
            .map_err(|error| ManagedLifecycleError::Contract(format!("{error:?}")))?;
        self.authority.install_backlight_fixture_trust();
        self.operation_semantics =
            super::OperationSemanticsControl::from_trusted_registry(registry);
        Ok(())
    }
}

fn valid<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| unreachable!("{error:?}"))
}

fn now_ms() -> u64 {
    valid(u64::try_from(
        valid(SystemTime::now().duration_since(UNIX_EPOCH)).as_millis(),
    ))
}

fn resource() -> ResourceId {
    valid(software::target().resource_id())
}

fn principal() -> AuthenticatedPrincipal {
    valid(AuthenticatedPrincipal::new("unix:uid:1000"))
}

fn actor() -> Actor {
    Actor {
        id: valid(ActorId::new("human:backlight-level-a")),
        kind: ActorKind::Human,
        interactive: true,
    }
}

fn request() -> PlanDesiredStateRequest {
    PlanDesiredStateRequest {
        request_id: valid(RequestId::new("request:backlight-level-a:one-attempt")),
        provider: valid(ProviderId::new(PROVIDER)),
        resource: resource(),
        observation_capability: valid(CapabilityId::new(OBSERVATION)),
        desired_state: BTreeMap::from([(NATIVE_CHANGE_KEY.into(), "70".into())]),
        reason: SemanticReason {
            summary: "Exercise observe-only recovery without native execution".into(),
            intent_ids: vec![valid(linura_core::IntentId::new(
                "intent:backlight-level-a",
            ))],
            requirement_ids: vec![],
            capability_ids: vec![valid(CapabilityId::new(OBSERVATION))],
        },
    }
}

#[derive(Debug)]
struct ReadState {
    native_value: u32,
    sequence: u64,
    unavailable: bool,
    cached: bool,
    overrides: BTreeMap<String, ObservedValue>,
}

#[derive(Debug)]
struct SyntheticObserver(Arc<Mutex<ReadState>>);

impl Observer for SyntheticObserver {
    fn observer_id(&self) -> ProviderId {
        valid(ProviderId::new(PROVIDER))
    }
    fn observation_capabilities(&self) -> Vec<Capability> {
        vec![Capability {
            id: valid(CapabilityId::new(OBSERVATION)),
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
        Ok(vec![resource()])
    }
    fn observe_authoritative(
        &self,
        target: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let mut state = valid(self.0.lock());
        if state.unavailable {
            return Err(ProviderError::Unavailable(
                "injected observer outage".into(),
            ));
        }
        state.sequence += 1;
        // A synthetic fixture exercising the adapter's exact schema. This
        // does not sample a native API or establish hardware qualification.
        let observed = now_ms() - if state.cached { 1000 } else { 0 };
        let enrollment = software::enrollment(observed).unwrap_or_else(|| unreachable!());
        let recovery = enrollment
            .observe_recovery(observed)
            .unwrap_or_else(|| unreachable!());
        let mut observation = enrollment
            .observation(
                BacklightSample {
                    target: valid(BacklightResourceId::from_resource(target)),
                    hardware: software::hardware(),
                    owner: software::owner(),
                    scope: valid(linura_transaction::ContentDigest::new(format!(
                        "sha256:{}",
                        "b".repeat(64)
                    ))),
                    original: 30,
                    actual: state.native_value,
                    requested: state.native_value,
                    maximum: 100,
                    observed_at_unix_ms: observed,
                    expires_at_unix_ms: observed + 2000,
                    sequence: state.sequence,
                },
                &recovery,
            )
            .ok_or_else(|| ProviderError::Unavailable("invalid synthetic profile".into()))?;
        observation.capability = capability.clone();
        observation.attributes.extend(state.overrides.clone());
        Ok(observation)
    }
}

fn desired() -> PlanDesiredStateRequest {
    let mut request = request();
    request.request_id = valid(managed_request_id("one-attempt", &request));
    request
}

#[derive(Debug)]
struct Executor {
    state: Arc<Mutex<ReadState>>,
    calls: usize,
    lost_reply: bool,
}

impl AuthorizedEffectExecutor for Executor {
    fn execute_authorized(
        &mut self,
        authorization: AuthorizedEffect,
    ) -> Result<ExecutionOutcome, String> {
        self.calls += 1;
        assert_eq!(self.calls, 1);
        assert_eq!(authorization.backlight_bounds(), Some((20, 100)));
        assert!(authorization.backlight_expiry_for(30, now_ms()).is_some());
        let change = valid(
            crate::backlight_contract::ProposedBacklightChange::from_effect(
                authorization.effect(),
                20,
                100,
            ),
        );
        assert_eq!(change.native_value(), 70);
        valid(self.state.lock()).native_value = change.native_value();
        if self.lost_reply {
            return Err("lost acknowledgement".into());
        }
        Ok(ExecutionOutcome {
            disposition: ExecutionDisposition::Dispatched,
            dispatch_digest: authorization.binding().dispatch_digest,
            detail: "fixture dispatch".into(),
        })
    }
}

#[derive(Debug)]
struct Verifier(Arc<Mutex<ReadState>>, usize);
impl IndependentManagedVerifier for Verifier {
    fn verify_recovered_backlight(
        &mut self,
        effect: &EffectDescriptor,
        original: u32,
    ) -> Result<VerificationOutcome, String> {
        assert_eq!(original, 30);
        self.verify_effect(effect)
    }
    fn verify_effect(&mut self, effect: &EffectDescriptor) -> Result<VerificationOutcome, String> {
        self.1 += 1;
        let expected =
            valid(crate::backlight_contract::ProposedBacklightChange::from_effect(effect, 20, 100));
        let state = valid(self.0.lock());
        Ok(VerificationOutcome {
            disposition: if state.native_value == expected.native_value() && !state.unavailable {
                VerificationDisposition::Satisfied
            } else {
                VerificationDisposition::Inconclusive
            },
            detail: "fixture observation".into(),
        })
    }
}

// A challenge-specific authorizer private to this fixed software panel.
// No locally minted principal-only approval can answer a backlight review.
#[derive(Debug, Default)]
struct FixtureApproval(std::cell::Cell<bool>);

impl super::ManagedApprovalAuthorizer for FixtureApproval {
    fn authorize(
        &self,
        challenge: &super::ManagedApprovalChallenge,
    ) -> Result<TrustedHumanApproval, String> {
        if self.0.replace(true)
            || challenge.principal().as_str() != principal().as_str()
            || challenge.approval_class() != super::ManagedApprovalClass::Administrator
            || challenge.resource() != &resource()
            || challenge.backlight_scope() != Some(&software::owner())
            || challenge.backlight_levels() != Some((30, 20, 100))
            || challenge.change_key() != NATIVE_CHANGE_KEY
            || challenge.desired_value() != "70"
        {
            return Err("wrong or repeated software panel challenge".into());
        }
        Ok(TrustedHumanApproval::from_authorized_challenge(
            challenge.principal().clone(),
            challenge,
        ))
    }
}

fn fixture_ports(state: &Arc<Mutex<ReadState>>) -> (FixtureApproval, Executor, Verifier) {
    (
        FixtureApproval::default(),
        Executor {
            state: state.clone(),
            calls: 0,
            lost_reply: false,
        },
        Verifier(state.clone(), 0),
    )
}

fn fresh_key() -> Vec<u8> {
    let mut authority_key = Vec::with_capacity(32);
    let read = valid(
        valid(std::fs::File::open("/dev/urandom"))
            .take(32)
            .read_to_end(&mut authority_key),
    );
    assert_eq!(read, 32);
    authority_key
}

fn initial_state() -> Arc<Mutex<ReadState>> {
    Arc::new(Mutex::new(ReadState {
        native_value: 30,
        sequence: 0,
        unavailable: false,
        cached: false,
        overrides: BTreeMap::new(),
    }))
}

fn previews(state: &Arc<Mutex<ReadState>>) -> PlanPreviewControl {
    let mut coordinator = ObservationCoordinator::new();
    valid(coordinator.register_observer(Box::new(SyntheticObserver(state.clone()))));
    PlanPreviewControl::new(coordinator)
}

/// Reopen an independently provisioned transaction store and request journal
/// after losing the executor response. Exercise the real Control orchestration
/// with a synthetic panel. The fixture never accepts or exports authority.
#[cfg(feature = "s21-backlight-storage-fixture")]
pub fn qualify_backlight_storage<S, J>(
    mut storage: impl FnMut(linura_transaction::TransactionAuthorityVerifier) -> (S, J),
) where
    S: linura_transaction::TransactionStore,
    J: linura_transaction::ApprovedRequestJournal + 'static,
{
    let key = fresh_key();
    for disagreement in [false, true] {
        let mut request = desired();
        if disagreement {
            request.request_id = valid(managed_request_id("disagreement", &request));
        }
        let state = initial_state();
        let (approval, mut executor, mut verifier) = fixture_ports(&state);
        executor.lost_reply = true;
        let principal_id = valid(PrincipalId::new(principal().as_str()));
        let transaction =
            linura_transaction::TransactionId::for_namespace(&principal_id, &request.request_id);
        for phase in 0..3 {
            let (signer, store_verifier) = valid(TransactionAuthorityKey::new(key.clone())).split();
            let (store, journal) = storage(store_verifier);
            valid(store.integrity_check());
            valid(journal.integrity_check());
            if phase != 0 {
                use linura_transaction::TransactionState;
                let snapshot = valid(store.snapshot(&transaction));
                assert_eq!(snapshot.current_generation, 0);
                let record = valid(journal.load(&principal_id, &request.request_id));
                assert_eq!(
                    record.digest(),
                    &valid(crate::durable_authority::digest_request(&request))
                );
                if phase == 1 {
                    assert_eq!(snapshot.state, TransactionState::Indeterminate);
                    valid(store.indeterminate_handoff_digest(&snapshot));
                } else if disagreement {
                    assert_eq!(snapshot.state, TransactionState::Indeterminate);
                    assert!(store.indeterminate_handoff_digest(&snapshot).is_err());
                } else {
                    assert_eq!(snapshot.state, TransactionState::Committed);
                    valid(store.verified_handoff_digest(&snapshot));
                }
            }
            let mut control = valid(
                valid(ManagedLifecycleControl::new(
                    previews(&state),
                    store,
                    signer,
                ))
                .with_request_journal(Box::new(journal)),
            );
            valid(control.install_backlight_fixture());
            if phase == 0 {
                let result = control.converge_backlight(
                    principal(),
                    actor(),
                    request.clone(),
                    &approval,
                    &mut executor,
                    &mut verifier,
                );
                assert!(
                    matches!(result, Err(ManagedLifecycleError::Executor(_))),
                    "{result:?}"
                );
                assert_eq!(verifier.1, 0);
            } else if disagreement {
                // Drift only during the first recovery. The third open sees a
                // matching panel but no longer has a direct handoff audit tail.
                if phase == 1 {
                    valid(state.lock()).overrides.insert(
                        "scope_digest".into(),
                        ObservedValue::Text(format!("sha256:{}", "c".repeat(64))),
                    );
                } else {
                    valid(state.lock()).overrides.clear();
                }
                assert!(
                    control
                        .recover_backlight_without_replay(
                            principal(),
                            actor(),
                            &request.request_id,
                            &mut verifier,
                        )
                        .is_err()
                );
                assert_eq!(verifier.1, phase);
            } else {
                let receipt = valid(control.recover_backlight_without_replay(
                    principal(),
                    actor(),
                    &request.request_id,
                    &mut verifier,
                ));
                assert!(receipt.recovered && receipt.dispatch_digest.is_none());
                assert_eq!(receipt.transaction_id, transaction.as_str());
                assert_eq!(receipt.stages.len(), 11);
            }
            assert_eq!(executor.calls, 1);
        }
    }
}

#[cfg(test)]
mod backlight_recovery_tests;
