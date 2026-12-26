//! Closed managed route for S21-4. The built-in operation registry must admit
//! each method separately. No client or adapter can supply that registry.
use super::*;
use crate::operation_registry::{STORAGE_OBSERVATION_CAPABILITY, STORAGE_PROVIDER};
use crate::{ProposedStorageEffect, StorageOperation};

pub(super) const PREFIX: &str = "request:v010:storage:";

pub(super) fn is_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == STORAGE_PROVIDER
}

fn unavailable() -> ManagedLifecycleError {
    ManagedLifecycleError::UnsupportedEffect("unqualified storage method or generation".into())
}

pub(super) fn target(
    resource: &ResourceId,
) -> Result<ProposedStorageEffect, ManagedLifecycleError> {
    ProposedStorageEffect::parse(resource).ok_or_else(unavailable)
}

pub(super) fn project(
    request: &PlanDesiredStateRequest,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    let effect = target(&request.resource)?;
    let op = effect.operation();
    if !is_request(request)
        || request.observation_capability.as_str() != STORAGE_OBSERVATION_CAPABILITY
        || request.desired_state.len() != 1
        || request
            .desired_state
            .get(op.change_key())
            .map(String::as_str)
            != Some(op.desired_value())
    {
        return Err(unavailable());
    }
    effect.descriptor().map_err(|_| unavailable())
}

pub(super) fn reviewed(
    candidate: &DurableAuthorityCandidate,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    crate::storage_contract::review_plan(candidate.plan())
        .and_then(|proposal| proposal.descriptor().ok())
        .ok_or_else(unavailable)
}

pub(super) fn approval(
    request: &PlanDesiredStateRequest,
) -> Result<ApprovalClass, ManagedLifecycleError> {
    project(request)?;
    Ok(match target(&request.resource)?.operation() {
        StorageOperation::Mount => ApprovalClass::Administrator,
        StorageOperation::Unmount | StorageOperation::Eject | StorageOperation::PowerOff => {
            ApprovalClass::DestructiveAction
        }
    })
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    pub(super) fn storage_effect(
        &self,
        request: &PlanDesiredStateRequest,
    ) -> Result<EffectDescriptor, ManagedLifecycleError> {
        let expected = target(&request.resource)?
            .operation()
            .proposed_descriptor()
            .ok_or_else(unavailable)?;
        if self.operation_semantics.descriptor(expected.id()) != Some(&expected) {
            return Err(unavailable());
        }
        self.audit_device_journal()?;
        project(request)
    }

    /// The caller can propose a target, never the trusted risk, observation,
    /// dispatch options or the authorization decision.
    pub fn converge_storage<E: AuthorizedEffectExecutor, V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if !is_request(&request) {
            return Err(unavailable());
        }
        self.converge_registered_effect(
            principal, actor, request, approval, executor, verifier, None,
        )
    }

    /// There is deliberately no executor or approval port on restart.
    pub fn recover_storage_without_replay<V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if !request_id.as_str().starts_with(PREFIX) {
            return Err(unavailable());
        }
        let request = self.load_anchored_request(&principal, request_id)?;
        validate_request_identity(&request)?;
        let effect = self.storage_effect(&request)?;
        self.recover_observed_request(principal, actor, request, effect, verifier)
    }
}
