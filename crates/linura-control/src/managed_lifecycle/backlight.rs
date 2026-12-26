//! The entry point is inert until the exact descriptor is installed by the
//! built-in registry. No composition or client can provide its own registry.

use super::*;
use crate::backlight_contract as contract;
use linura_core::BacklightResourceId;

pub(super) const PREFIX: &str = "request:v010:backlight:";

pub(super) fn is_request(request: &PlanDesiredStateRequest) -> bool {
    request.provider.as_str() == contract::PROVIDER
}

fn unsupported() -> ManagedLifecycleError {
    ManagedLifecycleError::UnsupportedEffect("backlight route unavailable or not qualified".into())
}

pub(super) fn project(
    request: &PlanDesiredStateRequest,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    if !is_request(request)
        || request.observation_capability.as_str() != contract::OBSERVATION
        || request.desired_state.len() != 1
    {
        return Err(unsupported());
    }
    let target =
        BacklightResourceId::from_resource(&request.resource).map_err(|_| unsupported())?;
    let value = request
        .desired_state
        .get(contract::NATIVE_CHANGE_KEY)
        .ok_or_else(unsupported)?;
    contract::ProposedBacklightChange::project(target, value)
        .ok_or_else(unsupported)?
        .effect_descriptor()
        .map_err(|_| unsupported())
}

pub(super) fn reviewed(
    candidate: &DurableAuthorityCandidate,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    candidate
        .backlight_safety()
        .and_then(|safety| safety.change(candidate.plan()))
        .ok_or_else(unsupported)?
        .effect_descriptor()
        .map_err(|_| unsupported())
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    pub(super) fn require_backlight_registration(&self) -> Result<(), ManagedLifecycleError> {
        let expected = contract::proposed_descriptor().map_err(ManagedLifecycleError::Contract)?;
        if self.operation_semantics.descriptor(expected.id()) != Some(&expected) {
            return Err(unsupported());
        }
        Ok(())
    }

    /// Dedicated route. Only Control's own built-in registry can admit a
    /// request. An accepted descriptor alone supplies no observation or grant.
    pub fn converge_backlight<E: AuthorizedEffectExecutor, V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if !is_request(&request) {
            return Err(unsupported());
        }
        self.converge_registered_effect(
            principal, actor, request, approval, executor, verifier, None,
        )
    }

    pub(super) fn backlight_effect(
        &self,
        principal: &AuthenticatedPrincipal,
        request: &PlanDesiredStateRequest,
    ) -> Result<EffectDescriptor, ManagedLifecycleError> {
        self.require_backlight_registration()?;
        if !contract::original_subject_matches(principal, &request.resource) {
            return Err(unsupported());
        }
        self.audit_backlight_journal()?;
        project(request)
    }

    pub(super) fn audit_backlight_journal(&self) -> Result<(), ManagedLifecycleError> {
        self.request_journal
            .as_ref()
            .ok_or_else(unsupported)?
            .integrity_check()
            .map_err(|error| ManagedLifecycleError::Authority(error.to_string()))
    }

    /// Restart recovery accepts neither a new approval nor a dispatch port.
    pub fn recover_backlight_without_replay<V: IndependentManagedVerifier>(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request_id: &RequestId,
        verifier: &mut V,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        self.require_backlight_registration()?;
        if !request_id.as_str().starts_with(PREFIX) {
            return Err(unsupported());
        }
        let request = self.load_anchored_request(&principal, request_id)?;
        validate_request_identity(&request)?;
        let effect = self.backlight_effect(&principal, &request)?;
        self.recover_observed_request(principal, actor, request, effect, verifier)
    }
}
