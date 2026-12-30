//! Closed managed route for S21-4. The built-in operation registry must admit
//! each method separately. No client or adapter can supply that registry.
use super::*;
use crate::operation_registry::{STORAGE_PROVIDER, storage_provider};
use crate::{ProposedStorageEffect, StorageOperation};

pub(super) const PREFIX: &str = "request:v010:storage:";

/// History of an acknowledged, independently verified admission. Only a
/// live Control call can return it. It conveys no execution permission or
/// claim about present confinement, and has no recovery constructor.
pub struct LiveStorageAdmission(linura_transaction::ContentDigest);

impl Debug for LiveStorageAdmission {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveStorageAdmission")
            .finish_non_exhaustive()
    }
}

impl LiveStorageAdmission {
    #[must_use]
    pub fn matches(
        &self,
        epoch: &linura_core::SessionEpoch,
        generation: ComponentDigest,
        confinement: &linura_transaction::ContentDigest,
    ) -> bool {
        let Ok(proposal) =
            ProposedStorageEffect::new(StorageOperation::Admit, &generation.to_hex())
        else {
            return false;
        };
        let Some(lineage) = proposal.admission_lineage(epoch, confinement) else {
            return false;
        };
        crate::durable_authority::storage_precondition(proposal.resource(), epoch, &lineage)
            .is_ok_and(|digest| digest == self.0)
    }
}

pub(super) fn is_request(request: &PlanDesiredStateRequest) -> bool {
    storage_provider(request.provider.as_str())
}

fn unavailable() -> ManagedLifecycleError {
    ManagedLifecycleError::UnsupportedEffect("unqualified storage method or generation".into())
}

pub(super) fn target(
    resource: &ResourceId,
) -> Result<ProposedStorageEffect, ManagedLifecycleError> {
    ProposedStorageEffect::parse(resource).ok_or_else(unavailable)
}

// A second request label must never create another durable handoff for
// the same observed mount. Reuse the principal-scoped transaction CAS.
// A new mount has a different unique kernel ID and therefore a new target.
pub(super) fn check_operation_id(
    request: &PlanDesiredStateRequest,
    operation_id: &str,
) -> Result<(), ManagedLifecycleError> {
    let op = target(&request.resource)?.operation();
    if !matches!(op, StorageOperation::Unmount | StorageOperation::Admit) {
        return Ok(());
    }
    if request.resource.as_str().strip_prefix(op.resource_prefix()) != Some(operation_id) {
        return Err(ManagedLifecycleError::InvalidRequestIdentity(
            "storage request requires the exact generation".into(),
        ));
    }
    Ok(())
}

pub(super) fn project(
    request: &PlanDesiredStateRequest,
) -> Result<EffectDescriptor, ManagedLifecycleError> {
    let effect = target(&request.resource)?;
    let op = effect.operation();
    if request.provider.as_str() != op.provider()
        || request.observation_capability.as_str() != op.capability()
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
        StorageOperation::Admit | StorageOperation::Mount => ApprovalClass::Administrator,
        StorageOperation::Unmount | StorageOperation::Eject | StorageOperation::PowerOff => {
            ApprovalClass::DestructiveAction
        }
    })
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    pub(super) fn check_mount_origin(
        &self,
        candidate: &DurableAuthorityCandidate,
    ) -> Result<(), ManagedLifecycleError> {
        let plan = candidate.plan();
        if plan.provider.as_str() != STORAGE_PROVIDER
            || target(&plan.resource)?.operation() != StorageOperation::Unmount
        {
            return Ok(());
        }
        self.require_mount_history(
            candidate.principal(),
            &candidate.storage_epoch()?,
            &plan.resource,
        )
    }

    pub(super) fn require_mount_history(
        &self,
        principal: &AuthenticatedPrincipal,
        epoch: &linura_core::SessionEpoch,
        mounted: &ResourceId,
    ) -> Result<(), ManagedLifecycleError> {
        let key = crate::retained_request::mounted_key(mounted)?;
        let uid = PrincipalId::new(principal.as_str()).map_err(|_| unavailable())?;
        let journal = self.request_journal.as_ref().ok_or_else(unavailable)?;
        let index = journal.load(&uid, &key).map_err(|_| unavailable())?;
        let origin = crate::retained_request::mounted_origin(&index, &uid, mounted)?;
        if !origin.as_str().starts_with(PREFIX) {
            return Err(unavailable());
        }
        let request = self.load_anchored_request(principal, &origin)?;
        validate_request_identity(&request)?;
        project(&request)?;
        if target(&request.resource)?.operation() != StorageOperation::Mount {
            return Err(unavailable());
        }
        self.authority
            .require_mount_origin(principal, epoch, mounted, &request)?;
        Ok(())
    }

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

    /// Reuse the canonical managed path, then bind the live acknowledgement
    /// to the same signed precondition used for independent recovery. A
    /// public receipt, lost reply or reopened commit cannot supply history.
    pub fn converge_storage_admission<
        E: AuthorizedEffectExecutor,
        V: IndependentManagedVerifier,
    >(
        &mut self,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        approval: &dyn ManagedApprovalAuthorizer,
        executor: &mut E,
        verifier: &mut V,
    ) -> Result<(ManagedMutationReceipt, Option<LiveStorageAdmission>), ManagedLifecycleError> {
        if target(&request.resource)?.operation() != StorageOperation::Admit {
            return Err(unavailable());
        }
        let receipt = self.converge_storage(
            principal.clone(),
            actor,
            request.clone(),
            approval,
            executor,
            verifier,
        )?;
        let history = if !receipt.recovered
            && receipt.resource == request.resource.as_str()
            && receipt.dispatch_digest.is_some()
            && receipt.execution_disposition.as_deref() == Some("dispatched")
            && receipt.verification_disposition == "satisfied"
            && receipt.final_state == TransactionState::Committed.as_str()
        {
            Some(LiveStorageAdmission(
                self.authority.device_precondition(&principal, &request)?,
            ))
        } else {
            None
        };
        Ok((receipt, history))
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
