//! Original-login storage composition. The observer never receives a permit.
//! A verifier acquires new native evidence and cannot contact a dispatch port.
use crate::original_user_backlight::BacklightDeadline;
use crate::original_user_storage::{operation, require_release_scope, routes, witness};
use linura_control::{
    AuthorizedEffect, AuthorizedEffectExecutor, IndependentManagedVerifier,
    ManagedApprovalAuthorizer, ManagedApprovalChallenge, ManagedApprovalClass,
    ManagedLifecycleControl, ManagedLifecycleError, ManagedMutationReceipt, ProposedStorageEffect,
    StorageOperation, TrustedHumanApproval,
};
use linura_core::{
    Actor, BacklightDisplayScope, Capability, CapabilityId, ProviderId, RequestId, ResourceId,
    SessionLockId, SupportLevel,
};
use linura_dbus::Authority1BacklightContext;
use linura_linux_observation::{
    removable_storage::{REMOVABLE_STORAGE_CAPABILITY, UDISKS2_PROVIDER},
    removable_storage_kernel::CandidateMountPostcondition,
    removable_storage_native::ScopedReadOnlyKernelDrive,
    removable_storage_postcondition::review_correlated_mount_outcome,
    removable_storage_subject::{PinnedStorageSubject, StorageWorkerSubject},
};
use linura_linux_session::{
    NativeDisplayApprovalRequest, NativeSessionChannel, StorageDispatch, StorageSelection,
    StorageWitness,
};
use linura_observation::{
    ObservationAuthority, ObservationEnvelope, ObservedValue, ProviderAvailability, ProviderHealth,
};
use linura_observation_control::ObservationCoordinator;
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::{
    ComponentDigest, EffectDescriptor, ExecutionDisposition, ExecutionOutcome, Observer,
    ProviderError, VerificationDisposition, VerificationOutcome,
};
use linura_transaction::{ContentDigest, TransactionStore};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DENIED: &str = "original storage scope unavailable or changed";
const LIMIT: Duration = Duration::from_secs(2);

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| u64::try_from(v.as_millis()).ok())
        .ok_or_else(|| DENIED.into())
}
fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| DENIED.into())
}

#[derive(Debug)]
struct Sample {
    provider_generation: ComponentDigest,
    subject: PinnedStorageSubject,
    drive: ScopedReadOnlyKernelDrive,
}

#[derive(Debug)]
enum Phase {
    Preparing(Sample),
    Reserved(Sample),
    Recovering(Sample),
    Uncertain,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    sequence: u64,
}

struct Native {
    caller: Authority1BacklightContext,
    channel: Arc<NativeSessionChannel>,
    scope: BacklightDisplayScope,
    selection: StorageSelection,
    expected: StorageWitness,
    commitment: ContentDigest,
    filesystem: Option<ComponentDigest>,
    provider: ProviderId,
    capability: CapabilityId,
    state: Mutex<State>,
}

impl std::fmt::Debug for Native {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageInvocation").finish_non_exhaustive()
    }
}

fn acquire(
    caller: &Authority1BacklightContext,
    channel: &NativeSessionChannel,
    scope: &BacklightDisplayScope,
    selection: &StorageSelection,
    deadline: Instant,
) -> Result<Sample, String> {
    let epoch = scope.lock.epoch();
    if caller.principal().as_str() != format!("unix:uid:{}", epoch.uid())
        || scope.secure
        || scope.topology.session() != epoch
        || matches!(scope.security_epoch, 0 | u64::MAX)
        || channel.observe_backlight_owner_before(&scope.lock, deadline)? != *scope
    {
        return Err(DENIED.into());
    }
    let mut subject = PinnedStorageSubject::pin(
        epoch,
        caller.bus_guid(),
        caller.sender(),
        caller.pid(),
        remaining(deadline)?,
    )
    .map_err(|_| DENIED)?;
    let drive = subject
        .observe_drive(selection.drive(), deadline)
        .map_err(|_| DENIED)?;
    if drive.session().seat_id != scope.topology.seat()
        || channel.observe_backlight_owner_before(&scope.lock, deadline)? != *scope
    {
        return Err(DENIED.into());
    }
    subject.revalidate().map_err(|_| DENIED)?;
    remaining(deadline)?;
    let provider_generation = channel.storage_instance_before(
        caller.bus_guid(),
        &drive.inventory().unique_owner,
        deadline,
    )?;
    subject.revalidate().map_err(|_| DENIED)?;
    remaining(deadline)?;
    Ok(Sample {
        subject,
        drive,
        provider_generation,
    })
}

impl Native {
    fn fresh(&self, prior: &Sample, deadline: Instant) -> Result<Sample, String> {
        let sample = acquire(
            &self.caller,
            &self.channel,
            &self.scope,
            &self.selection,
            deadline,
        )?;
        sample
            .subject
            .continues(&prior.subject)
            .map_err(|_| DENIED)?;
        if sample.drive.session() != prior.drive.session()
            || sample.provider_generation != prior.provider_generation
        {
            return Err(DENIED.into());
        }
        Ok(sample)
    }

    fn verify_before(&self, prior: &Sample, deadline: Instant) -> Result<Sample, String> {
        let sample = self.fresh(prior, deadline)?;
        if witness(&sample.drive, sample.provider_generation, &self.selection)? != self.expected
            || filesystem_baseline(&sample.drive, &self.selection)? != self.filesystem
        {
            return Err(DENIED.into());
        }
        require_release_scope(self.scope.lock.epoch(), &self.selection, &self.expected)?;
        Ok(sample)
    }

    fn worker(
        &self,
        sample: &Sample,
        guid: &str,
        sender: &str,
        pid: u32,
        budget: Duration,
    ) -> Result<StorageWorkerSubject, String> {
        if self.caller.bus_guid() != guid
            || self.caller.sender() == sender
            || self.caller.pid() == pid
        {
            return Err(DENIED.into());
        }
        StorageWorkerSubject::pin(sample.drive.session(), sender, pid, budget)
            .map_err(|_| DENIED.into())
    }

    fn inspect(&self, prior: &Sample, deadline: Instant) -> Result<Sample, String> {
        let sample = self.verify_before(prior, deadline)?;
        self.channel.review_storage_subject(
            self.scope.lock.epoch(),
            self.caller.pid(),
            &self.selection,
            deadline,
            |guid, sender, pid, budget| {
                let worker = self.worker(&sample, guid, sender, pid, budget)?;
                let sample = &sample;
                Ok((self.expected.review_digest(), move || {
                    self.verify_before(sample, deadline)?;
                    worker.revalidate().map_err(|_| DENIED.into())
                }))
            },
        )?;
        remaining(deadline)?;
        Ok(sample)
    }

    fn after(&self, prior: &Sample, deadline: Instant) -> Result<(), String> {
        let after = self.fresh(prior, deadline)?;
        let operation = operation(&self.selection)?;
        let action = routes(operation).0;
        match operation {
            StorageOperation::Mount | StorageOperation::Unmount => {
                let block = self.selection.block().ok_or(DENIED)?;
                if review_correlated_mount_outcome(action, block, &prior.drive, &after.drive)
                    != CandidateMountPostcondition::ConsistentCandidate
                    || Some(
                        after
                            .drive
                            .filesystem_outcome(action, block)
                            .map_err(|_| DENIED)?,
                    ) != self.filesystem
                {
                    return Err(DENIED.into());
                }
            }
            // No accepted physical signal. Even a confirmed object removal
            // cannot distinguish unplug, ejection and power cut.
            StorageOperation::Eject | StorageOperation::PowerOff => return Err(DENIED.into()),
        }
        after
            .subject
            .continues(&prior.subject)
            .map_err(|_| DENIED)?;
        remaining(deadline)?;
        Ok(())
    }

    // Reacquire the actual postcondition twice after Control replacement.
    // Matching collateral state cannot stand in for ownership or exclusion.
    fn recovered(&self, earlier: &Sample, deadline: Instant) -> Result<Sample, String> {
        let fresh = self.fresh(earlier, deadline)?;
        let block = self.selection.block().ok_or(DENIED)?;
        let action = routes(operation(&self.selection)?).0;
        let observed = fresh
            .drive
            .filesystem_readback(action, block, &earlier.drive)
            .map_err(|_| DENIED)?;
        if Some(observed) != self.filesystem
            || fresh.drive.inventory().unique_owner != self.expected.owner
        {
            return Err(DENIED.into());
        }
        require_release_scope(self.scope.lock.epoch(), &self.selection, &self.expected)?;
        remaining(deadline)?;
        Ok(fresh)
    }

    fn observe(&self, deadline: Instant) -> Result<ObservationEnvelope, String> {
        let clock = BacklightDeadline::start().map_err(|_| DENIED)?;
        let observed_at_unix_ms = now()?;
        let deadline = deadline.min(Instant::now() + clock.remaining().map_err(|_| DENIED)?);
        let mut state = self.state.try_lock().map_err(|_| DENIED)?;
        let phase = std::mem::replace(&mut state.phase, Phase::Uncertain);
        let (completed, phase) = match phase {
            Phase::Preparing(prior) => (false, Phase::Preparing(self.inspect(&prior, deadline)?)),
            Phase::Reserved(prior) => {
                self.after(&prior, deadline)?;
                (true, Phase::Reserved(prior))
            }
            Phase::Recovering(earlier) => {
                (true, Phase::Recovering(self.recovered(&earlier, deadline)?))
            }
            Phase::Uncertain => return Err(DENIED.into()),
        };
        let op = operation(&self.selection)?;
        let current = completed == (op.desired_value() == "true");
        let login = self.scope.lock.epoch().resource_id().map_err(|_| DENIED)?;
        let attributes = BTreeMap::from([
            (
                "original_login".into(),
                ObservedValue::Text(login.as_str().into()),
            ),
            (
                "storage_lineage".into(),
                ObservedValue::Text(self.commitment.as_str().into()),
            ),
            ("kernel_provider_agree".into(), ObservedValue::Bool(true)),
            ("complete_scope".into(), ObservedValue::Bool(true)),
            (op.change_key().into(), ObservedValue::Bool(current)),
        ]);
        let sequence = state.sequence.checked_add(1).ok_or(DENIED)?;
        clock.remaining().map_err(|_| DENIED)?;
        remaining(deadline)?;
        state.sequence = sequence;
        state.phase = phase;
        Ok(ObservationEnvelope {
            provider: self.provider.clone(),
            resource: self.expected.effect.resource.clone(),
            capability: self.capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms,
            valid_for_ms: 2000,
            sequence,
            attributes,
        })
    }
}

#[derive(Debug)]
struct ReadPort(Arc<Native>);
impl Observer for ReadPort {
    fn observer_id(&self) -> ProviderId {
        self.0.provider.clone()
    }
    fn observation_capabilities(&self) -> Vec<Capability> {
        vec![Capability {
            id: self.0.capability.clone(),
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
        Ok(vec![self.0.expected.effect.resource.clone()])
    }
    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        self.observe_authoritative_before(resource, capability, Instant::now() + LIMIT)
    }
    fn observe_authoritative_before(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
        deadline: Instant,
    ) -> Result<ObservationEnvelope, ProviderError> {
        if resource != &self.0.expected.effect.resource
            || capability != &self.0.capability
            || deadline <= Instant::now()
        {
            return Err(ProviderError::Unavailable(DENIED.into()));
        }
        self.0.observe(deadline).map_err(ProviderError::Unavailable)
    }
}

#[derive(Debug)]
struct Approval<'a>(&'a Native);
impl ManagedApprovalAuthorizer for Approval<'_> {
    fn authorize(&self, c: &ManagedApprovalChallenge) -> Result<TrustedHumanApproval, String> {
        let native = self.0;
        let op = operation(&native.selection)?;
        let class = if op == StorageOperation::Mount {
            ManagedApprovalClass::Administrator
        } else {
            ManagedApprovalClass::DestructiveAction
        };
        if c.principal().as_str() != native.caller.principal().as_str()
            || c.resource() != &native.expected.effect.resource
            || c.change_key() != op.change_key()
            || c.desired_value() != op.desired_value()
            || c.approval_class() != class
            || !matches!(
                native.state.try_lock().map_err(|_| DENIED)?.phase,
                Phase::Preparing(_)
            )
        {
            return Err(DENIED.into());
        }
        let request = NativeDisplayApprovalRequest::new_storage(
            c.principal().clone(),
            c.request_id().clone(),
            c.plan_id().clone(),
            crate::challenge_digest(c.request_digest())?,
            crate::challenge_digest(c.observation_digest())?,
            crate::challenge_digest(c.review_digest())?,
            &native.scope,
            &native.selection,
            native.expected.lineage,
            c.reason(),
            crate::INTERACTION_BUDGET,
        )?;
        let validate = || -> Result<(), String> {
            let deadline = Instant::now() + request.remaining()?.min(LIMIT);
            if native
                .channel
                .observe_backlight_owner_before(&native.scope.lock, deadline)?
                != native.scope
            {
                return Err(DENIED.into());
            }
            request.remaining()?;
            Ok(())
        };
        validate()?;
        crate::display_approval::complete_native(&native.channel, &request)?;
        validate()?;
        Ok(TrustedHumanApproval::from_authorized_challenge(
            c.principal().clone(),
            c,
        ))
    }
}

#[derive(Debug)]
struct Dispatch(Arc<Native>);
impl AuthorizedEffectExecutor for Dispatch {
    fn execute_authorized(
        &mut self,
        authorization: AuthorizedEffect,
    ) -> Result<ExecutionOutcome, String> {
        let native = &self.0;
        let mut state = native.state.try_lock().map_err(|_| DENIED)?;
        let Phase::Preparing(old) = std::mem::replace(&mut state.phase, Phase::Uncertain) else {
            return Err(DENIED.into());
        };
        let epoch = native.scope.lock.epoch();
        let start = now()?;
        let expiry = authorization
            .storage_expiry_for(epoch, &native.commitment, start)
            .ok_or(DENIED)?;
        let deadline = Instant::now()
            + LIMIT.min(Duration::from_millis(
                expiry.checked_sub(start).ok_or(DENIED)?,
            ));
        if authorization.effect() != &native.expected.effect {
            return Err(DENIED.into());
        }
        let current = native.verify_before(&old, deadline)?;
        let request = StorageDispatch {
            epoch,
            launcher_pid: native.caller.pid(),
            selection: &native.selection,
            binding: authorization.binding(),
            exclusive_expiry_ms: expiry,
        };
        let result = native.channel.dispatch_storage_reservation(
            request,
            deadline,
            |guid, sender, pid, budget| {
                let worker = native.worker(&current, guid, sender, pid, budget)?;
                let baseline = &current;
                let evidence = witness(
                    &current.drive,
                    current.provider_generation,
                    &native.selection,
                )?;
                let permit = &authorization;
                Ok((evidence, move || {
                    native.verify_before(baseline, deadline)?;
                    worker.revalidate().map_err(|_| DENIED)?;
                    permit
                        .storage_expiry_for(epoch, &native.commitment, now()?)
                        .ok_or(DENIED)?;
                    Ok(())
                }))
            },
        );
        state.phase = Phase::Reserved(current);
        Ok(ExecutionOutcome {
            disposition: if result.is_ok() {
                ExecutionDisposition::Dispatched
            } else {
                ExecutionDisposition::Indeterminate
            },
            dispatch_digest: authorization.binding().dispatch_digest,
            detail: "storage reservation consumed, independent observation required".into(),
        })
    }
}

#[derive(Debug)]
struct Verify(Arc<Native>);
impl IndependentManagedVerifier for Verify {
    fn verify_recovered_storage(
        &mut self,
        effect: &EffectDescriptor,
    ) -> Result<linura_control::RecoveredStorageObservation, String> {
        // A bad lookup hint is not an observation of the retained device.
        // Do not turn it into a durable disagreement on a different request.
        if effect != &self.0.expected.effect {
            return Err(DENIED.into());
        }
        let outcome = self.verify_effect(effect)?;
        Ok(linura_control::RecoveredStorageObservation {
            epoch: self.0.scope.lock.epoch().clone(),
            lineage: self.0.commitment.clone(),
            outcome,
        })
    }

    fn verify_effect(&mut self, effect: &EffectDescriptor) -> Result<VerificationOutcome, String> {
        let native = &self.0;
        let mut state = native.state.try_lock().map_err(|_| DENIED)?;
        let valid = match &state.phase {
            Phase::Recovering(first) if effect == &native.expected.effect => {
                if let Ok(next) = native.recovered(first, Instant::now() + LIMIT) {
                    state.phase = Phase::Recovering(next);
                    true
                } else {
                    false
                }
            }
            Phase::Reserved(before) if effect == &native.expected.effect => {
                native.after(before, Instant::now() + LIMIT).is_ok()
            }
            _ => false,
        };
        if !valid {
            state.phase = Phase::Uncertain;
        }
        Ok(VerificationOutcome {
            disposition: if valid {
                VerificationDisposition::Satisfied
            } else {
                VerificationDisposition::Inconclusive
            },
            detail: "independent UDisks2 and kernel storage readback".into(),
        })
    }
}

fn filesystem_baseline(
    drive: &ScopedReadOnlyKernelDrive,
    selection: &StorageSelection,
) -> Result<Option<ComponentDigest>, String> {
    let action = routes(operation(selection)?).0;
    selection
        .block()
        .map(|block| {
            drive
                .filesystem_baseline(action, block)
                .map_err(|_| DENIED.to_owned())
        })
        .transpose()
}

/// A request-local composition root. The principal and both bus identities
/// originate in trusted adapters. There is no public storage method.
#[derive(Debug)]
pub struct StorageInvocation(Arc<Native>);
impl Native {
    fn bind(
        coordinator: &mut ObservationCoordinator,
        caller: Authority1BacklightContext,
        channel: Arc<NativeSessionChannel>,
        selection: StorageSelection,
        retained: Option<&ProposedStorageEffect>,
    ) -> Result<Arc<Self>, String> {
        let clock = BacklightDeadline::from_start(caller.started());
        let deadline = Instant::now() + clock.remaining().map_err(|_| DENIED)?;
        let uid = caller
            .principal()
            .as_str()
            .strip_prefix("unix:uid:")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|n| *n != 0)
            .ok_or(DENIED)?;
        let lock = channel.observe_current_lock_before(uid, 1, deadline)?;
        let identity = SessionLockId::from_resource(&lock.resource).map_err(|_| DENIED)?;
        let scope = channel.observe_backlight_owner_before(&identity, deadline)?;
        if scope.lock != identity {
            return Err(DENIED.into());
        }
        let sample = acquire(&caller, &channel, &scope, &selection, deadline)?;
        let (expected, filesystem, phase) = if let Some(proposal) = retained {
            let op = operation(&selection)?;
            let block = selection.block().ok_or(DENIED)?;
            if proposal.operation() != op
                || sample.drive.physical().selected_drive != selection.drive()
            {
                return Err(DENIED.into());
            }
            let original = proposal
                .resource()
                .as_str()
                .strip_prefix(op.resource_prefix())
                .ok_or(DENIED)?;
            // This identifier is a lookup hint. Only Control can load the
            // principal's authenticated request and compare the signed scope.
            let expected = StorageWitness {
                effect: proposal.descriptor().map_err(|_| DENIED)?,
                lineage: ComponentDigest::parse_hex(original).map_err(|_| DENIED)?,
                owner: sample.drive.inventory().unique_owner.clone(),
                provider_generation: sample.provider_generation,
            };
            let observed = sample
                .drive
                .filesystem_outcome(routes(op).0, block)
                .map_err(|_| DENIED)?;
            (expected, Some(observed), Phase::Recovering(sample))
        } else {
            let expected = witness(&sample.drive, sample.provider_generation, &selection)?;
            let baseline = filesystem_baseline(&sample.drive, &selection)?;
            require_release_scope(scope.lock.epoch(), &selection, &expected)?;
            (expected, baseline, Phase::Preparing(sample))
        };
        let commitment = linura_transaction::digest_parts(
            "linura.control.storage-login.v2",
            [
                caller.bus_guid().as_bytes(),
                caller.sender().as_bytes(),
                &caller.pid().to_be_bytes(),
                scope
                    .lock
                    .resource_id()
                    .map_err(|_| DENIED)?
                    .as_str()
                    .as_bytes(),
                scope
                    .topology
                    .resource_id()
                    .map_err(|_| DENIED)?
                    .as_str()
                    .as_bytes(),
                &scope.security_epoch.to_be_bytes(),
                expected.lineage.to_hex().as_bytes(),
                expected.provider_generation.to_hex().as_bytes(),
                filesystem
                    .map(|v| v.to_hex())
                    .unwrap_or_default()
                    .as_bytes(),
            ],
        );
        clock.remaining().map_err(|_| DENIED)?;
        let native = Arc::new(Native {
            caller,
            channel,
            scope,
            selection,
            expected,
            commitment,
            filesystem,
            provider: ProviderId::new(UDISKS2_PROVIDER).map_err(|_| DENIED)?,
            capability: CapabilityId::new(REMOVABLE_STORAGE_CAPABILITY).map_err(|_| DENIED)?,
            state: Mutex::new(State { sequence: 1, phase }),
        });
        coordinator
            .register_observer(Box::new(ReadPort(native.clone())))
            .map_err(|_| DENIED)?;
        Ok(native)
    }
}

/// The restart adapter has no dispatch or approval API. A changed caller,
/// missing authority journal or unknown device state cannot mint a permit.
#[derive(Debug)]
pub struct StorageRecovery(Arc<Native>);

impl StorageRecovery {
    pub fn bind(
        coordinator: &mut ObservationCoordinator,
        caller: Authority1BacklightContext,
        channel: Arc<NativeSessionChannel>,
        selection: StorageSelection,
        retained: &ProposedStorageEffect,
    ) -> Result<Self, String> {
        Native::bind(coordinator, caller, channel, selection, Some(retained)).map(Self)
    }

    pub fn reconcile<S: TransactionStore>(
        self,
        control: &mut ManagedLifecycleControl<S>,
        actor: Actor,
        request_id: &RequestId,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        control.recover_storage_without_replay(
            self.0.caller.principal().clone(),
            actor,
            request_id,
            &mut Verify(self.0.clone()),
        )
    }
}

impl StorageInvocation {
    pub fn bind(
        coordinator: &mut ObservationCoordinator,
        caller: Authority1BacklightContext,
        channel: Arc<NativeSessionChannel>,
        selection: StorageSelection,
    ) -> Result<Self, String> {
        Native::bind(coordinator, caller, channel, selection, None).map(Self)
    }

    pub fn converge<S: TransactionStore>(
        self,
        control: &mut ManagedLifecycleControl<S>,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if request.resource != self.0.expected.effect.resource {
            return Err(ManagedLifecycleError::UnsupportedEffect(DENIED.into()));
        }
        control.converge_storage(
            self.0.caller.principal().clone(),
            actor,
            request,
            &Approval(&self.0),
            &mut Dispatch(self.0.clone()),
            &mut Verify(self.0.clone()),
        )
    }
}
