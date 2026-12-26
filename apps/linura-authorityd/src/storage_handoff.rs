//! Original-login storage composition. The observer never receives a permit.
//! A verifier acquires new native evidence and cannot contact a dispatch port.
use crate::original_user_backlight::BacklightDeadline;
use crate::original_user_storage::{
    mounted_generation, operation, require_release_scope, routes, witness,
};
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
    removable_storage_kernel_device::StorageAttachment,
    removable_storage_native::{MountedRecord, QuarantineReview, ScopedReadOnlyKernelDrive},
    removable_storage_postcondition::review_correlated_mount_outcome,
    removable_storage_subject::{PinnedStorageSubject, StorageWorkerSubject},
};
use linura_linux_session::{
    NativeDisplayApprovalRequest, NativeSessionChannel, StorageDispatch, StorageMountReply,
    StorageSelection, StorageWitness,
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
    record: Option<MountedRecord>,
    provider_generation: ComponentDigest,
    subject: PinnedStorageSubject,
    drive: ScopedReadOnlyKernelDrive,
}

#[derive(Debug)]
enum Phase {
    Preparing(Sample),
    // Keep the pre-dispatch baseline and chain each post-dispatch read
    // to the preceding one. A replacement mount can fit the same delta.
    Reserved(Sample, Option<Box<Sample>>, Option<StorageMountReply>),
    Recovering(Sample),
    Uncertain,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    sequence: u64,
}

/// Pair retained kernel pins with the live admission, never an observed
/// disk alone. This is historical correlation only. Every operation still
/// needs fresh enforcement evidence and its own Control reservation.
#[derive(Debug)]
pub struct AdmittedStorage {
    attachment: StorageAttachment,
    history: linura_control::LiveStorageAdmission,
    confinement: ContentDigest,
}

impl AdmittedStorage {
    pub fn bind(
        attachment: StorageAttachment,
        history: linura_control::LiveStorageAdmission,
        confinement: ContentDigest,
        epoch: &linura_core::SessionEpoch,
    ) -> Result<Box<Self>, String> {
        let pair = Box::new(Self {
            attachment,
            history,
            confinement,
        });
        pair.check(epoch)?;
        Ok(pair)
    }

    fn check(&self, epoch: &linura_core::SessionEpoch) -> Result<(), String> {
        if !self.history.matches(
            epoch,
            self.attachment.admission_generation(),
            &self.confinement,
        ) {
            return Err(DENIED.into());
        }
        Ok(())
    }

    fn revalidate(
        &mut self,
        epoch: &linura_core::SessionEpoch,
        sample: &Sample,
        deadline: Instant,
    ) -> Result<(), String> {
        self.check(epoch)?;
        self.attachment
            .revalidate(&sample.drive, deadline)
            .map_err(|_| DENIED.to_owned())
    }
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
    attachment: Mutex<Option<Box<AdmittedStorage>>>,
}

enum Source<'a> {
    Live(Box<AdmittedStorage>),
    Recovery(&'a ProposedStorageEffect),
}

impl std::fmt::Debug for Native {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageInvocation").finish_non_exhaustive()
    }
}

fn original_scope(
    caller: &Authority1BacklightContext,
    channel: &NativeSessionChannel,
    deadline: Instant,
) -> Result<BacklightDisplayScope, String> {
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
    Ok(scope)
}

fn original_subject(
    caller: &Authority1BacklightContext,
    channel: &NativeSessionChannel,
    scope: &BacklightDisplayScope,
    deadline: Instant,
) -> Result<PinnedStorageSubject, String> {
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
    subject
        .require_seat(scope.topology.seat())
        .map_err(|_| DENIED)?;
    remaining(deadline)?;
    Ok(subject)
}

fn acquire(
    caller: &Authority1BacklightContext,
    channel: &NativeSessionChannel,
    scope: &BacklightDisplayScope,
    selection: &StorageSelection,
    deadline: Instant,
) -> Result<Sample, String> {
    let mut subject = original_subject(caller, channel, scope, deadline)?;
    let drive = subject
        .observe_drive(selection.drive(), deadline)
        .map_err(|_| DENIED)?;
    // Applies to the initial sample, every refresh, both post-effect
    // observations and cold reconciliation, including a lost native reply.
    if let Some(block) = selection.block() {
        drive.read_only_ext4_medium(block).map_err(|_| DENIED)?;
    }
    let record = drive
        .corroborate_mounted_record(selection.block(), deadline)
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
        record,
        subject,
        drive,
        provider_generation,
    })
}

impl Native {
    // Retire this invocation under the same lock used for observation and
    // dispatch. Even a retained observer cannot use the transferred pins.
    fn finish_live(&self, receipt: &ManagedMutationReceipt) -> Option<Box<AdmittedStorage>> {
        let mut state = self.state.try_lock().ok()?;
        let phase = std::mem::replace(&mut state.phase, Phase::Uncertain);
        let attachment = self.attachment.try_lock().ok()?.take()?;
        if !matches!(phase, Phase::Reserved(_, Some(_), _))
            || receipt.recovered
            || receipt.final_state != linura_transaction::TransactionState::Committed.as_str()
            || receipt.resource != self.expected.effect.resource.as_str()
            || receipt.effect_digest != self.expected.effect.digest().to_hex()
            || receipt.dispatch_digest.is_none()
            || receipt.execution_disposition.as_deref() != Some("dispatched")
            || receipt.verification_disposition != "satisfied"
        {
            return None;
        }
        Some(attachment)
    }

    fn check_live(&self, sample: &Sample, deadline: Instant) -> Result<(), String> {
        self.attachment
            .try_lock()
            .map_err(|_| DENIED)?
            .as_mut()
            .ok_or(DENIED)?
            .revalidate(self.scope.lock.epoch(), sample, deadline)
    }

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
        self.check_live(&sample, deadline)?;
        if witness(
            &sample.drive,
            sample.provider_generation,
            sample.record.as_ref(),
            &self.selection,
        )? != self.expected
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

    fn after(
        &self,
        prior: &Sample,
        previous: Option<&Sample>,
        mount_reply: Option<&StorageMountReply>,
        deadline: Instant,
    ) -> Result<Sample, String> {
        let after = self.fresh(prior, deadline)?;
        self.check_live(&after, deadline)?;
        let operation = operation(&self.selection)?;
        let action = routes(operation)?.0;
        match operation {
            StorageOperation::Mount | StorageOperation::Unmount => {
                let block = self.selection.block().ok_or(DENIED)?;
                // Read the target from the independent observer first. The
                // acknowledgement can veto a mismatch but cannot select a
                // path or turn an incomplete observation into a success.
                if operation == StorageOperation::Mount {
                    let reply = mount_reply.ok_or(DENIED)?;
                    let points = &after
                        .drive
                        .inventory()
                        .blocks
                        .iter()
                        .find(|b| b.path == block)
                        .ok_or(DENIED)?
                        .mount_points;
                    if !reply.agrees_with(points) {
                        return Err(DENIED.into());
                    }
                } else if mount_reply.is_some() {
                    return Err(DENIED.into());
                }
                let outcome = match previous {
                    None => after.drive.filesystem_outcome(action, block),
                    Some(previous) => {
                        if previous.record != after.record {
                            return Err(DENIED.into());
                        }
                        after
                            .subject
                            .continues(&previous.subject)
                            .map_err(|_| DENIED)?;
                        after
                            .drive
                            .filesystem_readback(action, block, &previous.drive)
                    }
                }
                .map_err(|_| DENIED)?;
                if review_correlated_mount_outcome(action, block, &prior.drive, &after.drive)
                    != CandidateMountPostcondition::ConsistentCandidate
                    || Some(outcome) != self.filesystem
                {
                    return Err(DENIED.into());
                }
            }
            // No accepted physical signal. Even a confirmed object removal
            // cannot distinguish unplug, ejection and power cut.
            StorageOperation::Admit | StorageOperation::Eject | StorageOperation::PowerOff => {
                return Err(DENIED.into());
            }
        }
        after
            .subject
            .continues(&prior.subject)
            .map_err(|_| DENIED)?;
        remaining(deadline)?;
        Ok(after)
    }

    // Reacquire the actual postcondition twice after Control replacement.
    // Matching collateral state cannot stand in for ownership or exclusion.
    fn recovered(&self, earlier: &Sample, deadline: Instant) -> Result<Sample, String> {
        let fresh = self.fresh(earlier, deadline)?;
        let block = self.selection.block().ok_or(DENIED)?;
        let action = routes(operation(&self.selection)?)?.0;
        let observed = fresh
            .drive
            .filesystem_readback(action, block, &earlier.drive)
            .map_err(|_| DENIED)?;
        if earlier.record != fresh.record
            || Some(observed) != self.filesystem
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
            Phase::Reserved(prior, previous, reply) => {
                let fresh = self.after(&prior, previous.as_deref(), reply.as_ref(), deadline)?;
                (true, Phase::Reserved(prior, Some(Box::new(fresh)), reply))
            }
            Phase::Recovering(earlier) => {
                (true, Phase::Recovering(self.recovered(&earlier, deadline)?))
            }
            Phase::Uncertain => return Err(DENIED.into()),
        };
        let op = operation(&self.selection)?;
        let current = completed == (op.desired_value() == "true");
        let login = self.scope.lock.epoch().resource_id().map_err(|_| DENIED)?;
        let mut attributes = BTreeMap::from([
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
        if op == StorageOperation::Mount && completed {
            // Derive the same lifetime on restart. Only Control knows
            // whether the original handoff was acknowledged live.
            let fresh = match &phase {
                Phase::Reserved(_, Some(fresh), Some(_)) => fresh.as_ref(),
                Phase::Recovering(fresh) => fresh,
                _ => return Err(DENIED.into()),
            };
            let generation = mounted_generation(
                &fresh.drive,
                fresh.provider_generation,
                fresh.record.as_ref(),
                self.selection.block(),
            )?;
            let target =
                ProposedStorageEffect::new(StorageOperation::Unmount, &generation.to_hex())
                    .map_err(|_| DENIED)?;
            attributes.insert(
                "mounted_target".into(),
                ObservedValue::Text(target.resource().as_str().into()),
            );
        }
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

fn protected_review(
    c: &ManagedApprovalChallenge,
    channel: &NativeSessionChannel,
    scope: &BacklightDisplayScope,
    target: linura_linux_session::StorageReviewTarget<'_>,
    generation: ComponentDigest,
) -> Result<NativeDisplayApprovalRequest, String> {
    let request = NativeDisplayApprovalRequest::new_storage(
        c.principal().clone(),
        c.request_id().clone(),
        c.plan_id().clone(),
        crate::challenge_digest(c.request_digest())?,
        crate::challenge_digest(c.observation_digest())?,
        crate::challenge_digest(c.review_digest())?,
        scope,
        target,
        generation,
        c.reason(),
        crate::INTERACTION_BUDGET,
    )?;
    let validate = || -> Result<(), String> {
        let deadline = Instant::now() + request.remaining()?.min(LIMIT);
        if channel.observe_backlight_owner_before(&scope.lock, deadline)? != *scope {
            return Err(DENIED.into());
        }
        request.remaining()?;
        Ok(())
    };
    validate()?;
    crate::display_approval::complete_native(channel, &request)?;
    validate()?;
    Ok(request)
}

/// A single protected interaction for an unconfigured port. There is no
/// storage method, privileged device descriptor or dispatch port here.
pub struct StorageAdmissionApproval {
    caller: Authority1BacklightContext,
    channel: Arc<NativeSessionChannel>,
    scope: BacklightDisplayScope,
    target: ProposedStorageEffect,
    attempt: Mutex<Option<AdmissionAttempt>>,
}

struct AdmissionAttempt {
    bus: u16,
    port: u8,
    subject: PinnedStorageSubject,
    before: QuarantineReview,
}

impl std::fmt::Debug for StorageAdmissionApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageAdmissionApproval")
            .finish_non_exhaustive()
    }
}

impl StorageAdmissionApproval {
    /// The coordinates are lookup hints only. Control's exact generation
    /// must match the independent live observation before any interaction.
    pub fn bind(
        caller: Authority1BacklightContext,
        channel: Arc<NativeSessionChannel>,
        bus: u16,
        port: u8,
    ) -> Result<Self, String> {
        let clock = BacklightDeadline::from_start(caller.started());
        let deadline = Instant::now() + clock.remaining().map_err(|_| DENIED)?;
        let scope = original_scope(&caller, &channel, deadline)?;
        let subject = original_subject(&caller, &channel, &scope, deadline)?;
        let (before, generation) =
            QuarantineReview::begin(bus, port, deadline).map_err(|_| DENIED)?;
        let target = ProposedStorageEffect::new(StorageOperation::Admit, &generation.to_hex())
            .map_err(|_| DENIED)?;
        clock.remaining().map_err(|_| DENIED)?;
        Ok(Self {
            caller,
            channel,
            scope,
            target,
            attempt: Mutex::new(Some(AdmissionAttempt {
                bus,
                port,
                subject,
                before,
            })),
        })
    }

    #[must_use]
    pub fn target(&self) -> &ProposedStorageEffect {
        &self.target
    }
}

impl ManagedApprovalAuthorizer for StorageAdmissionApproval {
    fn authorize(&self, c: &ManagedApprovalChallenge) -> Result<TrustedHumanApproval, String> {
        let AdmissionAttempt {
            bus,
            port,
            mut subject,
            before,
        } = self
            .attempt
            .try_lock()
            .map_err(|_| DENIED)?
            .take()
            .ok_or(DENIED)?;
        let op = StorageOperation::Admit;
        if c.principal().as_str() != self.caller.principal().as_str()
            || c.resource() != self.target.resource()
            || c.change_key() != op.change_key()
            || c.desired_value() != op.desired_value()
            || c.approval_class() != ManagedApprovalClass::Administrator
        {
            return Err(DENIED.into());
        }
        let clock = BacklightDeadline::from_start(self.caller.started());
        let scope = &self.scope;
        subject
            .require_seat(scope.topology.seat())
            .map_err(|_| DENIED)?;
        let deadline = Instant::now() + clock.remaining().map_err(|_| DENIED)?;
        let (before, generation) = before.review(deadline).map_err(|_| DENIED)?;
        clock.remaining().map_err(|_| DENIED)?;
        let review = protected_review(
            c,
            &self.channel,
            scope,
            linura_linux_session::StorageReviewTarget::Admission { bus, port },
            generation,
        )?;
        // The user interaction has its own boot and wall-clock deadline.
        // Consume the retained vetoes against a new bounded sample. This
        // does not extend an existing observation or dispatch reservation.
        let deadline = Instant::now() + review.remaining()?.min(LIMIT);
        before.finish(deadline).map_err(|_| DENIED)?;
        subject
            .require_seat(scope.topology.seat())
            .map_err(|_| DENIED)?;
        if original_scope(&self.caller, &self.channel, deadline)? != *scope {
            return Err(DENIED.into());
        }
        remaining(deadline)?;
        review.remaining()?;
        Ok(TrustedHumanApproval::from_authorized_challenge(
            c.principal().clone(),
            c,
        ))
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
        protected_review(
            c,
            &native.channel,
            &native.scope,
            linura_linux_session::StorageReviewTarget::Native(&native.selection),
            native.expected.lineage,
        )?;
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
                    current.record.as_ref(),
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
        let acknowledged = result.is_ok();
        let reply = result.ok().and_then(|(_, point)| point);
        state.phase = Phase::Reserved(current, None, reply);
        Ok(ExecutionOutcome {
            disposition: if acknowledged {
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
        let deadline = Instant::now() + LIMIT;
        let phase = std::mem::replace(&mut state.phase, Phase::Uncertain);
        let next = match phase {
            Phase::Recovering(first) if effect == &native.expected.effect => {
                native.recovered(&first, deadline).map(Phase::Recovering)
            }
            Phase::Reserved(before, previous, reply) if effect == &native.expected.effect => native
                .after(&before, previous.as_deref(), reply.as_ref(), deadline)
                .map(|fresh| Phase::Reserved(before, Some(Box::new(fresh)), reply)),
            _ => Err(DENIED.into()),
        };
        let valid = next.is_ok();
        if let Ok(verified) = next {
            state.phase = verified;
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
    let action = routes(operation(selection)?)?.0;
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
        source: Source<'_>,
    ) -> Result<Arc<Self>, String> {
        let clock = BacklightDeadline::from_start(caller.started());
        let deadline = Instant::now() + clock.remaining().map_err(|_| DENIED)?;
        let scope = original_scope(&caller, &channel, deadline)?;
        let sample = acquire(&caller, &channel, &scope, &selection, deadline)?;
        let (expected, filesystem, phase, attachment) = match source {
            Source::Recovery(proposal) => {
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
                    medium: Some(
                        sample
                            .drive
                            .read_only_ext4_medium(block)
                            .map_err(|_| DENIED)?,
                    ),
                    lineage: ComponentDigest::parse_hex(original).map_err(|_| DENIED)?,
                    owner: sample.drive.inventory().unique_owner.clone(),
                    provider_generation: sample.provider_generation,
                };
                let observed = sample
                    .drive
                    .filesystem_outcome(routes(op)?.0, block)
                    .map_err(|_| DENIED)?;
                (expected, Some(observed), Phase::Recovering(sample), None)
            }
            Source::Live(mut attachment) => {
                attachment.revalidate(scope.lock.epoch(), &sample, deadline)?;
                let expected = witness(
                    &sample.drive,
                    sample.provider_generation,
                    sample.record.as_ref(),
                    &selection,
                )?;
                let baseline = filesystem_baseline(&sample.drive, &selection)?;
                require_release_scope(scope.lock.epoch(), &selection, &expected)?;
                (
                    expected,
                    baseline,
                    Phase::Preparing(sample),
                    Some(attachment),
                )
            }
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
            attachment: Mutex::new(attachment),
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
        Native::bind(
            coordinator,
            caller,
            channel,
            selection,
            Source::Recovery(retained),
        )
        .map(Self)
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
        attachment: Box<AdmittedStorage>,
    ) -> Result<Self, String> {
        Native::bind(
            coordinator,
            caller,
            channel,
            selection,
            Source::Live(attachment),
        )
        .map(Self)
    }

    pub fn converge<S: TransactionStore>(
        self,
        control: &mut ManagedLifecycleControl<S>,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<(ManagedMutationReceipt, Option<Box<AdmittedStorage>>), ManagedLifecycleError> {
        if request.resource != self.0.expected.effect.resource {
            return Err(ManagedLifecycleError::UnsupportedEffect(DENIED.into()));
        }
        let receipt = control.converge_storage(
            self.0.caller.principal().clone(),
            actor,
            request,
            &Approval(&self.0),
            &mut Dispatch(self.0.clone()),
            &mut Verify(self.0.clone()),
        )?;
        // Transfer the original pins to the next operation only after
        // successful live reconciliation. No clone, recovery or redispatch
        // path can recreate them from the signed history alone.
        let attachment = self.0.finish_live(&receipt);
        Ok((receipt, attachment))
    }
}
