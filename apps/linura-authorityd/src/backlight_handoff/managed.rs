//! Request-local native ports. The coordinator gets only an observer. The
//! verifier has no dispatch method, including when reopening the journal.
use super::*;
use linura_control::backlight_contract::{BacklightSample, OBSERVATION, PROVIDER};
use linura_control::{
    AuthorizedEffectExecutor, IndependentManagedVerifier, ManagedApprovalAuthorizer,
    ManagedLifecycleControl, ManagedLifecycleError, ManagedMutationReceipt,
};
use linura_core::{Actor, Capability, ProviderId, RequestId, ResourceId, SupportLevel};
use linura_observation::{ObservationEnvelope, ProviderAvailability, ProviderHealth};
use linura_observation_control::ObservationCoordinator;
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::{
    ExecutionDisposition, ExecutionOutcome, ProviderError, VerificationDisposition,
    VerificationOutcome,
};
use linura_transaction::{ContentDigest, TransactionStore};
use std::sync::Mutex;
use std::time::Instant;

const UNAVAILABLE: &str = "enrolled backlight scope unavailable";

struct Native {
    caller: Arc<Authority1BacklightContext>,
    target: BacklightResourceId,
    provider: ProviderId,
    capability: CapabilityId,
    channel: Arc<NativeSessionChannel>,
    sessions: Arc<LogindSessionObserver>,
    state: Mutex<State>,
}

struct State {
    sequence: u64,
    original: u32,
    enrollment: ContentDigest,
    scope: ContentDigest,
    phase: Phase,
}

enum Phase {
    Preparing(Box<BacklightPanelObservation>),
    Released(Box<BacklightAuthorizedHandoff>),
    Recovering(Box<BacklightPanelObservation>),
    Uncertain,
}

impl State {
    fn witness(&self) -> Result<&BacklightPanelObservation, String> {
        match &self.phase {
            Phase::Preparing(panel) | Phase::Recovering(panel) => Ok(panel),
            Phase::Released(handoff) => Ok(&handoff.baseline),
            Phase::Uncertain => Err(UNAVAILABLE.into()),
        }
    }
}

impl BacklightPanelObservation {
    fn live_sample(
        &self,
        target: &BacklightResourceId,
        original: u32,
        sequence: u64,
    ) -> Result<ObservationEnvelope, String> {
        let candidate = self.caller.sample();
        let kernel = &candidate.kernel;
        let enrollment = self.enrollment(target).map_err(|_| UNAVAILABLE)?;
        let now = || unix_ms().map_err(|_| UNAVAILABLE);
        let recovery = enrollment.observe_recovery(now()?).ok_or(UNAVAILABLE)?;
        let scope = self.scope_commitment()?;
        let hardware = self
            .panel
            .generation_evidence(candidate)
            .map_err(|_| UNAVAILABLE)?;
        self.caller.revalidate().map_err(|_| UNAVAILABLE)?;
        let at = now()?;
        self.display
            .check_handoff_scope(self.display.scope(), at)
            .map_err(|_| UNAVAILABLE)?;
        enrollment
            .confirm_recovery(&recovery, at)
            .ok_or(UNAVAILABLE)?;
        let remaining = self.clock.remaining().map_err(|_| UNAVAILABLE)?;
        let end = at
            .checked_add(u64::try_from(remaining.as_millis()).map_err(|_| UNAVAILABLE)?)
            .ok_or(UNAVAILABLE)?;
        let sample = BacklightSample {
            target: target.clone(),
            hardware,
            scope,
            owner: self.display.scope().clone(),
            original,
            actual: kernel.actual_brightness,
            requested: kernel.requested_brightness,
            maximum: kernel.maximum,
            observed_at_unix_ms: candidate.session.observed_at_unix_ms,
            expires_at_unix_ms: end.min(self.display.expires_at_unix_ms()),
            sequence,
        };
        enrollment
            .observation(sample, &recovery)
            .ok_or_else(|| UNAVAILABLE.into())
    }

    fn scope_commitment(&self) -> Result<ContentDigest, String> {
        let kernel = self
            .panel
            .scope_evidence(
                self.caller.sample(),
                self.context.bus_guid(),
                self.context.pid(),
            )
            .map_err(|_| UNAVAILABLE)?;
        Ok(self.display.scope_digest(kernel, self.context.sender()))
    }
}

impl Native {
    // All reads acquire a new broker ProcessFD and native evidence. Retain
    // the previous descriptors through the new sample to detect replacement.
    fn read(
        &self,
        state: &mut State,
        deadline: Option<Instant>,
    ) -> Result<ObservationEnvelope, String> {
        let clock = BacklightDeadline::start().map_err(|_| UNAVAILABLE)?;
        let current = BacklightPanelObservation::observe_bounded(
            self.caller.clone(),
            self.target.epoch().uid(),
            &self.channel,
            &self.sessions,
            &mut state.sequence,
            clock,
            deadline,
        )?;
        let prior = state.witness()?;
        prior
            .panel
            .verify_for_worker(current.caller.sample())
            .map_err(|_| UNAVAILABLE)?;
        let sample = current.live_sample(&self.target, state.original, state.sequence)?;
        if prior.display.scope() != current.display.scope()
            || current.scope_commitment()? != state.scope
            || current
                .enrollment(&self.target)
                .map_err(|_| UNAVAILABLE)?
                .digest()
                != state.enrollment
            || deadline.is_some_and(|end| Instant::now() >= end)
        {
            return Err(UNAVAILABLE.into());
        }
        match &mut state.phase {
            Phase::Preparing(panel) | Phase::Recovering(panel) => **panel = current,
            Phase::Released(_) => (),
            Phase::Uncertain => return Err(UNAVAILABLE.into()),
        }
        Ok(sample)
    }
}

// Only the request-local channel and broker principal can answer this
// challenge. Never accept an externally supplied approval port here.
struct PanelApproval<'a>(&'a Native);

impl std::fmt::Debug for PanelApproval<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PanelApproval")
    }
}

impl ManagedApprovalAuthorizer for PanelApproval<'_> {
    fn authorize(
        &self,
        challenge: &linura_control::ManagedApprovalChallenge,
    ) -> Result<linura_control::TrustedHumanApproval, String> {
        let principal = linura_core::PrincipalId::new(self.0.caller.principal().as_str())
            .map_err(|_| UNAVAILABLE)?;
        {
            let state = self.0.state.try_lock().map_err(|_| UNAVAILABLE)?;
            let Phase::Preparing(panel) = &state.phase else {
                return Err(UNAVAILABLE.into());
            };
            if self.0.target.resource_id().as_ref().ok() != Some(challenge.resource())
                || challenge.backlight_scope() != Some(panel.display.scope())
            {
                return Err(UNAVAILABLE.into());
            }
        }
        crate::display_approval::authorize_backlight(&self.0.channel, &principal, challenge)
    }
}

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
        Ok(vec![self.0.target.resource_id().map_err(|_| {
            ProviderError::Unavailable(UNAVAILABLE.into())
        })?])
    }
    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        self.observe_authoritative_before(
            resource,
            capability,
            Instant::now() + std::time::Duration::from_secs(2),
        )
    }
    fn observe_authoritative_before(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
        deadline: Instant,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let denied = || ProviderError::Unavailable(UNAVAILABLE.into());
        if capability != &self.0.capability
            || self.0.target.resource_id().as_ref().ok() != Some(resource)
            || Instant::now() >= deadline
        {
            return Err(denied());
        }
        let mut state = self.0.state.try_lock().map_err(|_| denied())?;
        self.0.read(&mut state, Some(deadline)).map_err(|_| {
            state.phase = Phase::Uncertain;
            denied()
        })
    }
}

struct Dispatch(Arc<Native>);
struct Verify(Arc<Native>);
impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BacklightDispatch")
    }
}
impl std::fmt::Debug for Verify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BacklightReadback")
    }
}

impl AuthorizedEffectExecutor for Dispatch {
    fn execute_authorized(
        &mut self,
        authorization: AuthorizedEffect,
    ) -> Result<ExecutionOutcome, String> {
        let mut state = self.0.state.try_lock().map_err(|_| UNAVAILABLE)?;
        let Phase::Preparing(panel) = std::mem::replace(&mut state.phase, Phase::Uncertain) else {
            return Err(UNAVAILABLE.into());
        };
        let dispatch_digest = authorization.binding().dispatch_digest;
        let released = BacklightAuthorizedHandoff::dispatch(
            authorization,
            &self.0.target,
            *panel,
            &self.0.channel,
        )
        .map_err(|_| "backlight handoff uncertain")?;
        state.phase = Phase::Released(Box::new(released));
        Ok(ExecutionOutcome {
            disposition: ExecutionDisposition::Dispatched,
            dispatch_digest,
            detail: "native backlight dispatch acknowledged".into(),
        })
    }
}

impl IndependentManagedVerifier for Verify {
    fn verify_recovered_backlight(
        &mut self,
        effect: &EffectDescriptor,
        original: u32,
    ) -> Result<VerificationOutcome, String> {
        {
            let mut state = self.0.state.try_lock().map_err(|_| UNAVAILABLE)?;
            let Phase::Preparing(panel) = std::mem::replace(&mut state.phase, Phase::Uncertain)
            else {
                return Err(UNAVAILABLE.into());
            };
            state.original = original;
            state.phase = Phase::Recovering(panel);
        }
        self.verify_effect(effect)
    }

    fn verify_effect(&mut self, effect: &EffectDescriptor) -> Result<VerificationOutcome, String> {
        let mut state = self.0.state.try_lock().map_err(|_| UNAVAILABLE)?;
        let State {
            phase, sequence, ..
        } = &mut *state;
        let desired = match phase {
            Phase::Released(sent) if &sent.effect == effect => {
                sent.observe_outcome(&self.0.channel, &self.0.sessions, sequence)
                    .map_err(|_| UNAVAILABLE)?
                    == BacklightUncertainOutcome::DesiredObserved
            }
            Phase::Recovering(_) => {
                // Control separately checks the reconstructed scope and
                // original level against the signed precondition on restart.
                self.0.read(&mut state, None)?;
                let panel = state.witness()?;
                let (min, max) = panel
                    .enrollment(&self.0.target)
                    .map_err(|_| UNAVAILABLE)?
                    .bounds();
                let change = ProposedBacklightChange::from_effect(effect, min, max)
                    .map_err(|_| UNAVAILABLE)?;
                let actual = &panel.caller.sample().kernel;
                change.target() == &self.0.target
                    && actual.actual_brightness == change.native_value()
                    && actual.requested_brightness == actual.actual_brightness
            }
            _ => return Err(UNAVAILABLE.into()),
        };
        Ok(VerificationOutcome {
            disposition: if desired {
                VerificationDisposition::Satisfied
            } else {
                VerificationDisposition::Inconclusive
            },
            detail: "independent native backlight observation".into(),
        })
    }
}

/// Single-use composition for one authenticated invocation. Never installed
/// in a shared provider cache or exposed as a D-Bus mutation.
pub struct BacklightInvocation(Arc<Native>);

impl std::fmt::Debug for BacklightInvocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklightInvocation")
            .finish_non_exhaustive()
    }
}

impl BacklightInvocation {
    /// Only Control can supply a historical level, from the signed journal.
    pub fn bind(
        coordinator: &mut ObservationCoordinator,
        context: Authority1BacklightContext,
        target: BacklightResourceId,
        channel: Arc<NativeSessionChannel>,
        sessions: Arc<LogindSessionObserver>,
    ) -> Result<Self, String> {
        let mut sequence = 0;
        let panel = BacklightPanelObservation::observe(
            context,
            target.epoch().uid(),
            &channel,
            &sessions,
            &mut sequence,
        )?;
        let original = panel.caller.sample().kernel.actual_brightness;
        panel.live_sample(&target, original, sequence)?;
        let enrollment = panel.enrollment(&target).map_err(|_| UNAVAILABLE)?.digest();
        let scope = panel.scope_commitment()?;
        let caller = panel.context.clone();
        let phase = Phase::Preparing(Box::new(panel));
        let native = Arc::new(Native {
            caller,
            target,
            channel,
            sessions,
            provider: ProviderId::new(PROVIDER).map_err(|_| UNAVAILABLE)?,
            capability: CapabilityId::new(OBSERVATION).map_err(|_| UNAVAILABLE)?,
            state: Mutex::new(State {
                sequence,
                original,
                enrollment,
                scope,
                phase,
            }),
        });
        coordinator
            .register_observer(Box::new(ReadPort(native.clone())))
            .map_err(|_| UNAVAILABLE)?;
        Ok(Self(native))
    }

    pub fn converge<S: TransactionStore>(
        self,
        control: &mut ManagedLifecycleControl<S>,
        actor: Actor,
        request: PlanDesiredStateRequest,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if self.0.target.resource_id().ok().as_ref() != Some(&request.resource)
            || !self
                .0
                .state
                .try_lock()
                .is_ok_and(|state| matches!(state.phase, Phase::Preparing(_)))
        {
            return Err(ManagedLifecycleError::UnsupportedEffect(UNAVAILABLE.into()));
        }
        control.converge_backlight(
            self.0.caller.principal().clone(),
            actor,
            request,
            &PanelApproval(&self.0),
            &mut Dispatch(self.0.clone()),
            &mut Verify(self.0.clone()),
        )
    }

    pub fn recover<S: TransactionStore>(
        self,
        control: &mut ManagedLifecycleControl<S>,
        actor: Actor,
        request_id: &RequestId,
    ) -> Result<ManagedMutationReceipt, ManagedLifecycleError> {
        if !self
            .0
            .state
            .try_lock()
            .is_ok_and(|state| matches!(state.phase, Phase::Preparing(_)))
        {
            return Err(ManagedLifecycleError::UnsupportedEffect(UNAVAILABLE.into()));
        }
        control.recover_backlight_without_replay(
            self.0.caller.principal().clone(),
            actor,
            request_id,
            &mut Verify(self.0.clone()),
        )
    }
}
