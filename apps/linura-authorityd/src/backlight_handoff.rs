//! Control-owned original-session adapter. Dispatch requires both the
//! built-in operation and independently enrolled hardware. Neither is
//! enabled by a diagnostic, IPC receipt or client-supplied descriptor.

mod managed;
use crate::original_user_backlight::BacklightDeadline;
use linura_control::backlight_contract::BacklightEnrollment;
use linura_control::backlight_contract::{BacklightContractError, ProposedBacklightChange};
use linura_control::{AuthorizedEffect, BacklightDisplayReview};
use linura_core::CapabilityId;
use linura_core::{BacklightResourceId, SessionLockId};
use linura_dbus::Authority1BacklightContext;
use linura_linux_observation::LogindSessionObserver;
use linura_linux_observation::backlight::{
    candidate::{PinnedBacklightAbsence, PinnedBacklightCandidate},
    kernel::PanelWitness,
    verification::{BacklightUncertainOutcome, review_after_dispatch},
};
use linura_linux_session::NativeSessionChannel;
use linura_provider_sdk::Observer;
use linura_provider_sdk::{EffectDescriptor, ExecutionBinding};
pub use managed::BacklightInvocation;
use std::sync::Arc;

// Keep diagnostics independent of peer payloads, native service errors,
// addresses and hardware identifiers. No diagnostic is authority.
fn refused(stage: &'static str) -> String {
    eprintln!("linura-backlight: diagnostic refused at {stage}");
    "backlight absence unavailable".to_owned()
}

/// Read-only corroboration on a machine without a backlight. Both bus
/// subjects, the original owner and an empty native inventory are mandatory.
/// A missing worker or failed native read is never evidence of absence.
pub fn confirm_absence(
    context: Authority1BacklightContext,
    uid: u32,
    channel: &NativeSessionChannel,
    counter: &mut u64,
) -> Result<u32, String> {
    if uid == 0 || context.principal().as_str() != format!("unix:uid:{uid}") {
        return Err("untrusted backlight session".into());
    }
    let clock = BacklightDeadline::from_start(context.started());
    let remaining = || clock.remaining().map_err(|_| "backlight probe expired");
    let deadline = std::time::Instant::now() + remaining()?;
    *counter = counter
        .checked_add(1)
        .ok_or("native verifier sequence exhausted")?;
    let native = channel
        .observe_current_lock_before(uid, *counter, deadline)
        .map_err(|_| refused("lock"))?;
    let lock =
        SessionLockId::from_resource(&native.resource).map_err(|_| "invalid backlight lock")?;
    let scope = channel
        .observe_backlight_owner_before(&lock, deadline)
        .map_err(|_| refused("owner"))?;
    let epoch = lock.epoch();
    let caller = PinnedBacklightAbsence::observe(
        epoch,
        context.bus_guid(),
        context.sender(),
        context.pid(),
        remaining()?,
    )
    .map_err(|error| {
        use linura_linux_observation::backlight::candidate::BacklightCandidateError;
        refused(match error {
            BacklightCandidateError::SessionUnavailable => "caller-session",
            BacklightCandidateError::KernelUnavailable => "inventory-read",
            BacklightCandidateError::StaleObservation => "caller-expired",
            _ => "caller-inventory",
        })
    })?;
    if scope.lock != lock
        || scope.topology.session() != epoch
        || scope.topology.seat() != caller.session().seat_id
        || epoch.uid() != uid
    {
        return Err(refused("scope"));
    }
    let pid = channel
        .probe_backlight_absence(epoch, deadline, |guid, sender, pid, budget| {
            if guid != context.bus_guid() || sender == context.sender() || pid == context.pid() {
                return Err("untrusted worker identity".into());
            }
            let worker =
                PinnedBacklightAbsence::observe(epoch, guid, sender, pid, budget.min(remaining()?))
                    .map_err(|_| "worker login or empty inventory unverified")?;
            let evidence = worker.evidence(guid, context.pid());
            if evidence != caller.evidence(guid, context.pid()) {
                return Err("worker inventory differs from caller".into());
            }
            Ok((evidence, move || {
                worker
                    .revalidate()
                    .map_err(|_| "worker scope changed".into())
            }))
        })
        .map_err(|error| {
            refused(match error.as_str() {
                "worker-connect" => "worker-connect",
                "worker-pin" => "worker-pin",
                "worker-identify" => "worker-identify",
                "worker-subject" => "worker-subject",
                "worker-subject-image" => "worker-subject-image",
                "worker login or empty inventory unverified" => "worker-login",
                "worker inventory differs from caller" => "worker-inventory",
                "worker-challenge" => "worker-challenge",
                "worker-challenge-required" => "worker-challenge-required",
                "worker-confirmation" => "worker-confirmation",
                "worker-digest" => "worker-digest",
                "worker scope changed" => "worker-changed",
                _ => "worker-exchange",
            })
        })?;
    eprintln!("linura-backlight: challenged worker completed single-use inventory read");
    caller.revalidate().map_err(|_| refused("caller-changed"))?;
    if channel
        .observe_backlight_owner_before(&lock, deadline)
        .map_err(|_| refused("owner"))?
        != scope
    {
        return Err(refused("owner-changed"));
    }
    remaining()?;
    Ok(pid)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BacklightHandoffError {
    UnqualifiedBounds,
    InvalidEffect,
    WrongResource,
    InvalidDispatchBinding,
    WrongOriginalSession,
    WorkerUnavailable,
    InconclusiveObservation,
}

/// Collected only from the original authenticated transport and live native
/// probes. Keep native details private. A diagnostic reply cannot be parsed
/// back into a baseline, supplied by a client or used to grant an effect.
pub struct BacklightPanelObservation {
    context: Arc<Authority1BacklightContext>,
    clock: BacklightDeadline,
    caller: PinnedBacklightCandidate,
    panel: PanelWitness,
    display: BacklightDisplayReview,
}

impl std::fmt::Debug for BacklightPanelObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklightPanelObservation")
            .finish_non_exhaustive()
    }
}

impl BacklightPanelObservation {
    pub fn observe(
        context: Authority1BacklightContext,
        uid: u32,
        channel: &NativeSessionChannel,
        sessions: &LogindSessionObserver,
        counter: &mut u64,
    ) -> Result<Self, String> {
        let clock = BacklightDeadline::from_start(context.started());
        Self::observe_bounded(
            Arc::new(context),
            uid,
            channel,
            sessions,
            counter,
            clock,
            None,
        )
    }

    fn observe_bounded(
        context: Arc<Authority1BacklightContext>,
        uid: u32,
        channel: &NativeSessionChannel,
        sessions: &LogindSessionObserver,
        counter: &mut u64,
        clock: BacklightDeadline,
        outer: Option<std::time::Instant>,
    ) -> Result<Self, String> {
        if uid == 0 || context.principal().as_str() != format!("unix:uid:{uid}") {
            return Err("untrusted backlight session".into());
        }
        let end = std::time::Instant::now()
            + clock
                .remaining()
                .map_err(|_| "backlight observation expired")?;
        let end = outer.map_or(end, |limit| limit.min(end));
        let sequence = counter
            .checked_add(1)
            .ok_or("native verifier sequence exhausted")?;
        *counter = sequence;
        let native = channel.observe_current_lock_before(uid, sequence, end)?;
        let lock =
            SessionLockId::from_resource(&native.resource).map_err(|error| error.to_string())?;
        let ((caller, panel), display) = BacklightDisplayReview::query(
            context.principal(),
            &lock,
            |deadline| channel.observe_backlight_owner_before(&lock, deadline),
            |scope, deadline| {
                let caller = PinnedBacklightCandidate::observe(
                    lock.epoch(),
                    context.bus_guid(),
                    context.sender(),
                    context.pid(),
                    deadline.saturating_duration_since(std::time::Instant::now()),
                )
                .map_err(|_| "native backlight is unavailable, ambiguous or unsupported")?;
                let candidate = caller.sample();
                if candidate.session.boot_id != lock.epoch().boot().as_str()
                    || candidate.session.created_monotonic_us != lock.epoch().created_monotonic_us()
                    || candidate.session.uid != uid
                    || candidate.session.session_id != lock.epoch().session_id()
                    || candidate.session.seat_id != scope.topology.seat()
                {
                    return Err("native backlight differs from the original login or seat".into());
                }

                let panel = PanelWitness::capture(candidate)
                    .map_err(|_| "physical backlight panel is unproven")?;
                Ok((caller, panel))
            },
            |(caller, panel), deadline| {
                let display = channel.observe_backlight_display_before(
                    uid,
                    panel.connector(),
                    sequence,
                    deadline,
                )?;
                if std::time::Instant::now() >= deadline || panel.verify(caller.sample()).is_err() {
                    return Err("physical backlight changed during display discovery".into());
                }
                Ok(display)
            },
            |deadline| {
                sessions
                    .observe_authoritative_before(
                        &lock.epoch().resource_id().map_err(|e| e.to_string())?,
                        &CapabilityId::new("session.epoch.observe").map_err(|e| e.to_string())?,
                        deadline,
                    )
                    .map_err(|e| e.to_string())
            },
            || {
                clock
                    .remaining()
                    .map(|remaining| {
                        remaining.min(end.saturating_duration_since(std::time::Instant::now()))
                    })
                    .map_err(|_| "backlight observation budget expired".to_owned())
            },
        )?;
        // The display, owner and login queries can outlive the original
        // client. Keep its actual broker ProcessFD pinned across all of them.
        caller
            .revalidate()
            .map_err(|_| "original backlight caller or inventory changed")?;
        panel
            .verify(caller.sample())
            .map_err(|_| "physical backlight changed")?;
        clock
            .remaining()
            .map_err(|_| "backlight observation expired")?;
        Ok(Self {
            context,
            clock,
            caller,
            panel,
            display,
        })
    }

    pub fn into_diagnostic(self) -> Result<linura_dbus::BacklightCandidateWire, String> {
        self.clock
            .remaining()
            .map_err(|_| "backlight observation expired")?;
        let lock = &self.display.scope().lock;
        let candidate = self.caller.sample();
        let resource = lock
            .epoch()
            .resource_id()
            .map_err(|error| error.to_string())?;
        Ok((
            resource.as_str().into(),
            candidate.kernel.identity.name.clone(),
            candidate.kernel.maximum,
            candidate.kernel.requested_brightness,
            candidate.kernel.actual_brightness,
        ))
    }
}

/// Retain the pre-dispatch witnesses across fresh, independent readback.
struct BacklightAuthorizedHandoff {
    effect: EffectDescriptor,
    target: BacklightResourceId,
    native_value: u32,
    baseline: BacklightPanelObservation,
    qualified_minimum: u32,
    enrollment: BacklightEnrollment,
    dispatched_at_unix_ms: u64,
}

fn unix_ms() -> Result<u64, BacklightHandoffError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or(BacklightHandoffError::WorkerUnavailable)
}

impl BacklightPanelObservation {
    fn enrollment(
        &self,
        target: &BacklightResourceId,
    ) -> Result<BacklightEnrollment, BacklightHandoffError> {
        let hardware = self
            .panel
            .generation_evidence(self.caller.sample())
            .map_err(|_| BacklightHandoffError::InconclusiveObservation)?;
        BacklightEnrollment::accepted(target, hardware, unix_ms()?)
            .ok_or(BacklightHandoffError::UnqualifiedBounds)
    }
}

// A timestamp is correlation only. Never let a later readback place an
// alleged dispatch before review or past any original deadline.
fn dispatch_window(
    started: u64,
    reviewed: u64,
    exclusive_end: u64,
    remaining: std::time::Duration,
) -> Result<std::ops::Range<u64>, BacklightHandoffError> {
    let invalid = BacklightHandoffError::InvalidDispatchBinding;
    let millis = u64::try_from(remaining.as_millis()).map_err(|_| invalid)?;
    let end = reviewed
        .checked_add(millis)
        .ok_or(invalid)?
        .min(exclusive_end);
    if started == 0 || reviewed < started || reviewed >= end {
        return Err(invalid);
    }
    Ok(reviewed..end)
}

// The final pre-send check can shorten the original deadline. A reply
// received outside that tighter interval is already indeterminate.
fn acknowledged_in_window(
    release: Option<std::ops::Range<u64>>,
    dispatched: u64,
    received: u64,
) -> bool {
    release.is_some_and(|window| {
        window.contains(&dispatched) && dispatched <= received && received < window.end
    })
}

fn require_original_worker_scope(
    worker_lock: &SessionLockId,
    resource: &BacklightResourceId,
) -> Result<(), BacklightHandoffError> {
    if worker_lock.epoch() != resource.epoch() {
        return Err(BacklightHandoffError::WrongOriginalSession);
    }
    Ok(())
}

impl std::fmt::Debug for BacklightAuthorizedHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklightAuthorizedHandoff")
            .finish_non_exhaustive()
    }
}

impl BacklightAuthorizedHandoff {
    /// Consumes the single durably reserved dispatch. Any uncertainty
    /// leaves recovery with only an observation port.
    fn dispatch(
        authorized: AuthorizedEffect,
        expected: &BacklightResourceId,
        baseline: BacklightPanelObservation,
        control_bus: &NativeSessionChannel,
    ) -> Result<Self, BacklightHandoffError> {
        let (qualified_minimum, reviewed_maximum) = authorized
            .backlight_bounds()
            .ok_or(BacklightHandoffError::InvalidDispatchBinding)?;
        let kernel_scope = baseline
            .panel
            .scope_evidence(
                baseline.caller.sample(),
                baseline.context.bus_guid(),
                baseline.context.pid(),
            )
            .map_err(|_| BacklightHandoffError::InconclusiveObservation)?;
        if reviewed_maximum != baseline.caller.sample().kernel.maximum
            || !authorized.matches_backlight_scope(
                &baseline.display,
                kernel_scope,
                baseline.context.sender(),
            )
        {
            return Err(BacklightHandoffError::InvalidDispatchBinding);
        }
        let display = &baseline.display;
        let worker_lock = &display.scope().lock;
        require_original_worker_scope(worker_lock, expected)?;
        let now = unix_ms;
        let enrollment = baseline.enrollment(expected)?;
        if enrollment.bounds() != (qualified_minimum, reviewed_maximum)
            || !authorized.matches_backlight_enrollment(&enrollment)
        {
            return Err(BacklightHandoffError::UnqualifiedBounds);
        }
        let digest = crate::challenge_digest(enrollment.digest().as_str())
            .map_err(|_| BacklightHandoffError::InvalidDispatchBinding)?;
        let recovery = enrollment
            .observe_recovery(now()?)
            .ok_or(BacklightHandoffError::UnqualifiedBounds)?;
        let kernel = &baseline.caller.sample().kernel;
        let started = std::time::Instant::now();
        let issued_check = now()?;
        let authority_end = authorized
            .backlight_expiry_for(kernel.actual_brightness, issued_check)
            .ok_or(BacklightHandoffError::InvalidDispatchBinding)?;
        let budget = display
            .expires_at_unix_ms()
            .checked_sub(issued_check)
            .filter(|ms| (1..=2000).contains(ms))
            .ok_or(BacklightHandoffError::WorkerUnavailable)?
            .min(authority_end.saturating_sub(issued_check))
            .min(recovery.expires_at_unix_ms().saturating_sub(issued_check));
        let duration = std::time::Duration::from_millis(budget).min(
            baseline
                .clock
                .remaining()
                .map_err(|_| BacklightHandoffError::WorkerUnavailable)?,
        );
        let deadline = started + duration;
        let exclusive_end = dispatch_window(
            issued_check,
            issued_check,
            authority_end.min(display.expires_at_unix_ms()),
            duration,
        )?
        .end;
        let initial = control_bus
            .observe_backlight_owner_before(worker_lock, deadline)
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        display
            .check_handoff_scope(&initial, now()?)
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        baseline
            .panel
            .verify_for_worker(baseline.caller.sample())
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        let maximum = kernel.maximum;
        let native_value = validate_handoff_parts(
            authorized.effect(),
            authorized.binding(),
            expected,
            qualified_minimum,
            maximum,
        )?;
        if native_value == kernel.actual_brightness {
            return Err(BacklightHandoffError::InvalidEffect);
        }
        // The same pinned worker must independently reconstruct the reserved
        // effect and recheck eligibility before the single release.
        let review = linura_linux_session::BacklightReservationReview {
            target: expected.clone(),
            original: kernel.actual_brightness,
            desired: native_value,
            minimum: qualified_minimum,
            maximum,
            expires_unix_ms: exclusive_end,
            dispatch: authorized.binding().dispatch_digest,
        };
        let original = &baseline.caller;
        let pinned = &baseline.panel;
        let reviewed = std::cell::Cell::new(None);
        let release = &reviewed;
        let evidence_source = &enrollment;
        let clock = &baseline.clock;
        let permit = &authorized;
        let proof = &recovery;
        let dispatched_at_unix_ms = control_bus
            .dispatch_backlight_reservation(
                review,
                authorized.binding(),
                deadline,
                |guid, sender, pid, budget| {
                    if guid != baseline.context.bus_guid()
                        || sender == baseline.context.sender()
                        || pid == baseline.context.pid()
                    {
                        return Err("untrusted worker identity".into());
                    }
                    let worker = PinnedBacklightCandidate::observe(
                        expected.epoch(),
                        guid,
                        sender,
                        pid,
                        budget.min(
                            baseline
                                .clock
                                .remaining()
                                .map_err(|_| "expired worker probe")?,
                        ),
                    )
                    .map_err(|_| "unverified worker session")?;
                    let candidate = worker.sample();
                    if candidate.session.logind_owner
                        != baseline.caller.sample().session.logind_owner
                        || candidate.session.seat_id != baseline.caller.sample().session.seat_id
                        || candidate.session.observed_at_unix_ms
                            <= baseline.caller.sample().session.observed_at_unix_ms
                        || candidate.kernel != baseline.caller.sample().kernel
                        || baseline.panel.verify_for_worker(candidate).is_err()
                    {
                        return Err("worker inventory changed".into());
                    }
                    baseline
                        .caller
                        .revalidate()
                        .map_err(|_| "original caller changed during worker identification")?;
                    let current = control_bus
                        .observe_backlight_owner_before(worker_lock, deadline)
                        .map_err(|_| "worker scope unavailable")?;
                    display
                        .check_handoff_scope(
                            &current,
                            now().map_err(|_| "worker clock unavailable")?,
                        )
                        .map_err(|_| "worker scope unavailable")?;
                    if kernel.power != 0
                        || kernel.actual_brightness != kernel.requested_brightness
                        || kernel.actual_brightness < qualified_minimum
                        || kernel.actual_brightness > kernel.maximum
                    {
                        return Err("inconclusive worker observation".into());
                    }
                    baseline
                        .clock
                        .remaining()
                        .map_err(|_| "worker scope unavailable")?;
                    display
                        .check_handoff_scope(
                            &current,
                            now().map_err(|_| "worker clock unavailable")?,
                        )
                        .map_err(|_| "worker scope unavailable")?;
                    let evidence = baseline
                        .panel
                        .worker_evidence(candidate, guid, baseline.context.pid())
                        .map_err(|_| "worker inventory changed")?;
                    Ok((evidence, move || {
                        worker.revalidate().map_err(|_| "worker subject changed")?;
                        original
                            .revalidate()
                            .map_err(|_| "original subject changed")?;
                        pinned
                            .verify_for_worker(original.sample())
                            .map_err(|_| "panel changed during review")?;
                        let scope = control_bus
                            .observe_backlight_owner_before(worker_lock, deadline)
                            .map_err(|_| "worker owner unavailable")?;
                        let check_time = || now().map_err(|_| "worker clock unavailable");
                        let fresh = evidence_source
                            .observe_recovery(check_time()?)
                            .ok_or("recovery unavailable")?;
                        let at = check_time()?;
                        display
                            .check_handoff_scope(&scope, at)
                            .map_err(|_| "worker scope changed")?;
                        evidence_source
                            .confirm_recovery(proof, at)
                            .ok_or("recovery expired")?;
                        evidence_source
                            .confirm_recovery(&fresh, at)
                            .ok_or("recovery changed")?;
                        if permit.backlight_expiry_for(kernel.actual_brightness, at)
                            != Some(authority_end)
                            || fresh.expires_at_unix_ms() < exclusive_end
                        {
                            return Err("worker authorization expired".into());
                        }
                        let remaining = clock.remaining().map_err(|_| "worker deadline expired")?;
                        let window = dispatch_window(
                            issued_check,
                            at,
                            exclusive_end,
                            remaining
                                .min(deadline.saturating_duration_since(std::time::Instant::now())),
                        )
                        .map_err(|_| "release window expired")?;
                        release.set(Some(window));
                        Ok(())
                    }))
                },
                digest,
            )
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        // A successful write changes the baseline levels. Recheck owner
        // continuity here and compare levels only via independent readback.
        let final_scope = control_bus
            .observe_backlight_owner_before(worker_lock, deadline)
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        display
            .check_handoff_scope(&final_scope, now()?)
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        let returned = now()?;
        baseline
            .clock
            .remaining()
            .map_err(|_| BacklightHandoffError::WorkerUnavailable)?;
        if !acknowledged_in_window(reviewed.take(), dispatched_at_unix_ms, returned)
            || std::time::Instant::now() >= deadline
        {
            return Err(BacklightHandoffError::InvalidDispatchBinding);
        }
        let (effect, _) = authorized.into_executor_request();
        Ok(Self {
            enrollment,
            dispatched_at_unix_ms,
            baseline,
            qualified_minimum,
            effect,
            target: expected.clone(),
            native_value,
        })
    }

    /// Reopen the original caller and independently read native brightness,
    /// display, session and lock after a recorded dispatch. No executor reply
    /// or supplied sample is accepted. Returning an observed value does not
    /// settle a transaction or authorize retry. A lost caller fails closed.
    fn observe_outcome(
        &self,
        channel: &NativeSessionChannel,
        sessions: &LogindSessionObserver,
        counter: &mut u64,
    ) -> Result<BacklightUncertainOutcome, BacklightHandoffError> {
        let uncertain = BacklightHandoffError::InconclusiveObservation;
        let dispatched_at_unix_ms = self.dispatched_at_unix_ms;
        let before = &self.baseline;
        // A postcondition is an independent acquisition. It cannot extend
        // the pre-dispatch deadline or replace the original bus identity.
        let after = BacklightPanelObservation::observe_bounded(
            before.context.clone(),
            self.target.epoch().uid(),
            channel,
            sessions,
            counter,
            BacklightDeadline::start().map_err(|_| uncertain)?,
            None,
        )
        .map_err(|_| uncertain)?;
        let current = after.enrollment(&self.target)?;
        let recovery = current.observe_recovery(unix_ms()?).ok_or(uncertain)?;
        if current.digest() != self.enrollment.digest()
            || before.panel.connector() != after.panel.connector()
            || before
                .panel
                .verify_for_worker(after.caller.sample())
                .is_err()
        {
            return Err(uncertain);
        }
        before
            .display
            .verify_after(&after.display, dispatched_at_unix_ms)
            .map_err(|_| uncertain)?;
        let outcome = review_after_dispatch(
            before.caller.sample(),
            after.caller.sample(),
            self.native_value,
            self.qualified_minimum,
            dispatched_at_unix_ms,
            after.display.reviewed_at_unix_ms(),
        )
        .map_err(|_| uncertain)?;
        current
            .confirm_recovery(&recovery, unix_ms()?)
            .ok_or(uncertain)?;
        after.clock.remaining().map_err(|_| uncertain)?;
        Ok(outcome)
    }
}

fn validate_handoff_parts(
    effect: &EffectDescriptor,
    binding: &ExecutionBinding,
    expected: &BacklightResourceId,
    qualified_minimum: u32,
    maximum: u32,
) -> Result<u32, BacklightHandoffError> {
    // A caller cannot replace the physical qualification with a zero floor,
    // overflow value, or malformed provider payload.
    let change = ProposedBacklightChange::from_effect(effect, qualified_minimum, maximum).map_err(
        |error| match error {
            BacklightContractError::UnqualifiedMinimum => BacklightHandoffError::UnqualifiedBounds,
            _ => BacklightHandoffError::InvalidEffect,
        },
    )?;
    if change.target() != expected {
        return Err(BacklightHandoffError::WrongResource);
    }
    // This authenticates the *integrity of correlation fields only*.
    // Admission authority comes from consuming AuthorizedEffect above.
    binding
        .validate_for(effect)
        .map_err(|_| BacklightHandoffError::InvalidDispatchBinding)?;
    Ok(change.native_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{BacklightDeviceGeneration, BootId, SessionEpoch};
    use linura_provider_sdk::ComponentDigest;

    #[test]
    fn backlight_acknowledgement_never_outlives_the_final_release() {
        let valid = |sent, received| acknowledged_in_window(Some(112..123), sent, received);
        assert!(valid(112, 112));
        assert!(valid(115, 122));
        assert!(!valid(111, 115));
        assert!(!valid(115, 114));
        assert!(!valid(115, 123));
        assert!(!valid(123, 123));
        assert!(!acknowledged_in_window(None, 115, 116));
    }

    #[test]
    fn readback_requires_dispatch_inside_the_original_review_and_clock_bounds() {
        let window =
            |now, end, ms| dispatch_window(100, now, end, std::time::Duration::from_millis(ms));
        assert_eq!(window(110, 150, 100), Ok(110..150));
        assert_eq!(window(110, 150, 5), Ok(110..115));
        for invalid in [
            window(99, 150, 5),
            window(150, 150, 5),
            window(110, 150, 0),
            window(u64::MAX - 1, u64::MAX, 2),
        ] {
            assert_eq!(invalid, Err(BacklightHandoffError::InvalidDispatchBinding));
        }
    }

    fn resource(device: &str) -> BacklightResourceId {
        let epoch = SessionEpoch::new(
            BootId::new("abcd1234-1234-4567-89ab-0123456789ab")
                .unwrap_or_else(|e| unreachable!("{e}")),
            1000,
            "c2",
            42,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        BacklightResourceId::new(
            epoch,
            BacklightDeviceGeneration::new(device).unwrap_or_else(|e| unreachable!("{e}")),
        )
        .unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn fixture() -> (BacklightResourceId, EffectDescriptor, ExecutionBinding) {
        let target = resource("98765432-1234-4567-89ab-0123456789ab");
        let effect = ProposedBacklightChange::new(target.clone(), "50", 20, 100)
            .unwrap_or_else(|e| unreachable!("{e:?}"))
            .effect_descriptor()
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        let digest = ComponentDigest::parse_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        let binding = ExecutionBinding::new(
            "transaction:v1:original-user-backlight-test",
            1,
            2,
            digest,
            digest,
            &effect,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        (target, effect, binding)
    }

    #[test]
    fn exact_effect_and_dispatch_correlation_validate_as_data_only() {
        let (target, effect, binding) = fixture();
        assert_eq!(
            validate_handoff_parts(&effect, &binding, &target, 20, 100),
            Ok(50)
        );
        // This does NOT create a real AuthorizedEffect or an executable grant.
    }

    #[test]
    fn same_uid_and_session_cannot_substitute_a_different_device_generation() {
        let (target, effect, binding) = fixture();
        let substituted = resource("98765432-1234-4567-89ab-0123456789ac");
        assert_ne!(target, substituted);
        assert_eq!(
            validate_handoff_parts(&effect, &binding, &substituted, 20, 100),
            Err(BacklightHandoffError::WrongResource)
        );
    }

    #[test]
    fn worker_session_must_match_the_exact_original_effect_user_and_epoch() {
        use linura_core::{SecurityOwnerInvocationId, SessionLockId};

        let target = resource("98765432-1234-4567-89ab-0123456789ab");
        let invocation = SecurityOwnerInvocationId::new("12345678-1234-4567-89ab-0123456789ab")
            .unwrap_or_else(|error| unreachable!("{error}"));
        let correct = SessionLockId::new(target.epoch().clone(), invocation.clone(), 1)
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(require_original_worker_scope(&correct, &target), Ok(()));

        let other_epoch = SessionEpoch::new(
            BootId::new("abcd1234-1234-4567-89ab-0123456789ab")
                .unwrap_or_else(|error| unreachable!("{error}")),
            1001,
            "c2",
            42,
        )
        .unwrap_or_else(|error| unreachable!("{error}"));
        let wrong_user = SessionLockId::new(other_epoch, invocation, 1)
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(
            require_original_worker_scope(&wrong_user, &target),
            Err(BacklightHandoffError::WrongOriginalSession)
        );
    }

    #[test]
    fn zero_or_invalid_floor_does_not_turn_correlation_into_qualification() {
        let (target, effect, binding) = fixture();
        for (minimum, maximum) in [(0, 100), (101, 100), (20, 0)] {
            assert_eq!(
                validate_handoff_parts(&effect, &binding, &target, minimum, maximum),
                Err(BacklightHandoffError::UnqualifiedBounds)
            );
        }
    }

    #[test]
    fn changed_target_method_extra_key_or_provider_are_denied() {
        let (target, effect, binding) = fixture();
        let mut changed = effect.clone();
        changed.operation = "write-sysfs".into();
        assert_eq!(
            validate_handoff_parts(&changed, &binding, &target, 20, 100),
            Err(BacklightHandoffError::InvalidEffect)
        );
        let mut changed = effect.clone();
        changed
            .canonical_payload
            .extend_from_slice(b"subsystem=leds\n");
        assert_eq!(
            validate_handoff_parts(&changed, &binding, &target, 20, 100),
            Err(BacklightHandoffError::InvalidEffect)
        );
        let mut changed = effect.clone();
        changed.provider = linura_core::ProviderId::new("untrusted-backlight")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            validate_handoff_parts(&changed, &binding, &target, 20, 100),
            Err(BacklightHandoffError::InvalidEffect)
        );
    }

    #[test]
    fn cloned_and_forged_correlation_material_never_passes_integrity_review() {
        let (target, effect, binding) = fixture();
        let mut changed = binding.clone();
        changed.generation += 1;
        assert_eq!(
            validate_handoff_parts(&effect, &changed, &target, 20, 100),
            Err(BacklightHandoffError::InvalidDispatchBinding)
        );
        let mut changed = binding.clone();
        changed.state_version += 1;
        assert_eq!(
            validate_handoff_parts(&effect, &changed, &target, 20, 100),
            Err(BacklightHandoffError::InvalidDispatchBinding)
        );
        let mut changed = binding.clone();
        changed.transaction_id.push_str("-replayed");
        assert_eq!(
            validate_handoff_parts(&effect, &changed, &target, 20, 100),
            Err(BacklightHandoffError::InvalidDispatchBinding)
        );
        let mut changed = binding.clone();
        changed.authority_use_digest = effect.digest();
        assert_eq!(
            validate_handoff_parts(&effect, &changed, &target, 20, 100),
            Err(BacklightHandoffError::InvalidDispatchBinding)
        );
    }
}
