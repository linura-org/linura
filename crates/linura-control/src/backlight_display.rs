//! S21-3 display correlation. Control schedules the bounded mechanisms and
//! applies S21-2 safety to the current layout without proposing a modeset.
use crate::{AuthenticatedPrincipal, DisplayLayoutSafetyReview, DisplaySafetyError};
use linura_core::{BacklightDisplayScope, DisplayOutputId, DisplayOutputLayout, SessionLockId};
use linura_observation::{DisplayObservationFacts, ObservationEnvelope, ObservedValue};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A read-only comparison. No durable approval, device enrollment or worker
/// permit can be reconstructed from this value.
#[derive(Debug)]
pub struct BacklightDisplayReview {
    scope: BacklightDisplayScope,
    panel: DisplayOutputId,
    facts: DisplayObservationFacts,
    continuity: linura_transaction::ContentDigest,
    expires_at_unix_ms: u64,
    reviewed_at_unix_ms: u64,
    sequences: [u64; 3],
    observed: [u64; 3],
}

impl BacklightDisplayReview {
    /// Compare the scope of a fresh read to the durable review. The kernel
    /// adapter binds the bus, caller PID, login, owner, panel and udev lineage.
    /// The sender disambiguates connections in the same process.
    #[must_use]
    pub fn scope_digest(
        &self,
        kernel: linura_provider_sdk::ComponentDigest,
        sender: &str,
    ) -> linura_transaction::ContentDigest {
        linura_transaction::digest_parts(
            "linura.control.backlight-scope.v1",
            [
                self.continuity.as_str().as_bytes(),
                kernel.to_hex().as_bytes(),
                sender.as_bytes(),
            ],
        )
    }

    pub fn review(
        principal: &AuthenticatedPrincipal,
        scope: BacklightDisplayScope,
        panel: DisplayOutputId,
        display: &ObservationEnvelope,
        session: &ObservationEnvelope,
        coverage: &ObservationEnvelope,
        now: u64,
    ) -> Result<Self, DisplaySafetyError> {
        if scope.lock.epoch() != scope.topology.session()
            || panel.topology() != &scope.topology
            || matches!(scope.security_epoch, 0 | u64::MAX)
            || SessionLockId::from_resource(&coverage.resource).as_ref() != Ok(&scope.lock)
            || coverage.attributes.get("secure") != Some(&ObservedValue::Bool(scope.secure))
        {
            return Err(DisplaySafetyError::LockCoverage);
        }
        let facts = DisplayObservationFacts::from_envelope(display, &scope.topology, now)
            .map_err(|_| DisplaySafetyError::Display)?;
        let safety = DisplayLayoutSafetyReview::review(
            principal,
            facts.layout(),
            display,
            session,
            coverage,
            now,
        )?;
        // A powered external monitor cannot substitute for the selected panel.
        let independent = facts.layout().outputs().iter().any(|entry| {
            matches!(entry, DisplayOutputLayout::Enabled { output, mirror: None, .. } if output == &panel)
        });
        if !facts.powered_outputs().contains(&panel) || !independent {
            return Err(DisplaySafetyError::NoVisibleRecoveryOutput);
        }
        let material = |observation| {
            crate::durable_authority::digest_backlight_facts(observation)
                .map_err(|_| DisplaySafetyError::Display)
        };
        let continuity = linura_transaction::digest_parts(
            "linura.control.backlight-display-continuity.v1",
            [
                material(display)?.as_str().as_bytes(),
                material(session)?.as_str().as_bytes(),
                material(coverage)?.as_str().as_bytes(),
                &scope.security_epoch.to_be_bytes(),
                &panel.handle().to_be_bytes(),
                &panel.generation().to_be_bytes(),
            ],
        );
        Ok(Self {
            continuity,
            scope,
            panel,
            facts,
            expires_at_unix_ms: safety.expires_at_unix_ms(),
            reviewed_at_unix_ms: now,
            observed: [
                display.observed_at_unix_ms,
                session.observed_at_unix_ms,
                coverage.observed_at_unix_ms,
            ],
            sequences: [display.sequence, session.sequence, coverage.sequence],
        })
    }

    pub fn scope(&self) -> &BacklightDisplayScope {
        &self.scope
    }
    pub fn panel(&self) -> &DisplayOutputId {
        &self.panel
    }
    pub fn reviewed_at_unix_ms(&self) -> u64 {
        self.reviewed_at_unix_ms
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// The signed plan must separately bind hardware, calibration and recovery.
    /// A read-only or headless display projection is never handoff evidence.
    pub fn check_handoff_scope(
        &self,
        fresh: &BacklightDisplayScope,
        now: u64,
    ) -> Result<(), DisplaySafetyError> {
        if now < self.reviewed_at_unix_ms || now >= self.expires_at_unix_ms {
            return Err(DisplaySafetyError::Freshness);
        }
        if fresh != &self.scope
            || fresh.secure
            || self
                .facts
                .recovery_metadata()
                .is_none_or(|m| !m.contains_key(&self.panel))
        {
            return Err(DisplaySafetyError::LockCoverage);
        }
        Ok(())
    }

    /// Brightness must leave the entire display and its protection unchanged.
    /// Independent native readback of the brightness itself remains necessary.
    pub fn verify_after(&self, after: &Self, dispatched: u64) -> Result<(), DisplaySafetyError> {
        self.check_handoff_scope(&after.scope, dispatched)?;
        if after.reviewed_at_unix_ms <= dispatched
            || after
                .observed
                .iter()
                .any(|t| *t <= dispatched || *t > after.reviewed_at_unix_ms)
            || self
                .sequences
                .iter()
                .zip(after.sequences)
                .any(|(before, after)| after <= *before)
        {
            return Err(DisplaySafetyError::Freshness);
        }
        if self.panel != after.panel
            || self.facts != after.facts
            || self.continuity != after.continuity
        {
            return Err(DisplaySafetyError::Postcondition);
        }
        Ok(())
    }

    /// Bracket original-caller discovery with the independently supervised
    /// owner. Platform handles never enter Control. Each stage can only spend
    /// the remainder of one original deadline. Fail without retry or caching.
    pub fn query<T>(
        principal: &AuthenticatedPrincipal,
        lock: &SessionLockId,
        mut owner: impl FnMut(Instant) -> Result<BacklightDisplayScope, String>,
        candidate: impl FnOnce(&BacklightDisplayScope, Instant) -> Result<T, String>,
        display: impl FnOnce(
            &T,
            Instant,
        ) -> Result<
            (ObservationEnvelope, ObservationEnvelope, DisplayOutputId),
            String,
        >,
        session: impl FnOnce(Instant) -> Result<ObservationEnvelope, String>,
        mut remaining: impl FnMut() -> Result<Duration, String>,
    ) -> Result<(T, Self), String> {
        if lock.epoch().uid() == 0
            || principal.as_str() != format!("unix:uid:{}", lock.epoch().uid())
        {
            return Err("backlight owner differs from authenticated principal".into());
        }
        let mut end = Instant::now() + Duration::from_secs(2);
        let mut deadline = || {
            let now = Instant::now();
            end = now + remaining()?.min(end.saturating_duration_since(now));
            if Instant::now() >= end {
                return Err("backlight discovery expired".to_owned());
            }
            Ok(end)
        };
        let scope = owner(deadline()?)?;
        if &scope.lock != lock
            || scope.topology.session() != lock.epoch()
            || matches!(scope.security_epoch, 0 | u64::MAX)
        {
            return Err("backlight login generation changed".into());
        }
        let native = candidate(&scope, deadline()?)?;
        let (display, coverage, panel) = display(&native, deadline()?)?;
        let session = session(deadline()?)?;
        if owner(deadline()?)? != scope {
            return Err("backlight display or security generation changed".into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "backlight clock unavailable")?;
        let review = Self::review(
            principal,
            scope,
            panel,
            &display,
            &session,
            &coverage,
            u64::try_from(now.as_millis()).map_err(|_| "backlight clock overflow")?,
        )
        .map_err(|e| e.to_string())?;
        deadline()?;
        Ok((native, review))
    }
}
