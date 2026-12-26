//! Admission for the exact physical generation, calibration revision and
//! independently tested recovery channel. Native discovery can corroborate an
//! existing enrollment. It cannot enroll a panel or choose its visible floor.
use super::{BacklightResourceId, BacklightSafety, NATIVE_CHANGE_KEY, OBSERVATION, PROVIDER};
use linura_core::{CapabilityId, ProviderId, ResourceId};
use linura_observation::{ObservationAuthority, ObservationEnvelope, ObservedValue};
use linura_provider_sdk::ComponentDigest;
use linura_transaction::{ContentDigest, digest_parts};
use std::collections::BTreeMap;

const RECOVERY_PROVIDER: &str = "backlight-independent-recovery";
const RECOVERY_CAPABILITY: &str = "display.backlight.recovery.observe";
const SAMPLE_LIMIT_MS: u64 = 2_000;

// No physical asset has been accepted by Q11. Only the trusted release
// integration may supply these records and the associated bounded mechanism.
// No disk file, client input, observer assertion or fixture can populate this.
const ACCEPTED: &[Record] = &[];

struct Record {
    target: BacklightResourceId,
    topology: linura_core::DisplayTopologyId,
    hardware: ComponentDigest,
    // These are independently verified, immutable evidence references. The
    // release reference covers source, substrate, provider versions and review.
    release: ContentDigest,
    calibration: ContentDigest,
    recovery: ContentDigest,
    minimum: u32,
    maximum: u32,
    valid_from: u64,
    valid_until: u64,
    probe: fn(&Record, u64) -> Option<ObservationEnvelope>,
}

impl Record {
    fn valid(&self, now: u64) -> bool {
        self.valid_from > 0
            && self.valid_until < u64::MAX
            && (self.valid_from..self.valid_until).contains(&now)
            && self.topology.session() == self.target.epoch()
            && self.minimum > 0
            && self.minimum < self.maximum
            && self.hardware != ComponentDigest::from_bytes([0; 32])
            && self.release != ContentDigest::zero()
            && self.calibration != ContentDigest::zero()
            && self.recovery != ContentDigest::zero()
            && self.release != self.calibration
            && self.release != self.recovery
            && self.calibration != self.recovery
    }

    fn digest(&self) -> Option<ContentDigest> {
        Some(digest_parts(
            "linura.control.backlight-enrollment.v1",
            [
                self.target.resource_id().ok()?.as_str().as_bytes(),
                self.topology.resource_id().ok()?.as_str().as_bytes(),
                self.hardware.to_hex().as_bytes(),
                self.release.as_str().as_bytes(),
                self.calibration.as_str().as_bytes(),
                self.recovery.as_str().as_bytes(),
                &self.minimum.to_be_bytes(),
                &self.maximum.to_be_bytes(),
                &self.valid_from.to_be_bytes(),
                &self.valid_until.to_be_bytes(),
            ],
        ))
    }

    fn recovery_resource(&self) -> Option<ResourceId> {
        ResourceId::new(format!("backlight-recovery:{}", self.recovery.hex())).ok()
    }
}

/// A matching release record never authorizes a write. It must still match
/// the live session and hardware generation and a fresh independent probe.
pub struct BacklightEnrollment {
    record: &'static Record,
    digest: ContentDigest,
    resolved: u64,
}

impl std::fmt::Debug for BacklightEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BacklightEnrollment")
            .finish_non_exhaustive()
    }
}

/// Single independently sampled recovery observation. No public factory or
/// conversion from a caller-authored envelope.
pub struct BacklightRecovery {
    observation: ObservationEnvelope,
    expires: u64,
}

impl std::fmt::Debug for BacklightRecovery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BacklightRecovery")
            .finish_non_exhaustive()
    }
}

impl BacklightRecovery {
    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires
    }
}

/// Inputs from the pinned native reader and Control's display safety review.
/// No enrollment, minimum or recovery decision is accepted from that reader.
pub struct BacklightSample {
    pub target: BacklightResourceId,
    pub hardware: ComponentDigest,
    pub scope: ContentDigest,
    pub owner: linura_core::BacklightDisplayScope,
    pub original: u32,
    pub actual: u32,
    pub requested: u32,
    pub maximum: u32,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub sequence: u64,
}

impl std::fmt::Debug for BacklightSample {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BacklightSample")
            .finish_non_exhaustive()
    }
}

impl BacklightEnrollment {
    #[must_use]
    pub fn accepted(
        target: &BacklightResourceId,
        hardware: ComponentDigest,
        now: u64,
    ) -> Option<Self> {
        Self::resolve(ACCEPTED, target, hardware, now)
    }

    fn resolve(
        records: &'static [Record],
        target: &BacklightResourceId,
        hardware: ComponentDigest,
        now: u64,
    ) -> Option<Self> {
        // Reusing a generation UUID with a different epoch, enrollment or
        // physical identity is never an alias for the original target.
        let mut matches = records
            .iter()
            .filter(|record| record.target.device_generation() == target.device_generation());
        let record = matches.next()?;
        if matches.next().is_some()
            || &record.target != target
            || record.hardware != hardware
            || !record.valid(now)
        {
            return None;
        }
        Some(Self {
            record,
            digest: record.digest()?,
            resolved: now,
        })
    }

    #[must_use]
    pub const fn bounds(&self) -> (u32, u32) {
        (self.record.minimum, self.record.maximum)
    }

    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        self.digest.clone()
    }

    /// The probe is selected by the accepted record. Require a new read of
    /// that exact channel after resolution, with no visibility dependence on
    /// the panel being adjusted. Neither approval nor logind can stand in for it.
    #[must_use]
    pub fn observe_recovery(&self, now: u64) -> Option<BacklightRecovery> {
        if now < self.resolved || !self.record.valid(now) {
            return None;
        }
        let observation = (self.record.probe)(self.record, now)?;
        let observed = observation.observed_at_unix_ms;
        // Probe timestamps denote acquisition start. Neither a cached read
        // nor a future-dated result can extend the authority window.
        if observed != now || !(1..=SAMPLE_LIMIT_MS).contains(&observation.valid_for_ms) {
            return None;
        }
        let expires = observed
            .checked_add(observation.valid_for_ms)?
            .min(self.record.valid_until);
        let recovery = BacklightRecovery {
            observation,
            expires,
        };
        self.confirm_recovery(&recovery, observed)?;
        Some(recovery)
    }

    #[must_use]
    pub fn confirm_recovery<'a>(
        &self,
        recovery: &'a BacklightRecovery,
        now: u64,
    ) -> Option<&'a BacklightRecovery> {
        let evidence = &recovery.observation;
        evidence
            .validate(
                &ProviderId::new(RECOVERY_PROVIDER).ok()?,
                &self.record.recovery_resource()?,
                &CapabilityId::new(RECOVERY_CAPABILITY).ok()?,
            )
            .ok()?;
        evidence.require_current(now).ok()?;
        let fields = &evidence.attributes;
        if !self.record.valid(now)
            || now >= recovery.expires
            || evidence.observed_at_unix_ms < self.resolved
            || evidence.authority != ObservationAuthority::NativeApi
            || evidence.sequence == 0
            || fields.len() != 5
            || fields.get("enrollment_digest")? != &ObservedValue::Text(self.digest.as_str().into())
            || fields.get("recovery_digest")?
                != &ObservedValue::Text(self.record.recovery.as_str().into())
            || fields.get("independent_access")? != &ObservedValue::Bool(true)
            || fields.get("operator_ready")? != &ObservedValue::Bool(true)
            || fields.get("restoration_ready")? != &ObservedValue::Bool(true)
        {
            return None;
        }
        Some(recovery)
    }

    /// Supply the canonical envelope to the planner. Intersect the actual
    /// acquisition windows, never reset their start to a later probe time.
    #[must_use]
    pub fn observation(
        &self,
        sample: BacklightSample,
        recovery: &BacklightRecovery,
    ) -> Option<ObservationEnvelope> {
        let observed = sample.observed_at_unix_ms;
        let latest = observed.max(recovery.observation.observed_at_unix_ms);
        self.confirm_recovery(recovery, latest)?;
        let start = observed.min(recovery.observation.observed_at_unix_ms);
        let end = sample.expires_at_unix_ms.min(recovery.expires);
        if sample.target != self.record.target
            || sample.hardware != self.record.hardware
            || sample.owner.topology != self.record.topology
            || sample.maximum != self.record.maximum
            || sample.scope == ContentDigest::zero()
            || !self.record.valid(observed)
            || sample.requested != sample.actual
            || !(self.record.minimum..=sample.maximum).contains(&sample.original)
            || !(self.record.minimum..=sample.maximum).contains(&sample.actual)
            || sample.sequence == 0
            || latest >= end
            || !(1..=SAMPLE_LIMIT_MS).contains(&sample.expires_at_unix_ms.checked_sub(observed)?)
            || end.checked_sub(start)? > SAMPLE_LIMIT_MS
        {
            return None;
        }
        let level = |n: u32| ObservedValue::U64(u64::from(n));
        let attributes = BTreeMap::from([
            (NATIVE_CHANGE_KEY.into(), level(sample.actual)),
            (
                "lock_resource".into(),
                ObservedValue::Text(sample.owner.lock.resource_id().ok()?.as_str().into()),
            ),
            (
                "topology_resource".into(),
                ObservedValue::Text(sample.owner.topology.resource_id().ok()?.as_str().into()),
            ),
            (
                "security_epoch".into(),
                ObservedValue::U64(sample.owner.security_epoch),
            ),
            ("secure".into(), ObservedValue::Bool(sample.owner.secure)),
            ("requested_value".into(), level(sample.requested)),
            ("original_value".into(), level(sample.original)),
            ("qualified_minimum".into(), level(self.record.minimum)),
            ("maximum".into(), level(self.record.maximum)),
            ("recovery_accessible".into(), ObservedValue::Bool(true)),
            ("calibration_current".into(), ObservedValue::Bool(true)),
            ("display_safe".into(), ObservedValue::Bool(true)),
            (
                "enrollment_digest".into(),
                ObservedValue::Text(self.digest.as_str().into()),
            ),
            (
                "scope_digest".into(),
                ObservedValue::Text(sample.scope.as_str().into()),
            ),
            (
                "hardware_digest".into(),
                ObservedValue::Text(sample.hardware.to_hex()),
            ),
            (
                "recovery_digest".into(),
                ObservedValue::Text(self.record.recovery.as_str().into()),
            ),
        ]);
        let observation = ObservationEnvelope {
            provider: ProviderId::new(PROVIDER).ok()?,
            resource: sample.target.resource_id().ok()?,
            capability: CapabilityId::new(OBSERVATION).ok()?,
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: start,
            valid_for_ms: end.checked_sub(start)?,
            sequence: sample.sequence,
            attributes,
        };
        BacklightSafety::read(&observation)?;
        Some(observation)
    }

    fn corroborates(&self, observation: &ObservationEnvelope, now: u64) -> bool {
        let Some(safety) = BacklightSafety::read(observation) else {
            return false;
        };
        let Some(expires) = observation
            .observed_at_unix_ms
            .checked_add(observation.valid_for_ms)
        else {
            return false;
        };
        self.record.valid(observation.observed_at_unix_ms)
            && self.record.valid(now)
            && observation.require_current(now).is_ok()
            && now < expires
            && expires <= self.record.valid_until
            && self.record.target.resource_id().ok().as_ref() == Some(&observation.resource)
            && safety.hardware == self.record.hardware
            && safety.owner.topology == self.record.topology
            && safety.enrollment == self.digest
            && safety.recovery == self.record.recovery
            && (safety.minimum, safety.maximum) == self.bounds()
            && self
                .observe_recovery(now)
                .is_some_and(|recovery| recovery.expires >= expires)
    }
}

/// Only the closed storage exerciser can select synthetic trust. A fixture
/// build still resolves the ordinary durable authority against ACCEPTED.
#[derive(Debug, Default)]
pub(crate) struct BacklightTrust {
    #[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
    software: bool,
}

impl BacklightTrust {
    #[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
    pub(crate) fn fixture() -> Self {
        Self { software: true }
    }

    pub(crate) fn check(&self, observation: &ObservationEnvelope, now: u64) -> bool {
        let Some(safety) = BacklightSafety::read(observation) else {
            return false;
        };
        let Ok(target) = BacklightResourceId::from_resource(&observation.resource) else {
            return false;
        };
        #[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
        if self.software {
            return software::enrollment(now).is_some_and(|e| e.corroborates(observation, now));
        }
        BacklightEnrollment::accepted(&target, safety.hardware, now)
            .is_some_and(|e| e.corroborates(observation, now))
    }
}

#[cfg(any(test, feature = "s21-backlight-storage-fixture"))]
pub(crate) mod software {
    use super::*;
    use linura_core::{BacklightDeviceGeneration, BootId, SessionEpoch};
    use std::sync::LazyLock;

    pub(crate) fn hardware() -> ComponentDigest {
        ComponentDigest::from_bytes([7; 32])
    }

    pub(crate) fn target() -> BacklightResourceId {
        let epoch = SessionEpoch::new(
            BootId::new("abcd1234-1234-4567-89ab-0123456789ab")
                .unwrap_or_else(|e| unreachable!("{e}")),
            1000,
            "c2",
            42,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        let generation = BacklightDeviceGeneration::new("98765432-1234-4567-89ab-0123456789ab")
            .unwrap_or_else(|e| unreachable!("{e}"));
        BacklightResourceId::new(epoch, generation).unwrap_or_else(|e| unreachable!("{e}"))
    }

    pub(crate) fn owner() -> linura_core::BacklightDisplayScope {
        use linura_core::{
            BacklightDisplayScope, CompositorInvocationId, DisplayTopologyId,
            SecurityOwnerInvocationId, SessionLockId,
        };
        let session = target().epoch().clone();
        let security = SecurityOwnerInvocationId::new("e5782739-cdec-42c6-a856-5365c4d9d4db")
            .unwrap_or_else(|e| unreachable!("{e}"));
        let compositor = CompositorInvocationId::new("00d15b1b-7f78-4fdb-bf76-9ed73dfd6b1f")
            .unwrap_or_else(|e| unreachable!("{e}"));
        BacklightDisplayScope {
            lock: SessionLockId::new(session.clone(), security, 1)
                .unwrap_or_else(|e| unreachable!("{e}")),
            topology: DisplayTopologyId::new(session, "seat0", compositor, 1)
                .unwrap_or_else(|e| unreachable!("{e}")),
            security_epoch: 7,
            secure: false,
        }
    }

    pub(super) fn record() -> Record {
        let evidence = |kind: &[u8]| digest_parts("linura.fixture.backlight.v1", [kind]);
        Record {
            target: target(),
            topology: owner().topology,
            hardware: hardware(),
            release: evidence(b"release"),
            calibration: evidence(b"calibration"),
            recovery: evidence(b"recovery"),
            minimum: 20,
            maximum: 100,
            valid_from: 1,
            valid_until: u64::MAX - 1,
            probe: recovery,
        }
    }

    pub(crate) fn enrollment(now: u64) -> Option<BacklightEnrollment> {
        static FIXTURE: LazyLock<[Record; 1]> = LazyLock::new(|| [record()]);
        BacklightEnrollment::resolve(&*FIXTURE, &target(), hardware(), now)
    }

    fn recovery(record: &Record, now: u64) -> Option<ObservationEnvelope> {
        Some(ObservationEnvelope {
            provider: ProviderId::new(RECOVERY_PROVIDER).ok()?,
            capability: CapabilityId::new(RECOVERY_CAPABILITY).ok()?,
            resource: record.recovery_resource()?,
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now,
            valid_for_ms: SAMPLE_LIMIT_MS,
            sequence: now,
            attributes: BTreeMap::from([
                (
                    "enrollment_digest".into(),
                    ObservedValue::Text(record.digest()?.as_str().into()),
                ),
                (
                    "recovery_digest".into(),
                    ObservedValue::Text(record.recovery.as_str().into()),
                ),
                ("independent_access".into(), ObservedValue::Bool(true)),
                ("operator_ready".into(), ObservedValue::Bool(true)),
                ("restoration_ready".into(), ObservedValue::Bool(true)),
            ]),
        })
    }
}

#[cfg(test)]
mod tests;
