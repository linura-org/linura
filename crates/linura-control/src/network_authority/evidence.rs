//! Source checks for candidate review. Only canonical envelopes are accepted.
//! A successful comparison describes evidence, never completion or permission.
use std::collections::BTreeMap;

use linura_planner::{
    DesiredResource, DeterministicPlanner, PlanningFreshness, PlanningObservation,
};

use super::*;
use NetworkReviewError::{InvalidEvidence, InvalidObservation, UncorroboratedPostcondition};

#[derive(Clone, Copy)]
pub struct NetworkEvidence<'a> {
    pub observation: &'a NetworkObservationId,
    pub source: &'a ObservationEnvelope,
    /// Separate kernel-backed device sample for a Wi-Fi, profile or activation target.
    pub device: Option<&'a ObservationEnvelope>,
    /// Deactivation must also bind the full current saved profile revision.
    pub saved_profile: Option<&'a ObservationEnvelope>,
    /// Independent, sequence-bound native AP envelope for Wi-Fi joins only.
    pub access_point: Option<&'a ObservationEnvelope>,
}

impl std::fmt::Debug for NetworkEvidence<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkEvidence").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NetworkReadWindow<'a> {
    pub epoch: &'a NetworkManagerEpoch,
    pub started_unix_ms: u64,
    pub now_unix_ms: u64,
    pub now_monotonic_us: u64,
}

pub(super) fn digest(source: &ObservationEnvelope) -> Result<ContentDigest, NetworkReviewError> {
    crate::durable_authority::digest_observation(source).map_err(|_| InvalidEvidence)
}

fn text(source: &ObservationEnvelope, key: &str, value: &str) -> bool {
    matches!(source.attributes.get(key), Some(ObservedValue::Text(v)) if v == value)
}

fn native(
    source: &ObservationEnvelope,
    resource: &str,
    capability: &str,
    window: NetworkReadWindow<'_>,
) -> Result<(), NetworkReviewError> {
    let epoch = window.epoch;
    if source.provider.as_str() != NETWORK_PROVIDER
        || source.resource.as_str() != resource
        || source.capability.as_str() != capability
        || source.authority != ObservationAuthority::NativeApi
        || source.sequence == 0
        || source
            .validate(&source.provider, &source.resource, &source.capability)
            .is_err()
        || source.require_current(window.now_unix_ms).is_err()
        || window.started_unix_ms == 0
        || source.observed_at_unix_ms < window.started_unix_ms
        || window.now_unix_ms.saturating_sub(window.started_unix_ms) > MAX_OBSERVATION_AGE_US / 1000
        || !text(source, "boot_id", epoch.boot().as_str())
        || !text(source, "service_owner", epoch.owner().as_str())
        || !text(source, "system_bus_id", epoch.bus().as_str())
    {
        return Err(InvalidObservation);
    }
    Ok(())
}

fn matches_profile(source: &ObservationEnvelope, profile: &NetworkProfileRevision) -> bool {
    let fields = &source.attributes;
    text(source, "object_path", &profile.object().native_path())
        && text(source, "profile_uuid", profile.uuid())
        && text(
            source,
            "settings_projection_sha256",
            profile.settings_fingerprint(),
        )
        && fields.get("settings_version")
            == Some(&ObservedValue::U64(profile.revision_generation()))
}

fn matches_active(source: &ObservationEnvelope, active: &NetworkActiveConnectionId) -> bool {
    let fields = &source.attributes;
    text(source, "object_path", &active.object().native_path())
        && fields.get("state") == Some(&ObservedValue::U64(2))
        && fields.get("device_count") == Some(&ObservedValue::U64(1))
        && text(
            source,
            "device_path_0",
            &active.device().object().native_path(),
        )
        && active.profile().is_some_and(|profile| {
            text(
                source,
                "saved_profile_path",
                &profile.object().native_path(),
            ) && text(source, "uuid", profile.uuid())
                && fields.get("settings_version")
                    == Some(&ObservedValue::U64(profile.revision_generation()))
        })
}

fn checked_device(
    device: &NetworkDeviceId,
    sample: &ObservationEnvelope,
    wifi: bool,
    window: NetworkReadWindow<'_>,
) -> Result<(), NetworkReviewError> {
    let interface = device.interface().as_str();
    native(
        sample,
        &format!("networkmanager:device:{interface}"),
        "networkmanager.device.observe",
        window,
    )?;
    let fields = &sample.attributes;
    if device.epoch() != window.epoch
        || !text(sample, "object_path", &device.object().native_path())
        || !text(sample, "interface", interface)
        || fields.get("kernel_link_attested") != Some(&ObservedValue::Bool(true))
        || fields.get("managed") != Some(&ObservedValue::Bool(true))
        || fields.get("network_namespace") != Some(&ObservedValue::U64(device.namespace_inode()))
        || fields.get("ifindex") != Some(&ObservedValue::U64(device.ifindex().into()))
        || fields.get("device_generation") != Some(&ObservedValue::U64(device.generation()))
        || (wifi && fields.get("device_type") != Some(&ObservedValue::U64(2)))
    {
        return Err(NetworkReviewError::TargetMismatch);
    }
    Ok(())
}

impl<'a> NetworkEvidence<'a> {
    fn samples(self) -> impl Iterator<Item = &'a ObservationEnvelope> {
        [
            Some(self.source),
            self.device,
            self.saved_profile,
            self.access_point,
        ]
        .into_iter()
        .flatten()
    }

    pub(super) fn latest_timestamp(self) -> u64 {
        self.samples()
            .fold(self.source.observed_at_unix_ms, |time, item| {
                time.max(item.observed_at_unix_ms)
            })
    }

    pub(super) fn last_scan(self) -> Option<i64> {
        match self.source.attributes.get("last_scan_boot_ms") {
            Some(ObservedValue::I64(scan)) if *scan >= -1 => Some(*scan),
            _ => None,
        }
    }

    fn validate_source(
        self,
        operation: NetworkOperation,
        target: NetworkTarget<'_>,
        window: NetworkReadWindow<'_>,
    ) -> Result<(), NetworkReviewError> {
        self.observation
            .require_fresh(
                window.epoch,
                window.now_monotonic_us,
                MAX_OBSERVATION_AGE_US,
            )
            .map_err(|_| InvalidObservation)?;
        if self.source.sequence != self.observation.generation() || target.epoch() != window.epoch {
            return Err(InvalidObservation);
        }
        // An activation is reviewed against the saved profile and later
        // corroborated against the newly assigned active object.
        let resource = match (operation, target) {
            (NetworkOperation::ConnectionActivate, NetworkTarget::Activation(active)) => {
                format!("networkmanager:active:{}", active.object().sequence())
            }
            _ => expected_resource(operation, target)?,
        };
        native(
            self.source,
            &resource,
            operation.observation_capability(),
            window,
        )?;
        match (target, self.saved_profile) {
            (NetworkTarget::Activation(active), Some(saved)) => {
                let profile = active.profile().ok_or(InvalidObservation)?;
                native(
                    saved,
                    &format!("networkmanager:profile:{}", profile.object().sequence()),
                    operation.observation_capability(),
                    window,
                )?;
                if !matches_profile(saved, profile) {
                    return Err(NetworkReviewError::TargetMismatch);
                }
            }
            (NetworkTarget::Activation(_), _) | (_, Some(_)) => return Err(InvalidObservation),
            (_, None) => {}
        }
        match (target, self.access_point) {
            (NetworkTarget::WifiJoin { access_point, .. }, Some(ap)) => {
                let d = access_point.device();
                native(
                    ap,
                    &format!(
                        "networkmanager:ap:{}:{}",
                        d.interface().as_str(),
                        access_point.object().sequence()
                    ),
                    NetworkOperation::WifiScan.observation_capability(),
                    window,
                )?;
                if !text(ap, "object_path", &access_point.object().native_path())
                    || !text(ap, "device_path", &d.object().native_path())
                    || ap.attributes.get("ssid_present") != Some(&ObservedValue::Bool(true))
                    || ap.attributes.get("mode") != Some(&ObservedValue::U64(2))
                {
                    return Err(NetworkReviewError::TargetMismatch);
                }
            }
            (NetworkTarget::WifiJoin { .. }, None) | (_, Some(_)) => {
                return Err(InvalidObservation);
            }
            (_, None) => {}
        }
        let device = match target {
            NetworkTarget::WifiJoin { access_point, .. } => Some(access_point.device()),
            NetworkTarget::WifiDevice(d) => Some(d),
            NetworkTarget::Profile { device, .. } => device,
            NetworkTarget::Activation(active) => Some(active.device()),
            _ => None,
        };
        match (device, self.device) {
            (Some(d), Some(sample)) => checked_device(
                d,
                sample,
                matches!(
                    operation,
                    NetworkOperation::WifiScan | NetworkOperation::WifiJoin
                ),
                window,
            ),
            (None, None) => Ok(()),
            _ => Err(InvalidObservation),
        }
    }

    pub(super) fn current(
        self,
        plan: &ReconciliationPlan,
        operation: NetworkOperation,
        target: NetworkTarget<'_>,
        window: NetworkReadWindow<'_>,
    ) -> Result<bool, NetworkReviewError> {
        self.validate_source(operation, target, window)?;
        let source = self.source;
        if source.evidence_id() != plan.observed_evidence_id {
            return Err(InvalidEvidence);
        }
        let fields = &source.attributes;
        match target {
            NetworkTarget::Manager(_) => {
                if operation == NetworkOperation::WifiEnabled
                    && fields.get("wireless_hardware_enabled") != Some(&ObservedValue::Bool(true))
                {
                    return Err(InvalidObservation);
                }
                match fields.get(operation.change_key()) {
                    Some(ObservedValue::Bool(value)) => Ok(*value),
                    _ => Err(InvalidObservation),
                }
            }
            NetworkTarget::WifiDevice(device)
                if self.last_scan().is_some()
                    && text(source, "device_path", &device.object().native_path()) =>
            {
                // A scan request is an edge, not the state of the last scan.
                Ok(false)
            }
            NetworkTarget::Profile { profile, .. } | NetworkTarget::WifiJoin { profile, .. }
                if matches_profile(source, profile) =>
            {
                // Presence contradicts removal. Activation additionally requires
                // an explicit inactive-on-device impact check before review.
                Ok(false)
            }
            NetworkTarget::Activation(active) if matches_active(source, active) => Ok(true),
            _ => Err(NetworkReviewError::TargetMismatch),
        }
    }

    pub(super) fn require_canonical(
        self,
        plan: &ReconciliationPlan,
        operation: NetworkOperation,
        current: bool,
        desired: bool,
    ) -> Result<(), NetworkReviewError> {
        let key = operation.change_key().to_string();
        let observed = PlanningObservation {
            provider: self.source.provider.clone(),
            resource: self.source.resource.clone(),
            observation_capability: self.source.capability.clone(),
            authority: self.source.authority.as_str().into(),
            evidence_id: self.source.evidence_id(),
            freshness: PlanningFreshness::Current,
            attributes: BTreeMap::from([(key.clone(), current.to_string())]),
        };
        let request = DesiredResource {
            provider: plan.provider.clone(),
            resource: plan.resource.clone(),
            observation_capability: plan.observation_capability.clone(),
            reason: plan.reason.clone(),
            state: BTreeMap::from([(key, desired.to_string())]),
        };
        let rebuilt = DeterministicPlanner
            .plan_resource(
                plan.request_id.clone(),
                plan.actor.clone(),
                request,
                &observed,
            )
            .map_err(|_| NetworkReviewError::NoncanonicalPlan)?;
        if &rebuilt != plan {
            return Err(NetworkReviewError::NoncanonicalPlan);
        }
        Ok(())
    }
}

impl NetworkAuthorityAssessment {
    /// Rebuild the original review at the current clock and require that
    /// another read still attests the same material facts. Never refresh the
    /// lifetime of the original evidence by substituting the newer sample.
    #[allow(clippy::too_many_arguments)]
    pub fn revalidate(
        &self,
        principal: &AuthenticatedPrincipal,
        plan: &ReconciliationPlan,
        target: NetworkTarget<'_>,
        original: NetworkEvidence<'_>,
        fresh: NetworkEvidence<'_>,
        window: NetworkReadWindow<'_>,
        impact: NetworkImpact,
    ) -> Result<(), NetworkReviewError> {
        let start = original
            .samples()
            .map(|sample| sample.observed_at_unix_ms)
            .min()
            .ok_or(InvalidObservation)?;
        let rebuilt = assess_network_candidate(
            principal,
            plan,
            self.operation,
            target,
            original,
            NetworkReadWindow {
                started_unix_ms: start,
                ..window
            },
            impact,
        )?;
        self.require_unchanged(&rebuilt)?;
        fresh.validate_source(self.operation, target, window)?;
        for (old, new) in [
            (Some(original.source), Some(fresh.source)),
            (original.device, fresh.device),
            (original.saved_profile, fresh.saved_profile),
            (original.access_point, fresh.access_point),
        ] {
            match (old, new) {
                (Some(a), Some(b))
                    if b.sequence > a.sequence
                        && b.observed_at_unix_ms > a.observed_at_unix_ms
                        && a.attributes == b.attributes => {}
                (None, None) => {}
                _ => return Err(NetworkReviewError::ReviewChanged),
            }
        }
        Ok(())
    }

    fn later_sample(&self, later: NetworkEvidence<'_>) -> bool {
        self.observation.epoch() == later.observation.epoch()
            && later.observation.generation() > self.observation.generation()
            && later
                .samples()
                .all(|sample| sample.observed_at_unix_ms > self.sample_unix_ms)
    }

    /// Corroborate only the selected saved connection on its original device.
    /// This does not verify Internet reachability or an AP-specific join.
    pub fn corroborate_activation(
        &self,
        active: &NetworkActiveConnectionId,
        later: NetworkEvidence<'_>,
        window: NetworkReadWindow<'_>,
        paths: &NetworkPaths,
    ) -> Result<(), NetworkReviewError> {
        if self.operation != NetworkOperation::ConnectionActivate
            || !self.later_sample(later)
            || self.selected_device.as_ref() != Some(active.device())
            || self.selected_profile.as_ref() != active.profile()
            || self.impact.expected.as_ref() != Some(paths)
        {
            return Err(UncorroboratedPostcondition);
        }
        later.validate_source(self.operation, NetworkTarget::Activation(active), window)?;
        if !matches_active(later.source, active) {
            return Err(UncorroboratedPostcondition);
        }
        Ok(())
    }

    /// A later LastScan proves only scan progress on this device. It cannot
    /// attribute a scan to Linura or resolve an indeterminate dispatch.
    pub fn corroborate_scan_progress(
        &self,
        later: NetworkEvidence<'_>,
        window: NetworkReadWindow<'_>,
    ) -> Result<(), NetworkReviewError> {
        let device = self
            .selected_device
            .as_ref()
            .ok_or(UncorroboratedPostcondition)?;
        later.validate_source(self.operation, NetworkTarget::WifiDevice(device), window)?;
        if self.operation != NetworkOperation::WifiScan
            || !self.later_sample(later)
            || !text(later.source, "device_path", &device.object().native_path())
            || !matches!((self.last_scan, later.last_scan()), (Some(a), Some(b)) if b > a)
        {
            return Err(UncorroboratedPostcondition);
        }
        Ok(())
    }

    /// Compare a later independently acquired sample with the requested
    /// manager flag. Correlation is limited to this fact and effective paths.
    /// No receipt, link state or connectivity flag proves Internet access.
    pub fn corroborate_manager(
        &self,
        later: NetworkEvidence<'_>,
        window: NetworkReadWindow<'_>,
        paths: &NetworkPaths,
    ) -> Result<(), NetworkReviewError> {
        if !matches!(
            self.operation,
            NetworkOperation::NetworkingEnabled | NetworkOperation::WifiEnabled
        ) || !self.later_sample(later)
            || self.impact.expected.as_ref() != Some(paths)
        {
            return Err(UncorroboratedPostcondition);
        }
        later.validate_source(self.operation, NetworkTarget::Manager(window.epoch), window)?;
        let fields = &later.source.attributes;
        if fields.get(self.operation.change_key()) != Some(&ObservedValue::Bool(self.desired))
            || (self.operation == NetworkOperation::WifiEnabled
                && fields.get("wireless_hardware_enabled") != Some(&ObservedValue::Bool(true)))
        {
            return Err(UncorroboratedPostcondition);
        }
        Ok(())
    }
}
