//! Credential preparation for a durably spent Wi-Fi join only. No public
//! D-Bus operation, SecretAgent payload or worker dispatch is exposed here.

use linura_control::{
    connection_lifecycle::{
        ConnectionLifecycleOperation, ExactConnectionLifecycleEffect,
        SpentConnectionLifecycleHandoff,
    },
    network_authority::NetworkOperation,
};
use linura_core::{NetworkObservationId, PlanId, RequestId, SessionLockId};
use linura_linux_observation::{
    NativeConnectionLifecycleSample, NativeConnectionTarget, NetworkManagerObserver,
};
use linura_linux_session::{
    ArmedNetworkCredential, NativeApprovalPurpose, NativeApprovalRequest, NativeNetworkOrigin,
    NativeNetworkSubjectRequest, NativeSessionChannel,
};
use linura_provider_sdk::ComponentDigest;
use linura_transaction::AuthorityBinding;
use std::time::Instant;

const MISMATCH: &str = "network credential differs from the original durable Wi-Fi join";

fn native_target(
    effect: &ExactConnectionLifecycleEffect,
    observation: &NetworkObservationId,
) -> Result<NativeConnectionTarget, String> {
    let ap = effect.access_point().ok_or(MISMATCH)?;
    if effect.operation() != ConnectionLifecycleOperation::WifiJoin
        || observation.epoch() != effect.device().epoch()
        || observation.generation() != ap.observation_generation()
    {
        return Err(MISMATCH.into());
    }
    let target = NativeConnectionTarget::ActivateWifi {
        device: effect.device().clone(),
        profile: effect.profile().clone(),
        access_point: ap.clone(),
    };
    target.require_consistent().map_err(|_| MISMATCH)?;
    Ok(target)
}

fn credential_id(dispatch: ComponentDigest) -> Result<RequestId, String> {
    RequestId::new(format!(
        "request:v010:network-credential:{}",
        dispatch.to_hex()
    ))
    .map_err(|_| MISMATCH.into())
}

/// Capture the pinned origin at receipt of the authenticated method. Only
/// the Control-role broker binding supplies NativeNetworkOrigin. The caller
/// must retain that binding through plan review and durable handoff.
pub struct OriginalWifiJoin {
    pub origin: NativeNetworkOrigin,
    pub lock: SessionLockId,
    pub seat: String,
    pub observation: NetworkObservationId,
}

impl std::fmt::Debug for OriginalWifiJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalWifiJoin").finish_non_exhaustive()
    }
}

impl OriginalWifiJoin {
    /// Consume the one-use permit on all outcomes. Never accept a generic
    /// network assessment, an approval alone or a worker-supplied digest.
    pub fn authenticate<'a>(
        self,
        spent: SpentConnectionLifecycleHandoff,
        authority: &AuthorityBinding,
        channel: &'a NativeSessionChannel,
        observer: &'a NetworkManagerObserver,
    ) -> Result<ArmedWifiJoin<'a>, String> {
        let started = Instant::now();
        let target = native_target(spent.target(), &self.observation)?;
        let effect = spent.target().descriptor()?;
        if authority.principal() != spent.principal()
            || authority.request_id() != spent.request()
            || authority.resource() != &effect.resource
            || authority.provider() != &effect.provider
            || authority.capability().as_str()
                != NetworkOperation::WifiJoin.observation_capability()
            || authority.trusted_risk() < NetworkOperation::WifiJoin.floor()
            || super::challenge_digest(authority.digest().as_str())?
                != spent.binding().authority_binding_digest
        {
            return Err(MISMATCH.into());
        }
        let request = credential_id(spent.binding().dispatch_digest)?;
        let network = NativeNetworkSubjectRequest {
            lock: self.lock,
            network: spent.target().device().epoch().clone(),
            device: spent.target().device().clone(),
            origin: self.origin,
            access_point: spent.target().access_point().ok_or(MISMATCH)?.clone(),
            profile: spent.target().profile().clone(),
            observation: self.observation,
            principal: spent.principal().clone(),
            seat: self.seat,
            credential_request: request.clone(),
            credential_request_digest: super::challenge_digest(
                authority.request_digest().as_str(),
            )?,
            credential_review_digest: super::challenge_digest(authority.review_digest().as_str())?,
        };
        let approval = NativeApprovalRequest {
            lock: network.lock.clone(),
            transition: None,
            principal: network.principal.clone(),
            plan: PlanId::new(request.as_str()).map_err(|_| MISMATCH)?,
            request,
            request_digest: network.credential_request_digest,
            review_digest: network.credential_review_digest,
            observation_digest: network.credential_observation_digest()?,
            purpose: NativeApprovalPurpose::NetworkCredential,
        };
        let before = observer
            .sample_connection_lifecycle(&target)
            .map_err(|_| MISMATCH)?;
        let remaining = super::INTERACTION_BUDGET
            .checked_sub(started.elapsed())
            .ok_or(MISMATCH)?;
        let agent =
            channel.authenticate_original_network_credential(&network, &approval, remaining)?;
        let armed = ArmedWifiJoin {
            agent,
            before,
            target,
            observer,
            spent,
        };
        armed.revalidate()?;
        Ok(armed)
    }
}

/// Keep the registration and spent handoff together. There is deliberately
/// no conversion to a reusable token, a native method call or a commit.
#[must_use]
pub struct ArmedWifiJoin<'a> {
    agent: ArmedNetworkCredential<'a>,
    before: NativeConnectionLifecycleSample,
    target: NativeConnectionTarget,
    observer: &'a NetworkManagerObserver,
    spent: SpentConnectionLifecycleHandoff,
}

impl std::fmt::Debug for ArmedWifiJoin<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmedWifiJoin").finish_non_exhaustive()
    }
}

impl ArmedWifiJoin<'_> {
    fn revalidate(&self) -> Result<(), String> {
        self.agent.revalidate()?;
        self.observer
            .recheck_wifi_join(&self.before, &self.target)
            .map_err(|_| MISMATCH)?;
        self.agent.revalidate()
    }

    pub fn cancel(self) -> Result<(), String> {
        self.spent.retire();
        self.agent.cancel()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{
        BootId, NetworkAccessPointId, NetworkDeviceId, NetworkInterfaceName, NetworkManagerEpoch,
        NetworkManagerOwner, NetworkObjectId, NetworkObjectKind, NetworkProfileRevision,
        SystemBusInstanceId,
    };
    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| unreachable!("typed fixture: {e:?}"))
    }

    #[test]
    fn only_a_join_for_this_observed_ap_can_request_a_credential() {
        let epoch = NetworkManagerEpoch::new(
            ok(BootId::new("abcd1234-1234-4567-89ab-0123456789ab")),
            ok(SystemBusInstanceId::new("fedcba9876543210abcdef0123456789")),
            ok(NetworkManagerOwner::new(":1.48")),
        );
        let object = |kind, suffix: &str| {
            ok(NetworkObjectId::from_path(
                kind,
                &format!("/org/freedesktop/NetworkManager/{suffix}"),
            ))
        };
        let device = ok(NetworkDeviceId::new(
            epoch.clone(),
            object(NetworkObjectKind::Device, "Devices/8"),
            4026531840,
            7,
            ok(NetworkInterfaceName::new("wlan0")),
            917,
        ));
        let profile = ok(NetworkProfileRevision::new(
            epoch.clone(),
            object(NetworkObjectKind::SettingsConnection, "Settings/9"),
            "10203040-5060-7080-90ab-cdef12345678",
            10,
            "1".repeat(64),
        ));
        let ap = ok(NetworkAccessPointId::new(
            device.clone(),
            object(NetworkObjectKind::AccessPoint, "AccessPoint/4"),
            41,
        ));
        let wired = ok(ExactConnectionLifecycleEffect::ethernet_activation(
            profile.clone(),
            device.clone(),
        ));
        let join = ok(ExactConnectionLifecycleEffect::wifi_activation(
            profile, device, ap,
        ));
        let observation = ok(NetworkObservationId::new(epoch.clone(), 41, 100));
        assert!(native_target(&wired, &observation).is_err());
        assert!(native_target(&join, &observation).is_ok());
        assert!(native_target(&join, &ok(NetworkObservationId::new(epoch, 42, 100))).is_err());
        let request = ok(credential_id(ComponentDigest::from_bytes([1; 32])));
        assert_ne!(
            request,
            ok(credential_id(ComponentDigest::from_bytes([2; 32])))
        );
        assert!(join.request_matches(&request).is_err());
    }
}
