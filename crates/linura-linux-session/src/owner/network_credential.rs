//! S18-4 read-only original NetworkManager / logind subject correlation.
//!
//! This is NOT Polkit approval, a native SecretAgent, secret transfer or effect
//! grant. The original Control process must derive these facts from actual
//! system-bus names and logind rather than from requestor-provided identities.
//! A mixed/vanished provider fails closed; a valid witness is not transferable.

mod origin;
use super::*;
use linura_core::{
    NetworkAccessPointId, NetworkDeviceId, NetworkManagerEpoch, NetworkObjectKind,
    NetworkObservationId, NetworkProfileRevision,
};
pub use origin::NativeNetworkOrigin;

const NM_NAME: &str = "org.freedesktop.NetworkManager";
const NM_ROOT: &str = "/org/freedesktop/NetworkManager";
const NM_INTERFACE: &str = "org.freedesktop.NetworkManager";
const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const NM_SETTINGS_INTERFACE: &str = "org.freedesktop.NetworkManager.Settings";
const MAX_NATIVE_OBJECTS: usize = 128;
const MAX_OBSERVATION_AGE_US: u64 = 5_000_000;
const MAX_NATIVE_REPLY_BYTES: usize = 64 * 1024;

// SecurityOwner1's fixed nested wire scope. A typed value is correlation only:
// the native owner must attest the actual Control sender and current NM target.
type NetworkCredentialWire = (
    (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        String,
    ),
    (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        u64,
        u64,
        u64,
        u64,
        bool,
    ),
);

/// Typed but not independently authenticated until read through Control's
/// original native connection. Never contains PSK/EAP, profile settings, SSID,
/// BSSID, environment variables or an authorization token.
#[derive(Clone, Debug)]
pub struct NativeNetworkSubjectRequest {
    pub lock: SessionLockId,
    pub network: NetworkManagerEpoch,
    pub device: NetworkDeviceId,
    pub origin: NativeNetworkOrigin,
    pub access_point: NetworkAccessPointId,
    pub profile: NetworkProfileRevision,
    pub observation: NetworkObservationId,
    pub principal: PrincipalId,
    pub seat: String,
    pub credential_request: RequestId,
    pub credential_request_digest: ComponentDigest,
    pub credential_review_digest: ComponentDigest,
}

impl NativeNetworkSubjectRequest {
    /// Recomputed by the protected owner before it consumes a credential proof.
    /// This commits only non-secret identity facts, never authorizing an effect.
    pub fn credential_observation_digest(&self) -> Result<ComponentDigest, String> {
        use sha2::{Digest, Sha256};
        let resource = self.lock.resource_id().map_err(|error| error.to_string())?;
        let mut hash = Sha256::new();
        for field in [
            "linura.network.credential-observation.v3",
            resource.as_str(),
            self.principal.as_str(),
            "operation:network.wifi.join",
            self.credential_request.as_str(),
            self.network.bus().as_str(),
            self.network.owner().as_str(),
            &self.seat,
            &self.origin.sender,
            &self.origin.logind,
            &self.origin.pid.to_string(),
            &self.access_point.object().native_path(),
            &self.device.object().native_path(),
            self.device.interface().as_str(),
            &self.device.ifindex().to_string(),
            &self.device.namespace_inode().to_string(),
            &self.device.generation().to_string(),
            &self.profile.object().native_path(),
            self.profile.uuid(),
            self.profile.settings_fingerprint(),
            &self.profile.revision_generation().to_string(),
            &self.observation.generation().to_string(),
        ] {
            let length = u32::try_from(field.len()).map_err(|_| "oversized network scope")?;
            hash.update(length.to_be_bytes());
            hash.update(field.as_bytes());
        }
        Ok(ComponentDigest::from_bytes(hash.finalize().into()))
    }

    fn bind_original_approval(&self, approval: &NativeApprovalRequest) -> Result<(), String> {
        // Do not authorize on a subject probe alone. Only the S18 network
        // credential challenge in the original Control connection is eligible.
        // This is restrictive correlation, NOT an execution/secret-agent permit.
        if approval.purpose != NativeApprovalPurpose::NetworkCredential
            || approval.transition.is_some()
            || approval.lock != self.lock
            || approval.principal != self.principal
            || approval.request != self.credential_request
            || approval.plan.as_str() != self.credential_request.as_str()
            || approval.request_digest != self.credential_request_digest
            || approval.review_digest != self.credential_review_digest
            || approval.observation_digest != self.credential_observation_digest()?
        {
            return Err(
                "native network approval is not the exact original Control challenge".into(),
            );
        }
        approval.wire().map(|_| ())
    }

    fn wire(&self, control_sender: &str) -> Result<NetworkCredentialWire, String> {
        if !unique_name(control_sender)
            || control_sender != self.origin.control
            || control_sender == self.origin.sender
            || control_sender == self.origin.logind
            || control_sender == self.network.owner().as_str()
        {
            return Err("native original Control sender is invalid".into());
        }
        let resource = self.lock.resource_id().map_err(|error| error.to_string())?;
        Ok((
            (
                resource.as_str().to_owned(),
                self.principal.as_str().to_owned(),
                "operation:network.wifi.join".into(),
                self.credential_request.as_str().to_owned(),
                control_sender.to_owned(),
                self.network.bus().as_str().to_owned(),
                self.network.owner().as_str().to_owned(),
                self.seat.clone(),
                self.origin.sender.clone(),
                self.origin.logind.clone(),
                self.origin.pid,
                self.access_point.object().native_path(),
            ),
            (
                self.device.object().native_path(),
                self.device.interface().as_str().to_owned(),
                self.profile.object().native_path(),
                self.profile.uuid().to_owned(),
                self.profile.settings_fingerprint().to_owned(),
                format!("sha256:{}", self.credential_request_digest),
                format!("sha256:{}", self.credential_review_digest),
                self.device.ifindex(),
                self.device.namespace_inode(),
                self.device.generation(),
                self.profile.revision_generation(),
                self.observation.generation(),
                false, // The one-use S18-4 agent must never persist secrets.
            ),
        ))
    }

    fn validate(&self, now_us: u64) -> Result<(), String> {
        if self.lock.epoch().uid() == 0
            || self.principal.as_str() != format!("unix:uid:{}", self.lock.epoch().uid())
            || self.network.boot() != self.lock.epoch().boot()
            || self.seat.len() < 5
            || self.seat.len() > 32
            || !self.seat.starts_with("seat")
            || (self.seat.len() > 5 && self.seat.as_bytes()[4] == b'0')
            || !self.seat[4..].bytes().all(|b| b.is_ascii_digit())
            || !self
                .origin
                .matches(self.lock.epoch().uid(), self.network.owner().as_str())
            || self.access_point.device() != &self.device
            || self.access_point.observation_generation() != self.observation.generation()
            || self.device.object().kind() != NetworkObjectKind::Device
            || self.profile.object().kind() != NetworkObjectKind::SettingsConnection
        {
            return Err("native network subject scope is not the exact local login".into());
        }
        self.network
            .require_same(self.device.epoch())
            .map_err(|_| "native network device epoch was replaced".to_owned())?;
        self.network
            .require_same(self.profile.epoch())
            .map_err(|_| "native network profile epoch was replaced".to_owned())?;
        self.observation
            .require_fresh(&self.network, now_us, MAX_OBSERVATION_AGE_US)
            .map_err(|_| "native network observation is stale or from another owner".to_owned())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNetworkSubjectCorrelation {
    subject: NativeAuthenticationSubject,
    network: NetworkManagerEpoch,
    device_path: String,
    profile_path: String,
    seat: String,
}

impl NativeNetworkSubjectCorrelation {
    pub const fn subject(&self) -> &NativeAuthenticationSubject {
        &self.subject
    }

    pub const fn network(&self) -> &NetworkManagerEpoch {
        &self.network
    }

    pub fn device_path(&self) -> &str {
        &self.device_path
    }

    pub fn profile_path(&self) -> &str {
        &self.profile_path
    }

    pub fn seat(&self) -> &str {
        &self.seat
    }
}

fn require_access_point(paths: &[OwnedObjectPath], target: &str) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    if paths.len() > MAX_NATIVE_OBJECTS
        || paths.iter().any(|path| {
            linura_core::NetworkObjectId::from_path(NetworkObjectKind::AccessPoint, path.as_str())
                .is_err()
                || !seen.insert(path.as_str())
        })
        || !seen.contains(target)
    {
        return Err("native network access point is absent or ambiguous".into());
    }
    Ok(())
}

fn require_network_manager_process(uid: u32, pid: u32) -> Result<(), String> {
    // NetworkManager may not be replaced by a foreign user service that
    // happens to own the well-known name. Root is necessary but never enough
    // to authorize a Linura effect or transfer a Polkit subject.
    if uid != 0 || pid <= 1 || pid > i32::MAX as u32 {
        return Err("native NetworkManager daemon credentials are not root-owned".into());
    }
    Ok(())
}

// Keep the kernel object alive across authentication. The NM object number
// is a different namespace and can survive a link replacement.
struct NetworkLink(fs::File);

impl NetworkLink {
    fn open(device: &NetworkDeviceId) -> Result<Self, String> {
        use rustix::fs::{Mode, OFlags, open};
        let path = format!("/sys/class/net/{}/ifindex", device.interface().as_str());
        let fd = open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| "native network link is unavailable")?;
        let link = Self(fd.into());
        link.check(device)?;
        Ok(link)
    }

    fn check(&self, device: &NetworkDeviceId) -> Result<(), String> {
        use std::os::unix::fs::FileExt;
        let failure = "native network device generation changed";
        let ns = fs::metadata("/proc/thread-self/ns/net").map_err(|_| failure)?;
        let metadata = self.0.metadata().map_err(|_| failure)?;
        let filesystem = rustix::fs::fstatfs(&self.0).map_err(|_| failure)?;
        let mut bytes = [0; 16];
        let count = self.0.read_at(&mut bytes, 0).map_err(|_| failure)?;
        if filesystem.f_type != 0x6265_6572
            || !metadata.is_file()
            || metadata.mode() & 0o222 != 0
            || metadata.ino() != device.generation()
            || ns.ino() != device.namespace_inode()
            || &bytes[..count] != format!("{}\n", device.ifindex()).as_bytes()
        {
            return Err(failure.into());
        }
        Ok(())
    }
}

/// Own the exact registration and kernel link until the native attempt ends.
/// It cannot be cloned, serialized or converted to effect authorization.
#[must_use = "dropping the registration cancels this exact credential scope"]
pub struct ArmedNetworkCredential<'a> {
    channel: &'a NativeSessionChannel,
    network: NativeNetworkSubjectRequest,
    original: NativeNetworkSubjectCorrelation,
    link: NetworkLink,
    pending: bool,
}

impl std::fmt::Debug for ArmedNetworkCredential<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmedNetworkCredential")
            .finish_non_exhaustive()
    }
}

impl ArmedNetworkCredential<'_> {
    pub fn revalidate(&self) -> Result<(), String> {
        self.link.check(&self.network.device)?;
        if self
            .channel
            .observe_original_network_subject(&self.network)?
            != self.original
        {
            return Err("original network subject changed while armed".into());
        }
        self.link.check(&self.network.device)
    }

    pub fn cancel(mut self) -> Result<(), String> {
        self.pending = false;
        self.channel.cancel_original_network_agent(&self.network)
    }
}

impl Drop for ArmedNetworkCredential<'_> {
    fn drop(&mut self) {
        if self.pending {
            let _ = self.channel.cancel_original_network_agent(&self.network);
        }
    }
}

impl NativeSessionChannel {
    fn arm_original_network_agent(
        &self,
        request: &NativeNetworkSubjectRequest,
    ) -> Result<bool, String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let identity = self.discover(request.lock.epoch().uid(), started)?;
        if identity.invocation != *request.lock.security_owner_invocation()
            || current_boot()? != *request.lock.epoch().boot()
        {
            return Err("native network agent refers to a replaced owner or boot".into());
        }
        let sender = self
            .connection
            .unique_name()
            .ok_or("native original Control connection has no unique name")?;
        let wire = request.wire(sender.as_str())?;
        let (armed,): (bool,) = self
            .call_with_budget(
                &identity.unique_name,
                ENDPOINT,
                INTERFACE,
                "ArmNetworkCredential",
                &(wire,),
                owner_reply_budget(started.elapsed())?,
            )?
            .body()
            .deserialize()
            .map_err(|_| "native network agent arm result is malformed".to_owned())?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("native network agent handoff exceeded its original deadline".into());
        }
        self.revalidate(&identity, started)?;
        Ok(armed)
    }

    fn cancel_original_network_agent(
        &self,
        network: &NativeNetworkSubjectRequest,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let identity = self.discover(network.lock.epoch().uid(), started)?;
        if identity.invocation != *network.lock.security_owner_invocation()
            || current_boot()? != *network.lock.epoch().boot()
        {
            return Err("network cancellation belongs to another security owner".into());
        }
        let sender = self
            .connection
            .unique_name()
            .ok_or("network cancellation has no Control sender")?;
        let wire = network.wire(sender.as_str())?;
        self.call(
            &identity.unique_name,
            ENDPOINT,
            INTERFACE,
            "CancelNetworkCredential",
            &(wire,),
            started,
        )?;
        self.revalidate(&identity, started)
    }

    fn native_network_epoch(&self, started: Instant) -> Result<NetworkManagerEpoch, String> {
        let bus: String = self
            .bus_call("GetId", &(), started)?
            .body()
            .deserialize()
            .map_err(|_| "native system bus instance reply is malformed".to_owned())?;
        let owner: String = self
            .bus_call("GetNameOwner", &(NM_NAME,), started)?
            .body()
            .deserialize()
            .map_err(|_| "native NetworkManager owner reply is malformed".to_owned())?;
        let (uid, pid) = self.connection_credentials(&owner, started)?;
        require_network_manager_process(uid, pid)?;
        Ok(NetworkManagerEpoch::new(
            current_boot()?,
            linura_core::SystemBusInstanceId::new(bus)
                .map_err(|_| "native system bus identity is invalid".to_owned())?,
            linura_core::NetworkManagerOwner::new(owner)
                .map_err(|_| "native NetworkManager owner is invalid".to_owned())?,
        ))
    }

    fn native_network_seat(
        &self,
        request: &NativeNetworkSubjectRequest,
        started: Instant,
    ) -> Result<String, String> {
        let owner: String = self
            .bus_call("GetNameOwner", &("org.freedesktop.login1",), started)?
            .body()
            .deserialize()
            .map_err(|_| "native network logind owner is unavailable".to_owned())?;
        if self.connection_credentials(&owner, started)?.0 != 0 {
            return Err("native network logind owner is not root".into());
        }
        let path: OwnedObjectPath = self
            .call(
                &owner,
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "GetSession",
                &(request.lock.epoch().session_id(),),
                started,
            )?
            .body()
            .deserialize()
            .map_err(|_| "native network login session is unavailable".to_owned())?;
        if !path
            .as_str()
            .starts_with("/org/freedesktop/login1/session/")
            || path.as_str().len() > 256
        {
            return Err("native network session object is malformed".into());
        }
        let facts = self.properties(
            &owner,
            path.as_str(),
            "org.freedesktop.login1.Session",
            started,
        )?;
        self.require_network_login(&request.origin, &owner, &path, started)?;
        // The S17-qualified check rejects root, remote, inactive, non-Wayland
        // and replaced login leaders before binding the seat property.
        let _leader = authentication_leader(&request.lock, &facts)?;
        let seat_value = facts
            .get("Seat")
            .ok_or("native network seat property is absent")?
            .try_clone()
            .map_err(|_| "native network seat property is malformed".to_owned())?;
        let (seat, seat_path): (String, OwnedObjectPath) = zbus::Variant::from(seat_value)
            .try_into()
            .map_err(|_| "native network seat identity has wrong type".to_owned())?;
        if seat != request.seat
            || seat_path.as_str() != format!("/org/freedesktop/login1/seat/{seat}")
        {
            return Err("native network request came from a foreign seat".into());
        }
        let fresh_owner: String = self
            .bus_call("GetNameOwner", &("org.freedesktop.login1",), started)?
            .body()
            .deserialize()
            .map_err(|_| "native network logind owner recheck failed".to_owned())?;
        if fresh_owner != owner {
            return Err("native logind owner changed during network attestation".into());
        }
        Ok(seat)
    }

    fn native_network_identity_facts(
        &self,
        request: &NativeNetworkSubjectRequest,
        started: Instant,
    ) -> Result<(), String> {
        let owner = request.network.owner().as_str();
        // A settings inventory does not identify a revision. Read the
        // exact profile on the unique owner before and after attestation.
        let settings = self.properties(
            owner,
            &request.profile.object().native_path(),
            "org.freedesktop.NetworkManager.Settings.Connection",
            started,
        )?;
        let version: u64 = property(&settings, "VersionId")?;
        if version == 0 || version != request.profile.revision_generation() {
            return Err("native network profile settings generation was replaced".into());
        }

        // A native object path alone is not a device. Correlate the current
        // interface and kernel netns/ifindex, matching the S18-2 observer.
        let device = self.properties(
            owner,
            &request.device.object().native_path(),
            "org.freedesktop.NetworkManager.Device",
            started,
        )?;
        let interface: &str = property(&device, "Interface")?;
        if interface != request.device.interface().as_str()
            || property::<u32>(&device, "DeviceType")? != 2
            || !property::<bool>(&device, "Managed")?
        {
            return Err("native network device is not the selected managed Wi-Fi link".into());
        }
        NetworkLink::open(&request.device)?;
        let reply = self.call(
            owner,
            &request.device.object().native_path(),
            "org.freedesktop.NetworkManager.Device.Wireless",
            "GetAllAccessPoints",
            &(),
            started,
        )?;
        if reply.body().len() > MAX_NATIVE_REPLY_BYTES
            || !crate::bus::has_output_signature(&reply, "ao")
        {
            return Err("native network access point inventory exceeds its contract".into());
        }
        let paths: Vec<OwnedObjectPath> = reply
            .body()
            .deserialize()
            .map_err(|_| "native network access point inventory is malformed")?;
        require_access_point(&paths, &request.access_point.object().native_path())
    }

    fn native_network_inventory(
        &self,
        epoch: &NetworkManagerEpoch,
        device: &str,
        profile: &str,
        started: Instant,
    ) -> Result<(), String> {
        let reply = self.call(
            epoch.owner().as_str(),
            NM_ROOT,
            NM_INTERFACE,
            "GetDevices",
            &(),
            started,
        )?;
        if reply.body().len() > MAX_NATIVE_REPLY_BYTES {
            return Err("native device inventory exceeds decoder limit".into());
        }
        let paths: Vec<OwnedObjectPath> = reply
            .body()
            .deserialize()
            .map_err(|_| "native device inventory cannot be decoded".to_owned())?;
        if paths.len() > MAX_NATIVE_OBJECTS
            || paths.iter().filter(|path| path.as_str() == device).count() != 1
        {
            return Err("native network device is absent or ambiguous".into());
        }
        let reply = self.call(
            epoch.owner().as_str(),
            NM_SETTINGS_PATH,
            NM_SETTINGS_INTERFACE,
            "ListConnections",
            &(),
            started,
        )?;
        if reply.body().len() > MAX_NATIVE_REPLY_BYTES {
            return Err("native profile inventory exceeds decoder limit".into());
        }
        let paths: Vec<OwnedObjectPath> = reply
            .body()
            .deserialize()
            .map_err(|_| "native profile inventory cannot be decoded".to_owned())?;
        if paths.len() > MAX_NATIVE_OBJECTS
            || paths.iter().filter(|path| path.as_str() == profile).count() != 1
        {
            return Err("native network profile is absent or ambiguous".into());
        }
        Ok(())
    }

    /// Authenticate the original subject and arm ONE purpose-bound native
    /// SecretAgent on the same attested Control-role connection. The spent
    /// Polkit proof cannot be relayed as an NM operation permit. Following a
    /// slow interactive exchange the short-lived observation may expire; in
    /// that case deny rather than extending the review or replaying it.
    pub fn authenticate_original_network_credential(
        &self,
        network: &NativeNetworkSubjectRequest,
        approval: &NativeApprovalRequest,
        budget: Duration,
    ) -> Result<ArmedNetworkCredential<'_>, String> {
        self.require_role(NativeSessionRole::Control)?;
        network.bind_original_approval(approval)?;
        network.origin.live()?;
        let link = NetworkLink::open(&network.device)?;
        let original = self.observe_original_network_subject(network)?;
        match self.arm_approval(approval) {
            Ok(true) => {}
            Ok(false) => {
                // Refusal does not attest ownership of a pending native
                // challenge. Do not cancel an unrelated S17 approval.
                return Err("native original network challenge was refused".into());
            }
            Err(_) => {
                // A missing/lost reply is ambiguous. Cancel rather than
                // attempting the same original request again.
                let _ = self.cancel_original_network_agent(network);
                return Err("native original network challenge outcome is unknown".into());
            }
        }
        let authenticated = self.authenticate_approval(approval, budget);
        if let Err(error) = authenticated {
            let _ = self.cancel_original_network_agent(network);
            return Err(error);
        }
        let before_consumption = self.observe_original_network_subject(network);
        if before_consumption.as_ref() != Ok(&original) || link.check(&network.device).is_err() {
            let _ = self.cancel_original_network_agent(network);
            return Err("native network identity became stale during Polkit interaction".into());
        }
        if !matches!(self.consume_approval(approval), Ok(true)) {
            let _ = self.cancel_original_network_agent(network);
            return Err("native one-use network authentication was not consumed".into());
        }
        if self.observe_original_network_subject(network).as_ref() != Ok(&original)
            || link.check(&network.device).is_err()
        {
            // Proof is already spent. Refuse any use and require a new source
            // observation and distinct Control review, never re-arm/replay.
            let _ = self.cancel_original_network_agent(network);
            return Err("native network identity changed after authentication consumption".into());
        }
        if !matches!(self.arm_original_network_agent(network), Ok(true)) {
            let _ = self.cancel_original_network_agent(network);
            return Err("native original NetworkManager SecretAgent registration failed".into());
        }
        let armed = ArmedNetworkCredential {
            channel: self,
            network: network.clone(),
            original,
            link,
            pending: true,
        };
        armed.revalidate()?;
        Ok(armed)
    }

    /// Read-only original subject correlation. This method has no Polkit
    /// CheckAuthorization, no SecretAgent registration and no dispatch. It
    /// verifies a *current membership*, not profile revision CAS or physical
    /// connectivity; the eventual secret-agent must freshly recheck both.
    pub fn observe_original_network_subject(
        &self,
        request: &NativeNetworkSubjectRequest,
    ) -> Result<NativeNetworkSubjectCorrelation, String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let now_us = boot_ms()?
            .checked_mul(1000)
            .ok_or("native boot clock overflow")?;
        request.validate(now_us)?;
        request.origin.live()?;
        let epoch = self.native_network_epoch(started)?;
        request
            .network
            .require_same(&epoch)
            .map_err(|_| "native NetworkManager epoch has changed".to_owned())?;
        let subject = self.authentication_subject(&request.lock)?;
        let seat = self.native_network_seat(request, started)?;
        let device_path = request.device.object().native_path();
        let profile_path = request.profile.object().native_path();
        self.native_network_inventory(&epoch, &device_path, &profile_path, started)?;
        self.native_network_identity_facts(request, started)?;
        self.native_network_inventory(&epoch, &device_path, &profile_path, started)?;
        self.native_network_identity_facts(request, started)?;
        if self.native_network_epoch(started)? != epoch
            || self.authentication_subject(&request.lock)? != subject
            || self.native_network_seat(request, started)? != seat
            || started.elapsed() >= crate::bus::PROBE_BUDGET
        {
            return Err("native network subject or provider changed during attestation".into());
        }
        request.validate(
            boot_ms()?
                .checked_mul(1000)
                .ok_or("native boot clock overflow")?,
        )?;
        request.origin.live()?;
        Ok(NativeNetworkSubjectCorrelation {
            subject,
            network: epoch,
            device_path,
            profile_path,
            seat,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{
        NetworkInterfaceName, NetworkManagerOwner, NetworkObjectId, SecurityOwnerInvocationId,
        SessionEpoch, SystemBusInstanceId,
    };

    #[test]
    fn only_the_actual_root_networkmanager_process_may_own_the_native_name() {
        assert!(require_network_manager_process(0, 215).is_ok());
        for (uid, pid) in [(1000, 215), (0, 0), (0, 1), (0, u32::MAX)] {
            assert!(require_network_manager_process(uid, pid).is_err());
        }
    }

    #[test]
    fn exact_access_point_must_remain_in_the_selected_device_inventory() {
        let target = sample().access_point.object().native_path();
        let path = OwnedObjectPath::try_from(target.clone()).unwrap_or_else(|_| unreachable!());
        let profile = OwnedObjectPath::try_from(sample().profile.object().native_path())
            .unwrap_or_else(|_| unreachable!());
        assert!(require_access_point(std::slice::from_ref(&path), &target).is_ok());
        assert!(require_access_point(&[], &target).is_err());
        assert!(require_access_point(&[path.clone(), profile], &target).is_err());
        assert!(require_access_point(&[path.clone(), path.clone()], &target).is_err());
        assert!(require_access_point(&vec![path; MAX_NATIVE_OBJECTS + 1], &target).is_err());
    }

    fn sample() -> NativeNetworkSubjectRequest {
        let boot = BootId::new("abcd1234-1234-4567-89ab-0123456789ab")
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        let bus = SystemBusInstanceId::new("fedcba9876543210abcdef0123456789")
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        let network = NetworkManagerEpoch::new(
            boot.clone(),
            bus,
            NetworkManagerOwner::new(":1.48")
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
        );
        let device = NetworkDeviceId::new(
            network.clone(),
            NetworkObjectId::from_path(
                NetworkObjectKind::Device,
                "/org/freedesktop/NetworkManager/Devices/3",
            )
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            1024,
            3,
            NetworkInterfaceName::new("wlan0")
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            913,
        )
        .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        let profile = NetworkProfileRevision::new(
            network.clone(),
            NetworkObjectId::from_path(
                NetworkObjectKind::SettingsConnection,
                "/org/freedesktop/NetworkManager/Settings/9",
            )
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            "10203040-5060-7080-90ab-cdef12345678",
            17,
            "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        )
        .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        NativeNetworkSubjectRequest {
            lock: SessionLockId::new(
                SessionEpoch::new(boot, 1000, "2", 42)
                    .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
                SecurityOwnerInvocationId::new("98765432-1234-4567-89ab-0123456789ab")
                    .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
                1,
            )
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            network: network.clone(),
            origin: NativeNetworkOrigin {
                uid: 1000,
                pid: 4242,
                server_guid: "1".repeat(32),
                control: ":1.7".into(),
                sender: ":1.17".into(),
                logind: ":1.3".into(),
                process: std::sync::Arc::new(
                    fs::File::open("/dev/null")
                        .unwrap_or_else(|e| unreachable!("{e}"))
                        .into(),
                ),
            },
            access_point: NetworkAccessPointId::new(
                device.clone(),
                NetworkObjectId::from_path(
                    NetworkObjectKind::AccessPoint,
                    "/org/freedesktop/NetworkManager/AccessPoint/6",
                )
                .unwrap_or_else(|_| unreachable!()),
                4,
            )
            .unwrap_or_else(|_| unreachable!()),
            device,
            profile,
            observation: NetworkObservationId::new(network, 4, 1_000_000)
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            principal: PrincipalId::new("unix:uid:1000")
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            seat: "seat0".into(),
            credential_request: RequestId::new("request:v010:network-credential:fixture")
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            credential_request_digest: ComponentDigest::from_bytes([1_u8; 32]),
            credential_review_digest: ComponentDigest::from_bytes([2_u8; 32]),
        }
    }

    fn approval(request: &NativeNetworkSubjectRequest) -> NativeApprovalRequest {
        NativeApprovalRequest {
            lock: request.lock.clone(),
            transition: None,
            principal: request.principal.clone(),
            request: request.credential_request.clone(),
            plan: PlanId::new(request.credential_request.as_str())
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
            request_digest: request.credential_request_digest,
            observation_digest: request
                .credential_observation_digest()
                .unwrap_or_else(|e| unreachable!("{e}")),
            review_digest: request.credential_review_digest,
            purpose: NativeApprovalPurpose::NetworkCredential,
        }
    }

    #[test]
    fn original_network_challenge_is_exact_not_a_transferable_polkit_subject() {
        let request = sample();
        let valid = approval(&request);
        assert!(request.bind_original_approval(&valid).is_ok());
        assert_eq!(
            valid.observation_digest.to_hex(),
            "62bbac8366fb68a2e9c3125a5ae4e49bd8ddae9b1b58333a76746d2032a2695f"
        );
        let mut changed = request.clone();
        changed.origin.sender = ":1.18".into();
        assert!(changed.bind_original_approval(&valid).is_err());
        assert!(request.wire(":1.7").is_ok());
        assert!(request.wire(":1.8").is_err());
        assert!(request.wire(":1.17").is_err());
        changed = request.clone();
        changed.origin.pid += 1;
        assert!(changed.bind_original_approval(&valid).is_err());
        changed = request.clone();
        changed.origin.logind = ":1.6".into();
        assert!(changed.bind_original_approval(&valid).is_err());
        changed = request.clone();
        changed.origin.uid = 0;
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.access_point = NetworkAccessPointId::new(
            request.device.clone(),
            request.access_point.object().clone(),
            5,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.seat = "seat1".into();
        assert!(changed.bind_original_approval(&valid).is_err());
        changed = request.clone();
        changed.observation = NetworkObservationId::new(request.network.clone(), 5, 1_000_000)
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        assert!(changed.bind_original_approval(&valid).is_err());
        let mut wrong = valid.clone();
        wrong.observation_digest = ComponentDigest::from_bytes([3; 32]);
        assert!(request.bind_original_approval(&wrong).is_err());
        wrong = valid.clone();
        wrong.purpose = NativeApprovalPurpose::Unlock;
        assert!(request.bind_original_approval(&wrong).is_err());
        wrong = valid.clone();
        wrong.principal = PrincipalId::new("unix:uid:0")
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        assert!(request.bind_original_approval(&wrong).is_err());
        wrong = valid.clone();
        wrong.request = RequestId::new("request:v010:network-credential:other")
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        assert!(request.bind_original_approval(&wrong).is_err());
        wrong = valid.clone();
        wrong.review_digest = ComponentDigest::from_bytes([4_u8; 32]);
        assert!(request.bind_original_approval(&wrong).is_err());
        wrong = valid.clone();
        wrong.request_digest = ComponentDigest::from_bytes([5_u8; 32]);
        assert!(request.bind_original_approval(&wrong).is_err());
    }

    #[test]
    fn exact_subject_never_accepts_foreign_uid_owner_or_stale_epoch() {
        let request = sample();
        assert!(request.validate(1_020_000).is_ok());
        let mut changed = request.clone();
        changed.principal = PrincipalId::new("unix:uid:0")
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.seat = "seat/0".into();
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.seat = "seat00".into();
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.seat = "seat01".into();
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.network = NetworkManagerEpoch::new(
            request.network.boot().clone(),
            request.network.bus().clone(),
            NetworkManagerOwner::new(":1.49")
                .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}")),
        );
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        changed.observation = NetworkObservationId::new(request.network.clone(), 1, 9_000_000)
            .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        assert!(changed.validate(1_020_000).is_err());
        changed = request.clone();
        assert!(changed.validate(6_000_001).is_err());
        changed = request.clone();
        changed.device = NetworkDeviceId::new(
            request.network.clone(),
            request.device.object().clone(),
            request.device.namespace_inode(),
            request.device.ifindex(),
            request.device.interface().clone(),
            request.device.generation() + 1,
        )
        .unwrap_or_else(|error| unreachable!("typed fixture: {error:?}"));
        // Object path, ifindex and interface may all be reused. The kernel
        // generation can only be compared with the original approval or a live fd.
        assert!(changed.bind_original_approval(&approval(&request)).is_err());
        assert_ne!(
            changed.credential_observation_digest(),
            request.credential_observation_digest()
        );
    }
}
