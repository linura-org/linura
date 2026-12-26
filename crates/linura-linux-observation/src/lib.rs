#![forbid(unsafe_code)]

pub mod backlight;
mod logind;
mod networkmanager_native;
mod networkmanager_transport;
mod radio_dns;
mod radio_impact;
mod radio_netlink;
mod radio_remote;
pub use radio_impact::{
    KernelLinkState, KernelRadioBlock, NativeRadioLink, NativeRadioReadback,
    NativeRadioSafetySample, NativeRadioSetting,
};
pub mod platform_discovery;
pub use logind::{
    LOGIND_IDLE_CAPABILITY, LOGIND_POWER_CAPABILITY, LOGIND_POWER_CONDITIONS_CAPABILITY,
    LOGIND_SESSION_CAPABILITY, LOGIND_SESSION_PROVIDER, LOGIND_TRANSITION_CAPABILITY,
    LogindSessionObserver,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::ffi::OsString;
use std::fmt::{Debug, Formatter};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use linura_core::{
    Capability, CapabilityId, ProviderId, ResourceId, SupportLevel, ValidationError,
};
use linura_observation::{
    ObservationAuthority, ObservationEnvelope, ObservedValue, ProviderAvailability, ProviderHealth,
};
use linura_provider_sdk::{Observer, ProviderError};
use rustix::fs::{
    MemfdFlags, Mode, OFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create,
    open as open_file_descriptor,
};
use zbus::{Connection, Proxy};
use zbus::{OwnedObjectPath, OwnedVariant};

const DBUS_PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const SYSTEMD_SERVICE: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_PROVIDER: &str = "systemd";
const SYSTEMD_CAPABILITY: &str = "systemd.unit.observe";
const SYSTEMD_RESOURCE_PREFIX: &str = "systemd:unit:";
pub const SYSTEMD_ACTIVE_ENTER_TIMESTAMP_MONOTONIC_ATTRIBUTE: &str =
    "active_enter_timestamp_monotonic";

const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_INTERFACE: &str = "org.freedesktop.NetworkManager";
const NM_DEVICE_INTERFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_PROVIDER: &str = "networkmanager";
const NM_MANAGER_CAPABILITY: &str = "networkmanager.manager.observe";
const NM_DEVICE_CAPABILITY: &str = "networkmanager.device.observe";
const NM_MANAGER_RESOURCE: &str = "networkmanager:manager";
const NM_DEVICE_RESOURCE_PREFIX: &str = "networkmanager:device:";
const MAX_NM_DEVICES: usize = 128;
// Non-serializable process-local identity: a sequence from a new observer
// instance is never interchangeable with an earlier observer's sequence.
static RADIO_OBSERVER_INSTANCE_IDS: AtomicU64 = AtomicU64::new(0);
const MAX_NM_INTERFACE_BYTES: usize = 128;
const MAX_NM_TEXT_BYTES: usize = 1024;
// Shared across all calls in one observation, including owner revalidation.
const NM_SNAPSHOT_MAX_ELAPSED: Duration = Duration::from_secs(2);
const OBSERVATION_VALID_FOR_MS: u64 = 2_000;

pub const PIPEWIRE_SESSION_PROVIDER: &str = "pipewire";
pub const PIPEWIRE_SESSION_CAPABILITY: &str = "audio.session.observe";
pub const PIPEWIRE_OUTPUT_RESOURCE_PREFIX: &str = "audio:session:output:";
pub const PIPEWIRE_DEFAULT_OUTPUT_RESOURCE: &str = "audio:session:default-output";
pub const WIREPLUMBER_EXECUTABLE_PATH: &str = "/usr/bin/wpexec";
pub const LINURA_SESSION_AUDIO_HELPER_PATH: &str = "/usr/lib/linura/linura-session-audio.lua";
pub const TRUSTED_SESSION_AUDIO_HELPER: &[u8] =
    include_bytes!("../../../packaging/wireplumber/linura-session-audio.lua");
const WIREPLUMBER_HELPER_TIMEOUT: Duration = Duration::from_secs(2);
const WIREPLUMBER_HELPER_POLL_INTERVAL: Duration = Duration::from_millis(10);
const WIREPLUMBER_HELPER_MAX_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_AUDIO_SINKS: usize = 256;

type SystemdUnitRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

pub struct SystemdObserver {
    connection: Connection,
    sequence: AtomicU64,
}

impl Debug for SystemdObserver {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemdObserver").finish_non_exhaustive()
    }
}

impl SystemdObserver {
    pub fn connect() -> Result<Self, ProviderError> {
        let connection = zbus::block_on(Connection::system()).map_err(provider_connection_error)?;
        Ok(Self {
            connection,
            sequence: AtomicU64::new(0),
        })
    }

    fn manager(&self) -> Result<Proxy<'_>, ProviderError> {
        zbus::block_on(Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            SYSTEMD_PATH,
            SYSTEMD_MANAGER,
        ))
        .map_err(provider_bus_error)
    }

    fn unit_resource(name: &str) -> Result<ResourceId, ProviderError> {
        ResourceId::new(format!("{SYSTEMD_RESOURCE_PREFIX}{name}"))
            .map_err(|error| invalid_identifier("systemd unit resource", error))
    }

    fn unit_name(resource: &ResourceId) -> Result<&str, ProviderError> {
        let value = resource.as_str();
        let Some(name) = value.strip_prefix(SYSTEMD_RESOURCE_PREFIX) else {
            return Err(ProviderError::Unsupported(format!(
                "resource {value} is not a systemd unit resource"
            )));
        };
        if name.is_empty() {
            return Err(ProviderError::InvalidState(
                "systemd unit resource has an empty unit name".into(),
            ));
        }
        Ok(name)
    }
}

impl Observer for SystemdObserver {
    fn observer_id(&self) -> ProviderId {
        provider_id(SYSTEMD_PROVIDER)
    }

    fn observation_capabilities(&self) -> Vec<Capability> {
        let health = self.health();
        vec![capability(
            SYSTEMD_CAPABILITY,
            SYSTEMD_PROVIDER,
            health.availability,
            health.reason,
        )]
    }

    fn health(&self) -> ProviderHealth {
        service_health(&self.connection, SYSTEMD_PROVIDER, SYSTEMD_SERVICE)
    }

    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError> {
        require_available(&self.health())?;
        let units: Vec<SystemdUnitRow> =
            zbus::block_on(self.manager()?.call("ListUnits", &())).map_err(provider_bus_error)?;
        let mut resources = Vec::with_capacity(units.len());
        for (name, _, _, _, _, _, _, _, _, _) in units {
            resources.push(Self::unit_resource(&name)?);
        }
        resources.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        resources.dedup();
        Ok(resources)
    }

    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        if capability.as_str() != SYSTEMD_CAPABILITY {
            return Err(ProviderError::Unsupported(format!(
                "systemd observer does not support {}",
                capability.as_str()
            )));
        }
        require_available(&self.health())?;
        let unit_name = Self::unit_name(resource)?;

        // `GetUnit` only resolves units resident in systemd's loaded-unit set. `LoadUnit` is the
        // authoritative lookup for an explicitly named resource: it loads configuration without
        // starting the unit and returns the native Unit object whose properties describe current
        // state.
        let unit_path: OwnedObjectPath =
            zbus::block_on(self.manager()?.call("LoadUnit", &(unit_name,)))
                .map_err(provider_bus_error)?;
        let properties = all_properties(
            &self.connection,
            SYSTEMD_SERVICE,
            unit_path.as_str(),
            SYSTEMD_UNIT,
        )?;
        let id: String = snapshot_property(&properties, "Id")?;
        let description: String = snapshot_property(&properties, "Description")?;
        let load_state: String = snapshot_property(&properties, "LoadState")?;
        let active_state: String = snapshot_property(&properties, "ActiveState")?;
        let sub_state: String = snapshot_property(&properties, "SubState")?;
        let fragment_path: String = snapshot_property(&properties, "FragmentPath")?;
        let active_enter_timestamp_monotonic: u64 =
            snapshot_property(&properties, "ActiveEnterTimestampMonotonic")?;

        Ok(ObservationEnvelope {
            provider: provider_id(SYSTEMD_PROVIDER),
            resource: resource.clone(),
            capability: capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now_unix_ms()?,
            valid_for_ms: OBSERVATION_VALID_FOR_MS,
            sequence: next_sequence(&self.sequence)?,
            attributes: BTreeMap::from([
                ("id".into(), ObservedValue::Text(id)),
                ("description".into(), ObservedValue::Text(description)),
                ("load_state".into(), ObservedValue::Text(load_state)),
                ("active_state".into(), ObservedValue::Text(active_state)),
                ("sub_state".into(), ObservedValue::Text(sub_state)),
                ("fragment_path".into(), ObservedValue::Text(fragment_path)),
                (
                    SYSTEMD_ACTIVE_ENTER_TIMESTAMP_MONOTONIC_ATTRIBUTE.into(),
                    ObservedValue::U64(active_enter_timestamp_monotonic),
                ),
            ]),
        })
    }
}

pub struct NetworkManagerObserver {
    connection: Connection,
    sequence: AtomicU64,
    radio_observer_instance: u64,
}

impl Debug for NetworkManagerObserver {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkManagerObserver")
            .finish_non_exhaustive()
    }
}

impl NetworkManagerObserver {
    pub fn connect() -> Result<Self, ProviderError> {
        let connection = networkmanager_transport::connect()?;
        Ok(Self {
            connection,
            sequence: AtomicU64::new(0),
            radio_observer_instance: next_sequence(&RADIO_OBSERVER_INSTANCE_IDS)?,
        })
    }

    fn device_resource(interface: &str) -> Result<ResourceId, ProviderError> {
        ResourceId::new(format!("{NM_DEVICE_RESOURCE_PREFIX}{interface}"))
            .map_err(|error| invalid_identifier("NetworkManager device resource", error))
    }

    fn device_interface(resource: &ResourceId) -> Result<&str, ProviderError> {
        let value = resource.as_str();
        let Some(interface) = value.strip_prefix(NM_DEVICE_RESOURCE_PREFIX) else {
            return Err(ProviderError::Unsupported(format!(
                "resource {value} is not a NetworkManager device resource"
            )));
        };
        validate_nm_interface(interface)?;
        Ok(interface)
    }

    fn snapshot(&self) -> NetworkSnapshot<'_> {
        NetworkSnapshot {
            connection: &self.connection,
            sequence: &self.sequence,
            started: Instant::now(),
            links: Default::default(),
        }
    }
}

struct NetworkSnapshot<'a> {
    connection: &'a Connection,
    sequence: &'a AtomicU64,
    started: Instant,
    links: std::cell::RefCell<BTreeMap<String, File>>,
}

const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

impl NetworkSnapshot<'_> {
    // Never use the replaceable well-known destination for multi-object reads.
    // A successful NameHasOwner check is not a provider-generation identity.
    fn unique_owner(&self) -> Result<String, ProviderError> {
        let reply = self.read(BUS, BUS_PATH, BUS, "GetNameOwner", &(NM_SERVICE,))?;
        let owner: String = reply.body().deserialize().map_err(nm_decode_error)?;
        if !owner.starts_with(':') || owner.len() > MAX_NM_INTERFACE_BYTES {
            return Err(ProviderError::InvalidState(
                "NetworkManager D-Bus owner is not a bounded unique name".into(),
            ));
        }
        let reply = self.read(
            BUS,
            BUS_PATH,
            BUS,
            "GetConnectionUnixUser",
            &(owner.as_str(),),
        )?;
        let uid: u32 = reply.body().deserialize().map_err(nm_decode_error)?;
        if uid != 0 {
            return Err(ProviderError::InvalidState(
                "untrusted NetworkManager service owner".into(),
            ));
        }
        Ok(owner)
    }

    fn require_same_owner(&self, owner: &str) -> Result<(), ProviderError> {
        let actual = self.unique_owner()?;
        require_nm_owner_match(owner, &actual)
    }

    fn inspect_devices(
        &self,
        owner: &str,
        mut inspect: impl FnMut(
            &str,
            &OwnedObjectPath,
            &HashMap<String, OwnedVariant>,
        ) -> Result<(), ProviderError>,
    ) -> Result<BTreeMap<String, OwnedObjectPath>, ProviderError> {
        let reply = self.read(owner, NM_PATH, NM_INTERFACE, "GetDevices", &())?;
        let paths: Vec<OwnedObjectPath> = reply.body().deserialize().map_err(nm_decode_error)?;
        if paths.len() > MAX_NM_DEVICES {
            return Err(ProviderError::InvalidState(
                "NetworkManager device inventory exceeds the supported limit".into(),
            ));
        }
        let mut rows = Vec::with_capacity(paths.len());
        for path in paths {
            // Individual proxy property reads may use a stale PropertiesChanged
            // cache; resolve identity from the same unique-owner GetAll snapshot.
            let properties = networkmanager_native::bounded_props(
                self,
                owner,
                path.as_str(),
                NM_DEVICE_INTERFACE,
            )?;
            let interface: String = snapshot_property(&properties, "Interface")?;
            validate_nm_interface(&interface)?;
            inspect(&interface, &path, &properties)?;
            rows.push((interface, path));
        }
        let index = index_nm_devices(rows)?;
        self.require_same_owner(owner)?;
        Ok(index)
    }

    fn observe_manager(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let started = self.started;
        let epoch = self.native_epoch()?;
        let boot_id = epoch.boot().as_str().to_owned();
        let owner = epoch.owner().as_str().to_owned();
        let properties = networkmanager_native::bounded_props(self, &owner, NM_PATH, NM_INTERFACE)?;
        let (version, state, connectivity, networking_enabled) = manager_status(&properties)?;
        let mut attributes = BTreeMap::from([
            ("version".into(), ObservedValue::Text(version)),
            ("state".into(), ObservedValue::U64(u64::from(state))),
            (
                "connectivity".into(),
                ObservedValue::U64(u64::from(connectivity)),
            ),
            (
                "networking_enabled".into(),
                ObservedValue::Bool(networking_enabled),
            ),
            ("service_owner".into(), ObservedValue::Text(owner.clone())),
            ("boot_id".into(), ObservedValue::Text(boot_id.clone())),
            (
                "system_bus_id".into(),
                ObservedValue::Text(epoch.bus().as_str().to_owned()),
            ),
        ]);
        for (native, attribute) in [
            ("WirelessEnabled", "wireless_enabled"),
            ("WirelessHardwareEnabled", "wireless_hardware_enabled"),
            ("WwanEnabled", "wwan_enabled"),
            ("WwanHardwareEnabled", "wwan_hardware_enabled"),
        ] {
            if properties.contains_key(native) {
                let enabled: bool = snapshot_property(&properties, native)?;
                attributes.insert(attribute.into(), ObservedValue::Bool(enabled));
            }
        }
        self.require_same_owner(&owner)?;
        require_nm_boot_match(&boot_id, &nm_boot_id()?)?;
        self.require_native_epoch(&epoch)?;
        require_nm_elapsed(started)?;
        Ok(ObservationEnvelope {
            provider: provider_id(NM_PROVIDER),
            resource: resource.clone(),
            capability: capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now_unix_ms()?,
            valid_for_ms: OBSERVATION_VALID_FOR_MS,
            sequence: next_sequence(self.sequence)?,
            attributes,
        })
    }

    fn observe_device(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let started = self.started;
        let epoch = self.native_epoch()?;
        let boot_id = epoch.boot().as_str().to_owned();
        let interface = NetworkManagerObserver::device_interface(resource)?;
        let owner = epoch.owner().as_str().to_owned();
        let topology = self.device_topology(&epoch)?;
        let (path, identity) = topology.device(interface)?;
        let properties =
            networkmanager_native::bounded_props(self, &owner, path.as_str(), NM_DEVICE_INTERFACE)?;
        topology.check_sample(interface, &properties)?;
        let state: u32 = snapshot_property(&properties, "State")?;
        let device_type: u32 = snapshot_property(&properties, "DeviceType")?;
        let managed: bool = snapshot_property(&properties, "Managed")?;
        let driver: String = snapshot_property(&properties, "Driver")?;
        bounded_nm_text("driver", &driver)?;
        let mut attributes = BTreeMap::from([
            (
                "interface".into(),
                ObservedValue::Text(interface.to_owned()),
            ),
            (
                "kernel_link_attested".into(),
                ObservedValue::Bool(identity.is_some()),
            ),
            ("state".into(), ObservedValue::U64(u64::from(state))),
            (
                "device_type".into(),
                ObservedValue::U64(u64::from(device_type)),
            ),
            ("managed".into(), ObservedValue::Bool(managed)),
            ("driver".into(), ObservedValue::Text(driver)),
            ("object_path".into(), ObservedValue::Text(path.to_string())),
            ("service_owner".into(), ObservedValue::Text(owner.clone())),
            ("boot_id".into(), ObservedValue::Text(boot_id.clone())),
            (
                "system_bus_id".into(),
                ObservedValue::Text(epoch.bus().as_str().to_owned()),
            ),
        ]);
        if let Some(identity) = identity {
            attributes.insert(
                "ifindex".into(),
                ObservedValue::U64(identity.ifindex().into()),
            );
            attributes.insert(
                "network_namespace".into(),
                ObservedValue::U64(identity.namespace_inode()),
            );
            attributes.insert(
                "device_generation".into(),
                ObservedValue::U64(identity.generation()),
            );
        }
        // These are correlations to NM-owned objects, not sufficient mutation IDs.
        for (native, attribute) in [
            ("ActiveConnection", "active_connection_path"),
            ("Ip4Config", "ip4_config_path"),
            ("Ip6Config", "ip6_config_path"),
        ] {
            if properties.contains_key(native) {
                let native_path: OwnedObjectPath = snapshot_property(&properties, native)?;
                attributes.insert(
                    attribute.into(),
                    ObservedValue::Text(native_path.to_string()),
                );
            }
        }
        // Conservative read-only hints, not evidence of DNS/route readiness.
        if properties.contains_key("IpInterface") {
            let ip_interface: String = snapshot_property(&properties, "IpInterface")?;
            if !ip_interface.is_empty() {
                validate_nm_interface(&ip_interface)?;
                attributes.insert("ip_interface".into(), ObservedValue::Text(ip_interface));
            }
        }
        if properties.contains_key("Mtu") {
            let mtu: u32 = snapshot_property(&properties, "Mtu")?;
            attributes.insert("mtu".into(), ObservedValue::U64(u64::from(mtu)));
        }
        for (native, attribute) in [
            ("Autoconnect", "autoconnect"),
            ("FirmwareMissing", "firmware_missing"),
        ] {
            if properties.contains_key(native) {
                let value: bool = snapshot_property(&properties, native)?;
                attributes.insert(attribute.into(), ObservedValue::Bool(value));
            }
        }
        // The interface alias can be reused on a new object without changing
        // the daemon's unique owner; reject that case as well.
        topology.require_same(&self.device_topology(&epoch)?)?;
        self.require_same_owner(&owner)?;
        require_nm_boot_match(&boot_id, &nm_boot_id()?)?;
        self.require_native_epoch(&epoch)?;
        require_nm_elapsed(started)?;
        Ok(ObservationEnvelope {
            provider: provider_id(NM_PROVIDER),
            resource: resource.clone(),
            capability: capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now_unix_ms()?,
            valid_for_ms: OBSERVATION_VALID_FOR_MS,
            sequence: next_sequence(self.sequence)?,
            attributes,
        })
    }
}

// Keep health, platform discovery and manager observation on one typed
// projection. Unknown is a reportable NM value, never a reachability proof.
fn manager_status(
    properties: &HashMap<String, OwnedVariant>,
) -> Result<(String, u32, u32, bool), ProviderError> {
    let version: String = snapshot_property(properties, "Version")?;
    bounded_nm_text("version", &version)?;
    let state: u32 = snapshot_property(properties, "State")?;
    let connectivity: u32 = snapshot_property(properties, "Connectivity")?;
    if version.is_empty()
        || !matches!(state, 0 | 10 | 20 | 30 | 40 | 50 | 60 | 70)
        || connectivity > 4
    {
        return Err(ProviderError::InvalidState(
            "invalid NetworkManager manager status".into(),
        ));
    }
    Ok((
        version,
        state,
        connectivity,
        snapshot_property(properties, "NetworkingEnabled")?,
    ))
}

fn nm_decode_error(_: zbus::Error) -> ProviderError {
    ProviderError::InvalidState("malformed NetworkManager observation reply".into())
}

fn nm_boot_id() -> Result<String, ProviderError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| {
        ProviderError::Unavailable("cannot read the current kernel boot identity".into())
    })?;
    let value = raw.trim_end_matches('\n');
    validate_nm_boot_id(value)?;
    Ok(value.to_owned())
}

fn validate_nm_boot_id(value: &str) -> Result<(), ProviderError> {
    if value.len() != 36
        || !value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
    {
        return Err(ProviderError::InvalidState(
            "kernel boot identity is malformed".into(),
        ));
    }
    Ok(())
}

fn require_nm_boot_match(expected: &str, actual: &str) -> Result<(), ProviderError> {
    if expected != actual {
        return Err(ProviderError::Unavailable(
            "kernel boot identity changed during NetworkManager observation".into(),
        ));
    }
    Ok(())
}

fn require_nm_elapsed(started: Instant) -> Result<(), ProviderError> {
    if started.elapsed() > NM_SNAPSHOT_MAX_ELAPSED {
        return Err(ProviderError::Unavailable(
            "NetworkManager observation exceeded the supported snapshot window".into(),
        ));
    }
    Ok(())
}

fn validate_nm_interface(interface: &str) -> Result<(), ProviderError> {
    if interface.is_empty()
        || interface.len() > MAX_NM_INTERFACE_BYTES
        || interface.chars().any(char::is_control)
    {
        return Err(ProviderError::InvalidState(
            "NetworkManager device interface is invalid or exceeds the limit".into(),
        ));
    }
    Ok(())
}

fn require_nm_owner_match(expected: &str, actual: &str) -> Result<(), ProviderError> {
    if expected != actual {
        return Err(ProviderError::Unavailable(
            "NetworkManager service owner changed during observation".into(),
        ));
    }
    Ok(())
}

// Reused by native enumeration and pure adversarial fixtures. Both path and
// interface must be unique; deduplicating aliases would conceal replacement.
fn index_nm_devices(
    rows: Vec<(String, OwnedObjectPath)>,
) -> Result<BTreeMap<String, OwnedObjectPath>, ProviderError> {
    if rows.len() > MAX_NM_DEVICES {
        return Err(ProviderError::InvalidState(
            "NetworkManager device inventory exceeds the supported limit".into(),
        ));
    }
    let mut by_interface = BTreeMap::new();
    let mut paths = BTreeSet::new();
    for (interface, path) in rows {
        validate_nm_interface(&interface)?;
        if !paths.insert(path.to_string()) || by_interface.insert(interface, path).is_some() {
            return Err(ProviderError::InvalidState(
                "NetworkManager device inventory has duplicate paths or interface aliases".into(),
            ));
        }
    }
    Ok(by_interface)
}

fn bounded_nm_text(label: &str, value: &str) -> Result<(), ProviderError> {
    if value.len() > MAX_NM_TEXT_BYTES || value.chars().any(char::is_control) {
        return Err(ProviderError::InvalidState(format!(
            "NetworkManager {label} property exceeds the supported text bound"
        )));
    }
    Ok(())
}

impl Observer for NetworkManagerObserver {
    fn observer_id(&self) -> ProviderId {
        provider_id(NM_PROVIDER)
    }

    fn observation_capabilities(&self) -> Vec<Capability> {
        let health = self.health();
        // New S18-2 observation families have executable read-only code,
        // but have not earned real-NM, receive-byte-limit, or hardware
        // qualification. Do not promote them to supported just because the
        // well-known NM service is present.
        let passive_availability = match health.availability {
            ProviderAvailability::Available => ProviderAvailability::Degraded,
            unavailable => unavailable,
        };
        let passive_reason =
            Some("S18-2 read-only native observations remain under qualification".into());
        vec![
            capability(
                NM_MANAGER_CAPABILITY,
                NM_PROVIDER,
                health.availability,
                health.reason.clone(),
            ),
            capability(
                NM_DEVICE_CAPABILITY,
                NM_PROVIDER,
                health.availability,
                health.reason.clone(),
            ),
            capability(
                networkmanager_native::WIFI_CAPABILITY,
                NM_PROVIDER,
                passive_availability,
                passive_reason.clone(),
            ),
            capability(
                networkmanager_native::CONNECTIONS_CAPABILITY,
                NM_PROVIDER,
                passive_availability,
                passive_reason.clone(),
            ),
            capability(
                networkmanager_native::IPCONFIG_CAPABILITY,
                NM_PROVIDER,
                passive_availability,
                passive_reason,
            ),
        ]
    }

    fn supports_observation(&self, capability: &CapabilityId) -> bool {
        matches!(
            capability.as_str(),
            NM_MANAGER_CAPABILITY
                | NM_DEVICE_CAPABILITY
                | networkmanager_native::WIFI_CAPABILITY
                | networkmanager_native::CONNECTIONS_CAPABILITY
                | networkmanager_native::IPCONFIG_CAPABILITY
        )
    }

    fn requires_live_health_preflight(&self) -> bool {
        // Each read authenticates the live unique owner under the same deadline.
        false
    }

    fn health(&self) -> ProviderHealth {
        let available = self.snapshot().responsive_epoch().is_ok();
        ProviderHealth {
            provider: self.observer_id(),
            availability: if available {
                ProviderAvailability::Available
            } else {
                ProviderAvailability::Unavailable
            },
            reason: (!available)
                .then(|| "authenticated NetworkManager owner unavailable or unresponsive".into()),
        }
    }

    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError> {
        let probe = self.snapshot();
        let mut resources = vec![
            ResourceId::new(NM_MANAGER_RESOURCE)
                .map_err(|error| invalid_identifier("NetworkManager manager resource", error))?,
        ];
        let started = probe.started;
        let epoch = probe.native_epoch()?;
        resources.extend(probe.passive_resources(&epoch)?);
        probe.require_native_epoch(&epoch)?;
        require_nm_elapsed(started)?;
        resources.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(resources)
    }

    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let probe = self.snapshot();
        match (resource.as_str(), capability.as_str()) {
            (NM_MANAGER_RESOURCE, NM_MANAGER_CAPABILITY) => {
                probe.observe_manager(resource, capability)
            }
            (resource_value, NM_DEVICE_CAPABILITY)
                if resource_value.starts_with(NM_DEVICE_RESOURCE_PREFIX) =>
            {
                probe.observe_device(resource, capability)
            }
            (
                _,
                networkmanager_native::WIFI_CAPABILITY
                | networkmanager_native::CONNECTIONS_CAPABILITY
                | networkmanager_native::IPCONFIG_CAPABILITY,
            ) => probe.observe_passive(resource, capability),
            _ => Err(ProviderError::Unsupported(format!(
                "NetworkManager cannot observe {} with {}",
                resource.as_str(),
                capability.as_str()
            ))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PipeWireSink {
    node_id: u32,
    object_serial: u64,
    node_name: String,
    is_default: bool,
    volume_percent: u64,
    muted: bool,
}

#[derive(Debug, Default)]
pub struct PipeWireSessionObserver {
    sequence: AtomicU64,
}

impl PipeWireSessionObserver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn list_sinks(&self) -> Result<Vec<PipeWireSink>, ProviderError> {
        parse_wireplumber_sink_snapshot(&run_wireplumber_audio_helper("{ action = \"observe\" }")?)
    }

    fn resolve_sink(&self, resource: &ResourceId) -> Result<PipeWireSink, ProviderError> {
        let sinks = self.list_sinks()?;
        if resource.as_str() == PIPEWIRE_DEFAULT_OUTPUT_RESOURCE {
            return sinks
                .into_iter()
                .find(|sink| sink.is_default)
                .ok_or_else(|| {
                    ProviderError::Unavailable("PipeWire has no current default audio sink".into())
                });
        }

        let node_id = pipewire_output_node_id(resource)?;
        sinks
            .into_iter()
            .find(|sink| sink.node_id == node_id)
            .ok_or_else(|| {
                ProviderError::Unavailable(format!(
                    "PipeWire output node {node_id} is not present in the current session"
                ))
            })
    }
}

impl Observer for PipeWireSessionObserver {
    fn observer_id(&self) -> ProviderId {
        provider_id(PIPEWIRE_SESSION_PROVIDER)
    }

    fn supports_observation(&self, capability: &CapabilityId) -> bool {
        capability.as_str() == PIPEWIRE_SESSION_CAPABILITY
    }

    fn requires_live_health_preflight(&self) -> bool {
        false
    }

    fn observation_capabilities(&self) -> Vec<Capability> {
        let health = self.health();
        vec![capability(
            PIPEWIRE_SESSION_CAPABILITY,
            PIPEWIRE_SESSION_PROVIDER,
            health.availability,
            health.reason,
        )]
    }

    fn health(&self) -> ProviderHealth {
        let provider = provider_id(PIPEWIRE_SESSION_PROVIDER);
        match self.list_sinks() {
            Ok(_) => ProviderHealth {
                provider,
                availability: ProviderAvailability::Available,
                reason: None,
            },
            Err(ProviderError::Unavailable(reason)) => ProviderHealth {
                provider,
                availability: ProviderAvailability::Unavailable,
                reason: Some(reason),
            },
            Err(error) => ProviderHealth {
                provider,
                availability: ProviderAvailability::Degraded,
                reason: Some(error.to_string()),
            },
        }
    }

    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError> {
        let sinks = self.list_sinks()?;
        let mut resources = sinks
            .iter()
            .map(|sink| {
                ResourceId::new(format!("{PIPEWIRE_OUTPUT_RESOURCE_PREFIX}{}", sink.node_id))
                    .map_err(|error| invalid_identifier("PipeWire output resource", error))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if sinks.iter().any(|sink| sink.is_default) {
            resources.push(
                ResourceId::new(PIPEWIRE_DEFAULT_OUTPUT_RESOURCE).map_err(|error| {
                    invalid_identifier("PipeWire default output resource", error)
                })?,
            );
        }
        resources.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        resources.dedup();
        Ok(resources)
    }

    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        if capability.as_str() != PIPEWIRE_SESSION_CAPABILITY {
            return Err(ProviderError::Unsupported(format!(
                "PipeWire session observer does not support {}",
                capability.as_str()
            )));
        }
        let sink = self.resolve_sink(resource)?;
        Ok(ObservationEnvelope {
            provider: provider_id(PIPEWIRE_SESSION_PROVIDER),
            resource: resource.clone(),
            capability: capability.clone(),
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: now_unix_ms()?,
            valid_for_ms: OBSERVATION_VALID_FOR_MS,
            sequence: next_sequence(&self.sequence)?,
            attributes: BTreeMap::from([
                (
                    "node_id".into(),
                    ObservedValue::U64(u64::from(sink.node_id)),
                ),
                ("name".into(), ObservedValue::Text(sink.node_name.clone())),
                ("is_default".into(), ObservedValue::Bool(sink.is_default)),
                (
                    "object_serial".into(),
                    ObservedValue::U64(sink.object_serial),
                ),
                ("node_name".into(), ObservedValue::Text(sink.node_name)),
                (
                    "media_class".into(),
                    ObservedValue::Text("Audio/Sink".into()),
                ),
                (
                    "volume_percent".into(),
                    ObservedValue::U64(sink.volume_percent),
                ),
                ("muted".into(), ObservedValue::Bool(sink.muted)),
            ]),
        })
    }
}

pub fn pipewire_output_node_id(resource: &ResourceId) -> Result<u32, ProviderError> {
    let value = resource.as_str();
    let Some(raw) = value.strip_prefix(PIPEWIRE_OUTPUT_RESOURCE_PREFIX) else {
        return Err(ProviderError::Unsupported(format!(
            "resource {value} is not an exact PipeWire output-node resource"
        )));
    };
    if raw.is_empty()
        || raw.len() > 10
        || raw.starts_with('+')
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ProviderError::InvalidState(
            "PipeWire output-node resource has a non-canonical numeric id".into(),
        ));
    }
    let node_id = raw.parse::<u32>().map_err(|_| {
        ProviderError::InvalidState("PipeWire output-node id exceeds the u32 range".into())
    })?;
    if node_id == u32::MAX {
        return Err(ProviderError::InvalidState(
            "PipeWire output-node id is the reserved invalid id".into(),
        ));
    }
    Ok(node_id)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PackagedHelperOwnership {
    RootVisible,
    ObscuredByUserNamespace,
}

fn packaged_helper_ownership(
    file_uid: u32,
    directory_uid: u32,
    uid_map: &str,
) -> Option<PackagedHelperOwnership> {
    let mut mapping_count = 0_usize;
    let mut host_root_mapped = false;
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace();
        let (Some(inside), Some(outside), Some(count), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        let (Ok(inside), Ok(outside), Ok(count)) = (
            inside.parse::<u64>(),
            outside.parse::<u64>(),
            count.parse::<u64>(),
        ) else {
            return None;
        };
        if count == 0 || inside.checked_add(count).is_none() || outside.checked_add(count).is_none()
        {
            return None;
        }
        if outside == 0 {
            host_root_mapped = true;
        }
        mapping_count += 1;
    }
    if mapping_count == 0 {
        return None;
    }

    match (file_uid, directory_uid, host_root_mapped) {
        (0, 0, true) => Some(PackagedHelperOwnership::RootVisible),
        // In an unprivileged per-user systemd filesystem namespace host UID 0
        // may be unmapped and therefore reported as the overflow UID. This does
        // NOT prove host-root ownership; callers may use it only as an
        // "ownership obscured" state and must never execute this path directly.
        (65534, 65534, false) => Some(PackagedHelperOwnership::ObscuredByUserNamespace),
        _ => None,
    }
}

pub fn verify_packaged_session_audio_helper() -> Result<(), ProviderError> {
    let path_metadata = fs::symlink_metadata(LINURA_SESSION_AUDIO_HELPER_PATH).map_err(|_| {
        ProviderError::Unavailable(
            "Linura WirePlumber session-audio helper is not installed".into(),
        )
    })?;
    let invalid = || {
        ProviderError::InvalidState(
            "Linura WirePlumber session-audio helper integrity check failed".into(),
        )
    };
    let fd = open_file_descriptor(
        LINURA_SESSION_AUDIO_HELPER_PATH,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| invalid())?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|_| invalid())?;
    let directory = fs::symlink_metadata("/usr/lib/linura").map_err(|_| invalid())?;
    let uid_map = fs::read_to_string("/proc/self/uid_map").map_err(|_| invalid())?;
    let ownership = packaged_helper_ownership(metadata.uid(), directory.uid(), &uid_map);

    if !path_metadata.file_type().is_file()
        || path_metadata.dev() != metadata.dev()
        || path_metadata.ino() != metadata.ino()
        || !metadata.is_file()
        || !directory.is_dir()
        || directory.mode() & 0o022 != 0
        || ownership.is_none()
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
        || metadata.len() != TRUSTED_SESSION_AUDIO_HELPER.len() as u64
    {
        return Err(invalid());
    }

    let mut bytes = Vec::with_capacity(TRUSTED_SESSION_AUDIO_HELPER.len());
    file.take(TRUSTED_SESSION_AUDIO_HELPER.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.as_slice() != TRUSTED_SESSION_AUDIO_HELPER {
        return Err(invalid());
    }
    Ok(())
}

fn sealed_session_audio_helper_bytes(bytes: &[u8]) -> Result<File, ProviderError> {
    let fd = memfd_create(
        "linura-session-audio",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .map_err(|_| ProviderError::Internal("cannot create sealed WirePlumber helper image".into()))?;
    let mut file = File::from(fd);
    file.write_all(bytes).map_err(|_| {
        ProviderError::Internal("cannot materialize trusted WirePlumber helper image".into())
    })?;
    file.flush().map_err(|_| {
        ProviderError::Internal("cannot flush trusted WirePlumber helper image".into())
    })?;

    let required_seals = SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE;
    fcntl_add_seals(&file, required_seals).map_err(|_| {
        ProviderError::Internal("cannot seal trusted WirePlumber helper image".into())
    })?;
    let actual_seals = fcntl_get_seals(&file).map_err(|_| {
        ProviderError::Internal("cannot verify trusted WirePlumber helper seals".into())
    })?;
    if !actual_seals.contains(required_seals) {
        return Err(ProviderError::Internal(
            "trusted WirePlumber helper image is not fully sealed".into(),
        ));
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| {
        ProviderError::Internal("cannot rewind trusted WirePlumber helper image".into())
    })?;
    Ok(file)
}

fn sealed_session_audio_helper() -> Result<File, ProviderError> {
    // Validate the installed artifact for packaging drift, but never execute its
    // pathname. User-service filesystem namespaces can obscure host ownership,
    // so authority is anchored to the exact helper bytes compiled into linurad.
    verify_packaged_session_audio_helper()?;
    sealed_session_audio_helper_bytes(TRUSTED_SESSION_AUDIO_HELPER)
}

#[cfg(test)]
fn sealed_session_audio_helper_bytes_for_test() -> Result<File, ProviderError> {
    sealed_session_audio_helper_bytes(TRUSTED_SESSION_AUDIO_HELPER)
}

fn wireplumber_runtime_dir() -> Result<OsString, ProviderError> {
    let value = env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| {
        ProviderError::Unavailable("XDG_RUNTIME_DIR is unavailable for PipeWire".into())
    })?;
    let path = PathBuf::from(&value);
    if !path.is_absolute() {
        return Err(ProviderError::InvalidState(
            "XDG_RUNTIME_DIR must be absolute for PipeWire".into(),
        ));
    }
    let metadata = fs::metadata(&path).map_err(|_| {
        ProviderError::Unavailable("XDG_RUNTIME_DIR cannot be inspected for PipeWire".into())
    })?;
    if !metadata.is_dir() {
        return Err(ProviderError::InvalidState(
            "XDG_RUNTIME_DIR is not a directory".into(),
        ));
    }
    Ok(value)
}

fn parse_wireplumber_sink_snapshot(output: &str) -> Result<Vec<PipeWireSink>, ProviderError> {
    let mut lines = output.lines();
    if lines.next() != Some("protocol\t1") {
        return Err(ProviderError::InvalidState(
            "WirePlumber helper protocol header is invalid".into(),
        ));
    }

    let mut sinks = Vec::new();
    let mut last_node_id = None;
    let mut default_count = 0_usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if sinks.len() >= MAX_AUDIO_SINKS {
            return Err(ProviderError::InvalidState(
                "WirePlumber audio-sink snapshot exceeds the bounded sink ceiling".into(),
            ));
        }

        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 7 || fields[0] != "sink" {
            return Err(ProviderError::InvalidState(
                "WirePlumber audio-sink snapshot has an invalid record shape".into(),
            ));
        }

        let node_id = parse_canonical_node_id(fields[1])?;
        if last_node_id.is_some_and(|previous| node_id <= previous) {
            return Err(ProviderError::InvalidState(
                "WirePlumber audio-sink snapshot is not strictly ordered".into(),
            ));
        }
        last_node_id = Some(node_id);

        let object_serial = parse_canonical_u64(fields[2], "object serial")?;
        if sinks
            .iter()
            .any(|sink: &PipeWireSink| sink.object_serial == object_serial)
        {
            return Err(ProviderError::InvalidState(
                "WirePlumber audio-sink snapshot contains a duplicate object serial".into(),
            ));
        }

        let node_name = fields[3];
        if node_name.is_empty()
            || node_name.len() > 1_024
            || node_name.chars().any(char::is_control)
        {
            return Err(ProviderError::InvalidState(
                "WirePlumber audio sink has an invalid node name".into(),
            ));
        }

        let is_default = parse_binary_flag(fields[4], "default marker")?;
        if is_default {
            default_count += 1;
            if default_count > 1 {
                return Err(ProviderError::InvalidState(
                    "WirePlumber reported more than one default audio sink".into(),
                ));
            }
        }

        let volume_percent = parse_canonical_u64(fields[5], "volume percentage")?;
        if volume_percent > 1_000 {
            return Err(ProviderError::InvalidState(
                "WirePlumber volume exceeds the bounded 1000% observation ceiling".into(),
            ));
        }
        let muted = parse_binary_flag(fields[6], "mute marker")?;

        sinks.push(PipeWireSink {
            node_id,
            object_serial,
            node_name: node_name.into(),
            is_default,
            volume_percent,
            muted,
        });
    }
    Ok(sinks)
}

fn parse_canonical_node_id(value: &str) -> Result<u32, ProviderError> {
    let value = parse_canonical_u64(value, "node id")?;
    let node_id = u32::try_from(value).map_err(|_| {
        ProviderError::InvalidState("WirePlumber node id exceeds the u32 range".into())
    })?;
    if node_id == u32::MAX {
        return Err(ProviderError::InvalidState(
            "WirePlumber node id is the reserved invalid id".into(),
        ));
    }
    Ok(node_id)
}

fn parse_canonical_u64(value: &str, label: &str) -> Result<u64, ProviderError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ProviderError::InvalidState(format!(
            "WirePlumber {label} is not a canonical unsigned integer"
        )));
    }
    value.parse::<u64>().map_err(|_| {
        ProviderError::InvalidState(format!("WirePlumber {label} exceeds the u64 range"))
    })
}

fn parse_binary_flag(value: &str, label: &str) -> Result<bool, ProviderError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(ProviderError::InvalidState(format!(
            "WirePlumber {label} is not canonical"
        ))),
    }
}

fn run_wireplumber_audio_helper(arguments: &str) -> Result<String, ProviderError> {
    let trusted_helper = sealed_session_audio_helper()?;
    let runtime_dir = wireplumber_runtime_dir()?;
    let mut child = Command::new(WIREPLUMBER_EXECUTABLE_PATH)
        .arg("/dev/fd/0")
        .arg(arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::from(trusted_helper))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| {
            ProviderError::Unavailable(
                "cannot start bounded WirePlumber session-audio helper".into(),
            )
        })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        ProviderError::Internal("WirePlumber helper stdout pipe is unavailable".into())
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        ProviderError::Internal("WirePlumber helper stderr pipe is unavailable".into())
    })?;
    let stdout_reader = thread::spawn(move || read_bounded_pipe(stdout));
    let stderr_reader = thread::spawn(move || read_bounded_pipe(stderr));

    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| {
            ProviderError::Unavailable(
                "cannot observe WirePlumber session-audio helper state".into(),
            )
        })? {
            break status;
        }
        if started.elapsed() >= WIREPLUMBER_HELPER_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(ProviderError::Unavailable(
                "WirePlumber session-audio helper exceeded the two-second deadline".into(),
            ));
        }
        thread::sleep(WIREPLUMBER_HELPER_POLL_INTERVAL);
    };

    let stdout = join_bounded_pipe(stdout_reader)?;
    join_bounded_pipe(stderr_reader)?;
    if !status.success() {
        return Err(ProviderError::Unavailable(format!(
            "WirePlumber session-audio helper failed with status {:?}",
            status.code()
        )));
    }
    String::from_utf8(stdout).map_err(|_| {
        ProviderError::InvalidState("WirePlumber session-audio output is not UTF-8".into())
    })
}

fn read_bounded_pipe<R: Read>(reader: R) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    reader
        .take(WIREPLUMBER_HELPER_MAX_OUTPUT_BYTES + 1)
        .read_to_end(&mut output)
        .map_err(|_| "cannot read WirePlumber helper pipe".to_owned())?;
    if u64::try_from(output.len()).unwrap_or(u64::MAX) > WIREPLUMBER_HELPER_MAX_OUTPUT_BYTES {
        return Err("WirePlumber helper output exceeds the bounded output ceiling".into());
    }
    Ok(output)
}

fn join_bounded_pipe(
    handle: thread::JoinHandle<Result<Vec<u8>, String>>,
) -> Result<Vec<u8>, ProviderError> {
    handle
        .join()
        .map_err(|_| {
            ProviderError::Internal(
                "WirePlumber helper output reader terminated unexpectedly".into(),
            )
        })?
        .map_err(ProviderError::InvalidState)
}

fn all_properties(
    connection: &Connection,
    service: &str,
    path: &str,
    interface: &str,
) -> Result<HashMap<String, OwnedVariant>, ProviderError> {
    let proxy = zbus::block_on(Proxy::new(connection, service, path, DBUS_PROPERTIES))
        .map_err(provider_bus_error)?;
    zbus::block_on(proxy.call("GetAll", &(interface,))).map_err(provider_bus_error)
}

fn snapshot_property<T>(
    properties: &HashMap<String, OwnedVariant>,
    name: &str,
) -> Result<T, ProviderError>
where
    T: TryFrom<OwnedVariant>,
    <T as TryFrom<OwnedVariant>>::Error: std::fmt::Display,
{
    let value = properties.get(name).ok_or_else(|| {
        ProviderError::InvalidState(format!("native D-Bus property snapshot is missing {name}"))
    })?;
    let value = value.try_clone().map_err(|error| {
        ProviderError::Internal(format!("cannot clone D-Bus property {name}: {error}"))
    })?;
    T::try_from(value).map_err(|error| {
        ProviderError::InvalidState(format!(
            "native D-Bus property {name} has an unexpected type: {error}"
        ))
    })
}

fn provider_id(value: &str) -> ProviderId {
    ProviderId::new(value)
        .unwrap_or_else(|error| unreachable!("static provider id invalid: {error}"))
}

fn capability_id(value: &str) -> CapabilityId {
    CapabilityId::new(value)
        .unwrap_or_else(|error| unreachable!("static capability id invalid: {error}"))
}

fn capability(
    id: &str,
    provider: &str,
    availability: ProviderAvailability,
    reason: Option<String>,
) -> Capability {
    let support = match availability {
        ProviderAvailability::Available => SupportLevel::Supported,
        ProviderAvailability::Degraded => SupportLevel::Degraded,
        ProviderAvailability::Unavailable => SupportLevel::Unsupported,
    };
    Capability {
        id: capability_id(id),
        support,
        provider: Some(provider_id(provider)),
        reason,
    }
}

fn service_health(connection: &Connection, provider: &str, service: &str) -> ProviderHealth {
    let provider = provider_id(provider);
    match name_has_owner(connection, service) {
        Ok(true) => ProviderHealth {
            provider,
            availability: ProviderAvailability::Available,
            reason: None,
        },
        Ok(false) => ProviderHealth {
            provider,
            availability: ProviderAvailability::Unavailable,
            reason: Some(format!("D-Bus service {service} has no owner")),
        },
        Err(error) => ProviderHealth {
            provider,
            availability: ProviderAvailability::Degraded,
            reason: Some(format!("D-Bus health query failed: {error}")),
        },
    }
}

fn name_has_owner(connection: &Connection, service: &str) -> Result<bool, zbus::Error> {
    let proxy = zbus::block_on(Proxy::new(
        connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    ))?;
    zbus::block_on(proxy.call("NameHasOwner", &(service,)))
}

fn require_available(health: &ProviderHealth) -> Result<(), ProviderError> {
    match health.availability {
        ProviderAvailability::Available | ProviderAvailability::Degraded => Ok(()),
        ProviderAvailability::Unavailable => Err(ProviderError::Unavailable(
            health
                .reason
                .clone()
                .unwrap_or_else(|| "provider is unavailable".into()),
        )),
    }
}

fn now_unix_ms() -> Result<u64, ProviderError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| {
            ProviderError::Internal(format!("system clock before Unix epoch: {error}"))
        })?;
    u64::try_from(duration.as_millis())
        .map_err(|_| ProviderError::Internal("Unix timestamp exceeds u64 milliseconds".into()))
}

fn next_sequence(sequence: &AtomicU64) -> Result<u64, ProviderError> {
    sequence
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .map(|previous| previous + 1)
        .map_err(|_| ProviderError::Internal("observation sequence exhausted".into()))
}

fn provider_connection_error(error: zbus::Error) -> ProviderError {
    ProviderError::Unavailable(format!("cannot connect to system D-Bus: {error}"))
}

fn provider_bus_error(error: zbus::Error) -> ProviderError {
    ProviderError::Unavailable(format!("native D-Bus observation failed: {error}"))
}

fn invalid_identifier(label: &str, error: ValidationError) -> ProviderError {
    ProviderError::InvalidState(format!("{label} is invalid: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_resource_parser_is_strict() {
        let valid = ResourceId::new("systemd:unit:sshd.service")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(SystemdObserver::unit_name(&valid), Ok("sshd.service"));
        let invalid =
            ResourceId::new("service:sshd").unwrap_or_else(|error| unreachable!("{error}"));
        assert!(matches!(
            SystemdObserver::unit_name(&invalid),
            Err(ProviderError::Unsupported(_))
        ));
    }

    #[test]
    fn systemd_restart_verification_attribute_is_canonical() {
        assert_eq!(
            SYSTEMD_ACTIVE_ENTER_TIMESTAMP_MONOTONIC_ATTRIBUTE,
            "active_enter_timestamp_monotonic"
        );
    }

    #[test]
    fn networkmanager_device_resource_parser_is_strict() {
        let valid = ResourceId::new("networkmanager:device:eth0")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(NetworkManagerObserver::device_interface(&valid), Ok("eth0"));
        let invalid = ResourceId::new("networkmanager:manager")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert!(matches!(
            NetworkManagerObserver::device_interface(&invalid),
            Err(ProviderError::Unsupported(_))
        ));
    }

    #[test]
    fn networkmanager_device_index_rejects_ambiguous_and_invalid_identity() {
        fn path(index: usize) -> OwnedObjectPath {
            OwnedObjectPath::try_from(format!("/org/freedesktop/NetworkManager/Devices/{index}"))
                .unwrap_or_else(|error| unreachable!("{error}"))
        }
        let good = index_nm_devices(vec![("eth0".into(), path(1)), ("wlan0".into(), path(2))])
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(good.len(), 2);
        assert_eq!(good["eth0"], path(1));

        for bad in [
            vec![("eth0".into(), path(1)), ("eth0".into(), path(2))],
            vec![("eth0".into(), path(1)), ("wlan0".into(), path(1))],
            vec![("".into(), path(1))],
            vec![("eth0\n".into(), path(1))],
            vec![("x".repeat(MAX_NM_INTERFACE_BYTES + 1), path(1))],
        ] {
            assert!(matches!(
                index_nm_devices(bad),
                Err(ProviderError::InvalidState(_))
            ));
        }
        let too_many = (0..=MAX_NM_DEVICES)
            .map(|index| (format!("device{index}"), path(index)))
            .collect();
        assert!(matches!(
            index_nm_devices(too_many),
            Err(ProviderError::InvalidState(_))
        ));
    }

    #[test]
    fn networkmanager_owner_epoch_must_remain_identical() {
        assert!(require_nm_owner_match(":1.21", ":1.21").is_ok());
        assert!(matches!(
            require_nm_owner_match(":1.21", ":1.22"),
            Err(ProviderError::Unavailable(_))
        ));
        assert!(matches!(
            require_nm_owner_match(":1.21", ""),
            Err(ProviderError::Unavailable(_))
        ));
    }

    #[test]
    fn networkmanager_boot_identity_rejects_malformed_and_replaced_epoch() {
        let boot = "12345678-9abc-4def-8123-fedcba987654";
        assert!(validate_nm_boot_id(boot).is_ok());
        assert!(matches!(
            require_nm_boot_match(boot, "12345678-9abc-4def-8123-fedcba987655"),
            Err(ProviderError::Unavailable(_))
        ));
        for malformed in [
            "",
            "12345678-9abc-4def-8123-fedcba98765",
            "12345678-9abc-4def-8123-fedcba98765g",
            "12345678:9abc-4def-8123-fedcba987654",
        ] {
            assert!(validate_nm_boot_id(malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn networkmanager_snapshot_elapsed_window_is_fail_closed() {
        assert!(require_nm_elapsed(Instant::now()).is_ok());
        let old = Instant::now() - NM_SNAPSHOT_MAX_ELAPSED - Duration::from_secs(1);
        assert!(matches!(
            require_nm_elapsed(old),
            Err(ProviderError::Unavailable(_))
        ));
    }

    #[test]
    fn networkmanager_text_bounds_reject_control_characters_and_oversize() {
        assert!(bounded_nm_text("version", "1.52.0").is_ok());
        assert!(bounded_nm_text("driver", "bad\nentry").is_err());
        assert!(bounded_nm_text("version", &"a".repeat(MAX_NM_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn pipewire_output_resource_is_exact_and_canonical() {
        let valid = ResourceId::new("audio:session:output:42")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(pipewire_output_node_id(&valid), Ok(42));
        for value in [
            "audio:session:default-output",
            "audio:session:output:",
            "audio:session:output:042",
            "audio:session:output:+42",
            "audio:session:input:42",
        ] {
            let resource = ResourceId::new(value).unwrap_or_else(|error| unreachable!("{error}"));
            assert!(pipewire_output_node_id(&resource).is_err(), "{value}");
        }
    }

    #[test]
    fn packaged_audio_helper_never_equates_overflow_uid_with_root() {
        assert_eq!(
            packaged_helper_ownership(0, 0, "0 0 4294967295\n"),
            Some(PackagedHelperOwnership::RootVisible)
        );
        assert_eq!(
            packaged_helper_ownership(65534, 65534, "1000 1000 1\n"),
            Some(PackagedHelperOwnership::ObscuredByUserNamespace)
        );
        assert_eq!(
            packaged_helper_ownership(65534, 65534, "0 0 1\n1000 1000 1\n"),
            None
        );
        assert_eq!(packaged_helper_ownership(1000, 1000, "1000 1000 1\n"), None);
        assert_eq!(packaged_helper_ownership(65534, 65534, ""), None);
    }

    #[test]
    fn trusted_audio_helper_memfd_is_immutable_after_sealing() {
        let mut file = sealed_session_audio_helper_bytes_for_test()
            .unwrap_or_else(|error| unreachable!("{error}"));
        let seals = fcntl_get_seals(&file).unwrap_or_else(|error| unreachable!("{error}"));
        let required = SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE;
        assert!(seals.contains(required));
        assert!(file.write_all(b"tamper").is_err());
    }

    #[test]
    fn wireplumber_snapshot_parser_requires_canonical_identity_and_order() {
        let sinks = parse_wireplumber_sink_snapshot(
            "protocol\t1\nsink\t42\t9876\talsa_output.pci\t1\t40\t0\nsink\t77\t9999\tusb_dac\t0\t125\t1\n",
        )
        .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(sinks.len(), 2);
        assert_eq!(sinks[0].node_id, 42);
        assert_eq!(sinks[0].object_serial, 9_876);
        assert_eq!(sinks[0].node_name, "alsa_output.pci");
        assert!(sinks[0].is_default);
        assert_eq!(sinks[0].volume_percent, 40);
        assert!(!sinks[0].muted);
        assert_eq!(sinks[1].volume_percent, 125);
        assert!(sinks[1].muted);

        for invalid in [
            "sink\t42\t9876\tsink\t1\t40\t0\n",
            "protocol\t2\n",
            "protocol\t1\nsink\t42\t9876\tsink\t1\t40\t0\nsink\t42\t9999\tother\t0\t40\t0\n",
            "protocol\t1\nsink\t77\t9876\tsink\t0\t40\t0\nsink\t42\t9999\tother\t0\t40\t0\n",
            "protocol\t1\nsink\t42\t9876\tsink\t1\t40\t0\nsink\t77\t9876\tother\t0\t40\t0\n",
            "protocol\t1\nsink\t42\t9876\tsink\t1\t40\t0\nsink\t77\t9999\tother\t1\t40\t0\n",
            "protocol\t1\nsink\t4294967295\t9876\tsink\t0\t40\t0\n",
            "protocol\t1\nsink\t042\t9876\tsink\t0\t40\t0\n",
        ] {
            assert!(
                parse_wireplumber_sink_snapshot(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn wireplumber_snapshot_parser_rejects_control_material_and_unbounded_volume() {
        assert!(
            parse_wireplumber_sink_snapshot("protocol\t1\nsink\t42\t9876\tbad\rname\t0\t40\t0\n",)
                .is_err()
        );
        assert!(
            parse_wireplumber_sink_snapshot("protocol\t1\nsink\t42\t9876\tsink\t0\t1001\t0\n",)
                .is_err()
        );
    }

    #[test]
    fn sequence_is_monotonic_and_fail_closed_on_overflow() {
        let sequence = AtomicU64::new(0);
        assert_eq!(next_sequence(&sequence), Ok(1));
        assert_eq!(next_sequence(&sequence), Ok(2));
        let exhausted = AtomicU64::new(u64::MAX);
        assert!(next_sequence(&exhausted).is_err());
    }
}
