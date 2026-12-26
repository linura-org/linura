//! S18-2: passive, source-pinned NetworkManager observation.
//!
//! The well-known NM name is used only to discover the unique system-bus
//! owner. Every observation is pinned to that unique owner, bus instance and
//! kernel boot before and after its D-Bus reads. Nothing in this module calls
//! an NM mutation or obtains connection secrets.

use super::*;
use linura_core::{
    BootId, NetworkDeviceId, NetworkDeviceInventory, NetworkInterfaceName, NetworkManagerEpoch,
    NetworkManagerOwner, NetworkObjectId, NetworkObjectKind, NetworkProfileRevision,
    SystemBusInstanceId,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub(super) const WIFI_CAPABILITY: &str = "networkmanager.wifi.observe";
pub(super) const CONNECTIONS_CAPABILITY: &str = "networkmanager.connections.observe";
pub(super) const IPCONFIG_CAPABILITY: &str = "networkmanager.ipconfig.observe";

const WIFI_PREFIX: &str = "networkmanager:wifi:";
const AP_PREFIX: &str = "networkmanager:ap:";
const CONNECTIONS_RESOURCE: &str = "networkmanager:connections";
const PROFILE_PREFIX: &str = "networkmanager:profile:";
const ACTIVE_PREFIX: &str = "networkmanager:active:";
const IP4_PREFIX: &str = "networkmanager:ip4:";
const IP6_PREFIX: &str = "networkmanager:ip6:";
const NM_WIRELESS_INTERFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP_INTERFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const NM_SETTINGS_INTERFACE: &str = "org.freedesktop.NetworkManager.Settings";
const NM_PROFILE_INTERFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const NM_ACTIVE_INTERFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_IP4_INTERFACE: &str = "org.freedesktop.NetworkManager.IP4Config";
const NM_IP6_INTERFACE: &str = "org.freedesktop.NetworkManager.IP6Config";
const MAX_NETWORK_OBJECTS: usize = 256;
const MAX_ACCESS_POINTS: usize = 128;
const MAX_PROFILE_OBJECTS: usize = 128;
const MAX_IP_ROWS: usize = 128;
const MAX_IP_DICTIONARY_KEYS: usize = 24;
const MAX_DNS_ENTRIES: usize = 32;
const MAX_PROPERTY_KEYS: usize = 128;
use crate::networkmanager_transport::MAX_BODY as MAX_NM_REPLY_BYTES;
const MAX_NM_SETTINGS_SECTIONS: usize = 48;
const MAX_NM_SETTINGS_FIELDS: usize = 64;

fn invalid(label: &str) -> ProviderError {
    ProviderError::InvalidState(format!("NetworkManager {label} is invalid or ambiguous"))
}

fn typed<T, E: std::fmt::Display>(value: Result<T, E>, label: &str) -> Result<T, ProviderError> {
    value.map_err(|_| invalid(label))
}

// Bound encoded replies before invoking any dynamic D-Bus body decoding.
// A bounded reply can still have invalid structure: all typed decoding
// errors also fail closed. zvariant enforces D-Bus's nesting constraints.
fn within_decoder_budget(bytes: usize) -> bool {
    bytes <= MAX_NM_REPLY_BYTES
}

pub(super) fn require_bounded_body(message: &zbus::message::Message) -> Result<(), ProviderError> {
    if !within_decoder_budget(message.body().len()) {
        return Err(invalid("encoded D-Bus response exceeds decoder budget"));
    }
    Ok(())
}

pub(super) fn bounded_props(
    probe: &NetworkSnapshot<'_>,
    owner: &str,
    path: &str,
    interface: &str,
) -> Result<HashMap<String, OwnedValue>, ProviderError> {
    let reply = probe.read(owner, path, DBUS_PROPERTIES, "GetAll", &(interface,))?;
    let values: HashMap<String, OwnedValue> =
        reply.body().deserialize().map_err(nm_decode_error)?;
    if values.len() > MAX_PROPERTY_KEYS
        || values.keys().any(|key| key.len() > 96 || !key.is_ascii())
    {
        return Err(invalid("property inventory"));
    }
    Ok(values)
}

// The digest covers a bounded, normalized, secret-free subset of settings.
// The exact NM Settings.Connection.VersionId, not the digest alone, fences every profile edit
// (including changes outside this subset and ABA restoration).
fn profile_fingerprint(
    sections: &HashMap<String, HashMap<String, OwnedValue>>,
) -> Result<(String, String), ProviderError> {
    if sections.len() > MAX_NM_SETTINGS_SECTIONS {
        return Err(invalid("profile section inventory"));
    }
    for (name, values) in sections {
        if name.is_empty()
            || name.len() > 96
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || values.len() > MAX_NM_SETTINGS_FIELDS
            || values.keys().any(|key| {
                key.is_empty()
                    || key.len() > 96
                    || !key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(invalid("profile property inventory"));
        }
    }
    let connection = sections
        .get("connection")
        .ok_or_else(|| invalid("profile connection section"))?;
    let uuid: String = snapshot_property(connection, "uuid")?;
    let profile_type: String = snapshot_property(connection, "type")?;
    if profile_type.is_empty()
        || profile_type.len() > 64
        || !profile_type
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid("profile connection type"));
    }
    // UUID validity is rechecked by NetworkProfileRevision::new. The
    // allowlisted normalized projection prevents secret-bearing arbitrary
    // variant values from crossing into Control observations or logs.
    let mut normalized = BTreeMap::<String, Vec<u8>>::new();
    normalized.insert("connection.uuid".into(), uuid.as_bytes().to_vec());
    normalized.insert("connection.type".into(), profile_type.into_bytes());
    for (section, field) in [
        ("connection", "interface-name"),
        ("ipv4", "method"),
        ("ipv6", "method"),
        ("802-11-wireless", "mode"),
    ] {
        if let Some(values) = sections.get(section)
            && values.contains_key(field)
        {
            let value: String = snapshot_property(values, field)?;
            bounded_nm_text("allowlisted profile setting", &value)?;
            if section == "connection" && field == "interface-name" {
                let _ = typed(
                    NetworkInterfaceName::new(value.as_str()),
                    "profile interface",
                )?;
            }
            normalized.insert(format!("{section}.{field}"), value.into_bytes());
        }
    }
    if connection.contains_key("autoconnect") {
        let enabled: bool = snapshot_property(connection, "autoconnect")?;
        normalized.insert("connection.autoconnect".into(), vec![u8::from(enabled)]);
    }
    if let Some(wifi) = sections.get("802-11-wireless")
        && wifi.contains_key("ssid")
    {
        let ssid: Vec<u8> = snapshot_property(wifi, "ssid")?;
        if ssid.is_empty() || ssid.len() > 32 {
            return Err(invalid("profile Wi-Fi SSID"));
        }
        normalized.insert("802-11-wireless.ssid".into(), ssid);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"linura-s18-profile-projection-v1\0");
    for (name, bytes) in normalized {
        let name = name.as_bytes();
        hasher.update((name.len() as u32).to_le_bytes());
        hasher.update(name);
        hasher.update((bytes.len() as u32).to_le_bytes());
        hasher.update(&bytes);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut fingerprint = String::with_capacity(64);
    for byte in hasher.finalize().iter().copied() {
        fingerprint.push(char::from(HEX[usize::from(byte >> 4)]));
        fingerprint.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok((uuid, fingerprint))
}

fn parse_network_seq(path: &str, prefix: &str) -> Result<u64, ProviderError> {
    let suffix = path
        .strip_prefix(prefix)
        .ok_or_else(|| invalid("object path"))?;
    if suffix.is_empty()
        || suffix.len() > 20
        || suffix.starts_with('0')
        || !suffix.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid("object path"));
    }
    let value = suffix.parse::<u64>().map_err(|_| invalid("object path"))?;
    (value > 0)
        .then_some(value)
        .ok_or_else(|| invalid("object path"))
}

fn native_index(
    paths: Vec<OwnedObjectPath>,
    kind: NetworkObjectKind,
    maximum: usize,
) -> Result<BTreeMap<u64, OwnedObjectPath>, ProviderError> {
    if paths.len() > maximum {
        return Err(invalid("object inventory limit"));
    }
    let mut index = BTreeMap::new();
    for path in paths {
        let id = typed(
            NetworkObjectId::from_path(kind, path.as_str()),
            "object family",
        )?;
        if index.insert(id.sequence(), path).is_some() {
            return Err(invalid("duplicate native object"));
        }
    }
    Ok(index)
}

fn ip_index(
    paths: Vec<(bool, OwnedObjectPath)>,
) -> Result<BTreeMap<String, (bool, OwnedObjectPath)>, ProviderError> {
    if paths.len() > MAX_NETWORK_OBJECTS {
        return Err(invalid("IP configuration inventory limit"));
    }
    let mut index = BTreeMap::new();
    for (v6, path) in paths {
        let prefix = if v6 {
            "/org/freedesktop/NetworkManager/IP6Config/"
        } else {
            "/org/freedesktop/NetworkManager/IP4Config/"
        };
        let number = parse_network_seq(path.as_str(), prefix)?;
        let resource = format!("{}{number}", if v6 { IP6_PREFIX } else { IP4_PREFIX });
        if index.insert(resource, (v6, path)).is_some() {
            return Err(invalid("duplicate IP configuration"));
        }
    }
    Ok(index)
}

fn bounded_unique(
    paths: Vec<OwnedObjectPath>,
    maximum: usize,
) -> Result<Vec<OwnedObjectPath>, ProviderError> {
    if paths.len() > maximum {
        return Err(invalid("native object inventory limit"));
    }
    let mut seen = BTreeSet::new();
    for path in &paths {
        if !seen.insert(path.to_string()) {
            return Err(invalid("duplicate native path"));
        }
    }
    Ok(paths)
}

fn ip_row(
    values: &HashMap<String, OwnedValue>,
    family: u8,
    is_route: bool,
) -> Result<String, ProviderError> {
    if values.len() > MAX_IP_DICTIONARY_KEYS {
        return Err(invalid("IP row complexity"));
    }
    let field = if is_route { "dest" } else { "address" };
    let address: String = snapshot_property(values, field)?;
    let prefix: u32 = snapshot_property(values, "prefix")?;
    let parsed: IpAddr = address.parse().map_err(|_| invalid("IP address"))?;
    if !matches!(family, 4 | 6)
        || (family == 4 && (!parsed.is_ipv4() || prefix > 32))
        || (family == 6 && (!parsed.is_ipv6() || prefix > 128))
    {
        return Err(invalid("IP address family/prefix"));
    }
    let mut row = format!("{parsed}/{prefix}");
    if is_route {
        if prefix == 0 && !parsed.is_unspecified() {
            return Err(invalid("noncanonical default route"));
        }
        if values.contains_key("table") {
            let table: u32 = snapshot_property(values, "table")?;
            row.push_str(&format!("|table={table}"));
        }
        if values.contains_key("next-hop") {
            let hop: String = snapshot_property(values, "next-hop")?;
            if !hop.is_empty() {
                let hop_ip: IpAddr = hop.parse().map_err(|_| invalid("route next-hop"))?;
                if (family == 4 && !hop_ip.is_ipv4()) || (family == 6 && !hop_ip.is_ipv6()) {
                    return Err(invalid("route next-hop family"));
                }
                row.push('|');
                row.push_str(&hop_ip.to_string());
            }
        }
        if values.contains_key("metric") {
            let metric: u32 = snapshot_property(values, "metric")?;
            row.push_str(&format!("|metric={metric}"));
        }
    }
    Ok(row)
}

fn ip_rows(
    attributes: &mut BTreeMap<String, ObservedValue>,
    properties: &HashMap<String, OwnedValue>,
    native: &str,
    name: &str,
    family: u8,
    is_route: bool,
) -> Result<(), ProviderError> {
    let entries: Vec<HashMap<String, OwnedValue>> = snapshot_property(properties, native)?;
    if entries.len() > MAX_IP_ROWS {
        return Err(invalid("IP row inventory limit"));
    }
    attributes.insert(
        format!("{name}_count"),
        ObservedValue::U64(entries.len() as u64),
    );
    for (index, row) in entries.iter().enumerate() {
        attributes.insert(
            format!("{name}_{index}"),
            ObservedValue::Text(ip_row(row, family, is_route)?),
        );
    }
    Ok(())
}

fn validate_ap_address(value: &str) -> Result<(), ProviderError> {
    if value.len() != 17
        || value.split(':').count() != 6
        || !value
            .split(':')
            .all(|field| field.len() == 2 && field.bytes().all(|b| b.is_ascii_hexdigit()))
        || value.bytes().all(|b| matches!(b, b'0' | b':'))
        || u8::from_str_radix(value.split(':').next().unwrap_or_default(), 16)
            .map_or(true, |first| first & 1 != 0)
    {
        return Err(invalid("AP address"));
    }
    Ok(())
}

fn check_kernel_link(original: &File, current: File) -> Result<u32, ProviderError> {
    use std::os::unix::fs::FileExt;
    let read = |file: &File| {
        let mut bytes = [0; 16];
        let count = file
            .read_at(&mut bytes, 0)
            .map_err(|_| invalid("kernel ifindex read"))?;
        let index = std::str::from_utf8(&bytes[..count])
            .ok()
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|value| *value != 0)
            .ok_or_else(|| invalid("kernel ifindex"))?;
        let meta = file
            .metadata()
            .map_err(|_| invalid("kernel device metadata"))?;
        Ok::<_, ProviderError>((meta.dev(), meta.ino(), index))
    };
    let before = read(original)?;
    if before != read(&current)? {
        return Err(invalid("kernel device generation changed"));
    }
    Ok(before.2)
}

/// Validate only the bounded, visible profile UUID correlation. An empty
/// result is NOT a permission, uniqueness proof or authorization to create.
fn canonical_profile_uuid(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
}

fn reject_visible_uuid_collision(requested: &str, visible: &[String]) -> Result<(), ProviderError> {
    if !canonical_profile_uuid(requested) || visible.len() > MAX_PROFILE_OBJECTS {
        return Err(invalid(
            "requested profile UUID or visible inventory bounds",
        ));
    }
    let mut unique = BTreeSet::new();
    for uuid in visible {
        if !canonical_profile_uuid(uuid)
            || !unique.insert(uuid.as_str())
            || uuid.as_str() == requested
        {
            return Err(invalid(
                "duplicate or already existing visible profile UUID",
            ));
        }
    }
    Ok(())
}

// A path and version alone cannot certify that the second read saw the
// same visible UUID, settings projection and persistence state.
#[derive(Eq, PartialEq)]
struct VisibleProfile {
    revision: NetworkProfileRevision,
    unsaved: bool,
    flags: u32,
}

impl VisibleProfile {
    fn require_same(&self, later: &Self) -> Result<(), ProviderError> {
        if self != later {
            return Err(invalid("visible profile changed during UUID check"));
        }
        Ok(())
    }
}

fn require_persistent_profile(props: &HashMap<String, OwnedValue>) -> Result<(), ProviderError> {
    if snapshot_property::<bool>(props, "Unsaved")?
        || snapshot_property::<u32>(props, "Flags")? != 0
    {
        return Err(invalid(
            "profile is unsaved, generated, volatile, external or has unknown flags",
        ));
    }
    Ok(())
}

impl NetworkManagerObserver {
    /// Read-only, double-source verification of an existing saved-profile
    /// revision. The actual unique NM owner, original settings path, UUID,
    /// per-object Settings.Connection.VersionId, secret-free fingerprint, flags and complete
    /// bounded native inventory must agree across dependent reads.
    ///
    /// This is a preflight *veto*, not native compare-and-swap, Polkit consent,
    /// a durable grant or a verified post-mutation state. An NM Update2/Delete
    /// dispatcher must still prove atomic revision safety independently.
    pub fn require_native_saved_profile_revision(
        &self,
        expected: &NetworkProfileRevision,
    ) -> Result<(), ProviderError> {
        let probe = self.snapshot();
        let epoch = probe.native_epoch()?;
        if epoch != *expected.epoch() {
            return Err(invalid("saved profile owner, bus or boot changed"));
        }
        let owner = epoch.owner().as_str();
        let before = probe.profile_index(owner)?;
        let path = before
            .get(&expected.object().sequence())
            .ok_or_else(|| invalid("saved profile path is absent"))?;
        if path.as_str() != expected.object().native_path() {
            return Err(invalid("saved profile object path was substituted"));
        }
        let first_props = bounded_props(&probe, owner, path.as_str(), NM_PROFILE_INTERFACE)?;
        require_persistent_profile(&first_props)?;
        let first = probe.profile_revision(&epoch, path, &first_props)?;
        if first != *expected {
            return Err(invalid("saved profile has a foreign or stale revision"));
        }
        let second_props = bounded_props(&probe, owner, path.as_str(), NM_PROFILE_INTERFACE)?;
        require_persistent_profile(&second_props)?;
        let second = probe.profile_revision(&epoch, path, &second_props)?;
        if first != second || probe.profile_index(owner)? != before {
            return Err(invalid("saved profile source changed during verification"));
        }
        probe.require_native_epoch(&epoch)?;
        Ok(())
    }

    /// Bounded and source-pinned *visible-inventory veto* for future
    /// S18-8 create requests. D-Bus visibility depends on the authenticated
    /// caller; absence in ListConnections is not authoritative proof that
    /// another user's profile/UUID does not exist. A future native dispatcher
    /// must establish complete original-user, Polkit and global uniqueness
    /// evidence separately before AddConnection2 may be enabled.
    pub fn reject_existing_visible_profile_uuid(
        &self,
        original_epoch: &NetworkManagerEpoch,
        requested_uuid: &str,
    ) -> Result<(), ProviderError> {
        if !canonical_profile_uuid(requested_uuid) {
            return Err(invalid("requested profile UUID"));
        }
        let probe = self.snapshot();
        let current = probe.native_epoch()?;
        if current != *original_epoch {
            return Err(invalid(
                "saved profile inventory owner, bus or boot changed",
            ));
        }
        let owner = current.owner().as_str();
        let initial_index = probe.profile_index(owner)?;
        let mut found = Vec::with_capacity(initial_index.len());
        let mut profiles = Vec::with_capacity(initial_index.len());
        let read = |path: &OwnedObjectPath| -> Result<VisibleProfile, ProviderError> {
            let props = bounded_props(&probe, owner, path.as_str(), NM_PROFILE_INTERFACE)?;
            Ok(VisibleProfile {
                revision: probe.profile_revision(&current, path, &props)?,
                unsaved: snapshot_property(&props, "Unsaved")?,
                flags: snapshot_property(&props, "Flags")?,
            })
        };
        for path in initial_index.values() {
            let profile = read(path)?;
            found.push(profile.revision.uuid().to_owned());
            profiles.push((path, profile));
        }
        for (path, profile) in profiles {
            profile.require_same(&read(path)?)?;
        }
        if probe.profile_index(owner)? != initial_index {
            return Err(invalid("saved profile inventory changed during UUID check"));
        }
        probe.require_native_epoch(&current)?;
        reject_visible_uuid_collision(requested_uuid, &found)
    }
}

#[derive(PartialEq)]
struct DeviceTopology {
    inventory: NetworkDeviceInventory,
    wireless: BTreeMap<String, OwnedObjectPath>,
    ip: BTreeMap<String, (bool, OwnedObjectPath)>,
    assignments: BTreeMap<String, (OwnedObjectPath, OwnedObjectPath)>,
}

impl NetworkSnapshot<'_> {
    // The transport has a method timeout (configured in connect) independently
    // of these post-decode consistency checks. A sole unique owner is insufficient
    // after system-bus restart; GetId provides the bus incarnation.
    pub(super) fn native_epoch(&self) -> Result<NetworkManagerEpoch, ProviderError> {
        let boot = typed(BootId::new(nm_boot_id()?), "boot identity")?;
        let reply = self.read(BUS, BUS_PATH, BUS, "GetId", &())?;
        let id: String = reply.body().deserialize().map_err(nm_decode_error)?;
        let bus = typed(SystemBusInstanceId::new(id), "system bus instance")?;
        let owner = typed(
            NetworkManagerOwner::new(self.unique_owner()?),
            "unique NM owner",
        )?;
        Ok(NetworkManagerEpoch::new(boot, bus, owner))
    }

    pub(super) fn require_native_epoch(
        &self,
        wanted: &NetworkManagerEpoch,
    ) -> Result<(), ProviderError> {
        wanted.require_same(&self.native_epoch()?).map_err(|_| {
            ProviderError::Unavailable(
                "NetworkManager boot, bus, or unique owner changed during observation".into(),
            )
        })
    }

    // An alias or NM path alone cannot attest device identity. Kernel ifindex
    // is read from the current network namespace and cross-checked twice.
    pub(super) fn device_identity(
        &self,
        epoch: &NetworkManagerEpoch,
        path: &OwnedObjectPath,
        interface: &str,
    ) -> Result<NetworkDeviceId, ProviderError> {
        let object = typed(
            NetworkObjectId::from_path(NetworkObjectKind::Device, path.as_str()),
            "device object path",
        )?;
        let interface = typed(NetworkInterfaceName::new(interface), "kernel interface")?;
        let unavailable =
            |_| ProviderError::Unavailable("kernel device identity unavailable".into());
        let namespace = fs::metadata("/proc/thread-self/ns/net")
            .map_err(unavailable)?
            .ino();
        let file = format!("/sys/class/net/{}/ifindex", interface.as_str());
        // Retain the original sysfs file through the complete snapshot. A
        // replacement can have the same name, ifindex and NM object path.
        let mut links = self.links.borrow_mut();
        if !links.contains_key(interface.as_str()) {
            if links.len() >= MAX_NM_DEVICES {
                return Err(invalid("kernel device inventory"));
            }
            links.insert(
                interface.as_str().to_owned(),
                File::open(&file).map_err(unavailable)?,
            );
        }
        let original = links
            .get(interface.as_str())
            .ok_or_else(|| invalid("kernel device witness"))?;
        let index = check_kernel_link(original, File::open(&file).map_err(unavailable)?)?;
        if namespace
            != fs::metadata("/proc/thread-self/ns/net")
                .map_err(unavailable)?
                .ino()
        {
            return Err(invalid("kernel device namespace changed"));
        }
        typed(
            NetworkDeviceId::new(
                epoch.clone(),
                object.clone(),
                namespace,
                index,
                interface,
                object.sequence(),
            ),
            "kernel device generation",
        )
    }

    fn device_inventory(
        &self,
        epoch: &NetworkManagerEpoch,
    ) -> Result<NetworkDeviceInventory, ProviderError> {
        let owner = epoch.owner().as_str();
        let index = self.device_index(owner)?;
        let mut devices = Vec::with_capacity(index.len());
        for (interface, path) in index {
            devices.push(self.device_identity(epoch, &path, &interface)?);
        }
        let inventory = typed(
            NetworkDeviceInventory::new(epoch.clone(), devices),
            "device identity",
        )?;
        self.require_native_epoch(epoch)?;
        Ok(inventory)
    }

    fn wireless_index(
        &self,
        owner: &str,
        device: &OwnedObjectPath,
    ) -> Result<BTreeMap<u64, OwnedObjectPath>, ProviderError> {
        let reply = self.read(
            owner,
            device.as_str(),
            NM_WIRELESS_INTERFACE,
            "GetAllAccessPoints",
            &(),
        )?;
        let paths: Vec<OwnedObjectPath> = reply.body().deserialize().map_err(nm_decode_error)?;
        native_index(paths, NetworkObjectKind::AccessPoint, MAX_ACCESS_POINTS)
    }

    fn wifi_devices(
        &self,
        epoch: &NetworkManagerEpoch,
    ) -> Result<BTreeMap<String, OwnedObjectPath>, ProviderError> {
        let mut devices = BTreeMap::new();
        for (interface, path) in self.device_index(epoch.owner().as_str())? {
            let props = bounded_props(
                self,
                epoch.owner().as_str(),
                path.as_str(),
                NM_DEVICE_INTERFACE,
            )?;
            let kind: u32 = snapshot_property(&props, "DeviceType")?;
            if kind == 2 {
                devices.insert(interface, path);
            }
        }
        self.require_native_epoch(epoch)?;
        Ok(devices)
    }

    fn active_index(&self, owner: &str) -> Result<BTreeMap<u64, OwnedObjectPath>, ProviderError> {
        let props = bounded_props(self, owner, NM_PATH, NM_INTERFACE)?;
        let paths: Vec<OwnedObjectPath> = snapshot_property(&props, "ActiveConnections")?;
        native_index(
            paths,
            NetworkObjectKind::ActiveConnection,
            MAX_PROFILE_OBJECTS,
        )
    }

    fn profile_index(&self, owner: &str) -> Result<BTreeMap<u64, OwnedObjectPath>, ProviderError> {
        let reply = self.read(
            owner,
            NM_SETTINGS_PATH,
            NM_SETTINGS_INTERFACE,
            "ListConnections",
            &(),
        )?;
        let paths: Vec<OwnedObjectPath> = reply.body().deserialize().map_err(nm_decode_error)?;
        native_index(
            paths,
            NetworkObjectKind::SettingsConnection,
            MAX_PROFILE_OBJECTS,
        )
    }

    fn require_same_settings_version(before: u64, after: u64) -> Result<(), ProviderError> {
        if before == 0 || before != after {
            return Err(invalid(
                "profile settings version changed during observation",
            ));
        }
        Ok(())
    }

    // NetworkManager 1.58.1 exposes this on each Settings.Connection.
    // Always use the pinned object's GetAll sample that also supplied its flags.
    fn profile_version(properties: &HashMap<String, OwnedValue>) -> Result<u64, ProviderError> {
        let version: u64 = snapshot_property(properties, "VersionId")?;
        if version == 0 {
            return Err(invalid("profile revision is not attestable"));
        }
        Ok(version)
    }

    fn profile_revision(
        &self,
        epoch: &NetworkManagerEpoch,
        path: &OwnedObjectPath,
        old_properties: &HashMap<String, OwnedValue>,
    ) -> Result<NetworkProfileRevision, ProviderError> {
        let owner = epoch.owner().as_str();
        let before = Self::profile_version(old_properties)?;
        // The native GetSettings projection excludes connection secrets.
        let reply = self.read(
            owner,
            path.as_str(),
            NM_PROFILE_INTERFACE,
            "GetSettings",
            &(),
        )?;
        let settings: HashMap<String, HashMap<String, OwnedValue>> =
            reply.body().deserialize().map_err(nm_decode_error)?;
        let (uuid, fingerprint) = profile_fingerprint(&settings)?;
        let new_properties = bounded_props(self, owner, path.as_str(), NM_PROFILE_INTERFACE)?;
        let old_unsaved: bool = snapshot_property(old_properties, "Unsaved")?;
        let new_unsaved: bool = snapshot_property(&new_properties, "Unsaved")?;
        let old_flags: u32 = snapshot_property(old_properties, "Flags")?;
        let new_flags: u32 = snapshot_property(&new_properties, "Flags")?;
        if old_unsaved != new_unsaved || old_flags != new_flags {
            return Err(invalid("profile flags changed during observation"));
        }
        Self::require_same_settings_version(before, Self::profile_version(&new_properties)?)?;
        if self
            .profile_index(owner)?
            .values()
            .filter(|current| *current == path)
            .count()
            != 1
        {
            return Err(invalid("profile was modified during observation"));
        }
        self.require_native_epoch(epoch)?;
        let object = typed(
            NetworkObjectId::from_path(NetworkObjectKind::SettingsConnection, path.as_str()),
            "profile object",
        )?;
        typed(
            NetworkProfileRevision::new(epoch.clone(), object, uuid, before, fingerprint),
            "profile revision evidence",
        )
    }

    fn ip_resources(
        &self,
        epoch: &NetworkManagerEpoch,
    ) -> Result<BTreeMap<String, (bool, OwnedObjectPath)>, ProviderError> {
        let index = self.device_index(epoch.owner().as_str())?;
        let mut paths = Vec::new();
        for (_interface, device) in index {
            let props = bounded_props(
                self,
                epoch.owner().as_str(),
                device.as_str(),
                NM_DEVICE_INTERFACE,
            )?;
            for (property, v6) in [("Ip4Config", false), ("Ip6Config", true)] {
                let path: OwnedObjectPath = snapshot_property(&props, property)?;
                if path.as_str() != "/" {
                    paths.push((v6, path));
                }
            }
        }
        let result = ip_index(paths)?;
        self.require_native_epoch(epoch)?;
        Ok(result)
    }

    // Collect the interface, type and both IP bindings from a single GetAll
    // per device. Repeat the complete projection on the far side of the
    // dependent reads, retaining the original kernel witnesses throughout.
    fn device_topology(
        &self,
        epoch: &NetworkManagerEpoch,
    ) -> Result<DeviceTopology, ProviderError> {
        let mut wireless = BTreeMap::new();
        let mut paths = Vec::new();
        let mut assignments = BTreeMap::new();
        let index = self.inspect_devices(epoch.owner().as_str(), |interface, path, props| {
            if snapshot_property::<u32>(props, "DeviceType")? == 2 {
                wireless.insert(interface.to_owned(), path.clone());
            }
            let v4: OwnedObjectPath = snapshot_property(props, "Ip4Config")?;
            let v6: OwnedObjectPath = snapshot_property(props, "Ip6Config")?;
            for (family, config) in [(false, &v4), (true, &v6)] {
                if config.as_str() != "/" {
                    paths.push((family, config.clone()));
                }
            }
            assignments.insert(interface.to_owned(), (v4, v6));
            Ok(())
        })?;
        let devices = index
            .iter()
            .map(|(interface, path)| self.device_identity(epoch, path, interface))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(DeviceTopology {
            inventory: typed(
                NetworkDeviceInventory::new(epoch.clone(), devices),
                "device identity",
            )?,
            wireless,
            ip: ip_index(paths)?,
            assignments,
        })
    }

    pub(super) fn passive_resources(
        &self,
        epoch: &NetworkManagerEpoch,
    ) -> Result<Vec<ResourceId>, ProviderError> {
        let mut values = vec![
            ResourceId::new(CONNECTIONS_RESOURCE).map_err(|_| invalid("connections resource"))?,
        ];
        // Correlate the advertised devices to live kernel ifindices and
        // one network-namespace witness, never interface aliases alone.
        let topology = self.device_topology(epoch)?;
        for device in topology.inventory.devices() {
            values.push(NetworkManagerObserver::device_resource(
                device.interface().as_str(),
            )?);
        }
        for (interface, path) in &topology.wireless {
            values.push(
                ResourceId::new(format!("{WIFI_PREFIX}{interface}"))
                    .map_err(|_| invalid("wireless resource"))?,
            );
            for id in self.wireless_index(epoch.owner().as_str(), path)?.keys() {
                values.push(
                    ResourceId::new(format!("{AP_PREFIX}{interface}:{id}"))
                        .map_err(|_| invalid("access point resource"))?,
                );
            }
        }
        for id in self.profile_index(epoch.owner().as_str())?.keys() {
            values.push(
                ResourceId::new(format!("{PROFILE_PREFIX}{id}"))
                    .map_err(|_| invalid("profile resource"))?,
            );
        }
        for id in self.active_index(epoch.owner().as_str())?.keys() {
            values.push(
                ResourceId::new(format!("{ACTIVE_PREFIX}{id}"))
                    .map_err(|_| invalid("active connection resource"))?,
            );
        }
        for path in topology.ip.keys() {
            values.push(ResourceId::new(path.clone()).map_err(|_| invalid("IP resource"))?);
        }
        if values.len()
            > topology.inventory.devices().len() + 1 + MAX_NM_DEVICES + MAX_NETWORK_OBJECTS * 2
            || values.len()
                != values
                    .iter()
                    .map(ResourceId::as_str)
                    .collect::<BTreeSet<_>>()
                    .len()
        {
            return Err(invalid("aggregate resource inventory"));
        }
        self.require_native_epoch(epoch)?;
        if self.device_topology(epoch)? != topology {
            return Err(invalid(
                "kernel device inventory changed during enumeration",
            ));
        }
        Ok(values)
    }

    fn passive_observation(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
        epoch: &NetworkManagerEpoch,
        attributes: BTreeMap<String, ObservedValue>,
    ) -> Result<ObservationEnvelope, ProviderError> {
        self.require_native_epoch(epoch)?;
        require_nm_elapsed(self.started)?;
        let mut attributes = attributes;
        attributes.insert(
            "service_owner".into(),
            ObservedValue::Text(epoch.owner().as_str().to_owned()),
        );
        attributes.insert(
            "system_bus_id".into(),
            ObservedValue::Text(epoch.bus().as_str().to_owned()),
        );
        attributes.insert(
            "boot_id".into(),
            ObservedValue::Text(epoch.boot().as_str().to_owned()),
        );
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

    pub(super) fn observe_passive(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let started = self.started;
        let epoch = self.native_epoch()?;
        let original_devices = self.device_inventory(&epoch)?;
        let owner = epoch.owner().as_str();
        let value = resource.as_str();
        let mut attributes = BTreeMap::new();
        match capability.as_str() {
            WIFI_CAPABILITY => {
                if let Some(iface) = value.strip_prefix(WIFI_PREFIX) {
                    let _ = typed(NetworkInterfaceName::new(iface), "Wi-Fi interface")?;
                    let path = self.wifi_devices(&epoch)?.remove(iface).ok_or_else(|| {
                        ProviderError::Unavailable("selected Wi-Fi device is missing".into())
                    })?;
                    let props = bounded_props(self, owner, path.as_str(), NM_WIRELESS_INTERFACE)?;
                    let aps = self.wireless_index(owner, &path)?;
                    let active: OwnedObjectPath = snapshot_property(&props, "ActiveAccessPoint")?;
                    if active.as_str() != "/" && !aps.values().any(|path| path == &active) {
                        return Err(invalid("active access point membership"));
                    }
                    attributes.insert("device_path".into(), ObservedValue::Text(path.to_string()));
                    attributes.insert(
                        "access_point_count".into(),
                        ObservedValue::U64(aps.len() as u64),
                    );
                    attributes.insert(
                        "active_access_point".into(),
                        ObservedValue::Text(active.to_string()),
                    );
                    let last_scan: i64 = snapshot_property(&props, "LastScan")?;
                    if last_scan < -1 {
                        return Err(invalid("wireless last scan time"));
                    }
                    attributes.insert("last_scan_boot_ms".into(), ObservedValue::I64(last_scan));
                    let mode: u32 = snapshot_property(&props, "Mode")?;
                    attributes.insert("mode".into(), ObservedValue::U64(u64::from(mode)));
                    let bitrate: u32 = snapshot_property(&props, "Bitrate")?;
                    attributes.insert(
                        "bitrate_kbps".into(),
                        ObservedValue::U64(u64::from(bitrate)),
                    );
                    let capabilities: u32 = snapshot_property(&props, "WirelessCapabilities")?;
                    attributes.insert(
                        "wireless_capabilities".into(),
                        ObservedValue::U64(u64::from(capabilities)),
                    );
                    if self.wireless_index(owner, &path)? != aps {
                        return Err(invalid("Wi-Fi AP inventory changed"));
                    }
                } else if let Some(spec) = value.strip_prefix(AP_PREFIX) {
                    let (iface, number) =
                        spec.split_once(':').ok_or_else(|| invalid("AP resource"))?;
                    let _ = typed(NetworkInterfaceName::new(iface), "Wi-Fi interface")?;
                    let id = parse_network_seq(number, "")?;
                    let device = self.wifi_devices(&epoch)?.remove(iface).ok_or_else(|| {
                        ProviderError::Unavailable("selected Wi-Fi device is missing".into())
                    })?;
                    let before = self.wireless_index(owner, &device)?;
                    let ap = before.get(&id).ok_or_else(|| {
                        ProviderError::Unavailable("selected AP is no longer present".into())
                    })?;
                    let props = bounded_props(self, owner, ap.as_str(), NM_AP_INTERFACE)?;
                    let ssid: Vec<u8> = snapshot_property(&props, "Ssid")?;
                    if ssid.len() > 32 {
                        return Err(invalid("AP SSID length"));
                    }
                    // This envelope is retained and can be requested by generic
                    // clients. Do not retain raw AP identifiers or reversible hex.
                    attributes.insert("ssid_present".into(), ObservedValue::Bool(!ssid.is_empty()));
                    let bssid: String = snapshot_property(&props, "HwAddress")?;
                    validate_ap_address(&bssid)?;
                    let after = bounded_props(self, owner, ap.as_str(), NM_AP_INTERFACE)?;
                    for key in [
                        "Ssid",
                        "HwAddress",
                        "Flags",
                        "WpaFlags",
                        "RsnFlags",
                        "Mode",
                        "Frequency",
                    ] {
                        if props.get(key) != after.get(key) {
                            return Err(invalid("AP identity or security changed"));
                        }
                    }
                    for (property, name) in [
                        ("Flags", "flags"),
                        ("WpaFlags", "wpa_flags"),
                        ("RsnFlags", "rsn_flags"),
                        ("Frequency", "frequency_mhz"),
                        ("Mode", "mode"),
                        ("MaxBitrate", "max_bitrate_kbps"),
                    ] {
                        let number: u32 = snapshot_property(&props, property)?;
                        attributes.insert(name.into(), ObservedValue::U64(u64::from(number)));
                    }
                    let strength: u8 = snapshot_property(&props, "Strength")?;
                    if strength > 100 {
                        return Err(invalid("AP signal strength"));
                    }
                    attributes.insert("strength".into(), ObservedValue::U64(u64::from(strength)));
                    let seen: i32 = snapshot_property(&props, "LastSeen")?;
                    if seen < -1 {
                        return Err(invalid("AP last seen time"));
                    }
                    attributes.insert(
                        "last_seen_boot_s".into(),
                        ObservedValue::I64(i64::from(seen)),
                    );
                    attributes.insert("object_path".into(), ObservedValue::Text(ap.to_string()));
                    attributes.insert(
                        "device_path".into(),
                        ObservedValue::Text(device.to_string()),
                    );
                    if self.wireless_index(owner, &device)? != before {
                        return Err(invalid("AP membership changed"));
                    }
                } else {
                    return Err(ProviderError::Unsupported(
                        "Wi-Fi resource is unsupported".into(),
                    ));
                }
            }
            CONNECTIONS_CAPABILITY => {
                if value == CONNECTIONS_RESOURCE {
                    let profiles = self.profile_index(owner)?;
                    let active = self.active_index(owner)?;
                    attributes.insert(
                        "saved_or_unsaved_profile_count".into(),
                        ObservedValue::U64(profiles.len() as u64),
                    );
                    attributes.insert(
                        "active_count".into(),
                        ObservedValue::U64(active.len() as u64),
                    );
                    if self.profile_index(owner)? != profiles || self.active_index(owner)? != active
                    {
                        return Err(invalid("connection inventories changed"));
                    }
                } else if let Some(number) = value.strip_prefix(PROFILE_PREFIX) {
                    let id = parse_network_seq(number, "")?;
                    let before = self.profile_index(owner)?;
                    let path = before
                        .get(&id)
                        .ok_or_else(|| ProviderError::Unavailable("profile disappeared".into()))?;
                    let props = bounded_props(self, owner, path.as_str(), NM_PROFILE_INTERFACE)?;
                    let unsaved: bool = snapshot_property(&props, "Unsaved")?;
                    let flags: u32 = snapshot_property(&props, "Flags")?;
                    attributes.insert("object_path".into(), ObservedValue::Text(path.to_string()));
                    attributes.insert("unsaved".into(), ObservedValue::Bool(unsaved));
                    attributes.insert("flags".into(), ObservedValue::U64(u64::from(flags)));
                    let revision = self.profile_revision(&epoch, path, &props)?;
                    attributes.insert(
                        "profile_uuid".into(),
                        ObservedValue::Text(revision.uuid().to_owned()),
                    );
                    attributes.insert(
                        "settings_version".into(),
                        ObservedValue::U64(revision.revision_generation()),
                    );
                    attributes.insert(
                        "settings_projection_sha256".into(),
                        ObservedValue::Text(revision.settings_fingerprint().to_owned()),
                    );
                    // This attests a source-pinned read-only snapshot; it
                    // never authorizes a later Update2 without fresh Control
                    // policy, native preconditions and independent CAS.
                    attributes.insert("revision_attested".into(), ObservedValue::Bool(true));
                    Self::require_same_settings_version(
                        revision.revision_generation(),
                        Self::profile_version(&bounded_props(
                            self,
                            owner,
                            path.as_str(),
                            NM_PROFILE_INTERFACE,
                        )?)?,
                    )?;
                    if self.profile_index(owner)? != before {
                        return Err(invalid("profile membership changed"));
                    }
                } else if let Some(number) = value.strip_prefix(ACTIVE_PREFIX) {
                    let id = parse_network_seq(number, "")?;
                    let before = self.active_index(owner)?;
                    let path = before.get(&id).ok_or_else(|| {
                        ProviderError::Unavailable("activation disappeared".into())
                    })?;
                    let props = bounded_props(self, owner, path.as_str(), NM_ACTIVE_INTERFACE)?;
                    let devices: Vec<OwnedObjectPath> = snapshot_property(&props, "Devices")?;
                    let devices = bounded_unique(devices, MAX_NM_DEVICES)?;
                    let current_devices: BTreeSet<_> = self
                        .device_index(owner)?
                        .into_values()
                        .map(|path| path.to_string())
                        .collect();
                    if devices
                        .iter()
                        .any(|path| !current_devices.contains(&path.to_string()))
                    {
                        return Err(invalid("active connection device mapping"));
                    }
                    let saved: OwnedObjectPath = snapshot_property(&props, "Connection")?;
                    if saved.as_str() != "/"
                        && !self.profile_index(owner)?.values().any(|v| v == &saved)
                    {
                        return Err(invalid("active connection profile mapping"));
                    }
                    attributes.insert("object_path".into(), ObservedValue::Text(path.to_string()));
                    attributes.insert(
                        "saved_profile_path".into(),
                        ObservedValue::Text(saved.to_string()),
                    );
                    attributes.insert(
                        "device_count".into(),
                        ObservedValue::U64(devices.len() as u64),
                    );
                    for (field, name) in [("State", "state"), ("StateFlags", "state_flags")] {
                        let state: u32 = snapshot_property(&props, field)?;
                        attributes.insert(name.into(), ObservedValue::U64(u64::from(state)));
                    }
                    for (field, name) in [
                        ("Default", "default_ipv4"),
                        ("Default6", "default_ipv6"),
                        ("Vpn", "vpn"),
                    ] {
                        let flag: bool = snapshot_property(&props, field)?;
                        attributes.insert(name.into(), ObservedValue::Bool(flag));
                    }
                    for (field, name) in [("Uuid", "uuid"), ("Type", "connection_type")] {
                        let text: String = snapshot_property(&props, field)?;
                        bounded_nm_text(name, &text)?;
                        attributes.insert(name.into(), ObservedValue::Text(text));
                    }
                    for (i, device) in devices.iter().enumerate() {
                        attributes.insert(
                            format!("device_path_{i}"),
                            ObservedValue::Text(device.to_string()),
                        );
                    }
                    if self.active_index(owner)? != before
                        || bounded_props(self, owner, path.as_str(), NM_ACTIVE_INTERFACE)? != props
                    {
                        return Err(invalid("active membership changed"));
                    }
                } else {
                    return Err(ProviderError::Unsupported(
                        "connection resource is unsupported".into(),
                    ));
                }
            }
            IPCONFIG_CAPABILITY => {
                if !value.starts_with(IP4_PREFIX) && !value.starts_with(IP6_PREFIX) {
                    return Err(ProviderError::Unsupported(
                        "IP resource is unsupported".into(),
                    ));
                }
                let before = self.ip_resources(&epoch)?;
                let (v6, path) = before.get(value).ok_or_else(|| {
                    ProviderError::Unavailable("selected IP configuration disappeared".into())
                })?;
                let family = if *v6 { 6 } else { 4 };
                let props = bounded_props(
                    self,
                    owner,
                    path.as_str(),
                    if *v6 {
                        NM_IP6_INTERFACE
                    } else {
                        NM_IP4_INTERFACE
                    },
                )?;
                let gateway: String = snapshot_property(&props, "Gateway")?;
                if !gateway.is_empty() {
                    let parsed: IpAddr = gateway.parse().map_err(|_| invalid("IP gateway"))?;
                    if (*v6 && !parsed.is_ipv6()) || (!*v6 && !parsed.is_ipv4()) {
                        return Err(invalid("IP gateway family"));
                    }
                    attributes.insert("gateway".into(), ObservedValue::Text(parsed.to_string()));
                }
                let priority: i32 = snapshot_property(&props, "DnsPriority")?;
                attributes.insert(
                    "dns_priority".into(),
                    ObservedValue::I64(i64::from(priority)),
                );
                attributes.insert("family".into(), ObservedValue::U64(family as u64));
                attributes.insert("object_path".into(), ObservedValue::Text(path.to_string()));
                ip_rows(
                    &mut attributes,
                    &props,
                    "AddressData",
                    "address",
                    family,
                    false,
                )?;
                ip_rows(&mut attributes, &props, "RouteData", "route", family, true)?;
                for (field, name) in [
                    ("Domains", "domain"),
                    ("Searches", "search"),
                    ("DnsOptions", "dns_option"),
                ] {
                    let values: Vec<String> = snapshot_property(&props, field)?;
                    if values.len() > MAX_DNS_ENTRIES {
                        return Err(invalid("DNS entry inventory"));
                    }
                    attributes.insert(
                        format!("{name}_count"),
                        ObservedValue::U64(values.len() as u64),
                    );
                    for (index, item) in values.iter().enumerate() {
                        bounded_nm_text(name, item)?;
                        attributes
                            .insert(format!("{name}_{index}"), ObservedValue::Text(item.clone()));
                    }
                }
                // These are the per-configuration resolver addresses exposed
                // by NetworkManager, not a claim about systemd-resolved's
                // eventual global precedence or upstream DNS reachability.
                let mut servers = Vec::new();
                if *v6 {
                    let raw: Vec<Vec<u8>> = snapshot_property(&props, "Nameservers")?;
                    if raw.len() > MAX_DNS_ENTRIES {
                        return Err(invalid("IPv6 nameserver inventory"));
                    }
                    for address in raw {
                        let octets: [u8; 16] = address
                            .try_into()
                            .map_err(|_| invalid("IPv6 nameserver width"))?;
                        servers.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                } else {
                    let raw: Vec<u32> = snapshot_property(&props, "Nameservers")?;
                    if raw.len() > MAX_DNS_ENTRIES {
                        return Err(invalid("IPv4 nameserver inventory"));
                    }
                    for address in raw {
                        // NM exposes IPv4 nameservers as integers holding
                        // network-byte-order address bytes, not host-order
                        // numeric IP values. Retain their actual octet order.
                        servers.push(std::net::Ipv4Addr::from(address.to_ne_bytes()).to_string());
                    }
                }
                let mut unique_servers = BTreeSet::new();
                for (index, address) in servers.iter().enumerate() {
                    if !unique_servers.insert(address) {
                        return Err(invalid("duplicate nameserver"));
                    }
                    attributes.insert(
                        format!("nameserver_{index}"),
                        ObservedValue::Text(address.clone()),
                    );
                }
                attributes.insert(
                    "nameserver_count".into(),
                    ObservedValue::U64(servers.len() as u64),
                );
                if self.ip_resources(&epoch)? != before
                    || bounded_props(
                        self,
                        owner,
                        path.as_str(),
                        if *v6 {
                            NM_IP6_INTERFACE
                        } else {
                            NM_IP4_INTERFACE
                        },
                    )? != props
                {
                    return Err(invalid("IP config membership changed"));
                }
            }
            _ => {
                return Err(ProviderError::Unsupported(
                    "unknown passive network capability".into(),
                ));
            }
        }
        if self.device_inventory(&epoch)? != original_devices {
            return Err(invalid("kernel device inventory changed"));
        }
        require_nm_elapsed(started)?;
        self.passive_observation(resource, capability, &epoch, attributes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path(value: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(value.to_owned())
            .unwrap_or_else(|error| unreachable!("static path: {error}"))
    }

    fn text_value(value: &str) -> OwnedValue {
        OwnedValue::from(zbus::zvariant::Str::from(value.to_owned()))
    }

    fn simple_profile() -> HashMap<String, HashMap<String, OwnedValue>> {
        HashMap::from([(
            "connection".to_owned(),
            HashMap::from([
                (
                    "uuid".to_owned(),
                    text_value("10203040-5060-7080-90ab-cdef12345678"),
                ),
                ("type".to_owned(), text_value("802-3-ethernet")),
            ]),
        )])
    }

    #[test]
    fn visible_identity_checks_more_than_version_and_path() -> Result<(), Box<dyn std::error::Error>>
    {
        let epoch = NetworkManagerEpoch::new(
            BootId::new("abcd1234-1234-4567-89ab-0123456789ab")?,
            SystemBusInstanceId::new("fedcba9876543210abcdef0123456789")?,
            NetworkManagerOwner::new(":1.93")?,
        );
        let object = NetworkObjectId::from_path(
            NetworkObjectKind::SettingsConnection,
            "/org/freedesktop/NetworkManager/Settings/3",
        )?;
        let sample = |uuid: &str,
                      fingerprint: &str,
                      unsaved,
                      flags|
         -> Result<VisibleProfile, Box<dyn std::error::Error>> {
            Ok(VisibleProfile {
                revision: NetworkProfileRevision::new(
                    epoch.clone(),
                    object.clone(),
                    uuid,
                    9,
                    fingerprint.repeat(64),
                )?,
                unsaved,
                flags,
            })
        };
        const UUID: &str = "10203040-5060-7080-90ab-cdef12345678";
        let initial = sample(UUID, "a", false, 0)?;
        assert!(initial.require_same(&sample(UUID, "a", false, 0)?).is_ok());
        for other in [
            sample("20203040-5060-7080-90ab-cdef12345678", "a", false, 0)?,
            sample(UUID, "b", false, 0)?,
            sample(UUID, "a", true, 0)?,
            sample(UUID, "a", false, 4)?,
        ] {
            assert!(initial.require_same(&other).is_err());
        }
        Ok(())
    }

    #[test]
    fn visible_uuid_veto_rejects_duplicate_or_substituted_profile_identity() {
        const A: &str = "10203040-5060-7080-90ab-cdef12345678";
        const B: &str = "20203040-5060-7080-90ab-cdef12345678";
        const C: &str = "30203040-5060-7080-90ab-cdef12345678";
        assert!(reject_visible_uuid_collision(A, &[]).is_ok());
        assert!(reject_visible_uuid_collision(A, &[B.into(), C.into()]).is_ok());
        assert!(reject_visible_uuid_collision(A, &[A.into()]).is_err());
        assert!(reject_visible_uuid_collision(A, &[B.into(), B.into()]).is_err());
        assert!(reject_visible_uuid_collision(A, &[String::new()]).is_err());
        assert!(reject_visible_uuid_collision("NOT_A_UUID", &[]).is_err());
        assert!(
            reject_visible_uuid_collision("00000000-0000-0000-0000-000000000000", &[],).is_err()
        );
        assert!(
            reject_visible_uuid_collision(A, &vec![B.into(); MAX_PROFILE_OBJECTS + 1],).is_err()
        );
    }

    #[test]
    fn saved_revision_requires_explicit_persistence_and_known_flags() {
        let mut props = HashMap::new();
        assert!(require_persistent_profile(&props).is_err());
        props.insert("Unsaved".into(), OwnedValue::from(false));
        assert!(require_persistent_profile(&props).is_err());
        for flags in [1u32, 2, 4, 8, 1 << 31] {
            props.insert("Flags".into(), OwnedValue::from(flags));
            assert!(require_persistent_profile(&props).is_err());
        }
        props.insert("Flags".into(), OwnedValue::from(0u32));
        assert!(require_persistent_profile(&props).is_ok());
        props.insert("Unsaved".into(), OwnedValue::from(true));
        assert!(require_persistent_profile(&props).is_err());
    }

    #[test]
    fn settings_projection_digest_is_secret_free_and_version_fenced() {
        let initial = simple_profile();
        let Ok((uuid, digest)) = profile_fingerprint(&initial) else {
            unreachable!("valid canonical profile fixture");
        };
        assert_eq!(uuid, "10203040-5060-7080-90ab-cdef12345678");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let mut secret_variant = simple_profile();
        secret_variant.insert(
            "802-11-wireless-security".into(),
            HashMap::from([("psk".into(), text_value("redacted-private-value"))]),
        );
        // Neither untrusted secret-bearing settings nor their bytes appear
        // in the explicit safe digest projection; the global version tracks
        // changes to *all* profile settings, including unprojected fields.
        assert_eq!(
            profile_fingerprint(&secret_variant),
            Ok((uuid.clone(), digest.clone()))
        );
        let mut changed = simple_profile();
        let Some(connection) = changed.get_mut("connection") else {
            unreachable!("known fixture section");
        };
        connection.insert("autoconnect".into(), OwnedValue::from(false));
        assert_ne!(profile_fingerprint(&changed), Ok((uuid, digest)));
        let mut properties = HashMap::new();
        assert!(NetworkSnapshot::profile_version(&properties).is_err());
        for malformed in [OwnedValue::from(7u32), OwnedValue::from(0u64)] {
            properties.insert("VersionId".to_owned(), malformed);
            assert!(NetworkSnapshot::profile_version(&properties).is_err());
        }
        properties.insert("VersionId".to_owned(), OwnedValue::from(7u64));
        assert_eq!(NetworkSnapshot::profile_version(&properties), Ok(7));
        assert!(NetworkSnapshot::require_same_settings_version(7, 7).is_ok());
        assert!(NetworkSnapshot::require_same_settings_version(7, 8).is_err());
        assert!(NetworkSnapshot::require_same_settings_version(0, 0).is_err());
        // Byte-for-byte same settings after modification still invalidates
        // the version, preventing silent profile ABA reuse.
        assert!(NetworkSnapshot::require_same_settings_version(10, 12).is_err());
    }

    #[test]
    fn profile_parser_rejects_malformed_and_oversized_provider_maps() {
        let mut profiles = simple_profile();
        profiles.insert("illegal.section".into(), HashMap::new());
        assert!(profile_fingerprint(&profiles).is_err());
        let mut profiles = simple_profile();
        for index in 0..MAX_NM_SETTINGS_SECTIONS {
            profiles.insert(format!("unit{index}"), HashMap::new());
        }
        assert!(profile_fingerprint(&profiles).is_err());
        let mut profiles = simple_profile();
        let Some(connection) = profiles.get_mut("connection") else {
            unreachable!("known fixture section");
        };
        connection.insert("type".into(), text_value("bad\nsource"));
        assert!(profile_fingerprint(&profiles).is_err());
    }

    #[test]
    fn encoded_native_responses_have_a_pre_decode_byte_budget() {
        assert!(within_decoder_budget(0));
        assert!(within_decoder_budget(MAX_NM_REPLY_BYTES));
        assert!(!within_decoder_budget(MAX_NM_REPLY_BYTES + 1));
        assert!(!within_decoder_budget(usize::MAX));
    }

    #[test]
    fn strict_native_object_family_and_duplicate_detection() {
        let ids = vec![
            path("/org/freedesktop/NetworkManager/AccessPoint/2"),
            path("/org/freedesktop/NetworkManager/AccessPoint/3"),
        ];
        assert!(native_index(ids.clone(), NetworkObjectKind::AccessPoint, 2).is_ok());
        assert!(native_index(ids.clone(), NetworkObjectKind::Device, 2).is_err());
        assert!(
            native_index(
                vec![ids[0].clone(), ids[0].clone()],
                NetworkObjectKind::AccessPoint,
                2,
            )
            .is_err()
        );
        assert!(native_index(ids, NetworkObjectKind::AccessPoint, 1).is_err());
    }

    #[test]
    fn ip_paths_reject_ambiguous_or_noncanonical_generations() {
        for invalid in ["", "0", "01", "-2", "1/2", "18446744073709551616"] {
            assert!(parse_network_seq(invalid, "").is_err(), "{invalid}");
        }
        assert_eq!(parse_network_seq("21", ""), Ok(21));
        assert!(
            ip_index(vec![
                (false, path("/org/freedesktop/NetworkManager/IP4Config/1")),
                (false, path("/org/freedesktop/NetworkManager/IP4Config/1")),
            ])
            .is_err()
        );
        assert!(
            ip_index(vec![(
                true,
                path("/org/freedesktop/NetworkManager/IP4Config/1")
            ),])
            .is_err()
        );
    }

    #[test]
    fn ip_rows_validate_family_prefix_and_gateway() {
        let address = |text: &str, prefix: u32| {
            HashMap::from([
                (
                    "address".into(),
                    OwnedValue::from(zbus::zvariant::Str::from(text.to_owned())),
                ),
                ("prefix".into(), OwnedValue::from(prefix)),
            ])
        };
        assert_eq!(
            ip_row(&address("192.0.2.5", 24), 4, false),
            Ok("192.0.2.5/24".into())
        );
        assert!(ip_row(&address("2001:db8::1", 64), 4, false).is_err());
        assert!(ip_row(&address("192.0.2.5", 33), 4, false).is_err());
        assert_eq!(
            ip_row(&address("2001:db8::1", 64), 6, false),
            Ok("2001:db8::1/64".into())
        );
    }

    #[test]
    fn malformed_ap_addresses_never_enter_diagnostics() {
        for malformed in [
            "",
            "not-an-address",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:zz",
        ] {
            assert_eq!(validate_ap_address(malformed), Err(invalid("AP address")));
        }
    }

    // Run explicitly on a disposable native fixture. Absence of the daemon,
    // a managed link, or an active connection fails this test.
    #[test]
    #[ignore = "requires a live NetworkManager system bus with a connected managed device"]
    fn native_networkmanager_passive_inventory() -> Result<(), ProviderError> {
        let observer = NetworkManagerObserver::connect()?;
        let epoch = observer.snapshot().native_epoch()?;
        let mut managed = false;
        let mut active = false;
        let mut manager = false;
        let mut inventory = false;
        let resources = observer
            .resources()
            .inspect_err(|_| eprintln!("native inventory enumeration failed"))?;
        for resource in resources {
            let name = resource.as_str();
            let capability = if name == NM_MANAGER_RESOURCE {
                manager = true;
                NM_MANAGER_CAPABILITY
            } else if name.starts_with(NM_DEVICE_RESOURCE_PREFIX) {
                NM_DEVICE_CAPABILITY
            } else if name.starts_with(AP_PREFIX) || name.starts_with(WIFI_PREFIX) {
                WIFI_CAPABILITY
            } else if name.starts_with(IP4_PREFIX) || name.starts_with(IP6_PREFIX) {
                IPCONFIG_CAPABILITY
            } else {
                CONNECTIONS_CAPABILITY
            };
            let observed = observer
                .observe_authoritative(&resource, &capability_id(capability))
                .inspect_err(|_| eprintln!("native observation failed for {capability}"))?;
            let attrs = &observed.attributes;
            assert_eq!(observed.authority, ObservationAuthority::NativeApi);
            for (key, value) in [
                ("boot_id", epoch.boot().as_str()),
                ("system_bus_id", epoch.bus().as_str()),
                ("service_owner", epoch.owner().as_str()),
            ] {
                assert!(attrs.get(key) == Some(&ObservedValue::Text(value.into())));
            }
            assert!(!attrs.contains_key("ssid_hex") && !attrs.contains_key("bssid"));
            managed |= capability == NM_DEVICE_CAPABILITY
                && attrs.get("managed") == Some(&ObservedValue::Bool(true))
                && attrs.get("device_type") != Some(&ObservedValue::U64(32));
            active |= name.starts_with(ACTIVE_PREFIX)
                && attrs.get("state") == Some(&ObservedValue::U64(2));
            inventory |= name == CONNECTIONS_RESOURCE;
        }
        assert!(manager && inventory && managed && active);
        observer.snapshot().require_native_epoch(&epoch)
    }

    #[test]
    fn same_ifindex_on_replaced_file_is_not_continuity() -> std::io::Result<()> {
        let make = || {
            let mut file = File::from(memfd_create("nm-link", MemfdFlags::CLOEXEC)?);
            file.write_all(b"7\n")?;
            Ok::<_, std::io::Error>(file)
        };
        let original = make()?;
        assert_eq!(check_kernel_link(&original, original.try_clone()?), Ok(7));
        assert!(check_kernel_link(&original, make()?).is_err());
        Ok(())
    }

    #[test]
    fn dual_stack_routes_retain_tables_and_refuse_mixed_next_hops() {
        for (family, dest, hop, other) in [
            (4, "0.0.0.0", "192.0.2.1", "2001:db8::1"),
            (6, "::", "2001:db8::1", "192.0.2.1"),
        ] {
            let mut row = HashMap::from([
                ("dest".into(), text_value(dest)),
                ("prefix".into(), OwnedValue::from(0u32)),
                ("next-hop".into(), text_value(hop)),
                ("table".into(), OwnedValue::from(254u32)),
                ("metric".into(), OwnedValue::from(5u32)),
            ]);
            assert_eq!(
                ip_row(&row, family, true),
                Ok(format!("{dest}/0|table=254|{hop}|metric=5"))
            );
            row.insert("next-hop".into(), text_value(other));
            assert!(ip_row(&row, family, true).is_err());
            row.insert("next-hop".into(), text_value(hop));
            row.insert("dest".into(), text_value(hop));
            assert!(ip_row(&row, family, true).is_err());
        }
    }

    #[test]
    fn ipv4_nameserver_wire_byte_order_is_preserved() {
        let native = u32::from_ne_bytes([192, 0, 2, 53]);
        assert_eq!(
            std::net::Ipv4Addr::from(native.to_ne_bytes()).to_string(),
            "192.0.2.53"
        );
    }

    #[test]
    fn native_read_bounds_refuse_duplicate_and_oversized_rows() {
        let duplicate = vec![
            path("/org/freedesktop/NetworkManager/Devices/1"),
            path("/org/freedesktop/NetworkManager/Devices/1"),
        ];
        assert!(bounded_unique(duplicate, 2).is_err());
        let excessive = (1..=MAX_ACCESS_POINTS + 1)
            .map(|index| {
                path(&format!(
                    "/org/freedesktop/NetworkManager/AccessPoint/{index}"
                ))
            })
            .collect();
        assert!(
            native_index(excessive, NetworkObjectKind::AccessPoint, MAX_ACCESS_POINTS).is_err()
        );
    }
}
