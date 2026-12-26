//! S21-4 authenticated, read-only UDisks2 ObjectManager inventory.
//!
//! These are untrusted-as-authorization native observations. A valid D-Bus
//! reply cannot authorize Polkit, establish device generation or prove a
//! destructive effect. No native storage mutation API is exposed.

pub(crate) mod extent;
pub use extent::{BlockExtent, DirectFilesystem};
mod generation;
mod mount_record;
mod observation_socket;
mod quarantine_review;
pub use mount_record::{MountedRecord, observe_mount_record};
pub use quarantine_review::{QuarantineReview, observe_quarantine};
mod wire;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};
pub(crate) use wire::checked;

use linura_provider_sdk::ProviderError;
use rustix::net::sockopt::socket_peercred;
use zbus::{Connection, Proxy};
use zbus::{OwnedObjectPath, OwnedVariant};

use crate::removable_storage_kernel_device::StorageMediaLease;
use crate::{provider_bus_error, snapshot_property};

const SERVICE: &str = "org.freedesktop.UDisks2";
const MANAGER_PATH: &str = "/org/freedesktop/UDisks2";
const DRIVE_INTERFACE: &str = "org.freedesktop.UDisks2.Drive";
const BLOCK_INTERFACE: &str = "org.freedesktop.UDisks2.Block";
const FILESYSTEM_INTERFACE: &str = "org.freedesktop.UDisks2.Filesystem";
const PARTITION_INTERFACE: &str = "org.freedesktop.UDisks2.Partition";
const TIMEOUT: Duration = Duration::from_millis(750);
const TOTAL_BUDGET: Duration = Duration::from_secs(3);
const MAX_REPLY_BYTES: usize = 1024 * 1024;
const MAX_OBJECTS: usize = 256;

type Properties = HashMap<String, OwnedVariant>;
type Interfaces = HashMap<String, Properties>;
type ManagedObjects = HashMap<OwnedObjectPath, Interfaces>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyDrive {
    /// UDisks insertion timestamp, corroborated separately by kernel diskseq.
    pub media_detected: u64,
    pub path: String,
    pub removable: bool,
    pub media_available: bool,
    pub ejectable: bool,
    pub can_power_off: bool,
    /// UDisks2 reports the physical seat but Control must verify this against logind.
    pub seat: String,
    /// Conservative USB-only candidate review; connection-bus is a provider hint.
    pub connection_bus: String,
    /// Shared power/eject effects may affect other drives with the same sibling ID.
    pub sibling_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyBlock {
    pub extent: BlockExtent,
    /// Absent for unrecognized drivers and non-filesystem blocks.
    pub filesystem_type: Option<DirectFilesystem>,
    /// Commitment to size, write protection, type, UUID and partition facts.
    /// No raw user label or filesystem identifier is retained.
    pub content_identity: Option<[u8; 32]>,
    pub path: String,
    pub drive: Option<String>,
    pub device_number: u64,
    pub hint_system: bool,
    pub hint_ignore: bool,
    /// Native mappings are correlations, not an independently proven kernel graph.
    pub crypto_backing_device: Option<String>,
    pub mdraid: Option<String>,
    pub mdraid_member: Option<String>,
    pub partition_table: Option<String>,
    pub mount_points: Vec<String>,
    pub has_filesystem: bool,
    pub partition_number: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyStorageInventory {
    pub unique_owner: String,
    pub drives: Vec<ReadOnlyDrive>,
    pub blocks: Vec<ReadOnlyBlock>,
}

pub(crate) fn valid_owner(owner: &str) -> bool {
    owner.starts_with(':')
        && owner.len() <= 128
        && owner[1..].split('.').count() >= 2
        && owner[1..]
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn bus_owner(
    bus: &Proxy<'_>,
    window: &StorageWindow,
    service: &str,
) -> Result<String, ProviderError> {
    let owner: String = checked(
        &window.call(bus, "GetNameOwner", &(service,))?,
        "org.freedesktop.DBus",
        256,
    )?;
    if !valid_owner(&owner) {
        return Err(ProviderError::InvalidState(
            "invalid storage observation service owner".into(),
        ));
    }
    Ok(owner)
}

fn object_path(path: &str, prefix: &str) -> bool {
    path.starts_with(prefix)
        && path.len() > prefix.len()
        && path.len() <= 256
        && path[prefix.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn mount_point(bytes: &[u8]) -> Result<String, ProviderError> {
    let Some((&0, path)) = bytes.split_last() else {
        return Err(ProviderError::InvalidState(
            "mount path lacks trailing NUL".into(),
        ));
    };
    let path = std::str::from_utf8(path)
        .map_err(|_| ProviderError::InvalidState("mount path is not UTF-8".into()))?;
    if !path.starts_with('/')
        || path.len() > 4096
        || path
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || path
            .split('/')
            .any(|component| component == "." || component == "..")
    {
        return Err(ProviderError::InvalidState("malformed mount path".into()));
    }
    Ok(path.to_owned())
}

// A system configuration such as fstab can replace the reviewed mount
// defaults and target. Do not retain, log or interpret provider options.
// Only an exact, empty a(sa{sv}) proves absence in this provider sample.
fn no_native_configuration(block: &Properties) -> bool {
    use zbus::{Type, Variant};
    type Configuration = Vec<(String, HashMap<String, OwnedVariant>)>;
    matches!(block.get("Configuration").map(|v| &**v), Some(Variant::Array(rows))
        if rows.signature() == Configuration::SIGNATURE && rows.is_empty())
}

fn content_identity(
    block: &Properties,
    partition: Option<&Properties>,
    filesystem: bool,
    extent: BlockExtent,
) -> Result<Option<[u8; 32]>, ProviderError> {
    use sha2::{Digest, Sha256};
    let BlockExtent {
        size,
        read_only,
        offset,
    } = extent;
    if !no_native_configuration(block) {
        return Ok(None);
    }
    let mut hash = Sha256::new();
    hash.update(b"linura.storage.block.v2\0");
    hash.update(size.to_be_bytes());
    hash.update([
        u8::from(read_only),
        u8::from(filesystem),
        u8::from(partition.is_some()),
    ]);
    for name in ["IdUsage", "IdType", "IdUUID", "IdVersion"] {
        let value: String = snapshot_property(block, name)?;
        if value.len() > 256
            || value.chars().any(char::is_control)
            || (!filesystem && name == "IdUsage" && !value.is_empty())
            || (filesystem
                && (value.is_empty() && name != "IdVersion"
                    || name == "IdUsage" && value != "filesystem"))
        {
            return Ok(None);
        }
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    if let Some(part) = partition {
        let Some(offset) = offset else {
            return Ok(None);
        };
        let kind: String = snapshot_property(part, "Type")?;
        if !extent::plain_data_partition(
            &kind,
            snapshot_property(part, "Flags")?,
            snapshot_property(part, "IsContainer")?,
            snapshot_property(part, "IsContained")?,
        ) {
            return Ok(None);
        }
        hash.update((kind.len() as u64).to_be_bytes());
        hash.update(kind.as_bytes());
        let length: u64 = snapshot_property(part, "Size")?;
        let uuid: String = snapshot_property(part, "UUID")?;
        if uuid.len() > 256
            || uuid.chars().any(char::is_control)
            || length != size
            || offset.checked_add(length).is_none()
        {
            return Ok(None);
        }
        hash.update(offset.to_be_bytes());
        hash.update(uuid.as_bytes());
    }
    Ok((size != 0).then(|| hash.finalize().into()))
}

fn decode(
    owner: String,
    objects: ManagedObjects,
) -> Result<ReadOnlyStorageInventory, ProviderError> {
    if !valid_owner(&owner) || objects.len() > MAX_OBJECTS {
        return Err(ProviderError::InvalidState(
            "unbounded UDisks2 inventory".into(),
        ));
    }
    let mut drives = Vec::new();
    let mut blocks = Vec::new();
    let mut numbers = BTreeSet::new();
    for (path, interfaces) in &objects {
        let name = path.as_str();
        if !name.starts_with("/org/freedesktop/UDisks2/") || name.len() > 256 {
            return Err(ProviderError::InvalidState("foreign UDisks2 object".into()));
        }
        if let Some(properties) = interfaces.get(DRIVE_INTERFACE) {
            if !object_path(name, "/org/freedesktop/UDisks2/drives/") {
                return Err(ProviderError::InvalidState(
                    "invalid UDisks2 drive path".into(),
                ));
            }
            drives.push(ReadOnlyDrive {
                media_detected: snapshot_property(properties, "TimeMediaDetected")?,
                path: name.into(),
                removable: snapshot_property(properties, "Removable")?,
                media_available: snapshot_property(properties, "MediaAvailable")?,
                ejectable: snapshot_property(properties, "Ejectable")?,
                can_power_off: snapshot_property(properties, "CanPowerOff")?,
                seat: snapshot_property(properties, "Seat")?,
                connection_bus: snapshot_property(properties, "ConnectionBus")?,
                sibling_id: snapshot_property(properties, "SiblingId")?,
            });
        }
        if let Some(properties) = interfaces.get(BLOCK_INTERFACE) {
            if !object_path(name, "/org/freedesktop/UDisks2/block_devices/") {
                return Err(ProviderError::InvalidState(
                    "invalid UDisks2 block path".into(),
                ));
            }
            let number: u64 = snapshot_property(properties, "DeviceNumber")?;
            if number == 0 || !numbers.insert(number) {
                return Err(ProviderError::InvalidState(
                    "duplicate block device identity".into(),
                ));
            }
            let drive: OwnedObjectPath = snapshot_property(properties, "Drive")?;
            let backing: OwnedObjectPath = snapshot_property(properties, "CryptoBackingDevice")?;
            let raid: OwnedObjectPath = snapshot_property(properties, "MDRaid")?;
            let raid_member: OwnedObjectPath = snapshot_property(properties, "MDRaidMember")?;
            let filesystem = interfaces.get(FILESYSTEM_INTERFACE);
            let mount_points = if let Some(filesystem) = filesystem {
                let encoded: Vec<Vec<u8>> = snapshot_property(filesystem, "MountPoints")?;
                if encoded.len() > 8 {
                    return Err(ProviderError::InvalidState("too many mount points".into()));
                }
                let result = encoded
                    .iter()
                    .map(|value| mount_point(value))
                    .collect::<Result<Vec<_>, _>>()?;
                if result.iter().collect::<BTreeSet<_>>().len() != result.len() {
                    return Err(ProviderError::InvalidState("duplicate mount points".into()));
                }
                result
            } else {
                Vec::new()
            };
            let partition_number = interfaces
                .get(PARTITION_INTERFACE)
                .map(|part| snapshot_property::<u32>(part, "Number"))
                .transpose()?;
            let partition_table = interfaces
                .get(PARTITION_INTERFACE)
                .map(|part| snapshot_property::<OwnedObjectPath>(part, "Table"))
                .transpose()?;
            let extent = BlockExtent::decode(properties, interfaces.get(PARTITION_INTERFACE))?;
            let filesystem_type = if filesystem.is_some() {
                DirectFilesystem::parse(&snapshot_property::<String>(properties, "IdType")?)
            } else {
                None
            };
            blocks.push(ReadOnlyBlock {
                extent,
                filesystem_type,
                content_identity: content_identity(
                    properties,
                    interfaces.get(PARTITION_INTERFACE),
                    filesystem.is_some(),
                    extent,
                )?,
                path: name.into(),
                drive: (drive.as_str() != "/").then(|| drive.as_str().into()),
                device_number: number,
                hint_system: snapshot_property(properties, "HintSystem")?,
                hint_ignore: snapshot_property(properties, "HintIgnore")?,
                crypto_backing_device: non_root_path(backing.as_str()),
                mdraid: non_root_path(raid.as_str()),
                mdraid_member: non_root_path(raid_member.as_str()),
                partition_table: partition_table.and_then(|table| non_root_path(table.as_str())),
                mount_points,
                has_filesystem: filesystem.is_some(),
                partition_number,
            });
        }
    }
    if drives.len() > 32 || blocks.len() > 128 {
        return Err(ProviderError::InvalidState(
            "storage inventory limit exceeded".into(),
        ));
    }
    resolve_block_ancestry(&mut blocks, &drives)?;
    drives.sort_by(|a, b| a.path.cmp(&b.path));
    blocks.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ReadOnlyStorageInventory {
        unique_owner: owner,
        drives,
        blocks,
    })
}

/// UDisks2's root object reference represents no relationship.
fn non_root_path(value: &str) -> Option<String> {
    (value != "/").then(|| value.to_owned())
}

/// Resolve one partition through its actual table/parent block. Unknown,
/// cyclic or contradictory ancestry is denied rather than inferred from a
/// convenient /dev/sdX name or filesystem label.
fn resolve_block_ancestry(
    blocks: &mut [ReadOnlyBlock],
    drives: &[ReadOnlyDrive],
) -> Result<(), ProviderError> {
    let known_drives: BTreeSet<_> = drives.iter().map(|drive| drive.path.as_str()).collect();
    let parent: std::collections::BTreeMap<_, _> = blocks
        .iter()
        .map(|block| {
            (
                block.path.clone(),
                (block.drive.clone(), block.partition_table.clone()),
            )
        })
        .collect();
    for block in blocks {
        if block.partition_number.is_some() && block.partition_table.is_none() {
            return Err(ProviderError::InvalidState(
                "partition has no resolvable parent table".into(),
            ));
        }
        if let Some(table) = &block.partition_table {
            if table == &block.path {
                return Err(ProviderError::InvalidState(
                    "partition references itself as a parent".into(),
                ));
            }
            let Some((parent_drive, parent_table)) = parent.get(table) else {
                return Err(ProviderError::InvalidState(
                    "partition table parent is absent from complete inventory".into(),
                ));
            };
            if parent_table.is_some() || parent_drive.is_none() {
                return Err(ProviderError::InvalidState(
                    "nested or unassociated partition ancestry is unsupported".into(),
                ));
            }
            if block.drive.is_some() && block.drive != *parent_drive {
                return Err(ProviderError::InvalidState(
                    "partition ancestry conflicts with direct drive identity".into(),
                ));
            }
            block.drive.clone_from(parent_drive);
        }
        if block
            .drive
            .as_deref()
            .is_some_and(|path| !known_drives.contains(path))
        {
            return Err(ProviderError::InvalidState(
                "block ancestry references an unknown drive".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeStorageSafetyError {
    UnknownDrive,
    WrongSeatOrNonUsb,
    UnprovenSiblingGroup,
    MountedOrUnsafeSibling,
    IncompleteTopology,
}

/// Read-only advisory physical-group review. A successful review is *not*
/// permission to eject, mount, power off or change media. Before any effect,
/// kernel ancestry, real logind subject, device generation, busy processes,
/// approved Control plan and independent verification must be established.
pub fn review_read_only_drive_group(
    inventory: &ReadOnlyStorageInventory,
    expected_seat: &str,
    selected_drive: &str,
) -> Result<usize, NativeStorageSafetyError> {
    review_group(inventory, expected_seat, selected_drive, None)
}

pub(crate) fn review_group(
    inventory: &ReadOnlyStorageInventory,
    expected_seat: &str,
    selected_drive: &str,
    mounted_target: Option<&str>,
) -> Result<usize, NativeStorageSafetyError> {
    if expected_seat.is_empty() || expected_seat.len() > 128 {
        return Err(NativeStorageSafetyError::WrongSeatOrNonUsb);
    }
    let drive = inventory
        .drives
        .iter()
        .find(|drive| drive.path == selected_drive)
        .ok_or(NativeStorageSafetyError::UnknownDrive)?;
    if drive.seat != expected_seat
        || drive.connection_bus != "usb"
        || !drive.removable
        || !drive.media_available
    {
        return Err(NativeStorageSafetyError::WrongSeatOrNonUsb);
    }
    if drive.sibling_id.is_empty() || drive.sibling_id.len() > 256 {
        return Err(NativeStorageSafetyError::UnprovenSiblingGroup);
    }
    let siblings: BTreeSet<_> = inventory
        .drives
        .iter()
        .filter(|candidate| {
            candidate.sibling_id == drive.sibling_id
                && candidate.connection_bus == "usb"
                && candidate.seat == drive.seat
        })
        .map(|candidate| candidate.path.as_str())
        .collect();
    if inventory.drives.iter().any(|candidate| {
        candidate.sibling_id == drive.sibling_id
            && (candidate.seat != drive.seat
                || candidate.connection_bus != "usb"
                || !candidate.removable
                || !candidate.media_available)
    }) {
        return Err(NativeStorageSafetyError::UnprovenSiblingGroup);
    }
    if siblings.is_empty()
        || siblings.iter().any(|path| {
            !inventory
                .blocks
                .iter()
                .any(|block| block.drive.as_deref() == Some(*path))
        })
        || inventory
            .blocks
            .iter()
            .any(|block| block.drive.is_none() && block.partition_table.is_some())
    {
        return Err(NativeStorageSafetyError::IncompleteTopology);
    }
    let affected: Vec<_> = inventory
        .blocks
        .iter()
        .filter(|block| {
            block
                .drive
                .as_deref()
                .is_some_and(|path| siblings.contains(path))
        })
        .collect();
    if affected.is_empty() || !extent::non_overlapping(&affected) {
        return Err(NativeStorageSafetyError::IncompleteTopology);
    }
    if affected.iter().any(|block| {
        block.content_identity.is_none()
            || block.hint_system
            || block.hint_ignore
            || block.crypto_backing_device.is_some()
            || block.mdraid.is_some()
            || block.mdraid_member.is_some()
            || if Some(block.path.as_str()) == mounted_target {
                block.drive.as_deref() != Some(selected_drive)
                    || !block.has_filesystem
                    || block.mount_points.len() != 1
                    || !crate::removable_storage_kernel::removable_mount_path(
                        &block.mount_points[0],
                    )
            } else {
                !block.mount_points.is_empty()
            }
    }) || mounted_target.is_some_and(|target| !affected.iter().any(|b| b.path == target))
    {
        return Err(NativeStorageSafetyError::MountedOrUnsafeSibling);
    }
    Ok(affected.len())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlySessionScope {
    /// Correlation with the actual logind owner, never a Polkit subject permit.
    pub logind_unique_owner: String,
    pub bus_guid: String,
    pub epoch: linura_core::SessionEpoch,
    pub leader: u32,
    pub seat_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedReadOnlyStorage {
    pub session: ReadOnlySessionScope,
    pub inventory: ReadOnlyStorageInventory,
    /// Independent *candidate* evidence from this process's mount namespace.
    /// Cannot qualify the actual Polkit caller or authorization.
    pub kernel_mount_review: crate::removable_storage_kernel::KernelMountReview,
}

/// Validate the second native observation against the first. A caller-provided
/// session ID/UID is *not* a verified invocation identity: Control must supply
/// a separately authenticated Authority1 subject.
fn require_stable_session(
    first: &ReadOnlySessionScope,
    second: &ReadOnlySessionScope,
) -> Result<(), ProviderError> {
    if first != second {
        return Err(ProviderError::Unavailable(
            "logind session, seat, owner or boot changed during storage observation".into(),
        ));
    }
    Ok(())
}

pub(crate) fn require_storage_seat(
    fields: &Properties,
    seat_id: &str,
) -> Result<(), ProviderError> {
    let (observed, seat_path): (String, OwnedObjectPath) = snapshot_property(fields, "Seat")?;
    if seat_id.is_empty()
        || seat_id != observed
        || !seat_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !object_path(seat_path.as_str(), "/org/freedesktop/login1/seat/")
    {
        return Err(ProviderError::InvalidState(
            "storage session seat is not qualified".into(),
        ));
    }
    Ok(())
}

fn session_path(reply: &zbus::Message, logind: &str) -> Result<OwnedObjectPath, ProviderError> {
    // A single D-Bus object path has a u32 length and a trailing NUL.
    let path: OwnedObjectPath = checked(reply, logind, 4 + 256 + 1)?;
    if !object_path(path.as_str(), "/org/freedesktop/login1/session/") {
        return Err(ProviderError::InvalidState(
            "logind returned an unsupported session object".into(),
        ));
    }
    Ok(path)
}

fn native_logind_scope(
    connection: &Connection,
    window: &StorageWindow,
    session_id: &str,
    expected_uid: u32,
) -> Result<ReadOnlySessionScope, ProviderError> {
    if expected_uid == 0
        || session_id.is_empty()
        || session_id.len() > 128
        || !session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(ProviderError::InvalidState(
            "storage observation requires a bounded non-root logind session".into(),
        ));
    }
    let bus = zbus::block_on(Proxy::new(
        connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    ))
    .map_err(provider_bus_error)?;
    let logind = bus_owner(&bus, window, "org.freedesktop.login1")?;
    let owner_uid: u32 = checked(
        &window.call(&bus, "GetConnectionUnixUser", &(logind.as_str(),))?,
        "org.freedesktop.DBus",
        16,
    )?;
    if owner_uid != 0 {
        return Err(ProviderError::InvalidState(
            "logind system-bus owner is not root".into(),
        ));
    }
    let manager = zbus::block_on(Proxy::new(
        connection,
        logind.as_str(),
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    ))
    .map_err(provider_bus_error)?;
    let path = session_path(
        &window.call(&manager, "GetSession", &(session_id,))?,
        &logind,
    )?;
    let properties = zbus::block_on(Proxy::new(
        connection,
        logind.as_str(),
        path.as_str(),
        "org.freedesktop.DBus.Properties",
    ))
    .map_err(provider_bus_error)?;
    let reply = window.call(&properties, "GetAll", &("org.freedesktop.login1.Session",))?;
    let fields: wire::Properties = checked(&reply, &logind, 64 * 1024)?;
    let (epoch, seat_id, leader) = crate::logind::active_storage_session(&fields.0)?;
    require_storage_seat(&fields.0, &seat_id)?;
    if epoch.session_id() != session_id || epoch.uid() != expected_uid {
        return Err(ProviderError::InvalidState(
            "storage session ownership changed".into(),
        ));
    }
    let fresh_owner = bus_owner(&bus, window, "org.freedesktop.login1")?;
    if fresh_owner != logind {
        return Err(ProviderError::Unavailable(
            "logind owner replaced during native session observation".into(),
        ));
    }
    Ok(ReadOnlySessionScope {
        logind_unique_owner: logind.clone(),
        bus_guid: connection.server_guid().to_string(),
        epoch,
        leader,
        seat_id,
    })
}

/// A native read-only join, not a mutation authorization. The session
/// selection must originate at the separately authenticated Authority1
/// boundary and cannot substitute for the Polkit caller's actual D-Bus peer.
pub fn observe_scoped_native_storage(
    session_id: &str,
    expected_uid: u32,
) -> Result<ScopedReadOnlyStorage, ProviderError> {
    let started = StorageWindow::start()?;
    let connection = connect_native_bus()?;
    let session = native_logind_scope(&connection, &started, session_id, expected_uid)?;
    let inventory = inventory_from_bus(&connection, &started)?;
    let kernel = crate::removable_storage_kernel::sample_kernel_mountinfo()?;
    let kernel_mount_review =
        crate::removable_storage_kernel::review_udisks_kernel_mount_state(&inventory, &kernel);
    if kernel_mount_review.decision
        != crate::removable_storage_kernel::KernelMountDecision::CandidateConsistent
    {
        return Err(ProviderError::InvalidState(
            "kernel mount namespace does not corroborate UDisks2 mount state".into(),
        ));
    }
    let after = native_logind_scope(&connection, &started, session_id, expected_uid)?;
    require_stable_session(&session, &after)?;
    if started.expired(TOTAL_BUDGET)? {
        return Err(ProviderError::Unavailable(
            "scoped storage native observation exceeded its bounded deadline".into(),
        ));
    }
    Ok(ScopedReadOnlyStorage {
        session,
        inventory,
        kernel_mount_review,
    })
}

// Bus setup and all nested reads share the original budget. Also reject
// a late result if the system was suspended during a native call.
pub(crate) struct StorageWindow {
    deadline: Option<Instant>,
    monotonic: Instant,
    began: Duration,
}

impl StorageWindow {
    pub(crate) fn start() -> Result<Self, ProviderError> {
        Ok(Self {
            deadline: None,
            monotonic: Instant::now(),
            began: storage_clock()?,
        })
    }

    pub(crate) fn before(deadline: Instant) -> Result<Self, ProviderError> {
        let window = Self {
            deadline: Some(deadline),
            ..Self::start()?
        };
        window.remaining()?;
        Ok(window)
    }

    pub(crate) fn remaining(&self) -> Result<Duration, ProviderError> {
        let elapsed = storage_clock()?
            .checked_sub(self.began)
            .unwrap_or(Duration::MAX)
            .max(self.monotonic.elapsed());
        let remaining = TOTAL_BUDGET.saturating_sub(elapsed).min(TIMEOUT);
        let budget = self.deadline.map_or(remaining, |end| {
            remaining.min(end.saturating_duration_since(Instant::now()))
        });
        if self.began.is_zero() || budget.is_zero() {
            return Err(ProviderError::Unavailable("storage query expired".into()));
        }
        Ok(budget)
    }

    fn call<B: serde::Serialize + zbus::DynamicType>(
        &self,
        proxy: &Proxy<'_>,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, ProviderError> {
        let began = storage_clock()?;
        let clock = Instant::now();
        let budget = self.remaining()?;
        let expired = || ProviderError::Unavailable("storage call expired".into());
        let reply = async_io::block_on(futures_lite::future::race(
            async {
                proxy
                    .call_method(method, body)
                    .await
                    .map_err(provider_bus_error)
            },
            async {
                async_io::Timer::after(budget).await;
                Err(expired())
            },
        ))?;
        if clock.elapsed() >= budget
            || storage_clock()?
                .checked_sub(began)
                .is_none_or(|v| v >= budget)
        {
            return Err(expired());
        }
        self.remaining()?;
        Ok(reply)
    }

    pub(crate) fn expired(&self, budget: Duration) -> Result<bool, ProviderError> {
        Ok(self.deadline.is_some_and(|end| Instant::now() >= end)
            || storage_clock()?
                .checked_sub(self.began)
                .is_none_or(|elapsed| elapsed >= budget)
            || self.began.is_zero()
            || self.monotonic.elapsed() >= budget)
    }
}

const DRIVE_BUDGET: Duration = Duration::from_secs(8);

// BOOTTIME includes suspend. A repeated provider read cannot refresh
// either endpoint of the original acquisition window.
pub(crate) fn storage_clock() -> Result<Duration, ProviderError> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let secs = u64::try_from(now.tv_sec)
        .map_err(|_| ProviderError::Unavailable("invalid storage clock".into()))?;
    let nanos = u32::try_from(now.tv_nsec)
        .ok()
        .filter(|n| *n < 1_000_000_000)
        .ok_or_else(|| ProviderError::Unavailable("invalid storage clock".into()))?;
    Ok(Duration::new(secs, nanos))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DriveRead {
    pub(crate) mounted: Option<(u64, u64)>,
    pub(crate) began: Duration,
    pub(crate) ended: Duration,
    pub(crate) namespace: crate::removable_storage_namespace::MountNamespaceIdentity,
}

impl DriveRead {
    fn fresh(&self, now: Duration) -> bool {
        !self.began.is_zero()
            && self.began <= self.ended
            && self.ended <= now
            && now - self.began < DRIVE_BUDGET
    }
    pub(crate) fn follows(&self, earlier: &Self, now: Duration) -> bool {
        self.namespace == earlier.namespace
            && self.began > earlier.ended
            && earlier.fresh(now)
            && self.fresh(now)
    }
}

/// An independently corroborated, still NON-AUTHORIZING physical drive
/// candidate. Exact native owner, active session, physical children,
/// kernel mount namespace and disk sequences are observed twice. This value
/// must never be accepted by a privileged executor as an authorization token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedReadOnlyKernelDrive {
    pub(crate) read: DriveRead,
    pub(crate) session: ReadOnlySessionScope,
    pub(crate) inventory: ReadOnlyStorageInventory,
    pub(crate) kernel_mount: crate::removable_storage_kernel::KernelMountView,
    pub(crate) physical: crate::removable_storage_kernel_device::KernelDriveGroupEvidence,
}

// Give consumers a view of the same acquisition without allowing
// substitutions under the original namespace or clock evidence.
impl ScopedReadOnlyKernelDrive {
    #[must_use]
    pub fn session(&self) -> &ReadOnlySessionScope {
        &self.session
    }

    #[must_use]
    pub fn inventory(&self) -> &ReadOnlyStorageInventory {
        &self.inventory
    }

    #[must_use]
    pub fn kernel_mount(&self) -> &crate::removable_storage_kernel::KernelMountView {
        &self.kernel_mount
    }

    #[must_use]
    pub fn physical(&self) -> &crate::removable_storage_kernel_device::KernelDriveGroupEvidence {
        &self.physical
    }
}

fn require_stable_scoped_kernel_drive(
    first: &ScopedReadOnlyKernelDrive,
    second: &ScopedReadOnlyKernelDrive,
) -> Result<(), ProviderError> {
    if first.read.mounted != second.read.mounted
        || first.read.namespace != second.read.namespace
        || first.session != second.session
        || first.inventory != second.inventory
        || first.kernel_mount != second.kernel_mount
    {
        return Err(ProviderError::Unavailable(
            "storage provider, session or kernel mounts changed between native reads".into(),
        ));
    }
    crate::removable_storage_kernel_device::review_stable_kernel_group(
        &first.physical,
        &second.physical,
    )
}

/// Stronger read-only candidate observation for one selected removable drive.
/// The session selector must originate in the authenticated Authority1 peer.
/// The actual caller's mount namespace and Polkit subject remain unproven;
/// ScopedReadOnlyKernelDrive is neither a Control plan nor a dispatch permit.
pub fn observe_scoped_kernel_drive(
    session_id: &str,
    expected_uid: u32,
    selected_drive: &str,
) -> Result<ScopedReadOnlyKernelDrive, ProviderError> {
    let started = StorageWindow::start()?;
    let lease = crate::removable_storage_namespace::CallerMountLease::pin(std::process::id())?;
    let (drive, _medium) = read_kernel_drive(&lease, selected_drive, &started, || {
        let scoped = observe_scoped_native_storage(session_id, expected_uid)?;
        Ok((scoped.session, scoped.inventory))
    })?;
    Ok(drive)
}

pub(crate) fn read_kernel_drive(
    lease: &crate::removable_storage_namespace::CallerMountLease,
    selected_drive: &str,
    started: &StorageWindow,
    mut sample: impl FnMut() -> Result<(ReadOnlySessionScope, ReadOnlyStorageInventory), ProviderError>,
) -> Result<(ScopedReadOnlyKernelDrive, StorageMediaLease), ProviderError> {
    let began = started.began;
    let mut observe_once = || -> Result<ScopedReadOnlyKernelDrive, ProviderError> {
        let namespace = lease.require_current()?;
        let (session, inventory) = sample()?;
        let kernel_mount = crate::removable_storage_kernel::sample_kernel_mountinfo()?;
        if crate::removable_storage_kernel::review_udisks_kernel_mount_state(
            &inventory,
            &kernel_mount,
        )
        .decision
            != crate::removable_storage_kernel::KernelMountDecision::CandidateConsistent
        {
            return Err(ProviderError::InvalidState(
                "kernel mount state contradicts the native provider".into(),
            ));
        }
        let physical = crate::removable_storage_kernel_device::inspect_kernel_group(
            &inventory,
            &kernel_mount,
            selected_drive,
            &session.seat_id,
        )?;
        if namespace != lease.require_current()? {
            return Err(ProviderError::Unavailable(
                "observer namespace changed".into(),
            ));
        }
        let read = DriveRead {
            mounted: kernel_mount.mounted_generation(&physical)?,
            began,
            ended: storage_clock()?,
            namespace,
        };
        if !read.fresh(read.ended) || started.expired(DRIVE_BUDGET)? {
            return Err(ProviderError::Unavailable(
                "storage observation expired".into(),
            ));
        }
        Ok(ScopedReadOnlyKernelDrive {
            read,
            session,
            inventory,
            kernel_mount,
            physical,
        })
    };
    let first = observe_once()?;
    let medium = StorageMediaLease::pin(first.physical())?;
    let second = observe_once()?;
    require_stable_scoped_kernel_drive(&first, &second)?;
    medium.check()?;
    if lease.mount_activity()? {
        return Err(ProviderError::Unavailable(
            "mount changed during storage observation".into(),
        ));
    }
    if started.expired(DRIVE_BUDGET)?
        || second.read.ended < first.read.ended
        || !second.read.fresh(storage_clock()?)
    {
        return Err(ProviderError::Unavailable(
            "kernel-correlated storage observation exceeded its deadline".into(),
        ));
    }
    Ok((second, medium))
}

/// Repeated native observations must agree, but are not Polkit approval,
/// an execution permit, or independent physical-device generation proof.
fn read_snapshot(
    manager: &Proxy<'_>,
    owner: &str,
    window: &StorageWindow,
) -> Result<ReadOnlyStorageInventory, ProviderError> {
    let reply = window.call(manager, "GetManagedObjects", &())?;
    let objects = wire::inventory(&reply, owner)?;
    decode(owner.to_owned(), objects)
}

fn require_stable_inventory(
    first: &ReadOnlyStorageInventory,
    fresh: &ReadOnlyStorageInventory,
) -> Result<(), ProviderError> {
    if first != fresh {
        return Err(ProviderError::Unavailable(
            "UDisks2 native inventory changed between observations".into(),
        ));
    }
    Ok(())
}

/// Reads bounded native state from a root-owned system bus and a stable,
/// unique root-owned UDisks2 service. It never issues a mutating call.
pub(crate) fn connect_native_bus() -> Result<Connection, ProviderError> {
    let stream = crate::platform_discovery::connect_unix_with_deadline(
        Path::new("/run/dbus/system_bus_socket"),
        TIMEOUT,
        "UDisks2 observation bus",
    )
    .map_err(|_| ProviderError::Unavailable("trusted system bus unavailable".into()))?;
    let credentials = socket_peercred(&stream)
        .map_err(|_| ProviderError::Unavailable("system bus peer inaccessible".into()))?;
    if credentials.uid.as_raw() != 0 {
        return Err(ProviderError::InvalidState(
            "system bus peer is not root".into(),
        ));
    }
    let builder = zbus::connection::Builder::unix_stream(stream).method_timeout(TIMEOUT);
    let connection: Connection = crate::platform_discovery::build_dbus_connection_with_deadline(
        builder,
        "UDisks2 observation bus",
    )
    .map_err(|_| ProviderError::Unavailable("system bus authentication failed".into()))?;
    Ok(connection)
}

pub fn observe_native_udisks_inventory() -> Result<ReadOnlyStorageInventory, ProviderError> {
    let started = StorageWindow::start()?;
    let connection = connect_native_bus()?;
    inventory_from_bus(&connection, &started)
}

pub(crate) fn inventory_from_bus(
    connection: &Connection,
    started: &StorageWindow,
) -> Result<ReadOnlyStorageInventory, ProviderError> {
    let bus = zbus::block_on(Proxy::new(
        connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    ))
    .map_err(provider_bus_error)?;
    let owner = bus_owner(&bus, started, SERVICE)?;
    let uid: u32 = checked(
        &started.call(&bus, "GetConnectionUnixUser", &(owner.as_str(),))?,
        "org.freedesktop.DBus",
        16,
    )?;
    if uid != 0 {
        return Err(ProviderError::InvalidState(
            "UDisks2 owner is not root".into(),
        ));
    }
    let manager = zbus::block_on(Proxy::new(
        connection,
        owner.as_str(),
        MANAGER_PATH,
        "org.freedesktop.DBus.ObjectManager",
    ))
    .map_err(provider_bus_error)?;
    let first = read_snapshot(&manager, &owner, started)?;
    if bus_owner(&bus, started, SERVICE)? != owner {
        return Err(ProviderError::Unavailable(
            "UDisks2 owner changed between native observations".into(),
        ));
    }
    let fresh = read_snapshot(&manager, &owner, started)?;
    require_stable_inventory(&first, &fresh)?;
    if bus_owner(&bus, started, SERVICE)? != owner || started.expired(TOTAL_BUDGET)? {
        return Err(ProviderError::Unavailable(
            "UDisks2 owner changed or timed out".into(),
        ));
    }
    Ok(fresh)
}

#[cfg(test)]
pub(crate) fn test_epoch(session: &str, uid: u32, generation: u64) -> linura_core::SessionEpoch {
    let boot = linura_core::BootId::new("d3cd25af-38f2-4829-b42d-ef2bd35af042")
        .unwrap_or_else(|e| unreachable!("{e}"));
    linura_core::SessionEpoch::new(boot, uid, session, generation)
        .unwrap_or_else(|e| unreachable!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_session_requires_a_direct_typed_path_from_the_pinned_owner() -> zbus::Result<()> {
        let call =
            zbus::Message::method_call("/org/freedesktop/login1", "GetSession").build(&("c2",))?;
        let reply = || zbus::Message::method_return(&call.header()).sender(":1.57");
        let path = "/org/freedesktop/login1/session/c2";
        let valid = reply().build(&zbus::ObjectPath::try_from(path)?)?;
        assert_eq!(
            session_path(&valid, ":1.57")
                .ok()
                .as_deref()
                .map(|p| p.as_str()),
            Some(path)
        );
        assert!(session_path(&valid, ":1.58").is_err());
        assert!(session_path(&reply().build(&path)?, ":1.57").is_err());
        for invalid in [
            "/org/freedesktop/login1/session/c2/child",
            "/org/freedesktop/login1/seat/c2",
        ] {
            let body = zbus::ObjectPath::try_from(invalid)?;
            assert!(session_path(&reply().build(&body)?, ":1.57").is_err());
        }
        Ok(())
    }

    #[test]
    fn only_a_typed_empty_configuration_allows_a_candidate() -> Result<(), zbus::Error> {
        use zbus::Variant;
        let mut properties = Properties::new();
        assert!(!no_native_configuration(&properties));
        let key = "Configuration".to_string();
        properties.insert(
            key.clone(),
            OwnedVariant::try_from(Variant::new(Vec::<String>::new()))?,
        );
        assert!(!no_native_configuration(&properties));
        type Item = (String, HashMap<String, OwnedVariant>);
        properties.insert(
            key.clone(),
            OwnedVariant::try_from(Variant::new(Vec::<Item>::new()))?,
        );
        assert!(no_native_configuration(&properties));
        for source in ["fstab", "crypttab", "other"] {
            let item: Item = (source.into(), HashMap::new());
            properties.insert(
                key.clone(),
                OwnedVariant::try_from(Variant::new(vec![item]))?,
            );
            assert!(!no_native_configuration(&properties));
        }
        Ok(())
    }

    #[test]
    fn read_only_session_is_not_accepted_after_a_seat_or_owner_swap() {
        let first = ReadOnlySessionScope {
            logind_unique_owner: ":1.5".into(),
            bus_guid: "1".repeat(32),
            leader: 42,
            epoch: test_epoch("c2", 1000, 42),
            seat_id: "seat0".into(),
        };
        assert!(require_stable_session(&first, &first).is_ok());
        let mut second = first.clone();
        second.seat_id = "seat1".into();
        assert!(require_stable_session(&first, &second).is_err());
        second = first.clone();
        second.logind_unique_owner = ":1.6".into();
        assert!(require_stable_session(&first, &second).is_err());
        second = first.clone();
        second.bus_guid.push('0');
        assert!(require_stable_session(&first, &second).is_err());
        second = first.clone();
        second.leader += 1;
        assert!(require_stable_session(&first, &second).is_err());
        second = first.clone();
        second.epoch = test_epoch("c2", 1000, 43);
        assert!(require_stable_session(&first, &second).is_err());
        second = first.clone();
        second.epoch = test_epoch("c2", 1001, 42);
        assert!(require_stable_session(&first, &second).is_err());
    }

    #[test]
    fn scoped_kernel_drive_does_not_survive_identity_or_mount_change() {
        use crate::removable_storage_kernel::parse_mountinfo;
        use crate::removable_storage_kernel_device::{
            KernelBlockIdentity, KernelDriveGroupEvidence,
        };
        let witness = ScopedReadOnlyKernelDrive {
            read: DriveRead {
                mounted: None,
                began: Duration::from_secs(1),
                ended: Duration::from_secs(2),
                namespace: crate::removable_storage_namespace::MountNamespaceIdentity {
                    device: 1,
                    inode: 2,
                },
            },
            session: ReadOnlySessionScope {
                logind_unique_owner: ":1.5".into(),
                bus_guid: "1".repeat(32),
                leader: 42,
                epoch: test_epoch("c2", 1000, 42),
                seat_id: "seat0".into(),
            },
            inventory: ReadOnlyStorageInventory {
                unique_owner: ":1.42".into(),
                drives: Vec::new(),
                blocks: Vec::new(),
            },
            kernel_mount: parse_mountinfo("").unwrap_or_else(|e| unreachable!("{e}")),
            physical: KernelDriveGroupEvidence {
                nodes: [4; 32],
                selected_drive: "/org/freedesktop/UDisks2/drives/usb".into(),
                sibling_id: "group".into(),
                usb: crate::removable_storage_usb_group::test_attachment(7),
                blocks: vec![KernelBlockIdentity {
                    block_path: "usb".into(),
                    device_number: 2048,
                    disk_sequence: 42,
                    canonical_sysfs: "/sys/devices/pci/block/sdb".into(),
                    physical_parent: "/sys/devices/pci/block/sdb".into(),
                    mounted_as_root: false,
                    swap_in_use: false,
                    has_holders: false,
                }],
            },
        };
        assert!(require_stable_scoped_kernel_drive(&witness, &witness).is_ok());
        let mut changed = witness.clone();
        changed.session.seat_id = "seat1".into();
        assert!(require_stable_scoped_kernel_drive(&witness, &changed).is_err());
        changed = witness.clone();
        changed.inventory.unique_owner = ":1.43".into();
        assert!(require_stable_scoped_kernel_drive(&witness, &changed).is_err());
        changed = witness.clone();
        changed.physical.blocks[0].disk_sequence = 43;
        assert!(require_stable_scoped_kernel_drive(&witness, &changed).is_err());
        changed = witness.clone();
        changed.kernel_mount =
            parse_mountinfo("34 25 8:0 / /run/media/test rw - ext4 /dev/sdb rw\n")
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(require_stable_scoped_kernel_drive(&witness, &changed).is_err());
    }

    #[test]
    fn storage_windows_reject_zero_budget_and_clock_reversal() {
        assert!(StorageWindow::before(Instant::now()).is_err());
        let mut expired = StorageWindow::start().unwrap_or_else(|e| unreachable!("{e}"));
        expired.deadline = Some(Instant::now());
        assert!(expired.remaining().is_err());
        let mut window = StorageWindow::start().unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            window
                .expired(Duration::ZERO)
                .unwrap_or_else(|e| unreachable!("{e}"))
        );
        window.began = Duration::MAX;
        assert!(
            window
                .expired(TOTAL_BUDGET)
                .unwrap_or_else(|e| unreachable!("{e}"))
        );
        window.began = Duration::ZERO;
        assert!(
            window
                .expired(Duration::MAX)
                .unwrap_or_else(|e| unreachable!("{e}"))
        );
    }

    #[test]
    fn storage_readback_rejects_overlap_expiry_and_namespace_replacement() {
        let sample = |start, end| DriveRead {
            mounted: None,
            began: Duration::from_secs(start),
            ended: Duration::from_secs(end),
            namespace: crate::removable_storage_namespace::MountNamespaceIdentity {
                device: 1,
                inode: 2,
            },
        };
        let now = Duration::from_secs(10);
        let before = sample(3, 5);
        assert!(sample(6, 9).follows(&before, now));
        for (old, new) in [
            (sample(3, 5), sample(5, 6)),
            (sample(2, 4), sample(5, 9)),
            (sample(1, 2), sample(2, 9)),
            (sample(0, 1), sample(4, 5)),
            (sample(1, 9), sample(10, 10)),
            (sample(1, 2), sample(3, 11)),
            (sample(2, 1), sample(4, 6)),
            (sample(1, 3), sample(6, 4)),
        ] {
            assert!(!new.follows(&old, now));
        }
        let mut next = sample(6, 8);
        next.namespace.inode += 1;
        assert!(!next.follows(&before, now));
        assert!(!sample(6, 9).follows(&before, Duration::from_secs(14)));
    }

    #[test]
    fn owner_and_paths_are_canonical() {
        assert!(valid_owner(":1.42"));
        assert!(!valid_owner("org.freedesktop.UDisks2"));
        assert!(!object_path(
            "/org/freedesktop/UDisks2/drives/../disk",
            "/org/freedesktop/UDisks2/drives/"
        ));
        assert!(decode("not-owner".into(), HashMap::new()).is_err());
    }

    #[test]
    fn rejects_changed_owner_or_media_between_native_observations() {
        let stable = ReadOnlyStorageInventory {
            unique_owner: ":1.42".into(),
            drives: Vec::new(),
            blocks: Vec::new(),
        };
        assert!(require_stable_inventory(&stable, &stable).is_ok());
        let mut changed = stable.clone();
        changed.unique_owner = ":1.43".into();
        assert!(require_stable_inventory(&stable, &changed).is_err());
        changed = stable.clone();
        changed.drives.push(ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/usb1".into(),
            removable: true,
            media_available: true,
            ejectable: false,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "usb-group-1".into(),
        });
        assert!(require_stable_inventory(&stable, &changed).is_err());
    }

    #[test]
    fn partition_parent_must_be_present_and_exact() {
        let mut blocks = vec![ReadOnlyBlock {
            extent: BlockExtent {
                size: 4096,
                offset: Some(4096),
                read_only: false,
            },
            content_identity: Some([9; 32]),
            path: "/org/freedesktop/UDisks2/block_devices/sdb1".into(),
            drive: None,
            device_number: 2050,
            hint_system: false,
            hint_ignore: false,
            crypto_backing_device: None,
            mdraid: None,
            mdraid_member: None,
            partition_table: Some("/org/freedesktop/UDisks2/block_devices/sdb".into()),
            mount_points: Vec::new(),
            filesystem_type: Some(DirectFilesystem::Ext4),
            has_filesystem: true,
            partition_number: Some(1),
        }];
        assert!(resolve_block_ancestry(&mut blocks, &[]).is_err());
        blocks.push(ReadOnlyBlock {
            extent: BlockExtent {
                size: 1048576,
                offset: None,
                read_only: false,
            },
            content_identity: Some([9; 32]),
            path: "/org/freedesktop/UDisks2/block_devices/sdb".into(),
            drive: Some("/org/freedesktop/UDisks2/drives/usb1".into()),
            device_number: 2048,
            hint_system: false,
            hint_ignore: false,
            crypto_backing_device: None,
            mdraid: None,
            mdraid_member: None,
            partition_table: None,
            mount_points: Vec::new(),
            filesystem_type: None,
            has_filesystem: false,
            partition_number: None,
        });
        let drives = vec![ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/usb1".into(),
            removable: true,
            media_available: true,
            ejectable: true,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "physical-group-1".into(),
        }];
        assert!(resolve_block_ancestry(&mut blocks, &drives).is_ok());
        assert_eq!(blocks[0].drive.as_deref(), Some(drives[0].path.as_str()));
        let mut sibling = blocks[0].clone();
        sibling.device_number += 1;
        sibling.path.push('2');
        sibling.partition_number = Some(2);
        let valid = |b: &ReadOnlyBlock| extent::non_overlapping(&[&blocks[0], &blocks[1], b]);
        for offset in [
            None,
            Some(0),
            Some(4096),
            Some(7680),
            Some(8193),
            Some(1048576),
            Some(u64::MAX - 511),
        ] {
            sibling.extent.offset = offset;
            assert!(!valid(&sibling));
        }
        sibling.extent.offset = Some(8192);
        assert!(valid(&sibling));
        sibling.partition_number = Some(1);
        assert!(!valid(&sibling));
    }

    #[test]
    fn read_only_group_does_not_ignore_mounted_or_foreign_siblings() {
        let mut inventory = ReadOnlyStorageInventory {
            unique_owner: ":1.42".into(),
            drives: vec![ReadOnlyDrive {
                media_detected: 17,
                path: "/org/freedesktop/UDisks2/drives/a".into(),
                removable: true,
                media_available: true,
                ejectable: true,
                can_power_off: true,
                seat: "seat0".into(),
                connection_bus: "usb".into(),
                sibling_id: "physical-group-1".into(),
            }],
            blocks: vec![ReadOnlyBlock {
                extent: BlockExtent {
                    size: 1048576,
                    offset: None,
                    read_only: false,
                },
                content_identity: Some([9; 32]),
                path: "/org/freedesktop/UDisks2/block_devices/sda1".into(),
                drive: Some("/org/freedesktop/UDisks2/drives/a".into()),
                device_number: 2049,
                hint_system: false,
                hint_ignore: false,
                crypto_backing_device: None,
                mdraid: None,
                mdraid_member: None,
                partition_table: None,
                mount_points: Vec::new(),
                filesystem_type: Some(DirectFilesystem::Ext4),
                has_filesystem: true,
                partition_number: None,
            }],
        };
        assert_eq!(
            review_read_only_drive_group(&inventory, "seat0", &inventory.drives[0].path),
            Ok(1)
        );
        inventory.blocks[0]
            .mount_points
            .push("/run/media/usb".into());
        assert_eq!(
            review_read_only_drive_group(&inventory, "seat0", &inventory.drives[0].path),
            Err(NativeStorageSafetyError::MountedOrUnsafeSibling)
        );
        inventory.blocks[0].mount_points.clear();
        let mut second_drive = inventory.drives[0].clone();
        second_drive.path = "/org/freedesktop/UDisks2/drives/b".into();
        second_drive.seat = "seat1".into();
        inventory.drives.push(second_drive);
        assert_eq!(
            review_read_only_drive_group(&inventory, "seat0", &inventory.drives[0].path),
            Err(NativeStorageSafetyError::UnprovenSiblingGroup)
        );
        inventory.drives[1].seat = "seat0".into();
        // Once the second sibling's block is accounted for, the protected
        // system media on the first drive must still block the entire group.
        let mut other_block = inventory.blocks[0].clone();
        other_block.path = "/org/freedesktop/UDisks2/block_devices/sdb1".into();
        other_block.drive = Some(inventory.drives[1].path.clone());
        other_block.device_number = 2050;
        inventory.blocks.push(other_block);
        let review = |inventory: &ReadOnlyStorageInventory| {
            review_read_only_drive_group(inventory, "seat0", &inventory.drives[0].path)
        };
        assert_eq!(review(&inventory), Ok(2));
        let content = inventory.blocks[1].content_identity.take();
        assert_eq!(
            review(&inventory),
            Err(NativeStorageSafetyError::MountedOrUnsafeSibling)
        );
        inventory.blocks[1].content_identity = content;
        inventory.drives[1].removable = false;
        assert_eq!(
            review(&inventory),
            Err(NativeStorageSafetyError::UnprovenSiblingGroup)
        );
        inventory.drives[1].removable = true;
        inventory.drives[1].media_available = false;
        assert_eq!(
            review(&inventory),
            Err(NativeStorageSafetyError::UnprovenSiblingGroup)
        );
        inventory.drives[1].media_available = true;
        inventory.blocks[0].hint_system = true;
        assert_eq!(
            review_read_only_drive_group(&inventory, "seat0", &inventory.drives[0].path),
            Err(NativeStorageSafetyError::MountedOrUnsafeSibling)
        );
    }

    #[test]
    fn missing_sibling_block_lineage_is_not_safe_for_removal() {
        let inventory_drive = ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/a".into(),
            removable: true,
            media_available: true,
            ejectable: true,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "group-1".into(),
        };
        let mut inventory = ReadOnlyStorageInventory {
            unique_owner: ":1.42".into(),
            drives: vec![inventory_drive.clone()],
            blocks: vec![ReadOnlyBlock {
                extent: BlockExtent {
                    size: 1048576,
                    offset: None,
                    read_only: false,
                },
                content_identity: Some([9; 32]),
                path: "/org/freedesktop/UDisks2/block_devices/sda".into(),
                drive: Some(inventory_drive.path.clone()),
                device_number: 2048,
                hint_system: false,
                hint_ignore: false,
                crypto_backing_device: None,
                mdraid: None,
                mdraid_member: None,
                partition_table: None,
                mount_points: Vec::new(),
                filesystem_type: None,
                has_filesystem: false,
                partition_number: None,
            }],
        };
        let mut second = inventory_drive;
        second.path = "/org/freedesktop/UDisks2/drives/b".into();
        inventory.drives.push(second);
        assert_eq!(
            review_read_only_drive_group(&inventory, "seat0", &inventory.drives[0].path),
            Err(NativeStorageSafetyError::IncompleteTopology)
        );
    }

    #[test]
    fn mountpoints_are_bounded_and_nul_terminated() {
        assert_eq!(
            mount_point(b"/run/media/usb\0").ok().as_deref(),
            Some("/run/media/usb")
        );
        for invalid in [
            b"relative\0".as_slice(),
            b"/tmp/../root\0",
            b"/tmp/unclosed",
            b"/a\nb\0",
            b"/tmp\0internal\0",
        ] {
            assert!(mount_point(invalid).is_err());
        }
    }
}
