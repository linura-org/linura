//! Independent read-only kernel mount namespace evidence for S21-4.
//!
//! Kernel mountinfo can contradict a UDisks2 mount report. A match is
//! *candidate* evidence only: it is relative to this process's mount
//! namespace, not the caller's, does not establish open-file/busy state and
//! is NEVER an authorization, execution or physical-removal permit.

mod mount_identity;
pub(crate) use mount_identity::UNIQUE;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use linura_provider_sdk::ProviderError;

use crate::removable_storage_native::{DirectFilesystem, ReadOnlyBlock, ReadOnlyStorageInventory};

const MAX_MOUNTINFO_BYTES: u64 = 1024 * 1024;
const MAX_MOUNTINFO_ENTRIES: usize = 4096;
const MAX_MOUNT_PATH: usize = 4096;

/// The sampled view belongs exclusively to the observing process's mount
/// namespace. It cannot attest another subject's effective mount namespace.
#[derive(Clone, Eq, PartialEq)]
pub struct KernelMountView {
    mount_points_by_device: BTreeMap<u64, BTreeSet<String>>,
    records: BTreeMap<u64, MountRecord>,
}

// Retain exact equality for the complete bounded row including paths,
// propagation, source and options. Do not retain or print raw mount options.
#[derive(Clone, Eq, PartialEq)]
struct MountRecord {
    parent: u64,
    device: u64,
    point: String,
    whole_root: bool,
    direct_automount: bool,
    anonymous_device: bool,
    private: bool,
    restricted: bool,
    read_only: bool,
    protected_ext4: bool,
    filesystem_type: Option<DirectFilesystem>,
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for KernelMountView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelMountView")
            .field("mounts", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl KernelMountView {
    #[must_use]
    pub(crate) fn generation(&self) -> [u8; 32] {
        self.generation_except(None)
    }

    /// The caller has already checked the target against both representations
    /// and required a single isolated leaf when mounted.
    pub(crate) fn generation_except(&self, device: Option<u64>) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"linura.storage.mount-tree.v1\0");
        for (id, row) in &self.records {
            if Some(row.device) == device {
                continue;
            }
            hash.update(id.to_be_bytes());
            hash.update(row.fingerprint);
        }
        hash.finalize().into()
    }

    #[must_use]
    pub fn mount_points(&self, device: u64) -> Option<&BTreeSet<String>> {
        self.mount_points_by_device.get(&device)
    }

    pub(crate) fn require_complete_tree(&self) -> Result<(), ProviderError> {
        let mut visible = BTreeMap::new();
        for (&id, row) in &self.records {
            if visible.insert(row.point.as_str(), id).is_some() {
                return Err(invalid("ambiguous stacked mount point"));
            }
        }
        self.check_parents(&visible, &BTreeSet::new())
    }

    fn check_parents(
        &self,
        visible: &BTreeMap<&str, u64>,
        covering: &BTreeSet<u64>,
    ) -> Result<(), ProviderError> {
        if !visible.contains_key("/") {
            return Err(invalid("kernel mount namespace has no visible root"));
        }
        for (&id, row) in &self.records {
            if row.point == "/" {
                if row.parent != id && self.records.contains_key(&row.parent) {
                    return Err(invalid(
                        "kernel namespace root has an unexpected mount parent",
                    ));
                }
                continue;
            }
            // Only inventory can supply a covering mount. Its exact lower
            // parent was checked separately, including the matching path.
            if covering.contains(&id) {
                continue;
            }
            // The nearest mounted ancestor must own this path. A later
            // overmount of an intermediate directory can hide a mount
            // while its original row still appears in mountinfo.
            let expected = Path::new(&row.point)
                .ancestors()
                .skip(1)
                .find_map(|p| visible.get(p.to_str()?).copied());
            if expected != Some(row.parent) {
                return Err(invalid("kernel mount tree is incomplete or inconsistent"));
            }
        }
        Ok(())
    }

    // One whole-root leaf, with no propagation group, overmount or
    // nested mounts. This says nothing about mount ownership or open files.
    pub(crate) fn isolated_leaf(&self, device: u64) -> bool {
        let mut rows = self.records.iter().filter(|(_, r)| r.device == device);
        let Some((&id, row)) = rows.next() else {
            return false;
        };
        rows.next().is_none()
            && row.whole_root
            && row.private
            && id != row.parent
            && removable_mount_path(&row.point)
            && !self.records.iter().any(|(&other, child)| {
                other != id
                    && (child.parent == id || Path::new(&child.point).starts_with(&row.point))
            })
    }

    pub(crate) fn corroborates_leaf(&self, block: &ReadOnlyBlock) -> bool {
        block.has_filesystem
            && block.filesystem_type.is_some()
            && self.isolated_leaf(block.device_number)
            && self.records.values().any(|row| {
                row.device == block.device_number
                    && row.restricted
                    && row.filesystem_type == block.filesystem_type
                    && (!block.extent.read_only || row.read_only)
            })
    }

    pub(crate) fn protected_ext4_leaf(&self, block: &ReadOnlyBlock) -> bool {
        self.corroborates_leaf(block)
            && self.records.values().any(|row| {
                row.device == block.device_number
                    && row.protected_ext4
                    && block.mount_points.as_slice() == [row.point.as_str()]
            })
    }

    fn unaffected_matches(&self, other: &Self, device: u64) -> bool {
        self.records
            .iter()
            .filter(|(_, r)| r.device != device)
            .eq(other.records.iter().filter(|(_, r)| r.device != device))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelMountDecision {
    /// All UDisks2 mount states agreed with the sampled local kernel namespace.
    /// Does *not* qualify any mutation or prove the actual Polkit subject.
    CandidateConsistent,
    /// Contradictory or incomplete evidence requires denying the effect.
    Unqualified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelMountReview {
    pub decision: KernelMountDecision,
    pub checked_filesystems: usize,
}

fn invalid(message: &str) -> ProviderError {
    ProviderError::InvalidState(message.into())
}

/// Decode only the octal escapes admitted by the mountinfo pathname format.
/// Literal backslashes and unrecognized encodings are rejected.
fn decode_mount_path(value: &str) -> Result<String, ProviderError> {
    if value.is_empty() || value.len() > MAX_MOUNT_PATH * 4 {
        return Err(invalid("mountinfo path length is invalid"));
    }
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte != b'\\' {
            out.push(byte);
            at += 1;
            continue;
        }
        if bytes.len().saturating_sub(at) < 4 {
            return Err(invalid("mountinfo escape is truncated"));
        }
        let escape = &bytes[at + 1..at + 4];
        let decoded = match escape {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(invalid("mountinfo contains unsupported escape")),
        };
        out.push(decoded);
        at += 4;
    }
    let path = String::from_utf8(out).map_err(|_| invalid("mountinfo path is not UTF-8"))?;
    if !path.starts_with('/')
        || path.len() > MAX_MOUNT_PATH
        || path.contains("//")
        || (path.len() > 1 && path.ends_with('/'))
        || path.bytes().any(|b| b == 0 || b.is_ascii_control())
        || path.split('/').any(|part| part == "." || part == "..")
    {
        return Err(invalid(
            "mountinfo path is not a bounded canonical absolute path",
        ));
    }
    Ok(path)
}

/// Linux's major/minor encoding for dev_t as used by st_rdev. Checked
/// arithmetic ensures oversized or malformed mountinfo numbers fail closed.
fn linux_device_number(major: &str, minor: &str) -> Result<u64, ProviderError> {
    let parse = |value: &str| -> Result<u64, ProviderError> {
        if value.is_empty() || value.len() > 7 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("mountinfo device number is malformed"));
        }
        let number = value
            .parse::<u64>()
            .map_err(|_| invalid("mountinfo device number overflows"))?;
        if number > 0x000f_ffff || number.to_string() != value {
            return Err(invalid("mountinfo device number is unsupported"));
        }
        Ok(number)
    };
    let major = parse(major)?;
    let minor = parse(minor)?;
    Ok(
        ((major & 0xfff) << 8)
            | (minor & 0xff)
            | ((major & !0xfff) << 32)
            | ((minor & !0xff) << 12),
    )
}

/// Parse only bounded native mount records; a malformed line cannot silently
/// drop evidence about a potentially mounted target. Retain mount IDs and
/// parentage for continuity. Neither is sufficient to identify a device.
pub fn parse_mountinfo(source: &str) -> Result<KernelMountView, ProviderError> {
    let table = decode_records(source)?;
    if table.stacked {
        return Err(invalid("ambiguous stacked mount point"));
    }
    Ok(table.view)
}

struct DecodedRecords {
    view: KernelMountView,
    stacked: bool,
}

// A layered inventory can disprove absence. It cannot produce a
// KernelMountView for a managed request, even with a known parent chain.
#[derive(Eq, PartialEq)]
pub(crate) struct InventoryMounts {
    pub(crate) stacked: bool,
    pub(crate) devices: BTreeSet<u64>,
    generation: [u8; 32],
}

pub(crate) fn inventory_mounts(source: &str) -> Result<InventoryMounts, ProviderError> {
    let DecodedRecords { view, stacked } = decode_records(source)?;
    let mut visible = BTreeMap::new();
    let mut covering = BTreeSet::new();
    for (&id, row) in &view.records {
        if let Some(other) = visible.insert(row.point.as_str(), id) {
            let previous = view
                .records
                .get(&other)
                .ok_or_else(|| invalid("missing underlying mount"))?;
            let (top, upper, lower) = if row.parent == other {
                (id, row, previous)
            } else if previous.parent == id {
                (other, previous, row)
            } else {
                return Err(invalid("unrelated mounts share a path"));
            };
            // Only one direct automount and its one covering filesystem.
            // Retain both IDs, devices, flags and fingerprints. The covering
            // mount owns descendants. Hidden children are a contradiction.
            if !lower.direct_automount
                || upper.direct_automount
                || !lower.whole_root
                || !lower.anonymous_device
                || upper.anonymous_device
                || !upper.whole_root
                || upper.point == "/"
                || upper.device == lower.device
                || !covering.insert(top)
            {
                return Err(invalid("ambiguous inventory mount layers"));
            }
            visible.insert(row.point.as_str(), top);
        }
    }
    view.check_parents(&visible, &covering)?;
    Ok(InventoryMounts {
        stacked,
        generation: view.generation(),
        devices: view.mount_points_by_device.into_keys().collect(),
    })
}

fn decode_records(source: &str) -> Result<DecodedRecords, ProviderError> {
    let mut stacked = false;
    if source.len() as u64 > MAX_MOUNTINFO_BYTES {
        return Err(invalid("mountinfo exceeds its bounded read budget"));
    }
    let mut mount_points_by_device: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    if !source.is_empty() && !source.ends_with('\n') {
        return Err(invalid("truncated mountinfo record"));
    }
    let mut records = BTreeMap::new();
    let mut paths = BTreeSet::new();
    let mut entries = 0;
    for line in source.split_terminator('\n') {
        entries += 1;
        if entries > MAX_MOUNTINFO_ENTRIES {
            return Err(invalid("mountinfo entry count exceeds the bound"));
        }
        if line.bytes().any(|b| b.is_ascii_control()) || line.len() > 65_536 {
            return Err(invalid("invalid kernel mount record"));
        }
        let fields: Vec<_> = line.split(' ').take(65).collect();
        if fields.len() < 10
            || fields[fields.len() - 4] != "-"
            || fields[6..fields.len() - 4].contains(&"-")
            || fields.len() > 64
            || fields.iter().any(|field| field.is_empty())
        {
            return Err(invalid("mountinfo record has invalid structure"));
        }
        let number = |value: &str| {
            value
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0 && n.to_string() == value)
                .ok_or_else(|| invalid("noncanonical mount identifier"))
        };
        let id = number(fields[0])?;
        let parent = number(fields[1])?;
        let (major, minor) = fields[2]
            .split_once(':')
            .ok_or_else(|| invalid("mountinfo device field lacks a separator"))?;
        let device = linux_device_number(major, minor)?;
        let root = decode_mount_path(fields[3])?;
        let mount_path = decode_mount_path(fields[4])?;
        // Never collapse stacked mounts, including repeated mounts of the
        // same device on the same path, into one apparently safe entry.
        stacked |= !paths.insert(mount_path.clone());
        let row = MountRecord {
            parent,
            device,
            point: mount_path.clone(),
            whole_root: root == "/",
            anonymous_device: major == "0",
            direct_automount: fields[fields.len() - 3] == "autofs"
                && fields[fields.len() - 2] == "systemd-1"
                && fields[fields.len() - 1].split(',').any(|v| v == "direct"),
            private: fields.len() == 10,
            restricted: mount_identity::restricted(fields[5]),
            read_only: fields[5].split(',').any(|value| value == "ro"),
            // Pinned Arch ext4 emits norecovery for noload. Check the
            // per-mount and superblock flags independently. A read-only
            // bind of a writable superblock cannot satisfy the profile.
            protected_ext4: fields[5] == "ro,nosuid,nodev,noexec,relatime"
                && fields[fields.len() - 3] == "ext4"
                && fields[fields.len() - 1] == "ro,norecovery,errors=remount-ro",
            filesystem_type: DirectFilesystem::parse(fields[fields.len() - 3]),
            fingerprint: Sha256::digest(line.as_bytes()).into(),
        };
        if records.insert(id, row).is_some() {
            return Err(invalid("duplicate mount identifier"));
        }
        mount_points_by_device
            .entry(device)
            .or_default()
            .insert(mount_path);
    }
    Ok(DecodedRecords {
        stacked,
        view: KernelMountView {
            records,
            mount_points_by_device,
        },
    })
}

pub fn sample_kernel_mountinfo() -> Result<KernelMountView, ProviderError> {
    let file = File::open("/proc/thread-self/mountinfo")
        .map_err(|_| ProviderError::Unavailable("native mountinfo unavailable".into()))?;
    let mut bytes = Vec::new();
    file.take(MAX_MOUNTINFO_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ProviderError::Unavailable("cannot read kernel mount state".into()))?;
    if bytes.len() as u64 > MAX_MOUNTINFO_BYTES {
        return Err(invalid("native mountinfo exceeded its byte budget"));
    }
    let source = String::from_utf8(bytes).map_err(|_| invalid("mountinfo is not UTF-8"))?;
    let view = parse_mountinfo(&source)?;
    view.require_complete_tree()?;
    Ok(view)
}

/// Even a matching observation is not a safety permit. Native application
/// must separately prove mount namespace equality with the actual target,
/// protected system-media lineage and open-file/busy state, then independently
/// verify after an authorized effect. This check only detects contradictions.
pub fn review_udisks_kernel_mount_state(
    inventory: &ReadOnlyStorageInventory,
    kernel: &KernelMountView,
) -> KernelMountReview {
    let mut checked = 0;
    for block in &inventory.blocks {
        if !block.has_filesystem {
            if !block.mount_points.is_empty()
                || kernel
                    .mount_points_by_device
                    .contains_key(&block.device_number)
            {
                return KernelMountReview {
                    decision: KernelMountDecision::Unqualified,
                    checked_filesystems: checked,
                };
            }
            continue;
        }
        checked += 1;
        let reported: BTreeSet<_> = block.mount_points.iter().cloned().collect();
        let native = kernel
            .mount_points_by_device
            .get(&block.device_number)
            .cloned()
            .unwrap_or_default();
        // A superset also fails: another bind mount could remain after
        // the primary UDisks2 mount disappears.
        if reported.len() != block.mount_points.len() || reported != native {
            return KernelMountReview {
                decision: KernelMountDecision::Unqualified,
                checked_filesystems: checked,
            };
        }
    }
    KernelMountReview {
        decision: KernelMountDecision::CandidateConsistent,
        checked_filesystems: checked,
    }
}

// Only the bounded removable-media tree is in scope. This check is not
// evidence of mount ownership or permission to unmount a filesystem.
pub(crate) fn removable_mount_path(path: &str) -> bool {
    path.len() <= MAX_MOUNT_PATH
        && path.strip_prefix("/run/media/").is_some_and(|tail| {
            tail.split('/').all(|part| {
                !matches!(part, "" | "." | "..") && !part.bytes().any(|b| b.is_ascii_control())
            })
        })
}

/// A strictly non-authorizing, dual-source postcondition review. The
/// executor reply is not an input and cannot turn indeterminate into success.
/// Both native snapshots and independently sampled kernel mount namespaces
/// are required; this function alone cannot establish their provenance,
/// physical device generation, the calling principal or chronological order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateMountPostcondition {
    ConsistentCandidate,
    Indeterminate,
    NotApplicable,
}

pub fn review_native_mount_transition(
    action: crate::removable_storage::StorageAction,
    target_block: &str,
    expected_seat: &str,
    before: &ReadOnlyStorageInventory,
    before_kernel: &KernelMountView,
    after: &ReadOnlyStorageInventory,
    after_kernel: &KernelMountView,
) -> CandidateMountPostcondition {
    use crate::removable_storage::StorageAction;
    if !matches!(action, StorageAction::Mount | StorageAction::Unmount) {
        return CandidateMountPostcondition::NotApplicable;
    }
    if before_kernel.require_complete_tree().is_err()
        || after_kernel.require_complete_tree().is_err()
        || before.unique_owner != after.unique_owner
        || before.drives != after.drives
        || before.blocks.len() != after.blocks.len()
        || expected_seat.is_empty()
        || review_udisks_kernel_mount_state(before, before_kernel).decision
            != KernelMountDecision::CandidateConsistent
        || review_udisks_kernel_mount_state(after, after_kernel).decision
            != KernelMountDecision::CandidateConsistent
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    let mut normalized = after.clone();
    let Some(original_target) = before
        .blocks
        .iter()
        .find(|block| block.path == target_block)
    else {
        return CandidateMountPostcondition::Indeterminate;
    };
    if !original_target.has_filesystem
        || original_target.hint_system
        || original_target.hint_ignore
        || original_target.crypto_backing_device.is_some()
        || original_target.mdraid.is_some()
        || original_target.mdraid_member.is_some()
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    let Some(drive_path) = original_target.drive.as_deref() else {
        return CandidateMountPostcondition::Indeterminate;
    };
    let Some(drive) = before.drives.iter().find(|drive| drive.path == drive_path) else {
        return CandidateMountPostcondition::Indeterminate;
    };
    if !drive.removable
        || !drive.media_available
        || drive.connection_bus != "usb"
        || drive.seat != expected_seat
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    let Some(observed_target) = normalized
        .blocks
        .iter_mut()
        .find(|block| block.path == target_block)
    else {
        return CandidateMountPostcondition::Indeterminate;
    };
    let desired = match action {
        StorageAction::Mount => {
            original_target.mount_points.is_empty() && observed_target.mount_points.len() == 1
        }
        StorageAction::Unmount => {
            original_target.mount_points.len() == 1 && observed_target.mount_points.is_empty()
        }
        StorageAction::Eject | StorageAction::PowerOff => false,
    };
    if !desired
        || !original_target
            .mount_points
            .iter()
            .chain(&observed_target.mount_points)
            .all(|path| removable_mount_path(path))
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    observed_target
        .mount_points
        .clone_from(&original_target.mount_points);
    // Other volumes, drives, identities and mounted siblings must not change
    // as a side effect, even if the requested target's mount state matches.
    let device = original_target.device_number;
    let mounted = if action == StorageAction::Mount {
        after_kernel
    } else {
        before_kernel
    };
    if normalized != *before
        || !mounted.corroborates_leaf(original_target)
        || !before_kernel.unaffected_matches(after_kernel, device)
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    CandidateMountPostcondition::ConsistentCandidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::removable_storage_native::{ReadOnlyBlock, ReadOnlyStorageInventory};

    const ROOT: &str = "25 1 8:16 / / rw - ext4 /dev/sdb rw\n";
    const TARGET: &str = "34 25 8:1 / /run/media/user/usb rw,nodev,nosuid - ext4 /dev/sdb1 rw\n";
    fn filesystem(mount_points: &[&str]) -> ReadOnlyStorageInventory {
        ReadOnlyStorageInventory {
            unique_owner: ":1.42".into(),
            drives: Vec::new(),
            blocks: vec![ReadOnlyBlock {
                extent: crate::removable_storage_native::BlockExtent {
                    size: 1048576,
                    offset: None,
                    read_only: false,
                },
                content_identity: Some([9; 32]),
                path: "/org/freedesktop/UDisks2/block_devices/sdb1".into(),
                drive: None,
                device_number: 2049,
                hint_system: false,
                hint_ignore: false,
                crypto_backing_device: None,
                mdraid: None,
                mdraid_member: None,
                partition_table: None,
                mount_points: mount_points.iter().map(|s| (*s).into()).collect(),
                filesystem_type: Some(DirectFilesystem::Ext4),
                has_filesystem: true,
                partition_number: None,
            }],
        }
    }

    #[test]
    fn parses_linux_device_and_canonical_mountinfo_paths() {
        let kernel = parse_mountinfo(
            "34 25 8:1 / /run/media/user/usb\\040disk rw,nosuid - vfat /dev/sdb1 rw\n",
        )
        .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(
            kernel
                .mount_points_by_device
                .get(&2049)
                .unwrap_or_else(|| unreachable!("missing test device")),
            &BTreeSet::from(["/run/media/user/usb disk".into()])
        );
        assert_eq!(linux_device_number("8", "1"), Ok(2049));
        assert!(linux_device_number("1048576", "0").is_err());
    }

    #[test]
    fn rejects_truncated_traversal_and_malformed_mount_records() {
        for line in [
            "34 25 8:1 / /tmp/../root rw - ext4 /dev/sdb1 rw\n",
            "34 25 8:1 / /tmp/\\777bad rw - ext4 /dev/sdb1 rw\n",
            "34 25 8:1 / /tmp/x rw - ext4 /dev/sdb1 rw\r\n",
            "34 25 8:1 / relative rw - ext4 /dev/sdb1 rw\n",
            "34 25 8:1 / /tmp/x rw ext4 /dev/sdb1 rw\n",
            "34 25 8:x / /tmp/x rw - ext4 /dev/sdb1 rw\n",
            "34 25 8:1 / /tmp/\\040\\012 rw - ext4 /dev/sdb1 rw\n",
        ] {
            assert!(parse_mountinfo(line).is_err(), "{line}");
        }
    }

    #[test]
    fn inventory_preserves_direct_automount_layers_but_dispatch_still_refuses_them()
    -> Result<(), ProviderError> {
        let root = "39 23 0:24 / / rw - btrfs /dev/vda3 rw\n";
        let trigger = "58 39 0:44 / /efi rw shared:83 - autofs systemd-1 rw,direct,pipe_ino=12\n";
        let efi = "316 58 254:2 / /efi rw,nosuid,nodev shared:364 - vfat /dev/vda2 rw\n";
        let full = format!("{root}{trigger}{efi}");
        let snapshot = inventory_mounts(&full)?;
        assert!(snapshot.stacked);
        assert!(snapshot.devices.contains(&44));
        assert!(snapshot.devices.contains(&65026));
        assert!(parse_mountinfo(&full).is_err());
        assert!(decode_records(&full)?.view.require_complete_tree().is_err());
        assert!(inventory_mounts(&format!("{efi}{root}{trigger}"))? == snapshot);
        for changed in [
            full.replace("316 ", "317 "),
            full.replace("pipe_ino=12", "pipe_ino=23"),
        ] {
            assert!(inventory_mounts(&changed)? != snapshot);
        }
        for bad in [
            full.replace("316 58", "316 39"),
            full.replace("direct", "indirect"),
            full.replace("systemd-1", "other"),
            full.replace("0:44", "8:1"),
            full.replace("254:2 / ", "254:2 /sub "),
            format!("{full}900 58 8:1 / /efi/hidden rw - ext4 /dev/sda1 rw\n"),
            format!("{full}900 316 8:1 / /efi rw - ext4 /dev/sda1 rw\n"),
        ] {
            assert!(inventory_mounts(&bad).is_err());
            assert!(parse_mountinfo(&bad).is_err());
        }
        assert!(!inventory_mounts(&format!("{root}{trigger}"))?.stacked);
        Ok(())
    }

    #[test]
    fn stacked_duplicate_or_omitted_mount_evidence_is_never_collapsed() {
        let line = "34 25 8:1 / /run/media/usb rw - vfat /dev/sdb1 rw\n";
        for second in [
            line.to_string(),
            line.replace("34 ", "35 "),
            line.replace("34 25 8:1", "35 25 8:2"),
            line.replace("usb", "alias"),
        ] {
            assert!(parse_mountinfo(&format!("{line}{second}")).is_err());
        }
        assert!(parse_mountinfo(line.trim_end()).is_err());
        let kernel = parse_mountinfo(line).unwrap_or_else(|e| unreachable!("{e}"));
        let mut inventory = filesystem(&[]);
        inventory.blocks[0].has_filesystem = false;
        assert_eq!(
            review_udisks_kernel_mount_state(&inventory, &kernel).decision,
            KernelMountDecision::Unqualified
        );
        assert_eq!(
            review_udisks_kernel_mount_state(
                &filesystem(&["/run/media/usb", "/run/media/usb"]),
                &kernel
            )
            .decision,
            KernelMountDecision::Unqualified
        );
    }

    #[test]
    fn system_and_ambiguous_mount_paths_fail_closed() {
        for path in [
            "/",
            "/boot",
            "/boot/efi",
            "/home",
            "/var",
            "/usr",
            "/run/media/",
            "/run/media/../system",
            "/run/media//disk",
            "/run/media2/home",
        ] {
            assert!(!removable_mount_path(path), "{path}");
        }
        assert!(removable_mount_path("/run/media/user/external disk"));
    }

    #[test]
    fn unmount_is_not_consistent_when_kernel_still_has_a_mount() {
        let kernel = parse_mountinfo("34 25 8:1 / /run/media/usb rw - vfat /dev/sdb1 rw\n")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(
            review_udisks_kernel_mount_state(&filesystem(&[]), &kernel).decision,
            KernelMountDecision::Unqualified
        );
        assert_eq!(
            review_udisks_kernel_mount_state(&filesystem(&["/run/media/usb"]), &kernel).decision,
            KernelMountDecision::CandidateConsistent
        );
    }

    #[test]
    fn bind_mounted_sibling_path_or_wrong_device_never_qualifies() {
        let kernel = parse_mountinfo(
            "34 25 8:1 / /run/media/usb rw - vfat /dev/sdb1 rw\n\
             35 25 8:1 / /run/media/usb-mirror rw - vfat /dev/sdb1 rw\n",
        )
        .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(
            review_udisks_kernel_mount_state(&filesystem(&["/run/media/usb"]), &kernel).decision,
            KernelMountDecision::Unqualified
        );
        let kernel = parse_mountinfo("34 25 8:2 / /run/media/usb rw - vfat /dev/sdb2 rw\n")
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(
            review_udisks_kernel_mount_state(&filesystem(&["/run/media/usb"]), &kernel).decision,
            KernelMountDecision::Unqualified
        );
    }

    #[test]
    fn postcondition_requires_both_native_and_kernel_state_to_agree() {
        use crate::removable_storage::StorageAction;
        use crate::removable_storage_native::ReadOnlyDrive;
        let mut initial = filesystem(&[]);
        initial.drives.push(ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/usb".into(),
            removable: true,
            media_available: true,
            ejectable: true,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "group-1".into(),
        });
        initial.blocks[0].drive = Some(initial.drives[0].path.clone());
        let mut next = initial.clone();
        next.blocks[0].mount_points = vec!["/run/media/user/usb".into()];
        let empty = parse_mountinfo(ROOT).unwrap_or_else(|error| unreachable!("{error}"));
        let mounted = parse_mountinfo(&format!("{ROOT}{TARGET}"))
            .unwrap_or_else(|error| unreachable!("{error}"));
        let target = initial.blocks[0].path.as_str();
        for bad in [
            TARGET.replace("ext4", "vfat"),
            TARGET.replace("ext4", "fuseblk"),
            TARGET.replace(",nodev", ""),
            TARGET.replace(",nosuid", ""),
        ] {
            let mismatch =
                parse_mountinfo(&format!("{ROOT}{bad}")).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(
                review_native_mount_transition(
                    StorageAction::Mount,
                    target,
                    "seat0",
                    &initial,
                    &empty,
                    &next,
                    &mismatch
                ),
                CandidateMountPostcondition::Indeterminate
            );
        }
        let mut protected = initial.blocks[0].clone();
        protected.extent.read_only = true;
        assert!(!mounted.corroborates_leaf(&protected));
        let read_only =
            parse_mountinfo(&format!("{ROOT}{}", TARGET.replace("rw,nodev", "ro,nodev")))
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(read_only.corroborates_leaf(&protected));
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat0",
                &initial,
                &empty,
                &next,
                &mounted
            ),
            CandidateMountPostcondition::ConsistentCandidate
        );
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Unmount,
                target,
                "seat0",
                &next,
                &mounted,
                &initial,
                &empty
            ),
            CandidateMountPostcondition::ConsistentCandidate
        );
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat0",
                &initial,
                &empty,
                &next,
                &empty
            ),
            CandidateMountPostcondition::Indeterminate
        );
        assert_eq!(
            review_native_mount_transition(
                StorageAction::PowerOff,
                target,
                "seat0",
                &initial,
                &empty,
                &next,
                &mounted
            ),
            CandidateMountPostcondition::NotApplicable
        );
        let mut changed = next.clone();
        changed.unique_owner = ":1.99".into();
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat0",
                &initial,
                &empty,
                &changed,
                &mounted
            ),
            CandidateMountPostcondition::Indeterminate
        );
        let mut changed = next.clone();
        changed.blocks[0].device_number = 4097;
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat0",
                &initial,
                &empty,
                &changed,
                &mounted
            ),
            CandidateMountPostcondition::Indeterminate
        );
    }

    #[test]
    fn postcondition_rejects_foreign_seat_and_collateral_mount_changes() {
        use crate::removable_storage::StorageAction;
        use crate::removable_storage_native::ReadOnlyDrive;
        let mut initial = filesystem(&[]);
        initial.drives.push(ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/usb".into(),
            removable: true,
            media_available: true,
            ejectable: true,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "group-1".into(),
        });
        initial.blocks[0].drive = Some(initial.drives[0].path.clone());
        let mut next = initial.clone();
        next.blocks[0].mount_points = vec!["/run/media/user/usb".into()];
        let initial_kernel = parse_mountinfo(ROOT).unwrap_or_else(|error| unreachable!("{error}"));
        let next_kernel = parse_mountinfo(&format!("{ROOT}{TARGET}"))
            .unwrap_or_else(|error| unreachable!("{error}"));
        let target = initial.blocks[0].path.as_str();
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat1",
                &initial,
                &initial_kernel,
                &next,
                &next_kernel
            ),
            CandidateMountPostcondition::Indeterminate
        );
        next.drives[0].sibling_id = "group-replacement".into();
        assert_eq!(
            review_native_mount_transition(
                StorageAction::Mount,
                target,
                "seat0",
                &initial,
                &initial_kernel,
                &next,
                &next_kernel
            ),
            CandidateMountPostcondition::Indeterminate
        );
    }

    #[test]
    fn mount_tree_requires_a_visible_root_and_strict_parentage() {
        let read = |s: &str| parse_mountinfo(s).unwrap_or_else(|e| unreachable!("{e}"));
        for bad in [
            String::new(),
            TARGET.to_owned(),
            format!("{ROOT}15 25 0:12 / /run rw - tmpfs tmpfs rw\n{TARGET}"),
            format!("{ROOT}{}", TARGET.replace("34 25", "34 34")),
            format!("{ROOT}{}", TARGET.replace("34 25", "34 24")),
            format!(
                "{ROOT}15 25 0:12 / /elsewhere rw - tmpfs tmpfs rw\n{}",
                TARGET.replace("34 25", "34 15")
            ),
        ] {
            assert!(read(&bad).require_complete_tree().is_err());
        }
        let tree = read(&format!("{ROOT}{TARGET}"));
        assert!(tree.require_complete_tree().is_ok());
        let nested = read(&format!(
            "{ROOT}15 25 0:12 / /run rw - tmpfs tmpfs rw\n{}",
            TARGET.replace("34 25", "34 15")
        ));
        assert!(nested.require_complete_tree().is_ok());
        assert!(tree.isolated_leaf(2049));
        assert_eq!(tree, read(&format!("{TARGET}{ROOT}")));
        for changed in [
            TARGET.replace("34 25", "35 25"),
            TARGET.replace("rw,nodev", "ro,nodev"),
            TARGET.replace("/dev/sdb1", "/dev/other"),
            TARGET.replace("ext4", "vfat"),
            TARGET.replace(" / /run", " /subtree /run"),
            TARGET.replace("nosuid -", "nosuid shared:19 -"),
        ] {
            let replaced = read(&format!("{ROOT}{changed}"));
            assert_ne!(tree, replaced);
            assert!(!tree.unaffected_matches(&replaced, 2050));
        }
        assert!(!format!("{tree:?}").contains("sdb1"));
    }

    #[test]
    fn rejects_bind_root_propagation_children_and_same_path_collateral_replacement() {
        use crate::removable_storage::StorageAction;
        use crate::removable_storage_native::ReadOnlyDrive;
        let mut initial = filesystem(&[]);
        initial.drives.push(ReadOnlyDrive {
            media_detected: 17,
            path: "/org/freedesktop/UDisks2/drives/usb".into(),
            removable: true,
            media_available: true,
            ejectable: true,
            can_power_off: true,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "group-1".into(),
        });
        initial.blocks[0].drive = Some(initial.drives[0].path.clone());
        let target = &initial.blocks[0].path;
        let mut mounted = initial.clone();
        mounted.blocks[0].mount_points = vec!["/run/media/user/usb".into()];
        let read = |s: &str| parse_mountinfo(s).unwrap_or_else(|e| unreachable!("{e}"));
        let empty = read(ROOT);
        for bad in [
            format!("{ROOT}{}", TARGET.replace(" / /run", " /subtree /run")),
            format!("{ROOT}{}", TARGET.replace("nosuid -", "nosuid shared:9 -")),
            format!("{ROOT}{TARGET}36 34 0:18 / /run/media/user/usb/nested rw - tmpfs tmpfs rw\n"),
            format!("{}{TARGET}", ROOT.replace("rw -", "ro -")),
            format!(
                "{}{}",
                ROOT.replace("25 1", "24 1"),
                TARGET.replace("34 25", "34 24")
            ),
            format!("{}{TARGET}", ROOT.replace("/dev/sdb", "/dev/other")),
        ] {
            let changed = read(&bad);
            assert_eq!(
                review_native_mount_transition(
                    StorageAction::Mount,
                    target,
                    "seat0",
                    &initial,
                    &empty,
                    &mounted,
                    &changed
                ),
                CandidateMountPostcondition::Indeterminate
            );
            assert_eq!(
                review_native_mount_transition(
                    StorageAction::Unmount,
                    target,
                    "seat0",
                    &mounted,
                    &changed,
                    &initial,
                    &empty
                ),
                CandidateMountPostcondition::Indeterminate
            );
        }
    }

    #[test]
    fn oversized_or_unknown_kernel_data_fails_closed() {
        assert!(parse_mountinfo(&"x".repeat((MAX_MOUNTINFO_BYTES + 1) as usize)).is_err());
        assert!(parse_mountinfo("malformed").is_err());
    }
}
