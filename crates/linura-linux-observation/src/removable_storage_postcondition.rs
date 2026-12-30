//! Independent *candidate* post-effect reads for S21-4 mount/unmount.
//!
//! This observer cannot verify a physical eject or power-off. An executor
//! reply is never inspected, and a matching native state is not a durable
//! Control verification disposition, original-session grant, or commit.

use linura_provider_sdk::ProviderError;

use crate::removable_storage::StorageAction;
use crate::removable_storage_kernel::{
    CandidateMountPostcondition, review_native_mount_transition,
};
use crate::removable_storage_native::{ScopedReadOnlyKernelDrive, observe_scoped_kernel_drive};

/// Correlate two native/kernel snapshots with the exact same physical
/// insertion witness, logind owner and selected target before delegating
/// to the strict mount-only dual-source postcondition checker.
#[must_use]
pub fn review_correlated_mount_outcome(
    action: StorageAction,
    target_block: &str,
    before: &ScopedReadOnlyKernelDrive,
    after: &ScopedReadOnlyKernelDrive,
) -> CandidateMountPostcondition {
    if !matches!(action, StorageAction::Mount | StorageAction::Unmount) {
        return CandidateMountPostcondition::NotApplicable;
    }
    let Ok(now) = crate::removable_storage_native::storage_clock() else {
        return CandidateMountPostcondition::Indeterminate;
    };
    let Some(block) = before
        .inventory
        .blocks
        .iter()
        .find(|block| block.path == target_block)
    else {
        return CandidateMountPostcondition::Indeterminate;
    };
    if !after.read.follows(&before.read, now)
        || !matches!((action, before.read.mounted, after.read.mounted),
            (StorageAction::Mount, None, Some((dev, 1..))) |
            (StorageAction::Unmount, Some((dev, 1..)), None) if dev == block.device_number)
        || before.session != after.session
        || before.physical != after.physical
        || before.inventory.unique_owner != after.inventory.unique_owner
        || block.drive.as_ref() != Some(&before.physical.selected_drive)
        || !before.inventory.drives.iter().any(|d| {
            d.path == before.physical.selected_drive
                && !d.sibling_id.is_empty()
                && d.sibling_id == before.physical.sibling_id
        })
        || before
            .physical
            .blocks
            .iter()
            .any(|b| b.mounted_as_root || b.swap_in_use || b.has_holders || b.disk_sequence == 0)
        || !before
            .physical
            .blocks
            .iter()
            .any(|b| b.block_path == target_block && b.device_number == block.device_number)
    {
        return CandidateMountPostcondition::Indeterminate;
    }
    let outcome = review_native_mount_transition(
        action,
        target_block,
        &before.session.seat_id,
        &before.inventory,
        &before.kernel_mount,
        &after.inventory,
        &after.kernel_mount,
    );
    // Traversing both bounded trees can itself consume the remaining budget.
    match crate::removable_storage_native::storage_clock() {
        Ok(end) if end >= now && after.read.follows(&before.read, end) => outcome,
        _ => CandidateMountPostcondition::Indeterminate,
    }
}

/// Read a fresh native scoped drive and corroborate a prospective mount or
/// unmount effect without inspecting executor results. This is a *candidate*
/// review. Control must separately bind dispatch between the reads and prove the
/// actual original caller's mount namespace, busy writers and a sealed plan.
///
/// Never turn a matching candidate into privileged authorization or a
/// committed transaction; the independent production verifier and durable
/// reconciliation still have to consume qualified provenance.
pub fn observe_candidate_mount_outcome(
    action: StorageAction,
    target_block: &str,
    before: &ScopedReadOnlyKernelDrive,
) -> Result<CandidateMountPostcondition, ProviderError> {
    if !matches!(action, StorageAction::Mount | StorageAction::Unmount) {
        return Ok(CandidateMountPostcondition::NotApplicable);
    }
    let after = observe_scoped_kernel_drive(
        before.session.epoch.session_id(),
        before.session.epoch.uid(),
        &before.physical.selected_drive,
    )?;
    Ok(review_correlated_mount_outcome(
        action,
        target_block,
        before,
        &after,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::removable_storage_kernel::{KernelMountView, parse_mountinfo};

    fn view(source: &str) -> KernelMountView {
        parse_mountinfo(&format!("25 1 8:16 / / rw - ext4 /dev/sdb rw\n{source}"))
            .unwrap_or_else(|e| unreachable!("{e}"))
    }

    const MOUNTED: &str = "34 25 8:1 / /run/media/sample rw,nodev,nosuid - ext4 /dev/sdb1 rw\n";
    use crate::removable_storage_kernel_device::{KernelBlockIdentity, KernelDriveGroupEvidence};
    use crate::removable_storage_native::{
        ReadOnlyBlock, ReadOnlyDrive, ReadOnlySessionScope, ReadOnlyStorageInventory,
    };

    fn before() -> ScopedReadOnlyKernelDrive {
        let drive = "/org/freedesktop/UDisks2/drives/usb1";
        let block = "/org/freedesktop/UDisks2/block_devices/sdb1";
        ScopedReadOnlyKernelDrive {
            read: crate::removable_storage_native::DriveRead {
                mounted: None,
                began: std::time::Duration::from_nanos(1),
                ended: std::time::Duration::from_nanos(2),
                namespace: crate::removable_storage_namespace::MountNamespaceIdentity {
                    device: 1,
                    inode: 2,
                },
            },
            session: ReadOnlySessionScope {
                logind_unique_owner: ":1.3".into(),
                bus_guid: "1".repeat(32),
                leader: 42,
                epoch: crate::removable_storage_native::test_epoch("c1", 1000, 42),
                seat_id: "seat0".into(),
            },
            inventory: ReadOnlyStorageInventory {
                unique_owner: ":1.4".into(),
                drives: vec![ReadOnlyDrive {
                    media_detected: 17,
                    path: drive.into(),
                    removable: true,
                    media_available: true,
                    ejectable: true,
                    can_power_off: true,
                    seat: "seat0".into(),
                    connection_bus: "usb".into(),
                    sibling_id: "usb-group-1".into(),
                }],
                blocks: vec![ReadOnlyBlock {
                    extent: crate::removable_storage_native::BlockExtent {
                        size: 1048576,
                        offset: None,
                        read_only: false,
                    },
                    content_identity: Some([9; 32]),
                    path: block.into(),
                    drive: Some(drive.into()),
                    device_number: 2049,
                    hint_system: false,
                    hint_ignore: false,
                    crypto_backing_device: None,
                    mdraid: None,
                    mdraid_member: None,
                    partition_table: None,
                    mount_points: Vec::new(),
                    filesystem_type: Some(crate::removable_storage_native::DirectFilesystem::Ext4),
                    has_filesystem: true,
                    partition_number: None,
                }],
            },
            kernel_mount: view(""),
            physical: KernelDriveGroupEvidence {
                nodes: [4; 32],
                selected_drive: drive.into(),
                sibling_id: "usb-group-1".into(),
                usb: crate::removable_storage_usb_group::test_attachment(7),
                blocks: vec![KernelBlockIdentity {
                    block_path: block.into(),
                    device_number: 2049,
                    disk_sequence: 3,
                    canonical_sysfs: PathBuf::from("/sys/devices/pci/block/sdb/sdb1"),
                    physical_parent: PathBuf::from("/sys/devices/pci/block/sdb"),
                    mounted_as_root: false,
                    swap_in_use: false,
                    has_holders: false,
                }],
            },
        }
    }

    #[test]
    fn managed_storage_requires_one_protected_ext4_disk_across_both_transitions()
    -> Result<(), ProviderError> {
        let mut idle = before();
        let now = crate::removable_storage_native::storage_clock()?;
        idle.read.began = now - std::time::Duration::from_millis(1);
        idle.read.ended = now;
        let path = idle.inventory.blocks[0].path.clone();
        assert!(idle.read_only_ext4_medium(&path).is_err());
        idle.inventory.blocks[0].extent.read_only = true;
        let medium = idle.read_only_ext4_medium(&path)?;
        assert_eq!(
            medium.to_hex(),
            "2a582d5de70ae1c4c60641e8111bd30cd36e63f296c0ab50e1ceef451f6565b1"
        );
        let mut replacement = idle.clone();
        replacement.physical.blocks[0].disk_sequence += 1;
        assert_ne!(replacement.read_only_ext4_medium(&path)?, medium);
        assert!(idle.read_only_ext4_medium("/other").is_err());
        for fault in 0..7 {
            let mut other = idle.clone();
            match fault {
                0 => other.inventory.blocks[0].partition_number = Some(1),
                1 => other.inventory.blocks[0].extent.offset = Some(512),
                2 => other.inventory.blocks[0].content_identity = None,
                3 => {
                    other.inventory.blocks[0].filesystem_type =
                        Some(crate::removable_storage_native::DirectFilesystem::Vfat)
                }
                4 => other
                    .inventory
                    .blocks
                    .push(idle.inventory.blocks[0].clone()),
                5 => other.physical.blocks.push(idle.physical.blocks[0].clone()),
                _ => other.physical.blocks[0].device_number += 1,
            }
            assert!(other.read_only_ext4_medium(&path).is_err());
        }
        let mut mounted = idle.clone();
        mounted.read.mounted = Some((2049, 6789));
        mounted.inventory.blocks[0].mount_points = vec!["/run/media/sample".into()];
        const ROW: &str = "34 25 8:1 / /run/media/sample ro,nosuid,nodev,noexec,relatime - ext4 /dev/sdb1 ro,norecovery,errors=remount-ro\n";
        mounted.kernel_mount = view(ROW);
        assert_eq!(mounted.read_only_ext4_medium(&path)?, medium);
        for changed in [
            ROW.replacen("ro,", "rw,", 1),
            ROW.replace("ro,norecovery", "rw,norecovery"),
            ROW.replace("norecovery,", ""),
            ROW.replace("errors=remount-ro", "errors=continue"),
            ROW.replace("noexec", "exec"),
            ROW.replace("nosuid", "suid"),
            ROW.replace("nodev", "dev"),
            ROW.replace("noexec", "noexec,exec"),
            ROW.replace("sample", "foreign"),
            ROW.replace("ext4", "vfat"),
            String::new(),
        ] {
            mounted.kernel_mount = view(&changed);
            assert!(mounted.read_only_ext4_medium(&path).is_err());
        }
        idle.kernel_mount = view(ROW);
        assert!(idle.read_only_ext4_medium(&path).is_err());
        Ok(())
    }

    #[test]
    fn cold_storage_recovery_keeps_scope_without_the_original_tree() -> Result<(), ProviderError> {
        use StorageAction::{Eject, Mount, PowerOff, Unmount};
        use std::time::Duration;
        let now = crate::removable_storage_native::storage_clock()?;
        let mut idle = before();
        idle.read.began = now - Duration::from_millis(1);
        idle.read.ended = idle.read.began;
        let target = idle.inventory.blocks[0].path.clone();
        let mounted = |mut sample: ScopedReadOnlyKernelDrive| {
            sample.kernel_mount = view(MOUNTED);
            sample.read.mounted = Some((2049, 6789));
            sample.inventory.blocks[0].mount_points = vec!["/run/media/sample".into()];
            sample
        };
        let active = mounted(idle.clone());
        let mount = idle.filesystem_baseline(Mount, &target)?;
        let unmount = active.filesystem_baseline(Unmount, &target)?;
        assert_ne!(mount, unmount);
        assert!(idle.filesystem_outcome(Mount, &target).is_err());
        assert!(active.filesystem_outcome(Unmount, &target).is_err());
        for method in [Eject, PowerOff] {
            assert!(idle.filesystem_baseline(method, &target).is_err());
            assert!(active.filesystem_outcome(method, &target).is_err());
        }
        let later = |mut drive: ScopedReadOnlyKernelDrive| {
            drive.read.began = now;
            drive.read.ended = now;
            drive
        };
        assert_eq!(
            later(active.clone()).filesystem_readback(Mount, &target, &active)?,
            mount
        );
        assert_eq!(
            later(idle.clone()).filesystem_readback(Unmount, &target, &idle)?,
            unmount
        );
        assert!(active.filesystem_readback(Mount, &target, &active).is_err());

        // Repeated consistent reads of a replacement must not corroborate
        // the transaction merely because its mount point looks right.
        for change in 0..8 {
            let mut other = active.clone();
            match change {
                0 => other.inventory.unique_owner = ":1.9".into(),
                1 => other.physical.blocks[0].disk_sequence += 1,
                2 => other.read.namespace.inode += 1,
                3 => other.inventory.blocks[0].content_identity = Some([37; 32]),
                4 => {
                    other.kernel_mount = view(&format!(
                        "{MOUNTED}36 25 0:44 / /unrelated rw - tmpfs tmpfs rw\n"
                    ))
                }
                5 => {
                    other.session.epoch =
                        crate::removable_storage_native::test_epoch("c1", 1000, 43)
                }
                6 => other.inventory.drives[0].media_detected += 1,
                _ => other.physical.usb = crate::removable_storage_usb_group::test_attachment(8),
            }
            let fresh = later(other.clone());
            assert!(fresh.filesystem_readback(Mount, &target, &active).is_err());
            assert_ne!(fresh.filesystem_readback(Mount, &target, &other)?, mount);
        }
        let mut recycled = later(active.clone());
        recycled.read.mounted = Some((2049, 6790));
        assert!(
            recycled
                .filesystem_readback(Mount, &target, &active)
                .is_err()
        );
        let mut expired = active.clone();
        expired.read.began = now - Duration::from_secs(3);
        assert!(
            later(active.clone())
                .filesystem_readback(Mount, &target, &expired)
                .is_err()
        );

        // A different device's provider state can change with no mountinfo
        // change at all. Even two matching later snapshots must bind it.
        let mut other = idle.clone();
        let mut unrelated = other.inventory.drives[0].clone();
        unrelated.path.push('2');
        unrelated.sibling_id.push('2');
        other.inventory.drives.push(unrelated);
        let baseline = other.filesystem_baseline(Mount, &target)?;
        let mut changed = mounted(other);
        changed.inventory.drives[1].can_power_off = false;
        assert_ne!(
            later(changed.clone()).filesystem_readback(Mount, &target, &changed)?,
            baseline
        );
        changed.inventory.drives[1].sibling_id = changed.physical.sibling_id.clone();
        assert!(changed.filesystem_outcome(Mount, &target).is_err());

        let mut hidden = active.clone();
        hidden.kernel_mount = view(&format!(
            "{MOUNTED}35 34 0:47 / /run/media/sample/child rw - tmpfs tmpfs rw\n"
        ));
        assert!(hidden.filesystem_outcome(Mount, &target).is_err());
        Ok(())
    }

    #[test]
    fn storage_generation_binds_every_native_lifetime_and_target() {
        let mut sample = before();
        let now = crate::removable_storage_native::storage_clock()
            .unwrap_or_else(|e| unreachable!("{e}"));
        sample.read.began = now;
        sample.read.ended = now;
        let target = sample.inventory.blocks[0].path.clone();
        let mount = |sample: &ScopedReadOnlyKernelDrive| {
            sample.candidate_generation(StorageAction::Mount, Some(&target))
        };
        let original = mount(&sample).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(mount(&sample).ok(), Some(original));
        assert!(
            sample
                .candidate_generation(StorageAction::Mount, None)
                .is_err()
        );
        assert!(
            sample
                .candidate_generation(StorageAction::Mount, Some("/other"))
                .is_err()
        );
        assert!(
            sample
                .candidate_generation(StorageAction::Unmount, Some(&target))
                .is_err()
        );
        let eject = sample
            .candidate_generation(StorageAction::Eject, None)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let power = sample
            .candidate_generation(StorageAction::PowerOff, None)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_ne!(power, eject);
        assert_ne!(eject, original);
        for action in [StorageAction::Eject, StorageAction::PowerOff] {
            assert!(sample.candidate_generation(action, Some(&target)).is_err());
        }
        for change in 0..19 {
            let mut other = sample.clone();
            match change {
                0 => other.inventory.unique_owner = ":1.74".into(),
                1 => other.session.bus_guid = "3".repeat(32),
                2 => other.session.logind_unique_owner = ":1.6".into(),
                3 => {
                    other.session.epoch =
                        crate::removable_storage_native::test_epoch("c1", 1000, 43)
                }
                4 => other.session.leader += 1,
                5 => other.read.namespace.inode += 1,
                6 => other.physical.usb = crate::removable_storage_usb_group::test_attachment(8),
                7 => other.physical.blocks[0].disk_sequence += 1,
                8 => other.physical.blocks[0].canonical_sysfs.push("new"),
                9 => other.inventory.blocks[0].content_identity = Some([7; 32]),
                10 => other.inventory.drives[0].media_detected += 1,
                11 => other.kernel_mount = view("35 25 0:44 / /data rw - tmpfs tmpfs rw\n"),
                12 => other.inventory.drives[0].can_power_off = false,
                13 => other.inventory.drives[0].ejectable = false,
                14 => other.inventory.blocks[0].extent.read_only = true,
                15 => other.inventory.blocks[0].extent.size += 512,
                16 => {
                    other.inventory.blocks[0].filesystem_type =
                        Some(crate::removable_storage_native::DirectFilesystem::Vfat)
                }
                17 => other.physical.nodes = [7; 32],
                _ => other.read.namespace.device += 1,
            }
            assert_ne!(
                mount(&other).unwrap_or_else(|e| unreachable!("{change}: {e}")),
                original
            );
        }
        for change in 0..12 {
            let mut other = sample.clone();
            match change {
                0 => other.inventory.blocks[0].content_identity = None,
                1 => other.physical.blocks[0].mounted_as_root = true,
                2 => other.inventory.drives[0].media_detected = 0,
                3 => other.physical.blocks[0].disk_sequence = 0,
                4 => other.physical.blocks[0].has_holders = true,
                5 => other.physical.blocks[0].swap_in_use = true,
                6 => other.inventory.blocks[0].hint_ignore = true,
                7 => other.read.began = now.saturating_sub(std::time::Duration::from_secs(2)),
                8 => other.inventory.blocks[0].has_filesystem = false,
                9 => other.physical.blocks.clear(),
                10 => other.inventory.blocks[0].filesystem_type = None,
                _ => other.kernel_mount = view(MOUNTED),
            }
            assert!(
                mount(&other).is_err(),
                "accepted invalid generation {change}"
            );
        }
        sample.kernel_mount = view(MOUNTED);
        sample.read.mounted = Some((2049, 6789));
        sample.inventory.blocks[0].mount_points = vec!["/run/media/sample".into()];
        let unmount = |s: &ScopedReadOnlyKernelDrive| {
            s.candidate_generation(StorageAction::Unmount, Some(&target))
        };
        let active = unmount(&sample).unwrap_or_else(|e| unreachable!("{e}"));
        assert_ne!(active, original);
        let mut replaced = sample.clone();
        replaced.read.mounted = Some((2049, 6790));
        assert_ne!(
            unmount(&replaced).unwrap_or_else(|e| unreachable!("{e}")),
            active
        );
        for bad in [None, Some((2049, 0)), Some((2050, 6789))] {
            replaced.read.mounted = bad;
            assert!(unmount(&replaced).is_err());
        }
        assert!(mount(&sample).is_err());
        assert!(
            sample
                .candidate_generation(StorageAction::PowerOff, None)
                .is_err()
        );
        sample.kernel_mount = view(&MOUNTED.replace("34 25", "35 25"));
        assert_ne!(
            unmount(&sample).unwrap_or_else(|e| unreachable!("{e}")),
            active
        );
        let mut sibling = sample.inventory.blocks[0].clone();
        sibling.path.push('2');
        sibling.device_number += 1;
        sample.inventory.blocks.push(sibling);
        assert!(unmount(&sample).is_err());
    }

    #[test]
    fn mount_requires_same_physical_group_and_independent_kernel_mount() {
        let mut prior = before();
        let mut after = prior.clone();
        let now = crate::removable_storage_native::storage_clock()
            .unwrap_or_else(|e| unreachable!("{e}"));
        prior.read.began = now - std::time::Duration::from_nanos(2);
        prior.read.ended = now - std::time::Duration::from_nanos(1);
        after.read.began = now;
        after.read.ended = now;
        let target = prior.inventory.blocks[0].path.as_str();
        after.inventory.blocks[0].mount_points = vec!["/run/media/sample".into()];
        after.kernel_mount = view(MOUNTED);
        after.read.mounted = Some((2049, 6789));
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &after),
            CandidateMountPostcondition::ConsistentCandidate
        );
        for edit in 0..6 {
            let mut first = prior.clone();
            let mut second = after.clone();
            match edit {
                0 => first.physical.blocks[0].device_number += 1,
                1 => first.physical.blocks[0].has_holders = true,
                2 => first.physical.blocks[0].swap_in_use = true,
                3 => first.physical.selected_drive.push('X'),
                4 => first.physical.sibling_id.push('X'),
                _ => second.read.namespace.inode += 1,
            }
            second.physical = first.physical.clone();
            assert_eq!(
                review_correlated_mount_outcome(StorageAction::Mount, target, &first, &second),
                CandidateMountPostcondition::Indeterminate
            );
        }
        let mut replaced = after.clone();
        replaced.physical.blocks[0].disk_sequence += 1;
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after.clone();
        replaced.session.epoch = crate::removable_storage_native::test_epoch("c1", 1000, 43);
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after.clone();
        replaced.session.bus_guid = "2".repeat(32);
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after.clone();
        replaced.session.seat_id = "seat1".into();
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after.clone();
        replaced.inventory.unique_owner = ":1.55".into();
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after.clone();
        replaced.kernel_mount = view(&format!(
            "{MOUNTED}35 25 8:2 / /unexpected rw - ext4 /dev/sdb2 rw\n"
        ));
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        replaced = after;
        replaced.kernel_mount = view("");
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Mount, target, &prior, &replaced),
            CandidateMountPostcondition::Indeterminate
        );
        assert_eq!(
            review_correlated_mount_outcome(StorageAction::Eject, target, &prior, &prior,),
            CandidateMountPostcondition::NotApplicable
        );
    }
}
