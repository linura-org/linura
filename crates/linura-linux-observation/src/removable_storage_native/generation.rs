//! Domain-separated correlation of one original-login storage precondition.
//! A digest cannot establish native permission, exclusive use or dispatch.
use super::*;
use crate::removable_storage::{MAX_STORAGE_OBSERVATION_AGE_MS, StorageAction};
use linura_provider_sdk::ComponentDigest;
use sha2::{Digest, Sha256};

fn stale() -> ProviderError {
    ProviderError::Unavailable("incomplete or stale storage generation".into())
}

fn bind(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

impl ScopedReadOnlyKernelDrive {
    /// Additional restrictions on both sides of a managed filesystem
    /// transition. The general inventory also describes writable devices
    /// and partitions, which cannot enter the read-only whole-disk route.
    pub fn read_only_ext4_medium(&self, path: &str) -> Result<ComponentDigest, ProviderError> {
        self.check_age(storage_clock()?)?;
        let [disk] = self.physical.blocks.as_slice() else {
            return Err(stale());
        };
        let mut selected = self
            .inventory
            .blocks
            .iter()
            .filter(|b| b.drive.as_deref() == Some(self.physical.selected_drive.as_str()));
        let target = selected.next().ok_or_else(stale)?;
        if selected.next().is_some()
            || target.path != path
            || disk.block_path != path
            || target.device_number != disk.device_number
            || disk.device_number == 0
            || disk.disk_sequence == 0
            || target.extent.size == 0
            || !target.extent.read_only
            || target.extent.offset.is_some()
            || target.partition_number.is_some()
            || target.partition_table.is_some()
            || !target.has_filesystem
            || target.filesystem_type != Some(DirectFilesystem::Ext4)
            || target.content_identity.is_none()
            || !match self.read.mounted {
                None => {
                    target.mount_points.is_empty()
                        && self.kernel_mount.mount_points(disk.device_number).is_none()
                }
                Some((device, unique)) => {
                    device == disk.device_number
                        && unique != 0
                        && self.kernel_mount.protected_ext4_leaf(target)
                }
            }
        {
            return Err(stale());
        }
        // Subset of the reviewed generation reproducible by the provider
        // on an open block description just before the native call.
        let mut h = Sha256::new();
        h.update(b"linura.storage.ext4.v1\0");
        h.update(disk.device_number.to_be_bytes());
        h.update(disk.disk_sequence.to_be_bytes());
        h.update(target.extent.size.to_be_bytes());
        self.check_age(storage_clock()?)?;
        Ok(ComponentDigest::from_bytes(h.finalize().into()))
    }

    /// Block selectors are only meaningful for filesystem operations. A drive
    /// request cannot inherit a partition's identity or broaden its scope.
    pub fn candidate_generation(
        &self,
        action: StorageAction,
        block: Option<&str>,
    ) -> Result<ComponentDigest, ProviderError> {
        self.check_age(storage_clock()?)?;
        let digest = self.bind_generation(action, block, None)?;
        self.check_age(storage_clock()?)?;
        Ok(digest)
    }

    pub(crate) fn check_age(&self, now: Duration) -> Result<(), ProviderError> {
        if !self.read.fresh(now)
            || now - self.read.began >= Duration::from_millis(MAX_STORAGE_OBSERVATION_AGE_MS)
        {
            return Err(stale());
        }
        Ok(())
    }

    /// Additional comparison material for the signed precondition. This is
    /// never a substitute for the full, direction-specific effect generation.
    pub fn filesystem_baseline(
        &self,
        action: StorageAction,
        block: &str,
    ) -> Result<ComponentDigest, ProviderError> {
        self.check_age(storage_clock()?)?;
        let result = self.bind_generation(action, Some(block), Some(action))?;
        self.check_age(storage_clock()?)?;
        Ok(result)
    }

    /// Recompute the invariant portion from the *opposite* mount state. The
    /// second read must be newer, complete and still in the same generation.
    /// No earlier process memory, method return or reconstructed mount record
    /// is permitted as evidence. This supplies correlation, never ownership.
    pub fn filesystem_readback(
        &self,
        action: StorageAction,
        block: &str,
        earlier: &Self,
    ) -> Result<ComponentDigest, ProviderError> {
        let now = storage_clock()?;
        earlier.check_age(now)?;
        if !self.read.follows(&earlier.read, now)
            || self.read.mounted != earlier.read.mounted
            || self.session != earlier.session
            || self.inventory != earlier.inventory
            || self.physical != earlier.physical
            || self.kernel_mount != earlier.kernel_mount
        {
            return Err(stale());
        }
        let result = self.filesystem_outcome(action, block)?;
        let end = storage_clock()?;
        earlier.check_age(end)?;
        if !self.read.follows(&earlier.read, end) {
            return Err(stale());
        }
        Ok(result)
    }

    /// First half of an observation-only recovery. Mount requires exactly
    /// one isolated mount. Unmount requires the same inserted medium, idle.
    pub fn filesystem_outcome(
        &self,
        action: StorageAction,
        block: &str,
    ) -> Result<ComponentDigest, ProviderError> {
        let check = match action {
            StorageAction::Mount => StorageAction::Unmount,
            StorageAction::Unmount => StorageAction::Mount,
            _ => return Err(stale()),
        };
        self.check_age(storage_clock()?)?;
        let result = self.bind_generation(check, Some(block), Some(action))?;
        self.check_age(storage_clock()?)?;
        Ok(result)
    }

    fn bind_generation(
        &self,
        action: StorageAction,
        block: Option<&str>,
        recovery: Option<StorageAction>,
    ) -> Result<ComponentDigest, ProviderError> {
        let group = &self.physical;
        let drive = self
            .inventory
            .drives
            .iter()
            .find(|d| d.path == group.selected_drive)
            .ok_or_else(stale)?;
        let mounted = if action == StorageAction::Unmount {
            block
        } else {
            None
        };
        let count = review_group(&self.inventory, &self.session.seat_id, &drive.path, mounted)
            .map_err(|_| stale())?;
        if group.sibling_id != drive.sibling_id || count != group.blocks.len() {
            return Err(stale());
        }
        self.kernel_mount.require_complete_tree()?;
        use crate::removable_storage_kernel::{
            KernelMountDecision, review_udisks_kernel_mount_state,
        };
        if self.read.namespace.device == 0
            || self.read.namespace.inode == 0
            || review_udisks_kernel_mount_state(&self.inventory, &self.kernel_mount).decision
                != KernelMountDecision::CandidateConsistent
        {
            return Err(stale());
        }
        match (action, block) {
            (StorageAction::Mount | StorageAction::Unmount, Some(path)) => {
                let target = self
                    .inventory
                    .blocks
                    .iter()
                    .find(|b| b.path == path)
                    .ok_or_else(stale)?;
                if target.drive.as_ref() != Some(&drive.path)
                    || !target.has_filesystem
                    || target.filesystem_type.is_none()
                    || match self.read.mounted {
                        Some((device, unique)) => {
                            mounted.is_none()
                                || device != target.device_number
                                || unique == 0
                                || !self.kernel_mount.corroborates_leaf(target)
                        }
                        None => mounted.is_some(),
                    }
                {
                    return Err(stale());
                }
            }
            (_, None) if self.read.mounted.is_some() => return Err(stale()),
            (StorageAction::Eject, None)
                if drive.ejectable && group.usb.allows_removal_review(false) => {}
            (StorageAction::PowerOff, None)
                if drive.can_power_off && group.usb.allows_removal_review(true) => {}
            _ => return Err(stale()),
        }
        let epoch = self.session.epoch.resource_id().map_err(|_| stale())?;
        let mut h = Sha256::new();
        if recovery.is_some() {
            h.update(b"linura.storage.filesystem-recovery.v2\0");
        } else {
            h.update(b"linura.storage.original-login.v2\0");
        }
        for value in [
            recovery.unwrap_or(action).operation_id(),
            epoch.as_str(),
            &self.session.seat_id,
            &self.session.bus_guid,
            &self.session.logind_unique_owner,
            &self.inventory.unique_owner,
            &drive.path,
            &group.sibling_id,
            block.unwrap_or_default(),
        ] {
            bind(&mut h, value.as_bytes());
        }
        h.update(self.session.leader.to_be_bytes());
        h.update(self.read.namespace.device.to_be_bytes());
        h.update(self.read.namespace.inode.to_be_bytes());
        if recovery.is_some() {
            let selected = block.ok_or_else(stale)?;
            let target = self
                .inventory
                .blocks
                .iter()
                .find(|b| b.path == selected)
                .ok_or_else(stale)?;
            h.update(
                self.kernel_mount
                    .generation_except(Some(target.device_number)),
            );
            bind_inventory(&mut h, &self.inventory, selected)?;
        } else {
            h.update(self.kernel_mount.generation());
            h.update(self.read.mounted.map_or(0, |(_, id)| id).to_be_bytes());
        }
        h.update(group.usb.commitment());
        h.update(group.nodes);
        let mut paths = BTreeSet::new();
        h.update((count as u64).to_be_bytes());
        for native in &group.blocks {
            let item = self
                .inventory
                .blocks
                .iter()
                .find(|b| b.path == native.block_path)
                .ok_or_else(stale)?;
            let parent = self
                .inventory
                .drives
                .iter()
                .find(|d| item.drive.as_ref() == Some(&d.path))
                .ok_or_else(stale)?;
            if !paths.insert(&item.path)
                || parent.sibling_id != group.sibling_id
                || parent.media_detected == 0
                || native.device_number != item.device_number
                || native.disk_sequence == 0
                || native.has_holders
                || native.mounted_as_root
                || native.swap_in_use
            {
                return Err(stale());
            }
            for value in [
                &parent.path,
                &item.path,
                item.partition_table.as_deref().unwrap_or_default(),
            ] {
                bind(&mut h, value.as_bytes());
            }
            bind(
                &mut h,
                native.canonical_sysfs.as_os_str().as_encoded_bytes(),
            );
            bind(
                &mut h,
                native.physical_parent.as_os_str().as_encoded_bytes(),
            );
            h.update(parent.media_detected.to_be_bytes());
            h.update([u8::from(parent.ejectable), u8::from(parent.can_power_off)]);
            h.update(native.device_number.to_be_bytes());
            h.update(native.disk_sequence.to_be_bytes());
            h.update(item.partition_number.unwrap_or_default().to_be_bytes());
            bind(
                &mut h,
                &serde_json::to_vec(&(
                    item.extent.size,
                    item.extent.offset,
                    item.extent.read_only,
                    item.filesystem_type,
                ))
                .map_err(|_| stale())?,
            );
            h.update(item.content_identity.ok_or_else(stale)?);
        }
        Ok(ComponentDigest::from_bytes(h.finalize().into()))
    }
}

// Bind every decoded non-effect field, including unrelated objects. A digest
// omits only the reviewed target's mount points and corresponding kernel row.
// The signed resource still contains the original complete mount-tree digest.
fn bind_inventory(
    hash: &mut Sha256,
    inventory: &ReadOnlyStorageInventory,
    target: &str,
) -> Result<(), ProviderError> {
    hash.update((inventory.drives.len() as u64).to_be_bytes());
    for ReadOnlyDrive {
        media_detected,
        path,
        removable,
        media_available,
        ejectable,
        can_power_off,
        seat,
        connection_bus,
        sibling_id,
    } in &inventory.drives
    {
        bind(
            hash,
            &serde_json::to_vec(&(
                media_detected,
                path,
                removable,
                media_available,
                ejectable,
                can_power_off,
                seat,
                connection_bus,
                sibling_id,
            ))
            .map_err(|_| stale())?,
        );
    }
    hash.update((inventory.blocks.len() as u64).to_be_bytes());
    for ReadOnlyBlock {
        extent,
        filesystem_type,
        content_identity,
        path,
        drive,
        device_number,
        hint_system,
        hint_ignore,
        crypto_backing_device,
        mdraid,
        mdraid_member,
        partition_table,
        mount_points,
        has_filesystem,
        partition_number,
    } in &inventory.blocks
    {
        bind(
            hash,
            &serde_json::to_vec(&(
                (
                    extent.size,
                    extent.offset,
                    extent.read_only,
                    filesystem_type,
                ),
                content_identity,
                path,
                drive,
                device_number,
                hint_system,
                hint_ignore,
                crypto_backing_device,
                mdraid,
                mdraid_member,
                partition_table,
                (path != target).then_some(mount_points),
                has_filesystem,
                partition_number,
            ))
            .map_err(|_| stale())?,
        );
    }
    Ok(())
}
