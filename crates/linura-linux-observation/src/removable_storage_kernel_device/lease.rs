//! Hold the original kernel objects between reads. Looking up the same
//! canonical name again cannot establish the lifetime of a removed object.
use super::{
    File, KernelDriveGroupEvidence, MetadataExt, PathBuf, ProviderError, canonical_sysfs,
    decode_device_number, invalid, open_kernel_file,
};
use std::os::unix::fs::FileExt;

const MAX_MEMBERS: usize = 64;

fn changed() -> ProviderError {
    invalid("original storage kernel generation unavailable")
}

pub(crate) struct PinnedAttribute {
    path: PathBuf,
    file: File,
    expected: Vec<u8>,
}

impl PinnedAttribute {
    pub(super) fn monitor(
        &self,
        writes: &super::activity::PolicyWrites,
    ) -> Result<i32, ProviderError> {
        let id = writes.watch(&self.file)?;
        self.check()?;
        Ok(id)
    }

    pub(crate) fn whole_disk(device: u64, sequence: u64) -> Result<Self, ProviderError> {
        if sequence == 0 {
            return Err(changed());
        }
        Self::pin(
            canonical_sysfs(device)?.join("diskseq"),
            format!("{sequence}\n"),
        )
    }

    pub(super) fn pin(path: PathBuf, value: String) -> Result<Self, ProviderError> {
        Self::pin_bytes(path, value.into_bytes())
    }

    pub(super) fn pin_bytes(path: PathBuf, expected: Vec<u8>) -> Result<Self, ProviderError> {
        let file = open_kernel_file(&path)?;
        let node = Self {
            path,
            file,
            expected,
        };
        node.check()?;
        Ok(node)
    }

    // Consume the old state. Both readbacks must see the new value on the
    // original attribute, even if the kernel has reused the port name.
    pub(super) fn observe_enabled(mut self) -> Result<Self, ProviderError> {
        if self.expected != b"0\n" || !self.path.ends_with("authorized") {
            return Err(changed());
        }
        self.expected = b"1\n".to_vec();
        self.check()?;
        Ok(self)
    }

    pub(crate) fn check(&self) -> Result<(), ProviderError> {
        let current = open_kernel_file(&self.path)?;
        let identity = |file: &File| {
            file.metadata()
                .map(|m| (m.dev(), m.ino()))
                .map_err(|_| changed())
        };
        if identity(&current)? != identity(&self.file)? {
            return Err(changed());
        }
        for file in [&self.file, &current] {
            let mut raw = [0u8; 64];
            let n = file.read_at(&mut raw, 0).map_err(|_| changed())?;
            if n == 0
                || raw[..n] != self.expected
                || file.read_at(&mut [0], n as u64).map_err(|_| changed())? != 0
            {
                return Err(changed());
            }
        }
        Ok(())
    }
}

pub(crate) struct StorageMediaLease {
    group: KernelDriveGroupEvidence,
    nodes: Vec<PinnedAttribute>,
    controller: Option<(super::admission::Controller, super::quarantine::Nodes)>,
}

impl StorageMediaLease {
    pub(crate) fn pin(group: &KernelDriveGroupEvidence) -> Result<Self, ProviderError> {
        if !(1..=MAX_MEMBERS).contains(&group.blocks.len()) {
            return Err(changed());
        }
        let mut nodes = Vec::new();
        for member in &group.blocks {
            let (major, minor) = decode_device_number(member.device_number)?;
            nodes.push(PinnedAttribute::pin(
                member.canonical_sysfs.join("dev"),
                format!("{major}:{minor}\n"),
            )?);
            if member.physical_parent == member.canonical_sysfs {
                nodes.push(PinnedAttribute::pin(
                    member.physical_parent.join("diskseq"),
                    format!("{}\n", member.disk_sequence),
                )?);
            } else if !group.blocks.iter().any(|parent| {
                parent.canonical_sysfs == member.physical_parent
                    && parent.physical_parent == member.physical_parent
                    && parent.disk_sequence == member.disk_sequence
            }) {
                return Err(changed());
            }
        }
        let held = Self {
            group: group.clone(),
            nodes,
            controller: None,
        };
        held.check()?;
        Ok(held)
    }

    // Retain these exact kernel objects alongside the disk sequence for
    // every subsequent subject check. Never acquire a new policy on retry.
    pub(crate) fn pin_managed_defaults(&mut self) -> Result<(), ProviderError> {
        if self.controller.is_some() {
            return self.check();
        }
        if !self.group.usb.allows_removal_review(false) {
            return Err(changed());
        }
        let boot = super::admission::pin_boot_policy()?;
        let (defaults, controller) = super::admission::sample(self.group.usb.device_root())?;
        defaults.require_closed()?;
        let (descriptors, function) = super::storage_function(self.group.usb.device_root())?;
        if self.group.usb.function != Some(function) {
            return Err(changed());
        }
        let nodes = super::quarantine::Nodes::observe(&self.group, controller.buses)?;
        self.nodes.push(boot);
        self.nodes.push(descriptors);
        self.controller = Some((controller, nodes));
        self.check()
    }

    pub(crate) fn group(&self) -> &KernelDriveGroupEvidence {
        &self.group
    }

    pub(crate) fn check(&self) -> Result<(), ProviderError> {
        for member in &self.group.blocks {
            if member.disk_sequence == 0
                || canonical_sysfs(member.device_number)? != member.canonical_sysfs
            {
                return Err(changed());
            }
        }
        if let Some((controller, nodes)) = &self.controller {
            if &super::quarantine::Nodes::observe(&self.group, controller.buses)? != nodes {
                return Err(changed());
            }
            controller.check(self.group.usb.device_root())?;
        }
        for node in &self.nodes {
            node.check()?;
        }
        if super::locks::group_observation(&self.group.blocks)? != self.group.nodes {
            return Err(changed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_kernel_attributes_must_match_name_identity_and_live_bytes()
    -> Result<(), ProviderError> {
        let path = PathBuf::from("/sys/kernel/uevent_seqnum");
        let file = open_kernel_file(&path)?;
        let mut raw = [0; 64];
        let count = file.read_at(&mut raw, 0).map_err(|_| changed())?;
        assert!(count > 0);
        // No assertion that this live system-wide counter remains constant.
        let mut node = PinnedAttribute {
            path,
            file,
            expected: b"not-a-counter".to_vec(),
        };
        assert!(node.check().is_err());
        node.expected = raw[..count].to_vec();
        node.file = File::open("/dev/null").map_err(|_| changed())?;
        assert!(node.check().is_err());
        Ok(())
    }
}
