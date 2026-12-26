//! Revalidate the deny-only boot policy against devtmpfs itself. A permission
//! change after a reference was acquired cannot establish that it was drained.
use super::{
    KernelDriveGroupEvidence, ProviderError, admission::children, invalid, locks::node_handle,
    number, read_bounded, sysfs_device,
};
use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

fn unknown() -> ProviderError {
    invalid("managed storage node quarantine unavailable")
}

#[derive(Eq, PartialEq)]
struct Stamp {
    device: u64,
    filesystem: u64,
    inode: u64,
    change: (i64, i64),
}

// These are observations only. Retaining device FDs across calls would
// itself introduce references in the original-session worker.
#[derive(Default, Eq, PartialEq)]
pub(super) struct Nodes(BTreeMap<PathBuf, Stamp>);

fn denied(uid: u32, gid: u32, mode: u32) -> bool {
    uid == 0 && gid == 0 && mode & 0o7777 == 0
}

fn usb_number(root: &Path, attribute: &str, max: u64) -> Result<u64, ProviderError> {
    let raw = read_bounded(&root.join(attribute), 8)?;
    let n = number(raw.strip_suffix('\n').ok_or_else(unknown)?)?;
    (1..=max).contains(&n).then_some(n).ok_or_else(unknown)
}

fn scsi_alias(class: &str, name: &str) -> Result<PathBuf, ProviderError> {
    match class {
        "scsi_generic" if name.strip_prefix("sg").is_some_and(|n| number(n).is_ok()) => {
            Ok(name.into())
        }
        "bsg" if name.split(':').count() == 4 && name.split(':').all(|v| number(v).is_ok()) => {
            Ok(Path::new("bsg").join(name))
        }
        _ => Err(unknown()),
    }
}

impl Nodes {
    // Include both root hubs and the raw attachment. A recycled USB
    // address, descriptor or controller path must not by itself select
    // a retained admission. Live pins remain mandatory through dispatch.
    pub(super) fn generation(
        &self,
        boot: &str,
        root: &Path,
        function: [u8; 32],
    ) -> linura_provider_sdk::ComponentDigest {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"linura.storage.quarantined-insertion.v1\0");
        h.update(boot.as_bytes());
        h.update(function);
        for (path, node) in &self.0 {
            let name = path.as_os_str().as_encoded_bytes();
            h.update((name.len() as u64).to_be_bytes());
            h.update(name);
            h.update(node.device.to_be_bytes());
            h.update(node.filesystem.to_be_bytes());
            h.update(node.inode.to_be_bytes());
            h.update(node.change.0.to_be_bytes());
            h.update(node.change.1.to_be_bytes());
        }
        h.update(root.as_os_str().as_encoded_bytes());
        linura_provider_sdk::ComponentDigest::from_bytes(h.finalize().into())
    }

    fn require_node(
        &mut self,
        path: PathBuf,
        device: u64,
        block: bool,
    ) -> Result<(), ProviderError> {
        let file = node_handle(&path, device)?;
        let m = file.metadata().map_err(|_| unknown())?;
        if !denied(m.uid(), m.gid(), m.mode())
            || if block {
                !m.file_type().is_block_device()
            } else {
                !m.file_type().is_char_device()
            }
        {
            return Err(unknown());
        }
        let stamp = Stamp {
            device,
            filesystem: m.dev(),
            inode: m.ino(),
            change: (m.ctime(), m.ctime_nsec()),
        };
        if self.0.insert(path, stamp).is_some() {
            return Err(unknown());
        }
        Ok(())
    }

    fn usb(&mut self, root: &Path) -> Result<(), ProviderError> {
        let bus = usb_number(root, "busnum", 999)?;
        let address = usb_number(root, "devnum", 127)?;
        let path = format!("bus/usb/{bus:03}/{address:03}");
        self.require_node(path.into(), sysfs_device(root)?, false)
    }

    fn passthrough(&mut self, disk: &Path) -> Result<(), ProviderError> {
        let block = disk
            .parent()
            .filter(|dir| dir.ends_with("block"))
            .ok_or_else(unknown)?;
        let lun = block.parent().ok_or_else(unknown)?;
        for class in children(lun, |n| matches!(n, "scsi_generic" | "bsg"))? {
            let root = lun.join(&class);
            let aliases = children(&root, |_| true)?;
            let [name] = aliases.as_slice() else {
                return Err(unknown());
            };
            let path = scsi_alias(&class, name)?;
            self.require_node(path, sysfs_device(&root.join(name))?, false)?;
        }
        Ok(())
    }

    pub(super) fn controller(device: &Path, buses: [u16; 2]) -> Result<Self, ProviderError> {
        let mut nodes = Self::default();
        let controller = device.parent().and_then(Path::parent).ok_or_else(unknown)?;
        for bus in buses {
            nodes.usb(&controller.join(format!("usb{bus}")))?;
        }
        nodes.usb(device)?;
        Ok(nodes)
    }

    pub(super) fn observe(
        group: &KernelDriveGroupEvidence,
        buses: [u16; 2],
    ) -> Result<Self, ProviderError> {
        let mut nodes = Self::controller(group.usb.device_root(), buses)?;
        for member in &group.blocks {
            let node = member.canonical_sysfs.file_name().ok_or_else(unknown)?;
            nodes.require_node(node.into(), member.device_number, true)?;
            if member.canonical_sysfs == member.physical_parent {
                nodes.passthrough(&member.canonical_sysfs)?;
            }
        }
        Ok(nodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_generation_changes_on_boot_controller_descriptor_or_reused_address() {
        let mut nodes = Nodes::default();
        let path = PathBuf::from("bus/usb/002/002");
        nodes.0.insert(
            path.clone(),
            Stamp {
                device: 10,
                filesystem: 11,
                inode: 12,
                change: (1, 0),
            },
        );
        let root = Path::new("/sys/devices/pci0000:00/usb2/2-1");
        let initial = nodes.generation("a", root, [1; 32]);
        assert_ne!(initial, nodes.generation("b", root, [1; 32]));
        assert_ne!(initial, nodes.generation("a", root, [2; 32]));
        assert_ne!(
            initial,
            nodes.generation("a", Path::new("/sys/devices/pci0000:01/usb2/2-1"), [1; 32])
        );
        nodes
            .0
            .get_mut(&path)
            .unwrap_or_else(|| unreachable!())
            .change
            .1 += 1;
        assert_ne!(initial, nodes.generation("a", root, [1; 32]));
    }
    #[test]
    fn managed_storage_rejects_all_delegated_raw_permissions() {
        assert!(denied(0, 0, 0o060000));
        assert!(denied(0, 0, 0o020000));
        assert!(!denied(1, 0, 0));
        assert!(!denied(0, 1, 0));
        for bit in 0..12 {
            assert!(!denied(0, 0, 1 << bit));
        }
    }

    #[test]
    fn managed_storage_accepts_only_canonical_scsi_node_names() {
        assert_eq!(scsi_alias("scsi_generic", "sg0").ok(), Some("sg0".into()));
        assert_eq!(
            scsi_alias("bsg", "12:0:1:0").ok(),
            Some("bsg/12:0:1:0".into())
        );
        for invalid in [
            "sg01",
            "sg",
            "../sg0",
            "sg0/tty",
            "/dev/sg0",
            "0:1:0",
            "0:0:0:01",
            "0:0:0:0/../sda",
        ] {
            assert!(scsi_alias("bsg", invalid).is_err());
            assert!(scsi_alias("scsi_generic", invalid).is_err());
        }
    }
}
