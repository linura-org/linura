//! Read-only, kernel-backed USB device and sibling completeness review.
//!
//! UDisks2 SiblingId is an untrusted correlation, not a physical power-domain
//! oracle. An independently enumerated sysfs set must not contain any
//! block/partition device omitted from the selected UDisks2 sibling group.
//! This does NOT prove the entire upstream hub power domain or live writers.

mod removal;
use crate::removable_storage_kernel_device::read_bounded;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use linura_provider_sdk::ProviderError;

use crate::removable_storage_kernel_device::{KernelBlockIdentity, sysfs_device};

const MAX_KERNEL_BLOCK_LINKS: usize = 1024;
const MAX_SYSFS_PARENTS: usize = 32;
const SYSFS_BLOCK_PATH: &str = "/sys/dev/block";

fn invalid(message: &str) -> ProviderError {
    ProviderError::InvalidState(message.into())
}

/// Correlate a live USB attachment with the independently sampled diskseq.
/// The address can be reused. No serial number or portable permit is exposed.
#[derive(Clone, Eq, PartialEq)]
pub struct UsbAttachment {
    pub(crate) function: Option<[u8; 32]>,
    root: PathBuf,
    inode: u64,
    bus: u16,
    address: u8,
    vendor: u16,
    product: u16,
    removal: removal::RemovalTopology,
}

impl UsbAttachment {
    pub(crate) fn device_root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn allows_removal_review(&self, power_off: bool) -> bool {
        self.removal.complete_for(power_off)
    }

    pub(crate) fn commitment(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"linura.storage.usb.v3\0");
        h.update([u8::from(self.function.is_some())]);
        if let Some(function) = self.function {
            h.update(function);
        }
        h.update(self.inode.to_be_bytes());
        h.update(self.bus.to_be_bytes());
        h.update(self.address.to_be_bytes());
        h.update(self.vendor.to_be_bytes());
        h.update(self.product.to_be_bytes());
        self.removal.bind(&mut h);
        h.update(self.root.as_os_str().as_encoded_bytes());
        h.finalize().into()
    }
}

impl std::fmt::Debug for UsbAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbAttachment").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) fn test_attachment(address: u8) -> UsbAttachment {
    UsbAttachment {
        function: Some([9; 32]),
        root: "/sys/devices/pci/usb1/1-1".into(),
        inode: 42,
        bus: 1,
        address,
        vendor: 1,
        product: 2,
        removal: removal::RemovalTopology::sample(),
    }
}

fn attachment(
    root: &Path,
    selected: &[KernelBlockIdentity],
) -> Result<UsbAttachment, ProviderError> {
    let fact = |name: &str| {
        let value = read_bounded(&root.join(name), 16)?;
        value
            .strip_suffix('\n')
            .map(str::to_owned)
            .ok_or_else(|| invalid("missing USB attribute"))
    };
    let decimal = |name: &str| {
        let text = fact(name)?;
        text.parse::<u16>()
            .ok()
            .filter(|n| *n != 0 && n.to_string() == text)
            .ok_or_else(|| invalid("invalid USB address"))
    };
    let hex = |name: &str| {
        let text = fact(name)?;
        if text.len() != 4 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("invalid USB identifier"));
        }
        u16::from_str_radix(&text, 16).map_err(|_| invalid("invalid USB identifier"))
    };
    if fs::canonicalize(root.join("subsystem")).map_err(|_| invalid("missing USB subsystem"))?
        != Path::new("/sys/bus/usb")
        || fact("authorized")? != "1"
        || hex_class_is_hub(&fact("bDeviceClass")?)?
    {
        return Err(invalid("unsupported USB device or hub"));
    }
    let address = decimal("devnum")?;
    if address > 127 {
        return Err(invalid("USB address exceeds bound"));
    }
    Ok(UsbAttachment {
        // Keep ordinary inventory available for other USB functions.
        // Managed acquisition requires this exact descriptor digest.
        function: crate::removable_storage_kernel_device::storage_function(root)
            .ok()
            .map(|(_, digest)| digest),
        root: root.into(),
        inode: fs::metadata(root)
            .map_err(|_| invalid("USB root unavailable"))?
            .ino(),
        bus: decimal("busnum")?,
        address: address as u8,
        vendor: hex("idVendor")?,
        product: hex("idProduct")?,
        removal: removal::RemovalTopology::observe(root, selected),
    })
}

fn hex_class_is_hub(value: &str) -> Result<bool, ProviderError> {
    if value.len() != 2 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid USB class"));
    }
    Ok(value == "09")
}

/// Identify the *nearest USB device*, not the logical SCSI path, by the
/// kernel's device attributes. No caller path is accepted by this API.
/// A USB interface directory contains a colon and is not itself a physical
/// USB-device root; interface children are grouped beneath the device.
pub(super) fn usb_device_parent(path: &Path) -> Result<PathBuf, ProviderError> {
    if !path.starts_with("/sys/devices/") {
        return Err(invalid("block does not have physical sysfs ancestry"));
    }
    for parent in path.ancestors().take(MAX_SYSFS_PARENTS) {
        if parent == Path::new("/sys/devices") {
            break;
        }
        if parent.join("idVendor").is_file()
            && parent.join("idProduct").is_file()
            && parent.join("busnum").is_file()
            && parent.join("devnum").is_file()
        {
            return Ok(parent.to_path_buf());
        }
    }
    Err(invalid("USB physical device ancestry is not provable"))
}

/// Check a whole physical USB group, after the native observer has already
/// proved the selected drive, complete UDisks2 partition ancestry and seat.
/// Refuse any unreported kernel block device sharing the USB device. The
/// kernel enumeration is bounded and failed/changed sysfs links are denied.
pub fn review_whole_usb_device(
    selected: &[KernelBlockIdentity],
) -> Result<UsbAttachment, ProviderError> {
    if selected.is_empty() {
        return Err(invalid("USB sibling group is empty"));
    }
    let mut usb = None;
    let mut reported = BTreeSet::new();
    for block in selected {
        let parent = usb_device_parent(&block.canonical_sysfs)?;
        if let Some(existing) = &usb {
            if existing != &parent {
                return Err(invalid(
                    "provider sibling group crosses physical USB devices",
                ));
            }
        } else {
            usb = Some(parent);
        }
        if !reported.insert(block.device_number) {
            return Err(invalid("provider repeated a kernel USB member"));
        }
        if sysfs_device(&block.canonical_sysfs)? != block.device_number {
            return Err(invalid("provider block and kernel identity differ"));
        }
    }
    let usb = usb.ok_or_else(|| invalid("missing physical USB device"))?;
    let first = attachment(&usb, selected)?;
    let mut actual = BTreeSet::new();
    for (count, item) in fs::read_dir(SYSFS_BLOCK_PATH)
        .map_err(|_| invalid("kernel USB block enumeration is unavailable"))?
        .enumerate()
    {
        if count >= MAX_KERNEL_BLOCK_LINKS {
            return Err(invalid("kernel USB block inventory exceeds bound"));
        }
        let link = item
            .map_err(|_| invalid("kernel USB block enumeration changed"))?
            .path();
        let target =
            fs::canonicalize(link).map_err(|_| invalid("kernel USB block link changed"))?;
        if !target.starts_with("/sys/devices/") {
            return Err(invalid(
                "kernel sysfs block path escaped physical device root",
            ));
        }
        // Unrelated kernel virtual devices are not part of a physical USB
        // device. Physical SCSI or PCI blocks without a USB ancestor are not
        // in this group's power or media-ejection scope.
        if target.starts_with("/sys/devices/virtual/") {
            continue;
        }
        if target.starts_with(&usb) {
            if usb_device_parent(&target)? != usb {
                return Err(invalid("USB member ancestry changed or is nested"));
            }
            if !actual.insert(sysfs_device(&target)?) {
                return Err(invalid("duplicate physical kernel USB block"));
            }
        }
    }
    if attachment(&usb, selected)? != first {
        return Err(invalid("USB attachment changed during enumeration"));
    }
    review_complete_usb_inventory(&reported, &actual)?;
    Ok(first)
}

fn review_complete_usb_inventory(
    reported: &BTreeSet<u64>,
    kernel: &BTreeSet<u64>,
) -> Result<(), ProviderError> {
    if reported.is_empty() || reported != kernel {
        return Err(invalid(
            "UDisks2 sibling group omitted or misidentified a physical USB block",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_attachment_binds_the_complete_function_including_availability() {
        let mut first = test_attachment(7);
        let initial = first.commitment();
        first.function = Some([0; 32]);
        let different = first.commitment();
        first.function = None;
        assert_ne!(initial, different);
        assert_ne!(initial, first.commitment());
        assert_ne!(different, first.commitment());
    }

    #[test]
    fn usb_device_class_must_be_unambiguous_and_hubs_are_distinct() {
        assert_eq!(hex_class_is_hub("09"), Ok(true));
        assert_eq!(hex_class_is_hub("00"), Ok(false));
        for value in ["9", "009", "xx", "09\n"] {
            assert!(hex_class_is_hub(value).is_err());
        }
        assert_ne!(test_attachment(7), test_attachment(8));
    }

    #[test]
    fn usb_completeness_rejects_hidden_lun_partition_and_false_extra() {
        let reported = BTreeSet::from([2048, 2049, 2064]);
        assert!(review_complete_usb_inventory(&reported, &reported).is_ok());
        assert!(
            review_complete_usb_inventory(&reported, &BTreeSet::from([2048, 2049, 2064, 2065]))
                .is_err()
        );
        assert!(review_complete_usb_inventory(&reported, &BTreeSet::from([2048, 2049])).is_err());
        assert!(review_complete_usb_inventory(&BTreeSet::new(), &BTreeSet::new()).is_err());
    }

    #[test]
    fn usb_device_ancestry_is_physical_and_not_an_interface_or_disk_name() {
        let base = Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb1");
        assert!(usb_device_parent(Path::new("/sys/devices/virtual/block/loop0")).is_err());
        assert!(usb_device_parent(Path::new("/tmp/usb1/sdb")).is_err());
        // A fixture path without native idVendor and busnum cannot be
        // presented as a real USB ancestor.
        assert!(usb_device_parent(&base.join("1-2/1-2:1.0/host0/block/sdb")).is_err());
    }
}
