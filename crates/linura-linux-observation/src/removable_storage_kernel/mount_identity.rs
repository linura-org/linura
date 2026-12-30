//! Corroborate the exact visible mount with kernel metadata on a temporary
//! path-only descriptor. Close it before checking users or requesting unmount.
use super::{KernelMountView, ProviderError, invalid};
use crate::removable_storage_kernel_device::KernelDriveGroupEvidence;
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags};
use std::os::fd::OwnedFd;

// Linux UAPI <linux/stat.h>, since 6.8. The locked rustix version does
// not name this bit. Require the returned mask, never fall back to MNT_ID.
pub(crate) const UNIQUE: StatxFlags = StatxFlags::from_bits_retain(0x4000);

fn unavailable() -> ProviderError {
    invalid("independent removable mount identity is unavailable")
}

pub(super) fn restricted(options: &str) -> bool {
    let mut nodev = false;
    let mut nosuid = false;
    let mut access = false;
    for option in options.split(',') {
        match option {
            "nodev" if !nodev => nodev = true,
            "nosuid" if !nosuid => nosuid = true,
            "rw" | "ro" if !access => access = true,
            "" | "suid" | "dev" | "nodev" | "nosuid" | "rw" | "ro" => return false,
            _ => {}
        }
    }
    nodev && nosuid && access
}

fn read_mount(dir: &OwnedFd, mask: StatxFlags, device: u64) -> Result<u64, ProviderError> {
    let stat = fs::statx(
        dir,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT | AtFlags::STATX_DONT_SYNC,
        mask,
    )
    .map_err(|_| unavailable())?;
    let root = StatxAttributes::MOUNT_ROOT;
    if stat.stx_mask & mask.bits() != mask.bits()
        || stat.stx_mnt_id == 0
        || stat.stx_dev_major != fs::major(device)
        || stat.stx_dev_minor != fs::minor(device)
        || !stat.stx_attributes_mask.contains(root)
        || !stat.stx_attributes.contains(root)
    {
        return Err(unavailable());
    }
    Ok(stat.stx_mnt_id)
}

impl KernelMountView {
    // At most one mounted member can participate in any supported group.
    // The unique ID persists across processes for this boot, not across a
    // detach/remount or a reboot. It does not identify the mounting user.
    pub(crate) fn mounted_generation(
        &self,
        group: &KernelDriveGroupEvidence,
    ) -> Result<Option<(u64, u64)>, ProviderError> {
        let mut mounted = None;
        for member in &group.blocks {
            let device = member.device_number;
            let Some((&id, row)) = self.records.iter().find(|(_, r)| r.device == device) else {
                continue;
            };
            if mounted.is_some() || !self.isolated_leaf(device) || !row.restricted {
                return Err(unavailable());
            }
            let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
            let base = fs::open("/", flags, Mode::empty()).map_err(|_| unavailable())?;
            let relative = row.point.strip_prefix('/').ok_or_else(unavailable)?;
            let dir = fs::openat2(
                &base,
                relative,
                flags,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::CACHED | ResolveFlags::NO_SYMLINKS,
            )
            .map_err(|_| unavailable())?;
            if read_mount(&dir, StatxFlags::MNT_ID, device)? != id {
                return Err(unavailable());
            }
            let unique = read_mount(&dir, UNIQUE, device)?;
            if unique == id || read_mount(&dir, StatxFlags::MNT_ID, device)? != id {
                return Err(unavailable());
            }
            mounted = Some((device, unique));
        }
        Ok(mounted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_mount_ids_require_the_visible_root_and_device() -> Result<(), ProviderError> {
        let open = |path: &str| {
            fs::open(
                path,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable())
        };
        let root = open("/proc")?;
        let device = fs::fstat(&root).map_err(|_| unavailable())?.st_dev;
        let ordinary = read_mount(&root, StatxFlags::MNT_ID, device)?;
        assert!(read_mount(&root, StatxFlags::MNT_ID, device ^ 1).is_err());
        assert!(read_mount(&open("/proc/self")?, StatxFlags::MNT_ID, device).is_err());
        let raw = fs::statx(&root, "", AtFlags::EMPTY_PATH, UNIQUE).map_err(|_| unavailable())?;
        if raw.stx_mask & UNIQUE.bits() != 0 {
            let id = read_mount(&root, UNIQUE, device)?;
            assert_ne!(ordinary, id);
            assert_eq!(id, read_mount(&open("/proc")?, UNIQUE, device)?);
        } else {
            assert!(read_mount(&root, UNIQUE, device).is_err());
        }
        Ok(())
    }

    #[test]
    fn mount_permissions_must_exclude_device_nodes_and_setid() {
        for options in ["rw,nodev,nosuid", "nosuid,ro,relatime,nodev"] {
            assert!(restricted(options));
        }
        for options in [
            "",
            "rw",
            "nodev,nosuid",
            "rw,nodev",
            "rw,nosuid",
            "rw,nodev,nosuid,dev",
            "rw,nodev,nosuid,suid",
            "rw,nosuid,nodev,ro",
            "rw,nosuid,nodev,nodev",
            "rw,nosuid,nodevice",
            "rw,nodev,,nosuid",
        ] {
            assert!(!restricted(options));
        }
    }
}
