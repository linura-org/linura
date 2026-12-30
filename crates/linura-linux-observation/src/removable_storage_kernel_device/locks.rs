//! A lock on a block-special file names the *containing* filesystem
//! and inode in /proc/locks. A file on the medium names the block device.
//! Observe both. The absence of advisory locks never establishes exclusivity.
use super::{
    BTreeSet, File, KernelBlockIdentity, MetadataExt, Path, ProviderError, canonical_sysfs,
    decode_device_number, encoded_device_number, invalid, read_bounded,
};
use rustix::fs::{Mode, OFlags, open};
use std::os::unix::fs::FileTypeExt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageLockObservation {
    NoConflictObserved,
    Filesystem,
    DeviceNode,
}

fn unavailable() -> ProviderError {
    invalid("kernel storage lock identity unavailable")
}

pub(super) fn device_directory() -> Result<File, ProviderError> {
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let dir = File::from(
        open("/dev", flags | OFlags::DIRECTORY, Mode::empty()).map_err(|_| unavailable())?,
    );
    let root = dir.metadata().map_err(|_| unavailable())?;
    if root.uid() != 0
        || root.mode() & 0o022 != 0
        || rustix::fs::fstatfs(&dir).map_err(|_| unavailable())?.f_type != 0x0102_1994
    {
        return Err(unavailable());
    }
    Ok(dir)
}

// Only internal, kernel-derived relative names. Never open a device for I/O.
pub(super) fn node_handle(name: &Path, device: u64) -> Result<File, ProviderError> {
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let dir = device_directory()?;
    let root = dir.metadata().map_err(|_| unavailable())?;
    let file = File::from(super::lookup::beneath(&dir, name, flags).map_err(|_| unavailable())?);
    let m = file.metadata().map_err(|_| unavailable())?;
    if m.rdev() != device
        || m.dev() != root.dev()
        || m.ino() == 0
        || m.nlink() != 1
        || m.uid() != 0
        || m.mode() & 0o002 != 0
    {
        return Err(unavailable());
    }
    Ok(file)
}

pub(super) struct RawNode {
    pub(super) name: String,
    device: u64,
    file: File,
    key: (u64, u64),
}

impl RawNode {
    pub(super) fn pin(device: u64) -> Result<Self, ProviderError> {
        let path = canonical_sysfs(device)?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(unavailable)?;
        if name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(unavailable());
        }
        let file = node_handle(Path::new(name), device)?;
        let m = file.metadata().map_err(|_| unavailable())?;
        if !m.file_type().is_block_device() {
            return Err(unavailable());
        }
        Ok(Self {
            name: name.into(),
            device,
            file,
            key: (m.dev(), m.ino()),
        })
    }

    fn check(&self) -> Result<(), ProviderError> {
        let m = self.file.metadata().map_err(|_| unavailable())?;
        if m.nlink() != 1 || m.rdev() != self.device || self.key != Self::pin(self.device)?.key {
            return Err(unavailable());
        }
        Ok(())
    }
}

// A retained O_PATH handle would itself appear in the worker's table.
// Close all temporary descriptors before the process-reference scan and
// compare this digest at each later revalidation, including after restart.
pub(super) fn group_observation(blocks: &[KernelBlockIdentity]) -> Result<[u8; 32], ProviderError> {
    use sha2::{Digest, Sha256};
    let nodes = pin_group(blocks)?;
    super::reject_file_locks(&table()?, blocks, &nodes)?;
    revalidate(&nodes)?;
    let mut hash = Sha256::new();
    hash.update(b"linura.storage.raw-nodes.v1\0");
    for node in &nodes {
        hash.update(node.device.to_be_bytes());
        hash.update(node.key.0.to_be_bytes());
        hash.update(node.key.1.to_be_bytes());
    }
    Ok(hash.finalize().into())
}

fn pin_group(blocks: &[KernelBlockIdentity]) -> Result<Vec<RawNode>, ProviderError> {
    if !(1..=64).contains(&blocks.len()) {
        return Err(unavailable());
    }
    blocks
        .iter()
        .map(|b| RawNode::pin(b.device_number))
        .collect()
}

fn revalidate(nodes: &[RawNode]) -> Result<(), ProviderError> {
    nodes.iter().try_for_each(RawNode::check)
}

fn table() -> Result<String, ProviderError> {
    read_bounded(Path::new("/proc/locks"), 256 * 1024)
}

/// Read-only negative evidence for one kernel block. The number is a
/// lookup hint. Only the complete independently checked group can veto
/// or continue a managed review. No caller-supplied path is opened.
pub fn observe_storage_locks(device: u64) -> Result<StorageLockObservation, ProviderError> {
    let node = RawNode::pin(device)?;
    let result = review(
        &table()?,
        &BTreeSet::from([device]),
        std::slice::from_ref(&node),
    )?;
    node.check()?;
    Ok(result)
}

pub(super) fn review(
    raw: &str,
    devices: &BTreeSet<u64>,
    nodes: &[RawNode],
) -> Result<StorageLockObservation, ProviderError> {
    let keys = nodes.iter().map(|node| node.key).collect();
    classify(raw, devices, &keys)
}

fn classify(
    raw: &str,
    devices: &BTreeSet<u64>,
    raw_nodes: &BTreeSet<(u64, u64)>,
) -> Result<StorageLockObservation, ProviderError> {
    if raw.contains('\r') || (!raw.is_empty() && !raw.ends_with('\n')) {
        return Err(invalid("truncated kernel file lock record"));
    }
    let mut observed = StorageLockObservation::NoConflictObserved;
    for (index, line) in raw.lines().enumerate() {
        // /proc/locks includes waiting records prefixed by an arrow and
        // open-file-description locks whose PID may be -1. Reject either.
        let malformed = || invalid("unrecognized kernel file lock");
        if index >= 4096 || line.len() > 512 {
            return Err(malformed());
        }
        let mut fields = line.split_ascii_whitespace();
        fields
            .next()
            .and_then(|v| v.strip_suffix(':'))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(malformed)?;
        let mut kind = fields.next().ok_or_else(malformed)?;
        if kind == "->" {
            kind = fields.next().ok_or_else(malformed)?;
        }
        if !matches!(kind, "POSIX" | "FLOCK" | "OFDLCK" | "LEASE") {
            return Err(malformed());
        }
        let state = fields.next().ok_or_else(malformed)?;
        let mode = fields.next().ok_or_else(malformed)?;
        let pid = fields
            .next()
            .and_then(|v| v.parse::<i32>().ok())
            .ok_or_else(malformed)?;
        if !matches!(
            state,
            "ADVISORY" | "MANDATORY" | "ACTIVE" | "BREAKING" | "BREAKER"
        ) || !matches!(mode, "READ" | "WRITE" | "UNLCK")
            || pid < -1
        {
            return Err(malformed());
        }
        let device = fields.next().ok_or_else(malformed)?;
        let mut parts = device.split(':');
        let mut component = || {
            parts
                .next()
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .ok_or_else(malformed)
        };
        let major = component()?;
        let minor = component()?;
        let dev = encoded_device_number(major, minor);
        let inode = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(malformed)?;
        let start = fields
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(malformed)?;
        let end = fields.next().ok_or_else(malformed)?;
        if inode == 0
            || parts.next().is_some()
            || fields.next().is_some()
            || (end != "EOF" && end.parse::<u64>().ok().is_none_or(|n| n < start))
            || decode_device_number(dev)? != (major, minor)
        {
            return Err(malformed());
        }
        if raw_nodes.contains(&(dev, inode)) {
            observed = StorageLockObservation::DeviceNode;
        } else if devices.contains(&dev) && observed == StorageLockObservation::NoConflictObserved {
            observed = StorageLockObservation::Filesystem;
        }
    }
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_lock_table_tracks_the_exact_inode_until_unlock()
    -> Result<(), Box<dyn std::error::Error>> {
        // Anonymous ordinary file only. The block-special node case is
        // exercised on disposable USB media in the guarded guest.
        let file = File::from(rustix::fs::memfd_create(
            "linura-lock-table",
            rustix::fs::MemfdFlags::CLOEXEC,
        )?);
        let meta = file.metadata()?;
        let keys = BTreeSet::from([(meta.dev(), meta.ino())]);
        let observe = || classify(&table()?, &BTreeSet::new(), &keys);
        assert_eq!(observe(), Ok(StorageLockObservation::NoConflictObserved));
        file.try_lock_shared()?;
        assert_eq!(observe(), Ok(StorageLockObservation::DeviceNode));
        file.unlock()?;
        assert_eq!(observe(), Ok(StorageLockObservation::NoConflictObserved));
        Ok(())
    }

    #[test]
    fn raw_lock_requires_both_the_node_filesystem_and_inode() {
        let devices = BTreeSet::from([encoded_device_number(8, 17)]);
        let keys = BTreeSet::from([(encoded_device_number(0, 5), 71)]);
        let check = |line: &str| classify(line, &devices, &keys);
        for id in ["00:05:70", "00:06:71", "08:10:71"] {
            assert_eq!(
                check(&format!("1: FLOCK ADVISORY WRITE 2 {id} 0 EOF\n")),
                Ok(StorageLockObservation::NoConflictObserved)
            );
        }
        assert_eq!(
            check("1: -> FLOCK ADVISORY READ 2 00:05:71 0 EOF\n"),
            Ok(StorageLockObservation::DeviceNode)
        );
        assert_eq!(
            check("1: OFDLCK ADVISORY WRITE -1 08:11:35 0 42\n"),
            Ok(StorageLockObservation::Filesystem)
        );
        for line in [
            "1: FLOCK ADVISORY READ 2 00:05:71 0 EOF",
            "1: POSIX ADVISORY WRITE 2 08:10:1 6 5\n",
            "1: POSIX ADVISORY READ 5 08:10:2 0 EOF\n2: invalid\n",
        ] {
            assert!(check(line).is_err());
        }
    }
}
