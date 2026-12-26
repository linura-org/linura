//! Corroboration only. UDisks2 can retain state in memory after a failed
//! write. Even matching bytes cannot prove who created a particular mount.
use super::{Instant, ProviderError, ScopedReadOnlyKernelDrive};
use crate::removable_storage::StorageAction;
use crate::removable_storage_kernel::removable_mount_path;
use linura_provider_sdk::ComponentDigest;
mod channel;
use crate::removable_storage_kernel_device::lookup::beneath;
pub use channel::observe_mount_record;
use rustix::fs::{self, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};

fn unknown() -> ProviderError {
    ProviderError::Unavailable("native mount attribution unavailable".into())
}

// UDisks 2.11.2 udisks_state_add_mounted_fs stores a normal-form GVariant
// a{sa{sv}}. Construct the one admitted value from independently known
// facts. Never deserialize provider-controlled offsets, keys or variants.
// Only a single transient record with one-byte framing offsets is admitted.
fn expected(point: &str, device: u64, uid: u32) -> Result<Vec<u8>, ProviderError> {
    if uid == 0
        || fs::major(device) == 0
        || !removable_mount_path(point)
        || point.split('/').count() != 5
        || point.len() > 160
        || point.chars().any(char::is_control)
    {
        return Err(unknown());
    }
    let mut bytes = point.as_bytes().to_vec();
    let key_len = bytes.len() + 1;
    bytes.resize(key_len.next_multiple_of(8), 0);
    let start = bytes.len();
    let mut ends = Vec::new();
    for (name, value, signature) in [
        ("block-device", device.to_ne_bytes().to_vec(), b't'),
        ("mounted-by-uid", uid.to_ne_bytes().to_vec(), b'u'),
        ("fstab-mount", vec![0], b'b'),
    ] {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes.extend_from_slice(name.as_bytes());
        bytes.resize((bytes.len() + 1).next_multiple_of(8), 0);
        bytes.extend(value);
        bytes.extend([
            0,
            signature,
            u8::try_from(name.len() + 1).map_err(|_| unknown())?,
        ]);
        ends.push(u8::try_from(bytes.len() - start).map_err(|_| unknown())?);
    }
    bytes.extend(ends);
    bytes.push(u8::try_from(key_len).map_err(|_| unknown())?);
    bytes.push(u8::try_from(bytes.len()).map_err(|_| unknown())?);
    Ok(bytes)
}

fn state_file() -> Result<File, ProviderError> {
    let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = flags | OFlags::PATH | OFlags::DIRECTORY;
    let run = fs::open("/run", directory, Mode::empty()).map_err(|_| unknown())?;
    if fs::fstatfs(&run).map_err(|_| unknown())?.f_type != 0x0102_1994 {
        return Err(unknown());
    }
    let dir = beneath(&run, "udisks2".as_ref(), directory).map_err(|_| unknown())?;
    for parent in [&run, &dir] {
        let st = fs::fstat(parent).map_err(|_| unknown())?;
        if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
            return Err(unknown());
        }
    }
    let open = |mode| {
        beneath(&dir, "mounted-fs".as_ref(), flags | mode)
            .map(File::from)
            .map_err(|_| unknown())
    };
    let path = open(OFlags::PATH)?;
    let checked = path.metadata().map_err(|_| unknown())?;
    if !checked.is_file()
        || checked.uid() != 0
        || checked.mode() & 0o022 != 0
        || checked.nlink() != 1
        || !(1..=255).contains(&checked.len())
    {
        return Err(unknown());
    }
    let state = open(OFlags::RDONLY | OFlags::NONBLOCK)?;
    if stamp(&path)? != stamp(&state)? {
        return Err(unknown());
    }
    Ok(state)
}

type FileStamp = (u64, u64, i64, i64, u64);

/// Retained correlation data only. Even a matching record needs an
/// independently committed live Mount and fresh kernel evidence.
#[derive(Debug, Eq, PartialEq)]
pub struct MountedRecord {
    mounted: ComponentDigest,
    record: ComponentDigest,
}

impl MountedRecord {
    pub fn for_generation(&self, mounted: ComponentDigest) -> Option<ComponentDigest> {
        (mounted == self.mounted).then_some(self.record)
    }
}

fn fingerprint((dev, ino, sec, nsec, len): FileStamp, bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"linura.storage.udisks-record.v1\0");
    hash.update(dev.to_be_bytes());
    hash.update(ino.to_be_bytes());
    hash.update(sec.to_be_bytes());
    hash.update(nsec.to_be_bytes());
    hash.update(len.to_be_bytes());
    hash.update(bytes);
    hash.finalize().into()
}

fn stamp(file: &File) -> Result<FileStamp, ProviderError> {
    let m = file.metadata().map_err(|_| unknown())?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(unknown());
    }
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
}

fn check_record(
    file: &File,
    wanted: &[u8; 32],
    original: FileStamp,
) -> Result<[u8; 32], ProviderError> {
    let mut bytes = [0u8; 256];
    let len = file.read_at(&mut bytes, 0).map_err(|_| unknown())?;
    if !(1..=255).contains(&len)
        || len as u64 != original.4
        || file.read_at(&mut [0], len as u64).map_err(|_| unknown())? != 0
        || record_digest(&bytes[..len]) != *wanted
    {
        return Err(unknown());
    }
    Ok(fingerprint(original, &bytes[..len]))
}

fn record_digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"linura.storage.expected-udisks-record.v1\0");
    h.update(bytes);
    h.finalize().into()
}

impl ScopedReadOnlyKernelDrive {
    /// An additional veto on a mounted group. Neither an ownership grant
    /// nor a substitute for kernel-enforced exclusion. A missing or unreadable
    /// private record fails closed without changing the caller's privileges.
    pub fn corroborate_mounted_record(
        &self,
        block: Option<&str>,
        deadline: Instant,
    ) -> Result<Option<MountedRecord>, ProviderError> {
        if Instant::now() >= deadline {
            return Err(unknown());
        }
        let Some((device, _)) = self.read.mounted else {
            return Ok(None);
        };
        let generation = || self.candidate_generation(StorageAction::Unmount, block);
        let before = generation()?;
        let point = self
            .kernel_mount
            .mount_points(device)
            .and_then(|points| points.first())
            .ok_or_else(unknown)?;
        let wanted = expected(point, device, self.session.epoch.uid())?;
        let record = channel::corroborate(record_digest(&wanted), deadline, || {
            if self.kernel_mount.mounted_generation(&self.physical)? != self.read.mounted {
                return Err(unknown());
            }
            Ok(())
        })?;
        if record == [0; 32] || generation()? != before || Instant::now() >= deadline {
            return Err(unknown());
        }
        Ok(Some(MountedRecord {
            mounted: before,
            record: ComponentDigest::from_bytes(record),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn exact_record_even_when_replaced_with_identical_contents() {
        let bytes = b"record";
        let record = fingerprint((1, 2, 3, 4, 6), bytes);
        for stamp in [
            (2, 2, 3, 4, 6),
            (1, 3, 3, 4, 6),
            (1, 2, 4, 4, 6),
            (1, 2, 3, 5, 6),
            (1, 2, 3, 4, 7),
        ] {
            assert_ne!(record, fingerprint(stamp, bytes));
        }
        assert_ne!(record, fingerprint((1, 2, 3, 4, 6), b"Record"));
        let mounted = ComponentDigest::from_bytes([1; 32]);
        let proof = MountedRecord {
            mounted,
            record: ComponentDigest::from_bytes(record),
        };
        assert_eq!(
            proof.for_generation(mounted),
            Some(ComponentDigest::from_bytes(record))
        );
        assert_eq!(
            proof.for_generation(ComponentDigest::from_bytes([2; 32])),
            None
        );
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn canonical_single_record_matches_glib_normal_form() -> Result<(), ProviderError> {
        // GLib 2.88 g_variant_builder_end with the pinned UDisks field order.
        let glib=b"/run/media/alice/USB\0\0\0\0block-device\0\0\0\0\0\x08\0\0\0\0\0\0\0t\x0d\0\0\0\0\0mounted-by-uid\0\0\xe8\x03\0\0\0u\x0f\0fstab-mount\0\0\0\0\0\0\0b\x0c\x1b\x37\x4c\x15\x68";
        assert_eq!(expected("/run/media/alice/USB", 2048, 1000)?, glib);
        Ok(())
    }

    #[test]
    fn foreign_ambiguous_stale_or_extended_records_never_match()
    -> Result<(), Box<dyn std::error::Error>> {
        let point = "/run/media/alice/USB";
        let wanted = expected(point, 2048, 1000)?;
        let file = |value: &[u8]| -> std::io::Result<File> {
            let mut file = File::from(fs::memfd_create("storage-test", fs::MemfdFlags::CLOEXEC)?);
            file.write_all(value)?;
            Ok(file)
        };
        let check = |file: &File| {
            check_record(
                file,
                &record_digest(&wanted),
                (1, 2, 3, 4, wanted.len() as u64),
            )
        };
        check(&file(&wanted)?)?;
        let mut fstab = wanted.clone();
        let pos = fstab.len() - 9;
        fstab[pos] = 1;
        for value in [
            expected(point, 2048, 1001)?,
            expected(point, 2049, 1000)?,
            expected("/run/media/alice/OLD", 2048, 1000)?,
            wanted[..wanted.len() - 1].to_vec(),
            fstab,
            [wanted.as_slice(), &[0]].concat(),
            wanted.repeat(2),
        ] {
            assert!(check(&file(&value)?).is_err());
        }
        for path in [
            "/media/USB",
            "/run/media/alice/../boot",
            "/run/media/a/b/c",
            "/run/media/a/..",
            "/run/media/a/x\0y",
        ] {
            assert!(expected(path, 2048, 1000).is_err());
        }
        assert!(expected(point, 2048, 0).is_err());
        assert!(expected(point, 0, 1000).is_err());
        Ok(())
    }
}
