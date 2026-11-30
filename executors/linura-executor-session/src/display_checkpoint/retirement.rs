//! Write-once Root markers for the spend and native detachment. These records
//! cannot rearm a live grant and do not authorize moving or removing records.
use super::*;
use std::collections::BTreeSet;

const DIRECTORY: &str = "/var/lib/linura/display-retirement";
const MAX_MARKERS: usize = 256;
const MAX_MARKER_BYTES: usize = 768;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetirementMarker {
    Spent,
    Detached,
}

impl RetirementMarker {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Spent => "spent",
            Self::Detached => "detached",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RetirementCheckpoint {
    pub adoption: ComponentDigest,
    pub retirement: ComponentDigest,
    pub reservation: ComponentDigest,
    pub predecessor: ComponentDigest,
    pub inventory: ComponentDigest,
}

impl RetirementCheckpoint {
    fn name(self, marker: RetirementMarker) -> String {
        format!("{}.{}", self.adoption.to_hex(), marker.suffix())
    }

    fn bytes(self, marker: RetirementMarker) -> Vec<u8> {
        format!(
            "LNKR-ROOT:1\n{}\n{}\n{}\n{}\n{}\n{}\n",
            marker.suffix(),
            self.adoption.to_hex(),
            self.retirement.to_hex(),
            self.reservation.to_hex(),
            self.predecessor.to_hex(),
            self.inventory.to_hex()
        )
        .into_bytes()
    }

    pub(crate) fn retain(self, marker: RetirementMarker) -> Result<ComponentDigest, String> {
        retain_at(&open_root_directory(DIRECTORY)?, 0, self, marker)
    }

    pub(crate) fn observe_detached(self) -> Result<ComponentDigest, String> {
        let directory = open_root_directory(DIRECTORY)?;
        with_lock(&directory, FlockOperation::NonBlockingLockShared, || {
            read_marker(&directory, 0, self, RetirementMarker::Spent)?;
            read_marker(&directory, 0, self, RetirementMarker::Detached)
        })
    }
}

fn with_lock<T>(
    directory: &OwnedFd,
    lock: FlockOperation,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    fs::flock(directory, lock).map_err(|_| unavailable())?;
    let result = operation();
    fs::flock(directory, FlockOperation::Unlock).map_err(|_| unavailable())?;
    result
}

fn read_marker(
    directory: &OwnedFd,
    uid: u32,
    checkpoint: RetirementCheckpoint,
    marker: RetirementMarker,
) -> Result<ComponentDigest, String> {
    let expected = checkpoint.bytes(marker);
    let fd = fs::openat(
        directory,
        checkpoint.name(marker),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| unavailable())?;
    let meta = fs::fstat(&fd).map_err(|_| unavailable())?;
    record_metadata(&meta, uid)?;
    if usize::try_from(meta.st_size).ok() != Some(expected.len()) {
        return Err(unavailable());
    }
    let mut file = File::from(fd);
    let mut data = Vec::with_capacity(expected.len());
    (&mut file)
        .take((MAX_MARKER_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| unavailable())?;
    let end = fs::fstat(&file).map_err(|_| unavailable())?;
    record_metadata(&end, uid)?;
    if data != expected
        || meta.st_size != end.st_size
        || (meta.st_mtime, meta.st_mtime_nsec) != (end.st_mtime, end.st_mtime_nsec)
        || (meta.st_ctime, meta.st_ctime_nsec) != (end.st_ctime, end.st_ctime_nsec)
    {
        return Err(unavailable());
    }
    Ok(ComponentDigest::from_bytes(Sha256::digest(&data).into()))
}

fn retain_at(
    directory: &OwnedFd,
    uid: u32,
    checkpoint: RetirementCheckpoint,
    marker: RetirementMarker,
) -> Result<ComponentDigest, String> {
    super::directory(directory, uid, true)?;
    with_lock(directory, FlockOperation::NonBlockingLockExclusive, || {
        if marker == RetirementMarker::Detached {
            read_marker(directory, uid, checkpoint, RetirementMarker::Spent)?;
        }
        let mut adoptions = BTreeSet::new();
        for (index, entry) in fs::Dir::read_from(directory)
            .map_err(|_| unavailable())?
            .enumerate()
        {
            if index >= MAX_MARKERS + 2 {
                return Err(unavailable());
            }
            let entry = entry.map_err(|_| unavailable())?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let name = std::str::from_utf8(name).map_err(|_| unavailable())?;
            let (digest, phase) = name.split_once('.').ok_or_else(unavailable)?;
            if !matches!(phase, "spent" | "detached")
                || ComponentDigest::parse_hex(digest)
                    .map_err(|_| unavailable())?
                    .to_hex()
                    != digest
            {
                return Err(unavailable());
            }
            adoptions.insert(digest.to_owned());
            let meta = fs::statat(directory, name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| unavailable())?;
            record_metadata(&meta, uid)?;
            if !(1..=MAX_MARKER_BYTES as i64).contains(&meta.st_size) {
                return Err(unavailable());
            }
        }
        // Reserve both markers for every adoption so concurrent spends cannot
        // exhaust the space reserved for another already-started detachment.
        adoptions.insert(checkpoint.adoption.to_hex());
        if adoptions.len() > MAX_MARKERS / 2 {
            return Err(unavailable());
        }
        let bytes = checkpoint.bytes(marker);
        let fd = fs::openat(
            directory,
            ".",
            OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| unavailable())?;
        let mut file = File::from(fd);
        file.write_all(&bytes).map_err(|_| unavailable())?;
        file.sync_all().map_err(|_| unavailable())?;
        use std::os::fd::AsRawFd;
        fs::linkat(
            fs::CWD,
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            directory,
            checkpoint.name(marker),
            fs::AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|_| unavailable())?;
        fs::fsync(directory).map_err(|_| unavailable())?;
        read_marker(directory, uid, checkpoint, marker)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detachment_requires_the_exact_durable_spend_and_cannot_overwrite_either_marker() {
        let fixture = super::super::tests::Fixture::new();
        let digest = |byte| ComponentDigest::from_bytes([byte; 32]);
        let checkpoint = RetirementCheckpoint {
            adoption: digest(1),
            retirement: digest(2),
            reservation: digest(3),
            predecessor: digest(4),
            inventory: digest(5),
        };
        let retain = |scope, marker| retain_at(&fixture.fd, fixture.uid, scope, marker);
        let read = |scope, marker| read_marker(&fixture.fd, fixture.uid, scope, marker);
        assert!(retain(checkpoint, RetirementMarker::Detached).is_err());
        let spent = retain(checkpoint, RetirementMarker::Spent).unwrap_or_else(|_| unreachable!());
        assert!(read(checkpoint, RetirementMarker::Detached).is_err());
        assert!(retain(checkpoint, RetirementMarker::Spent).is_err());
        for wrong in [
            RetirementCheckpoint {
                retirement: digest(6),
                ..checkpoint
            },
            RetirementCheckpoint {
                reservation: digest(6),
                ..checkpoint
            },
            RetirementCheckpoint {
                predecessor: digest(6),
                ..checkpoint
            },
            RetirementCheckpoint {
                inventory: digest(6),
                ..checkpoint
            },
        ] {
            assert!(read(wrong, RetirementMarker::Spent).is_err());
            assert!(retain(wrong, RetirementMarker::Detached).is_err());
        }
        let detached =
            retain(checkpoint, RetirementMarker::Detached).unwrap_or_else(|_| unreachable!());
        assert_ne!(spent, detached);
        assert!(retain(checkpoint, RetirementMarker::Detached).is_err());
        assert_eq!(read(checkpoint, RetirementMarker::Spent), Ok(spent));
        assert_eq!(read(checkpoint, RetirementMarker::Detached), Ok(detached));
    }
}
