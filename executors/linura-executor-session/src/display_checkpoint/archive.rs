//! Immutable archive storage. A checkpoint's payload and dispatch survive
//! archival byte for byte. The receipt identifies a separately authorized
//! retirement. This module cannot retire a reference or unlink active data.
use super::{retirement::RetirementCheckpoint, *};
use rustix::fd::AsRawFd;
use std::time::{Duration, Instant};

const ARCHIVE_DIRECTORY: &str = "/var/lib/linura/display-archives";
const ARCHIVE_MAGIC: &[u8] = b"LNDA:2\n";
const MAX_ARCHIVE_RECORDS: usize = 16;
const MAX_ARCHIVE_BYTES: usize =
    ARCHIVE_MAGIC.len() + 322 + MAX_ARCHIVE_RECORDS * (6 + 255 + MAX_PAYLOAD);
const MAX_ARCHIVES: usize = 64;
const MAX_ARCHIVE_STORAGE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const ARCHIVE_NO_SPACE: &str = "kept predecessor archive storage is full";

fn publication_failure(errno: Option<i32>) -> String {
    if errno == Some(rustix::io::Errno::NOSPC.raw_os_error()) {
        ARCHIVE_NO_SPACE.into()
    } else {
        unavailable()
    }
}

struct ArchiveDirectoryLock<'a>(&'a OwnedFd);

impl<'a> ArchiveDirectoryLock<'a> {
    fn acquire(dir: &'a OwnedFd, uid: u32, mode: FlockOperation) -> Result<Self, String> {
        directory(dir, uid, true)?;
        fs::flock(dir, mode).map_err(|_| unavailable())?;
        Ok(Self(dir))
    }
}

impl Drop for ArchiveDirectoryLock<'_> {
    fn drop(&mut self) {
        let _unlocked = fs::flock(self.0, FlockOperation::Unlock);
    }
}

#[derive(Eq, PartialEq)]
pub(super) struct ArchiveBatch {
    retirement: ComponentDigest,
    predecessor: ComponentDigest,
    adoption: ComponentDigest,
    reservation: ComponentDigest,
    inventory: ComponentDigest,
    records: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for ArchiveBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveBatch")
            .field("record_count", &self.records.len())
            .finish_non_exhaustive()
    }
}

fn member_predecessor(
    kind: Kind,
    dispatch: ComponentDigest,
    bytes: &[u8],
) -> Result<Option<String>, String> {
    Ok(Some(match kind {
        Kind::Original => dispatch.to_hex(),
        Kind::OrdinaryReleasePrepared | Kind::OrdinaryReleaseSpent => {
            NativeDisplayOrdinaryReleasePreparation::decode(bytes)?
                .decoded_material()?
                .lineage()
                .original_dispatch
                .to_owned()
        }
        Kind::OrdinaryCompletionPrepared | Kind::OrdinaryCompletionSpent => {
            NativeDisplayOrdinaryCompletionPreparation::decode(bytes)?
                .frames()
                .scope()
                .original_dispatch()
                .to_owned()
        }
        Kind::OrdinaryPowerPrepared | Kind::OrdinaryPowerSpent => {
            NativeDisplayOrdinaryPowerPreparation::decode(bytes)?
                .frames()
                .scope()
                .original_dispatch()
                .to_owned()
        }
        Kind::OrdinaryRootPrepared => NativeDisplayOrdinaryRootPreparation::decode(bytes)?
            .frames()
            .scope()
            .original_dispatch()
            .to_owned(),
        Kind::OrdinaryCurrentPrepared | Kind::OrdinaryCurrentSpent => {
            NativeDisplayOrdinaryCurrentPreparation::decode(bytes)?
                .frames()
                .scope()
                .original_dispatch()
                .to_owned()
        }
        Kind::OrdinaryFinalPrepared | Kind::OrdinaryFinalSpent => {
            NativeDisplayOrdinaryFinalPreparation::decode(bytes)?
                .frames()
                .scope()
                .original_dispatch()
                .to_owned()
        }
        Kind::OrdinaryReleased => NativeDisplayOrdinaryReleasedRecord::decode(bytes)?
            .parent()
            .frames()
            .scope()
            .original_dispatch()
            .to_owned(),
        // Replacement and successor records keep anchoring their own scope.
        _ => return Ok(None),
    }))
}

fn validate_member(name: &str, payload: &[u8], predecessor: &str) -> Result<(), String> {
    let (kind, dispatch) = named_kind(name.as_bytes())?;
    if !(1..=MAX_PAYLOAD).contains(&payload.len())
        || kind.dispatch(payload)? != dispatch
        || member_predecessor(kind, dispatch, payload)?.as_deref() != Some(predecessor)
    {
        return Err(unavailable());
    }
    Ok(())
}

fn archive_identity(raw: &[u8]) -> Result<ComponentDigest, String> {
    let canonical = std::str::from_utf8(raw).map_err(|_| unavailable())?;
    let digest = ComponentDigest::parse_hex(canonical).map_err(|_| unavailable())?;
    if digest == ComponentDigest::from_bytes([0; 32]) || digest.to_hex() != canonical {
        return Err(unavailable());
    }
    Ok(digest)
}

impl ArchiveBatch {
    pub(super) fn select_finished_predecessor_at(
        active: &OwnedFd,
        uid: u32,
        record: &NativeKeptAdoptionCheckpoint,
        approved_inventory: &str,
        retirement: ComponentDigest,
    ) -> Result<Self, String> {
        let material = record.material()?;
        let predecessor = material.release().lineage().original_dispatch;
        let prior = archive_identity(predecessor.as_bytes())?;
        let expected_membership = archive_identity(approved_inventory.as_bytes())?;
        let mut records = BTreeMap::new();
        let mut selected_bytes = 0usize;
        let (actual_prior, actual_membership) =
            read_kept_adoption_inventory_at(active, uid, record, |name, kind, dispatch, bytes| {
                if references_predecessor_elsewhere(kind, dispatch, bytes, prior)? {
                    return Err(unavailable());
                }
                if member_predecessor(kind, dispatch, bytes)?.as_deref() == Some(predecessor) {
                    let name = name.to_str().map_err(|_| unavailable())?;
                    selected_bytes = selected_bytes
                        .checked_add(bytes.len() + name.len() + 6)
                        .ok_or_else(unavailable)?;
                    if records.len() >= MAX_ARCHIVE_RECORDS
                        || selected_bytes > MAX_ARCHIVE_BYTES
                        || records.insert(name.to_owned(), bytes.to_vec()).is_some()
                    {
                        return Err(unavailable());
                    }
                }
                Ok(())
            })?;
        if actual_prior != predecessor
            || archive_identity(actual_membership.as_bytes())? != expected_membership
            || !records.contains_key(&Kind::Original.name(&prior))
        {
            return Err(unavailable());
        }
        let batch = Self {
            retirement,
            predecessor: prior,
            adoption: record.binding().dispatch_digest,
            reservation: ComponentDigest::from_bytes(
                Sha256::digest(record.canonical_bytes()).into(),
            ),
            inventory: expected_membership,
            records,
        };
        batch.encode()?;
        Ok(batch)
    }

    #[cfg(test)]
    pub(super) fn into_records_for(
        self,
        retirement: &ComponentDigest,
        predecessor: &ComponentDigest,
    ) -> Result<BTreeMap<String, Vec<u8>>, String> {
        if self.retirement != *retirement || self.predecessor != *predecessor {
            return Err(unavailable());
        }
        Ok(self.records)
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        let zero = ComponentDigest::from_bytes([0; 32]);
        let scope = [
            self.retirement,
            self.predecessor,
            self.adoption,
            self.reservation,
            self.inventory,
        ];
        if !(1..=MAX_ARCHIVE_RECORDS).contains(&self.records.len()) || scope.contains(&zero) {
            return Err(unavailable());
        }
        let mut bytes = ARCHIVE_MAGIC.to_vec();
        for field in scope {
            bytes.extend_from_slice(field.to_hex().as_bytes());
        }
        let predecessor = self.predecessor.to_hex();
        bytes.extend_from_slice(&(self.records.len() as u16).to_be_bytes());
        for (name, payload) in &self.records {
            validate_member(name, payload, &predecessor)?;
            if bytes.len() + 6 + name.len() + payload.len() > MAX_ARCHIVE_BYTES {
                return Err(unavailable());
            }
            bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(payload);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], String> {
            let (field, tail) = rest.split_at_checked(count).ok_or_else(unavailable)?;
            *rest = tail;
            Ok(field)
        }
        if bytes.len() > MAX_ARCHIVE_BYTES {
            return Err(unavailable());
        }
        let mut rest = bytes.strip_prefix(ARCHIVE_MAGIC).ok_or_else(unavailable)?;
        let retirement = archive_identity(take(&mut rest, 64)?)?;
        let predecessor = archive_identity(take(&mut rest, 64)?)?;
        let adoption = archive_identity(take(&mut rest, 64)?)?;
        let reservation = archive_identity(take(&mut rest, 64)?)?;
        let inventory = archive_identity(take(&mut rest, 64)?)?;
        let scope = predecessor.to_hex();
        let count = u16::from_be_bytes(take(&mut rest, 2)?.try_into().map_err(|_| unavailable())?);
        if !(1..=MAX_ARCHIVE_RECORDS).contains(&usize::from(count)) {
            return Err(unavailable());
        }
        let mut records: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for _ in 0..count {
            let name_size =
                u16::from_be_bytes(take(&mut rest, 2)?.try_into().map_err(|_| unavailable())?);
            let size =
                u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| unavailable())?);
            let name = std::str::from_utf8(take(&mut rest, name_size.into())?)
                .map_err(|_| unavailable())?;
            if records
                .last_key_value()
                .is_some_and(|(last, _)| last.as_str() >= name)
                || size == 0
                || size as usize > MAX_PAYLOAD
            {
                return Err(unavailable());
            }
            let payload = take(&mut rest, size as usize)?;
            validate_member(name, payload, &scope)?;
            records.insert(name.to_owned(), payload.to_vec());
        }
        if !rest.is_empty() {
            return Err(unavailable());
        }
        Ok(Self {
            retirement,
            predecessor,
            adoption,
            reservation,
            inventory,
            records,
        })
    }

    fn checkpoint(&self) -> RetirementCheckpoint {
        RetirementCheckpoint {
            adoption: self.adoption,
            retirement: self.retirement,
            reservation: self.reservation,
            predecessor: self.predecessor,
            inventory: self.inventory,
        }
    }
}

fn references_predecessor_elsewhere(
    kind: Kind,
    dispatch: ComponentDigest,
    bytes: &[u8],
    predecessor: ComponentDigest,
) -> Result<bool, String> {
    let predecessor_text = predecessor.to_hex();
    let depends = match kind {
        Kind::OrdinarySuccessorPrepared | Kind::OrdinarySuccessorSpent => {
            let record = NativeDisplayOrdinarySuccessorPreparation::decode(bytes)?;
            dispatch == predecessor
                || record
                    .parent()
                    .parent()
                    .frames()
                    .scope()
                    .original_dispatch()
                    == predecessor_text
        }
        Kind::SuccessorPrepared | Kind::SuccessorSpent => {
            let record = NativeDisplaySuccessorPreparation::decode(bytes)?;
            dispatch == predecessor
                || record
                    .parent()
                    .parent()
                    .frames()
                    .scope()
                    .original_dispatch()
                    == predecessor_text
        }
        Kind::Restoration => {
            NativeDisplayRestorationReservation::decode(bytes)?
                .decoded_material()?
                .original_dispatch()
                == predecessor_text
        }
        // Ordinary members are checked by member_predecessor. Restoration
        // descendants are authenticated through the required Restoration
        // parent before this comparison. Keep adoption records themselves
        // remain available in the active history.
        Kind::Original
        | Kind::KeptAdoptionReserved
        | Kind::KeptAdoptionSpent
        | Kind::KeptAdoptionFinished
        | Kind::OrdinaryFinalPrepared
        | Kind::OrdinaryFinalSpent
        | Kind::OrdinaryReleased
        | Kind::OrdinaryCurrentPrepared
        | Kind::OrdinaryCurrentSpent
        | Kind::OrdinaryRootPrepared
        | Kind::OrdinaryPowerPrepared
        | Kind::OrdinaryPowerSpent
        | Kind::OrdinaryCompletionPrepared
        | Kind::OrdinaryCompletionSpent
        | Kind::OrdinaryReleasePrepared
        | Kind::OrdinaryReleaseSpent
        | Kind::Finalization
        | Kind::Quiescence
        | Kind::RetirementPreparation
        | Kind::RootRetiredHeld
        | Kind::NativeReleaseReserved
        | Kind::NativeReleaseSpent
        | Kind::CompletionPrepared
        | Kind::CompletionSpent
        | Kind::PowerPrepared
        | Kind::PowerSpent
        | Kind::RootPowerPrepared
        | Kind::CurrentCommitPrepared
        | Kind::CurrentCommitSpent
        | Kind::FinalRetirementPrepared
        | Kind::FinalRetirementSpent
        | Kind::ReleasedCurrent => false,
    };
    Ok(depends)
}

fn archive_name(digest: &ComponentDigest) -> String {
    format!("{}.archive", digest.to_hex())
}

fn archive_metadata(metadata: &fs::Stat, uid: u32) -> Result<(), String> {
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile
        || metadata.st_uid != uid
        || metadata.st_mode & 0o7777 != 0o600
        || metadata.st_nlink != 1
        || !(1..=MAX_ARCHIVE_BYTES as i64).contains(&metadata.st_size)
    {
        return Err(unavailable());
    }
    Ok(())
}

fn read_archive_at(
    archive: &OwnedFd,
    uid: u32,
    digest: &ComponentDigest,
) -> Result<Option<ArchiveBatch>, String> {
    directory(archive, uid, true)?;
    let name = archive_name(digest);
    let before = match fs::statat(archive, &name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(unavailable()),
    };
    archive_metadata(&before, uid)?;
    let file = fs::openat(
        archive,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| unavailable())?;
    let metadata = fs::fstat(&file).map_err(|_| unavailable())?;
    archive_metadata(&metadata, uid)?;
    if (before.st_dev, before.st_ino) != (metadata.st_dev, metadata.st_ino) {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    File::from(file)
        .take((MAX_ARCHIVE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    if bytes.len() != metadata.st_size as usize
        || ComponentDigest::from_bytes(Sha256::digest(&bytes).into()) != *digest
    {
        return Err(unavailable());
    }
    ArchiveBatch::decode(&bytes).map(Some)
}

fn is_named_directory(fd: &OwnedFd, path: &std::path::Path) -> Result<bool, String> {
    let expected = match fs::statat(fs::CWD, path, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(expected) => expected,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(_) => return Err(unavailable()),
    };
    let current = fs::fstat(fd).map_err(|_| unavailable())?;
    Ok(
        FileType::from_raw_mode(expected.st_mode) == FileType::Directory
            && (current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino),
    )
}

fn is_root_directory(fd: &OwnedFd, path: &str, uid: u32) -> Result<bool, String> {
    if uid != 0 || !rustix::process::geteuid().is_root() {
        return Ok(false);
    }
    is_named_directory(fd, std::path::Path::new(path))
}

/// Historical bytes may participate in comparison and lineage validation.
/// Active kernel leases continue using the active-only original reader.
pub(super) fn root_archived_members(
    active: &OwnedFd,
    uid: u32,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if !is_root_directory(active, DIRECTORY, uid)? {
        return Ok(BTreeMap::new());
    }
    let archive = open_root_directory(ARCHIVE_DIRECTORY)?;
    let _lock =
        ArchiveDirectoryLock::acquire(&archive, uid, FlockOperation::NonBlockingLockShared)?;
    authenticated_members_at(&archive, uid, |scope| scope.observe_detached().map(drop))
}

fn authenticated_members_at(
    archive: &OwnedFd,
    uid: u32,
    mut authenticate: impl FnMut(RetirementCheckpoint) -> Result<(), String>,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut archives = 0;
    let mut total_bytes = 0usize;
    let mut members = BTreeMap::new();
    let mut adoptions = std::collections::BTreeSet::new();
    for entry in fs::Dir::read_from(archive).map_err(|_| unavailable())? {
        let entry = entry.map_err(|_| unavailable())?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let name = name.to_str().map_err(|_| unavailable())?;
        let digest = archive_identity(
            name.strip_suffix(".archive")
                .ok_or_else(unavailable)?
                .as_bytes(),
        )?;
        archives += 1;
        if archives > MAX_ARCHIVES {
            return Err(unavailable());
        }
        let batch = read_archive_at(archive, uid, &digest)?.ok_or_else(unavailable)?;
        authenticate(batch.checkpoint())?;
        if !adoptions.insert(batch.adoption.to_hex()) {
            return Err(unavailable());
        }
        for (name, payload) in batch.records {
            total_bytes = total_bytes
                .checked_add(name.len() + payload.len())
                .ok_or_else(unavailable)?;
            if total_bytes > MAX_ARCHIVE_STORAGE_BYTES || members.insert(name, payload).is_some() {
                return Err(unavailable());
            }
        }
    }
    Ok(members)
}

fn require_archive_capacity(archive: &OwnedFd, uid: u32, incoming: usize) -> Result<(), String> {
    let mut count = 0;
    let mut bytes = incoming;
    for entry in fs::Dir::read_from(archive).map_err(|_| unavailable())? {
        let entry = entry.map_err(|_| unavailable())?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let member = std::str::from_utf8(name.to_bytes()).map_err(|_| unavailable())?;
        let digest =
            ComponentDigest::parse_hex(member.strip_suffix(".archive").ok_or_else(unavailable)?)
                .map_err(|_| unavailable())?;
        if archive_name(&digest) != member {
            return Err(unavailable());
        }
        let stat =
            fs::statat(archive, name, fs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| unavailable())?;
        archive_metadata(&stat, uid)?;
        count += 1;
        bytes = bytes
            .checked_add(stat.st_size as usize)
            .ok_or_else(unavailable)?;
        if count >= MAX_ARCHIVES || bytes > MAX_ARCHIVE_STORAGE_BYTES {
            return Err(unavailable());
        }
    }
    Ok(())
}

// The staging file has no name. A crash before link leaves no partial
// visible record. A crash after link leaves exact bytes for revalidation.
fn publish_archive_at(
    archive: &OwnedFd,
    uid: u32,
    batch: &ArchiveBatch,
    mut require_current_retirement: impl FnMut() -> Result<(), String>,
) -> Result<ComponentDigest, String> {
    let _lock =
        ArchiveDirectoryLock::acquire(archive, uid, FlockOperation::NonBlockingLockExclusive)?;
    let bytes = batch.encode()?;
    let digest = ComponentDigest::from_bytes(Sha256::digest(&bytes).into());
    let existing = read_archive_at(archive, uid, &digest)?;
    if existing.as_ref().is_some_and(|existing| existing != batch) {
        return Err(unavailable());
    }
    if existing.is_none() {
        require_archive_capacity(archive, uid, bytes.len())?;
        let temporary = fs::openat(
            archive,
            ".",
            OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| publication_failure(Some(error.raw_os_error())))?;
        let mut file = File::from(temporary);
        file.write_all(&bytes)
            .map_err(|error| publication_failure(error.raw_os_error()))?;
        file.sync_all()
            .map_err(|error| publication_failure(error.raw_os_error()))?;
        // The disk write may outlast the independent evidence window. The
        // unnamed file carries no publication permission if the live check
        // fails after sync.
        require_current_retirement()?;
        // This references only our own pinned descriptor and does not require
        // CAP_DAC_READ_SEARCH, unlike linkat(AT_EMPTY_PATH).
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        fs::linkat(
            fs::CWD,
            path,
            archive,
            archive_name(&digest),
            fs::AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|error| publication_failure(Some(error.raw_os_error())))?;
    } else {
        require_current_retirement()?;
    }
    fs::fsync(archive).map_err(|error| publication_failure(Some(error.raw_os_error())))?;
    if read_archive_at(archive, uid, &digest)?.as_ref() != Some(batch) {
        return Err(unavailable());
    }
    Ok(digest)
}

pub(crate) fn archive_retired_predecessor(
    record: &NativeKeptAdoptionCheckpoint,
    checkpoint: RetirementCheckpoint,
    receipt: ComponentDigest,
    started: Instant,
    mut verify_retirement: impl FnMut() -> Result<(), String>,
) -> Result<ComponentDigest, String> {
    let active = open()?;
    let archive = open_root_directory(ARCHIVE_DIRECTORY)?;
    let mut require_current_retirement = || {
        verify_retirement()?;
        if !is_root_directory(&active, DIRECTORY, 0)?
            || !is_root_directory(&archive, ARCHIVE_DIRECTORY, 0)?
        {
            return Err(unavailable());
        }
        Ok(())
    };
    require_current_retirement()?;
    let batch = ArchiveBatch::select_finished_predecessor_at(
        &active,
        0,
        record,
        &checkpoint.inventory.to_hex(),
        checkpoint.retirement,
    )?;
    if batch.checkpoint() != checkpoint || checkpoint.observe_detached()? != receipt {
        return Err(unavailable());
    }
    let digest = publish_archive_at(&archive, 0, &batch, &mut require_current_retirement)?;
    remove_archived_copies_at(
        &active,
        &archive,
        0,
        &batch,
        &digest,
        (checkpoint.inventory, started),
        &mut require_current_retirement,
    )?;
    require_current_retirement()?;
    let inventory = kept_adoption_reference_inventory_at(&active, 0, record)?;
    if inventory
        != (
            checkpoint.predecessor.to_hex(),
            checkpoint.inventory.to_hex(),
        )
    {
        return Err(unavailable());
    }
    require_current_retirement()?;
    Ok(digest)
}

// The caller supplies the checked retirement scope and revalidates its live
// authorization before each unlink. Both directories remain exclusively
// locked. The archive is kept and reauthenticated on every resume.
fn remove_archived_copies_at(
    active: &OwnedFd,
    archive: &OwnedFd,
    uid: u32,
    batch: &ArchiveBatch,
    digest: &ComponentDigest,
    (inventory, verified_at): (ComponentDigest, Instant),
    mut require_current_retirement: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let within_window = || {
        Instant::now()
            .checked_duration_since(verified_at)
            .is_some_and(|age| age < Duration::from_secs(2))
    };
    let mut current_retirement = || {
        if !within_window() {
            return Err(unavailable());
        }
        require_current_retirement()?;
        if !within_window() {
            return Err(unavailable());
        }
        Ok(())
    };
    let a = fs::fstat(active).map_err(|_| unavailable())?;
    let b = fs::fstat(archive).map_err(|_| unavailable())?;
    if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) {
        return Err(unavailable());
    }
    let _active_lock =
        ArchiveDirectoryLock::acquire(active, uid, FlockOperation::NonBlockingLockExclusive)?;
    let _archive_lock =
        ArchiveDirectoryLock::acquire(archive, uid, FlockOperation::NonBlockingLockExclusive)?;
    if read_archive_at(archive, uid, digest)?.as_ref() != Some(batch) {
        return Err(unavailable());
    }
    let historical = if is_root_directory(archive, ARCHIVE_DIRECTORY, uid)? {
        authenticated_members_at(archive, uid, |scope| scope.observe_detached().map(drop))?
    } else {
        batch.records.clone()
    };
    if read_archived_lineage_at(active, uid, historical)? != inventory {
        return Err(unavailable());
    }
    // An earlier process may have lost the acknowledgement around sync.
    // Sync the exact archive again before changing the only live copy.
    fs::fsync(archive).map_err(|_| unavailable())?;
    current_retirement()?;
    let mut present = Vec::new();
    for (name, expected) in &batch.records {
        let name = std::ffi::CString::new(name.as_str()).map_err(|_| unavailable())?;
        let before = match fs::statat(active, &name, fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(_) => return Err(unavailable()),
        };
        let (_, _, bytes) = read_named_record(active, uid, &name)?;
        if bytes != *expected {
            return Err(unavailable());
        }
        present.push((name, before));
    }
    if present.is_empty() {
        // A previous attempt can die after the last unlink and before syncing
        // the active directory. Absence in memory alone is not durable cleanup.
        fs::fsync(active).map_err(|_| unavailable())?;
        return current_retirement();
    }
    for (name, before) in present {
        current_retirement()?;
        let current =
            fs::statat(active, &name, fs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| unavailable())?;
        record_metadata(&current, uid)?;
        if (
            current.st_dev,
            current.st_ino,
            current.st_size,
            current.st_ctime,
            current.st_ctime_nsec,
        ) != (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_ctime,
            before.st_ctime_nsec,
        ) {
            return Err(unavailable());
        }
        fs::unlinkat(active, name, fs::AtFlags::empty()).map_err(|_| unavailable())?;
        fs::fsync(active).map_err(|_| unavailable())?;
    }
    Ok(())
}

// Structural history only. The expected archive and receipt must come from
// trusted retirement verification. Matching copies across an interrupted sweep
// count once. Missing or different bytes in a shared reference still fail.
#[cfg(test)]
fn verify_archived_lineage_at(
    active: &OwnedFd,
    archive: &OwnedFd,
    uid: u32,
    digest: &ComponentDigest,
    retirement: &ComponentDigest,
    predecessor: &ComponentDigest,
) -> Result<ComponentDigest, String> {
    let _active_lock =
        ArchiveDirectoryLock::acquire(active, uid, FlockOperation::NonBlockingLockShared)?;
    let _archive_lock =
        ArchiveDirectoryLock::acquire(archive, uid, FlockOperation::NonBlockingLockShared)?;
    let archived = read_archive_at(archive, uid, digest)?
        .ok_or_else(unavailable)?
        .into_records_for(retirement, predecessor)?;
    read_archived_lineage_at(active, uid, archived)
}

fn read_archived_lineage_at(
    active: &OwnedFd,
    uid: u32,
    archived: BTreeMap<String, Vec<u8>>,
) -> Result<ComponentDigest, String> {
    let mut lineage = TerminalLineage::default();
    let mut members = BTreeMap::new();
    visit_checkpoint_history_with_archives(active, uid, archived, |name, kind, _, bytes| {
        lineage.observe(kind, bytes)?;
        if members
            .insert(name.to_bytes().to_vec(), Sha256::digest(bytes).into())
            .is_some()
        {
            return Err(unavailable());
        }
        Ok(())
    })?;
    lineage.verify()?;
    Ok(kept_reference_inventory_digest(&members))
}

#[cfg(test)]
pub(super) fn exercise_finished_archival_at(
    active: &OwnedFd,
    archive: &OwnedFd,
    uid: u32,
    batch: &ArchiveBatch,
) {
    let digest =
        publish_archive_at(archive, uid, batch, || Ok(())).unwrap_or_else(|e| unreachable!("{e}"));
    let verify = || {
        verify_archived_lineage_at(
            active,
            archive,
            uid,
            &digest,
            &batch.retirement,
            &batch.predecessor,
        )
    };
    let inventory = verify().unwrap_or_else(|e| unreachable!("{e}"));
    // Removal occurs only in this private test fixture. The callback models
    // already validated authorization and then loss at the next active copy.
    let mut checks = 0;
    assert!(
        remove_archived_copies_at(
            active,
            archive,
            uid,
            batch,
            &digest,
            (inventory, Instant::now()),
            || {
                checks += 1;
                if checks <= 2 {
                    Ok(())
                } else {
                    Err("retirement lost".into())
                }
            }
        )
        .is_err()
    );
    assert_eq!(verify(), Ok(inventory));
    assert!(
        remove_archived_copies_at(
            active,
            archive,
            uid,
            batch,
            &digest,
            (inventory, Instant::now()),
            || Ok(())
        )
        .is_ok()
    );
    assert_eq!(verify(), Ok(inventory));
}

#[test]
fn archival_directory_identity_rejects_replaced_storage_paths() {
    let fixture = tests::Fixture::new();
    let named = fixture.path.join("archives");
    let moved = fixture.path.join("former-archives");
    std::fs::create_dir(&named).unwrap_or_else(|e| unreachable!("{e}"));
    let held = fs::open(
        &named,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(is_named_directory(&held, &named), Ok(true));
    std::fs::rename(&named, &moved).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(is_named_directory(&held, &named), Ok(false));
    std::fs::create_dir(&named).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(is_named_directory(&held, &named), Ok(false));
    std::fs::remove_dir(&named).unwrap_or_else(|e| unreachable!("{e}"));
    std::os::unix::fs::symlink(&moved, &named).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(is_named_directory(&held, &named), Ok(false));
}

#[test]
fn archive_is_exact_reopenable_and_never_overwrites_mismatched_bytes() {
    let fixture = tests::Fixture::new();
    let one = ComponentDigest::from_bytes([1; 32]);
    let name = Kind::Original.name(&one);
    let payload = tests::payload(&one, b"canonical prior checkpoint");
    let mut batch = ArchiveBatch {
        retirement: ComponentDigest::from_bytes([2; 32]),
        predecessor: one,
        adoption: ComponentDigest::from_bytes([4; 32]),
        reservation: ComponentDigest::from_bytes([5; 32]),
        inventory: ComponentDigest::from_bytes([6; 32]),
        records: BTreeMap::from([(name, payload)]),
    };
    let bytes = batch.encode().unwrap_or_else(|e| unreachable!("{e}"));
    for end in [0, ARCHIVE_MAGIC.len(), bytes.len() - 1] {
        assert!(ArchiveBatch::decode(&bytes[..end]).is_err());
    }
    let expected = ComponentDigest::from_bytes(Sha256::digest(&bytes).into());
    let expiry = "live retirement expired before publication";
    let lost = || Err(expiry.into());
    assert_eq!(
        publish_archive_at(&fixture.fd, fixture.uid, &batch, lost),
        Err(expiry.into())
    );
    assert_eq!(
        read_archive_at(&fixture.fd, fixture.uid, &expected),
        Ok(None)
    );
    let digest = publish_archive_at(&fixture.fd, fixture.uid, &batch, || Ok(()))
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(digest, expected);
    assert_eq!(
        publish_archive_at(&fixture.fd, fixture.uid, &batch, lost),
        Err(expiry.into())
    );
    assert_eq!(
        publish_archive_at(&fixture.fd, fixture.uid, &batch, || Ok(())),
        Ok(digest)
    );
    let readback =
        read_archive_at(&fixture.fd, fixture.uid, &digest).unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(readback.as_ref(), Some(&batch));
    batch.predecessor = ComponentDigest::from_bytes([3; 32]);
    assert!(batch.encode().is_err());
    batch.predecessor = one;
    let path = fixture.path.join(archive_name(&digest));
    std::fs::write(&path, b"torn archival write").unwrap_or_else(|e| unreachable!("{e}"));
    assert!(publish_archive_at(&fixture.fd, fixture.uid, &batch, || Ok(())).is_err());
    assert_eq!(
        std::fs::read(path).ok().as_deref(),
        Some(b"torn archival write".as_slice())
    );
}

#[test]
fn archive_refuses_unknown_members_and_exhausted_capacity() {
    assert_eq!(
        publication_failure(Some(rustix::io::Errno::NOSPC.raw_os_error())),
        ARCHIVE_NO_SPACE,
    );
    assert_eq!(
        publication_failure(Some(rustix::io::Errno::ACCESS.raw_os_error())),
        unavailable(),
    );
    use std::os::unix::fs::OpenOptionsExt;

    let fixture = tests::Fixture::new();
    let ok = || require_archive_capacity(&fixture.fd, fixture.uid, MAX_ARCHIVE_BYTES).is_ok();
    assert!(ok());
    let foreign = fixture.path.join("unrecognized");
    std::fs::write(&foreign, b"not archive data").unwrap_or_else(|e| unreachable!("{e}"));
    assert!(!ok());
    std::fs::remove_file(foreign).unwrap_or_else(|e| unreachable!("{e}"));
    for index in 1..=MAX_ARCHIVE_STORAGE_BYTES / MAX_ARCHIVE_BYTES {
        let digest = ComponentDigest::from_bytes([index as u8; 32]);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(fixture.path.join(archive_name(&digest)))
            .unwrap_or_else(|e| unreachable!("{e}"));
        file.set_len(MAX_ARCHIVE_BYTES as u64)
            .unwrap_or_else(|e| unreachable!("{e}"));
    }
    assert!(!ok());
}

#[test]
fn interrupted_cleanup_keeps_every_payload_and_resumes_only_with_live_retirement() {
    let active = tests::Fixture::new();
    let archive = tests::Fixture::new();
    let (original, release) = tests::ordinary_release_fixture(11);
    let predecessor = NativeDisplayRecoveryCheckpoint::stored_dispatch(&original)
        .unwrap_or_else(|e| unreachable!("{e}"));
    let release_dispatch = release.binding().dispatch_digest;
    let release_bytes = release.canonical_bytes();
    reserve_at(&active.fd, active.uid, &predecessor, &original)
        .unwrap_or_else(|e| unreachable!("{e}"));
    reserve_kind_at(
        &active.fd,
        active.uid,
        &release_dispatch,
        &release_bytes,
        Kind::OrdinaryReleasePrepared,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let batch = ArchiveBatch {
        retirement: ComponentDigest::from_bytes([3; 32]),
        predecessor,
        adoption: ComponentDigest::from_bytes([4; 32]),
        reservation: ComponentDigest::from_bytes([5; 32]),
        inventory: ComponentDigest::from_bytes([6; 32]),
        records: BTreeMap::from([
            (Kind::Original.name(&predecessor), original),
            (
                Kind::OrdinaryReleasePrepared.name(&release_dispatch),
                release_bytes,
            ),
        ]),
    };
    let digest = publish_archive_at(&archive.fd, archive.uid, &batch, || Ok(()))
        .unwrap_or_else(|e| unreachable!("{e}"));
    let inventory = verify_archived_lineage_at(
        &active.fd,
        &archive.fd,
        active.uid,
        &digest,
        &batch.retirement,
        &batch.predecessor,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let fail = || Err("live retirement was lost".into());
    let sweep = |guard: &mut dyn FnMut() -> Result<(), String>| {
        remove_archived_copies_at(
            &active.fd,
            &archive.fd,
            active.uid,
            &batch,
            &digest,
            (inventory, Instant::now()),
            guard,
        )
    };
    let remaining = || {
        batch
            .records
            .keys()
            .filter(|name| active.path.join(name).exists())
            .count()
    };
    assert!(sweep(&mut { fail }).is_err());
    assert_eq!(remaining(), 2);
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .unwrap_or_else(|| unreachable!("expired monotonic fixture"));
    assert!(
        remove_archived_copies_at(
            &active.fd,
            &archive.fd,
            active.uid,
            &batch,
            &digest,
            (inventory, expired),
            || unreachable!("expired retirement cannot be used"),
        )
        .is_err()
    );
    assert_eq!(remaining(), 2);
    let (other, _) = tests::ordinary_release_fixture_with_original(12, 3);
    let other_dispatch = NativeDisplayRecoveryCheckpoint::stored_dispatch(&other)
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert_ne!(other_dispatch, predecessor);
    reserve_at(&active.fd, active.uid, &other_dispatch, &other)
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(sweep(&mut || Ok(())).is_err());
    assert_eq!(remaining(), 2);
    fs::unlinkat(
        &active.fd,
        Kind::Original.name(&other_dispatch),
        fs::AtFlags::empty(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let name = batch
        .records
        .keys()
        .next_back()
        .unwrap_or_else(|| unreachable!());
    let original = std::fs::read(active.path.join(name)).unwrap_or_else(|e| unreachable!("{e}"));
    std::fs::write(active.path.join(name), b"substituted active checkpoint")
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(sweep(&mut || Ok(())).is_err());
    assert_eq!(remaining(), 2);
    std::fs::write(active.path.join(name), original).unwrap_or_else(|e| unreachable!("{e}"));
    let competing = fs::open(
        &active.path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let held = ArchiveDirectoryLock::acquire(
        &competing,
        active.uid,
        FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(sweep(&mut || unreachable!("competing active writer held the directory")).is_err());
    drop(held);
    let mut calls = 0;
    assert!(
        sweep(&mut || {
            calls += 1;
            if calls <= 2 { Ok(()) } else { fail() }
        })
        .is_err()
    );
    assert_eq!(remaining(), 1);
    assert_eq!(
        read_archive_at(&archive.fd, archive.uid, &digest)
            .unwrap_or_else(|e| unreachable!("{e}"))
            .as_ref(),
        Some(&batch)
    );
    assert!(sweep(&mut { fail }).is_err());
    assert_eq!(remaining(), 1);
    assert!(sweep(&mut || Ok(())).is_ok());
    assert_eq!(remaining(), 0);
    let mut empty_sweep_checks = 0;
    assert_eq!(
        sweep(&mut || {
            empty_sweep_checks += 1;
            if empty_sweep_checks == 1 {
                Ok(())
            } else {
                fail()
            }
        }),
        Err("live retirement was lost".into())
    );
    assert!(sweep(&mut || Ok(())).is_ok());
    assert!(load_at(&active.fd, active.uid, &predecessor).is_err());
    let history = authenticated_members_at(&archive.fd, archive.uid, |checkpoint| {
        assert_eq!(checkpoint, batch.checkpoint());
        Ok(())
    })
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(
        read_archived_lineage_at(&active.fd, active.uid, history),
        Ok(inventory)
    );
    assert!(authenticated_members_at(&archive.fd, archive.uid, |_| Err(unavailable())).is_err());
    let archived =
        read_archive_at(&archive.fd, archive.uid, &digest).unwrap_or_else(|e| unreachable!("{e}"));
    let archived = archived.unwrap_or_else(|| unreachable!("durable archive"));
    assert_eq!(
        archived.into_records_for(&batch.retirement, &predecessor),
        Ok(batch.records)
    );
    let archived =
        read_archive_at(&archive.fd, archive.uid, &digest).unwrap_or_else(|e| unreachable!("{e}"));
    assert!(
        archived
            .unwrap_or_else(|| unreachable!("durable archive"))
            .into_records_for(&ComponentDigest::from_bytes([4; 32]), &predecessor)
            .is_err()
    );
}
