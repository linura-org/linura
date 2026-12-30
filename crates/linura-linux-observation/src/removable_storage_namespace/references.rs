//! Negative evidence only. Confine these checks to the supervised user worker.
//! No descriptor is duplicated from another process. Proc magic links are
//! queried for identity only. Their targets, paths and contents never leave
//! this probe. A clear sample does not prove system-wide exclusion.
use super::{CallerMountLease, ProviderError, invalid};
use crate::removable_storage_kernel_device::KernelDriveGroupEvidence;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, StatxFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::time::Instant;

const MAX_FDS: usize = 512;
const MAX_MAP_BYTES: u64 = 1 << 20;
const MAX_MAPS: usize = 8192;
type Device = (u32, u32);
type Devices = BTreeSet<Device>;

fn unknown() -> ProviderError {
    invalid("process storage references incomplete or changed")
}
fn busy() -> ProviderError {
    invalid("process holds a reference to removable media")
}
fn check_time(deadline: Instant) -> Result<(), ProviderError> {
    (Instant::now() < deadline)
        .then_some(())
        .ok_or_else(unknown)
}

fn kernel_entry(parent: &OwnedFd, name: &str, kind: OFlags) -> Result<OwnedFd, ProviderError> {
    fs::openat2(
        parent,
        name,
        OFlags::CLOEXEC | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | kind,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| unknown())
}

#[derive(Eq, PartialEq)]
struct Reference {
    mount: u64,
    inode: u64,
    backing: Device,
    block: Option<Device>,
}
impl Reference {
    fn check(&self, devices: &Devices) -> Result<(), ProviderError> {
        if devices.contains(&self.backing) || self.block.is_some_and(|d| devices.contains(&d)) {
            return Err(busy());
        }
        Ok(())
    }
}

fn reference(dir: &OwnedFd, name: &str, devices: &Devices) -> Result<Reference, ProviderError> {
    let mask = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
    let flags = AtFlags::NO_AUTOMOUNT | AtFlags::STATX_DONT_SYNC;
    let facts = fs::statx(dir, name, flags, mask).map_err(|_| unknown())?;
    if facts.stx_mask & mask.bits() != mask.bits() || facts.stx_mnt_id == 0 {
        return Err(unknown());
    }
    let kind = FileType::from_raw_mode(facts.stx_mode.into());
    let record = Reference {
        mount: facts.stx_mnt_id,
        inode: facts.stx_ino,
        backing: (facts.stx_dev_major, facts.stx_dev_minor),
        block: (kind == FileType::BlockDevice)
            .then_some((facts.stx_rdev_major, facts.stx_rdev_minor)),
    };
    record.check(devices)?;
    Ok(record)
}

#[derive(Eq, PartialEq)]
struct ProcessFiles {
    locations: [Reference; 3],
    descriptors: BTreeMap<u32, Reference>,
}

fn files(
    process: &OwnedFd,
    devices: &Devices,
    deadline: Instant,
) -> Result<ProcessFiles, ProviderError> {
    check_time(deadline)?;
    let locations = [
        reference(process, "root", devices)?,
        reference(process, "cwd", devices)?,
        reference(process, "exe", devices)?,
    ];
    let descriptors = descriptor_table(process, devices, deadline)?;
    Ok(ProcessFiles {
        locations,
        descriptors,
    })
}

fn descriptor_table(
    process: &OwnedFd,
    devices: &Devices,
    deadline: Instant,
) -> Result<BTreeMap<u32, Reference>, ProviderError> {
    let fds = kernel_entry(process, "fd", OFlags::DIRECTORY)?;
    let mut descriptors = BTreeMap::new();
    let mut dir = Dir::read_from(&fds).map_err(|_| unknown())?;
    while let Some(item) = dir.read() {
        check_time(deadline)?;
        let item = item.map_err(|_| unknown())?;
        let name = item.file_name().to_str().map_err(|_| unknown())?;
        if matches!(name, "." | "..") {
            continue;
        }
        let number = name.parse::<u32>().map_err(|_| unknown())?;
        if number.to_string() != name
            || item.file_type() != FileType::Symlink
            || descriptors.len() >= MAX_FDS
        {
            return Err(unknown());
        }
        let record = reference(&fds, name, devices)?;
        if descriptors.insert(number, record).is_some() {
            return Err(unknown());
        }
    }
    check_time(deadline)?;
    Ok(descriptors)
}

// A file may stay mapped after its last descriptor closes. Parse only the
// kernel columns. A filename can contain arbitrary bytes and whitespace.
fn mappings(raw: &[u8], devices: &Devices) -> Result<(), ProviderError> {
    let rows = raw
        .strip_suffix(b"\n")
        .filter(|v| !v.is_empty())
        .ok_or_else(unknown)?;
    if raw.len() as u64 > MAX_MAP_BYTES {
        return Err(unknown());
    }
    for (index, line) in rows.split(|&v| v == b'\n').enumerate() {
        if index >= MAX_MAPS {
            return Err(unknown());
        }
        let mut columns = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|v| !v.is_empty());
        let device =
            std::str::from_utf8(columns.nth(3).ok_or_else(unknown)?).map_err(|_| unknown())?;
        let inode = columns.next().ok_or_else(unknown)?;
        if !inode.iter().all(u8::is_ascii_digit) {
            return Err(unknown());
        }
        let (major, minor) = device.split_once(':').ok_or_else(unknown)?;
        let parse = |s: &str| u32::from_str_radix(s, 16).map_err(|_| unknown());
        if devices.contains(&(parse(major)?, parse(minor)?)) {
            return Err(busy());
        }
    }
    Ok(())
}

// CLONE_THREAD does not require CLONE_FILES or CLONE_FS. A leader's
// table cannot tell us whether another thread kept a private FD or cwd.
const MAX_THREADS: usize = 128;
const MAX_GROUP_REFERENCES: usize = 8192;

#[derive(Eq, PartialEq)]
struct Task {
    start: u64,
    files: ProcessFiles,
}

fn thread_ids(
    tasks: &OwnedFd,
    leader: u32,
    deadline: Instant,
) -> Result<BTreeSet<u32>, ProviderError> {
    let mut ids = BTreeSet::new();
    let mut dir = Dir::read_from(tasks).map_err(|_| unknown())?;
    while let Some(entry) = dir.read() {
        check_time(deadline)?;
        let entry = entry.map_err(|_| unknown())?;
        let name = entry.file_name().to_str().map_err(|_| unknown())?;
        if matches!(name, "." | "..") {
            continue;
        }
        let tid: u32 = name.parse().map_err(|_| unknown())?;
        if !(2..=i32::MAX as u32).contains(&tid)
            || tid.to_string() != name
            || entry.file_type() != FileType::Directory
            || ids.len() >= MAX_THREADS
            || !ids.insert(tid)
        {
            return Err(unknown());
        }
    }
    if !ids.contains(&leader) {
        return Err(unknown());
    }
    Ok(ids)
}

fn task_identity(
    dir: &OwnedFd,
    tid: u32,
    expected: super::MountNamespaceIdentity,
) -> Result<u64, ProviderError> {
    let ns = fs::statat(dir, "ns/mnt", AtFlags::empty()).map_err(|_| unknown())?;
    if ns.st_dev != expected.device || ns.st_ino != expected.inode {
        return Err(unknown());
    }
    let mut stat = Vec::new();
    File::from(kernel_entry(dir, "stat", OFlags::empty())?)
        .take(super::MAX_PROC_STAT_BYTES + 1)
        .read_to_end(&mut stat)
        .map_err(|_| unknown())?;
    if stat.len() as u64 > super::MAX_PROC_STAT_BYTES {
        return Err(unknown());
    }
    super::parse_start_ticks(std::str::from_utf8(&stat).map_err(|_| unknown())?, tid)
}

fn task_files(
    tasks: &OwnedFd,
    lease: &CallerMountLease,
    devices: &Devices,
    deadline: Instant,
) -> Result<BTreeMap<u32, Task>, ProviderError> {
    let ns = lease.require_current()?;
    let ids = thread_ids(tasks, lease.0.pid, deadline)?;
    let mut state = BTreeMap::new();
    let mut budget = MAX_GROUP_REFERENCES;
    for tid in ids {
        check_time(deadline)?;
        let dir = kernel_entry(tasks, &tid.to_string(), OFlags::DIRECTORY)?;
        let start = task_identity(&dir, tid, ns)?;
        let files = files(&dir, devices, deadline)?;
        budget = budget
            .checked_sub(files.descriptors.len() + files.locations.len())
            .ok_or_else(unknown)?;
        if task_identity(&dir, tid, ns)? != start || (tid == lease.0.pid && start != lease.0.start)
        {
            return Err(unknown());
        }
        state.insert(tid, Task { start, files });
    }
    Ok(state)
}

fn process_tasks(pid: u32) -> Result<(OwnedFd, OwnedFd), ProviderError> {
    let root = fs::open(
        "/proc",
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(|_| unknown())?;
    if fs::fstatfs(&root).map_err(|_| unknown())?.f_type != 0x9fa0 {
        return Err(unknown());
    }
    let process = kernel_entry(&root, &pid.to_string(), OFlags::DIRECTORY)?;
    let tasks = kernel_entry(&process, "task", OFlags::DIRECTORY)?;
    Ok((process, tasks))
}

mod independent;
pub use independent::{ProcessScope, RawReference, observe_raw_reference};

impl CallerMountLease {
    pub(crate) fn veto_references(
        &self,
        group: &KernelDriveGroupEvidence,
        deadline: Instant,
    ) -> Result<(), ProviderError> {
        let devices: Devices = group
            .blocks
            .iter()
            .map(|b| (fs::major(b.device_number), fs::minor(b.device_number)))
            .collect();
        if devices.is_empty()
            || devices.len() != group.blocks.len()
            || devices.iter().any(|d| d.0 == 0)
        {
            return Err(unknown());
        }
        self.check_files(&devices, deadline)
    }

    fn check_files(&self, devices: &Devices, deadline: Instant) -> Result<(), ProviderError> {
        check_time(deadline)?;
        self.require_current()?;
        let (process, tasks) = process_tasks(self.0.pid)?;
        let before = task_files(&tasks, self, devices, deadline)?;
        // Threads in one thread group share the address space. Inspect the
        // mappings once between the two complete task-table samples.
        let mut raw = Vec::new();
        File::from(kernel_entry(&process, "maps", OFlags::empty())?)
            .take(MAX_MAP_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|_| unknown())?;
        mappings(&raw, devices)?;
        if task_files(&tasks, self, devices, deadline)? != before
            || thread_ids(&tasks, self.0.pid, deadline)? != before.keys().copied().collect()
            || self.mount_activity()?
        {
            return Err(unknown());
        }
        self.require_current()?;
        check_time(deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn sibling_device_open_and_deleted_mappings_are_busy() {
        let group = Devices::from([(8, 16), (8, 17)]);
        let mut file = Reference {
            mount: 2,
            inode: 3,
            backing: (8, 17),
            block: None,
        };
        assert!(file.check(&group).is_err());
        file.backing = (0, 5);
        file.block = Some((8, 16));
        assert!(file.check(&group).is_err());
        file.block = Some((8, 18));
        assert!(file.check(&group).is_ok());
        assert!(mappings(b"100-200 r--p 0000 08:12 9 unrelated\xff\n", &group).is_ok());
        for rows in [
            &b"100-200 r--p 0000 08:11 9 /a b (deleted)\n"[..],
            b"100-200 rw-s 0000 08:10 9 /writer\n",
            b"100-200 rw-s 0000 08:XX 0\n",
            b"100-200 rw-s 0000 08:12 0",
            b"malformed\n",
            b"",
        ] {
            assert!(mappings(rows, &group).is_err());
        }
    }

    #[test]
    fn task_scan_includes_non_leader_and_checks_its_own_namespace() -> Result<(), ProviderError> {
        // Use a dedicated task even when the harness runs with one test thread.
        std::thread::spawn(|| {
            let leader = std::process::id();
            let tid = std::fs::read_link("/proc/thread-self")
                .map_err(|_| unknown())?
                .file_name()
                .and_then(|id| id.to_str()?.parse::<u32>().ok())
                .ok_or_else(unknown)?;
            assert_ne!(tid, leader);
            let tasks = fs::open(
                "/proc/self/task",
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unknown())?;
            let ids = thread_ids(&tasks, leader, Instant::now() + Duration::from_secs(2))?;
            assert!(ids.contains(&tid) && ids.contains(&leader));
            let dir = kernel_entry(&tasks, &tid.to_string(), OFlags::DIRECTORY)?;
            let mut ns = super::super::read_namespace(std::path::Path::new("/proc/self/ns/mnt"))?;
            assert!(task_identity(&dir, tid, ns)? > 0);
            assert!(task_identity(&dir, leader, ns).is_err());
            ns.inode ^= 1;
            assert!(task_identity(&dir, tid, ns).is_err());
            Ok(())
        })
        .join()
        .map_err(|_| unknown())?
    }

    #[test]
    fn live_process_reference_requires_a_live_descriptor_and_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::process::{Command, Stdio};
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let lease = CallerMountLease::pin(child.id()).unwrap_or_else(|e| unreachable!("{e:?}"));
        let devices = Devices::from([(u32::MAX, 0)]);
        assert!(lease.check_files(&devices, Instant::now()).is_err());
        // Synchronize after exec so that the dynamic loader has finished.
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .ok_or("missing input")?
            .write_all(b"x")?;
        let mut byte = [0];
        child
            .stdout
            .as_mut()
            .ok_or("missing output")?
            .read_exact(&mut byte)?;
        assert_eq!(byte, [b'x']);
        let deadline = Instant::now() + Duration::from_secs(2);
        let sample = lease.check_files(&devices, deadline);
        let dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata("/")?);
        let root = Devices::from([(fs::major(dev), fs::minor(dev))]);
        let veto = lease.check_files(&root, deadline);
        drop(child.stdin.take());
        assert!(child.wait()?.success());
        assert!(sample.is_ok(), "{sample:?}");
        assert!(veto.is_err());
        assert!(lease.check_files(&devices, deadline).is_err());
        Ok(())
    }
}
