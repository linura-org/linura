//! Read-only stock kernel observations. Only the foreign loopback bank can
//! account for gaps. The second bank identifies the process that emitted an
//! already received change. No bpf syscall or capability in protection.
use super::{FileType, Mode, OFlags, OwnedFd, READ, fs, mount_id, unavailable};
use std::io::Read;

const DIRECTORY: &str = "linura_s21_loopback_v1";
const BPF_FS_MAGIC: u64 = 0xcafe_4a11;
pub(super) const SLOTS: usize = 64;
const PID_BITS: u32 = 22;
const PID_MASK: u64 = (1 << PID_BITS) - 1;
const PATHS: [&str; 3] = [
    "/devices/virtual/net/lo",
    "/devices/virtual/net/lo/queues/rx-0",
    "/devices/virtual/net/lo/queues/tx-0",
];

pub(super) struct Snapshot([u64; SLOTS * 2]);

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot").finish_non_exhaustive()
    }
}

impl Snapshot {
    pub(super) fn decode(mut input: impl Read) -> Result<Self, String> {
        let mut bytes = [0; 16 * SLOTS];
        input.read_exact(&mut bytes).map_err(|_| unavailable())?;
        if input.read(&mut [0]).map_err(|_| unavailable())? != 0 {
            return Err(unavailable());
        }
        let mut slots = [0; SLOTS * 2];
        for (index, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let value = u64::from_le_bytes(*word);
            if value == 0 {
                continue;
            }
            let seq = if index < SLOTS {
                value
            } else {
                let seq = value >> PID_BITS;
                if value & PID_MASK <= 1 || seq == slots[index - SLOTS] {
                    return Err(unavailable());
                }
                seq
            };
            if seq == 0
                || seq >= 10_000_000_000_000_000_000
                || seq % SLOTS as u64 != (index % SLOTS) as u64
            {
                return Err(unavailable());
            }
            slots[index] = value;
        }
        Ok(Self(slots))
    }

    pub(super) fn contains(&self, seq: u64) -> bool {
        seq > 0 && self.0[(seq % SLOTS as u64) as usize] == seq
    }

    pub(super) fn emitted_by(&self, seq: u64, pid: u32) -> bool {
        let entry = self.0[SLOTS + (seq % SLOTS as u64) as usize];
        seq > 0 && entry >> PID_BITS == seq && entry & PID_MASK == u64::from(pid)
    }

    pub(super) fn covers(
        &self,
        after: u64,
        through: u64,
        ancestors: &super::BTreeSet<String>,
    ) -> bool {
        through > after
            && through - after <= SLOTS as u64
            && !PATHS.iter().any(|path| ancestors.contains(*path))
            && (after + 1..=through).all(|seq| self.contains(seq))
    }
}

#[derive(Debug)]
pub(super) struct Publisher {
    mount: u64,
    directory: OwnedFd,
    listener: OwnedFd,
    iterator: OwnedFd,
}

fn pin(directory: &OwnedFd, name: &str, mount: u64, flags: OFlags) -> Result<OwnedFd, String> {
    let descriptor = fs::openat(
        directory,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| unavailable())?;
    let stat = fs::fstat(&descriptor).map_err(|_| unavailable())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_nlink != 1
        || mount_id(&descriptor)? != mount
    {
        return Err(unavailable());
    }
    Ok(descriptor)
}

impl Publisher {
    pub(super) fn capture() -> Result<Option<Self>, String> {
        // Only a private boot-local bpffs directory can supply evidence.
        // On systems without the publisher the original gapless multicast
        // requirement remains in force for the entire subscription.
        let bpf = match fs::open("/sys/fs/bpf", READ | OFlags::DIRECTORY, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => return Ok(None),
            Err(_) => return Err(unavailable()),
        };
        let directory = match fs::openat(&bpf, DIRECTORY, READ | OFlags::DIRECTORY, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(unavailable()),
        };
        let mount = mount_id(&bpf)?;
        let stat = fs::fstat(&directory).map_err(|_| unavailable())?;
        if fs::fstatfs(&bpf).map_err(|_| unavailable())?.f_type as u64 != BPF_FS_MAGIC
            || mount_id(&directory)? != mount
            || stat.st_uid != 0
            || stat.st_mode & 0o7777 != 0o700
        {
            return Err(unavailable());
        }
        let listener = pin(&directory, "broadcast", mount, OFlags::PATH)?;
        let iterator = pin(&directory, "sequences", mount, OFlags::PATH)?;
        let publisher = Self {
            mount,
            directory,
            listener,
            iterator,
        };
        publisher.snapshot()?;
        Ok(Some(publisher))
    }

    pub(super) fn snapshot(&self) -> Result<Snapshot, String> {
        // Reopening the exact same iterator starts a fresh kernel traversal.
        // Keep both original inodes alive across checks to exclude inode reuse.
        let current = fs::open(
            "/sys/fs/bpf/linura_s21_loopback_v1",
            READ | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| unavailable())?;
        let directory = fs::fstat(&current).map_err(|_| unavailable())?;
        let held = fs::fstat(&self.directory).map_err(|_| unavailable())?;
        if mount_id(&current)? != self.mount
            || directory.st_dev != held.st_dev
            || directory.st_ino != held.st_ino
            || directory.st_uid != 0
            || directory.st_mode & 0o7777 != 0o700
        {
            return Err(unavailable());
        }
        let input = pin(&self.directory, "sequences", self.mount, READ)?;
        let same = |held: &OwnedFd, current: &OwnedFd| -> Result<(), String> {
            let a = fs::fstat(held).map_err(|_| unavailable())?;
            let b = fs::fstat(current).map_err(|_| unavailable())?;
            if a.st_dev != b.st_dev || a.st_ino != b.st_ino || a.st_nlink != 1 {
                return Err(unavailable());
            }
            Ok(())
        };
        same(&self.iterator, &input)?;
        let snapshot = Snapshot::decode(std::fs::File::from(input))?;
        let listener = pin(&self.directory, "broadcast", self.mount, OFlags::PATH)?;
        same(&self.listener, &listener)?;
        Ok(snapshot)
    }
}
