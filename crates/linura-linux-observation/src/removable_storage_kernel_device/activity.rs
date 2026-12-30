//! A raw open need not take a lock or survive until the next sample. Watch
//! the parent before discovery because the login may lack read permission
//! on a block node. Never open a device for I/O. Silence cannot exclude
//! pre-existing descriptors, other device nodes or future writers.
use super::locks::{RawNode, device_directory};
use super::{BTreeSet, File, KernelBlockIdentity, MetadataExt, ProviderError, invalid};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Instant;

const MAX_EVENTS: usize = 1024;

// One private queue for all pinned admission attributes. Only the expected
// attribute may change during each transition. Inotify may coalesce writes,
// so this can veto conflicting activity but cannot identify a writer or
// replace kernel mediation. Every unexpected event consumes the attempt.
pub(super) struct PolicyWrites(OwnedFd);

impl PolicyWrites {
    pub(super) fn new() -> Result<Self, ProviderError> {
        inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map(Self)
            .map_err(|_| unavailable())
    }

    pub(super) fn watch(&self, file: &File) -> Result<i32, ProviderError> {
        inotify::add_watch(
            &self.0,
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::DELETE_SELF
                | WatchFlags::MOVE_SELF,
        )
        .map_err(|_| unavailable())
    }

    pub(super) fn require(&self, transition: Option<i32>) -> Result<(), ProviderError> {
        let mut buffer = [MaybeUninit::uninit(); 512];
        let mut reader = inotify::Reader::new(&self.0, &mut buffer);
        if let Some(watch) = transition {
            for expected in [ReadFlags::MODIFY, ReadFlags::CLOSE_WRITE] {
                let event = reader.next().map_err(|_| unavailable())?;
                if event.wd() != watch || event.events() != expected || event.file_name().is_some()
                {
                    return Err(unavailable());
                }
            }
        }
        match reader.next() {
            Err(rustix::io::Errno::AGAIN) => Ok(()),
            _ => Err(unavailable()),
        }
    }
}

fn unavailable() -> ProviderError {
    invalid("incomplete raw device activity evidence")
}

pub(crate) struct AccessQueue {
    directory: File,
    events: OwnedFd,
    watch: i32,
    deadline: Instant,
}

impl AccessQueue {
    pub(crate) fn start(deadline: Instant) -> Result<Self, ProviderError> {
        Self::arm(device_directory()?, deadline)
    }

    fn arm(directory: File, deadline: Instant) -> Result<Self, ProviderError> {
        let events = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(|_| unavailable())?;
        let watch = inotify::add_watch(
            &events,
            format!("/proc/self/fd/{}", directory.as_raw_fd()),
            WatchFlags::ONLYDIR | WatchFlags::ALL_EVENTS,
        )
        .map_err(|_| unavailable())?;
        if Instant::now() >= deadline {
            return Err(unavailable());
        }
        Ok(Self {
            directory,
            events,
            watch,
            deadline,
        })
    }

    pub(crate) fn bind(
        self,
        blocks: &[KernelBlockIdentity],
    ) -> Result<StorageAccessWatch, ProviderError> {
        if !(1..=64).contains(&blocks.len()) {
            return Err(unavailable());
        }
        let mut names = BTreeSet::new();
        for block in blocks {
            let node = RawNode::pin(block.device_number)?;
            if block.canonical_sysfs.file_name() != Some(node.name.as_ref())
                || !names.insert(node.name.into_bytes())
            {
                return Err(unavailable());
            }
        }
        Ok(StorageAccessWatch {
            queue: self,
            names,
            outcome: Ok(false),
        })
    }

    fn drain(&self, names: &BTreeSet<Vec<u8>>) -> Result<bool, ProviderError> {
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.events, &mut buffer);
        for _ in 0..MAX_EVENTS {
            if Instant::now() >= self.deadline {
                return Err(unavailable());
            }
            let event = match reader.next() {
                Ok(event) => event,
                Err(rustix::io::Errno::AGAIN) if Instant::now() < self.deadline => {
                    return Ok(false);
                }
                Err(_) => return Err(unavailable()),
            };
            let mask = event.events();
            if event.wd() != self.watch
                || mask.intersects(
                    ReadFlags::IGNORED
                        | ReadFlags::QUEUE_OVERFLOW
                        | ReadFlags::UNMOUNT
                        | ReadFlags::DELETE_SELF
                        | ReadFlags::MOVE_SELF,
                )
            {
                return Err(unavailable());
            }
            // Ignore unrelated names and reads of the directory itself.
            // Neither names nor event records leave this adapter.
            if let Some(name) = event.file_name() {
                if names.contains(name.to_bytes()) {
                    return if mask == ReadFlags::OPEN {
                        Ok(true)
                    } else {
                        Err(unavailable())
                    };
                }
            } else if !mask.contains(ReadFlags::ISDIR)
                || !(ReadFlags::ISDIR
                    | ReadFlags::OPEN
                    | ReadFlags::ACCESS
                    | ReadFlags::CLOSE_NOWRITE)
                    .contains(mask)
            {
                return Err(unavailable());
            }
        }
        Err(unavailable())
    }
}

/// Negative evidence only. Both an observed open and any lost or ambiguous
/// evidence invalidate the watch permanently, even after the last close.
pub struct StorageAccessWatch {
    queue: AccessQueue,
    names: BTreeSet<Vec<u8>>,
    outcome: Result<bool, ProviderError>,
}

impl StorageAccessWatch {
    /// Single-node observation for a read-only probe. The worker always
    /// binds the full independently derived group instead.
    pub fn pin(device: u64, deadline: Instant) -> Result<Self, ProviderError> {
        let queue = AccessQueue::start(deadline)?;
        let node = RawNode::pin(device)?;
        Ok(Self {
            queue,
            names: BTreeSet::from([node.name.into_bytes()]),
            outcome: Ok(false),
        })
    }

    pub fn observed_open(&mut self) -> Result<bool, ProviderError> {
        self.observe_in(device_directory)
    }

    fn observe_in(
        &mut self,
        directory: impl FnOnce() -> Result<File, ProviderError>,
    ) -> Result<bool, ProviderError> {
        if let Ok(false) = self.outcome {
            self.outcome = directory().and_then(|current| self.sample(&current));
        }
        self.outcome.clone()
    }

    fn sample(&self, current: &File) -> Result<bool, ProviderError> {
        let identity = |file: &File| {
            file.metadata()
                .map(|m| (m.dev(), m.ino()))
                .map_err(|_| unavailable())
        };
        if identity(&self.queue.directory)? != identity(current)? {
            return Err(unavailable());
        }
        self.queue.drain(&self.names)
    }
}

impl std::fmt::Debug for StorageAccessWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageAccessWatch").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Directory(PathBuf);
    impl Directory {
        fn create(label: &str) -> std::io::Result<Self> {
            let path =
                std::env::temp_dir().join(format!("linura-storage-{}-{label}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
        fn open(&self) -> Result<File, ProviderError> {
            File::open(&self.0).map_err(|_| unavailable())
        }
        fn watch(&self) -> Result<StorageAccessWatch, ProviderError> {
            Ok(StorageAccessWatch {
                queue: AccessQueue::arm(self.open()?, Instant::now() + Duration::from_secs(5))?,
                names: BTreeSet::from([b"disk".to_vec(), b"sibling".to_vec()]),
                outcome: Ok(false),
            })
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn storage_policy_monitor_rejects_rewrites_other_attributes_and_extra_transitions() -> TestResult
    {
        let directory = Directory::create("policy")?;
        let target = directory.0.join("target");
        let peer = directory.0.join("peer");
        fs::write(&target, b"0")?;
        fs::write(&peer, b"0")?;
        let arm = || -> Result<_, Box<dyn std::error::Error>> {
            let queue = PolicyWrites::new()?;
            let watch = queue.watch(&File::open(&target)?)?;
            queue.watch(&File::open(&peer)?)?;
            queue.require(None)?;
            Ok((queue, watch))
        };
        let (empty, watch) = arm()?;
        assert!(empty.require(Some(watch)).is_err());
        let (wrong, watch) = arm()?;
        fs::write(&peer, b"1")?;
        assert!(wrong.require(Some(watch)).is_err());
        let (reverted, _) = arm()?;
        fs::write(&target, b"1")?;
        fs::write(&target, b"0")?;
        assert!(reverted.require(None).is_err());
        let (extra, watch) = arm()?;
        fs::write(&target, b"1")?;
        fs::write(&peer, b"0")?;
        assert!(extra.require(Some(watch)).is_err());
        let (expected, watch) = arm()?;
        fs::write(&target, b"1")?;
        expected.require(Some(watch))?;
        expected.require(None)?;
        fs::write(&target, b"1")?;
        assert!(expected.require(None).is_err());
        Ok(())
    }

    #[test]
    fn unlocked_sibling_open_between_samples_invalidates_the_attempt() -> TestResult {
        let dir = Directory::create("open")?;
        let path = dir.0.join("sibling");
        File::create(&path)?;
        let mut watch = dir.watch()?;
        File::create(dir.0.join("other"))?;
        drop(rustix::fs::open(
            &path,
            rustix::fs::OFlags::PATH,
            rustix::fs::Mode::empty(),
        )?);
        assert_eq!(watch.observe_in(|| dir.open()), Ok(false));
        drop(File::open(&path)?);
        assert_eq!(watch.observe_in(|| dir.open()), Ok(true));
        assert_eq!(watch.observe_in(|| dir.open()), Ok(true));
        assert_eq!(dir.watch()?.observe_in(|| dir.open()), Ok(false));
        assert!(!format!("{watch:?}").contains("sibling"));
        Ok(())
    }

    #[test]
    fn old_handle_close_or_rename_is_ambiguous_and_stays_rejected() -> TestResult {
        let dir = Directory::create("old")?;
        let path = dir.0.join("disk");
        let held = File::create(&path)?;
        let mut watch = dir.watch()?;
        // A quiet queue cannot establish the absence of an earlier open.
        assert_eq!(watch.observe_in(|| dir.open()), Ok(false));
        drop(held);
        assert!(watch.observe_in(|| dir.open()).is_err());
        assert!(watch.observe_in(|| dir.open()).is_err());
        let mut watch = dir.watch()?;
        fs::rename(&path, dir.0.join("backup"))?;
        fs::rename(dir.0.join("backup"), &path)?;
        assert!(watch.observe_in(|| dir.open()).is_err());
        Ok(())
    }

    #[test]
    fn expired_replaced_or_removed_watch_never_recovers() -> TestResult {
        let dir = Directory::create("lost")?;
        let other = Directory::create("other")?;
        let mut watch = dir.watch()?;
        watch.queue.deadline = Instant::now();
        assert!(watch.observe_in(|| dir.open()).is_err());
        let mut watch = dir.watch()?;
        assert!(watch.observe_in(|| other.open()).is_err());
        assert!(watch.observe_in(|| dir.open()).is_err());
        let mut watch = dir.watch()?;
        inotify::remove_watch(&watch.queue.events, watch.queue.watch)?;
        assert!(watch.observe_in(|| dir.open()).is_err());
        assert!(watch.observe_in(|| dir.open()).is_err());
        Ok(())
    }

    #[test]
    fn unrelated_event_flood_vetoes_instead_of_truncating() -> TestResult {
        let dir = Directory::create("flood")?;
        let other = dir.0.join("other");
        File::create(&other)?;
        let mut watch = dir.watch()?;
        for _ in 0..MAX_EVENTS {
            drop(File::open(&other)?);
        }
        assert!(watch.observe_in(|| dir.open()).is_err());
        assert!(watch.observe_in(|| dir.open()).is_err());
        Ok(())
    }
}
