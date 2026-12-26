//! Read-only storage evidence under systemd's RestrictSUIDSGID filter.
//! Keep openat2 when available. The filter reports ENOSYS because seccomp
//! cannot inspect open_how. In that case use the display observer's pinned
//! component walk, checking the unique mount ID even for the final leaf.
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::{Errno, Result};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

const PROBE: OFlags = OFlags::PATH.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW);

pub(crate) fn beneath(root: &impl AsFd, path: &Path, flags: OFlags) -> Result<OwnedFd> {
    let required = OFlags::CLOEXEC | OFlags::NOFOLLOW;
    if !flags.contains(required)
        || !(flags - (required | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::PATH)).is_empty()
    {
        return Err(Errno::INVAL);
    }
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    match fs::openat2(root, path, flags, Mode::empty(), resolve) {
        Err(Errno::NOSYS) => walk(root.as_fd(), path, flags),
        other => other,
    }
}

fn mount(fd: &impl AsFd) -> Result<u64> {
    let mask = crate::removable_storage_kernel::UNIQUE;
    let stat = fs::statx(fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, mask)?;
    if stat.stx_mask & mask.bits() != mask.bits() || stat.stx_mnt_id == 0 {
        return Err(Errno::XDEV);
    }
    Ok(stat.stx_mnt_id)
}

fn trusted_directory(fd: &impl AsFd) -> Result<()> {
    let stat = fs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err(Errno::ACCESS);
    }
    Ok(())
}

fn walk(root: BorrowedFd<'_>, path: &Path, flags: OFlags) -> Result<OwnedFd> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.len() > 4096 || bytes.contains(&0) {
        return Err(Errno::INVAL);
    }
    trusted_directory(&root)?;
    let id = mount(&root)?;
    let mut parent: Option<OwnedFd> = None;
    let mut components = bytes.split(|b| *b == b'/').peekable();
    for _ in 0..64 {
        let name = components.next().ok_or(Errno::INVAL)?;
        if matches!(name, b"" | b"." | b"..") {
            return Err(Errno::INVAL);
        }
        let directory = parent.as_ref().map_or(root, AsFd::as_fd);
        let pin = fs::openat(directory, name, PROBE, Mode::empty())?;
        if mount(&pin)? != id {
            return Err(Errno::XDEV);
        }
        if components.peek().is_some() {
            trusted_directory(&pin)?;
            parent = Some(pin);
            continue;
        }
        let st = fs::fstat(&pin)?;
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind == FileType::Symlink {
            return Err(Errno::LOOP);
        }
        if flags.contains(OFlags::DIRECTORY) {
            trusted_directory(&pin)?;
        }
        // Device nodes are metadata only. Never reopen one for I/O.
        if flags.contains(OFlags::PATH) {
            return Ok(pin);
        }
        if !matches!(kind, FileType::Directory | FileType::RegularFile)
            || st.st_uid != 0
            || st.st_mode & 0o022 != 0
        {
            return Err(Errno::ACCESS);
        }
        let file = fs::openat(directory, name, flags, Mode::empty())?;
        let read = fs::fstat(&file)?;
        if mount(&file)? != id
            || st.st_dev != read.st_dev
            || st.st_ino != read.st_ino
            || st.st_mode != read.st_mode
            || st.st_uid != read.st_uid
        {
            return Err(Errno::STALE);
        }
        return Ok(file);
    }
    Err(Errno::NAMETOOLONG)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restricted_walk_refuses_aliases_mount_crossings_and_device_io() -> Result<()> {
        let root = fs::open("/", PROBE | OFlags::DIRECTORY, Mode::empty())?;
        let proc = fs::open("/proc", PROBE | OFlags::DIRECTORY, Mode::empty())?;
        let read = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        for path in [
            "",
            "/cmdline",
            "../proc/cmdline",
            "./cmdline",
            "self",
            "self/status",
            "sys//kernel",
        ] {
            assert!(walk(proc.as_fd(), Path::new(path), PROBE).is_err());
        }
        assert!(beneath(&proc, Path::new("cmdline"), read | OFlags::WRONLY).is_err());
        if mount(&proc).is_err() {
            assert!(walk(proc.as_fd(), Path::new("cmdline"), read).is_err());
            return Ok(());
        }
        assert!(walk(root.as_fd(), Path::new("proc/cmdline"), read).is_err());
        let ordinary = beneath(&proc, Path::new("cmdline"), read)?;
        let restricted = walk(proc.as_fd(), Path::new("cmdline"), read)?;
        assert_eq!(fs::fstat(&ordinary)?.st_ino, fs::fstat(&restricted)?.st_ino);
        let dev = fs::open("/dev", PROBE | OFlags::DIRECTORY, Mode::empty())?;
        walk(dev.as_fd(), Path::new("null"), PROBE)?;
        assert!(walk(dev.as_fd(), Path::new("null"), read).is_err());
        Ok(())
    }
}
