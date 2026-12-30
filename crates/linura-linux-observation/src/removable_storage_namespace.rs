//! Bounded kernel mount-namespace attestation for the *actual* bus peer.
//!
//! A caller's PID must first be authenticated independently by the system-bus
//! kernel credentials and live logind session. This is a **read-only,
//! non-authorizing** corroboration and proves neither global mount quiescence
//! nor authority to mutate the kernel or UDisks2.

mod references;
pub use references::{ProcessScope, RawReference, observe_raw_reference};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use linura_provider_sdk::ProviderError;

use crate::removable_storage_kernel::{KernelMountView, parse_mountinfo, sample_kernel_mountinfo};

const MAX_PROC_STAT_BYTES: u64 = 4096;
const MAX_PROC_MOUNTINFO_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountNamespaceIdentity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyCallerMountNamespace {
    pub caller_pid: u32,
    pub caller_process_start_ticks: u64,
    pub namespace: MountNamespaceIdentity,
    pub mount_view: KernelMountView,
}

fn invalid(reason: &str) -> ProviderError {
    ProviderError::InvalidState(reason.into())
}

fn read_bounded(path: &Path, bound: u64) -> Result<String, ProviderError> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| invalid("required live process mount evidence is unavailable"))?
        .take(bound + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("cannot read live process mount evidence"))?;
    if bytes.len() as u64 > bound {
        return Err(invalid("live process mount evidence exceeds its bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("live process mount evidence is not UTF-8"))
}

fn namespace_identity(metadata: &Metadata) -> MountNamespaceIdentity {
    MountNamespaceIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn read_namespace(path: &Path) -> Result<MountNamespaceIdentity, ProviderError> {
    let metadata =
        fs::metadata(path).map_err(|_| invalid("mount namespace identity is unavailable"))?;
    let namespace = namespace_identity(&metadata);
    if namespace.device == 0 || namespace.inode == 0 {
        return Err(invalid("mount namespace has invalid device or inode"));
    }
    Ok(namespace)
}

/// Parse /proc/<pid>/stat with the comm field surrounded by parentheses:
/// that field may contain spaces, so a whitespace-only split is unsafe.
/// Field 22 is starttime; after the closing parenthesis field 3 is index 0.
fn parse_start_ticks(stat: &str, expected_pid: u32) -> Result<u64, ProviderError> {
    let prefix = format!("{expected_pid} (");
    if expected_pid == 0 || !stat.starts_with(&prefix) {
        return Err(invalid("process stat PID is inconsistent"));
    }
    let close = stat
        .rfind(") ")
        .ok_or_else(|| invalid("process stat command boundary is missing"))?;
    let after = &stat[close + 2..];
    let fields: Vec<_> = after.split_whitespace().collect();
    if fields.len() < 20 || matches!(fields[0], "Z" | "X" | "x") {
        return Err(invalid("process is exited or its identity is incomplete"));
    }
    let start = fields[19];
    if start.is_empty() || start.len() > 20 || !start.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("process generation is not a bounded integer"));
    }
    let ticks = start
        .parse::<u64>()
        .map_err(|_| invalid("process generation overflows"))?;
    if ticks == 0 {
        return Err(invalid("process generation is absent"));
    }
    Ok(ticks)
}

fn review_same_namespace(
    caller: MountNamespaceIdentity,
    observer: MountNamespaceIdentity,
    caller_view: &KernelMountView,
    observer_view: &KernelMountView,
) -> Result<(), ProviderError> {
    if caller != observer || caller_view != observer_view {
        return Err(invalid(
            "authenticated user and authority have different mount namespace or mount state",
        ));
    }
    Ok(())
}

// A namespace inode survives a mount + unmount round trip. Retain the
// kernel's mount event cursor too, including while a user reviews a plan.
// Poll consumes that cursor, so a change or an error must stay observable.
enum MountEvent {
    Quiet(File),
    Changed,
    Lost,
}

struct MountWatch(std::sync::Mutex<MountEvent>);

impl MountWatch {
    fn open(pid: u32) -> Result<Self, ProviderError> {
        let file = File::open(format!("/proc/{pid}/mounts"))
            .map_err(|_| invalid("cannot pin mount event cursor"))?;
        if rustix::fs::fstatfs(&file)
            .map_err(|_| invalid("cannot verify mount source"))?
            .f_type
            != 0x9fa0
        {
            return Err(invalid("unexpected mount event source"));
        }
        Ok(Self(std::sync::Mutex::new(MountEvent::Quiet(file))))
    }

    fn changed(&self) -> Result<bool, ProviderError> {
        let lost = || invalid("mount event continuity unavailable");
        let mut cursor = self.0.try_lock().map_err(|_| lost())?;
        let MountEvent::Quiet(file) = &*cursor else {
            return match &*cursor {
                MountEvent::Changed => Ok(true),
                _ => Err(lost()),
            };
        };
        let mut fds = [PollFd::new(file, PollFlags::PRI)];
        let result = poll(&mut fds, Some(&Timespec::default()));
        let flags = fds[0].revents();
        match classify_event(result.ok(), flags) {
            Some(false) => Ok(false),
            Some(true) => {
                *cursor = MountEvent::Changed;
                Ok(true)
            }
            None => {
                *cursor = MountEvent::Lost;
                Err(lost())
            }
        }
    }

    fn require_quiet(&self) -> Result<(), ProviderError> {
        if self.changed()? {
            return Err(invalid("mount activity invalidated the original view"));
        }
        Ok(())
    }
}

fn classify_event(count: Option<usize>, flags: PollFlags) -> Option<bool> {
    match count {
        Some(0) if flags.is_empty() => Some(false),
        Some(1) if flags == PollFlags::PRI || flags == (PollFlags::PRI | PollFlags::ERR) => {
            Some(true)
        }
        _ => None,
    }
}

// Keep both kernel objects alive across a native boundary. A PID or
// namespace inode sampled twice alone does not pin either lifetime.
struct ProcessMountPin {
    pid: u32,
    process: OwnedFd,
    namespace: File,
    mounts: MountWatch,
    start: u64,
}

impl ProcessMountPin {
    fn pin(pid: u32) -> Result<Self, ProviderError> {
        let subject = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .filter(|_| pid > 1)
            .ok_or_else(|| invalid("invalid mount namespace subject"))?;
        let process = pidfd_open(subject, PidfdFlags::empty())
            .map_err(|_| invalid("mount namespace subject cannot be pinned"))?;
        let namespace = File::open(format!("/proc/{pid}/ns/mnt"))
            .map_err(|_| invalid("mount namespace cannot be pinned"))?;
        let mounts = MountWatch::open(pid)?;
        let start = parse_start_ticks(
            &read_bounded(Path::new(&format!("/proc/{pid}/stat")), MAX_PROC_STAT_BYTES)?,
            pid,
        )?;
        let lease = Self {
            pid,
            process,
            namespace,
            mounts,
            start,
        };
        lease.current()?;
        lease.mounts.require_quiet()?;
        Ok(lease)
    }

    fn current(&self) -> Result<MountNamespaceIdentity, ProviderError> {
        let sealed = namespace_identity(
            &self
                .namespace
                .metadata()
                .map_err(|_| invalid("lost pinned mount namespace"))?,
        );
        let mut fds = [PollFd::new(&self.process, PollFlags::IN)];
        if sealed != read_namespace(Path::new(&format!("/proc/{}/ns/mnt", self.pid)))?
            || poll(&mut fds, Some(&Timespec::default())) != Ok(0)
        {
            return Err(invalid("pinned caller exited or mount namespace changed"));
        }
        Ok(sealed)
    }
}

// Only this type can produce a managed caller view. A remote metadata
// sample must never relax the local namespace check.
pub(crate) struct CallerMountLease(ProcessMountPin);

impl CallerMountLease {
    pub(crate) fn pin(pid: u32) -> Result<Self, ProviderError> {
        let lease = Self(ProcessMountPin::pin(pid)?);
        lease.require_current()?;
        lease.0.mounts.require_quiet()?;
        Ok(lease)
    }

    pub(crate) fn require_current(&self) -> Result<MountNamespaceIdentity, ProviderError> {
        let sealed = self.0.current()?;
        if sealed != read_namespace(Path::new("/proc/thread-self/ns/mnt"))? {
            return Err(invalid("observer and caller mount namespaces differ"));
        }
        Ok(sealed)
    }

    /// The socket layer authenticates and pins the real parent. Retain its
    /// mount descriptor separately. Parentage never conveys permission.
    pub(crate) fn pin_launcher(pid: u32) -> Result<Self, ProviderError> {
        if pid <= 1 || pid == std::process::id() || Self::parent_pid() != Some(pid) {
            return Err(invalid("unexpected storage launcher"));
        }
        let lease = Self::pin(pid)?;
        lease.check_parent()?;
        Ok(lease)
    }

    fn parent_pid() -> Option<u32> {
        rustix::process::getppid().map(|p| p.as_raw_nonzero().get() as u32)
    }

    fn check_parent(&self) -> Result<(), ProviderError> {
        if Self::parent_pid() != Some(self.0.pid) {
            return Err(invalid("storage launcher changed"));
        }
        Ok(())
    }

    pub(crate) fn require_launcher_view(
        &self,
        worker: &ReadOnlyCallerMountNamespace,
    ) -> Result<(), ProviderError> {
        self.check_parent()?;
        if worker.caller_pid != std::process::id() {
            return Err(invalid("expected storage worker's own mount view"));
        }
        let launcher = self.observe()?;
        review_same_namespace(
            launcher.namespace,
            worker.namespace,
            &launcher.mount_view,
            &worker.mount_view,
        )?;
        self.check_parent()?;
        self.require_current()?;
        Ok(())
    }

    pub(crate) fn mount_activity(&self) -> Result<bool, ProviderError> {
        self.require_current()?;
        self.0.mounts.changed()
    }

    pub(crate) fn observe(&self) -> Result<ReadOnlyCallerMountNamespace, ProviderError> {
        self.0.mounts.require_quiet()?;
        self.require_current()?;
        let sample = sample_same_mount_namespace(self.0.pid)?;
        if sample.namespace != self.require_current()?
            || sample.caller_process_start_ticks != self.0.start
        {
            return Err(invalid("mount subject generation changed"));
        }
        self.0.mounts.require_quiet()?;
        Ok(sample)
    }
}

/// Read-only inventory of the observing process. No caller selection,
/// positive mount postcondition or conversion to a dispatch view.
#[derive(Eq, PartialEq)]
pub struct InventoryNamespace {
    pub namespace: MountNamespaceIdentity,
    mounts: crate::removable_storage_kernel::InventoryMounts,
}
impl std::fmt::Debug for InventoryNamespace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InventoryNamespace")
            .field("stacked", &self.stacked())
            .finish_non_exhaustive()
    }
}
impl InventoryNamespace {
    pub fn contains_device(&self, device: u64) -> bool {
        self.mounts.devices.contains(&device)
    }
    pub fn stacked(&self) -> bool {
        self.mounts.stacked
    }
}

pub fn inspect_inventory_namespace() -> Result<InventoryNamespace, ProviderError> {
    use crate::removable_storage_kernel::inventory_mounts;
    let lease = CallerMountLease::pin(std::process::id())?;
    let ns = lease.require_current()?;
    let source = read_bounded(Path::new("/proc/self/mountinfo"), MAX_PROC_MOUNTINFO_BYTES)?;
    let mounts = inventory_mounts(&source)?;
    if mounts
        != inventory_mounts(&read_bounded(
            Path::new("/proc/thread-self/mountinfo"),
            MAX_PROC_MOUNTINFO_BYTES,
        )?)?
        || ns != lease.require_current()?
    {
        return Err(invalid("mount inventory changed during inspection"));
    }
    lease.0.mounts.require_quiet()?;
    Ok(InventoryNamespace {
        namespace: ns,
        mounts,
    })
}

/// Prove that the observed process still has the same start generation and
/// namespace as the reading authority process. Other mount namespaces are
/// deliberately **unsupported** until a broader independently qualified
/// cross-namespace mount ownership/busy-writer verifier exists.
///
/// This witness does not permit any action, and must be revalidated by the
/// actual final user-session executor; it is not a PID lease or open PIDFD.
pub fn inspect_same_mount_namespace(
    authenticated_peer_pid: u32,
) -> Result<ReadOnlyCallerMountNamespace, ProviderError> {
    CallerMountLease::pin(authenticated_peer_pid)?.observe()
}

fn sample_same_mount_namespace(
    authenticated_peer_pid: u32,
) -> Result<ReadOnlyCallerMountNamespace, ProviderError> {
    if authenticated_peer_pid == 0 {
        return Err(invalid(
            "mount namespace requires an authenticated positive PID",
        ));
    }
    let base = format!("/proc/{authenticated_peer_pid}");
    let stat_path = format!("{base}/stat");
    let namespace_path = format!("{base}/ns/mnt");
    let mountinfo_path = format!("{base}/mountinfo");

    let before = parse_start_ticks(
        &read_bounded(Path::new(&stat_path), MAX_PROC_STAT_BYTES)?,
        authenticated_peer_pid,
    )?;
    let caller_ns = read_namespace(Path::new(&namespace_path))?;
    let observer_ns = read_namespace(Path::new("/proc/thread-self/ns/mnt"))?;
    if caller_ns != observer_ns {
        return Err(invalid("authenticated caller's mount namespace differs"));
    }
    let caller_view = parse_mountinfo(&read_bounded(
        Path::new(&mountinfo_path),
        MAX_PROC_MOUNTINFO_BYTES,
    )?)?;
    let observer_view = sample_kernel_mountinfo()?;
    let caller_ns_after = read_namespace(Path::new(&namespace_path))?;
    let observer_ns_after = read_namespace(Path::new("/proc/thread-self/ns/mnt"))?;
    let after = parse_start_ticks(
        &read_bounded(Path::new(&stat_path), MAX_PROC_STAT_BYTES)?,
        authenticated_peer_pid,
    )?;
    if before != after || caller_ns != caller_ns_after || observer_ns != observer_ns_after {
        return Err(invalid(
            "authenticated caller generation or mount namespace changed during the read",
        ));
    }
    review_same_namespace(caller_ns, observer_ns, &caller_view, &observer_view)?;
    Ok(ReadOnlyCallerMountNamespace {
        caller_pid: authenticated_peer_pid,
        caller_process_start_ticks: before,
        namespace: caller_ns,
        mount_view: caller_view,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_events_and_poll_errors_cannot_be_consumed_as_quiet() {
        assert_eq!(classify_event(Some(0), PollFlags::empty()), Some(false));
        for change in [PollFlags::PRI, PollFlags::PRI | PollFlags::ERR] {
            assert_eq!(classify_event(Some(1), change), Some(true));
        }
        for bad in [
            PollFlags::ERR,
            PollFlags::NVAL,
            PollFlags::PRI | PollFlags::HUP,
        ] {
            assert_eq!(classify_event(Some(1), bad), None);
        }
        assert_eq!(classify_event(None, PollFlags::empty()), None);
        for event in [MountEvent::Lost, MountEvent::Changed] {
            let cursor = MountWatch(std::sync::Mutex::new(event));
            assert!(cursor.require_quiet().is_err());
            assert!(cursor.require_quiet().is_err());
        }
    }

    fn stat(pid: u32, start: u64, command: &str) -> String {
        let mut parts = vec!["S".to_owned()];
        parts.extend((0..18).map(|_| "0".to_owned()));
        parts.push(start.to_string());
        format!("{pid} ({command}) {}", parts.join(" "))
    }

    #[test]
    fn process_identity_parser_handles_spaced_names_and_pid_substitution() {
        let fixture = stat(451, 9_876_543, "my strange) command");
        assert_eq!(parse_start_ticks(&fixture, 451), Ok(9_876_543));
        assert!(parse_start_ticks(&fixture, 452).is_err());
        assert!(parse_start_ticks(&stat(451, 0, "test"), 451).is_err());
        assert!(parse_start_ticks("451 (missing boundary", 451).is_err());
        assert!(parse_start_ticks("0 (test) S", 0).is_err());
    }

    #[test]
    fn namespace_and_mount_state_must_both_match() {
        let ns = MountNamespaceIdentity {
            device: 4,
            inode: 57,
        };
        let mut view = parse_mountinfo("").unwrap_or_else(|e| unreachable!("{e}"));
        assert!(review_same_namespace(ns, ns, &view, &view).is_ok());
        assert!(
            review_same_namespace(
                ns,
                MountNamespaceIdentity {
                    device: 4,
                    inode: 58,
                },
                &view,
                &view,
            )
            .is_err()
        );
        let original = view.clone();
        view = parse_mountinfo("34 25 8:1 / /media/usb rw - ext4 /dev/sdb1 rw\n")
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(review_same_namespace(ns, ns, &original, &view).is_err());
    }

    #[test]
    fn caller_lease_detects_process_exit_and_rejects_nonprocess_ids() {
        for pid in [0, 1, u32::MAX] {
            assert!(CallerMountLease::pin(pid).is_err());
        }
        // A child sharing our namespace must no longer be admissible
        // after exit, even with its namespace still held open.
        use std::process::{Command, Stdio};
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let lease = CallerMountLease::pin(child.id()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(lease.require_current().is_ok());
        // A live same-namespace peer is insufficient without parentage.
        assert!(CallerMountLease::pin_launcher(child.id()).is_err());
        assert!(CallerMountLease::pin_launcher(std::process::id()).is_err());
        assert!(lease.check_parent().is_err());
        drop(child.stdin.take());
        assert!(child.wait().is_ok_and(|s| s.success()));
        assert!(lease.require_current().is_err());
        assert!(lease.observe().is_err());
    }

    #[test]
    fn untrusted_zero_pid_never_selects_ambient_process() {
        assert!(inspect_same_mount_namespace(0).is_err());
    }
}
