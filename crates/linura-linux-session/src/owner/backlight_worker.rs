//! Original-login worker entry and single-use identity exchange.
//! Panel review acknowledges correlation only. Dispatch requires its own
//! invocation, independent worker qualification and a final live release.
mod dispatch;
mod storage;
mod storage_dispatch;
mod storage_ingress;
pub use storage::StorageSelection;
pub(super) use storage_dispatch::StorageSpend;
pub use storage_dispatch::{StorageDispatch, StorageMountReply, StorageWitness};
mod reservation;
pub use reservation::BacklightReservationReview;
use reservation::Exchange;
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::session_worker::{FLAGS, Peer, Window, os, require, socket, unavailable};
use super::{NativeSessionChannel, NativeSessionRole};
use crate::account::{local_authority_ids, local_backlight_entry_gid};
use linura_core::{ResourceId, SessionEpoch};
use linura_provider_sdk::ComponentDigest;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{self, SocketAddrUnix};
use rustix::{process, thread};
use sha2::{Digest, Sha256};
use std::process::{Command, Stdio};

const IMAGE: &str = "/usr/lib/linura/linura-backlight-worker";
const MANIFEST: &str = "/usr/lib/linura/linura-backlight-worker.sha256";
const IDENTIFY: &str = "linura.backlight.identify.v4 ";
const ABSENCE: &str = "linura.backlight.absent.v5 ";
const DISPATCH: &str = "linura.backlight.dispatch.v1 ";
const STORAGE: &str = "linura.storage.review.v1 ";
const STORAGE_DISPATCH: &str = "linura.storage.dispatch.v2 ";
const READY: &str = "linura.backlight.subject.v4 ";
const DONE: &str = "linura.backlight.close.v4";
const RECHECK: &str = "linura.backlight.recheck.v4 ";
const CONFIRMED: &str = "linura.backlight.confirmed.v4 ";

fn challenge() -> Result<String, String> {
    let mut bytes = [0; 32];
    let mut random = File::open("/dev/urandom").map_err(|_| unavailable())?;
    let m = random.metadata().map_err(|_| unavailable())?;
    require(m.mode() & 0o170000 == 0o020000 && m.rdev() == rustix::fs::makedev(1, 9))?;
    random.read_exact(&mut bytes).map_err(|_| unavailable())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn recheck(packet: &str) -> Result<&str, String> {
    let nonce = packet.strip_prefix(RECHECK).ok_or_else(unavailable)?;
    require(nonce.len() == 64 && nonce.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')))?;
    Ok(nonce)
}

fn confirmation(nonce: &str, evidence: ComponentDigest) -> String {
    format!("{CONFIRMED}{nonce} {evidence}")
}

fn close(receipt: ComponentDigest) -> String {
    format!("{DONE} {receipt}")
}

fn stamp(image: &Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        image.dev(),
        image.ino(),
        image.ctime(),
        image.ctime_nsec(),
        image.len()
    )
}

fn open_fixed(path: &str, executable: bool) -> Result<File, String> {
    require(super::immutable_file(Path::new(path), executable))?;
    let file: File = os(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ))?
    .into();
    Ok(file)
}

fn manifest_digest(bytes: &[u8]) -> Result<ComponentDigest, String> {
    require(bytes.len() == 65 && bytes.last() == Some(&b'\n'))?;
    let hex = std::str::from_utf8(&bytes[..64]).map_err(|_| unavailable())?;
    let digest = ComponentDigest::parse_hex(hex).map_err(|_| unavailable())?;
    require(digest.to_hex() == hex && digest != ComponentDigest::from_bytes([0; 32]))?;
    Ok(digest)
}

fn package_digest() -> Result<ComponentDigest, String> {
    let file = open_fixed(MANIFEST, false)?;
    let m = file.metadata().map_err(|_| unavailable())?;
    require(
        m.is_file()
            && m.uid() == 0
            && m.gid() == 0
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o644
            && m.len() == 65,
    )?;
    let mut bytes = Vec::new();
    file.take(66)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    manifest_digest(&bytes)
}

fn installed(gid: u32) -> Result<(File, Metadata), String> {
    let file = open_fixed(IMAGE, true)?;
    let m = file.metadata().map_err(|_| unavailable())?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == 0
            && m.gid() == gid
            && m.mode() & 0o7777 == 0o2755
            && (1..=128 * 1024 * 1024).contains(&m.len()),
    )?;
    Ok((file, m))
}

// The digest is an independent immutable package input, never computed from
// the executing process and then trusted as its own expected identity.
fn verified_image(group: u32, window: &Window) -> Result<(String, ComponentDigest), String> {
    let expected = package_digest()?;
    let (mut file, before) = installed(group)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    let mut total = 0u64;
    loop {
        window.remaining()?;
        let n = file.read(&mut buf).map_err(|_| unavailable())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        require(total <= before.len())?;
        hash.update(&buf[..n]);
    }
    require(
        total == before.len() && ComponentDigest::from_bytes(hash.finalize().into()) == expected,
    )?;
    let after = file.metadata().map_err(|_| unavailable())?;
    require(
        stamp(&before) == stamp(&after)
            && stamp(&installed(group)?.1) == stamp(&before)
            && package_digest()? == expected,
    )?;
    window.remaining()?;
    Ok((stamp(&before), expected))
}

/// A fixed, unprivileged login-side launcher. The parent cannot grant an
/// effect. Control authenticates the child independently on its own socket.
pub fn supervise_backlight_probe(
    confirm: impl FnOnce(Duration) -> Result<u32, String>,
) -> Result<(), String> {
    let window = Window::new(Instant::now() + Duration::from_secs(2))?;
    require(
        !process::getuid().is_root()
            && process::getuid() == process::geteuid()
            && !process::getgid().is_root()
            && process::getgid() == process::getegid(),
    )?;
    let group = local_backlight_entry_gid()?;
    let (image, digest) = verified_image(group, &window)?;
    let mut child = probe_command().spawn().map_err(|_| unavailable())?;
    let result = (|| {
        let pid = process::Pid::from_raw(i32::try_from(child.id()).map_err(|_| unavailable())?)
            .ok_or_else(unavailable)?;
        let pidfd = os(process::pidfd_open(pid, process::PidfdFlags::empty()))?;
        // The parent never selects the worker PID. Control must discover
        // the same live child independently through the protected endpoint.
        require(confirm(window.remaining()?)? == child.id())?;
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        let timeout = Timespec::try_from(window.remaining()?).map_err(|_| unavailable())?;
        require(
            os(poll(&mut fds, Some(&timeout)))? == 1 && fds[0].revents().contains(PollFlags::IN),
        )?;
        require(
            child
                .try_wait()
                .map_err(|_| unavailable())?
                .is_some_and(|status| status.success()),
        )?;
        require(
            local_backlight_entry_gid()? == group
                && stamp(&installed(group)?.1) == image
                && package_digest()? == digest,
        )?;
        window.remaining()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn probe_command() -> Command {
    let mut cmd = Command::new(IMAGE);
    cmd.current_dir("/")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn require_installed_process(group: u32) -> Result<String, String> {
    let (_, image) = installed(group)?;
    let running = std::fs::metadata("/proc/self/exe").map_err(|_| unavailable())?;
    require((running.dev(), running.ino()) == (image.dev(), image.ino()))?;
    Ok(stamp(&image))
}

fn proc_fact(path: &str, limit: u64) -> Result<String, String> {
    let file = File::from(os(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    ))?);
    require(os(rustix::fs::fstatfs(&file))?.f_type == 0x9fa0)?;
    let mut value = String::new();
    file.take(limit + 1)
        .read_to_string(&mut value)
        .map_err(|_| unavailable())?;
    require(value.ends_with('\n') && value.len() as u64 <= limit)?;
    Ok(value)
}

fn safe_group_drop(policy: &str) -> bool {
    matches!(policy, "0\n" | "2\n")
}

fn original_ids(status: &str, uid: u32, gid: u32) -> bool {
    let field = |key: &str| {
        let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next()?.trim();
        values.next().is_none().then_some(value)
    };
    let exact = |key: &str, id: u32| {
        field(key).is_some_and(|ids| {
            let expected = id.to_string();
            ids.split_ascii_whitespace().eq([expected.as_str(); 4])
        })
    };
    exact("Uid:", uid)
        && exact("Gid:", gid)
        && field("TracerPid:") == Some("0")
        && field("NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
            .iter()
            .all(|key| field(key) == Some("0000000000000000"))
        && field("Seccomp:") == Some("0")
}

fn require_original_ids() -> Result<(), String> {
    require(os(process::dumpable_behavior())? == process::DumpableBehavior::NotDumpable)?;
    require(std::env::current_dir().map_err(|_| unavailable())? == Path::new("/"))?;
    require(original_ids(
        &proc_fact("/proc/self/status", 16384)?,
        process::getuid().as_raw(),
        process::getgid().as_raw(),
    ))
}

fn check_process() -> Result<(), String> {
    let caps = os(thread::capabilities(None))?;
    require(caps.effective.is_empty() && caps.permitted.is_empty() && caps.inheritable.is_empty())?;
    let mut tasks = std::fs::read_dir("/proc/self/task").map_err(|_| unavailable())?;
    require(tasks.next().is_some_and(|e| e.is_ok()) && tasks.next().is_none())?;
    drop(tasks);
    for fd in 0..3 {
        let info = std::fs::metadata(format!("/proc/self/fd/{fd}")).map_err(|_| unavailable())?;
        require(info.mode() & 0o170000 == 0o020000 && info.rdev() == rustix::fs::makedev(1, 3))?;
    }
    let dir = os(rustix::fs::open(
        "/proc/self/fd",
        rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ))?;
    let own = dir.as_raw_fd().to_string();
    for entry in os(rustix::fs::Dir::new(dir))? {
        let entry = os(entry)?;
        let name = entry.file_name().to_bytes();
        require(matches!(name, b"." | b".." | b"0" | b"1" | b"2") || name == own.as_bytes())?;
    }
    Ok(())
}

fn address(uid: u32) -> Result<SocketAddrUnix, String> {
    require(!matches!(uid, 0 | u32::MAX))?;
    os(SocketAddrUnix::new_abstract_name(
        format!("linura.backlight.identity.v4.{uid}").as_bytes(),
    ))
}

/// Fixed, non-sensitive failures for the installed image. Distinguish an
/// actual rejection at the peer boundary from failure to reach a listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BacklightEntryError {
    Launch = 1,
    Environment = 20,
    Group = 21,
    Image = 22,
    Loader = 23,
    Isolation = 24,
    Listener = 25,
    Drop = 26,
    Credentials = 27,
    Parent = 28,
    Accept = 29,
    ForeignPeer = 30,
    Protocol = 31,
    Directory = 32,
}

// This runs before any threads, IPC reads, bus connection or provider calls.
// The empty entry group grants no device, file or service permissions. The
// kernel records the listener credentials before we permanently discard it.
fn enter(window: &Window) -> Result<OwnedFd, BacklightEntryError> {
    use BacklightEntryError as Entry;
    let mut stage = Entry::Launch;
    let result: Result<OwnedFd, String> = (|| {
        let uid = process::getuid();
        let real = process::getgid();
        require(
            !uid.is_root()
                && uid == process::geteuid()
                && !real.is_root()
                && real != process::getegid()
                && os(process::dumpable_behavior())? != process::DumpableBehavior::Dumpable,
        )?;
        stage = Entry::Environment;
        os(process::set_dumpable_behavior(
            process::DumpableBehavior::NotDumpable,
        ))?;
        os(process::setrlimit(
            process::Resource::Core,
            process::Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        ))?;
        os(thread::set_no_new_privs(true))?;
        require(
            std::env::args_os().eq([std::ffi::OsString::from(IMAGE)])
                && std::env::vars_os().next().is_none(),
        )?;
        stage = Entry::Directory;
        require(std::env::current_dir().map_err(|_| unavailable())? == Path::new("/"))?;
        stage = Entry::Group;
        let group = local_backlight_entry_gid()?;
        require(
            process::getegid().as_raw() == group
                && !os(process::getgroups())?
                    .iter()
                    .any(|g| g.as_raw() == group || g.is_root()),
        )?;
        stage = Entry::Image;
        require(verified_image(group, window)?.0 == require_installed_process(group)?)?;
        // /proc/self/auxv is root-only for a non-dumpable user process.
        // The pinned rustix libc-auxv implementation directly calls glibc
        // getauxval(AT_SECURE). Never temporarily enable dumps to inspect proc.
        stage = Entry::Loader;
        require(rustix::runtime_5edd8d90a46b646a::linux_secure())?;
        stage = Entry::Isolation;
        check_process()?;
        stage = Entry::Listener;
        let listener = socket()?;
        os(net::bind(&listener, &address(uid.as_raw())?))?;
        os(net::listen(&listener, 1))?;
        // Like the S21 compositor, reject a kernel policy that would make
        // the process attachable during the effective group transition.
        stage = Entry::Drop;
        require(safe_group_drop(&proc_fact(
            "/proc/sys/fs/suid_dumpable",
            2,
        )?))?;
        os(thread::set_thread_res_gid(real, real, real))?;
        os(process::set_dumpable_behavior(
            process::DumpableBehavior::NotDumpable,
        ))?;
        require(
            process::getgid() == real
                && process::getegid() == real
                && os(thread::no_new_privs())?
                && os(process::dumpable_behavior())? == process::DumpableBehavior::NotDumpable,
        )?;
        stage = Entry::Credentials;
        require_original_ids()?;
        Ok(listener)
    })();
    result.map_err(|_| stage)
}

// Keep the launch relationship across secure entry and every exchange.
// Parentage never conveys permission. Control separately retains the
// initiating broker subject and compares its PID in the evidence digest.
struct Launcher {
    pid: process::Pid,
    process: OwnedFd,
}

impl Launcher {
    fn pin(pid: process::Pid) -> Result<Self, String> {
        require(pid.as_raw_nonzero().get() > 1 && process::getppid() == Some(pid))?;
        let process = os(process::pidfd_open(pid, process::PidfdFlags::empty()))?;
        let launcher = Self { pid, process };
        launcher.check()?;
        Ok(launcher)
    }

    fn check(&self) -> Result<(), String> {
        require(process::getppid() == Some(self.pid))?;
        super::session_worker::require_live(&self.process)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    StorageReview,
    StorageDispatch,
    Absence,
    Review,
    Dispatch,
}

/// A single-shot private request. Selection is fixed before worker review.
/// No serialized authority or caller-supplied command.
pub struct BacklightWorkerRequest {
    launcher: Launcher,
    control: Peer,
    epoch: SessionEpoch,
    window: Window,
    purpose: Purpose,
}
impl std::fmt::Debug for BacklightWorkerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklightWorkerRequest")
            .finish_non_exhaustive()
    }
}
fn identify(text: &str, uid: u32) -> Result<(SessionEpoch, Purpose), String> {
    let (resource, purpose) = if let Some(resource) = text.strip_prefix(ABSENCE) {
        (resource, Purpose::Absence)
    } else if let Some(resource) = text.strip_prefix(STORAGE) {
        (resource, Purpose::StorageReview)
    } else if let Some(resource) = text.strip_prefix(STORAGE_DISPATCH) {
        (resource, Purpose::StorageDispatch)
    } else if let Some(resource) = text.strip_prefix(DISPATCH) {
        (resource, Purpose::Dispatch)
    } else {
        (
            text.strip_prefix(IDENTIFY).ok_or_else(unavailable)?,
            Purpose::Review,
        )
    };
    let resource = ResourceId::new(resource).map_err(|_| unavailable())?;
    let epoch = SessionEpoch::from_resource(&resource).map_err(|_| unavailable())?;
    require(uid != 0 && epoch.uid() == uid && epoch.resource_id().as_ref() == Ok(&resource))?;
    Ok((epoch, purpose))
}
impl BacklightWorkerRequest {
    /// Called only as the first action of the dedicated executable.
    pub fn accept() -> Result<Self, BacklightEntryError> {
        use BacklightEntryError as Entry;
        let window =
            Window::new(Instant::now() + Duration::from_secs(2)).map_err(|_| Entry::Launch)?;
        let parent = process::getppid().ok_or(Entry::Launch)?;
        let listener = enter(&window)?;
        // Open only after the inherited-descriptor check.
        let launcher = Launcher::pin(parent).map_err(|_| Entry::Parent)?;
        window.readable(&listener).map_err(|_| Entry::Accept)?;
        let fd = net::accept_with(&listener, FLAGS).map_err(|_| Entry::Accept)?;
        drop(listener);
        let (uid, gid) = local_authority_ids().map_err(|_| Entry::Group)?;
        require(uid != process::getuid().as_raw()).map_err(|_| Entry::Group)?;
        let credentials = net::sockopt::socket_peercred(&fd).map_err(|_| Entry::Accept)?;
        if credentials.uid.as_raw() != uid || credentials.gid.as_raw() != gid {
            return Err(Entry::ForeignPeer);
        }
        let control = Peer::pin(fd, uid, gid, false).map_err(|_| Entry::Credentials)?;
        let packet = control.receive(&window).map_err(|_| Entry::Protocol)?;
        let (epoch, purpose) =
            identify(&packet, process::getuid().as_raw()).map_err(|_| Entry::Protocol)?;
        launcher.check().map_err(|_| Entry::Parent)?;
        Ok(Self {
            launcher,
            control,
            epoch,
            window,
            purpose,
        })
    }
    pub fn epoch(&self) -> &SessionEpoch {
        &self.epoch
    }
    pub fn requires_empty_inventory(&self) -> bool {
        self.purpose == Purpose::Absence
    }
    pub fn launcher_pid(&self) -> u32 {
        self.launcher.pid.as_raw_nonzero().get() as u32
    }
    pub fn authority_pid(&self) -> u32 {
        self.control.credentials.pid.as_raw_nonzero().get() as u32
    }
    pub fn authority_uid(&self) -> u32 {
        self.control.credentials.uid.as_raw()
    }
    pub fn finish_absence(
        self,
        sender: &str,
        revalidate: impl FnOnce() -> Result<ComponentDigest, String>,
        observe_after_release: impl FnOnce() -> Result<ComponentDigest, String>,
    ) -> Result<(), String> {
        require(self.requires_empty_inventory())?;
        self.finish(sender, revalidate, |exchange, request, image| {
            let expected = exchange.panel;
            dispatch::accept_inventory(
                &request.control,
                &request.window,
                exchange.absence()?,
                || request.check_entry(image),
                || require(observe_after_release()? == expected),
            )
        })
    }

    pub fn serve_panel(
        self,
        sender: &str,
        revalidate: impl FnOnce() -> Result<ComponentDigest, String>,
        verify: impl FnOnce(
            &BacklightReservationReview,
        ) -> Result<linura_provider_sdk::EffectDescriptor, String>,
        dispatch: impl FnOnce(
            &BacklightReservationReview,
            ComponentDigest,
            &dyn Fn() -> Result<(), String>,
            &dyn Fn() -> Result<(), String>,
        ) -> Result<u64, String>,
    ) -> Result<(), String> {
        require(matches!(self.purpose, Purpose::Review | Purpose::Dispatch))?;
        self.finish(sender, revalidate, |exchange, request, image| {
            let (receipt, review) =
                exchange.accept(&request.control, &request.window, |review| {
                    request.launcher.check()?;
                    let effect = verify(review)?;
                    request.launcher.check()?;
                    require_original_ids()?;
                    require(require_installed_process(local_backlight_entry_gid()?)? == image)?;
                    Ok(effect)
                })?;
            if request.purpose == Purpose::Review {
                return Ok(receipt);
            }
            require(request.purpose == Purpose::Dispatch)?;
            dispatch::accept(
                &request.control,
                &request.window,
                &review,
                receipt,
                || request.check_entry(image),
                dispatch,
            )
        })
    }

    fn check_entry(&self, image: &str) -> Result<(), String> {
        self.launcher.check()?;
        require_original_ids()?;
        require(require_installed_process(local_backlight_entry_gid()?)? == image)
    }

    fn finish(
        self,
        sender: &str,
        revalidate: impl FnOnce() -> Result<ComponentDigest, String>,
        complete: impl FnOnce(Exchange<'_>, &Self, &str) -> Result<ComponentDigest, String>,
    ) -> Result<(), String> {
        require(
            super::unique_name(sender)
                && process::getuid().as_raw() == self.epoch.uid()
                && process::getuid() == process::geteuid()
                && process::getgid() == process::getegid()
                && os(thread::no_new_privs())?
                && os(process::dumpable_behavior())? == process::DumpableBehavior::NotDumpable,
        )?;
        require_original_ids()?;
        self.launcher.check()?;
        let image = require_installed_process(local_backlight_entry_gid()?)?;
        self.control
            .send(&self.window, &format!("{READY}{image} {sender}"))?;
        let message = self.control.receive(&self.window)?;
        let nonce = recheck(&message)?;
        self.launcher.check()?;
        let evidence = revalidate()?;
        self.launcher.check()?;
        require_original_ids()?;
        require(require_installed_process(local_backlight_entry_gid()?)? == image)?;
        self.control
            .send(&self.window, &confirmation(nonce, evidence))?;
        let receipt = complete(
            Exchange {
                epoch: &self.epoch,
                sender,
                control: self.authority_pid(),
                worker: std::process::id(),
                nonce,
                panel: evidence,
            },
            &self,
            &image,
        )?;
        require(self.control.receive(&self.window)? == close(receipt))?;
        self.launcher.check()
    }
}

impl NativeSessionChannel {
    /// The listener and the live sender have to be the same login process.
    /// The composition root independently checks the broker ProcessFD, bus
    /// identity, logind epoch and physical baseline before acknowledging.
    pub fn review_backlight_reservation<Recheck: Fn() -> Result<(), String>>(
        &self,
        review: BacklightReservationReview,
        binding: &linura_provider_sdk::ExecutionBinding,
        deadline: Instant,
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(ComponentDigest, Recheck), String>,
    ) -> Result<(), String> {
        self.probe_worker(
            review.target.epoch(),
            deadline,
            (IDENTIFY, None),
            check,
            |exchange, worker, window, revalidate, _| {
                revalidate()?;
                let receipt = exchange.submit(worker, window, &review, binding)?;
                revalidate()?;
                Ok(receipt)
            },
        )
        .map(|_| ())
    }

    /// Consume a reserved handoff on one authenticated connection. The
    /// timestamp is from the worker just before its acknowledged native call.
    /// Every error is indeterminate. Never repeat the reservation or dispatch.
    pub fn dispatch_backlight_reservation<Recheck: Fn() -> Result<(), String>>(
        &self,
        review: BacklightReservationReview,
        binding: &linura_provider_sdk::ExecutionBinding,
        deadline: Instant,
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(ComponentDigest, Recheck), String>,
        enrollment: ComponentDigest,
    ) -> Result<u64, String> {
        let mut dispatched = None;
        self.probe_worker(
            review.target.epoch(),
            deadline,
            (DISPATCH, None),
            check,
            |exchange, worker, window, revalidate, check_peer| {
                revalidate()?;
                let receipt = exchange.submit(worker, window, &review, binding)?;
                revalidate()?;
                let (result, at) =
                    dispatch::submit(worker, window, &review, receipt, enrollment, || {
                        check_peer()?;
                        revalidate()
                    })?;
                dispatched = Some(at);
                Ok(result)
            },
        )?;
        dispatched.ok_or_else(unavailable)
    }

    /// Corroborate the absence of hardware only. No effect or panel proof.
    pub fn probe_backlight_absence<Recheck: FnOnce() -> Result<(), String>>(
        &self,
        epoch: &SessionEpoch,
        deadline: Instant,
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(ComponentDigest, Recheck), String>,
    ) -> Result<u32, String> {
        self.probe_worker(
            epoch,
            deadline,
            (ABSENCE, None),
            check,
            |exchange, worker, window, revalidate, check_peer| {
                self.require_backlight_challenge(
                    exchange.sender,
                    epoch.uid(),
                    exchange.worker,
                    window.deadline,
                )
                .map_err(|_| "worker-challenge-required")?;
                dispatch::submit_inventory(worker, window, exchange.absence()?, || {
                    check_peer()?;
                    revalidate()
                })
            },
        )
    }

    fn probe_worker<Recheck: FnOnce() -> Result<(), String>>(
        &self,
        epoch: &SessionEpoch,
        deadline: Instant,
        (purpose, storage): (&'static str, Option<&StorageSelection>),
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(ComponentDigest, Recheck), String>,
        complete: impl FnOnce(
            Exchange<'_>,
            &Peer,
            &Window,
            Recheck,
            &dyn Fn() -> Result<(), String>,
        ) -> Result<ComponentDigest, String>,
    ) -> Result<u32, String> {
        let window = Window::new(deadline)?;
        let started = crate::bus::probe_started_before(window.deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let (uid, gid) = local_authority_ids()?;
        require(
            process::getuid().as_raw() == uid
                && process::geteuid().as_raw() == uid
                && process::getgid().as_raw() == gid
                && process::getegid().as_raw() == gid
                && uid != epoch.uid(),
        )?;
        let group = local_backlight_entry_gid()?;
        let (image, digest) = verified_image(group, &window)?;
        let target = address(epoch.uid())?;
        // A newly spawned child may still be verifying its installed image.
        // Wait only on the absence diagnostic, before connecting to any peer.
        // Once connected, any error is final. No packet is ever retried.
        let startup = Instant::now();
        let fd = loop {
            let fd = socket()?;
            match net::connect(&fd, &target) {
                Ok(()) => break fd,
                Err(rustix::io::Errno::CONNREFUSED)
                    if purpose == ABSENCE && startup.elapsed() < Duration::from_millis(150) =>
                {
                    std::thread::sleep(window.remaining()?.min(Duration::from_millis(5)));
                }
                _ => return Err("worker-connect".into()),
            }
        };
        let worker = Peer::pin(fd, epoch.uid(), group, true).map_err(|_| "worker-pin")?;
        worker
            .send(
                &window,
                &format!(
                    "{purpose}{}",
                    epoch.resource_id().map_err(|_| unavailable())?.as_str()
                ),
            )
            .map_err(|_| "worker-identify")?;
        require(matches!(purpose, STORAGE | STORAGE_DISPATCH) == storage.is_some())?;
        if let Some(selection) = storage {
            selection.send(&worker, &window)?;
        }
        let reply = worker.receive(&window).map_err(|_| "worker-subject")?;
        let sender = reply
            .strip_prefix(&format!("{READY}{image} "))
            .filter(|s| super::unique_name(s))
            .ok_or("worker-subject-image")?;
        let (expected, revalidate) = check(
            self.connection.server_guid(),
            sender,
            worker.credentials.pid.as_raw_nonzero().get() as u32,
            window.remaining()?,
        )?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        // Generate only after Control has independently checked the sender.
        // Buffered confirmations from an earlier invocation cannot complete it.
        let nonce = challenge()?;
        worker
            .send(&window, &format!("{RECHECK}{nonce}"))
            .map_err(|_| "worker-challenge")?;
        require(
            worker.receive(&window).map_err(|_| "worker-confirmation")?
                == confirmation(&nonce, expected),
        )
        .map_err(|_| "worker-digest")?;
        // Keep the worker alive on this socket until the final broker check.
        let check_peer = || {
            window.remaining()?;
            self.require_role_started(NativeSessionRole::Control, started)?;
            require(local_backlight_entry_gid()? == group && local_authority_ids()? == (uid, gid))?;
            require(image == stamp(&installed(group)?.1) && package_digest()? == digest)
        };
        let receipt = complete(
            Exchange {
                epoch,
                sender,
                control: std::process::id(),
                worker: worker.credentials.pid.as_raw_nonzero().get() as u32,
                nonce: &nonce,
                panel: expected,
            },
            &worker,
            &window,
            revalidate,
            &check_peer,
        )?;
        check_peer()?;
        worker.send(&window, &close(receipt))?;
        Ok(worker.credentials.pid.as_raw_nonzero().get() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    #[test]
    fn exact_identification_request_excludes_mutations_and_cross_login_aliases() {
        let epoch = ok(SessionEpoch::new(
            ok(linura_core::BootId::new(
                "abcd1234-1234-4567-89ab-0123456789ab",
            )),
            1000,
            "c2",
            42,
        ));
        let request = format!("{IDENTIFY}{}", ok(epoch.resource_id()).as_str());
        assert_eq!(
            identify(&request, 1000),
            Ok((epoch.clone(), Purpose::Review))
        );
        assert_eq!(
            identify(&request.replace(IDENTIFY, ABSENCE), 1000),
            Ok((epoch.clone(), Purpose::Absence))
        );
        assert_eq!(
            identify(&request.replace(IDENTIFY, DISPATCH), 1000),
            Ok((epoch, Purpose::Dispatch))
        );
        assert_eq!(
            identify(&request.replace(IDENTIFY, STORAGE), 1000).map(|p| p.1),
            Ok(Purpose::StorageReview)
        );
        assert_eq!(
            identify(&request.replace(IDENTIFY, STORAGE_DISPATCH), 1000).map(|p| p.1),
            Ok(Purpose::StorageDispatch)
        );
        assert!(
            identify(
                &request.replace(IDENTIFY, "linura.storage.dispatch.v1 "),
                1000
            )
            .is_err()
        );
        assert!(identify(&format!("{STORAGE}{request}"), 1000).is_err());
        assert!(identify(&format!("{ABSENCE}{request}"), 1000).is_err());
        for uid in [0, 1001, u32::MAX] {
            assert!(identify(&request, uid).is_err());
        }
        for wrong in [
            request.replace("1000", "01000"),
            request.replace(IDENTIFY, READY),
            request.replace(IDENTIFY, "linura.backlight.absent.v4 "),
            format!("{request}\n"),
            format!("{request} native_value=1"),
            format!("{request}\0"),
            DONE.into(),
            String::new(),
        ] {
            assert!(identify(&wrong, 1000).is_err());
        }
        assert!(address(0).is_err());
        assert!(address(u32::MAX).is_err());
        assert!(enter(&ok(Window::new(Instant::now() + Duration::from_secs(2)))).is_err());
    }

    #[test]
    fn recheck_is_fresh_canonical_and_domain_separated() {
        let nonce = ok(challenge());
        assert_ne!(nonce, ok(challenge()));
        let packet = format!("{RECHECK}{nonce}");
        assert_eq!(ok(recheck(&packet)), nonce);
        for wrong in [
            format!("{CONFIRMED}{nonce}"),
            format!("{RECHECK}{}", "A".repeat(64)),
            format!("{packet}0"),
            format!("{packet}\0"),
            packet[..packet.len() - 1].into(),
            DONE.into(),
        ] {
            assert!(recheck(&wrong).is_err());
        }
    }

    #[test]
    fn confirmation_requires_both_the_fresh_challenge_and_the_same_panel() {
        let nonce = ok(challenge());
        let inventory = ComponentDigest::from_bytes([1; 32]);
        let reply = confirmation(&nonce, inventory);
        assert!(reply.len() <= 320);
        assert_eq!(reply, format!("{CONFIRMED}{nonce} {}", inventory.to_hex()));
        assert_ne!(reply, confirmation(&ok(challenge()), inventory));
        assert_ne!(
            reply,
            confirmation(&nonce, ComponentDigest::from_bytes([2; 32]))
        );
        assert_ne!(reply, format!("{CONFIRMED}{nonce}"));
        assert!(recheck(&reply).is_err());
    }

    #[test]
    fn launcher_must_be_the_actual_live_parent() {
        assert!(Launcher::pin(process::getpid()).is_err());
        if let Some(pid) = process::getppid().filter(|pid| pid.as_raw_nonzero().get() > 1) {
            let launcher = ok(Launcher::pin(pid));
            ok(launcher.check());
            let wrong = Launcher {
                pid: process::getpid(),
                ..launcher
            };
            assert!(wrong.check().is_err());
        }
    }

    #[test]
    fn launcher_has_one_fixed_image_and_package_digest_format() {
        let launch = probe_command();
        assert_eq!(launch.get_program(), IMAGE);
        assert!(launch.get_args().next().is_none());
        assert_eq!(launch.get_current_dir(), Some(Path::new("/")));
        assert!(launch.get_envs().next().is_none());
        let hash = "ac".repeat(32);
        assert_eq!(
            ok(manifest_digest(format!("{hash}\n").as_bytes())).to_hex(),
            hash
        );
        for bad in [
            format!("{hash}  {IMAGE}\n"),
            format!("{}\n", hash.to_uppercase()),
            format!("{}\n", "00".repeat(32)),
            format!("{hash}\n\n"),
            hash,
        ] {
            assert!(manifest_digest(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn group_drop_cannot_open_an_attach_window_or_retain_saved_ids() {
        for policy in ["0\n", "2\n"] {
            assert!(safe_group_drop(policy));
        }
        for policy in ["1\n", "0", "00\n", "0\n1\n", ""] {
            assert!(!safe_group_drop(policy));
        }
        let status = "Uid:\t1000 1000 1000 1000\nGid:\t100 100 100 100\nTracerPid: 0\nNoNewPrivs: 1\nCapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapAmb: 0000000000000000\nSeccomp: 0\n";
        assert!(original_ids(status, 1000, 100));
        for change in [
            status.replace("100 100 100 100", "100 100 333 100"),
            status.replace("1000 1000 1000 1000", "1000 1000 1000 0"),
            status.replace("TracerPid: 0", "TracerPid: 1"),
            status.replace("NoNewPrivs: 1", "NoNewPrivs: 0"),
            status.replace("CapInh: 0", "CapInh: 1"),
            status.replace("CapPrm: 0", "CapPrm: 1"),
            status.replace("CapEff: 0", "CapEff: 1"),
            status.replace("CapAmb: 0", "CapAmb: 1"),
            status.replace("CapEff:", "Unknown:"),
            format!("{status}CapPrm: 0000000000000000\n"),
            status.replace("Seccomp: 0", "Seccomp: 2"),
            format!("{status}TracerPid: 0\n"),
        ] {
            assert!(!original_ids(&change, 1000, 100));
        }
    }
}
