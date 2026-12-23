//! Read-only kernel lifetime witness. Subscribe before sampling the native
//! baseline; keep the SAME socket and kernfs descriptors through compositor
//! loss. Any uncertainty irreversibly invalidates the witness. No DRM master,
//! scanout operation, restoration command or authority is exposed here.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IoSliceMut, Write};
use std::os::fd::OwnedFd;

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, StatxFlags};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{self, RecvAncillaryBuffer, RecvFlags, ReturnFlags};

mod login;
mod loopback;

const MAX_EVENTS: usize = 1024;
const MAX_SEQUENCE_CHECKS: usize = 3;
const MAX_EVENT_BYTES: usize = 8192;
const SYSFS_MAGIC: u64 = 0x6265_6572;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

fn unavailable() -> String {
    "independent display kernel continuity unavailable; no recovery permission".into()
}
fn number(raw: &str) -> Result<u64, String> {
    let value: u64 = raw.parse().map_err(|_| unavailable())?;
    if value.to_string() != raw || value == u64::MAX {
        return Err(unavailable());
    }
    Ok(value)
}
fn text(fd: &OwnedFd) -> Result<String, String> {
    // pread at zero is essential: reading an old seq_file offset could return
    // EOF or buffered history instead of re-entering the retained kernfs node.
    let mut bytes = [0; 128];
    let len = rustix::io::pread(fd, &mut bytes, 0).map_err(|_| unavailable())?;
    if len == 0 || len == bytes.len() {
        return Err(unavailable());
    }
    let raw = std::str::from_utf8(&bytes[..len]).map_err(|_| unavailable())?;
    Ok(raw.strip_suffix('\n').ok_or_else(unavailable)?.to_owned())
}
fn mount_id(fd: &OwnedFd) -> Result<u64, String> {
    let stat =
        fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).map_err(|_| unavailable())?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 || stat.stx_mnt_id == 0 {
        return Err(unavailable());
    }
    Ok(stat.stx_mnt_id)
}

fn sys_entry(
    directory: &OwnedFd,
    name: &str,
    mount: u64,
    kind: FileType,
) -> Result<OwnedFd, String> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains('/') {
        return Err(unavailable());
    }
    let flags = if kind == FileType::Directory {
        READ | OFlags::DIRECTORY
    } else {
        READ | OFlags::NONBLOCK
    };
    let fd = fs::openat(directory, name, flags, Mode::empty()).map_err(|_| unavailable())?;
    let stat = fs::fstat(&fd).map_err(|_| unavailable())?;
    if FileType::from_raw_mode(stat.st_mode) != kind
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
        || mount_id(&fd)? != mount
    {
        return Err(unavailable());
    }
    Ok(fd)
}
fn attribute(directory: &OwnedFd, name: &str, mount: u64) -> Result<OwnedFd, String> {
    sys_entry(directory, name, mount, FileType::RegularFile)
}
fn sys_directory(sys: &OwnedFd, relative: &str, mount: u64) -> Result<OwnedFd, String> {
    // RestrictSUIDSGID blocks openat2 in the packaged Root service. Walk
    // descriptors without following links and require the original mount at
    // every step, including bind mounts with the same device number.
    let mut current = None;
    for name in relative.split('/') {
        current = Some(sys_entry(
            current.as_ref().unwrap_or(sys),
            name,
            mount,
            FileType::Directory,
        )?);
    }
    current.ok_or_else(unavailable)
}

#[derive(Debug)]
struct Stream {
    initial: u64,
    last: u64,
    valid: bool,
    ancestors: BTreeSet<String>,
    loopback: Option<loopback::Snapshot>,
    login: Option<login::Login>,
}
impl Stream {
    fn verify_complete(
        &mut self,
        mut watermark: u64,
        mut sample: impl FnMut(&mut Self, &mut usize) -> Result<u64, String>,
    ) -> Result<(), String> {
        let mut remaining = MAX_EVENTS;
        // A kernel event can advance sysfs between the nonblocking drain and
        // the counter read. Only an authenticated, complete stream through a
        // new counter sample can close that race, within the same event budget.
        for _ in 0..MAX_SEQUENCE_CHECKS {
            let latest = sample(self, &mut remaining)?;
            if latest < watermark || latest < self.last {
                break;
            }
            if latest == self.last {
                return Ok(());
            }
            // A foreign broadcast can be the last event in the interval.
            // Account for every sequence, then require another fresh drain
            // and counter comparison within the original bound.
            if let Some(count) = self.foreign_through(latest) {
                remaining = remaining
                    .checked_sub(count)
                    .filter(|n| *n != 0)
                    .ok_or_else(|| self.refuse("root-uevent-budget"))?;
                self.last = latest;
            }
            watermark = latest;
        }
        Err(report_continuity_refusal("root-uevent-sequence-race"))
    }

    fn foreign_through(&self, through: u64) -> Option<usize> {
        if self.valid
            && self
                .loopback
                .as_ref()?
                .covers(self.last, through, &self.ancestors)
        {
            usize::try_from(through - self.last).ok()
        } else {
            None
        }
    }

    fn refuse(&mut self, stage: &'static str) -> String {
        self.valid = false;
        report_continuity_refusal(stage)
    }

    fn accept(&mut self, bytes: &[u8], kernel: bool) -> Result<usize, String> {
        if !self.valid {
            return Err(unavailable());
        }
        self.parse(bytes, kernel)
            .map_err(|stage| self.refuse(stage))
    }

    // Keep diagnostics independent of the datagram's contents. Only these
    // fixed refusal classes may leave the parser.
    fn parse(&mut self, bytes: &[u8], kernel: bool) -> Result<usize, &'static str> {
        if !kernel {
            return Err("root-uevent-sender");
        }
        if bytes.is_empty() || bytes.len() > MAX_EVENT_BYTES {
            return Err("root-uevent-frame");
        }
        let raw = std::str::from_utf8(bytes).map_err(|_| "root-uevent-frame")?;
        let mut parts = raw
            .strip_suffix('\0')
            .ok_or("root-uevent-frame")?
            .split('\0');
        let header = parts.next().ok_or("root-uevent-frame")?;
        let mut fields = BTreeMap::new();
        for (index, field) in parts.enumerate() {
            let (key, value) = field.split_once('=').ok_or("root-uevent-field")?;
            if index >= 128
                || key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                || value.len() > 4096
            {
                return Err("root-uevent-field");
            }
            if fields.insert(key, value).is_some() {
                return Err("root-uevent-duplicate");
            }
        }
        let action = *fields.get("ACTION").ok_or("root-uevent-identity")?;
        let path = *fields.get("DEVPATH").ok_or("root-uevent-identity")?;
        let subsystem = *fields.get("SUBSYSTEM").ok_or("root-uevent-identity")?;
        let seq = number(fields.get("SEQNUM").ok_or("root-uevent-seqnum")?)
            .map_err(|_| "root-uevent-seqnum")?;
        if seq == 0 {
            return Err("root-uevent-seqnum");
        }
        if !matches!(
            action,
            "add" | "remove" | "change" | "move" | "online" | "offline" | "bind" | "unbind"
        ) || !path.starts_with('/')
            || path.len() < 2
            || path.contains("//")
            || path.bytes().any(|c| c.is_ascii_control())
            || path.split('/').any(|part| matches!(part, "." | ".."))
            || subsystem.is_empty()
            || header != format!("{action}@{path}")
        {
            return Err("root-uevent-identity");
        }
        let refresh = fields.keys().any(|key| key.starts_with("SYNTH_"));
        if refresh {
            if let Err(reason) = login::access_refresh(raw, &fields, &self.ancestors) {
                let _ = writeln!(
                    io::stderr(),
                    "linura-s21-display: {}",
                    login::device_class(&fields)
                );
                let _ = writeln!(io::stderr(), "linura-s21-display: {reason}");
                return Err("root-uevent-synthetic");
            }
            self.login
                .as_mut()
                .ok_or("root-uevent-refresh-origin")?
                .stage(seq, &fields)?;
        }
        // Events queued before the initial seqnum read preceded the native
        // baseline. Once any later event is consumed, no rewind is permitted.
        if seq <= self.initial && self.last == self.initial {
            return Ok(1);
        }
        if self
            .loopback
            .as_ref()
            .is_some_and(|proof| proof.contains(seq))
        {
            return Err("root-uevent-sequence-conflict");
        }
        let count = if self.last.checked_add(1) == Some(seq) {
            1
        } else {
            1 + self
                .foreign_through(seq - 1)
                .ok_or("root-uevent-sequence-gap")?
        };
        if !refresh && (subsystem == "drm" || self.ancestors.contains(path)) {
            // Report only a fixed event class. No property, lease, or
            // hotplug notification is an exception to continuity loss.
            let reason = match (subsystem, action) {
                ("drm", "change") if fields.contains_key("PROPERTY") => "root-uevent-drm-property",
                ("drm", "change") if fields.contains_key("LEASE") => "root-uevent-drm-lease",
                ("drm", "change") if fields.contains_key("HOTPLUG") => "root-uevent-drm-hotplug",
                ("drm", "change") => "root-uevent-drm-change",
                ("drm", _) => "root-uevent-drm-lifetime",
                _ => "root-uevent-ancestor",
            };
            let _ = writeln!(io::stderr(), "linura-s21-display: {reason}");
            return Err("root-uevent-device-change");
        }
        self.last = seq;
        Ok(count)
    }
}

fn receive_refusal(error: rustix::io::Errno) -> &'static str {
    match error {
        rustix::io::Errno::NOBUFS => "root-uevent-overflow",
        rustix::io::Errno::INTR => "root-uevent-interrupted",
        _ => "root-uevent-receive",
    }
}

/// A subscription started BEFORE native sampling. It cannot be reconstructed
/// from a checkpoint or a replacement compositor's advertised identities.
#[derive(Debug)]
pub struct NativeDisplayKernelSubscription {
    began_boot_ms: u64,
    sys: OwnedFd,
    sys_mount: u64,
    sequence: OwnedFd,
    socket: OwnedFd,
    stream: Stream,
    publisher: Option<loopback::Publisher>,
    power: PowerEpoch,
}
#[derive(Debug)]
struct PowerEpoch {
    success: OwnedFd,
    fail: OwnedFd,
    expected: [u64; 2],
}
impl PowerEpoch {
    fn capture(sys: &OwnedFd, mount: u64) -> Result<Self, String> {
        let directory = sys_directory(sys, "power/suspend_stats", mount)?;
        let success = attribute(&directory, "success", mount)?;
        let fail = attribute(&directory, "fail", mount)?;
        let expected = [number(&text(&success)?)?, number(&text(&fail)?)?];
        let epoch = Self {
            success,
            fail,
            expected,
        };
        epoch.verify()?;
        Ok(epoch)
    }
    fn verify(&self) -> Result<(), String> {
        if [number(&text(&self.success)?)?, number(&text(&self.fail)?)?] != self.expected {
            return Err(unavailable());
        }
        Ok(())
    }
}
impl NativeDisplayKernelSubscription {
    pub fn began_boot_ms(&self) -> u64 {
        self.began_boot_ms
    }
    pub fn begin(channel: &crate::NativeSessionChannel) -> Result<Self, String> {
        if !rustix::process::geteuid().is_root() {
            return Err(unavailable());
        }
        let report = |stage: &str| {
            let _ = writeln!(io::stderr(), "linura-s21-display: {stage}");
            unavailable()
        };
        let sys = fs::open("/sys", READ | OFlags::DIRECTORY, Mode::empty())
            .map_err(|_| report("root-uevent-sysfs"))?;
        if fs::fstatfs(&sys)
            .map_err(|_| report("root-uevent-sysfs"))?
            .f_type as u64
            != SYSFS_MAGIC
        {
            return Err(report("root-uevent-sysfs"));
        }
        let sys_mount = mount_id(&sys).map_err(|_| report("root-uevent-sysfs"))?;
        let kernel =
            sys_directory(&sys, "kernel", sys_mount).map_err(|_| report("root-uevent-sequence"))?;
        let sequence = attribute(&kernel, "uevent_seqnum", sys_mount)
            .map_err(|_| report("root-uevent-sequence"))?;
        // Establish origin before subscribing. An already observed event
        // can never acquire a producer retrospectively.
        let publisher =
            loopback::Publisher::capture().map_err(|_| report("root-uevent-loopback-source"))?;
        let login = publisher
            .as_ref()
            .map(|_| login::Login::capture(channel, &sys, sys_mount))
            .transpose()
            .map_err(|_| report("root-uevent-refresh-peer"))?;
        let socket = net::socket_with(
            net::AddressFamily::NETLINK,
            net::SocketType::DGRAM,
            net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
            Some(net::netlink::KOBJECT_UEVENT),
        )
        .map_err(|_| report("root-uevent-socket"))?;
        net::sockopt::set_socket_recv_buffer_size(&socket, 256 * 1024)
            .map_err(|_| report("root-uevent-buffer"))?;
        net::bind(&socket, &SocketAddrNetlink::new(0, 1))
            .map_err(|_| report("root-uevent-bind"))?;
        let initial = text(&sequence)
            .and_then(|value| number(&value))
            .map_err(|_| report("root-uevent-sequence"))?;
        let power =
            PowerEpoch::capture(&sys, sys_mount).map_err(|_| report("root-uevent-power"))?;
        Ok(Self {
            began_boot_ms: crate::owner::boot_ms()?,
            sys,
            sys_mount,
            sequence,
            socket,
            publisher,
            stream: Stream {
                initial,
                last: initial,
                valid: true,
                ancestors: BTreeSet::new(),
                loopback: None,
                login,
            },
            power,
        })
    }

    fn drain(&mut self) -> Result<(), String> {
        let mut remaining = MAX_EVENTS;
        Self::drain_stream(
            &self.socket,
            self.publisher.as_ref(),
            &mut self.stream,
            &mut remaining,
        )
    }

    fn drain_stream(
        socket: &OwnedFd,
        publisher: Option<&loopback::Publisher>,
        stream: &mut Stream,
        remaining: &mut usize,
    ) -> Result<(), String> {
        stream.loopback = publisher
            .map(loopback::Publisher::snapshot)
            .transpose()
            .map_err(|_| stream.refuse("root-uevent-loopback-source"))?;
        while *remaining != 0 {
            let mut bytes = [0; MAX_EVENT_BYTES];
            // Do not enable SO_PASSCRED: rustix 1.1 represents SCM_CREDENTIALS
            // pid as NonZero, whereas genuine kernel uevents have pid zero.
            // Authenticate the kernel multicast endpoint and global sequence
            // instead. Userspace injection through that endpoint itself needs
            // CAP_SYS_ADMIN in the owning network namespace; it grants no new
            // authority here and cannot revive a poisoned witness.
            let mut ancillary = RecvAncillaryBuffer::default();
            let msg = match net::recvmsg(
                socket,
                &mut [IoSliceMut::new(&mut bytes)],
                &mut ancillary,
                RecvFlags::DONTWAIT,
            ) {
                Ok(msg) => msg,
                Err(rustix::io::Errno::AGAIN) => {
                    if let Some(login) = &mut stream.login {
                        login
                            .finish(publisher)
                            .map_err(|stage| stream.refuse(stage))?;
                    }
                    return Ok(());
                }
                Err(error) => return Err(stream.refuse(receive_refusal(error))),
            };
            if msg
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            {
                return Err(stream.refuse("root-uevent-truncated"));
            }
            let kernel = msg
                .address
                .and_then(|addr| SocketAddrNetlink::try_from(addr).ok())
                .is_some_and(|addr| addr.pid() == 0 && addr.groups() == 1);
            let count = stream.accept(&bytes[..msg.bytes], kernel)?;
            *remaining = remaining
                .checked_sub(count)
                .ok_or_else(|| stream.refuse("root-uevent-budget"))?;
        }
        Err(stream.refuse("root-uevent-budget"))
    }

    pub fn bind(mut self, outputs: &[[u32; 3]]) -> Result<NativeDisplayKernelWitness, String> {
        if outputs.is_empty() || outputs.len() > 16 {
            return Err(unavailable());
        }
        let mut unique = BTreeSet::new();
        let mut connectors = Vec::new();
        for output in outputs {
            if output[0] != 226 || output[1] > 63 || output[2] == 0 || !unique.insert(*output) {
                return Err(unavailable());
            }
            let (connector, ancestors) = Connector::capture(&self.sys, self.sys_mount, *output)?;
            self.stream.ancestors.extend(ancestors);
            connectors.push(connector);
        }
        self.drain()?;
        let mut witness = NativeDisplayKernelWitness {
            subscription: self,
            connectors,
        };
        witness.verify()?;
        Ok(witness)
    }
}

#[derive(Debug)]
struct Connector {
    // Hold real kernfs attribute descriptors, not path names to reopen later.
    dev: OwnedFd,
    id: OwnedFd,
    status: OwnedFd,
    expected: [u32; 3],
}
impl Connector {
    fn capture(
        sys: &OwnedFd,
        mount: u64,
        expected: [u32; 3],
    ) -> Result<(Self, BTreeSet<String>), String> {
        let card_name = format!("card{}", expected[1]);
        let class = sys_directory(sys, "class/drm", mount)?;
        let link = fs::readlinkat(&class, &card_name, Vec::new()).map_err(|_| unavailable())?;
        let (relative, ancestors) =
            card_path(link.to_str().map_err(|_| unavailable())?, &card_name)?;
        let card = sys_directory(sys, relative, mount)?;
        let mut found = None;
        let mut count = 0;
        for entry in fs::Dir::read_from(&card).map_err(|_| unavailable())? {
            let entry = entry.map_err(|_| unavailable())?;
            count += 1;
            if count > 256 {
                return Err(unavailable());
            }
            let name = entry.file_name().to_str().map_err(|_| unavailable())?;
            if !name.starts_with(&format!("{card_name}-")) {
                continue;
            }
            if name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(unavailable());
            }
            let directory = sys_entry(&card, name, mount, FileType::Directory)?;
            let id = attribute(&directory, "connector_id", mount)?;
            if number(&text(&id)?)? != u64::from(expected[2]) {
                continue;
            }
            if found.is_some() {
                return Err(unavailable());
            }
            found = Some(Self {
                dev: attribute(&card, "dev", mount)?,
                id,
                status: attribute(&directory, "status", mount)?,
                expected,
            });
        }
        let connector = found.ok_or_else(unavailable)?;
        connector.verify()?;
        if fs::readlinkat(&class, &card_name, Vec::new()).map_err(|_| unavailable())? != link {
            return Err(unavailable());
        }
        Ok((connector, ancestors))
    }
    fn verify(&self) -> Result<(), String> {
        if text(&self.dev)? != format!("{}:{}", self.expected[0], self.expected[1])
            || number(&text(&self.id)?)? != u64::from(self.expected[2])
            || text(&self.status)? != "connected"
        {
            return Err(unavailable());
        }
        Ok(())
    }
}

fn card_path<'a>(link: &'a str, card_name: &str) -> Result<(&'a str, BTreeSet<String>), String> {
    // sysfs exposes this fixed class entry as a two-parent relative link into
    // devices. Interpret its text without asking the kernel to follow it.
    let relative = link.strip_prefix("../../").ok_or_else(unavailable)?;
    let names = relative.split('/').collect::<Vec<_>>();
    if names.len() < 4
        || names.len() > 64
        || names[0] != "devices"
        || !names.ends_with(&["drm", card_name])
        || names.iter().any(|name| {
            name.is_empty()
                || matches!(*name, "." | "..")
                || name.len() > 255
                || name.bytes().any(|b| b.is_ascii_control())
        })
    {
        return Err(unavailable());
    }
    let mut ancestors = BTreeSet::new();
    for length in 2..=names.len() {
        ancestors.insert(format!("/{}", names[..length].join("/")));
    }
    Ok((relative, ancestors))
}

/// Live process-local evidence, deliberately not Clone or serializable. Service
/// restart loses continuity; durable historical records cannot recreate it.
#[derive(Debug)]
pub struct NativeDisplayKernelWitness {
    subscription: NativeDisplayKernelSubscription,
    connectors: Vec<Connector>,
}
fn report_continuity_refusal(stage: &'static str) -> String {
    let _ = writeln!(io::stderr(), "linura-s21-display: {stage}");
    unavailable()
}

impl NativeDisplayKernelWitness {
    /// Bounded synchronous revalidation; no polling worker or hidden retries.
    /// A failed check permanently poisons this original witness.
    pub fn verify(&mut self) -> Result<(), String> {
        let result = (|| {
            if !self.subscription.stream.valid {
                return Err(unavailable());
            }
            self.subscription
                .drain()
                .map_err(|_| report_continuity_refusal("root-uevent-drain"))?;
            self.subscription
                .power
                .verify()
                .map_err(|_| report_continuity_refusal("root-uevent-power"))?;
            for connector in &self.connectors {
                connector
                    .verify()
                    .map_err(|_| report_continuity_refusal("root-uevent-connector"))?;
            }
            let seq = number(&text(&self.subscription.sequence)?)?;
            let subscription = &mut self.subscription;
            subscription
                .stream
                .verify_complete(seq, |stream, remaining| {
                    NativeDisplayKernelSubscription::drain_stream(
                        &subscription.socket,
                        subscription.publisher.as_ref(),
                        stream,
                        remaining,
                    )?;
                    subscription.power.verify()?;
                    number(&text(&subscription.sequence)?)
                })
        })();
        if result.is_err() {
            self.subscription.stream.valid = false;
        }
        result
    }
}

#[cfg(test)]
mod tests;
