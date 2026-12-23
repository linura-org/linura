//! Positive origin evidence for login1's access-control refreshes. The kernel
//! reports these sysfs writes on the same multicast socket as actual hotplug.
//! Neither a task name, a UUID nor a card's unchanged attributes prove origin.
use super::{BTreeMap, BTreeSet, OwnedFd, fs, loopback, number, sys_directory, unavailable};
use crate::{NativeSessionChannel, NativeSessionRole};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::io::Write;
use std::time::Instant;

pub(super) struct Login {
    channel: NativeSessionChannel,
    identity: (String, u32),
    process: OwnedFd,
    devices: OwnedFd,
    mount: u64,
    pending: Vec<u64>,
    sound_refresh: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").finish_non_exhaustive()
    }
}

impl Login {
    pub(super) fn capture(
        channel: &NativeSessionChannel,
        sys: &OwnedFd,
        mount: u64,
    ) -> Result<Self, String> {
        let started = Instant::now();
        channel.require_role_started(NativeSessionRole::DisplayProtection, started)?;
        let identity = channel.logind_identity(started)?;
        let pid = i32::try_from(identity.1).map_err(|_| unavailable())?;
        if !(2..1 << 22).contains(&pid) {
            return Err(unavailable());
        }
        let process = pidfd_open(
            Pid::from_raw(pid).ok_or_else(unavailable)?,
            PidfdFlags::empty(),
        )
        .map_err(|_| unavailable())?;
        let login = Self {
            channel: channel.clone(),
            identity,
            process,
            devices: sys_directory(sys, "dev", mount)?,
            mount,
            pending: Vec::new(),
            sound_refresh: false,
        };
        login.live(started)?;
        Ok(login)
    }

    fn live(&self, started: Instant) -> Result<(), String> {
        if self.channel.logind_identity(started)? != self.identity {
            return Err(unavailable());
        }
        require_live(&self.process)
    }

    pub(super) fn stage(
        &mut self,
        seq: u64,
        fields: &BTreeMap<&str, &str>,
    ) -> Result<(), &'static str> {
        if self.pending.len() >= loopback::SLOTS {
            return Err("root-uevent-refresh-origin");
        }
        require_device(fields, |kind, number| {
            let directory = sys_directory(&self.devices, kind, self.mount)?;
            fs::readlinkat(&directory, number, Vec::new())
                .map(|link| link.into_bytes())
                .map_err(|_| unavailable())
        })?;
        self.pending.push(seq);
        self.sound_refresh |= fields.get("SUBSYSTEM") == Some(&"sound");
        Ok(())
    }

    // One current owner and pidfd check after all datagrams in the drain.
    // Every return path other than successful drain permanently poisons it.
    pub(super) fn finish(
        &mut self,
        publisher: Option<&loopback::Publisher>,
    ) -> Result<(), &'static str> {
        if !self.pending.is_empty() {
            // A change can be emitted after the foreign-loopback traversal
            // and before recvmsg. Require a new traversal after the drain.
            require_origins(&self.pending, self.identity.1, || {
                publisher.ok_or_else(unavailable)?.snapshot()
            })?;
            self.live(Instant::now())
                .map_err(|_| "root-uevent-refresh-peer")?;
            if std::mem::take(&mut self.sound_refresh) {
                let _ = writeln!(
                    std::io::stderr(),
                    "linura-s21-display: root-uevent-sound-authenticated"
                );
            }
            self.pending.clear();
        }
        Ok(())
    }
}

// Never open a device, follow a link, or use a datagram path for lookup.
// The original sysfs mount must independently map the canonical device
// number to precisely this kernel object. This cannot prove who emitted it.
fn require_device(
    fields: &BTreeMap<&str, &str>,
    read: impl FnOnce(&str, &str) -> Result<Vec<u8>, String>,
) -> Result<(), &'static str> {
    const REFUSAL: &str = "root-uevent-refresh-device";
    let kind = if fields.get("SUBSYSTEM") == Some(&"block") {
        "block"
    } else {
        "char"
    };
    let (Some(major), Some(minor), Some(path)) = (
        fields.get("MAJOR"),
        fields.get("MINOR"),
        fields.get("DEVPATH"),
    ) else {
        return Err(REFUSAL);
    };
    // access_refresh has already checked the device class and decimal encoding.
    let link = read(kind, &format!("{major}:{minor}")).map_err(|_| REFUSAL)?;
    if link != format!("../..{path}").as_bytes() {
        return Err(REFUSAL);
    }
    Ok(())
}

fn require_origins(
    seqs: &[u64],
    pid: u32,
    read: impl FnOnce() -> Result<loopback::Snapshot, String>,
) -> Result<(), &'static str> {
    let snapshot = read().map_err(|_| "root-uevent-loopback-source")?;
    if !seqs.iter().all(|&seq| snapshot.emitted_by(seq, pid)) {
        return Err("root-uevent-refresh-origin");
    }
    Ok(())
}

fn require_live(process: &OwnedFd) -> Result<(), String> {
    let mut event = [PollFd::new(process, PollFlags::IN)];
    if rustix::event::poll(
        &mut event,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| unavailable())?
        != 0
        || !event[0].revents().is_empty()
    {
        return Err(unavailable());
    }
    Ok(())
}

fn canonical_uuid(uuid: &str) -> bool {
    uuid.len() == 36
        && uuid.bytes().enumerate().all(|(index, ch)| match index {
            8 | 13 | 18 | 23 => ch == b'-',
            14 => ch == b'4',
            19 => matches!(ch, b'8' | b'9' | b'a' | b'b'),
            _ => ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch),
        })
}

// Do not log paths, UUIDs, minor numbers or arbitrary field values on denial.
pub(super) fn device_class(fields: &BTreeMap<&str, &str>) -> &'static str {
    match fields.get("SUBSYSTEM").copied() {
        Some("drm") => "root-uevent-refresh-drm",
        Some("misc") => "root-uevent-refresh-misc",
        Some("block" | "scsi_generic") => "root-uevent-refresh-storage",
        Some("input") => "root-uevent-refresh-input",
        Some("sound") => "root-uevent-refresh-sound",
        _ => "root-uevent-refresh-other",
    }
}

// Only the complete stock kernel device-node message for a login1
// change-with-UUID. Check the original wire order too. In particular,
// no driver, connector, PROPERTY, HOTPLUG, LEASE or SYNTH_ARG fields.
pub(super) fn access_refresh(
    raw: &str,
    fields: &BTreeMap<&str, &str>,
    ancestors: &BTreeSet<String>,
) -> Result<(), &'static str> {
    const NODE: &str = "root-uevent-refresh-node";
    if fields.get("ACTION") != Some(&"change") {
        return Err("root-uevent-refresh-action");
    }
    if !fields.get("SYNTH_UUID").is_some_and(|v| canonical_uuid(v)) {
        return Err("root-uevent-refresh-uuid");
    }
    let (Some(&major), Some(&minor), Some(&name)) = (
        fields.get("MAJOR"),
        fields.get("MINOR"),
        fields.get("DEVNAME"),
    ) else {
        return Err(NODE);
    };
    let (Ok(unit), Some(&path), Some(&kind)) = (
        number(minor),
        fields.get("DEVPATH"),
        fields.get("SUBSYSTEM"),
    ) else {
        return Err(NODE);
    };
    if !path.starts_with("/devices/") || unit >= 1 << 20 {
        return Err(NODE);
    }
    if kind != "drm" && ancestors.contains(path) {
        return Err("root-uevent-refresh-ancestry");
    }
    let suffix: &[&str] = match (kind, major, name) {
        ("drm", "226", _) if fields.get("DEVTYPE") == Some(&"drm_minor") => {
            let Some((parent, node)) = path.rsplit_once('/') else {
                return Err(NODE);
            };
            if !parent.ends_with("/drm")
                || !ancestors.contains(parent)
                || name != format!("dri/{node}")
                || !match unit {
                    0..=63 => node == format!("card{unit}") && ancestors.contains(path),
                    128..=191 => node == format!("renderD{unit}"),
                    _ => false,
                }
            {
                return Err("root-uevent-refresh-ancestry");
            }
            &["DEVTYPE", "SEQNUM"]
        }
        ("misc", "10", "udmabuf" | "rfkill") | ("sound", "116", "snd/seq" | "snd/timer") => {
            // Only qualified virtual nodes. The original sysfs mount
            // independently binds their device numbers at staging.
            let node = name.strip_prefix("snd/").unwrap_or(name);
            if path != format!("/devices/virtual/{kind}/{node}") {
                return Err(NODE);
            }
            &["SEQNUM"]
        }
        ("block", "11", _)
            if name == format!("sr{unit}")
                && path.ends_with(&format!("/block/{name}"))
                && fields.get("DEVTYPE") == Some(&"disk")
                && fields
                    .get("DISKSEQ")
                    .is_some_and(|v| number(v).is_ok_and(|n| n > 0)) =>
        {
            &["DEVTYPE", "DISKSEQ", "SEQNUM"]
        }
        ("scsi_generic", "21", _)
            if name == format!("sg{unit}") && path.ends_with(&format!("/scsi_generic/{name}")) =>
        {
            &["SEQNUM"]
        }
        _ => return Err("root-uevent-refresh-unsupported"),
    };
    raw.split_terminator('\0')
        .skip(1)
        .map(|pair| pair.split_once('=').map(|(key, _)| key))
        .eq([
            "ACTION",
            "DEVPATH",
            "SUBSYSTEM",
            "SYNTH_UUID",
            "MAJOR",
            "MINOR",
            "DEVNAME",
        ]
        .into_iter()
        .chain(suffix.iter().copied())
        .map(Some))
        .then_some(())
        .ok_or("root-uevent-refresh-fields")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_login_device_batch_requires_kernel_mapping_and_every_producer() {
        // Stock Arch login1 active-session handover, with the UUID normalized.
        // The last two messages used to poison every otherwise complete batch.
        let card = "/devices/pci0000:00/0000:00:02.0/0000:01:00.0/drm/card0";
        let ancestors = super::super::card_path(&format!("../..{card}"), "card0")
            .unwrap_or_else(|_| unreachable!())
            .1;
        let mut bytes = [0; 1024];
        let mut pending = Vec::new();
        for (seq, path, class, number, name) in [
            (
                2812_u64,
                card,
                "drm",
                "226:0",
                "dri/card0\0DEVTYPE=drm_minor",
            ),
            (
                2813,
                "/devices/pci0000:00/0000:00:1f.2/ata3/host2/target2:0:0/2:0:0:0/block/sr0",
                "block",
                "11:0",
                "sr0\0DEVTYPE=disk\0DISKSEQ=4",
            ),
            (
                2814,
                "/devices/virtual/misc/rfkill",
                "misc",
                "10:242",
                "rfkill",
            ),
            (
                2815,
                "/devices/virtual/misc/udmabuf",
                "misc",
                "10:258",
                "udmabuf",
            ),
            (
                2816,
                "/devices/virtual/sound/seq",
                "sound",
                "116:1",
                "snd/seq",
            ),
            (
                2817,
                "/devices/virtual/sound/timer",
                "sound",
                "116:33",
                "snd/timer",
            ),
        ] {
            let (major, minor) = number.split_once(':').unwrap_or_else(|| unreachable!());
            let raw = format!(
                "change@{path}\0ACTION=change\0DEVPATH={path}\0SUBSYSTEM={class}\0SYNTH_UUID=0bd91420-59b2-48cf-83be-0c7856919e1d\0MAJOR={major}\0MINOR={minor}\0DEVNAME={name}\0SEQNUM={seq}\0"
            );
            let mut fields = raw
                .split_terminator('\0')
                .skip(1)
                .filter_map(|s| s.split_once('='))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(access_refresh(&raw, &fields, &ancestors), Ok(()));
            let extra = raw.replace("SEQNUM=", "HOTPLUG=1\0SEQNUM=");
            assert_eq!(
                access_refresh(&extra, &fields, &ancestors),
                Err("root-uevent-refresh-fields")
            );
            if class != "drm" {
                let protected = BTreeSet::from([path.to_owned()]);
                assert_eq!(
                    access_refresh(&raw, &fields, &protected),
                    Err("root-uevent-refresh-ancestry")
                );
            }
            let lookup = |kind: &str, dev: &str| {
                if kind != (if class == "block" { "block" } else { "char" }) || dev != number {
                    return Err(unavailable());
                }
                Ok(format!("../..{path}").into_bytes())
            };
            assert!(require_device(&fields, lookup).is_ok());
            assert!(require_device(&fields, |_, _| Err(unavailable())).is_err());
            assert!(
                require_device(
                    &fields,
                    |_, _| Ok(format!("../..{path}/child").into_bytes())
                )
                .is_err()
            );
            fields.insert("MINOR", "2");
            assert!(require_device(&fields, lookup).is_err());
            let slot = (64 + (seq % 64) as usize) * 8;
            bytes[slot..slot + 8].copy_from_slice(&((seq << 22) | 33).to_le_bytes());
            pending.push(seq);
        }
        let check =
            |data: &[u8]| require_origins(&pending, 33, || loopback::Snapshot::decode(data));
        assert!(check(&bytes).is_ok());
        for seq in pending.iter().copied() {
            let mut changed = bytes;
            changed[(64 + (seq % 64) as usize) * 8] ^= 1;
            assert!(check(&changed).is_err());
        }
    }

    #[test]
    fn logind_seat_assignment_is_not_an_access_refresh() {
        // Even logind can emit a real connector reconfiguration or a keyboard
        // reassignment alongside access-control events on the same socket.
        for (class, path, details, reason) in [
            (
                "drm",
                "/devices/pci0000:00/0000:00:02.0/0000:01:00.0/drm/card0/card0-Virtual-1",
                "DEVTYPE=drm_connector",
                "root-uevent-refresh-node",
            ),
            (
                "input",
                "/devices/platform/i8042/serio0/input/input1/event1",
                "MAJOR=13\0MINOR=65\0DEVNAME=input/event1",
                "root-uevent-refresh-unsupported",
            ),
            (
                "sound",
                "/devices/virtual/sound/controlC0",
                "MAJOR=116\0MINOR=0\0DEVNAME=snd/controlC0",
                "root-uevent-refresh-unsupported",
            ),
        ] {
            let raw = format!(
                "change@{path}\0ACTION=change\0DEVPATH={path}\0SUBSYSTEM={class}\0SYNTH_UUID=0bd91420-59b2-48cf-83be-0c7856919e1d\0{details}\0SEQNUM=2838\0"
            );
            let fields = raw
                .split_terminator('\0')
                .skip(1)
                .filter_map(|s| s.split_once('='))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(access_refresh(&raw, &fields, &BTreeSet::new()), Err(reason));
        }
    }

    #[test]
    fn original_process_descriptor_cannot_survive_producer_exit() {
        let mut child = std::process::Command::new("/usr/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let pid = Pid::from_raw(child.id() as i32).unwrap_or_else(|| unreachable!());
        let process = pidfd_open(pid, PidfdFlags::empty()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(require_live(&process).is_ok());
        drop(child.stdin.take());
        assert!(child.wait().is_ok_and(|status| status.success()));
        assert!(require_live(&process).is_err());
    }

    #[test]
    fn post_drain_proof_must_cover_every_broadcast_even_if_published_during_receive() {
        let bytes = |seqs: &[u64]| {
            let mut raw = [0; 1024];
            for &seq in seqs {
                let slot = (64 + (seq % 64) as usize) * 8;
                raw[slot..slot + 8].copy_from_slice(&((seq << 22) | 33).to_le_bytes());
            }
            raw
        };
        let mut current = bytes(&[41]);
        let before = loopback::Snapshot::decode(&current[..]).unwrap_or_else(|_| unreachable!());
        current = bytes(&[41, 42]);
        assert!(!before.emitted_by(42, 33));
        let read = || loopback::Snapshot::decode(&current[..]);
        assert!(require_origins(&[41, 42], 33, read).is_ok());
        assert!(require_origins(&[41, 42], 34, read).is_err());
        assert!(require_origins(&[41, 42], 33, || Ok(before)).is_err());
        assert!(
            require_origins(&[41, 42], 33, || loopback::Snapshot::decode(
                &bytes(&[42, 105])[..]
            ))
            .is_err()
        );
        assert!(require_origins(&[41, 42], 33, || Err(unavailable())).is_err());
    }
}
