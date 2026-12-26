//! Pin the original kernfs nodes for a read-only panel observation. Reopening
//! the class name alone would lose the evidence when a device is re-added.
use super::super::candidate::BacklightCandidate;
use super::seat::SeatWitness;
use super::{
    File, KernelBacklightError as Error, KernelBacklightIdentity, MetadataExt, Mode, OFlags,
    observe_panel_connector, panel_ancestry, verify_sysfs_directory,
};
use linura_provider_sdk::ComponentDigest;
use rustix::fs::{ResolveFlags, openat2};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

pub(super) const CHANGED: Error = Error::DeviceChanged;
const LIMIT: usize = 32;

pub(super) struct Attribute {
    path: PathBuf,
    file: File,
}

impl Attribute {
    pub(super) fn pin(sys: &File, path: PathBuf) -> Result<Self, Error> {
        let file = File::from(
            openat2(
                sys,
                path.strip_prefix("/sys").map_err(|_| CHANGED)?,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
            )
            .map_err(|_| CHANGED)?,
        );
        let m = file.metadata().map_err(|_| CHANGED)?;
        if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o022 != 0 {
            return Err(Error::UntrustedSysfs);
        }
        Ok(Self { path, file })
    }

    pub(super) fn read_bounded(&self, limit: usize) -> Result<Vec<u8>, Error> {
        // Always start at offset zero to refresh the original sysfs attribute.
        if !(1..=2048).contains(&limit) {
            return Err(CHANGED);
        }
        let mut bytes = vec![0; limit + 1];
        let count = self.file.read_at(&mut bytes, 0).map_err(|_| CHANGED)?;
        if !(1..=limit).contains(&count)
            || self
                .file
                .read_at(&mut [0], count as u64)
                .map_err(|_| CHANGED)?
                != 0
        {
            return Err(CHANGED);
        }
        bytes.truncate(count);
        Ok(bytes)
    }

    pub(super) fn read(&self) -> Result<Vec<u8>, Error> {
        let bytes = self.read_bounded(LIMIT)?;
        if !bytes.ends_with(b"\n") {
            return Err(CHANGED);
        }
        Ok(bytes)
    }

    pub(super) fn verify(&self, sys: &File, expected: &[u8]) -> Result<(), Error> {
        let current = Self::pin(sys, self.path.clone())?;
        let identity = |file: &File| {
            file.metadata()
                .map(|m| (m.dev(), m.ino()))
                .map_err(|_| CHANGED)
        };
        if identity(&self.file)? != identity(&current.file)?
            || self.read_bounded(expected.len())? != expected
            || current.read_bounded(expected.len())? != expected
        {
            return Err(CHANGED);
        }
        Ok(())
    }
}

/// Process-local continuity evidence only. No raw sysfs handles or physical
/// identifiers leave the adapter. Losing the witness requires new discovery.
pub struct PanelWitness {
    seat: SeatWitness,
    lineage: Option<super::lineage::Lineage>,
    identity: KernelBacklightIdentity,
    maximum: u32,
    connector: [u32; 3],
    stable: Vec<(Attribute, Vec<u8>)>,
    requested: Attribute,
    actual: Attribute,
    valid: Cell<bool>,
}

impl std::fmt::Debug for PanelWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelWitness").finish_non_exhaustive()
    }
}

fn sysfs() -> Result<File, Error> {
    let sys = File::open("/sys").map_err(|_| CHANGED)?;
    verify_sysfs_directory(&sys)?;
    Ok(sys)
}

impl PanelWitness {
    pub fn capture(candidate: &BacklightCandidate) -> Result<Self, Error> {
        let sample = &candidate.kernel;
        let connector = observe_panel_connector(sample)?;
        let path = &sample.identity.device_path;
        let (card, panel, _) = panel_ancestry(path).ok_or(CHANGED)?;
        let sys = sysfs()?;
        let mut stable = Vec::new();
        for (dir, name, value) in [
            (card, "dev", format!("226:{}\n", connector[1])),
            (panel, "connector_id", format!("{}\n", connector[2])),
            (panel, "status", "connected\n".into()),
            (panel, "enabled", "enabled\n".into()),
            (path.as_path(), "type", "raw\n".into()),
            (
                path.as_path(),
                "max_brightness",
                format!("{}\n", sample.maximum),
            ),
            (path.as_path(), "bl_power", "0\n".into()),
        ] {
            stable.push((Attribute::pin(&sys, dir.join(name))?, value.into_bytes()));
        }
        let witness = Self {
            seat: SeatWitness::capture(
                connector[1],
                panel.file_name().and_then(|v| v.to_str()).ok_or(CHANGED)?,
                &sample.identity.name,
                &candidate.session.seat_id,
            )?,
            // The public diagnostic can describe a panel without enrollment.
            // The worker must have captured the additional facts at baseline.
            lineage: super::lineage::Lineage::capture(&sys, card, panel).ok(),
            identity: sample.identity.clone(),
            maximum: sample.maximum,
            connector,
            stable,
            requested: Attribute::pin(&sys, path.join("brightness"))?,
            actual: Attribute::pin(&sys, path.join("actual_brightness"))?,
            valid: Cell::new(true),
        };
        witness.verify(candidate)?;
        Ok(witness)
    }

    pub fn connector(&self) -> [u32; 3] {
        self.connector
    }

    pub fn verify_for_worker(&self, candidate: &BacklightCandidate) -> Result<(), Error> {
        self.lineage.as_ref().ok_or(CHANGED)?;
        self.verify(candidate)
    }

    /// Local equality check between Control and the specific worker. Only
    /// the digest crosses IPC. A match cannot establish enrollment or safety.
    pub fn worker_evidence(
        &self,
        candidate: &BacklightCandidate,
        bus_guid: &str,
        launcher: u32,
    ) -> Result<ComponentDigest, Error> {
        self.evidence(candidate, Some((bus_guid, launcher)), true)
    }

    /// Stable portion of the worker evidence. The two mutable levels are
    /// compared separately before dispatch and after native readback.
    pub fn scope_evidence(
        &self,
        candidate: &BacklightCandidate,
        bus_guid: &str,
        caller: u32,
    ) -> Result<ComponentDigest, Error> {
        self.evidence(candidate, Some((bus_guid, caller)), false)
    }

    /// Correlation with an externally enrolled physical generation. Both
    /// processes derive the same value independently. The launch, bus and
    /// mutable levels are checked by the separate live scope and effect.
    pub fn generation_evidence(
        &self,
        candidate: &BacklightCandidate,
    ) -> Result<ComponentDigest, Error> {
        self.evidence(candidate, None, false)
    }

    fn evidence(
        &self,
        candidate: &BacklightCandidate,
        caller: Option<(&str, u32)>,
        include_levels: bool,
    ) -> Result<ComponentDigest, Error> {
        let sample = &candidate.kernel;
        self.verify_for_worker(candidate)?;
        let session = &candidate.session;
        let mut hash = Sha256::new();
        let mut add = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        if let Some((bus_guid, launcher)) = caller {
            if include_levels {
                add(b"linura.backlight.worker-evidence.v3");
            } else {
                add(b"linura.backlight.kernel-scope.v1");
            }
            add(&launcher.to_be_bytes());
            add(bus_guid.as_bytes());
        } else {
            add(b"linura.backlight.enrolled-generation.v1");
        }
        add(session.boot_id.as_bytes());
        add(session.logind_owner.as_bytes());
        add(session.session_id.as_bytes());
        add(&session.created_monotonic_us.to_be_bytes());
        add(session.seat_id.as_bytes());
        add(&session.uid.to_be_bytes());
        add(self.identity.name.as_bytes());
        add(self.identity.device_path.as_os_str().as_encoded_bytes());
        add(&self.identity.inode.to_be_bytes());
        add(&self.identity.mount_device.to_be_bytes());
        for (_, bytes) in &self.stable {
            add(bytes);
        }
        if include_levels {
            add(&sample.requested_brightness.to_be_bytes());
            add(&sample.actual_brightness.to_be_bytes());
        }
        for bytes in self.seat.values() {
            add(bytes);
        }
        for bytes in self.lineage.as_ref().ok_or(CHANGED)?.values() {
            add(bytes);
        }
        Ok(ComponentDigest::from_bytes(hash.finalize().into()))
    }

    /// Check new independent requested and actual readings against the original
    /// live nodes. A single mismatch permanently invalidates this witness.
    pub fn verify(&self, candidate: &BacklightCandidate) -> Result<(), Error> {
        let sample = &candidate.kernel;
        if !self.valid.replace(false)
            || self.identity != sample.identity
            || self.maximum != sample.maximum
            || sample.power != 0
        {
            return Err(CHANGED);
        }
        let sys = sysfs()?;
        for (node, value) in &self.stable {
            node.verify(&sys, value)?;
        }
        self.requested.verify(
            &sys,
            format!("{}\n", sample.requested_brightness).as_bytes(),
        )?;
        self.actual
            .verify(&sys, format!("{}\n", sample.actual_brightness).as_bytes())?;
        if observe_panel_connector(sample)? != self.connector {
            return Err(CHANGED);
        }
        if let Some(lineage) = &self.lineage {
            lineage.verify(&sys)?;
        }
        self.seat.verify(&candidate.session.seat_id)?;
        self.valid.set(true);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| unreachable!("{e:?}"))
    }

    #[test]
    fn retained_kernel_attribute_rejects_rebinding_and_non_sysfs_paths() {
        let sys = ok(sysfs());
        let mut node = ok(Attribute::pin(
            &sys,
            Path::new("/sys/kernel/uevent_seqnum").into(),
        ));
        let value = ok(node.read());
        assert_eq!(value.last(), Some(&b'\n'));
        assert!(node.verify(&sys, b"not a sequence\n").is_err());
        node.path = Path::new("/sys/kernel/uevent_helper").into();
        assert!(node.verify(&sys, &value).is_err());
        for path in [
            "/proc/version",
            "/sys/../proc/version",
            "/sys/kernel",
            "/sys/class",
        ] {
            assert!(Attribute::pin(&sys, Path::new(path).into()).is_err());
        }
    }
}
