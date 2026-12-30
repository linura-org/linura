//! Follow a single direct attachment from quarantine to a kernel drive.
//! These are observations only. No method writes sysfs, probes a driver,
//! grants a lease or attests that other consumers were confined.
use super::activity::PolicyWrites;
use super::admission::{Controller, children, pin_boot_policy, sample_controller};
use super::quarantine::Nodes;
use super::{
    KernelDriveGroupEvidence, PinnedAttribute, ProviderError, StorageMediaLease, invalid,
    open_kernel_file, read_bounded,
};
use crate::removable_storage_native::{ScopedReadOnlyKernelDrive, StorageWindow, storage_clock};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn changed() -> ProviderError {
    invalid("no continuous quarantined USB storage attachment")
}

// Direct high-speed or SuperSpeed bulk-only SCSI. No second configuration,
// alternate setting, class-specific extension or hidden composite function.
// Descriptors are untrusted bytes, never device authentication.
fn bulk_only(raw: &[u8]) -> bool {
    let (version, packet, stride, max_packet) = match raw.len() {
        50 => (2, 64, 7, 2),
        62 => (3, 9, 13, 4),
        _ => return false,
    };
    if raw[..8] != [18, 1, 0, version, 0, 0, 0, packet]
        || raw[17..24] != [1, 9, 2, (raw.len() - 18) as u8, 0, 1, 1]
        || !matches!(raw[25], 0x80 | 0xc0)
        || raw[27..35] != [9, 4, 0, 0, 2, 8, 6, 0x50]
    {
        return false;
    }
    let endpoint = |address: u8| address & 0x70 == 0 && address & 15 != 0;
    for ep in raw[36..].chunks_exact(stride) {
        if ep[..2] != [7, 5]
            || !endpoint(ep[2])
            || ep[3..7] != [2, 0, max_packet, 0]
            || (stride == 13 && !matches!(&ep[7..], [6, 0x30, 0..=15, 0, 0, 0]))
        {
            return false;
        }
    }
    (raw[38] ^ raw[38 + stride]) & 0x80 != 0
}

pub(crate) fn storage_function(
    device: &Path,
) -> Result<(PinnedAttribute, [u8; 32]), ProviderError> {
    use sha2::{Digest, Sha256};
    let path = device.join("descriptors");
    let mut raw = Vec::new();
    open_kernel_file(&path)?
        .take(63)
        .read_to_end(&mut raw)
        .map_err(|_| changed())?;
    if !bulk_only(&raw) {
        return Err(changed());
    }
    let digest = Sha256::digest(&raw).into();
    Ok((PinnedAttribute::pin_bytes(path, raw)?, digest))
}

struct Insertion {
    generation: linura_provider_sdk::ComponentDigest,
    function: [u8; 32],
    writes: PolicyWrites,
    root: PathBuf,
    controller: Controller,
    nodes: Nodes,
    pins: Vec<PinnedAttribute>,
}

impl Insertion {
    fn check(&self) -> Result<(), ProviderError> {
        self.controller.check(&self.root)?;
        if Nodes::controller(&self.root, self.controller.buses)? != self.nodes {
            return Err(changed());
        }
        for pin in &self.pins {
            pin.check()?;
        }
        self.controller.check(&self.root)?;
        self.writes.require(None)
    }

    fn interfaces(&self) -> Result<Vec<String>, ProviderError> {
        children(&self.root, |name| name.contains(':'))
    }
}

/// A short-lived, non-serializable observation of one unconfigured port.
pub struct QuarantinedStorage {
    transition: i32,
    window: StorageWindow,
    insertion: Insertion,
    device: PinnedAttribute,
}

/// The device is configured, but the only interface is still unauthorized.
pub struct UnboundStorage {
    transition: i32,
    window: StorageWindow,
    insertion: Insertion,
    interface: PinnedAttribute,
    observed: Duration,
}

fn port_path(bus: u16, port: u8) -> Result<PathBuf, ProviderError> {
    if !(1..=999).contains(&bus) || !(1..=31).contains(&port) {
        return Err(changed());
    }
    let name = format!("{bus}-{port}");
    let root = std::fs::canonicalize(Path::new("/sys/bus/usb/devices").join(&name))
        .map_err(|_| changed())?;
    if !root.starts_with("/sys/devices") || !root.ends_with(format!("usb{bus}/{name}")) {
        return Err(changed());
    }
    Ok(root)
}

impl QuarantinedStorage {
    /// Bus and port are lookup hints. Never accept a path or a serialized
    /// previous observation. A configured device cannot start this sequence.
    pub fn observe(bus: u16, port: u8, deadline: Instant) -> Result<Self, ProviderError> {
        let window = StorageWindow::before(deadline)?;
        let writes = PolicyWrites::new()?;
        let boot = pin_boot_policy()?;
        boot.monitor(&writes)?;
        let root = port_path(bus, port)?;
        let device = PinnedAttribute::pin(root.join("authorized"), "0\n".into())?;
        let transition = device.monitor(&writes)?;
        let (defaults, controller) = sample_controller(&root)?;
        defaults.require_closed()?;
        controller.monitor(&writes)?;
        let nodes = Nodes::controller(&root, controller.buses)?;
        let (descriptor, function) = storage_function(&root)?;
        let generation = nodes.generation(crate::logind::current_boot()?.as_str(), &root, function);
        let mut pins = vec![boot, descriptor];
        for field in ["dev", "devnum", "idVendor", "idProduct"] {
            let path = root.join(field);
            let value = read_bounded(&path, 16)?;
            pins.push(PinnedAttribute::pin(path, value)?);
        }
        let insertion = Insertion {
            generation,
            function,
            writes,
            root,
            controller,
            nodes,
            pins,
        };
        let observed = Self {
            transition,
            window,
            insertion,
            device,
        };
        observed.check()?;
        Ok(observed)
    }

    fn check(&self) -> Result<(), ProviderError> {
        self.window.remaining()?;
        self.device.check()?;
        for name in ["bConfigurationValue", "bNumInterfaces"] {
            if !read_bounded(&self.insertion.root.join(name), 1)?.is_empty() {
                return Err(changed());
            }
        }
        if !self.insertion.interfaces()?.is_empty() {
            return Err(changed());
        }
        self.insertion.check()?;
        self.device.check()?;
        self.window.remaining()?;
        Ok(())
    }

    /// On any failed observation the sequence is consumed, including timeout.
    pub fn revalidate(self) -> Result<Self, ProviderError> {
        self.check()?;
        Ok(self)
    }

    /// Return the exact pre-block resource identity alongside the original
    /// pins. This is a review target only. Never accept it as a grant.
    pub fn review(self) -> Result<(Self, linura_provider_sdk::ComponentDigest), ProviderError> {
        let current = self.revalidate()?;
        let generation = current.insertion.generation;
        Ok((current, generation))
    }

    /// Finish a human review by comparing an entirely new bounded read
    /// with the original pins and event queue. Consume both samples. No
    /// observation window or device transition can be renewed by review.
    pub fn finish_review(self, bus: u16, port: u8, deadline: Instant) -> Result<(), ProviderError> {
        let fresh = Self::observe(bus, port, deadline)?;
        self.device.check()?;
        self.insertion.check()?;
        if fresh.insertion.generation != self.insertion.generation
            || fresh.insertion.root != self.insertion.root
        {
            return Err(changed());
        }
        fresh.check()
    }

    /// Observe a separately effected device transition. An interface that
    /// already has a driver or was automatically authorized is ineligible.
    pub fn observe_configuration(self) -> Result<UnboundStorage, ProviderError> {
        self.window.remaining()?;
        let mut insertion = self.insertion;
        insertion.writes.require(Some(self.transition))?;
        insertion.pins.push(self.device.observe_enabled()?);
        insertion.check()?;
        let name = insertion
            .root
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(changed)?;
        let expected = format!("{name}:1.0");
        if insertion.interfaces()? != [expected.as_str()] {
            return Err(changed());
        }
        let interface = insertion.root.join(expected);
        let held = PinnedAttribute::pin(interface.join("authorized"), "0\n".into())?;
        let transition = held.monitor(&insertion.writes)?;
        for (root, field, value) in [
            (&insertion.root, "bConfigurationValue", "1\n"),
            (&interface, "bInterfaceNumber", "00\n"),
            (&interface, "bInterfaceClass", "08\n"),
            (&interface, "bInterfaceSubClass", "06\n"),
            (&interface, "bInterfaceProtocol", "50\n"),
        ] {
            insertion
                .pins
                .push(PinnedAttribute::pin(root.join(field), value.into())?);
        }
        if !matches!(std::fs::symlink_metadata(interface.join("driver")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(changed());
        }
        insertion.check()?;
        held.check()?;
        self.window.remaining()?;
        Ok(UnboundStorage {
            transition,
            window: self.window,
            insertion,
            interface: held,
            observed: storage_clock()?,
        })
    }
}

/// A live veto retained across subject revalidation and independent readback.
/// Loss of the observer loses this evidence. A disk lookup cannot recreate it.
pub struct StorageAttachment {
    insertion: Insertion,
    medium: StorageMediaLease,
    session: crate::removable_storage_native::ReadOnlySessionScope,
    namespace: crate::removable_storage_namespace::MountNamespaceIdentity,
    owner: String,
    observed: Duration,
    failed: bool,
}

impl std::fmt::Debug for QuarantinedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantinedStorage").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for UnboundStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnboundStorage").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for StorageAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageAttachment").finish_non_exhaustive()
    }
}

impl UnboundStorage {
    /// Correlate the first independently sampled group with the same held
    /// interface. The operation must still pass every Control and worker gate.
    pub fn observe_binding(
        self,
        drive: &ScopedReadOnlyKernelDrive,
    ) -> Result<StorageAttachment, ProviderError> {
        self.window.remaining()?;
        let group = drive.physical();
        let mut insertion = self.insertion;
        drive.check_age(storage_clock()?)?;
        if self.observed >= drive.read.began
            || group.usb.device_root() != insertion.root
            || group.usb.function != Some(insertion.function)
        {
            return Err(changed());
        }
        insertion.writes.require(Some(self.transition))?;
        insertion.pins.push(self.interface.observe_enabled()?);
        insertion.check()?;
        let mut medium = StorageMediaLease::pin(group)?;
        medium.pin_managed_defaults()?;
        let attached = StorageAttachment {
            insertion,
            medium,
            session: drive.session().clone(),
            namespace: drive.read.namespace,
            owner: drive.inventory().unique_owner.clone(),
            observed: drive.read.ended,
            failed: false,
        };
        attached.recheck(group)?;
        drive.check_age(storage_clock()?)?;
        self.window.remaining()?;
        Ok(attached)
    }
}

impl StorageAttachment {
    #[must_use]
    pub fn admission_generation(&self) -> linura_provider_sdk::ComponentDigest {
        self.insertion.generation
    }

    fn recheck(&self, group: &KernelDriveGroupEvidence) -> Result<(), ProviderError> {
        if group != self.medium.group() {
            return Err(changed());
        }
        self.insertion.check()?;
        self.medium.check()?;
        self.insertion.check()
    }

    /// Require a newer, independent, still-fresh drive sample. The first
    /// disagreement permanently invalidates the retained observation.
    pub fn revalidate(
        &mut self,
        drive: &ScopedReadOnlyKernelDrive,
        deadline: Instant,
    ) -> Result<(), ProviderError> {
        if std::mem::replace(&mut self.failed, true)
            || self.observed >= drive.read.began
            || drive.session() != &self.session
            || drive.read.namespace != self.namespace
            || drive.inventory().unique_owner != self.owner
        {
            return Err(changed());
        }
        let window = StorageWindow::before(deadline)?;
        drive.check_age(storage_clock()?)?;
        self.recheck(drive.physical())?;
        drive.check_age(storage_clock()?)?;
        window.remaining()?;
        self.observed = drive.read.ended;
        self.failed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Device, configuration, single interface and two bulk endpoints with
    // SuperSpeed companions, captured while the guest disk was unauthorized.
    const DISK: [u8; 62] = [
        18, 1, 0, 3, 0, 0, 0, 9, 0xf4, 0x46, 1, 0, 0, 0, 1, 2, 3, 1, 9, 2, 44, 0, 1, 1, 6, 0xc0, 0,
        9, 4, 0, 0, 2, 8, 6, 0x50, 0, 7, 5, 0x81, 2, 0, 4, 0, 6, 0x30, 15, 0, 0, 0, 7, 5, 2, 2, 0,
        4, 0, 6, 0x30, 15, 0, 0, 0,
    ];

    #[test]
    fn accept_only_a_single_complete_bulk_pair() {
        assert!(bulk_only(&DISK));
        let mut high = DISK[..43].to_vec();
        high.extend_from_slice(&DISK[49..56]);
        high[3] = 2;
        high[7] = 64;
        high[20] = 32;
        high[41] = 2;
        high[48] = 2;
        assert!(bulk_only(&high));
        high[45] = 0x82;
        assert!(!bulk_only(&high));
        for n in 0..DISK.len() {
            assert!(!bulk_only(&DISK[..n]));
        }
        let mut extra = DISK.to_vec();
        extra.push(0);
        assert!(!bulk_only(&extra));
    }

    #[test]
    fn reject_other_configurations_functions_alternates_and_endpoint_aliases() {
        for (index, replacement) in [
            (0, 17),
            (1, 2),
            (4, 9),
            (17, 2),
            (18, 8),
            (20, 43),
            (21, 1),
            (22, 2),
            (23, 0),
            (25, 0),
            (27, 8),
            (28, 11),
            (29, 1),
            (30, 1),
            (31, 3),
            (32, 3),
            (33, 1),
            (34, 0x62),
            (36, 8),
            (37, 4),
            (38, 0x80),
            (38, 0x91),
            (38, 1),
            (39, 3),
            (40, 1),
            (41, 2),
            (42, 1),
            (43, 7),
            (44, 0x31),
            (45, 16),
            (46, 1),
            (47, 2),
            (48, 1),
            (51, 0x81),
            (51, 0),
            (52, 1),
            (61, 1),
        ] {
            let mut other = DISK;
            other[index] = replacement;
            assert!(!bulk_only(&other), "descriptor byte {index}");
        }
    }

    #[test]
    fn reject_invalid_bus_and_port_hints_and_elapsed_deadlines() {
        for (bus, port) in [(0, 1), (1000, 1), (2, 0), (2, 32)] {
            assert!(port_path(bus, port).is_err());
        }
        assert!(QuarantinedStorage::observe(2, 1, Instant::now()).is_err());
    }
}
