//! Live login, broker ProcessFD, process generation and mount namespace.
//! A successful read supplies no policy, ownership or dispatch authority.
use crate::logind::original_subject::OriginalSessionProbe;
use crate::removable_storage_kernel_device::{AccessQueue, StorageAccessWatch, StorageMediaLease};
use crate::removable_storage_namespace::{CallerMountLease, ReadOnlyCallerMountNamespace};
use crate::removable_storage_native::{ReadOnlySessionScope, ScopedReadOnlyKernelDrive};
use linura_core::SessionEpoch;
use linura_provider_sdk::ProviderError;
use std::time::Duration;

pub struct PinnedStorageSubject {
    process: OriginalSessionProbe,
    namespace: CallerMountLease,
    medium: Option<StorageMediaLease>,
    access: Option<StorageAccessWatch>,
    launcher: Option<CallerMountLease>,
    session: ReadOnlySessionScope,
    view: ReadOnlyCallerMountNamespace,
    failed: bool,
}

fn stale() -> ProviderError {
    ProviderError::Unavailable("original storage login or mount scope changed".into())
}

impl std::fmt::Debug for PinnedStorageSubject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedStorageSubject")
            .finish_non_exhaustive()
    }
}

impl PinnedStorageSubject {
    pub fn pin(
        epoch: &SessionEpoch,
        bus_guid: &str,
        sender: &str,
        pid: u32,
        remaining: Duration,
    ) -> Result<Self, ProviderError> {
        // Obtain the broker's ProcessFD before touching numeric /proc paths.
        let process = OriginalSessionProbe::connect(epoch, bus_guid, sender, pid, remaining)?;
        let session = process.storage_session()?;
        let namespace = CallerMountLease::pin(pid)?;
        let view = namespace.observe()?;
        let mut pinned = Self {
            process,
            namespace,
            launcher: None,
            medium: None,
            access: None,
            session,
            view,
            failed: false,
        };
        pinned.revalidate()?;
        Ok(pinned)
    }

    /// The supervised worker checks the launching caller's complete mount
    /// tree independently of Control. A login match alone cannot detect
    /// unshare, a changed root, or a bind mounted after secure entry.
    pub fn pin_worker(
        epoch: &SessionEpoch,
        bus_guid: &str,
        sender: &str,
        launcher_pid: u32,
        remaining: Duration,
    ) -> Result<Self, ProviderError> {
        let began = std::time::Instant::now();
        let mut pinned = Self::pin(epoch, bus_guid, sender, std::process::id(), remaining)?;
        pinned.launcher = Some(CallerMountLease::pin_launcher(launcher_pid)?);
        pinned.revalidate()?;
        if began.elapsed() >= remaining {
            return Err(stale());
        }
        Ok(pinned)
    }

    pub fn revalidate(&mut self) -> Result<(), ProviderError> {
        if self.failed {
            return Err(stale());
        }
        self.failed = true;
        self.process.check()?;
        if self.namespace.observe()? != self.view || self.process.storage_session()? != self.session
        {
            return Err(stale());
        }
        if let Some(launcher) = &self.launcher {
            launcher.require_launcher_view(&self.view)?;
        }
        self.namespace.require_current()?;
        if let Some(held) = &self.medium {
            held.check()?;
        }
        self.process.check()?;
        if self.namespace.mount_activity()? {
            return Err(stale());
        }
        if let Some(access) = &mut self.access
            && access.observed_open()?
        {
            return Err(stale());
        }
        self.failed = false;
        Ok(())
    }

    /// Check the authenticated seat even before a block device exists.
    pub fn require_seat(&mut self, seat: &str) -> Result<(), ProviderError> {
        if seat.is_empty() || self.session.seat_id != seat {
            self.failed = true;
            return Err(stale());
        }
        self.revalidate()
    }

    pub fn observe_drive(
        &mut self,
        selected: &str,
        deadline: std::time::Instant,
    ) -> Result<ScopedReadOnlyKernelDrive, ProviderError> {
        use crate::removable_storage_native::{StorageWindow, read_kernel_drive};
        self.revalidate()?;
        self.failed = true;
        let window = StorageWindow::before(deadline)?;
        // Start before discovery. Only the worker spans the pre-dispatch
        // samples. Control must also be able to observe the resulting effect.
        let pending = (self.launcher.is_some() && self.medium.is_none())
            .then(|| AccessQueue::start(deadline))
            .transpose()?;
        let (drive, mut medium) = read_kernel_drive(&self.namespace, selected, &window, || {
            let session = self.process.storage_session()?;
            if self.session != session {
                return Err(stale());
            }
            let inventory = self.process.storage_inventory(&window)?;
            if self.process.storage_session()? != session {
                return Err(stale());
            }
            Ok((session, inventory))
        })?;
        match &self.medium {
            None => {
                medium.pin_managed_defaults()?;
                self.medium = Some(medium);
            }
            Some(held) if held.group() == drive.physical() => held.check()?,
            Some(_) => return Err(stale()),
        }
        // Only the supervised original-user worker may inspect process
        // references. Control must never traverse a caller's descriptor table.
        if let Some(launcher) = &self.launcher {
            if let Some(queue) = pending {
                self.access = Some(queue.bind(&drive.physical().blocks)?);
            }
            if self.access.is_none() {
                return Err(stale());
            }
            launcher.veto_references(drive.physical(), deadline)?;
            self.namespace.veto_references(drive.physical(), deadline)?;
        }
        self.failed = false;
        self.require_drive(&drive)?;
        if std::time::Instant::now() >= deadline {
            self.failed = true;
            return Err(stale());
        }
        Ok(drive)
    }

    fn require_drive(&mut self, drive: &ScopedReadOnlyKernelDrive) -> Result<(), ProviderError> {
        self.revalidate()?;
        if drive.session() != &self.session
            || drive.read.namespace != self.view.namespace
            || drive.kernel_mount() != &self.view.mount_view
        {
            self.failed = true;
            return Err(stale());
        }
        Ok(())
    }
}

impl PinnedStorageSubject {
    /// Retain the old PID and namespace descriptors across a fresh acquisition.
    /// This does not refresh the old observation or require that mounts stay
    /// unchanged across an independently verified mount transition.
    pub fn continues(&self, earlier: &Self) -> Result<(), ProviderError> {
        if self.failed
            || earlier.failed
            || self.launcher.is_some()
            || earlier.launcher.is_some()
            || self.session != earlier.session
            || self.view.caller_pid != earlier.view.caller_pid
            || self.view.caller_process_start_ticks != earlier.view.caller_process_start_ticks
            || self.namespace.require_current()? != earlier.namespace.require_current()?
            || self.namespace.mount_activity()?
            || earlier.namespace.mount_activity()?
                != (self.view.mount_view != earlier.view.mount_view)
        {
            return Err(stale());
        }
        let current = self.medium.as_ref().ok_or_else(stale)?;
        let prior = earlier.medium.as_ref().ok_or_else(stale)?;
        if prior.group() != current.group() {
            return Err(stale());
        }
        prior.check()?;
        current.check()?;
        self.process.check()?;
        if self.namespace.mount_activity()? {
            return Err(stale());
        }
        Ok(())
    }
}

/// The worker is non-dumpable. Control pins the broker's ProcessFD and login
/// independently. The authenticated worker computes its own namespace digest,
/// which must equal Control's corroboration of the original caller's view.
pub struct StorageWorkerSubject(OriginalSessionProbe, ReadOnlySessionScope);
impl std::fmt::Debug for StorageWorkerSubject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageWorkerSubject")
            .finish_non_exhaustive()
    }
}
impl StorageWorkerSubject {
    pub fn pin(
        scope: &ReadOnlySessionScope,
        sender: &str,
        pid: u32,
        remaining: Duration,
    ) -> Result<Self, ProviderError> {
        let probe =
            OriginalSessionProbe::connect(&scope.epoch, &scope.bus_guid, sender, pid, remaining)?;
        let worker = Self(probe, scope.clone());
        worker.revalidate()?;
        Ok(worker)
    }
    pub fn revalidate(&self) -> Result<(), ProviderError> {
        self.0.check()?;
        if self.0.storage_session()? != self.1 {
            return Err(stale());
        }
        self.0.check()
    }
}
