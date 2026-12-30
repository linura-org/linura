//! Read-only storage purpose on the installed original-session worker.
//! The existing peer checks apply to every selector. These frames cannot
//! represent a release, a mount option, an arbitrary method or a reservation.
use super::*;
use crate::{OriginalStorageBus, StoragePolicyAction};

const DRIVE: &str = "/org/freedesktop/UDisks2/drives/";
const BLOCK: &str = "/org/freedesktop/UDisks2/block_devices/";
const SELECT: &str = "linura.storage.select.v1 ";
const TARGET: &str = "linura.storage.target.v1 ";

#[derive(Clone, Eq, PartialEq)]
pub struct StorageSelection {
    action: StoragePolicyAction,
    drive: String,
    block: Option<String>,
}

impl std::fmt::Debug for StorageSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageSelection")
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

fn object(value: &str, prefix: &str) -> bool {
    value.len() <= 256
        && value.strip_prefix(prefix).is_some_and(|id| {
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

impl StorageSelection {
    pub fn new(
        action: StoragePolicyAction,
        drive: &str,
        block: Option<&str>,
    ) -> Result<Self, String> {
        require(
            object(drive, DRIVE)
                && match action {
                    StoragePolicyAction::Mount | StoragePolicyAction::Unmount => {
                        block.is_some_and(|path| object(path, BLOCK))
                    }
                    StoragePolicyAction::Eject | StoragePolicyAction::PowerOff => block.is_none(),
                },
        )?;
        Ok(Self {
            action,
            drive: drive.into(),
            block: block.map(str::to_owned),
        })
    }

    pub fn action(&self) -> StoragePolicyAction {
        self.action
    }
    pub fn drive(&self) -> &str {
        &self.drive
    }
    pub fn block(&self) -> Option<&str> {
        self.block.as_deref()
    }

    fn packets(&self) -> [String; 2] {
        let action = match self.action {
            StoragePolicyAction::Mount => "mount",
            StoragePolicyAction::Unmount => "unmount",
            StoragePolicyAction::Eject => "eject",
            StoragePolicyAction::PowerOff => "power-off",
        };
        [
            format!("{SELECT}{action} {}", self.drive),
            format!("{TARGET}{}", self.block().unwrap_or("-")),
        ]
    }

    pub(super) fn parse(select: &str, target: &str) -> Result<Self, String> {
        let (action, drive) = select
            .strip_prefix(SELECT)
            .and_then(|v| v.split_once(' '))
            .ok_or_else(unavailable)?;
        let action = match action {
            "mount" => StoragePolicyAction::Mount,
            "unmount" => StoragePolicyAction::Unmount,
            "eject" => StoragePolicyAction::Eject,
            "power-off" => StoragePolicyAction::PowerOff,
            _ => return Err(unavailable()),
        };
        let block = target.strip_prefix(TARGET).ok_or_else(unavailable)?;
        Self::new(action, drive, (block != "-").then_some(block))
    }

    pub(super) fn send(&self, worker: &Peer, window: &Window) -> Result<(), String> {
        for packet in self.packets() {
            worker.send(window, &packet)?;
        }
        Ok(())
    }

    pub(super) fn binding(
        &self,
        launcher: u32,
        digest: ComponentDigest,
    ) -> Result<ComponentDigest, String> {
        require(
            launcher > 1
                && launcher <= i32::MAX as u32
                && digest != ComponentDigest::from_bytes([0; 32]),
        )?;
        let mut h = Sha256::new();
        h.update(STORAGE.as_bytes());
        h.update(launcher.to_be_bytes());
        for packet in self.packets() {
            h.update((packet.len() as u64).to_be_bytes());
            h.update(packet.as_bytes());
        }
        h.update(digest.to_hex().as_bytes());
        Ok(ComponentDigest::from_bytes(h.finalize().into()))
    }
}

impl BacklightWorkerRequest {
    pub fn storage_review(&self) -> bool {
        self.purpose == Purpose::StorageReview
    }

    pub fn finish_storage_review(
        self,
        bus: &OriginalStorageBus,
        observe: impl FnOnce(&StorageSelection) -> Result<ComponentDigest, String>,
    ) -> Result<(), String> {
        require(self.storage_review())?;
        let selection = StorageSelection::parse(
            &self.control.receive(&self.window)?,
            &self.control.receive(&self.window)?,
        )?;
        let launcher = self.launcher_pid();
        let authority = self.authority_pid();
        let deadline = self.window.deadline;
        let owner = bus.authority(self.epoch.uid(), authority, deadline)?;
        let uid = self.epoch.uid();
        self.finish(
            bus.sender(),
            || {
                let result = observe(&selection)?;
                require(bus.authority(uid, authority, deadline)? == owner)?;
                selection.binding(launcher, result)
            },
            |exchange, request, image| {
                request.check_entry(image)?;
                require(bus.authority(uid, authority, deadline)? == owner)?;
                exchange.storage_review()
            },
        )
    }
}

impl NativeSessionChannel {
    /// Control independently resolves the original sender, session, drive and
    /// effect digest. The close receipt is not an approval or dispatch token.
    pub fn review_storage_subject<Recheck: FnOnce() -> Result<(), String>>(
        &self,
        epoch: &SessionEpoch,
        launcher_pid: u32,
        selection: &StorageSelection,
        deadline: Instant,
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(ComponentDigest, Recheck), String>,
    ) -> Result<u32, String> {
        self.probe_worker(
            epoch,
            deadline,
            (STORAGE, Some(selection)),
            |guid, sender, pid, budget| {
                require(pid != launcher_pid)?;
                self.require_storage_challenge(sender, epoch.uid(), pid, deadline)?;
                let (digest, recheck) = check(guid, sender, pid, budget)?;
                Ok((selection.binding(launcher_pid, digest)?, recheck))
            },
            |exchange, worker, window, revalidate, check_peer| {
                worker.require_waiting(window)?;
                revalidate()?;
                check_peer()?;
                exchange.storage_review()
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_selector_is_closed_and_bound_to_method_object_and_parent() -> Result<(), String> {
        use StoragePolicyAction::*;
        let drive = format!("{DRIVE}usb_1");
        let block = format!("{BLOCK}sda1");
        let d = ComponentDigest::from_bytes([7; 32]);
        let mut seen = std::collections::BTreeSet::new();
        for action in [Mount, Unmount, Eject, PowerOff] {
            let filesystem = matches!(action, Mount | Unmount);
            let choice = StorageSelection::new(action, &drive, filesystem.then_some(&block))?;
            let [first, second] = choice.packets();
            assert_eq!(StorageSelection::parse(&first, &second)?, choice);
            assert!(StorageSelection::parse(&second, &first).is_err());
            assert!(StorageSelection::parse(&first, &format!("{second} force=true")).is_err());
            assert!(
                StorageSelection::new(action, &drive, (!filesystem).then_some(&block)).is_err()
            );
            assert!(choice.binding(1, d).is_err());
            assert!(
                choice
                    .binding(20, ComponentDigest::from_bytes([0; 32]))
                    .is_err()
            );
            assert!(seen.insert(choice.binding(20, d)?.to_hex()));
            assert!(seen.insert(choice.binding(21, d)?.to_hex()));
            assert!(
                seen.insert(
                    choice
                        .binding(20, ComponentDigest::from_bytes([8; 32]))?
                        .to_hex()
                )
            );
        }
        for suffix in ["", "../sda", "x/y", "x force", "x\n", &"x".repeat(256)] {
            assert!(StorageSelection::new(Eject, &format!("{DRIVE}{suffix}"), None).is_err());
            assert!(
                StorageSelection::new(Mount, &drive, Some(&format!("{BLOCK}{suffix}"))).is_err()
            );
        }
        Ok(())
    }
}
