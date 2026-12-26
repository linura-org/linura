//! A separate invocation from review. The binding is correlation data only.
//! Both endpoints retain the authenticated socket until release and close.
use super::*;
use crate::owner::unix_ms;
use crate::{OriginalStorageBus, StoragePolicyAction};
use linura_provider_sdk::{EffectDescriptor, ExecutionBinding};
use std::cell::{Cell, OnceCell};

const OFFER: &str = "linura.storage.offer.v1 ";
const SPEND: &str = "linura.storage.commit.v1 ";

/// Locally reconstructed evidence. Each side must obtain the provider owner,
/// exact descriptor and original scope independently of its peer.
#[derive(Eq, PartialEq)]
pub struct StorageWitness {
    pub effect: EffectDescriptor,
    pub lineage: ComponentDigest,
    pub provider_generation: ComponentDigest,
    pub owner: String,
}
impl std::fmt::Debug for StorageWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageWitness").finish_non_exhaustive()
    }
}

impl StorageWitness {
    pub fn review_digest(&self) -> ComponentDigest {
        let mut h = Sha256::new();
        h.update(b"linura.storage.supervised-review.v1\0");
        h.update(self.effect.digest().to_hex());
        h.update(self.provider_generation.to_hex());
        ComponentDigest::from_bytes(h.finalize().into())
    }

    fn commitment(
        &self,
        selection: &StorageSelection,
        launcher: u32,
    ) -> Result<ComponentDigest, String> {
        let method = match selection.action() {
            StoragePolicyAction::Mount => "filesystem-mount",
            StoragePolicyAction::Unmount => "filesystem-unmount",
            StoragePolicyAction::Eject => "drive-eject",
            StoragePolicyAction::PowerOff => "drive-power-off",
        };
        require(
            self.effect.provider.as_str() == "udisks2"
                && self.effect.operation == method
                && self.lineage != ComponentDigest::from_bytes([0; 32])
                && self.provider_generation != ComponentDigest::from_bytes([0; 32])
                && crate::owner::unique_name(&self.owner),
        )?;
        let mut h = Sha256::new();
        h.update(STORAGE_DISPATCH.as_bytes());
        h.update(selection.binding(launcher, self.review_digest())?.to_hex());
        h.update(self.lineage.to_hex());
        h.update(self.owner.as_bytes());
        Ok(ComponentDigest::from_bytes(h.finalize().into()))
    }
}

pub struct StorageDispatch<'a> {
    pub epoch: &'a SessionEpoch,
    pub launcher_pid: u32,
    pub selection: &'a StorageSelection,
    pub binding: &'a ExecutionBinding,
    pub exclusive_expiry_ms: u64,
}

impl std::fmt::Debug for StorageDispatch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageDispatch").finish_non_exhaustive()
    }
}

fn offer(dispatch: ComponentDigest, expiry: u64) -> String {
    format!("{OFFER}{dispatch} {expiry}")
}
fn parse_offer(packet: &str, now: u64) -> Result<(ComponentDigest, u64), String> {
    let (digest, expiry) = packet
        .strip_prefix(OFFER)
        .and_then(|v| v.split_once(' '))
        .ok_or_else(unavailable)?;
    let expiry = expiry.parse::<u64>().map_err(|_| unavailable())?;
    let digest = ComponentDigest::parse_hex(digest).map_err(|_| unavailable())?;
    require(
        digest != ComponentDigest::from_bytes([0; 32])
            && expiry > now
            && expiry - now <= 2000
            && offer(digest, expiry) == packet,
    )?;
    Ok((digest, expiry))
}

impl NativeSessionChannel {
    /// Only the supervised Control role can use this channel. On any failure
    /// after durable reservation the caller must reconcile without redispatch.
    pub fn dispatch_storage_reservation<Recheck: Fn() -> Result<(), String>>(
        &self,
        request: StorageDispatch<'_>,
        deadline: Instant,
        check: impl FnOnce(&str, &str, u32, Duration) -> Result<(StorageWitness, Recheck), String>,
    ) -> Result<u64, String> {
        let at = Cell::new(None);
        let sample = OnceCell::new();
        let packet = offer(request.binding.dispatch_digest, request.exclusive_expiry_ms);
        parse_offer(&packet, unix_ms()?)?;
        let material = reservation::binding_packet(request.binding)?;
        self.probe_worker(
            request.epoch,
            deadline,
            (STORAGE_DISPATCH, Some(request.selection)),
            |guid, sender, pid, budget| {
                require(pid != request.launcher_pid)?;
                self.require_storage_challenge(sender, request.epoch.uid(), pid, deadline)?;
                let (witness, recheck) = check(guid, sender, pid, budget)?;
                reservation::check_binding(
                    &material,
                    request.binding.dispatch_digest,
                    &witness.effect,
                )?;
                let expected = witness.commitment(request.selection, request.launcher_pid)?;
                sample
                    .set(witness.effect.digest())
                    .map_err(|_| unavailable())?;
                Ok((expected, recheck))
            },
            |exchange, worker, window, recheck, peer| {
                window.restrict(request.exclusive_expiry_ms)?;
                let receipt = exchange.receipt(&packet, *sample.get().ok_or_else(unavailable)?)?;
                recheck()?;
                peer()?;
                worker.require_waiting(window)?;
                worker.send(window, &packet)?;
                worker.send(window, &material)?;
                let (ack, when) =
                    dispatch::submit_once(worker, window, format!("{SPEND}{receipt}"), || {
                        recheck()?;
                        peer()
                    })?;
                at.set(Some(when));
                Ok(ack)
            },
        )?;
        at.get().ok_or_else(unavailable)
    }
}

/// Can be constructed only after consuming the release on this worker socket.
/// No constructor, serialization, clone or replay surface.
pub(in crate::owner) struct StorageSpend<'a> {
    selection: &'a StorageSelection,
    owner: &'a str,
    window: &'a Window,
}
impl<'a> StorageSpend<'a> {
    pub(in crate::owner) fn parts(self) -> (&'a StorageSelection, &'a str, &'a Window) {
        (self.selection, self.owner, self.window)
    }
}

impl BacklightWorkerRequest {
    pub fn storage_dispatch(&self) -> bool {
        self.purpose == Purpose::StorageDispatch
    }

    /// The installed image supplies the independent local safety check.
    /// No effect descriptor, provider identity or lineage is read from IPC.
    pub fn finish_storage_dispatch(
        self,
        bus: &OriginalStorageBus,
        mut inspect: impl FnMut(&StorageSelection) -> Result<StorageWitness, String>,
    ) -> Result<(), String> {
        require(self.storage_dispatch())?;
        let selection = StorageSelection::parse(
            &self.control.receive(&self.window)?,
            &self.control.receive(&self.window)?,
        )?;
        let launcher = self.launcher_pid();
        let authority = self.authority_pid();
        let uid = self.epoch.uid();
        let deadline = self.window.deadline;
        let owner = bus.authority(uid, authority, deadline)?;
        let inspect = std::cell::RefCell::new(&mut inspect);
        let witness = OnceCell::new();
        self.finish(
            bus.sender(),
            || {
                let sample = inspect.borrow_mut()(&selection)?;
                let digest = sample.commitment(&selection, launcher)?;
                witness.set(sample).map_err(|_| unavailable())?;
                require(bus.authority(uid, authority, deadline)? == owner)?;
                Ok(digest)
            },
            |exchange, request, image| {
                let control = &request.control;
                let window = &request.window;
                let sample = witness.get().ok_or_else(unavailable)?;
                let packet = control.receive(window)?;
                let (digest, expiry) = parse_offer(&packet, unix_ms()?)?;
                window.restrict(expiry)?;
                reservation::check_binding(&control.receive(window)?, digest, &sample.effect)?;
                let receipt = exchange.receipt(&packet, sample.effect.digest())?;
                let offer = format!("{SPEND}{receipt}");
                require(control.receive(window)? == offer)?;
                dispatch::accept_once(
                    control,
                    window,
                    &offer,
                    || {
                        request.check_entry(image)?;
                        require(bus.authority(uid, authority, deadline)? == owner)
                    },
                    |release, check| {
                        require(inspect.borrow_mut()(&selection)? == *sample)?;
                        release()?;
                        require(inspect.borrow_mut()(&selection)? == *sample)?;
                        check()?;
                        bus.invoke_storage(StorageSpend {
                            selection: &selection,
                            owner: &sample.owner,
                            window,
                        })
                    },
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_review_and_dispatch_do_not_transfer_to_a_new_provider() -> Result<(), String> {
        let selection = StorageSelection::new(
            StoragePolicyAction::Mount,
            "/org/freedesktop/UDisks2/drives/usb",
            Some("/org/freedesktop/UDisks2/block_devices/sda1"),
        )?;
        let lineage = ComponentDigest::from_bytes([17; 32]);
        let resource = format!("storage:filesystem:mount:{lineage}");
        let effect = EffectDescriptor::new(
            linura_core::ProviderId::new("udisks2").map_err(|_| unavailable())?,
            ResourceId::new(resource.clone()).map_err(|_| unavailable())?,
            "filesystem-mount",
            format!("resource={resource}\nmounted=true\n").into_bytes(),
        )
        .map_err(|_| unavailable())?;
        let mut sample = StorageWitness {
            effect,
            lineage,
            owner: ":1.19".into(),
            provider_generation: ComponentDigest::from_bytes([7; 32]),
        };
        let approved = sample.review_digest();
        let prepared = sample.commitment(&selection, 44)?;
        sample.provider_generation = ComponentDigest::from_bytes([8; 32]);
        assert_ne!(sample.review_digest(), approved);
        assert_ne!(sample.commitment(&selection, 44)?, prepared);
        sample.provider_generation = ComponentDigest::from_bytes([0; 32]);
        assert!(sample.commitment(&selection, 44).is_err());
        Ok(())
    }

    #[test]
    fn storage_offer_never_accepts_review_replay_or_extended_lifetime() {
        let digest = ComponentDigest::from_bytes([0x3f; 32]);
        let good = offer(digest, 3000);
        assert_eq!(parse_offer(&good, 1000), Ok((digest, 3000)));
        for packet in [
            good.replace(OFFER, STORAGE),
            good.replace(OFFER, SPEND),
            good.to_uppercase(),
            format!("{good} "),
            good.replace(" 3000", " 03000"),
            offer(ComponentDigest::from_bytes([0; 32]), 3000),
        ] {
            assert!(parse_offer(&packet, 1000).is_err());
        }
        assert!(parse_offer(&good, 999).is_err());
        assert!(parse_offer(&good, 3000).is_err());
        assert!(parse_offer(&good, 3001).is_err());
    }
}
