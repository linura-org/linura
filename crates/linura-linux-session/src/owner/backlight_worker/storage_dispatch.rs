//! A separate invocation from review. The binding is correlation data only.
//! Both endpoints retain the authenticated socket until release and close.
use super::*;
use crate::owner::unix_ms;
use crate::{OriginalStorageBus, StoragePolicyAction};
use linura_provider_sdk::{EffectDescriptor, ExecutionBinding};
use std::cell::{Cell, OnceCell};

const OFFER: &str = "linura.storage.offer.v1 ";
const SPEND: &str = "linura.storage.commit.v1 ";

// No provider path crosses IPC. A second exchange, after the one-use
// spend, binds the reply to its exact authenticated transcript. Neither
// endpoint accepts this packet in place of a spend or a verification.
const QUERY: &str = "linura.storage.mount-query.v1 ";
const RESULT: &str = "linura.storage.mount-result.v1 ";

pub struct StorageMountReply {
    ack: ComponentDigest,
    point: ComponentDigest,
}
impl std::fmt::Debug for StorageMountReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageMountReply").finish_non_exhaustive()
    }
}

impl StorageMountReply {
    fn bind(ack: ComponentDigest, point: &str) -> Self {
        let mut h = Sha256::new();
        h.update(RESULT.as_bytes());
        h.update(ack.to_hex());
        h.update(point.as_bytes());
        Self {
            ack,
            point: ComponentDigest::from_bytes(h.finalize().into()),
        }
    }
    fn packet(&self) -> String {
        format!("{RESULT}{} {}", self.ack, self.point)
    }
    fn parse(ack: ComponentDigest, packet: &str) -> Result<Self, String> {
        let (_, point) = packet.rsplit_once(' ').ok_or_else(unavailable)?;
        let point = ComponentDigest::parse_hex(point).map_err(|_| unavailable())?;
        let reply = Self { ack, point };
        require(point != ComponentDigest::from_bytes([0; 32]) && packet == reply.packet())?;
        Ok(reply)
    }
    pub(super) fn receive(
        worker: &Peer,
        window: &Window,
        ack: ComponentDigest,
    ) -> Result<Self, String> {
        worker.require_waiting(window)?;
        worker.send(window, &format!("{QUERY}{ack}"))?;
        let reply = Self::parse(ack, &worker.receive(window)?)?;
        worker.require_waiting(window)?;
        Ok(reply)
    }
    pub(super) fn respond(
        control: &Peer,
        window: &Window,
        ack: ComponentDigest,
        path: &str,
        recheck: impl FnOnce() -> Result<(), String>,
    ) -> Result<ComponentDigest, String> {
        require(control.receive(window)? == format!("{QUERY}{ack}"))?;
        recheck()?;
        control.require_waiting(window)?;
        let reply = Self::bind(ack, path);
        control.send(window, &reply.packet())?;
        Ok(reply.close_digest())
    }
    pub(super) fn close_digest(&self) -> ComponentDigest {
        ComponentDigest::from_bytes(Sha256::digest(self.packet().as_bytes()).into())
    }
    /// A disagreement vetoes a live result. A match never establishes
    /// ownership, the mount lifetime, or successful execution.
    pub fn agrees_with(&self, mount_points: &[String]) -> bool {
        matches!(mount_points,[point] if Self::bind(self.ack,point).point == self.point)
    }
}

/// Locally reconstructed evidence. Each side must obtain the provider owner,
/// exact descriptor and original scope independently of its peer.
#[derive(Eq, PartialEq)]
pub struct StorageWitness {
    pub effect: EffectDescriptor,
    pub medium: Option<ComponentDigest>,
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
        if let Some(medium) = self.medium {
            h.update(medium.to_hex());
        }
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
                && selection.block().is_some() == self.medium.is_some()
                && self.medium != Some(ComponentDigest::from_bytes([0; 32]))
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
    ) -> Result<(u64, Option<StorageMountReply>), String> {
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
                sample.set(witness).map_err(|_| unavailable())?;
                Ok((expected, recheck))
            },
            |exchange, worker, window, recheck, peer| {
                window.restrict(request.exclusive_expiry_ms)?;
                let witness = sample.get().ok_or_else(unavailable)?;
                let receipt = exchange.receipt(&packet, witness.effect.digest())?;
                recheck()?;
                peer()?;
                worker.require_waiting(window)?;
                worker.send(window, &packet)?;
                worker.send(window, &material)?;
                let (ack, when) = dispatch::submit_interlocked(
                    worker,
                    window,
                    format!("{SPEND}{receipt}"),
                    || {
                        recheck()?;
                        peer()?;
                        let ingress = storage_ingress::Ingress::connect(
                            self,
                            &exchange,
                            witness,
                            request.selection,
                            window,
                        )?;
                        ingress.arm(receipt, window)
                    },
                    |pending| {
                        pending.confirm(window)?;
                        peer()
                    },
                )?;
                let reply = if request.selection.action() == StoragePolicyAction::Mount {
                    peer()?;
                    Some(StorageMountReply::receive(worker, window, ack)?)
                } else {
                    None
                };
                let close = reply.as_ref().map_or(ack, StorageMountReply::close_digest);
                at.set(Some((when, reply)));
                Ok(close)
            },
        )?;
        at.into_inner().ok_or_else(unavailable)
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
                let point = OnceCell::new();
                let ack = dispatch::accept_once(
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
                        let witness = storage_ingress::WorkerIngress::listen(
                            &exchange,
                            receipt,
                            bus.bus_guid(),
                            sample,
                            &selection,
                        )?;
                        check()?;
                        let (at, path) = bus.invoke_storage(StorageSpend {
                            selection: &selection,
                            owner: &sample.owner,
                            window,
                        })?;
                        witness.confirm(bus.pinned_storage_pid()?, window)?;
                        point.set(path).map_err(|_| unavailable())?;
                        Ok(at)
                    },
                )?;
                let path = point.into_inner().ok_or_else(unavailable)?;
                require(path.is_some() == (selection.action() == StoragePolicyAction::Mount))?;
                if let Some(path) = path {
                    return StorageMountReply::respond(control, window, ack, &path, || {
                        request.check_entry(image)?;
                        require(bus.authority(uid, authority, deadline)? == owner)
                    });
                }
                Ok(ack)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_receipt_requires_same_transcript_and_one_exact_native_point() -> Result<(), String> {
        let ack = ComponentDigest::from_bytes([1; 32]);
        let other = ComponentDigest::from_bytes([2; 32]);
        let path = "/run/media/user/a b";
        let reply = StorageMountReply::bind(ack, path);
        let wire = reply.packet();
        assert!(!wire.contains(path));
        assert!(!format!("{reply:?}").contains(path));
        let parsed = StorageMountReply::parse(ack, &wire)?;
        assert!(parsed.agrees_with(&[path.into()]));
        assert!(!parsed.agrees_with(&[]));
        assert!(!parsed.agrees_with(&[path.into(), path.into()]));
        assert!(!parsed.agrees_with(&["/run/media/user/a  b".into()]));
        assert_eq!(reply.close_digest(), parsed.close_digest());
        assert_ne!(
            reply.close_digest(),
            StorageMountReply::bind(ack, "/run/media/u/b").close_digest()
        );
        assert!(StorageMountReply::parse(other, &wire).is_err());
        for malformed in [
            format!("{QUERY}{ack}"),
            format!("{wire} "),
            format!("{wire}\n"),
            format!("{RESULT}{ack} {}", "0".repeat(64)),
            wire.to_uppercase(),
        ] {
            assert!(StorageMountReply::parse(ack, &malformed).is_err());
        }
        Ok(())
    }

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
            medium: Some(ComponentDigest::from_bytes([9; 32])),
            lineage,
            owner: ":1.19".into(),
            provider_generation: ComponentDigest::from_bytes([7; 32]),
        };
        let approved = sample.review_digest();
        let prepared = sample.commitment(&selection, 44)?;
        sample.medium = None;
        assert!(sample.commitment(&selection, 44).is_err());
        sample.medium = Some(ComponentDigest::from_bytes([0; 32]));
        assert!(sample.commitment(&selection, 44).is_err());
        sample.medium = Some(ComponentDigest::from_bytes([10; 32]));
        assert_ne!(sample.review_digest(), approved);
        assert_ne!(sample.commitment(&selection, 44)?, prepared);
        sample.medium = Some(ComponentDigest::from_bytes([9; 32]));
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
