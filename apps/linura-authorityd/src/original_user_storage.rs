//! Request-local storage inspection and release inside the original login.
//! Neither a proposal nor a positive Polkit observation can release an effect.
use linura_control::{ProposedStorageEffect, StorageOperation};
use linura_core::SessionEpoch;
use linura_linux_observation::{
    removable_storage::StorageAction,
    removable_storage_native::{MountedRecord, ScopedReadOnlyKernelDrive},
    removable_storage_subject::PinnedStorageSubject,
};
use linura_linux_session::{BacklightWorkerRequest, StorageSelection, StorageWitness};
use linura_linux_session::{
    OriginalStorageBus, StoragePeers, StoragePolicyAction, StoragePolicyObservation,
};

use linura_provider_sdk::ComponentDigest;
use std::time::Instant;

const UNAVAILABLE: &str = "unverified original storage subject or medium";

pub(crate) fn routes(
    operation: StorageOperation,
) -> Result<(StorageAction, StoragePolicyAction), String> {
    Ok(match operation {
        StorageOperation::Admit => return Err(UNAVAILABLE.into()),
        StorageOperation::Mount => (StorageAction::Mount, StoragePolicyAction::Mount),
        StorageOperation::Unmount => (StorageAction::Unmount, StoragePolicyAction::Unmount),
        StorageOperation::Eject => (StorageAction::Eject, StoragePolicyAction::Eject),
        StorageOperation::PowerOff => (StorageAction::PowerOff, StoragePolicyAction::PowerOff),
    })
}

#[derive(Eq, PartialEq)]
enum ReviewEvidence {
    Policy(StoragePolicyObservation),
    Owner {
        peers: StoragePeers,
        record: MountedRecord,
    },
}

impl ReviewEvidence {
    fn parts(&self) -> (ComponentDigest, Option<&MountedRecord>) {
        match self {
            Self::Policy(observed) => (observed.provider_generation(), None),
            Self::Owner { peers, record } => (peers.provider_generation(), Some(record)),
        }
    }
}

/// Keep the actual bus connection and both process descriptors alive across
/// the two acquisitions. A new review needs a new original-login subject.
struct StorageReview<'a> {
    bus: &'a OriginalStorageBus,
    subject: PinnedStorageSubject,
    deadline: Instant,
    policy_owner: Option<ReviewEvidence>,
}

impl std::fmt::Debug for StorageReview<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageReview").finish_non_exhaustive()
    }
}

pub(crate) fn serve(request: BacklightWorkerRequest, deadline: Instant) -> Result<(), String> {
    let epoch = request.epoch().clone();
    let bus = OriginalStorageBus::connect(epoch.uid(), deadline)?;
    let mut review = StorageReview::pin(&bus, &epoch, request.launcher_pid(), deadline)?;
    if request.storage_dispatch() {
        request.finish_storage_dispatch(&bus, |selection| {
            let witness = review.inspect(selection)?;
            require_release_scope(&epoch, selection, &witness)?;
            Ok(witness)
        })
    } else {
        request.finish_storage_review(&bus, |selection| {
            Ok(review.inspect(selection)?.review_digest())
        })
    }
}

/// No profile currently provides independent system-wide reference exclusion,
/// mount ownership or a positive physical disposition oracle. The worker must
/// reject a release even if a future Control process registers a route early.
/// Installation, method support and a Polkit result do not qualify a profile.
pub(crate) fn require_release_scope(
    epoch: &SessionEpoch,
    selection: &StorageSelection,
    witness: &StorageWitness,
) -> Result<(), String> {
    let proposal =
        ProposedStorageEffect::from_descriptor(&witness.effect).map_err(|_| UNAVAILABLE)?;
    if epoch.uid() == 0 || routes(proposal.operation())?.1 != selection.action() {
        return Err(UNAVAILABLE.into());
    }
    Err("no qualified storage isolation profile for this login".into())
}

pub(crate) fn operation(selection: &StorageSelection) -> Result<StorageOperation, String> {
    StorageOperation::ALL
        .into_iter()
        .find(|&op| routes(op).is_ok_and(|(_, action)| action == selection.action()))
        .ok_or_else(|| UNAVAILABLE.into())
}

// The exact mounted view includes STATX_MNT_ID_UNIQUE, the login, bus,
// namespace, USB insertion and complete sibling group. Include the
// independently authenticated service invocation in the Unmount target.
pub(crate) fn mounted_generation(
    drive: &ScopedReadOnlyKernelDrive,
    provider: ComponentDigest,
    record: Option<&MountedRecord>,
    block: Option<&str>,
) -> Result<ComponentDigest, String> {
    let generation = drive
        .candidate_generation(StorageAction::Unmount, block)
        .map_err(|_| UNAVAILABLE)?;
    let record = record
        .and_then(|r| r.for_generation(generation))
        .ok_or(UNAVAILABLE)?;
    bind_mounted_generation(generation, provider, record)
}

fn bind_mounted_generation(
    generation: ComponentDigest,
    provider: ComponentDigest,
    record: ComponentDigest,
) -> Result<ComponentDigest, String> {
    if [generation, provider, record].contains(&ComponentDigest::from_bytes([0; 32])) {
        return Err(UNAVAILABLE.into());
    }
    let bound = linura_transaction::digest_parts(
        "linura.storage.mounted-instance.v2",
        [
            generation.to_hex().as_bytes(),
            provider.to_hex().as_bytes(),
            record.to_hex().as_bytes(),
        ],
    );
    ComponentDigest::parse_hex(bound.hex()).map_err(|_| UNAVAILABLE.into())
}

pub(crate) fn witness(
    drive: &ScopedReadOnlyKernelDrive,
    provider_generation: ComponentDigest,
    record: Option<&MountedRecord>,
    selection: &StorageSelection,
) -> Result<StorageWitness, String> {
    let op = operation(selection)?;
    if drive.physical().selected_drive != selection.drive() {
        return Err(UNAVAILABLE.into());
    }
    let generation = if op == StorageOperation::Unmount {
        mounted_generation(drive, provider_generation, record, selection.block())?
    } else {
        drive
            .candidate_generation(routes(op)?.0, selection.block())
            .map_err(|_| UNAVAILABLE)?
    };
    let effect = ProposedStorageEffect::new(op, &generation.to_hex())
        .and_then(|proposal| proposal.descriptor())
        .map_err(|_| UNAVAILABLE)?;
    Ok(StorageWitness {
        effect,
        medium: selection
            .block()
            .map(|block| drive.read_only_ext4_medium(block))
            .transpose()
            .map_err(|_| UNAVAILABLE)?,
        lineage: generation,
        provider_generation,
        owner: drive.inventory().unique_owner.clone(),
    })
}

impl<'a> StorageReview<'a> {
    fn pin(
        bus: &'a OriginalStorageBus,
        epoch: &SessionEpoch,
        launcher_pid: u32,
        deadline: Instant,
    ) -> Result<Self, String> {
        let subject = PinnedStorageSubject::pin_worker(
            epoch,
            bus.bus_guid(),
            bus.sender(),
            launcher_pid,
            deadline.saturating_duration_since(Instant::now()),
        )
        .map_err(|_| UNAVAILABLE)?;
        if Instant::now() >= deadline {
            return Err(UNAVAILABLE.into());
        }
        Ok(Self {
            bus,
            subject,
            policy_owner: None,
            deadline,
        })
    }

    fn sample(
        &mut self,
        selection: &StorageSelection,
    ) -> Result<ScopedReadOnlyKernelDrive, String> {
        let drive = self
            .subject
            .observe_drive(selection.drive(), self.deadline)
            .map_err(|_| UNAVAILABLE)?;
        if let Some(block) = selection.block() {
            drive
                .read_only_ext4_medium(block)
                .map_err(|_| UNAVAILABLE)?;
        }
        Ok(drive)
    }

    fn policy(
        &mut self,
        action: StoragePolicyAction,
        drive: &ScopedReadOnlyKernelDrive,
        block: Option<&str>,
    ) -> Result<ReviewEvidence, String> {
        self.subject.revalidate().map_err(|_| UNAVAILABLE)?;
        let owner = &drive.inventory().unique_owner;
        let result = if action == StoragePolicyAction::Unmount {
            let peers = self.bus.unmount_peers_before(owner, self.deadline)?;
            let record = drive
                .corroborate_mounted_record(block, self.deadline)
                .map_err(|_| UNAVAILABLE)?
                .ok_or(UNAVAILABLE)?;
            ReviewEvidence::Owner { peers, record }
        } else {
            ReviewEvidence::Policy(self.bus.inspect_before(action, owner, self.deadline)?)
        };
        self.subject.revalidate().map_err(|_| UNAVAILABLE)?;
        Ok(result)
    }

    /// The selectors are only lookup hints. This returns data for review, no
    /// transport or permission. Same-user unmount needs separate ownership
    /// evidence and cannot be inferred from a fabricated generic action.
    fn inspect(&mut self, selection: &StorageSelection) -> Result<StorageWitness, String> {
        let operation = operation(selection)?;
        let block = selection.block();
        let (action, policy) = routes(operation)?;
        let before = self.sample(selection)?;
        let generation = before
            .candidate_generation(action, block)
            .map_err(|_| UNAVAILABLE)?;
        let first = self.policy(policy, &before, block)?;
        let after = self.sample(selection)?;
        let repeated = self.policy(policy, &after, block)?;
        if self.policy_owner.as_ref().is_some_and(|p| p != &first)
            || first != repeated
            || before.inventory() != after.inventory()
            || before.physical() != after.physical()
            || generation
                != after
                    .candidate_generation(action, block)
                    .map_err(|_| UNAVAILABLE)?
            || generation
                != before
                    .candidate_generation(action, block)
                    .map_err(|_| UNAVAILABLE)?
            || Instant::now() >= self.deadline
        {
            return Err(UNAVAILABLE.into());
        }
        self.policy_owner = Some(first);
        let (provider, record) = repeated.parts();
        let result = witness(&after, provider, record, selection)?;
        self.subject.revalidate().map_err(|_| UNAVAILABLE)?;
        if Instant::now() >= self.deadline {
            return Err(UNAVAILABLE.into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_generation_rejects_replaced_service_and_reused_target() {
        let digest = |v| ComponentDigest::from_bytes([v; 32]);
        let original = bind_mounted_generation(digest(1), digest(2), digest(4));
        assert!(original.is_ok());
        for (drive, provider, record) in [(1, 3, 4), (3, 2, 4), (2, 1, 4), (1, 2, 5), (1, 4, 2)] {
            let replaced = bind_mounted_generation(digest(drive), digest(provider), digest(record));
            assert!(replaced.is_ok());
            assert_ne!(original, replaced);
        }
        for (drive, provider, record) in [(0, 2, 4), (1, 0, 4), (1, 2, 0)] {
            assert!(
                bind_mounted_generation(digest(drive), digest(provider), digest(record)).is_err()
            );
        }
    }

    #[test]
    fn storage_policy_and_observation_cannot_cross_operation_boundaries() {
        assert!(routes(StorageOperation::Admit).is_err());
        for (operation, expected) in StorageOperation::ALL.into_iter().zip([
            StoragePolicyAction::Mount,
            StoragePolicyAction::Unmount,
            StoragePolicyAction::Eject,
            StoragePolicyAction::PowerOff,
        ]) {
            let (action, policy) = routes(operation).unwrap_or_else(|_| unreachable!());
            assert_eq!(operation.operation_id(), action.operation_id());
            assert_eq!(policy, expected);
        }
    }
}
