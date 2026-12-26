//! Request-local storage inspection and release inside the original login.
//! Neither a proposal nor a positive Polkit observation can release an effect.
use linura_control::{ProposedStorageEffect, StorageOperation};
use linura_core::SessionEpoch;
use linura_linux_observation::{
    removable_storage::StorageAction, removable_storage_native::ScopedReadOnlyKernelDrive,
    removable_storage_subject::PinnedStorageSubject,
};
use linura_linux_session::{BacklightWorkerRequest, StorageSelection, StorageWitness};
use linura_linux_session::{OriginalStorageBus, StoragePolicyAction, StoragePolicyObservation};
use std::time::Instant;

const UNAVAILABLE: &str = "unverified original storage subject or medium";

pub(crate) fn routes(operation: StorageOperation) -> (StorageAction, StoragePolicyAction) {
    match operation {
        StorageOperation::Mount => (StorageAction::Mount, StoragePolicyAction::Mount),
        StorageOperation::Unmount => (StorageAction::Unmount, StoragePolicyAction::Unmount),
        StorageOperation::Eject => (StorageAction::Eject, StoragePolicyAction::Eject),
        StorageOperation::PowerOff => (StorageAction::PowerOff, StoragePolicyAction::PowerOff),
    }
}

/// Keep the actual bus connection and both process descriptors alive across
/// the two acquisitions. A new review needs a new original-login subject.
struct StorageReview<'a> {
    bus: &'a OriginalStorageBus,
    subject: PinnedStorageSubject,
    deadline: Instant,
    policy_owner: Option<StoragePolicyObservation>,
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
    if epoch.uid() == 0 || routes(proposal.operation()).1 != selection.action() {
        return Err(UNAVAILABLE.into());
    }
    Err("no qualified storage isolation profile for this login".into())
}

pub(crate) fn operation(selection: &StorageSelection) -> Result<StorageOperation, String> {
    StorageOperation::ALL
        .into_iter()
        .find(|&op| routes(op).1 == selection.action())
        .ok_or_else(|| UNAVAILABLE.into())
}

pub(crate) fn witness(
    drive: &ScopedReadOnlyKernelDrive,
    provider_generation: linura_provider_sdk::ComponentDigest,
    selection: &StorageSelection,
) -> Result<StorageWitness, String> {
    let op = operation(selection)?;
    if drive.physical().selected_drive != selection.drive() {
        return Err(UNAVAILABLE.into());
    }
    let generation = drive
        .candidate_generation(routes(op).0, selection.block())
        .map_err(|_| UNAVAILABLE)?;
    let effect = ProposedStorageEffect::new(op, &generation.to_hex())
        .and_then(|proposal| proposal.descriptor())
        .map_err(|_| UNAVAILABLE)?;
    Ok(StorageWitness {
        effect,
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

    fn sample(&mut self, drive: &str) -> Result<ScopedReadOnlyKernelDrive, String> {
        self.subject
            .observe_drive(drive, self.deadline)
            .map_err(|_| UNAVAILABLE.into())
    }

    fn policy(
        &mut self,
        action: StoragePolicyAction,
        owner: &str,
    ) -> Result<StoragePolicyObservation, String> {
        self.subject.revalidate().map_err(|_| UNAVAILABLE)?;
        let result = self.bus.inspect_before(action, owner, self.deadline)?;
        self.subject.revalidate().map_err(|_| UNAVAILABLE)?;
        Ok(result)
    }

    /// The selectors are only lookup hints. This returns data for review, no
    /// transport or permission. Same-user unmount needs separate ownership
    /// evidence and cannot be inferred from a fabricated generic action.
    fn inspect(&mut self, selection: &StorageSelection) -> Result<StorageWitness, String> {
        let operation = operation(selection)?;
        let drive = selection.drive();
        let block = selection.block();
        let (action, policy) = routes(operation);
        let before = self.sample(drive)?;
        let generation = before
            .candidate_generation(action, block)
            .map_err(|_| UNAVAILABLE)?;
        let first = self.policy(policy, &before.inventory().unique_owner)?;
        let after = self.sample(drive)?;
        let repeated = self.policy(policy, &after.inventory().unique_owner)?;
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
        witness(&after, repeated.provider_generation(), selection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_policy_and_observation_cannot_cross_operation_boundaries() {
        for (operation, expected) in StorageOperation::ALL.into_iter().zip([
            StoragePolicyAction::Mount,
            StoragePolicyAction::Unmount,
            StoragePolicyAction::Eject,
            StoragePolicyAction::PowerOff,
        ]) {
            let (action, policy) = routes(operation);
            assert_eq!(operation.operation_id(), action.operation_id());
            assert_eq!(policy, expected);
        }
    }
}
