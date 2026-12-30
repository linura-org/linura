//! Historical comparison only. Reuse the signed recovery and commit;
//! no second ownership store, bearer credential or replay path.
use super::*;
use crate::storage_contract::StorageScope;
use linura_core::{ResourceId, SessionEpoch};
use linura_transaction::{ApprovedRequestJournal, RecoveryAnchor};

fn changed() -> DurableAuthorityError {
    DurableAuthorityError::AuthorityChanged
}

// Consumed on live verification only. This contains no dispatch port
// and is never constructed by the recovery or observation adapters.
pub(crate) struct LiveMount {
    transaction: TransactionId,
    spend: (u64, ContentDigest),
}

impl DispatchPermit {
    pub(crate) fn live_mount(&self) -> Option<LiveMount> {
        (self.storage()?.proposal.operation() == crate::StorageOperation::Mount).then(|| {
            LiveMount {
                transaction: self.transaction_id.clone(),
                spend: (self.state_version, self.authority_use_digest.clone()),
            }
        })
    }
}

pub(crate) struct AcknowledgedMount<'a> {
    live: LiveMount,
    index: &'a mut dyn ApprovedRequestJournal,
}

impl LiveMount {
    pub(crate) fn with_index(
        self,
        index: &mut dyn ApprovedRequestJournal,
    ) -> AcknowledgedMount<'_> {
        AcknowledgedMount { live: self, index }
    }
}

// Order the journal index before the signed verification CAS. A crash
// can leave an orphan index, never a verified origin without the index.
// An orphan has no matching signed provenance and cannot pass Unmount.
pub(super) fn verify_and_index(
    acknowledged: Option<&mut AcknowledgedMount<'_>>,
    anchor: &RecoveryAnchor,
    graph: &ContentDigest,
    spend: Option<&(u64, ContentDigest)>,
    scope: &StorageScope,
) -> Result<Option<ContentDigest>, DurableAuthorityError> {
    let sealed = verified_provenance(
        acknowledged.as_ref().map(|a| &a.live),
        anchor,
        graph,
        spend,
        scope,
    )?;
    if let Some(ack) = acknowledged {
        let target = scope.mounted_target.as_ref().ok_or_else(changed)?;
        let record = crate::retained_request::mounted_record(
            anchor.snapshot.principal.clone(),
            target,
            &anchor.snapshot.request_id,
        )
        .map_err(|_| changed())?;
        ack.index.retain(&record)?;
        if ack.index.load(record.principal(), record.request_id())? != record {
            return Err(changed());
        }
    }
    Ok(sealed)
}

fn verified_provenance(
    live: Option<&LiveMount>,
    anchor: &RecoveryAnchor,
    graph: &ContentDigest,
    spend: Option<&(u64, ContentDigest)>,
    scope: &StorageScope,
) -> Result<Option<ContentDigest>, DurableAuthorityError> {
    match (live, &scope.mounted_target) {
        (Some(live), Some(target))
            if live.transaction == anchor.snapshot.transaction_id && spend == Some(&live.spend) =>
        {
            provenance(anchor, graph, &live.spend, &scope.epoch, target).map(Some)
        }
        (None, Some(target)) => {
            let proof = provenance(
                anchor,
                graph,
                spend.ok_or_else(changed)?,
                &scope.epoch,
                target,
            )?;
            Ok(Some(observed_only(&proof)))
        }
        (None, None) => Ok(None),
        _ => Err(changed()),
    }
}

// Recovery can settle state while retaining the exact lifetime for
// subsequent comparisons. It can never produce a live Mount attribution.
fn observed_only(proof: &ContentDigest) -> ContentDigest {
    digest_parts(
        "linura.control.mounted-observation-only.v1",
        [proof.as_str().as_bytes()],
    )
}

// The signed graph already includes the exact observation digest. Include
// the graph, original binding and single-use handoff so the comparison can
// be repeated without persisting mount paths, PIDs or device numbers.
fn provenance(
    anchor: &RecoveryAnchor,
    graph: &ContentDigest,
    spend: &(u64, ContentDigest),
    epoch: &SessionEpoch,
    target: &ResourceId,
) -> Result<ContentDigest, DurableAuthorityError> {
    if spend.1 == ContentDigest::zero()
        || *graph == ContentDigest::zero()
        || anchor.snapshot.principal.as_str() != format!("unix:uid:{}", epoch.uid())
        || epoch.uid() == 0
    {
        return Err(changed());
    }
    let login = epoch.resource_id().map_err(|_| changed())?;
    Ok(digest_parts(
        "linura.control.mounted-provenance.v1",
        [
            anchor.snapshot.transaction_id.as_str().as_bytes(),
            anchor.snapshot.binding_digest.as_str().as_bytes(),
            anchor.request_digest.as_str().as_bytes(),
            anchor.precondition_digest.as_str().as_bytes(),
            graph.as_str().as_bytes(),
            &spend.0.to_be_bytes(),
            spend.1.as_str().as_bytes(),
            login.as_str().as_bytes(),
            target.as_str().as_bytes(),
        ],
    ))
}

impl PreparedDurableAuthority {
    pub(crate) fn candidate_for_origin(&self) -> &DurableAuthorityCandidate {
        &self.candidate
    }
}

impl DurableAuthorityCandidate {
    pub(crate) fn storage_epoch(&self) -> Result<SessionEpoch, DurableAuthorityError> {
        Ok(StorageScope::read(&self.plan, &self.observation)
            .ok_or_else(changed)?
            .epoch)
    }
}

impl<S: TransactionStore> DurableAuthorityControl<S> {
    pub(crate) fn verify_acknowledged_mount(
        &mut self,
        previews: &mut PlanPreviewControl,
        principal: AuthenticatedPrincipal,
        actor: Actor,
        request: PlanDesiredStateRequest,
        risk_floor: TrustedRiskFloor,
        live: AcknowledgedMount<'_>,
    ) -> Result<DurableRecoveryOutcome, DurableAuthorityError> {
        self.recover_indeterminate_inner(
            previews,
            principal,
            actor,
            request,
            RecoveryApproval::ObserveOnly(Some(live)),
            Some(risk_floor),
        )
    }

    pub(super) fn check_mounted_lifetime(
        &self,
        anchor: &RecoveryAnchor,
        spend: &(u64, ContentDigest),
        scope: &StorageScope,
    ) -> Result<(), DurableAuthorityError> {
        let target = scope.mounted_target.as_ref().ok_or_else(changed)?;
        let id = &anchor.snapshot.transaction_id;
        let (snapshot, graph, sealed) = match anchor.snapshot.state {
            TransactionState::Verified => {
                let material = self.transactions.verified_commit_material(id)?;
                (
                    material.snapshot,
                    material.graph_digest,
                    material.provenance_digest,
                )
            }
            TransactionState::Committed => {
                let material = self.transactions.committed_state_material(id)?;
                (
                    material.snapshot,
                    material.graph_digest,
                    material.provenance_digest,
                )
            }
            _ => return Err(changed()),
        };
        let current = provenance(anchor, &graph, spend, &scope.epoch, target)?;
        if snapshot != anchor.snapshot || (sealed != current && sealed != observed_only(&current)) {
            return Err(changed());
        }
        Ok(())
    }

    pub(crate) fn require_mount_origin(
        &self,
        principal: &AuthenticatedPrincipal,
        epoch: &SessionEpoch,
        target: &ResourceId,
        mount: &PlanDesiredStateRequest,
    ) -> Result<(), DurableAuthorityError> {
        let snapshot = self.matching_request_snapshot(principal, mount)?;
        if snapshot.state != TransactionState::Committed {
            return Err(changed());
        }
        let id = &snapshot.transaction_id;
        let material = self.transactions.committed_state_material(id)?;
        let anchor = self.transactions.recovery_anchor(id)?;
        let spend = self.verified_handoff_digest(&snapshot)?;
        if anchor.snapshot != snapshot
            || material.snapshot != snapshot
            || anchor.request_digest != digest_request(mount)?
            || material.desired_state_digest != anchor.request_digest
            || provenance(&anchor, &material.graph_digest, &spend, epoch, target)?
                != material.provenance_digest
            || self.matching_request_snapshot(principal, mount)? != snapshot
        {
            return Err(changed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProposedStorageEffect, StorageOperation};
    use linura_core::RequestId;

    #[test]
    fn only_a_matching_live_mount_can_establish_historical_attribution()
    -> Result<(), Box<dyn std::error::Error>> {
        let principal = PrincipalId::new("unix:uid:1000")?;
        let request_id = RequestId::new("request:v010:storage:mount")?;
        let login = |start| {
            SessionEpoch::from_resource(
                &ResourceId::new(format!(
                    "session:epoch:abcd1234-1234-4567-89ab-0123456789ab:1000:c2:{start}"
                ))
                .unwrap_or_else(|_| unreachable!()),
            )
        };
        let digest = |v: &str| digest_parts("linura.test.mount", [v.as_bytes()]);
        let target = |v: &str| {
            ProposedStorageEffect::new(StorageOperation::Unmount, digest(v).hex())
                .unwrap_or_else(|_| unreachable!())
                .resource()
                .clone()
        };
        let mut scope = StorageScope {
            epoch: login(42)?,
            lineage: digest("lineage"),
            mounted_target: Some(target("one")),
        };
        let anchor = RecoveryAnchor {
            snapshot: TransactionSnapshot {
                transaction_id: TransactionId::for_namespace(&principal, &request_id),
                principal,
                request_id,
                state: TransactionState::Indeterminate,
                current_generation: 0,
                state_version: 2,
                binding_digest: digest("binding"),
            },
            request_digest: digest("request"),
            precondition_digest: digest("baseline"),
        };
        let spend = (2, digest("spent"));
        let live = LiveMount {
            transaction: anchor.snapshot.transaction_id.clone(),
            spend: spend.clone(),
        };
        let graph = digest("observed graph");
        let sealed = |scope: &StorageScope| {
            verified_provenance(Some(&live), &anchor, &graph, Some(&spend), scope)
        };
        let original = sealed(&scope)?.ok_or("missing attribution")?;
        let unowned = verified_provenance(None, &anchor, &graph, Some(&spend), &scope)?;
        assert_eq!(unowned, Some(observed_only(&original)));
        assert_ne!(unowned, Some(original.clone()));
        assert!(verified_provenance(None, &anchor, &graph, None, &scope).is_err());
        assert!(verified_provenance(Some(&live), &anchor, &graph, None, &scope).is_err());
        for other in [(3, spend.1.clone()), (2, digest("substitution"))] {
            assert!(
                verified_provenance(Some(&live), &anchor, &graph, Some(&other), &scope).is_err()
            );
        }
        let mut changed_anchor = anchor.clone();
        changed_anchor.snapshot.transaction_id = TransactionId::for_namespace(
            &anchor.snapshot.principal,
            &RequestId::new("request:v010:storage:other")?,
        );
        assert!(
            verified_provenance(Some(&live), &changed_anchor, &graph, Some(&spend), &scope)
                .is_err()
        );
        assert_ne!(
            verified_provenance(
                Some(&live),
                &anchor,
                &digest("different graph"),
                Some(&spend),
                &scope
            )?,
            Some(original.clone())
        );
        scope.epoch = login(43)?;
        assert_ne!(sealed(&scope)?, Some(original.clone()));
        scope.epoch = login(42)?;
        scope.mounted_target = Some(target("replacement"));
        assert_ne!(sealed(&scope)?, Some(original));
        scope.mounted_target = None;
        assert!(sealed(&scope).is_err());
        assert_eq!(
            verified_provenance(None, &anchor, &graph, Some(&spend), &scope)?,
            None
        );
        Ok(())
    }
}
