//! S18 storage-only fixture. The test signer stands in for Control. There is
//! no registered operation, live approval, network access or executor here.
use super::*;
use linura_core::{ApprovalEvidenceId, ApprovalRequestId};
use linura_transaction::{ApprovalAuthority, AuthorityBinding, PrepareOutcome};

pub(super) fn binding(paths: &str, risk: RiskClass) -> AuthorityBinding {
    let principal = id(PrincipalId::new("unix:uid:1000"));
    let approval = ok(ApprovalAuthority::try_new(
        id(ApprovalEvidenceId::new("approval:network-storage")),
        id(ApprovalRequestId::new("approval-request:network-storage")),
        principal.clone(),
        "administrator",
        1,
        u64::MAX,
    ));
    ok(AuthorityBinding::try_new(
        principal,
        id(RequestId::new("request:network-storage")),
        id(PlanId::new("request:network-storage")),
        digest("operation:network.networking.set-enabled"),
        digest(paths),
        digest("fixture-epoch-and-observation"),
        id(ProviderId::new("networkmanager")),
        id(ResourceId::new("networkmanager:manager")),
        id(CapabilityId::new("networkmanager.manager.observe")),
        id(PolicyId::new("policy:baseline")),
        id(PolicyRevisionId::new("policy:baseline:v1")),
        risk,
        "risk-policy:s18-storage-fixture",
        vec!["test.network.security-sensitive".into()],
        digest("network-review"),
        AuthorizationBasis::Approval(approval),
    ))
}

#[test]
fn s18_network_prepare_survives_process_loss_without_accepting_changed_risk_or_paths() {
    let db = TestDatabase::new();
    kill_fixture_at(&db, PREPARED, 1);
    let original = binding("original", RiskClass::SecuritySensitive);
    let (_, mut store) = open_store(&db.path);
    let retained = ok(store.snapshot(&original.transaction_id()));
    assert_eq!(retained.state, TransactionState::Prepared);
    assert_eq!(retained.binding_digest, *original.digest());
    assert_eq!(
        ok(store.prepare(&original)),
        PrepareOutcome::Existing(retained.clone())
    );
    for changed in [
        binding("changed-default-route", RiskClass::SecuritySensitive),
        binding("original", RiskClass::SystemMutation),
    ] {
        assert_eq!(
            store.prepare(&changed),
            Err(TransactionStoreError::IdempotencyConflict)
        );
    }
    assert_eq!(ok(store.snapshot(&original.transaction_id())), retained);
    ok(store.integrity_check());
}

#[test]
fn s18_network_lost_reply_and_recovery_cannot_replay_or_forge_success() {
    for phase in [RESERVED, AMBIGUOUS, VERIFIED, COMMITTED] {
        let db = TestDatabase::new();
        let original = binding("original", RiskClass::SecuritySensitive);
        let (signer, mut store) = open_store(&db.path);
        let prepared = prepared_snapshot(ok(store.prepare(&original)));
        let use_digest = digest("reserved-before-worker-loss");
        let reservation = ok(signer.authorize_handoff(&prepared, use_digest.clone(), 1, u64::MAX));
        drop(store);
        kill_fixture_at(&db, phase, 1);
        let (_, mut store) = open_store(&db.path);
        let id = &prepared.transaction_id;
        let retained = ok(store.snapshot(id));
        assert_eq!(retained.binding_digest, *original.digest());
        assert_eq!(retained.current_generation, prepared.current_generation);
        assert_eq!(
            store.handoff(&reservation),
            Err(TransactionStoreError::StateConflict)
        );
        assert_eq!(
            store.prepare(&original),
            Err(TransactionStoreError::IdempotencyConflict)
        );
        match phase {
            RESERVED | AMBIGUOUS => {
                assert_eq!(retained.state, TransactionState::Indeterminate);
                assert!(store.verified_commit_material(id).is_err());
                assert!(store.committed_state_material(id).is_err());
            }
            VERIFIED | COMMITTED => {
                assert_eq!(
                    ok(store.verified_handoff_digest(&retained)),
                    (prepared.state_version + 1, use_digest)
                );
                if phase == VERIFIED {
                    assert_eq!(retained.state, TransactionState::Verified);
                    let material = ok(store.verified_commit_material(id));
                    assert_eq!(material.desired_state_digest, digest("test-desired"));
                    assert_eq!(material.graph_digest, digest("test-graph"));
                    assert_eq!(material.provenance_digest, digest("test-provenance"));
                    assert!(store.committed_state_material(id).is_err());
                } else {
                    assert_eq!(retained.state, TransactionState::Committed);
                    assert!(store.committed_state_material(id).is_ok());
                }
            }
            _ => unreachable!(),
        }
        assert_eq!(ok(store.snapshot(id)), retained);
        ok(store.integrity_check());
    }
}
