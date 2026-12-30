//! Exercise real SQLite process loss at the dispatch boundary. No provider
//! calls or native hardware claims. Only fresh test keys cross the stdin pipe.
use super::*;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Instant;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| unreachable!("{e:?}"))
}

fn sample() -> linura_transaction::AuthorityBinding {
    s21_backlight_sqlite_binding("98765432-1234-4567-89ab-0123456789ab")
}

// A closed test-only protocol on stdin. The child never runs a provider.
const PREPARED: u8 = 1;
const RESERVED: u8 = 2;
const AMBIGUOUS: u8 = 3;
const VERIFIED: u8 = 4;
const COMMITTED: u8 = 5;

fn reach_boundary(
    store: &mut SqliteTransactionStore,
    signer: &TransactionAuthoritySigner,
    phase: u8,
    binding: &linura_transaction::AuthorityBinding,
) {
    let outcome = ok(store.prepare(binding));
    if phase == PREPARED {
        assert!(matches!(
            outcome,
            linura_transaction::PrepareOutcome::Created(_)
        ));
        return;
    }
    let linura_transaction::PrepareOutcome::Existing(prepared) = outcome else {
        unreachable!("parent must already have prepared the exact transaction")
    };
    let handoff = ok(signer.authorize_handoff(
        &prepared,
        digest("reserved-before-worker-loss"),
        1,
        u64::MAX,
    ));
    let _reservation = ok(store.handoff(&handoff));
    if phase == RESERVED {
        return;
    }
    let spent = ok(store.snapshot(&prepared.transaction_id));
    let observation_digest = digest("test-only-observation");
    let resolution = match phase {
        AMBIGUOUS => RecoveryResolution::Ambiguous { observation_digest },
        VERIFIED | COMMITTED => RecoveryResolution::IntendedStateVerified {
            observation_digest,
            desired_state_digest: digest("test-desired"),
            graph_digest: digest("test-graph"),
            provenance_digest: digest("test-provenance"),
        },
        _ => unreachable!("invalid fixture phase"),
    };
    let request = ok(signer.authorize_recovery(&spent, resolution, 1, u64::MAX));
    let recovered = ok(store.recover(&request));
    if phase == COMMITTED {
        let linura_transaction::RecoveryOutcome::Verified(state) = recovered else {
            unreachable!("expected verification before commit")
        };
        let request = ok(signer.authorize_commit(
            &state,
            digest("test-desired"),
            digest("test-graph"),
            digest("test-provenance"),
        ));
        ok(store.commit(&request));
    }
}

#[test]
#[ignore = "spawned only by the backlight SQLite process loss test"]
fn s21_backlight_after_reservation_child() {
    let path = PathBuf::from(ok(std::env::var("LINURA_BACKLIGHT_TEST_DATABASE")));
    let mut pipe = std::io::stdin().lock();
    let mut next = || {
        let mut bytes = Vec::with_capacity(32);
        ok((&mut pipe).take(32).read_to_end(&mut bytes));
        assert_eq!(bytes.len(), 32, "incomplete fixture key");
        bytes
    };
    let (signer, verifier) = ok(TransactionAuthorityKey::new(next())).split();
    let mut store = ok(SqliteTransactionStore::open(
        &path,
        verifier,
        ok(SqliteIntegrityKey::new(next())),
    ));
    let mut command = [0; 2];
    ok(pipe.read_exact(&mut command));
    let binding = match command[1] {
        0 => sample(),
        1 => network_crash::binding("original", RiskClass::SecuritySensitive),
        _ => unreachable!("invalid storage fixture"),
    };
    reach_boundary(&mut store, &signer, command[0], &binding);
    // Signal only after the selected durable write returned. Keep the
    // connection open until the parent terminates this process.
    let marker = path.with_extension("reserved");
    ok(fs::File::create_new(marker));
    let mut byte = [0];
    let _ = pipe.read_exact(&mut byte);
    unreachable!("child must be killed before releasing the reservation");
}

#[test]
fn s21_backlight_sqlite_process_loss_blocks_signed_replay() {
    let db = TestDatabase::new();
    let binding = sample();
    let (signer, mut store) = open_store(&db.path);
    let prepared = prepared_snapshot(ok(store.prepare(&binding)));
    let reservation = ok(signer.authorize_handoff(
        &prepared,
        digest("reserved-before-worker-loss"),
        1,
        u64::MAX,
    ));
    drop(store);
    kill_at(&db, RESERVED);
    let (_, mut reopened) = open_store(&db.path);
    let retained = ok(reopened.snapshot(&prepared.transaction_id));
    assert_eq!(retained.state, TransactionState::Indeterminate);
    assert_eq!(retained.current_generation, prepared.current_generation);
    assert_eq!(retained.state_version, prepared.state_version + 1);
    assert_eq!(retained.binding_digest, *binding.digest());
    assert!(matches!(
        reopened.handoff(&reservation),
        Err(TransactionStoreError::StateConflict)
    ));
    assert!(matches!(
        reopened.prepare(&binding),
        Err(TransactionStoreError::IdempotencyConflict)
    ));
    assert_eq!(ok(reopened.snapshot(&prepared.transaction_id)), retained);
    ok(reopened.integrity_check());
}

fn kill_at(db: &TestDatabase, phase: u8) {
    kill_fixture_at(db, phase, 0);
}

#[path = "network_crash.rs"]
mod network_crash;

fn kill_fixture_at(db: &TestDatabase, phase: u8, fixture: u8) {
    let marker = db.path.with_extension("reserved");
    assert!(!marker.exists());
    let mut child = ok(Command::new(ok(std::env::current_exe()))
        .args([
            "--ignored",
            "--exact",
            "tests::backlight_crash::s21_backlight_after_reservation_child",
        ])
        .env("LINURA_BACKLIGHT_TEST_DATABASE", &db.path)
        .stdin(Stdio::piped())
        .spawn());
    let pipe = child
        .stdin
        .as_mut()
        .unwrap_or_else(|| unreachable!("missing child stdin"));
    ok(pipe.write_all(&fixture_key(0)));
    ok(pipe.write_all(&fixture_key(1)));
    ok(pipe.write_all(&[phase, fixture]));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.is_file() {
        assert!(
            ok(child.try_wait()).is_none(),
            "child exited before durable boundary"
        );
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            unreachable!("no durable boundary within deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    ok(child.kill());
    assert!(!ok(child.wait()).success());
    ok(fs::remove_file(marker));
}

#[test]
fn s21_backlight_prepared_process_loss_and_retirement_reject_stale_handoff() {
    let db = TestDatabase::new();
    kill_at(&db, PREPARED);
    let binding = sample();
    let (signer, mut reopened) = open_store(&db.path);
    let prepared = ok(reopened.snapshot(&binding.transaction_id()));
    assert_eq!(prepared.state, TransactionState::Prepared);
    let stale =
        ok(signer.authorize_handoff(&prepared, digest("invalid-after-retirement"), 1, u64::MAX));
    let aborted = ok(reopened.abort_prepared(&linura_transaction::AbortRequest {
        transaction_id: prepared.transaction_id.clone(),
        expected_generation: prepared.current_generation,
        expected_state_version: prepared.state_version,
        reason_digest: digest("control-lost-before-attempt"),
    }));
    assert_eq!(aborted.state, TransactionState::Aborted);
    drop(reopened);
    let (_, mut store) = open_store(&db.path);
    assert_eq!(
        store.handoff(&stale),
        Err(TransactionStoreError::StateConflict)
    );
    assert_eq!(ok(store.snapshot(&binding.transaction_id())), aborted);
    ok(store.integrity_check());
}

#[test]
fn s21_backlight_process_loss_during_reconciliation_preserves_exact_lineage() {
    for phase in [AMBIGUOUS, VERIFIED, COMMITTED] {
        let db = TestDatabase::new();
        let binding = sample();
        let (signer, mut store) = open_store(&db.path);
        let prepared = prepared_snapshot(ok(store.prepare(&binding)));
        let use_digest = digest("reserved-before-worker-loss");
        let reservation = ok(signer.authorize_handoff(&prepared, use_digest.clone(), 1, u64::MAX));
        drop(store);
        kill_at(&db, phase);
        let (_, mut store) = open_store(&db.path);
        let id = &prepared.transaction_id;
        let retained = ok(store.snapshot(id));
        assert_eq!(retained.current_generation, prepared.current_generation);
        assert_eq!(retained.binding_digest, *binding.digest());
        assert_eq!(
            retained.state_version,
            prepared.state_version + if phase == COMMITTED { 3 } else { 2 }
        );
        assert_eq!(
            store.handoff(&reservation),
            Err(TransactionStoreError::StateConflict)
        );
        assert_eq!(
            store.prepare(&binding),
            Err(TransactionStoreError::IdempotencyConflict)
        );
        if phase == AMBIGUOUS {
            assert_eq!(retained.state, TransactionState::Indeterminate);
            assert!(store.indeterminate_handoff_digest(&retained).is_err());
            assert!(store.verified_commit_material(id).is_err());
            assert!(store.committed_state_material(id).is_err());
            assert_eq!(ok(store.snapshot(id)), retained);
            ok(store.integrity_check());
            continue;
        }
        let spend = (prepared.state_version + 1, use_digest);
        assert_eq!(ok(store.verified_handoff_digest(&retained)), spend);
        let committed = if phase == VERIFIED {
            assert_eq!(retained.state, TransactionState::Verified);
            let material = ok(store.verified_commit_material(id));
            assert_eq!(material.snapshot, retained);
            let request = ok(signer.authorize_commit(
                &retained,
                material.desired_state_digest,
                material.graph_digest,
                material.provenance_digest,
            ));
            let committed = ok(store.commit(&request));
            assert_eq!(
                store.commit(&request),
                Err(TransactionStoreError::StateConflict)
            );
            committed
        } else {
            retained
        };
        assert_eq!(committed.state, TransactionState::Committed);
        drop(store);
        let (_, store) = open_store(&db.path);
        assert_eq!(ok(store.verified_handoff_digest(&committed)), spend);
        let material = ok(store.committed_state_material(id));
        assert_eq!(material.snapshot, committed);
        assert_eq!(material.desired_state_digest, digest("test-desired"));
        assert_eq!(material.graph_digest, digest("test-graph"));
        assert_eq!(material.provenance_digest, digest("test-provenance"));
        ok(store.integrity_check());
    }
}
