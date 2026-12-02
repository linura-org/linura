//! Actual Control/SQLite planning with explicitly simulated native facts.
//! These cases are not compositor-effect or qualified performance evidence.
use super::*;
use linura_core::{DisplayKeptAdoptionMapping, DisplayProtectionInvocationId};
use linura_observation::{
    DISPLAY_KEPT_PROTECTION_CAPABILITY, DISPLAY_PROTECTION_GENERATION_CAPABILITY,
    DISPLAY_RECOVERY_PROVIDER, DisplayKeptProtectionBasis, DisplayKeptProtectionFacts,
    DisplayObservationFacts, DisplayProtectionGenerationFacts,
};
use linura_transaction::{TransactionState, TransactionStore};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[derive(Debug)]
struct Sample {
    template: ObservationEnvelope,
    lease: Option<ObservationEnvelope>,
    sequence: AtomicU64,
    reads: Arc<AtomicUsize>,
    fault: u8,
    changed_epoch: Arc<AtomicBool>,
}
impl Observer for Sample {
    fn observer_id(&self) -> ProviderId {
        self.template.provider.clone()
    }
    fn observation_capabilities(&self) -> Vec<Capability> {
        std::iter::once(&self.template)
            .chain(self.lease.iter())
            .map(|template| Capability {
                id: template.capability.clone(),
                provider: Some(self.observer_id()),
                support: SupportLevel::Supported,
                reason: None,
            })
            .collect()
    }
    fn supports_observation(&self, capability: &CapabilityId) -> bool {
        capability == &self.template.capability
            || self
                .lease
                .as_ref()
                .is_some_and(|sample| &sample.capability == capability)
    }
    fn resources(&self) -> Result<Vec<ResourceId>, ProviderError> {
        Ok(std::iter::once(&self.template)
            .chain(self.lease.iter())
            .map(|template| template.resource.clone())
            .collect())
    }
    fn health(&self) -> ProviderHealth {
        ProviderHealth {
            provider: self.observer_id(),
            availability: ProviderAvailability::Available,
            reason: None,
        }
    }
    fn observe_authoritative(
        &self,
        resource: &ResourceId,
        capability: &CapabilityId,
    ) -> Result<ObservationEnvelope, ProviderError> {
        let template = if capability.as_str() == DISPLAY_KEPT_PROTECTION_CAPABILITY {
            self.lease
                .as_ref()
                .unwrap_or_else(|| unreachable!("missing simulated lease"))
        } else {
            &self.template
        };
        assert_eq!(resource, &template.resource);
        assert_eq!(capability, &template.capability);
        self.reads.fetch_add(1, Ordering::Relaxed);
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let mut sample = template.clone();
        sample.sequence = sequence;
        sample.observed_at_unix_ms = now_unix_ms();
        sample.valid_for_ms = 2000;
        match (self.fault, sample.provider.as_str()) {
            (1, DISPLAY_RECOVERY_PROVIDER) if sequence >= 3 => {
                sample.attributes.insert(
                    "protection_invocation".into(),
                    ObservedValue::Text("88888888-8888-4888-8888-888888888888".into()),
                );
            }
            (2, DISPLAY_RECOVERY_PROVIDER) if sequence >= 3 => sample.sequence = 1,
            (3, "logind") => {
                sample
                    .attributes
                    .insert("active".into(), ObservedValue::Bool(false));
            }
            (4, "session-locker") => {
                sample.attributes.insert(
                    "display_topology".into(),
                    ObservedValue::Text("display:foreign".into()),
                );
            }
            (5, "hyprland") => sample.authority = ObservationAuthority::SyntheticTest,
            (6, DISPLAY_RECOVERY_PROVIDER) => sample.observed_at_unix_ms -= 2000,
            (7, DISPLAY_RECOVERY_PROVIDER) if sequence >= 3 => {
                sample
                    .attributes
                    .insert("sampled_boot_ms".into(), ObservedValue::U64(1));
            }
            (8, DISPLAY_RECOVERY_PROVIDER) => {
                return Err(ProviderError::Unavailable("simulated service loss".into()));
            }
            (9, "hyprland") if sequence >= 2 => {
                sample
                    .attributes
                    .insert("output.0.x".into(), ObservedValue::I64(999));
            }
            _ => {}
        }
        if capability.as_str() == DISPLAY_KEPT_PROTECTION_CAPABILITY {
            if self.changed_epoch.load(Ordering::Relaxed) {
                sample
                    .attributes
                    .insert("security_epoch".into(), ObservedValue::U64(8));
            }
            match self.fault {
                16 => {
                    return Err(ProviderError::Unavailable(
                        "simulated actual lease absent".into(),
                    ));
                }
                17 => {
                    let old = s17_managed_lock::lock_id();
                    let changed = value(linura_core::SessionLockId::new(
                        old.epoch().clone(),
                        value(linura_core::SecurityOwnerInvocationId::new(
                            "88888888-8888-4888-8888-888888888888",
                        )),
                        old.generation(),
                    ));
                    sample.attributes.insert(
                        "lock".into(),
                        ObservedValue::Text(value(changed.resource_id()).as_str().into()),
                    );
                }
                18 => {
                    sample
                        .attributes
                        .insert("sampled_boot_ms".into(), ObservedValue::U64(99));
                }
                19 => {
                    sample
                        .attributes
                        .insert("sampled_boot_ms".into(), ObservedValue::U64(101));
                }
                10 => {
                    sample.attributes.insert(
                        "protection_invocation".into(),
                        ObservedValue::Text("88888888-8888-4888-8888-888888888888".into()),
                    );
                }
                11 => {
                    sample.attributes.insert(
                        "protection_basis".into(),
                        ObservedValue::Text("ordinary".into()),
                    );
                }
                12 => {
                    sample
                        .attributes
                        .insert("source_guard".into(), ObservedValue::Text("f".repeat(64)));
                }
                13 => sample.authority = ObservationAuthority::SyntheticTest,
                14 => sample.observed_at_unix_ms -= 2000,
                15 => {
                    sample.attributes.insert(
                        "protection_basis".into(),
                        ObservedValue::Text("startup-recovery".into()),
                    );
                }
                _ => {}
            }
        }
        Ok(sample)
    }
}

#[derive(Debug)]
struct AdoptionApproval {
    // Denial, historical/unbound receipt, native drift during interaction,
    // or a newly consumed proof for the exact canonical challenge.
    fault: u8,
    calls: AtomicUsize,
    changed_epoch: Arc<AtomicBool>,
}
impl linura_control::KeptDisplayAdoptionAuthorizer for AdoptionApproval {
    fn authorize_kept_adoption(
        &self,
        review: &linura_control::KeptDisplayAdoptionReview,
    ) -> Result<TrustedHumanApproval, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let challenge = review.challenge();
        assert_eq!(
            challenge.approval_class(),
            linura_control::ManagedApprovalClass::Administrator
        );
        match self.fault {
            1 => return Err("simulated protected rejection".into()),
            2 => {
                return Ok(TrustedHumanApproval::from_privileged_local_boundary(
                    challenge.principal().clone(),
                ));
            }
            3 => self.changed_epoch.store(true, Ordering::Relaxed),
            _ => (),
        }
        Ok(TrustedHumanApproval::from_authorized_challenge(
            challenge.principal().clone(),
            challenge,
        ))
    }
}

#[derive(Debug)]
struct AdoptionPort<'a> {
    machine: &'a Mutex<Machine>,
    calls: usize,
    dispatch: Option<String>,
}

#[derive(Debug, Default)]
struct SimulatedConfirmedNative {
    sequence: u64,
    root_inventory_drifts: bool,
    lose_predecessor_on: Option<u64>,
    delay_root_inventory_on: Option<u64>,
}
impl linura_control::IndependentKeptAdoptionVerifier for SimulatedConfirmedNative {
    fn observe_root_reference_inventory(
        &self,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        _: &str,
    ) -> Result<linura_control::KeptAdoptionCheckpointInventory, String> {
        if self.delay_root_inventory_on == Some(self.sequence) {
            std::thread::sleep(std::time::Duration::from_millis(2100));
        }
        Ok(linura_control::KeptAdoptionCheckpointInventory {
            reservation: linura_provider_sdk::ComponentDigest::from_bytes([5; 32]),
            predecessor_dispatch: value(linura_provider_sdk::ComponentDigest::parse_hex(
                material.release().lineage().original_dispatch,
            )),
            membership: linura_provider_sdk::ComponentDigest::from_bytes(
                [if self.root_inventory_drifts && self.sequence.is_multiple_of(2) {
                    9
                } else {
                    8
                }; 32],
            ),
        })
    }

    fn observe_kept_adoption(
        &mut self,
        _: &AuthenticatedPrincipal,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        _: &str,
        dispatched_at: u64,
    ) -> Result<linura_control::KeptAdoptionEvidence, String> {
        let at = now_unix_ms();
        if at <= dispatched_at {
            return Err("simulated compositor sample did not follow dispatch".into());
        }
        self.sequence += 1;
        let inventory = material.mapping().current();
        let (_, _, _, caps) = layouts();
        let desired = material
            .current()
            .validate_native(inventory, &caps)
            .map_err(|e| e.to_string())?;
        let active: BTreeSet<_> = desired
            .desired()
            .outputs()
            .iter()
            .filter(|output| output.enabled())
            .map(|output| output.output().clone())
            .collect();
        let metadata = inventory
            .outputs()
            .iter()
            .map(|output| {
                (
                    output.clone(),
                    value(DisplayRecoveryMetadata::new(
                        true,
                        "a".repeat(64),
                        "b".repeat(64),
                    )),
                )
            })
            .collect();
        let mut session = s17_managed_lock::session_observation(self.sequence);
        session.observed_at_unix_ms = at;
        session.valid_for_ms = 2000;
        let mut display = session.clone();
        display.provider = value(ProviderId::new("hyprland"));
        display.resource = value(inventory.topology().resource_id());
        display.capability = value(CapabilityId::new("display.outputs.observe"));
        display.attributes = value(display_recovery_observation_attributes(
            inventory,
            &caps,
            desired.desired(),
            &active,
            &metadata,
        ));
        let mut coverage = s17_managed_lock::lock_observation(false, self.sequence);
        coverage.observed_at_unix_ms = at;
        coverage.valid_for_ms = 2000;
        coverage.capability = value(CapabilityId::new(
            linura_observation::DISPLAY_COVERAGE_CAPABILITY,
        ));
        coverage.attributes.extend([
            (
                "display_topology".into(),
                ObservedValue::Text(display.resource.as_str().into()),
            ),
            (
                "observed_outputs".into(),
                ObservedValue::Text(
                    active
                        .iter()
                        .map(|output| format!("{}:{}", output.handle(), output.generation()))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ),
            ("covered_outputs".into(), ObservedValue::Text(String::new())),
        ]);
        Ok(linura_control::KeptAdoptionEvidence {
            reservation: linura_provider_sdk::ComponentDigest::from_bytes([5; 32]),
            native_proof: linura_provider_sdk::ComponentDigest::from_bytes([7; 32]),
            retained_native_predecessor: (self.lose_predecessor_on != Some(self.sequence)).then(
                || {
                    value(linura_provider_sdk::ComponentDigest::parse_hex(
                        material.release().lineage().original_dispatch,
                    ))
                },
            ),
            finished: true,
            sampled_from_unix_ms: at,
            sampled_from_boot_ms: 1234 + self.sequence,
            display,
            session,
            coverage,
        })
    }
}
impl linura_control::KeptDisplayAdoptionPort for AdoptionPort<'_> {
    fn dispatch_kept_adoption(
        &mut self,
        request: linura_control::AuthorizedKeptDisplayAdoption,
    ) -> Result<ExecutionOutcome, String> {
        self.calls += 1;
        let (authorized, material, expires) = request.into_executor_request();
        assert_eq!(
            authorized.effect(),
            &value(linura_provider_sdk::display_kept_adoption_effect(&material))
        );
        assert!(now_unix_ms() < expires);
        self.dispatch = Some(authorized.binding().dispatch_digest.to_hex());
        let machine = self.machine.lock().unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(machine.checked_history_reads, 0);
        assert!(machine.journal_keys.iter().any(|(_, key)| {
            key.as_str()
                .starts_with("request:v010:display-ordinary-successor-owner:")
        }));
        // A lost acknowledgement must leave a spent, indeterminate handoff.
        Err("simulated lost native reply".into())
    }
}

fn verify_adoption_dispatch(
    mut control: ManagedLifecycleControl<SqliteTransactionStore>,
    database: &Path,
    machine: &Arc<Mutex<Machine>>,
    input: &linura_control::KeptDisplayAdoptionRequest,
    changed_epoch: &Arc<AtomicBool>,
) {
    let mut port = AdoptionPort {
        machine,
        calls: 0,
        dispatch: None,
    };
    for fault in 1..=3 {
        let approval = AdoptionApproval {
            fault,
            calls: AtomicUsize::new(0),
            changed_epoch: Arc::clone(changed_epoch),
        };
        assert!(
            control
                .begin_kept_display_adoption(
                    principal(),
                    actor(true),
                    input.clone(),
                    &approval,
                    &mut port
                )
                .is_err()
        );
        assert_eq!(approval.calls.load(Ordering::Relaxed), 1);
        assert_eq!(port.calls, 0);
        assert!(
            !machine
                .lock()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .journal_keys
                .iter()
                .any(|(_, key)| key
                    .as_str()
                    .starts_with("request:v010:display-ordinary-successor-owner:"))
        );
        changed_epoch.store(false, Ordering::Relaxed);
    }
    let approval = AdoptionApproval {
        fault: 0,
        calls: AtomicUsize::new(0),
        changed_epoch: Arc::clone(changed_epoch),
    };
    let handoff = value(control.begin_kept_display_adoption(
        principal(),
        actor(true),
        input.clone(),
        &approval,
        &mut port,
    ));
    assert_eq!(port.calls, 1);
    assert_eq!(port.dispatch.as_ref(), Some(&handoff.dispatch_digest));
    #[derive(Debug)]
    struct MissingNativePresentation;
    impl linura_control::IndependentKeptAdoptionVerifier for MissingNativePresentation {
        fn observe_kept_adoption(
            &mut self,
            _: &AuthenticatedPrincipal,
            _: &linura_core::DisplayKeptAdoptionMaterial<'_>,
            _: &str,
            _: u64,
        ) -> Result<linura_control::KeptAdoptionEvidence, String> {
            Err("independent native presentation unavailable".into())
        }
    }
    #[derive(Debug, Default)]
    struct NoCompletion {
        calls: usize,
    }
    impl linura_control::KeptAdoptionCompletionPort for NoCompletion {
        fn finish_kept_adoption(
            &mut self,
            _: linura_control::AuthorizedKeptAdoptionCompletion<'_>,
        ) -> Result<(), String> {
            self.calls += 1;
            Err("unexpected completion attempt without live evidence".into())
        }
    }
    assert!(
        control
            .verify_pending_kept_display_adoption(
                &principal(),
                &handoff.request_id,
                &mut MissingNativePresentation,
            )
            .is_err()
    );
    assert_eq!(port.calls, 1);
    let mut completion = NoCompletion::default();
    assert!(
        control
            .complete_kept_display_adoption(
                &principal(),
                actor(true),
                &handoff.request_id,
                &mut completion,
                &mut MissingNativePresentation,
            )
            .is_err()
    );
    assert_eq!(completion.calls, 0);
    let (_, verifier) = authority_material();
    let store = value(SqliteTransactionStore::open(
        database,
        verifier,
        value(SqliteIntegrityKey::new(fixture_key(5))),
    ));
    assert_eq!(
        value(store.snapshot(&handoff.transaction_id)).state,
        TransactionState::Indeterminate
    );
    let mut rival = input.clone();
    rival.operation_id = "competing-kept-adoption".into();
    for replay in [input.clone(), rival] {
        assert!(
            control
                .begin_kept_display_adoption(principal(), actor(true), replay, &approval, &mut port)
                .is_err()
        );
    }
    assert_eq!(port.calls, 1);
    assert_eq!(approval.calls.load(Ordering::Relaxed), 1);
    drop(control);
    drop(store);
    let mut restarted = open(database, machine, 0);
    assert_eq!(
        value(restarted.inspect_kept_display_adoption_handoff(&principal(), &handoff.request_id)),
        handoff,
    );
    assert!(
        restarted
            .inspect_kept_display_adoption_handoff(
                &value(AuthenticatedPrincipal::new("unix:uid:1001")),
                &handoff.request_id
            )
            .is_err()
    );
    let mut journal = value(
        linura_persistence_sqlite::SqliteApprovedRequestJournal::open(
            database.with_extension("requests.sqlite3"),
            value(SqliteIntegrityKey::new(fixture_key(6))),
        ),
    );
    let pid = value(PrincipalId::new(principal().as_str()));
    let retained = value(journal.load(&pid, &handoff.request_id));
    let material = value(journal.retained_inventory(4096, 32 * 1024 * 1024))
        .into_iter()
        .find(|row| {
            row.principal() == &pid
                && row
                    .request_id()
                    .as_str()
                    .starts_with("request:v010:display-kept-adoption-material:")
        })
        .unwrap_or_else(|| unreachable!("missing kept adoption material"));
    let phase_key = value(RequestId::new(format!(
        "request:v010:display-recovery:{}:dispatched",
        retained.digest().hex()
    )));
    let phase = value(journal.load(&pid, &phase_key));
    let canonical = value(std::str::from_utf8(phase.canonical()));
    let unrelated_digest = "f".repeat(64);
    assert_eq!(canonical.matches(&handoff.dispatch_digest).count(), 1);
    assert_ne!(handoff.dispatch_digest, unrelated_digest);
    // Preserve the exact phase key and all length frames. Only the signed
    // audit correlation can distinguish this otherwise valid retained phase.
    let substituted = value(RetainedRequest::new(
        pid,
        phase_key,
        canonical
            .replacen(&handoff.dispatch_digest, &unrelated_digest, 1)
            .into_bytes(),
    ));
    machine
        .lock()
        .unwrap_or_else(|e| unreachable!("{e}"))
        .kept_adoption_dispatch_override = Some(substituted);
    let result = restarted.inspect_kept_display_adoption_handoff(&principal(), &handoff.request_id);
    assert!(
        matches!(result, Err(ManagedLifecycleError::Authority(reason))
        if reason == "kept adoption dispatch differs from the authenticated handoff")
    );
    machine
        .lock()
        .unwrap_or_else(|e| unreachable!("{e}"))
        .kept_adoption_dispatch_override = None;
    for prefix in [
        "request:v010:display-kept-adoption-material:",
        "request:v010:display-ordinary-current-final-verified:",
        "request:v010:display-ordinary-current-adopted-state:",
    ] {
        for substitute in [false, true] {
            machine
                .lock()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .ordinary_retained_history_fault = Some((prefix, substitute));
            assert!(
                restarted
                    .inspect_kept_display_adoption_handoff(&principal(), &handoff.request_id)
                    .is_err(),
                "missing or substituted {prefix} cannot establish the adoption lineage"
            );
        }
    }
    machine
        .lock()
        .unwrap_or_else(|e| unreachable!("{e}"))
        .ordinary_retained_history_fault = None;
    assert_eq!(
        value(restarted.inspect_kept_display_adoption_handoff(&principal(), &handoff.request_id)),
        handoff,
    );
    assert_eq!(port.calls, 1);
    // Simulate a lost terminal reply and use the real SQLite commit path.
    // Durable history alone was insufficient above. Both current witnesses
    // are supplied by an explicitly simulated integration-test port here.
    let mut verified_native = SimulatedConfirmedNative {
        lose_predecessor_on: Some(3),
        ..Default::default()
    };
    assert!(matches!(restarted.complete_kept_display_adoption(
            &principal(),
            actor(true),
            &handoff.request_id,
            &mut completion,
            &mut verified_native,
        ), Err(ManagedLifecycleError::Authority(reason))
        if reason == "native kept adoption predecessor attachment differs"));
    assert_eq!(completion.calls, 0);
    assert_eq!(verified_native.sequence, 3);
    drop(restarted);
    let mut reopened = open(database, machine, 0);
    assert!(
        reopened
            .complete_kept_display_adoption(
                &principal(),
                actor(true),
                &handoff.request_id,
                &mut completion,
                &mut MissingNativePresentation,
            )
            .is_err()
    );
    assert_eq!(
        value(reopened.complete_kept_display_adoption(
            &principal(),
            actor(true),
            &handoff.request_id,
            &mut completion,
            &mut verified_native,
        )),
        handoff
    );
    assert_eq!(completion.calls, 0);
    verified_native.root_inventory_drifts = true;
    assert!(
        reopened
            .verify_kept_predecessor_claims(&principal(), &handoff.request_id, &mut verified_native)
            .is_err()
    );
    verified_native.root_inventory_drifts = false;
    verified_native.delay_root_inventory_on = Some(verified_native.sequence + 1);
    assert!(matches!(
        reopened.verify_kept_predecessor_claims(&principal(), &handoff.request_id, &mut verified_native),
        Err(ManagedLifecycleError::Authority(reason))
        if reason == "kept predecessor comparison window expired"
    ));
    verified_native.delay_root_inventory_on = None;
    let mut compare = || {
        value(reopened.verify_kept_predecessor_claims(
            &principal(),
            &handoff.request_id,
            &mut verified_native,
        ))
    };
    let reference = compare();
    assert_eq!(reference.handoff, handoff);
    assert_eq!(compare(), reference);
    let unrelated = value(RetainedRequest::new(
        value(PrincipalId::new("unix:uid:1001")),
        value(RequestId::new("request:fixture:unrelated-to-kept-layout")),
        b"separately retained material".to_vec(),
    ));
    value(journal.retain(&unrelated));
    let refreshed = compare();
    assert_eq!(refreshed.handoff, handoff);
    assert_ne!(refreshed.review_subject, reference.review_subject);
    let retirement = value(reopened.review_kept_predecessor_retirement(
        &principal(),
        actor(true),
        &handoff.request_id,
        "retire-kept",
        &mut verified_native,
    ));
    assert_eq!(retirement.comparison, refreshed);
    assert!(!retirement.plan.execution_authorized());
    assert_eq!(retirement.challenge.plan_id(), &retirement.plan.id);
    assert_eq!(
        retirement.challenge.request_id().as_str(),
        "request:v010:display-kept-predecessor-retirement:retire-kept"
    );
    assert_eq!(
        retirement.challenge.approval_class(),
        linura_control::ManagedApprovalClass::Administrator
    );
    assert_eq!(retirement.plan.changes.len(), 1);
    assert_eq!(retirement.plan.changes[0].key, "retire_kept_predecessor");
    assert!(
        reopened
            .review_kept_predecessor_retirement(
                &principal(),
                actor(false),
                &handoff.request_id,
                "retire-kept",
                &mut verified_native,
            )
            .is_err()
    );
    verified_native.root_inventory_drifts = true;
    assert!(
        reopened
            .review_kept_predecessor_retirement(
                &principal(),
                actor(true),
                &handoff.request_id,
                "retire-kept",
                &mut verified_native,
            )
            .is_err()
    );
    verified_native.root_inventory_drifts = false;
    let additional_reference = value(RetainedRequest::new(
        value(PrincipalId::new("unix:uid:1001")),
        material.request_id().clone(),
        material.canonical().to_vec(),
    ));
    let retirement_fixture = fork_retained_fixture(database);
    verify_retirement_dispatch(
        retirement_fixture.path(),
        machine,
        &handoff,
        &additional_reference,
    );
    value(journal.retain(&additional_reference));
    assert!(
        reopened
            .review_kept_predecessor_retirement(
                &principal(),
                actor(true),
                &handoff.request_id,
                "retire-kept",
                &mut verified_native,
            )
            .is_err()
    );
    assert!(
        reopened
            .verify_kept_predecessor_claims(&principal(), &handoff.request_id, &mut verified_native)
            .is_err()
    );
}

fn verify_retirement_dispatch(
    database: &Path,
    machine: &Arc<Mutex<Machine>>,
    replacement: &linura_control::KeptDisplayAdoptionHandoff,
    additional_reference: &RetainedRequest,
) {
    #[derive(Debug)]
    struct Approval(bool);
    impl linura_control::KeptPredecessorRetirementAuthorizer for Approval {
        fn authorize_predecessor_retirement(
            &self,
            approval: &linura_control::KeptPredecessorRetirementApproval<'_>,
        ) -> Result<TrustedHumanApproval, String> {
            let challenge = approval.challenge();
            assert_eq!(challenge.change_key(), "retire_kept_predecessor");
            let material = value(linura_core::DisplayKeptAdoptionMaterial::decode(
                approval.replacement_material(),
            ));
            assert_eq!(
                approval.root_inventory().predecessor_dispatch.to_hex(),
                material.release().lineage().original_dispatch
            );
            let principal = challenge.principal().clone();
            Ok(if self.0 {
                TrustedHumanApproval::from_authorized_challenge(principal, challenge)
            } else {
                TrustedHumanApproval::from_privileged_local_boundary(principal)
            })
        }
    }

    #[derive(Debug)]
    struct AppendDuringApproval(Mutex<linura_persistence_sqlite::SqliteApprovedRequestJournal>);
    impl linura_control::KeptPredecessorRetirementAuthorizer for AppendDuringApproval {
        fn authorize_predecessor_retirement(
            &self,
            approval: &linura_control::KeptPredecessorRetirementApproval<'_>,
        ) -> Result<TrustedHumanApproval, String> {
            let changed = value(RetainedRequest::new(
                value(PrincipalId::new("unix:uid:1001")),
                value(RequestId::new(
                    "request:fixture:append-during-kept-retirement-approval",
                )),
                b"another sealed retained request".to_vec(),
            ));
            value(value(self.0.lock()).retain(&changed));
            let challenge = approval.challenge();
            Ok(TrustedHumanApproval::from_authorized_challenge(
                challenge.principal().clone(),
                challenge,
            ))
        }
    }

    #[derive(Debug, Default)]
    struct Port(Vec<linura_provider_sdk::ComponentDigest>);
    impl linura_control::KeptPredecessorRetirementPort for Port {
        fn dispatch_kept_predecessor_retirement(
            &mut self,
            request: linura_control::AuthorizedKeptPredecessorRetirement<'_>,
        ) -> Result<(), String> {
            let material = value(linura_core::DisplayKeptAdoptionMaterial::decode(
                request.replacement_material(),
            ));
            assert_eq!(
                request.root_inventory().predecessor_dispatch.to_hex(),
                material.release().lineage().original_dispatch
            );
            assert_ne!(
                request.root_inventory().membership,
                linura_provider_sdk::ComponentDigest::from_bytes([0; 32])
            );
            assert!(request.deadline_unix_ms() > now_unix_ms());
            assert!(request.deadline_boot_ms() > 2000);
            let scope = request.replacement().dispatch_digest.clone();
            let effect = request.into_effect();
            assert_eq!(effect.effect().operation, "retire-kept-display-predecessor");
            assert_ne!(effect.binding().dispatch_digest.to_hex(), scope);
            self.0.push(effect.binding().dispatch_digest);
            Err("simulated lost acknowledgement".into())
        }
    }

    #[derive(Debug, Default)]
    struct RetirementVerifier {
        native: SimulatedConfirmedNative,
        fault: u8,
        append_reference: Option<(
            linura_persistence_sqlite::SqliteApprovedRequestJournal,
            RetainedRequest,
        )>,
    }
    impl linura_control::IndependentKeptPredecessorRetirementVerifier for RetirementVerifier {
        fn observe_retired_kept_predecessor(
            &mut self,
            principal: &AuthenticatedPrincipal,
            replacement: &linura_core::DisplayKeptAdoptionMaterial<'_>,
            parent: &linura_control::KeptDisplayAdoptionHandoff,
            retirement: &linura_control::KeptPredecessorRetirementHandoff,
            replacement_dispatched_at_unix_ms: u64,
        ) -> Result<linura_control::KeptPredecessorRetirementEvidence, String> {
            use linura_control::IndependentKeptAdoptionVerifier as _;
            use linura_provider_sdk::ComponentDigest;
            let root = self
                .native
                .observe_root_reference_inventory(replacement, &parent.dispatch_digest)?;
            let mut protection = self.native.observe_kept_adoption(
                principal,
                replacement,
                &parent.dispatch_digest,
                replacement_dispatched_at_unix_ms,
            )?;
            protection.retained_native_predecessor =
                (self.fault == 1).then_some(root.predecessor_dispatch);
            if self.fault == 2 {
                protection.sampled_from_unix_ms -= 2_001;
            }
            if let Some((mut journal, reference)) = self.append_reference.take() {
                value(journal.retain(&reference));
            }
            Ok(linura_control::KeptPredecessorRetirementEvidence {
                protection,
                root_inventory: root,
                retirement_dispatch: if self.fault == 3 {
                    ComponentDigest::from_bytes([9; 32])
                } else {
                    retirement.dispatch_digest
                },
                root_receipt: ComponentDigest::from_bytes([7; 32]),
            })
        }
    }

    let input = linura_control::KeptPredecessorRetirementRequest {
        replacement: replacement.request_id.clone(),
        operation_id: "retire-once".into(),
    };
    let mut native = SimulatedConfirmedNative::default();
    let mut port = Port::default();
    let mut control = open(database, machine, 0);
    assert!(matches!(
        control.begin_kept_predecessor_retirement(
            &principal(),
            actor(true),
            &input,
            &Approval(false),
            &mut native,
            &mut port,
        ),
        Err(ManagedLifecycleError::ApprovalBoundary(_))
    ));
    assert!(port.0.is_empty());
    let concurrent = AppendDuringApproval(Mutex::new(value(
        linura_persistence_sqlite::SqliteApprovedRequestJournal::open(
            database.with_extension("requests.sqlite3"),
            value(SqliteIntegrityKey::new(fixture_key(6))),
        ),
    )));
    assert!(matches!(control.begin_kept_predecessor_retirement(
        &principal(), actor(true), &input, &concurrent, &mut native, &mut port,
    ), Err(ManagedLifecycleError::ApprovalBoundary(reason)) if reason == "kept predecessor references changed during protected approval"));
    assert!(port.0.is_empty());
    drop(concurrent);
    let handoff = value(control.begin_kept_predecessor_retirement(
        &principal(),
        actor(true),
        &input,
        &Approval(true),
        &mut native,
        &mut port,
    ));
    assert_eq!(port.0, [handoff.dispatch_digest]);
    drop(control);
    let (_, verifier) = authority_material();
    let store = value(SqliteTransactionStore::open(
        database,
        verifier,
        value(SqliteIntegrityKey::new(fixture_key(5))),
    ));
    assert_eq!(
        value(store.snapshot(&handoff.transaction_id)).state,
        TransactionState::Indeterminate
    );
    drop(store);
    let mut restarted = open(database, machine, 0);
    assert_eq!(
        value(restarted.inspect_kept_predecessor_retirement(&principal(), &handoff.request_id)),
        handoff,
    );
    assert!(
        restarted
            .inspect_kept_predecessor_retirement(
                &value(AuthenticatedPrincipal::new("unix:uid:1001")),
                &handoff.request_id,
            )
            .is_err()
    );
    for attempt in [
        input.clone(),
        linura_control::KeptPredecessorRetirementRequest {
            operation_id: "competing-kept-retirement".into(),
            ..input
        },
    ] {
        assert!(
            restarted
                .begin_kept_predecessor_retirement(
                    &principal(),
                    actor(true),
                    &attempt,
                    &Approval(true),
                    &mut native,
                    &mut port,
                )
                .is_err()
        );
    }
    assert_eq!(port.0, [handoff.dispatch_digest]);
    let mut verifier = RetirementVerifier::default();
    #[derive(Debug, Default)]
    struct ArchivePort(Vec<[linura_provider_sdk::ComponentDigest; 3]>);
    impl linura_control::KeptPredecessorArchivalPort for ArchivePort {
        fn archive_kept_predecessor(
            &mut self,
            archive: linura_control::VerifiedKeptPredecessorArchival<'_>,
        ) -> Result<linura_provider_sdk::ComponentDigest, String> {
            assert_ne!(archive.deadline().0, 0);
            assert_ne!(archive.deadline().1, 0);
            self.0.push(archive.scope());
            Ok(linura_provider_sdk::ComponentDigest::from_bytes([61; 32]))
        }
    }
    let mut archive = ArchivePort::default();
    assert!(
        restarted
            .archive_kept_predecessor(
                &principal(),
                &handoff.request_id,
                &mut verifier,
                &mut archive,
            )
            .is_err()
    );
    assert!(archive.0.is_empty());
    for fault in 1..=3 {
        verifier.fault = fault;
        assert!(
            restarted
                .reconcile_kept_predecessor_retirement(
                    &principal(),
                    actor(true),
                    &handoff.request_id,
                    &mut verifier,
                )
                .is_err()
        );
    }
    verifier.fault = 0;
    assert_eq!(
        value(restarted.reconcile_kept_predecessor_retirement(
            &principal(),
            actor(true),
            &handoff.request_id,
            &mut verifier,
        )),
        handoff
    );
    let (_, db_verifier) = authority_material();
    let store = value(SqliteTransactionStore::open(
        database,
        db_verifier,
        value(SqliteIntegrityKey::new(fixture_key(5))),
    ));
    assert_eq!(
        value(store.snapshot(&handoff.transaction_id)).state,
        TransactionState::Committed
    );
    assert_eq!(
        value(restarted.archive_kept_predecessor(
            &principal(),
            &handoff.request_id,
            &mut verifier,
            &mut archive,
        )),
        linura_provider_sdk::ComponentDigest::from_bytes([61; 32]),
    );
    assert_eq!(archive.0.len(), 1);
    assert_eq!(archive.0[0][1], handoff.dispatch_digest);
    verifier.fault = 1;
    assert!(
        restarted
            .archive_kept_predecessor(
                &principal(),
                &handoff.request_id,
                &mut verifier,
                &mut archive,
            )
            .is_err()
    );
    assert_eq!(archive.0.len(), 1);
    assert!(
        restarted
            .reconcile_kept_predecessor_retirement(
                &principal(),
                actor(true),
                &handoff.request_id,
                &mut verifier,
            )
            .is_err()
    );
    verifier.fault = 0;
    verifier.append_reference = Some((
        value(
            linura_persistence_sqlite::SqliteApprovedRequestJournal::open(
                database.with_extension("requests.sqlite3"),
                value(SqliteIntegrityKey::new(fixture_key(6))),
            ),
        ),
        additional_reference.clone(),
    ));
    let conflicted = restarted.archive_kept_predecessor(
        &principal(),
        &handoff.request_id,
        &mut verifier,
        &mut archive,
    );
    assert!(
        matches!(&conflicted, Err(ManagedLifecycleError::Authority(reason))
            if reason == "another retained adoption references the kept predecessor"),
        "archival with a new authenticated reference: {conflicted:?}"
    );
    assert_eq!(archive.0.len(), 1);
    assert_eq!(
        value(restarted.inspect_kept_predecessor_retirement(&principal(), &handoff.request_id)),
        handoff,
    );
}

fn fork_retained_fixture(database: &Path) -> TestDatabase {
    // This test owns every writer to these databases and calls this between
    // operations on the same thread. Preserve any committed WAL pages and let
    // SQLite rebuild its shared-memory index in the separate fixture.
    let fork = TestDatabase::new();
    for extension in ["sqlite3", "requests.sqlite3"] {
        let source = database.with_extension(extension);
        let target = fork.path().with_extension(extension);
        value(std::fs::copy(source, target));
        let source_wal = database.with_extension(format!("{extension}-wal"));
        if source_wal.is_file() {
            value(std::fs::copy(
                source_wal,
                fork.path().with_extension(format!("{extension}-wal")),
            ));
        }
    }
    fork
}

pub(super) fn verify(
    database: &Path,
    machine: &Arc<Mutex<Machine>>,
    release: &RequestId,
    adopted: &linura_control::OrdinaryDisplayCommittedAdoption,
) {
    let calls = {
        let m = machine.lock().unwrap_or_else(|_| unreachable!());
        (
            m.applies,
            m.decisions,
            m.ordinary_release_calls,
            m.ordinary_final_calls,
        )
    };
    for root_only in [false, true] {
        let (_, _, old_inventory, caps) = layouts();
        let (mapping, baseline, capabilities) = if root_only {
            let mapping = value(DisplayKeptAdoptionMapping::new(
                old_inventory.clone(),
                old_inventory.clone(),
                old_inventory
                    .outputs()
                    .iter()
                    .cloned()
                    .zip(old_inventory.outputs().iter().cloned())
                    .collect(),
            ));
            // Equal geometry still requires a new managed ownership lifetime.
            (mapping, layouts().1, caps)
        } else {
            let (mapping, baseline, capabilities, _, _) = replacement_candidate_fixture();
            (mapping, baseline, capabilities)
        };
        let inventory = mapping.current();
        let mut display = s17_managed_lock::session_observation(1);
        display.provider = value(ProviderId::new("hyprland"));
        display.capability = value(CapabilityId::new("display.outputs.observe"));
        display.resource = value(inventory.topology().resource_id());
        let metadata = inventory
            .outputs()
            .iter()
            .map(|output| {
                (
                    output.clone(),
                    value(DisplayRecoveryMetadata::new(
                        root_only,
                        "a".repeat(64),
                        "b".repeat(64),
                    )),
                )
            })
            .collect();
        display.attributes = value(display_recovery_observation_attributes(
            inventory,
            &capabilities,
            &baseline,
            &inventory.outputs().iter().cloned().collect(),
            &metadata,
        ));
        let generation = value(DisplayProtectionGenerationFacts::new(
            inventory.topology().session().boot().clone(),
            value(DisplayProtectionInvocationId::new(
                "77777777-7777-4777-8777-777777777777",
            )),
            100,
        ));
        let mut protection = display.clone();
        protection.provider = value(ProviderId::new(DISPLAY_RECOVERY_PROVIDER));
        protection.capability = value(CapabilityId::new(DISPLAY_PROTECTION_GENERATION_CAPABILITY));
        protection.resource = value(DisplayProtectionGenerationFacts::resource(
            generation.boot(),
        ));
        protection.attributes = generation.attributes();
        let mut coverage = s17_managed_lock::lock_observation(false, 1);
        coverage.capability = value(CapabilityId::new(
            linura_observation::DISPLAY_COVERAGE_CAPABILITY,
        ));
        coverage.attributes.extend([
            (
                "display_topology".into(),
                ObservedValue::Text(display.resource.as_str().into()),
            ),
            (
                "observed_outputs".into(),
                ObservedValue::Text(
                    inventory
                        .outputs()
                        .iter()
                        .map(|o| format!("{}:{}", o.handle(), o.generation()))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ),
            ("covered_outputs".into(), ObservedValue::Text(String::new())),
        ]);
        let mut lease = display.clone();
        let at = now_unix_ms();
        lease.observed_at_unix_ms = at;
        lease.valid_for_ms = 2000;
        let current = value(DisplayObservationFacts::from_envelope(
            &lease,
            inventory.topology(),
            at,
        ));
        let guard = value(linura_provider_sdk::display_baseline_guard(&current));
        let leased = value(DisplayKeptProtectionFacts::new(
            inventory.topology().clone(),
            s17_managed_lock::lock_id(),
            generation.invocation().clone(),
            if root_only {
                DisplayKeptProtectionBasis::ReplacementRecovery
            } else {
                DisplayKeptProtectionBasis::StartupRecovery
            },
            guard.to_hex(),
            7,
            100,
        ));
        lease.provider = value(ProviderId::new("session-locker"));
        lease.capability = value(CapabilityId::new(DISPLAY_KEPT_PROTECTION_CAPABILITY));
        lease.resource = value(DisplayKeptProtectionFacts::resource(inventory.topology()));
        lease.attributes = leased.attributes();
        let input = linura_control::KeptDisplayAdoptionRequest {
            operation_id: "new-kept-lifetime".into(),
            release_request: release.clone(),
            mapping,
            lock: s17_managed_lock::lock_id(),
            reason: adopted.original_request().reason.clone(),
        };
        for fault in (0..=14).chain(root_only.then_some(15)).chain(16..=19) {
            let reads = Arc::new(AtomicUsize::new(0));
            let changed_epoch = Arc::new(AtomicBool::new(false));
            let mut coordinator = ObservationCoordinator::new();
            for template in [
                display.clone(),
                protection.clone(),
                coverage.clone(),
                s17_managed_lock::session_observation(1),
            ] {
                let current_lease =
                    (template.provider.as_str() == "session-locker").then(|| lease.clone());
                value(coordinator.register_observer(Box::new(Sample {
                    template,
                    lease: current_lease,
                    sequence: AtomicU64::new(0),
                    reads: Arc::clone(&reads),
                    fault,
                    changed_epoch: Arc::clone(&changed_epoch),
                })));
            }
            // Replacement and same-invocation succession are mutually
            // exclusive. Exercise them against alternate copies of the same
            // authenticated predecessor, including the exact ownership slot.
            let fork = (root_only && fault == 0 && adopted.kept_intent_material().is_some())
                .then(|| fork_retained_fixture(database));
            let fork_machine = Arc::new(Mutex::new(Machine::default()));
            let (case_database, case_machine) = fork
                .as_ref()
                .map_or((database, machine), |fork| (fork.path(), &fork_machine));
            let mut control = open_with_previews(
                case_database,
                case_machine,
                0,
                PlanPreviewControl::new(coordinator),
            );
            for (principal, actor) in [
                (
                    value(AuthenticatedPrincipal::new("unix:uid:1001")),
                    actor(true),
                ),
                (principal(), actor(false)),
            ] {
                assert!(
                    control
                        .plan_kept_display_adoption(principal, actor, input.clone())
                        .is_err()
                );
                assert_eq!(reads.load(Ordering::Relaxed), 0);
            }
            let result =
                control.review_kept_display_adoption(principal(), actor(true), input.clone());
            if adopted.kept_intent_material().is_none() {
                assert!(
                    result.is_err(),
                    "Revert/expiry cannot enter kept-adoption planning"
                );
                assert_eq!(reads.load(Ordering::Relaxed), 0);
                break;
            }
            if fault == 0 {
                let review = value(result);
                let plan = review.plan();
                assert_eq!(plan.status.as_str(), "change-proposed");
                assert!(!plan.execution_authorized());
                assert_eq!(plan.changes.len(), 1);
                assert_eq!(plan.changes[0].key, "adopt_kept");
                assert!(plan.changes[0].desired.starts_with("LNKA-SHA256:1:"));
                assert_eq!(
                    plan.observation_capability.as_str(),
                    "display.kept-adoption.observe"
                );
                assert!(plan.resource.as_str().starts_with("display:adopt-kept:"));
                assert_eq!(plan.reason.intent_ids, input.reason.intent_ids);
                assert_eq!(plan.reason.requirement_ids, input.reason.requirement_ids);
                assert_eq!(plan.reason.capability_ids, input.reason.capability_ids);
                let challenge = review.challenge();
                assert_eq!(challenge.principal().as_str(), principal().as_str());
                assert_eq!(challenge.plan_id(), &plan.id);
                assert_eq!(challenge.request_id().as_str(), plan.id.as_str());
                assert_eq!(challenge.resource(), &plan.resource);
                assert_eq!(challenge.change_key(), "adopt_kept");
                assert_eq!(
                    challenge.approval_class(),
                    linura_control::ManagedApprovalClass::Administrator
                );
                let effect = value(linura_provider_sdk::display_kept_adoption_effect(
                    review.material(),
                ));
                assert_eq!(effect.resource, plan.resource);
                assert_eq!(
                    effect.canonical_payload,
                    challenge.desired_value().as_bytes()
                );
                assert_eq!(challenge.desired_value(), plan.changes[0].desired);
                // A new call proves the bounded context was retired; neither
                // this plan nor the historical receipt establishes a grant.
                assert!(
                    control
                        .plan_kept_display_adoption(principal(), actor(true), input.clone())
                        .is_ok()
                );
                if root_only {
                    verify_adoption_dispatch(
                        control,
                        case_database,
                        case_machine,
                        &input,
                        &changed_epoch,
                    );
                }
            } else {
                assert!(
                    result.is_err(),
                    "kept-adoption fault {fault}, Root-only={root_only}"
                );
            }
        }
    }
    let m = machine.lock().unwrap_or_else(|_| unreachable!());
    assert_eq!(
        (
            m.applies,
            m.decisions,
            m.ordinary_release_calls,
            m.ordinary_final_calls
        ),
        calls
    );
    assert_eq!(m.checked_history_reads, 0);
}
