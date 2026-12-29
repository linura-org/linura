use std::collections::BTreeMap;

use linura_core::{
    Actor, ActorId, BootId, CapabilityId, IntentId, NetworkInterfaceName, NetworkManagerOwner,
    NetworkObjectId, NetworkObjectKind, OperationId, ProviderId, RequestId, ResourceId,
    SemanticReason, SystemBusInstanceId,
};
use linura_planner::{
    DesiredResource, DeterministicPlanner, PlanningFreshness, PlanningObservation,
};

use super::*;

fn checked<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
    value.unwrap_or_else(|error| unreachable!("known test fixture: {error:?}"))
}

fn epoch() -> NetworkManagerEpoch {
    NetworkManagerEpoch::new(
        checked(BootId::new("abcd1234-1234-4567-89ab-0123456789ab")),
        checked(SystemBusInstanceId::new("fedcba9876543210abcdef0123456789")),
        checked(NetworkManagerOwner::new(":1.48")),
    )
}

fn device() -> NetworkDeviceId {
    checked(NetworkDeviceId::new(
        epoch(),
        checked(NetworkObjectId::from_path(
            NetworkObjectKind::Device,
            "/org/freedesktop/NetworkManager/Devices/8",
        )),
        4_026_531_840,
        7,
        checked(NetworkInterfaceName::new("wlan0")),
        8,
    ))
}

fn profile() -> NetworkProfileRevision {
    checked(NetworkProfileRevision::new(
        epoch(),
        checked(NetworkObjectId::from_path(
            NetworkObjectKind::SettingsConnection,
            "/org/freedesktop/NetworkManager/Settings/9",
        )),
        "10203040-5060-7080-90ab-cdef12345678",
        10,
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
    ))
}

fn observation() -> NetworkObservationId {
    checked(NetworkObservationId::new(epoch(), 4, 10_000))
}

fn principal() -> AuthenticatedPrincipal {
    checked(AuthenticatedPrincipal::new("unix:uid:1000"))
}

fn plan(operation: NetworkOperation, resource: &str, desired: &str) -> ReconciliationPlan {
    let provider = checked(ProviderId::new(NETWORK_PROVIDER));
    let resource = checked(ResourceId::new(resource));
    let capability = checked(CapabilityId::new(operation.observation_capability()));
    let key = operation.change_key().to_owned();
    let desired_resource = DesiredResource {
        provider: provider.clone(),
        resource: resource.clone(),
        observation_capability: capability.clone(),
        state: BTreeMap::from([(key.clone(), desired.into())]),
        reason: SemanticReason {
            summary: "review native network state".into(),
            intent_ids: vec![checked(IntentId::new("intent:s18-review"))],
            requirement_ids: vec![],
            capability_ids: vec![],
        },
    };
    let observation = PlanningObservation {
        provider,
        resource,
        observation_capability: capability,
        authority: "native-api".into(),
        evidence_id: native(operation, desired_resource.resource.as_str()).evidence_id(),
        freshness: PlanningFreshness::Current,
        attributes: BTreeMap::from([(
            key,
            (operation == NetworkOperation::ConnectionDeactivate).to_string(),
        )]),
    };
    checked(DeterministicPlanner.plan_resource(
        checked(RequestId::new("request:s18-review")),
        Actor {
            id: checked(ActorId::new("actor:authenticated-human")),
            kind: ActorKind::Human,
            interactive: true,
        },
        desired_resource,
        &observation,
    ))
}

fn native(operation: NetworkOperation, resource: &str) -> ObservationEnvelope {
    let d = device();
    let p = profile();
    let original = epoch();
    use ObservedValue::{Bool, I64, Text, U64};
    ObservationEnvelope {
        provider: checked(ProviderId::new(NETWORK_PROVIDER)),
        resource: checked(ResourceId::new(resource)),
        capability: checked(CapabilityId::new(operation.observation_capability())),
        sequence: 4,
        valid_for_ms: 5000,
        observed_at_unix_ms: 100,
        authority: ObservationAuthority::NativeApi,
        attributes: BTreeMap::from([
            ("boot_id".into(), Text(original.boot().as_str().into())),
            ("system_bus_id".into(), Text(original.bus().as_str().into())),
            (
                "service_owner".into(),
                Text(original.owner().as_str().into()),
            ),
            ("device_path".into(), Text(d.object().native_path())),
            ("last_scan_boot_ms".into(), I64(10)),
            ("networking_enabled".into(), Bool(false)),
            ("wireless_enabled".into(), Bool(false)),
            ("wireless_hardware_enabled".into(), Bool(true)),
            ("object_path".into(), Text(p.object().native_path())),
            ("profile_uuid".into(), Text(p.uuid().into())),
            (
                "settings_projection_sha256".into(),
                Text(p.settings_fingerprint().into()),
            ),
            ("settings_version".into(), U64(p.revision_generation())),
        ]),
    }
}

fn device_sample() -> ObservationEnvelope {
    use ObservedValue::{Bool, Text, U64};
    let d = device();
    let mut sample = native(NetworkOperation::WifiScan, "networkmanager:device:wlan0");
    sample.capability = checked(CapabilityId::new("networkmanager.device.observe"));
    sample.sequence = 3;
    sample.attributes.extend([
        ("object_path".into(), Text(d.object().native_path())),
        ("interface".into(), Text(d.interface().as_str().into())),
        ("device_type".into(), U64(2)),
        ("managed".into(), Bool(true)),
        ("kernel_link_attested".into(), Bool(true)),
        ("network_namespace".into(), U64(d.namespace_inode())),
        ("ifindex".into(), U64(d.ifindex().into())),
        ("device_generation".into(), U64(d.generation())),
    ]);
    sample
}

fn window(epoch: &NetworkManagerEpoch) -> NetworkReadWindow<'_> {
    NetworkReadWindow {
        epoch,
        started_unix_ms: 99,
        now_unix_ms: 102,
        now_monotonic_us: 12_000,
    }
}

#[allow(clippy::too_many_arguments)]
fn assess_fixture(
    principal: &AuthenticatedPrincipal,
    plan: &ReconciliationPlan,
    operation: NetworkOperation,
    target: NetworkTarget<'_>,
    observation: &NetworkObservationId,
    epoch: &NetworkManagerEpoch,
    now_monotonic_us: u64,
    impact: NetworkImpact,
) -> Result<NetworkAuthorityAssessment, NetworkReviewError> {
    let sample = device_sample();
    let device = matches!(
        target,
        NetworkTarget::WifiDevice(_)
            | NetworkTarget::Profile {
                device: Some(_),
                ..
            }
            | NetworkTarget::Activation(_)
    )
    .then_some(&sample);
    assess_network_candidate(
        principal,
        plan,
        operation,
        target,
        NetworkEvidence {
            observation,
            source: &native(operation, plan.resource.as_str()),
            device,
            access_point: None,
            saved_profile: None,
        },
        NetworkReadWindow {
            now_monotonic_us,
            ..window(epoch)
        },
        impact,
    )
}

fn paths() -> NetworkPaths {
    let fact = |key| linura_transaction::digest_bytes("test.network.paths", key);
    NetworkPaths {
        ipv4: fact(b"v4"),
        ipv6: fact(b"v6"),
        dns: fact(b"dns"),
        links_and_vpn: fact(b"links"),
    }
}

fn safe_impact() -> NetworkImpact {
    NetworkImpact {
        native_impact_complete: true,
        offline_local_recovery_reviewed: true,
        before: Some(paths()),
        expected: Some(paths()),
        exclusive_profile_ownership: true,
        inactive_on_selected_device: true,
        ..NetworkImpact::default()
    }
}

#[test]
fn all_nine_effects_are_fixed_managed_and_unregistered() {
    let registry = crate::operation_registry::trusted_builtin_operation_registry()
        .unwrap_or_else(|error| unreachable!("{error}"));
    let design = include_str!("../../../../contracts/v010-s18-design.toml");
    for operation in NetworkOperation::ALL {
        assert_eq!(operation.class(), OperationClass::ManagedExternalEffect);
        let operation_id = checked(OperationId::new(operation.operation_id()));
        assert!(registry.descriptor(&operation_id).is_none());
        let marker = format!("id = \"{}\"", operation.operation_id());
        let matching = design
            .split("[[candidate_operation]]")
            .filter(|block| block.contains(&marker))
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        let floor = match operation.floor() {
            RiskClass::UserState => "user-state",
            RiskClass::SecuritySensitive => "security-sensitive",
            RiskClass::Destructive => "destructive",
            other => unreachable!("unexpected candidate floor: {other:?}"),
        };
        assert!(matching[0].contains(&format!("risk_floor = \"{floor}\"")));
        assert!(matching[0].contains("enabled = false"));
        assert_eq!(
            NetworkOperation::from_id(operation.operation_id()),
            Some(operation),
        );
    }
    assert_eq!(
        NetworkOperation::from_id("operation:network.vpn.enable"),
        None
    );
    assert_eq!(
        NetworkOperation::from_id("operation:systemd.unit.set-active-state"),
        None
    );
}

#[test]
fn exact_identity_principal_epoch_and_plan_required() {
    let source = device();
    let mut p = plan(
        NetworkOperation::WifiScan,
        "networkmanager:wifi:wlan0",
        "true",
    );
    let review = |p: &ReconciliationPlan| {
        assess_fixture(
            &principal(),
            p,
            NetworkOperation::WifiScan,
            NetworkTarget::WifiDevice(&source),
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        )
    };
    let accepted = review(&p).unwrap_or_else(|error| unreachable!("{error:?}"));
    assert_eq!(accepted.risk(), RiskClass::SystemMutation);
    assert_eq!(accepted.operation(), NetworkOperation::WifiScan);
    assert_eq!(
        accepted.disposition(),
        NetworkReviewDisposition::AwaitingSeparateNativeQualification,
    );
    p.resource = checked(ResourceId::new("networkmanager:wifi:wlan1"));
    assert_eq!(review(&p), Err(NetworkReviewError::UnexpectedResource));
    p = plan(
        NetworkOperation::WifiScan,
        "networkmanager:wifi:wlan0",
        "true",
    );
    p.provider = checked(ProviderId::new("systemd"));
    assert_eq!(review(&p), Err(NetworkReviewError::UnexpectedProvider));
    p = plan(
        NetworkOperation::WifiScan,
        "networkmanager:wifi:wlan0",
        "true",
    );
    p.observation_capability = checked(CapabilityId::new("networkmanager.manager.observe"));
    assert_eq!(review(&p), Err(NetworkReviewError::UnexpectedCapability));
    p = plan(
        NetworkOperation::WifiScan,
        "networkmanager:wifi:wlan0",
        "true",
    );
    p.actor.interactive = false;
    assert_eq!(review(&p), Err(NetworkReviewError::NonInteractiveActor));
    p = plan(
        NetworkOperation::WifiScan,
        "networkmanager:wifi:wlan0",
        "true",
    );
    assert_eq!(
        assess_fixture(
            &principal(),
            &p,
            NetworkOperation::WifiScan,
            NetworkTarget::WifiDevice(&source),
            &observation(),
            &epoch(),
            5_010_001,
            safe_impact(),
        ),
        Err(NetworkReviewError::InvalidObservation),
    );
    let swapped = NetworkManagerEpoch::new(
        epoch().boot().clone(),
        epoch().bus().clone(),
        checked(NetworkManagerOwner::new(":1.49")),
    );
    assert_eq!(
        assess_fixture(
            &principal(),
            &p,
            NetworkOperation::WifiScan,
            NetworkTarget::WifiDevice(&source),
            &observation(),
            &swapped,
            12_000,
            safe_impact(),
        ),
        Err(NetworkReviewError::InvalidObservation),
    );
}

#[test]
fn substituted_sources_and_incomplete_plan_material_cannot_pass_review() {
    let adapter = device();
    let operation = NetworkOperation::WifiScan;
    let original = plan(operation, "networkmanager:wifi:wlan0", "true");
    let review = |principal: &AuthenticatedPrincipal, plan: &ReconciliationPlan| {
        assess_fixture(
            principal,
            plan,
            operation,
            NetworkTarget::WifiDevice(&adapter),
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        )
    };
    for uid in ["0", "01", "4294967295", "4294967296"] {
        let subject = checked(AuthenticatedPrincipal::new(format!("unix:uid:{uid}")));
        assert_eq!(
            review(&subject, &original),
            Err(NetworkReviewError::UnauthenticatedPrincipal)
        );
    }
    let mut bad = original.clone();
    bad.reason.intent_ids.clear();
    assert_eq!(
        review(&principal(), &bad),
        Err(NetworkReviewError::NoncanonicalPlan)
    );
    for current in [None, Some("true"), Some("unknown")] {
        let mut bad = original.clone();
        bad.changes[0].current = current.map(String::from);
        assert_eq!(
            review(&principal(), &bad),
            Err(NetworkReviewError::UnexpectedPostcondition)
        );
    }
    let policy = checked(crate::policy_review::review_plan(&principal(), &original));
    assert!(matches!(
        policy.decision(),
        linura_policy::PolicyDecision::Blocked { .. }
    ));
    assert_eq!(policy.subject().principal().as_str(), principal().as_str());
    assert!(require_non_network_target("networkmanager:manager", "audio.session.observe").is_err());
    assert!(
        require_non_network_target("audio:session:output:1", operation.observation_capability())
            .is_err()
    );
}

#[test]
fn activation_and_join_require_a_recovery_path_even_without_observed_route_loss() {
    let no_fallback = NetworkImpact {
        native_impact_complete: true,
        ..NetworkImpact::default()
    };
    for op in [
        NetworkOperation::ConnectionActivate,
        NetworkOperation::WifiJoin,
    ] {
        assert_eq!(
            no_fallback.require_safe_preview(op),
            Err(NetworkReviewError::OfflineLocalRecoveryUnproven)
        );
    }
    assert_eq!(
        NetworkImpact {
            remote_control_path_at_risk: true,
            ..safe_impact()
        }
        .require_safe_preview(NetworkOperation::WifiScan),
        Err(NetworkReviewError::RemoteControlPathAtRisk)
    );
}

#[test]
fn route_and_dns_risk_cannot_hide_last_link_or_remote_lockout() {
    let current = epoch();
    let target = NetworkTarget::Manager(&current);
    let mut p = plan(
        NetworkOperation::NetworkingEnabled,
        "networkmanager:manager",
        "true",
    );
    p.prospective_risk = RiskClass::ReadOnly;
    assert_eq!(
        assess_fixture(
            &principal(),
            &p,
            NetworkOperation::NetworkingEnabled,
            target,
            &observation(),
            &epoch(),
            12_000,
            NetworkImpact::default(),
        ),
        Err(NetworkReviewError::RiskDowngrade),
    );
    let mut elevated = p;
    elevated.prospective_risk = RiskClass::SystemMutation;
    let review = |impact| {
        assess_fixture(
            &principal(),
            &elevated,
            NetworkOperation::NetworkingEnabled,
            target,
            &observation(),
            &epoch(),
            12_000,
            impact,
        )
    };
    assert_eq!(
        review(NetworkImpact::default()),
        Err(NetworkReviewError::UnknownNativeImpact)
    );
    assert_eq!(
        review(NetworkImpact {
            native_impact_complete: true,
            ..NetworkImpact::default()
        }),
        Err(NetworkReviewError::OfflineLocalRecoveryUnproven),
    );
    assert_eq!(
        review(NetworkImpact {
            remote_control_path_at_risk: true,
            ..safe_impact()
        }),
        Err(NetworkReviewError::RemoteControlPathAtRisk),
    );
    assert_eq!(
        review(NetworkImpact {
            ipv4_default_routes_at_risk: MAX_IMPACT_ENTRIES + 1,
            ..safe_impact()
        }),
        Err(NetworkReviewError::ImpactTooLarge),
    );
    let accepted = review(safe_impact())
        .unwrap_or_else(|error| unreachable!("canonical risk elevation: {error:?}"));
    assert_eq!(accepted.risk(), RiskClass::SecuritySensitive);
    assert_eq!(
        accepted.disposition(),
        NetworkReviewDisposition::AwaitingSeparateNativeQualification,
    );
}

#[test]
fn profile_alias_opaque_payload_and_unknown_epoch_are_denied() {
    let source = device();
    let revision = profile();
    let mut p = plan(
        NetworkOperation::ConnectionActivate,
        "networkmanager:profile:9",
        "true",
    );
    p.prospective_risk = RiskClass::ReadOnly;
    assert_eq!(
        assess_fixture(
            &principal(),
            &p,
            NetworkOperation::ConnectionActivate,
            NetworkTarget::Profile {
                device: Some(&source),
                profile: &revision
            },
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        ),
        Err(NetworkReviewError::RiskDowngrade),
    );
    let update = plan(
        NetworkOperation::ProfileUpdate,
        "networkmanager:profile:9",
        "secret-material",
    );
    assert_eq!(
        assess_fixture(
            &principal(),
            &update,
            NetworkOperation::ProfileUpdate,
            NetworkTarget::Profile {
                device: None,
                profile: &revision
            },
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        ),
        Err(NetworkReviewError::ProtectedProfilePayloadUnavailable),
    );
    assert_eq!(
        assess_fixture(
            &principal(),
            &p,
            NetworkOperation::ConnectionActivate,
            NetworkTarget::Manager(&epoch()),
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        ),
        Err(NetworkReviewError::TargetMismatch),
    );
}

#[test]
fn canonical_plan_risk_is_elevated_to_destructive_profile_floor() {
    let revision = profile();
    let plan = plan(
        NetworkOperation::ProfileDelete,
        "networkmanager:profile:9",
        "true",
    );
    // Planner's generic mutation classification is not caller-selected
    // approval and must be raised to the independently trusted S18 floor.
    assert_eq!(plan.prospective_risk, RiskClass::SystemMutation);
    let approved_for_review = assess_fixture(
        &principal(),
        &plan,
        NetworkOperation::ProfileDelete,
        NetworkTarget::Profile {
            device: None,
            profile: &revision,
        },
        &observation(),
        &epoch(),
        12_000,
        safe_impact(),
    )
    .unwrap_or_else(|error| unreachable!("trusted floor: {error:?}"));
    assert_eq!(approved_for_review.risk(), RiskClass::Destructive);
    assert_eq!(
        approved_for_review.disposition(),
        NetworkReviewDisposition::AwaitingSeparateNativeQualification,
    );
    let mut forged = plan;
    forged.prospective_risk = RiskClass::UserState;
    assert_eq!(
        assess_fixture(
            &principal(),
            &forged,
            NetworkOperation::ProfileDelete,
            NetworkTarget::Profile {
                device: None,
                profile: &revision,
            },
            &observation(),
            &epoch(),
            12_000,
            safe_impact(),
        ),
        Err(NetworkReviewError::RiskDowngrade),
    );
}

#[test]
fn indeterminate_attempts_and_terminal_states_cannot_replay() {
    for state in [
        TransactionState::Indeterminate,
        TransactionState::RecoveryBlocked,
    ] {
        assert_eq!(recovery_rule(state), NetworkRecoveryRule::ObserveOnly);
    }
    assert_eq!(
        recovery_rule(TransactionState::Prepared),
        NetworkRecoveryRule::NeverDispatch
    );
    assert_eq!(
        recovery_rule(TransactionState::Verified),
        NetworkRecoveryRule::AwaitOriginalDurableCommit,
    );
    for state in [TransactionState::Committed, TransactionState::Aborted] {
        assert_eq!(recovery_rule(state), NetworkRecoveryRule::TerminalNoReplay);
    }
    assert!(require_network_effect_inactive("networkmanager").is_err());
    assert!(require_network_effect_inactive("systemd").is_ok());
    assert!(
        require_network_transient_inactive(
            "networkmanager",
            "operation:audio.output.set-session-volume"
        )
        .is_err()
    );
    assert!(require_network_transient_inactive("pipewire", "operation:network.wifi.scan").is_err());
    assert!(
        require_network_transient_inactive("pipewire", "operation:network.vpn.unknown").is_err()
    );
    assert!(
        require_network_transient_inactive("pipewire", "operation:audio.output.set-session-volume")
            .is_ok()
    );
}
fn sample<'a>(
    source: &'a ObservationEnvelope,
    observation: &'a NetworkObservationId,
) -> NetworkEvidence<'a> {
    NetworkEvidence {
        source,
        observation,
        device: None,
        access_point: None,
        saved_profile: None,
    }
}

#[test]
fn observed_identity_and_native_freshness_apply_even_to_no_change() {
    let op = NetworkOperation::NetworkingEnabled;
    let resource = "networkmanager:manager";
    let original = native(op, resource);
    let review = |p: &ReconciliationPlan, source: &ObservationEnvelope| {
        assess_network_candidate(
            &principal(),
            p,
            op,
            NetworkTarget::Manager(&epoch()),
            sample(source, &observation()),
            window(&epoch()),
            safe_impact(),
        )
    };
    for desired in ["true", "false"] {
        let p = plan(op, resource, desired);
        if desired == "false" {
            assert_eq!(review(&p, &original), Err(NetworkReviewError::NoChange));
        } else {
            assert!(review(&p, &original).is_ok());
        }
        let mut unrelated = p.clone();
        unrelated.observed_evidence_id = "observation:unrelated".into();
        assert_eq!(
            review(&unrelated, &original),
            Err(NetworkReviewError::InvalidEvidence)
        );
        let mut forged = p.clone();
        forged.findings.clear();
        assert_eq!(
            review(&forged, &original),
            Err(NetworkReviewError::NoncanonicalPlan)
        );
        for change in 0..6 {
            let mut bad = original.clone();
            match change {
                0 => bad.sequence += 1,
                1 => bad.observed_at_unix_ms = 98,
                2 => bad.observed_at_unix_ms = 103,
                3 => bad.authority = ObservationAuthority::SyntheticTest,
                4 => {
                    bad.attributes.remove("system_bus_id");
                }
                _ => {
                    bad.attributes
                        .insert("service_owner".into(), ObservedValue::Text(":1.49".into()));
                }
            }
            assert_eq!(
                review(&p, &bad),
                Err(NetworkReviewError::InvalidObservation)
            );
        }
    }
}

#[test]
fn revalidation_requires_original_principal_full_impact_and_a_second_unchanged_read() {
    let op = NetworkOperation::WifiEnabled;
    let resource = "networkmanager:manager";
    let p = plan(op, resource, "true");
    let epoch = epoch();
    let target = NetworkTarget::Manager(&epoch);
    let id = observation();
    let first = native(op, resource);
    let original = sample(&first, &id);
    let reviewed = checked(assess_network_candidate(
        &principal(),
        &p,
        op,
        target,
        original,
        window(&epoch),
        safe_impact(),
    ));
    let mut next = first.clone();
    next.sequence = 5;
    next.observed_at_unix_ms = 101;
    let later_id = checked(NetworkObservationId::new(epoch.clone(), 5, 11_000));
    let recheck = |who: &AuthenticatedPrincipal, impact, fresh, clock| {
        reviewed.revalidate(who, &p, target, original, fresh, clock, impact)
    };
    let later = sample(&next, &later_id);
    assert_eq!(
        recheck(&principal(), safe_impact(), later, window(&epoch)),
        Ok(())
    );
    let changed = Err(NetworkReviewError::ReviewChanged);
    assert_eq!(
        recheck(&principal(), safe_impact(), original, window(&epoch)),
        changed
    );
    assert_eq!(
        recheck(
            &checked(AuthenticatedPrincipal::new("unix:uid:1001")),
            safe_impact(),
            later,
            window(&epoch)
        ),
        changed
    );
    let mut different = paths();
    different.ipv6 = different.ipv4.clone();
    assert_eq!(
        recheck(
            &principal(),
            NetworkImpact {
                before: Some(different),
                ..safe_impact()
            },
            later,
            window(&epoch)
        ),
        changed
    );
    assert_eq!(
        recheck(
            &principal(),
            safe_impact(),
            later,
            NetworkReadWindow {
                now_monotonic_us: 5_010_001,
                ..window(&epoch)
            }
        ),
        Err(NetworkReviewError::InvalidObservation)
    );
    let mut replaced = next.clone();
    replaced.attributes.insert(
        "wireless_hardware_enabled".into(),
        ObservedValue::Bool(false),
    );
    assert_eq!(
        recheck(
            &principal(),
            safe_impact(),
            sample(&replaced, &later_id),
            window(&epoch)
        ),
        changed
    );
    assert_eq!(
        assess_network_candidate(
            &principal(),
            &p,
            NetworkOperation::NetworkingEnabled,
            target,
            original,
            window(&epoch),
            safe_impact()
        ),
        Err(NetworkReviewError::UnexpectedPostcondition)
    );
}

#[test]
fn independently_observed_radio_state_does_not_mask_partial_route_dns_or_vpn_changes() {
    let op = NetworkOperation::WifiEnabled;
    let resource = "networkmanager:manager";
    let p = plan(op, resource, "true");
    let reviewed = checked(assess_fixture(
        &principal(),
        &p,
        op,
        NetworkTarget::Manager(&epoch()),
        &observation(),
        &epoch(),
        12_000,
        safe_impact(),
    ));
    let id = checked(NetworkObservationId::new(epoch(), 5, 11_000));
    let verify = |source: &ObservationEnvelope, facts: &NetworkPaths| {
        reviewed.corroborate_manager(sample(source, &id), window(&epoch()), facts)
    };
    let mut after = native(op, resource);
    after.observed_at_unix_ms = 101;
    after.sequence = 5;
    let incomplete = Err(NetworkReviewError::UncorroboratedPostcondition);
    assert_eq!(verify(&after, &paths()), incomplete);
    after
        .attributes
        .insert(op.change_key().into(), ObservedValue::Bool(true));
    assert_eq!(verify(&after, &paths()), Ok(()));
    for field in 0..4 {
        let mut different = paths();
        let other = linura_transaction::digest_bytes("test.network.paths", b"changed");
        match field {
            0 => different.ipv4 = other,
            1 => different.ipv6 = other,
            2 => different.dns = other,
            _ => different.links_and_vpn = other,
        }
        assert_eq!(verify(&after, &different), incomplete);
    }
    after.attributes.remove("wireless_hardware_enabled");
    assert_eq!(verify(&after, &paths()), incomplete);
    after.attributes.insert(
        "wireless_hardware_enabled".into(),
        ObservedValue::Bool(true),
    );
    after.observed_at_unix_ms = 100;
    assert_eq!(verify(&after, &paths()), incomplete);
}

#[test]
fn scan_progress_requires_same_attested_link_and_later_native_counter() {
    let op = NetworkOperation::WifiScan;
    let resource = "networkmanager:wifi:wlan0";
    let p = plan(op, resource, "true");
    let reviewed = checked(assess_fixture(
        &principal(),
        &p,
        op,
        NetworkTarget::WifiDevice(&device()),
        &observation(),
        &epoch(),
        12_000,
        safe_impact(),
    ));
    let id = checked(NetworkObservationId::new(epoch(), 6, 11_000));
    let mut after = native(op, resource);
    after.observed_at_unix_ms = 101;
    after.sequence = 6;
    let mut link = device_sample();
    link.sequence = 5;
    link.observed_at_unix_ms = 101;
    let verify = |source: &ObservationEnvelope, link: &ObservationEnvelope| {
        reviewed.corroborate_scan_progress(
            NetworkEvidence {
                device: Some(link),
                ..sample(source, &id)
            },
            window(&epoch()),
        )
    };
    assert_eq!(
        verify(&after, &link),
        Err(NetworkReviewError::UncorroboratedPostcondition)
    );
    after
        .attributes
        .insert("last_scan_boot_ms".into(), ObservedValue::I64(12));
    assert_eq!(verify(&after, &link), Ok(()));
    for field in [
        "network_namespace",
        "ifindex",
        "device_generation",
        "managed",
        "kernel_link_attested",
    ] {
        let mut replaced = link.clone();
        replaced
            .attributes
            .insert(field.into(), ObservedValue::U64(999));
        assert_eq!(
            verify(&after, &replaced),
            Err(NetworkReviewError::TargetMismatch)
        );
    }
}

#[test]
fn profile_removal_requires_exact_revision_and_exclusive_ownership() {
    let op = NetworkOperation::ProfileDelete;
    let resource = "networkmanager:profile:9";
    let p = plan(op, resource, "true");
    let review = |source: &ObservationEnvelope, impact| {
        assess_network_candidate(
            &principal(),
            &p,
            op,
            NetworkTarget::Profile {
                device: None,
                profile: &profile(),
            },
            sample(source, &observation()),
            window(&epoch()),
            impact,
        )
    };
    let source = native(op, resource);
    assert_eq!(
        review(
            &source,
            NetworkImpact {
                exclusive_profile_ownership: false,
                ..safe_impact()
            }
        ),
        Err(NetworkReviewError::SharedOrUnknownOwnership)
    );
    for key in [
        "profile_uuid",
        "settings_version",
        "settings_projection_sha256",
    ] {
        let mut changed = source.clone();
        changed.attributes.remove(key);
        assert_eq!(
            review(&changed, safe_impact()),
            Err(NetworkReviewError::TargetMismatch)
        );
    }
}

#[test]
fn join_requires_its_own_access_point_source_and_generation() {
    let op = NetworkOperation::WifiJoin;
    let resource = "networkmanager:profile:9";
    let p = plan(op, resource, "true");
    let ap = checked(NetworkAccessPointId::new(
        device(),
        checked(NetworkObjectId::from_path(
            NetworkObjectKind::AccessPoint,
            "/org/freedesktop/NetworkManager/AccessPoint/6",
        )),
        7,
    ));
    let revision = profile();
    let target = NetworkTarget::WifiJoin {
        access_point: &ap,
        profile: &revision,
    };
    let mut sample = native(NetworkOperation::WifiScan, "networkmanager:ap:wlan0:6");
    sample.sequence = 7;
    sample.attributes.extend([
        (
            "object_path".into(),
            ObservedValue::Text(ap.object().native_path()),
        ),
        (
            "device_path".into(),
            ObservedValue::Text(ap.device().object().native_path()),
        ),
        ("ssid_present".into(), ObservedValue::Bool(true)),
        ("mode".into(), ObservedValue::U64(2)),
    ]);
    let review = |access_point: Option<&ObservationEnvelope>| {
        assess_network_candidate(
            &principal(),
            &p,
            op,
            target,
            NetworkEvidence {
                access_point,
                source: &native(op, resource),
                observation: &observation(),
                device: Some(&device_sample()),
                saved_profile: None,
            },
            window(&epoch()),
            safe_impact(),
        )
    };
    assert_eq!(
        checked(review(Some(&sample))).disposition(),
        NetworkReviewDisposition::AwaitingSeparateNativeQualification
    );
    assert!(review(None).is_err());
    assert!(
        expected_resource(
            op,
            NetworkTarget::Profile {
                device: Some(ap.device()),
                profile: &revision
            }
        )
        .is_err()
    );
    assert!(expected_resource(NetworkOperation::ConnectionActivate, target).is_err());
    sample.sequence += 1;
    assert!(review(Some(&sample)).is_err());
    sample.sequence -= 1;
    sample.attributes.remove("device_path");
    assert!(review(Some(&sample)).is_err());
}

#[test]
fn deactivation_binds_the_saved_profile_and_active_device_together() {
    let op = NetworkOperation::ConnectionDeactivate;
    let resource = "networkmanager:active:11";
    let p = plan(op, resource, "false");
    let active = checked(NetworkActiveConnectionId::new(
        device(),
        checked(NetworkObjectId::from_path(
            NetworkObjectKind::ActiveConnection,
            "/org/freedesktop/NetworkManager/ActiveConnection/11",
        )),
        Some(profile()),
        7,
    ));
    let mut source = native(op, resource);
    use ObservedValue::{Text, U64};
    source.attributes.extend([
        ("object_path".into(), Text(active.object().native_path())),
        ("device_count".into(), U64(1)),
        ("state".into(), U64(2)),
        (
            "device_path_0".into(),
            Text(device().object().native_path()),
        ),
        (
            "saved_profile_path".into(),
            Text(profile().object().native_path()),
        ),
        ("uuid".into(), Text(profile().uuid().into())),
    ]);
    let review = |saved: &ObservationEnvelope| {
        assess_network_candidate(
            &principal(),
            &p,
            op,
            NetworkTarget::Activation(&active),
            NetworkEvidence {
                source: &source,
                observation: &observation(),
                device: Some(&device_sample()),
                access_point: None,
                saved_profile: Some(saved),
            },
            window(&epoch()),
            safe_impact(),
        )
    };
    let mut saved = native(op, "networkmanager:profile:9");
    assert!(review(&saved).is_ok());
    let op = NetworkOperation::ConnectionActivate;
    let request = plan(op, "networkmanager:profile:9", "true");
    let reviewed = checked(assess_fixture(
        &principal(),
        &request,
        op,
        NetworkTarget::Profile {
            device: Some(&device()),
            profile: &profile(),
        },
        &observation(),
        &epoch(),
        12_000,
        safe_impact(),
    ));
    let mut later = source.clone();
    let mut link = device_sample();
    let mut later_saved = saved.clone();
    for (sample, seq) in [(&mut later, 7), (&mut link, 6), (&mut later_saved, 5)] {
        sample.sequence = seq;
        sample.observed_at_unix_ms = 101;
    }
    let verify = |source: &ObservationEnvelope, facts: &NetworkPaths| {
        reviewed.corroborate_activation(
            &active,
            NetworkEvidence {
                source,
                observation: &checked(NetworkObservationId::new(epoch(), 7, 11_000)),
                device: Some(&link),
                access_point: None,
                saved_profile: Some(&later_saved),
            },
            window(&epoch()),
            facts,
        )
    };
    assert_eq!(verify(&later, &paths()), Ok(()));
    let mut partial = paths();
    partial.dns = partial.ipv6.clone();
    assert_eq!(
        verify(&later, &partial),
        Err(NetworkReviewError::UncorroboratedPostcondition)
    );
    later.attributes.insert("state".into(), U64(1));
    assert_eq!(
        verify(&later, &paths()),
        Err(NetworkReviewError::UncorroboratedPostcondition)
    );
    saved.attributes.insert("settings_version".into(), U64(11));
    assert_eq!(review(&saved), Err(NetworkReviewError::TargetMismatch));
}
