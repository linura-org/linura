use super::*;
use serde_json::{Value, json};

const RULE: &str = concat!(
    "LNDR:2;0;0000000000000000;0000000000000000;404e000000000000;",
    "0000000000000000;0000000000000000;bff0000000000000;0;0;;",
    "0;0;0;0;0;0;0;0;0;0;0;0;0;0;",
    "0000000000000000000000000000000000000000000000000000000000000000;;"
);
fn lineage_fixture(rule: &str, selector: Option<&str>) -> String {
    let body = rule
        .strip_prefix("LNDR:2;")
        .unwrap_or_else(|| unreachable!("fixture rule"));
    let selection =
        selector.map_or_else(|| "0;0;".to_owned(), |selector| format!("1;1;{selector};"));
    format!("LNRL:2;{selection}{body}{body}0;0;0;;")
}
fn inputs() -> (Value, Value) {
    let full_rule = lineage_fixture(RULE, None);
    let (mut native, _) = super::super::tests::inputs();
    native["heads"][0]["base_rule_digest"] =
        json!(ComponentDigest::from_bytes(Sha256::digest(full_rule.as_bytes()).into()).to_hex());
    let head = &native["heads"][0];
    let saved = json!({"schema":2,"upstream":"efb50993780079460b0cbed1363e2166a2de1d9f",
        "integration":"a".repeat(64), "generation":"3", "heads":[{
            "handle":head["handle"],"generation":head["generation"],
            "kernel_drm":head["kernel_drm"],"linura_owned":head["linura_owned"],
            "owned_target":head["owned_target"],"output_identity_digest":head["output_identity_digest"],
            "base_rule":full_rule}]});
    (saved, native)
}
fn accepts(saved: &Value, native: &Value) -> bool {
    validate(&saved.to_string(), &native.to_string()).is_ok()
}
#[test]
fn root_preimage_matches_every_exact_original_native_row() {
    let (saved, native) = inputs();
    assert!(accepts(&saved, &native));
    for (key, bad) in [
        ("handle", json!("2")),
        ("generation", json!("3")),
        ("kernel_drm", json!([226, 0, 2])),
        ("linura_owned", json!(true)),
        ("owned_target", json!("LNOT:1;")),
        ("output_identity_digest", json!("c".repeat(64))),
        (
            "base_rule",
            json!(RULE.replacen("LNDR:2;0;", "LNDR:2;1;", 1)),
        ),
    ] {
        let mut changed = saved.clone();
        changed["heads"][0][key] = bad;
        assert!(!accepts(&changed, &native), "{key}");
    }
    for (key, bad) in [
        ("schema", json!(3)),
        ("generation", json!("4")),
        ("upstream", json!("0".repeat(40))),
        ("integration", json!("0".repeat(64))),
        ("integration", json!("A".repeat(64))),
        ("heads", json!([])),
        ("extra", json!("unreviewed")),
    ] {
        let mut changed = saved.clone();
        changed[key] = bad;
        assert!(!accepts(&changed, &native), "{key}");
    }
    for key in [
        "kernel_drm",
        "base_rule",
        "owned_target",
        "output_identity_digest",
    ] {
        let mut changed = saved.clone();
        changed["heads"][0]
            .as_object_mut()
            .unwrap_or_else(|| unreachable!())
            .remove(key);
        assert!(!accepts(&changed, &native), "{key}");
    }
    let mut duplicate = saved.clone();
    duplicate["heads"]
        .as_array_mut()
        .unwrap_or_else(|| unreachable!())
        .push(saved["heads"][0].clone());
    let mut extra = native.clone();
    extra["heads"]
        .as_array_mut()
        .unwrap_or_else(|| unreachable!())
        .push(native["heads"][0].clone());
    assert!(!accepts(&duplicate, &extra));
    assert!(validate(&"x".repeat(MAX_PREIMAGE + 1), &native.to_string()).is_err());
    assert!(
        validate(
            &saved
                .to_string()
                .replacen("\"schema\":2", "\"schema\":2,\"schema\":2", 1),
            &native.to_string()
        )
        .is_err()
    );
}
#[test]
fn preimage_encoding_preserves_existing_checkpoint_bytes() {
    let (saved, native) = inputs();
    let expected = format!(
        concat!(
            r#"{{"schema":2,"upstream":"efb50993780079460b0cbed1363e2166a2de1d9f","#,
            r#""integration":"{}","generation":"3","heads":[{{"handle":"1","generation":"2","#,
            r#""kernel_drm":[226,0,1],"base_rule":"{}","linura_owned":false,"#,
            r#""owned_target":"","output_identity_digest":"{}"}}]}}"#
        ),
        "a".repeat(64),
        lineage_fixture(RULE, None),
        "b".repeat(64),
    );
    assert_eq!(
        checked(saved.to_string(), &native.to_string()),
        Ok(expected)
    );
}

#[test]
fn native_rule_bytes_are_canonical_bounded_and_exactly_reconstructable() {
    assert!(rule(RULE).is_ok());
    for end in 0..RULE.len() {
        assert!(rule(&RULE[..end]).is_err());
    }
    for bad in [
        RULE.to_owned() + ";",
        RULE.replacen("LNDR:2;", "LNDR:3;", 1),
        RULE.replacen("LNDR:2;0;", "LNDR:2;00;", 1),
        RULE.replacen("0000000000000000", "8000000000000000", 1),
        RULE.replacen("0000000000000000", "7ff0000000000000", 1),
        RULE.replacen("0000000000000000", "7ff8000000000000", 1),
        RULE.replacen("404e000000000000", "3ff0000000000001", 1),
        RULE.replacen("404e000000000000", "47efffffe0000001", 1),
        RULE.replacen("404e000000000000", "404E000000000000", 1),
        RULE.replacen(";0;0;;", ";9;0;;", 1),
        RULE.replacen(";0;0;;", ";0;8;;", 1),
        RULE.replacen(";;0;0;", ";;4294967296;0;", 1),
        RULE.replacen(";;0;0;", ";;0;65536;", 1),
        RULE.replacen(";;", &format!(";{};", "a".repeat(8194)), 1),
        "x".repeat(20 * 1024 + 1),
    ] {
        assert!(rule(&bad).is_err());
    }
}

#[test]
fn complete_rule_lineage_separates_selection_native_rule_and_committed_wlr_fields() {
    let full = lineage_fixture(RULE, None);
    assert!(lineage(&full).is_ok());
    for end in 0..full.len() {
        assert!(lineage(&full[..end]).is_err());
    }
    for bad in [
        full.clone() + ";",
        full.clone() + "0;",
        full.replacen("LNRL:2;", "LNRL:02;", 1),
        full.replacen("LNRL:2;0;0;", "LNRL:2;1;0;", 1),
        "x".repeat(20 * 1024 + 1),
    ] {
        assert!(lineage(&bad).is_err());
    }
    let native: Vec<_> = RULE
        .strip_prefix("LNDR:2;")
        .and_then(|body| body.strip_suffix(';'))
        .unwrap_or_else(|| unreachable!("rule"))
        .split(';')
        .map(str::to_owned)
        .collect();
    let encode = |effective: &[String], mask| {
        format!(
            "LNRL:2;0;0;{};{};1;{mask};{};;",
            native.join(";"),
            effective.join(";"),
            if mask & 3 != 0 { 60_000 } else { 0 }
        )
    };
    for mask in 0..=31 {
        let mut effective = native.clone();
        effective[0] = "1".into();
        let real = |value: f64| format!("{:016x}", value.to_bits());
        if mask & 3 != 0 {
            effective[1] = real(1920.0);
            effective[2] = real(1080.0);
            effective[3] = real(60.0);
        }
        if mask & 4 != 0 {
            effective[4] = real(-1920.0);
            effective[5] = real(1080.0);
        }
        if mask & 8 != 0 {
            effective[8] = "3".into();
        }
        if mask & 16 != 0 {
            effective[6] = real(1.25);
        }
        assert!(lineage(&encode(&effective, mask)).is_ok(), "mask {mask}");
        let restored = format!(
            "LNRL:2;0;0;{};{};2;{mask};{};{};",
            native.join(";"),
            effective.join(";"),
            if mask & 3 != 0 { 60_000 } else { 0 },
            "a".repeat(64)
        );
        assert!(lineage(&restored).is_ok(), "restored mask {mask}");
        assert_eq!(
            restored_lineage(&encode(&effective, mask), &"a".repeat(64)),
            Ok(restored.clone())
        );
        assert_eq!(
            restored_lineage(&restored, &"b".repeat(64)),
            Ok(restored.replace(&"a".repeat(64), &"b".repeat(64)))
        );

        for bit in [1, 2, 4, 8, 16] {
            if mask & bit != 0 && (bit > 2 || mask & 3 == bit) {
                assert!(
                    lineage(&encode(&effective, mask & !bit)).is_err(),
                    "uncommitted bit {bit}"
                );
            }
        }
    }
    for (index, value) in [(7, "1"), (9, "6162"), (10, "1"), (25, "6162")] {
        let mut effective = native.clone();
        effective[index] = value.into();
        assert!(
            lineage(&encode(&effective, 31)).is_err(),
            "native field {index}"
        );
    }
    let mut effective = native.clone();
    effective[3] = format!("{:016x}", f64::from(u32::MAX as f32 / 1000_f32).to_bits());
    let exact = |refresh: u64| {
        format!(
            "LNRL:2;0;0;{};{};1;1;{refresh};;",
            native.join(";"),
            effective.join(";")
        )
    };
    assert!(lineage(&exact(u64::from(u32::MAX))).is_ok());
    assert!(lineage(&exact(u64::from(u32::MAX) - 1)).is_ok());
    assert_ne!(exact(u64::from(u32::MAX)), exact(u64::from(u32::MAX) - 1));
    assert!(lineage(&exact(60000)).is_err());
    assert!(lineage(&exact(u64::from(u32::MAX) + 1)).is_err());
}

#[test]
fn restored_projection_is_not_a_live_wlr_owner_or_unexplained_source() {
    let fresh = lineage_fixture(RULE, None);
    assert_eq!(restored_lineage(&fresh, &"a".repeat(64)), Ok(fresh.clone()));
    for origin in ["".into(), "0".repeat(64), "A".repeat(64), "a".repeat(63)] {
        assert!(restored_lineage(&fresh, &origin).is_err());
    }
    assert!(restored_lineage(&fresh.replacen("LNRL:2;", "LNRL:1;", 1), &"a".repeat(64)).is_err());
    let legacy = fresh.replacen("LNRL:2;", "LNRL:1;", 1);
    let legacy = legacy.strip_suffix(';').unwrap_or_else(|| unreachable!());
    assert!(historical_lineage(legacy).is_ok());
    assert!(lineage(legacy).is_err()); // Never a fresh native source or reservation.
    let body = RULE
        .strip_prefix("LNDR:2;")
        .unwrap_or_else(|| unreachable!());
    let restored = |kind, origin: &str| format!("LNRL:2;0;0;{body}{body}{kind};0;0;{origin};");
    assert!(lineage(&restored(1, "")).is_ok());
    assert!(lineage(&restored(2, &"a".repeat(64))).is_ok());
    for (kind, origin) in [
        (0, "a".repeat(64)),
        (1, "a".repeat(64)),
        (2, String::new()),
        (2, "0".repeat(64)),
        (2, "A".repeat(64)),
        (3, "a".repeat(64)),
    ] {
        assert!(lineage(&restored(kind, &origin)).is_err());
    }
    let old_counterfeit = restored(2, &"a".repeat(64)).replacen("LNRL:2;", "LNRL:1;", 1);
    assert!(historical_lineage(&old_counterfeit).is_err());
}

#[test]
fn selector_lineage_is_bounded_canonical_and_required_for_new_preimages() {
    let with_selector = |selector: &str| format!("{}{selector};", &RULE[..RULE.len() - 1]);
    // Same byte representation as the native codec: arbitrary selector bytes
    // are comparison data, never parsed as a command or reapplied as a rule.
    for selector in [
        String::new(),
        "646573633a44502d31".into(),
        "ff00".into(),
        "61".repeat(4096),
    ] {
        assert!(rule(&with_selector(&selector)).is_ok());
    }
    for selector in [
        "0".into(),
        "GG".into(),
        "AA".into(),
        "61;62".into(),
        "61".repeat(4097),
    ] {
        assert!(rule(&with_selector(&selector)).is_err());
    }
    let legacy = RULE[..RULE.len() - 1].replacen("LNDR:2;", "LNDR:1;", 1);
    assert!(validate_rule(&legacy, true).is_ok());
    assert!(rule(&legacy).is_err());
    // A version-1 label cannot carry a version-2 selector or an alternate tail.
    assert!(validate_rule(&RULE.replacen("LNDR:2;", "LNDR:1;", 1), true).is_err());
    assert!(validate_rule(&(legacy + "garbage"), true).is_err());
    let (mut saved, mut native) = inputs();
    saved["heads"][0]["base_rule"] = json!(lineage_fixture(
        &with_selector("646573633a44502d31"),
        Some("646573633a44502d31")
    ));
    assert!(!accepts(&saved, &native)); // Same geometry cannot substitute lineage.
    native["heads"][0]["base_rule_digest"] = json!(
        ComponentDigest::from_bytes(
            Sha256::digest(
                saved["heads"][0]["base_rule"]
                    .as_str()
                    .unwrap_or_default()
                    .as_bytes()
            )
            .into()
        )
        .to_hex()
    );
    assert!(accepts(&saved, &native));
}

#[test]
fn checkpoint_retains_original_binding_owner_and_clocks_without_logging_preimages() {
    let (saved, native) = inputs();
    let coverage = super::super::tests::coverage(true);
    let material = format!(
        "LNDI:1;{};LNDL:1;display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:3;1:2:enabled:1920:1080:59940:1250:0:0:0:-;LNDL:1;display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:3;1:2:enabled:1920:1080:59940:1250:0:100:0:-;",
        coverage.resource.as_str()
    );
    let effect = linura_provider_sdk::display_layout_effect(&material)
        .unwrap_or_else(|e| unreachable!("{e}"));
    let binding = ExecutionBinding::new(
        "transaction:display-checkpoint",
        0,
        1,
        ComponentDigest::from_bytes([1; 32]),
        ComponentDigest::from_bytes([2; 32]),
        &effect,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let mut sample = PreparedSample {
        owner: crate::owner::NativeOwnerIdentity {
            unique_name: ":1.42".into(),
            uid: 1000,
            pid: 42,
            invocation: linura_core::SecurityOwnerInvocationId::new(
                "22222222-2222-4222-8222-222222222222",
            )
            .unwrap_or_else(|e| unreachable!("{e}")),
        },
        boot: linura_core::BootId::new("11111111-1111-4111-8111-111111111111")
            .unwrap_or_else(|e| unreachable!("{e}")),
        started: Instant::now(),
        digest: ComponentDigest::from_bytes([3; 32]),
        sampled_boot_ms: 100,
        native_baseline_guard: Some(ComponentDigest::from_bytes([4; 32])),
        recovery_preimage: checked(saved.to_string(), &native.to_string())
            .unwrap_or_else(|e| unreachable!("{e}")),
    };
    let record = NativeDisplayRecoveryCheckpoint::capture(&material, &binding, 25_000, &sample)
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(record.dispatch_digest(), &binding.dispatch_digest);
    assert!(
        NativeDisplayRecoveryCheckpoint::validate_stored(
            record.canonical_bytes(),
            &binding.dispatch_digest
        )
        .is_ok()
    );
    assert_eq!(
        NativeDisplayRecoveryCheckpoint::stored_dispatch(record.canonical_bytes()),
        Ok(binding.dispatch_digest)
    );
    assert_eq!(record.kernel_outputs(), &[[226, 0, 1]]);
    let replacement = DisplayTopologyId::from_resource(&linura_core::ResourceId::new(
        "display:topology:11111111-1111-4111-8111-111111111111:1000:c3:99:seat0:44444444-4444-4444-8444-444444444444:1",
    ).unwrap_or_else(|e| unreachable!("{e}"))).unwrap_or_else(|e| unreachable!("{e}"));
    let scope =
        linura_core::DisplayRecoveryScope::new(&binding.dispatch_digest.to_hex(), replacement)
            .unwrap_or_else(|e| unreachable!("{e}"));
    let facts = NativeDisplayRecoveryCheckpoint::original_protection_facts(
        record.canonical_bytes(),
        &scope,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let ordinary_scope = linura_core::DisplayOrdinaryReleaseScope::new(
        &binding.dispatch_digest.to_hex(),
        linura_core::DisplayLayoutMaterial::decode(&material)
            .unwrap_or_else(|e| unreachable!("{e}"))
            .topology()
            .clone(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let ordinary = NativeDisplayRecoveryCheckpoint::ordinary_original_facts(
        record.canonical_bytes(),
        &ordinary_scope,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(ordinary.comparison().material, material);
    assert_eq!(ordinary.comparison().transaction, binding.transaction_id);
    assert_eq!(ordinary.comparison().checkpoint, facts.checkpoint_digest());
    assert_eq!(ordinary.comparison().native_guard, facts.native_guard());
    assert_eq!(
        ordinary.comparison().integration,
        facts.integration_digest()
    );
    assert_eq!(ordinary.comparison().sampled_boot_ms, 100);
    assert_eq!(ordinary.comparison().original_deadline_unix_ms, 25_000);
    for value in ordinary.attributes().values() {
        if let ObservedValue::Text(text) = value {
            assert!(
                !text.contains("LNDR:") && !text.contains("LNRL:") && !text.contains("base_rule")
            );
        }
    }
    for end in [0, 1, 7, 8, record.canonical_bytes().len() - 1] {
        assert!(
            NativeDisplayRecoveryCheckpoint::original_protection_facts(
                &record.canonical_bytes()[..end],
                &scope
            )
            .is_err()
        );
        assert!(
            NativeDisplayRecoveryCheckpoint::ordinary_original_facts(
                &record.canonical_bytes()[..end],
                &ordinary_scope
            )
            .is_err()
        );
    }
    let mut trailing = record.canonical_bytes().to_vec();
    trailing.push(0);
    assert!(NativeDisplayRecoveryCheckpoint::original_protection_facts(&trailing, &scope).is_err());
    assert!(
        NativeDisplayRecoveryCheckpoint::original_startup_scope(
            &trailing,
            &binding.dispatch_digest
        )
        .is_err()
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&trailing, &ordinary_scope)
            .is_err()
    );
    let foreign_ordinary = linura_core::DisplayOrdinaryReleaseScope::new(
        &binding.dispatch_digest.to_hex(),
        scope.replacement().clone(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(
        NativeDisplayRecoveryCheckpoint::ordinary_original_facts(
            record.canonical_bytes(),
            &foreign_ordinary
        )
        .is_err()
    );
    let wrong = ComponentDigest::from_bytes([8; 32]);
    let foreign_dispatch = linura_core::DisplayOrdinaryReleaseScope::new(
        &wrong.to_hex(),
        ordinary_scope.topology().clone(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(
        NativeDisplayRecoveryCheckpoint::ordinary_original_facts(
            record.canonical_bytes(),
            &foreign_dispatch
        )
        .is_err()
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::original_startup_scope(record.canonical_bytes(), &wrong)
            .is_err()
    );
    assert_eq!(facts.original_material(), material);
    assert_eq!(facts.original_transaction(), binding.transaction_id);
    assert_eq!(
        facts.native_guard(),
        ComponentDigest::from_bytes([4; 32]).to_hex()
    );
    assert_eq!(
        facts.checkpoint_digest(),
        ComponentDigest::from_bytes(Sha256::digest(record.canonical_bytes()).into()).to_hex()
    );
    assert_eq!(facts.integration_digest(), "a".repeat(64));
    assert_eq!(facts.outputs().len(), 1);
    // A source without a wlr projection retains its exact bytes/hash. The map
    // is still complete and separately carried as the expected postcondition.
    assert_eq!(
        facts.restored_source_digests().get(
            &facts
                .outputs()
                .keys()
                .next()
                .unwrap_or_else(|| unreachable!("output"))
                .clone()
        ),
        facts
            .outputs()
            .values()
            .next()
            .map(|row| row.base_configuration_digest().to_owned())
            .as_ref()
    );
    let reservation = |original: &str, checkpoint: &str, mapping: &str| {
        let replacement = material
            .replace("c2:42", "c3:99")
            .replace(
                "33333333-3333-4333-8333-333333333333",
                "44444444-4444-4444-8444-444444444444",
            )
            .replace("0:100:0:-", "0:0:0:-");
        let mut candidate = "LNRI:1;".to_owned();
        for field in [
            "request:v010:display-layout:original",
            &binding.dispatch_digest.to_hex(),
            checkpoint,
            &"c".repeat(64),
            original,
            &replacement,
            mapping,
        ] {
            candidate.push_str(&format!("{}:{field};", field.len()));
        }
        let effect = linura_provider_sdk::display_restoration_effect(&candidate)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let fresh = ExecutionBinding::new(
            "transaction:recovery-source",
            0,
            1,
            ComponentDigest::from_bytes([1; 32]),
            ComponentDigest::from_bytes([2; 32]),
            &effect,
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        crate::NativeDisplayRestorationReservation::new(&candidate, &fresh)
            .unwrap_or_else(|e| unreachable!("{e}"))
    };
    assert!(
        NativeDisplayRecoveryCheckpoint::validate_restoration_source(
            record.canonical_bytes(),
            &reservation(&material, facts.checkpoint_digest(), "1:2:1:2;")
        )
        .is_ok()
    );
    let checked_reservation = reservation(&material, facts.checkpoint_digest(), "1:2:1:2;");
    let native_projection = NativeDisplayRecoveryCheckpoint::restoration_native_projection(
        record.canonical_bytes(),
        &checked_reservation,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let mut projected = native_projection.as_slice();
    let mut fields = Vec::new();
    while !projected.is_empty() {
        let (size, body) = projected
            .split_at_checked(8)
            .unwrap_or_else(|| unreachable!());
        let size = usize::try_from(u64::from_be_bytes(
            size.try_into().unwrap_or_else(|_| unreachable!()),
        ))
        .unwrap_or_else(|_| unreachable!());
        let (field, tail) = body
            .split_at_checked(size)
            .unwrap_or_else(|| unreachable!());
        fields.push(std::str::from_utf8(field).unwrap_or_else(|_| unreachable!()));
        projected = tail;
    }
    assert_eq!(
        &fields[..5],
        &[
            "linura.native-display.restoration-projection.v1",
            "efb50993780079460b0cbed1363e2166a2de1d9f",
            &"a".repeat(64),
            "3",
            "1"
        ]
    );
    assert_eq!(&fields[5..10], &["1", "2", "1", "2", "226:0:1"]);
    assert_eq!(
        fields[10],
        saved["heads"][0]["base_rule"]
            .as_str()
            .unwrap_or_else(|| unreachable!())
    );
    assert_eq!(fields.len(), 14);
    for changed in [
        reservation(&material, &"d".repeat(64), "1:2:1:2;"),
        reservation(
            &material.replace("0:100:0:-", "0:200:0:-"),
            facts.checkpoint_digest(),
            "1:2:1:2;",
        ),
        reservation(&material, facts.checkpoint_digest(), "9:2:1:2;"),
    ] {
        assert!(
            NativeDisplayRecoveryCheckpoint::validate_restoration_source(
                record.canonical_bytes(),
                &changed
            )
            .is_err()
        );
    }
    for bad in [
        record.canonical_bytes()[..record.canonical_bytes().len() - 1].to_vec(),
        vec![0; MAX_CHECKPOINT + 1],
    ] {
        assert!(
            NativeDisplayRecoveryCheckpoint::restoration_native_projection(
                &bad,
                &checked_reservation
            )
            .is_err()
        );
    }
    let projection = facts.attributes();
    for value in projection.values() {
        if let ObservedValue::Text(text) = value {
            assert!(!text.contains("LNDR:"));
            assert!(!text.contains("LNRL:"));
            assert!(!text.contains("base_rule"));
        }
    }
    let different = linura_core::DisplayRecoveryScope::new(
        &ComponentDigest::from_bytes([8; 32]).to_hex(),
        scope.replacement().clone(),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(
        NativeDisplayRecoveryCheckpoint::original_protection_facts(
            record.canonical_bytes(),
            &different
        )
        .is_err()
    );
    assert_eq!(
        NativeDisplayRecoveryCheckpoint::original_startup_scope(
            record.canonical_bytes(),
            &binding.dispatch_digest
        )
        .ok(),
        Some((
            linura_core::DisplayLayoutMaterial::decode(&material)
                .unwrap_or_else(|e| unreachable!("{e}"))
                .topology()
                .clone(),
            ComponentDigest::parse_hex(&"a".repeat(64)).unwrap_or_else(|e| unreachable!("{e}"))
        ))
    );

    let reserve = |subscription, boot_ms, unix_ms, boot| {
        NativeDisplayRecoveryCheckpoint::reservation_at(
            record.canonical_bytes(),
            &binding.dispatch_digest,
            subscription,
            boot_ms,
            unix_ms,
            boot,
        )
    };
    assert_eq!(
        reserve(100, 101, 10_000, sample.boot.as_str()).ok(),
        Some(vec![[226, 0, 1]])
    );
    assert!(reserve(99, 2099, 24_999, sample.boot.as_str()).is_ok());
    for (subscription, boot_ms, unix_ms, boot) in [
        (0, 101, 10_000, sample.boot.as_str()),
        (101, 101, 10_000, sample.boot.as_str()),
        (100, 99, 10_000, sample.boot.as_str()),
        (100, 2100, 10_000, sample.boot.as_str()),
        (100, 101, 25_000, sample.boot.as_str()),
        (100, 101, 25_001, sample.boot.as_str()),
        (100, 101, 9_999, sample.boot.as_str()),
        (100, 101, 10_000, "22222222-2222-4222-8222-222222222222"),
    ] {
        assert!(reserve(subscription, boot_ms, unix_ms, boot).is_err());
    }
    let mut cursor = record.canonical_bytes();
    let mut fields = Vec::new();
    while !cursor.is_empty() {
        let size = u64::from_be_bytes(
            cursor[..8]
                .try_into()
                .unwrap_or_else(|e| unreachable!("{e}")),
        ) as usize;
        fields.push(
            std::str::from_utf8(&cursor[8..8 + size]).unwrap_or_else(|e| unreachable!("{e}")),
        );
        cursor = &cursor[8 + size..];
    }
    assert_eq!(fields.len(), 19);
    assert_eq!(fields[7], binding.dispatch_digest.to_hex());
    assert_eq!(fields[8], material);
    assert_eq!(
        &fields[9..16],
        &[
            "25000",
            sample.boot.as_str(),
            ":1.42",
            "1000",
            "42",
            sample.owner.invocation.as_str(),
            "100"
        ]
    );
    assert_eq!(fields[18], sample.recovery_preimage);
    // Previous complete LNRL:1 source bytes retain their live-client meaning
    // in stored history, but cannot be captured/reserved as a fresh source.
    let mut old_source_preimage = saved.clone();
    let old_source = old_source_preimage["heads"][0]["base_rule"]
        .as_str()
        .unwrap_or_else(|| unreachable!())
        .replacen("LNRL:2;", "LNRL:1;", 1);
    let old_source = old_source
        .strip_suffix(';')
        .unwrap_or_else(|| unreachable!());
    old_source_preimage["heads"][0]["base_rule"] = json!(old_source);
    let old_source_preimage = old_source_preimage.to_string();
    let mut old_fields = fields.clone();
    old_fields[18] = &old_source_preimage;
    let mut old_bytes = Vec::new();
    for field in old_fields {
        old_bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        old_bytes.extend_from_slice(field.as_bytes());
    }
    assert!(
        NativeDisplayRecoveryCheckpoint::validate_stored(&old_bytes, &binding.dispatch_digest)
            .is_ok()
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::reservation_at(
            &old_bytes,
            &binding.dispatch_digest,
            100,
            101,
            10_000,
            sample.boot.as_str()
        )
        .is_err()
    );
    assert_eq!(fields[18], sample.recovery_preimage); // Historical bytes never migrated.
    // Previously persisted owned-field records remain readable as history;
    // lacking selector lineage never becomes a new reservation or permission.
    let legacy_rule = RULE[..RULE.len() - 1].replacen("LNDR:2;", "LNDR:1;", 1);
    let mut legacy_preimage = saved.clone();
    legacy_preimage["schema"] = json!(1);
    legacy_preimage["heads"][0]["base_rule"] = json!(legacy_rule);
    let legacy_preimage = legacy_preimage.to_string();
    let mut legacy_fields = fields.clone();
    legacy_fields[18] = &legacy_preimage;
    let mut legacy_bytes = Vec::new();
    for field in legacy_fields {
        legacy_bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        legacy_bytes.extend_from_slice(field.as_bytes());
    }
    assert!(
        NativeDisplayRecoveryCheckpoint::validate_stored(&legacy_bytes, &binding.dispatch_digest)
            .is_ok()
    );
    assert_eq!(
        NativeDisplayRecoveryCheckpoint::original_startup_scope(
            &legacy_bytes,
            &binding.dispatch_digest
        ),
        NativeDisplayRecoveryCheckpoint::original_startup_scope(
            record.canonical_bytes(),
            &binding.dispatch_digest
        )
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&legacy_bytes, &ordinary_scope)
            .is_err()
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::original_protection_facts(&legacy_bytes, &scope).is_err()
    );
    assert!(
        NativeDisplayRecoveryCheckpoint::reservation_at(
            &legacy_bytes,
            &binding.dispatch_digest,
            100,
            101,
            10_000,
            sample.boot.as_str()
        )
        .is_err()
    );
    assert_eq!(fields[18], sample.recovery_preimage); // No implicit migration.
    for index in 0..19 {
        let mut changed = fields.clone();
        changed[index] = if index == 0 {
            KEPT_ADOPTION_PREIMAGE
        } else {
            "unsupported-or-substituted"
        };
        let mut bytes = Vec::new();
        for field in changed {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
        assert!(
            NativeDisplayRecoveryCheckpoint::validate_stored(&bytes, &binding.dispatch_digest)
                .is_err(),
            "field {index}"
        );
        assert!(
            NativeDisplayRecoveryCheckpoint::original_startup_scope(
                &bytes,
                &binding.dispatch_digest
            )
            .is_err(),
            "startup field {index}"
        );
        assert!(
            NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&bytes, &ordinary_scope)
                .is_err(),
            "ordinary field {index}"
        );
    }
    assert!(!format!("{record:?}").contains("LNDR:") && !format!("{record:?}").contains("LNDI:"));
    sample.native_baseline_guard = None;
    assert!(
        NativeDisplayRecoveryCheckpoint::capture(&material, &binding, 25_000, &sample).is_err()
    );
}

#[test]
fn replacement_checkpoint_binds_the_live_preimage_to_its_own_operation() {
    let text = include_str!(
        "../../../../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"
    )
    .trim_end();
    let material = linura_core::DisplayKeptAdoptionMaterial::decode(text)
        .unwrap_or_else(|error| unreachable!("{error}"));
    let effect = linura_provider_sdk::display_kept_adoption_effect(text)
        .unwrap_or_else(|error| unreachable!("{error}"));
    let binding = ExecutionBinding::new(
        "transaction:kept-adoption-checkpoint",
        0,
        1,
        ComponentDigest::from_bytes([1; 32]),
        ComponentDigest::from_bytes([2; 32]),
        &effect,
    )
    .unwrap_or_else(|error| unreachable!("{error}"));
    let lock = material.current().lock();
    let (mut saved, _) = inputs();
    let row = saved["heads"][0].clone();
    let heads: Vec<_> = material
        .mapping()
        .current()
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| {
            let mut current = row.clone();
            current["handle"] = json!(output.handle().to_string());
            current["generation"] = json!(output.generation().to_string());
            current["kernel_drm"] = json!([226, 0, index + 1]);
            current
        })
        .collect();
    saved["heads"] = json!(heads);
    saved["generation"] = json!(material.current().topology().generation().to_string());
    let mut sample = PreparedSample {
        owner: crate::owner::NativeOwnerIdentity {
            unique_name: ":1.42".into(),
            uid: lock.epoch().uid(),
            pid: 42,
            invocation: lock.security_owner_invocation().clone(),
        },
        boot: lock.epoch().boot().clone(),
        started: Instant::now(),
        digest: ComponentDigest::from_bytes([3; 32]),
        sampled_boot_ms: 100,
        native_baseline_guard: ComponentDigest::parse_hex(material.current_source_guard()).ok(),
        recovery_preimage: saved.to_string(),
    };
    let checkpoint =
        NativeDisplayRecoveryCheckpoint::capture_kept_adoption(text, &binding, 25_000, &sample)
            .unwrap_or_else(|error| unreachable!("{error}"));
    assert_eq!(checkpoint.binding(), &binding);
    assert!(
        NativeDisplayRecoveryCheckpoint::stored_dispatch(checkpoint.canonical_bytes()).is_err()
    );
    assert!(
        NativeKeptAdoptionCheckpoint::decode(
            &checkpoint.canonical_bytes()[..checkpoint.canonical_bytes().len() - 1]
        )
        .is_err()
    );
    saved["heads"][0]["generation"] = json!("100");
    sample.recovery_preimage = saved.to_string();
    assert!(
        NativeDisplayRecoveryCheckpoint::capture_kept_adoption(text, &binding, 25_000, &sample)
            .is_err()
    );
}
