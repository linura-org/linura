use super::*;
use std::sync::LazyLock;

fn sample() -> BacklightSample {
    BacklightSample {
        target: software::target(),
        hardware: software::hardware(),
        owner: software::owner(),
        scope: digest_parts("linura.fixture.scope.v1", [b"scope".as_slice()]),
        original: 30,
        actual: 30,
        requested: 30,
        maximum: 100,
        observed_at_unix_ms: 110,
        expires_at_unix_ms: 2110,
        sequence: 1,
    }
}

fn enrollment() -> BacklightEnrollment {
    software::enrollment(100).unwrap_or_else(|| unreachable!())
}

#[test]
fn no_fixture_can_populate_release_records_or_alias_a_generation() {
    static ALL: LazyLock<[Record; 2]> = LazyLock::new(|| {
        [
            software::record(),
            Record {
                hardware: ComponentDigest::from_bytes([6; 32]),
                ..software::record()
            },
        ]
    });
    let target = software::target();
    let hardware = software::hardware();
    let other_resource = ResourceId::new(
        target
            .resource_id()
            .unwrap_or_else(|e| unreachable!("{e}"))
            .as_str()
            .replace(":c2:", ":c3:"),
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    let other =
        BacklightResourceId::from_resource(&other_resource).unwrap_or_else(|e| unreachable!("{e}"));
    assert!(BacklightEnrollment::accepted(&target, hardware, 100).is_none());
    assert!(BacklightEnrollment::resolve(&*ALL, &target, hardware, 100).is_none());
    let first = &ALL[..1];
    assert!(BacklightEnrollment::resolve(first, &other, hardware, 100).is_none());
    assert!(BacklightEnrollment::resolve(first, &target, ALL[1].hardware, 100).is_none());
    assert!(BacklightEnrollment::resolve(first, &target, hardware, 100).is_some());
}

#[test]
fn release_calibration_recovery_and_bounds_are_distinct_and_committed() {
    let original = software::record();
    let digest = original.digest();
    assert!(digest.is_some());
    for record in [
        Record {
            minimum: 0,
            ..software::record()
        },
        Record {
            maximum: 20,
            ..software::record()
        },
        Record {
            valid_from: 101,
            ..software::record()
        },
        Record {
            valid_until: 100,
            ..software::record()
        },
        Record {
            hardware: ComponentDigest::from_bytes([0; 32]),
            ..software::record()
        },
        Record {
            release: ContentDigest::zero(),
            ..software::record()
        },
        Record {
            calibration: original.release.clone(),
            ..software::record()
        },
        Record {
            recovery: original.calibration.clone(),
            ..software::record()
        },
    ] {
        assert!(!record.valid(100));
        assert_ne!(record.digest(), digest);
    }
}

#[test]
fn admission_and_handoff_require_live_independent_access() {
    let profile = enrollment();
    let probe = || {
        profile
            .observe_recovery(100)
            .unwrap_or_else(|| unreachable!())
    };
    for name in [
        "independent_access",
        "operator_ready",
        "restoration_ready",
        "enrollment_digest",
        "recovery_digest",
    ] {
        let mut recovery = probe();
        recovery
            .observation
            .attributes
            .insert(name.into(), ObservedValue::Bool(false));
        assert!(profile.confirm_recovery(&recovery, 101).is_none(), "{name}");
        assert!(profile.observation(sample(), &recovery).is_none(), "{name}");
    }
    let mut synthetic = probe();
    synthetic.observation.authority = ObservationAuthority::SyntheticTest;
    assert!(profile.confirm_recovery(&synthetic, 101).is_none());
    let mut wrong = probe();
    wrong.observation.resource = software::target()
        .resource_id()
        .unwrap_or_else(|e| unreachable!("{e}"));
    assert!(profile.confirm_recovery(&wrong, 101).is_none());
    let mut other = probe();
    other.observation.provider = ProviderId::new(PROVIDER).unwrap_or_else(|e| unreachable!("{e}"));
    assert!(profile.confirm_recovery(&other, 101).is_none());
    assert!(profile.observe_recovery(99).is_none());
    assert!(profile.confirm_recovery(&probe(), 99).is_none());
    assert!(profile.confirm_recovery(&probe(), 2100).is_none());
    assert!(profile.confirm_recovery(&probe(), 2099).is_some());
    let later = software::enrollment(101).unwrap_or_else(|| unreachable!());
    assert!(later.confirm_recovery(&probe(), 102).is_none());
}

#[test]
fn earliest_window_and_calibration_expiry_cap_all_observations() {
    static SHORT: LazyLock<[Record; 1]> = LazyLock::new(|| {
        [Record {
            valid_until: 120,
            ..software::record()
        }]
    });
    let profile =
        BacklightEnrollment::resolve(&*SHORT, &software::target(), software::hardware(), 100)
            .unwrap_or_else(|| unreachable!());
    let recovery = profile
        .observe_recovery(100)
        .unwrap_or_else(|| unreachable!());
    assert_eq!(recovery.expires_at_unix_ms(), 120);
    assert!(enrollment().confirm_recovery(&recovery, 115).is_none());
    let observation = profile
        .observation(sample(), &recovery)
        .unwrap_or_else(|| unreachable!());
    assert_eq!(
        (observation.observed_at_unix_ms, observation.valid_for_ms),
        (100, 20)
    );
    assert!(profile.corroborates(&observation, 119));
    assert!(!profile.corroborates(&observation, 120));
    assert!(profile.observe_recovery(120).is_none());
    let later = profile
        .observe_recovery(118)
        .unwrap_or_else(|| unreachable!());
    let disjoint = BacklightSample {
        expires_at_unix_ms: 118,
        ..sample()
    };
    assert!(profile.observation(disjoint, &later).is_none());
}

#[test]
fn settled_native_levels_and_enrolled_topology_are_mandatory() {
    let profile = enrollment();
    let recovery = profile
        .observe_recovery(100)
        .unwrap_or_else(|| unreachable!());
    let mut changed = sample();
    changed.owner.topology = linura_core::DisplayTopologyId::new(
        changed.target.epoch().clone(),
        "seat1",
        changed.owner.topology.compositor().clone(),
        1,
    )
    .unwrap_or_else(|e| unreachable!("{e}"));
    for input in [
        changed,
        BacklightSample {
            hardware: ComponentDigest::from_bytes([1; 32]),
            ..sample()
        },
        BacklightSample {
            scope: ContentDigest::zero(),
            ..sample()
        },
        BacklightSample {
            requested: 29,
            ..sample()
        },
        BacklightSample {
            original: 19,
            ..sample()
        },
        BacklightSample {
            actual: 19,
            requested: 19,
            ..sample()
        },
        BacklightSample {
            maximum: 101,
            ..sample()
        },
        BacklightSample {
            sequence: 0,
            ..sample()
        },
        BacklightSample {
            expires_at_unix_ms: 2111,
            ..sample()
        },
    ] {
        assert!(profile.observation(input, &recovery).is_none());
    }
    let observation = profile
        .observation(sample(), &recovery)
        .unwrap_or_else(|| unreachable!());
    assert!(BacklightTrust::fixture().check(&observation, 115));
    assert!(!BacklightTrust::default().check(&observation, 115));
}

#[test]
fn a_positive_reader_assertion_cannot_hide_a_lost_or_replayed_recovery_probe() {
    fn replay(record: &Record, now: u64) -> Option<ObservationEnvelope> {
        (software::record().probe)(record, now.checked_sub(1)?)
    }
    fn future(record: &Record, now: u64) -> Option<ObservationEnvelope> {
        (software::record().probe)(record, now.checked_add(1)?)
    }
    static PROFILES: LazyLock<[Record; 3]> = LazyLock::new(|| {
        [
            Record {
                probe: |_, _| None,
                ..software::record()
            },
            Record {
                probe: replay,
                ..software::record()
            },
            Record {
                probe: future,
                ..software::record()
            },
        ]
    });
    let profile = enrollment();
    let recovery = profile
        .observe_recovery(100)
        .unwrap_or_else(|| unreachable!());
    let positive = profile
        .observation(sample(), &recovery)
        .unwrap_or_else(|| unreachable!());
    for record in PROFILES.iter() {
        let changed = BacklightEnrollment::resolve(
            std::slice::from_ref(record),
            &software::target(),
            software::hardware(),
            110,
        )
        .unwrap_or_else(|| unreachable!());
        assert_eq!(changed.digest(), profile.digest());
        assert!(changed.observe_recovery(110).is_none());
        assert!(!changed.corroborates(&positive, 110));
    }
}
