use super::*;

fn stream() -> Stream {
    Stream {
        initial: 40,
        last: 40,
        valid: true,
        ancestors: BTreeSet::new(),
        login: None,
        loopback: None,
    }
}

#[test]
fn driver_and_bus_ancestor_events_invalidate_only_the_bound_kernel_lifetimes() {
    let (relative, ancestors) =
        card_path("../../devices/pci0000:00/0000:00:02.0/drm/card0", "card0")
            .unwrap_or_else(|e| unreachable!("{e}"));
    assert_eq!(relative, "devices/pci0000:00/0000:00:02.0/drm/card0");
    for path in &ancestors {
        let mut stream = stream();
        stream.ancestors = ancestors.clone();
        let raw = String::from_utf8(event(41, "pci"))
            .unwrap_or_else(|_| unreachable!())
            .replace("/devices/test", path);
        assert!(stream.accept(raw.as_bytes(), true).is_err());
        assert!(!stream.valid);
    }
    for path in ["/devices/test", "/devices/pci0000:01/other"] {
        let mut stream = stream();
        stream.ancestors = ancestors.clone();
        let raw = String::from_utf8(event(41, "usb"))
            .unwrap_or_else(|_| unreachable!())
            .replace("/devices/test", path);
        assert!(stream.accept(raw.as_bytes(), true).is_ok());
    }
    for raw in [
        "/devices/pci/drm/card0",
        "../../../devices/pci/drm/card0",
        "../../devices/pci/drm/card1",
        "../../devices/pci/../other/drm/card0",
        "../../devices//pci/drm/card0",
        "../../devices/pci/./drm/card0",
        "../../class/drm/card0",
    ] {
        assert!(card_path(raw, "card0").is_err());
    }
}

#[test]
fn sysfs_walk_keeps_the_held_mount_and_refuses_symlinks() {
    let root = fs::open("/", READ | OFlags::DIRECTORY, Mode::empty())
        .unwrap_or_else(|e| unreachable!("{e}"));
    let sys = fs::open("/sys", READ | OFlags::DIRECTORY, Mode::empty())
        .unwrap_or_else(|e| unreachable!("{e}"));
    let mount = mount_id(&sys).unwrap_or_else(|e| unreachable!("{e}"));
    assert_ne!(
        mount,
        mount_id(&root).unwrap_or_else(|e| unreachable!("{e}"))
    );
    assert!(sys_directory(&root, "sys/kernel", mount_id(&root).unwrap_or(0)).is_err());
    let kernel = sys_directory(&sys, "kernel", mount).unwrap_or_else(|e| unreachable!("{e}"));
    let sequence =
        attribute(&kernel, "uevent_seqnum", mount).unwrap_or_else(|e| unreachable!("{e}"));
    assert!(text(&sequence).and_then(|value| number(&value)).is_ok());
    for path in ["", "/kernel", "kernel/..", "kernel/./", "kernel//"] {
        assert!(sys_directory(&sys, path, mount).is_err());
    }
    let proc = fs::open("/proc", READ | OFlags::DIRECTORY, Mode::empty())
        .unwrap_or_else(|e| unreachable!("{e}"));
    let proc_mount = mount_id(&proc).unwrap_or_else(|e| unreachable!("{e}"));
    assert!(sys_directory(&proc, "self", proc_mount).is_err());
    assert!(sys_directory(&sys, "kernel", proc_mount).is_err());
}
fn event(seq: u64, subsystem: &str) -> Vec<u8> {
    format!("change@/devices/test\0ACTION=change\0DEVPATH=/devices/test\0SUBSYSTEM={subsystem}\0SEQNUM={seq}\0").into_bytes()
}

#[test]
fn kernel_events_are_ordered_and_do_not_revive_after_fault() {
    let mut stream = stream();
    assert!(stream.accept(&event(39, "drm"), true).is_ok()); // Before baseline.
    assert!(stream.accept(&event(40, "drm"), true).is_ok());
    assert!(stream.accept(&event(41, "input"), true).is_ok());
    assert!(stream.accept(&event(42, "block"), true).is_ok());
    assert!(stream.accept(&event(44, "input"), true).is_err()); // Lost event43.
    assert!(!stream.valid);
    assert!(stream.accept(&event(43, "input"), true).is_err());
}

#[test]
fn counter_advances_require_every_event_through_the_final_sample() {
    let mut witness = stream();
    let mut samples = [
        (41, None),
        (42, Some(event(41, "input"))),
        (42, Some(event(42, "block"))),
    ]
    .into_iter();
    let mut expected_remaining = MAX_EVENTS;
    assert!(
        witness
            .verify_complete(40, |stream, remaining| {
                let (counter, next) = samples.next().unwrap_or_else(|| unreachable!());
                assert_eq!(*remaining, expected_remaining);
                if let Some(raw) = next {
                    *remaining -= 1;
                    expected_remaining -= 1;
                    stream.accept(&raw, true)?;
                }
                Ok(counter)
            })
            .is_ok()
    );
    assert_eq!(witness.last, 42);
    assert!(samples.next().is_none());
}

#[test]
fn sequence_catch_up_never_accepts_gaps_device_changes_or_counter_rewind() {
    for (counter, next) in [
        (41, None),
        (42, Some(event(42, "input"))),
        (41, Some(event(41, "drm"))),
        (39, None),
    ] {
        let mut witness = stream();
        let mut next = next;
        let mut samples = 0;
        assert!(
            witness
                .verify_complete(40, |stream, remaining| {
                    samples += 1;
                    if let Some(raw) = next.take() {
                        *remaining -= 1;
                        stream.accept(&raw, true)?;
                    }
                    Ok(counter)
                })
                .is_err()
        );
        assert_eq!(witness.last, 40);
        assert_eq!(
            samples,
            if counter == 41 && witness.valid {
                MAX_SEQUENCE_CHECKS
            } else {
                1
            }
        );
    }
}

#[test]
fn classified_drm_notifications_always_poison_the_original_witness() {
    for fields in [
        "PROPERTY=7\0",
        "HOTPLUG=1\0CONNECTOR=41\0PROPERTY=7\0",
        "LEASE=1\0",
        "HOTPLUG=1\0",
        "HOTPLUG=0\0",
    ] {
        let mut witness = stream();
        let mut raw = event(41, "drm");
        raw.extend_from_slice(fields.as_bytes());
        assert!(witness.accept(&raw, true).is_err());
        assert!(!witness.valid);
        assert_eq!(witness.last, 40);
        assert!(witness.accept(&event(42, "input"), true).is_err());
    }
}

#[test]
fn hotplug_and_even_identical_returned_geometry_cannot_restore_continuity() {
    for action in [
        "add", "remove", "change", "move", "online", "offline", "bind", "unbind",
    ] {
        let mut stream = stream();
        let raw = String::from_utf8(event(41, "drm")).unwrap_or_else(|_| unreachable!());
        let raw = raw.replace("change", action);
        assert!(stream.accept(raw.as_bytes(), true).is_err());
        assert!(stream.accept(&event(42, "input"), true).is_err());
    }
}

#[test]
fn drain_refusals_classify_the_fault_without_disclosing_event_data() {
    use rustix::io::Errno;
    for (error, reason) in [
        (Errno::NOBUFS, "root-uevent-overflow"),
        (Errno::INTR, "root-uevent-interrupted"),
        (Errno::INVAL, "root-uevent-receive"),
    ] {
        let mut witness = stream();
        assert_eq!(receive_refusal(error), reason);
        assert_eq!(witness.refuse(receive_refusal(error)), unavailable());
        assert!(witness.accept(&event(41, "input"), true).is_err());
    }

    let valid = String::from_utf8(event(41, "input")).unwrap_or_else(|_| unreachable!());
    for (raw, kernel, reason) in [
        (valid.clone(), false, "root-uevent-sender"),
        (
            valid.trim_end_matches('\0').into(),
            true,
            "root-uevent-frame",
        ),
        (
            valid.replace("SEQNUM=41", "private"),
            true,
            "root-uevent-field",
        ),
        (
            valid.replace("SEQNUM=41", "SEQNUM=41\0SEQNUM=41"),
            true,
            "root-uevent-duplicate",
        ),
        (
            valid.replace("ACTION=change", "ACTION=add"),
            true,
            "root-uevent-identity",
        ),
        (
            valid.replace("SEQNUM=41", "SEQNUM=041"),
            true,
            "root-uevent-seqnum",
        ),
        (
            valid.replace("SEQNUM=41", "SEQNUM=41\0SYNTH_UUID=private"),
            true,
            "root-uevent-synthetic",
        ),
    ] {
        let mut witness = stream();
        assert_eq!(witness.parse(raw.as_bytes(), kernel), Err(reason));
        assert_eq!(witness.accept(raw.as_bytes(), kernel), Err(unavailable()));
        assert!(!witness.valid);
        assert_eq!(witness.accept(valid.as_bytes(), true), Err(unavailable()));
        assert_eq!(witness.last, 40);
    }
}

#[test]
fn malformed_duplicate_synthetic_or_untrusted_events_poison_the_stream() {
    let valid = String::from_utf8(event(41, "input")).unwrap_or_else(|_| unreachable!());
    let cases = [
        String::new(),
        valid.trim_end_matches('\0').into(),
        valid.replace("SEQNUM=41", "SEQNUM=041"),
        valid.replace("SEQNUM=41", "SEQNUM=0"),
        valid.replace("SEQNUM=41", "SEQNUM=18446744073709551615"),
        valid.replace("SEQNUM=41", "SEQNUM=41\0SEQNUM=41"),
        valid.replace("ACTION=change", "ACTION=add"),
        valid.replace("SUBSYSTEM=input", "SUBSYSTEM="),
        valid.replace("DEVPATH=/devices/test", "DEVPATH=/devices/../test"),
        valid.replace("SEQNUM=41", "SEQNUM=41\0SYNTH_UUID=0"),
        valid.replace("ACTION=change", "ACTION=unknown"),
        valid.replace("SUBSYSTEM=input", "subsystem=input"),
        valid.replace("SEQNUM=41", "SEQNUM=41\0BAD"),
        valid.replace(
            "SEQNUM=41",
            &format!("SEQNUM=41\0EXTRA={}", "x".repeat(4097)),
        ),
    ];
    for raw in cases {
        let mut stream = stream();
        assert!(stream.accept(raw.as_bytes(), true).is_err());
        assert!(!stream.valid);
        assert!(stream.accept(valid.as_bytes(), true).is_err());
    }
    for raw in [vec![255, 0], vec![0; MAX_EVENT_BYTES + 1]] {
        assert!(stream().accept(&raw, true).is_err());
    }
    let mut stream = stream();
    assert!(stream.accept(valid.as_bytes(), false).is_err());
    assert!(stream.accept(valid.as_bytes(), true).is_err());
}

#[test]
fn duplicates_rewinds_and_sequence_exhaustion_fail_closed() {
    for second in [39, 40, 41, 43, u64::MAX] {
        let mut stream = stream();
        assert!(stream.accept(&event(41, "input"), true).is_ok());
        assert!(stream.accept(&event(second, "input"), true).is_err());
    }
    for raw in [
        "",
        "01",
        "+1",
        "-1",
        "1\n",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        assert!(number(raw).is_err());
    }
}

#[test]
fn retained_attributes_are_reread_and_unknown_states_are_not_continuity() {
    // Portable mechanism fixture only: normal files do not reproduce kernfs
    // removal semantics. Actual unbind/remove requires native VM qualification.
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let root =
        std::env::temp_dir().join(format!("linura-kernel-attributes-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap_or_else(|e| unreachable!("{e}"));
    let open = |name: &str, value: &str| {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))
            .unwrap_or_else(|e| unreachable!("{e}"));
        file.write_all(value.as_bytes())
            .unwrap_or_else(|e| unreachable!("{e}"));
        file
    };
    let dev = open("dev", "226:0\n");
    let id = open("id", "42\n");
    let mut status = open("status", "connected\n");
    let connector = Connector {
        dev: dev.into(),
        id: id.into(),
        status: status
            .try_clone()
            .unwrap_or_else(|e| unreachable!("{e}"))
            .into(),
        expected: [226, 0, 42],
    };
    assert!(connector.verify().is_ok());
    for invalid in [
        "disconnected\n",
        "unknown\n",
        "connected",
        "connected\nextra\n",
        "",
    ] {
        status.set_len(0).unwrap_or_else(|e| unreachable!("{e}"));
        status
            .seek(SeekFrom::Start(0))
            .unwrap_or_else(|e| unreachable!("{e}"));
        status
            .write_all(invalid.as_bytes())
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(connector.verify().is_err());
    }
    std::fs::remove_dir_all(root).unwrap_or_else(|e| unreachable!("{e}"));
}

#[test]
fn unread_stream_watermark_and_bad_transport_are_permanently_fenced() {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::{fs::OpenOptionsExt, net::UnixDatagram};
    for (index, message) in [
        None,
        Some(event(41, "input")),
        Some(vec![b'x'; MAX_EVENT_BYTES + 1]),
        None, // A completed sleep hidden by current PreparingForSleep=false.
        None, // A failed sleep still invalidates native output continuity.
    ]
    .into_iter()
    .enumerate()
    {
        let path = std::env::temp_dir().join(format!(
            "linura-kernel-sequence-{}-{index}",
            std::process::id()
        ));
        let mut sequence = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap_or_else(|e| unreachable!("{e}"));
        sequence
            .write_all(b"40\n")
            .unwrap_or_else(|e| unreachable!("{e}"));
        let power_paths = [path.with_extension("success"), path.with_extension("fail")];
        let counters: Vec<_> = power_paths
            .iter()
            .map(|path| {
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .unwrap_or_else(|e| unreachable!("{e}"));
                file.write_all(b"40\n")
                    .unwrap_or_else(|e| unreachable!("{e}"));
                file
            })
            .collect();
        let (receiver, sender) = UnixDatagram::pair().unwrap_or_else(|e| unreachable!("{e}"));
        receiver
            .set_nonblocking(true)
            .unwrap_or_else(|e| unreachable!("{e}"));
        // Deliberately invalid test-only subscription: this is NOT a kernel
        // continuity fixture or a deserialization/admission path.
        let mut witness = NativeDisplayKernelWitness {
            subscription: NativeDisplayKernelSubscription {
                publisher: None,
                began_boot_ms: 1,
                sys: sequence
                    .try_clone()
                    .unwrap_or_else(|e| unreachable!("{e}"))
                    .into(),
                sys_mount: 0,
                sequence: sequence
                    .try_clone()
                    .unwrap_or_else(|e| unreachable!("{e}"))
                    .into(),
                socket: receiver.into(),
                stream: stream(),
                power: PowerEpoch {
                    success: counters[0]
                        .try_clone()
                        .unwrap_or_else(|e| unreachable!("{e}"))
                        .into(),
                    fail: counters[1]
                        .try_clone()
                        .unwrap_or_else(|e| unreachable!("{e}"))
                        .into(),
                    expected: [40, 40],
                },
            },
            connectors: Vec::new(),
        };
        assert!(witness.verify().is_ok());
        if index >= 3 {
            rustix::io::pwrite(&counters[index - 3], b"41\n", 0)
                .unwrap_or_else(|e| unreachable!("{e}"));
        } else if let Some(bytes) = message {
            sender.send(&bytes).unwrap_or_else(|e| unreachable!("{e}"));
        } else {
            // Lost final event, without a subsequent event to expose its gap.
            rustix::io::pwrite(&sequence, b"41\n", 0).unwrap_or_else(|e| unreachable!("{e}"));
        }
        assert!(witness.verify().is_err());
        rustix::io::pwrite(&sequence, b"40\n", 0).unwrap_or_else(|e| unreachable!("{e}"));
        for counter in &counters {
            rustix::io::pwrite(counter, b"40\n", 0).unwrap_or_else(|e| unreachable!("{e}"));
        }
        assert!(witness.verify().is_err());
        assert!(!witness.subscription.stream.valid);
        std::fs::remove_file(path).unwrap_or_else(|e| unreachable!("{e}"));
        for path in power_paths {
            std::fs::remove_file(path).unwrap_or_else(|e| unreachable!("{e}"));
        }
    }
}

fn with_foreign(seqs: &[u64]) -> Stream {
    let mut raw = [0; 1024];
    for seq in seqs {
        let start = (seq % 64) as usize * 8;
        raw[start..start + 8].copy_from_slice(&seq.to_le_bytes());
    }
    let mut source = stream();
    source.loopback = Some(loopback::Snapshot::decode(&raw[..]).unwrap_or_else(|_| unreachable!()));
    source
}

#[test]
fn exact_foreign_sequences_close_both_internal_and_trailing_intervals() {
    let mut source = with_foreign(&[41, 42, 43, 45, 46, 47]);
    assert_eq!(source.accept(&event(44, "input"), true), Ok(4));
    let mut calls = 0;
    assert!(
        source
            .verify_complete(47, |_, left| {
                assert_eq!(*left, MAX_EVENTS - calls * 3);
                calls += 1;
                Ok(47)
            })
            .is_ok()
    );
    assert_eq!((calls, source.last), (2, 47));
    assert!(source.accept(&event(47, "input"), true).is_err());
    assert!(!source.valid);
}

#[test]
fn no_count_replay_or_overwrite_can_explain_a_lost_display_event() {
    for seqs in [
        &[41, 43, 45][..],
        &[41, 42 + 64, 43],
        &[41, 42, 39],
        &[42, 43, 44],
        &[],
    ] {
        let mut source = with_foreign(seqs);
        assert!(source.accept(&event(44, "usb"), true).is_err());
        assert!(!source.valid);
        let mut source = with_foreign(seqs);
        assert!(source.verify_complete(43, |_, _| Ok(43)).is_err());
    }
    let mut conflicting = with_foreign(&[41, 42]);
    assert!(conflicting.accept(&event(42, "input"), true).is_err());
    assert!(!conflicting.valid);
    for kind in ["drm", "pci"] {
        let mut source = with_foreign(&[41, 42, 43]);
        if kind == "pci" {
            source.ancestors.insert("/devices/test".into());
        }
        assert!(source.accept(&event(44, kind), true).is_err());
        assert!(!source.valid);
    }
    let mut source = with_foreign(&[41, 42, 43]);
    source.ancestors.insert("/devices/virtual/net/lo".into());
    assert!(source.accept(&event(44, "usb"), true).is_err());
    let mut source = with_foreign(&[41, 42, 43]);
    assert!(
        source
            .verify_complete(43, |_, left| {
                *left = 3;
                Ok(43)
            })
            .is_err()
    );
    assert!(!source.valid);
    assert_eq!(source.last, 40);
    assert!(source.accept(&event(44, "input"), true).is_err());
}

#[test]
fn loopback_slots_reject_partial_extra_or_misaddressed_records() {
    assert!(loopback::Snapshot::decode(&[0; 511][..]).is_err());
    assert!(loopback::Snapshot::decode(&[0; 513][..]).is_err());
    assert!(loopback::Snapshot::decode(&[0; 512][..]).is_err());
    assert!(loopback::Snapshot::decode(&[0; 1023][..]).is_err());
    assert!(loopback::Snapshot::decode(&[0; 1025][..]).is_err());
    let mut misplaced = [0; 1024];
    misplaced[0] = 1;
    assert!(loopback::Snapshot::decode(&misplaced[..]).is_err());
    let source = with_foreign(&(41..=104).collect::<Vec<_>>());
    assert_eq!(source.foreign_through(104), Some(64));
    assert_eq!(source.foreign_through(105), None);
    assert_eq!(source.foreign_through(u64::MAX), None);
}

#[test]
fn login_broadcasts_cannot_fill_gaps_or_survive_wrong_origins_and_wraparound() {
    let mut bytes = [0; 1024];
    let slot = (64 + 41) * 8;
    bytes[slot..slot + 8].copy_from_slice(&((41_u64 << 22) | 700).to_le_bytes());
    let proof = loopback::Snapshot::decode(&bytes[..]).unwrap_or_else(|_| unreachable!());
    assert!(proof.emitted_by(41, 700));
    assert!(!proof.emitted_by(105, 700));
    assert!(!proof.emitted_by(41, 701));
    assert!(!proof.contains(41));
    assert!(!proof.covers(40, 41, &BTreeSet::new()));
    let mut source = stream();
    source.loopback = Some(proof);
    assert!(source.accept(&event(42, "input"), true).is_err());
    assert!(!source.valid);
    let mut conflict = bytes;
    conflict[41 * 8..42 * 8].copy_from_slice(&41_u64.to_le_bytes());
    assert!(loopback::Snapshot::decode(&conflict[..]).is_err());
    for bad in [700_u64, 41 << 22, (41 << 22) | 1, (42 << 22) | 700] {
        bytes[slot..slot + 8].copy_from_slice(&bad.to_le_bytes());
        assert!(loopback::Snapshot::decode(&bytes[..]).is_err());
    }
}

#[test]
fn only_exact_login_refresh_rows_can_reach_the_process_check() {
    let prepare = || {
        let mut s = stream();
        s.ancestors = card_path("../../devices/test/drm/card0", "card0")
            .unwrap_or_else(|e| unreachable!("{e}"))
            .1;
        s
    };
    let uuid = "0bd91420-59b2-48cf-83be-0c7856919e1d";
    for (kind, path, major, minor, node) in [
        (
            "drm",
            "test/drm/card0",
            226,
            0,
            "dri/card0\0DEVTYPE=drm_minor",
        ),
        (
            "drm",
            "test/drm/renderD128",
            226,
            128,
            "dri/renderD128\0DEVTYPE=drm_minor",
        ),
        ("misc", "virtual/misc/udmabuf", 10, 258, "udmabuf"),
        ("misc", "virtual/misc/rfkill", 10, 242, "rfkill"),
        ("sound", "virtual/sound/seq", 116, 1, "snd/seq"),
        ("sound", "virtual/sound/timer", 116, 33, "snd/timer"),
        (
            "block",
            "test/block/sr0",
            11,
            0,
            "sr0\0DEVTYPE=disk\0DISKSEQ=2",
        ),
        ("scsi_generic", "test/scsi_generic/sg0", 21, 0, "sg0"),
    ] {
        let raw = format!(
            "change@/devices/{path}\0ACTION=change\0DEVPATH=/devices/{path}\0SUBSYSTEM={kind}\0SYNTH_UUID={uuid}\0MAJOR={major}\0MINOR={minor}\0DEVNAME={node}\0SEQNUM=41\0"
        );
        assert_eq!(
            prepare().parse(raw.as_bytes(), true),
            Err("root-uevent-refresh-origin")
        );
        let mut no_peer = prepare();
        assert!(no_peer.accept(raw.as_bytes(), true).is_err());
        assert!(!no_peer.valid);
        for bad in [
            raw.replace("change", "add"),
            raw.replace(uuid, "0"),
            raw.replace("48cf", "38cf"),
            raw.replace("83be", "73be"),
            raw.replace("MINOR=", "MINOR=0"),
            raw.replace("DEVNAME=", "DEVNAME=other"),
            raw.replace("SEQNUM=", "HOTPLUG=1\0SEQNUM="),
            raw.replace("SEQNUM=", "PROPERTY=7\0SEQNUM="),
            raw.replace("SEQNUM=", "LEASE=1\0SEQNUM="),
            raw.replace("SEQNUM=", "SYNTH_ARG_TEST=1\0SEQNUM="),
            raw.replace("SEQNUM=", "DRIVER=other\0SEQNUM="),
        ] {
            let mut s = prepare();
            assert_eq!(s.parse(bad.as_bytes(), true), Err("root-uevent-synthetic"));
            assert!(s.accept(bad.as_bytes(), true).is_err());
            assert!(!s.valid);
        }
        if kind == "sound" {
            for bad in [
                raw.replace("MAJOR=116", "MAJOR=117"),
                raw.replace("virtual/sound", "pci/sound"),
                raw.replace(&format!("DEVNAME={node}"), "DEVNAME=snd/controlC0"),
                raw.replace(&format!("DEVNAME={node}"), "DEVNAME=snd/../seq"),
            ] {
                assert_eq!(
                    prepare().parse(bad.as_bytes(), true),
                    Err("root-uevent-synthetic")
                );
            }
        }
        if kind == "drm" {
            assert_eq!(
                prepare().parse(raw.replace("test/drm", "other/drm").as_bytes(), true),
                Err("root-uevent-synthetic")
            );
        }
    }
}
