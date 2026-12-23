#!/usr/bin/env python3
"""Recheck the retained two-output case observations from disposable S21 KVM."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

HERE = Path(__file__).resolve().parent
LIMIT = 64 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


def level_a_coverage(layout, observed: set[str]) -> tuple[list[str], list[str]]:
    root = HERE.parents[2]
    spec = importlib.util.spec_from_file_location(
        "s21_acceptance_contract", root / "tools/workstation_acceptance.py"
    )
    if spec is None or spec.loader is None:
        raise ValueError("S21 Level A acceptance contract validator is unavailable")
    acceptance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acceptance)
    required = acceptance.load_contract()["s21_display_level_a"]["required_cases"]
    # Each family requires all of its independently verified case reports.
    cases = {
        **{name: {name} for name in layout.MUTATION_CASES},
        "disable-mirror-scale-transform": set(layout.VARIANT_CASES),
        "last-visible-dpms-and-generation-denial": {"unlocked-two-output-apply-keep"},
        "kill-during-each-native-write-phase": set(layout.NATIVE_WRITE_CASES),
        "kill-during-recovery-and-terminal-commit": {
            layout.RESTORATION_RESTART_CASE,
            *layout.ORDINARY_RESTART_POINTS,
        },
        "kernel-hotplug-and-unsafe-remap-denial": {
            layout.HOTPLUG_CASE,
            layout.COMPOSITOR_KEPT_CASE,
        },
        "seat-boot-and-build-replacement-denial": {
            layout.SEAT_REPLACEMENT_CASE,
            layout.BOOT_REPLACEMENT_CASE,
            layout.BUILD_REPLACEMENT_CASE,
        },
        "native-owner-and-compositor-death": {
            layout.OWNER_LOSS_CASE,
            layout.ORIGINAL_RESTORATION_CASE,
        },
        "separate-original-restoration-after-compositor-loss": set(
            layout.RESTORATION_CASES
        ),
        "root-only-and-compositor-replacement-kept-adoption": {
            layout.ROOT_REPLACEMENT_CASE,
            layout.COMPOSITOR_KEPT_CASE,
        },
        "power-lock-and-focus-concurrency": {layout.POWER_CONFLICT_CASE},
        "shared-reference-retirement-and-bounded-archival": {
            layout.ROOT_REPLACEMENT_CASE,
            layout.ARCHIVE_CAPACITY_CASE,
        },
        "storage-full-torn-write-and-corrupt-journal": {
            layout.ARCHIVE_CAPACITY_CASE,
            *layout.JOURNAL_FAULTS,
        },
    }
    if set(cases) - set(required) or observed - set(layout.CASES):
        raise ValueError(
            "S21 Level A case identities differ from the canonical contract"
        )
    complete = [name for name in required if name in cases and cases[name] <= observed]
    missing = [name for name in required if name not in complete]
    return complete, missing


def file_identity(info: os.stat_result) -> tuple[int, ...]:
    # Reading a file may change atime; identity and mutation metadata must not.
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_ctime_ns,
        info.st_mtime_ns,
        info.st_nlink,
        info.st_uid,
    )


def case_inventory(
    directory_fd: int, cases: tuple[str, ...]
) -> dict[str, tuple[int, ...]]:
    if (
        not cases
        or len(set(cases)) != len(cases)
        or any(
            re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", case) is None
            or case == "verification"
            for case in cases
        )
    ):
        raise ValueError("S21 configured case identities are not unique and canonical")
    directory = os.fstat(directory_fd)
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.getuid()
        or directory.st_mode & 0o022
    ):
        raise ValueError("S21 observation directory is untrusted")
    reports = {case + ".json": case for case in cases}
    # Stderr is diagnostic only. verification.json is the workflow's stdout
    # destination, never an input case or a substitute for one.
    diagnostics = {case + ".stderr" for case in cases} | {"verification.json"}
    observed: dict[str, tuple[int, ...]] = {}
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name not in reports and entry.name not in diagnostics:
                raise ValueError("S21 observation directory contains an unknown entry")
            info = entry.stat(follow_symlinks=False)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o022
            ):
                raise ValueError(
                    "S21 observation directory contains an untrusted entry"
                )
            if entry.name in reports:
                if not 0 < info.st_size <= LIMIT:
                    raise ValueError(
                        "S21 retained case bytes are untrusted or exceed their bound"
                    )
                observed[reports[entry.name]] = file_identity(info)
    if set(observed) != set(cases):
        raise ValueError("S21 observation directory lacks the exact case inventory")
    return observed


def read_observation(
    path: Path,
    unique,
    *,
    directory_fd: int | None = None,
    expected_identity: tuple[int, ...] | None = None,
) -> tuple[dict, str]:
    if directory_fd is not None and (
        str(path) != path.name or expected_identity is None
    ):
        raise ValueError("S21 case read requires an admitted directory entry")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=directory_fd), "rb") as file:
        before = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != os.getuid()
            or before.st_mode & 0o022
            or not 0 < before.st_size <= LIMIT
        ):
            raise ValueError(
                "S21 retained case bytes are untrusted or exceed their bound"
            )
        if expected_identity is not None and file_identity(before) != expected_identity:
            raise ValueError(
                "S21 retained case identity differs from the admitted inventory"
            )
        raw = file.read(LIMIT + 1)
        after = os.fstat(file.fileno())
        if len(raw) != before.st_size or file_identity(before) != file_identity(after):
            raise ValueError("S21 retained case bytes changed while reading")
    value = json.loads(raw, object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("S21 retained case must be a single object")
    return value, hashlib.sha256(raw).hexdigest()


def verify_bootstrap_binding(
    layout, native, args, boot: str, wire: dict, *, native_write_faults: bool = False
) -> tuple[dict, dict]:
    bootstrap = native.validate_bootstrap(wire)
    services = layout.validate_runtime_binding(
        bootstrap.get("s21_runtime_binding"), args.source_sha, boot, bootstrap
    )
    if bootstrap["s21_runtime_binding"]["observer_sha256"] != args.observer_sha256:
        raise ValueError("S21 case used another stock continuity observer")
    if services["authority"]["sha256"] != args.authority_sha256 or (
        services["executor"]["sha256"] != args.executor_sha256
    ):
        raise ValueError("S21 case executed another authority or executor build")
    compositor = bootstrap.get("native_display_compositor_build")
    if (
        not bootstrap["lock_resource"].startswith(f"session:lock:{boot}:")
        or not isinstance(compositor, dict)
        or compositor.get("binary_sha256") != args.compositor_sha256
        or compositor.get("integration_source_digest") != args.integration_sha256
        or compositor.get("source_sha") != args.source_sha
        or compositor.get("claim") != "executing-exact-source-compositor-candidate"
        or compositor.get("native_write_faults") is not native_write_faults
    ):
        raise ValueError(
            "S21 case differs from the installed compositor, boot or owner build"
        )
    return bootstrap, services


def verify_stale_boot_denial(layout, drm, native, args, item: dict) -> str:
    if (
        set(item)
        != {
            "schema",
            "claim",
            "denial",
            "case",
            "source_sha",
            "boot_id",
            "replacement_boot_id",
            "native_bootstrap",
            "client_snapshot",
            "intent",
            "marker_sha256",
            "replacement_authority",
            "reset",
            "pre_reset",
            "pre_denial",
            "post_denial",
            "prepared_substrate_sha256",
            "runtime_bundle_sha256",
        }
        or type(item["schema"]) is not int
        or item["schema"] != 1
        or item["case"] != layout.BOOT_REPLACEMENT_CASE
        or item["claim"] != "s21-stale-boot-denial-with-independent-kms"
        or item["denial"] != "qualification-binding"
        or item["reset"] != "host-qmp-system-reset"
        or item["source_sha"] != args.source_sha
        or item["prepared_substrate_sha256"] != args.substrate_sha256
        or item["runtime_bundle_sha256"] != args.bundle_sha256
    ):
        raise ValueError(
            "S21 stale-boot evidence differs from its guest or exact source"
        )
    boot, replacement = item["boot_id"], item["replacement_boot_id"]
    if (
        any(
            not isinstance(value, str)
            or re.fullmatch(layout.BOOT, value) is None
            or value == "00000000-0000-0000-0000-000000000000"
            for value in (boot, replacement)
        )
        or boot == replacement
    ):
        raise ValueError("S21 stale-boot evidence requires two distinct native boots")
    bootstrap, services = verify_bootstrap_binding(
        layout, native, args, boot, item["native_bootstrap"]
    )
    authority = item["replacement_authority"]
    if (
        not isinstance(authority, dict)
        or set(authority) != {"pid", "invocation", "sha256"}
        or type(authority["pid"]) is not int
        or not 1 < authority["pid"] < 2**31
        or not isinstance(authority["invocation"], str)
        or re.fullmatch(r"[0-9a-f]{32}", authority["invocation"]) is None
        or authority["invocation"] in {services["authority"]["invocation"], "0" * 32}
        or authority["sha256"] != args.authority_sha256
    ):
        raise ValueError("S21 stale boot lacks a new supervised exact-source Authority")
    marker = (
        f"LNS21Q:1\nsource_sha={args.source_sha}\nboot_id={boot}\n"
        f"authority_sha256={args.authority_sha256}\n"
    ).encode("ascii")
    if hashlib.sha256(marker).hexdigest() != item["marker_sha256"]:
        raise ValueError("S21 stale boot rebound the original execution marker")
    snapshot = item["client_snapshot"]
    if snapshot.get("lock_resource") != bootstrap["lock_resource"]:
        raise ValueError("S21 stale boot used another login's display material")
    intent, _, baseline, _ = layout.layout_intent(snapshot, boot)
    drm.verify_scanout(item["pre_reset"], args.source_sha, boot)
    if item["intent"] != intent or sorted(
        layout.dimensions(item["pre_reset"])
    ) != sorted(baseline):
        raise ValueError("S21 stale boot used substituted original layout evidence")
    drm.verify_scanout(item["pre_denial"], args.source_sha, replacement)
    drm.verify_scanout(item["post_denial"], args.source_sha, replacement)
    if item["pre_reset"]["sampled_unix_ns"] >= item["pre_denial"]["sampled_unix_ns"]:
        raise ValueError("S21 stale boot reordered the reset and refusal")
    layout.require_same_routed_modes(item["pre_denial"], item["post_denial"])
    return boot


def expected_claim(args: argparse.Namespace) -> str:
    if args.diagnostic_unlocked:
        return "s21-unlocked-apply-keep-diagnostic-only"
    if args.diagnostic_ordinary_release:
        return "s21-ordinary-release-diagnostic-only"
    return "s21-two-output-layout-case-with-independent-kms"


def verify_build_replacement(layout, drm, native, args, item: dict) -> str:
    if (
        set(item)
        != {
            "schema",
            "claim",
            "denial",
            "case",
            "source_sha",
            "boot_id",
            "native_bootstrap",
            "client_snapshot",
            "intent",
            "replacement_authority",
            "marker_sha256",
            "pre_replacement",
            "pre_denial",
            "post_denial",
            "prepared_substrate_sha256",
            "runtime_bundle_sha256",
        }
        or type(item["schema"]) is not int
        or item["schema"] != 1
        or item["case"] != layout.BUILD_REPLACEMENT_CASE
        or item["claim"] != "s21-build-replacement-denial-with-independent-kms"
        or item["denial"] != "qualification-binding"
        or item["source_sha"] != args.source_sha
        or item["prepared_substrate_sha256"] != args.substrate_sha256
        or item["runtime_bundle_sha256"] != args.bundle_sha256
    ):
        raise ValueError("S21 build replacement differs from its guest or exact source")
    boot = item["boot_id"]
    bootstrap, services = verify_bootstrap_binding(
        layout, native, args, boot, item["native_bootstrap"]
    )
    marker = (
        f"LNS21Q:1\nsource_sha={args.source_sha}\nboot_id={boot}\n"
        f"authority_sha256={args.authority_sha256}\n"
    ).encode("ascii")
    if item["marker_sha256"] != hashlib.sha256(marker).hexdigest():
        raise ValueError("S21 build replacement did not preserve its original marker")
    replacement = item["replacement_authority"]
    identity = {"pid", "invocation", "sha256"}
    if (
        not isinstance(replacement, dict)
        or set(replacement) != {"source_sha", "boot_id", "before", "after"}
        or replacement["source_sha"] != args.source_sha
        or replacement["boot_id"] != boot
        or replacement["before"]
        != {key: services["authority"][key] for key in identity}
    ):
        raise ValueError("S21 build replacement lacks the pinned original Authority")
    after = replacement["after"]
    if (
        not isinstance(after, dict)
        or set(after) != identity
        or type(after["pid"]) is not int
        or not 1 < after["pid"] < 2**31
        or after["pid"] == replacement["before"]["pid"]
        or not isinstance(after["invocation"], str)
        or re.fullmatch(r"[a-f0-9]{32}", after["invocation"]) is None
        or after["invocation"] in {replacement["before"]["invocation"], "0" * 32}
        or after["sha256"] != args.replacement_authority_sha256
        or after["sha256"] in {args.authority_sha256, "0" * 64}
    ):
        raise ValueError(
            "S21 build replacement lacks a new supervised replacement Authority"
        )
    snapshot = item["client_snapshot"]
    if snapshot.get("lock_resource") != bootstrap["lock_resource"]:
        raise ValueError("S21 build replacement used another login's display material")
    intent, _, baseline, _ = layout.layout_intent(snapshot, boot)
    original, before, after = (
        item["pre_replacement"],
        item["pre_denial"],
        item["post_denial"],
    )
    for sample in (original, before, after):
        drm.verify_scanout(sample, args.source_sha, boot)
    if item["intent"] != intent or sorted(layout.dimensions(original)) != sorted(
        baseline
    ):
        raise ValueError(
            "S21 build replacement used substituted original layout evidence"
        )
    layout.require_same_routed_modes(original, before)
    layout.require_same_routed_modes(before, after)
    return boot


def verify_replaced_seat_denial(layout, drm, native, args, item: dict) -> str:
    if (
        set(item)
        != {
            "schema",
            "claim",
            "denial",
            "case",
            "source_sha",
            "boot_id",
            "native_bootstrap",
            "client_snapshot",
            "replacement_snapshot",
            "post_denial_snapshot",
            "intent",
            "replacement_compositor",
            "pre_replacement",
            "pre_denial",
            "post_denial",
            "prepared_substrate_sha256",
            "runtime_bundle_sha256",
        }
        or type(item["schema"]) is not int
        or item["schema"] != 1
        or item["case"] != layout.SEAT_REPLACEMENT_CASE
        or item["claim"] != "s21-seat-replacement-denial-with-independent-kms"
        or item["denial"] != "foreign-generation"
        or item["source_sha"] != args.source_sha
        or item["prepared_substrate_sha256"] != args.substrate_sha256
        or item["runtime_bundle_sha256"] != args.bundle_sha256
    ):
        raise ValueError("S21 seat replacement differs from its guest or exact source")
    boot = item["boot_id"]
    bootstrap, _ = verify_bootstrap_binding(
        layout, native, args, boot, item["native_bootstrap"]
    )
    original, before, after = (
        item["pre_replacement"],
        item["pre_denial"],
        item["post_denial"],
    )
    for sample in (original, before, after):
        drm.verify_scanout(sample, args.source_sha, boot)
    intent, _, _, _ = layout.layout_intent(item["client_snapshot"], boot)
    if item["intent"] != intent:
        raise ValueError("S21 seat replacement substituted the denied original intent")
    layout.verify_seat_replacement(
        item["replacement_compositor"],
        bootstrap,
        item["client_snapshot"],
        item["replacement_snapshot"],
        original,
        before,
    )
    layout.require_same_routed_modes(before, after)
    layout.verify_seat_denial_readback(
        item["replacement_snapshot"], item["post_denial_snapshot"], before, after
    )
    return boot


def validate_case(layout, drm, native, args, case: str, item: dict) -> str:
    if case == layout.BOOT_REPLACEMENT_CASE:
        return verify_stale_boot_denial(layout, drm, native, args, item)
    if case == layout.BUILD_REPLACEMENT_CASE:
        return verify_build_replacement(layout, drm, native, args, item)
    if case == layout.SEAT_REPLACEMENT_CASE:
        return verify_replaced_seat_denial(layout, drm, native, args, item)
    if case in layout.NATIVE_WRITE_CASES:
        interruption = layout.sibling("s21_native_write")
        if (
            set(item)
            != interruption.REPORT_FIELDS
            | {"prepared_substrate_sha256", "runtime_bundle_sha256"}
            or type(item["schema"]) is not int
            or item["schema"] != 1
            or item["claim"] != interruption.CLAIM
            or item["case"] != case
            or item["source_sha"] != args.source_sha
            or item["prepared_substrate_sha256"] != args.substrate_sha256
            or item["runtime_bundle_sha256"] != args.bundle_sha256
            or not isinstance(item["boot_id"], str)
            or re.fullmatch(layout.BOOT, item["boot_id"]) is None
        ):
            raise ValueError(
                "S21 interrupted write differs from the exact source, image or bundle"
            )
        boot = item["boot_id"]
        bootstrap, _ = verify_bootstrap_binding(
            layout,
            native,
            args,
            boot,
            item["native_bootstrap"],
            native_write_faults=True,
        )
        interruption.verify(layout, drm, item, bootstrap)
        return boot
    if (
        set(item)
        != {
            "schema",
            "claim",
            "case",
            "source_sha",
            "boot_id",
            "baseline",
            "applied",
            "terminal",
            "pending_receipt",
            "terminal_receipt",
            "intent",
            "expected_dimensions",
            "client_snapshot",
            "native_bootstrap",
            "lock_evidence",
            "late_keep",
            "negative_layouts",
            "dpms_denial",
            "native_variant",
            "ordinary_release",
            "kept_replacement",
            "pending_hotplug",
            "original_restoration",
            "storage_fault",
            "owner_replacement",
            "power_conflict",
            "prepared_substrate_sha256",
            "runtime_bundle_sha256",
        }
        or type(item["schema"]) is not int
        or item["schema"] != 1
        or item["case"] != case
        or item["source_sha"] != args.source_sha
        or item["prepared_substrate_sha256"] != args.substrate_sha256
        or item["runtime_bundle_sha256"] != args.bundle_sha256
        or item["claim"] != expected_claim(args)
        or not isinstance(item["boot_id"], str)
        or re.fullmatch(layout.BOOT, item["boot_id"]) is None
    ):
        raise ValueError(
            "S21 case differs from its source, image, bundle or evidence scope"
        )
    boot = item["boot_id"]
    bootstrap, services = verify_bootstrap_binding(
        layout, native, args, boot, item["native_bootstrap"]
    )
    lock = bootstrap["lock_resource"]
    snapshot = item["client_snapshot"]
    if not isinstance(snapshot, dict) or snapshot.get("lock_resource") != lock:
        raise ValueError("S21 case snapshot does not match the exact native owner")
    intent, resource, baseline, target = layout.layout_intent(snapshot, boot)
    variant_case = case in layout.VARIANT_CASES
    if variant_case:
        intent = layout.variant_layout(snapshot, resource, case)
    if item["intent"] != intent or item["expected_dimensions"] != (
        [] if variant_case else [list(row) for row in target]
    ):
        raise ValueError(
            "S21 case material differs from the independently reconstructed intent"
        )

    before, applied, terminal = (
        item[phase] for phase in ("baseline", "applied", "terminal")
    )
    for sample in (before, applied, terminal):
        drm.verify_scanout(sample, args.source_sha, boot)
    if sorted(layout.dimensions(before)) != sorted(baseline):
        raise ValueError(
            "S21 client baseline differs from the independent initial DRM sample"
        )
    owner_loss = case == layout.OWNER_LOSS_CASE
    power_conflict = case == layout.POWER_CONFLICT_CASE
    locked = case == "locked-two-output-apply-keep" or owner_loss or power_conflict
    keep = case in (
        "locked-two-output-apply-keep",
        "unlocked-two-output-apply-keep",
        layout.ROOT_REPLACEMENT_CASE,
        layout.COMPOSITOR_KEPT_CASE,
        layout.ARCHIVE_CAPACITY_CASE,
        *layout.ORDINARY_RESTART_POINTS,
    )
    variant = item["native_variant"]
    hotplug_case = case == layout.HOTPLUG_CASE
    restoration_case = case in layout.RESTORATION_CASES
    storage_case = case in layout.JOURNAL_FAULTS
    if variant_case:
        if not isinstance(variant, dict) or set(variant) != {"applied", "terminal"}:
            raise ValueError("S21 layout variant lacks both actual native readbacks")
        layout.verify_variant_readback(
            case,
            before,
            applied,
            terminal,
            snapshot,
            variant["applied"],
            variant["terminal"],
            intent,
        )
    else:
        if variant != {}:
            raise ValueError("S21 other layout contains variant observations")
        if hotplug_case or restoration_case:
            layout.compare_pending_sample(before, applied, target)
        else:
            layout.compare_samples(before, applied, terminal, target, keep)
    refusals = item["negative_layouts"]
    dpms = item["dpms_denial"]
    if case == "unlocked-two-output-apply-keep":
        expected_denials = layout.denied_layout_intents(snapshot, resource, intent)
        if not isinstance(refusals, dict) or set(refusals) != set(expected_denials):
            raise ValueError("S21 layout evidence lacks the fixed denial checks")
        previous = before
        for purpose, denied in expected_denials.items():
            entry = refusals[purpose]
            if (
                not isinstance(entry, dict)
                or set(entry) != {"intent", "after"}
                or entry["intent"] != denied
            ):
                raise ValueError(
                    "S21 denied layout differs from the reconstructed challenge"
                )
            drm.verify_scanout(entry["after"], args.source_sha, boot)
            layout.require_same_routed_modes(previous, entry["after"])
            previous = entry["after"]
        if args.diagnostic_unlocked:
            if dpms != {}:
                raise ValueError(
                    "S21 unlocked diagnostic must exercise a cold compositor"
                )
            layout.require_ordered_samples(previous, applied)
        else:
            layout.verify_dpms_denial(previous, dpms)
            for sample in dpms.values():
                drm.verify_scanout(sample, args.source_sha, boot)
            layout.require_ordered_samples(dpms["on"], applied)
    elif refusals != {} or dpms != {}:
        raise ValueError("S21 denied layouts are outside the designated case")

    pending, finished = item["pending_receipt"], item["terminal_receipt"]
    request_prefix = "request:v010:display-layout:"
    operation = pending["request_id"].removeprefix(request_prefix)
    if DIGEST.fullmatch(operation) is None:
        raise ValueError("S21 pending receipt has another operation identity")
    terminal_state = (
        "indeterminate"
        if hotplug_case or restoration_case or owner_loss
        else "confirmed"
        if keep
        else "restored"
    )
    receipts = [(pending, "awaiting-confirmation")]
    if storage_case:
        if finished is not None:
            raise ValueError("S21 fault case cannot report a Control terminal receipt")
        layout.verify_journal_fault(item["storage_fault"], args.source_sha, boot, case)
    else:
        receipts.append((finished, terminal_state))
        if item["storage_fault"] != {}:
            raise ValueError("S21 other layout contains unrelated storage evidence")
    for entry, state in receipts:
        if not isinstance(entry, dict) or any(
            not isinstance(value, str) for value in entry.values()
        ):
            raise ValueError("S21 receipt fields have unsupported types")
        layout.validate_receipt(entry, operation, resource, state)
    expires_ns = int(pending["confirmation_expires_at_unix_ms"]) * 1_000_000
    if (
        (
            finished is not None
            and finished["transaction_id"] != pending["transaction_id"]
        )
        or not 0 < expires_ns - applied["sampled_unix_ns"] <= 15_000_000_000
        or (
            not restoration_case
            and (terminal["sampled_unix_ns"] >= expires_ns)
            != (
                case
                in (
                    "confirmation-expiry",
                    *layout.JOURNAL_FAULTS,
                    layout.OWNER_LOSS_CASE,
                    layout.POWER_CONFLICT_CASE,
                )
            )
        )
    ):
        raise ValueError(
            "S21 case terminal ordering differs from the original native deadline"
        )
    if hotplug_case or restoration_case or owner_loss:
        if (
            finished is None
            or finished["confirmation_expires_at_unix_ms"]
            != pending["confirmation_expires_at_unix_ms"]
        ):
            raise ValueError("S21 interruption changed the original deadline")
    if hotplug_case:
        layout.verify_pending_hotplug(
            drm, applied, terminal, pending, item["pending_hotplug"]
        )
    elif item["pending_hotplug"] != {}:
        raise ValueError(
            "S21 layout evidence contains an unrelated connector transition"
        )
    if restoration_case:
        layout.require_ordered_samples(applied, terminal)
        layout.verify_original_restoration(
            drm,
            item["original_restoration"],
            bootstrap,
            before,
            terminal,
            case == layout.RESTORATION_RESTART_CASE,
        )
    elif item["original_restoration"] != {}:
        raise ValueError(
            "S21 layout evidence contains unrelated compositor restoration"
        )
    late = item["late_keep"]
    if case == "confirmation-expiry":
        if not isinstance(late, dict) or set(late) != {"receipt", "after"}:
            raise ValueError("S21 expiry lacks an independently sampled late Keep")
        drm.verify_scanout(late["after"], args.source_sha, boot)
        layout.verify_late_keep(terminal, late["after"], finished, late["receipt"])
    elif late is not None:
        raise ValueError("S21 late Keep is outside the expiration case")
    release = item["ordinary_release"]
    kept_replacement = case in (
        layout.ROOT_REPLACEMENT_CASE,
        layout.COMPOSITOR_KEPT_CASE,
        layout.ARCHIVE_CAPACITY_CASE,
    )
    if (
        args.diagnostic_unlocked
        or variant_case
        or hotplug_case
        or restoration_case
        or storage_case
        or owner_loss
    ):
        if release != {}:
            raise ValueError("S21 variant evidence has another release purpose")
    else:
        restart_at = layout.ORDINARY_RESTART_POINTS.get(case)
        release_steps = layout.ORDINARY_RELEASE_STEPS
        if restart_at == "commit-current":
            release_steps = layout.ORDINARY_CURRENT_RECOVERY_STEPS
        elif kept_replacement:
            release_steps = layout.KEPT_RELEASE_STEPS
        if (
            not isinstance(release, dict)
            or set(release) != {"operation", "steps", "control_replacement"}
            or not isinstance(release["operation"], str)
            or DIGEST.fullmatch(release["operation"]) is None
            or not isinstance(release["steps"], list)
            or len(release["steps"]) != len(release_steps)
        ):
            raise ValueError(
                "S21 ordinary release evidence differs from the exact continuation matrix"
            )
        request = "request:v010:display-ordinary-release:" + release["operation"]
        previous = late["after"] if late is not None else terminal
        control = release["control_replacement"]
        if restart_at is None and control != {}:
            raise ValueError(
                "S21 case contains an unrelated ordinary Control replacement"
            )
        for expected_stage, entry in zip(release_steps, release["steps"], strict=True):
            if (
                not isinstance(entry, dict)
                or set(entry) != {"stage", "request", "after"}
                or entry["stage"] != expected_stage
                or entry["request"] != request
            ):
                raise ValueError("S21 ordinary release continuation scope differs")
            drm.verify_scanout(entry["after"], args.source_sha, boot)
            layout.require_same_routed_modes(previous, entry["after"])
            recovery_check = (
                {
                    ("commit-current", "verify-current"): "current_commit_sha256",
                    ("retire-final", "complete-released"): "final_retirement_sha256",
                }.get((restart_at, expected_stage))
                if restart_at is not None
                else None
            )
            if recovery_check is not None:
                layout.verify_control_restart(
                    drm, control, previous, entry["after"], recovery_check
                )
                layout.verify_original_service(
                    control["service"], services["authority"]
                )
            previous = entry["after"]
    replacement = item["kept_replacement"]
    if kept_replacement:
        compositor = case == layout.COMPOSITOR_KEPT_CASE
        storage_full = case == layout.ARCHIVE_CAPACITY_CASE
        steps = (
            layout.COMPOSITOR_KEPT_STEPS
            if compositor
            else layout.ROOT_REPLACEMENT_STEPS
        )
        if (
            not isinstance(replacement, dict)
            or set(replacement)
            != {
                "service",
                "native",
                "adoption_operation",
                "retirement_operation",
                "steps",
                "archive",
                "pre_adoption",
                "mapping",
                "unsafe_mapping",
                "storage",
                "uncommitted_archive",
            }
            or not isinstance(replacement["steps"], list)
            or len(replacement["steps"]) != len(steps)
            or not isinstance(replacement["adoption_operation"], str)
            or DIGEST.fullmatch(replacement["adoption_operation"]) is None
            or not isinstance(replacement["retirement_operation"], str)
        ):
            raise ValueError("S21 replacement lacks its exact continuation evidence")
        archive = replacement["archive"]
        if not storage_full and replacement["storage"] != {}:
            raise ValueError("S21 case contains an unrelated archive capacity fault")
        native_after = replacement["native"]
        mapping = layout.kept_mapping(snapshot, native_after, boot, compositor)
        layout.verify_service_replacement(
            replacement["service"],
            args.source_sha,
            boot,
            (lock, native_after["lock_resource"]) if compositor else None,
        )
        if replacement["mapping"] != mapping:
            raise ValueError("S21 adoption used another explicit output mapping")
        prior_scanout = replacement["pre_adoption"]
        drm.verify_scanout(prior_scanout, args.source_sha, boot)
        retained = previous
        layout.require_ordered_samples(retained, prior_scanout)
        unsafe = replacement["unsafe_mapping"]
        if compositor:
            if (
                archive != {}
                or replacement["uncommitted_archive"] != {}
                or replacement["retirement_operation"] != ""
                or replacement["service"]["before"]["pid"]
                != bootstrap["compositor_pid"]
                or not isinstance(unsafe, dict)
                or set(unsafe) != {"mapping", "after"}
                or unsafe["mapping"] != [*mapping[:6], *mapping[2:4]]
            ):
                raise ValueError(
                    "S21 compositor adoption lacks independent unsafe remap evidence"
                )
            # The replacement boots the fixture's original modes. The kept
            # desired modes must appear only after separately approved adoption.
            layout.require_same_routed_modes(before, prior_scanout)
            drm.verify_scanout(unsafe["after"], args.source_sha, boot)
            layout.require_same_routed_modes(prior_scanout, unsafe["after"])
            previous = unsafe["after"]
        else:
            if (
                unsafe != {}
                or not isinstance(archive, dict)
                or set(archive) != {"before", "after"}
                or DIGEST.fullmatch(replacement["retirement_operation"]) is None
                or native_after["layout"] != "LNDL:1;" + intent.rsplit("LNDL:1;", 1)[1]
            ):
                raise ValueError(
                    "S21 Root replacement lacks kept layout or archival evidence"
                )
            layout.verify_original_service(
                replacement["service"], services["protection"]
            )
            layout.require_same_routed_modes(retained, prior_scanout)
            previous = prior_scanout
        request = (
            "request:v010:display-kept-adoption:" + replacement["adoption_operation"]
        )
        for expected_stage, entry in zip(steps, replacement["steps"], strict=True):
            if expected_stage == "begin-predecessor-retirement":
                request = (
                    "request:v010:display-kept-predecessor-retirement:"
                    + replacement["retirement_operation"]
                )
            if (
                not isinstance(entry, dict)
                or set(entry) != {"stage", "request", "after"}
                or entry["stage"] != expected_stage
                or entry["request"] != request
            ):
                raise ValueError("S21 replacement continuation scope differs")
            drm.verify_scanout(entry["after"], args.source_sha, boot)
            layout.require_ordered_samples(previous, entry["after"])
            layout.require_same_routed_modes(retained, entry["after"])
            if expected_stage == "complete-predecessor-retirement":
                pending = replacement["uncommitted_archive"]
                layout.verify_uncommitted_archive(
                    pending,
                    replacement["retirement_operation"],
                    previous,
                    entry["after"],
                )
                drm.verify_scanout(pending["scanout"], args.source_sha, boot)
            if expected_stage == "archive-kept-predecessor":
                layout.verify_archive_sweep(
                    archive["before"], archive["after"], previous, entry["after"]
                )
                if storage_full:
                    layout.verify_archive_capacity(
                        replacement["storage"],
                        archive,
                        replacement["service"],
                        args.source_sha,
                        boot,
                    )
                    lost = replacement["storage"]["after_root_loss"]
                    drm.verify_scanout(lost["scanout"], args.source_sha, boot)
                    layout.verify_archival_after_root_loss(
                        lost,
                        replacement["service"],
                        archive["after"],
                        entry["after"],
                        request,
                    )
            previous = entry["after"]
    elif replacement != {}:
        raise ValueError("S21 other layout contains a protected service replacement")
    protection = item["lock_evidence"]
    replacement_lock = lock
    if owner_loss:
        replacement_lock = layout.verify_owner_loss(
            item["owner_replacement"], bootstrap, args.source_sha, boot
        )
        pre_confirmation = item["owner_replacement"]["pre_confirmation"]
        drm.verify_scanout(pre_confirmation, args.source_sha, boot)
        layout.require_ordered_samples(applied, pre_confirmation)
        if pre_confirmation["sampled_unix_ns"] < expires_ns:
            raise ValueError(
                "S21 replaced owner late Keep arrived before the original expiry"
            )
        layout.require_same_routed_modes(pre_confirmation, terminal)
    elif item["owner_replacement"] != {}:
        raise ValueError("S21 case contains an unrelated native owner replacement")
    if power_conflict:
        layout.verify_power_conflict(
            item["power_conflict"], services["protection"]["pid"]
        )
        layout.verify_concurrent_scanout(
            drm, item["power_conflict"]["concurrent_scanout"], applied, terminal
        )
    elif item["power_conflict"] != {}:
        raise ValueError("S21 case contains unrelated power conflict observations")
    if locked:
        if set(protection) != {"receipt", "before", "after"} or (
            not owner_loss and protection["before"] != protection["after"]
        ):
            raise ValueError(
                "S21 lock owner changed or disappeared during protected Apply"
            )
        for field, resource in (("before", lock), ("after", replacement_lock)):
            wire = json.dumps(protection[field]).encode("ascii")
            native.validate_assistive_report(wire, resource, "locked")
        fields = protection["receipt"]
        operation = fields["request_id"].removeprefix("request:v010:session-lock:")
        if DIGEST.fullmatch(operation) is None:
            raise ValueError("S21 retained lock receipt has another operation identity")
        native.validate_lock_receipt(
            "\n".join(f"{key}={value}" for key, value in fields.items()).encode(
                "ascii"
            ),
            operation,
            lock,
            True,
            False,
        )
    elif protection != {}:
        raise ValueError("S21 unlocked case contains another lock context")
    return boot


def separate_fault_bindings(args, *, required: bool) -> dict[str, str]:
    bindings = {
        "fault-bundle": args.fault_bundle_sha256,
        "fault-compositor": args.fault_compositor_sha256,
    }
    if not required and all(value is None for value in bindings.values()):
        return {}
    if any(
        value is None or DIGEST.fullmatch(value) is None for value in bindings.values()
    ):
        raise ValueError("S21 requires both native write fault artifact digests")
    if (
        args.fault_bundle_sha256 == args.bundle_sha256
        or args.fault_compositor_sha256 == args.compositor_sha256
    ):
        raise ValueError("S21 native write fault artifacts must be distinct")
    return bindings


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--require-level-a", action="store_true")
    scope.add_argument("--diagnostic-unlocked", action="store_true")
    scope.add_argument("--diagnostic-ordinary-release", action="store_true")
    scope.add_argument(
        "--diagnostic-case",
        help="Verify one canonical case in its own directory for diagnosis",
    )
    bindings = (
        "substrate",
        "bundle",
        "compositor",
        "integration",
        "authority",
        "replacement-authority",
        "executor",
        "observer",
    )
    for name in bindings:
        parser.add_argument(f"--{name}-sha256", required=True)
    parser.add_argument("--fault-bundle-sha256")
    parser.add_argument("--fault-compositor-sha256")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location(
        "s21_layout", HERE / "qualify-s21-layout.py"
    )
    if spec is None or spec.loader is None:
        raise SystemExit("S21 layout observation readers are unavailable")
    layout = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(layout)
    drm = layout.sibling("s21_drm_connectors")
    native = layout.sibling("qualify-native-auth")
    verified_bindings = {
        name: getattr(args, f"{name.replace('-', '_')}_sha256") for name in bindings
    }
    try:
        if re.fullmatch(layout.SOURCE, args.source_sha) is None or any(
            DIGEST.fullmatch(digest) is None for digest in verified_bindings.values()
        ):
            raise ValueError("S21 verification requires canonical digest bindings")
        evidence = {}
        boots = set()
        diagnostic_case = "unlocked-two-output-apply-keep"
        repeated = args.diagnostic_unlocked or args.diagnostic_ordinary_release
        if repeated:
            entries = tuple(f"{diagnostic_case}-{attempt}" for attempt in range(1, 4))
        elif args.diagnostic_case is not None:
            if args.diagnostic_case not in layout.CASES:
                raise ValueError(
                    "S21 diagnostic case is outside the canonical inventory"
                )
            entries = (args.diagnostic_case,)
        else:
            entries = layout.CASES
        fault_bindings = separate_fault_bindings(
            args, required=not repeated and args.diagnostic_case is None
        )
        verified_bindings.update(fault_bindings)
        fault_args = args
        if fault_bindings:
            fault_args = argparse.Namespace(
                **(
                    vars(args)
                    | {
                        "bundle_sha256": fault_bindings["fault-bundle"],
                        "compositor_sha256": fault_bindings["fault-compositor"],
                    }
                )
            )
        directory_fd = os.open(
            args.observations,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        try:
            directory_identity = file_identity(os.fstat(directory_fd))
            inventory = case_inventory(directory_fd, entries)
            for entry in entries:
                case = diagnostic_case if repeated else entry
                observation, digest = read_observation(
                    Path(entry + ".json"),
                    native.unique_object,
                    directory_fd=directory_fd,
                    expected_identity=inventory[entry],
                )
                case_args = fault_args if case in layout.NATIVE_WRITE_CASES else args
                boot = validate_case(layout, drm, native, case_args, case, observation)
                new_boots = {boot}
                if case == layout.BOOT_REPLACEMENT_CASE:
                    new_boots.add(observation["replacement_boot_id"])
                if not boots.isdisjoint(new_boots):
                    raise ValueError("S21 cases must run in independent guest boots")
                boots.update(new_boots)
                evidence[entry] = {"sha256": digest, "boot_ids": sorted(new_boots)}
            if (
                case_inventory(directory_fd, entries) != inventory
                or file_identity(os.fstat(directory_fd)) != directory_identity
                or file_identity(os.stat(args.observations, follow_symlinks=False))
                != directory_identity
            ):
                raise ValueError(
                    "S21 observation inventory changed during verification"
                )
        finally:
            os.close(directory_fd)
        if repeated or args.diagnostic_case is not None:
            claim = (
                expected_claim(args) if repeated else "s21-single-case-diagnostic-only"
            )
            print(
                json.dumps(
                    {
                        "claim": claim,
                        "source_sha": args.source_sha,
                        "bindings": verified_bindings,
                        (
                            "diagnostic_repetitions" if repeated else "diagnostic_case"
                        ): evidence,
                    },
                    sort_keys=True,
                )
            )
            return
        complete, missing = level_a_coverage(layout, set(evidence))
        if args.require_level_a and missing:
            raise ValueError(
                "S21 Level A independent evidence is incomplete for "
                + ", ".join(missing)
            )
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
    ) as error:
        raise SystemExit(f"S21 two-output evidence refused: {error}") from None
    print(
        json.dumps(
            {
                "source_sha": args.source_sha,
                "bindings": verified_bindings,
                "case_evidence": evidence,
                "corroborated_cases": layout.CASES,
                "corroborated_level_a_families": complete,
                "missing_level_a_families": missing,
                "claim": "partial-s21-two-output-case-evidence"
                if missing
                else "s21-display-level-a",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
