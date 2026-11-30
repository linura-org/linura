#!/usr/bin/env python3
"""Recheck the retained two-output case observations from disposable S21 KVM."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

HERE = Path(__file__).resolve().parent
LIMIT = 64 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


def read_observation(path: Path, unique) -> dict:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as file:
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
        raw = file.read(LIMIT + 1)
        after = os.fstat(file.fileno())
        if len(raw) != before.st_size or any(
            getattr(before, name) != getattr(after, name)
            for name in (
                "st_dev",
                "st_ino",
                "st_size",
                "st_mode",
                "st_ctime_ns",
                "st_mtime_ns",
                "st_nlink",
                "st_uid",
            )
        ):
            raise ValueError("S21 retained case bytes changed while reading")
    value = json.loads(raw, object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("S21 retained case must be a single object")
    return value


def validate_case(layout, drm, native, args, case: str, item: dict) -> str:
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
            "prepared_substrate_sha256",
            "runtime_bundle_sha256",
        }
        or type(item["schema"]) is not int
        or item["schema"] != 1
        or item["case"] != case
        or item["source_sha"] != args.source_sha
        or item["prepared_substrate_sha256"] != args.substrate_sha256
        or item["runtime_bundle_sha256"] != args.bundle_sha256
        or item["claim"] != "s21-two-output-layout-case-with-independent-kms"
        or not isinstance(item["boot_id"], str)
        or re.fullmatch(layout.BOOT, item["boot_id"]) is None
    ):
        raise ValueError(
            "S21 case differs from its source, image, bundle or evidence scope"
        )
    boot = item["boot_id"]
    bootstrap = native.validate_bootstrap(item["native_bootstrap"])
    native_compositor = bootstrap.get("native_display_compositor_build")
    lock = bootstrap["lock_resource"]
    if (
        not lock.startswith(f"session:lock:{boot}:")
        or not isinstance(native_compositor, dict)
        or native_compositor.get("binary_sha256") != args.compositor_sha256
        or native_compositor.get("integration_source_digest") != args.integration_sha256
        or native_compositor.get("source_sha") != args.source_sha
        or native_compositor.get("claim")
        != "executing-exact-source-compositor-candidate"
    ):
        raise ValueError(
            "S21 case differs from the installed compositor, boot or owner build"
        )
    snapshot = item["client_snapshot"]
    if not isinstance(snapshot, dict) or snapshot.get("lock_resource") != lock:
        raise ValueError("S21 case snapshot does not match the exact native owner")
    intent, resource, baseline, target = layout.layout_intent(snapshot, boot)
    if item["intent"] != intent or item["expected_dimensions"] != [
        list(row) for row in target
    ]:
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
    locked = case == "locked-two-output-apply-keep"
    keep = locked or case == "unlocked-two-output-apply-keep"
    layout.compare_samples(before, applied, terminal, target, keep)

    pending, finished = item["pending_receipt"], item["terminal_receipt"]
    request_prefix = "request:v010:display-layout:"
    operation = pending["request_id"].removeprefix(request_prefix)
    if DIGEST.fullmatch(operation) is None:
        raise ValueError("S21 pending receipt has another operation identity")
    for entry, state in (
        (pending, "awaiting-confirmation"),
        (finished, "confirmed" if keep else "restored"),
    ):
        if not isinstance(entry, dict) or any(
            not isinstance(value, str) for value in entry.values()
        ):
            raise ValueError("S21 receipt fields have unsupported types")
        layout.validate_receipt(entry, operation, resource, state)
    expires_ns = int(pending["confirmation_expires_at_unix_ms"]) * 1_000_000
    if (
        finished["transaction_id"] != pending["transaction_id"]
        or not 0 < expires_ns - applied["sampled_unix_ns"] <= 15_000_000_000
        or (terminal["sampled_unix_ns"] >= expires_ns)
        != (case == "confirmation-expiry")
    ):
        raise ValueError(
            "S21 case terminal ordering differs from the original native deadline"
        )
    late = item["late_keep"]
    if case == "confirmation-expiry":
        if not isinstance(late, dict) or set(late) != {"receipt", "after"}:
            raise ValueError("S21 expiry lacks an independently sampled late Keep")
        drm.verify_scanout(late["after"], args.source_sha, boot)
        layout.verify_late_keep(terminal, late["after"], finished, late["receipt"])
    elif late is not None:
        raise ValueError("S21 late Keep is outside the expiration case")
    protection = item["lock_evidence"]
    if locked:
        if (
            set(protection) != {"receipt", "before", "after"}
            or protection["before"] != protection["after"]
        ):
            raise ValueError(
                "S21 lock owner changed or disappeared during protected Apply"
            )
        wire = json.dumps(protection["after"]).encode("ascii")
        native.validate_assistive_report(wire, lock, "locked")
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    for name in ("substrate", "bundle", "compositor", "integration"):
        parser.add_argument(f"--{name}-sha256", required=True)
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
    try:
        if re.fullmatch(layout.SOURCE, args.source_sha) is None or any(
            DIGEST.fullmatch(getattr(args, f"{name}_sha256")) is None
            for name in ("substrate", "bundle", "compositor", "integration")
        ):
            raise ValueError("S21 verification requires canonical digest bindings")
        boots = {
            validate_case(
                layout,
                drm,
                native,
                args,
                case,
                read_observation(
                    args.observations / (case + ".json"), native.unique_object
                ),
            )
            for case in layout.CASES
        }
        if len(boots) != len(layout.CASES):
            raise ValueError("S21 cases must run in independent guest boots")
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
                "corroborated_cases": layout.CASES,
                "claim": "partial-s21-two-output-case-evidence",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
