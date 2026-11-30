#!/usr/bin/env python3
"""Exercise a real two-output S21 Apply and Keep, Revert or expiry in KVM."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import secrets
import shlex
import sys
import time


HERE = Path(__file__).resolve().parent
CLIENT = "/usr/bin/linuractl "
SOURCE = r"[0-9a-f]{40}"
BOOT = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
CASES = (
    "unlocked-two-output-apply-keep",
    "locked-two-output-apply-keep",
    "explicit-revert",
    "confirmation-expiry",
)
POSITIVE = r"[1-9][0-9]{0,19}"
LAYOUT_ROW = re.compile(
    rf"({POSITIVE}):({POSITIVE}):enabled:({POSITIVE}):({POSITIVE}):({POSITIVE}):"
    rf"({POSITIVE}):([0-7]):(-?[0-9]{{1,6}}):(-?[0-9]{{1,6}}):-"
)


def sibling(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 layout runner support file is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def layout_intent(snapshot: dict[str, str], boot: str) -> tuple[str, str, tuple, tuple]:
    """Use the typed client's own-login projection to construct intent only."""
    baseline = snapshot.get("layout", "")
    lock = snapshot.get("lock_resource", "")
    parts = baseline.split(";")
    if (
        len(parts) != 5
        or parts[0] != "LNDL:1"
        or not parts[1].startswith(f"display:topology:{boot}:")
        or re.fullmatch(r"[a-z0-9:-]{1,256}", parts[1]) is None
        or not lock.startswith(f"session:lock:{boot}:")
        or re.fullmatch(r"[a-zA-Z0-9:-]{1,256}", lock) is None
        or parts[-1]
        or snapshot.get("execution_authority") != "none"
    ):
        raise RuntimeError("S21 layout baseline has another scope or purpose")
    parsed = [LAYOUT_ROW.fullmatch(row) for row in parts[2:4]]
    if any(row is None for row in parsed):
        raise RuntimeError("S21 layout baseline requires two independent enabled heads")
    rows = [row.groups() for row in parsed if row is not None]
    if rows[0][:2] == rows[1][:2]:
        raise RuntimeError("S21 layout output identities overlap")
    for index, row in enumerate(rows):
        prefix = f"output.{index}."
        if (
            snapshot.get(prefix + "handle") != row[0]
            or snapshot.get(prefix + "generation") != row[1]
            or snapshot.get(prefix + "powered") != "true"
        ):
            raise RuntimeError("S21 layout capability rows differ from the baseline")
    current = tuple(tuple(map(int, row[2:4])) for row in rows)
    for index in (1, 0):
        modes = snapshot.get(f"output.{index}.modes", "").split(";")
        if len(modes) > 128 or any(
            re.fullmatch(r"[1-9][0-9]{0,6}(?:,[1-9][0-9]{0,6}){2}", mode) is None
            for mode in modes
        ):
            raise RuntimeError("S21 layout mode inventory is invalid")
        width, height = current[index]
        choices = [
            (w, h, hz)
            for w, h, hz in (tuple(map(int, mode.split(","))) for mode in modes)
            if w <= width and h <= height and (w, h) != (width, height)
        ]
        if not choices:
            continue
        target = max(choices, key=lambda mode: (mode[0] * mode[1], mode))
        desired = parts.copy()
        row = rows[index]
        desired[2 + index] = ":".join(
            (*row[:2], "enabled", *map(str, target), *row[5:], "-")
        )
        expected = list(current)
        expected[index] = target[:2]
        return (
            "LNDI:1;" + lock + ";" + baseline + ";".join(desired),
            parts[1],
            current,
            tuple(expected),
        )
    raise RuntimeError("S21 KVM fixture lacks a smaller native mode on either output")


def dimensions(sample: dict) -> tuple:
    routes = sample["scanouts"]
    modes = [route["mode"] for route in routes]
    if (
        len(routes) != 2
        or any(mode is None for mode in modes)
        or len({route["crtc_id"] for route in routes}) != 2
        or len({route["encoder_id"] for route in routes}) != 2
    ):
        raise RuntimeError("S21 independent observer did not find two active scanouts")
    return tuple((mode["width"], mode["height"]) for mode in modes)


def require_ordered_samples(first: dict, second: dict) -> None:
    if (
        first["drm_device"] != second["drm_device"]
        or first["connectors"] != second["connectors"]
        or first["uevent_sequence"] > second["uevent_sequence"]
        or any(
            first[key] >= second[key] for key in ("sampled_unix_ns", "sampled_boot_ns")
        )
    ):
        raise RuntimeError("S21 scanout observer changed device or sample lifetime")


def routed_modes(sample: dict) -> list[dict]:
    return [
        {
            **route,
            "mode": {k: v for k, v in route["mode"].items() if k != "framebuffer_id"},
        }
        for route in sample["scanouts"]
    ]


def compare_samples(
    before: dict, applied: dict, terminal: dict, expected: tuple, keep: bool
) -> None:
    for first, second in ((before, applied), (applied, terminal)):
        require_ordered_samples(first, second)
    start, pending, end = map(dimensions, (before, applied, terminal))
    if (
        sorted(pending) != sorted(expected)
        or sum(a != b for a, b in zip(start, pending, strict=True)) != 1
    ):
        raise RuntimeError(
            "S21 actual KMS did not perform the single intended mode change"
        )
    chosen = applied if keep else before
    if end != (pending if keep else start) or routed_modes(terminal) != routed_modes(
        chosen
    ):
        raise RuntimeError(
            "S21 terminal actual KMS does not match the exact retained or restored modes"
        )


def receipt(
    native, raw: bytes, operation: str, resource: str, state: str
) -> dict[str, str]:
    return validate_receipt(native.fields(raw), operation, resource, state)


def validate_receipt(
    value: dict[str, str], operation: str, resource: str, state: str
) -> dict[str, str]:
    request = "request:v010:display-layout:" + operation
    if (
        set(value)
        != {
            "request_id",
            "transaction_id",
            "resource",
            "display_layout_state",
            "confirmation_expires_at_unix_ms",
            "current_native_layout",
        }
        or value["request_id"] != request
        or re.fullmatch(r"transaction:v1:[0-9a-f]{64}", value["transaction_id"]) is None
        or value["resource"] != resource
        or value["display_layout_state"] != state
        or re.fullmatch(r"[0-9]{1,20}", value["confirmation_expires_at_unix_ms"])
        is None
        or value["current_native_layout"] != "not-queried"
    ):
        raise RuntimeError(
            "S21 display receipt differs from the exact request or phase"
        )
    return value


def verify_late_keep(terminal: dict, after: dict, restored: dict, late: dict) -> None:
    require_ordered_samples(terminal, after)
    if late != restored or routed_modes(terminal) != routed_modes(after):
        raise RuntimeError("S21 late Keep changed a restored layout or its receipt")


def approve_two_output_review(protected_input, response: str) -> None:
    # Introduction, one short reason, two output comparisons and the final
    # Apply choice. The native owner requires the rendered page epoch, key
    # release and focused protected input before every advance and PAM.
    for _ in range(5):
        protected_input.key("ret")
        time.sleep(0.75)
    protected_input.response(response)


def run(args: argparse.Namespace) -> dict:
    if (
        re.fullmatch(SOURCE, args.source_sha) is None
        or re.fullmatch(BOOT, args.boot_id) is None
    ):
        raise RuntimeError(
            "S21 layout case requires canonical exact source and boot identities"
        )
    drm = sibling("s21_drm_connectors")
    console = drm._display_console_module()
    native = sibling("qualify-native-auth")
    qmp = sibling("native_input")
    bootstrap = native.read_bootstrap(args.bootstrap)
    candidate = bootstrap.get("native_display_compositor_build")
    lock_resource = bootstrap["lock_resource"]
    if (
        not isinstance(candidate, dict)
        or candidate.get("claim") != "executing-exact-source-compositor-candidate"
        or candidate.get("source_sha") != args.source_sha
        or not lock_resource.startswith(f"session:lock:{args.boot_id}:")
        or any(
            not isinstance(candidate.get(key), str)
            or re.fullmatch(r"[0-9a-f]{64}", candidate[key]) is None
            for key in ("binary_sha256", "integration_source_digest")
        )
    ):
        raise RuntimeError(
            "S21 layout requires a verified live compositor from this source and guest boot"
        )
    guest = native.Guest(args.ssh_identity)
    # Use the same pinned guest host key as the independent observer.
    guest.ssh = drm._guest_ssh(args)[:-1]
    identity = console._process_identity(args.qemu_pid)

    def observe() -> dict:
        value = drm._host_scanout(args)
        if console._process_identity(args.qemu_pid) != identity:
            raise RuntimeError("S21 QEMU lifetime changed across display observations")
        return value

    initial = observe()
    locked = args.case == "locked-two-output-apply-keep"
    keep = locked or args.case == "unlocked-two-output-apply-keep"
    operation = secrets.token_hex(32)
    response = secrets.token_hex(12)
    lock_evidence = {}
    late_keep = None
    with qmp.NativeInput(
        args.qmp_socket, expected_pid=args.qemu_pid
    ) as protected_input:
        guest.run(
            native.FIXTURE_COMMAND + "set-response",
            payload=(response + "\n").encode("ascii"),
        )
        try:
            before = initial
            if locked:
                lock_operation = secrets.token_hex(32)
                wire = guest.run(
                    CLIENT
                    + f"lock-session {lock_operation} S21-two-output-qualification",
                    lambda: protected_input.key("ret"),
                )
                lock_evidence["receipt"] = native.validate_lock_receipt(
                    wire, lock_operation, lock_resource, True, False
                )
                lock_evidence["before"] = native.validate_assistive_report(
                    guest.run(native.ASSISTIVE_COMMAND + "locked"),
                    lock_resource,
                    "locked",
                )
                before = observe()
            snapshot = native.fields(guest.run(CLIENT + "own-display-snapshot"))
            if snapshot.get("lock_resource") != lock_resource:
                raise RuntimeError(
                    "S21 display snapshot belongs to a different native owner lifetime"
                )
            material, resource, baseline, expected = layout_intent(
                snapshot, args.boot_id
            )
            if sorted(dimensions(before)) != sorted(baseline):
                raise RuntimeError("S21 client baseline differs from independent KMS")
            pending = receipt(
                native,
                guest.run(
                    CLIENT
                    + shlex.join(
                        [
                            "begin-display-layout",
                            operation,
                            material,
                            "Exact-source S21 two-output mode qualification",
                        ]
                    ),
                    lambda: approve_two_output_review(protected_input, response),
                ),
                operation,
                resource,
                "awaiting-confirmation",
            )
            applied = observe()
            expires = int(pending["confirmation_expires_at_unix_ms"])
            remaining_ns = expires * 1_000_000 - applied["sampled_unix_ns"]
            if not 0 < remaining_ns <= 15_000_000_000:
                raise RuntimeError(
                    "S21 pending scanout falls outside the original confirmation window"
                )
            if args.case == "confirmation-expiry":
                # The guest's native timer performs rollback. The host sends no
                # decision and cannot extend the original confirmation window.
                time.sleep(remaining_ns / 1_000_000_000 + 0.8)
                terminal = observe()
                observed = guest.run(
                    CLIENT + "display-layout-status " + pending["request_id"]
                )
            else:
                decision = "confirm-display-layout" if keep else "revert-display-layout"
                observed = guest.run(
                    CLIENT + decision + " " + pending["request_id"],
                    lambda: protected_input.key("ret"),
                )
                terminal = observe()
            finished = receipt(
                native,
                observed,
                operation,
                resource,
                "confirmed" if keep else "restored",
            )
            expired = terminal["sampled_unix_ns"] >= expires * 1_000_000
            if finished["transaction_id"] != pending["transaction_id"] or expired != (
                args.case == "confirmation-expiry"
            ):
                raise RuntimeError(
                    "S21 terminal scanout does not bind the original phase and expiry"
                )
            compare_samples(before, applied, terminal, expected, keep)
            if expired:
                # The late request can only return the settled restoration.
                # Supply no new input and independently sample KMS again.
                late = receipt(
                    native,
                    guest.run(
                        CLIENT + "confirm-display-layout " + pending["request_id"]
                    ),
                    operation,
                    resource,
                    "restored",
                )
                after = observe()
                verify_late_keep(terminal, after, finished, late)
                late_keep = {"receipt": late, "after": after}
            if locked:
                lock_evidence["after"] = native.validate_assistive_report(
                    guest.run(native.ASSISTIVE_COMMAND + "locked"),
                    lock_resource,
                    "locked",
                )
                if lock_evidence["after"] != lock_evidence["before"] or native.fields(
                    guest.run(CLIENT + "own-session-lock")
                ) != {"resource": lock_resource}:
                    raise RuntimeError(
                        "S21 locked apply changed the protected owner lifetime"
                    )
        finally:
            guest.run(native.FIXTURE_COMMAND + "clear-response")
    return dict(
        schema=1,
        claim="s21-two-output-layout-case-with-independent-kms",
        case=args.case,
        source_sha=args.source_sha,
        boot_id=args.boot_id,
        baseline=before,
        applied=applied,
        terminal=terminal,
        pending_receipt=pending,
        terminal_receipt=finished,
        intent=material,
        expected_dimensions=expected,
        client_snapshot=snapshot,
        native_bootstrap=bootstrap,
        lock_evidence=lock_evidence,
        late_keep=late_keep,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--case",
        required=True,
        choices=CASES,
    )
    for name in (
        "display-bus-socket",
        "qmp-socket",
        "ssh-identity",
        "known-hosts",
        "bootstrap",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qemu-pid", type=int, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--boot-id", required=True)
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(f"S21 layout qualification refused: {error}") from None


if __name__ == "__main__":
    main()
