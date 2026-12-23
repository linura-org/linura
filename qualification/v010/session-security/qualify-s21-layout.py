#!/usr/bin/env python3
"""Exercise a real two-output S21 Apply and Keep, Revert or expiry in KVM."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import shlex
import sys
import threading
import time


HERE = Path(__file__).resolve().parent
CLIENT = "/usr/bin/linuractl "
SOURCE = r"[0-9a-f]{40}"
BOOT = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
MAX_PROTECTED_FRAME_PIXELS = 8 * 1024 * 1024
MAX_PROTECTED_OWNER_AXIS = 8192
MUTATION_CASES = (
    "unlocked-two-output-apply-keep",
    "locked-two-output-apply-keep",
    "explicit-revert",
    "confirmation-expiry",
)
VARIANT_CASES = ("layout-disable", "layout-mirror", "layout-scale", "layout-transform")
ROOT_REPLACEMENT_CASE = "root-only-kept-adoption"
ARCHIVE_CAPACITY_CASE = "archive-storage-full-refusal"
COMPOSITOR_KEPT_CASE = "compositor-replacement-kept-adoption"
KEPT_REPLACEMENT_CASES = (
    ROOT_REPLACEMENT_CASE,
    COMPOSITOR_KEPT_CASE,
    ARCHIVE_CAPACITY_CASE,
)
HOTPLUG_CASE = "pending-secondary-hotplug"
HOTPLUG_KEEP_REFUSAL = (
    "independent verification failed: native session call failed: "
    "class=native-unavailable; stage=mechanism"
)
ORIGINAL_RESTORATION_CASE = "compositor-loss-original-restoration"
RESTORATION_RESTART_CASE = "control-loss-during-original-restoration"
CURRENT_COMMIT_RESTART_CASE = "control-loss-after-ordinary-current-commit"
FINAL_RETIREMENT_RESTART_CASE = "control-loss-before-released-metadata"
BOOT_REPLACEMENT_CASE = "stale-display-boot-fence"
BUILD_REPLACEMENT_CASE = "replaced-display-authority-build"
SEAT_REPLACEMENT_CASE = "replaced-display-seat"
ORDINARY_RESTART_POINTS = {
    CURRENT_COMMIT_RESTART_CASE: "commit-current",
    FINAL_RETIREMENT_RESTART_CASE: "retire-final",
}
RESTORATION_CASES = (ORIGINAL_RESTORATION_CASE, RESTORATION_RESTART_CASE)
JOURNAL_FAULTS = {
    "corrupt-display-journal-cold-start": "corrupt-journal",
    "torn-display-journal-cold-start": "torn-journal",
}
OWNER_LOSS_CASE = "native-owner-loss-during-apply"
POWER_CONFLICT_CASE = "locked-display-power-and-focus-conflict"
NATIVE_WRITE_CASES = {
    f"native-write-interrupt-{phase}": phase
    for phase in ("apply", "restore", "original-restore")
}
STALE_RESTORATION = b"restoration request identity was reused with different material"
POWER_REFUSALS = {
    "unlock": "native owner refused the scoped interaction",
    # The pending Root sleep inhibitor must stop Suspend while Control
    # evaluates native conditions, before any approval or executor handoff.
    "suspend": "deterministic planning failed: native power operation is inhibited",
}
POWER_COMMANDS = {"unlock": "unlock-session", "suspend": "transition-session suspend"}
CASES = (
    *MUTATION_CASES,
    *VARIANT_CASES,
    ROOT_REPLACEMENT_CASE,
    ARCHIVE_CAPACITY_CASE,
    HOTPLUG_CASE,
    *RESTORATION_CASES,
    *ORDINARY_RESTART_POINTS,
    COMPOSITOR_KEPT_CASE,
    BOOT_REPLACEMENT_CASE,
    BUILD_REPLACEMENT_CASE,
    SEAT_REPLACEMENT_CASE,
    *JOURNAL_FAULTS,
    OWNER_LOSS_CASE,
    POWER_CONFLICT_CASE,
    *NATIVE_WRITE_CASES,
)
POSITIVE = r"[1-9][0-9]{0,19}"
DENIALS = {
    "foreign-generation": b"native display topology generation was replaced",
    "disable-last-visible-output": b"display layout removes every visible root",
    "dpms-loss": b"no powered independent output establishes a last-known-good candidate",
    "qualification-binding": b"S21 display qualification is unavailable outside its exact-source disposable guest",
}
ORDINARY_RELEASE_STEPS = (
    "begin-ordinary-release",
    "complete-ordinary",
    "retire-native-power",
    "retire-root-power",
    "commit-current",
    "verify-current",
    "retire-final",
    "complete-released",
)
ORDINARY_CURRENT_RECOVERY_STEPS = ORDINARY_RELEASE_STEPS[:6]
KEPT_RELEASE_STEPS = (*ORDINARY_RELEASE_STEPS, "adopt-released-state")
ORDINARY_REPLAY_REFUSAL = (
    b"ordinary original-witness/history comparison unavailable; no release authority"
)
ROOT_REPLACEMENT_STEPS = (
    "verify-pending-kept-adoption",
    "complete-kept-adoption",
    "verify-kept-predecessor-claims",
    "begin-predecessor-retirement",
    "complete-predecessor-retirement",
    "archive-kept-predecessor",
)
COMPOSITOR_KEPT_STEPS = ROOT_REPLACEMENT_STEPS[:2]
ORIGINAL_RESTORATION_STEPS = (
    "begin-original-restoration",
    "retire-original-restoration",
)
ORIGINAL_FINALIZATION_STEPS = (
    "begin-original-finalization",
    "prepare-original-retirement",
    "reserve-original-release",
    "spend-original-release",
    "complete-original-handoff",
    "retire-original-native-power",
    "retire-original-root-power",
    "commit-original-state",
    "commit-original-current",
    "verify-original-current",
    "retire-original-final",
    "complete-original-release",
)
REPLACE_SERVICE = (
    "sudo -n /usr/bin/python3 -I -S "
    "/opt/linura-source/qualification/v010/session-security/replace-s21-protection.py"
)
ARCHIVE_OBSERVER = (
    "sudo -n /usr/bin/python3 -I -S "
    "/opt/linura-source/qualification/v010/session-security/observe-s21-archive.py"
)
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


def report_display_failure(guest, native, bootstrap) -> None:
    try:
        report = json.loads(
            guest.run(native.FIXTURE_COMMAND + "display-diagnostics", budget=5)
        )
        if not isinstance(report, dict) or set(report) != {
            "stages",
            "owner_pid",
            "owner_state",
            "owner_exit_code",
            "owner_exit_status",
        }:
            raise ValueError("S21 display diagnostics are malformed")
        stages = display_failure_stages(
            report["stages"], sibling("native-auth-fixture").DISPLAY_STAGES
        )
        print("S21 display failure stages " + stages, file=sys.stderr)
        print(
            display_owner_diagnostic(
                report,
                bootstrap["s21_runtime_binding"]["services"]["owner"]["pid"],
            ),
            file=sys.stderr,
        )
    except (RuntimeError, ValueError):
        print("S21 display failure stages unavailable", file=sys.stderr)


def display_failure_stages(report: object, allowed: tuple[str, ...]) -> str:
    if (
        not isinstance(report, list)
        or len(report) > 16
        or any(not isinstance(label, str) or label not in allowed for label in report)
    ):
        raise ValueError("S21 failure categories are malformed")
    return ",".join(report)


def display_owner_diagnostic(report: dict, original_pid: int) -> str:
    pid, state = report["owner_pid"], report["owner_state"]
    code, status = report["owner_exit_code"], report["owner_exit_status"]
    if (
        type(pid) is not int
        or not 0 <= pid < 2**32
        or state not in ("active", "activating", "deactivating", "inactive", "failed")
        or type(code) is not int
        or not 0 <= code <= 6
        or type(status) is not int
        or not 0 <= status <= 255
    ):
        raise ValueError("S21 display owner diagnostics are malformed")
    lifetime = "same" if pid == original_pid else "replaced" if pid else "lost"
    return f"S21 display owner {lifetime} {state} {code} {status}"


def output_modes(snapshot: dict[str, str], index: int) -> list[tuple[int, int, int]]:
    modes = snapshot.get(f"output.{index}.modes", "").split(";")
    if len(modes) > 128 or any(
        re.fullmatch(r"[1-9][0-9]{0,6}(?:,[1-9][0-9]{0,6}){2}", mode) is None
        for mode in modes
    ):
        raise RuntimeError("S21 layout mode inventory is invalid")
    decoded = []
    for mode in modes:
        width, height, refresh = map(int, mode.split(","))
        decoded.append((width, height, refresh))
    return decoded


def enabled_output_rows(
    snapshot: dict[str, str], boot: str
) -> tuple[list[str], list[tuple[str, ...]]]:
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
    return parts, rows


def layout_intent(snapshot: dict[str, str], boot: str) -> tuple[str, str, tuple, tuple]:
    """Use the typed client's own-login projection to construct intent only."""
    parts, rows = enabled_output_rows(snapshot, boot)
    current = tuple(tuple(map(int, row[2:4])) for row in rows)
    for index in (1, 0):
        width, height = current[index]
        choices = [
            (w, h, hz)
            for w, h, hz in output_modes(snapshot, index)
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
            "LNDI:1;"
            + snapshot["lock_resource"]
            + ";"
            + snapshot["layout"]
            + ";".join(desired),
            parts[1],
            current,
            tuple(expected),
        )
    raise RuntimeError("S21 KVM fixture lacks a smaller native mode on either output")


def interruptible_layout(
    snapshot: dict[str, str], boot: str
) -> tuple[str, str, tuple, tuple]:
    parts, rows = enabled_output_rows(snapshot, boot)
    starting = tuple(tuple(map(int, row[2:4])) for row in rows)
    expected = []
    for index, (width, height) in enumerate(starting):
        choices = [
            mode
            for mode in output_modes(snapshot, index)
            if mode[0] <= width and mode[1] <= height and mode[:2] != (width, height)
        ]
        if not choices:
            raise RuntimeError("S21 write interruption needs two changing native modes")
        target = max(choices, key=lambda mode: (mode[0] * mode[1], mode))
        row = rows[index]
        parts[2 + index] = ":".join(
            (*row[:2], "enabled", *map(str, target), *row[5:], "-")
        )
        expected.append(target[:2])
    return (
        "LNDI:1;"
        + snapshot["lock_resource"]
        + ";"
        + snapshot["layout"]
        + ";".join(parts),
        parts[1],
        starting,
        tuple(expected),
    )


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


def variant_layout(snapshot: dict[str, str], resource: str, case: str) -> str:
    original = snapshot["layout"].split(";")
    left = original[2].split(":")
    right = original[3].split(":")
    if case == "layout-disable":
        right = [*right[:2], "disabled"]
    elif case == "layout-mirror":
        scale = int(left[6])
        if not 500 <= scale <= 4000:
            raise RuntimeError("S21 mirror fixture has an unsupported native scale")

        def protected_mode_fits(mode: tuple[int, int, int]) -> bool:
            width, height, _ = mode
            logical_width = (width * 1000 + scale // 2) // scale
            logical_height = (height * 1000 + scale // 2) // scale
            return (
                width * height <= MAX_PROTECTED_FRAME_PIXELS
                and 0 < logical_width <= MAX_PROTECTED_OWNER_AXIS
                and 0 < logical_height <= MAX_PROTECTED_OWNER_AXIS
                and logical_width * logical_height <= MAX_PROTECTED_FRAME_PIXELS
            )

        common = [
            mode
            for mode in set(output_modes(snapshot, 0)) & set(output_modes(snapshot, 1))
            if protected_mode_fits(mode)
        ]
        if not common:
            raise RuntimeError(
                "S21 mirror fixture lacks a shared protected native mode"
            )
        width, height, refresh = map(int, left[3:6])
        selected = min(
            common,
            key=lambda mode: (
                abs(mode[0] - width) + abs(mode[1] - height),
                abs(mode[2] - refresh),
                mode,
            ),
        )
        left[3:6] = [str(value) for value in selected]
        right[3:11] = [*left[3:10], ",".join(left[:2])]
    elif case == "layout-scale":
        right[6] = "1250" if right[6] == "1000" else "1000"
    elif case == "layout-transform":
        right[7] = "2" if right[7] == "0" else "0"
    else:
        raise RuntimeError("S21 layout variant is unsupported")
    target = ";".join(["LNDL:1", resource, ":".join(left), ":".join(right), ""])
    return "LNDI:1;" + snapshot["lock_resource"] + ";" + snapshot["layout"] + target


def verify_variant_readback(
    case: str,
    before: dict,
    applied: dict,
    terminal: dict,
    native_before: dict,
    native_applied: dict,
    native_terminal: dict,
    intent: str,
) -> None:
    for first, second in ((before, applied), (applied, terminal)):
        require_ordered_samples(first, second)
    original_routes = routed_modes(before)
    if original_routes != routed_modes(terminal):
        raise RuntimeError(
            "S21 layout variant did not independently restore both KMS routes"
        )
    if any(
        readback.get("execution_authority") != "none"
        or readback.get("lock_resource") != native_before["lock_resource"]
        for readback in (native_applied, native_terminal)
    ):
        raise RuntimeError(
            "S21 layout variant readback changed the login owner lifetime"
        )
    for readback, sample in ((native_applied, applied), (native_terminal, terminal)):
        observed = int(readback["observed_at_unix_ms"]) * 1_000_000
        validity = int(readback["valid_for_ms"])
        if (
            not 0 < validity <= 2000
            or not 0 <= observed - sample["sampled_unix_ns"] < 2_000_000_000
        ):
            raise RuntimeError(
                "S21 native layout variant and KMS were not sampled within their original window"
            )
    target = "LNDL:1;" + intent.rsplit("LNDL:1;", 1)[1]
    if (
        native_applied.get("layout") != target
        or native_terminal.get("layout") != native_before["layout"]
    ):
        raise RuntimeError(
            "S21 layout variant changed or restored another native layout"
        )
    if case == "layout-disable":
        # The two fixture heads start with distinct modes. Join the intended
        # surviving output to its kernel connector by baseline dimensions,
        # since Control's output order need not match physical connector order.
        _, rows = enabled_output_rows(native_before, before["boot_id"])
        expected = [tuple(map(int, row[2:4])) for row in rows]
        observed = dimensions(before)
        if expected[0] == expected[1] or sorted(expected) != sorted(observed):
            raise RuntimeError(
                "S21 output-disable baseline cannot identify both KMS connectors"
            )
        survivor = observed.index(expected[0])
        routes = routed_modes(applied)
        detached = routes[1 - survivor]
        if (
            routes[survivor] != original_routes[survivor]
            or detached["crtc_id"] != 0
            or detached["mode"] is not None
        ):
            raise RuntimeError(
                "S21 output-disable did not detach the requested KMS connector"
            )
    elif case == "layout-mirror":
        width, height = map(int, target.split(";")[2].split(":")[3:5])
        if dimensions(applied) != ((width, height), (width, height)):
            raise RuntimeError("S21 mirror did not use the exact shared KMS mode")
    elif routed_modes(applied) != original_routes:
        raise RuntimeError("S21 scale or transform changed a KMS route or mode")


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
            "mode": (
                {k: v for k, v in route["mode"].items() if k != "framebuffer_id"}
                if route["mode"] is not None
                else None
            ),
        }
        for route in sample["scanouts"]
    ]


def compare_pending_sample(before: dict, applied: dict, expected: tuple) -> None:
    require_ordered_samples(before, applied)
    start, pending = map(dimensions, (before, applied))
    if (
        sorted(pending) != sorted(expected)
        or sum(a != b for a, b in zip(start, pending, strict=True)) != 1
    ):
        raise RuntimeError(
            "S21 actual KMS did not perform the single intended mode change"
        )


def observe_after_expiry(observe, previous: dict, expires: int) -> dict:
    current = observe()
    require_ordered_samples(previous, current)
    remaining = expires * 1_000_000 - current["sampled_unix_ns"]
    if remaining > 0:
        time.sleep(remaining / 1_000_000_000 + 0.8)
    terminal = observe()
    require_ordered_samples(current, terminal)
    return terminal


def compare_samples(
    before: dict, applied: dict, terminal: dict, expected: tuple, keep: bool
) -> None:
    compare_pending_sample(before, applied, expected)
    chosen = applied if keep else before
    require_ordered_samples(applied, terminal)
    if dimensions(terminal) != dimensions(chosen):
        raise RuntimeError("S21 terminal actual KMS differs from the intended modes")
    require_same_routed_modes(chosen, terminal)


def verify_pending_hotplug(
    drm, applied: dict, terminal: dict, pending: dict, evidence: dict
) -> None:
    if not isinstance(evidence, dict) or set(evidence) != {
        "disconnect",
        "reconnect",
        "reconnected",
        "reconnected_status",
        "keep_refusal",
    }:
        raise RuntimeError("S21 pending hotplug lacks the two connector transitions")
    if evidence["keep_refusal"] != HOTPLUG_KEEP_REFUSAL:
        raise RuntimeError("S21 pending hotplug lacks the native Keep refusal")
    source, boot = applied["source_sha"], applied["boot_id"]
    previous = applied
    for action, old, new, scanout in (
        ("disconnect", "connected", "disconnected", terminal),
        ("reconnect", "disconnected", "connected", evidence["reconnected"]),
    ):
        transition = evidence[action]
        if not isinstance(transition, dict) or set(transition) != {"before", "after"}:
            raise RuntimeError("S21 pending hotplug transition has another scope")
        start, end = transition["before"], transition["after"]
        drm._verify_samples([start, end], source, boot, (old, new))
        drm.verify_scanout(scanout, source, boot)
        for earlier, later in ((previous, start), (end, scanout)):
            require_ordered_samples(earlier, later)
        if scanout["scanouts"][0]["mode"] is None or (
            new == "disconnected" and scanout["scanouts"][1]["mode"] is not None
        ):
            raise RuntimeError(
                "S21 hotplug lost the primary or retained the missing scanout"
            )
        previous = scanout
    status = evidence["reconnected_status"]
    operation = pending["request_id"].removeprefix("request:v010:display-layout:")
    validate_receipt(status, operation, pending["resource"], "indeterminate")
    if (
        status["transaction_id"] != pending["transaction_id"]
        or status["confirmation_expires_at_unix_ms"]
        != pending["confirmation_expires_at_unix_ms"]
    ):
        raise RuntimeError("S21 reconnect changed the retained transaction or deadline")


def receipt(
    native, raw: bytes, operation: str, resource: str, state: str
) -> dict[str, str]:
    return validate_receipt(native.fields(raw), operation, resource, state)


DISPLAY_RECEIPT_STATES = frozenset(
    (
        "not-dispatched",
        "indeterminate",
        "awaiting-confirmation",
        "confirmed",
        "restored",
    )
)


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
        or re.fullmatch(r"[0-9]{1,20}", value["confirmation_expires_at_unix_ms"])
        is None
        or value["current_native_layout"] != "not-queried"
    ):
        raise RuntimeError("S21 display receipt identity or schema refused")
    observed_state = value["display_layout_state"]
    if observed_state != state:
        category = (
            observed_state if observed_state in DISPLAY_RECEIPT_STATES else "unknown"
        )
        raise RuntimeError(f"S21 display receipt phase refused ({category})")
    return value


def verify_late_keep(terminal: dict, after: dict, restored: dict, late: dict) -> None:
    require_ordered_samples(terminal, after)
    if late != restored or routed_modes(terminal) != routed_modes(after):
        raise RuntimeError("S21 late Keep changed a restored layout or its receipt")


def denied_layout_intents(
    snapshot: dict[str, str], resource: str, positive: str
) -> dict[str, str]:
    original = snapshot["layout"].split(";")
    generation = resource.rsplit(":", 1)
    next_generation = int(generation[-1]) + 1
    if not 0 < next_generation < 2**64 - 1:
        raise RuntimeError("S21 fixture has no distinct topology generation")
    foreign = generation[0] + ":" + str(next_generation)
    disabled = [row.split(":", 2)[:2] for row in original[2:4]]
    off = ";".join(
        ["LNDL:1", resource, *(":".join([*row, "disabled"]) for row in disabled), ""]
    )
    return {
        "foreign-generation": positive.replace(
            ";" + resource + ";", ";" + foreign + ";"
        ),
        "disable-last-visible-output": "LNDI:1;"
        + snapshot["lock_resource"]
        + ";"
        + snapshot["layout"]
        + off,
    }


def request_layout_denial(guest, intent: str, purpose: str) -> str:
    # Call Authority1 directly so a client-side parser cannot supply denial evidence.
    wire = guest.run(
        shlex.join(
            [
                "/usr/bin/busctl",
                "--system",
                "--auto-start=no",
                "--timeout=3s",
                "call",
                "org.linura.Authority1",
                "/org/linura/Authority1",
                "org.linura.Authority1",
                "BeginDisplayLayout",
                "sss",
                secrets.token_hex(32),
                intent,
                "Exact-source S21 denial qualification",
            ]
        ),
        expect_failure=True,
        expected_failure_text=DENIALS[purpose],
    )
    if wire:
        raise RuntimeError("S21 denied layout returned a success payload")
    return purpose


def verify_dpms_denial(before: dict, evidence: dict) -> None:
    if not isinstance(evidence, dict) or set(evidence) != {"off", "denied", "on"}:
        raise RuntimeError(
            "S21 DPMS denial requires independent off and on observations"
        )
    off, denied, on = (evidence[stage] for stage in ("off", "denied", "on"))
    require_ordered_samples(before, off)
    require_same_routed_modes(off, denied)
    require_ordered_samples(denied, on)
    if any(row["mode"] is not None for row in off["scanouts"]):
        raise RuntimeError(
            "S21 DPMS denial did not exercise actual powered output loss"
        )
    require_same_routed_modes(before, on)


def dpms_denial(guest, observe, retained: dict, lock: str, material: str) -> dict:
    uid = lock.split(":")[3]
    if re.fullmatch(r"[1-9][0-9]{0,9}", uid) is None:
        raise RuntimeError("S21 DPMS fixture lacks the pinned local login")
    dispatch = (
        f"XDG_RUNTIME_DIR=/run/user/{uid} /usr/bin/timeout --kill-after=1s 2s "
        "/usr/bin/hyprctl -i 0 dispatch dpms "
    )

    def set_power(state: str) -> None:
        if guest.run(dispatch + state).strip() != b"ok":
            raise RuntimeError("S21 DPMS fixture change was not acknowledged")

    def sample_power(powered: bool, deadline: float) -> dict:
        while time.monotonic() < deadline:
            sample = observe(deadline)
            require_ordered_samples(retained, sample)
            if all((row["mode"] is not None) == powered for row in sample["scanouts"]):
                return sample
            time.sleep(0.01)
        raise RuntimeError(
            "S21 DPMS power transition lacked timely independent KMS proof"
        )

    try:
        deadline = time.monotonic() + 2
        set_power("off")
        off = sample_power(False, deadline)
        request_layout_denial(guest, material, "dpms-loss")
        denied = observe()
    finally:
        deadline = time.monotonic() + 2
        set_power("on")
    evidence = {"off": off, "denied": denied, "on": sample_power(True, deadline)}
    verify_dpms_denial(retained, evidence)
    return evidence


def require_same_routed_modes(before: dict, after: dict) -> None:
    require_ordered_samples(before, after)
    if routed_modes(before) != routed_modes(after):
        raise RuntimeError(
            "S21 observation changed an independent KMS route outside the layout effect"
        )


def approve_two_output_review(
    guest, native, lock_resource: str, protected_input, response: str, pages: int = 5
) -> None:
    # Keep one original allowance for observing the pages and authenticating.
    # An unchanged page never authorizes a duplicate physical keypress.
    deadline = time.monotonic() + pages * 0.75 + 15
    expected_owner = None

    def observe_review(phase: str, remaining: float) -> dict:
        nonlocal expected_owner
        report = native.validate_assistive_report(
            guest.run(native.ASSISTIVE_COMMAND + phase, budget=remaining),
            lock_resource,
            phase,
        )
        owner = (report["native_owner_pid"], report["native_owner_start_ticks"])
        if expected_owner is not None and owner != expected_owner:
            raise RuntimeError("native assistive owner changed across the probe")
        expected_owner = owner
        return report

    expected = 1
    while expected <= pages:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("S21 protected review exceeded the interaction deadline")
        report = observe_review("display-review", remaining)
        index, count = native.validate_display_page(report["native_display_page"])
        if time.monotonic() >= deadline:
            raise RuntimeError("S21 protected review exceeded the interaction deadline")
        if count != pages or index not in (expected - 1, expected):
            raise RuntimeError("S21 protected review observations changed sequence")
        if index == expected - 1:
            time.sleep(0.05)
            continue
        print(f"S21 protected review page {index}/{count}", file=sys.stderr, flush=True)
        protected_input.key("ret")
        expected += 1
    owner_uid = int(lock_resource.split(":")[3])
    choices: set[int] = set()
    previous = None
    selected = False
    while (remaining := deadline - time.monotonic()) > 0:
        report = observe_review("display-prompt", remaining)
        prompt = native.validate_power_prompt(report["native_prompt"])
        if time.monotonic() >= deadline:
            break
        if prompt["kind"] == "response":
            if prompt["uid"] != owner_uid or (choices and not selected):
                raise RuntimeError("S21 protected response is for a different identity")
            print("S21 protected response prompt present", file=sys.stderr, flush=True)
            protected_input.response(response)
            return
        if prompt == previous:
            time.sleep(0.05)
            continue
        if (
            selected
            or prompt["index"] != len(choices) + 1
            or prompt["uid"] in choices
            or (previous is not None and prompt["count"] != previous["count"])
        ):
            raise RuntimeError("S21 protected administrator selection changed")
        previous = prompt
        choices.add(prompt["uid"])
        if prompt["uid"] == owner_uid:
            selected = True
            protected_input.key("ret")
        elif len(choices) < prompt["count"]:
            protected_input.key("down")
        else:
            raise RuntimeError("S21 protected administrator selection excludes owner")
    raise RuntimeError("S21 protected response exceeded the interaction deadline")


def approve_layout_decision(
    guest, native, lock_resource: str, protected_input, deadline: float
) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("S21 decision expired before protected input was ready")
    report = native.validate_assistive_report(
        guest.run(native.ASSISTIVE_COMMAND + "display-review", budget=remaining),
        lock_resource,
        "display-review",
    )
    if (
        native.validate_display_page(report["native_display_page"]) != (1, 1)
        or time.monotonic() >= deadline
    ):
        raise RuntimeError(
            "S21 decision did not present its protected choice within the original window"
        )
    protected_input.key("ret")


def wait_for_revert_completion(
    guest,
    native,
    reply: bytes,
    pending: dict[str, str],
    operation: str,
    deadline: float,
) -> bytes:
    # A Revert request can return while its compensating modeset is waiting for
    # new hardware presentation. Only status may follow it. Under no condition
    # does the runner repeat the native decision or extend the original window.
    while True:
        value = native.fields(reply)
        state = (
            "restored"
            if value.get("display_layout_state") == "restored"
            else "indeterminate"
        )
        validate_receipt(value, operation, pending["resource"], state)
        if (
            value["transaction_id"] != pending["transaction_id"]
            or value["confirmation_expires_at_unix_ms"]
            != pending["confirmation_expires_at_unix_ms"]
        ):
            raise RuntimeError("S21 revert status changed the original attempt binding")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("S21 revert did not settle inside its original window")
        if state == "restored":
            return reply
        time.sleep(min(0.05, remaining))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("S21 revert did not settle inside its original window")
        reply = guest.run(
            CLIENT + "display-layout-status " + pending["request_id"], budget=remaining
        )


def qualification_step(
    guest,
    native,
    step: str,
    request: str,
    operation: str = "",
    interaction=None,
    refusal: bytes | None = None,
    *,
    deadline: float | None = None,
) -> str:
    print(f"S21 qualification continuation {step}", file=sys.stderr, flush=True)
    wire = guest.run(
        shlex.join(
            [
                "/usr/bin/busctl",
                "--system",
                "--auto-start=no",
                "--json=short",
                "--timeout=65s",
                "call",
                "org.linura.Authority1",
                "/org/linura/S21Qualification1",
                "org.linura.S21Qualification1",
                "Step",
                "sss",
                step,
                request,
                operation,
            ]
        ),
        interaction,
        expect_failure=refusal is not None,
        expected_failure_text=refusal,
        **({"budget": deadline - time.monotonic()} if deadline is not None else {}),
    )
    if refusal is not None:
        if wire:
            raise RuntimeError(
                "S21 refused continuation unexpectedly returned a payload"
            )
        return request
    result = json.loads(wire, object_pairs_hook=native.unique_object)
    begin_prefix = {
        "begin-original-restoration": "request:v010:display-restoration:",
        "begin-original-finalization": "request:v010:display-finalization:",
        "begin-ordinary-release": "request:v010:display-ordinary-release:",
        "begin-predecessor-retirement": "request:v010:display-kept-predecessor-retirement:",
    }
    expected = begin_prefix[step] + operation if operation else request
    if result != {"type": "ss", "data": [expected, step]}:
        raise RuntimeError(
            "S21 continuation acknowledgement has another request or purpose"
        )
    return expected


@contextmanager
def release_transport(args, native, drm, console, identity):
    # Authenticate before preparation starts the shared two-second window.
    # Each step still makes its own bus call and fresh independent KMS read.
    with (
        drm.ordinary_ssh(args) as transport,
        drm._scanout_observer(args, transport) as scanout,
    ):

        def require_original_guest():
            if console._process_identity(args.qemu_pid) != identity:
                raise RuntimeError("S21 QEMU lifetime changed during display release")

        def observe(*, after=None):
            report = scanout() if after is None else scanout(after=after)
            require_original_guest()
            return report

        require_original_guest()
        guest = native.Guest(args.ssh_identity)
        guest.ssh = transport
        yield guest, observe


def ordinary_release(
    guest,
    native,
    observe,
    retained: dict,
    original_request: str,
    lock_resource: str,
    protected_input,
    response: str,
    *,
    case: str,
    timing: bool,
) -> dict:
    restart_at = ORDINARY_RESTART_POINTS.get(case)
    operation = secrets.token_hex(32)
    receipts = []
    request = original_request
    previous = retained
    control = {}

    def history() -> dict:
        scope = (
            "ordinary-final-history"
            if restart_at == "retire-final"
            else "ordinary-current-history"
        )
        return json.loads(
            guest.run(f"{ARCHIVE_OBSERVER} {scope}"),
            object_pairs_hook=native.unique_object,
        )

    steps = ORDINARY_RELEASE_STEPS
    if restart_at == "commit-current":
        steps = ORDINARY_CURRENT_RECOVERY_STEPS
    elif case in KEPT_REPLACEMENT_CASES:
        steps = KEPT_RELEASE_STEPS
    for step in steps:
        first = step == ORDINARY_RELEASE_STEPS[0]
        request = qualification_step(
            guest,
            native,
            step,
            request,
            operation if first else "",
            (
                lambda: approve_two_output_review(
                    guest, native, lock_resource, protected_input, response, pages=6
                )
            )
            if first
            else None,
        )
        if step == "complete-ordinary":
            # Native presentation has moved to current while typing is
            # quarantined. Retirement itself must independently see the
            # fresh physical Escape and drained input.
            protected_input.key("esc")
        started = time.monotonic_ns()
        after = observe()
        require_same_routed_modes(previous, after)
        if step == "complete-ordinary" and timing:
            print(
                "S21 ordinary completion correlated with independent scanout",
                file=sys.stderr,
                flush=True,
            )
        if first and timing:
            elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
            print(
                f"S21 runner timing {elapsed_ms} ms ordinary-interstage-kms",
                file=sys.stderr,
                flush=True,
            )
        receipts.append({"stage": step, "request": request, "after": after})
        previous = after
        if step == restart_at:
            control["original"] = history()
            control["service"] = json.loads(
                guest.run(REPLACE_SERVICE + " control"),
                object_pairs_hook=native.unique_object,
            )
            control["scanout"] = observe()
            if restart_at == "retire-final":
                qualification_step(
                    guest, native, step, request, refusal=ORDINARY_REPLAY_REFUSAL
                )
        if restart_at == "commit-current" and step == "verify-current":
            # The replacement can verify the exact spent state. It has no
            # live review for redelivery or for an additional native effect.
            for denied in ("commit-current", "retire-final"):
                qualification_step(
                    guest,
                    native,
                    denied,
                    request,
                    refusal=ORDINARY_REPLAY_REFUSAL,
                )
            control["reconciled"] = history()
        if restart_at == "retire-final" and step == "complete-released":
            control["reconciled"] = history()
    return {"operation": operation, "steps": receipts, "control_replacement": control}


def require_replacement_lock(previous: str, current: str, login: dict) -> None:
    old, new = previous.split(":"), current.split(":")
    if (
        len(old) != 8
        or len(new) != 8
        or old[:4] != new[:4]
        or old[4] == new[4]
        or old[6] == new[6]
        or new[3:6] != [str(login["uid"]), login["id"], str(login["monotonic_usec"])]
    ):
        raise RuntimeError("S21 replacement lacks its own login and owner lifetime")


def check_replacement_startup(guest, native, previous: str, remaining: float) -> None:
    # MainPID=0 is reported as supervision=process both before Type=exec
    # startup and after a terminal service failure. A failed predecessor can
    # still be replaced. A failed new invocation is never a readiness race.
    # Supervisor state can only stop this wait. It cannot attest an endpoint.
    native.lock_resource(previous)
    lock = previous.split(":")
    uid, prior = lock[3], lock[6]
    service = native.fields(
        guest.run(
            f"/usr/bin/systemctl show linura-security-owner@{uid}.service "
            "--no-pager --all --property=ActiveState,InvocationID",
            budget=min(2, remaining),
        )
    )
    if set(service) != {"ActiveState", "InvocationID"}:
        raise RuntimeError("S21 replacement owner supervision is malformed")
    state, invocation = service["ActiveState"], service["InvocationID"]
    if state not in {"active", "inactive", "activating", "deactivating", "failed"} or (
        invocation and re.fullmatch(r"[0-9a-f]{32}", invocation) is None
    ):
        raise RuntimeError("S21 replacement owner supervision is malformed")
    if state in {"active", "failed"} and invocation in {"", "0" * 32}:
        raise RuntimeError("S21 replacement owner supervision is malformed")
    if state == "failed" and invocation != prior.replace("-", ""):
        raise RuntimeError("S21 replacement owner failed during handover")


def replacement_snapshot(guest, native, previous: str, login: dict) -> dict[str, str]:
    # A Type=exec owner may be running before its D-Bus object is exported.
    # Only absence during setup is transient. Never repeat a display probe,
    # an effect, or a successful lock read, even if it named the old owner.
    deadline = time.monotonic() + 10
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            wire = guest.run(CLIENT + "own-session-lock", budget=min(2, remaining))
        except native.NativeOwnerStarting:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(
                    "S21 replacement owner endpoint did not become available"
                ) from None
            check_replacement_startup(guest, native, previous, remaining)
            continue
        owner = native.fields(wire)
        if time.monotonic() >= deadline or set(owner) != {"resource"}:
            raise RuntimeError("S21 replacement owner response is late or malformed")
        lock = owner["resource"]
        native.lock_resource(lock)
        require_replacement_lock(previous, lock, login)
        break
    else:
        raise RuntimeError("S21 replacement owner endpoint did not become available")
    snapshot = native.fields(guest.run(CLIENT + "own-display-snapshot"))
    if snapshot.get("lock_resource") != lock:
        raise RuntimeError("S21 replacement owner changed before display observation")
    return snapshot


def verify_service_replacement(
    value: dict,
    source: str,
    boot: str,
    locks: tuple[str, str] | None = None,
    seats: tuple[str, str] = ("seat0", "seat0"),
) -> None:
    fields = {"source_sha", "boot_id", "before", "after"}
    if locks is not None:
        fields.add("login")
    if (
        set(value) != fields
        or value["source_sha"] != source
        or value["boot_id"] != boot
    ):
        raise RuntimeError("S21 service replacement differs from its guest")
    for service in (value["before"], value["after"]):
        if (
            set(service) != {"invocation", "pid"}
            or re.fullmatch(r"[0-9a-f]{32}", service["invocation"]) is None
            or int(service["invocation"], 16) == 0
            or type(service["pid"]) is not int
            or not 1 < service["pid"] < 2**31
        ):
            raise RuntimeError("S21 replaced service identity is unsupported")
    if any(
        value["before"][field] == value["after"][field]
        for field in ("invocation", "pid")
    ):
        raise RuntimeError("S21 replaced service did not change lifetimes")
    if locks is None:
        return
    logins = value["login"]
    if not isinstance(logins, dict) or set(logins) != {"before", "after"}:
        raise RuntimeError("S21 compositor replacement lacks both native logins")
    native = sibling("qualify-native-auth")
    for phase, lock, seat in zip(("before", "after"), locks, seats, strict=True):
        native.lock_resource(lock)
        login = logins[phase]
        if (
            lock.split(":")[2] != boot
            or not isinstance(login, dict)
            or set(login) != {"id", "uid", "pid", "seat", "monotonic_usec"}
            or login["seat"] != seat
            or type(login["uid"]) is not int
            or type(login["pid"]) is not int
            or type(login["monotonic_usec"]) is not int
            or login["pid"] != value[phase]["pid"]
            or [str(login["uid"]), login["id"], str(login["monotonic_usec"])]
            != lock.split(":")[3:6]
        ):
            raise RuntimeError("S21 compositor process does not own the observed login")
    if logins["before"]["monotonic_usec"] >= logins["after"]["monotonic_usec"]:
        raise RuntimeError("S21 compositor process retained a previous login lifetime")
    require_replacement_lock(*locks, logins["after"])


def validate_runtime_binding(
    value: object, source: str, boot: str, bootstrap: dict
) -> dict:
    if (
        not isinstance(value, dict)
        or set(value) != {"source_sha", "boot_id", "services", "observer_sha256"}
        or value["source_sha"] != source
        or value["boot_id"] != boot
        or not isinstance(value["observer_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", value["observer_sha256"]) is None
        or value["observer_sha256"] == "0" * 64
        or not isinstance(value["services"], dict)
        or set(value["services"]) != {"authority", "executor", "protection", "owner"}
    ):
        raise RuntimeError(
            "S21 running authority, owner and executor evidence is incomplete"
        )
    pids = set()
    roles = value["services"]
    for role in roles.values():
        if (
            not isinstance(role, dict)
            or set(role) != {"pid", "invocation", "sha256"}
            or type(role["pid"]) is not int
            or not 1 < role["pid"] < 2**31
            or not isinstance(role["invocation"], str)
            or re.fullmatch(r"[0-9a-f]{32}", role["invocation"]) is None
            or role["invocation"] == "0" * 32
            or not isinstance(role["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", role["sha256"]) is None
            or role["sha256"] == "0" * 64
        ):
            raise RuntimeError("S21 supervised binary evidence has another scope")
        pids.add(role["pid"])
    if len(pids) != 4 or roles["executor"]["sha256"] != roles["protection"]["sha256"]:
        raise RuntimeError("S21 case substituted the pinned executor roles")
    if roles["owner"]["pid"] != bootstrap["native_owner_pid"] or roles["owner"][
        "invocation"
    ] != bootstrap["lock_resource"].split(":")[6].replace("-", ""):
        raise RuntimeError("S21 runtime owner differs from the attested lock")
    return roles


def verify_original_service(replacement: dict, original: dict) -> None:
    if replacement["before"] != {key: original[key] for key in ("pid", "invocation")}:
        raise RuntimeError(
            "S21 service replacement targeted another supervised invocation"
        )


def verify_original_restoration(
    drm,
    evidence: dict,
    bootstrap: dict,
    baseline: dict,
    interrupted: dict,
    restart: bool,
) -> None:
    if not isinstance(evidence, dict) or set(evidence) != {
        "service",
        "client_snapshot",
        "operation",
        "steps",
        "control_replacement",
        "finalization",
    }:
        raise RuntimeError(
            "S21 compositor restoration lacks replacement or protected evidence"
        )
    source, boot = baseline["source_sha"], baseline["boot_id"]
    current = evidence["client_snapshot"]
    parts, rows = enabled_output_rows(current, boot)
    resource = parts[1]
    current_modes = [tuple(map(int, row[2:4])) for row in rows]
    lock = current["lock_resource"]
    original_lock = bootstrap["lock_resource"]
    verify_service_replacement(evidence["service"], source, boot, (original_lock, lock))
    if evidence["service"]["before"]["pid"] != bootstrap["compositor_pid"]:
        raise RuntimeError("S21 compositor loss did not affect the original candidate")
    if (
        lock == original_lock
        or lock.split(":")[3] != original_lock.split(":")[3]
        or sorted(dimensions(interrupted)) != sorted(current_modes)
        or resource.split(":")[4:6] == original_lock.split(":")[4:6]
    ):
        raise RuntimeError("S21 restoration lacks a distinct current protected login")
    operation = evidence["operation"]
    if (
        not isinstance(operation, str)
        or re.fullmatch(r"[0-9a-f]{64}", operation) is None
    ):
        raise RuntimeError("S21 restoration operation identity is unsupported")
    records = evidence["steps"]
    if not isinstance(records, list) or len(records) != len(ORIGINAL_RESTORATION_STEPS):
        raise RuntimeError("S21 restoration continuation sequence is incomplete")
    previous = interrupted
    for step, entry in zip(ORIGINAL_RESTORATION_STEPS, records, strict=True):
        if (
            not isinstance(entry, dict)
            or set(entry) != {"stage", "request", "after"}
            or entry["stage"] != step
            or entry["request"] != "request:v010:display-restoration:" + operation
        ):
            raise RuntimeError("S21 restoration acknowledged another transaction")
        current_sample = entry["after"]
        drm.verify_scanout(current_sample, source, boot)
        require_ordered_samples(previous, current_sample)
        require_same_routed_modes(baseline, current_sample)
        previous = current_sample
    control = evidence["control_replacement"]
    if restart:
        verify_control_restart(
            drm,
            control,
            records[0]["after"],
            records[-1]["after"],
            "restoration_sha256",
        )
    elif control != {}:
        raise RuntimeError("S21 case contains an unrelated Control replacement")
    if restart:
        verify_original_service(
            control["service"],
            bootstrap["s21_runtime_binding"]["services"]["authority"],
        )
    finalization = evidence["finalization"]
    if restart:
        if finalization != {}:
            raise RuntimeError("S21 restored history recreated a retired native review")
        return
    if (
        not isinstance(finalization, dict)
        or set(finalization) != {"operation", "steps"}
        or not isinstance(finalization["operation"], str)
        or re.fullmatch(r"[0-9a-f]{64}", finalization["operation"]) is None
        or finalization["operation"] == operation
        or not isinstance(finalization["steps"], list)
        or len(finalization["steps"]) != len(ORIGINAL_FINALIZATION_STEPS)
    ):
        raise RuntimeError("S21 verified restoration lacks an exact terminal sequence")
    request = "request:v010:display-finalization:" + finalization["operation"]
    for step, entry in zip(
        ORIGINAL_FINALIZATION_STEPS, finalization["steps"], strict=True
    ):
        if (
            not isinstance(entry, dict)
            or set(entry) != {"stage", "request", "after"}
            or entry["stage"] != step
            or entry["request"] != request
        ):
            raise RuntimeError("S21 finalization acknowledged another terminal request")
        sample = entry["after"]
        drm.verify_scanout(sample, source, boot)
        require_same_routed_modes(previous, sample)
        previous = sample


def verify_control_restart(
    drm, control: dict, before: dict, after: dict, record_hash: str
) -> None:
    if not isinstance(control, dict) or set(control) != {
        "service",
        "scanout",
        "original",
        "reconciled",
    }:
        raise RuntimeError(
            "S21 Control restart lacks independent checkpoint observations"
        )
    source, boot = before["source_sha"], before["boot_id"]
    verify_service_replacement(control["service"], source, boot)
    sample = control["scanout"]
    drm.verify_scanout(sample, source, boot)
    require_same_routed_modes(before, sample)
    require_same_routed_modes(sample, after)
    semantic = {}
    clocks = ("sampled_unix_ns", "sampled_boot_ns")
    released_metadata = record_hash == "final_retirement_sha256"
    for phase in ("original", "reconciled"):
        row = control[phase]
        previous = before if phase == "original" else after
        if (
            not isinstance(row, dict)
            or set(row)
            != {
                "source_sha",
                "boot_id",
                *clocks,
                "record_count",
                "inventory_sha256",
                record_hash,
            }
            | ({"released_sha256"} if released_metadata else set())
            or row["source_sha"] != source
            or row["boot_id"] != boot
            or any(
                type(row[key]) is not int or row[key] <= previous[key] for key in clocks
            )
            or (phase == "original" and any(row[key] >= sample[key] for key in clocks))
            or type(row["record_count"]) is not int
            or not 2 <= row["record_count"] <= 256
            or any(
                not isinstance(row[key], str)
                or re.fullmatch(r"[0-9a-f]{64}", row[key]) is None
                for key in ("inventory_sha256", record_hash)
            )
        ):
            raise RuntimeError(
                "S21 Control restart lacks the exact durable Root records"
            )
        if released_metadata:
            released = row["released_sha256"]
            if (phase == "original" and released is not None) or (
                phase == "reconciled"
                and (
                    not isinstance(released, str)
                    or re.fullmatch(r"[0-9a-f]{64}", released) is None
                    or released == row[record_hash]
                )
            ):
                raise RuntimeError(
                    "S21 replacement Control did not finish exact release metadata"
                )
        core = {
            key: value
            for key, value in row.items()
            if key not in (*clocks, "released_sha256")
        }
        if phase == "reconciled" and core != semantic:
            raise RuntimeError(
                "S21 reconciliation changed durable native state after Control loss"
            )
        semantic = core


def verify_owner_loss(evidence: dict, bootstrap: dict, source: str, boot: str) -> str:
    if not isinstance(evidence, dict) or set(evidence) != {
        "service",
        "lock",
        "pre_confirmation",
    }:
        raise RuntimeError("S21 native owner loss lacks its replacement lock evidence")
    verify_service_replacement(evidence["service"], source, boot)
    if evidence["service"]["before"]["pid"] != bootstrap["native_owner_pid"]:
        raise RuntimeError("S21 native owner loss targeted another process")
    original = bootstrap["lock_resource"].split(":")
    replacement = evidence["lock"].split(":")
    if (
        len(replacement) != len(original)
        or replacement[:6] != original[:6]
        or original[6].replace("-", "") != evidence["service"]["before"]["invocation"]
        or replacement[6].replace("-", "") != evidence["service"]["after"]["invocation"]
        or re.fullmatch(POSITIVE, replacement[7]) is None
    ):
        raise RuntimeError(
            "S21 native owner replacement reused or changed the protected login"
        )
    return evidence["lock"]


def power_sample(guest, native) -> dict:
    deadline = time.monotonic() + 2
    observation = json.loads(
        guest.run(
            "/usr/bin/busctl --system --auto-start=no --timeout=2s --json=short call "
            "org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ListInhibitors",
            budget=deadline - time.monotonic(),
        ),
        object_pairs_hook=native.unique_object,
    )
    cycles = guest.run(
        "/usr/bin/cat /sys/power/suspend_stats/success",
        budget=deadline - time.monotonic(),
    )
    if (
        observation.get("type") != "a(ssssuu)"
        or not isinstance(observation.get("data"), list)
        or len(observation["data"]) != 1
        or not isinstance(observation["data"][0], list)
        or len(observation["data"][0]) > 32
        or re.fullmatch(rb"(?:0|[1-9][0-9]{0,19})\n", cycles) is None
        or time.monotonic() >= deadline
    ):
        raise RuntimeError("S21 power evidence is missing or outside its deadline")
    fences = []
    for row in observation["data"][0]:
        if not isinstance(row, list) or len(row) != 6:
            raise RuntimeError("S21 logind inhibitor row is malformed")
        kind, who, reason, mode, uid, pid = row
        if isinstance(reason, str) and reason.startswith(
            "Display recovery checkpoint "
        ):
            scope = reason.removeprefix("Display recovery checkpoint ")
            if (
                # The pinned logind serializes the inhibition mask in its own
                # order, independently of the original Inhibit arguments.
                (kind, who, mode, uid) != ("shutdown:sleep", "Linura", "block", 0)
                or type(uid) is not int
                or type(pid) is not int
                or not 1 < pid < 2**31
                or re.fullmatch(r"[0-9a-f]{64}", scope) is None
            ):
                raise RuntimeError(
                    "S21 logind display power inhibitor has another scope"
                )
            fences.append({"scope": scope, "pid": pid})
    return {"cycles": int(cycles), "fences": fences}


def verify_power_conflict(evidence: dict, protection_pid: int) -> None:
    if not isinstance(evidence, dict) or set(evidence) != {
        "before",
        "pending",
        "terminal",
        "released",
        "concurrent_scanout",
    }:
        raise RuntimeError(
            "S21 power conflict lacks the required independent observations"
        )
    for phase in ("before", "pending", "terminal", "released"):
        value = evidence[phase]
        if (
            not isinstance(value, dict)
            or set(value) != {"cycles", "fences"}
            or type(value["cycles"]) is not int
            or not 0 <= value["cycles"] < 2**64
            or value["cycles"] != evidence["before"]["cycles"]
            or not isinstance(value["fences"], list)
            or len(value["fences"]) != int(phase in ("pending", "terminal"))
        ):
            raise RuntimeError("S21 pending display allowed a native power transition")
    pending = evidence["pending"]["fences"][0]
    if (
        not isinstance(pending, dict)
        or set(pending) != {"scope", "pid"}
        or type(pending["pid"]) is not int
        or not 1 < pending["pid"] < 2**31
        or pending["pid"] != protection_pid
        or not isinstance(pending["scope"], str)
        or re.fullmatch(r"[0-9a-f]{64}", pending["scope"]) is None
        or pending != evidence["terminal"]["fences"][0]
    ):
        raise RuntimeError("S21 power inhibition was lost before explicit release")


def observe_concurrent_scanout(observe, guest, protected_input) -> dict:
    opened = time.monotonic_ns()
    deadline = (opened + 2_000_000_000) / 1_000_000_000
    ready = threading.Barrier(3 + len(POWER_COMMANDS))

    def run_concurrently(action, start_after_requests=False) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("S21 power and focus conflict did not start in time")
        try:
            ready.wait(timeout=remaining)
        except threading.BrokenBarrierError:
            raise RuntimeError(
                "S21 power and focus conflict did not start together"
            ) from None
        if start_after_requests:
            # Give the four process launches a chance to enter flight before
            # the short, synchronous QMP call. Require real overlap below.
            time.sleep(0.025)
        start = time.monotonic_ns()
        value = action()
        return {"start": start, "complete": time.monotonic_ns(), "value": value}

    def request_refusal(purpose: str) -> str:
        command = POWER_COMMANDS[purpose]
        refusal = POWER_REFUSALS[purpose]
        try:
            wire = guest.run(
                f"{CLIENT}{command} {secrets.token_hex(32)} S21-display-power-conflict",
                expect_failure=True,
                expected_failure_text=refusal.encode("ascii"),
                budget=12,
            )
        except RuntimeError as error:
            raise RuntimeError(f"S21 concurrent {purpose} failed: {error}") from None
        if wire:
            raise RuntimeError(
                "S21 blocked lock or power transition returned a payload"
            )
        return refusal

    def physical_key() -> str:
        protected_input.key("tab")
        return "tab"

    with ThreadPoolExecutor(max_workers=ready.parties) as workers:
        reads = [
            workers.submit(run_concurrently, lambda: observe(deadline))
            for _ in range(2)
        ]
        actions = {"focus": workers.submit(run_concurrently, physical_key, True)}
        actions.update(
            {
                purpose: workers.submit(
                    run_concurrently, lambda purpose=purpose: request_refusal(purpose)
                )
                for purpose in POWER_COMMANDS
            }
        )
        return {
            "opened": opened,
            "reads": [reading.result() for reading in reads],
            "actions": {name: action.result() for name, action in actions.items()},
        }


def verify_concurrent_scanout(
    drm, interval: dict, pending: dict, terminal: dict
) -> None:
    if (
        not isinstance(interval, dict)
        or set(interval) != {"opened", "reads", "actions"}
        or type(interval["opened"]) is not int
        or interval["opened"] <= 0
        or not isinstance(interval["reads"], list)
        or len(interval["reads"]) != 2
        or not isinstance(interval["actions"], dict)
        or set(interval["actions"]) != {"focus", *POWER_COMMANDS}
    ):
        raise RuntimeError("S21 concurrent scanout lacks the original host interval")
    readings = interval["reads"]
    opened = interval["opened"]
    for row in readings:
        if (
            not isinstance(row, dict)
            or set(row) != {"start", "complete", "value"}
            or type(row["start"]) is not int
            or type(row["complete"]) is not int
            or not opened <= row["start"] < row["complete"] < opened + 2_000_000_000
        ):
            raise RuntimeError("S21 concurrent scanout exceeded the original deadline")
        report = row["value"]
        drm.verify_scanout(report, pending["source_sha"], pending["boot_id"])
        require_same_routed_modes(pending, report)
        require_ordered_samples(report, terminal)
    expected_actions = {"focus": "tab", **POWER_REFUSALS}
    for action, row in interval["actions"].items():
        if (
            not isinstance(row, dict)
            or set(row) != {"start", "complete", "value"}
            or type(row["start"]) is not int
            or type(row["complete"]) is not int
            or not opened <= row["start"] < opened + 2_000_000_000
            or not row["start"] < row["complete"] < opened + 12_000_000_000
            or row["value"] != expected_actions[action]
        ):
            raise RuntimeError("S21 concurrent action evidence differs")
    participants = [*readings, *interval["actions"].values()]
    if max(row["start"] for row in participants) >= min(
        row["complete"] for row in participants
    ):
        raise RuntimeError("S21 power and focus operations did not overlap scanout")
    if (
        readings[0]["value"]["sampled_boot_ns"]
        == readings[1]["value"]["sampled_boot_ns"]
    ):
        raise RuntimeError("S21 concurrent scanout reused the same guest sample")


def verify_journal_fault(evidence: dict, source: str, boot: str, case: str) -> None:
    if (
        not isinstance(evidence, dict)
        or set(evidence)
        != {
            "source_sha",
            "boot_id",
            "before",
            "faulted",
            "after",
            "initial_bytes",
            "checkpoint",
            "faulted_bytes",
            "fault_class",
            "cold_start_exit",
            "authority_owned",
        }
        or evidence["source_sha"] != source
        or evidence["boot_id"] != boot
        or evidence["authority_owned"] is not False
        or evidence["fault_class"] != "sqlite-cold-refusal"
        or evidence["checkpoint"] != "wal-truncated-before-fault"
        or type(evidence["cold_start_exit"]) is not int
        or evidence["cold_start_exit"] != 1
        or type(evidence["initial_bytes"]) is not int
        or not 4096 <= evidence["initial_bytes"] <= 8 * 1024 * 1024
        or type(evidence["faulted_bytes"]) is not int
        or evidence["faulted_bytes"]
        != (
            512 if JOURNAL_FAULTS[case] == "torn-journal" else evidence["initial_bytes"]
        )
        or any(
            not isinstance(evidence[key], str)
            or re.fullmatch(r"[0-9a-f]{64}", evidence[key]) is None
            for key in ("before", "faulted", "after")
        )
        or evidence["before"] == evidence["faulted"]
        or evidence["faulted"] != evidence["after"]
    ):
        raise RuntimeError(
            "S21 fault case does not prove cold refusal and preserved bytes"
        )


def fault_journal(guest, native, source: str, boot: str, case: str) -> dict:
    evidence = json.loads(
        guest.run(REPLACE_SERVICE + " " + JOURNAL_FAULTS[case]),
        object_pairs_hook=native.unique_object,
    )
    ownership = json.loads(
        guest.run(
            "/usr/bin/busctl --system --auto-start=no --timeout=2s --json=short call "
            "org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus "
            "NameHasOwner s org.linura.Authority1"
        ),
        object_pairs_hook=native.unique_object,
    )
    if ownership != {"type": "b", "data": [False]}:
        raise RuntimeError(
            "S21 Control bus name remained available after the cold fault"
        )
    evidence["authority_owned"] = ownership["data"][0]
    verify_journal_fault(evidence, source, boot, case)
    return evidence


def original_restoration(
    guest,
    native,
    observe,
    interrupted: dict,
    lock_resource: str,
    input_device,
    response: str,
    request: str,
    restart: bool,
) -> dict:
    operation = secrets.token_hex(32)
    original_request = request
    records = []
    control = {}

    def history() -> dict:
        return json.loads(
            guest.run(ARCHIVE_OBSERVER + " restoration-history"),
            object_pairs_hook=native.unique_object,
        )

    for step in ORIGINAL_RESTORATION_STEPS:
        begin = step == ORIGINAL_RESTORATION_STEPS[0]
        request = qualification_step(
            guest,
            native,
            step,
            request,
            operation if begin else "",
            (
                lambda: approve_two_output_review(
                    guest, native, lock_resource, input_device, response, pages=6
                )
            )
            if begin
            else None,
        )
        after = observe()
        require_ordered_samples(interrupted, after)
        records.append({"stage": step, "request": request, "after": after})
        interrupted = after
        if begin and restart:
            control["original"] = history()
            control["service"] = json.loads(
                guest.run(REPLACE_SERVICE + " control"),
                object_pairs_hook=native.unique_object,
            )
            control["scanout"] = observe()
            require_same_routed_modes(after, control["scanout"])
            replay = qualification_step(
                guest, native, step, original_request, operation
            )
            if replay != request:
                raise RuntimeError(
                    "S21 restarted restoration returned a different request"
                )
    if restart:
        control["reconciled"] = history()
    return {"operation": operation, "steps": records, "control_replacement": control}


def original_finalization(
    guest,
    native,
    observe,
    verified: dict,
    lock_resource: str,
    input_device,
    response: str,
) -> dict:
    operation = secrets.token_hex(32)
    request, previous = verified["request"], verified["after"]
    steps = []
    for step in ORIGINAL_FINALIZATION_STEPS:
        started = 0

        def advance(deadline=None, stage=step):
            nonlocal request, started
            begin = stage == ORIGINAL_FINALIZATION_STEPS[0]
            request = qualification_step(
                guest,
                native,
                stage,
                request,
                operation if begin else "",
                (
                    lambda: approve_two_output_review(
                        guest, native, lock_resource, input_device, response, pages=6
                    )
                )
                if begin
                else None,
                deadline=deadline,
            )
            started = time.monotonic_ns()
            if stage == "complete-original-handoff":
                input_device.key("esc")

        # These three reads share the original first-frame window. Start
        # only the interpreter early. Each scan still follows its own ACK.
        staged = step in (
            "prepare-original-retirement",
            "reserve-original-release",
            "spend-original-release",
        )
        if staged:
            sample = observe(after=advance)
        else:
            advance()
            sample = observe()
        require_same_routed_modes(previous, sample)
        if staged or step == "complete-original-release":
            elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
            phase = step.partition("-")[0] if staged else "final"
            print(
                f"S21 runner timing {elapsed_ms} ms original-{phase}-interstage-kms",
                file=sys.stderr,
                flush=True,
            )
        steps.append({"stage": step, "request": request, "after": sample})
        previous = sample
    return {"operation": operation, "steps": steps}


def verify_archive_sweep(
    before: dict, after: dict, prior_scanout: dict, final_scanout: dict
) -> None:
    verify_archive_order(before, after, prior_scanout, final_scanout)
    if (
        before["archived"] != {}
        or before["archive_sha256"] is not None
        or not after["archived"]
        or not isinstance(after["archive_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", after["archive_sha256"]) is None
        or set(after["active"]) & set(after["archived"])
        or before["active"] != {**after["active"], **after["archived"]}
        or before["inventory_sha256"] != after["inventory_sha256"]
        or before["retirement_markers"] != after["retirement_markers"]
    ):
        raise RuntimeError(
            "S21 archive sweep lost historical bytes or spent-state evidence"
        )


def verify_archive_order(
    before: dict, after: dict, prior_scanout: dict, final_scanout: dict
) -> None:
    digest = re.compile(r"[0-9a-f]{64}")
    prior = prior_scanout
    for report in (before, after):
        if (
            not isinstance(report, dict)
            or set(report)
            != {
                "source_sha",
                "boot_id",
                "sampled_unix_ns",
                "sampled_boot_ns",
                "active",
                "archived",
                "archive_sha256",
                "inventory_sha256",
                "retirement_markers",
            }
            or report["source_sha"] != prior_scanout["source_sha"]
            or report["boot_id"] != prior_scanout["boot_id"]
            or any(
                type(report[key]) is not int
                or not prior[key] < report[key] < final_scanout[key]
                for key in ("sampled_unix_ns", "sampled_boot_ns")
            )
            or not isinstance(report["inventory_sha256"], str)
            or digest.fullmatch(report["inventory_sha256"]) is None
        ):
            raise RuntimeError(
                "S21 archive observation differs from the guest or operation"
            )
        for field, minimum, maximum in (
            ("active", 1, 256),
            ("archived", 0, 16),
            ("retirement_markers", 2, 2),
        ):
            rows = report[field]
            if (
                not isinstance(rows, dict)
                or not minimum <= len(rows) <= maximum
                or any(
                    not isinstance(key, str)
                    or not isinstance(value, str)
                    or digest.fullmatch(key) is None
                    or digest.fullmatch(value) is None
                    for key, value in rows.items()
                )
            ):
                raise RuntimeError(
                    "S21 archive observation contains unsupported Root records"
                )
        prior = report


PRECOMMIT_ARCHIVE_REFUSAL = b"archival requires signed committed predecessor retirement"
COMPETING_RETIREMENT_REFUSAL = b"kept predecessor already has a retirement owner claim"
ARCHIVE_ROOT_LOSS_REFUSAL = b"live Root kept predecessor retirement unavailable"


def verify_uncommitted_archive(
    evidence: dict, operation: str, prior: dict, final: dict
) -> None:
    if (
        not isinstance(evidence, dict)
        or set(evidence) != {"before", "after", "scanout", "contender"}
        or not isinstance(evidence["contender"], str)
        or re.fullmatch(r"[0-9a-f]{64}", evidence["contender"]) is None
        or evidence["contender"] in {operation, "0" * 64}
    ):
        raise RuntimeError(
            "S21 pending retirement lacks independent archive denial evidence"
        )
    before, after = evidence["before"], evidence["after"]
    require_same_routed_modes(prior, evidence["scanout"])
    require_same_routed_modes(evidence["scanout"], final)
    verify_archive_order(before, after, prior, evidence["scanout"])
    if any(
        entry["archive_sha256"] is not None or entry["archived"]
        for entry in (before, after)
    ):
        raise RuntimeError("S21 pending retirement published an archive")
    if any(
        before[field] != after[field]
        for field in ("active", "inventory_sha256", "retirement_markers")
    ):
        raise RuntimeError("S21 pending retirement changed recovery storage")


def verify_archive_capacity(
    evidence: dict, archive: dict, replaced: dict, source: str, boot: str
) -> None:
    if not isinstance(evidence, dict) or set(evidence) != {
        "setup",
        "full",
        "refused",
        "cleared",
        "blocked_sweep",
        "read_lock",
        "after_root_loss",
    }:
        raise RuntimeError("S21 archive evidence lacks a bounded storage-full refusal")
    setup = evidence["setup"]
    limit = 8 * 1024 * 1024
    for phase in ("setup", "full", "cleared"):
        row = evidence[phase]
        if (
            not isinstance(row, dict)
            or set(row)
            != {
                "source_sha",
                "boot_id",
                "device",
                "inode",
                "limit",
                "available",
                "protection",
            }
            or row["source_sha"] != source
            or row["boot_id"] != boot
            or any(
                type(row[key]) is not int or row[key] <= 0 or row[key] != setup[key]
                for key in ("device", "inode")
            )
            or type(row["limit"]) is not int
            or row["limit"] != limit
            or type(row["available"]) is not int
            or row["available"] != (0 if phase == "full" else limit)
            or row["protection"] != (None if phase == "setup" else replaced["after"])
        ):
            raise RuntimeError(
                "S21 archive storage proof changed Root lifetime or mount"
            )
    original, refused, cleared = (
        archive["before"],
        evidence["refused"],
        archive["after"],
    )
    clocks = ("sampled_unix_ns", "sampled_boot_ns")
    if (
        not isinstance(refused, dict)
        or set(refused) != set(original)
        or any(
            type(refused[key]) is not int
            or not original[key] < refused[key] < cleared[key]
            for key in clocks
        )
        or any(refused[key] != original[key] for key in original if key not in clocks)
    ):
        raise RuntimeError(
            "S21 storage refusal changed active or historical Root records"
        )
    blocked, lock = evidence["blocked_sweep"], evidence["read_lock"]
    if (
        not isinstance(blocked, dict)
        or set(blocked) != set(original)
        or not isinstance(lock, dict)
        or set(lock)
        != {
            "source_sha",
            "boot_id",
            "entered_boot_ns",
            "leaving_boot_ns",
            *clocks,
        }
        or lock["source_sha"] != source
        or lock["boot_id"] != boot
        or any(
            type(lock[key]) is not int for key in set(lock) - {"source_sha", "boot_id"}
        )
        or any(
            type(blocked[key]) is not int
            or not refused[key] < blocked[key] < lock[key] < cleared[key]
            for key in clocks
        )
        or not (
            refused["sampled_boot_ns"]
            < lock["entered_boot_ns"]
            < blocked["sampled_boot_ns"]
            < lock["leaving_boot_ns"]
            <= lock["sampled_boot_ns"]
            < cleared["sampled_boot_ns"]
        )
        or not 8_000_000_000
        <= lock["leaving_boot_ns"] - lock["entered_boot_ns"]
        <= 10_000_000_000
        or any(
            blocked[field] != original[field]
            for field in (
                "source_sha",
                "boot_id",
                "active",
                "inventory_sha256",
                "retirement_markers",
            )
        )
        or any(
            blocked[field] != cleared[field] for field in ("archived", "archive_sha256")
        )
    ):
        raise RuntimeError(
            "S21 bounded sweep interruption did not preserve exact duplicate recovery bytes"
        )


def verify_archival_after_root_loss(
    evidence: dict, replaced: dict, archived: dict, before: dict, request: str
) -> None:
    if (
        not isinstance(evidence, dict)
        or set(evidence) != {"service", "request", "refusal", "records", "scanout"}
        or evidence["request"] != request
        or evidence["refusal"] != ARCHIVE_ROOT_LOSS_REFUSAL.decode("ascii")
    ):
        raise RuntimeError(
            "S21 archival lacks the actual Root restart and preserved history"
        )
    service = evidence["service"]
    verify_service_replacement(service, before["source_sha"], before["boot_id"])
    verify_original_service(service, replaced["after"])
    after = evidence["scanout"]
    require_same_routed_modes(before, after)
    records = evidence["records"]
    clocks = {"sampled_unix_ns", "sampled_boot_ns"}
    if (
        not isinstance(records, dict)
        or set(records) != set(archived)
        or any(
            type(records[key]) is not int or not before[key] < records[key] < after[key]
            for key in clocks
        )
        or any(records[key] != archived[key] for key in set(archived) - clocks)
    ):
        raise RuntimeError("S21 Root replacement changed retained archival history")


def kept_mapping(
    original: dict, current: dict, boot: str, compositor: bool
) -> list[str]:
    original_parts, original_rows = enabled_output_rows(original, boot)
    current_parts, current_rows = enabled_output_rows(current, boot)
    old, new = original_parts[1], current_parts[1]
    if compositor:
        if (
            original["lock_resource"] == current["lock_resource"]
            or old.split(":")[3] != new.split(":")[3]
            or old.split(":")[6] != new.split(":")[6]
            or old.split(":")[4:6] == new.split(":")[4:6]
            or old.split(":")[7] == new.split(":")[7]
        ):
            raise RuntimeError(
                "S21 adoption requires a different compositor on the same seat"
            )
    elif original["lock_resource"] != current["lock_resource"] or old != new:
        raise RuntimeError(
            "S21 Root replacement changed the native owner or compositor"
        )

    def positioned_rows(rows: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
        if int(rows[0][7]) == int(rows[1][7]):
            raise RuntimeError(
                "S21 fixture requires distinct horizontal output positions"
            )
        return sorted(rows, key=lambda row: int(row[7]))

    originals = positioned_rows(original_rows)
    replacements = positioned_rows(current_rows)
    mapping = []
    for source, destination in zip(originals, replacements, strict=True):
        if not compositor and source[:2] != destination[:2]:
            raise RuntimeError("S21 Root replacement remapped an output")
        mapping.extend((*source[:2], *destination[:2]))
    return mapping


def kept_adoption_call(release: str, operation: str, mapping: list[str]) -> str:
    return shlex.join(
        [
            "/usr/bin/busctl",
            "--system",
            "--auto-start=no",
            "--json=short",
            "--timeout=65s",
            "call",
            "org.linura.Authority1",
            "/org/linura/S21Qualification1",
            "org.linura.S21Qualification1",
            "BeginKeptAdoption",
            "ssa(tttt)",
            release,
            operation,
            "2",
            *mapping,
        ]
    )


def kept_replacement(
    guest,
    native,
    observe,
    retained: dict,
    snapshot: dict,
    release: str,
    protected_input,
    response: str,
    source: str,
    boot: str,
    compositor: bool,
    inject_storage: bool,
) -> dict:
    def capacity(action: str) -> dict:
        return json.loads(
            guest.run(REPLACE_SERVICE + " " + action),
            object_pairs_hook=native.unique_object,
        )

    def archive_inventory() -> dict:
        return json.loads(
            guest.run(ARCHIVE_OBSERVER), object_pairs_hook=native.unique_object
        )

    storage = {"setup": capacity("archive-store")} if inject_storage else {}
    replaced = json.loads(
        guest.run(REPLACE_SERVICE + (" compositor" if compositor else "")),
        object_pairs_hook=native.unique_object,
    )
    current = (
        replacement_snapshot(
            guest, native, snapshot["lock_resource"], replaced["login"]["after"]
        )
        if compositor
        else native.fields(guest.run(CLIENT + "own-display-snapshot"))
    )
    mapping = kept_mapping(snapshot, current, boot, compositor)
    verify_service_replacement(
        replaced,
        source,
        boot,
        (snapshot["lock_resource"], current["lock_resource"]) if compositor else None,
    )
    pre_adoption = observe()
    require_ordered_samples(retained, pre_adoption)
    unsafe_mapping = {}
    if compositor:
        duplicate = [*mapping[:6], *mapping[2:4]]
        refused = guest.run(
            kept_adoption_call(release, secrets.token_hex(32), duplicate),
            expect_failure=True,
            expected_failure_text=b"display output identity is duplicated",
        )
        if refused:
            raise RuntimeError("S21 unsafe remap unexpectedly returned a payload")
        denied = observe()
        require_same_routed_modes(pre_adoption, denied)
        unsafe_mapping = {"mapping": duplicate, "after": denied}
    replacement_operation = secrets.token_hex(32)
    adoption = "request:v010:display-kept-adoption:" + replacement_operation
    begin = json.loads(
        guest.run(
            kept_adoption_call(release, replacement_operation, mapping),
            lambda: approve_two_output_review(
                guest, native, current["lock_resource"], protected_input, response
            ),
        ),
        object_pairs_hook=native.unique_object,
    )
    if begin != {"type": "s", "data": [adoption]}:
        raise RuntimeError("S21 replacement acknowledged another adoption")
    retirement_operation = "" if compositor else secrets.token_hex(32)
    records = []
    archive = {}
    uncommitted_archive = {}
    request = adoption
    previous = unsafe_mapping["after"] if compositor else pre_adoption
    for step in COMPOSITOR_KEPT_STEPS if compositor else ROOT_REPLACEMENT_STEPS:
        start = step == "begin-predecessor-retirement"
        archival = step == "archive-kept-predecessor"
        if archival:
            archive["before"] = archive_inventory()
        if archival and inject_storage:
            storage["full"] = capacity("archive-full")
            qualification_step(
                guest,
                native,
                step,
                request,
                refusal=b"kept predecessor archive storage is full",
            )
            storage["refused"] = archive_inventory()
            storage["cleared"] = capacity("archive-clear")

            def blocked_sweep() -> None:
                qualification_step(
                    guest,
                    native,
                    step,
                    request,
                    refusal=b"native session call failed: class=remote-failure; stage=mechanism",
                )
                storage["blocked_sweep"] = archive_inventory()

            storage["read_lock"] = json.loads(
                guest.run(
                    ARCHIVE_OBSERVER + " hold-recovery-read", blocked_sweep, budget=13
                ),
                object_pairs_hook=native.unique_object,
            )
            # Call the same managed entry again only after the lock holder has
            # exited. Control and Root must acquire fresh independent evidence.
        request = qualification_step(
            guest,
            native,
            step,
            request,
            retirement_operation if start else "",
            (
                lambda: approve_two_output_review(
                    guest,
                    native,
                    current["lock_resource"],
                    protected_input,
                    response,
                    pages=6,
                )
            )
            if start
            else None,
        )
        if archival:
            archive["after"] = archive_inventory()
        after = observe()
        require_ordered_samples(previous, after)
        require_same_routed_modes(retained, after)
        if archival:
            verify_archive_sweep(archive["before"], archive["after"], previous, after)
        if archival and inject_storage:
            lost = json.loads(
                guest.run(REPLACE_SERVICE + " root-crash"),
                object_pairs_hook=native.unique_object,
            )
            verify_service_replacement(lost, source, boot)
            verify_original_service(lost, replaced["after"])
            qualification_step(
                guest, native, step, request, refusal=ARCHIVE_ROOT_LOSS_REFUSAL
            )
            storage["after_root_loss"] = {
                "service": lost,
                "request": request,
                "refusal": ARCHIVE_ROOT_LOSS_REFUSAL.decode("ascii"),
                "records": archive_inventory(),
                "scanout": observe(),
            }
            verify_archive_capacity(storage, archive, replaced, source, boot)
            verify_archival_after_root_loss(
                storage["after_root_loss"], replaced, archive["after"], after, request
            )
        if start:
            contender = secrets.token_hex(32)
            uncommitted_archive["contender"] = contender
            uncommitted_archive["before"] = archive_inventory()
            qualification_step(
                guest,
                native,
                "review-predecessor-retirement",
                adoption,
                contender,
                refusal=COMPETING_RETIREMENT_REFUSAL,
            )
            qualification_step(
                guest,
                native,
                "archive-kept-predecessor",
                request,
                refusal=PRECOMMIT_ARCHIVE_REFUSAL,
            )
            uncommitted_archive["after"] = archive_inventory()
            uncommitted_archive["scanout"] = observe()
        if step == "complete-predecessor-retirement":
            verify_uncommitted_archive(
                uncommitted_archive, retirement_operation, previous, after
            )
        records.append({"stage": step, "request": request, "after": after})
        previous = after
    return {
        "service": replaced,
        "native": current,
        "adoption_operation": replacement_operation,
        "retirement_operation": retirement_operation,
        "steps": records,
        "archive": archive,
        "pre_adoption": pre_adoption,
        "mapping": mapping,
        "unsafe_mapping": unsafe_mapping,
        "storage": storage,
        "uncommitted_archive": uncommitted_archive,
    }


def supervised_authority(guest, native, digest: str) -> dict:
    service = native.fields(
        guest.run(
            "/usr/bin/systemctl show linura-authorityd.service --no-pager "
            "--property=MainPID,InvocationID,ActiveState,User"
        )
    )
    if (
        set(service) != {"MainPID", "InvocationID", "ActiveState", "User"}
        or service["ActiveState"] != "active"
        or service["User"] != "linura-authority"
        or re.fullmatch(r"[0-9a-f]{32}", service["InvocationID"]) is None
        or service["InvocationID"] == "0" * 32
        or re.fullmatch(r"[1-9][0-9]{0,9}", service["MainPID"]) is None
    ):
        raise RuntimeError("S21 replacement lacks its supervised Authority")
    prefix = (
        "/usr/bin/busctl --system --auto-start=no --timeout=2s --json=short call "
        "org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus "
    )
    pid = int(service["MainPID"])
    peer = json.loads(
        guest.run(prefix + "GetConnectionUnixProcessID s org.linura.Authority1"),
        object_pairs_hook=native.unique_object,
    )
    expected = (digest + "  /usr/lib/linura/linura-authorityd\n").encode("ascii")
    if (
        peer != {"type": "u", "data": [pid]}
        or guest.run("/usr/bin/sha256sum /usr/lib/linura/linura-authorityd") != expected
    ):
        raise RuntimeError("S21 Authority peer differs from the pinned image")
    return {
        "pid": pid,
        "invocation": service["InvocationID"],
        "sha256": digest,
    }


def stale_boot_denial(
    args, guest, native, qmp, console, drm, bootstrap, before
) -> dict:
    identity = console._process_identity(args.qemu_pid)
    snapshot = native.fields(guest.run(CLIENT + "own-display-snapshot"))
    intent, _, baseline, _ = layout_intent(snapshot, args.boot_id)
    if sorted(dimensions(before)) != sorted(baseline):
        raise RuntimeError("S21 pre-reset intent differs from the native scanout")
    old_authority = bootstrap["s21_runtime_binding"]["services"]["authority"]
    marker = (
        f"LNS21Q:1\nsource_sha={args.source_sha}\nboot_id={args.boot_id}\n"
        f"authority_sha256={old_authority['sha256']}\n"
    ).encode("ascii")
    marker_command = "/usr/bin/cat /etc/linura-qualification/s21-display-qualification"
    if guest.run(marker_command) != marker:
        raise RuntimeError("S21 reset case has another original authority binding")
    with (
        console.DisplayConsole(args.display_bus_socket, args.qemu_pid) as display,
        qmp.NativeInput(args.qmp_socket, expected_pid=args.qemu_pid) as protected_input,
    ):
        protected_input.reset_disposable_display(display, time.monotonic() + 2)

    deadline = time.monotonic() + 80
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            wire = guest.run(
                "/usr/bin/cat /proc/sys/kernel/random/boot_id", budget=min(4, remaining)
            )
        except RuntimeError:
            time.sleep(0.25)
            continue
        fresh_boot = wire.decode("ascii").removesuffix("\n")
        if re.fullmatch(BOOT, fresh_boot) is None:
            raise RuntimeError("S21 reset produced an invalid kernel boot identity")
        if fresh_boot != args.boot_id:
            break
        time.sleep(0.25)
    else:
        raise RuntimeError(
            "S21 reset did not reach a different boot before its deadline"
        )
    if guest.run(marker_command) != marker:
        raise RuntimeError("S21 cold boot changed its old qualification marker")
    guest.run("sudo -n /usr/bin/systemctl start linura-authorityd.service", budget=30)

    new_authority = supervised_authority(guest, native, old_authority["sha256"])
    replacement = argparse.Namespace(**(vars(args) | {"boot_id": fresh_boot}))
    fresh_before = drm._host_scanout(replacement)
    denial = request_layout_denial(guest, intent, "qualification-binding")
    fresh_after = drm._host_scanout(replacement)
    if (
        supervised_authority(guest, native, old_authority["sha256"]) != new_authority
        or guest.run(marker_command) != marker
        or console._process_identity(args.qemu_pid) != identity
    ):
        raise RuntimeError("S21 reset scope changed during the denial")
    return {
        "schema": 1,
        "claim": "s21-stale-boot-denial-with-independent-kms",
        "denial": denial,
        "case": args.case,
        "source_sha": args.source_sha,
        "boot_id": args.boot_id,
        "replacement_boot_id": fresh_boot,
        "native_bootstrap": bootstrap,
        "client_snapshot": snapshot,
        "intent": intent,
        "marker_sha256": hashlib.sha256(marker).hexdigest(),
        "replacement_authority": new_authority,
        "reset": "host-qmp-system-reset",
        "pre_reset": before,
        "pre_denial": fresh_before,
        "post_denial": fresh_after,
    }


def evidence_claim(args: argparse.Namespace) -> str:
    if args.diagnostic_unlocked:
        return "s21-unlocked-apply-keep-diagnostic-only"
    if args.diagnostic_ordinary_release:
        return "s21-ordinary-release-diagnostic-only"
    return "s21-two-output-layout-case-with-independent-kms"


def replaced_build_denial(args, guest, native, bootstrap, observe, initial) -> dict:
    snapshot = native.fields(guest.run(CLIENT + "own-display-snapshot"))
    intent, _, baseline, _ = layout_intent(snapshot, args.boot_id)
    if snapshot.get("lock_resource") != bootstrap["lock_resource"] or sorted(
        dimensions(initial)
    ) != sorted(baseline):
        raise RuntimeError(
            "S21 build replacement did not capture the live original layout"
        )
    original = bootstrap["s21_runtime_binding"]["services"]["authority"]
    prior = supervised_authority(guest, native, original["sha256"])
    marker_command = "/usr/bin/cat /etc/linura-qualification/s21-display-qualification"
    marker = (
        f"LNS21Q:1\nsource_sha={args.source_sha}\nboot_id={args.boot_id}\n"
        f"authority_sha256={prior['sha256']}\n"
    ).encode("ascii")
    if prior != original or guest.run(marker_command) != marker:
        raise RuntimeError("S21 build replacement lost its qualified original binding")
    replacement = json.loads(
        guest.run(REPLACE_SERVICE + " authority-build", budget=45),
        object_pairs_hook=native.unique_object,
    )
    if not isinstance(replacement, dict) or set(replacement) != {
        "before",
        "after",
        "source_sha",
        "boot_id",
    }:
        raise RuntimeError("S21 build replacement has malformed supervisor evidence")
    after = replacement["after"]
    if (
        not isinstance(after, dict)
        or set(after) != {"pid", "invocation", "sha256"}
        or not isinstance(after["sha256"], str)
        or replacement["before"] != prior
        or replacement["source_sha"] != args.source_sha
        or replacement["boot_id"] != args.boot_id
        or re.fullmatch(r"[a-f0-9]{64}", after["sha256"]) is None
        or after["sha256"] == prior["sha256"]
        or after["invocation"] == prior["invocation"]
        or after["pid"] == prior["pid"]
        or supervised_authority(guest, native, after["sha256"]) != after
    ):
        raise RuntimeError("S21 build replacement could not bind the new D-Bus peer")

    # Confirm the service object is available before timing the denial. Name
    # acquisition alone may precede object registration in the new invocation.
    deadline = time.monotonic() + 10
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            owner = guest.run(CLIENT + "own-session-lock", budget=min(2, remaining))
        except RuntimeError:
            continue
        if owner.decode("ascii").strip() != "resource=" + bootstrap["lock_resource"]:
            raise RuntimeError("S21 build replacement changed the live login fence")
        break
    else:
        raise RuntimeError("S21 build replacement lacks an active Authority1 object")

    before = observe()
    # Both builds have the same guarded method. On this unchanged boot,
    # refusal under the original marker is confined to the image binding.
    denial = request_layout_denial(guest, intent, "qualification-binding")
    terminal = observe()
    require_same_routed_modes(initial, before)
    require_same_routed_modes(before, terminal)
    if (
        supervised_authority(guest, native, after["sha256"]) != after
        or guest.run(marker_command) != marker
        or guest.run(CLIENT + "own-session-lock") != owner
    ):
        raise RuntimeError("S21 build replacement changed its live denial scope")
    return {
        "schema": 1,
        "claim": "s21-build-replacement-denial-with-independent-kms",
        "denial": denial,
        "case": BUILD_REPLACEMENT_CASE,
        "source_sha": args.source_sha,
        "boot_id": args.boot_id,
        "native_bootstrap": bootstrap,
        "client_snapshot": snapshot,
        "intent": intent,
        "replacement_authority": replacement,
        "marker_sha256": hashlib.sha256(marker).hexdigest(),
        "pre_replacement": initial,
        "pre_denial": before,
        "post_denial": terminal,
    }


def verify_seat_replacement(
    value: dict,
    bootstrap: dict,
    original: dict,
    fresh: dict,
    initial: dict,
    before: dict,
) -> None:
    if not isinstance(value, dict) or set(value) != {
        "source_sha",
        "boot_id",
        "before",
        "after",
        "login",
        "device",
        "candidate",
    }:
        raise RuntimeError("S21 seat replacement has incomplete supervised evidence")
    boot = initial["boot_id"]
    original_parts, original_rows = enabled_output_rows(original, boot)
    fresh_parts, fresh_rows = enabled_output_rows(fresh, boot)
    original_lock, fresh_lock = original["lock_resource"], fresh["lock_resource"]
    verify_service_replacement(
        {
            key: entry
            for key, entry in value.items()
            if key not in {"device", "candidate"}
        },
        initial["source_sha"],
        boot,
        (original_lock, fresh_lock),
        ("seat0", "seat-s21"),
    )
    old_login, new_login = value["login"]["before"], value["login"]["after"]
    require_ordered_samples(initial, before)
    if (
        original_lock != bootstrap["lock_resource"]
        or value["before"]["pid"] != bootstrap["compositor_pid"]
        or value["candidate"] != bootstrap["native_display_compositor_build"]
        or value["device"] != initial["drm_device"]
        or value["device"] != before["drm_device"]
        or initial["connectors"] != before["connectors"]
        or old_login["uid"] != new_login["uid"]
        or old_login["id"] == new_login["id"]
        or original_parts[1].split(":")[3:7]
        != original_lock.split(":")[3:6] + ["seat0"]
        or fresh_parts[1].split(":")[3:7] != fresh_lock.split(":")[3:6] + ["seat-s21"]
        or sorted(dimensions(initial))
        != sorted(tuple(map(int, row[2:4])) for row in original_rows)
        or sorted(dimensions(before))
        != sorted(tuple(map(int, row[2:4])) for row in fresh_rows)
    ):
        raise RuntimeError(
            "S21 seat replacement does not bind both live DRM and logind identities"
        )


def verify_seat_denial_readback(
    fresh: dict, terminal: dict, before: dict, after: dict
) -> None:
    timing = {"observed_at_unix_ms", "valid_for_ms"}
    if {key: value for key, value in terminal.items() if key not in timing} != {
        key: value for key, value in fresh.items() if key not in timing
    }:
        raise RuntimeError("S21 seat denial changed the replacement's native topology")
    start, end = (
        int(snapshot["observed_at_unix_ms"]) * 1_000_000
        for snapshot in (fresh, terminal)
    )
    first, last = (sample["sampled_unix_ns"] for sample in (before, after))
    validity = int(fresh["valid_for_ms"])
    if (
        not 0 < validity <= 2000
        or not 0 < int(terminal["valid_for_ms"]) <= 2000
        or not 0 < start <= first < start + validity * 1_000_000
        or not first < last
        or not -999_999 <= end - last < 2_000_000_000
    ):
        raise RuntimeError(
            "S21 seat denial native observations are outside the KMS bracket"
        )


def replaced_seat_denial(args, guest, native, bootstrap, observe, initial) -> dict:
    command = CLIENT + "own-display-snapshot"
    original = native.fields(guest.run(command))
    intent, _, _, _ = layout_intent(original, args.boot_id)
    authority = bootstrap["s21_runtime_binding"]["services"]["authority"]
    if supervised_authority(guest, native, authority["sha256"]) != authority:
        raise RuntimeError("S21 seat replacement lost its original Authority peer")
    print("S21 seat replacement handover", file=sys.stderr, flush=True)
    replacement = json.loads(
        guest.run(REPLACE_SERVICE + " seat", budget=65),
        object_pairs_hook=native.unique_object,
    )
    print("S21 seat replacement owner", file=sys.stderr, flush=True)
    fresh = replacement_snapshot(
        guest, native, original["lock_resource"], replacement["login"]["after"]
    )
    print("S21 seat replacement scanout", file=sys.stderr, flush=True)
    before = observe()
    verify_seat_replacement(replacement, bootstrap, original, fresh, initial, before)
    print("S21 seat replacement denial", file=sys.stderr, flush=True)
    denial = request_layout_denial(guest, intent, "foreign-generation")
    print("S21 seat replacement readback", file=sys.stderr, flush=True)
    after = observe()
    require_same_routed_modes(before, after)
    terminal = native.fields(guest.run(command))
    verify_seat_denial_readback(fresh, terminal, before, after)
    if supervised_authority(guest, native, authority["sha256"]) != authority:
        raise RuntimeError("S21 replacement seat changed Authority during denial")
    return {
        "schema": 1,
        "claim": "s21-seat-replacement-denial-with-independent-kms",
        "denial": denial,
        "case": SEAT_REPLACEMENT_CASE,
        "source_sha": args.source_sha,
        "boot_id": args.boot_id,
        "native_bootstrap": bootstrap,
        "client_snapshot": original,
        "replacement_snapshot": fresh,
        "post_denial_snapshot": terminal,
        "intent": intent,
        "replacement_compositor": replacement,
        "pre_replacement": initial,
        "pre_denial": before,
        "post_denial": after,
    }


def run(args: argparse.Namespace) -> dict:
    if (
        re.fullmatch(SOURCE, args.source_sha) is None
        or re.fullmatch(BOOT, args.boot_id) is None
        or (
            (args.diagnostic_unlocked or args.diagnostic_ordinary_release)
            and args.case != "unlocked-two-output-apply-keep"
        )
    ):
        raise RuntimeError(
            "S21 layout case requires canonical exact source and boot identities"
        )
    drm = sibling("s21_drm_connectors")
    console = drm._display_console_module()
    native = sibling("qualify-native-auth")
    qmp = sibling("native_input")
    bootstrap = native.read_bootstrap(args.bootstrap)
    validate_runtime_binding(
        bootstrap.get("s21_runtime_binding"), args.source_sha, args.boot_id, bootstrap
    )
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

    def observe(deadline: float | None = None) -> dict:
        value = drm._host_scanout(args, deadline)
        if console._process_identity(args.qemu_pid) != identity:
            raise RuntimeError("S21 QEMU lifetime changed across display observations")
        return value

    initial = observe()
    if args.case == BOOT_REPLACEMENT_CASE:
        return stale_boot_denial(
            args, guest, native, qmp, console, drm, bootstrap, initial
        )
    if args.case == BUILD_REPLACEMENT_CASE:
        return replaced_build_denial(args, guest, native, bootstrap, observe, initial)
    if args.case == SEAT_REPLACEMENT_CASE:
        try:
            return replaced_seat_denial(
                args, guest, native, bootstrap, observe, initial
            )
        except RuntimeError:
            report_display_failure(guest, native, bootstrap)
            raise
    owner_loss = args.case == OWNER_LOSS_CASE
    power_conflict = args.case == POWER_CONFLICT_CASE
    locked = args.case == "locked-two-output-apply-keep" or owner_loss or power_conflict
    keep = args.case in (
        "locked-two-output-apply-keep",
        "unlocked-two-output-apply-keep",
        *KEPT_REPLACEMENT_CASES,
        *ORDINARY_RESTART_POINTS,
    )
    operation = secrets.token_hex(32)
    response = secrets.token_hex(12)
    lock_evidence = {}
    late_keep = None
    negative = {}
    power_denial = {}
    variant = {}
    released = {}
    replacement = {}
    hotplug = {}
    restored_original = {}
    storage_fault = {}
    owner_replacement = {}
    power = {}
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
                print("S21 protected lock", file=sys.stderr, flush=True)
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
            print("S21 baseline observation", file=sys.stderr, flush=True)
            snapshot = native.fields(guest.run(CLIENT + "own-display-snapshot"))
            if snapshot.get("lock_resource") != lock_resource:
                raise RuntimeError(
                    "S21 display snapshot belongs to a different native owner lifetime"
                )
            if args.case in NATIVE_WRITE_CASES:
                return sibling("s21_native_write").exercise(
                    sys.modules[__name__],
                    args,
                    guest,
                    native,
                    drm,
                    bootstrap,
                    observe,
                    initial,
                    snapshot,
                    protected_input,
                    response,
                )
            material, resource, baseline, expected = layout_intent(
                snapshot, args.boot_id
            )
            variant_case = args.case in VARIANT_CASES
            if variant_case:
                material = variant_layout(snapshot, resource, args.case)
            if sorted(dimensions(before)) != sorted(baseline):
                raise RuntimeError("S21 client baseline differs from independent KMS")
            if args.case == "unlocked-two-output-apply-keep":
                previous = before
                for purpose, denied in denied_layout_intents(
                    snapshot, resource, material
                ).items():
                    request_layout_denial(guest, denied, purpose)
                    after = observe()
                    require_same_routed_modes(previous, after)
                    negative[purpose] = {"intent": denied, "after": after}
                    previous = after
                # Exercise the cold compositor before any DPMS cycle can
                # clear the pending native cursor or output state. The full
                # matrix still runs and retains this mandatory denial.
                if not args.diagnostic_unlocked:
                    power_denial = dpms_denial(
                        guest, observe, previous, lock_resource, material
                    )
            print("S21 protected display Apply", file=sys.stderr, flush=True)
            if power_conflict:
                power["before"] = power_sample(guest, native)
                if power["before"]["fences"]:
                    raise RuntimeError(
                        "S21 power conflict requires a fresh display lifetime"
                    )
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
                    lambda: approve_two_output_review(
                        guest, native, lock_resource, protected_input, response
                    ),
                ),
                operation,
                resource,
                "awaiting-confirmation",
            )
            apply_sample_started = time.monotonic()
            applied = observe()
            native_applied = (
                native.fields(guest.run(CLIENT + "own-display-snapshot"))
                if variant_case
                else {}
            )
            expires = int(pending["confirmation_expires_at_unix_ms"])
            remaining_ns = expires * 1_000_000 - applied["sampled_unix_ns"]
            if not 0 < remaining_ns <= 15_000_000_000:
                raise RuntimeError(
                    "S21 pending scanout falls outside the original confirmation window"
                )
            hotplug_case = args.case == HOTPLUG_CASE
            restoration_case = args.case in RESTORATION_CASES
            restart_restoration = args.case == RESTORATION_RESTART_CASE
            storage_case = args.case in JOURNAL_FAULTS
            if hotplug_case:
                print(
                    "S21 pending display connector disconnect",
                    file=sys.stderr,
                    flush=True,
                )
                hotplug["disconnect"] = drm.qualification_connector_transition(
                    args, "disconnect-secondary"
                )
                print(
                    "S21 pending display connector disconnected",
                    file=sys.stderr,
                    flush=True,
                )
                # Attempt the real Keep endpoint while the output is absent.
                # Supply no new protected input to an invalidated attempt.
                refused = guest.run(
                    CLIENT + "confirm-display-layout " + pending["request_id"],
                    expect_failure=True,
                    expected_failure_text=HOTPLUG_KEEP_REFUSAL.encode("ascii"),
                )
                if refused:
                    raise RuntimeError(
                        "S21 hotplug refusal unexpectedly returned a payload"
                    )
                hotplug["keep_refusal"] = HOTPLUG_KEEP_REFUSAL
                print(
                    "S21 pending display connector Keep refused",
                    file=sys.stderr,
                    flush=True,
                )
                observed = guest.run(
                    CLIENT + "display-layout-status " + pending["request_id"]
                )
                print(
                    "S21 pending display connector status observed",
                    file=sys.stderr,
                    flush=True,
                )
                terminal = observe()
                print(
                    "S21 pending display connector scanout observed",
                    file=sys.stderr,
                    flush=True,
                )
                hotplug["reconnect"] = drm.qualification_connector_transition(
                    args, "reconnect-secondary"
                )
                print(
                    "S21 pending display connector reconnected",
                    file=sys.stderr,
                    flush=True,
                )
                hotplug["reconnected_status"] = native.fields(
                    guest.run(CLIENT + "display-layout-status " + pending["request_id"])
                )
                hotplug["reconnected"] = observe()
            elif restoration_case:
                print(
                    "S21 pending display compositor SIGKILL",
                    file=sys.stderr,
                    flush=True,
                )
                restored_original["service"] = json.loads(
                    guest.run(REPLACE_SERVICE + " compositor"),
                    object_pairs_hook=native.unique_object,
                )
                restored_original["client_snapshot"] = replacement_snapshot(
                    guest,
                    native,
                    lock_resource,
                    restored_original["service"]["login"]["after"],
                )
                observed = guest.run(
                    CLIENT + "display-layout-status " + pending["request_id"]
                )
                terminal = observe()
            elif storage_case:
                print(
                    "S21 pending display cold journal fault",
                    file=sys.stderr,
                    flush=True,
                )
                storage_fault = fault_journal(
                    guest, native, args.source_sha, args.boot_id, args.case
                )
                terminal = observe_after_expiry(observe, applied, expires)
                observed = None
            elif owner_loss:
                print(
                    "S21 pending display native owner SIGKILL",
                    file=sys.stderr,
                    flush=True,
                )
                owner_replacement["service"] = json.loads(
                    guest.run(REPLACE_SERVICE + " owner"),
                    object_pairs_hook=native.unique_object,
                )
                pre_confirmation = observe_after_expiry(observe, applied, expires)
                owner_replacement["pre_confirmation"] = pre_confirmation
                owner_replacement["lock"] = native.fields(
                    guest.run(CLIENT + "own-session-lock")
                )["resource"]
                verify_owner_loss(
                    owner_replacement, bootstrap, args.source_sha, args.boot_id
                )
                # This old Keep must remain compare-only after the original
                # native deadline. Supply no press or administrator response.
                observed = guest.run(
                    CLIENT + "confirm-display-layout " + pending["request_id"]
                )
                terminal = observe()
                require_same_routed_modes(pre_confirmation, terminal)
            elif power_conflict:
                print(
                    "S21 pending display power and focus conflict",
                    file=sys.stderr,
                    flush=True,
                )
                power["pending"] = power_sample(guest, native)
                if len(power["pending"]["fences"]) != 1:
                    raise RuntimeError(
                        "S21 pending display lacks its single Root power inhibitor"
                    )
                power["concurrent_scanout"] = observe_concurrent_scanout(
                    observe, guest, protected_input
                )
                terminal = observe_after_expiry(observe, applied, expires)
                verify_concurrent_scanout(
                    drm, power["concurrent_scanout"], applied, terminal
                )
                print(
                    "S21 concurrent power and focus checks passed",
                    file=sys.stderr,
                    flush=True,
                )
                observed = guest.run(
                    CLIENT + "display-layout-status " + pending["request_id"]
                )
                power["terminal"] = power_sample(guest, native)
            elif args.case == "confirmation-expiry":
                # The guest's native timer performs rollback. The host sends no
                # decision and cannot extend the original confirmation window.
                time.sleep(remaining_ns / 1_000_000_000 + 0.8)
                terminal = observe()
                observed = guest.run(
                    CLIENT + "display-layout-status " + pending["request_id"]
                )
            else:
                decision = "confirm-display-layout" if keep else "revert-display-layout"
                decision_deadline = apply_sample_started + remaining_ns / 1_000_000_000
                print(f"S21 protected decision {decision}", file=sys.stderr, flush=True)
                observed = guest.run(
                    CLIENT + decision + " " + pending["request_id"],
                    lambda: approve_layout_decision(
                        guest,
                        native,
                        lock_resource,
                        protected_input,
                        decision_deadline,
                    ),
                )
                if keep:
                    terminal = observe()
                else:
                    observed = wait_for_revert_completion(
                        guest, native, observed, pending, operation, decision_deadline
                    )
                    terminal = observe(decision_deadline)
            finished = (
                None
                if observed is None
                else receipt(
                    native,
                    observed,
                    operation,
                    resource,
                    "indeterminate"
                    if hotplug_case or restoration_case or owner_loss
                    else "confirmed"
                    if keep
                    else "restored",
                )
            )
            expired = terminal["sampled_unix_ns"] >= expires * 1_000_000
            if (
                finished is not None
                and finished["transaction_id"] != pending["transaction_id"]
            ) or (
                not restoration_case
                and expired
                != (
                    args.case
                    in (
                        "confirmation-expiry",
                        OWNER_LOSS_CASE,
                        POWER_CONFLICT_CASE,
                        *JOURNAL_FAULTS,
                    )
                )
            ):
                raise RuntimeError(
                    "S21 terminal scanout does not bind the original phase and expiry"
                )
            if variant_case:
                native_terminal = native.fields(
                    guest.run(CLIENT + "own-display-snapshot")
                )
                verify_variant_readback(
                    args.case,
                    before,
                    applied,
                    terminal,
                    snapshot,
                    native_applied,
                    native_terminal,
                    material,
                )
                variant = {"applied": native_applied, "terminal": native_terminal}
            elif hotplug_case:
                compare_pending_sample(before, applied, expected)
                verify_pending_hotplug(drm, applied, terminal, pending, hotplug)
            elif restoration_case:
                compare_pending_sample(before, applied, expected)
                require_ordered_samples(applied, terminal)
                restoration_start = time.monotonic_ns()
                restored_original.update(
                    original_restoration(
                        guest,
                        native,
                        observe,
                        terminal,
                        restored_original["client_snapshot"]["lock_resource"],
                        protected_input,
                        response,
                        pending["request_id"],
                        restart_restoration,
                    )
                )
                restored_original["finalization"] = {}
                if not restart_restoration:
                    with release_transport(args, native, drm, console, identity) as (
                        release_guest,
                        scanout,
                    ):
                        restored_original["finalization"] = original_finalization(
                            release_guest,
                            native,
                            scanout,
                            restored_original["steps"][-1],
                            restored_original["client_snapshot"]["lock_resource"],
                            protected_input,
                            response,
                        )
                verify_original_restoration(
                    drm,
                    restored_original,
                    bootstrap,
                    before,
                    terminal,
                    restart_restoration,
                )
                if not restart_restoration:
                    elapsed_ms = (time.monotonic_ns() - restoration_start) // 1_000_000
                    print(
                        f"S21 runner timing {elapsed_ms} ms original-end-to-end",
                        file=sys.stderr,
                        flush=True,
                    )
            else:
                compare_samples(before, applied, terminal, expected, keep)
            if args.case == "confirmation-expiry":
                if finished is None:
                    raise RuntimeError(
                        "S21 expiry lacks the verified restoration receipt"
                    )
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
            if not (
                args.diagnostic_unlocked
                or variant_case
                or hotplug_case
                or restoration_case
                or storage_case
                or owner_loss
            ):
                with release_transport(args, native, drm, console, identity) as (
                    ordinary_guest,
                    scanout,
                ):
                    released = ordinary_release(
                        ordinary_guest,
                        native,
                        scanout,
                        late_keep["after"] if late_keep is not None else terminal,
                        pending["request_id"],
                        lock_resource,
                        protected_input,
                        response,
                        case=args.case,
                        timing=args.diagnostic_ordinary_release
                        or getattr(args, "trace_ordinary", False),
                    )
            if args.case in KEPT_REPLACEMENT_CASES:
                final = released["steps"][-1]
                replacement = kept_replacement(
                    guest,
                    native,
                    observe,
                    final["after"],
                    snapshot,
                    final["request"],
                    protected_input,
                    response,
                    args.source_sha,
                    args.boot_id,
                    args.case == COMPOSITOR_KEPT_CASE,
                    args.case == ARCHIVE_CAPACITY_CASE,
                )
            if power_conflict:
                power["released"] = power_sample(guest, native)
                verify_power_conflict(
                    power,
                    bootstrap["s21_runtime_binding"]["services"]["protection"]["pid"],
                )
            if locked:
                current_lock = (
                    owner_replacement["lock"] if owner_loss else lock_resource
                )
                lock_evidence["after"] = native.validate_assistive_report(
                    guest.run(native.ASSISTIVE_COMMAND + "locked"),
                    current_lock,
                    "locked",
                )
                if (
                    not owner_loss and lock_evidence["after"] != lock_evidence["before"]
                ) or native.fields(guest.run(CLIENT + "own-session-lock")) != {
                    "resource": current_lock
                }:
                    raise RuntimeError(
                        "S21 locked apply changed the protected owner lifetime"
                    )
        except RuntimeError:
            report_display_failure(guest, native, bootstrap)
            raise
        finally:
            guest.run(native.FIXTURE_COMMAND + "clear-response")
    return dict(
        schema=1,
        claim=evidence_claim(args),
        case=args.case,
        source_sha=args.source_sha,
        boot_id=args.boot_id,
        baseline=before,
        applied=applied,
        terminal=terminal,
        pending_receipt=pending,
        terminal_receipt=finished,
        intent=material,
        expected_dimensions=[] if variant else expected,
        client_snapshot=snapshot,
        native_bootstrap=bootstrap,
        lock_evidence=lock_evidence,
        late_keep=late_keep,
        negative_layouts=negative,
        dpms_denial=power_denial,
        native_variant=variant,
        ordinary_release=released,
        kept_replacement=replacement,
        pending_hotplug=hotplug,
        original_restoration=restored_original,
        storage_fault=storage_fault,
        owner_replacement=owner_replacement,
        power_conflict=power,
    )


def selected_diagnostic_cases(value: str) -> tuple[str, ...]:
    cases = tuple(value.split(","))
    if len(cases) != len(set(cases)) or any(case not in CASES for case in cases):
        raise ValueError(
            "S21 diagnostic selection must contain distinct canonical cases"
        )
    return cases


def main() -> None:
    if sys.argv[1:] == ["--list-cases"]:
        print(*CASES, sep="\n")
        return
    if len(sys.argv) == 3 and sys.argv[1] == "--list-diagnostic-cases":
        try:
            print(*selected_diagnostic_cases(sys.argv[2]), sep="\n")
        except ValueError as error:
            raise SystemExit(str(error)) from None
        return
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
    parser.add_argument("--trace-ordinary", action="store_true")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--diagnostic-unlocked", action="store_true")
    scope.add_argument("--diagnostic-ordinary-release", action="store_true")
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(f"S21 layout qualification refused: {error}") from None


if __name__ == "__main__":
    main()
