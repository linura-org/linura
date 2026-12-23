"""Interrupt a real compositor between protected native writes in a disposable guest."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import secrets
import shlex
import sys
import time


CLAIM = "s21-native-write-interruption-with-independent-kms"
WRITER_EXITED = b"original restoration compositor exited"
REPORT_FIELDS = {
    "schema",
    "claim",
    "case",
    "source_sha",
    "boot_id",
    "native_bootstrap",
    "snapshot",
    "baseline",
    "intent",
    "operation",
    "restoration_operation",
    "prepared",
    "prepared_sample",
    "first_replacement",
    "armed",
    "stopped",
    "partial",
    "root_before",
    "power_before",
    "killed",
    "dispatch",
    "fresh",
    "restarted",
    "observed",
    "late_start",
    "late",
    "late_end",
    "root_after",
    "power_after",
    "stale",
    "denials",
    "recovery",
}


def exercise(
    layout,
    args,
    guest,
    native,
    drm,
    bootstrap,
    observe,
    baseline,
    snapshot,
    protected_input,
    response,
):
    phase = layout.NATIVE_WRITE_CASES[args.case]
    operation = secrets.token_hex(32)
    restoration = secrets.token_hex(32) if phase == "original-restore" else ""
    material, resource, starting, target = layout.interruptible_layout(
        snapshot, args.boot_id
    )
    if sorted(layout.dimensions(baseline)) != sorted(starting):
        raise RuntimeError(
            "S21 interrupted write baseline differs from independent KMS"
        )
    lock = snapshot["lock_resource"]
    request = "request:v010:display-layout:" + operation

    def report(command):
        return json.loads(guest.run(command), object_pairs_hook=native.unique_object)

    def fixture(action):
        return report(f"{layout.REPLACE_SERVICE} native-write-{action} {phase}")

    def root_history():
        return report(layout.ARCHIVE_OBSERVER + " native-write-history")

    def begin():
        return native.fields(
            guest.run(
                layout.CLIENT
                + shlex.join(
                    [
                        "begin-display-layout",
                        operation,
                        material,
                        "Exact-source S21 native write interruption",
                    ]
                ),
                lambda: layout.approve_two_output_review(
                    guest, native, lock, protected_input, response
                ),
            )
        )

    def read_old(command):
        return layout.receipt(
            native,
            guest.run(f"{layout.CLIENT}{command} {request}"),
            operation,
            resource,
            "indeterminate",
        )

    prepared = None
    prepared_sample = None
    revert_deadline = 0.0
    first_replacement = None
    if phase == "original-restore":
        prepared = layout.validate_receipt(
            begin(), operation, resource, "awaiting-confirmation"
        )
        prepared_sample = observe()
        service = report(layout.REPLACE_SERVICE + " compositor")
        current = layout.replacement_snapshot(
            guest, native, lock, service["login"]["after"]
        )
        lock = current["lock_resource"]
        first_replacement = {
            "service": service,
            "snapshot": current,
            "scanout": observe(),
        }
        read_old("display-layout-status")

    print(f"S21 native write interruption armed {phase}", file=sys.stderr, flush=True)
    armed = fixture("arm")
    if phase == "restore":
        prepared = layout.validate_receipt(
            begin(), operation, resource, "awaiting-confirmation"
        )
        prepared_started = time.monotonic()
        prepared_sample = observe()
        expires_ns = int(prepared["confirmation_expires_at_unix_ms"]) * 1_000_000
        revert_deadline = (
            prepared_started + (expires_ns - prepared_sample["sampled_unix_ns"]) / 1e9
        )

    def interruptible_action():
        if phase == "apply":
            return layout.validate_receipt(
                begin(), operation, resource, "indeterminate"
            )
        if phase == "restore":
            return layout.receipt(
                native,
                guest.run(
                    layout.CLIENT + "revert-display-layout " + request,
                    lambda: layout.approve_layout_decision(
                        guest, native, lock, protected_input, revert_deadline
                    ),
                ),
                operation,
                resource,
                "indeterminate",
            )
        return layout.qualification_step(
            guest,
            native,
            "begin-original-restoration",
            request,
            restoration,
            lambda: layout.approve_two_output_review(
                guest, native, lock, protected_input, response, pages=6
            ),
        )

    with ThreadPoolExecutor(max_workers=1) as tasks:
        delivery = tasks.submit(interruptible_action)
        stopped = fixture("stopped")
        print(
            f"S21 native write interruption stopped {phase}",
            file=sys.stderr,
            flush=True,
        )
        partial = observe()
        unresolved = root_history()
        power_before = layout.power_sample(guest, native)
        killed = fixture("kill")
        print(
            f"S21 native write interruption replaced {phase}",
            file=sys.stderr,
            flush=True,
        )
        dispatch = delivery.result()

    fresh = layout.replacement_snapshot(guest, native, lock, killed["login"])
    restarted = observe()
    observed = read_old("display-layout-status")
    # Avoid racing an old confirmation window when testing the same request ID.
    # The native writer is already gone and the original deadline is retained.
    expiry = int(observed["confirmation_expires_at_unix_ms"])
    late_start = layout.observe_after_expiry(observe, restarted, expiry)
    late = read_old("confirm-display-layout")
    late_end = observe()
    recovery = None
    stale = None
    denials = {}
    if phase == "original-restore":
        # Record only closed reasons after the corresponding negative call.
        # A transport failure or a generic provider refusal proves neither.
        for stage, identity, token, reason in (
            (
                "begin-original-restoration",
                request,
                restoration,
                layout.STALE_RESTORATION,
            ),
            ("retire-original-restoration", dispatch, "", WRITER_EXITED),
        ):
            refused = layout.qualification_step(
                guest, native, stage, identity, token, refusal=reason
            )
            denials[stage] = {"request": refused, "reason": reason.decode("ascii")}
        stale = observe()
    retained = root_history()
    power_after = layout.power_sample(guest, native)
    if phase != "original-restore":
        recovery = layout.original_restoration(
            guest,
            native,
            observe,
            late_end,
            fresh["lock_resource"],
            protected_input,
            response,
            request,
            restart=False,
        )
    evidence = dict(
        schema=1,
        claim=CLAIM,
        case=args.case,
        source_sha=args.source_sha,
        boot_id=args.boot_id,
        native_bootstrap=bootstrap,
        snapshot=snapshot,
        baseline=baseline,
        intent=material,
        operation=operation,
        restoration_operation=restoration,
        prepared=prepared,
        prepared_sample=prepared_sample,
        first_replacement=first_replacement,
        armed=armed,
        stopped=stopped,
        partial=partial,
        root_before=unresolved,
        power_before=power_before,
        killed=killed,
        dispatch=dispatch,
        fresh=fresh,
        restarted=restarted,
        observed=observed,
        late_start=late_start,
        late=late,
        late_end=late_end,
        root_after=retained,
        power_after=power_after,
        stale=stale,
        denials=denials,
        recovery=recovery,
    )
    verify(layout, drm, evidence, bootstrap)
    return evidence


def verify_denials(layout, phase, denials, request, dispatch):
    expected = {}
    if phase == "original-restore":
        expected = {
            "begin-original-restoration": {
                "request": request,
                "reason": layout.STALE_RESTORATION.decode("ascii"),
            },
            "retire-original-restoration": {
                "request": dispatch,
                "reason": WRITER_EXITED.decode("ascii"),
            },
        }
    if denials != expected:
        raise ValueError("S21 interrupted restoration denial or request differs")


def verify(layout, drm, evidence, bootstrap):
    phase = layout.NATIVE_WRITE_CASES[evidence["case"]]
    source, boot = evidence["source_sha"], evidence["boot_id"]
    snapshot, baseline = evidence["snapshot"], evidence["baseline"]
    original_lock = bootstrap["lock_resource"]
    material, resource, starting, target = layout.interruptible_layout(snapshot, boot)
    if (
        evidence["intent"] != material
        or snapshot["lock_resource"] != original_lock
        or sorted(layout.dimensions(baseline)) != sorted(starting)
        or not re.fullmatch(r"[0-9a-f]{64}", evidence["operation"])
    ):
        raise ValueError(
            "S21 interruption intent differs from the original native snapshot"
        )
    operation = evidence["operation"]
    original_candidate = bootstrap["native_display_compositor_build"]
    if original_candidate.get("native_write_faults") is not True:
        raise ValueError(
            "S21 interruption requires the exact disposable write-fault candidate"
        )
    original_pid = bootstrap["compositor_pid"]
    writer_pid = original_pid
    writer_lock = original_lock
    samples = [baseline]
    pending = None
    if phase == "apply":
        if evidence["prepared"] is not None or evidence["prepared_sample"] is not None:
            raise ValueError("S21 interrupted Apply cannot supply a pending receipt")
    else:
        pending = layout.validate_receipt(
            evidence["prepared"], operation, resource, "awaiting-confirmation"
        )
        prepared_sample = evidence["prepared_sample"]
        if sorted(layout.dimensions(prepared_sample)) != sorted(target) or not (
            0
            < int(pending["confirmation_expires_at_unix_ms"]) * 1_000_000
            - prepared_sample["sampled_unix_ns"]
            <= 15_000_000_000
        ):
            raise ValueError("S21 interrupted Restore lacks the exact pending scanout")
        samples.append(prepared_sample)

    first = evidence["first_replacement"]
    if phase == "original-restore":
        if set(first) != {"service", "snapshot", "scanout"}:
            raise ValueError(
                "S21 original Restore lacks its first compositor replacement"
            )
        writer_lock = first["snapshot"]["lock_resource"]
        layout.verify_service_replacement(
            first["service"], source, boot, (original_lock, writer_lock)
        )
        if first["service"]["before"]["pid"] != original_pid:
            raise ValueError(
                "S21 original Restore started beyond another compositor lifetime"
            )
        layout.enabled_output_rows(first["snapshot"], boot)
        writer_pid = first["service"]["after"]["pid"]
        samples.append(first["scanout"])
    elif first is not None:
        raise ValueError("S21 write interruption includes an unrelated replacement")

    armed, stopped, killed = (
        evidence[stage] for stage in ("armed", "stopped", "killed")
    )
    common = {"source_sha", "boot_id", "sampled_boot_ns", "phase", "before"}
    for report, fields in (
        (armed, {"login", "candidate"}),
        (stopped, {"stopped"}),
        (killed, {"after", "login", "candidate", "exit_signal", "killed_boot_ns"}),
    ):
        if (
            set(report) != common | fields
            or report["phase"] != phase
            or report["source_sha"] != source
            or report["boot_id"] != boot
            or report["before"] != armed["before"]
        ):
            raise ValueError(
                "S21 native write interruption changes its armed process or scope"
            )
    fresh = evidence["fresh"]
    layout.enabled_output_rows(fresh, boot)
    layout.verify_service_replacement(
        dict(
            source_sha=source,
            boot_id=boot,
            before=killed["before"],
            after=killed["after"],
            login={"before": armed["login"], "after": killed["login"]},
        ),
        source,
        boot,
        (writer_lock, fresh["lock_resource"]),
    )
    partial, restarted = evidence["partial"], evidence["restarted"]
    root_before = evidence["root_before"]
    if (
        armed["candidate"] != original_candidate
        or killed["candidate"] != original_candidate
        or armed["before"]["pid"] != writer_pid
        or stopped["stopped"] is not True
        or killed["exit_signal"] != 9
        or not armed["sampled_boot_ns"]
        < stopped["sampled_boot_ns"]
        <= partial["sampled_boot_ns"]
        < root_before["sampled_boot_ns"]
        < killed["killed_boot_ns"]
        <= killed["sampled_boot_ns"]
        < restarted["sampled_boot_ns"]
    ):
        raise ValueError(
            "S21 partial kernel and Root proof is outside the stopped writer lifetime"
        )
    if phase != "original-restore":
        actual = sorted(layout.dimensions(partial))
        mixed = (sorted((starting[0], target[1])), sorted((target[0], starting[1])))
        if actual not in mixed or actual in (sorted(starting), sorted(target)):
            raise ValueError(
                "S21 stopped native writer did not leave exactly one incomplete mode change"
            )

    status = layout.validate_receipt(
        evidence["observed"], operation, resource, "indeterminate"
    )
    expires = int(status["confirmation_expires_at_unix_ms"])
    expected_dispatch = (
        status
        if phase != "original-restore"
        else ("request:v010:display-restoration:" + evidence["restoration_operation"])
    )
    if (
        evidence["dispatch"] != expected_dispatch
        or evidence["late"] != status
        or evidence["late_start"]["sampled_unix_ns"] < expires * 1_000_000
        or (
            pending is not None
            and any(
                status[key] != pending[key]
                for key in (
                    "transaction_id",
                    "confirmation_expires_at_unix_ms",
                )
            )
        )
    ):
        raise ValueError(
            "S21 old request became eligible or changed its durable identity"
        )

    verify_denials(
        layout, phase, evidence["denials"], status["request_id"], expected_dispatch
    )
    verify_history(evidence, bootstrap, status, phase)
    samples.extend((partial, restarted, evidence["late_start"], evidence["late_end"]))
    layout.require_same_routed_modes(evidence["late_start"], evidence["late_end"])
    if phase == "original-restore":
        if (
            not re.fullmatch(r"[0-9a-f]{64}", evidence["restoration_operation"])
            or evidence["recovery"] is not None
        ):
            raise ValueError(
                "S21 interrupted original Restore reused its single-use authorization"
            )
        layout.require_same_routed_modes(evidence["late_end"], evidence["stale"])
        samples.append(evidence["stale"])
    else:
        recovery = evidence["recovery"]
        if (
            evidence["restoration_operation"]
            or evidence["stale"] is not None
            or not re.fullmatch(r"[0-9a-f]{64}", recovery["operation"])
            or recovery["operation"] == operation
            or recovery["control_replacement"] != {}
            or len(recovery["steps"]) != len(layout.ORIGINAL_RESTORATION_STEPS)
        ):
            raise ValueError(
                "S21 interrupted Apply/Restore lacks separately approved verified restoration"
            )
        for step, entry in zip(
            layout.ORIGINAL_RESTORATION_STEPS, recovery["steps"], strict=True
        ):
            if (
                set(entry) != {"stage", "request", "after"}
                or entry["stage"] != step
                or entry["request"]
                != "request:v010:display-restoration:" + recovery["operation"]
            ):
                raise ValueError("S21 interrupted write restored another transaction")
            layout.require_same_routed_modes(baseline, entry["after"])
            samples.append(entry["after"])
    for sample in samples:
        drm.verify_scanout(sample, source, boot)
    for before, after in zip(samples, samples[1:]):
        layout.require_ordered_samples(before, after)


def verify_history(evidence, bootstrap, status, phase):
    stamps = {"sampled_unix_ns", "sampled_boot_ns"}
    fields = {"source_sha", "boot_id", "original", "restoration"}
    before, after = evidence["root_before"], evidence["root_after"]
    for history in (before, after):
        if (
            set(history) != fields | stamps
            or any(history[key] != evidence[key] for key in ("source_sha", "boot_id"))
            or any(
                type(history[key]) is not int or not 0 < history[key] < 2**64
                for key in stamps
            )
        ):
            raise ValueError(
                "S21 interrupted native write has another Root history scope"
            )
    negative_sample = evidence["stale"] or evidence["late_end"]
    if (
        any(before[key] != after[key] for key in fields)
        or after["sampled_boot_ns"] <= before["sampled_boot_ns"]
        or after["sampled_unix_ns"] < before["sampled_unix_ns"]
        or after["sampled_boot_ns"] <= negative_sample["sampled_boot_ns"]
    ):
        raise ValueError(
            "S21 restarted compositor discarded or rewrote its unresolved Root history"
        )
    original, restoration = before["original"], before["restoration"]
    if (
        original["transaction_id"] != status["transaction_id"]
        or (restoration is not None) != (phase == "original-restore")
        or type(original["expires_unix_ms"]) is not int
        or original["expires_unix_ms"] != int(status["confirmation_expires_at_unix_ms"])
        or original["intent_sha256"]
        != hashlib.sha256(evidence["intent"].encode("ascii")).hexdigest()
    ):
        raise ValueError("S21 interrupted native write lacks an exact durable dispatch")
    uid = bootstrap["lock_resource"].split(":")[3]
    records = [(status["request_id"], original)]
    parent = {}
    if restoration is not None:
        writer_lock = evidence["first_replacement"]["snapshot"]["lock_resource"]
        parent = {
            "parent_request_sha256": hashlib.sha256(
                status["request_id"].encode("ascii")
            ).hexdigest(),
            "parent_dispatch": original["dispatch"],
            "parent_checkpoint": original["sha256"],
            "parent_intent_sha256": original["intent_sha256"],
            "writer_lock_sha256": hashlib.sha256(
                writer_lock.encode("ascii")
            ).hexdigest(),
        }
        if (
            any(restoration.get(key) != value for key, value in parent.items())
            or restoration["dispatch"] == original["dispatch"]
            or restoration["sha256"] == original["sha256"]
        ):
            raise ValueError(
                "S21 interrupted restoration differs from its original checkpoint or writer"
            )
        records.append((evidence["dispatch"], restoration))
    for request, row in records:
        transaction = hashlib.sha256()
        for field in ("linura.transaction.id.v1", f"unix:uid:{uid}", request):
            data = field.encode("ascii")
            transaction.update(len(data).to_bytes(8, "big"))
            transaction.update(data)
        if row["transaction_id"] != "transaction:v1:" + transaction.hexdigest():
            raise ValueError(
                "S21 interrupted write checkpoint is not for the authenticated request"
            )
    for row in (original,) if restoration is None else (original, restoration):
        allowed = {"transaction_id", "dispatch", "sha256"}
        if row is original:
            allowed.update({"expires_unix_ms", "intent_sha256"})
        else:
            allowed.update(parent)
        if (
            set(row) != allowed
            or re.fullmatch(r"transaction:v1:[0-9a-f]{64}", row["transaction_id"])
            is None
            or any(
                re.fullmatch(r"[0-9a-f]{64}", row[key]) is None
                or int(row[key], 16) == 0
                for key in ("dispatch", "sha256")
            )
        ):
            raise ValueError(
                "S21 interrupted native write dispatch record is malformed"
            )
    protection_pid = bootstrap["s21_runtime_binding"]["services"]["protection"]["pid"]
    expected = [{"pid": protection_pid, "scope": original["dispatch"]}]
    for power in (evidence["power_before"], evidence["power_after"]):
        if (
            set(power) != {"cycles", "fences"}
            or power["fences"] != expected
            or type(power["cycles"]) is not int
            or not 0 <= power["cycles"] < 2**64
        ):
            raise ValueError(
                "S21 interrupted write lost its independently supervised Root power fence"
            )
    if evidence["power_before"] != evidence["power_after"]:
        raise ValueError(
            "S21 interrupted native write changed power lifetime across replacement"
        )
