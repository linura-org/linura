"""Original-restoration latency diagnostics. No acceptance authority."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import io
import json
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import zipfile
import zlib

from tools import hyprland_display_candidate as candidate


def proof_intervals(prefix: str) -> tuple[tuple[str, int], ...]:
    # Protection, layout, logind and coverage share a join. Use its first
    # marker as the boundary, never add four overlapping durations.
    return tuple(
        (prefix + "-" + name, target)
        for name, target in (
            ("root", 5),
            ("protection", 20),
            ("frames", 50),
            ("compare", 45),
            ("frames-again", 5),
            ("root-again", 45),
            ("protection-again", 20),
            ("reconcile", 20),
        )
    )


# Inclusive of all transport, journal and policy work between adjacent markers.
# The spend and completion joins are separate invocations of the same proof.
# 1800 ms total leaves 200 ms for scheduling variance within the original cap.
HANDOFF = (
    ("prepare-observed", 145),
    ("prepare-dispatch", 5),
    ("prepare-returned", 120),
    ("reserve-begin", 65),
    ("reserve-observed", 145),
    ("reserve-dispatch", 5),
    ("reserve-returned", 110),
    ("spend-begin", 65),
    ("spend-observed", 145),
    ("spend-dispatch", 5),
    ("spend-returned", 215),
    *proof_intervals("handoff"),
    ("spend-verified", 10),
    ("completion-begin", 65),
    *proof_intervals("completion"),
    ("completion-observed", 10),
    ("completion-dispatch", 10),
    ("transfer-sources", 5),
    ("transfer-reserve", 75),
    ("transfer-granted", 40),
    ("transfer-owner", 5),
    ("transfer-ack", 100),
    ("completion-returned", 25),
    ("completion-checked", 10),
)
OWNER = tuple(name for name, _ in HANDOFF).index("transfer-owner") + 1
PREFIX_TARGET = sum(value for _, value in HANDOFF[:OWNER])
TRANSFER_TARGET = sum(value for _, value in HANDOFF[OWNER:])
# Targets cover the full cost of the call and the separate ACK -> KMS ->
# next-call intervals. The protected interactive reviews have their own rows.
FIRST = "begin-original-restoration-begin"
BEFORE = (
    ("restoration-reviewed", 60_000),
    ("begin-original-restoration-end", 1500),
    ("retire-original-restoration-begin", 200),
    ("retire-original-restoration-end", 1500),
    ("begin-original-finalization-begin", 200),
    ("finalization-reviewed", 60_000),
    ("begin-original-finalization-end", 1000),
    ("prepare-begin", 200),
)
AFTER = tuple(
    point
    for step, target in (
        ("retire-original-native-power", 1000),
        ("retire-original-root-power", 1200),
        ("commit-original-state", 1000),
        ("commit-original-current", 1600),
        ("verify-original-current", 1000),
        ("retire-original-final", 1600),
        ("complete-original-release", 1800),
    )
    for point in ((step + "-begin", 200), (step + "-end", target))
)
TIMELINE = BEFORE + HANDOFF + AFTER
MARGINS = {"transfer-margin-200", "transfer-margin-low"}
RUNNER = (
    "original-prepare-interstage-kms",
    "original-reserve-interstage-kms",
    "original-spend-interstage-kms",
    "original-final-interstage-kms",
    "original-end-to-end",
)


def restoration_timing(events: list[dict]) -> dict | None:
    """Describe one guest. Missing edges never contribute zero-cost intervals."""
    sequence = [FIRST, *(name for name, _ in TIMELINE)]
    sequence.insert(sequence.index("completion-returned"), "transfer-margin")
    stamps: dict[str, int] = {}
    host: dict[str, int] = {}
    margin = None
    last = -1
    for event in events:
        if event.get("clock") == "runner" and event["stage"] in RUNNER:
            key = event["stage"]
            if key in host:
                return {"status": "inconsistent"}
            host[key] = event["milliseconds"]
            continue
        if event.get("clock") != "guest" or not event["stage"].startswith(
            "control-original-"
        ):
            continue
        name = event["stage"].removeprefix("control-original-")
        # Charge both independent joins, even though their labels are identical.
        if name.startswith("handoff-") and "completion-begin" in stamps:
            name = name.replace("handoff-", "completion-", 1)
        if name in MARGINS:
            margin = name == "transfer-margin-200"
            name = "transfer-margin"
        if name not in sequence:
            continue
        stamp = event["milliseconds"]
        if name in stamps or stamp < last:
            return {"status": "inconsistent"}
        stamps[name] = last = stamp
    if (
        "begin-original-finalization-begin" not in stamps
        and "prepare-begin" not in stamps
    ):
        return None
    if list(stamps) != [name for name in sequence if name in stamps] or list(host) != [
        name for name in RUNNER if name in host
    ]:
        return {"status": "inconsistent"}

    if (
        "original-end-to-end" in host
        and sum(host.get(label, 0) for label in RUNNER[:-1])
        > host["original-end-to-end"]
    ):
        return {"status": "inconsistent"}

    def elapsed(start: str, end: str) -> int | None:
        if start not in stamps or end not in stamps:
            return None
        return stamps[end] - stamps[start]

    rows = []
    start = FIRST
    for end, target in TIMELINE:
        duration = elapsed(start, end)
        rows.append(
            {
                "until": end,
                "target_ms": target,
                "elapsed_ms": duration,
                "over_target_ms": None
                if duration is None
                else max(0, duration - target),
            }
        )
        start = end
    missing = [n for n in sequence if n not in stamps]
    missing.extend(name for name in RUNNER if name not in host)
    review_target = sum(value for _, value in BEFORE[-2:] + HANDOFF + AFTER)
    return {
        "status": "incomplete" if missing else "measured",
        "missing": missing,
        "handoff_target_ms": sum(value for _, value in HANDOFF),
        "handoff_elapsed_ms": elapsed("prepare-begin", "completion-checked"),
        "prepare_to_transfer_owner_target_ms": PREFIX_TARGET,
        "prepare_to_transfer_owner_ms": elapsed("prepare-begin", "transfer-owner"),
        "transfer_owner_to_completion_target_ms": TRANSFER_TARGET,
        "transfer_owner_to_completion_ms": elapsed(
            "transfer-owner", "completion-checked"
        ),
        "transfer_remaining_at_least_200_ms": margin,
        "review_to_final_release_target_ms": review_target,
        "review_to_final_release_ms": elapsed("finalization-reviewed", start),
        "guest_lifecycle_elapsed_ms": elapsed(FIRST, start),
        "runner_final_scanout_ms": host.get("original-final-interstage-kms"),
        "runner_final_scanout_target_ms": 200,
        "runner_end_to_end_ms": host.get("original-end-to-end"),
        "runner_interstage_ms": {name: host.get(name) for name in RUNNER[:-1]},
        "intervals": rows,
    }


CASE = "compositor-loss-original-restoration"
DURATIONS = (
    "runner_end_to_end_ms",
    "guest_lifecycle_elapsed_ms",
    "review_to_final_release_ms",
    "handoff_elapsed_ms",
    "prepare_to_transfer_owner_ms",
    "transfer_owner_to_completion_ms",
    "runner_final_scanout_ms",
)


def distribution(values: list[int]) -> dict:
    """Conventional median and nearest-rank upper percentiles, no interpolation."""
    ordered = sorted(values)
    return {
        "median": statistics.median(ordered),
        "p95": ordered[(95 * len(ordered) - 1) // 100],
        "p99": ordered[(99 * len(ordered) - 1) // 100],
        "worst_observed": ordered[-1],
    }


def summarize(measurements: list[dict]) -> dict:
    return {
        **{
            key: distribution([sample[key] for sample in measurements])
            for key in DURATIONS
        },
        "prepare_to_transfer_owner_target_ms": PREFIX_TARGET,
        "transfer_owner_to_completion_target_ms": TRANSFER_TARGET,
        "transfer_remaining_at_least_200_ms_count": sum(
            sample["transfer_remaining_at_least_200_ms"] for sample in measurements
        ),
        "intervals": [
            {
                "until": name,
                "target_ms": target,
                "elapsed_ms": distribution(
                    [
                        sample["intervals"][index]["elapsed_ms"]
                        for sample in measurements
                    ]
                ),
            }
            for index, (name, target) in enumerate(TIMELINE)
        ],
        "runner_interstage_ms": {
            name: distribution(
                [sample["runner_interstage_ms"][name] for sample in measurements]
            )
            for name in RUNNER[:-1]
        },
    }


def read_attempt(
    source: str, metadata: Path, archive: Path
) -> tuple[dict, bytes, bytes, bytes]:
    # Keep the original ZIP intact. A loose stderr file has no source or boot binding.
    artifact = candidate.document(metadata.absolute(), 64 * 1024)
    run = artifact.get("workflow_run")
    artifact_id = artifact.get("id")
    match = re.fullmatch(
        rf"linura-s21-case-diagnostic-{source}-attempt-([1-9][0-9]{{0,8}})-unqualified",
        str(artifact.get("name")),
    )
    if (
        not match
        or type(artifact_id) is not int
        or artifact_id <= 0
        or artifact.get("url")
        != f"https://api.github.com/repos/linura-org/linura/actions/artifacts/{artifact_id}"
        or not isinstance(run, dict)
        or type(run.get("id")) is not int
        or run["id"] <= 0
        or type(run.get("repository_id")) is not int
        or run["repository_id"] <= 0
        or type(run.get("head_repository_id")) is not int
        or run.get("head_repository_id") != run["repository_id"]
        or run.get("head_sha") != source
    ):
        raise ValueError("expected an exact-revision focused S21 artifact")
    data = candidate.read_bounded(archive.absolute(), 8 * 1024 * 1024)
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    if (
        artifact.get("digest") != digest
        or type(artifact.get("size_in_bytes")) is not int
        or artifact["size_in_bytes"] != len(data)
    ):
        raise ValueError("focused S21 archive differs from its metadata")
    identity = {
        "run_id": run["id"],
        "attempt": int(match[1]),
        "artifact_id": artifact_id,
        "archive_digest": digest,
    }
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            names = package.namelist()
            if len(names) != len(set(names)):
                raise ValueError("ambiguous S21 archive")

            def member(name: str, limit: int) -> bytes:
                entry = package.getinfo(f"{CASE}/{name}")
                if (
                    entry.orig_filename != entry.filename
                    or entry.file_size > limit
                    or entry.compress_type
                    not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                ):
                    raise ValueError("unsupported S21 archive member")
                with package.open(entry) as stream:
                    payload = stream.read(limit + 1)
                if len(payload) != entry.file_size:
                    raise ValueError("truncated S21 archive member")
                return payload

            observation = member(CASE + ".json", 64 * 1024)
            verification = (
                member("verification.json", 64 * 1024)
                if f"{CASE}/verification.json" in names
                else b""
            )
            stderr = member(CASE + ".stderr", 512 * 1024)
    except (KeyError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error) as error:
        raise ValueError(
            "invalid or missing focused original-restoration case"
        ) from error
    return identity, observation, verification, stderr


def reverify_observation(source: str, observation: bytes, retained: dict) -> None:
    """Re-run the exact checkout's case verifier on the original, unmodified bytes."""
    from tools.s21_development import PYTHON, SESSION, require_source

    root = candidate.ROOT
    require_source(root, source)
    with tempfile.TemporaryDirectory(prefix="linura-s21-benchmark-") as directory:
        path = Path(directory) / (CASE + ".json")
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(observation)
        result = subprocess.run(
            [
                *PYTHON,
                str(SESSION / "verify-s21-layout-observations.py"),
                "--observations",
                directory,
                "--source-sha",
                source,
                "--diagnostic-case",
                CASE,
                *(
                    flag
                    for key, value in retained["bindings"].items()
                    for flag in (f"--{key}-sha256", value)
                ),
            ],
            cwd=root,
            capture_output=True,
            timeout=30,
        )
    if (
        result.returncode
        or json.loads(result.stdout, object_pairs_hook=candidate.unique) != retained
    ):
        raise ValueError(
            "canonical original-restoration observation verification failed"
        )
    require_source(root, source)


def verified_cohort(
    source: str, observation: bytes, verification: bytes
) -> tuple[str, dict]:
    from tools.s21_development import NATIVE_BINDINGS

    case = json.loads(observation, object_pairs_hook=candidate.unique)
    result = json.loads(verification, object_pairs_hook=candidate.unique)
    if not isinstance(case, dict) or not isinstance(result, dict):
        raise ValueError("expected S21 case and verification objects")
    boot = case.get("boot_id")
    bindings = result.get("bindings")
    if (
        type(case.get("schema")) is not int
        or case["schema"] != 1
        or case.get("case") != CASE
        or case.get("claim") != "s21-two-output-layout-case-with-independent-kms"
        or case.get("source_sha") != source
        or not isinstance(boot, str)
        or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot)
        or boot == "00000000-0000-0000-0000-000000000000"
        or set(result) != {"claim", "source_sha", "bindings", "diagnostic_case"}
        or result.get("claim") != "s21-single-case-diagnostic-only"
        or result.get("source_sha") != source
        or result.get("diagnostic_case")
        != {
            CASE: {
                "sha256": hashlib.sha256(observation).hexdigest(),
                "boot_ids": [boot],
            }
        }
        or not isinstance(bindings, dict)
        or set(bindings)
        not in (NATIVE_BINDINGS, NATIVE_BINDINGS | {"fault-bundle", "fault-compositor"})
        or any(
            not isinstance(value, str) or not candidate.HEX.fullmatch(value)
            for value in bindings.values()
        )
        or bindings["substrate"] != case.get("prepared_substrate_sha256")
        or bindings["bundle"] != case.get("runtime_bundle_sha256")
        or bindings.get("fault-bundle") == bindings["bundle"]
        or bindings.get("fault-compositor") == bindings["compositor"]
    ):
        raise ValueError("original restoration differs from the verified case bindings")
    reverify_observation(source, observation, result)
    return boot, {name: bindings[name] for name in NATIVE_BINDINGS}


def timing_lines(stderr: bytes) -> bytes:
    """Keep complete timing candidates for the same closed progress filter."""
    return b"".join(
        line + b"\n"
        for line in stderr.split(b"\n")[:-1]
        if line.startswith((b"S21 guest timing ", b"S21 runner timing "))
    )


def restoration_benchmark(
    source: str, artifacts: list[tuple[Path, Path]], replay: Callable[[bytes], dict]
) -> dict:
    if not re.fullmatch("[a-f0-9]{40}", source) or not 1 <= len(artifacts) <= 256:
        raise ValueError("benchmark requires one exact revision and 1 to 256 artifacts")
    attempts: list[dict] = []
    cohort = None
    boots: set[str] = set()
    measurements = []
    for metadata, archive in artifacts:
        row, observation, verification, stderr = read_attempt(source, metadata, archive)
        if any(
            (row["run_id"], row["attempt"]) == (prior["run_id"], prior["attempt"])
            or row["artifact_id"] == prior["artifact_id"]
            or row["archive_digest"] == prior["archive_digest"]
            for prior in attempts
        ):
            raise ValueError("duplicate benchmark attempt")
        attempts.append(row)
        if not verification:
            row["status"] = "failed_or_unverified"
            continue
        boot, bindings = verified_cohort(source, observation, verification)
        if boot in boots:
            raise ValueError("benchmark requires independent guest boots")
        boots.add(boot)
        # The staging tar contains per-build timestamps. Check its digest for
        # each boot and compare the actual image and executable identities.
        row["bundle_sha256"] = bindings.pop("bundle")
        if cohort is not None and bindings != cohort:
            raise ValueError("benchmark cannot mix runtime images or build identities")
        cohort = bindings
        # Feed only complete timing lines through the same bounded filter.
        # Verbose non-timing messages must not consume its 512-event budget.
        trace = replay(timing_lines(stderr))
        timing = trace.get("original_restoration", {"status": "incomplete"})
        row["status"] = (
            timing["status"]
            if len(trace["events"]) < 512 and stderr.endswith(b"\n")
            else "incomplete"
        )
        if row["status"] == "measured":
            measurements.append(timing)
    return {
        "qualification_evidence": False,
        "case": CASE,
        "source_sha": source,
        "cohort": cohort,
        "attempts": attempts,
        "total_attempts": len(attempts),
        "failed_or_unverified": len(attempts) - len(boots),
        "verified_distinct_boots": len(boots),
        "censored_attempts": len(attempts) - len(measurements),
        "measured_boots": len(measurements),
        "complete_traces_only": summarize(measurements) if measurements else None,
    }
