#!/usr/bin/env python3
"""Reviewed semantic verifier adapters for retained qualification evidence.

These adapters do not accept a workflow's self-declared pass bit.  Each adapter
re-derives the lane outcome from retained command results, transcripts, exact
repository contracts, and the already-verified execution envelope.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tomllib
from typing import Any

REPOSITORY = "linura-org/linura"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class VerificationError(RuntimeError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def _required_object(value: object, message: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise VerificationError(message)
    return value


def _required_list(value: object, message: str) -> list[Any]:
    if not isinstance(value, list):
        raise VerificationError(message)
    return value


def _required_match(value: re.Match[str] | None, message: str) -> re.Match[str]:
    if value is None:
        raise VerificationError(message)
    return value


def _stable_bytes(path: Path, *, limit: int | None = None) -> bytes:
    _require(hasattr(os, "O_NOFOLLOW"), "no-follow file opens are unavailable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(
            f"cannot open verifier input safely: {path}: {exc}"
        ) from exc
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode), f"verifier input is not regular: {path}")
        _require(before.st_nlink == 1, f"verifier input must have one link: {path}")
        if limit is not None:
            _require(0 < before.st_size <= limit, "verifier input exceeds limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            budget = (
                1024 * 1024 if limit is None else min(1024 * 1024, limit + 1 - total)
            )
            chunk = os.read(descriptor, budget)
            total += len(chunk)
            _require(limit is None or total <= limit, "verifier read exceeds limit")
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
        _require(
            (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            == (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ),
            f"verifier input changed while being read: {path}",
        )
        named = os.lstat(path)
        _require(
            stat.S_ISREG(named.st_mode)
            and named.st_nlink == 1
            and named.st_dev == after.st_dev
            and named.st_ino == after.st_ino,
            f"verifier input path changed while being read: {path}",
        )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _stable_repository_bytes(path: Path) -> bytes:
    """Read a repository/build artifact without rejecting legitimate hardlinks.

    Retained evidence remains single-link-only via _stable_bytes(). Repository
    build outputs (notably Cargo release binaries) may legitimately be hardlinked
    by the build system, so this reader instead requires a no-follow regular-file
    descriptor, stable inode metadata for the duration of the read, and stable
    pathname-to-inode identity.
    """
    _require(hasattr(os, "O_NOFOLLOW"), "no-follow file opens are unavailable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerificationError(
            f"cannot open repository verifier input safely: {path}: {exc}"
        ) from exc
    try:
        before = os.fstat(descriptor)
        _require(
            stat.S_ISREG(before.st_mode),
            f"repository verifier input is not regular: {path}",
        )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
        _require(
            (
                before.st_dev,
                before.st_ino,
                before.st_mode,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            == (
                after.st_dev,
                after.st_ino,
                after.st_mode,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ),
            f"repository verifier input changed while being read: {path}",
        )
        named = os.lstat(path)
        _require(
            stat.S_ISREG(named.st_mode)
            and named.st_dev == after.st_dev
            and named.st_ino == after.st_ino,
            f"repository verifier input path changed while being read: {path}",
        )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _text(path: Path) -> str:
    try:
        return _stable_bytes(path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"verifier input is not UTF-8: {path}") from exc


def _json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(_text(path))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"invalid verifier JSON: {path}: {exc}") from exc
    _require(isinstance(payload, dict), f"verifier JSON must be an object: {path}")
    return payload


def _sha256(path: Path) -> str:
    return hashlib.sha256(_stable_bytes(path)).hexdigest()


def _repo_file(root: Path, relative: str) -> Path:
    _require(
        bool(relative and not relative.startswith("/")),
        "repository path must be relative",
    )
    _require(".." not in Path(relative).parts, "repository path may not traverse")
    path = root / relative
    _require(
        path.is_file() and not path.is_symlink(),
        f"missing repository verifier input: {relative}",
    )
    _require(
        path.resolve().is_relative_to(root.resolve()),
        f"repository input escapes root: {relative}",
    )
    return path


def _bundle_file(bundle: Path, name: str) -> Path:
    _require(
        bool(name and Path(name).name == name),
        f"unsafe verifier artifact name: {name!r}",
    )
    path = bundle / name
    _require(
        path.is_file() and not path.is_symlink(), f"missing verifier artifact: {name}"
    )
    _require(
        path.resolve().parent == bundle.resolve(),
        f"verifier artifact escapes bundle: {name}",
    )
    return path


def _common_primary(primary: dict[str, Any], envelope: dict[str, Any]) -> None:
    _require(primary.get("repository") == REPOSITORY, "primary repository mismatch")
    _require(
        primary.get("source_sha") == envelope["source"]["commit_sha"],
        "primary source mismatch",
    )


def _artifact_digest_record(
    root: Path,
    record: object,
    label: str,
    *,
    bundle: Path | None = None,
    expected_path: str | None = None,
) -> None:
    record = _required_object(record, f"{label} artifact binding is missing")
    _require(
        set(record) == {"path", "sha256", "size"},
        f"{label} artifact binding fields drifted",
    )
    path_value = record["path"]
    _require(isinstance(path_value, str), f"{label} path is invalid")
    if expected_path is not None:
        _require(path_value == expected_path, f"{label} artifact path mismatch")
    if path_value.startswith("retained:"):
        if bundle is None or expected_path != path_value:
            raise VerificationError(
                f"{label} retained artifact was not explicitly authorized"
            )
        data = _stable_bytes(_bundle_file(bundle, path_value.removeprefix("retained:")))
        kind = "retained"
    else:
        data = _stable_repository_bytes(_repo_file(root, path_value))
        kind = "repository"
    _require(
        record["sha256"] == hashlib.sha256(data).hexdigest(),
        f"{label} {kind} digest mismatch",
    )
    _require(record["size"] == len(data), f"{label} {kind} size mismatch")


def _require_markers(text: str, markers: list[str], label: str) -> None:
    missing = [marker for marker in markers if marker not in text]
    _require(not missing, f"{label} is missing verified markers: {missing}")


def _cargo_log(
    path: Path,
    label: str,
    *,
    required_runner_patterns: tuple[str, ...],
) -> dict[str, Any]:
    text = _text(path)
    _require("test result: ok." in text, f"{label} has no successful cargo test result")
    _require(
        "test result: FAILED" not in text and "\nFAILED" not in text,
        f"{label} contains a failed test",
    )
    matches = re.findall(r"test result: ok\. ([0-9]+) passed; ([0-9]+) failed;", text)
    _require(bool(matches), f"{label} cargo result summary is missing")
    _require(
        all(int(failed) == 0 for _, failed in matches), f"{label} reports failed tests"
    )
    missing = [
        pattern
        for pattern in required_runner_patterns
        if re.search(pattern, text, re.MULTILINE) is None
    ]
    _require(
        not missing, f"{label} does not identify reviewed Cargo runners: {missing}"
    )
    return {
        "result_blocks": len(matches),
        "passed_tests": sum(int(passed) for passed, _ in matches),
        "reviewed_runners": len(required_runner_patterns),
    }


def _envelope_guest_environment(envelope: dict[str, Any]) -> dict[str, Any]:
    subject = envelope.get("execution_subject")
    subject = _required_object(
        subject, "lane did not execute in a verified virtual-machine subject"
    )
    _require(
        subject.get("kind") == "virtual-machine",
        "lane did not execute in a verified virtual-machine subject",
    )
    for key in (
        "architecture",
        "virtualization",
        "distribution_id",
        "distribution_version",
    ):
        _require(
            isinstance(subject.get(key), str) and subject[key],
            f"guest subject lacks {key}",
        )
    return subject


def _require_base_image_binding(
    primary: dict[str, Any], envelope: dict[str, Any]
) -> None:
    subject = _envelope_guest_environment(envelope)
    images = _required_object(
        subject.get("image_digests"), "guest subject image identity is missing"
    )
    primary_image = _required_object(
        primary.get("base_image"), "primary base-image identity is missing"
    )
    _require(
        primary_image.get("sha256") == images.get("base_image_sha256"),
        "primary base image does not match execution envelope",
    )


def _host_environment_verified(envelope: dict[str, Any]) -> bool:
    subject = envelope.get("execution_subject")
    runner = envelope.get("runner")
    if not isinstance(subject, dict) or subject.get("kind") != "runner":
        return False
    if not isinstance(runner, dict):
        return False
    return (
        HEX64.fullmatch(str(runner.get("os_release_sha256", ""))) is not None
        and HEX64.fullmatch(str(runner.get("package_manifest_sha256", ""))) is not None
        and isinstance(runner.get("architecture"), str)
        and bool(runner["architecture"])
    )


def _machine_environment_verified(
    primary: dict[str, Any],
    envelope: dict[str, Any],
    *,
    virtualization: str = "qemu",
    acceleration: str = "tcg",
) -> bool:
    _require_base_image_binding(primary, envelope)
    subject = _envelope_guest_environment(envelope)
    return (
        subject.get("virtualization") == virtualization
        and subject.get("acceleration") == acceleration
        and subject.get("architecture") == "x86_64"
        and isinstance(subject.get("package_manifest_sha256"), str)
        and HEX64.fullmatch(subject["package_manifest_sha256"]) is not None
    )


def _aggregate_environment_verified(
    envelope: dict[str, Any], expected_environment_id: str
) -> bool:
    subject = envelope.get("execution_subject")
    observations = envelope.get("observations")
    return (
        isinstance(subject, dict)
        and subject.get("kind") == "aggregate"
        and HEX64.fullmatch(str(subject.get("component_envelope_set_sha256", "")))
        is not None
        and isinstance(observations, dict)
        and observations.get("qualification_environment_id") == expected_environment_id
    )


def _outcome(
    *,
    adapter: str,
    test_ids: list[str],
    contract_ids: list[str],
    claims: list[str],
    environment_verified: bool,
    details: dict[str, Any],
) -> dict[str, Any]:
    _require(
        bool(claims) and len(claims) == len(set(claims)),
        f"{adapter} verified-claim inventory is invalid",
    )
    semantic_verification_complete = (
        environment_verified and bool(test_ids) and bool(contract_ids) and bool(claims)
    )
    _require(
        semantic_verification_complete,
        f"{adapter} did not independently establish the reviewed qualification",
    )
    return {
        "adapter": adapter,
        "result": "passed" if semantic_verification_complete else "failed",
        "independent": semantic_verification_complete,
        "environment_verified": environment_verified,
        "verified_claims": sorted(claims),
        "test_ids": sorted(test_ids),
        "contract_ids": sorted(contract_ids),
        "details": details,
    }


def _verify_vm(
    root: Path,
    lane_id: str,
    bundle: Path,
    primary: dict[str, Any],
    envelope: dict[str, Any],
    *,
    required_scenario: str | None,
    test_id: str,
    contract_id: str,
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(primary.get("schema_version") == 2, "VM primary schema mismatch")
    result = _json(_bundle_file(bundle, "acceptance-result.json"))
    _require(result.get("schema_version") == 1, "VM runner result schema mismatch")
    _require(
        result.get("source_sha") == envelope["source"]["commit_sha"],
        "VM runner source mismatch",
    )
    _require(
        result.get("result") == "passed", "VM runner did not complete successfully"
    )
    scenario = _required_object(
        result.get("scenario"), "VM runner scenario identity is malformed"
    )
    _require(
        isinstance(scenario, dict) and set(scenario) == {"id", "path", "sha256"},
        "VM runner scenario identity is malformed",
    )
    if required_scenario is not None:
        _require(scenario["id"] == required_scenario, "VM runner scenario mismatch")
    primary_scenario = primary.get("scenario")
    _require(
        primary_scenario == scenario,
        "VM primary scenario identity disagrees with runner result",
    )
    scenario_path = _repo_file(root, scenario["path"])
    _require(
        _sha256(scenario_path) == scenario["sha256"],
        "VM scenario repository digest mismatch",
    )
    scenario_payload = _json(scenario_path)
    _require(scenario_payload.get("schema_version") == 1, "VM scenario schema mismatch")
    _require(scenario_payload.get("id") == scenario["id"], "VM scenario id mismatch")
    expected_steps = _required_list(
        scenario_payload.get("steps"), "VM scenario has no steps"
    )
    observed_steps = _required_list(
        result.get("steps"), "VM runner step inventory mismatch"
    )
    _require(
        bool(isinstance(expected_steps, list) and expected_steps),
        "VM scenario has no steps",
    )
    _require(
        isinstance(observed_steps, list) and len(observed_steps) == len(expected_steps),
        "VM runner step inventory mismatch",
    )
    for expected, observed in zip(expected_steps, observed_steps, strict=True):
        _require(
            isinstance(expected, dict) and isinstance(observed, dict),
            "VM runner step is malformed",
        )
        command = expected.get("command")
        name = expected.get("name")
        _require(
            isinstance(command, str) and isinstance(name, str),
            "VM scenario step is invalid",
        )
        if not isinstance(command, str):
            raise VerificationError("VM scenario step is invalid")
        expected_digest = hashlib.sha256(command.encode("utf-8")).hexdigest()
        _require(
            observed
            == {
                "name": name,
                "command_sha256": expected_digest,
                "returncode": 0,
            },
            f"VM runner step did not independently prove success: {name}",
        )

    _require_base_image_binding(primary, envelope)
    subject = _envelope_guest_environment(envelope)
    qualification = _required_object(
        primary.get("qualification_environment"),
        "VM qualification environment is missing",
    )
    guest = _required_object(
        qualification.get("guest_observation"), "VM guest observation is missing"
    )
    for key in (
        "architecture",
        "virtualization",
        "distribution_id",
        "distribution_version",
    ):
        _require(
            guest.get(key) == subject.get(key), f"VM guest environment mismatch: {key}"
        )

    binaries = _required_object(
        primary.get("binaries"), "VM executable identity evidence is missing"
    )
    _require(
        bool(isinstance(binaries, dict) and binaries),
        "VM executable identity evidence is missing",
    )
    for name, binding in binaries.items():
        _require(
            isinstance(name, str) and isinstance(binding, dict),
            "VM binary binding is malformed",
        )
        host = binding.get("host_build")
        guest_binding = binding.get("guest_installed")
        _require(
            binding.get("identity_match") is True,
            f"VM binary identity did not match: {name}",
        )
        _require(
            isinstance(host, dict) and guest_binding == host,
            f"VM installed bytes differ: {name}",
        )
        host = _required_object(host, f"VM installed bytes differ: {name}")
        _require(
            HEX64.fullmatch(str(host.get("sha256", ""))) is not None,
            f"VM binary digest invalid: {name}",
        )
        _require(
            isinstance(host.get("size"), int) and host["size"] > 0,
            f"VM binary size invalid: {name}",
        )

    return _outcome(
        adapter=f"{lane_id}-semantic-v1",
        test_ids=[test_id],
        contract_ids=[contract_id],
        claims=[
            "scenario-definition-digest-matched",
            "every-scenario-command-returned-zero",
            "guest-environment-matched-execution-envelope",
            "installed-binary-bytes-matched-host-build",
        ],
        environment_verified=_machine_environment_verified(primary, envelope),
        details={
            "scenario_id": scenario["id"],
            "step_count": len(observed_steps),
            "binary_count": len(binaries),
        },
    )


def _verify_v04_durability(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(primary.get("schema_version") == 1, "v0.4 durability schema mismatch")
    _require(primary.get("result") == "passed", "v0.4 durability primary is not a pass")
    _require(
        primary.get("qualified_boundary", {}).get("hypervisor") == "QEMU TCG",
        "v0.4 durability hypervisor claim mismatch",
    )
    _require_base_image_binding(primary, envelope)
    probe = _required_object(
        primary.get("probe"), "v0.4 durability probe binding is malformed"
    )
    _require(
        isinstance(probe, dict) and set(probe) == {"source", "host_executable"},
        "v0.4 durability probe binding is malformed",
    )
    source_binding = probe["source"]
    _require(
        isinstance(source_binding, dict)
        and set(source_binding) == {"path", "sha256", "size"},
        "v0.4 durability probe source binding is malformed",
    )
    source_path = _repo_file(
        root, "crates/linura-persistence-sqlite/examples/v04_fault_probe.rs"
    )
    _require(
        source_binding["path"]
        == "crates/linura-persistence-sqlite/examples/v04_fault_probe.rs"
        and source_binding["sha256"] == _sha256(source_path)
        and source_binding["size"] == source_path.stat().st_size,
        "v0.4 durability probe source identity mismatch",
    )
    executable_binding = probe["host_executable"]
    _require(
        isinstance(executable_binding, dict)
        and set(executable_binding) == {"path", "sha256", "size"}
        and executable_binding["path"] == "v04-fault-probe.bin",
        "v0.4 durability retained executable binding is malformed",
    )
    executable_path = _bundle_file(bundle, executable_binding["path"])
    executable_bytes = _stable_bytes(executable_path)
    _require(
        executable_binding["sha256"] == hashlib.sha256(executable_bytes).hexdigest()
        and executable_binding["size"] == len(executable_bytes),
        "v0.4 durability retained executable identity mismatch",
    )
    witness = _text(_bundle_file(bundle, "durability-verifier.log"))
    _require_markers(
        witness,
        [
            "check=process-indeterminate",
            "check=power-indeterminate",
            "check=power-wal-checkpoint",
            "check=probe-executable-identity",
            "verifier=durability-complete",
        ],
        "v0.4 durability verifier witness",
    )
    _require(
        witness.count("indeterminate transaction=") >= 4,
        "v0.4 durability witness lacks independently reopened indeterminate states",
    )
    probe_sha = re.search(
        r"^probe_executable_sha256=([0-9a-f]{64})$", witness, re.MULTILINE
    )
    probe_size = re.search(r"^probe_executable_size=([0-9]+)$", witness, re.MULTILINE)
    _require(
        probe_sha is not None
        and probe_size is not None
        and probe_sha.group(1) == executable_binding["sha256"]
        and int(probe_size.group(1)) == executable_binding["size"],
        "v0.4 durability guest executable identity mismatch",
    )
    _require(
        "fault probe failed:" not in witness,
        "v0.4 durability witness contains probe failure",
    )
    return _outcome(
        adapter="v04-durability-semantic-v1",
        test_ids=["qualification/v0.4/durability/result-v1"],
        contract_ids=["qualification/v0.4/durability/v1"],
        claims=[
            "process-kill-state-reopened-indeterminate",
            "power-loss-state-reopened-indeterminate",
            "wal-checkpoint-preserved-indeterminate-state",
            "probe-source-identity-matched",
            "probe-executable-host-guest-bytes-matched",
        ],
        environment_verified=_machine_environment_verified(primary, envelope),
        details={
            "indeterminate_observations": witness.count("indeterminate transaction="),
            "probe_executable_sha256": executable_binding["sha256"],
        },
    )


def _verify_v04_enospc(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(primary.get("schema_version") == 1, "v0.4 ENOSPC schema mismatch")
    _require(
        primary.get("result") == "success", "v0.4 ENOSPC primary is not successful"
    )
    _require_base_image_binding(primary, envelope)
    qualification = _text(_bundle_file(bundle, "enospc-qualification.log"))
    _require_markers(
        qualification,
        [
            "check=reserve-prepared",
            "check=real-enospc-pressure",
            "check=aborted-under-enospc",
            "check=aborted-after-remount",
        ],
        "v0.4 ENOSPC qualification witness",
    )
    reserve_logical = re.search(
        r"^reserve_logical_before_abort_bytes=([0-9]+)$",
        qualification,
        re.MULTILINE,
    )
    reserve_allocated = re.search(
        r"^reserve_allocated_before_abort_bytes=([0-9]+)$",
        qualification,
        re.MULTILINE,
    )
    fill_rc = re.search(r"^filler_exit_code=([0-9]+)$", qualification, re.MULTILINE)
    available_before = re.search(
        r"^available_before_abort_bytes=([0-9]+)$",
        qualification,
        re.MULTILINE,
    )
    reserve_after_qualification = re.search(
        r"^reserve_logical_after_abort_bytes=([0-9]+)$",
        qualification,
        re.MULTILINE,
    )
    _require(
        reserve_logical is not None
        and reserve_allocated is not None
        and int(reserve_logical.group(1)) >= 2 * 1024 * 1024
        and int(reserve_allocated.group(1)) >= int(reserve_logical.group(1)),
        "v0.4 ENOSPC witness does not prove physical recovery reserve",
    )
    _require(
        fill_rc is not None
        and int(fill_rc.group(1)) != 0
        and available_before is not None
        and int(available_before.group(1)) < 262144,
        "v0.4 ENOSPC witness does not prove real pre-retirement exhaustion",
    )
    _require(
        reserve_after_qualification is not None
        and int(reserve_after_qualification.group(1)) == 0,
        "v0.4 ENOSPC qualification did not reconcile the terminal reserve",
    )
    _require(
        qualification.count("aborted-reopen transaction=") >= 2
        and "unexpected terminal snapshot" not in qualification,
        "v0.4 ENOSPC qualification witness lacks durable aborted re-observation",
    )

    witness = _text(_bundle_file(bundle, "enospc-verifier.log"))
    _require_markers(
        witness,
        [
            "check=aborted-after-remount",
            "filesystem=ext4",
            "aborted-reopen transaction=",
            "verifier=enospc-complete",
        ],
        "v0.4 ENOSPC verifier witness",
    )
    filler_allocated = re.search(
        r"^filler_allocated_bytes=([0-9]+)$", witness, re.MULTILINE
    )
    reserve_after = re.search(
        r"^reserve_logical_after_abort_bytes=([0-9]+)$",
        witness,
        re.MULTILINE,
    )
    available_after = re.search(
        r"^available_after_abort_bytes=([0-9]+)$", witness, re.MULTILINE
    )
    _require(
        filler_allocated is not None
        and int(filler_allocated.group(1)) > 0
        and reserve_after is not None
        and int(reserve_after.group(1)) == 0,
        "v0.4 ENOSPC independent witness does not prove retained pressure and reserve reconciliation",
    )
    _require(
        available_after is not None,
        "v0.4 ENOSPC independent witness lacks post-recovery free-space observation",
    )
    _require(
        "unexpected terminal snapshot" not in witness,
        "v0.4 ENOSPC witness contains terminal-state failure",
    )
    available_before = _required_match(
        available_before, "v0.4 ENOSPC pre-retirement witness missing"
    )
    available_after = _required_match(
        available_after, "v0.4 ENOSPC independent witness missing"
    )
    reserve_allocated = _required_match(
        reserve_allocated, "v0.4 ENOSPC reserve witness missing"
    )
    filler_allocated = _required_match(
        filler_allocated, "v0.4 ENOSPC pressure witness missing"
    )
    return _outcome(
        adapter="v04-enospc-semantic-v1",
        test_ids=["qualification/v0.4/enospc-recovery/result-v1"],
        contract_ids=["qualification/v0.4/enospc-recovery/v1"],
        claims=[
            "physical-recovery-reserve-existed-before-retirement",
            "real-ext4-enospc-pressure-observed-before-terminal-retirement",
            "prepared-state-retired-under-real-enospc",
            "aborted-state-survived-unmount-remount",
            "terminal-recovery-reserve-reconciled-to-zero",
            "independent-reobservation-retained-filler-allocation",
        ],
        environment_verified=_machine_environment_verified(primary, envelope),
        details={
            "available_before_abort_bytes": int(available_before.group(1)),
            "available_after_abort_bytes": int(available_after.group(1)),
            "reserve_allocated_before_abort_bytes": int(reserve_allocated.group(1)),
            "filler_allocated_after_abort_bytes": int(filler_allocated.group(1)),
        },
    )


def _verify_v05(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 1 and primary.get("result") == "passed",
        "v0.5 primary result mismatch",
    )
    _require(
        primary.get("claim")
        == "isolated qualification-only systemd executor and independent verifier",
        "v0.5 claim drifted",
    )
    _require(
        primary.get("managed_mutation_support") == "none"
        and primary.get("complete_lifecycle") is False,
        "v0.5 support boundary drifted",
    )
    _require_base_image_binding(primary, envelope)
    transcript = _text(_bundle_file(bundle, "qualification.log"))
    markers = [
        "unauthorized-caller=denied",
        "wrong-namespace=rejected-before-dispatch",
        "malformed-binding=rejected-before-dispatch",
        "effect-substitution=rejected-before-dispatch",
        "missing-fixture=indeterminate",
        "dispatch=acknowledged",
        "independent-verification=satisfied",
    ]
    _require_markers(transcript, markers, "v0.5 qualification transcript")
    _require("guest-error " not in transcript, "v0.5 transcript contains guest error")
    pre = re.search(r"pre-active-enter-timestamp-monotonic=([0-9]+)", transcript)
    post = re.search(r"post-active-enter-timestamp-monotonic=([0-9]+)", transcript)
    _require(
        pre is not None and post is not None and int(post.group(1)) > int(pre.group(1)),
        "v0.5 transcript does not prove a fresh activation",
    )
    artifacts = _required_object(
        primary.get("artifacts"), "v0.5 repository artifact bindings are missing"
    )
    _require(
        bool(artifacts),
        "v0.5 repository artifact bindings are missing",
    )
    expected = {
        "executor": "retained:v05-executor-systemd.bin",
        "linurad": "retained:v05-linurad.bin",
        "linuractl": "retained:v05-linuractl.bin",
        "binding_helper": "retained:v05-binding-helper.bin",
        "verifier_helper": "retained:v05-verifier-helper.bin",
        "dbus_policy": "packaging/dbus-1/system.d/org.linura.Executor.Systemd1.conf",
        "polkit_policy": "packaging/polkit-1/actions/org.linura.executor.systemd.policy",
        "systemd_unit": "packaging/systemd/system/linura-executor-systemd.service",
        "fixture": "tests/acceptance/v05/linura-v05-qualification-restart.service",
        "qualification_rule": "tests/acceptance/v05/49-linura-v05-qualification.rules",
        "host_protocol": "tests/acceptance/v05/qualify-host.sh",
        "guest_protocol": "tests/acceptance/v05/qualify-guest.sh",
    }
    _require(set(artifacts) == set(expected), "v0.5 artifact inventory drifted")
    for name, record in artifacts.items():
        _artifact_digest_record(
            root, record, f"v0.5 {name}", bundle=bundle, expected_path=expected[name]
        )
    pre = _required_match(pre, "v0.5 pre-activation witness missing")
    post = _required_match(post, "v0.5 post-activation witness missing")
    return _outcome(
        adapter="v05-executor-verifier-semantic-v1",
        test_ids=["qualification/v0.5/executor-verifier/result-v1"],
        contract_ids=["qualification/v0.5/executor-verifier/v1"],
        claims=[
            "ordinary-caller-denied",
            "binding-substitution-rejected",
            "qualified-restart-dispatched",
            "fresh-systemd-transition-observed",
            "native-independent-verifier-satisfied",
        ],
        environment_verified=_machine_environment_verified(primary, envelope),
        details={
            "repository_artifacts": len(artifacts),
            "activation_delta": int(post.group(1)) - int(pre.group(1)),
        },
    )


def _v06_matrix_inventory(root: Path) -> tuple[str, ...]:
    data = _stable_repository_bytes(root / "tests/acceptance/v06/fault-matrix.txt")
    _require(len(data) <= 16 * 1024, "v0.6 test inventory exceeds its bound")
    _require(
        re.fullmatch(rb"(?:[a-z][a-z0-9_]*(?:::[a-z][a-z0-9_]*)*\n){78}", data)
        is not None,
        "v0.6 test inventory is malformed or has the wrong cardinality",
    )
    names = tuple(data.decode("ascii").splitlines())
    _require(
        names == tuple(sorted(set(names))),
        "v0.6 test inventory is not sorted and unique",
    )
    _require(
        sum(not name.startswith(("s17_managed_", "s21_managed_")) for name in names)
        == 11,
        "v0.6 original test inventory drifted",
    )
    return names


def _require_v06_matrix_result(
    text: str,
    cases: int,
    label: str,
    *,
    filtered_out: int,
    expected_tests: tuple[str, ...],
) -> None:
    names = re.findall(r"(?m)^test ([a-z][a-z0-9_:]*) \.\.\. ok$", text)
    _require(
        len(expected_tests) == cases
        and len(set(expected_tests)) == cases
        and len(names) == cases
        and set(names) == set(expected_tests),
        f"{label} did not pass every reviewed test exactly once",
    )
    _require(
        re.search(rf"(?m)^running {cases} tests?$", text) is not None,
        f"{label} did not run the exact declared test set",
    )
    summaries = re.findall(r"(?m)^test result: ([^\r\n]+)$", text)
    _require(len(summaries) == 1, f"{label} has no unique test result")
    _require(
        re.fullmatch(
            rf"ok\. {cases} passed; 0 failed; 0 ignored; 0 measured; "
            rf"{filtered_out} filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
            summaries[0],
        )
        is not None
        and "FAILED" not in text,
        f"{label} did not independently pass all {cases} cases",
    )


def _require_v06_original_read_admission(text: str) -> None:
    # These calls share one installed member-specific UID policy and service
    # invocation. The malformed body's fixed parser failure proves transport
    # reaches the RPC; only then can AccessDenied prove runtime admission.
    for label, error, detail in (
        (
            "native-display-original-same-account-malformed-scope",
            "org.freedesktop.DBus.Error.Failed",
            "original display protection unavailable; no retry",
        ),
        (
            "native-display-original-same-account-not-control-denied",
            "org.freedesktop.DBus.Error.AccessDenied",
            None,
        ),
    ):
        exits = re.findall(rf"^{re.escape(label)}-rc=(.*)$", text, re.MULTILINE)
        outputs = re.findall(rf"^{re.escape(label)}-output=(.*)$", text, re.MULTILINE)
        _require(
            exits == ["1"] and len(outputs) == 1,
            "v0.6 original-read admission proof is missing or ambiguous",
        )
        # The guest's printf %q preserves these fixed one-line ASCII errors as
        # backslash-quoted words. Do not accept a bare denial or another error.
        prefix = "Error\\ " + error + ":\\ "
        _require(
            outputs[0].startswith(prefix),
            "v0.6 original-read proof came from the wrong failure boundary",
        )
        if detail is not None:
            quoted = detail.replace(" ", "\\ ").replace(";", "\\;")
            _require(
                outputs[0] == prefix + quoted,
                "v0.6 original-read transport route was not proven",
            )


def _require_v06_concurrent_matrix(
    root: Path, transcript: str, metadata: object
) -> None:
    expected = {"cases": 78, "test_threads": 2, "includes_original_cases": 11}
    _require(
        isinstance(metadata, dict)
        and metadata == expected
        and all(type(metadata[key]) is int for key in expected),
        "v0.6 concurrent fault-matrix configuration mismatch",
    )
    _require_v06_matrix_result(
        transcript,
        78,
        "v0.6 concurrent fault matrix",
        filtered_out=0,
        expected_tests=_v06_matrix_inventory(root),
    )


def _require_v06_environment(primary: dict[str, Any], envelope: dict[str, Any]) -> bool:
    virtualization = _required_object(
        primary.get("virtualization"), "v0.6 producer acceleration binding is missing"
    )
    _require(
        virtualization.get("acceleration") == "kvm",
        "v0.6 producer must require KVM; fallback is not qualified",
    )
    verified = _machine_environment_verified(
        primary, envelope, virtualization="kvm", acceleration="kvm"
    )
    subject = _envelope_guest_environment(envelope)
    verified = (
        verified
        and subject.get("distribution_id") == "ubuntu"
        and subject.get("distribution_version") == "24.04"
    )
    _require(
        verified,
        "v0.6 independently observed guest must match the qualified KVM profile",
    )
    return verified


def _verify_v06(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 1 and primary.get("result") == "passed",
        "v0.6 primary result mismatch",
    )
    _require(
        primary.get("complete_lifecycle") is True,
        "v0.6 complete lifecycle was not proven",
    )
    _require(
        primary.get("managed_mutation_support") == "narrow-experimental",
        "v0.6 managed mutation scope drifted",
    )
    environment_verified = _require_v06_environment(primary, envelope)
    transcript = _text(_bundle_file(bundle, "qualification.log"))
    matrix = _text(_bundle_file(bundle, "v06-matrix.log"))
    legacy_matrix = _text(_bundle_file(bundle, "v06-legacy-matrix.log"))
    concurrent_matrix = _text(_bundle_file(bundle, "v06-concurrent-matrix.log"))
    session = _text(_bundle_file(bundle, "v06-native-session.log"))
    _require_markers(
        transcript,
        [
            "live-contracts=present",
            "sqlite-integrity=ok",
            "real-authority1-success=qualified",
            "real-polkit-denial=qualified",
            "real-direct-executor-denial=qualified",
            "real-idempotency=qualified",
            "real-verification-not-satisfied-explicit-recovery=qualified",
            "real-crash-restart-explicit-no-effect-recovery=qualified",
            "deterministic-fault-matrix=78/78",
            "deterministic-concurrent-fault-matrix=78/78",
        ],
        "v0.6 qualification transcript",
    )
    _require("guest-error " not in transcript, "v0.6 transcript contains guest error")
    _require_markers(
        session,
        [
            "native-stage=active-native-session-executor",
            "native-session-live-executor=qualified",
            "native-display-protection-caller-and-lifetime-boundary=qualified",
            "native-display-protection-Begin-ordinary-denied-rc=",
            "native-display-protection-Begin-root-not-executor-denied-rc=",
            "native-display-protection-Verify-ordinary-denied-rc=",
            "native-display-protection-Verify-root-not-executor-denied-rc=",
            "native-display-protection-reserve-root-not-executor-denied-rc=",
            "native-display-startup-unqualified-ordinary-denied-rc=",
            "native-display-startup-unqualified-root-denied-rc=",
            "native-display-original-ordinary-denied-rc=",
            "native-display-original-root-not-control-denied-rc=",
            "native-display-original-same-account-not-control-denied-rc=",
            "native-session-ordinary-denied-rc=",
            "native-session-root-denied-rc=",
            "native-session-polkit-ordinary-denied-rc=",
            "native-session-direct-denial=qualified",
            "native-session-pre-kernel-gate=qualified",
            "non-supervised-sleep-helper-rc=",
            "native-session-live-boundary=qualified",
        ],
        "v0.6 live native session transcript",
    )
    _require_v06_original_read_admission(session)
    _require(
        "native-guest-error " not in session,
        "v0.6 live native session transcript contains a guest error",
    )
    _require(
        primary.get("native_session_boundary")
        == {
            "scope": "live-disposable-guest-denial-and-pre-kernel-configuration",
            "destructive_transition_performed": False,
        },
        "v0.6 native session boundary claim drifted",
    )
    inventory = _v06_matrix_inventory(root)
    _require_v06_matrix_result(
        matrix,
        78,
        "v0.6 complete fault matrix",
        filtered_out=0,
        expected_tests=inventory,
    )
    _require_v06_matrix_result(
        legacy_matrix,
        11,
        "v0.6 original fault matrix",
        filtered_out=67,
        expected_tests=tuple(
            name
            for name in inventory
            if not name.startswith(("s17_managed_", "s21_managed_"))
        ),
    )
    _require_v06_concurrent_matrix(
        root, concurrent_matrix, primary.get("concurrent_fault_matrix")
    )
    fault_matrix = primary.get("fault_matrix")
    _require(
        isinstance(fault_matrix, dict) and fault_matrix.get("cases") == 11,
        "v0.6 original fault-matrix cardinality mismatch",
    )
    expanded_matrix = primary.get("expanded_fault_matrix")
    _require(
        isinstance(expanded_matrix, dict)
        and expanded_matrix.get("cases") == 78
        and expanded_matrix.get("includes_original_cases") == 11,
        "v0.6 expanded fault-matrix cardinality mismatch",
    )
    artifacts = _required_object(
        primary.get("artifacts"), "v0.6 repository artifact bindings are missing"
    )
    _require(
        bool(artifacts),
        "v0.6 repository artifact bindings are missing",
    )
    expected = {
        "authority_runtime": "retained:v06-authorityd.bin",
        "executor": "retained:v06-executor-systemd.bin",
        "session_executor": "retained:v06-executor-session.bin",
        "fault_matrix": "retained:v06-qualification-matrix.bin",
        "fault_matrix_inventory": "tests/acceptance/v06/fault-matrix.txt",
        "authority_dbus_contract": "interfaces/dbus/org.linura.Authority1.xml",
        "executor_dbus_contract": "interfaces/dbus/org.linura.Executor.Systemd1.xml",
        "session_executor_dbus_contract": "interfaces/dbus/org.linura.Executor.Session1.xml",
        "display_protection_dbus_contract": "interfaces/dbus/org.linura.DisplayProtection1.xml",
        "authority_dbus_policy": "packaging/dbus-1/system.d/org.linura.Authority1.conf",
        "executor_dbus_policy": "packaging/dbus-1/system.d/org.linura.Executor.Systemd1.conf",
        "session_executor_dbus_policy": "packaging/dbus-1/system.d/org.linura.Executor.Session1.conf",
        "display_protection_dbus_policy": "packaging/dbus-1/system.d/org.linura.DisplayProtection1.conf",
        "authority_polkit_policy": "packaging/polkit-1/actions/org.linura.authority.policy",
        "executor_polkit_policy": "packaging/polkit-1/actions/org.linura.executor.systemd.policy",
        "session_executor_polkit_policy": "packaging/polkit-1/actions/org.linura.executor.session.policy",
        "executor_product_rule": "packaging/polkit-1/rules.d/50-linura-executor-systemd.rules",
        "session_executor_product_rule": "packaging/polkit-1/rules.d/50-linura-executor-session.rules",
        "authority_systemd_unit": "packaging/systemd/system/linura-authorityd.service",
        "executor_systemd_unit": "packaging/systemd/system/linura-executor-systemd.service",
        "session_executor_systemd_unit": "packaging/systemd/system/linura-executor-session.service",
        "display_protection_systemd_unit": "packaging/systemd/system/linura-display-protection.service",
        "qualification_rule": "tests/acceptance/v06/49-linura-v06-qualification.rules",
        "managed_fixture": "tests/acceptance/v06/linura-managed-v06-qualification.service",
        "not_satisfied_fixture": "tests/acceptance/v06/linura-managed-v06-notsatisfied.service",
        "suspend_dropin": "packaging/systemd/system/systemd-suspend.service.d/50-linura-protective-lock.conf",
        "sleep_config": "packaging/systemd/sleep.conf.d/50-linura-qualified-sleep.conf",
        "host_protocol": "tests/acceptance/v06/qualify-host.sh",
        "guest_protocol": "tests/acceptance/v06/qualify-guest.sh",
        "session_guest_protocol": "tests/acceptance/v06/qualify-native-session.sh",
    }
    _require(set(artifacts) == set(expected), "v0.6 artifact inventory drifted")
    for name, record in artifacts.items():
        _artifact_digest_record(
            root, record, f"v0.6 {name}", bundle=bundle, expected_path=expected[name]
        )
    return _outcome(
        adapter="v06-managed-lifecycle-semantic-v2",
        test_ids=["qualification/v0.6/managed-lifecycle/result-v1"],
        contract_ids=["qualification/v0.6/managed-lifecycle/v1"],
        claims=[
            "authority-and-executor-live-contracts-present",
            "policy-denial-and-direct-executor-denial-proved",
            "idempotent-managed-lifecycle-proved",
            "verification-failure-recovery-proved",
            "crash-restart-no-blind-replay-proved",
            "sqlite-integrity-proved",
            "fault-matrix-11-of-11-passed",
            "expanded-fault-matrix-78-of-78-passed",
            "concurrent-fault-matrix-78-of-78-passed",
            "native-session-live-denial-and-pre-kernel-configuration-proved",
        ],
        environment_verified=environment_verified,
        details={
            "fault_matrix_cases": 11,
            "expanded_fault_matrix_cases": 78,
            "concurrent_fault_matrix_cases": 78,
            "concurrent_fault_matrix_test_threads": 2,
            "repository_artifacts": len(artifacts),
        },
    )


def _verify_v07(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 1 and primary.get("result") == "passed",
        "v0.7 primary result mismatch",
    )
    unit = _cargo_log(
        _bundle_file(bundle, "library-unit-tests.txt"),
        "v0.7 Library unit log",
        required_runner_patterns=(
            r"Running unittests src/lib\.rs \([^\n]*linura_library-",
        ),
    )
    matrix = _cargo_log(
        _bundle_file(bundle, "v07-qualification-tests.txt"),
        "v0.7 qualification matrix log",
        required_runner_patterns=(
            r"Running tests/v07_qualification\.rs \([^\n]*v07_qualification-",
        ),
    )
    sdk = _cargo_log(
        _bundle_file(bundle, "sdk-tests.txt"),
        "v0.7 SDK log",
        required_runner_patterns=(
            r"Running unittests src/lib\.rs \([^\n]*linura_sdk-",
        ),
    )
    digest = _text(_bundle_file(bundle, "portable-roundtrip.sha256")).strip()
    _require(
        HEX64.fullmatch(digest) is not None,
        "v0.7 portable round-trip digest is invalid",
    )
    _require(
        primary.get("portable_roundtrip_sha256") == digest,
        "v0.7 portable digest disagrees with primary",
    )
    crash = _text(_bundle_file(bundle, "process-crash-atomicity.txt")).strip()
    expected_crash = (
        "passed: child was SIGKILLed after the uncommitted history write and before "
        "projection/operation commit; reopen exposed only the old complete state, then an "
        "exact retry committed/replayed the new complete state"
    )
    _require(
        crash == expected_crash,
        "v0.7 crash-atomicity witness is not the reviewed proof",
    )
    _require(
        primary.get("process_crash_atomicity") == crash,
        "v0.7 primary crash witness mismatch",
    )
    _require(
        primary.get("database_integrity_after_restart_recovery") == "ok",
        "v0.7 database integrity recovery was not proven",
    )
    _require(
        primary.get("imported_approval_or_executor_authority") is False,
        "v0.7 imported authority boundary drifted",
    )
    scenarios = _required_list(
        primary.get("qualified_scenarios"), "v0.7 qualified-scenario inventory mismatch"
    )
    _require(
        isinstance(scenarios, list) and len(scenarios) == 23,
        "v0.7 qualified-scenario inventory mismatch",
    )
    _require(
        all(
            isinstance(item, dict)
            and item.get("result") == "passed"
            and isinstance(item.get("name"), str)
            for item in scenarios
        ),
        "v0.7 scenario result is not independently acceptable",
    )
    return _outcome(
        adapter="v07-library-semantic-v1",
        test_ids=["qualification/v0.7/library/result-v1"],
        contract_ids=["qualification/v0.7/library/v1"],
        claims=[
            "library-unit-suite-passed",
            "persistent-qualification-matrix-passed",
            "public-sdk-suite-passed",
            "portable-roundtrip-witness-present",
            "process-crash-atomicity-witness-proved",
            "restart-recovery-integrity-proved",
        ],
        environment_verified=_host_environment_verified(envelope),
        details={
            "qualified_scenarios": len(scenarios),
            "cargo_passed_tests": unit["passed_tests"]
            + matrix["passed_tests"]
            + sdk["passed_tests"],
        },
    )


def _verify_v08(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 2 and primary.get("result") == "passed",
        "v0.8 primary result mismatch",
    )
    boundary = _text(_bundle_file(bundle, "boundary-check.txt"))
    _require(
        "v0.8 authority-boundary checks passed" in boundary
        and "ERROR:" not in boundary,
        "v0.8 boundary verifier did not pass",
    )
    logs = {}
    reviewed_runners = {
        "linura-intent-tests.txt": (
            r"Running unittests src/lib\.rs \([^\n]*linura_intent-",
        ),
        "linura-provider-sdk-tests.txt": (
            r"Running unittests src/lib\.rs \([^\n]*linura_provider_sdk-",
        ),
        "linura-agent-runtime-tests.txt": (
            r"Running unittests src/lib\.rs \([^\n]*linura_agent_runtime-",
        ),
        "linura-control-unit-tests.txt": (
            r"Running unittests src/lib\.rs \([^\n]*linura_control-",
        ),
        "linura-library-unit-tests.txt": (
            r"Running unittests src/lib\.rs \([^\n]*linura_library-",
        ),
        "v08-integration-tests.txt": (
            r"Running tests/v08_qualification\.rs \([^\n]*v08_qualification-",
        ),
    }
    for filename, runner_patterns in reviewed_runners.items():
        logs[filename] = _cargo_log(
            _bundle_file(bundle, filename),
            f"v0.8 {filename}",
            required_runner_patterns=runner_patterns,
        )
    for key in (
        "provider_credentials_cross_agent_boundary",
        "agent_can_mint_approval_authority",
        "agent_can_mint_executor_authority",
        "library_acceptance_signing_authority_present",
        "retired_control_token_present",
    ):
        _require(
            primary.get(key) is False, f"v0.8 forbidden authority claim failed: {key}"
        )
    _require(
        primary.get("library_acceptance_requires_provisioned_verifier") is True,
        "v0.8 Library verifier provisioning boundary drifted",
    )
    _require(
        primary.get("control_acceptance_persistent_key_required") is True,
        "v0.8 Control persistent-key boundary drifted",
    )
    source_contracts = _required_list(
        primary.get("source_contracts"), "v0.8 source-contract inventory mismatch"
    )
    rust_tests = _required_list(
        primary.get("rust_tests"), "v0.8 reviewed Rust-test inventory mismatch"
    )
    _require(
        isinstance(source_contracts, list)
        and len(source_contracts) == 14
        and all(
            isinstance(item, dict) and item.get("result") == "passed"
            for item in source_contracts
        ),
        "v0.8 source-contract inventory mismatch",
    )
    _require(
        isinstance(rust_tests, list)
        and len(rust_tests) == 29
        and all(
            isinstance(item, dict) and item.get("result") == "passed"
            for item in rust_tests
        ),
        "v0.8 reviewed Rust-test inventory mismatch",
    )
    return _outcome(
        adapter="v08-agent-semantic-v1",
        test_ids=["qualification/v0.8/agent/result-v1"],
        contract_ids=["qualification/v0.8/agent/v1"],
        claims=[
            "authority-boundary-source-checks-passed",
            "intent-provider-agent-control-library-tests-passed",
            "proposal-agent-integration-matrix-passed",
            "agent-cannot-mint-approval-or-executor-authority",
            "library-acceptance-requires-provisioned-verifier",
            "retired-control-token-absent",
        ],
        environment_verified=_host_environment_verified(envelope),
        details={
            "source_contracts": len(source_contracts),
            "reviewed_rust_tests": len(rust_tests),
        },
    )


def _verify_v09(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 2 and primary.get("result") == "passed",
        "v0.9 primary result mismatch",
    )
    qualification_environment = _required_object(
        primary.get("qualification_environment"),
        "v0.9 qualification environment is missing",
    )
    _require(
        qualification_environment.get("id")
        == "qualification/ubuntu-24.04-lts/amd64/qemu-tcg-headless",
        "v0.9 qualification environment id mismatch",
    )
    vm = _json(_bundle_file(bundle, "VM-ACCEPTANCE-EVIDENCE.json"))
    _require(
        vm.get("schema_version") == 2
        and vm.get("repository") == REPOSITORY
        and vm.get("source_sha") == envelope["source"]["commit_sha"]
        and vm.get("result") == "passed",
        "v0.9 VM evidence is not a valid exact-source pass",
    )
    _require(
        vm.get("scenario", {}).get("id") == "firstboot-offline",
        "v0.9 VM scenario mismatch",
    )
    production = vm.get("binaries", {}).get("linura-authorityd")
    _require(
        isinstance(production, dict) and production.get("identity_match") is True,
        "v0.9 authority runtime identity was not proven",
    )
    _require(
        production.get("host_build") == production.get("guest_installed"),
        "v0.9 authority runtime host/guest bytes differ",
    )
    adversarial = _json(_bundle_file(bundle, "V09-ADVERSARIAL-EVIDENCE.json"))
    _require(
        adversarial.get("schema_version") == 1
        and adversarial.get("repository") == REPOSITORY
        and adversarial.get("source_sha") == envelope["source"]["commit_sha"]
        and adversarial.get("result") == "passed",
        "v0.9 adversarial evidence is not an exact-source pass",
    )
    transcript_path = _bundle_file(bundle, "guest-qualification.txt")
    transcript = _text(transcript_path)
    binding = adversarial.get("transcript")
    _require(
        isinstance(binding, dict)
        and binding.get("path") == transcript_path.name
        and binding.get("sha256") == _sha256(transcript_path)
        and binding.get("size") == transcript_path.stat().st_size,
        "v0.9 adversarial transcript identity mismatch",
    )
    required = [
        "bootstrap_effect_started=durable",
        "bootstrap_producer=linura-firstboot",
        "bootstrap_restart=reobserved",
        "system_restart=persistent-qemu-power-cycle",
        "clone_machine_binding=cross-hardware-rejected",
        "qualification_transport=explicit-out-of-band-ssh",
        "security_baseline=q8-fixture-passed",
        "security_baseline=inbound-default-deny",
        "owner_enrollment=owner-enrollment-pending",
        "preparer_authority_inherited=false",
        "manifest_replay=cross-machine-rejected",
        "manifest_command_field=rejected",
        "q11_migration=real-v08-sqlite-stores",
        "q11_backup_restore=injected-library-failure-restored",
        "q11_update_restart=reobserve-no-blind-replay",
        "q11_package_transaction=dpkg-killed-mid-postinst",
        "q11_package_reconcile=dpkg-configure-authoritative",
        "q11_package_poststate=authoritatively-verified",
        "q11_indeterminate=recovery-required",
        "native_recovery=available_without_firstboot_network_or_model",
    ]
    required.extend(
        f"prepared_restart_boundary_{index:02d}=persistent-qemu-power-cycle"
        for index in range(1, 14)
    )
    required.extend(
        f"restart_boundary_{index:02d}=persistent-qemu-power-cycle"
        for index in range(1, 14)
    )
    _require_markers(transcript, required, "v0.9 adversarial transcript")
    source_contracts = _required_list(
        primary.get("source_contracts"), "v0.9 source-contract inventory mismatch"
    )
    _require(
        isinstance(source_contracts, list)
        and len(source_contracts) == 12
        and all(isinstance(item, str) and item for item in source_contracts),
        "v0.9 source-contract inventory mismatch",
    )
    return _outcome(
        adapter="v09-qualification-semantic-v1",
        test_ids=["qualification/v0.9/result-v1"],
        contract_ids=["qualification/v0.9/v1"],
        claims=[
            "offline-firstboot-vm-pass-revalidated",
            "production-authority-host-guest-bytes-matched",
            "adversarial-transcript-byte-binding-revalidated",
            "bootstrap-restart-and-machine-binding-adversarial-markers-proved",
            "security-baseline-and-owner-enrollment-markers-proved",
            "migration-update-dpkg-and-native-recovery-markers-proved",
            "all-thirteen-restart-boundaries-proved",
        ],
        environment_verified=_aggregate_environment_verified(
            envelope, "qualification/ubuntu-24.04-lts/amd64/qemu-tcg-headless"
        ),
        details={
            "source_contracts": len(source_contracts),
            "adversarial_markers": len(required),
        },
    )


def _verify_native_device_probes(bundle: Path, artifacts: dict[str, Any]) -> None:
    """Replay the installed no-panel and disposable USB probes. Neither proves a write."""

    def read(name: str, limit: int) -> str:
        path = _bundle_file(bundle, name)
        data = _stable_bytes(path, limit=limit)
        _require(
            artifacts.get(name)
            == {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
            "unbound backlight evidence",
        )
        try:
            return data.decode("utf-8")
        except UnicodeError as exc:
            raise VerificationError("invalid backlight evidence encoding") from exc

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(pairs)
        _require(len(obj) == len(pairs), "duplicate backlight evidence key")
        return obj

    def decode(text: str) -> dict[str, Any]:
        try:
            return _required_object(
                json.loads(text, object_pairs_hook=unique), "invalid backlight record"
            )
        except (ValueError, RecursionError) as exc:
            raise VerificationError("invalid backlight evidence") from exc

    report = decode(read("s17-native-bootstrap.json", 65536))
    session = _required_object(report.get("session"), "missing graphical login")
    observer = read("s21-storage-observer.sha256", 128)
    reference = read("s21-reference-observer.sha256", 128)
    storage = _required_object(
        report.get("storage_inventory"), "missing UDisks2 guest probe"
    )
    _require(
        set(storage)
        == {
            "claim",
            "version",
            "device_number",
            "disk_sequence",
            "size_bytes",
            "provider_owner",
            "provider_invocation",
            "replacement_owner",
            "replacement_invocation",
            "old_owner_gone",
            "kernel_usb",
            "provider_agrees",
            "observer_sha256",
            "subject",
            "replacement_subject",
            "login_uid",
            "login_session",
            "login_generation",
            "inventory_bindings",
            "strict_mount_view",
            "raw_lock_cycle",
            "raw_open_cycle",
            "foreign_open_cycle",
            "reference_sha256",
            "reference_cycle",
            "device_policy",
            "usb_defaults",
            "queued_transfer",
            "base_policies_observed",
            "pinned_replacement_refused",
            "transactions_qualified",
        }
        and storage["claim"] == "udisks2-disposable-inventory-only"
        and isinstance(storage["version"], str)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", storage["version"]) is not None
        and isinstance(storage["provider_owner"], str)
        and re.fullmatch(r":[0-9]+\.[0-9]+", storage["provider_owner"]) is not None
        and all(
            type(storage[k]) is int and 0 < storage[k] < 2**64
            for k in ("device_number", "disk_sequence", "size_bytes")
        )
        and isinstance(storage["replacement_owner"], str)
        and re.fullmatch(r":[0-9]+\.[0-9]+", storage["replacement_owner"]) is not None
        and storage["replacement_owner"] != storage["provider_owner"]
        and all(
            isinstance(storage[k], str)
            and re.fullmatch("[0-9a-f]{32}", storage[k]) is not None
            and storage[k] != "0" * 32
            for k in ("provider_invocation", "replacement_invocation")
        )
        and storage["replacement_invocation"] != storage["provider_invocation"]
        and storage["old_owner_gone"] is True
        and storage["size_bytes"] == 67108864
        and storage["provider_agrees"] is True
        and storage["kernel_usb"] is True
        and isinstance(storage["observer_sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", storage["observer_sha256"]) is not None
        and storage["observer_sha256"] != "0" * 64
        and observer == storage["observer_sha256"] + "  s21-storage-observer\n"
        and type(storage["login_uid"]) is int
        and 0 < storage["login_uid"] < 2**32
        and str(storage["login_uid"]) == session.get("User")
        and storage["login_session"] == session.get("Id")
        and storage["login_generation"] == session.get("TimestampMonotonic")
        and all(
            isinstance(storage[k], str)
            and len(storage[k]) <= 128
            and re.fullmatch(r":[0-9]+\.[0-9]+", storage[k]) is not None
            for k in ("subject", "replacement_subject")
        )
        and len(
            {
                storage[k]
                for k in (
                    "subject",
                    "replacement_subject",
                    "provider_owner",
                    "replacement_owner",
                )
            }
        )
        == 4
        and storage["strict_mount_view"] in ("stack-denied", "unstacked")
        and isinstance(storage["inventory_bindings"], list)
        and len(storage["inventory_bindings"]) == 2
        and all(
            isinstance(d, str)
            and re.fullmatch("[0-9a-f]{64}", d) is not None
            and d != "0" * 64
            for d in storage["inventory_bindings"]
        )
        and storage["inventory_bindings"][0] != storage["inventory_bindings"][1]
        and storage["raw_lock_cycle"] == ["clear", "busy", "clear"]
        and storage["raw_open_cycle"]
        == ["quiet", "unlocked-open", "locked", "closed-veto"]
        and storage["foreign_open_cycle"] == ["quiet", "closed-veto"]
        and isinstance(storage["reference_sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", storage["reference_sha256"]) is not None
        and storage["reference_sha256"] not in ("0" * 64, storage["observer_sha256"])
        and reference == storage["reference_sha256"] + "  s21-reference-observer\n"
        and storage["reference_cycle"] == ["absent", "held-before-start", "absent"]
        and storage["device_policy"] == ["allowed", "denied-existing-readable"]
        and storage["usb_defaults"] == "automatic"
        and storage["queued_transfer"] == ["mapped-after-close", "receive-denied"]
        and storage["base_policies_observed"] is True
        and storage["pinned_replacement_refused"] is True
        and storage["transactions_qualified"] is False,
        "invalid disposable UDisks2 inventory evidence",
    )
    observed = _required_object(
        report.get("backlight_absence"), "missing backlight probe"
    )
    _require(
        type(report.get("schema_version")) is int
        and report["schema_version"] == 1
        and report.get("automatic_owner_activation") is True
        and report.get("claim") == "native-session-bootstrap-only"
        and report.get("release_support_promotion") is False
        and report.get("native_authentication_qualified") is False
        and report.get("s17_complete") is False
        and all(
            session.get(k) == v
            for k, v in {
                "Class": "user",
                "Active": "yes",
                "Remote": "no",
                "LockedHint": "no",
                "Type": "wayland",
                "Seat": "seat0",
                "State": "active",
            }.items()
        ),
        "invalid backlight login scope",
    )
    lock = report.get("lock_resource")
    if not isinstance(lock, str):
        raise VerificationError("missing backlight lock")
    match = _required_match(
        re.fullmatch(
            r"session:lock:([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}):([1-9][0-9]{0,9}):([a-zA-Z0-9]{1,64}):([1-9][0-9]{0,19}):([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}):([1-9][0-9]{0,19})",
            lock,
        ),
        "malformed backlight lock",
    )
    boot, uid, login, created, owner, generation = match.groups()
    boot = boot.replace("-", "")
    _require(
        boot != "0" * 32
        and owner.replace("-", "") != "0" * 32
        and 1000 <= int(uid) < 2**32
        and login not in ("self", "auto", "current")
        and int(created) < 2**64
        and int(generation) < 2**64
        and (uid, login, created)
        == tuple(session.get(k) for k in ("User", "Id", "TimestampMonotonic")),
        "backlight lock and login disagree",
    )
    pid = observed.get("authority_pid")
    invocation = observed.get("authority_invocation")
    replacement_pid = observed.get("replacement_pid")
    replacement_invocation = observed.get("replacement_invocation")
    required = {
        "outside_login_refused",
        "foreign_peer_refused",
        "unsafe_entry_refused",
        "worker_exit_refused",
        "polkit_challenge_required",
        "single_use_inventory",
    }
    _require(
        set(observed)
        == required
        | {
            "images",
            "authority_pid",
            "authority_invocation",
            "replacement_pid",
            "replacement_invocation",
            "claim",
            "brightness_qualified",
        }
        and observed["claim"] == "original-login-empty-inventory-only"
        and all(observed[key] is True for key in required)
        and observed["brightness_qualified"] is False
        and type(pid) is int
        and 1 < pid <= 2147483647
        and isinstance(invocation, str)
        and re.fullmatch(r"[a-f0-9]{32}", invocation) is not None
        and invocation != "0" * 32
        and type(replacement_pid) is int
        and 1 < replacement_pid <= 2147483647
        and replacement_pid != pid
        and isinstance(replacement_invocation, str)
        and re.fullmatch(r"[a-f0-9]{32}", replacement_invocation) is not None
        and replacement_invocation not in ("0" * 32, invocation),
        "unverified backlight refusal or unsupported qualification claim",
    )

    hashes = read("s21-backlight-images.sha256", 512)
    images = _required_object(observed["images"], "missing installed backlight digests")
    names = ("linura-backlight-worker", "linura-backlight-probe")
    _require(
        set(images) == set(names)
        and all(
            isinstance(d, str) and HEX64.fullmatch(d) and d != "0" * 64
            for d in images.values()
        )
        and images[names[0]] != images[names[1]]
        and hashes == "".join(f"{images[name]}  {name}\n" for name in names),
        "installed backlight images disagree with the release build",
    )

    # The second daemon must deny access before any new worker starts.
    unavailable = "diagnostic refused at worker-connect"
    release = "challenged worker completed single-use inventory read"
    success = "verified original-login empty inventory"
    expected = (
        (pid, invocation, "diagnostic refused at caller-session"),
        (pid, invocation, release),
        (pid, invocation, success),
        (pid, invocation, unavailable),
        (replacement_pid, replacement_invocation, unavailable),
        (replacement_pid, replacement_invocation, release),
        (replacement_pid, replacement_invocation, success),
    )
    lines = read("s21-backlight-events.jsonl", 16384).splitlines()
    _require(len(lines) == len(expected), "missing or repeated backlight event")
    previous = int(created)
    for line, (event_pid, event_invocation, message) in zip(
        lines, expected, strict=True
    ):
        event = decode(line)
        stamp = event.get("__MONOTONIC_TIMESTAMP")
        if not isinstance(stamp, str) or not re.fullmatch("[1-9][0-9]{0,19}", stamp):
            raise VerificationError("invalid backlight journal timestamp")
        current = int(stamp)
        _require(
            event.get("_BOOT_ID") == boot
            and event.get("_PID") == str(event_pid)
            and event.get("_SYSTEMD_UNIT") == "linura-authorityd.service"
            and event.get("_SYSTEMD_INVOCATION_ID") == event_invocation
            and event.get("MESSAGE") == "linura-backlight: " + message
            and previous <= current < 2**64,
            "foreign, stale or out-of-order backlight journal event",
        )
        previous = current


def _verify_v010(
    root: Path, bundle: Path, primary: dict[str, Any], envelope: dict[str, Any]
) -> dict[str, Any]:
    _common_primary(primary, envelope)
    _require(
        primary.get("schema_version") == 1 and primary.get("result") == "passed",
        "v0.10 shell primary result mismatch",
    )
    contract_path = _repo_file(root, "contracts/v010-shell-runtime-qualification.toml")
    contract = tomllib.loads(_text(contract_path))
    _require(primary.get("claim") == contract["claim"], "v0.10 runtime claim mismatch")
    _require(
        primary.get("target_profile") == contract["target_profile"],
        "v0.10 target profile mismatch",
    )
    for field, path_name in (
        ("runtime_contract", "contracts/v010-shell-runtime-qualification.toml"),
        ("substrate_contract", "contracts/v010-shell-runtime-substrate.toml"),
        (
            "workstation_acceptance_contract",
            "contracts/v010-workstation-acceptance.toml",
        ),
    ):
        binding = primary.get(field)
        path = _repo_file(root, path_name)
        _require(
            isinstance(binding, dict)
            and binding.get("path") == path_name
            and binding.get("sha256") == _sha256(path),
            f"v0.10 {field} identity mismatch",
        )
    _require_base_image_binding(primary, envelope)
    virtualization = _required_object(
        primary.get("virtualization"), "v0.10 acceleration binding is missing"
    )
    _require(
        virtualization.get("acceleration")
        == contract["vm_acceleration"]
        == _envelope_guest_environment(envelope).get("acceleration"),
        "v0.10 runtime acceleration does not match contract and execution subject",
    )
    cases_text = _text(_bundle_file(bundle, "cases.tsv"))
    observed: dict[str, str] = {}
    for line in cases_text.splitlines():
        parts = line.split("\t", 1)
        _require(
            len(parts) == 2 and parts[0] not in observed,
            "v0.10 case transcript is malformed",
        )
        observed[parts[0]] = parts[1]
    _require(
        set(observed) == set(contract["required_cases"]),
        "v0.10 required case set mismatch",
    )
    _require(
        all(value == "passed" for value in observed.values()),
        "v0.10 runtime case did not pass",
    )
    _require(
        primary.get("cases") == observed,
        "v0.10 primary case map disagrees with retained transcript",
    )

    metadata_path = _bundle_file(bundle, "workstation-runtime.metadata.json")
    recording_path = _bundle_file(bundle, "workstation-runtime.mkv")
    digest_path = _bundle_file(bundle, "workstation-runtime.sha256")
    metadata = _json(metadata_path)
    _require(
        metadata.get("source_sha") == envelope["source"]["commit_sha"],
        "v0.10 recording source mismatch",
    )
    _require(
        metadata.get("sha256") == _sha256(recording_path),
        "v0.10 recording digest mismatch",
    )
    _require(
        _text(digest_path).strip()
        == f"{_sha256(recording_path)}  {recording_path.name}",
        "v0.10 recording digest sidecar mismatch",
    )
    recording_binding = primary.get("workstation_recording")
    _require(
        isinstance(recording_binding, dict)
        and recording_binding.get("sha256") == _sha256(recording_path)
        and recording_binding.get("metadata_sha256") == _sha256(metadata_path)
        and recording_binding.get("scope") == "captured-automated-wayland-session",
        "v0.10 primary recording identity mismatch",
    )

    # Re-run the repository-owned FFV1/Matroska semantic verifier over the
    # retained bytes rather than trusting the workflow-generated metadata.
    from tools import workstation_acceptance

    acceptance_contract = workstation_acceptance.load_contract(
        _repo_file(root, "contracts/v010-workstation-acceptance.toml")
    )
    verified_recording = workstation_acceptance.verify_recording(
        recording_path,
        contract=acceptance_contract,
        source_sha=envelope["source"]["commit_sha"],
    )
    _require(
        verified_recording.get("sha256") == _sha256(recording_path),
        "v0.10 recording verifier digest mismatch",
    )

    artifacts = _required_object(
        primary.get("artifacts"), "v0.10 retained artifact bindings are missing"
    )
    _require(
        bool(artifacts),
        "v0.10 retained artifact bindings are missing",
    )
    _verify_native_device_probes(bundle, artifacts)
    for name, binding in artifacts.items():
        _require(
            isinstance(binding, dict) and set(binding) == {"sha256", "size"},
            f"v0.10 artifact binding is malformed: {name}",
        )
        path = _bundle_file(bundle, name)
        _require(
            binding["sha256"] == _sha256(path)
            and binding["size"] == path.stat().st_size,
            f"v0.10 artifact bytes disagree with primary: {name}",
        )
    _require(
        primary.get("release_support_promotion") is False,
        "v0.10 development evidence attempted release promotion",
    )
    return _outcome(
        adapter="v010-shell-runtime-semantic-v1",
        test_ids=["qualification/v0.10/shell-runtime/result-v1"],
        contract_ids=["qualification/v0.10/shell-runtime/v1"],
        claims=[
            "all-reviewed-runtime-cases-passed",
            "runtime-substrate-and-acceptance-contract-digests-matched",
            "retained-artifact-map-revalidated",
            "ffv1-recording-semantically-reverified",
            "recording-source-and-byte-identity-matched",
            "development-evidence-did-not-promote-release-support",
        ],
        environment_verified=_machine_environment_verified(
            primary, envelope, virtualization="kvm", acceleration="kvm"
        ),
        details={"runtime_cases": len(observed), "retained_artifacts": len(artifacts)},
    )


ADAPTER_IDS = {
    "vm-acceptance": "vm-acceptance-semantic-v1",
    "control1-plan-preview-vm": "control1-plan-preview-vm-semantic-v1",
    "v04-durability": "v04-durability-semantic-v1",
    "v04-enospc": "v04-enospc-semantic-v1",
    "v05-executor-verifier": "v05-executor-verifier-semantic-v1",
    "v06-managed-lifecycle": "v06-managed-lifecycle-semantic-v2",
    "v07-library": "v07-library-semantic-v1",
    "v08-agent": "v08-agent-semantic-v1",
    "v09-qualification": "v09-qualification-semantic-v1",
    "v010-shell-runtime": "v010-shell-runtime-semantic-v1",
}


def verify_retained_evidence(
    *,
    root: Path,
    lane_id: str,
    bundle: Path,
    primary: dict[str, Any],
    envelope: dict[str, Any],
) -> dict[str, Any]:
    if lane_id == "vm-acceptance":
        return _verify_vm(
            root,
            lane_id,
            bundle,
            primary,
            envelope,
            required_scenario=None,
            test_id="qualification/vm-acceptance/result-v1",
            contract_id="qualification/vm-acceptance/v1",
        )
    if lane_id == "control1-plan-preview-vm":
        return _verify_vm(
            root,
            lane_id,
            bundle,
            primary,
            envelope,
            required_scenario="control1-plan-preview",
            test_id="qualification/control1-plan-preview/result-v1",
            contract_id="qualification/control1-plan-preview/v1",
        )
    if lane_id == "v04-durability":
        return _verify_v04_durability(root, bundle, primary, envelope)
    if lane_id == "v04-enospc":
        return _verify_v04_enospc(root, bundle, primary, envelope)
    if lane_id == "v05-executor-verifier":
        return _verify_v05(root, bundle, primary, envelope)
    if lane_id == "v06-managed-lifecycle":
        return _verify_v06(root, bundle, primary, envelope)
    if lane_id == "v07-library":
        return _verify_v07(root, bundle, primary, envelope)
    if lane_id == "v08-agent":
        return _verify_v08(root, bundle, primary, envelope)
    if lane_id == "v09-qualification":
        return _verify_v09(root, bundle, primary, envelope)
    if lane_id == "v010-shell-runtime":
        return _verify_v010(root, bundle, primary, envelope)
    raise VerificationError(
        f"no reviewed semantic verifier adapter for lane: {lane_id}"
    )
