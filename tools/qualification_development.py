#!/usr/bin/env python3
"""Run focused qualification diagnostics separately from acceptance workflows."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager

from tools import development_workspace as workspace
from tools.s21_restoration_timing import (
    restoration_benchmark,
    restoration_timing,
    timing_lines,
)

ROOT = Path(__file__).resolve().parents[1]
PYTHON = (sys.executable, "-I", "-S")
SCHEMA = "linura-development-qualification-v1"


class Blocked(RuntimeError):
    """The selected test cannot execute in this environment."""


@dataclass(frozen=True)
class Check:
    layer: str
    steps: tuple[tuple[str, ...], ...]
    inputs: tuple[str, ...]
    seconds: int
    unix_socket: bool = False
    cargo_test_target: str | None = None


CARGO = ("cargo", "test", "--locked", "--offline")
TOOLING = (sys.executable, "-m", "unittest", "discover", "-s", "tests/tooling", "-p")
AUTHORITY = (
    *CARGO,
    "-p",
    "linura-authorityd",
    "--features",
    "s21-display-qualification",
    "--test",
    "v06_qualification",
)
AUTHORITY_INPUTS = ("apps/linura-authorityd/", "crates/linura-", "contracts/")
FOCUSED_AUTHORITY = (
    "cargo",
    "rustc",
    "--locked",
    "--offline",
    "--profile",
    "test",
    *AUTHORITY[4:],
    "--message-format=json",
    "--",
    "--cfg",
    "linura_development_qualification",
)
RELEASE_TEST_MODULE = "s21_managed_display::ordinary_release::"
CHECKS = {
    "observation-deadlines": Check(
        "unit",
        ((*CARGO, "-p", "linura-observation-control", "--lib"),),
        ("crates/linura-observation", "crates/linura-provider-sdk/"),
        300,
    ),
    "ordinary-authority": Check(
        "state-machine",
        (
            (
                *AUTHORITY,
                "ordinary_current_verification_reobserves_after_sync_and_refuses_new_drift_or_staleness",
            ),
        ),
        AUTHORITY_INPUTS,
        600,
    ),
    "ordinary-completion": Check(
        "state-machine",
        (
            FOCUSED_AUTHORITY,
            (
                "{executable}",
                "--exact",
                RELEASE_TEST_MODULE + "development_ordinary_completion",
            ),
        ),
        AUTHORITY_INPUTS,
        600,
        cargo_test_target="v06_qualification",
    ),
    "ordinary-native-power": Check(
        "state-machine",
        (
            FOCUSED_AUTHORITY,
            (
                "{executable}",
                "--exact",
                RELEASE_TEST_MODULE + "development_ordinary_native_power",
            ),
        ),
        AUTHORITY_INPUTS,
        600,
        cargo_test_target="v06_qualification",
    ),
    "root-retirement": Check(
        "state-machine",
        (
            FOCUSED_AUTHORITY,
            (
                "{executable}",
                "--exact",
                RELEASE_TEST_MODULE + "development_root_retirement",
            ),
        ),
        AUTHORITY_INPUTS,
        600,
        cargo_test_target="v06_qualification",
    ),
    "recovery-conflicts": Check(
        "state-machine",
        ((*AUTHORITY, "conflicting_recovery_blocks_instead_of_reusing_authority"),),
        AUTHORITY_INPUTS,
        300,
    ),
    "ordinary-lifecycle": Check(
        "state-machine",
        (
            (
                *AUTHORITY,
                "ordinary_handoff_joins_actual_sources_without_replaying_lost_ack_or_committing_on_inspection",
            ),
        ),
        AUTHORITY_INPUTS,
        900,
    ),
    "journal-faults": Check(
        "fault-injection",
        (
            (
                *CARGO,
                "-p",
                "linura-persistence-sqlite",
                "--lib",
                "cold_start_refuses_and_preserves_a_corrupt_header_or_torn_page",
            ),
        ),
        ("crates/linura-persistence", "apps/linura-authorityd/"),
        300,
    ),
    "kernel-events": Check(
        "event-replay",
        ((*TOOLING, "test_s21_drm_connectors.py"),),
        ("qualification/v010/session-security/", "tests/tooling/"),
        120,
        unix_socket=True,
    ),
    "native-transitions": Check(
        "unit",
        (
            (
                "cmake",
                "-S",
                "apps/linura-hyprland-display",
                "-B",
                "{run}/cmake",
                "-DBUILD_TESTING=ON",
            ),
            ("cmake", "--build", "{run}/cmake", "--parallel", "2"),
            ("ctest", "--test-dir", "{run}/cmake", "--output-on-failure"),
        ),
        ("apps/linura-hyprland-display/", "crates/linura-core/src/display_recovery/"),
        300,
        unix_socket=True,
    ),
}
TIMING = re.compile(r"S21 (guest|runner) timing ([0-9]+) ms ([a-z0-9-]+)")


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")


def identity(root: Path) -> tuple[str, bool]:
    sha = workspace.git(root, "rev-parse", "HEAD")
    dirty = bool(
        workspace.git(root, "status", "--porcelain=v1", "--untracked-files=all")
    )
    return sha, dirty


def planned_checks(paths: list[str]) -> list[str]:
    selected: set[str] = set()
    for path in paths:
        matching = {
            name for name, check in CHECKS.items() if path.startswith(check.inputs)
        }
        # A dependency we haven't mapped is never a reason to skip checks.
        if not matching or path in {"Cargo.toml", "Cargo.lock"}:
            return list(CHECKS)
        selected.update(matching)
    return [name for name in CHECKS if name in selected]


def plan(root: Path, base: str) -> dict:
    commit = workspace.git(
        root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}"
    )
    # Disabling rename detection includes both the deleted and added paths.
    changed = workspace.git(
        root, "diff", "--name-only", "--no-renames", "-z", commit, "--"
    )
    untracked = workspace.git(root, "ls-files", "--others", "--exclude-standard", "-z")
    sha, dirty = identity(root)
    paths = sorted(set((changed + untracked).split("\0")) - {""})
    return {
        "source_sha": sha,
        "dirty": dirty,
        "base_sha": commit,
        "changed": paths,
        "suggested": planned_checks(paths),
        "qualification_evidence": False,
    }


@contextmanager
def lock(path: Path) -> Iterator[None]:
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise Blocked("development qualification lock is unsafe")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Blocked("another development run owns this resource") from error
        yield
    finally:
        os.close(fd)


def wait(process: subprocess.Popen, seconds: int) -> int:
    try:
        return process.wait(timeout=seconds)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=10)
        except ProcessLookupError:
            pass
        except subprocess.TimeoutExpired:
            pass
        finally:
            # There can still be children in the group after its leader exits.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if sys.exc_info()[0] is KeyboardInterrupt:
            raise
        return 124


def cargo_executable(log: Path, target: str) -> str:
    executables = set()
    with log.open("rb") as stream:
        for line in stream:
            if not line.startswith(b"{"):
                continue
            event = json.loads(line)
            if (
                event.get("reason") == "compiler-artifact"
                and event["target"]["name"] == target
                and event["target"]["kind"] == ["test"]
                and event["profile"]["test"] is True
                and event["executable"] is not None
            ):
                executables.add(event["executable"])
    if len(executables) != 1:
        raise ValueError(f"Cargo must produce exactly one {target} test executable")
    selected = Path(executables.pop())
    if (
        not selected.is_absolute()
        or not selected.is_file()
        or not os.access(selected, os.X_OK)
    ):
        raise ValueError(f"Cargo returned an unusable {target} test executable")
    return str(selected)


def local_check(root: Path, run: Path, name: str) -> dict:
    check = CHECKS[name]
    lane = run / name
    lane.mkdir(mode=0o700)
    started = time.monotonic()
    if check.unix_socket:
        probe = lane / "probe.sock"
        try:
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(probe))
            probe.unlink()
        except OSError as error:
            return {
                "layer": check.layer,
                "status": "blocked",
                "exit_code": 2,
                "reason": f"local Unix socket fixture is unavailable: {error}",
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            }
    status, code, reason = "passed", 0, None
    executable = None
    for index, step in enumerate(check.steps, 1):
        command = [part.replace("{run}", str(lane)) for part in step]
        if command[0] == "{executable}" and executable is not None:
            command[0] = executable
        if shutil.which(command[0]) is None:
            status, code, reason = "blocked", 2, f"{command[0]} is unavailable"
            break
        log_path = lane / f"step-{index}.log"
        with log_path.open("xb") as log:
            try:
                with subprocess.Popen(
                    command,
                    cwd=root,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                ) as process:
                    code = wait(process, check.seconds)
            except OSError as error:
                status, code, reason = "blocked", 2, str(error)
                break
        # A renamed Rust test with a zero-match filter still exits successfully.
        if code == 0 and step[:2] == ("cargo", "rustc") and check.cargo_test_target:
            try:
                executable = cargo_executable(log_path, check.cargo_test_target)
            except (ValueError, KeyError) as error:
                code, reason = 1, str(error)
        if code == 0 and (step[:2] == ("cargo", "test") or step[0] == "{executable}"):
            with log_path.open("rb") as log:
                if not any(
                    re.fullmatch(rb"running [1-9][0-9]* tests?\n", line) for line in log
                ):
                    code, reason = 1, "the selector executed zero tests"
        if code == 0 and step[0] == "ctest":
            with (lane / f"step-{index}.log").open("rb") as log:
                if not any(line.startswith(b"100% tests passed") for line in log):
                    code, reason = 1, "the selector executed zero tests"
        if code == 0 and step[:3] == TOOLING[:3]:
            with (lane / f"step-{index}.log").open("rb") as log:
                if not any(
                    re.match(rb"Ran [1-9][0-9]* tests? in ", line) for line in log
                ):
                    code, reason = 1, "the selector executed zero tests"
        if code != 0:
            status = "failed"
            if code == 124:
                reason = "development process exceeded its execution budget"
            break
    return {
        "layer": check.layer,
        "status": status,
        "exit_code": code,
        "reason": reason,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def run_local(root: Path, names: list[str], jobs: int) -> int:
    sha, dirty = identity(root)
    run = Path(tempfile.mkdtemp(prefix="linura-qualification-dev-"))
    print(f"Development logs: {run}", file=sys.stderr, flush=True)
    names = list(dict.fromkeys(names))
    checks = {name: {"status": "unexecuted"} for name in CHECKS}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {name: pool.submit(local_check, root, run, name) for name in names}
        for name, future in futures.items():
            checks[name] = future.result()
    report = {
        "schema": SCHEMA,
        "qualification_evidence": False,
        "source_sha": sha,
        "dirty": dirty,
        "checks": checks,
    }
    write_json(run / "report.json", report)
    print(json.dumps(report, indent=2))
    if any(check["status"] == "failed" for check in checks.values()):
        return 1
    return 2 if any(check["status"] == "blocked" for check in checks.values()) else 0


def decode_trace(lines: list[str]) -> dict:
    events = []
    for line in lines:
        if match := TIMING.fullmatch(line):
            clock, duration, stage = match.groups()
            events.append(
                {"clock": clock, "milliseconds": int(duration), "stage": stage}
            )
        else:
            events.append({"message": line})
    report = {"schema": SCHEMA, "qualification_evidence": False, "events": events}
    capped = len(events) >= 512
    if capped:
        report["event_limit_reached"] = True
    if timing := restoration_timing(events):
        # A local progress.log may already have lost the rest of the stream.
        report["original_restoration"] = {"status": "incomplete"} if capped else timing
    return report


def filtered_trace(root: Path, raw: bytes) -> dict:
    # Reuse the runner's finite vocabulary, also when replaying external input.
    filter_script = root / "qualification/v010/session-security/filter-s21-progress.py"
    if len(raw) > 512 * 1024:
        raise Blocked("trace exceeds its replay budget")
    result = subprocess.run(
        [*PYTHON, str(filter_script)],
        input=raw,
        capture_output=True,
        check=True,
        timeout=10,
    )
    return decode_trace(result.stdout.decode("ascii").splitlines())


def replay(root: Path, source: Path) -> int:
    if not stat.S_ISREG(source.lstat().st_mode):
        raise Blocked("trace must be a regular file")
    with source.open("rb") as stream:
        raw = stream.read(512 * 1024 + 1)
    report = filtered_trace(root, raw)
    if report.get("event_limit_reached") and raw.count(b"\n") > 512:
        # Retain exactly the original event prefix. A verbose guest can
        # exhaust it before transfer. Reconstruct the timing summary alone
        # from complete lines using the benchmark's bounded projection.
        timed = filtered_trace(root, timing_lines(raw))
        if timed.get("event_limit_reached"):
            report["original_restoration"] = {"status": "incomplete"}
        elif timing := timed.get("original_restoration"):
            report["original_restoration"] = timing
    if "original_restoration" in report and not raw.endswith(b"\n"):
        report["original_restoration"] = {"status": "incomplete"}
    print(json.dumps(report, indent=2))
    return 0


def main() -> int:
    from tools import s21_development

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    selection = sub.add_parser("plan", help="suggest local checks for a Git diff")
    selection.add_argument("--base", required=True)
    local = sub.add_parser("local", help="run named local regressions")
    local.add_argument("checks", nargs="+", choices=[*CHECKS, "all"])
    local.add_argument("--jobs", type=int, choices=range(1, 5), default=1)
    native = sub.add_parser("s21", help="run one canonical S21 case per fresh KVM boot")
    native.add_argument("case", nargs="?")
    native.add_argument("--repeat", type=int, choices=range(1, 6), default=1)
    native.add_argument("--list", action="store_true")
    sub.add_parser("s21-prepare", help="prepare and verify reusable pinned Arch images")
    playback = sub.add_parser(
        "replay", help="replay retained native observations or decode progress"
    )
    playback.add_argument("trace", type=Path)
    playback.add_argument("--observation", action="store_true")
    benchmark = sub.add_parser(
        "benchmark",
        help="summarize original restoration in focused GitHub KVM diagnostics",
    )
    benchmark.add_argument("--source-sha", required=True)
    benchmark.add_argument(
        "--artifact",
        nargs=2,
        type=Path,
        action="append",
        required=True,
        metavar=("METADATA", "ZIP"),
        help="GitHub artifact API object and its original ZIP, once per attempt",
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == "plan":
            print(json.dumps(plan(ROOT, args.base), indent=2))
            return 0
        if args.command == "local":
            checks = list(CHECKS) if "all" in args.checks else args.checks
            return run_local(ROOT, checks, args.jobs)
        if args.command == "replay":
            if args.observation:
                return s21_development.replay_observation(ROOT, args.trace)
            return replay(ROOT, args.trace)
        if args.command == "benchmark":
            report = restoration_benchmark(
                args.source_sha, args.artifact, lambda raw: filtered_trace(ROOT, raw)
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return int(report["censored_attempts"] > 0)
        if args.command == "s21-prepare":
            return s21_development.prepare(ROOT)
        if args.list:
            if args.case is not None or args.repeat != 1:
                parser.error("--list cannot be combined with a case or repetition")
            print(*s21_development.case_names(ROOT), sep="\n")
            return 0
        if args.case is None:
            parser.error("s21 requires a case or --list")
        return s21_development.run(ROOT, args.case, args.repeat)
    except (Blocked, workspace.WorkspaceError, OSError) as error:
        print(f"Development qualification blocked: {error}", file=sys.stderr)
        return 2
    except (ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Development qualification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    from tools.qualification_development import main as entry

    raise SystemExit(entry())
