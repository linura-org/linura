#!/usr/bin/env python3
"""Stream only closed S21 progress labels from a retained diagnostic stream."""

from __future__ import annotations

from pathlib import Path
import re
import runpy
import sys
from typing import BinaryIO, TextIO

HERE = Path(__file__).resolve().parent
NATIVE = frozenset(
    label.encode("ascii")
    for label in runpy.run_path(str(HERE / "native-auth-fixture.py"))["DISPLAY_STAGES"]
)
LAYOUT = runpy.run_path(str(HERE / "qualify-s21-layout.py"))
FIXED = frozenset(
    (
        b"S21 starting disposable DRM guest",
        b"S21 DRM guest cloud-init completed",
        b"S21 DRM guest did not reach authenticated SSH readiness",
        b"S21 SSH transport session isolation failed",
        b"S21 staging exact-source native runtime",
        b"S21 DRM guest observer verified the initial inventory",
        b"S21 provisioning native owner and compositor",
        b"S21 stock continuity observer ready",
        b"S21 stock continuity observer unavailable",
        b"S21 exact-source native session ready",
        b"S21 protected lock",
        b"S21 baseline observation",
        b"S21 protected display Apply",
        b"S21 protected response prompt present",
        b"S21 Polkit uevent diagnostic unavailable",
        b"S21 pending display connector disconnect",
        b"S21 pending display connector disconnected",
        b"S21 pending display connector Keep refused",
        b"S21 pending display connector status observed",
        b"S21 pending display connector scanout observed",
        b"S21 pending display connector reconnected",
        b"S21 pending display compositor SIGKILL",
        b"S21 seat replacement handover",
        b"S21 seat replacement owner",
        b"S21 seat replacement scanout",
        b"S21 seat replacement denial",
        b"S21 seat replacement readback",
        b"S21 layout qualification refused: S21 replacement owner failed during handover",
        b"S21 layout qualification refused: S21 replacement owner supervision is malformed",
        b"S21 pending display cold journal fault",
        b"S21 pending display native owner SIGKILL",
        b"S21 pending display power and focus conflict",
        b"S21 concurrent power and focus checks passed",
        b"S21 ordinary completion correlated with independent scanout",
        b"S21 protected decision confirm-display-layout",
        b"S21 protected decision revert-display-layout",
        b"S21 display failure stages unavailable",
        b"S21 layout qualification refused: S21 display receipt identity or schema refused",
    )
    + tuple(
        f"S21 layout qualification refused: S21 display receipt phase refused ({state})".encode(
            "ascii"
        )
        for state in LAYOUT["DISPLAY_RECEIPT_STATES"] | {"unknown"}
    )
    + tuple(b"S21 native stage " + label for label in NATIVE)
    + tuple(
        f"S21 native write interruption {stage} {phase}".encode("ascii")
        for stage in ("armed", "stopped", "replaced")
        for phase in LAYOUT["NATIVE_WRITE_CASES"].values()
    )
    + tuple(
        ("S21 qualification continuation " + step).encode("ascii")
        for name in (
            "KEPT_RELEASE_STEPS",
            "ROOT_REPLACEMENT_STEPS",
            "ORIGINAL_RESTORATION_STEPS",
            "ORIGINAL_FINALIZATION_STEPS",
        )
        for step in LAYOUT[name]
    )
)
PAGE = re.compile(rb"S21 protected review page ([1-9][0-9]?)/([1-9][0-9]?)")
POLKIT_UEVENT = re.compile(
    rb"S21 Polkit uevent diagnostic (?:apply|ordinary-release) helpers=([0-9]{1,2}) "
    rb"global=([0-9]{1,4}) visible=([0-9]{1,4}) missing=([0-9]{1,4})"
)
GUEST_TIMING = re.compile(rb"S21 guest timing [0-9]{1,9} ms ([a-z0-9-]{1,80})")
RUNNER_TIMING = re.compile(
    rb"S21 runner timing [0-9]{1,6} ms "
    rb"(?:(?:ordinary|original-(?:prepare|reserve|spend|final))-interstage-kms|original-end-to-end)"
)
OWNER_EXIT = re.compile(
    rb"S21 display owner (?:same|replaced|lost) "
    rb"(?:active|activating|deactivating|inactive|failed) [0-6] ([0-9]{1,3})"
)
FAILURE = b"S21 display failure stages "
REFUSALS = tuple(
    b"S21 layout qualification refused: " + reason + b"categories="
    for reason in (
        b"native action result differs from its required acceptance outcome: exit=1; ",
        b"native action ended before the required real interaction: exit=1; ",
        b"S21 concurrent unlock failed: native action did not return the required authoritative denial: ",
        b"S21 concurrent suspend failed: native action did not return the required authoritative denial: ",
    )
)
CATEGORIES = tuple(
    code.encode("ascii")
    for code, _ in runpy.run_path(str(HERE / "qualify-native-auth.py"))[
        "FAILURE_MARKERS"
    ]
)


def visible(line: bytes) -> bool:
    if line in FIXED:
        return True
    if page := PAGE.fullmatch(line):
        return int(page[1]) <= int(page[2])
    if timing := GUEST_TIMING.fullmatch(line):
        return timing[1] in NATIVE and (
            b"ordinary" in timing[1]
            or timing[1].startswith(
                (
                    b"control-original-",
                    b"compositor-original-",
                    b"root-original-",
                    b"owner-original-frame-",
                    b"owner-original-transfer-",
                )
            )
        )
    if RUNNER_TIMING.fullmatch(line):
        return True
    if owner := OWNER_EXIT.fullmatch(line):
        return int(owner[1]) <= 255
    if report := POLKIT_UEVENT.fullmatch(line):
        helpers, advance, visible, missing = (int(value) for value in report.groups())
        return helpers < 16 and advance <= 1024 and visible + missing == advance
    if line.startswith(FAILURE):
        stages = line.removeprefix(FAILURE).split(b",")
        return len(stages) <= 16 and all(stage in NATIVE for stage in stages)
    for prefix in REFUSALS:
        if line.startswith(prefix):
            # Only the runner's exact vocabulary and order can cross the
            # boundary. Reject duplicate, reordered and unrecognized fields.
            codes = line.removeprefix(prefix).split(b",")
            return len(codes) <= 16 and codes == [
                code for code in CATEGORIES if code in codes
            ]
    return False


def stream_progress(source: BinaryIO, target: TextIO) -> None:
    # Read a bounded line at a time. Never reinterpret the suffix of a dropped
    # long line as a standalone report. Keep draining stderr after the log cap
    # so the evidence tee and real case still receive the same complete stream.
    continuing = False
    emitted = 0
    while chunk := source.readline(1024):
        complete = chunk.endswith(b"\n")
        if complete and not continuing and emitted < 512 and visible(chunk[:-1]):
            print(chunk[:-1].decode("ascii"), file=target, flush=True)
            emitted += 1
        continuing = not complete


if __name__ == "__main__":
    stream_progress(sys.stdin.buffer, sys.stdout)
