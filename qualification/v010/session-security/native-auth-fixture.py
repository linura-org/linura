#!/usr/bin/env python3
"""Fixed ephemeral authentication and progress in the disposable native guest.

No response is accepted in arguments, environment, logs or retained fixtures.
Distribution PAM/Polkit and production authority checks are never changed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

ROOT = Path("/opt/linura-source/qualification/v010/session-security")
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
DISPLAY_PREFIX = "linura-s21-display: "
DISPLAY_STAGES = (
    "owner-window",
    "owner-wire-status",
    "owner-wire-poll-expired",
    "owner-wire-denied",
    "owner-wire-invalid-status",
    "owner-wire-roundtrip",
    "owner-wire-incomplete",
    "owner-ready-regressed",
    "owner-focus-epoch",
    "owner-armed-focus",
    "owner-review-arm",
    "owner-review-armed",
    "owner-review-complete",
    "owner-review-revision-refused",
    "owner-authentication-arm",
    "owner-authentication-ready",
    "owner-auth-origin-refused",
    "owner-auth-frame-refused",
    "owner-prompt-scope-refused",
    "owner-polkit-origin-refused",
    "owner-polkit-users-refused",
    "owner-polkit-request",
    "owner-identity-input-ready",
    "owner-identity-input-retired",
    "owner-pam-challenge",
    "owner-pam-prepare-refused",
    "owner-pam-frame-refused",
    "owner-pam-input-ready",
    "owner-pam-revision-refused",
    "control-polkit-request",
    "control-polkit-refused",
    "control-polkit-approved",
    "control-display-consumed",
    "control-apply-dispatch",
    "control-apply-no-reply",
    "control-apply-rejected",
    "control-attempt-unavailable",
    "control-verifier-refused",
    "control-ordinary-root-peer",
    "control-ordinary-root-call",
    "control-ordinary-root-checkpoint",
    "control-ordinary-root-recheck",
    "control-ordinary-root-identity",
    "control-ordinary-root-budget",
    "executor-protection-begun",
    "executor-begin-role",
    "executor-begin-root-peer",
    "executor-begin-call",
    "executor-begin-reply",
    "executor-begin-recheck",
    "root-begin-peer",
    "root-begin-busy",
    "root-begin-reservation",
    "root-begin-kernel",
    "root-begin-deadline",
    "root-begin-recheck",
    "root-uevent-sysfs",
    "root-uevent-sequence",
    "root-uevent-socket",
    "root-uevent-buffer",
    "root-uevent-bind",
    "root-uevent-power",
    "root-uevent-sequence-gap",
    "root-uevent-device-change",
    "root-uevent-sequence-race",
    "root-uevent-drain",
    "root-uevent-connector",
    "root-ordinary-control",
    "root-ordinary-admission",
    "root-ordinary-original-before",
    "root-ordinary-control-recheck",
    "root-ordinary-original-after",
    "root-ordinary-witness",
    "root-ordinary-witness-poisoned",
    "root-ordinary-checkpoint",
    "root-ordinary-kernel-before",
    "root-ordinary-kernel-after",
    "root-ordinary-power",
    "root-ordinary-startup",
    "executor-checkpoint-ready",
    "executor-checkpoint-refused",
    "executor-owner-replied",
    "executor-owner-refused",
    "executor-protection-refused",
    "root-checkpoint-startup",
    "root-checkpoint-witness",
    "owner-apply-sample-refused",
    "owner-apply-proof-refused",
    "owner-apply-native",
    "compositor-apply-received",
    "compositor-apply-fence",
    "compositor-apply-rejected",
    "compositor-modeset-buffer-refused",
    "compositor-modeset-test-refused",
    "compositor-modeset-target-refused",
    "compositor-modeset-opaque-refused",
    "compositor-modeset-protection-refused",
    "compositor-modeset-commit-refused",
    "compositor-modeset-committed",
    "compositor-disable-refused",
    "compositor-disable-committed",
    "compositor-ordinary-scope",
    "compositor-ordinary-wire",
    "compositor-ordinary-state",
    "compositor-ordinary-consumed",
    "compositor-ordinary-input",
    "compositor-ordinary-current",
    "compositor-ordinary-material",
    "compositor-ordinary-phase",
    "compositor-ordinary-source",
    "compositor-ordinary-clock",
    "compositor-ordinary-review",
    "compositor-ordinary-configure",
    "compositor-frame-submit",
    "compositor-frame-present",
    "compositor-status-refresh",
    "compositor-cursor-fence",
    "compositor-cursor-commit",
    "compositor-cursor-applied",
    "compositor-startup-reject",
    "compositor-startup-opaque",
    "compositor-scene-admitted",
    "compositor-surface-attached",
    "compositor-surface-acked",
    "compositor-review-ready",
    "compositor-begin-protection",
    "compositor-begin-input",
    "compositor-begin-held-input",
    "compositor-begin-inventory",
    "compositor-begin-scope",
    "compositor-begin-replay",
    "compositor-begin-retirement",
    "compositor-state-inventory",
    "compositor-state-cancelled",
    "compositor-state-inventory-change",
    "compositor-state-clock-regressed",
    "compositor-state-deadline",
    "compositor-content-commit",
    "compositor-content-bound",
    "compositor-frame-queue",
    "compositor-wire-begin",
    "compositor-wire-attach",
    "compositor-wire-ack",
    "compositor-wire-status",
)


def require_guest() -> None:
    if os.geteuid() != 0:
        raise RuntimeError(
            "native authentication fixture requires the root disposable guest"
        )
    for path in reversed(ROOT.parents):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError(
                "native authentication fixture source is not root immutable"
            )
    for path in (ROOT,):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("native authentication fixture directory is untrusted")
    for name in ("native-auth-fixture.py", "provision-native-session.py"):
        metadata = (ROOT / name).lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
        ):
            raise RuntimeError("native authentication fixture helper is untrusted")
    spec = importlib.util.spec_from_file_location(
        "s17_auth_provision", ROOT / "provision-native-session.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("native authentication fixture guest guard is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.require_disposable_guest()


def require_locked_fixture_account() -> None:
    path = Path("/etc/shadow")
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o077
        or metadata.st_nlink != 1
    ):
        raise RuntimeError(
            "native authentication fixture account database is untrusted"
        )
    # Inspect only the fixed disposable account's lock marker. Never retain,
    # return or log a hash; an existing usable password refuses replacement.
    with path.open("rb") as source:
        for _ in range(4096):
            line = source.readline(4097)
            if not line or len(line) > 4096:
                break
            if line.startswith(b"linura:"):
                marker = line.split(b":", 2)[1]
                if marker.startswith((b"!", b"*")):
                    return
                break
    raise RuntimeError(
        "native authentication fixture account is not initially password-locked"
    )


def operate(action: str, response: bytes | None = None) -> None:
    require_guest()
    if action == "set-response":
        require_locked_fixture_account()
        if response is None or re.fullmatch(rb"[a-f0-9]{24}\n", response) is None:
            raise RuntimeError("native authentication fixture response is unsupported")
        arguments = ["/usr/bin/chpasswd"]
        payload = b"linura:" + response
    elif action == "clear-response" and response is None:
        arguments = ["/usr/bin/passwd", "--lock", "linura"]
        payload = None
    else:
        raise RuntimeError("unsupported fixed native authentication fixture action")
    try:
        result = subprocess.run(
            arguments,
            input=payload,
            env=ENVIRONMENT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(
            "native authentication fixture account operation failed"
        ) from None
    if result.returncode != 0:
        raise RuntimeError(
            "native authentication fixture account operation was refused"
        )
    if action == "clear-response":
        # A subprocess acknowledgement is not proof the password lock returned.
        require_locked_fixture_account()


def display_journal(*, follow: bool = False) -> list[str]:
    uid = pwd.getpwnam("linura").pw_uid
    if not 0 < uid < 2**31:
        raise RuntimeError("native display diagnostics owner is unsupported")
    return [
        "/usr/bin/journalctl",
        "--boot=0",
        "--no-pager",
        "--quiet",
        "--output=cat",
        "--lines=16",
        *(["--follow"] if follow else []),
        "--grep=^" + DISPLAY_PREFIX + "(" + "|".join(DISPLAY_STAGES) + ")$",
        f"_SYSTEMD_UNIT=linura-security-owner@{uid}.service",
        "+",
        "_SYSTEMD_UNIT=linura-s17-session.service",
        "+",
        "_SYSTEMD_UNIT=linura-authorityd.service",
        "+",
        "_SYSTEMD_UNIT=linura-executor-session.service",
        "+",
        "_SYSTEMD_UNIT=linura-display-protection.service",
        "+",
        # PAM may move the compositor process into a session scope.
        "_EXE=/usr/bin/Hyprland",
        f"_UID={uid}",
    ]


def display_diagnostics() -> None:
    result = subprocess.run(
        display_journal(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=ENVIRONMENT,
        timeout=3,
        check=False,
    )
    if result.returncode == 1 and not result.stdout:
        print("[]")
        return
    result.check_returncode()
    labels = [
        row.removeprefix(DISPLAY_PREFIX)
        for row in result.stdout.decode("ascii").splitlines()
    ]
    if len(labels) > 16 or any(label not in DISPLAY_STAGES for label in labels):
        raise RuntimeError("native display diagnostics are malformed")
    print(json.dumps(labels))


def display_progress() -> None:
    # One read-only journal subscription for the case. Its own limit also
    # applies if SSH or the host runner disappears during a quiet interval.
    stages = {
        (DISPLAY_PREFIX + label + "\n").encode("ascii"): label
        for label in DISPLAY_STAGES
    }
    with subprocess.Popen(
        ["/usr/bin/timeout", "--kill-after=1s", "245s", *display_journal(follow=True)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=ENVIRONMENT,
    ) as journal:
        assert journal.stdout is not None
        try:
            continuing = False
            for _ in range(256):
                line = journal.stdout.readline(128)
                if not line:
                    break
                if not continuing and (label := stages.get(line)):
                    print("S21 native stage " + label, flush=True)
                continuing = not line.endswith(b"\n")
        finally:
            if journal.poll() is None:
                journal.terminate()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "set-response",
            "clear-response",
            "display-diagnostics",
            "display-progress",
        ),
    )
    args = parser.parse_args()
    # Guard BEFORE accepting even bounded secret input in an unexpected context.
    require_guest()
    if args.action == "display-diagnostics":
        display_diagnostics()
        return
    if args.action == "display-progress":
        display_progress()
        return
    operate(
        args.action,
        sys.stdin.buffer.read(26) if args.action == "set-response" else None,
    )


if __name__ == "__main__":
    main()
