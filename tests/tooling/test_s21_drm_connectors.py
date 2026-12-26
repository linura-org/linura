"""Component tests for independent S21 DRM sampling. No guest is simulated."""

from __future__ import annotations

from argparse import Namespace
import base64
from contextlib import nullcontext
from copy import deepcopy
import ctypes
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import ANY, MagicMock, Mock, call, patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "s21_drm_connectors",
    ROOT / "qualification/v010/session-security/s21_drm_connectors.py",
)
assert spec and spec.loader
drm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drm)
progress_spec = importlib.util.spec_from_file_location(
    "s21_progress",
    ROOT / "qualification/v010/session-security/filter-s21-progress.py",
)
assert progress_spec and progress_spec.loader
progress = importlib.util.module_from_spec(progress_spec)
progress_spec.loader.exec_module(progress)

SOURCE_SHA = "a" * 40
BOOT = b"11112222-1234-4567-89ab-0123456789ab\n"
ROWS = [
    {"head": 0, "connector_id": 40, "status": "connected"},
    {"head": 1, "connector_id": 41, "status": "disconnected"},
]


class LayoutCaseTests(unittest.TestCase):
    def test_kept_replacements_require_adoption_before_losing_live_witnesses(self):
        layout = Namespace(**progress.LAYOUT)
        request = "request:v010:display-ordinary-release:" + "1" * 64
        for case in (
            "root-only-kept-adoption",
            "archive-storage-full-refusal",
            "compositor-replacement-kept-adoption",
            "unlocked-two-output-apply-keep",
        ):
            replacement = case != "unlocked-two-output-apply-keep"
            expected = [*layout.ORDINARY_RELEASE_STEPS]
            if replacement:
                expected.append("adopt-released-state")
            step = Mock(return_value=request)
            compare = Mock()
            observe = Mock(side_effect=range(1, len(expected) + 1))
            with (
                self.subTest(case=case),
                patch.dict(
                    layout.ordinary_release.__globals__,
                    qualification_step=step,
                    require_same_routed_modes=compare,
                ),
            ):
                result = layout.ordinary_release(
                    None,
                    None,
                    observe,
                    0,
                    "original",
                    "lock",
                    Mock(),
                    "response",
                    case=case,
                    timing=False,
                )
                self.assertEqual(
                    [entry["stage"] for entry in result["steps"]], expected
                )
                self.assertEqual(
                    compare.call_args_list,
                    [call(i, i + 1) for i in range(len(expected))],
                )
                if replacement:
                    step.assert_called_with(
                        None, None, "adopt-released-state", request, "", None
                    )
                    step.side_effect = [request] * (len(expected) - 1) + [
                        RuntimeError("adoption refused")
                    ]
                    with self.assertRaisesRegex(RuntimeError, "adoption refused"):
                        layout.ordinary_release(
                            None,
                            None,
                            Mock(),
                            0,
                            "original",
                            "lock",
                            Mock(),
                            "response",
                            case=case,
                            timing=False,
                        )

    def test_owner_startup_is_limited_to_absent_read_only_lock_endpoints(self):
        layout = Namespace(**progress.LAYOUT)
        native = layout.sibling("qualify-native-auth")
        guest = native.Guest.__new__(native.Guest)
        absent = "native owner has no authenticated bus connection"
        refusal = "native owner is not the exact immutable supervised invocation: supervision="
        for action, error, starting in (
            ("own-session-lock", absent, True),
            ("own-session-lock", refusal + "state", True),
            ("own-session-lock", refusal + "process", True),
            ("own-session-lock", refusal + "assets", False),
            ("own-session-lock", absent + " deadline", False),
            ("own-session-lock", "native owner has ambiguous bus connections", False),
            ("own-display-snapshot", absent, False),
            ("confirm-display-layout", absent, False),
        ):
            with self.subTest(action=action, error=error):
                guest.ssh = [
                    sys.executable,
                    "-c",
                    "import sys; sys.exit(sys.argv[1])",
                    "linuractl: org.freedesktop.DBus.Error.Failed: " + error,
                ]
                with self.assertRaises(RuntimeError) as raised:
                    guest.run(layout.CLIENT + action)
                self.assertEqual(
                    isinstance(raised.exception, native.NativeOwnerStarting), starting
                )

    def test_replacement_snapshot_binds_first_ready_owner_and_never_retries_proof(self):
        layout = Namespace(**progress.LAYOUT)
        native = layout.sibling("qualify-native-auth")
        boot = BOOT.decode().strip()
        prior = "33333333-3333-4333-8333-333333333333"
        original = f"session:lock:{boot}:1000:c2:42:{prior}:1"
        owner = "22222222-2222-2222-2222-222222222222"
        current = f"session:lock:{boot}:1000:c3:99:{owner}:1"
        login = {"uid": 1000, "id": "c3", "monotonic_usec": 99}
        ready = f"resource={current}\n".encode()
        snapshot = f"lock_resource={current}\n".encode()
        guest = Mock()
        starting = b"ActiveState=activating\nInvocationID=" + b"2" * 32 + b"\n"
        guest.run.side_effect = [
            native.NativeOwnerStarting(),
            starting,
            ready,
            snapshot,
        ]
        self.assertEqual(
            layout.replacement_snapshot(guest, native, original, login),
            {"lock_resource": current},
        )
        query = call(layout.CLIENT + "own-session-lock", budget=ANY)
        self.assertEqual(
            guest.run.call_args_list,
            [
                query,
                call(
                    "/usr/bin/systemctl show linura-security-owner@1000.service "
                    "--no-pager --all --property=ActiveState,InvocationID",
                    budget=ANY,
                ),
                query,
                call(layout.CLIENT + "own-display-snapshot"),
            ],
        )
        predecessor = prior.replace("-", "").encode()
        guest.run.side_effect = [
            native.NativeOwnerStarting(),
            b"ActiveState=failed\nInvocationID=" + predecessor + b"\n",
            ready,
            snapshot,
        ]
        self.assertEqual(
            layout.replacement_snapshot(guest, native, original, login),
            {"lock_resource": current},
        )
        for responses in (
            [native.NativeOwnerStarting(), starting + b"ActiveState=active\n"],
            [native.NativeOwnerStarting(), starting.replace(b"activating", b"unknown")],
            [native.NativeOwnerStarting(), starting.replace(b"2" * 32, b"private")],
            [native.NativeOwnerStarting(), b"ActiveState=active\n"],
            [native.NativeOwnerStarting(), b"ActiveState=active\nInvocationID=\n"],
            [
                native.NativeOwnerStarting(),
                b"ActiveState=failed\nInvocationID=" + b"0" * 32 + b"\n",
            ],
            [RuntimeError("denied")],
            [ready + b"extra=1\n"],
            [f"resource={original}\n".encode()],
            [ready.replace(owner.encode(), prior.encode())],
            [ready.replace(b":99:", b":98:")],
            [ready, RuntimeError("unavailable")],
            [ready, f"lock_resource={original}\n".encode()],
        ):
            with self.subTest(responses=responses):
                guest.run.side_effect = responses
                with self.assertRaises(RuntimeError):
                    layout.replacement_snapshot(guest, native, original, login)
        for response in (native.NativeOwnerStarting(), ready):
            guest.run.side_effect = [response]
            with patch.object(layout.time, "monotonic", side_effect=[0, 9.5, 10]):
                with self.assertRaises(RuntimeError):
                    layout.replacement_snapshot(guest, native, original, login)
                guest.run.assert_called_with(
                    layout.CLIENT + "own-session-lock", budget=0.5
                )

    def test_failed_replacement_is_terminal_before_the_last_partial_lock_query(self):
        layout = Namespace(**progress.LAYOUT)
        native = layout.sibling("qualify-native-auth")
        boot = BOOT.decode().strip()
        original = f"session:lock:{boot}:1000:c2:42:{boot}:1"
        login = {"uid": 1000, "id": "c3", "monotonic_usec": 99, "seat": "seat-s21"}
        query = layout.CLIENT + "own-session-lock"
        state = (
            "/usr/bin/systemctl show linura-security-owner@1000.service "
            "--no-pager --all --property=ActiveState,InvocationID"
        )
        for reply in native.NativeOwnerStarting.replies:
            now = 0.0
            calls = []

            def transport(command, *, budget):
                nonlocal now
                calls.append(command)
                self.assertLessEqual(budget, min(2, 10 - now))
                if budget < 0.31:
                    raise RuntimeError(
                        "native action exceeded its original deadline or output bound"
                    )
                now += 0.31
                if command == query:
                    raise native.NativeOwnerStarting(reply.decode())
                self.assertEqual(command, state)
                return b"ActiveState=failed\nInvocationID=" + b"2" * 32 + b"\n"

            guest = Mock()
            guest.run.side_effect = transport
            with (
                patch.object(layout.time, "monotonic", side_effect=lambda: now),
                self.assertRaisesRegex(RuntimeError, "replacement owner failed"),
            ):
                layout.replacement_snapshot(guest, native, original, login)
            self.assertEqual(calls, [query, state])
            self.assertLess(now, 1)

    def test_seat_replacement_requires_a_new_logind_session_with_its_original_drm(self):
        layout = Namespace(**progress.LAYOUT)
        boot = BOOT.decode().strip()
        candidate = {"binary_sha256": "b" * 64}

        def snapshot(seat: str, login: str, epoch: int, invocation: str) -> dict:
            scope = f"{boot}:1000:{login}:{epoch}"
            return {
                "lock_resource": f"session:lock:{scope}:{invocation}:1",
                "layout": (
                    f"LNDL:1;display:topology:{scope}:{seat}:{invocation}:1;"
                    "1:1:enabled:1920:1080:60000:1000:0:0:0:-;"
                    "2:1:enabled:1920:1080:60000:1000:0:1920:0:-;"
                ),
                "execution_authority": "none",
                "output.0.handle": "1",
                "output.0.generation": "1",
                "output.0.powered": "true",
                "output.1.handle": "2",
                "output.1.generation": "1",
                "output.1.powered": "true",
            }

        original = snapshot("seat0", "c2", 42, boot)
        invocation = "22222222-2222-2222-2222-222222222222"
        replacement = snapshot("seat-s21", "c3", 99, invocation)
        bootstrap = {
            "lock_resource": original["lock_resource"],
            "compositor_pid": 101,
            "native_display_compositor_build": candidate,
        }
        fixture = {
            "source_sha": SOURCE_SHA,
            "boot_id": boot,
            "before": {"pid": 101, "invocation": "1" * 32},
            "after": {"pid": 102, "invocation": "2" * 32},
            "login": {
                "before": {
                    "id": "c2",
                    "uid": 1000,
                    "pid": 101,
                    "seat": "seat0",
                    "monotonic_usec": 42,
                },
                "after": {
                    "id": "c3",
                    "uid": 1000,
                    "pid": 102,
                    "seat": "seat-s21",
                    "monotonic_usec": 99,
                },
            },
            "device": "226:0",
            "candidate": candidate,
        }
        initial = {
            "source_sha": SOURCE_SHA,
            "boot_id": boot,
            "drm_device": "226:0",
            "connectors": ROWS,
            "sampled_unix_ns": 10,
            "sampled_boot_ns": 10,
            "uevent_sequence": 1,
            "scanouts": [
                {
                    "crtc_id": index,
                    "encoder_id": index,
                    "mode": {"width": 1920, "height": 1080},
                }
                for index in (1, 2)
            ],
        }
        latest = initial | {
            "sampled_unix_ns": 30,
            "sampled_boot_ns": 30,
            "uevent_sequence": 2,
        }
        verify = layout.verify_seat_replacement
        verify(fixture, bootstrap, original, replacement, initial, latest)
        for stale in (boot, "2" * 32, "00000000-0000-0000-0000-000000000000"):
            with self.subTest(stale=stale), self.assertRaises(RuntimeError):
                verify(
                    fixture,
                    bootstrap,
                    original,
                    snapshot("seat-s21", "c3", 99, stale),
                    initial,
                    latest,
                )
        for field, wrong in (
            ("seat", "seat0"),
            ("id", "c2"),
            ("uid", 1001),
            ("pid", 101),
            ("monotonic_usec", 42),
        ):
            altered = deepcopy(fixture)
            altered["login"]["after"][field] = wrong
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                verify(altered, bootstrap, original, replacement, initial, latest)
        for before in (
            latest | {"drm_device": "226:1"},
            latest | {"sampled_boot_ns": 9},
            latest | {"scanouts": []},
        ):
            with self.assertRaises(RuntimeError):
                verify(fixture, bootstrap, original, replacement, initial, before)

    def test_seat_denial_requires_a_fresh_unchanged_native_readback(self):
        layout = Namespace(**progress.LAYOUT)
        fresh = {
            "layout": "replacement layout",
            "observed_at_unix_ms": "51",
            "valid_for_ms": "1999",
        }
        terminal = fresh | {"observed_at_unix_ms": "53", "valid_for_ms": "1998"}
        before = {"sampled_unix_ns": 51_870_000}
        after = {"sampled_unix_ns": 53_930_000}
        layout.verify_seat_denial_readback(fresh, terminal, before, after)
        with self.assertRaisesRegex(RuntimeError, "changed the replacement"):
            layout.verify_seat_denial_readback(
                fresh, terminal | {"layout": "substituted"}, before, after
            )
        with self.assertRaisesRegex(RuntimeError, "outside the KMS bracket"):
            layout.verify_seat_denial_readback(fresh, fresh, before, after)

    def test_build_replacement_requires_bound_executable_lifetime_and_unchanged_kms(
        self,
    ):
        layout = Namespace(**progress.LAYOUT)
        verifier = layout.sibling("verify-s21-layout-observations")
        boot = BOOT.decode().strip()
        args = Namespace(
            source_sha=SOURCE_SHA,
            substrate_sha256="b" * 64,
            bundle_sha256="c" * 64,
            authority_sha256="d" * 64,
            replacement_authority_sha256="e" * 64,
        )
        before = {"pid": 42, "invocation": "1" * 32, "sha256": args.authority_sha256}
        after = {
            "pid": 43,
            "invocation": "2" * 32,
            "sha256": args.replacement_authority_sha256,
        }
        lock = f"session:lock:{boot}:1000:c2:42:{boot}:1"
        case = {
            "schema": 1,
            "claim": "s21-build-replacement-denial-with-independent-kms",
            "denial": "qualification-binding",
            "case": layout.BUILD_REPLACEMENT_CASE,
            "source_sha": SOURCE_SHA,
            "boot_id": boot,
            "native_bootstrap": {"lock_resource": lock},
            "client_snapshot": {"lock_resource": lock},
            "intent": "original typed material",
            "marker_sha256": hashlib.sha256(
                (
                    f"LNS21Q:1\nsource_sha={SOURCE_SHA}\nboot_id={boot}\n"
                    f"authority_sha256={args.authority_sha256}\n"
                ).encode("ascii")
            ).hexdigest(),
            "replacement_authority": {
                "source_sha": SOURCE_SHA,
                "boot_id": boot,
                "before": before,
                "after": after,
            },
            "prepared_substrate_sha256": args.substrate_sha256,
            "runtime_bundle_sha256": args.bundle_sha256,
        }
        for clock, name in enumerate(
            ("pre_replacement", "pre_denial", "post_denial"), 1
        ):
            case[name] = {
                "drm_device": "card0",
                "connectors": ROWS,
                "scanouts": [],
                "uevent_sequence": 1,
                "sampled_unix_ns": clock,
                "sampled_boot_ns": clock,
            }
        with (
            patch.object(
                verifier,
                "verify_bootstrap_binding",
                return_value=(
                    case["native_bootstrap"],
                    {"authority": before},
                ),
            ),
            patch.object(
                layout, "layout_intent", return_value=(case["intent"], None, (), None)
            ),
            patch.object(layout, "dimensions", return_value=()),
        ):

            def validate(report):
                return verifier.verify_build_replacement(
                    layout, Mock(), Mock(), args, report
                )

            self.assertEqual(validate(case), boot)
            with self.assertRaisesRegex(ValueError, "guest or exact source"):
                validate(case | {"denial": "foreign-generation"})
            with self.assertRaisesRegex(ValueError, "original marker"):
                validate(case | {"marker_sha256": "1" * 64})
            for key, wrong in (
                ("sha256", args.authority_sha256),
                ("sha256", "9" * 64),
                ("invocation", before["invocation"]),
                ("pid", before["pid"]),
            ):
                substituted = deepcopy(case)
                substituted["replacement_authority"]["after"][key] = wrong
                with (
                    self.subTest(key=key),
                    self.assertRaisesRegex(ValueError, "replacement Authority"),
                ):
                    validate(substituted)
            changed = deepcopy(case)
            changed["post_denial"]["drm_device"] = "card1"
            with self.assertRaisesRegex(RuntimeError, "changed device"):
                validate(changed)

    def test_retained_failure_preserves_long_canonical_stages(self):
        layout = progress.LAYOUT
        parse = layout["display_failure_stages"]
        allowed = tuple(label.decode("ascii") for label in progress.NATIVE)
        stage = "control-ordinary-transfer-owner-replied"
        self.assertIn(stage, allowed)
        refused = "compositor-ordinary-transfer-revalidation"
        self.assertIn(refused, allowed)
        self.assertEqual(
            parse([stage, refused, "owner-ordinary-transfer-readback"], allowed),
            stage + "," + refused + ",owner-ordinary-transfer-readback",
        )
        for invalid in (
            [stage + "\n::error::secret"],
            ["control-stage-not-in-inventory"],
            [stage] * 17,
            [None],
            stage,
        ):
            with self.assertRaisesRegex(ValueError, "malformed"):
                parse(invalid, allowed)

    def test_owner_failure_diagnostics_expose_only_closed_supervisor_state(self):
        parse = progress.LAYOUT["display_owner_diagnostic"]
        report = {
            "owner_pid": 0,
            "owner_state": "failed",
            "owner_exit_code": 2,
            "owner_exit_status": 9,
        }
        label = parse(report, 42)
        self.assertEqual(label, "S21 display owner lost failed 2 9")
        self.assertTrue(progress.visible(label.encode("ascii")))
        self.assertTrue(progress.visible(b"S21 display owner same active 0 0"))
        self.assertFalse(progress.visible(b"S21 display owner lost failed 2 256"))
        self.assertFalse(progress.visible(b"S21 display owner lost failed 2 9 extra"))
        with self.assertRaisesRegex(ValueError, "malformed"):
            parse({**report, "owner_pid": -1}, 42)

    def test_seat_failure_retains_only_exact_owner_refusals(self):
        layout = Namespace(**progress.LAYOUT)
        fixture = layout.sibling("native-auth-fixture")
        for phase in ("handover", "owner", "scanout", "denial", "readback"):
            marker = f"S21 seat replacement {phase}".encode()
            self.assertTrue(progress.visible(marker))
            self.assertFalse(progress.visible(marker + b" private"))
        pending = b"S21 native stage owner-startup-keyboard-pending"
        self.assertTrue(progress.visible(pending))
        self.assertFalse(progress.visible(pending + b" private"))
        row = b"linura-security-owner: runtime/protected-input"
        state = b"MainPID=0\nActiveState=failed\nExecMainCode=1\nExecMainStatus=1\n"
        with (
            patch.object(fixture.pwd, "getpwnam", return_value=Namespace(pw_uid=1000)),
            patch.object(fixture.subprocess, "run") as query,
            patch.object(fixture.subprocess, "check_output", return_value=state),
            patch("sys.stdout", new_callable=io.StringIO) as stream,
        ):
            phases = fixture.display_journal()
            pattern = next(
                arg.removeprefix("--grep=")
                for arg in phases
                if arg.startswith("--grep=")
            )
            self.assertIsNotNone(re.fullmatch(pattern, row.decode()))
            for message, label in (
                (
                    "linura-security-owner: runtime/presentation",
                    "owner-runtime-presentation",
                ),
                (
                    "linura-security-owner: runtime/wayland-initialization",
                    "owner-runtime-wayland-initialization",
                ),
                (
                    "native-owner-timeout stage=wayland-initialization",
                    "owner-wayland-initialization-timeout",
                ),
            ):
                self.assertEqual(fixture.OWNER_REFUSALS[message], label)
                self.assertIsNotNone(re.fullmatch(pattern, message))
                self.assertIsNone(re.fullmatch(pattern, message + " private"))
                self.assertTrue(
                    progress.visible(b"S21 display failure stages " + label.encode())
                )
            progress_row = "native-owner-lock-progress stage=all-surfaces-flushed"
            self.assertIsNotNone(re.fullmatch(pattern, progress_row))
            self.assertIsNone(re.fullmatch(pattern, progress_row + " private"))
            self.assertEqual(
                fixture.OWNER_REFUSALS[progress_row], "owner-lock-all-surfaces-flushed"
            )
            self.assertIsNotNone(
                re.fullmatch(
                    pattern, "linura-security-owner: startup/socket-routes/deadline"
                )
            )
            self.assertIsNone(re.fullmatch(pattern, (row + b" extra").decode()))
            self.assertNotIn(
                row.decode(),
                " ".join(fixture.display_journal(follow=True, timing=True)),
            )
            query.return_value.stdout = row + b"\n"
            fixture.display_diagnostics()
            report = json.loads(stream.getvalue())
            self.assertEqual(report["stages"], ["owner-runtime-protected-input"])
            for bad in (
                row + b" extra",
                b"owner-runtime-protected-input",
                row + b"\nsecret",
            ):
                query.return_value.stdout = bad
                with self.assertRaisesRegex(RuntimeError, "malformed"):
                    fixture.display_diagnostics()
        guest = Mock()
        guest.run.return_value = json.dumps(report).encode()
        boot = {"s21_runtime_binding": {"services": {"owner": {"pid": 21}}}}
        with patch("sys.stderr", new_callable=io.StringIO) as err:
            layout.report_display_failure(
                guest, Namespace(FIXTURE_COMMAND="fixture "), boot
            )
        guest.run.assert_called_once_with("fixture display-diagnostics", budget=5)
        for line in err.getvalue().splitlines():
            self.assertTrue(progress.visible(line.encode()))
        self.assertIn("owner-runtime-protected-input", err.getvalue())

    def test_variant_evidence_binds_requested_physical_connector_and_original_modes(
        self,
    ):
        spec = importlib.util.spec_from_file_location(
            "s21_variant_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert spec and spec.loader
        layout = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()
        resource = f"display:topology:{boot}:1000:c2:42:seat0:{boot}:3"
        kept = "9:1:enabled:1280:800:75000:1000:0:0:0:-;"
        other = "12:1:enabled:1280:720:75000:1000:0:1280:0:-;"
        native_before = {
            "layout": f"LNDL:1;{resource};{kept}{other}",
            "lock_resource": f"session:lock:{boot}:1000:c2:42:{boot}:1",
            "execution_authority": "none",
            "output.0.handle": "9",
            "output.1.handle": "12",
            "output.0.generation": "1",
            "output.1.generation": "1",
            "output.0.powered": "true",
            "output.1.powered": "true",
        }
        # Native output order differs from the independent DRM connector order.
        routes = [
            {
                "connector_id": connector,
                "encoder_id": connector + 1,
                "crtc_id": connector + 2,
                "mode": {"width": 1280, "height": height, "clock_khz": clock},
            }
            for connector, height, clock in ((40, 720, 96550), (47, 800, 107300))
        ]

        def scanout(time_ms, current):
            return {
                "boot_id": boot,
                "drm_device": "226:1",
                "connectors": (40, 47),
                "uevent_sequence": 31,
                "sampled_unix_ns": time_ms * 1_000_000,
                "sampled_boot_ns": time_ms * 1_000_000,
                "scanouts": current,
            }

        def verify(case, applied, baseline=native_before):
            intent = layout.variant_layout(baseline, resource, case)
            native_applied = dict(
                baseline,
                layout="LNDL:1;" + intent.rsplit("LNDL:1;", 1)[1],
                observed_at_unix_ms="21",
                valid_for_ms="2000",
            )
            native_terminal = dict(
                baseline, observed_at_unix_ms="31", valid_for_ms="2000"
            )
            layout.verify_variant_readback(
                case,
                scanout(10, routes),
                scanout(20, applied),
                scanout(30, routes),
                baseline,
                native_applied,
                native_terminal,
                intent,
            )

        disabled = [dict(route, encoder_id=0, crtc_id=0, mode=None) for route in routes]
        verify("layout-disable", [disabled[0], routes[1]])
        for invalid in (
            [routes[0], disabled[1]],
            [dict(routes[0], mode=None), routes[1]],
        ):
            with self.assertRaisesRegex(RuntimeError, "detach the requested"):
                verify("layout-disable", invalid)
        with self.assertRaisesRegex(RuntimeError, "baseline cannot identify both"):
            verify(
                "layout-disable",
                [disabled[0], routes[1]],
                dict(
                    native_before,
                    layout=native_before["layout"].replace("1280:720", "1280:800"),
                ),
            )
        for case in ("layout-scale", "layout-transform"):
            with self.subTest(case=case):
                verify(case, routes)
                with self.assertRaisesRegex(
                    RuntimeError, "changed a KMS route or mode"
                ):
                    verify(case, [dict(routes[0], crtc_id=51), routes[1]])
                with self.assertRaisesRegex(
                    RuntimeError, "changed a KMS route or mode"
                ):
                    verify(
                        case,
                        [
                            dict(
                                routes[0],
                                mode={"width": 1280, "height": 720, "clock_khz": 96551},
                            ),
                            routes[1],
                        ],
                    )

    def test_live_progress_reaches_workflow_before_the_case_closes_stderr(self) -> None:
        script = ROOT / "qualification/v010/session-security/filter-s21-progress.py"
        expected = b"S21 native stage owner-authentication-ready\n"
        with subprocess.Popen(
            [sys.executable, "-I", "-S", str(script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as process:
            assert process.stdin is not None and process.stdout is not None
            try:
                process.stdin.write(b"raw diagnostic text\n" + expected)
                process.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=5))
                self.assertEqual(os.read(process.stdout.fileno(), 1024), expected)
                self.assertIsNone(process.poll())
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    process.kill()

    def test_original_release_uses_one_pinned_transport_and_a_new_sample_per_step(self):
        layout = Namespace(**progress.LAYOUT)
        args = Namespace(ssh_identity=Path("identity"), qemu_pid=42)
        bound = ["ssh", "-o", "ControlPath=fixed", "guest"]
        observer, console, native, keyboard = Mock(), Mock(), Mock(), Mock()
        observer.ordinary_ssh.return_value = nullcontext(bound)
        console._process_identity.return_value = "original"
        times = iter(range(1, 100))

        def sample():
            timestamp = next(times)
            return {
                "drm_device": "226:0",
                "connectors": ROWS,
                "uevent_sequence": 123,
                "sampled_unix_ns": timestamp,
                "sampled_boot_ns": timestamp,
                "scanouts": [{"mode": {"width": 1280}}],
            }

        scan = Mock(side_effect=sample)
        guest = native.Guest.return_value
        issued = []
        staged = []

        def observe(**kwargs):
            if kwargs:
                kwargs["after"](123.0)
                staged.append(issued[-1])
            return scan()

        observer._scanout_observer.return_value = nullcontext(observe)

        def step(client, _native, name, request, *args, deadline=None):
            self.assertIs(client, guest)
            self.assertIs(client.ssh, bound)
            self.assertEqual(
                deadline,
                123.0 if name in layout.ORIGINAL_FINALIZATION_STEPS[1:4] else None,
            )
            self.assertEqual(scan.call_count, len(issued))
            issued.append(name)
            return request

        with (
            patch("sys.stderr", new_callable=io.StringIO) as timing,
            patch.dict(
                layout.original_finalization.__globals__, {"qualification_step": step}
            ),
            layout.release_transport(args, native, observer, console, "original") as (
                client,
                read,
            ),
        ):
            result = layout.original_finalization(
                client,
                native,
                read,
                {"request": "terminal", "after": sample()},
                "lock",
                keyboard,
                "fixture",
            )
            console._process_identity.return_value = "replaced"
            with self.assertRaisesRegex(RuntimeError, "QEMU lifetime"):
                read()
        observer.ordinary_ssh.assert_called_once_with(args)
        observer._scanout_observer.assert_called_once_with(args, bound)
        self.assertEqual(issued, list(layout.ORIGINAL_FINALIZATION_STEPS))
        self.assertEqual(
            staged,
            [
                "prepare-original-retirement",
                "reserve-original-release",
                "spend-original-release",
            ],
        )
        self.assertEqual(
            re.findall(
                r"^S21 runner timing [0-9]+ ms original-([a-z]+)-interstage-kms$",
                timing.getvalue(),
                re.MULTILINE,
            ),
            ["prepare", "reserve", "spend", "final"],
        )
        self.assertEqual(
            [row["after"]["sampled_boot_ns"] for row in result["steps"]],
            list(range(2, 14)),
        )
        keyboard.key.assert_called_once_with("esc")

    def test_original_spend_refusals_do_not_expose_wire_data(self):
        native = progress.LAYOUT["sibling"]("qualify-native-auth")
        for marker, category in (
            (
                b"original display native release spend inherited deadline expired",
                "original-spend-expired,timeout",
            ),
            (
                b"original display native release spend is absent, ambiguous or already consumed",
                "original-spend-record",
            ),
            (
                b"original display native release reservation is missing, conflicting or spent",
                "original-reservation",
            ),
            (
                b"native display recovery checkpoint is missing, inconsistent or unsupported",
                "original-checkpoint",
            ),
            (
                b"original restoration context has another principal, baseline or native lineage",
                "original-lineage",
            ),
        ):
            self.assertEqual(
                native.failure_categories(
                    b"durable authority failed: " + marker + b" private-data"
                ),
                "authority," + category + ",native",
            )

    def test_discovery_timeout_does_not_expose_bus_names(self):
        native = progress.LAYOUT["sibling"]("qualify-native-auth")
        for stage in ("endpoint-introspection", "bus-enumeration"):
            wire = f"native session call failed: class=deadline; stage={stage} private-wire-marker".encode(
                "ascii"
            )
            self.assertEqual(
                native.failure_categories(wire),
                f"native-call,native-call-deadline,native-stage-{stage},timeout,native",
            )

    def test_layout_diagnostics_accept_only_exact_stage_names(self) -> None:
        fixture = Namespace(**progress.LAYOUT).sibling("native-auth-fixture")
        for label in (
            "control-original-layout-coordinator",
            "control-original-layout-coverage",
            "control-original-layout-deadline",
            "control-original-layout-witness-timeout",
            "control-original-layout-group-timeout",
            "control-original-layout-display",
            "control-original-layout-invalid",
            "control-original-layout-lock",
            "control-original-layout-peer",
            "control-original-layout-projection",
            "control-original-layout-protection",
            "control-original-layout-provider",
            "control-original-layout-reply",
            "control-original-layout-revalidate",
            "control-original-layout-session",
            "control-original-layout-superseded",
            "control-original-layout-worker",
            "owner-display-caller",
            "owner-display-connection-invalid",
            "owner-display-frame-sync",
            "owner-display-topology-sync",
            "owner-display-frame-invalid",
            "owner-display-topology-invalid",
            "owner-display-busy",
            "owner-display-stream",
            "owner-display-inventory",
            "owner-display-head",
            "owner-display-surfaces",
            "owner-display-coverage",
            "owner-display-monitors",
            "owner-display-peer",
            "owner-display-state",
            "owner-display-topology",
            "owner-display-topology-change",
        ):
            line = ("S21 native stage " + label).encode("ascii")
            self.assertIn(label, fixture.DISPLAY_STAGES)
            self.assertTrue(progress.visible(line))
            self.assertFalse(progress.visible(line + b" private detail"))

    def test_ordinary_timing_includes_commit_and_transfer_without_polkit(self):
        fixture = Namespace(**progress.LAYOUT).sibling("native-auth-fixture")
        labels = (
            "control-ordinary-producer-start",
            "control-ordinary-completing",
            "control-ordinary-history-read",
            "control-ordinary-frame-read",
            "control-ordinary-frame-reread",
            "control-ordinary-completion-retained",
            "control-ordinary-transfer-owner-call",
            "control-ordinary-commit-owner-call",
            "compositor-ordinary-commit-expired",
            "compositor-ordinary-commit-post-expired",
            "compositor-ordinary-commit-evidence",
            "compositor-ordinary-commit-root-spend",
            "control-original-prepare-observed",
            "control-original-completion-checked",
            "control-original-current-frames",
            "control-original-current-frames-again",
            "control-original-current-history-stale",
            "control-original-current-layout",
            "control-original-current-mismatch",
            "control-original-current-protection-again",
            "control-original-current-root",
            "control-original-current-root-again",
            "control-original-release-confirmed",
            "control-original-release-current-stale",
            "control-original-release-qualified",
            "control-original-release-readback",
            "control-original-release-rechecked",
            "control-original-release-retained",
            "control-original-release-root",
            "control-original-release-root-changed",
            "control-original-release-root-stale",
            "control-original-release-verified",
            "control-original-complete-original-release-end",
            "control-original-transfer-margin-200",
            "root-original-spend-ack",
            "control-original-handoff-display",
            "control-original-handoff-layout",
            "control-original-inspection-layout",
            "control-original-inspection-recheck",
            "control-original-inspection-root",
            "control-original-presentation-begin",
            "control-original-presentation-checked",
            "control-original-presentation-peer",
            "control-original-presentation-reply",
            "control-original-spend-owner",
            "control-original-spend-replied",
            "control-original-spend-request",
            "control-original-spend-sample",
            "control-original-transfer-sampled",
            "compositor-ordinary-current-clock",
            "compositor-ordinary-current-expired",
            "compositor-ordinary-current-finish",
            "compositor-ordinary-current-frame-fault",
            "compositor-ordinary-current-framebuffer",
            "compositor-ordinary-current-grant",
            "compositor-ordinary-current-inactive",
            "compositor-ordinary-current-inventory",
            "compositor-ordinary-current-lifetime",
            "compositor-ordinary-current-monitor",
            "compositor-ordinary-current-no-buffer",
            "compositor-ordinary-current-no-successor",
            "compositor-ordinary-current-output-state",
            "compositor-ordinary-current-outputs",
            "compositor-ordinary-current-power",
            "compositor-ordinary-current-present-pending",
            "compositor-ordinary-current-presented",
            "compositor-ordinary-current-recheck",
            "compositor-ordinary-current-snapshot",
            "compositor-ordinary-current-source",
            "compositor-ordinary-current-verify",
            "owner-ordinary-current-admission",
            "owner-ordinary-current-sample-unavailable",
            "owner-ordinary-current-state-unavailable",
            "owner-ordinary-current-phase-refused",
            "owner-ordinary-current-witness-absent",
            "owner-ordinary-current-binding-refused",
            "owner-ordinary-current-coverage-refused",
            "owner-original-frame-control-retired",
            "owner-original-frame-sample-unavailable",
            "owner-original-frame-state-unavailable",
            "owner-original-frame-witness-absent",
            "owner-original-frame-binding-refused",
            "owner-original-frame-coverage-refused",
            "owner-original-frame-restoration-returned",
            "owner-original-frame-restoration-sampling",
            "owner-original-frame-sampling",
            "owner-original-frame-returned",
            "control-original-transfer-dispatch",
            "control-original-transfer-expired",
            "control-original-transfer-call-failed",
            "control-original-transfer-replied",
            "control-original-transfer-invalid",
            "root-original-transfer-published",
            "root-original-transfer-unpublished",
            "root-original-transfer-begin",
            "root-original-transfer-spent",
            "root-original-transfer-moved",
            "root-original-transfer-verified",
            "root-original-transfer-incomplete",
            "owner-original-transfer-admitted",
            "owner-original-transfer-refused",
            "owner-original-transfer-ack",
            "owner-original-transfer-ack-missing",
            "owner-original-transfer-readback",
            "owner-original-transfer-readback-refused",
            "compositor-original-transfer-ack",
            "compositor-original-transfer-activate",
            "compositor-original-transfer-activated",
            "compositor-original-transfer-compared",
            "compositor-original-transfer-current",
            "compositor-original-transfer-entered",
            "compositor-original-transfer-grant",
            "compositor-original-transfer-lifetime",
            "compositor-original-transfer-physical",
            "compositor-original-transfer-precondition",
            "compositor-original-transfer-received",
            "compositor-original-transfer-rechecked",
            "compositor-original-transfer-revalidation",
            "compositor-original-frame-wall-expired",
            "compositor-original-frame-boot-expired",
            "compositor-original-comparison-fault",
        )
        entries = [
            json.dumps(
                {
                    "MESSAGE": fixture.DISPLAY_PREFIX + label,
                    "__MONOTONIC_TIMESTAMP": "27845901",
                }
            ).encode()
            for label in (
                *labels,
                "compositor-ordinary-commit-expired extra",
                "compositor-original-transfer-ack extra",
                "compositor-original-transfer-unrecognized",
            )
        ]
        with (
            patch.object(fixture.pwd, "getpwnam", return_value=Namespace(pw_uid=1000)),
            patch.object(fixture.subprocess, "Popen") as process,
            patch("sys.stdout", new_callable=io.StringIO) as stream,
        ):
            journal = process.return_value.__enter__.return_value
            # A busy protected review can consume the former 256-line
            # allowance before the final timing markers. No unrelated
            # messages or suffix of a split message may cross the filter.
            journal.stdout = io.BytesIO(
                b"{}\n" * 260
                + b"x" * 1024
                + entries[0]
                + b"\n"
                + b"\n".join(entries)
                + b"\n"
            )
            fixture.display_progress()
        self.assertEqual(
            stream.getvalue().splitlines(),
            [
                line
                for label in labels
                for line in (
                    "S21 native stage " + label,
                    "S21 guest timing 27845 ms " + label,
                )
            ],
        )

    def test_live_progress_flushes_only_closed_complete_labels(self) -> None:
        class Output(io.StringIO):
            flushes = 0

            def flush(self) -> None:
                self.flushes += 1

        # A long rejected line cannot expose a suffix that resembles a label.
        long_line = b"x" * 1024 + b"S21 native stage compositor-review-ready\n"
        safe = [
            b"S21 starting disposable DRM guest",
            b"S21 SSH transport session isolation failed",
            b"S21 protected review page 3/5",
            b"S21 native stage compositor-review-ready",
            b"S21 native stage compositor-restore-draining",
            b"S21 native stage compositor-restore-unavailable",
            b"S21 native stage compositor-owner-loss-compensated",
            b"S21 native stage compositor-replacement-lock-presented",
            b"S21 native stage compositor-opaque-buffer-ownership",
            b"S21 native stage compositor-opaque-context",
            b"S21 native stage owner-wire-output-global-removed",
            b"S21 native stage owner-wire-protected-global-removed",
            b"S21 native stage compositor-ordinary-window-expired",
            b"S21 native stage compositor-ordinary-grant-lost",
            b"S21 native stage compositor-ordinary-frame-retention",
            b"S21 native stage control-ordinary-completing",
            b"S21 native stage control-ordinary-spend-read",
            b"S21 native stage control-ordinary-frame-read",
            b"S21 native stage control-ordinary-reconciled",
            b"S21 native stage control-ordinary-transferring",
            b"S21 guest timing 25631 ms control-ordinary-transfer-owner-call",
            b"S21 guest timing 25632 ms control-original-handoff-frames-again",
            b"S21 guest timing 25633 ms compositor-original-frame-wall-expired",
            b"S21 guest timing 25634 ms root-original-spend-ack",
            b"S21 guest timing 25635 ms owner-original-frame-sampling",
            b"S21 guest timing 25636 ms owner-original-frame-returned",
            b"S21 guest timing 25637 ms control-original-transfer-dispatch",
            b"S21 guest timing 25638 ms control-original-transfer-expired",
            b"S21 guest timing 25639 ms control-original-transfer-call-failed",
            b"S21 guest timing 25640 ms control-original-transfer-replied",
            b"S21 guest timing 25641 ms control-original-transfer-invalid",
            b"S21 guest timing 25642 ms root-original-transfer-published",
            b"S21 guest timing 25643 ms root-original-transfer-unpublished",
            b"S21 guest timing 25644 ms root-original-transfer-begin",
            b"S21 guest timing 25645 ms root-original-transfer-spent",
            b"S21 guest timing 25646 ms root-original-transfer-moved",
            b"S21 guest timing 25647 ms root-original-transfer-verified",
            b"S21 guest timing 25648 ms root-original-transfer-incomplete",
            b"S21 guest timing 25649 ms owner-original-transfer-admitted",
            b"S21 guest timing 25650 ms owner-original-transfer-refused",
            b"S21 guest timing 25651 ms owner-original-transfer-ack",
            b"S21 guest timing 25652 ms owner-original-transfer-ack-missing",
            b"S21 guest timing 25653 ms owner-original-transfer-readback",
            b"S21 guest timing 25654 ms owner-original-transfer-readback-refused",
            b"S21 guest timing 25655 ms compositor-original-transfer-ack",
            b"S21 guest timing 25656 ms compositor-original-transfer-activate",
            b"S21 guest timing 25657 ms compositor-original-transfer-activated",
            b"S21 guest timing 25658 ms compositor-original-transfer-compared",
            b"S21 guest timing 25659 ms compositor-original-transfer-current",
            b"S21 guest timing 25660 ms compositor-original-transfer-entered",
            b"S21 guest timing 25661 ms compositor-original-transfer-grant",
            b"S21 guest timing 25662 ms compositor-original-transfer-lifetime",
            b"S21 guest timing 25663 ms compositor-original-transfer-physical",
            b"S21 guest timing 25664 ms compositor-original-transfer-precondition",
            b"S21 guest timing 25665 ms compositor-original-transfer-received",
            b"S21 guest timing 25666 ms compositor-original-transfer-rechecked",
            b"S21 guest timing 25667 ms compositor-original-transfer-revalidation",
            b"S21 guest timing 27500 ms control-ordinary-power-root-reserved",
            b"S21 guest timing 27600 ms control-ordinary-current-attempt-read",
            b"S21 guest timing 27700 ms control-ordinary-current-layout-verified",
            b"S21 guest timing 27800 ms control-ordinary-current-attempt-reread",
            b"S21 guest timing 28200 ms control-ordinary-current-power-compared",
            b"S21 guest timing 28220 ms control-ordinary-commit-owner-call",
            b"S21 guest timing 28285 ms compositor-ordinary-commit-expired",
            b"S21 native stage compositor-ordinary-power-root-spend",
            b"S21 runner timing 405 ms ordinary-interstage-kms",
            b"S21 runner timing 95 ms original-prepare-interstage-kms",
            b"S21 runner timing 83 ms original-reserve-interstage-kms",
            b"S21 runner timing 99 ms original-spend-interstage-kms",
            b"S21 runner timing 55 ms original-final-interstage-kms",
            b"S21 runner timing 30930 ms original-end-to-end",
            b"S21 concurrent power and focus checks passed",
            b"S21 layout qualification refused: S21 concurrent unlock failed: native action did not return the required authoritative denial: categories=owner-discovery-churn,authority,observation,planning,provider,native",
            b"S21 layout qualification refused: native action result differs from its required acceptance outcome: exit=1; categories=verification,ordinary-handoff-frame-read",
            b"S21 qualification continuation retire-final",
            b"S21 display failure stages owner-wire-denied,compositor-wire-status",
            b"S21 display failure stages control-display-consumed,root-checkpoint-witness,executor-owner-refused",
            b"S21 display failure stages root-uevent-power,root-begin-kernel,executor-begin-call",
            b"S21 display failure stages root-uevent-sequence-conflict,root-uevent-loopback-source",
            b"S21 native stage root-uevent-overflow",
            b"S21 native stage root-uevent-interrupted",
            b"S21 native stage root-uevent-receive",
            b"S21 native stage root-uevent-truncated",
            b"S21 native stage root-uevent-sender",
            b"S21 native stage root-uevent-frame",
            b"S21 native stage root-uevent-field",
            b"S21 native stage root-uevent-duplicate",
            b"S21 native stage root-uevent-identity",
            b"S21 native stage root-uevent-seqnum",
            b"S21 native stage root-uevent-synthetic",
            b"S21 native stage root-uevent-sound-authenticated",
            b"S21 native stage root-original-spend-unpublished",
            b"S21 native stage root-original-spend-published",
            b"S21 native stage root-original-spend-before-readback",
            b"S21 native stage root-original-spend-after-readback",
            b"S21 native stage root-original-spend-ack",
            b"S21 display failure stages root-uevent-synthetic,root-uevent-refresh-fields,root-uevent-refresh-drm",
            b"S21 native stage root-uevent-refresh-peer",
            b"S21 native stage root-uevent-refresh-origin",
            b"S21 native stage root-uevent-refresh-action",
            b"S21 native stage root-uevent-refresh-uuid",
            b"S21 native stage root-uevent-refresh-drm",
            b"S21 native stage root-uevent-refresh-misc",
            b"S21 native stage root-uevent-refresh-storage",
            b"S21 native stage root-uevent-refresh-input",
            b"S21 native stage root-uevent-refresh-sound",
            b"S21 native stage root-uevent-refresh-other",
            b"S21 native stage root-uevent-budget",
            b"S21 display failure stages root-ordinary-kernel-before,root-uevent-drain,root-uevent-synthetic",
            b"S21 stock continuity observer ready",
            b"S21 stock continuity observer unavailable",
            b"S21 Polkit uevent diagnostic ordinary-release helpers=1 global=3 visible=0 missing=3",
            b"S21 layout qualification refused: S21 display receipt phase refused (indeterminate)",
        ]
        reading = io.BytesIO(
            b"\n".join(
                [
                    *safe,
                    b"S21 native stage arbitrary-record",
                    b"S21 native stage root-uevent-field DEVPATH=/private",
                    b"S21 native stage root-uevent-unrecognized",
                    b"S21 native stage root-original-spend-ack private-data",
                    b"S21 native stage root-original-spend-unrecognized",
                    b"S21 display failure stages root-uevent-drain,root-uevent-receive errno=1",
                    b"S21 guest timing 25631 ms control-ordinary-invented",
                    b"S21 guest timing 25632 ms compositor-original-invented",
                    b"S21 guest timing 25633 ms control-original-handoff-frames extra",
                    b"S21 guest timing 25637 ms owner-original-frame-returned extra",
                    b"S21 guest timing 25638 ms owner-original-frame-unknown",
                    b"S21 guest timing 25639 ms owner-original-transfer-ack extra",
                    b"S21 guest timing 25640 ms root-original-transfer-unknown",
                    b"S21 guest timing 25641 ms control-original-transfer-expired extra",
                    b"S21 guest timing 27600 ms control-ordinary-current-attempt-read extra",
                    b"S21 guest timing 25631 ms owner-authentication-ready",
                    b"S21 guest timing 25631 ms control-ordinary-transferring secret",
                    b"S21 guest timing 1234567890 ms control-ordinary-transferring",
                    b"S21 runner timing 405 ms ordinary-interstage-kms secret",
                    b"S21 runner timing 99 ms original-spend-interstage-kms extra",
                    b"S21 runner timing 85 ms original-invented-interstage-kms",
                    b"S21 runner timing 65 ms original-end-to-end extra",
                    b"S21 guest timing 25631 ms control-original-transfer-margin-201",
                    b"S21 runner timing 1234567 ms original-prepare-interstage-kms",
                    b"S21 Polkit uevent diagnostic ordinary-release helpers=1 global=3 visible=0 missing=2",
                    b"S21 Polkit uevent diagnostic apply helpers=16 global=3 visible=0 missing=3",
                    b"S21 Polkit uevent diagnostic apply helpers=1 global=3 visible=0 missing=3 secret",
                    b"S21 qualification continuation ::error::private-data",
                    b"S21 protected review page 6/5",
                    b"S21 native stage compositor-review-ready\r::error::private-data",
                    b"S21 display failure stages owner-wire-denied,response-private-data",
                    *(
                        b"S21 layout qualification refused: native action result differs from its required acceptance outcome: exit=1; categories="
                        + invalid
                        for invalid in (
                            b"",
                            b"verification,verification",
                            b"ordinary-handoff-frame-read,verification",
                            b"verification,private-wire-marker",
                            b"verification\r::error::private-data",
                        )
                    ),
                    b"S21 layout qualification refused: S21 display receipt phase refused (private-data)",
                    b"owner password fixture output",
                ]
            )
            + b"\n"
            + long_line
            + b"S21 baseline observation"  # An unterminated record is private.
        )
        result = Output()
        progress.stream_progress(reading, result)
        self.assertEqual(
            result.getvalue().splitlines(), [line.decode() for line in safe]
        )
        self.assertEqual(result.flushes, len(safe))
        self.assertEqual(reading.read(), b"")

    def test_receipt_failure_classifies_only_closed_states_and_bound_identity(
        self,
    ) -> None:
        validate = progress.LAYOUT["validate_receipt"]
        operation = "s21"
        resource = "display:topology:fixture"
        receipt = {
            "request_id": "request:v010:display-layout:s21",
            "transaction_id": "transaction:v1:" + "0" * 64,
            "resource": resource,
            "display_layout_state": "awaiting-confirmation",
            "confirmation_expires_at_unix_ms": "123",
            "current_native_layout": "not-queried",
        }
        self.assertEqual(
            validate(receipt, operation, resource, "awaiting-confirmation"), receipt
        )
        with self.assertRaisesRegex(RuntimeError, r"phase refused \(indeterminate\)$"):
            validate(
                dict(receipt, display_layout_state="indeterminate"),
                operation,
                resource,
                "awaiting-confirmation",
            )
        with self.assertRaisesRegex(RuntimeError, r"phase refused \(unknown\)$"):
            validate(
                dict(receipt, display_layout_state="private"),
                operation,
                resource,
                "awaiting-confirmation",
            )
        with self.assertRaisesRegex(RuntimeError, r"identity or schema refused$"):
            validate(
                dict(receipt, resource="private"),
                operation,
                resource,
                "awaiting-confirmation",
            )

    def test_live_progress_drains_retained_stream_after_output_cap(self) -> None:
        line = b"S21 native stage compositor-content-bound\n"
        reading = io.BytesIO(line * 530 + b"additional retained diagnostic\n")
        result = io.StringIO()
        progress.stream_progress(reading, result)
        self.assertEqual(result.getvalue(), line.decode() * 512)
        self.assertEqual(reading.read(), b"")

    def test_layout_decision_waits_for_current_one_page_choice_inside_original_window(
        self,
    ):
        script = importlib.util.spec_from_file_location(
            "s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert script and script.loader
        layout = importlib.util.module_from_spec(script)
        script.loader.exec_module(layout)
        guest, keyboard, native = Mock(), Mock(), Mock()
        native.ASSISTIVE_COMMAND = "observe "
        native.validate_assistive_report.return_value = {
            "native_display_page": {"index": 1, "count": 1}
        }
        for observed, observed_at, accepted in (
            (1, 2.0, True),
            (5, 2.0, False),
            (1, 5.0, False),
        ):
            with self.subTest(pages=observed, observed_at=observed_at):
                keyboard.reset_mock()
                guest.reset_mock()
                native.validate_display_page.return_value = (1, observed)
                with patch.object(
                    layout.time, "monotonic", side_effect=[1.0, observed_at]
                ):
                    if accepted:
                        layout.approve_layout_decision(
                            guest, native, "bound-owner", keyboard, 5.0
                        )
                        keyboard.key.assert_called_once_with("ret")
                    else:
                        with self.assertRaises(RuntimeError):
                            layout.approve_layout_decision(
                                guest, native, "bound-owner", keyboard, 5.0
                            )
                        keyboard.key.assert_not_called()
                guest.run.assert_called_once_with("observe display-review", budget=4.0)

    def test_revert_waits_only_for_bound_status_inside_the_original_window(self):
        wait = progress.LAYOUT["wait_for_revert_completion"]
        pending = {
            "request_id": "request:v010:display-layout:s21",
            "transaction_id": "transaction:v1:" + "a" * 64,
            "resource": "display:topology:fixture",
            "display_layout_state": "awaiting-confirmation",
            "confirmation_expires_at_unix_ms": "123",
            "current_native_layout": "not-queried",
        }
        intermediate = dict(pending, display_layout_state="indeterminate")
        restored = dict(pending, display_layout_state="restored")
        for reply, observed_at, accepted in (
            (restored, 4.0, True),
            (restored, 5.0, False),
            (dict(restored, confirmation_expires_at_unix_ms="124"), 4.0, False),
            (dict(restored, transaction_id="transaction:v1:" + "b" * 64), 4.0, False),
            (dict(restored, display_layout_state="confirmed"), 4.0, False),
        ):
            with self.subTest(reply=reply, observed_at=observed_at):
                guest, native = Mock(), Mock()
                native.fields.side_effect = [intermediate, reply]
                guest.run.return_value = b"terminal"
                clock = progress.LAYOUT["time"]
                with (
                    patch.object(
                        clock, "monotonic", side_effect=[1.0, 2.0, observed_at]
                    ),
                    patch.object(clock, "sleep"),
                ):
                    if accepted:
                        self.assertEqual(
                            wait(guest, native, b"pending", pending, "s21", 5.0),
                            b"terminal",
                        )
                    else:
                        with self.assertRaises(RuntimeError):
                            wait(guest, native, b"pending", pending, "s21", 5.0)
                guest.run.assert_called_once_with(
                    progress.LAYOUT["CLIENT"]
                    + "display-layout-status "
                    + pending["request_id"],
                    budget=3.0,
                )

    def test_power_sample_admits_exact_pinned_logind_checkpoint_mask(self):
        reason = "Display recovery checkpoint " + "a" * 64
        for kind, mode, uid, accepted in (
            ("shutdown:sleep", "block", 0, True),
            ("sleep:shutdown", "block", 0, False),
            ("shutdown:sleep:idle", "block", 0, False),
            ("shutdown:sleep", "block-weak", 0, False),
            ("shutdown:sleep", "block", 1000, False),
        ):
            with self.subTest(kind=kind, mode=mode, uid=uid):
                guest, native = Mock(), Mock()
                native.unique_object = dict
                guest.run.side_effect = [
                    json.dumps(
                        {
                            "type": "a(ssssuu)",
                            "data": [[[kind, "Linura", reason, mode, uid, 51]]],
                        }
                    ),
                    b"0\n",
                ]
                clock = progress.LAYOUT["time"]
                sample = progress.LAYOUT["power_sample"]
                with patch.object(clock, "monotonic", side_effect=[1.0, 1.0, 1.3, 1.6]):
                    if accepted:
                        self.assertEqual(
                            sample(guest, native),
                            {"cycles": 0, "fences": [{"scope": "a" * 64, "pid": 51}]},
                        )
                    else:
                        with self.assertRaisesRegex(RuntimeError, "another scope"):
                            sample(guest, native)
                self.assertEqual(guest.run.call_args_list[0].kwargs["budget"], 2.0)
                self.assertEqual(guest.run.call_args_list[1].kwargs["budget"], 1.7)

    def test_protected_review_never_repeats_a_press_on_an_unchanged_page(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        native = layout.sibling("qualify-native-auth")
        lock = (
            f"session:lock:{BOOT.decode().strip()}:1000:session1:10:"
            "abcd1234-abcd-1234-abcd-1234abcd1234:42"
        )
        report = {
            "schema_version": 1,
            "claim": "native-assistive-metadata-cases-only",
            "native_owner_pid": 123,
            "native_owner_invocation": "abcd1234abcd1234abcd1234abcd1234",
            "native_owner_start_ticks": "42",
            "checks": dict.fromkeys(
                (
                    "registry-discovers-actual-native-owner",
                    "typed-protected-presentation-tree",
                    "no-text-value-editable-action-or-geometry-interface",
                    "remote-input-and-relabel-methods-rejected",
                ),
                True,
            ),
            "s17_complete": False,
            "release_support_promotion": False,
        }

        def page(index, count=2):
            return json.dumps(
                report
                | {
                    "phase": "display-review",
                    "native_display_page": {"index": index, "count": count},
                }
            ).encode("ascii")

        prompt = json.dumps(
            report
            | {
                "phase": "display-prompt",
                "native_prompt": {
                    "kind": "response",
                    "uid": 1000,
                    "index": 0,
                    "count": 0,
                },
            }
        ).encode("ascii")
        guest, keyboard = Mock(), Mock()
        guest.run.side_effect = [page(1), page(1), page(2), prompt]
        layout.approve_two_output_review(guest, native, lock, keyboard, "fixture", 2)
        self.assertEqual(keyboard.key.call_count, 2)
        keyboard.response.assert_called_once_with("fixture")
        guest, keyboard = Mock(), Mock()
        replaced = json.loads(prompt) | {"native_owner_start_ticks": "43"}
        guest.run.side_effect = [page(1), page(2), json.dumps(replaced).encode("ascii")]
        with self.assertRaises(RuntimeError):
            layout.approve_two_output_review(
                guest, native, lock, keyboard, "fixture", 2
            )
        keyboard.response.assert_not_called()
        for invalid in (page(2), page(1, 3), page(True), page(1, 1)):
            with self.subTest(invalid=invalid):
                guest, keyboard = Mock(), Mock()
                guest.run.return_value = invalid
                with self.assertRaises(RuntimeError):
                    layout.approve_two_output_review(
                        guest, native, lock, keyboard, "fixture", 2
                    )
                keyboard.key.assert_not_called()
                keyboard.response.assert_not_called()

    def test_s21_running_owner_matches_the_attested_lock(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()
        owner_invocation = "abcd1234-abcd-1234-abcd-1234abcd1234"
        bootstrap = {
            "native_owner_pid": 124,
            "lock_resource": f"session:lock:{boot}:1000:session1:10:{owner_invocation}:42",
        }
        services = {
            "authority": {"pid": 121, "invocation": "1" * 32, "sha256": "1" * 64},
            "executor": {"pid": 122, "invocation": "2" * 32, "sha256": "2" * 64},
            "protection": {"pid": 123, "invocation": "3" * 32, "sha256": "2" * 64},
            "owner": {
                "pid": 124,
                "invocation": owner_invocation.replace("-", ""),
                "sha256": "4" * 64,
            },
        }
        report = {
            "source_sha": SOURCE_SHA,
            "boot_id": boot,
            "services": services,
            "observer_sha256": "5" * 64,
        }
        self.assertEqual(
            layout.validate_runtime_binding(report, SOURCE_SHA, boot, bootstrap),
            services,
        )
        for invalid in ("0" * 64, "", None, "A" * 64):
            with self.assertRaises(RuntimeError):
                layout.validate_runtime_binding(
                    {**report, "observer_sha256": invalid}, SOURCE_SHA, boot, bootstrap
                )
        verify = importlib.util.spec_from_file_location(
            "s21_verify",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert verify and verify.loader
        verifier = importlib.util.module_from_spec(verify)
        verify.loader.exec_module(verifier)
        native = Mock()
        native.validate_bootstrap.return_value = {
            **bootstrap,
            "s21_runtime_binding": report,
        }
        with self.assertRaisesRegex(ValueError, "another stock continuity observer"):
            verifier.verify_bootstrap_binding(
                layout,
                native,
                Namespace(source_sha=SOURCE_SHA, observer_sha256="b" * 64),
                boot,
                {},
            )
        args = Namespace(
            source_sha=SOURCE_SHA,
            observer_sha256="5" * 64,
            authority_sha256=services["authority"]["sha256"],
            executor_sha256=services["executor"]["sha256"],
            compositor_sha256="6" * 64,
            integration_sha256="7" * 64,
            bundle_sha256="8" * 64,
            fault_compositor_sha256=None,
            fault_bundle_sha256=None,
        )
        candidate = {
            "binary_sha256": args.compositor_sha256,
            "integration_source_digest": args.integration_sha256,
            "source_sha": SOURCE_SHA,
            "claim": "executing-exact-source-compositor-candidate",
            "native_write_faults": False,
        }
        native.validate_bootstrap.return_value["native_display_compositor_build"] = (
            candidate
        )
        for expected in (False, True):
            with self.subTest(native_write_faults=expected):
                candidate["native_write_faults"] = expected
                verifier.verify_bootstrap_binding(
                    layout, native, args, boot, {}, native_write_faults=expected
                )
                with self.assertRaisesRegex(ValueError, "installed compositor"):
                    verifier.verify_bootstrap_binding(
                        layout, native, args, boot, {}, native_write_faults=not expected
                    )
        self.assertEqual(verifier.separate_fault_bindings(args, required=False), {})
        with self.assertRaisesRegex(ValueError, "requires both"):
            verifier.separate_fault_bindings(args, required=True)
        args.fault_bundle_sha256 = "9" * 64
        with self.assertRaisesRegex(ValueError, "requires both"):
            verifier.separate_fault_bindings(args, required=True)
        args.fault_compositor_sha256 = args.compositor_sha256
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            verifier.separate_fault_bindings(args, required=True)
        args.fault_compositor_sha256 = "a" * 64
        self.assertEqual(
            verifier.separate_fault_bindings(args, required=True),
            {"fault-bundle": "9" * 64, "fault-compositor": "a" * 64},
        )
        for field, value in (("pid", 125), ("invocation", "4" * 32)):
            changed = deepcopy(report)
            changed["services"]["owner"][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.validate_runtime_binding(changed, SOURCE_SHA, boot, bootstrap)

    def test_strict_parallel_scanout_rejects_serialized_and_late_evidence(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)

        def scanout(time_ns):
            return {
                "source_sha": SOURCE_SHA,
                "boot_id": BOOT.decode().strip(),
                "sampled_unix_ns": time_ns,
                "sampled_boot_ns": time_ns,
                "drm_device": "card0",
                "connectors": ROWS,
                "scanouts": [],
                "uevent_sequence": 24,
            }

        interval = {
            "opened": 1,
            "reads": [
                {"start": 2, "complete": 4, "value": scanout(20)},
                {"start": 3, "complete": 5, "value": scanout(30)},
            ],
            "actions": {
                name: {"start": 3, "complete": 6, "value": result}
                for name, result in {"focus": "tab", **layout.POWER_REFUSALS}.items()
            },
        }
        verifier = Mock()
        layout.verify_concurrent_scanout(verifier, interval, scanout(10), scanout(40))
        self.assertEqual(verifier.verify_scanout.call_count, 2)
        for field, value in (
            ("start", 4),
            ("complete", 2_000_000_001),
            ("value", scanout(20)),
        ):
            invalid = deepcopy(interval)
            invalid["reads"][1][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.verify_concurrent_scanout(
                    verifier, invalid, scanout(10), scanout(40)
                )
        for field, value in (("start", 4), ("value", "esc")):
            invalid = deepcopy(interval)
            invalid["actions"]["focus"][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.verify_concurrent_scanout(
                    verifier, invalid, scanout(10), scanout(40)
                )
        for denial in (
            "native display restoration readiness expired",
            "deterministic planning failed: unsupported native session",
        ):
            invalid = deepcopy(interval)
            invalid["actions"]["suspend"]["value"] = denial
            with self.subTest(denial=denial), self.assertRaises(RuntimeError):
                layout.verify_concurrent_scanout(
                    verifier, invalid, scanout(10), scanout(40)
                )

    def test_terminal_commit_restart_requires_the_same_durable_root_spend(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()

        def clock(value):
            return {
                "source_sha": SOURCE_SHA,
                "boot_id": boot,
                "sampled_unix_ns": 10 + value,
                "sampled_boot_ns": value,
            }

        def scanout(value):
            return {
                **clock(value),
                "drm_device": "card0",
                "connectors": ROWS,
                "scanouts": [],
                "uevent_sequence": 24,
            }

        def history(value):
            return {
                **clock(value),
                "record_count": 6,
                "inventory_sha256": "1" * 64,
                "current_commit_sha256": "2" * 64,
            }

        evidence = {
            "service": {
                "source_sha": SOURCE_SHA,
                "boot_id": boot,
                "before": {"pid": 123, "invocation": "1" * 32},
                "after": {"pid": 456, "invocation": "2" * 32},
            },
            "scanout": scanout(3),
            "original": history(2),
            "reconciled": history(5),
        }
        verifier = Mock()
        layout.verify_control_restart(
            verifier, evidence, scanout(1), scanout(4), "current_commit_sha256"
        )
        verifier.verify_scanout.assert_called_once_with(scanout(3), SOURCE_SHA, boot)
        for field, value in (
            ("current_commit_sha256", "3" * 64),
            ("inventory_sha256", "3" * 64),
            ("sampled_boot_ns", 3),
        ):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.verify_control_restart(
                    verifier,
                    {
                        **evidence,
                        "reconciled": {**evidence["reconciled"], field: value},
                    },
                    scanout(1),
                    scanout(4),
                    "current_commit_sha256",
                )
        finished = deepcopy(evidence)
        for phase in ("original", "reconciled"):
            record = finished[phase]
            record["final_retirement_sha256"] = record.pop("current_commit_sha256")
            record["released_sha256"] = None if phase == "original" else "3" * 64
        layout.verify_control_restart(
            verifier, finished, scanout(1), scanout(4), "final_retirement_sha256"
        )
        finished["reconciled"]["released_sha256"] = None
        with self.assertRaisesRegex(RuntimeError, "exact release metadata"):
            layout.verify_control_restart(
                verifier, finished, scanout(1), scanout(4), "final_retirement_sha256"
            )

    def test_layout_submits_only_for_the_focused_fixture_identity(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        codec = layout.sibling("qualify-native-auth")
        resource = f"session:lock:{BOOT.decode().strip()}:1000:session1:10:{'a' * 8}-{'a' * 4}-{'a' * 4}-{'a' * 4}-{'a' * 12}:42"
        checks = dict.fromkeys(
            (
                "registry-discovers-actual-native-owner",
                "typed-protected-presentation-tree",
                "no-text-value-editable-action-or-geometry-interface",
                "remote-input-and-relabel-methods-rejected",
            ),
            True,
        )

        def wire(kind, uid, index=0, count=0):
            return json.dumps(
                {
                    "schema_version": 1,
                    "claim": "native-assistive-metadata-cases-only",
                    "phase": "display-prompt",
                    "native_owner_pid": 123,
                    "native_owner_invocation": "a" * 32,
                    "native_owner_start_ticks": "42",
                    "checks": checks,
                    "s17_complete": False,
                    "release_support_promotion": False,
                    "native_prompt": {
                        "kind": kind,
                        "uid": uid,
                        "index": index,
                        "count": count,
                    },
                }
            ).encode()

        port = Mock()
        other = wire("identity-selection", 0, 1, 2)
        owner = wire("identity-selection", 1000, 2, 2)
        guest = Mock()
        guest.run.side_effect = [other, other, owner, owner, wire("response", 1000)]
        with patch.object(layout.time, "sleep"):
            layout.approve_two_output_review(
                guest, codec, resource, port, "fixture", pages=0
            )
        self.assertEqual(
            port.method_calls,
            [call.key("down"), call.key("ret"), call.response("fixture")],
        )
        port.reset_mock()
        guest.run.side_effect = [wire("response", 0)]
        with self.assertRaisesRegex(RuntimeError, "different identity"):
            layout.approve_two_output_review(
                guest, codec, resource, port, "fixture", pages=0
            )
        self.assertEqual(port.method_calls, [])

    def test_service_replacement_waits_for_the_original_process_exit(self):
        spec = importlib.util.spec_from_file_location(
            "replace_s21",
            ROOT / "qualification/v010/session-security/replace-s21-protection.py",
        )
        assert spec and spec.loader
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        unit, image = fixture.COMPOSITOR
        with subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
        ) as child:
            original = {"pid": child.pid, "invocation": "a" * 32}
            changed = original | {"invocation": "b" * 32}
            with (
                patch.object(fixture, "unit_identity", side_effect=[changed, original]),
                patch.object(
                    fixture.signal,
                    "pidfd_send_signal",
                    wraps=signal.pidfd_send_signal,
                ) as send,
            ):
                with self.assertRaisesRegex(RuntimeError, "lost the original lifetime"):
                    fixture.kill_service(unit, image, original)
                send.assert_not_called()
                self.assertIsNone(child.poll())
                fixture.kill_service(unit, image, original)
                send.assert_called_once_with(ANY, signal.SIGKILL)
            self.assertEqual(child.wait(timeout=1), -signal.SIGKILL)

    def test_replacement_unit_keeps_privilege_session_and_startup_constraints(self):
        provision = progress.LAYOUT["sibling"]("provision-native-session")
        original = (
            ROOT
            / "qualification/v010/session-security/fixtures/linura-s17-session.service"
        ).read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            provision.install_replacement_seat(target, original)
            seat = target / "linura-s21-seat.service"
            self.assertEqual(seat.stat().st_mode & 0o777, 0o644)
            self.assertEqual(
                seat.read_bytes(),
                original + b"\n[Service]\nTTYPath=\nStandardInput=null\nTTYReset=no\n"
                b"TTYVHangup=no\nUnsetEnvironment=AQ_NO_KMS_REQUIREMENT\n"
                b"Environment=XDG_SEAT=seat-s21 XDG_VTNR=0\n",
            )
            with self.assertRaises(FileExistsError):
                provision.install_replacement_seat(target, original)

    def test_seat_handover_preserves_the_original_protection_launch(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        provision = progress.LAYOUT["sibling"]("provision-native-session")
        observer = Mock()
        observer.connector_rows.return_value = ("226:0", ROWS)
        card = Path("/sys/devices/pci0000:00/drm/card0")
        keyboard = Path("/sys/devices/platform/i8042/serio0/input/input3/event4")
        leader = {"pid": 42, "invocation": "a" * 32}
        replacement = {"pid": 73, "invocation": "b" * 32}
        protection = {"pid": 27, "invocation": "c" * 32}
        new_unit = "linura-s21-seat.service"
        for lost in (False, True):
            live = protection.copy()
            started = False

            def identity(unit, image):
                if (unit, image) == fixture.PROTECTION:
                    return live.copy()
                if started:
                    self.assertEqual((unit, image), (new_unit, fixture.COMPOSITOR[1]))
                    return replacement
                self.assertEqual((unit, image), fixture.COMPOSITOR)
                return leader

            def command(tool, operation, *args):
                nonlocal started
                if tool == "/usr/bin/systemctl":
                    # A manager reload drops per-command ExecStart evidence
                    # even when the running supervisor's MainPID is unchanged.
                    self.assertEqual(operation, "start", "lost Root launch evidence")
                    self.assertEqual(args, (new_unit,))
                    started = True
                    if lost:
                        live["invocation"] = "d" * 32
                    return ""
                self.assertEqual(tool, "/usr/bin/loginctl")
                return {"attach": "", "show-seat": "c3", "show-session": "0"}[operation]

            with (
                self.subTest(lost=lost),
                patch.object(provision, "command", side_effect=command),
                patch.object(provision, "require_root_file") as check,
                patch.object(
                    provision, "inspect_display_candidate", return_value="build"
                ),
                patch.object(
                    fixture.importlib.util,
                    "spec_from_file_location",
                    return_value=Mock(),
                ),
                patch.object(
                    fixture.importlib.util, "module_from_spec", return_value=observer
                ),
                patch.object(fixture, "unit_identity", side_effect=identity),
                patch.object(fixture, "seat_keyboard", return_value=keyboard),
                patch.object(fixture, "require_seat_devices"),
                patch.object(fixture, "stop_seat_compositor") as stop,
                patch.object(fixture, "publish_replacement_seat") as publish,
                patch.object(
                    fixture, "graphical_login", side_effect=[{"id": "c2"}, {"id": "c3"}]
                ),
                patch.object(
                    fixture,
                    "process_exit",
                    return_value=nullcontext((9, Mock(poll=lambda _: []))),
                ),
                patch.object(Path, "resolve", return_value=card),
            ):
                if lost:
                    with self.assertRaisesRegex(RuntimeError, "protection"):
                        fixture.replace_graphical_seat(provision)
                else:
                    evidence = fixture.replace_graphical_seat(provision)
                    self.assertEqual(evidence["before"], leader)
                    self.assertEqual(evidence["after"], replacement)
                check.assert_any_call(Path("/etc/systemd/system") / new_unit)
                stop.assert_called_once_with(provision, leader)
                publish.assert_called_once_with(card, keyboard)
                self.assertTrue(started)

    def test_seat_stop_needs_both_original_exit_and_inactive_supervisor(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        original = {"pid": 42, "invocation": "a" * 32}
        inactive = "MainPID=0\nActiveState=inactive"
        for state, events, elapsed, accepted in (
            (inactive, select.POLLIN | select.POLLHUP, 14, True),
            (inactive, select.POLLHUP, 14, False),
            (inactive, select.POLLIN, 15, False),
            ("MainPID=42\nActiveState=inactive", select.POLLIN, 14, False),
            ("MainPID=0\nActiveState=failed", select.POLLIN, 14, False),
        ):
            provision, exited = Mock(), Mock()
            provision.command.side_effect = ["", state]
            exited.poll.side_effect = [[], [(9, events)]]
            with (
                self.subTest(state=state, events=events, elapsed=elapsed),
                patch.object(fixture, "unit_identity", return_value=original),
                patch.object(
                    fixture, "process_exit", return_value=nullcontext((9, exited))
                ),
                patch.object(fixture.signal, "pidfd_send_signal") as interrupt,
                patch.object(fixture.time, "monotonic", side_effect=[0, 12, elapsed]),
            ):
                if accepted:
                    fixture.stop_seat_compositor(provision, original)
                else:
                    with self.assertRaises(RuntimeError):
                        fixture.stop_seat_compositor(provision, original)
                interrupt.assert_called_once_with(9, signal.SIGINT)
                self.assertEqual(exited.poll.call_args_list, [call(0), call(3000)])
                self.assertEqual(
                    provision.command.call_count,
                    2 if events & select.POLLIN and elapsed < 15 else 1,
                )

        with (
            patch.object(fixture, "unit_identity", return_value=original | {"pid": 43}),
            patch.object(
                fixture, "process_exit", return_value=nullcontext((9, Mock()))
            ),
            patch.object(fixture.signal, "pidfd_send_signal") as interrupt,
        ):
            with self.assertRaisesRegex(RuntimeError, "lost its original compositor"):
                fixture.stop_seat_compositor(Mock(), original)
            interrupt.assert_not_called()

    def test_write_marker_binds_both_service_and_pam_journal_identities(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        original = {"pid": 42, "invocation": "a" * 32}
        login = {"uid": 1000, "pid": 42, "id": "c3"}
        deadline = time.monotonic() + 40
        with (
            patch.object(
                fixture, "observe_graphical_login", return_value=login
            ) as observe,
            patch.object(fixture.pwd, "getpwnam", return_value=Namespace(pw_uid=1000)),
            patch.object(
                fixture.subprocess, "check_output", return_value=b"b" * 32 + b"\n"
            ) as query,
        ):
            matches = fixture.native_write_journal_matches("apply", original, deadline)
            observe.assert_called_once_with(42, "seat0", deadline)
            self.assertEqual(query.call_args.args[0][-1], "session-c3.scope")
            common = [
                "_PID=42",
                "_UID=1000",
                "_EXE=/usr/bin/Hyprland",
                "MESSAGE=linura-s21-write-fault: apply",
            ]
            self.assertEqual(
                matches,
                [
                    *common,
                    "_SYSTEMD_INVOCATION_ID=" + "a" * 32,
                    "+",
                    *common,
                    "_SYSTEMD_SESSION=c3",
                    "_SYSTEMD_UNIT=session-c3.scope",
                    "_SYSTEMD_INVOCATION_ID=" + "b" * 32,
                ],
            )
            for invalid in (b"", b"0" * 32 + b"\n", b"b" * 32 + b"\nextra\n"):
                query.return_value = invalid
                with self.assertRaisesRegex(RuntimeError, "no invocation"):
                    fixture.native_write_journal_matches("apply", original, deadline)
            for missing in (None, login | {"uid": 1001}):
                observe.return_value = missing
                with self.assertRaisesRegex(RuntimeError, "graphical login"):
                    fixture.native_write_journal_matches("apply", original, deadline)

    def test_root_adoption_waits_for_the_original_owner_to_bind_replacement_protection(
        self,
    ):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        before = {"pid": 42, "invocation": "1" * 32}
        root = {"pid": 47, "invocation": "2" * 32}
        deadline = time.monotonic() + 5
        for change in ("none", "owner", "root", "exit", "timeout"):
            exited = Mock()
            exited.poll.return_value = [(7, select.POLLIN)] if change == "exit" else []
            with (
                self.subTest(change=change),
                patch.object(
                    fixture, "process_exit", return_value=nullcontext((7, exited))
                ),
                patch.object(
                    fixture,
                    "unit_identity",
                    side_effect=[
                        before,
                        {} if change == "owner" else before,
                        {} if change == "root" else root,
                    ],
                ),
                patch.object(fixture, "wait_for_journal_marker") as marker,
            ):
                if change == "timeout":
                    marker.side_effect = TimeoutError
                if change != "none":
                    with self.assertRaises((RuntimeError, TimeoutError)):
                        fixture.wait_for_replacement_protection(
                            1000, before, root, 1234567, deadline
                        )
                    continue
                fixture.wait_for_replacement_protection(
                    1000, before, root, 1234567, deadline
                )
                marker.assert_called_once_with(
                    [
                        "--since=@1.234567",
                        "_SYSTEMD_UNIT=linura-security-owner@1000.service",
                        "_SYSTEMD_INVOCATION_ID=" + "1" * 32,
                        "_PID=42",
                        "_UID=1000",
                        "_EXE=" + fixture.OWNER_IMAGE,
                        "MESSAGE=linura-s21-display: owner-replacement-protected",
                    ],
                    b"linura-s21-display: owner-replacement-protected\n",
                    7,
                    deadline,
                )

    def test_write_marker_rejects_bad_streams_and_concurrent_writer_exit(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        original = {"pid": 42, "invocation": "a" * 32}
        marker = b"linura-s21-write-fault: apply\n"
        ready = [(5, select.POLLIN)]
        for events, chunks, accepted in (
            ([ready, ready], [marker[:10], marker[10:]], True),
            ([ready], [b""], False),
            ([ready], [marker + b"!"], False),
            ([ready], [b"linura-s21-write-fault: restore\n"], False),
            ([ready + [(9, select.POLLIN)]], [], False),
            ([[]], [], False),
        ):
            journal, watcher = Mock(), Mock()
            journal.stdout.fileno.return_value = 5
            watcher.poll.side_effect = events
            with (
                self.subTest(events=events, chunks=chunks),
                patch.object(fixture, "native_write_journal_matches", return_value=[]),
                patch.object(
                    fixture.subprocess, "Popen", return_value=nullcontext(journal)
                ),
                patch.object(fixture.select, "poll", return_value=watcher),
                patch.object(fixture.os, "read", side_effect=chunks) as read,
                patch.object(fixture, "require_stopped_writer"),
            ):
                deadline = time.monotonic() + 1
                if accepted:
                    fixture.wait_for_native_write_marker("apply", original, 9, deadline)
                else:
                    with self.assertRaises(RuntimeError):
                        fixture.wait_for_native_write_marker(
                            "apply", original, 9, deadline
                        )
                self.assertEqual(read.call_count, len(chunks))
                journal.kill.assert_called_once_with()
                journal.wait.assert_called_once_with(timeout=2)

    def test_native_write_stop_requires_the_same_live_pidfd_after_kernel_read(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        scope = {"pid": 42, "invocation": "a" * 32}
        for events, accepted in (
            ([[], []], True),
            ([[(9, select.POLLIN)]], False),
            ([[], [(9, select.POLLIN)]], False),
        ):
            exited = Mock()
            exited.poll.side_effect = events
            deadline = time.monotonic() + 1
            with (
                patch.object(
                    fixture, "process_exit", return_value=nullcontext((9, exited))
                ),
                patch.object(fixture, "wait_for_native_write_marker") as marker,
                patch.object(fixture, "require_stopped_writer") as stopped,
            ):
                if accepted:
                    fixture.wait_for_native_write_stop("apply", scope, deadline)
                    stopped.assert_called_once_with(42)
                else:
                    with self.assertRaises(RuntimeError):
                        fixture.wait_for_native_write_stop("apply", scope, deadline)
                marker.assert_called_once_with("apply", scope, 9, deadline)
        native = progress.LAYOUT["sibling"]("qualify-native-auth")
        self.assertEqual(
            native.failure_categories(
                b"S21 replacement stage seat-attach\n"
                b"S21 replacement stage private-value\n"
                b"S21 replacement stage write-kernel-stop\n"
            ),
            "s21-replacement-seat-attach,s21-replacement-write-kernel-stop",
        )

    def test_seat_keyboard_is_the_q35_atkbd_event(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        event = Path("/sys/devices/platform/i8042/serio0/input/input6/event3")
        driver = Path("/sys/bus/serio/drivers/atkbd")
        for major, path, bound, accepted in (
            (13, event, driver, True),
            (226, event, driver, False),
            (13, event.parent, driver, False),
            (13, Path(str(event).replace("serio0", "serio1")), driver, False),
            (13, event, driver.with_name("psmouse"), False),
        ):
            node = Namespace(
                st_mode=fixture.stat.S_IFCHR, st_rdev=os.makedev(major, 67)
            )
            with (
                self.subTest(major=major, path=path, driver=bound),
                patch.object(Path, "stat", return_value=node),
                patch.object(
                    Path, "resolve", autospec=True, side_effect=[path, bound]
                ) as resolve,
            ):
                if accepted:
                    self.assertEqual(fixture.seat_keyboard(), event)
                    self.assertEqual(
                        resolve.call_args_list,
                        [
                            call(Path("/sys/dev/char/13:67"), strict=True),
                            call(event.parents[2] / "driver", strict=True),
                        ],
                    )
                else:
                    with self.assertRaises(RuntimeError):
                        fixture.seat_keyboard()

    def test_seat_publication_verifies_both_devices_before_waiting_for_logind(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        native = progress.LAYOUT["sibling"]("qualify-native-auth")
        event = Path("/sys/devices/platform/i8042/serio0/input/input6/event3")
        card = Path("/sys/devices/test/drm/card0")
        assigned = "ID_SEAT=seat-s21"
        keyboard = "ID_INPUT_KEYBOARD=1"
        for device, display, keys, accepted in (
            (event, [assigned], [assigned, keyboard], True),
            (event, [], [assigned, keyboard], False),
            (event, [assigned, assigned], [assigned, keyboard], False),
            (event, [assigned], [keyboard], False),
            (event, [assigned], ["ID_SEAT=seat0", keyboard], False),
            (event, [assigned], [assigned], False),
            (event, [assigned], [assigned, keyboard, "ID_INPUT_KEYBOARD=0"], False),
            (event.with_name("event4"), [assigned], [assigned, keyboard], False),
        ):
            with (
                self.subTest(device=device, display=display, keys=keys),
                patch.object(fixture, "seat_keyboard", return_value=device),
                patch.object(fixture, "stage"),
                patch.object(fixture.time, "monotonic", return_value=7),
                patch.object(
                    fixture, "seat_udev", side_effect=[[], [], [], display, keys]
                ) as udev,
                patch.object(fixture, "require_replacement_seat") as graphical,
            ):
                if accepted:
                    fixture.publish_replacement_seat(card, event)
                    self.assertEqual(
                        udev.call_args_list,
                        [
                            call(12, "control", "--reload"),
                            call(
                                12,
                                "trigger",
                                "--action=change",
                                str(card),
                                str(event.parent),
                            ),
                            call(12, "settle", "--timeout=5"),
                            call(12, "info", "--query=property", "--path=" + str(card)),
                            call(
                                12, "info", "--query=property", "--path=" + str(event)
                            ),
                        ],
                    )
                    graphical.assert_called_once_with(12)
                else:
                    with self.assertRaises(RuntimeError) as error:
                        fixture.publish_replacement_seat(card, event)
                    graphical.assert_not_called()
                    if device == event:
                        self.assertEqual(
                            native.failure_categories(
                                b"S21 replacement stage seat-settle\n"
                                + str(error.exception).encode()
                                + b"\nprivate-device-data"
                            ),
                            "s21-replacement-seat-settle,s21-login-seat-devices",
                        )

    def test_seat_publication_cannot_refresh_an_expired_budget(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        with (
            patch.object(fixture.time, "monotonic", side_effect=[2, 5, 5]),
            patch.object(fixture.subprocess, "check_output", return_value=b"") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "exceeds its bound"):
                fixture.seat_udev(5, "control", "--reload")
            with self.assertRaisesRegex(RuntimeError, "expired"):
                fixture.seat_udev(5, "trigger")
            run.assert_called_once_with(
                ["/usr/bin/udevadm", "control", "--reload"],
                stdin=subprocess.DEVNULL,
                timeout=3,
            )

    def test_seat_replacement_requires_graphical_logind_publication_before_pam(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        native = progress.LAYOUT["sibling"]("qualify-native-auth")
        for states, events, accepted in (
            ([1], [], True),
            ([-fixture.errno.ENXIO, 0, 1], [(7, select.POLLIN)], True),
            ([-fixture.errno.EACCES], [], False),
            ([0], [], False),
            ([0], [(7, select.POLLERR)], False),
        ):
            watcher, systemd = Mock(), Mock()
            watcher.poll.return_value = events
            systemd.sd_seat_can_graphical.side_effect = states
            with (
                self.subTest(states=states, events=events),
                patch.object(fixture.ctypes, "CDLL", return_value=systemd),
                patch.object(
                    fixture,
                    "login_notifications",
                    return_value=nullcontext((watcher, lambda: 0)),
                ) as subscribe,
            ):
                if accepted:
                    fixture.require_replacement_seat(time.monotonic() + 1)
                else:
                    with self.assertRaises(RuntimeError) as error:
                        fixture.require_replacement_seat(time.monotonic() + 1)
                    if states == [0] and not events:
                        self.assertEqual(
                            native.failure_categories(
                                b"S21 replacement stage seat-graphical\n"
                                + str(error.exception).encode()
                                + b"\nprivate-seat-data"
                            ),
                            "s21-replacement-seat-graphical,s21-login-seat-unavailable",
                        )
                subscribe.assert_called_once_with(b"seat")
                systemd.sd_seat_can_graphical.assert_called_with(b"seat-s21")
        watcher = Mock()
        watcher.poll.return_value = [(7, select.POLLIN), (9, select.POLLIN)]
        with (
            patch.object(
                fixture,
                "login_notifications",
                return_value=nullcontext((watcher, lambda: 0)),
            ),
            patch.object(
                fixture, "observe_graphical_login", return_value=None
            ) as observe,
            self.assertRaisesRegex(RuntimeError, "exited before login"),
        ):
            fixture.graphical_login(42, "seat-s21", pidfd=9)
        watcher.register.assert_called_once_with(9, select.POLLIN)
        observe.assert_called_once()

    def test_compositor_replacement_requires_one_matching_active_login(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        evidence = {
            "id": "c1",
            "uid": 1000,
            "pid": 42,
            "seat": "seat0",
            "monotonic_usec": 51,
        }
        monitor = Mock()
        monitor.poll.return_value = [(7, select.POLLIN)]
        flush = Mock(return_value=0)
        with (
            patch.object(
                fixture,
                "login_notifications",
                return_value=nullcontext((monitor, flush)),
            ),
            patch.object(
                fixture,
                "observe_graphical_login",
                side_effect=[None, evidence],
            ),
        ):
            self.assertEqual(fixture.graphical_login(42)["id"], "c1")
        monitor.poll.assert_called_once()
        self.assertEqual(flush.call_count, 2)

        with (
            patch.object(
                fixture,
                "login_notifications",
                return_value=nullcontext((monitor, flush)),
            ),
            patch.object(
                fixture,
                "logind_call",
                return_value=subprocess.CompletedProcess(
                    [],
                    0,
                    b'{"type":"o","data":["/org/freedesktop/login1/session/c1","/org/freedesktop/login1/session/c2"]}',
                    b"",
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "not one logind session"),
        ):
            fixture.graphical_login(42)

        monitor.poll.return_value = [(7, select.POLLERR)]
        with (
            patch.object(
                fixture,
                "login_notifications",
                return_value=nullcontext((monitor, flush)),
            ),
            patch.object(fixture, "observe_graphical_login", return_value=None) as read,
            self.assertRaisesRegex(RuntimeError, "lost readiness"),
        ):
            fixture.graphical_login(42)
        read.assert_called_once()

    def test_compositor_login_inspection_reads_only_the_exact_pid_and_session(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")
        with patch.object(
            fixture,
            "logind_call",
            return_value=subprocess.CompletedProcess(
                [],
                1,
                b"",
                b"Call failed: PID 42 does not belong to any known session\n",
            ),
        ):
            self.assertIsNone(
                fixture.observe_graphical_login(42, "seat0", time.monotonic() + 1)
            )
            with self.assertRaisesRegex(RuntimeError, "PID lookup was refused"):
                fixture.observe_graphical_login(99, "seat0", time.monotonic() + 1)
        path = "/org/freedesktop/login1/session/c2"
        picked = subprocess.CompletedProcess(
            [], 0, json.dumps({"type": "o", "data": [path]}).encode(), b""
        )
        session_id = subprocess.CompletedProcess(
            [], 0, b'{"type":"s","data":"c2"}', b""
        )
        login = (
            b"Id=c2\nUser=1000\nLeader=42\nSeat=seat0\n"
            b"Service=linura-s17-qualification\nActive=yes\nRemote=no\n"
            b"Type=wayland\nTimestampMonotonic=52\n"
        )
        with (
            patch.object(
                fixture, "logind_call", side_effect=[picked, session_id, picked]
            ) as calls,
            patch.object(
                fixture.subprocess, "check_output", return_value=login
            ) as read,
        ):
            observed = fixture.observe_graphical_login(
                42, "seat0", time.monotonic() + 1
            )
            assert observed is not None
            self.assertEqual(observed["id"], "c2")
            self.assertEqual(
                calls.call_args_list[0].args[-3:], ("GetSessionByPID", "u", "42")
            )
            self.assertEqual(
                calls.call_args_list[1].args[-3:],
                (path, "org.freedesktop.login1.Session", "Id"),
            )
            self.assertEqual(calls.call_args_list[2].args, calls.call_args_list[0].args)
            read.assert_called_once()
            self.assertEqual(
                read.call_args.args[0][:3], ["/usr/bin/loginctl", "show-session", "c2"]
            )
            self.assertEqual(
                read.call_args.args[0][3:],
                [
                    "--no-pager",
                    "--all",
                    "--property=Id",
                    "--property=User",
                    "--property=Leader",
                    "--property=Seat",
                    "--property=Service",
                    "--property=Active",
                    "--property=Remote",
                    "--property=Type",
                    "--property=TimestampMonotonic",
                ],
            )

        for invalid, match in (
            (login.replace(b"Leader=42", b"Leader=99"), "unsupported compositor login"),
            (
                login.replace(b"Seat=seat0", b"Seat=seat-s21"),
                "unsupported compositor login",
            ),
            (login, "changed logind session"),
        ):
            replacement = subprocess.CompletedProcess(
                [],
                0,
                b'{"type":"o","data":["/org/freedesktop/login1/session/c3"]}',
                b"",
            )
            with (
                patch.object(
                    fixture,
                    "logind_call",
                    side_effect=[picked, session_id, replacement],
                ),
                patch.object(fixture.subprocess, "check_output", return_value=invalid),
                self.assertRaisesRegex(RuntimeError, match),
            ):
                fixture.observe_graphical_login(42, "seat0", time.monotonic() + 1)

    def test_journal_fault_checkpoints_real_committed_pages_and_refuses_busy_wal(self):
        import sqlite3
        from contextlib import chdir, closing

        spec = importlib.util.spec_from_file_location(
            "replace_s21",
            ROOT / "qualification/v010/session-security/replace-s21-protection.py",
        )
        assert spec and spec.loader
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        with tempfile.TemporaryDirectory() as work, chdir(work):
            db = Path(fixture.REQUEST_JOURNAL)
            # Model a process exit without SQLite's last-close checkpoint.
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    """import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute('PRAGMA page_size=4096')
db.execute('PRAGMA journal_mode=WAL')
db.execute('PRAGMA application_id=0x4c4e5251')
db.execute('CREATE TABLE fixture(id INTEGER PRIMARY KEY)')
db.execute('INSERT INTO fixture VALUES (7)')
db.commit()
os._exit(0)
""",
                    str(db),
                ],
                check=True,
                timeout=5,
            )
            wal = Path(f"{db}-wal")
            self.assertGreater(wal.stat().st_size, 0)
            fixture.checkpoint_request_pages()
            self.assertFalse(wal.exists())
            with (
                closing(sqlite3.connect(db)) as writer,
                closing(sqlite3.connect(db)) as reader,
            ):
                reader.execute("BEGIN")
                self.assertEqual(
                    reader.execute("SELECT id FROM fixture").fetchall(), [(7,)]
                )
                writer.execute("INSERT INTO fixture VALUES (8)")
                writer.commit()
                with self.assertRaisesRegex(
                    RuntimeError, "complete request journal checkpoint"
                ):
                    fixture.checkpoint_request_pages()
                self.assertGreater(wal.stat().st_size, 0)
                reader.rollback()
                writer.execute("PRAGMA application_id=42")
                with self.assertRaisesRegex(
                    RuntimeError, "complete request journal checkpoint"
                ):
                    fixture.checkpoint_request_pages()

    def test_journal_fault_rejects_reinitialized_or_unrelated_evidence(self):
        spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert spec and spec.loader
        layout = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()
        evidence = {
            "source_sha": SOURCE_SHA,
            "boot_id": boot,
            "initial_bytes": 4096,
            "checkpoint": "wal-truncated-before-fault",
            "faulted_bytes": 512,
            "before": "1" * 64,
            "faulted": "2" * 64,
            "after": "2" * 64,
            "cold_start_exit": 1,
            "authority_owned": False,
            "fault_class": "sqlite-cold-refusal",
        }
        case = "torn-display-journal-cold-start"
        layout.verify_journal_fault(evidence, SOURCE_SHA, boot, case)
        for field, value in (
            ("after", "1" * 64),
            ("faulted_bytes", 4096),
            ("checkpoint", "wal-not-empty"),
            ("authority_owned", True),
            ("fault_class", "unknown"),
        ):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.verify_journal_fault(
                    {**evidence, field: value}, SOURCE_SHA, boot, case
                )

    def test_workflow_and_launcher_use_the_verifiers_case_inventory(self):
        relative = "qualification/v010/session-security/qualify-s21-layout.py"
        script = ROOT / relative
        layout_spec = importlib.util.spec_from_file_location("s21_layout", script)
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        command = [sys.executable, "-I", "-S", str(script), "--list-cases"]
        output = subprocess.run(command, capture_output=True, check=True, timeout=5)
        self.assertEqual(output.stderr, b"")
        self.assertEqual(output.stdout.decode("ascii").splitlines(), list(layout.CASES))
        self.assertEqual(len(layout.CASES), len(set(layout.CASES)))
        for case in layout.CASES:
            self.assertRegex(case, r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        mixed = subprocess.run(
            [*command, "--case", layout.MUTATION_CASES[0]],
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertNotEqual(mixed.returncode, 0)
        self.assertEqual(mixed.stdout, b"")
        workflow = (
            ROOT / ".github/workflows/v010-shell-runtime-qualification.yml"
        ).read_text(encoding="utf-8")
        run = workflow.split("Run real S21 two-output cases in fresh KVM guests", 1)[1]
        load = f'case_inventory="$(python3 -I -S {relative} --list-cases)"'
        self.assertIn(load, run)
        self.assertIn('mapfile -t cases <<< "$case_inventory"', run)
        launcher = (
            ROOT / "qualification/v010/session-security/qualify-s21-drm.sh"
        ).read_text(encoding="utf-8")
        self.assertIn(load, launcher)
        self.assertIn(
            'grep -Fxq -- "$case_id" <<<"$case_inventory" || exit 2', launcher
        )

    def test_launcher_refuses_multiline_case_names_before_guest_work(self):
        launcher = ROOT / "qualification/v010/session-security/qualify-s21-drm.sh"
        result = subprocess.run(
            [
                "bash",
                str(launcher),
                "unlocked-two-output-apply-keep\nlocked-two-output-apply-keep",
            ],
            env={
                "PATH": os.defpath,
                "SOURCE_SHA": SOURCE_SHA,
                "PREPARED_IMAGE": "/unavailable/image",
                "PREPARED_IMAGE_SHA256": "a" * 64,
                "LINURA_VM_DIR": "/unavailable/vm",
                "LINURA_WORK_DIR": "/unavailable/work",
                "QUALIFICATION_NIC_MAC": "52:54:00:12:34:56",
            },
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_power_conflict_ssh_keeps_pam_and_uses_a_separate_session_class(self):
        launcher = ROOT / "qualification/v010/session-security/qualify-s21-drm.sh"
        generator = launcher.read_text(encoding="utf-8").split(" <<'PY'\n", 1)[1]
        generator = generator.split("\nPY\n", 1)[0]
        head = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5
        ).strip()
        with tempfile.TemporaryDirectory() as work:
            fixture = Path(work)
            for name in ("login.pub", "host", "host.pub"):
                (fixture / name).write_text(f"fixture-{name}\n", encoding="ascii")

            def seed(case):
                subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-",
                        work,
                        head,
                        "b" * 64,
                        case,
                        "display-progress",
                    ],
                    input=generator,
                    text=True,
                    check=True,
                    cwd=ROOT,
                    timeout=5,
                )
                return json.loads((fixture / "user-data").read_text().split("\n", 1)[1])

            locked = seed("locked-display-power-and-focus-conflict")
            ordinary = seed("locked-two-output-apply-keep")

        self.assertEqual(locked["users"], ordinary["users"])
        self.assertEqual(
            locked["users"][0]["ssh_authorized_keys"], ["fixture-login.pub"]
        )
        self.assertFalse(locked["ssh_pwauth"])
        self.assertTrue(locked["disable_root"])
        self.assertNotIn("runcmd", ordinary)
        self.assertEqual(
            locked["runcmd"],
            [["/usr/bin/systemctl", "try-reload-or-restart", "sshd.service"]],
        )
        existing = ordinary["write_files"]
        self.assertEqual(locked["write_files"][: len(existing)], existing)
        transport = locked["write_files"][len(existing) :]
        self.assertEqual(len(transport), 3)
        for file in transport:
            self.assertEqual(
                (file["owner"], file["permissions"]), ("root:root", "0644")
            )
        files = {file["path"]: base64.b64decode(file["content"]) for file in transport}
        self.assertEqual(
            files["/etc/ssh/sshd_config.d/00-linura-s21-transport.conf"].splitlines(),
            [
                b"AllowUsers linura",
                b"UsePAM yes",
                b"PAMServiceName linura-s21-transport",
                b"AuthenticationMethods publickey",
                b"DisableForwarding yes",
                b"PermitTTY no",
                b"PermitUserEnvironment no",
            ],
        )
        self.assertEqual(
            files["/etc/pam.d/linura-s21-transport"].splitlines(),
            [
                b"auth include sshd",
                b"account include sshd",
                b"password include sshd",
                b"session required pam_env.so conffile=/etc/security/linura-s21-transport.conf readenv=0 user_readenv=0",
                b"session include sshd",
            ],
        )
        self.assertEqual(
            files["/etc/security/linura-s21-transport.conf"],
            b"XDG_SESSION_CLASS DEFAULT=none OVERRIDE=none\n",
        )

    def test_focused_case_selection_uses_distinct_canonical_identities(self):
        select_cases = progress.LAYOUT["selected_diagnostic_cases"]
        self.assertEqual(select_cases("layout-disable"), ("layout-disable",))
        self.assertEqual(
            select_cases("layout-mirror,layout-disable"),
            ("layout-mirror", "layout-disable"),
        )
        for invalid in (
            "",
            "layout-mirror,layout-mirror",
            "layout-mirror,",
            "layout-mirror,../layout-disable",
            "layout-mirror\nlayout-disable",
            "layout-mirror, layout-disable",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                select_cases(invalid)

    def test_partial_runtime_cases_cannot_satisfy_complete_level_a(self):
        root = ROOT / "qualification/v010/session-security"
        script = importlib.util.spec_from_file_location(
            "s21_layout", root / "qualify-s21-layout.py"
        )
        verify = importlib.util.spec_from_file_location(
            "s21_verify", root / "verify-s21-layout-observations.py"
        )
        assert script and script.loader and verify and verify.loader
        layout = importlib.util.module_from_spec(script)
        script.loader.exec_module(layout)
        verifier = importlib.util.module_from_spec(verify)
        verify.loader.exec_module(verifier)
        passed, missing = verifier.level_a_coverage(layout, set(layout.CASES))
        self.assertIn("disable-mirror-scale-transform", passed)
        self.assertIn("power-lock-and-focus-concurrency", passed)
        self.assertIn("kill-during-recovery-and-terminal-commit", passed)
        self.assertIn("shared-reference-retirement-and-bounded-archival", passed)
        write_family = "kill-during-each-native-write-phase"
        self.assertIn(write_family, passed)
        for case in layout.NATIVE_WRITE_CASES:
            with self.subTest(case=case):
                self.assertIn(
                    write_family,
                    verifier.level_a_coverage(layout, set(layout.CASES) - {case})[1],
                )
        family = "seat-boot-and-build-replacement-denial"
        self.assertIn(family, passed)
        for case in (
            layout.BOOT_REPLACEMENT_CASE,
            layout.BUILD_REPLACEMENT_CASE,
            layout.SEAT_REPLACEMENT_CASE,
        ):
            with self.subTest(case=case):
                self.assertIn(
                    family,
                    verifier.level_a_coverage(layout, set(layout.CASES) - {case})[1],
                )
        self.assertEqual(len(passed) + len(missing), 16)
        allowed = set(layout.CASES) - {
            "layout-mirror",
            layout.POWER_CONFLICT_CASE,
            layout.FINAL_RETIREMENT_RESTART_CASE,
            layout.ARCHIVE_CAPACITY_CASE,
        }
        missing_variants = verifier.level_a_coverage(layout, allowed)[1]
        self.assertIn(
            "disable-mirror-scale-transform",
            missing_variants,
        )
        self.assertIn("power-lock-and-focus-concurrency", missing_variants)
        self.assertIn("kill-during-recovery-and-terminal-commit", missing_variants)
        self.assertIn(
            "shared-reference-retirement-and-bounded-archival", missing_variants
        )

    def test_single_case_diagnostic_uses_canonical_validation_without_level_a(self):
        spec = importlib.util.spec_from_file_location(
            "s21_verify",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert spec and spec.loader
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        args = ["verify", "--source-sha", SOURCE_SHA]
        for binding in (
            "substrate",
            "bundle",
            "compositor",
            "integration",
            "authority",
            "replacement-authority",
            "executor",
            "observer",
        ):
            args.extend((f"--{binding}-sha256", "a" * 64))
        with tempfile.TemporaryDirectory() as work:
            args.extend(("--observations", work))
            path = Path(work) / "layout-scale.json"
            path.write_text('{"schema":1}', encoding="ascii")
            path.chmod(0o600)
            diagnostic = args + ["--diagnostic-case", "layout-scale"]
            output = io.StringIO()
            with (
                patch.object(sys, "argv", diagnostic),
                patch.object(sys, "stdout", output),
                patch.object(
                    verifier, "validate_case", return_value="boot"
                ) as validate,
                patch.object(verifier, "level_a_coverage") as acceptance,
            ):
                verifier.main()
                acceptance.assert_not_called()
                validate.assert_called_once()
                self.assertEqual(validate.call_args.args[4], "layout-scale")
            value = json.loads(output.getvalue())
            self.assertEqual(value["claim"], "s21-single-case-diagnostic-only")
            self.assertEqual(set(value["diagnostic_case"]), {"layout-scale"})
            with (
                patch.object(sys, "argv", diagnostic),
                self.assertRaisesRegex(SystemExit, "differs from its source"),
            ):
                verifier.main()
            with (
                patch.object(sys, "argv", args + ["--diagnostic-case", "unknown"]),
                self.assertRaisesRegex(SystemExit, "outside the canonical inventory"),
            ):
                verifier.main()
            with (
                patch.object(sys, "argv", diagnostic + ["--require-level-a"]),
                patch.object(sys, "stderr", io.StringIO()),
                self.assertRaises(SystemExit) as conflict,
            ):
                verifier.main()
            self.assertEqual(conflict.exception.code, 2)
            extra = Path(work) / "layout-transform.json"
            extra.write_text('{"schema":1}', encoding="ascii")
            with (
                patch.object(sys, "argv", diagnostic),
                self.assertRaisesRegex(SystemExit, "unknown entry"),
            ):
                verifier.main()

    def test_unlocked_diagnostic_repetitions_cannot_be_level_a_evidence(self):
        root = ROOT / "qualification/v010/session-security"
        script = importlib.util.spec_from_file_location(
            "s21_verify", root / "verify-s21-layout-observations.py"
        )
        assert script and script.loader
        verifier = importlib.util.module_from_spec(script)
        script.loader.exec_module(verifier)
        args = ["verify", "--source-sha", SOURCE_SHA]
        for binding in (
            "substrate",
            "bundle",
            "compositor",
            "integration",
            "authority",
            "replacement-authority",
            "executor",
            "observer",
        ):
            args.extend((f"--{binding}-sha256", "a" * 64))
        with tempfile.TemporaryDirectory() as work:
            args.extend(("--observations", work))
            for attempt in (1, 2, 3):
                path = Path(work) / f"unlocked-two-output-apply-keep-{attempt}.json"
                path.write_text(json.dumps({"attempt": attempt}), encoding="ascii")
                path.chmod(0o600)
            output = io.StringIO()
            with (
                patch.object(sys, "argv", args + ["--diagnostic-unlocked"]),
                patch.object(sys, "stdout", output),
                patch.object(
                    verifier, "validate_case", side_effect=["boot1", "boot2", "boot3"]
                ) as validate,
                patch.object(verifier, "level_a_coverage") as acceptance,
            ):
                verifier.main()
                acceptance.assert_not_called()
                self.assertEqual(validate.call_count, 3)
                self.assertEqual(
                    {call.args[4] for call in validate.call_args_list},
                    {"unlocked-two-output-apply-keep"},
                )
            value = json.loads(output.getvalue())
            self.assertEqual(value["claim"], "s21-unlocked-apply-keep-diagnostic-only")
            self.assertEqual(len(value["diagnostic_repetitions"]), 3)
            with (
                patch.object(sys, "argv", args + ["--diagnostic-unlocked"]),
                patch.object(verifier, "validate_case", return_value="reused-boot"),
                self.assertRaisesRegex(SystemExit, "independent guest boots"),
            ):
                verifier.main()
            with (
                patch.object(
                    sys,
                    "argv",
                    args
                    + [
                        "--require-level-a",
                        "--fault-bundle-sha256",
                        "b" * 64,
                        "--fault-compositor-sha256",
                        "c" * 64,
                    ],
                ),
                self.assertRaisesRegex(SystemExit, "unknown entry"),
            ):
                verifier.main()

    def test_level_a_binds_fault_artifacts_only_to_native_write_cases(self):
        root = ROOT / "qualification/v010/session-security"
        script = importlib.util.spec_from_file_location(
            "s21_verify", root / "verify-s21-layout-observations.py"
        )
        assert script and script.loader
        verifier = importlib.util.module_from_spec(script)
        script.loader.exec_module(verifier)
        layout = importlib.util.spec_from_file_location(
            "s21_layout", root / "qualify-s21-layout.py"
        )
        assert layout and layout.loader
        cases = importlib.util.module_from_spec(layout)
        layout.loader.exec_module(cases)

        def verify_case(_layout, _drm, _native, args, case, _item):
            expected = ("b", "c") if case in cases.NATIVE_WRITE_CASES else ("a", "a")
            self.assertEqual(
                (args.bundle_sha256, args.compositor_sha256),
                tuple(value * 64 for value in expected),
            )
            return case

        args = ["verify", "--source-sha", SOURCE_SHA, "--require-level-a"]
        for binding in (
            "substrate",
            "bundle",
            "compositor",
            "integration",
            "authority",
            "replacement-authority",
            "executor",
            "observer",
        ):
            args.extend((f"--{binding}-sha256", "a" * 64))
        args.extend(("--fault-bundle-sha256", "b" * 64))
        args.extend(("--fault-compositor-sha256", "c" * 64))
        with tempfile.TemporaryDirectory() as work:
            args.extend(("--observations", work))
            for case in cases.CASES:
                path = Path(work) / f"{case}.json"
                item = (
                    {"replacement_boot_id": "new-boot"}
                    if case == cases.BOOT_REPLACEMENT_CASE
                    else {}
                )
                path.write_text(json.dumps(item), encoding="ascii")
                path.chmod(0o600)
            with (
                patch.object(sys, "argv", args),
                patch.object(sys, "stdout", io.StringIO()) as output,
                patch.object(verifier, "validate_case", side_effect=verify_case),
            ):
                verifier.main()
            self.assertEqual(
                json.loads(output.getvalue())["claim"], "s21-display-level-a"
            )

    def test_ordinary_release_diagnostic_requires_three_boots_and_cannot_satisfy_level_a(
        self,
    ):
        script = importlib.util.spec_from_file_location(
            "s21_verify",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert script and script.loader
        verifier = importlib.util.module_from_spec(script)
        script.loader.exec_module(verifier)
        args = ["verify", "--source-sha", SOURCE_SHA]
        for binding in (
            "substrate",
            "bundle",
            "compositor",
            "integration",
            "authority",
            "replacement-authority",
            "executor",
            "observer",
        ):
            args.extend((f"--{binding}-sha256", "a" * 64))
        with tempfile.TemporaryDirectory() as work:
            args.extend(("--observations", work))
            case = "unlocked-two-output-apply-keep"
            diagnostic = args + ["--diagnostic-ordinary-release"]
            entries = [f"{case}-{n}" for n in (1, 2, 3)]
            paths = [Path(work) / f"{entry}.json" for entry in entries]
            for n, path in enumerate(paths):
                path.write_text(json.dumps({"attempt": n + 1}), encoding="ascii")
                path.chmod(0o600)
                if n < 2:
                    with (
                        patch.object(sys, "argv", diagnostic),
                        self.assertRaisesRegex(SystemExit, "exact case inventory"),
                    ):
                        verifier.main()
            output = io.StringIO()
            with (
                patch.object(sys, "argv", diagnostic),
                patch.object(sys, "stdout", output),
                patch.object(
                    verifier, "validate_case", side_effect=["boot1", "boot2", "boot3"]
                ) as validate,
                patch.object(verifier, "level_a_coverage") as acceptance,
            ):
                verifier.main()
                acceptance.assert_not_called()
                self.assertEqual(validate.call_count, 3)
                for call in validate.call_args_list:
                    self.assertTrue(call.args[3].diagnostic_ordinary_release)
                    self.assertFalse(call.args[3].diagnostic_unlocked)
                    self.assertEqual(call.args[4], case)
            report = json.loads(output.getvalue())
            self.assertEqual(report["claim"], "s21-ordinary-release-diagnostic-only")
            self.assertEqual(set(report["diagnostic_repetitions"]), set(entries))
            with (
                patch.object(sys, "argv", diagnostic),
                patch.object(verifier, "validate_case", side_effect=["a", "b", "a"]),
                self.assertRaisesRegex(SystemExit, "independent guest boots"),
            ):
                verifier.main()
            with (
                patch.object(
                    sys,
                    "argv",
                    args
                    + [
                        "--require-level-a",
                        "--fault-bundle-sha256",
                        "b" * 64,
                        "--fault-compositor-sha256",
                        "c" * 64,
                    ],
                ),
                self.assertRaisesRegex(SystemExit, "unknown entry"),
            ):
                verifier.main()
            with (
                patch.object(sys, "argv", diagnostic + ["--require-level-a"]),
                patch.object(sys, "stderr", io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                verifier.main()
            paths[-1].rename(Path(work) / "locked-two-output-apply-keep.json")
            with (
                patch.object(sys, "argv", diagnostic),
                self.assertRaisesRegex(SystemExit, "unknown entry"),
            ):
                verifier.main()

    def test_archive_reader_rejects_malformed_predecessor_bytes(self):
        spec = importlib.util.spec_from_file_location(
            "observe_s21_archive",
            ROOT / "qualification/v010/session-security/observe-s21-archive.py",
        )
        assert spec and spec.loader
        observer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(observer)
        scope = tuple(str(value) * 64 for value in range(1, 6))
        predecessor = f"attempt-{scope[1]}.checkpoint".encode("ascii")
        payload = b"historical checkpoint payload"
        body = (
            struct.pack(">HI", len(predecessor), len(payload)) + predecessor + payload
        )
        raw = b"LNDA:2\n" + "".join(scope).encode("ascii") + b"\0\1" + body
        fields, members = observer.archive_members(raw)
        self.assertEqual(fields, scope)
        self.assertEqual(
            members,
            {predecessor.decode(): observer.hashlib.sha256(payload).hexdigest()},
        )
        for malformed in (
            raw[:-1],
            raw + b"trailing",
            raw.replace(predecessor, b"attempt-" + b"6" * 64 + b".checkpoint"),
            raw[:327] + b"\0\2" + body + body,
        ):
            with self.assertRaises((RuntimeError, ValueError, struct.error)):
                observer.archive_members(malformed)

    def test_root_history_distinguishes_checkpoint_kinds_before_digest_readback(self):
        observer = Namespace(**progress.LAYOUT).sibling("observe-s21-archive")
        writer = (
            ROOT / "executors/linura-executor-session/src/display_checkpoint.rs"
        ).read_text(encoding="utf-8")
        kind_manifest = writer.split("impl Kind {", 1)[1].split("fn dispatch(", 1)[0]
        writer_headers = dict(
            re.findall(r'const (\w+): &\[u8\] = b"(\w+:1)\\n";', writer)
        )
        writer_headers_by_kind = dict(
            re.findall(r"Self::(\w+) => (\w+),", kind_manifest)
        )
        self.assertEqual(
            observer.CHECKPOINT_MAGIC,
            {
                prefix: (writer_headers[writer_headers_by_kind[kind]] + "\n").encode(
                    "ascii"
                )
                for kind, prefix in re.findall(
                    r'Self::(\w+) => "([a-z-]+)",', kind_manifest
                )
            },
        )

        def checkpoint(magic: bytes, data: bytes) -> bytes:
            return (
                magic
                + hashlib.sha256(data).digest()
                + struct.pack(">Q", len(data))
                + data
            )

        original = "a" * 64
        restoration = "b" * 64
        restoration_bytes = b"separately approved restoration"
        restoration_record = checkpoint(b"LNRR:1\n", restoration_bytes)
        records = {
            f"attempt-{original}.checkpoint": checkpoint(b"LNRJ:1\n", b"baseline"),
            f"restoration-{restoration}.checkpoint": restoration_record,
        }
        with tempfile.TemporaryDirectory() as work:
            for name in records:
                (Path(work) / name).touch()
            fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with (
                    patch.object(
                        observer, "locked_store", side_effect=lambda _: nullcontext(fd)
                    ),
                    patch.object(
                        observer,
                        "stored_bytes",
                        side_effect=lambda _, name, _limit: records[name],
                    ),
                ):
                    history = observer.protected_history("restoration-history")
                    self.assertEqual(history["record_count"], 2)
                    self.assertEqual(
                        history["restoration_sha256"],
                        hashlib.sha256(restoration_bytes).hexdigest(),
                    )
                    for invalid in (
                        checkpoint(b"LNRJ:1\n", restoration_bytes),
                        restoration_record[:-1],
                        restoration_record[:-1] + b"X",
                    ):
                        records[f"restoration-{restoration}.checkpoint"] = invalid
                        with self.assertRaisesRegex(
                            RuntimeError, "checkpoint digest differs"
                        ):
                            observer.protected_history("restoration-history")
                    with self.assertRaisesRegex(
                        RuntimeError, "history phase is unsupported"
                    ):
                        observer.protected_history("unknown-history")
            finally:
                os.close(fd)

    def test_archive_cli_admits_only_the_fixed_guest_observations(self):
        observer = progress.LAYOUT["sibling"]("observe-s21-archive")
        self.assertIsNone(observer.archive_action([]))
        for action in (
            "native-write-history",
            "ordinary-current-history",
            "ordinary-final-history",
            "restoration-history",
            "hold-recovery-read",
        ):
            self.assertEqual(observer.archive_action([action]), action)
            for arguments in (
                [action, action],
                [action, "/tmp"],
                [action + " "],
                ["--" + action],
            ):
                with self.subTest(arguments=arguments), self.assertRaises(RuntimeError):
                    observer.archive_action(arguments)

    def test_ordinary_history_follows_distinct_release_dispatch_and_exact_parent(self):
        observer = Namespace(**progress.LAYOUT).sibling("observe-s21-archive")

        def encode(*fields: bytes) -> bytes:
            return b"".join(struct.pack(">Q", len(v)) + v for v in fields)

        original, release = "a" * 64, "b" * 64
        layout = b"LNDI:1;original;baseline;desired;"
        tx = b"transaction:v1:"
        attempt = encode(
            b"linura.native-display.recovery-preimage.v1",
            tx + b"c" * 64,
            *([b"1"] * 5),
            original.encode(),
            layout,
            b"24",
            *([b"1"] * 9),
        )
        material = b"LNOR:1;" + b"".join(
            str(len(field)).encode() + b":" + field + b";"
            for field in (
                b"request:v010:display-layout:" + b"c" * 64,
                original.encode(),
                b"d" * 64,
                hashlib.sha256(attempt).hexdigest().encode(),
                b"e" * 64,
                b"1",
                b"2",
                b"f" * 64,
                b"keep",
                b"lock",
                layout,
            )
        )
        parent = encode(
            b"linura.native-display.ordinary-release.v1",
            material,
            tx + b"d" * 64,
            *([b"1"] * 5),
            release.encode(),
            *([b"1"] * 4),
        )
        suffix = release + ".checkpoint"
        records = {f"attempt-{original}.checkpoint": attempt}

        def observe(phase: str, inputs: dict[str, bytes]):
            members = {k: hashlib.sha256(v).hexdigest() for k, v in inputs.items()}
            with (
                patch.object(observer, "locked_store", return_value=nullcontext(7)),
                patch.object(observer, "active_members", return_value=members),
                patch.object(
                    observer,
                    "stored_bytes",
                    side_effect=lambda fd, name, limit: bytes(47) + inputs[name],
                ),
            ):
                return observer.protected_history(phase)

        current: dict[str, bytes] = {}
        for kind, domain, width in (
            ("release", "release", 0),
            ("completion", "completion", 23),
            ("power", "power-retirement", 19),
            ("root", "root-retirement", 19),
            ("current", "current-commit", 22),
            ("final", "final-retirement", 19),
        ):
            if width:
                parent = encode(
                    f"linura.native-display.ordinary-{domain}.v1".encode(),
                    parent,
                    *([b"1"] * (width - 2)),
                )
            records[f"ordinary-{kind}-prepared-{suffix}"] = parent
            if kind != "root":
                records[f"ordinary-{kind}-spent-{suffix}"] = parent
            if kind == "current":
                current = records.copy()

        current_phase = "ordinary-current-history"
        final_phase = "ordinary-final-history"
        result = observe(current_phase, current)
        self.assertEqual(result["record_count"], 10)
        self.assertEqual(
            result["current_commit_sha256"],
            hashlib.sha256(current["ordinary-current-spent-" + suffix]).hexdigest(),
        )
        before = observe(final_phase, records)
        self.assertIsNone(before["released_sha256"])
        released = encode(
            b"linura.native-display.ordinary-released-current.v1", parent, *([b"1"] * 5)
        )
        after = observe(
            final_phase, records | {"ordinary-released-" + suffix: released}
        )
        self.assertEqual(
            after.pop("released_sha256"), hashlib.sha256(released).hexdigest()
        )
        self.assertEqual(
            after, {k: v for k, v in before.items() if k != "released_sha256"}
        )
        wrong_parent = current["ordinary-current-prepared-" + suffix].replace(
            b"ordinary-root-retirement", b"ordinary-boot-retirement"
        )
        for broken in (
            records,
            {k.replace(release, original): v for k, v in current.items()},
            {k.replace(release, "e" * 64): v for k, v in current.items()},
            {k: v for k, v in current.items() if "root-prepared" not in k},
            current | {"ordinary-current-spent-" + suffix: parent},
            current
            | {
                "ordinary-current-spent-" + suffix: wrong_parent,
                "ordinary-current-prepared-" + suffix: wrong_parent,
            },
            current | {"ordinary-release-prepared-" + original + ".checkpoint": parent},
            current | {f"attempt-{original}.checkpoint": attempt.replace(b"24", b"25")},
        ):
            with self.assertRaises(RuntimeError):
                observe(current_phase, broken)
        with self.assertRaises(RuntimeError):
            observe(final_phase, records | {"ordinary-released-" + suffix: parent})

    def test_interrupted_restoration_requires_two_distinct_bound_denials(self):
        layout = Namespace(**progress.LAYOUT)
        faults = layout.sibling("s21_native_write")
        request = "request:v010:display-layout:" + "a" * 64
        dispatch = "request:v010:display-restoration:" + "b" * 64
        begin = "begin-original-restoration"
        retire = "retire-original-restoration"
        denials = {
            begin: {
                "request": request,
                "reason": layout.STALE_RESTORATION.decode("ascii"),
            },
            retire: {
                "request": dispatch,
                "reason": "original restoration compositor exited",
            },
        }

        def verify(actual, phase="original-restore"):
            faults.verify_denials(layout, phase, actual, request, dispatch)

        verify(denials)
        for altered in (
            {},
            {begin: denials[begin]},
            {retire: denials[retire]},
            {begin: denials[retire], retire: denials[begin]},
            denials | {retire: denials[retire] | {"request": request}},
            denials | {retire: denials[retire] | {"reason": "restoration"}},
            denials | {retire: denials[retire] | {"reason": "remote-failure"}},
        ):
            with self.assertRaisesRegex(ValueError, "denial"):
                verify(altered)
        for phase in ("apply", "restore"):
            verify({}, phase)
            with self.assertRaisesRegex(ValueError, "denial"):
                verify(denials, phase)

    def test_interrupted_write_requires_the_same_durable_dispatch_and_root_fence(self):
        layout = Namespace(**progress.LAYOUT)
        observer = layout.sibling("observe-s21-archive")
        faults = layout.sibling("s21_native_write")
        request = "request:v010:display-layout:" + "a" * 64
        intent = "LNDI:1;original;baseline;desired;"

        def encode(*fields: str) -> bytes:
            return b"".join(
                struct.pack(">Q", len(field)) + field.encode("ascii")
                for field in fields
            )

        transaction = (
            "transaction:v1:"
            + hashlib.sha256(
                encode("linura.transaction.id.v1", "unix:uid:1000", request)
            ).hexdigest()
        )
        dispatch = "b" * 64
        status = dict(
            request_id=request,
            transaction_id=transaction,
            confirmation_expires_at_unix_ms="24",
        )
        fields = (
            ["linura.native-display.recovery-preimage.v1", transaction]
            + ["fields"] * 5
            + [dispatch, intent, "24"]
            + ["fields"] * 9
        )
        payload = encode(*fields)
        digest = hashlib.sha256(payload)
        name = f"attempt-{dispatch}.checkpoint"
        data = b"LNRJ:1\n" + digest.digest() + struct.pack(">Q", len(payload)) + payload
        with patch.object(observer, "stored_bytes", return_value=data):
            records = observer.native_write_history(0, {name: digest.hexdigest()})
            with self.assertRaisesRegex(RuntimeError, "checkpoint identity differs"):
                observer.native_write_history(
                    0, {f"attempt-{'c' * 64}.checkpoint": digest.hexdigest()}
                )

        boot = BOOT.decode().strip()
        source = {"source_sha": SOURCE_SHA, "boot_id": boot}
        bootstrap = {
            "lock_resource": f"session:lock:{boot}:1000:c2:42:{'1' * 32}:1",
            "s21_runtime_binding": {"services": {"protection": {"pid": 101}}},
        }
        power = {"cycles": 0, "fences": [{"pid": 101, "scope": dispatch}]}
        evidence = {
            **source,
            "intent": intent,
            "root_before": {
                **source,
                **records,
                "sampled_boot_ns": 1,
                "sampled_unix_ns": 1,
            },
            "root_after": {
                **source,
                **deepcopy(records),
                "sampled_boot_ns": 4,
                "sampled_unix_ns": 4,
            },
            "late_end": {"sampled_boot_ns": 3},
            "stale": None,
            "power_before": power,
            "power_after": deepcopy(power),
        }
        faults.verify_history(evidence, bootstrap, status, "apply")
        for field in ("dispatch", "intent_sha256", "expires_unix_ms"):
            altered = deepcopy(evidence)
            altered["root_after"]["original"][field] = "changed"
            with self.assertRaisesRegex(ValueError, "discarded or rewrote"):
                faults.verify_history(altered, bootstrap, status, "apply")
        changed_fence = deepcopy(evidence)
        changed_fence["power_after"]["fences"][0]["pid"] = 102
        with self.assertRaisesRegex(ValueError, "Root power fence"):
            faults.verify_history(changed_fence, bootstrap, status, "apply")

        for field in ("sampled_boot_ns", "sampled_unix_ns"):
            altered = deepcopy(evidence)
            altered["root_before"][field] = True
            with self.assertRaisesRegex(ValueError, "Root history scope"):
                faults.verify_history(altered, bootstrap, status, "restore")

        writer = f"session:lock:{boot}:1000:c3:77:{'2' * 32}:1"
        restore_request = "request:v010:display-restoration:" + "d" * 64
        restore_transaction = (
            "transaction:v1:"
            + hashlib.sha256(
                encode("linura.transaction.id.v1", "unix:uid:1000", restore_request)
            ).hexdigest()
        )
        material = "LNRI:1;" + "".join(
            f"{len(value)}:{value};"
            for value in (
                request,
                dispatch,
                digest.hexdigest(),
                "e" * 64,
                intent,
                f"LNDI:1;{writer};replacement;baseline;",
                "1:1:3:1;2:1:4:1;",
            )
        )
        restore_dispatch = "c" * 64
        reservation = encode(
            "linura.native-display.restoration-reservation.v1",
            restore_transaction,
            *(["fields"] * 5),
            restore_dispatch,
            material,
        )
        restore_name = f"restoration-{restore_dispatch}.checkpoint"
        with patch.object(
            observer,
            "stored_bytes",
            side_effect=lambda fd, path, limit: (
                data if path == name else bytes(47) + reservation
            ),
        ):
            both = observer.native_write_history(
                0,
                {
                    name: digest.hexdigest(),
                    restore_name: hashlib.sha256(reservation).hexdigest(),
                },
            )
        evidence.update(
            first_replacement={"snapshot": {"lock_resource": writer}},
            dispatch=restore_request,
        )
        for edge in ("root_before", "root_after"):
            evidence[edge].update(deepcopy(both))
        faults.verify_history(evidence, bootstrap, status, "original-restore")
        for key in (
            "parent_request_sha256",
            "parent_dispatch",
            "parent_checkpoint",
            "parent_intent_sha256",
            "writer_lock_sha256",
            "dispatch",
            "sha256",
        ):
            # A consistent substitution on both sides must still fail.
            altered = deepcopy(evidence)
            for edge in ("root_before", "root_after"):
                altered[edge]["restoration"][key] = both["original"].get(key, "9" * 64)
            with (
                self.subTest(key=key),
                self.assertRaisesRegex(ValueError, "original checkpoint or writer"),
            ):
                faults.verify_history(altered, bootstrap, status, "original-restore")
        encoded = material.encode("ascii")
        for bad in (
            encoded[:-1],
            encoded + b";",
            encoded.replace(b"LNRI:1;", b"LNRI:1;0", 1),
            encoded.replace(b"LNDI:1;", b"LNDI:2;", 1),
            encoded.replace(dispatch.encode(), b"0" * 64),
        ):
            with self.assertRaisesRegex(RuntimeError, "malformed parent"):
                observer.restoration_parent(bad)

    def test_interrupted_archive_sweep_needs_identical_copies_under_the_lock(self):
        layout_spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert layout_spec and layout_spec.loader
        layout = importlib.util.module_from_spec(layout_spec)
        layout_spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()
        scope = {"source_sha": SOURCE_SHA, "boot_id": boot}

        def clock(seconds):
            return {
                **scope,
                "sampled_unix_ns": seconds * 10**9 + 1,
                "sampled_boot_ns": seconds * 10**9,
            }

        capacity = {**scope, "device": 4, "inode": 5, "limit": 8 * 1024 * 1024}
        protection = {"pid": 42, "invocation": "1" * 32}
        original = {
            **clock(1),
            "active": {"one": "old", "two": "new"},
            "archived": {},
            "archive_sha256": None,
            "inventory_sha256": "same",
            "retirement_markers": {"spent": "a", "detached": "b"},
        }
        blocked = {
            **original,
            **clock(5),
            "archived": {"one": "old"},
            "archive_sha256": "content",
        }
        final = {**blocked, **clock(14), "active": {"two": "new"}}
        evidence = {
            "setup": {**capacity, "available": capacity["limit"], "protection": None},
            "full": {**capacity, "available": 0, "protection": protection},
            "cleared": {
                **capacity,
                "available": capacity["limit"],
                "protection": protection,
            },
            "refused": {**original, **clock(2)},
            "blocked_sweep": blocked,
            "after_root_loss": {},
            "read_lock": {
                **clock(13),
                "entered_boot_ns": 4 * 10**9,
                "leaving_boot_ns": 12 * 10**9,
            },
        }

        def validate(value):
            layout.verify_archive_capacity(
                value,
                {"before": original, "after": final},
                {"after": protection},
                SOURCE_SHA,
                boot,
            )

        validate(evidence)
        route = {
            "drm_device": "card0",
            "connectors": ROWS,
            "scanouts": [],
            "uevent_sequence": 7,
        }
        replacement = {
            **scope,
            "before": protection,
            "after": {"pid": 43, "invocation": "2" * 32},
        }
        request = "request:v010:display-kept-predecessor-retirement:fixture"
        lost = {
            "service": replacement,
            "request": request,
            "refusal": layout.ARCHIVE_ROOT_LOSS_REFUSAL.decode("ascii"),
            "records": {**final, **clock(16)},
            "scanout": {**clock(17), **route},
        }
        layout.verify_archival_after_root_loss(
            lost, {"after": protection}, final, {**clock(15), **route}, request
        )
        for key in ("archive_sha256", "retirement_markers"):
            changed = deepcopy(lost)
            changed["records"][key] = None
            with self.subTest(root_loss_key=key), self.assertRaises(RuntimeError):
                layout.verify_archival_after_root_loss(
                    changed,
                    {"after": protection},
                    final,
                    {**clock(15), **route},
                    request,
                )
        for area, field, changed in (
            ("blocked_sweep", "active", final["active"]),
            ("blocked_sweep", "archived", {"one": "different"}),
            ("read_lock", "entered_boot_ns", 6 * 10**9),
        ):
            with self.subTest(field=field):
                invalid = deepcopy(evidence)
                invalid[area][field] = changed
                with self.assertRaises(RuntimeError):
                    validate(invalid)

    def test_exact_private_case_inventory(self):
        spec = importlib.util.spec_from_file_location(
            "verify_s21_layout",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert spec and spec.loader
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            case = directory / "first.json"
            case.write_bytes(b"{}")
            (directory / "second.json").write_bytes(b"{}")
            (directory / "first.stderr").write_bytes(b"")
            (directory / "verification.json").write_bytes(b"")
            for entry in directory.iterdir():
                entry.chmod(0o600)
            fd = os.open(
                directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
            try:
                cases = ("first", "second")
                inventory = verifier.case_inventory(fd, cases)
                self.assertEqual(set(inventory), set(cases))
                self.assertEqual(verifier.case_inventory(fd, cases), inventory)
                self.assertEqual(
                    verifier.read_observation(
                        Path("first.json"),
                        drm._closed_pairs,
                        directory_fd=fd,
                        expected_identity=inventory["first"],
                    ),
                    ({}, hashlib.sha256(b"{}").hexdigest()),
                )
                with self.assertRaisesRegex(ValueError, "admitted directory entry"):
                    verifier.read_observation(
                        case,
                        drm._closed_pairs,
                        directory_fd=fd,
                        expected_identity=inventory["first"],
                    )
                for bad in (
                    ("first", "first"),
                    ("first",),
                    (),
                    ("../first", "second"),
                    ("verification", "first", "second"),
                ):
                    with self.subTest(cases=bad), self.assertRaises(ValueError):
                        verifier.case_inventory(fd, bad)
                for name in ("third.json", "other.stderr", "unknown"):
                    extra = directory / name
                    extra.write_bytes(b"{}")
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        verifier.case_inventory(fd, cases)
                    extra.unlink()
                case.chmod(0o666)
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                case.chmod(0o600)
                case.unlink()
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                case.symlink_to(directory / "second.json")
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                case.unlink()
                os.link(directory / "second.json", case)
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                case.unlink()
                case.write_bytes(b"")
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                case.write_bytes(b"{}")
                case.chmod(0o600)
                directory.chmod(0o777)
                with self.assertRaises(ValueError):
                    verifier.case_inventory(fd, cases)
                directory.chmod(0o700)
            finally:
                os.close(fd)

    def test_inventory_detects_report_substitution_and_mutation(self):
        spec = importlib.util.spec_from_file_location(
            "verify_s21_layout",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert spec and spec.loader
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            case = directory / "first.json"
            case.write_bytes(b'{"x":1}')
            case.chmod(0o600)
            fd = os.open(
                directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
            try:
                cases = ("first",)
                original = verifier.case_inventory(fd, cases)
                replacement = directory / "replacement"
                replacement.write_bytes(b'{"x":1}')
                replacement.chmod(0o600)
                replacement.replace(case)
                with self.assertRaisesRegex(ValueError, "identity differs"):
                    verifier.read_observation(
                        Path("first.json"),
                        drm._closed_pairs,
                        directory_fd=fd,
                        expected_identity=original["first"],
                    )
                self.assertNotEqual(verifier.case_inventory(fd, cases), original)
                current = verifier.case_inventory(fd, cases)
                case.write_bytes(b'{"x":2}')
                with self.assertRaisesRegex(ValueError, "identity differs"):
                    verifier.read_observation(
                        Path("first.json"),
                        drm._closed_pairs,
                        directory_fd=fd,
                        expected_identity=current["first"],
                    )
                self.assertNotEqual(verifier.case_inventory(fd, cases), current)
            finally:
                os.close(fd)

    def test_retained_observations_require_private_bounded_unambiguous_json(self):
        spec = importlib.util.spec_from_file_location(
            "verify_s21_layout",
            ROOT
            / "qualification/v010/session-security/verify-s21-layout-observations.py",
        )
        assert spec and spec.loader
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "case.json"
            raw = b'{"case":"confirmation-expiry"}'
            report.write_bytes(raw)
            report.chmod(0o600)
            self.assertEqual(
                verifier.read_observation(report, drm._closed_pairs),
                ({"case": "confirmation-expiry"}, hashlib.sha256(raw).hexdigest()),
            )
            report.write_bytes(raw + b"\n")
            self.assertNotEqual(
                verifier.read_observation(report, drm._closed_pairs)[1],
                hashlib.sha256(raw).hexdigest(),
            )
            link = Path(directory) / "linked.json"
            link.symlink_to(report)
            with self.assertRaises(OSError):
                verifier.read_observation(link, drm._closed_pairs)
            for value in (b'{"case":1,"case":2}', b"[]", b" " * (verifier.LIMIT + 1)):
                report.write_bytes(value)
                with self.assertRaises((ValueError, RuntimeError)):
                    verifier.read_observation(report, drm._closed_pairs)
            report.write_bytes(b"{}")
            report.chmod(0o666)
            with self.assertRaises(ValueError):
                verifier.read_observation(report, drm._closed_pairs)

    def test_retained_expiry_requires_exact_late_keep_and_new_unchanged_routes(self):
        spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert spec and spec.loader
        layout = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(layout)
        scanouts = [
            dict(
                connector_id=40,
                encoder_id=10,
                crtc_id=20,
                mode=dict(width=800, height=600, framebuffer_id=50),
            ),
            dict(
                connector_id=41,
                encoder_id=11,
                crtc_id=21,
                mode=dict(width=800, height=600, framebuffer_id=51),
            ),
        ]
        baseline = dict(
            drm_device="226:0",
            connectors=[dict(row, status="connected") for row in ROWS],
            uevent_sequence=20,
            sampled_unix_ns=100,
            sampled_boot_ns=50,
            scanouts=scanouts,
        )
        later = dict(baseline, sampled_unix_ns=101, sampled_boot_ns=51)
        restored = {"display_layout_state": "restored"}
        layout.verify_late_keep(baseline, later, restored, restored)
        for sample, receipt in (
            (baseline, restored),
            (later, {"display_layout_state": "confirmed"}),
            (
                dict(later, scanouts=[scanouts[0], dict(scanouts[1], crtc_id=20)]),
                restored,
            ),
        ):
            with self.assertRaises(RuntimeError):
                layout.verify_late_keep(baseline, sample, restored, receipt)
        self.assertEqual(layout.dimensions(later), ((800, 600), (800, 600)))
        with self.assertRaises(RuntimeError):
            layout.dimensions(
                dict(later, scanouts=[scanouts[0], dict(scanouts[1], crtc_id=20)])
            )

    def test_bundle_staging_rejects_links_duplicate_members_and_foreign_roots(self):
        spec = importlib.util.spec_from_file_location(
            "stage_s21_layout",
            ROOT / "qualification/v010/session-security/stage-s21-layout.py",
        )
        assert spec and spec.loader
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        for wrong in (None, "link", "duplicate", "escape", "extra"):
            with self.subTest(wrong=wrong), tempfile.TemporaryDirectory() as target:
                wire = io.BytesIO()
                with tarfile.open(fileobj=wire, mode="w") as archive:
                    for name in stage.DESTINATIONS:
                        node = tarfile.TarInfo(name)
                        node.type = tarfile.DIRTYPE
                        node.mode = 0o755
                        archive.addfile(node)
                    if wrong is not None:
                        member = tarfile.TarInfo(
                            {
                                "link": "source/shortcut",
                                "duplicate": "source",
                                "escape": "source/../outside",
                                "extra": "outside/file",
                            }[wrong]
                        )
                        if wrong == "link":
                            member.type = tarfile.SYMTYPE
                            member.linkname = "/etc/passwd"
                        archive.addfile(member)
                wire.seek(0)
                with tarfile.open(fileobj=wire, mode="r:") as archive:
                    if wrong is None:
                        stage.extract_bundle(archive, Path(target))
                        self.assertEqual(
                            {child.name for child in Path(target).iterdir()},
                            set(stage.DESTINATIONS),
                        )
                    else:
                        with self.assertRaises(RuntimeError):
                            stage.extract_bundle(archive, Path(target))

        for storage, worker in ((False, True), (True, False), (True, True)):
            with tempfile.TemporaryDirectory() as target:
                wire = io.BytesIO()
                with tarfile.open(fileobj=wire, mode="w") as archive:
                    for name in stage.STORAGE_DESTINATIONS:
                        if name == "worker" and not worker:
                            continue
                        member = tarfile.TarInfo(name)
                        member.type = tarfile.DIRTYPE
                        member.mode = 0o755
                        archive.addfile(member)
                wire.seek(0)
                with tarfile.open(fileobj=wire, mode="r:") as archive:
                    if storage and worker:
                        stage.extract_bundle(archive, Path(target), storage=True)
                        self.assertEqual(
                            {child.name for child in Path(target).iterdir()},
                            {"source", "release", "candidate", "provider", "worker"},
                        )
                        self.assertEqual(
                            stage.STORAGE_DESTINATIONS["release"],
                            Path("/opt/linura-s21-storage-binaries"),
                        )
                        self.assertEqual(
                            stage.STORAGE_DESTINATIONS["worker"],
                            Path("/opt/linura-s21-backlight"),
                        )
                    else:
                        with self.assertRaises(RuntimeError):
                            stage.extract_bundle(archive, Path(target), storage=storage)

    def test_two_head_intent_preserves_baseline_and_uses_a_distinct_native_mode(self):
        spec = importlib.util.spec_from_file_location(
            "qualify_s21_layout",
            ROOT / "qualification/v010/session-security/qualify-s21-layout.py",
        )
        assert spec and spec.loader
        layout = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(layout)
        boot = BOOT.decode().strip()
        topology = f"display:topology:{boot}:1000:c2:42:seat0:{boot}:3"
        lock = f"session:lock:{boot}:1000:c2:42:{boot}:1"
        left = "9:1:enabled:1024:768:60000:1000:0:0:0:-;"
        right = "12:1:enabled:1024:768:60000:1000:0:1024:0:-;"
        baseline = f"LNDL:1;{topology};{left}{right}"
        snapshot = {
            "layout": baseline,
            "lock_resource": lock,
            "execution_authority": "none",
            "output.0.handle": "9",
            "output.1.handle": "12",
            "output.0.generation": "1",
            "output.1.generation": "1",
            "output.0.powered": "true",
            "output.1.powered": "true",
            "output.0.modes": "1024,768,60000",
            "output.1.modes": "800,600,60000;1024,768,60000;1920,1080,60000",
        }
        intent, resource, before, after = layout.layout_intent(snapshot, boot)
        self.assertEqual(resource, topology)
        self.assertEqual(before, ((1024, 768), (1024, 768)))
        self.assertEqual(after, ((1024, 768), (800, 600)))
        self.assertEqual(
            intent,
            f"LNDI:1;{lock};{baseline}LNDL:1;{topology};{left}"
            "12:1:enabled:800:600:60000:1000:0:1024:0:-;",
        )
        changed = {
            "layout-disable": "12:1:disabled;",
            "layout-mirror": "12:1:enabled:1024:768:60000:1000:0:0:0:9,1;",
            "layout-scale": "12:1:enabled:1024:768:60000:1250:0:1024:0:-;",
            "layout-transform": "12:1:enabled:1024:768:60000:1000:2:1024:0:-;",
        }
        for case, expected_row in changed.items():
            with self.subTest(case=case):
                self.assertEqual(
                    layout.variant_layout(snapshot, resource, case),
                    f"LNDI:1;{lock};{baseline}LNDL:1;{topology};{left}{expected_row}",
                )
        slower = {
            **snapshot,
            "output.0.modes": "1024,768,60000;800,600,60000",
            "output.1.modes": "1024,768,59940;800,600,60000",
        }
        self.assertEqual(
            layout.variant_layout(slower, resource, "layout-mirror"),
            f"LNDI:1;{lock};{baseline}LNDL:1;{topology};"
            "9:1:enabled:800:600:60000:1000:0:0:0:-;"
            "12:1:enabled:800:600:60000:1000:0:0:0:9,1;",
        )
        new_modes = "800,600,60000;5120,2160,50000"
        protected = {
            **slower,
            "output.0.modes": "1024,768,60000;" + new_modes,
            "output.1.modes": "1024,768,59940;" + new_modes,
        }
        self.assertEqual(
            layout.variant_layout(protected, resource, "layout-mirror"),
            layout.variant_layout(slower, resource, "layout-mirror"),
        )
        protected.update(
            {"output.0.modes": "5120,2160,50000", "output.1.modes": "5120,2160,50000"}
        )
        with self.assertRaisesRegex(
            RuntimeError, "lacks a shared protected native mode"
        ):
            layout.variant_layout(protected, resource, "layout-mirror")
        for mode, root_scale in (("9000,800,60000", 1000), ("3840,2160,60000", 750)):
            protected.update(
                {
                    "layout": baseline.replace(":1000:0:0:0:", f":{root_scale}:0:0:0:"),
                    "output.0.modes": mode,
                    "output.1.modes": mode,
                }
            )
            with (
                self.subTest(mode=mode, root_scale=root_scale),
                self.assertRaisesRegex(
                    RuntimeError, "lacks a shared protected native mode"
                ),
            ):
                layout.variant_layout(protected, resource, "layout-mirror")
        new_topology = topology.replace(":c2:42:seat0:", ":c3:73:seat0:").replace(
            f":seat0:{boot}:", ":seat0:33333333-1234-4567-89ab-0123456789ab:"
        )
        current = {
            **snapshot,
            "layout": baseline.replace(topology, new_topology).replace(
                "9:1:enabled:", "30:2:enabled:"
            ),
            "lock_resource": lock.replace(":c2:42:", ":c3:73:"),
            "output.0.handle": "30",
            "output.0.generation": "2",
        }
        self.assertEqual(
            layout.kept_mapping(snapshot, current, boot, True),
            ["9", "1", "30", "2", "12", "1", "12", "1"],
        )
        with self.assertRaises(RuntimeError):
            layout.kept_mapping(snapshot, current, boot, False)
        with self.assertRaises(RuntimeError):
            layout.kept_mapping(
                snapshot,
                {**current, "layout": current["layout"].replace(":seat0:", ":seat1:")},
                boot,
                True,
            )
        negative = layout.denied_layout_intents(snapshot, resource, intent)
        self.assertIn(
            "9:1:disabled;12:1:disabled;", negative["disable-last-visible-output"]
        )
        self.assertEqual(negative["foreign-generation"].count(f";{topology[:-1]}4;"), 2)
        for field, value in (
            ("output.1.generation", "2"),
            ("output.1.powered", "false"),
            ("output.1.modes", "1024,768,60000;1920,1080,60000"),
        ):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                layout.layout_intent({**snapshot, field: value}, boot)


class DrmSampleTests(unittest.TestCase):
    def test_owner_credentials_overlap_only_for_the_pinned_live_connection(self):
        adapter = drm._display_console_module()
        control = adapter.DisplayConsole.__new__(adapter.DisplayConsole)
        control.pid = os.getpid()
        control.owner = ":1.16"
        control._credential_worker = adapter.ThreadPoolExecutor(max_workers=1)
        control.process = os.pidfd_open(control.pid)
        self.addCleanup(control.close)
        control.poisoned = False
        control.identity = (control.pid, "fixture")
        limit = time.monotonic() + 2
        credentials = threading.Barrier(2, timeout=1)
        resolved = threading.Event()

        def query(method, *, deadline):
            self.assertEqual(deadline, limit)
            if method == "GetNameOwner":
                resolved.set()
                return ":1.16"
            self.assertTrue(resolved.is_set())
            credentials.wait()
            return {
                "GetConnectionUnixProcessID": control.pid,
                "GetConnectionUnixUser": os.getuid(),
            }[method]

        with (
            patch.object(
                adapter, "_process_identity", return_value=control.identity
            ) as identity,
            patch.object(control, "_bus", side_effect=query) as bus,
        ):
            control.require_current(limit)
            self.assertEqual(identity.call_count, 2)
            self.assertEqual(bus.call_count, 3)
            identity.side_effect = [control.identity, (control.pid, "replacement")]
            with self.assertRaisesRegex(RuntimeError, "lifetime or deadline"):
                control.require_current(limit)
            bus.reset_mock()
            bus.side_effect = None
            bus.return_value = ":1.17"
            identity.side_effect = None
            with self.assertRaisesRegex(RuntimeError, "bus owner changed"):
                control.require_current(limit)
            bus.assert_called_once_with("GetNameOwner", deadline=limit)

    def test_scanout_warms_only_stdlib_before_challenge_then_guards_and_samples(self):
        events = []
        challenge = b"abc12345" * 4
        read = os.read

        def receive(fd, size):
            data = read(fd, size)
            events.append("request" if data else "eof")
            return data

        with (
            tempfile.TemporaryFile() as stream,
            patch.object(drm.os, "read", side_effect=receive),
            patch.object(
                drm,
                "require_guest",
                side_effect=lambda: events.append("guard") or SOURCE_SHA,
            ),
            patch.object(
                drm, "sample", side_effect=lambda *a, **k: events.append("sample") or {}
            ) as sample,
            patch.object(drm.importlib, "import_module", side_effect=events.append),
        ):
            stream.write(challenge)
            stream.seek(0)
            self.assertEqual(drm._guest_scanout(stream.fileno()), (challenge, {}))
            sample.assert_called_once_with(SOURCE_SHA, scanout=True)
        self.assertEqual(
            events,
            ["hashlib", "xml.etree.ElementTree", "request", "eof", "guard", "sample"],
        )

    def test_only_a_flushed_one_shot_report_can_finish_observer_cleanup(self):
        challenge = b"abc12345" * 4
        events = []

        class Output(io.StringIO):
            def flush(self):
                events.append(self.getvalue())

        with (
            patch.object(drm.sys, "stdout", Output()) as output,
            patch.object(drm.gc, "freeze", side_effect=lambda: events.append("done")),
        ):
            drm._emit_report(challenge, {"value": 1})
            self.assertEqual(events, [challenge.decode() + '\n{"value": 1}\n', "done"])
            events.clear()
            drm._emit_report(b"", {"value": 2})
            self.assertTrue(output.getvalue().endswith('{"value": 2}\n'))
            with patch.object(output, "flush", side_effect=BrokenPipeError):
                with self.assertRaises(BrokenPipeError):
                    drm._emit_report(challenge, {})
            self.assertEqual(events, [])

    def test_scanout_request_is_bounded_and_one_shot(self):
        challenge = b"abc12345" * 4
        for data in (b"", challenge, challenge[:-1], b"F" * 32, challenge * 2):
            with self.subTest(data=data), tempfile.TemporaryFile() as stream:
                stream.write(data)
                stream.seek(0)
                if data == challenge:
                    self.assertEqual(drm._scanout_request(stream.fileno()), data)
                else:
                    with self.assertRaisesRegex(RuntimeError, "request is invalid"):
                        drm._scanout_request(stream.fileno())
        with (
            tempfile.TemporaryFile() as stream,
            patch.object(drm.time, "monotonic_ns", side_effect=[0, drm.DEADLINE_NS]),
            self.assertRaisesRegex(RuntimeError, "request is invalid"),
        ):
            drm._scanout_request(stream.fileno())

    def test_surviving_observer_cannot_sample_on_aborted_channel_eof(self):
        adapter = drm._display_console_module()
        reader, writer = os.pipe()
        with (
            os.fdopen(reader, "rb") as remote,
            os.fdopen(writer, "wb") as channel,
            patch.object(adapter.subprocess, "Popen") as launch,
            patch.object(drm, "require_guest") as guard,
            patch.object(drm, "sample") as sample,
        ):
            mux = launch.return_value
            mux.poll.side_effect = [None, None, -9]
            mux.stdin = channel
            denied = Mock(side_effect=RuntimeError("step denied"))
            with self.assertRaisesRegex(RuntimeError, "step denied"):
                adapter.bounded_command(
                    [drm.GUEST_OBSERVER + " observe-scanout"],
                    time.monotonic() + 2,
                    scanout=True,
                    before_scanout=denied,
                )
            denied.assert_called_once()
            mux.kill.assert_called_once()
            self.assertTrue(channel.closed)
            with self.assertRaisesRegex(RuntimeError, "request is invalid"):
                drm._guest_scanout(remote.fileno())
            guard.assert_not_called()
            sample.assert_not_called()

    def test_prestarted_scanout_waits_for_exact_ack_and_rejects_stale_replies(self):
        args = Namespace(
            display_bus_socket="fixture",
            qemu_pid=1,
            source_sha=SOURCE_SHA,
            boot_id="boot",
        )
        adapter = drm._display_console_module()
        adapter.DisplayConsole = MagicMock()
        console = adapter.DisplayConsole.return_value.__enter__.return_value
        started = Mock()
        program = (
            "import runpy,sys\n"
            "request=runpy.run_path(sys.argv[1])['_scanout_request'](0)\n"
            "print(request.decode() if sys.argv[2] != 'old' else 'stale')\n"
            "print('x'*4096 if sys.argv[2]=='large' else '{}'.ljust(4095))\n"
            "sys.exit(84 if sys.argv[2]=='refuse' else 0)"
        )
        for action, error in (
            ("immediate", None),
            ("ok", None),
            ("old", "request differs"),
            ("large", "exceeds its bound"),
            ("refuse", drm.SCANOUT_REFUSALS[84]),
            ("abort", "step denied"),
        ):
            started.reset_mock()
            started.side_effect = (
                RuntimeError("step denied") if action == "abort" else None
            )
            console.reset_mock()
            ssh = [
                sys.executable,
                "-I",
                "-B",
                "-S",
                "-c",
                program,
                str(drm.__file__),
                action,
            ]
            with (
                self.subTest(action=action),
                patch.object(drm, "_display_console_module", return_value=adapter),
                patch.object(drm, "verify_scanout") as verify,
                drm._scanout_observer(args, ssh) as observe,
            ):
                if error is None:
                    immediate = action == "immediate"
                    self.assertEqual(
                        observe() if immediate else observe(after=started), {}
                    )
                    verify.assert_called_once_with({}, SOURCE_SHA, "boot")
                    self.assertEqual(
                        console.require_disposable_launch.call_count,
                        1 if immediate else 2,
                    )
                    console.require_current.assert_called_once()
                else:
                    with self.assertRaisesRegex(RuntimeError, error):
                        observe(after=started)
                    verify.assert_not_called()
                if action == "immediate":
                    started.assert_not_called()
                else:
                    started.assert_called_once()

    def test_scanout_failure_uses_only_fixed_labels_and_discards_the_reply(self):
        adapter = drm._display_console_module()
        for code, reason in {
            **drm.SCANOUT_REFUSALS,
            255: "S21 display control was refused",
        }.items():
            with self.subTest(status=code), self.assertRaises(RuntimeError) as failed:
                adapter.bounded_command(
                    [
                        sys.executable,
                        "-c",
                        "import sys; print('untrusted'); sys.exit(int(sys.argv[1]))",
                        str(code),
                    ],
                    time.monotonic() + 2,
                    refusals=drm.SCANOUT_REFUSALS,
                )
            self.assertEqual(str(failed.exception), reason)

    def test_scanout_reads_current_connector_encoder_and_crtc_without_force_probe(self):
        active = 1
        connection = 1

        def reply(_, command, data, mutable):
            self.assertTrue(mutable)
            if command == drm.GET_CONNECTOR:
                self.assertNotEqual(struct.unpack_from("=Q", data, 8)[0], 0)
                self.assertEqual(struct.unpack_from("=I", data, 32)[0], 1)
                self.assertEqual(drm.CONNECTOR_FIELDS.unpack_from(data, 48)[0], 40)
                struct.pack_into("=I", data, 44, 55)
                drm.CONNECTOR_FIELDS.pack_into(data, 48, 40, 15, 1, connection)
            elif command == drm.GET_ENCODER:
                self.assertEqual(drm.ENCODER_FIELDS.unpack(data)[0], 55)
                drm.ENCODER_FIELDS.pack_into(data, 0, 55, 0, 70, 0, 0)
            elif command == drm.GET_OBJECT_PROPERTIES:
                ids, values, count, crtc, kind = drm.OBJECT_PROPERTIES.unpack(data)
                self.assertEqual(
                    (count, crtc, kind),
                    (drm.MAX_CRTC_PROPERTIES, 70, drm.CRTC_OBJECT_TYPE),
                )
                ctypes.c_uint32.from_address(ids).value = 75
                ctypes.c_uint64.from_address(values).value = active
                drm.OBJECT_PROPERTIES.pack_into(data, 0, ids, values, 1, crtc, kind)
            elif command == drm.GET_PROPERTY:
                self.assertEqual(drm.PROPERTY_METADATA.unpack(data)[2], 75)
                drm.PROPERTY_METADATA.pack_into(
                    data, 0, 0, 0, 75, drm.ATOMIC_RANGE_PROPERTY, b"ACTIVE", 2, 0
                )
            else:
                self.assertEqual(command, drm.GET_CRTC)
                self.assertEqual(drm.CRTC_FIELDS.unpack_from(data)[2], 70)
                drm.CRTC_FIELDS.pack_into(data, 0, 0, 0, 70, 102, 20, 30, 0, 1)
                drm.MODE_FIELDS.pack_into(
                    data,
                    drm.CRTC_FIELDS.size,
                    65000,
                    1024,
                    1048,
                    1184,
                    1344,
                    0,
                    768,
                    771,
                    777,
                    806,
                    0,
                    60,
                    0,
                    0,
                    b"1024x768",
                )

        with patch.object(drm.fcntl, "ioctl", side_effect=reply) as ioctl:
            sample = drm._scanout(3, ROWS[0])
        self.assertEqual(
            [step.args[1] for step in ioctl.call_args_list],
            [
                drm.GET_CONNECTOR,
                drm.GET_ENCODER,
                drm.GET_CRTC,
                drm.GET_OBJECT_PROPERTIES,
                drm.GET_PROPERTY,
            ],
        )
        self.assertEqual(sample["encoder_id"], 55)
        self.assertEqual(sample["crtc_id"], 70)
        self.assertEqual(sample["mode"]["framebuffer_id"], 102)
        self.assertEqual(sample["mode"]["width"], 1024)
        self.assertEqual(sample["mode"]["height"], 768)
        with patch.object(drm.fcntl, "ioctl", side_effect=reply):
            connection = 2
            disconnected = ROWS[0] | {"status": "disconnected"}
            with self.assertRaisesRegex(RuntimeError, drm.SCANOUT_REFUSALS[81]):
                drm._scanout(3, disconnected)
            active = 0
            self.assertIsNone(drm._scanout(3, disconnected)["mode"])
            connection = 1
            # The same still-configured framebuffer cannot establish scanout
            # while atomic DPMS is off. Unknown active values are refused.
            active = 0
            self.assertIsNone(drm._scanout(3, ROWS[0])["mode"])
            active = 2
            with self.assertRaisesRegex(RuntimeError, "active property is unsupported"):
                drm._scanout(3, ROWS[0])

    def test_changed_scanout_is_never_reported_as_a_stable_observation(self):
        def field(path, _):
            return BOOT if path == drm.BOOT else b"100\n"

        sample = {"connector_id": 40, "encoder_id": 55, "crtc_id": 70, "mode": None}
        with (
            patch.object(drm, "read_field", side_effect=field),
            patch.object(
                drm, "connector_rows", return_value=("226:0", ROWS)
            ) as connectors,
            patch.object(
                drm, "_scanout_rows", side_effect=[[sample], [dict(sample, crtc_id=71)]]
            ),
            self.assertRaisesRegex(
                RuntimeError, "changed during connector observation"
            ),
        ):
            drm.sample(SOURCE_SHA, scanout=True)
        connectors.assert_has_calls([call(detect=False), call()])

    def test_framebuffer_flip_requires_a_complete_fresh_sample_in_the_original_window(
        self,
    ):
        first = {
            "connector_id": 40,
            "encoder_id": 55,
            "crtc_id": 70,
            "mode": {"framebuffer_id": 1},
        }
        fresh = {**first, "mode": {"framebuffer_id": 2}}
        for elapsed, matches in (
            (100, True),
            (drm.DEADLINE_NS + 1, False),
        ):
            with (
                self.subTest(elapsed=elapsed),
                patch.object(
                    drm,
                    "read_field",
                    side_effect=lambda path, _: BOOT if path == drm.BOOT else b"100\n",
                ),
                patch.object(drm, "connector_rows", return_value=("226:0", ROWS)),
                patch.object(
                    drm,
                    "_scanout_rows",
                    side_effect=[[first], [fresh], [fresh], [fresh]],
                ),
                patch.object(
                    drm.time, "clock_gettime_ns", side_effect=[1, 25, elapsed]
                ),
            ):
                if matches:
                    value = drm.sample(SOURCE_SHA, scanout=True)
                    self.assertEqual(value["scanouts"], [fresh])
                    self.assertEqual(value["sampled_boot_ns"], 25)
                else:
                    with self.assertRaisesRegex(RuntimeError, "expired"):
                        drm.sample(SOURCE_SHA, scanout=True)

    def test_ordinary_ssh_binds_private_transport_and_cleans_up_on_refusal(self):
        with (
            tempfile.TemporaryDirectory() as work,
            socket.socket(socket.AF_UNIX) as listener,
        ):
            args = Namespace(qmp_socket=Path(work) / "qmp.sock")
            master = MagicMock()
            master.poll.return_value = None
            process = MagicMock()
            process.__enter__.return_value = master
            control_paths: list[Path] = []

            def start(command, **_):
                option = next(
                    flag for flag in command if flag.startswith("ControlPath=")
                )
                control = Path(option.removeprefix("ControlPath="))
                control_paths.append(control)
                self.assertEqual(control.parent.parent, args.qmp_socket.parent)
                self.assertEqual(control.parent.stat().st_mode & 0o777, 0o700)
                if refused:
                    control.write_text("substituted socket")
                else:
                    listener.bind(str(control))
                    control.chmod(0o600)
                return process

            base = ["/usr/bin/ssh", "linura@127.0.0.1", drm.GUEST_OBSERVER]
            with (
                patch.object(drm, "_guest_ssh", return_value=base),
                patch.object(drm.subprocess, "Popen", side_effect=start) as launch,
            ):
                refused = False
                with drm.ordinary_ssh(args) as transport:
                    self.assertIn("ProxyCommand=/usr/bin/false", transport)
                    self.assertEqual(transport[-1], base[-2])
                    self.assertNotIn("-M", transport)
                    self.assertIn("-M", launch.call_args.args[0])
                    self.assertIn("-N", launch.call_args.args[0])
                self.assertEqual(len(control_paths), 1)
                self.assertFalse(control_paths[0].exists())
                refused = True
                with self.assertRaisesRegex(RuntimeError, "socket is untrusted"):
                    with drm.ordinary_ssh(args):
                        self.fail("substituted socket obtained a channel")
                self.assertEqual(len(control_paths), 2)
                self.assertFalse(control_paths[1].exists())
                self.assertEqual(master.terminate.call_count, 2)

    def test_console_requires_exit_after_reading_the_complete_reply(self):
        adapter = drm._display_console_module()
        pidfd_open = os.pidfd_open

        def finish_child(pid):
            child = pidfd_open(pid)
            signal.pidfd_send_signal(child, signal.SIGUSR1)
            return child

        program = (
            "import os, signal, sys\n"
            "signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})\n"
            "os.write(1, b'complete reply\\n')\n"
            "os.close(1)\n"
            "signal.sigwait({signal.SIGUSR1})\n"
            "raise SystemExit(int(sys.argv[1]))\n"
        )
        arguments = [sys.executable, "-c", program]
        with patch.object(adapter.os, "pidfd_open", side_effect=finish_child) as wait:
            self.assertEqual(
                adapter.bounded_command([*arguments, "0"], time.monotonic() + 2),
                "complete reply",
            )
            with self.assertRaisesRegex(RuntimeError, "control was refused"):
                adapter.bounded_command([*arguments, "9"], time.monotonic() + 2)
            self.assertEqual(wait.call_count, 2)
        with self.assertRaisesRegex(RuntimeError, "control deadline expired"):
            adapter.bounded_command([*arguments, "0"], time.monotonic() + 0.25)

    def test_host_scanout_binds_the_disposable_guest_without_console_mutation(self):
        boot_id = BOOT.decode("ascii").strip()
        mode = dict(
            framebuffer_id=102,
            x=0,
            y=0,
            width=1024,
            height=768,
            htotal=1344,
            vtotal=806,
            clock_khz=65000,
            refresh_hz=60,
            flags=0,
        )
        primary = dict(connector_id=40, encoder_id=55, crtc_id=70, mode=mode)
        secondary = dict(connector_id=41, encoder_id=0, crtc_id=0, mode=None)
        report = dict(
            schema_version=1,
            claim="kernel-scanout-state-only",
            source_sha=SOURCE_SHA,
            boot_id=boot_id,
            drm_device="226:0",
            uevent_sequence=40,
            sampled_unix_ns=100,
            sampled_boot_ns=100,
            connectors=ROWS,
            scanouts=[primary, secondary],
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            identity, host_keys = (root / name for name in ("identity", "known_hosts"))
            for path in (identity, host_keys):
                path.write_bytes(b"fixture")
                path.chmod(0o600)
            args = Namespace(
                display_bus_socket=root / "display.sock",
                qemu_pid=123,
                ssh_identity=identity,
                known_hosts=host_keys,
                source_sha=SOURCE_SHA,
                boot_id=boot_id,
            )
            adapter = MagicMock()
            console = adapter.DisplayConsole.return_value.__enter__.return_value
            adapter.bounded_command.return_value = json.dumps(report)
            with patch.object(drm, "_display_console_module", return_value=adapter):
                self.assertEqual(drm._host_scanout(args), report)
                command, deadline = adapter.bounded_command.call_args.args
                self.assertIs(adapter.bounded_command.call_args.kwargs["scanout"], True)
                self.assertIn("StrictHostKeyChecking=yes", command)
                self.assertTrue(
                    command[-1].endswith("/s21_drm_connectors.py observe-scanout")
                )
                console.require_disposable_launch.assert_called_once_with(deadline)
                console.require_current.assert_called_once_with(deadline)
                console.change.assert_not_called()
                transport = command[:-1] + ["-o", "ProxyCommand=/usr/bin/false"]
                self.assertEqual(
                    drm._host_scanout(args, deadline, ssh=transport), report
                )
                self.assertEqual(
                    adapter.bounded_command.call_args.args,
                    (transport + [drm.GUEST_OBSERVER + " observe-scanout"], deadline),
                )
                adapter.DisplayConsole.reset_mock()
                console.require_current.reset_mock()
                with drm._scanout_observer(args, transport) as observe:
                    self.assertEqual(observe(deadline), report)
                    console.require_current.side_effect = RuntimeError(
                        "S21 display bus owner changed"
                    )
                    with self.assertRaisesRegex(
                        RuntimeError, "display bus owner changed"
                    ):
                        observe(deadline)
                console.require_current.side_effect = None
                adapter.DisplayConsole.assert_called_once_with(
                    args.display_bus_socket, args.qemu_pid
                )
                self.assertEqual(console.require_current.call_count, 2)
                for wrong in (
                    dict(report, source_sha="f" * 40),
                    dict(report, boot_id="33332222-1234-4567-89ab-0123456789ab"),
                    dict(report, claim="kernel-connector-connection-only"),
                    dict(
                        report,
                        scanouts=[
                            dict(
                                primary,
                                mode=dict(mode, framebuffer_id=True),
                            ),
                            secondary,
                        ],
                    ),
                ):
                    adapter.bounded_command.return_value = json.dumps(wrong)
                    with self.assertRaises(RuntimeError):
                        drm._host_scanout(args)

    def test_hotplug_case_requires_independent_identity_and_state_after_each_action(
        self,
    ):
        boot_id = BOOT.decode("ascii").strip()
        snapshots = []
        for index, secondary in enumerate(("connected", "disconnected", "connected")):
            rows = deepcopy(ROWS)
            rows[1]["status"] = secondary
            snapshots.append(
                dict(
                    schema_version=1,
                    claim="kernel-connector-connection-only",
                    source_sha=SOURCE_SHA,
                    boot_id=boot_id,
                    drm_device="226:0",
                    uevent_sequence=40 + index,
                    sampled_unix_ns=100 + 2 * index,
                    sampled_boot_ns=100 + 2 * index,
                    connectors=rows,
                )
            )
        change = Mock()
        observe = Mock(side_effect=snapshots)
        evidence = drm.run_hotplug(
            change, observe, source_sha=SOURCE_SHA, boot_id=boot_id
        )
        self.assertEqual(
            change.call_args_list,
            [call("disconnect-secondary", ANY), call("reconnect-secondary", ANY)],
        )
        self.assertEqual(evidence["snapshots"], snapshots)
        drm.verify_hotplug(*snapshots, source_sha=SOURCE_SHA, boot_id=boot_id)
        pending = [
            dict(
                snapshot,
                sampled_unix_ns=101 + 2 * index,
                sampled_boot_ns=101 + 2 * index,
            )
            for index, snapshot in enumerate(snapshots[:2])
        ]
        change.reset_mock()
        observe = Mock(
            side_effect=[
                snapshots[0],
                pending[0],
                snapshots[1],
                pending[1],
                snapshots[2],
            ]
        )
        evidence = drm.run_hotplug(
            change, observe, source_sha=SOURCE_SHA, boot_id=boot_id
        )
        self.assertEqual(evidence["snapshots"], snapshots)
        for action, first_read, last_read in zip(
            change.call_args_list,
            observe.call_args_list[1::2],
            observe.call_args_list[2::2],
            strict=True,
        ):
            self.assertEqual(action.args[1], first_read.args[0])
            self.assertEqual(action.args[1], last_read.args[0])

        change.reset_mock()
        substitute = dict(
            pending[0],
            connectors=[ROWS[0], dict(ROWS[1], connector_id=42, status="connected")],
        )
        with self.assertRaisesRegex(RuntimeError, "substituted a kernel connector"):
            drm.run_hotplug(
                change,
                Mock(side_effect=[snapshots[0], substitute]),
                source_sha=SOURCE_SHA,
                boot_id=boot_id,
            )
        change.assert_called_once_with("disconnect-secondary", ANY)

        change.reset_mock()
        regressed = dict(pending[0], uevent_sequence=99)
        with self.assertRaisesRegex(RuntimeError, "fresh clocks"):
            drm.run_hotplug(
                change,
                Mock(side_effect=[snapshots[0], regressed, snapshots[1]]),
                source_sha=SOURCE_SHA,
                boot_id=boot_id,
            )
        change.assert_called_once_with("disconnect-secondary", ANY)

        for changed in [
            snapshots[0],
            dict(snapshots[1], boot_id="22222222-1234-4567-89ab-0123456789ab"),
            dict(snapshots[1], drm_device="226:1"),
            dict(snapshots[1], sampled_boot_ns=2_000_000_100),
            dict(snapshots[1], uevent_sequence=snapshots[0]["uevent_sequence"]),
        ]:
            change.reset_mock()
            with self.assertRaises(RuntimeError):
                drm.run_hotplug(
                    change,
                    Mock(side_effect=[snapshots[0], changed]),
                    source_sha=SOURCE_SHA,
                    boot_id=boot_id,
                )
            change.assert_called_once_with("disconnect-secondary", ANY)

        change.reset_mock()
        observe = Mock(side_effect=snapshots)
        with (
            patch.object(drm.time, "monotonic", side_effect=[10, 10, 11, 13]),
            self.assertRaisesRegex(RuntimeError, "action exceeded"),
        ):
            drm.run_hotplug(change, observe, source_sha=SOURCE_SHA, boot_id=boot_id)
        change.assert_called_once_with("disconnect-secondary", 13.0)
        observe.assert_called_once_with(12.0)

    def test_host_hotplug_uses_pinned_loopback_guest_and_separate_readbacks(self):
        boot_id = BOOT.decode("ascii").strip()
        snapshots = []
        for index, status in enumerate(
            ("disconnected", "connected", "connected", "disconnected", "connected")
        ):
            rows = deepcopy(ROWS)
            rows[1]["status"] = status
            snapshots.append(
                dict(
                    schema_version=1,
                    claim="kernel-connector-connection-only",
                    source_sha=SOURCE_SHA,
                    boot_id=boot_id,
                    drm_device="226:0",
                    uevent_sequence=40 + index,
                    sampled_unix_ns=100 + index,
                    sampled_boot_ns=100 + index,
                    connectors=rows,
                )
            )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            identity, host_keys = (root / name for name in ("identity", "known_hosts"))
            for path in (identity, host_keys):
                path.write_bytes(b"fixture")
                path.chmod(0o600)
            args = Namespace(
                display_bus_socket=root / "display.sock",
                qemu_pid=123,
                ssh_identity=identity,
                known_hosts=host_keys,
                source_sha=SOURCE_SHA,
                boot_id=boot_id,
            )
            adapter = MagicMock()
            scanout = dict(
                snapshots[-1],
                claim="kernel-scanout-state-only",
                sampled_unix_ns=105,
                sampled_boot_ns=105,
                scanouts=[
                    dict(connector_id=40, encoder_id=0, crtc_id=0, mode=None),
                    dict(connector_id=41, encoder_id=0, crtc_id=0, mode=None),
                ],
            )
            adapter.bounded_command.side_effect = [
                json.dumps(row) for row in [*snapshots, scanout]
            ]
            native = adapter.DisplayConsole.return_value.__enter__.return_value
            with patch.object(drm, "_display_console_module", return_value=adapter):
                result = drm._host_hotplug(args)
                native.require_disposable_launch.assert_called_once()
                self.assertEqual(
                    native.change.call_args_list,
                    [
                        call("reconnect-secondary", ANY),
                        call("disconnect-secondary", ANY),
                        call("reconnect-secondary", ANY),
                    ],
                )
                self.assertEqual(result["snapshots"], snapshots[2:])
                self.assertEqual(result["restored_scanout"], scanout)
                self.assertEqual(adapter.bounded_command.call_count, 6)
                for index, step in enumerate(adapter.bounded_command.call_args_list):
                    command = step.args[0]
                    self.assertIs(step.kwargs["scanout"], index == 5)
                    self.assertIn("StrictHostKeyChecking=yes", command)
                    self.assertIn(f"UserKnownHostsFile={host_keys}", command)
                    self.assertEqual(command[-2], "linura@127.0.0.1")
                    suffix = " observe-scanout" if index == 5 else ""
                    self.assertTrue(
                        command[-1].endswith("/s21_drm_connectors.py" + suffix)
                    )

                native.change.reset_mock()
                stale_scanout = dict(
                    scanout, sampled_boot_ns=snapshots[-1]["sampled_boot_ns"]
                )
                adapter.bounded_command.side_effect = [
                    json.dumps(row) for row in [*snapshots, stale_scanout]
                ]
                with self.assertRaisesRegex(RuntimeError, "restored connector scope"):
                    drm._host_hotplug(args)
                self.assertEqual(native.change.call_count, 3)

                native.change.reset_mock()
                adapter.bounded_command.side_effect = ['{"claim":1,"claim":2}']
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    drm._host_hotplug(args)
                native.change.assert_not_called()

    def test_connectors_must_be_two_distinct_heads_on_the_native_virtio_card(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            devices = root / "devices"
            pci = devices / "pci0000:00" / drm.GPU_BDF
            card = pci / "drm/card0"
            card.mkdir(parents=True)
            (card / "device").symlink_to(pci)
            driver = root / "virtio_gpu"
            pci_driver = root / "virtio-pci"
            driver.mkdir()
            pci_driver.mkdir()
            (pci / "driver").symlink_to(pci_driver)
            (pci / "vendor").write_bytes(b"0x1af4\n")
            (pci / "device").write_bytes(b"0x1050\n")
            child = pci / "virtio0"
            child.mkdir()
            (child / "driver").symlink_to(driver)
            (card / "dev").write_bytes(b"226:0\n")
            drm_class = root / "drm"
            drm_class.mkdir()
            (drm_class / "card0").symlink_to(card)
            for row in ROWS:
                name = f"card0-Virtual-{int(row['head']) + 1}"
                connector = card / name
                connector.mkdir()
                (connector / "connector_id").write_text(
                    f"{row['connector_id']}\n", encoding="ascii"
                )
                (connector / "status").write_text(
                    f"{row['status']}\n", encoding="ascii"
                )
                (drm_class / name).symlink_to(connector)
            with (
                patch.object(drm, "DRM", drm_class),
                patch.object(drm, "DEVICES", devices),
                patch.object(drm, "VIRTIO_PCI", pci_driver),
                patch.object(drm, "VIRTIO_GPU", driver),
                patch.object(
                    drm, "read_field", side_effect=lambda path, _: path.read_bytes()
                ),
            ):
                self.assertEqual(drm.connector_rows(), ("226:0", ROWS))
                (pci / "device").write_bytes(b"0x1041\n")
                with self.assertRaisesRegex(RuntimeError, "pinned virtio PCI device"):
                    drm.connector_rows()
                (pci / "device").write_bytes(b"0x1050\n")
                other = pci / "virtio1"
                other.mkdir()
                with self.assertRaisesRegex(RuntimeError, "unique virtio GPU driver"):
                    drm.connector_rows()
                other.rmdir()
                (card / "card0-Virtual-2/connector_id").write_bytes(b"40\n")
                with self.assertRaisesRegex(RuntimeError, "identities overlap"):
                    drm.connector_rows()
                (card / "card0-Virtual-2/connector_id").write_bytes(b"41\n")
                (card / "card0-Virtual-2/status").write_bytes(b"unknown\n")
                with self.assertRaisesRegex(RuntimeError, "status is unknown"):
                    drm.connector_rows()

    def test_exact_source_and_kernel_snapshot_receipt(self):
        with (
            patch.object(drm, "read_field", side_effect=[BOOT, b"70\n", b"70\n", BOOT]),
            patch.object(
                drm, "connector_rows", return_value=("226:0", ROWS)
            ) as read_rows,
        ):
            snapshot = drm.sample(SOURCE_SHA)
        self.assertEqual(read_rows.call_args_list, [call(detect=True), call()])
        self.assertEqual(snapshot["claim"], "kernel-connector-connection-only")
        self.assertEqual(snapshot["source_sha"], SOURCE_SHA)
        self.assertEqual(snapshot["uevent_sequence"], 70)
        self.assertEqual(snapshot["connectors"], ROWS)
        self.assertGreater(snapshot["sampled_boot_ns"], 0)

    def test_native_detection_queries_only_the_pinned_virtual_connector(self):
        def reply(descriptor, operation, buffer, mutable):
            self.assertEqual(descriptor, 12)
            self.assertEqual(operation, 0xC05064A7)
            self.assertTrue(mutable)
            self.assertEqual(buffer, bytes(48) + b"\x29" + bytes(31))
            drm.CONNECTOR_FIELDS.pack_into(buffer, 48, *fields)

        for fields in ((41, 15, 2, 1), (41, 15, 2, 2)):
            with patch.object(drm.fcntl, "ioctl", side_effect=reply):
                expected = b"connected\n" if fields[3] == 1 else b"disconnected\n"
                self.assertEqual(drm.detect_connector(12, 41, 1), expected)

        for fields in ((40, 15, 2, 1), (41, 10, 2, 1), (41, 15, 1, 1), (41, 15, 2, 3)):
            with (
                self.subTest(fields=fields),
                patch.object(drm.fcntl, "ioctl", side_effect=reply),
                self.assertRaisesRegex(RuntimeError, "queried connector"),
            ):
                drm.detect_connector(12, 41, 1)

    def test_changed_kernel_generation_cannot_produce_a_sample(self):
        for name, fields, rows in [
            ("uevent", [BOOT, b"70\n", b"71\n"], [ROWS, ROWS]),
            (
                "boot",
                [BOOT, b"70\n", b"70\n", BOOT.replace(b"1111", b"2222", 1)],
                [ROWS, ROWS],
            ),
            ("connector", [BOOT, b"70\n"], [ROWS, list(reversed(ROWS))]),
        ]:
            with (
                self.subTest(name=name),
                patch.object(drm, "read_field", side_effect=fields),
                patch.object(
                    drm, "connector_rows", side_effect=[("226:0", row) for row in rows]
                ),
                self.assertRaisesRegex(RuntimeError, "changed during"),
            ):
                drm.sample(SOURCE_SHA)

    def test_original_boot_clock_deadline_is_exclusive(self):
        with (
            patch.object(drm, "read_field", side_effect=[BOOT, b"70\n", b"70\n", BOOT]),
            patch.object(drm, "connector_rows", return_value=("226:0", ROWS)),
            patch.object(drm.time, "clock_gettime_ns", side_effect=[1, 2_000_000_001]),
            self.assertRaisesRegex(RuntimeError, "expired"),
        ):
            drm.sample(SOURCE_SHA)

    def test_missing_source_identity_refuses_before_kernel_reads(self):
        with patch.object(drm, "read_field") as reader:
            for source in ("", "A" * 40, "0" * 40):
                with self.assertRaisesRegex(RuntimeError, "exact source"):
                    drm.sample(source)
            reader.assert_not_called()
