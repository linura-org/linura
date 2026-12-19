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
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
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
        replacement = snapshot("seat-s21", "c3", 99, "2" * 32)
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
            b"S21 guest timing 27500 ms control-ordinary-power-root-reserved",
            b"S21 native stage compositor-ordinary-power-root-spend",
            b"S21 runner timing 405 ms ordinary-interstage-kms",
            b"S21 concurrent power and focus checks passed",
            b"S21 layout qualification refused: S21 concurrent unlock failed: native action did not return the required authoritative denial: categories=owner-discovery-churn,authority,observation,planning,provider,native",
            b"S21 layout qualification refused: native action result differs from its required acceptance outcome: exit=1; categories=verification,ordinary-handoff-frame-read",
            b"S21 qualification continuation retire-final",
            b"S21 display failure stages owner-wire-denied,compositor-wire-status",
            b"S21 display failure stages control-display-consumed,root-checkpoint-witness,executor-owner-refused",
            b"S21 display failure stages root-uevent-power,root-begin-kernel,executor-begin-call",
            b"S21 display failure stages root-uevent-sequence-conflict,root-uevent-loopback-source",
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
                    b"S21 guest timing 25631 ms control-ordinary-invented",
                    b"S21 guest timing 25631 ms owner-authentication-ready",
                    b"S21 guest timing 25631 ms control-ordinary-transferring secret",
                    b"S21 guest timing 1234567890 ms control-ordinary-transferring",
                    b"S21 runner timing 405 ms ordinary-interstage-kms secret",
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

    def test_compositor_replacement_requires_one_matching_active_login(self):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")

        def session(name: str, leader: int) -> bytes:
            return (
                f"Id={name}\nUser=1000\nLeader={leader}\nSeat=seat0\n"
                "Service=linura-s17-qualification\nActive=yes\nRemote=no\n"
                "Type=wayland\nTimestampMonotonic=51\n"
            ).encode()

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
                fixture.subprocess,
                "check_output",
                side_effect=[b"", b"c1\nc2\n", session("c1", 42), session("c2", 99)],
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
                fixture.subprocess,
                "check_output",
                side_effect=[b"c1\nc2\n", session("c1", 42), session("c2", 42)],
            ),
            self.assertRaisesRegex(RuntimeError, "multiple active"),
        ):
            fixture.graphical_login(42)

        monitor.poll.return_value = [(7, select.POLLERR)]
        with (
            patch.object(
                fixture,
                "login_notifications",
                return_value=nullcontext((monitor, flush)),
            ),
            patch.object(fixture.subprocess, "check_output", return_value=b"") as read,
            self.assertRaisesRegex(RuntimeError, "lost readiness"),
        ):
            fixture.graphical_login(42)
        read.assert_called_once()

    def test_compositor_login_inspection_accepts_an_unrelated_seatless_ssh_session(
        self,
    ):
        fixture = progress.LAYOUT["sibling"]("replace-s21-protection")

        def loginctl(args: list[str], **_kwargs: object) -> bytes:
            if args[1] == "list-sessions":
                return b"c1\nc2\n"
            if args[2] == "c1":
                seat = b"Seat=\n" if "--all" in args else b""
                return (
                    b"Id=c1\nUser=1000\nLeader=99\nService=sshd\nActive=yes\n"
                    b"Remote=yes\nType=tty\nTimestampMonotonic=51\n" + seat
                )
            return (
                b"Id=c2\nUser=1000\nLeader=42\nSeat=seat0\n"
                b"Service=linura-s17-qualification\nActive=yes\nRemote=no\n"
                b"Type=wayland\nTimestampMonotonic=52\n"
            )

        with patch.object(fixture.subprocess, "check_output", side_effect=loginctl):
            observed = fixture.observe_graphical_login(
                42, "seat0", time.monotonic() + 1
            )
            assert observed is not None
            self.assertEqual(observed["id"], "c2")
            with self.assertRaisesRegex(RuntimeError, "unsupported compositor login"):
                fixture.observe_graphical_login(99, "seat0", time.monotonic() + 1)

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
        self.assertIn("kill-during-each-native-write-phase", missing)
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
                patch.object(sys, "argv", args + ["--require-level-a"]),
                self.assertRaisesRegex(SystemExit, "unknown entry"),
            ):
                verifier.main()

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
                patch.object(sys, "argv", args + ["--require-level-a"]),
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
    def test_scanout_reads_current_connector_encoder_and_crtc_without_force_probe(self):
        active = 1

        def reply(_, command, data, mutable):
            self.assertTrue(mutable)
            if command == drm.GET_CONNECTOR:
                self.assertNotEqual(struct.unpack_from("=Q", data, 8)[0], 0)
                self.assertEqual(struct.unpack_from("=I", data, 32)[0], 1)
                self.assertEqual(drm.CONNECTOR_FIELDS.unpack_from(data, 48)[0], 40)
                struct.pack_into("=I", data, 44, 55)
                drm.CONNECTOR_FIELDS.pack_into(data, 48, 40, 15, 1, 1)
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
