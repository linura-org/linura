"""Component tests for independent S21 DRM sampling. No guest is simulated."""

from __future__ import annotations

from argparse import Namespace
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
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

SOURCE_SHA = "a" * 40
BOOT = b"11112222-1234-4567-89ab-0123456789ab\n"
ROWS = [
    {"head": 0, "connector_id": 40, "status": "connected"},
    {"head": 1, "connector_id": 41, "status": "disconnected"},
]


class DrmSampleTests(unittest.TestCase):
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
            adapter.bounded_command.side_effect = [json.dumps(row) for row in snapshots]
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
                self.assertEqual(adapter.bounded_command.call_count, 5)
                for step in adapter.bounded_command.call_args_list:
                    command = step.args[0]
                    self.assertIn("StrictHostKeyChecking=yes", command)
                    self.assertIn(f"UserKnownHostsFile={host_keys}", command)
                    self.assertEqual(command[-2], "linura@127.0.0.1")
                    self.assertTrue(command[-1].endswith("/s21_drm_connectors.py"))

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
