"""Component tests only. No signing authority, native media or KVM credit."""

from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

FIXTURES = Path(__file__).resolve().parents[2] / "qualification/v010/session-security"


def load(name):
    spec = importlib.util.spec_from_file_location(name, FIXTURES / (name + ".py"))
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


deployment = load("storage_deployment")
wire = load("native_input")
source = "a" * 40


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory()))

    def test_controller_cannot_be_invoked_from_candidate(self):
        with patch.object(deployment.subprocess, "Popen") as launch:
            with self.assertRaises(RuntimeError):
                deployment.main()
            launch.assert_not_called()
        path = self.work / "untrusted"
        path.write_text("candidate")
        with self.assertRaises(RuntimeError):
            deployment.protected(path)

    def test_real_signatures_bind_exact_inputs_signer_purpose_and_separate_approval(
        self,
    ):
        signers, signature = self.work / "signers", self.work / "deployment.sig"
        for key in ("qualification", "candidate"):
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                cwd=self.work,
                check=True,
                timeout=5,
            )
        public = (self.work / "qualification.pub").read_text().split()[1]
        signers.write_text(
            f'linura-s21 namespaces="{deployment.NAMESPACE}" ssh-ed25519 {public}\n'
        )
        objects = dict.fromkeys(deployment.FILES, "1" * 64)
        original = deployment.manifest(1, source, objects)

        def approval(data):
            return hashlib.sha256(data).hexdigest().encode() + b"\n"

        def sign(name, purpose):
            result = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", name, "-n", purpose],
                input=original,
                capture_output=True,
                check=True,
                timeout=5,
                cwd=self.work,
            )
            signature.write_bytes(result.stdout)

        # Only the filesystem ownership prerequisite is unavailable to this
        # unprivileged test. All verification uses the real OpenSSH verifier.
        with patch.object(deployment, "protected"):
            sign("qualification", deployment.NAMESPACE)
            deployment.verify(original, approval(original), signers, signature)
            with self.assertRaises(RuntimeError):
                deployment.verify(original, approval(b"different"), signers, signature)
            for changed in (
                deployment.manifest(2, source, objects),
                deployment.manifest(1, "b" * 40, objects),
                original.replace(b"authorized_default=0", b"authorized_default=1"),
                *(
                    deployment.manifest(1, source, {**objects, k: "2" * 64})
                    for k in objects
                ),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    deployment.verify(changed, approval(changed), signers, signature)
            for name, namespace in (
                ("candidate", deployment.NAMESPACE),
                ("qualification", "file"),
            ):
                sign(name, namespace)
                with self.assertRaises(subprocess.CalledProcessError):
                    deployment.verify(original, approval(original), signers, signature)
            signers.write_text(signers.read_text().replace("linura-s21 ", "* "))
            with self.assertRaises(RuntimeError):
                deployment.verify(original, approval(original), signers, signature)

    def test_sealed_boot_survives_path_replacement_and_rejects_mutation(self):
        path = self.work / "root.ext4"
        content = bytes(1 << 20) + b"protected"
        path.write_bytes(content)
        fd, digest = deployment.seal(self.stack, path, len(content))
        self.assertEqual(digest, hashlib.sha256(content).hexdigest())
        path.write_bytes(b"replaced")
        self.assertEqual(os.pread(fd, len(content), 0), content)
        for action in (
            lambda: os.pwrite(fd, b"!", 0),
            lambda: os.ftruncate(fd, 0),
            lambda: Path(f"/proc/self/fd/{fd}").write_bytes(b"alias"),
        ):
            with self.assertRaises(OSError):
                action()
        alias = self.work / "link"
        alias.symlink_to(path)
        with self.assertRaises(OSError):
            deployment.seal(self.stack, alias, 128)
        with self.assertRaises(RuntimeError):
            deployment.seal(self.stack, path, 1)
        args = deployment.boot_args(
            dict.fromkeys(deployment.FILES, fd), self.work / "qmp", "a" * 64, "test"
        )
        self.assertIn("q35,accel=kvm", args)
        self.assertIn("-no-reboot", args)
        self.assertIn("read-only=on", args[args.index("-blockdev") + 1])
        self.assertNotIn(str(path), args)
        self.assertNotIn("tcg", " ".join(args))
        self.assertNotIn("hostfwd", " ".join(args))

    def test_crash_lost_ack_overlap_and_missing_or_torn_state_cannot_replay(self):
        path = self.work / "epoch"
        path.write_bytes(deployment.counter(0))
        path.chmod(0o600)
        with path.open("r+b") as owner, path.open("r+b") as other:
            deployment.spend(owner.fileno(), 1)
            with self.assertRaises(BlockingIOError):
                deployment.spend(other.fileno(), 2)
        for value in (1, 3):
            with path.open("r+b") as other, self.assertRaises(RuntimeError):
                deployment.spend(other.fileno(), value)
        with (
            path.open("r+b") as owner,
            patch.object(deployment.os, "fsync", side_effect=OSError),
        ):
            with self.assertRaises(OSError):
                deployment.spend(owner.fileno(), 2)
        with path.open("r+b") as other, self.assertRaises(RuntimeError):
            deployment.spend(other.fileno(), 2)
        for broken in (b"", deployment.counter(1)[:-1], deployment.counter(1) + b"x"):
            path.write_bytes(broken)
            with path.open("r+b") as owner, self.assertRaises(RuntimeError):
                deployment.spend(owner.fileno(), 2)

    def test_witness_rejects_mismatched_freshness_source_and_duplicate_reports(self):
        row = dict(challenge="abc", source=source, step=0)

        def frame(value):
            return b"S21-QUARANTINE " + json.dumps(value).encode() + b"\r\n"

        for change in (
            dict(challenge="x"),
            dict(source="b" * 40),
            dict(step=False),
            dict(step=1),
            {},
        ):
            with tempfile.TemporaryFile() as output:
                output.write(frame({**row, **change}) + frame(row))
                output.seek(0)
                feed = deployment.reports(output, "abc", source, wire.unique_object)
                if not change:
                    self.assertEqual(next(feed), {})
                with self.assertRaises(RuntimeError):
                    next(feed)

    def test_approval_and_durable_consumption_precede_launch_even_on_crash(self):
        for name in deployment.FILES:
            (self.work / name).write_bytes(name.encode())
        epoch = self.work / "epoch"
        epoch.write_bytes(deployment.counter(0))
        epoch.chmod(0o600)
        approval = self.work / "approval"
        approval.write_text(f"1 {source} {'1' * 64}\n")
        medium = Mock()
        medium.disposable_medium.side_effect = lambda: (
            os.memfd_create("test"),
            "medium",
        )
        with (
            patch.object(deployment, "STATE", self.work),
            patch.object(deployment, "TRUST", self.work),
            patch.object(deployment, "CONTROLLER", FIXTURES),
            patch.object(deployment, "protected"),
            patch.object(deployment, "module", return_value=medium),
            patch.object(
                deployment,
                "sys",
                flags=Mock(isolated=True, no_site=True),
                argv=["controller"],
            ),
            patch.object(deployment.os, "geteuid", return_value=1001),
            patch.object(deployment.os, "umask"),
            patch.object(deployment, "verify") as verify,
            patch.object(deployment.subprocess, "Popen", side_effect=OSError) as launch,
        ):
            verify.side_effect = RuntimeError
            with self.assertRaises(RuntimeError):
                deployment.main()
            launch.assert_not_called()
            self.assertEqual(epoch.read_bytes(), deployment.counter(0))
            verify.side_effect = None
            with self.assertRaises(OSError):
                deployment.main()
            self.assertEqual(epoch.read_bytes(), deployment.counter(1))
            with self.assertRaises(RuntimeError):
                deployment.main()
            launch.assert_called_once()

    def test_full_witness_sequence_requires_both_live_checks_and_new_insertion(self):
        guest = Mock(pid=81)
        guest.poll.return_value = None
        initial = dict(
            boot="a" * 8 + "-1111-2222-3333-" + "a" * 12,
            uid=1001,
            record="a" * 64,
            provider="b" * 64,
            selector="c" * 64,
        )
        for last in ("2", "1"):
            with (
                tempfile.TemporaryFile() as frames,
                patch.object(wire, "NativeInput") as connect,
            ):
                for step, digit in enumerate((None, "1", None, last, None)):
                    data = dict(
                        **initial,
                        step=step,
                        challenge="abc",
                        source=source,
                        port="2-1" if digit else None,
                        generation=digit * 64 if digit else None,
                    )
                    frames.write(
                        b"S21-QUARANTINE " + json.dumps(data).encode() + b"\r\n"
                    )
                frames.seek(0)
                guest.stdout = frames
                if last == "1":
                    with self.assertRaises(RuntimeError):
                        deployment.supervise(
                            guest,
                            wire,
                            self.work / "qmp",
                            "abc",
                            source,
                            frames.fileno(),
                        )
                else:
                    deployment.supervise(
                        guest, wire, self.work / "qmp", "abc", source, frames.fileno()
                    )
                    peer = connect.return_value.__enter__.return_value
                    self.assertEqual(peer.require_storage_boot.call_count, 2)
                    self.assertEqual(peer.advance_storage.call_count, 4)

    def test_live_vmm_must_run_kvm_with_only_the_sealed_read_only_root(self):
        peer = object.__new__(wire.NativeInput)
        guest = Mock(pid=123)
        guest.poll.return_value = None
        peer._verified_pid = guest.pid
        peer._storage_step = 0
        path = "/proc/self/fd/8"
        node = {
            "file": path,
            "image": {"filename": path, "virtual-size": 2048, "format": "raw"},
            "node-name": "linura-root",
            "drv": "raw",
            "active": True,
            "ro": True,
            "backing_file_depth": 0,
        }
        disk = {
            "qdev": "/machine/peripheral/s21-root/virtio-backend",
            "removable": False,
            "io-status": "ok",
            "inserted": node,
        }

        def verify(enabled, disks):
            with patch.object(
                peer,
                "_NativeInput__exchange",
                side_effect=[
                    dict(running=True, status="running"),
                    dict(enabled=enabled, present=True),
                    disks,
                ],
            ):
                peer.require_storage_boot(guest, path, 2048)

        verify(True, [disk])
        for enabled, disks in ((False, [disk]), (True, [disk, disk]), (True, [])):
            with self.assertRaises(RuntimeError):
                verify(enabled, disks)
        for change in (
            dict(ro=False),
            dict(file="changed"),
            dict(backing_file_depth=1),
            dict(drv="qcow2"),
        ):
            with self.assertRaises(RuntimeError):
                verify(True, [dict(disk, inserted={**node, **change})])
