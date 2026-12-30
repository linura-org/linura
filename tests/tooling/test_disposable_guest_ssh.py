"""Exercise host pinning with real OpenSSH parsing and no network."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = (
    Path(__file__).resolve().parents[2]
    / "qualification/v010/shell-runtime/guest-ssh.sh"
)


class DisposableGuestSSH(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.serial = self.root / "serial"
        self.key = self.root / "client"
        self.stub = self.root / "ssh"
        self.stub.write_text('#!/bin/sh\n[ "$1" = -F ] && [ "$2" = "$4.config" ]\n')
        self.stub.chmod(0o700)
        self.public = self.generate("host")
        self.serial.write_bytes(self.public + b"\r\n")

    def generate(self, name):
        path = self.root / name
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True
        )
        return b" ".join(path.with_suffix(".pub").read_bytes().split()[:2])

    def invoke(self, key=None):
        return subprocess.run(
            ["bash", HELPER, key or self.key, "2223", self.serial, str(os.getpid())],
            capture_output=True,
            timeout=6,
            env=dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"),
        )

    def test_effective_config_and_separate_pins_on_reused_port(self):
        for key, public in [
            (self.key, self.public),
            (self.root / "second", self.generate("other")),
        ]:
            if key != self.key:
                self.serial.write_bytes(public + b"\n")
            result = self.invoke(key)
            self.assertEqual(result.returncode, 0, result.stderr)
            config = key.with_suffix(".config")
            pin = key.with_suffix(".known_hosts")
            for path in [config, pin]:
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                pin.read_bytes(), b"linura-disposable-2223 " + public + b"\n"
            )
            settings = subprocess.check_output(
                ["ssh", "-G", "-F", config, "-p", "2223", "linura@127.0.0.1"], text=True
            ).splitlines()
            for line in [
                "hostkeyalias linura-disposable-2223",
                "hostkeyalgorithms ssh-ed25519",
                "stricthostkeychecking true",
                "identityagent none",
                f"userknownhostsfile {pin}",
            ]:
                self.assertIn(line, settings)
            self.assertFalse(
                any(line.startswith("globalknownhostsfile /") for line in settings)
            )
        self.assertNotEqual(self.invoke().returncode, 0)

    def test_invalid_publication_never_connects(self):
        for value in [
            b"invalid",
            b"ssh-ed25519 " + b"A" * 68,
            self.public + b"\nextra",
            b"x" * 256,
        ]:
            self.serial.write_bytes(value + b"\n")
            self.assertNotEqual(self.invoke().returncode, 0)
            self.assertFalse(self.key.with_suffix(".known_hosts").exists())

    def test_dangling_output_link_is_rejected(self):
        target = self.root / "victim"
        self.key.with_suffix(".config").symlink_to(target)
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse(target.exists())

    def test_mismatch_stops_without_retry_or_banner_disclosure(self):
        self.stub.write_text(
            "#!/bin/sh\necho 'untrusted Host key verification failed.' >&2\nexit 255\n"
        )
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"verification failed", result.stderr)
        self.assertNotIn(b"untrusted", result.stderr)
