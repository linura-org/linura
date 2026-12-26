"""Negative and success cases for the disposable guest diagnostic."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import passive


class PassiveProbeTests(unittest.TestCase):
    def test_sealed_executable_excludes_writes_and_source_substitution(self):
        with TemporaryDirectory() as root:
            probe = Path(root) / "probe"
            probe.write_bytes(b"diagnostic")
            probe.chmod(0o500)
            digest = hashlib.sha256(probe.read_bytes()).hexdigest()
            with passive.sealed_probe(probe, digest) as fd:
                with self.assertRaises(PermissionError):
                    os.pwrite(fd, b"x", 0)
                self.assertEqual(os.pread(fd, 10, 0), b"diagnostic")
            with (
                self.assertRaises(passive.Refused),
                passive.sealed_probe(probe, "0" * 64),
            ):
                self.fail("mismatched digest accepted")
            with (
                self.assertRaises(passive.Refused),
                passive.sealed_probe(probe, digest) as fd,
            ):
                probe.chmod(0o700)
                probe.write_bytes(b"substitute")
                self.assertEqual(os.pread(fd, 10, 0), b"diagnostic")
            with (
                self.assertRaises(passive.Refused),
                passive.sealed_probe(probe, digest),
            ):
                self.fail("writable input accepted")
            link = Path(root) / "link"
            link.symlink_to(probe)
            with self.assertRaises(OSError), passive.sealed_probe(link, digest):
                self.fail("symlink accepted")

    def test_exact_test_execution(self):
        name = passive.TESTS[0]
        output = f"test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;".encode()
        passive.check_result(name, output)
        for altered in (
            b"",
            output.replace(b"1 passed", b"0 passed"),
            output.replace(b"0 ignored", b"1 ignored"),
            output.replace(b"0 failed", b"1 failed"),
            output.replace(name.encode(), passive.TESTS[1].encode()),
            output + b"\n" + output,
        ):
            with self.assertRaises(passive.Refused):
                passive.check_result(name, altered)

    def test_invalid_bindings_and_root_refuse_before_open(self):
        for uid, source, digest in [
            (0, "a" * 40, "b" * 64),
            (1000, "a" * 39, "b" * 64),
            (1000, "a" * 40, "B" * 64),
        ]:
            with (
                patch.object(passive.os, "getuid", return_value=uid),
                patch.object(passive.os, "geteuid", return_value=uid),
                patch.object(passive.os, "open") as opened,
                self.assertRaises(passive.Refused),
            ):
                passive.run(source, digest)
            opened.assert_not_called()

    def test_owner_replacement_and_nonroot_service_denied(self):
        instance = 's "' + "a" * 32 + '"'
        name = 's ":1.31"'
        answers = [instance, name, "u 0", "u 123", name, instance]
        with patch.object(passive, "bus", side_effect=answers):
            self.assertEqual(passive.identity()[2], ":1.31")
        for index, bad in [
            (0, "s malformed"),
            (2, "u 1"),
            (3, "u 1"),
            (4, 's ":1.32"'),
            (5, 's "' + "b" * 32 + '"'),
        ]:
            changed = answers.copy()
            changed[index] = bad
            with (
                patch.object(passive, "bus", side_effect=changed),
                self.assertRaises(passive.Refused),
            ):
                passive.identity()
