from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.codex import cargo_inputs


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
ARCHIVE = b"locked wasm dependency bytes"
NAME = "sqlite-wasm-rs"
VERSION = "0.6.3"
CRATE = f"{NAME}-{VERSION}"


class CargoInputsTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "shared cargo home"
        registry = self.home / "registry"
        self.archive = registry / "cache" / "active-registry" / f"{CRATE}.crate"
        self.archive.parent.mkdir(parents=True)
        self.source = registry / "src" / "active-registry" / CRATE / "Cargo.toml"
        self.source.parent.mkdir(parents=True)
        self.source.touch()
        self.lock = f"""version = 4
[[package]]
name = "{NAME}"
version = "{VERSION}"
source = "{REGISTRY}"
checksum = "{hashlib.sha256(ARCHIVE).hexdigest()}"
""".encode()
        (self.root / "Cargo.lock").write_bytes(self.lock)
        self.metadata = {
            "packages": [
                {
                    "name": NAME,
                    "version": VERSION,
                    "source": REGISTRY,
                    "manifest_path": str(self.source),
                }
            ],
        }

    def test_selected_cargo_home_matches_the_workspace_wrappers(self) -> None:
        for configured, expected in (
            ("", self.root / ".cargo"),
            ("relative cache", self.root / "relative cache"),
            (str(self.home), self.home),
        ):
            with self.subTest(configured=configured):
                self.assertEqual(
                    cargo_inputs.cargo_home(
                        self.root, {"HOME": str(self.root), "CARGO_HOME": configured}
                    ),
                    expected,
                )

    def test_native_subset_cannot_replace_the_locked_target_inventory(self) -> None:
        with self.assertRaisesRegex(ValueError, "graph differs.*sqlite-wasm-rs"):
            cargo_inputs.verify_archives(self.lock, {"packages": []}, self.home)

    def test_other_registry_and_extracted_source_cannot_cover_missing_archive(
        self,
    ) -> None:
        other = self.archive.parent.with_name("unused-registry") / self.archive.name
        other.parent.mkdir()
        other.write_bytes(ARCHIVE)
        with self.assertRaises(cargo_inputs.MissingArchive):
            cargo_inputs.verify_archives(self.lock, self.metadata, self.home)

    def test_warm_archive_is_rehashed_even_if_cargo_has_extracted_it(self) -> None:
        self.archive.write_bytes(ARCHIVE)
        self.assertEqual(
            cargo_inputs.verify_archives(self.lock, self.metadata, self.home), 1
        )
        self.archive.write_bytes(ARCHIVE + b"bad")
        with self.assertRaisesRegex(ValueError, "archive checksum mismatch"):
            cargo_inputs.verify_archives(self.lock, self.metadata, self.home)

    def test_provision_cold_and_warm_and_keep_verification_offline(self) -> None:
        requests: list[bool] = []

        def cargo(argv, *, env, **_kwargs):
            self.assertEqual(env["CARGO_HOME"], str(self.home))
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")
            self.assertEqual(env["CARGO_BUILD_TARGET"], "x86_64-unknown-linux-gnu")
            self.assertIn('cache.auto-clean-frequency="never"', argv)
            self.assertIn("--all-features", argv)
            self.assertIn("--locked", argv)
            self.assertNotIn("--filter-platform", argv)
            offline = "--offline" in argv
            requests.append(offline)
            if not self.archive.exists():
                if offline:
                    raise subprocess.CalledProcessError(101, argv)
                self.archive.write_bytes(ARCHIVE)
            return json.dumps(self.metadata).encode()

        with (
            patch.dict(
                os.environ,
                CARGO_HOME=self.home.name,
                CARGO_BUILD_TARGET="x86_64-unknown-linux-gnu",
            ),
            patch.object(cargo_inputs.subprocess, "check_output", side_effect=cargo),
        ):
            for _ in range(2):
                with self.assertRaises(subprocess.CalledProcessError):
                    cargo_inputs.check_inputs(self.root, "cargo", provision=False)
                self.assertEqual(
                    cargo_inputs.check_inputs(self.root, "cargo", provision=True), 1
                )
                self.assertEqual(
                    cargo_inputs.check_inputs(self.root, "cargo", provision=True), 1
                )
                self.archive.unlink()

        self.assertEqual(requests, [True, True, False, True, True] * 2)

    def test_provision_rejects_bad_warm_bytes_without_network_fallback(self) -> None:
        self.archive.write_bytes(b"corrupt")
        with (
            patch.dict(os.environ, CARGO_HOME=str(self.home)),
            patch.object(
                cargo_inputs.subprocess,
                "check_output",
                return_value=json.dumps(self.metadata).encode(),
            ) as cargo,
            self.assertRaisesRegex(ValueError, "archive checksum mismatch"),
        ):
            cargo_inputs.check_inputs(self.root, "cargo", provision=True)
        cargo.assert_called_once()
        self.assertIn("--offline", cargo.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
