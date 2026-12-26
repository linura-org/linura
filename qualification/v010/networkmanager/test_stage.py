"""A build transcript is usable only under the exact checked source and target."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import stage


class StageTests(unittest.TestCase):
    def test_artifact_origin_and_uniqueness(self):
        with TemporaryDirectory() as root:
            target = Path(root).resolve()
            executable = target / "debug/deps/linura_linux_observation-1234567890abcdef"
            executable.parent.mkdir(parents=True)
            executable.touch(mode=0o700)
            row = {
                "reason": "compiler-artifact",
                "manifest_path": str(stage.LIBRARY / "Cargo.toml"),
                "target": {
                    "kind": ["lib"],
                    "name": "linura_linux_observation",
                    "src_path": str(stage.LIBRARY / "src/lib.rs"),
                },
                "profile": {"test": True},
                "executable": str(executable),
            }
            valid = json.dumps(row).encode()
            self.assertEqual(stage.select_probe(valid, target), executable)
            for changed in (
                b"",
                valid + b"\n" + valid,
                json.dumps(dict(row, manifest_path="other")).encode(),
                json.dumps(dict(row, profile={"test": False})).encode(),
                json.dumps(dict(row, target={})).encode(),
                json.dumps(dict(row, executable=str(target / "probe"))).encode(),
            ):
                with self.assertRaises(ValueError):
                    stage.select_probe(changed, target)
            executable.rename(target / "other")
            executable.symlink_to(target / "other")
            with self.assertRaises(ValueError):
                stage.select_probe(valid, target)

    def test_changed_checkout_refused_before_build(self):
        for head, changes in [("b" * 40, ""), ("a" * 40, " M Cargo.lock")]:
            with (
                patch.object(stage.workspace, "checkout", return_value=(None, head)),
                patch.object(stage.workspace, "git", return_value=changes),
                patch.object(stage.storage, "prepare") as prepare,
                self.assertRaises(ValueError),
            ):
                stage.stage("a" * 40, "review")
            prepare.assert_not_called()

    def test_source_change_during_build_or_copy_never_publishes_manifest(self):
        paths = {
            "LINURA_CARGO_TARGET": "/target",
            "ARTIFACT_DIR": "/evidence",
            "LINURA_WORK_DIR": "/temp",
            "CARGO_BUILD_JOBS": "1",
        }
        for steps in (1, 2):
            with (
                patch.object(
                    stage, "check_source", side_effect=[None] * steps + [ValueError]
                ),
                patch.object(stage.storage, "prepare", return_value=paths),
                patch.object(stage.subprocess, "run") as build,
                patch.object(stage, "select_probe", return_value=Path("/target/probe")),
                patch.object(stage, "bind_artifacts") as retain,
                self.assertRaises(ValueError),
            ):
                stage.stage("a" * 40, "review")
            self.assertEqual(build.call_args.kwargs["env"]["CARGO_BUILD_JOBS"], "1")
            self.assertEqual(retain.call_count, steps - 1)
