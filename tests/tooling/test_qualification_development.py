"""Regression tests for the development-only qualification runner."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import qualification_development as development
from tools import s21_development as s21


class DevelopmentQualificationTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(self.root), *args],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()

    def commit(self) -> str:
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=Tests",
            "-c",
            "user.email=tests@example.test",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "development fixture",
        )
        return self.git("rev-parse", "HEAD")

    def test_dependency_changes_invalidate_only_the_component_key(self):
        self.git("init")
        (self.root / "recipe").write_text("first\n")
        (self.root / "fixture").write_text("first\n")
        first = self.commit()
        key = s21.source_key(self.root, first, ("recipe", "fixture"), "sdk-a")
        (self.root / "docs").write_text("unrelated\n")
        docs = self.commit()
        self.assertEqual(
            key, s21.source_key(self.root, docs, ("recipe", "fixture"), "sdk-a")
        )
        self.assertNotEqual(
            key, s21.source_key(self.root, docs, ("recipe", "fixture"), "sdk-b")
        )
        (self.root / "fixture").write_text("changed\n")
        changed = self.commit()
        self.assertNotEqual(
            key, s21.source_key(self.root, changed, ("recipe", "fixture"), "sdk-a")
        )
        (self.root / "fixture").unlink()
        deleted = self.commit()
        with self.assertRaisesRegex(ValueError, "inventory"):
            s21.source_key(self.root, deleted, ("recipe", "fixture"), "sdk-a")

    def test_dirty_and_ignored_native_inputs_are_ineligible(self):
        self.git("init")
        native = self.root / s21.NATIVE_TREE
        native.mkdir(parents=True)
        (native / "tracked").write_text("source\n")
        (self.root / ".gitignore").write_text("ignored\n")
        sha = self.commit()
        s21.require_source(self.root, sha)
        (native / "ignored").write_text("extra\n")
        with self.assertRaisesRegex(development.Blocked, "ignored"):
            s21.require_source(self.root, sha)
        (native / "ignored").unlink()
        (native / "tracked").write_text("changes\n")
        with self.assertRaisesRegex(development.Blocked, "clean"):
            s21.require_source(self.root, sha)

    def test_planner_handles_untracked_and_unknown_paths_conservatively(self):
        self.git("init")
        (self.root / "Cargo.lock").write_text("first\n")
        baseline = self.commit()
        (self.root / "Cargo.lock").write_text("changed\n")
        (self.root / "untracked").write_text("new\n")
        report = development.plan(self.root, baseline)
        self.assertEqual(report["changed"], ["Cargo.lock", "untracked"])
        self.assertEqual(report["suggested"], list(development.CHECKS))
        self.assertIs(report["qualification_evidence"], False)
        self.assertEqual(
            development.planned_checks(
                ["apps/linura-hyprland-display/display_transaction.cpp"]
            ),
            ["native-transitions"],
        )

    def test_lock_excludes_other_attempts_and_refuses_substitution(self):
        path = self.root / "lock"
        with development.lock(path):
            with self.assertRaisesRegex(development.Blocked, "owns"):
                with development.lock(path):
                    self.fail("simultaneously entered an exclusive run")
        path.unlink()
        target = self.root / "target"
        target.write_text("unchanged")
        path.symlink_to(target)
        with self.assertRaises(OSError):
            with development.lock(path):
                self.fail("accepted a substituted lock")
        self.assertEqual(target.read_text(), "unchanged")

    def test_trace_replay_discards_unknown_fields_and_is_deterministic(self):
        trace = self.root / "trace.log"
        trace.write_bytes(
            b"S21 starting disposable DRM guest\n"
            b"S21 runner timing 51 ms ordinary-interstage-kms\n"
            b"unclassified journal data\n"
            b"S21 guest timing 30 ms unregistered-stage\n"
            + b"z" * 2048
            + b"S21 protected lock\n"
        )
        results = []
        for _ in range(2):
            with redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(development.replay(development.ROOT, trace), 0)
                results.append(stream.getvalue())
        self.assertEqual(*results)
        report = json.loads(results[0])
        self.assertIs(report["qualification_evidence"], False)
        self.assertEqual(
            report["events"],
            [
                {"message": "S21 starting disposable DRM guest"},
                {
                    "clock": "runner",
                    "milliseconds": 51,
                    "stage": "ordinary-interstage-kms",
                },
            ],
        )

    def test_unavailable_kvm_blocks_before_storage_and_build(self):
        with (
            patch.object(s21, "require_host", side_effect=development.Blocked("KVM")),
            patch.object(s21.storage, "prepare") as prepare,
        ):
            with self.assertRaisesRegex(development.Blocked, "KVM"):
                s21.run(development.ROOT, s21.KERNEL, 1)
            prepare.assert_not_called()

    def test_substrate_rejects_an_external_backing_image(self):
        with patch.object(
            s21, "output", return_value='{"format":"qcow2","backing-filename":"base"}'
        ):
            with self.assertRaisesRegex(ValueError, "self-contained"):
                s21.verify_substrate(
                    self.root, self.root, s21.RUNTIME, s21.RUNTIME_CONTRACT
                )

    def test_workspace_package_invalidation_uses_content_changes(self):
        self.git("init")
        for package in ("control", "policy"):
            directory = self.root / package
            directory.mkdir()
            (directory / "lib.rs").write_text("first\n")
        first = self.commit()
        (self.root / "control/lib.rs").write_text("modified\n")
        new = self.commit()
        packages = {Path("control"): "linura-control", Path("policy"): "linura-policy"}
        self.assertEqual(
            s21.cargo_invalidation(self.root, first, new, packages), ["linura-control"]
        )
        (self.root / "Cargo.lock").write_text("shared\n")
        shared = self.commit()
        self.assertIsNone(s21.cargo_invalidation(self.root, new, shared, packages))

    def test_replay_rejects_tampered_observations_before_verification(self):
        self.git("init")
        (self.root / "tracked").write_text("fixture\n")
        sha = self.commit()
        report = self.root / "replay.json"
        development.write_json(
            report,
            {
                "schema": development.SCHEMA,
                "qualification_evidence": False,
                "case": s21.KERNEL,
                "source_sha": sha,
                "bindings": {},
                "observation_sha256": "0" * 64,
                "observation_json": "{}",
            },
        )
        # A retained replay file lives outside the source tree. Ignore this test
        # fixture so the refusal reaches the actual digest check.
        with (self.root / ".git/info/exclude").open("a") as stream:
            stream.write("\n/replay.json\n")
        with (
            patch.object(s21, "case_names", return_value=[s21.KERNEL]),
            patch.object(s21, "verify_case") as verify,
            self.assertRaisesRegex(ValueError, "differs from its digest"),
        ):
            s21.replay_observation(self.root, report)
        verify.assert_not_called()

    def test_github_actions_refuses_the_development_native_route(self):
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}):
            with self.assertRaisesRegex(development.Blocked, "dedicated"):
                s21.require_host()

    def test_selects_only_the_named_cargo_test_binary(self):
        executable = self.root / "test-binary"
        executable.touch(mode=0o700)
        metadata = {
            "reason": "compiler-artifact",
            "target": {"name": "v06_qualification", "kind": ["test"]},
            "profile": {"test": True},
            "executable": str(executable),
        }
        log = self.root / "cargo.log"
        log.write_text("Compiling fixture\n" + json.dumps(metadata) + "\n")
        self.assertEqual(
            development.cargo_executable(log, "v06_qualification"), str(executable)
        )
        with self.assertRaisesRegex(ValueError, "exactly one"):
            development.cargo_executable(log, "other")
        executable.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "unusable"):
            development.cargo_executable(log, "v06_qualification")


if __name__ == "__main__":
    unittest.main()
