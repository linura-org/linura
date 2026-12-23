"""Regression tests for the development-only qualification runner."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import qualification_development as development
from tools import s21_development as s21
from tools import s21_restoration_timing as timing
from tools import s21_reuse_diagnostic as reuse


class DevelopmentQualificationTests(unittest.TestCase):
    def test_compositor_inputs_recheck_both_pinned_archives(self) -> None:
        contract = self.root / s21.source.PIN
        contract.parent.mkdir()
        cache = self.root / "cache"
        cache.mkdir(mode=0o700)
        contract.write_text(
            'source_url="https://example.invalid/hyprland"\n'
            f'source_sha256="{hashlib.sha256(b"hyprland").hexdigest()}"\n'
            '[aquamarine]\nsource_url="https://example.invalid/aquamarine"\n'
            f'source_sha256="{hashlib.sha256(b"aquamarine").hexdigest()}"\n'
        )

        def fetch(root, command, log, **kwargs):
            output = Path(command[command.index("--output") + 1])
            output.write_bytes(command[-1].rsplit("/", 1)[1].encode("ascii"))

        with patch.object(s21, "launch", side_effect=fetch) as download:
            archive = s21.source_archive(self.root, cache, self.root)
            backend = archive.with_name("aquamarine.tar.gz")
            self.assertEqual(download.call_count, 2)
            self.assertEqual(archive.read_bytes(), b"hyprland")
            self.assertEqual(backend.read_bytes(), b"aquamarine")
            self.assertEqual(s21.source_archive(self.root, cache, self.root), archive)
            for path in (backend, archive):
                original = path.read_bytes()
                path.chmod(0o600)
                path.write_bytes(b"substituted")
                path.chmod(0o400)
                with self.assertRaisesRegex(ValueError, "source pin"):
                    s21.source_archive(self.root, cache, self.root)
                path.chmod(0o600)
                path.write_bytes(original)
                path.chmod(0o400)
            moved = backend.with_suffix(".moved")
            backend.rename(moved)
            backend.symlink_to(moved)
            with self.assertRaisesRegex(ValueError, "linked"):
                s21.source_archive(self.root, cache, self.root)
            moved.unlink()
            with self.assertRaisesRegex(ValueError, "substituted path"):
                s21.source_archive(self.root, cache, self.root)
            self.assertEqual(download.call_count, 2)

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

    def test_compositor_reuse_requires_a_real_build_in_the_origin_attempt(self):
        repository = "local/repository"
        origin = "a" * 40
        run = {
            "id": 13,
            "path": reuse.WORKFLOW,
            "status": "completed",
            "head_repository": {"full_name": repository},
            "head_sha": origin,
            "run_attempt": 2,
        }
        steps = [{"name": reuse.BUILD_STEP, "conclusion": "success"}]
        builds = {
            "total_count": 1,
            "jobs": [
                {
                    "name": reuse.BUILD_JOB,
                    "head_sha": origin,
                    "conclusion": "success",
                    "steps": steps,
                }
            ],
        }
        with patch.object(reuse, "github", side_effect=[run, builds]):
            self.assertEqual(reuse.resolve_origin(repository, 13)[:2], (origin, 2))
        with patch.object(reuse, "github", return_value=run | {"path": "another.yml"}):
            with self.assertRaisesRegex(ValueError, "outside"):
                reuse.resolve_origin(repository, 13)
        steps[0]["conclusion"] = "skipped"
        with patch.object(reuse, "github", side_effect=[run, builds]):
            with self.assertRaisesRegex(ValueError, "did not build"):
                reuse.resolve_origin(repository, 13)

    def test_compositor_reuse_extracts_only_bounded_candidate_members(self):
        output = self.root / "candidate"
        output.mkdir()
        archive = self.root / "origin.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            for name in reuse.FILES:
                bundle.writestr(name, b"fixture")
        reuse.unpack(archive, output)
        self.assertEqual({path.name for path in output.iterdir()}, reuse.FILES.keys())
        with zipfile.ZipFile(archive, "a") as bundle:
            bundle.writestr("../outside", b"fixture")
        with self.assertRaisesRegex(ValueError, "inventory"):
            reuse.unpack(archive, output)
        self.assertFalse((self.root / "outside").exists())
        with zipfile.ZipFile(archive, "w") as bundle:
            for name in reuse.FILES:
                length = reuse.FILES[name] + 1 if name == "integration-build.h" else 7
                bundle.writestr(name, b"x" * length)
        with self.assertRaisesRegex(ValueError, "bound"):
            with tempfile.TemporaryDirectory(dir=self.root) as temporary:
                reuse.unpack(archive, Path(temporary))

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

    @staticmethod
    def restoration_lines() -> list[str]:
        stamp = 5_000

        def event(name):
            return f"S21 guest timing {stamp} ms control-original-{name}\n"

        lines = [event(timing.FIRST)]
        for label, budget in timing.TIMELINE:
            stamp += budget
            if label == "completion-returned":
                lines.append(event("transfer-margin-200"))
            if label in dict(timing.proof_intervals("completion")):
                label = label.replace("completion-", "handoff-")
            lines.append(event(label))
        lines += [
            "S21 runner timing 49 ms original-prepare-interstage-kms\n",
            "S21 runner timing 50 ms original-reserve-interstage-kms\n",
            "S21 runner timing 54 ms original-spend-interstage-kms\n",
            "S21 runner timing 54 ms original-final-interstage-kms\n",
            "S21 runner timing 138000 ms original-end-to-end\n",
        ]
        return lines

    def test_verbose_replay_preserves_the_timing_tail_without_lifting_the_event_cap(
        self,
    ):
        trace = self.root / "verbose.log"
        lines = self.restoration_lines()
        prefix = ["S21 protected lock\n"] * 512

        def replay(rows):
            trace.write_text("".join(rows))
            with redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(development.replay(development.ROOT, trace), 0)
            report = json.loads(stream.getvalue())
            self.assertFalse(report["qualification_evidence"])
            self.assertEqual(len(report["events"]), 512)
            return report

        report = replay(prefix + lines)
        self.assertEqual(report["original_restoration"]["status"], "measured")
        self.assertEqual(report["original_restoration"]["runner_end_to_end_ms"], 138000)
        self.assertTrue(report["event_limit_reached"])
        self.assertNotEqual(
            replay(lines + prefix + [lines[-1]])["original_restoration"]["status"],
            "measured",
        )
        for rows in (
            (lines + prefix)[:512],
            lines + prefix + ["S21 guest timing "],
            lines + ["S21 runner timing 1 ms ordinary-interstage-kms\n"] * 512,
            ["S21 runner timing 1 ms ordinary-interstage-kms\n"] * 512 + lines,
        ):
            self.assertEqual(
                replay(rows)["original_restoration"]["status"], "incomplete"
            )

    def test_original_restoration_latency_includes_transfer_and_final_scanout(self):
        # Exercise the actual closed display filter as well as replay.
        trace = self.root / "restoration.log"
        lines = self.restoration_lines()
        stamp = int(lines[-len(timing.RUNNER) - 1].split()[3])
        trace.write_text("".join(lines))
        with redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(development.replay(development.ROOT, trace), 0)
        report = json.loads(stream.getvalue())
        self.assertIs(report["qualification_evidence"], False)
        result = report["original_restoration"]
        self.assertEqual(result["status"], "measured")
        self.assertEqual(result["handoff_target_ms"], 1800)
        self.assertEqual(result["handoff_elapsed_ms"], 1800)
        self.assertEqual(result["prepare_to_transfer_owner_target_ms"], 1665)
        self.assertEqual(result["prepare_to_transfer_owner_ms"], 1665)
        self.assertEqual(result["transfer_owner_to_completion_target_ms"], 135)
        self.assertEqual(result["transfer_owner_to_completion_ms"], 135)
        self.assertEqual(result["review_to_final_release_target_ms"], 13600)
        self.assertEqual(result["review_to_final_release_ms"], 13600)
        self.assertEqual(result["runner_final_scanout_ms"], 54)
        self.assertEqual(result["runner_end_to_end_ms"], 138000)
        self.assertTrue(result["transfer_remaining_at_least_200_ms"])
        self.assertEqual(
            sum(row["elapsed_ms"] for row in result["intervals"]), stamp - 5000
        )
        self.assertEqual(sum(row["over_target_ms"] for row in result["intervals"]), 0)
        for missing in (
            "transfer-granted",
            "transfer-ack",
            "transfer-margin-200",
            "handoff-frames-again",
            "original-reserve-interstage-kms",
            "original-final-interstage-kms",
            "complete-original-release-end",
        ):
            partial = development.decode_trace(
                [line.strip() for line in lines if missing not in line]
            )
            self.assertEqual(partial["original_restoration"]["status"], "incomplete")
        low = development.decode_trace(
            [line.strip().replace("margin-200", "margin-low") for line in lines]
        )
        self.assertFalse(
            low["original_restoration"]["transfer_remaining_at_least_200_ms"]
        )
        impossible = development.decode_trace(
            [line.strip().replace("138000 ms", "206 ms") for line in lines]
        )
        self.assertEqual(impossible["original_restoration"]["status"], "inconsistent")
        lines[-2:] = reversed(lines[-2:])
        reordered = development.decode_trace([line.strip() for line in lines])
        self.assertEqual(reordered["original_restoration"]["status"], "inconsistent")
        # Some interrupted writes never attempt finalization.
        self.assertNotIn(
            "original_restoration", development.decode_trace([lines[0].strip()])
        )

    def restoration_artifact(
        self,
        number: int,
        *,
        boot: int | None = None,
        failed=False,
        lines=None,
        different_build=False,
        tamper=False,
    ) -> tuple[Path, Path]:
        source = "a" * 40
        boot_id = f"00000000-0000-4000-8000-{boot or number:012d}"
        bindings = {name: "c" * 64 for name in s21.NATIVE_BINDINGS}
        bindings["bundle"] = f"{number:064x}"
        if different_build:
            bindings["compositor"] = "d" * 64
        raw = json.dumps(
            {
                "schema": 1,
                "source_sha": source,
                "boot_id": boot_id,
                "case": timing.CASE,
                "claim": "s21-two-output-layout-case-with-independent-kms",
                "prepared_substrate_sha256": bindings["substrate"],
                "runtime_bundle_sha256": bindings["bundle"],
            }
        ).encode()
        verification = {
            "claim": "s21-single-case-diagnostic-only",
            "source_sha": source,
            "bindings": bindings,
            "diagnostic_case": {
                timing.CASE: {
                    "boot_ids": [boot_id],
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            },
        }
        archive = self.root / f"{number}.zip"
        metadata = self.root / f"{number}.json"
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as package:
            if tamper:
                raw += b" "
            package.writestr(
                f"{timing.CASE}/{timing.CASE}.json", b"" if failed else raw
            )
            package.writestr(
                f"{timing.CASE}/verification.json",
                "" if failed else json.dumps(verification),
            )
            package.writestr(
                f"{timing.CASE}/{timing.CASE}.stderr",
                "".join(self.restoration_lines() if lines is None else lines),
            )
        development.write_json(
            metadata,
            {
                "id": number,
                "url": f"https://api.github.com/repos/linura-org/linura/actions/artifacts/{number}",
                "name": f"linura-s21-case-diagnostic-{source}-attempt-1-unqualified",
                "size_in_bytes": archive.stat().st_size,
                "digest": "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(),
                "workflow_run": {
                    "id": number,
                    "repository_id": 1,
                    "head_repository_id": 1,
                    "head_sha": source,
                },
            },
        )
        return metadata, archive

    def benchmark(self, *artifacts, expected=0) -> dict:
        args = ["runner", "benchmark", "--source-sha", "a" * 40]
        for metadata, archive in artifacts:
            args.extend(["--artifact", str(metadata), str(archive)])
        # Aggregation fixtures exercise no native acceptance. Test the real
        # verifier's refusal of the same synthetic case separately below.
        with (
            patch("sys.argv", args),
            patch.object(timing, "reverify_observation"),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(development.main(), expected)
        return json.loads(output.getvalue())

    def test_benchmark_replays_canonical_observation_on_a_clean_exact_source(self):
        source = "a" * 40
        artifact = self.restoration_artifact(1)
        _, case, verification, _ = timing.read_attempt(source, *artifact)
        # Even with matching digests the seven-field fixture lacks native
        # bootstrap, independent KMS, restoration and release evidence.
        with (
            patch.object(s21, "require_source") as check,
            self.assertRaisesRegex(ValueError, "canonical"),
        ):
            timing.verified_cohort(source, case, verification)
        check.assert_called_once_with(development.ROOT, source)
        with (
            patch.object(s21, "identity", return_value=("b" * 40, False)),
            self.assertRaisesRegex(development.Blocked, "exact-source"),
        ):
            timing.verified_cohort(source, case, verification)

    def test_benchmark_rechecks_all_binding_flags_and_entire_verifier_result(self):
        source = "a" * 40
        _, raw, verification, _ = timing.read_attempt(
            source, *self.restoration_artifact(1)
        )
        retained = json.loads(verification)
        bindings = retained["bindings"]
        bindings.update({"fault-bundle": "d" * 64, "fault-compositor": "e" * 64})
        for key in ("bundle", "compositor"):
            with (
                patch.dict(bindings, {"fault-" + key: bindings[key]}),
                self.assertRaisesRegex(ValueError, "case bindings"),
            ):
                timing.verified_cohort(source, raw, json.dumps(retained).encode())

        def verify(command, **kwargs):
            folder = Path(command[command.index("--observations") + 1])
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            path = folder / (timing.CASE + ".json")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_bytes(), raw)
            for name, value in bindings.items():
                self.assertEqual(command[command.index(f"--{name}-sha256") + 1], value)
            # A different retained output must fail even with a zero exit status.
            return subprocess.CompletedProcess(command, 0, stdout=verification)

        with (
            patch.object(s21, "require_source"),
            patch.object(subprocess, "run", side_effect=verify) as rerun,
            self.assertRaisesRegex(ValueError, "canonical"),
        ):
            timing.verified_cohort(source, raw, json.dumps(retained).encode())
        rerun.assert_called_once()

    def test_restoration_benchmark_uses_distinct_complete_verified_boots(self):
        self.assertEqual(
            timing.distribution(list(range(100, 0, -1))),
            {"median": 50.5, "p95": 95, "p99": 99, "worst_observed": 100},
        )
        first = self.restoration_artifact(1)
        lines = [
            line.replace("margin-200", "margin-low")
            for line in self.restoration_lines()
        ]
        lines[-1] = lines[-1].replace("138000", "142000")
        # Move the owner boundary inside the same 1,800 ms total.
        index = next(i for i, line in enumerate(lines) if "transfer-owner" in line)
        before = int(lines[index].split()[3])
        lines[index] = lines[index].replace(str(before), str(before + 10))
        second = self.restoration_artifact(2, lines=lines)
        report = self.benchmark(first, second)
        self.assertIs(report["qualification_evidence"], False)
        self.assertEqual(report["verified_distinct_boots"], 2)
        self.assertEqual(report["censored_attempts"], 0)
        measured = report["complete_traces_only"]
        self.assertEqual(
            measured["runner_end_to_end_ms"],
            {
                "median": 140000,
                "p95": 142000,
                "p99": 142000,
                "worst_observed": 142000,
            },
        )
        self.assertEqual(measured["handoff_elapsed_ms"]["p99"], 1800)
        self.assertEqual(measured["prepare_to_transfer_owner_target_ms"], 1665)
        self.assertEqual(measured["prepare_to_transfer_owner_ms"]["p95"], 1675)
        self.assertEqual(measured["transfer_owner_to_completion_ms"]["median"], 130)
        self.assertEqual(measured["transfer_remaining_at_least_200_ms_count"], 1)
        rows = {row["until"]: row for row in measured["intervals"]}
        self.assertEqual(list(rows), list(dict(timing.TIMELINE)))
        self.assertEqual(rows["transfer-owner"]["elapsed_ms"]["worst_observed"], 15)
        self.assertEqual(rows["transfer-ack"]["elapsed_ms"]["median"], 95)
        self.assertEqual(set(measured["runner_interstage_ms"]), set(timing.RUNNER[:-1]))
        self.assertEqual(measured["runner_final_scanout_ms"]["p95"], 54)

    def test_benchmark_censors_truncated_or_over_budget_timing(self):
        lines = self.restoration_lines()
        report = self.benchmark(
            self.restoration_artifact(1, lines=lines + ["S21 guest timing "]),
            self.restoration_artifact(2, lines=lines * 10),
            self.restoration_artifact(3, lines=["S21 protected lock\n"] * 512 + lines),
            expected=1,
        )
        self.assertEqual(report["censored_attempts"], 2)
        self.assertEqual(report["measured_boots"], 1)

    def test_failed_or_censored_boot_never_disappears_or_enters_percentiles(self):
        failed = self.restoration_artifact(1, failed=True)
        report = self.benchmark(failed, expected=1)
        self.assertIsNone(report["complete_traces_only"])
        self.assertEqual(report["verified_distinct_boots"], 0)
        lines = self.restoration_lines()
        report = self.benchmark(
            failed,
            self.restoration_artifact(2, lines=lines[:-1]),
            self.restoration_artifact(3, lines=lines + lines),
            self.restoration_artifact(4),
            expected=1,
        )
        self.assertEqual(
            [
                report[key]
                for key in (
                    "total_attempts",
                    "failed_or_unverified",
                    "verified_distinct_boots",
                    "censored_attempts",
                    "measured_boots",
                )
            ],
            [4, 1, 3, 3, 1],
        )
        self.assertEqual(
            [row["status"] for row in report["attempts"]],
            ["failed_or_unverified", "incomplete", "inconsistent", "measured"],
        )

    def test_benchmark_rejects_reuse_substitution_and_mixed_cohorts(self):
        failed = self.restoration_artifact(1, failed=True)
        complete = self.restoration_artifact(2)
        stale = self.restoration_artifact(3)
        api = json.loads(stale[0].read_bytes())
        api["workflow_run"]["head_sha"] = "b" * 40
        stale[0].write_text(json.dumps(api))
        for reason, inputs in (
            ("duplicate", [failed, failed]),
            (
                "independent guest boots",
                [complete, self.restoration_artifact(4, boot=2)],
            ),
            (
                "mix runtime",
                [complete, self.restoration_artifact(5, different_build=True)],
            ),
            ("case bindings", [self.restoration_artifact(6, tamper=True)]),
            ("exact-revision", [stale]),
            ("metadata", [(failed[0], complete[1])]),
            ("unsupported", [self.restoration_artifact(7, lines=["z" * 524289])]),
        ):
            with (
                self.subTest(reason=reason),
                patch.object(timing, "reverify_observation"),
                self.assertRaisesRegex(ValueError, reason),
            ):
                timing.restoration_benchmark(
                    "a" * 40,
                    inputs,
                    lambda raw: development.filtered_trace(development.ROOT, raw),
                )

    def test_failed_original_restoration_preserves_measured_prefix_only(self):
        # Guest deltas from run 50713862283. Host measurements overlap these
        # periods and cannot be added to them or used to infer missing edges.
        rows = [
            (0, "prepare-begin"),
            (237, "prepare-observed"),
            (241, "prepare-dispatch"),
            (432, "prepare-returned"),
            (529, "reserve-begin"),
            (759, "reserve-observed"),
            (764, "reserve-dispatch"),
            (924, "reserve-returned"),
            (1033, "spend-begin"),
            (1277, "spend-observed"),
            (1281, "spend-dispatch"),
            (1610, "spend-returned"),
            (1613, "handoff-root"),
            (1640, "handoff-protection"),
            (1739, "handoff-frames"),
            (1809, "handoff-compare"),
            (1810, "handoff-frames-again"),
            (1883, "handoff-root-again"),
            (1913, "handoff-protection-again"),
            (1932, "handoff-reconcile"),
            (2031, "completion-begin"),
        ]

        def replay(events):
            lines = [
                f"S21 guest timing {1000 + ms} ms control-original-{stage}"
                for ms, stage in events
            ]
            lines.append("S21 runner timing 49 ms original-prepare-interstage-kms")
            return development.decode_trace(lines)["original_restoration"]

        result = replay(rows)
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["handoff_elapsed_ms"])
        self.assertIsNone(result["transfer_remaining_at_least_200_ms"])
        intervals = {row["until"]: row for row in result["intervals"]}
        self.assertEqual(intervals["reserve-begin"]["elapsed_ms"], 97)
        self.assertEqual(intervals["handoff-reconcile"]["elapsed_ms"], 19)
        self.assertEqual(intervals["handoff-frames"]["elapsed_ms"], 99)
        self.assertEqual(intervals["spend-returned"]["over_target_ms"], 114)
        self.assertIsNone(intervals["transfer-ack"]["elapsed_ms"])
        for bad in (
            rows * 2,
            rows + [(2500, "completion-begin")],
            rows + [(1980, "completion-observed")],
            rows + [(2110, "completion-returned"), (2200, "transfer-owner")],
        ):
            self.assertEqual(replay(bad), {"status": "inconsistent"})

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
