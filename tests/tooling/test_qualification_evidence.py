from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools import qualification_envelope as envelopes  # noqa: E402
from tools import qualification_evidence as evidence  # noqa: E402
from tools import qualification_evidence_verifiers as semantic_verifier  # noqa: E402
from tools import qualification_build_artifacts as build_artifacts  # noqa: E402

RUNNER_ENV = {
    "RUNNER_OS": "Linux",
    "RUNNER_ARCH": "X64",
    "ImageOS": "ubuntu24",
    "ImageVersion": "20261001.1",
}


class QualificationEvidenceTests(unittest.TestCase):
    def test_machine_environment_keeps_kvm_admission_explicit_and_acceleration_bound(
        self,
    ):
        primary = {"base_image": {"sha256": "a" * 64}}
        subject = {
            "kind": "virtual-machine",
            "architecture": "x86_64",
            "virtualization": "qemu",
            "acceleration": "tcg",
            "distribution_id": "ubuntu",
            "distribution_version": "24.04",
            "package_manifest_sha256": "b" * 64,
            "image_digests": {"base_image_sha256": "a" * 64},
        }
        envelope = {"execution_subject": subject}
        self.assertTrue(
            semantic_verifier._machine_environment_verified(primary, envelope)
        )
        for virtualization, acceleration in (
            ("kvm", "kvm"),
            ("qemu", "kvm"),
            ("kvm", "tcg"),
            ("none", "kvm"),
            ("vmware", "kvm"),
            ("kvm", None),
        ):
            candidate = {
                "execution_subject": subject
                | {"virtualization": virtualization, "acceleration": acceleration}
            }
            with self.subTest(virtualization=virtualization, acceleration=acceleration):
                self.assertFalse(
                    semantic_verifier._machine_environment_verified(primary, candidate)
                )
                self.assertEqual(
                    semantic_verifier._machine_environment_verified(
                        primary, candidate, virtualization="kvm", acceleration="kvm"
                    ),
                    virtualization == "kvm" and acceleration == "kvm",
                )
        with self.assertRaisesRegex(semantic_verifier.VerificationError, "base image"):
            semantic_verifier._machine_environment_verified(
                {"base_image": {"sha256": "c" * 64}}, envelope
            )

    def test_v06_semantic_admission_requires_both_producer_and_observed_kvm(self):
        primary = {
            "repository": "linura-org/linura",
            "source_sha": "a" * 40,
            "schema_version": 1,
            "result": "passed",
            "complete_lifecycle": True,
            "managed_mutation_support": "narrow-experimental",
            "base_image": {"sha256": "b" * 64},
            "virtualization": {"acceleration": "kvm"},
        }
        subject = {
            "kind": "virtual-machine",
            "architecture": "x86_64",
            "virtualization": "kvm",
            "acceleration": "kvm",
            "distribution_id": "ubuntu",
            "distribution_version": "24.04",
            "package_manifest_sha256": "c" * 64,
            "image_digests": {"base_image_sha256": "b" * 64},
        }
        envelope = {"source": {"commit_sha": "a" * 40}, "execution_subject": subject}
        self.assertTrue(semantic_verifier._require_v06_environment(primary, envelope))
        for producer, virtualization, acceleration in [
            (None, "kvm", "kvm"),
            ("tcg", "kvm", "kvm"),
            ("kvm", "qemu", "tcg"),
            ("kvm", "qemu", "kvm"),
            ("kvm", "kvm", "tcg"),
            ("kvm", "kvm", None),
            ("kvm", "none", "kvm"),
        ]:
            candidate = primary | {"virtualization": {"acceleration": producer}}
            observed = envelope | {
                "execution_subject": subject
                | {"virtualization": virtualization, "acceleration": acceleration}
            }
            with self.subTest(
                producer=producer,
                virtualization=virtualization,
                acceleration=acceleration,
            ):
                with self.assertRaisesRegex(semantic_verifier.VerificationError, "KVM"):
                    semantic_verifier._require_v06_environment(candidate, observed)
                # Exercise the real adapter, not only the shared helper. It
                # must refuse these environments before consuming any bundle.
                with (
                    tempfile.TemporaryDirectory() as directory,
                    self.assertRaisesRegex(semantic_verifier.VerificationError, "KVM"),
                ):
                    semantic_verifier._verify_v06(
                        ROOT, Path(directory), candidate, observed
                    )
        with self.assertRaisesRegex(semantic_verifier.VerificationError, "base image"):
            semantic_verifier._require_v06_environment(
                primary | {"base_image": {"sha256": "d" * 64}}, envelope
            )
        for field, value in [
            ("distribution_id", "arch"),
            ("distribution_version", "rolling"),
            ("architecture", "aarch64"),
            ("package_manifest_sha256", "not-a-digest"),
        ]:
            with (
                self.subTest(field=field),
                self.assertRaises(semantic_verifier.VerificationError),
            ):
                semantic_verifier._require_v06_environment(
                    primary, envelope | {"execution_subject": subject | {field: value}}
                )
        for value in [None, [], "kvm", True]:
            with (
                self.subTest(producer=value),
                self.assertRaises(semantic_verifier.VerificationError),
            ):
                semantic_verifier._require_v06_environment(
                    primary | {"virtualization": value}, envelope
                )

    def test_backlight_requires_bound_release_images_and_exact_guest_events(self):
        boot = "10000000-0000-4000-8000-000000000001"
        owner = "20000000-0000-4000-8000-000000000002"
        images = {
            "linura-backlight-worker": "c" * 64,
            "linura-backlight-probe": "d" * 64,
        }
        result = {
            "claim": "original-login-empty-inventory-only",
            "images": images,
            "outside_login_refused": True,
            "foreign_peer_refused": True,
            "unsafe_entry_refused": True,
            "worker_exit_refused": True,
            "polkit_challenge_required": True,
            "single_use_inventory": True,
            "brightness_qualified": False,
            "authority_pid": 42,
            "replacement_pid": 43,
            "replacement_invocation": "b" * 32,
            "authority_invocation": "a" * 32,
        }
        session = {
            "Active": "yes",
            "Remote": "no",
            "LockedHint": "no",
            "Type": "wayland",
            "Seat": "seat0",
            "State": "active",
            "Class": "user",
            "User": "1000",
            "Id": "c2",
            "TimestampMonotonic": "100",
        }
        report = {
            "claim": "native-session-bootstrap-only",
            "schema_version": 1,
            "automatic_owner_activation": True,
            "release_support_promotion": False,
            "s17_complete": False,
            "native_authentication_qualified": False,
            "session": session,
            "lock_resource": f"session:lock:{boot}:1000:c2:100:{owner}:1",
            "backlight_absence": result,
            "storage_inventory": {
                "claim": "udisks2-disposable-inventory-only",
                "version": "2.10.1",
                "device_number": 2048,
                "disk_sequence": 4,
                "size_bytes": 67108864,
                "provider_owner": ":1.52",
                "provider_invocation": "a" * 32,
                "replacement_owner": ":1.53",
                "replacement_invocation": "b" * 32,
                "old_owner_gone": True,
                "kernel_usb": True,
                "provider_agrees": True,
                "observer_sha256": "9" * 64,
                "reference_sha256": "7" * 64,
                "reference_cycle": ["absent", "held-before-start", "absent"],
                "device_policy": ["allowed", "denied-existing-readable"],
                "usb_defaults": "automatic",
                "queued_transfer": ["mapped-after-close", "receive-denied"],
                "subject": ":1.51",
                "replacement_subject": ":1.54",
                "login_uid": 1000,
                "login_session": "c2",
                "login_generation": "100",
                "raw_lock_cycle": ["clear", "busy", "clear"],
                "raw_open_cycle": ["quiet", "unlocked-open", "locked", "closed-veto"],
                "foreign_open_cycle": ["quiet", "closed-veto"],
                "inventory_bindings": ["1" * 64, "2" * 64],
                "strict_mount_view": "stack-denied",
                "base_policies_observed": True,
                "pinned_replacement_refused": True,
                "transactions_qualified": False,
            },
        }
        events = [
            {
                "_BOOT_ID": boot.replace("-", ""),
                "_PID": "42",
                "_SYSTEMD_UNIT": "linura-authorityd.service",
                "_SYSTEMD_INVOCATION_ID": "a" * 32,
                "__MONOTONIC_TIMESTAMP": str(200 + i),
                "MESSAGE": "linura-backlight: " + message,
            }
            for i, message in enumerate(
                (
                    "diagnostic refused at caller-session",
                    "challenged worker completed single-use inventory read",
                    "verified original-login empty inventory",
                    "diagnostic refused at worker-connect",
                )
            )
        ]
        for i, index in enumerate((3, 1, 2)):
            events.append(
                {
                    **events[index],
                    "_PID": "43",
                    "_SYSTEMD_INVOCATION_ID": "b" * 32,
                    "__MONOTONIC_TIMESTAMP": str(204 + i),
                }
            )
        bootstrap = "s17-native-bootstrap.json"
        journal = "s21-backlight-events.jsonl"
        binaries = "s21-backlight-images.sha256"
        inputs = {
            bootstrap: json.dumps(report),
            "s21-reference-observer.sha256": "7" * 64 + "  s21-reference-observer\n",
            "s21-storage-observer.sha256": "9" * 64 + "  s21-storage-observer\n",
            journal: "".join(json.dumps(e) + "\n" for e in events),
            binaries: "".join(f"{digest}  {name}\n" for name, digest in images.items()),
        }

        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)

            def verify(files, omit=None):
                artifacts = {}
                for name, content in files.items():
                    data = content.encode()
                    (bundle / name).write_bytes(data)
                    if omit != name:
                        artifacts[name] = {
                            "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                semantic_verifier._verify_native_device_probes(bundle, artifacts)

            verify(inputs)
            for key, value in [
                ("size_bytes", 0),
                ("disk_sequence", True),
                ("device_number", -1),
                ("observer_sha256", "8" * 64),
                ("reference_sha256", "9" * 64),
                ("reference_sha256", "0" * 64),
                ("reference_cycle", ["absent", "absent", "absent"]),
                (
                    "reference_cycle",
                    ["absent", "held-before-start", "held-before-start"],
                ),
                ("device_policy", "exclusive"),
                ("usb_defaults", "closed"),
                ("queued_transfer", ["receive-denied", "mapped-after-close"]),
                ("subject", ":1.52"),
                ("replacement_subject", ":1.51"),
                ("login_uid", True),
                ("login_uid", 1001),
                ("login_session", "c1"),
                ("login_generation", "101"),
                ("raw_lock_cycle", ["clear", "clear", "clear"]),
                ("raw_lock_cycle", ["busy", "clear", "busy"]),
                ("raw_open_cycle", ["quiet", "quiet", "locked", "closed-veto"]),
                ("raw_open_cycle", ["quiet", "unlocked-open", "locked", "quiet"]),
                ("foreign_open_cycle", ["quiet", "quiet"]),
                ("inventory_bindings", ["1" * 64]),
                ("inventory_bindings", ["1" * 64, "1" * 64]),
                ("inventory_bindings", ["0" * 64, "1" * 64]),
                ("inventory_bindings", [True, "1" * 64]),
                ("inventory_bindings", ["1" * 64, "a" * 63]),
                ("strict_mount_view", "stack-approved"),
                ("strict_mount_view", True),
                ("base_policies_observed", 1),
                ("pinned_replacement_refused", False),
                ("transactions_qualified", True),
                ("provider_agrees", False),
                ("old_owner_gone", 1),
                ("replacement_owner", ":1.52"),
                ("replacement_owner", "org.freedesktop.UDisks2"),
                ("provider_invocation", "0" * 32),
                ("replacement_invocation", "a" * 32),
                ("replacement_invocation", "bad"),
                ("provider_owner", "org.freedesktop.UDisks2"),
                ("kernel_usb", False),
                ("unknown", True),
            ]:
                with (
                    self.subTest(key=key),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify(
                        inputs
                        | {
                            bootstrap: json.dumps(
                                report
                                | {
                                    "storage_inventory": report["storage_inventory"]
                                    | {key: value}
                                }
                            )
                        }
                    )
            for name in inputs:
                with self.assertRaises(semantic_verifier.VerificationError):
                    verify(inputs, omit=name)
            for field, malformed in (
                ("lock_resource", None),
                ("lock_resource", f"session:lock:{boot}:1000:c2:100:{owner}:{2**64}"),
                ("schema_version", True),
                ("automatic_owner_activation", False),
            ):
                with (
                    self.subTest(field=field),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify(
                        {**inputs, bootstrap: json.dumps({**report, field: malformed})}
                    )
            # Even rehashing a changed artifact cannot promote an incomplete probe.
            for field, value in result.items():
                changed = {
                    **report,
                    "backlight_absence": {
                        **result,
                        field: 1 if value is True else True,
                    },
                }
                with (
                    self.subTest(field=field),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify({**inputs, bootstrap: json.dumps(changed)})
            for field, value in (
                ("User", "1001"),
                ("Id", "c3"),
                ("TimestampMonotonic", "101"),
                ("Remote", "yes"),
                ("LockedHint", "yes"),
            ):
                changed = {**report, "session": {**session, field: value}}
                with (
                    self.subTest(field=field),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify({**inputs, bootstrap: json.dumps(changed)})
            for field, value in (
                ("_BOOT_ID", "3" * 32),
                ("_PID", "43"),
                ("_SYSTEMD_INVOCATION_ID", "b" * 32),
                ("_SYSTEMD_UNIT", "other.service"),
                ("__MONOTONIC_TIMESTAMP", "1"),
                ("__MONOTONIC_TIMESTAMP", None),
                ("__MONOTONIC_TIMESTAMP", str(2**64)),
            ):
                changed = [*events[:2], {**events[2], field: value}, *events[3:]]
                with (
                    self.subTest(field=field),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify(
                        {
                            **inputs,
                            journal: "".join(json.dumps(e) + "\n" for e in changed),
                        }
                    )
            for name, bad in (
                (
                    bootstrap,
                    inputs[bootstrap].replace(
                        '{"claim":', '{"claim":"other","claim":', 1
                    ),
                ),
                (bootstrap, inputs[bootstrap] + " " * 65536),
                (journal, inputs[journal] + json.dumps(events[-1])),
                (journal, "\n".join(inputs[journal].splitlines()[:-1])),
                (journal, "\n".join(reversed(inputs[journal].splitlines()))),
                (binaries, inputs[binaries].replace("c" * 64, "d" * 64)),
                (binaries, inputs[binaries] + inputs[binaries]),
            ):
                with (
                    self.subTest(name=name),
                    self.assertRaises(semantic_verifier.VerificationError),
                ):
                    verify({**inputs, name: bad})

    def test_v010_producer_acceleration_cannot_disagree_with_qualified_guest(self):
        primary = {
            "repository": "linura-org/linura",
            "source_sha": "a" * 40,
            "schema_version": 1,
            "result": "passed",
            "claim": "development-runtime-evidence-only",
            "target_profile": "arch-hyprland-v1",
            "base_image": {"sha256": "b" * 64},
        }
        for field, path in (
            ("runtime_contract", "contracts/v010-shell-runtime-qualification.toml"),
            ("substrate_contract", "contracts/v010-shell-runtime-substrate.toml"),
            (
                "workstation_acceptance_contract",
                "contracts/v010-workstation-acceptance.toml",
            ),
        ):
            primary[field] = {
                "path": path,
                "sha256": hashlib.sha256((ROOT / path).read_bytes()).hexdigest(),
            }
        subject = {
            "kind": "virtual-machine",
            "architecture": "x86_64",
            "virtualization": "kvm",
            "acceleration": "kvm",
            "distribution_id": "arch",
            "distribution_version": "rolling",
            "image_digests": {"base_image_sha256": "b" * 64},
        }
        envelope = {
            "source": {"commit_sha": "a" * 40},
            "execution_subject": subject,
        }
        with tempfile.TemporaryDirectory() as directory:
            for producer, observed in ((None, "kvm"), ("tcg", "kvm"), ("kvm", "tcg")):
                candidate = primary | {"virtualization": {"acceleration": producer}}
                context = envelope | {
                    "execution_subject": subject | {"acceleration": observed}
                }
                with (
                    self.subTest(producer=producer, observed=observed),
                    self.assertRaisesRegex(
                        semantic_verifier.VerificationError, "acceleration"
                    ),
                ):
                    semantic_verifier._verify_v010(
                        ROOT, Path(directory), candidate, context
                    )

    def _v07_bundle(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        source_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        envelope = envelopes.create_envelope(
            root=ROOT,
            lane_id="v07-library",
            source_sha=source_sha,
            digests={},
            observations={},
            verified_cache_specs=[],
            environment=RUNNER_ENV,
        )
        envelopes.write_envelope(
            directory / "qualification-execution-envelope.json", envelope
        )
        roundtrip = "a" * 64
        crash = (
            "passed: child was SIGKILLed after the uncommitted history write and before "
            "projection/operation commit; reopen exposed only the old complete state, then an "
            "exact retry committed/replayed the new complete state"
        )
        (directory / "portable-roundtrip.sha256").write_text(
            roundtrip + "\n", encoding="utf-8"
        )
        (directory / "process-crash-atomicity.txt").write_text(
            crash + "\n", encoding="utf-8"
        )
        cargo_logs = {
            "library-unit-tests.txt": (
                "Running unittests src/lib.rs (target/debug/deps/linura_library-deadbeef)\n"
            ),
            "v07-qualification-tests.txt": (
                "Running tests/v07_qualification.rs "
                "(target/debug/deps/v07_qualification-deadbeef)\n"
            ),
            "sdk-tests.txt": (
                "Running unittests src/lib.rs (target/debug/deps/linura_sdk-deadbeef)\n"
            ),
        }
        cargo_result = (
            "running 1 test\n"
            "test reviewed_semantic_witness ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
            "finished in 0.00s\n"
        )
        for filename, runner in cargo_logs.items():
            (directory / filename).write_text(runner + cargo_result, encoding="utf-8")
        scenarios = [
            {"name": f"reviewed-v07-scenario-{index:02d}", "result": "passed"}
            for index in range(1, 24)
        ]
        (directory / "qualification.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "repository": "linura-org/linura",
                    "source_sha": source_sha,
                    "result": "passed",
                    "portable_roundtrip_sha256": roundtrip,
                    "database_integrity_after_restart_recovery": "ok",
                    "process_crash_atomicity": crash,
                    "imported_approval_or_executor_authority": False,
                    "qualified_scenarios": scenarios,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return envelope

    def test_validator_is_standalone_and_integrations_are_complete(self):
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/qualification_evidence.py"),
                "--root",
                str(ROOT),
                "validate",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["ready"])
        self.assertEqual(payload["schema_version"], 3)

    def test_contract_classifies_every_execution_lane_exactly_once(self):
        contract = evidence.load_contract(ROOT)
        envelope_contract = envelopes.load_contract(ROOT)
        lanes = {lane["id"] for lane in envelope_contract["lane"]}
        profiled = {profile["lane_id"] for profile in contract["profile"]}
        non_evidence = set(contract["non_evidence_lanes"])
        self.assertEqual(profiled | non_evidence, lanes)
        self.assertTrue(profiled.isdisjoint(non_evidence))
        self.assertIn("trusted-release-proof", non_evidence)
        self.assertIn("v010-maintained-hardware", non_evidence)

    def test_admission_binds_exact_reviewed_artifact_set(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            envelope = self._v07_bundle(directory)
            verifier = evidence.attest(
                root=ROOT,
                lane_id="v07-library",
                bundle=directory,
                output=directory / "verifier-result.json",
            )
            binding = evidence.bind(
                root=ROOT,
                lane_id="v07-library",
                bundle=directory,
                verifier_path=directory / "verifier-result.json",
                output=directory / "evidence-binding.json",
            )
            verified = evidence.verify_binding(
                ROOT, directory / "evidence-binding.json"
            )
            self.assertEqual(binding["binding_sha256"], verified["binding_sha256"])
            self.assertEqual(
                verifier["artifact_set_sha256"],
                binding["artifact_set_sha256"],
            )
            self.assertEqual(
                binding["execution_envelope"]["sha256"],
                envelope["envelope_sha256"],
            )
            self.assertTrue(verifier["independent"])
            self.assertTrue(verifier["verification"]["environment_verified"])
            self.assertEqual(
                verifier["verification"]["adapter"],
                "v07-library-semantic-v1",
            )
            self.assertTrue(verifier["verification"]["verified_claims"])
            self.assertEqual(
                {item["role"] for item in binding["artifacts"] if item["required"]},
                {
                    "result",
                    "portable_roundtrip_digest",
                    "process_crash_atomicity",
                    "library_unit_transcript",
                    "qualification_matrix_transcript",
                    "sdk_transcript",
                },
            )

    def test_artifact_substitution_after_verification_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            evidence.attest(
                root=ROOT,
                lane_id="v07-library",
                bundle=directory,
                output=directory / "verifier-result.json",
            )
            (directory / "process-crash-atomicity.txt").write_text(
                "substituted\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(
                evidence.EvidenceError, "artifact-set mismatch"
            ):
                evidence.bind(
                    root=ROOT,
                    lane_id="v07-library",
                    bundle=directory,
                    verifier_path=directory / "verifier-result.json",
                    output=directory / "evidence-binding.json",
                )

    def test_auxiliary_retained_files_are_bound_without_becoming_claims(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            auxiliary = directory / "diagnostic.log"
            auxiliary.write_text("diagnostic\n", encoding="utf-8")
            evidence.attest(
                root=ROOT,
                lane_id="v07-library",
                bundle=directory,
                output=directory / "verifier-result.json",
            )
            binding = evidence.bind(
                root=ROOT,
                lane_id="v07-library",
                bundle=directory,
                verifier_path=directory / "verifier-result.json",
                output=directory / "evidence-binding.json",
            )
            entry = next(
                item
                for item in binding["artifacts"]
                if item["path"] == "diagnostic.log"
            )
            self.assertEqual(entry["role"], "retained-auxiliary")
            self.assertFalse(entry["required"])
            auxiliary.write_text("substituted\n", encoding="utf-8")
            with self.assertRaises(evidence.EvidenceError):
                evidence.verify_binding(ROOT, directory / "evidence-binding.json")

    def test_missing_required_artifact_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            (directory / "portable-roundtrip.sha256").unlink()
            with self.assertRaisesRegex(evidence.EvidenceError, "missing or unsafe"):
                evidence.attest(
                    root=ROOT,
                    lane_id="v07-library",
                    bundle=directory,
                    output=directory / "verifier-result.json",
                )

    def test_unreviewed_primary_claim_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            payload = json.loads(
                (directory / "qualification.json").read_text(encoding="utf-8")
            )
            payload["database_integrity_after_restart_recovery"] = "unknown"
            (directory / "qualification.json").write_text(
                json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(
                evidence.EvidenceError, "reviewed claim mismatch"
            ):
                evidence.attest(
                    root=ROOT,
                    lane_id="v07-library",
                    bundle=directory,
                    output=directory / "verifier-result.json",
                )

    def test_reviewed_test_and_contract_ids_are_authoritative(self):
        contract = evidence.load_contract(ROOT)
        for profile in contract["profile"]:
            with self.subTest(profile=profile["id"]):
                self.assertTrue(profile["test_ids"])
                self.assertTrue(profile["contract_ids"])
                self.assertEqual(
                    len(profile["test_ids"]), len(set(profile["test_ids"]))
                )
                self.assertEqual(
                    len(profile["contract_ids"]),
                    len(set(profile["contract_ids"])),
                )

    def test_verifier_provenance_is_repository_bound(self):
        contract = evidence.load_contract(ROOT)
        profile = evidence.profile_for_lane(contract, "v07-library")
        provenance = evidence._verifier_provenance(ROOT, contract, profile)
        self.assertEqual(provenance["adapter"], "v07-library-semantic-v1")
        self.assertEqual(
            provenance["semantic_verifier"]["path"],
            "tools/qualification_evidence_verifiers.py",
        )
        self.assertRegex(provenance["semantic_verifier"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            provenance["binder"]["path"], "tools/qualification_evidence.py"
        )
        self.assertRegex(provenance["binder"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(provenance["contract_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            provenance["admission_action"],
            ".github/actions/qualification-evidence/action.yml",
        )
        self.assertRegex(provenance["admission_action_sha256"], r"^[0-9a-f]{64}$")

    def test_repository_artifact_digest_accepts_cargo_hardlinks_but_binds_exact_bytes(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release = root / "target" / "release"
            deps = release / "deps"
            deps.mkdir(parents=True)
            binary = release / "linura-authorityd"
            alias = deps / "linura-authorityd-hardlink"
            payload = b"reviewed-cargo-output\n"
            binary.write_bytes(payload)
            os.link(binary, alias)
            self.assertGreater(binary.stat().st_nlink, 1)
            record = {
                "path": binary.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
            }
            semantic_verifier._artifact_digest_record(
                root, record, "cargo-style hardlinked output"
            )
            tampered = dict(record)
            tampered["sha256"] = "0" * 64
            with self.assertRaisesRegex(
                semantic_verifier.VerificationError,
                "repository digest mismatch",
            ):
                semantic_verifier._artifact_digest_record(
                    root, tampered, "cargo-style hardlinked output"
                )

    def test_generated_build_outputs_are_retained_and_reverified(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "source"
            root.mkdir()
            bundle = base / "evidence"
            bundle.mkdir()
            build = base / "build"
            build.mkdir()
            source_file = root / "protocol.xml"
            source_file.write_bytes(b"pinned-source")
            binary = build / "linura-executor"
            binary.write_bytes(b"exact-build-output")
            os.link(binary, build / "cargo-hardlink")
            records = build_artifacts.bind_artifacts(
                root,
                bundle,
                {"protocol": source_file, "executor": binary},
                {"executor": "qualified-executor.bin"},
            )
            self.assertEqual(records["protocol"]["path"], "protocol.xml")
            self.assertEqual(
                records["executor"]["path"], "retained:qualified-executor.bin"
            )
            retained = bundle / "qualified-executor.bin"
            self.assertEqual(retained.read_bytes(), binary.read_bytes())
            self.assertEqual(retained.stat().st_mode & 0o777, 0o600)
            semantic_verifier._artifact_digest_record(
                root,
                records["executor"],
                "retained executor",
                bundle=bundle,
                expected_path="retained:qualified-executor.bin",
            )
            with self.assertRaises(FileExistsError):
                build_artifacts.bind_artifacts(
                    root,
                    bundle,
                    {"executor": binary},
                    {"executor": "qualified-executor.bin"},
                )
            with self.assertRaisesRegex(
                semantic_verifier.VerificationError,
                "retained artifact was not explicitly authorized",
            ):
                semantic_verifier._artifact_digest_record(
                    root, records["executor"], "executor"
                )
            changed = dict(records["executor"])
            changed["sha256"] = "0" * 64
            with self.assertRaisesRegex(
                semantic_verifier.VerificationError, "retained digest mismatch"
            ):
                semantic_verifier._artifact_digest_record(
                    root,
                    changed,
                    "executor",
                    bundle=bundle,
                    expected_path="retained:qualified-executor.bin",
                )
            with self.assertRaisesRegex(
                semantic_verifier.VerificationError, "artifact path mismatch"
            ):
                semantic_verifier._artifact_digest_record(
                    root,
                    records["executor"],
                    "executor",
                    bundle=bundle,
                    expected_path="retained:unrelated.bin",
                )
            retained.unlink()
            retained.symlink_to(binary)
            with self.assertRaises(semantic_verifier.VerificationError):
                semantic_verifier._artifact_digest_record(
                    root,
                    records["executor"],
                    "executor",
                    bundle=bundle,
                    expected_path="retained:qualified-executor.bin",
                )

    def test_generated_artifact_copy_rejects_external_or_symlink_source(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "source"
            source.mkdir()
            bundle = base / "evidence"
            bundle.mkdir()
            external = base / "external"
            external.write_bytes(b"not a repository file")
            with self.assertRaises(ValueError):
                build_artifacts.bind_artifacts(source, bundle, {"source": external}, {})
            symlink = base / "binary"
            symlink.symlink_to(external)
            with self.assertRaises(OSError):
                build_artifacts.bind_artifacts(
                    source, bundle, {"binary": symlink}, {"binary": "copy.bin"}
                )
            self.assertFalse((bundle / "copy.bin").exists())
            fifo = base / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                build_artifacts.bind_artifacts(
                    source, bundle, {"binary": fifo}, {"binary": "fifo.bin"}
                )
            self.assertFalse((bundle / "fifo.bin").exists())

    def test_trusted_release_separates_preseal_and_prepared_v010_source_roots(self):
        workflow = (ROOT / ".github/workflows/trusted-release-proof.yml").read_text(
            encoding="utf-8"
        )
        self.assertTrue(evidence._trusted_release_has_split_v010_source_roots(workflow))
        self.assertFalse(
            evidence._trusted_release_has_split_v010_source_roots(
                workflow.replace(
                    '"$V010_QUALIFICATION_SOURCE_ROOT" "$QUALIFICATION_SOURCE_SHA"',
                    '"$V010_QUALIFICATION_SOURCE_ROOT" "$SOURCE_SHA"',
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._trusted_release_has_split_v010_source_roots(
                workflow.replace(
                    '--root "$V010_QUALIFICATION_SOURCE_ROOT" verify --structural-only',
                    '--root "$V010_PREPARED_SOURCE_ROOT" verify --structural-only',
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._trusted_release_has_split_v010_source_roots(
                workflow.replace(
                    "git -C \"$V010_QUALIFICATION_SOURCE_ROOT\" rev-parse 'HEAD^{tree}'",
                    'git -C "$V010_QUALIFICATION_SOURCE_ROOT" rev-parse HEAD',
                    1,
                )
            )
        )

    def test_self_declared_pass_without_semantic_witness_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            for filename in (
                "library-unit-tests.txt",
                "v07-qualification-tests.txt",
                "sdk-tests.txt",
            ):
                (directory / filename).write_text("ok\n", encoding="utf-8")
            with self.assertRaisesRegex(
                evidence.EvidenceError, "semantic evidence verification failed"
            ):
                evidence.attest(
                    root=ROOT,
                    lane_id="v07-library",
                    bundle=directory,
                    output=directory / "verifier-result.json",
                )

    def test_sealed_archive_is_exact_and_original_mutation_cannot_change_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "bundle"
            self._v07_bundle(bundle)
            evidence.attest(
                root=ROOT,
                lane_id="v07-library",
                bundle=bundle,
                output=bundle / "verifier-result.json",
            )
            binding = evidence.bind(
                root=ROOT,
                lane_id="v07-library",
                bundle=bundle,
                verifier_path=bundle / "verifier-result.json",
                output=bundle / "evidence-binding.json",
            )
            archive = root / "qualification-evidence.tar"
            archive_sha, binding_sha = evidence.seal_bundle(
                ROOT, bundle, bundle / "evidence-binding.json", archive
            )
            self.assertRegex(archive_sha, r"^[0-9a-f]{64}$")
            self.assertEqual(binding_sha, binding["binding_sha256"])
            sealed_bytes = archive.read_bytes()

            (bundle / "process-crash-atomicity.txt").write_text(
                "late mutable write\n", encoding="utf-8"
            )
            self.assertEqual(archive.read_bytes(), sealed_bytes)

            unsealed = root / "unsealed"
            unsealed_archive_sha, unsealed_binding_sha = evidence.unseal_archive(
                ROOT, archive, unsealed, semantic=True
            )
            self.assertEqual(unsealed_archive_sha, archive_sha)
            self.assertEqual(unsealed_binding_sha, binding_sha)
            self.assertEqual(
                (unsealed / "process-crash-atomicity.txt").read_text(encoding="utf-8"),
                (
                    "passed: child was SIGKILLed after the uncommitted history write and "
                    "before projection/operation commit; reopen exposed only the old complete "
                    "state, then an exact retry committed/replayed the new complete state\n"
                ),
            )

    def test_integration_validation_is_action_scoped_and_seals_before_upload(self):
        valid = """
jobs:
  proof:
    steps:
      - name: Bind execution
        uses: ./.github/actions/qualification-envelope
        with:
          lane: v07-library
      - name: Admit and upload sealed evidence
        uses: ./.github/actions/qualification-evidence
        with:
          lane: v07-library
          artifact-root: ${{ env.ARTIFACT_DIR }}
          artifact-name: linura-v07-library-example
      - name: Upload unqualified diagnostics
        if: failure()
        uses: actions/upload-artifact@deadbeef
        with:
          name: linura-v07-library-example-unqualified-diagnostics
          path: ${{ env.ARTIFACT_DIR }}
"""
        self.assertTrue(evidence._ordered_evidence_admission(valid, "v07-library"))
        self.assertFalse(
            evidence._ordered_evidence_admission(
                valid.replace(
                    "      - name: Admit and upload sealed evidence\n"
                    "        uses: ./.github/actions/qualification-evidence\n",
                    "      - name: Admit and upload sealed evidence\n"
                    "        if: always()\n"
                    "        uses: ./.github/actions/qualification-evidence\n",
                    1,
                ),
                "v07-library",
            )
        )
        self.assertFalse(
            evidence._ordered_evidence_admission(
                valid.replace("artifact-name: linura-v07-library-example", "", 1),
                "v07-library",
            )
        )
        self.assertFalse(
            evidence._ordered_evidence_admission(
                valid.replace(
                    "      - name: Upload unqualified diagnostics\n"
                    "        if: failure()\n",
                    "      - name: Upload accepted mutable directory\n",
                ),
                "v07-library",
            )
        )
        conditional_envelope = valid.replace(
            "      - name: Bind execution\n"
            "        uses: ./.github/actions/qualification-envelope\n",
            "      - name: Bind execution\n"
            "        if: always()\n"
            "        uses: ./.github/actions/qualification-envelope\n",
            1,
        )
        self.assertFalse(
            evidence._ordered_evidence_admission(conditional_envelope, "v07-library")
        )
        cross_job = valid.replace(
            "      - name: Admit and upload sealed evidence",
            "  other:\n    steps:\n      - name: Admit and upload sealed evidence",
            1,
        )
        self.assertFalse(evidence._ordered_evidence_admission(cross_job, "v07-library"))
        accepted_before = valid.replace(
            "      - name: Bind execution\n",
            "      - name: Upload accepted mutable evidence\n"
            "        uses: actions/upload-artifact@deadbeef\n"
            "        with:\n"
            "          name: linura-v07-library-example\n"
            "          path: ${{ env.ARTIFACT_DIR }}\n"
            "      - name: Bind execution\n",
            1,
        )
        self.assertFalse(
            evidence._ordered_evidence_admission(accepted_before, "v07-library")
        )
        disguised_failure = valid.replace(
            "name: linura-v07-library-example-unqualified-diagnostics",
            "name: linura-v07-library-example",
            1,
        )
        self.assertFalse(
            evidence._ordered_evidence_admission(disguised_failure, "v07-library")
        )

    def test_composite_admission_upload_is_structurally_sealed_and_success_gated(self):
        action = (ROOT / ".github/actions/qualification-evidence/action.yml").read_text(
            encoding="utf-8"
        )
        self.assertTrue(evidence._admission_action_has_sealed_upload(action))
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "path: ${{ steps.seal.outputs.archive }}",
                    "path: ${{ inputs.artifact-root }}",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "    - id: upload\n"
                    "      name: Upload exact sealed qualification evidence\n",
                    "    - name: Mutate sealed object after verification\n"
                    "      shell: bash\n"
                    '      run: echo drift >> "$RUNNER_TEMP/qualification-evidence.tar"\n\n'
                    "    - id: upload\n"
                    "      name: Upload exact sealed qualification evidence\n",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "    - id: seal\n"
                    "      name: Deterministically seal the exact verified bundle\n",
                    "    - id: seal\n"
                    "      name: Deterministically seal the exact verified bundle\n"
                    "      if: always()\n",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "      with:\n        name: ${{ inputs.artifact-name }}",
                    "      if: always()\n"
                    "      with:\n"
                    "        name: ${{ inputs.artifact-name }}",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "name: Read back stored sealed qualification evidence",
                    "name: Removed readback",
                    1,
                ).replace(
                    "uses: actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1",
                    "run: true",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    'test "$actual" = "$LINURA_EXPECTED_ARCHIVE_SHA256"',
                    'test -n "$actual"',
                    1,
                )
            )
        )

        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "if: ${{ steps.readback-1.outcome != 'success' }}",
                    "if: always()",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "    - id: readback-3\n",
                    "    - id: readback-3\n      continue-on-error: true\n",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace("        sleep 4\n", "        true\n", 1)
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "artifact-ids: ${{ steps.upload.outputs.artifact-id }}",
                    "name: ${{ inputs.artifact-name }}",
                    1,
                )
            )
        )
        self.assertFalse(
            evidence._admission_action_has_sealed_upload(
                action.replace(
                    "artifact-ids: ${{ steps.upload.outputs.artifact-id }}",
                    "artifact-ids: 12345",
                    1,
                )
            )
        )

    def test_nested_reserved_control_filename_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            nested = directory / "nested"
            nested.mkdir()
            (nested / "verifier-result.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(
                evidence.EvidenceError, "reserved control filename"
            ):
                evidence.attest(
                    root=ROOT,
                    lane_id="v07-library",
                    bundle=directory,
                    output=directory / "verifier-result.json",
                )

    def test_hardlinked_retained_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self._v07_bundle(directory)
            artifact = directory / "process-crash-atomicity.txt"
            alias = directory.parent / f"{directory.name}-evidence-alias.txt"
            try:
                os.link(artifact, alias)
                with self.assertRaisesRegex(evidence.EvidenceError, "single link"):
                    evidence.attest(
                        root=ROOT,
                        lane_id="v07-library",
                        bundle=directory,
                        output=directory / "verifier-result.json",
                    )
            finally:
                alias.unlink(missing_ok=True)

    def test_visual_profile_binds_reviewed_observation_identity_and_full_core_inventory(
        self,
    ):
        contract = evidence.load_contract(ROOT)
        profile = evidence.profile_for_lane(contract, "v010-shell-runtime")
        self.assertTrue(profile["require_observation_identity"])
        self.assertIn(
            "workstation_recording.sha256", profile["observation_identity_fields"]
        )
        self.assertIn(
            "release_support_promotion=false", profile["required_json_values"]
        )
        filenames = {item["filename"] for item in profile["artifact"]}
        for required in (
            "cases.tsv",
            "prepared-substrate-manifest.json",
            "native-keyboard.sha256",
            "workstation-runtime.mkv",
            "workstation-runtime.metadata.json",
            "workstation-runtime.sha256",
        ):
            self.assertIn(required, filenames)

    def test_v04_machine_profiles_require_semantic_witness_bytes(self):
        contract = evidence.load_contract(ROOT)
        durability = evidence.profile_for_lane(contract, "v04-durability")
        durability_files = {item["filename"] for item in durability["artifact"]}
        self.assertIn("v04-fault-probe.bin", durability_files)
        self.assertIn("durability-verifier.log", durability_files)

        enospc = evidence.profile_for_lane(contract, "v04-enospc")
        enospc_files = {item["filename"] for item in enospc["artifact"]}
        self.assertIn("enospc-qualification.log", enospc_files)
        self.assertIn("enospc-verifier.log", enospc_files)

    def test_v06_evidence_requires_full_and_original_matrix_results(self):
        contract = evidence.load_contract(ROOT)
        profile = evidence.profile_for_lane(contract, "v06-managed-lifecycle")
        required = {item["filename"] for item in profile["artifact"]}
        self.assertIn("v06-matrix.log", required)
        self.assertIn("v06-legacy-matrix.log", required)
        self.assertIn("v06-concurrent-matrix.log", required)
        self.assertEqual(
            profile["verifier_adapter"], "v06-managed-lifecycle-semantic-v2"
        )
        self.assertIn("v06-native-session.log", required)
        workflow = (ROOT / ".github/workflows/v06-managed-lifecycle-vm.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('"fault_matrix": {\n                  "cases": 11,', workflow)
        self.assertIn(
            '"expanded_fault_matrix": {\n                  "cases": 78,', workflow
        )

        self.assertIn(
            '"fault_matrix_inventory": root / "tests/acceptance/v06/fault-matrix.txt"',
            workflow,
        )
        inventory = semantic_verifier._v06_matrix_inventory(ROOT)
        for count, filtered in ((78, 0), (11, 67)):
            expected = (
                inventory
                if count == 78
                else tuple(
                    name
                    for name in inventory
                    if not name.startswith(("s17_managed_", "s21_managed_"))
                )
            )
            with self.subTest(count=count, filtered=filtered):
                good = (
                    f"running {count} tests\n"
                    + "".join(f"test {name} ... ok\n" for name in expected)
                    + f"test result: ok. {count} passed; 0 failed; 0 ignored; "
                    f"0 measured; {filtered} filtered out; finished in 0.01s\n"
                )
                semantic_verifier._require_v06_matrix_result(
                    good,
                    count,
                    "v0.6 matrix",
                    filtered_out=filtered,
                    expected_tests=expected,
                )
                rejected = [
                    good.replace(f"running {count} tests", "running 1 test"),
                    good.replace(f"{count} passed", f"{count - 1} passed"),
                    good.replace("0 failed;", "1 failed;"),
                    good.replace("0 ignored;", "1 ignored;"),
                    good.replace(
                        f"{filtered} filtered out;", f"{filtered + 1} filtered out;"
                    ),
                    good + "test result: ok. 1 passed; 0 failed; 0 ignored; "
                    "0 measured; 0 filtered out; finished in 0.01s\n",
                    good.replace("test result: ok.", "test result: FAILED."),
                    good + "\nFAILED\n",
                    good.replace(f"test {expected[0]} ... ok\n", ""),
                    good.replace(expected[0], "substituted_case"),
                    good + f"test {expected[0]} ... ok\n",
                    good.replace(expected[0], expected[1]),
                    good.replace(
                        f"test {expected[0]} ... ok",
                        f"test {expected[0]} ... diagnostic before result\nok",
                    ),
                    good.replace(
                        f"test {expected[0]} ... ok", f"test {expected[0]} ... ignored"
                    ),
                ]
                for invalid in rejected:
                    with self.subTest(invalid=invalid):
                        with self.assertRaises(semantic_verifier.VerificationError):
                            semantic_verifier._require_v06_matrix_result(
                                invalid,
                                count,
                                "v0.6 matrix",
                                filtered_out=filtered,
                                expected_tests=expected,
                            )

    def test_v06_concurrent_matrix_requires_all_cases_and_exact_worker_configuration(
        self,
    ):
        inventory = semantic_verifier._v06_matrix_inventory(ROOT)
        transcript = (
            "running 78 tests\n"
            + "".join(f"test {name} ... ok\n" for name in reversed(inventory))
            + "test result: ok. 78 passed; 0 failed; 0 ignored; "
            "0 measured; 0 filtered out; finished in 1.00s\n"
        )
        metadata = {"cases": 78, "test_threads": 2, "includes_original_cases": 11}
        semantic_verifier._require_v06_concurrent_matrix(ROOT, transcript, metadata)
        for value in (
            None,
            {},
            metadata | {"test_threads": 1},
            metadata | {"test_threads": 0},
            metadata | {"test_threads": "2"},
            metadata | {"test_threads": 2.0},
            metadata | {"test_threads": True},
            metadata | {"cases": 78.0},
            metadata | {"includes_original_cases": 11.0},
            metadata | {"cases": 76},
            metadata | {"cases": 77},
            metadata | {"cases": 79},
            metadata | {"includes_original_cases": 10},
            metadata | {"unreviewed": True},
        ):
            with (
                self.subTest(metadata=value),
                self.assertRaises(semantic_verifier.VerificationError),
            ):
                semantic_verifier._require_v06_concurrent_matrix(
                    ROOT, transcript, value
                )
        for invalid in (
            transcript.replace("78 passed", "76 passed"),
            transcript.replace("78 passed", "77 passed"),
            transcript.replace("78 passed", "79 passed"),
            transcript.replace("0 ignored", "1 ignored"),
            transcript.replace("0 filtered out", "1 filtered out"),
            transcript.replace(f"test {inventory[0]} ... ok\n", ""),
            transcript.replace(inventory[0], inventory[1]),
            transcript + "FAILED\n",
            "",
        ):
            with (
                self.subTest(transcript=invalid),
                self.assertRaises(semantic_verifier.VerificationError),
            ):
                semantic_verifier._require_v06_concurrent_matrix(
                    ROOT, invalid, metadata
                )

    def test_v06_matrix_inventory_rejects_ambiguous_or_changed_sets(self):
        inventory = ROOT / "tests/acceptance/v06/fault-matrix.txt"
        good = inventory.read_bytes()
        lines = good.splitlines(keepends=True)
        invalid = (
            b"".join(line for line in lines if b"::native_handoff::" not in line),
            b"".join(lines[:-1]),
            good + lines[-1],
            b"".join([lines[0], lines[0], *lines[2:]]),
            b"".join(reversed(lines)),
            good.replace(b"\n", b"\r\n"),
            good.rstrip(b"\n"),
            b"x" * (16 * 1024 + 1),
            good.replace(b"s17_managed_", b"unreviewed_"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "tests/acceptance/v06/fault-matrix.txt"
            target.parent.mkdir(parents=True)
            target.write_bytes(good)
            self.assertEqual(len(semantic_verifier._v06_matrix_inventory(root)), 78)
            for data in invalid:
                with self.subTest(data=data[:100]):
                    target.write_bytes(data)
                    with self.assertRaises(semantic_verifier.VerificationError):
                        semantic_verifier._v06_matrix_inventory(root)

    def test_v06_original_read_requires_both_transport_and_runtime_proofs(self):
        parsed = "native-display-original-same-account-malformed-scope"
        denied = "native-display-original-same-account-not-control-denied"
        failure = "Error org.freedesktop.DBus.Error.Failed: original display protection unavailable; no retry"
        refusal = "Error org.freedesktop.DBus.Error.AccessDenied: Access denied"

        def quoted(text):
            return text.replace(" ", "\\ ").replace(";", "\\;")

        good = (
            f"{parsed}-rc=1\n{parsed}-output={quoted(failure)}\n"
            f"{denied}-rc=1\n{denied}-output={quoted(refusal)}\n"
        )
        semantic_verifier._require_v06_original_read_admission(good)
        for bad in (
            good.replace(quoted(failure), quoted(refusal)),
            good.replace(quoted(refusal), quoted(failure)),
            good.replace(f"{parsed}-rc=1", f"{parsed}-rc=0"),
            good.replace(f"{denied}-rc=1", f"{denied}-rc=0"),
            good.replace(f"{parsed}-output={quoted(failure)}\n", ""),
            good + f"{denied}-rc=1\n",
            good + f"{parsed}-output={quoted(failure)}\n",
            good.replace("no\\ retry", "unknown"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(semantic_verifier.VerificationError):
                    semantic_verifier._require_v06_original_read_admission(bad)

    def test_non_evidence_lanes_cannot_self_promote(self):
        contract = evidence.load_contract(ROOT)
        for lane in contract["non_evidence_lanes"]:
            with self.subTest(lane=lane):
                with self.assertRaisesRegex(
                    evidence.EvidenceError, "not evidence-bearing"
                ):
                    evidence.profile_for_lane(contract, lane)


if __name__ == "__main__":
    unittest.main()
