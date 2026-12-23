"""Rebind verified GitHub compositor build bytes for a focused S21 diagnostic."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from tools import hyprland_display_candidate as candidate
from tools import s21_development as development
from tools.qualification_development import ROOT, write_json

WORKFLOW = ".github/workflows/v010-shell-runtime-qualification.yml"
BUILD_JOB = "exact-source pinned Hyprland display build"
BUILD_STEP = "Build exact-source display integration with pinned Arch SDK"
FILES = candidate.FILES | {candidate.MANIFEST: 65536}
ARCHIVE_LIMIT = sum(FILES.values()) + 1024 * 1024


def github(*args: str) -> dict:
    output = subprocess.run(
        ["gh", "api", *args], check=True, capture_output=True, timeout=30
    ).stdout
    if len(output) > 1024 * 1024:
        raise ValueError("GitHub metadata exceeds its bound")
    result = json.loads(output)
    if not isinstance(result, dict):
        raise ValueError("GitHub metadata has an invalid shape")
    return result


def resolve_origin(repository: str, run_id: int) -> tuple[str, int, str]:
    api = f"repos/{repository}/actions/runs/{run_id}"
    run = github(api)
    origin = run["head_sha"]
    attempt = run["run_attempt"]
    if (
        run["id"] != run_id
        or run["path"] != WORKFLOW
        or run["status"] != "completed"
        or run["head_repository"]["full_name"] != repository
        or not re.fullmatch(r"[0-9a-f]{40}", origin)
        or type(attempt) is not int
        or attempt < 1
    ):
        raise ValueError(
            "diagnostic origin is outside the completed repository workflow"
        )
    jobs = github(f"{api}/attempts/{attempt}/jobs?per_page=100")
    builds = [job for job in jobs["jobs"] if job["name"] == BUILD_JOB]
    if (
        len(jobs["jobs"]) != jobs["total_count"]
        or len(builds) != 1
        or builds[0]["head_sha"] != origin
        or builds[0]["conclusion"] != "success"
        or [
            step["conclusion"]
            for step in builds[0]["steps"]
            if step["name"] == BUILD_STEP
        ]
        != ["success"]
    ):
        raise ValueError(
            "diagnostic origin did not build the compositor in this attempt"
        )
    return origin, attempt, api


def download(repository: str, api: str, name: str, destination: Path) -> str:
    inventory = github(f"{api}/artifacts?name={name}&per_page=2")
    if inventory["total_count"] != 1 or len(inventory["artifacts"]) != 1:
        raise ValueError("diagnostic origin artifact is absent or ambiguous")
    artifact = inventory["artifacts"][0]
    digest = artifact["digest"]
    size = artifact["size_in_bytes"]
    artifact_id = artifact["id"]
    if (
        artifact["name"] != name
        or artifact["expired"] is not False
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        or type(size) is not int
        or not 0 < size <= ARCHIVE_LIMIT
        or type(artifact_id) is not int
        or artifact_id < 1
    ):
        raise ValueError("diagnostic origin artifact metadata is invalid")
    with destination.open("xb") as output:
        subprocess.run(
            [
                "prlimit",
                f"--fsize={size}:{size}",
                "--",
                "gh",
                "api",
                f"repos/{repository}/actions/artifacts/{artifact_id}/zip",
            ],
            check=True,
            stdout=output,
            stderr=subprocess.PIPE,
            timeout=180,
        )
    if destination.stat().st_size != size:
        raise ValueError("diagnostic origin artifact size differs")
    with destination.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest[7:]:
            raise ValueError("diagnostic origin artifact digest differs")
    return digest


def unpack(archive: Path, destination: Path) -> None:
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        if (
            len(entries) != len(FILES)
            or {entry.filename for entry in entries} != FILES.keys()
        ):
            raise ValueError("diagnostic archive file inventory differs")
        for entry in entries:
            limit = FILES[entry.filename]
            if not 0 < entry.file_size <= limit:
                raise ValueError("diagnostic archive member exceeds its bound")
            with (
                source.open(entry) as reader,
                (destination / entry.filename).open("xb") as writer,
            ):
                remaining = entry.file_size
                while remaining:
                    chunk = reader.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError("diagnostic archive member was truncated")
                    writer.write(chunk)
                    remaining -= len(chunk)
                if reader.read(1):
                    raise ValueError(
                        "diagnostic archive member exceeds its declared size"
                    )


def stage(
    repository: str, run_id: int, sha: str, work: Path, with_faults: bool
) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or run_id < 1:
        raise ValueError("diagnostic origin repository or run is invalid")
    development.require_source(ROOT, sha)
    origin, attempt, api = resolve_origin(repository, run_id)
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", origin, sha],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=30,
    )
    sdk_inputs = development.source_key(ROOT, sha, development.SUBSTRATE_INPUTS)
    if development.source_key(ROOT, origin, development.SUBSTRATE_INPUTS) != sdk_inputs:
        raise ValueError("diagnostic origin has different SDK substrate inputs")
    reports = []
    for fault in (False, True) if with_faults else (False,):
        suffix = "-write-fault" if fault else ""
        name = f"linura-s21-compositor-{origin}-attempt-{attempt}-unqualified{suffix}-candidate"
        with tempfile.TemporaryDirectory(dir=work, prefix=".s21-reuse-") as directory:
            temp = Path(directory)
            archive = temp / "candidate.zip"
            artifact_digest = download(repository, api, name, archive)
            staged = temp / "candidate"
            staged.mkdir(mode=0o700)
            unpack(archive, staged)
            metadata = candidate.verify(ROOT, staged, origin)
            prepared = candidate.document(
                staged / "prepared-substrate.json", 1024 * 1024
            )
            sdk = prepared["prepared_image_sha256"]
            key = development.compositor_key(ROOT, origin, sdk, fault)
            if metadata["native_write_faults"] is not fault or (
                development.compositor_key(ROOT, sha, sdk, fault) != key
            ):
                raise ValueError(
                    "diagnostic origin has different compositor build inputs"
                )
            (staged / candidate.MANIFEST).unlink()
            write_json(
                staged / candidate.MANIFEST,
                metadata | candidate.source_binding(ROOT, sha),
            )
            candidate.verify(ROOT, staged, sha)
            destination = work / (
                "s21-candidate-native-write-faults" if fault else "s21-candidate"
            )
            if destination.exists() or destination.is_symlink():
                raise ValueError("diagnostic candidate destination is already occupied")
            staged.rename(destination)
        reports.append({"artifact": name, "digest": artifact_digest, "build_key": key})
    write_json(
        work / "s21-diagnostic-build-reuse.json",
        {
            "qualification_evidence": False,
            "source_sha": sha,
            "origin_sha": origin,
            "origin_run": run_id,
            "origin_attempt": attempt,
            "artifacts": reports,
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin-run", type=int, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--native-write-faults", action="store_true")
    arguments = parser.parse_args()
    try:
        stage(
            os.environ["GITHUB_REPOSITORY"],
            arguments.origin_run,
            arguments.source_sha,
            arguments.work_dir,
            arguments.native_write_faults,
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
    ):
        # GitHub errors and archive metadata may contain private transport data.
        parser.exit(
            1, "S21 diagnostic compositor reuse failed provenance or integrity checks\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
