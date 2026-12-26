"""Build the passive probes from a clean checkout into fresh guarded storage."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools import development_storage as storage  # noqa: E402
from tools import development_workspace as workspace  # noqa: E402
from tools.qualification_build_artifacts import bind_artifacts  # noqa: E402

LIBRARY = ROOT / "crates/linura-linux-observation"
GUEST = ROOT / "qualification/v010/networkmanager/passive.py"
ENVIRONMENT = "arch-hyprland-runtime"


def select_probe(messages: bytes, target: Path) -> Path:
    if len(messages) > 16 * 1024 * 1024:
        raise ValueError("oversized build output")
    matches: list[Path] = []
    for line in messages.splitlines():
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("invalid cargo message")
        if row.get("reason") != "compiler-artifact" or row.get("executable") is None:
            continue
        description = row.get("target")
        profile = row.get("profile")
        if not isinstance(description, dict) or not isinstance(profile, dict):
            raise ValueError("invalid cargo target")
        if (
            row.get("manifest_path") != str(LIBRARY / "Cargo.toml")
            or description.get("src_path") != str(LIBRARY / "src/lib.rs")
            or description.get("name") != "linura_linux_observation"
            or description.get("kind") != ["lib"]
            or profile.get("test") is not True
            or not isinstance(row["executable"], str)
        ):
            raise ValueError("unexpected test executable")
        candidate = Path(row["executable"])
        if (
            candidate.parent != target / "debug/deps"
            or not re.fullmatch("linura_linux_observation-[0-9a-f]{16}", candidate.name)
            or candidate.resolve(strict=True) != candidate
            or not candidate.is_file()
            or not os.access(candidate, os.X_OK)
        ):
            raise ValueError("unexpected test location")
        matches.append(candidate)
    if len(matches) != 1:
        raise ValueError("expected one test executable")
    return matches[0]


def check_source(expected: str) -> None:
    if (
        not re.fullmatch("[0-9a-f]{40}", expected)
        or workspace.checkout(ROOT)[1] != expected
        or workspace.git(ROOT, "status", "--porcelain=v1", "--untracked-files=all")
    ):
        raise ValueError("clean exact checkout required")


def stage(source: str, run: str) -> dict[str, object]:
    check_source(source)
    paths = storage.prepare(ROOT, ENVIRONMENT, run, source)
    target = Path(paths["LINURA_CARGO_TARGET"])
    evidence = Path(paths["ARTIFACT_DIR"])
    env = {
        "HOME": str(Path.home()),
        "PATH": "/usr/bin:/bin",
        "TMPDIR": paths["LINURA_WORK_DIR"],
        "CARGO_TARGET_DIR": str(target),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": paths["CARGO_BUILD_JOBS"],
    }
    result = subprocess.run(
        [
            "/bin/bash",
            "scripts/run_codex.sh",
            "cargo",
            "test",
            "--locked",
            "-p",
            "linura-linux-observation",
            "--lib",
            "--no-run",
            "--message-format=json",
        ],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=1200,
        check=True,
    )
    probe = select_probe(result.stdout, target)
    check_source(source)
    bound = bind_artifacts(
        ROOT,
        evidence,
        {"probe": probe, "guest": GUEST, "lock": ROOT / "Cargo.lock"},
        {"probe": "probe"},
        max_sizes={"probe": 256 * 1024 * 1024, "guest": 64 * 1024, "lock": 1024 * 1024},
    )
    check_source(source)
    return {
        "claim": "passive-diagnostic-build-only",
        "source": source,
        "run": run,
        "artifacts": bound,
    }


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3 or os.getuid() != os.geteuid() or os.getuid() == 0:
            raise ValueError("regular build account required")
        print(json.dumps(stage(sys.argv[1], sys.argv[2]), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError, workspace.WorkspaceError):
        sys.exit("passive network build refused or failed")
