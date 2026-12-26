"""Non-privileged, passive NetworkManager diagnostic in a disposable guest."""

from collections.abc import Iterator
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

BUS = "org.freedesktop.DBus"
SERVICE = "org.freedesktop.NetworkManager"
TESTS = (
    "networkmanager_transport::tests::native_bus_authentication_and_snapshot_deadline",
    "networkmanager_native::tests::native_networkmanager_passive_inventory",
)
ENV = {"LANG": "C", "PATH": "/usr/bin"}


class Refused(Exception):
    """Fixed diagnostics only. Never echo captured data or command arguments."""


def require(condition: bool) -> None:
    if not condition:
        raise Refused


def bus(method: str, *args: str) -> str:
    result = subprocess.run(
        [
            "/usr/bin/busctl",
            "--address=unix:path=/run/dbus/system_bus_socket",
            "--auto-start=no",
            "--timeout=2",
            "call",
            BUS,
            "/org/freedesktop/DBus",
            BUS,
            method,
            *args,
        ],
        env=ENV,
        capture_output=True,
        check=True,
        timeout=5,
    )
    return result.stdout.decode("ascii").strip()


def identity() -> tuple[str, str, str, str]:
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    require(bool(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", boot)))
    instance = bus("GetId")
    require(bool(re.fullmatch(r's "[a-f0-9]{32}"', instance)))
    name = bus("GetNameOwner", "s", SERVICE)
    require(bool(re.fullmatch(r's ":1\.[0-9]{1,10}"', name)))
    owner = name[3:-1]
    require(bus("GetConnectionUnixUser", "s", owner) == "u 0")
    pid = bus("GetConnectionUnixProcessID", "s", owner)
    require(bool(re.fullmatch(r"u [1-9][0-9]{0,9}", pid)) and int(pid[2:]) > 1)
    require(bus("GetNameOwner", "s", SERVICE) == name and bus("GetId") == instance)
    return boot, instance, owner, pid


def check_result(name: str, output: bytes) -> None:
    lines = output.decode("ascii").splitlines()
    require(
        [
            line
            for line in lines
            if line.startswith("test ") and not line.startswith("test result:")
        ]
        == [f"test {name} ... ok"]
    )
    summaries = [line for line in lines if line.startswith("test result:")]
    require(
        len(summaries) == 1
        and summaries[0].startswith("test result: ok. 1 passed; 0 failed; 0 ignored;")
    )


@contextmanager
def sealed_probe(path: Path, digest: str) -> Iterator[int]:
    # Pin the bytes that will execute. An open regular inode alone can still
    # be written through another descriptor before the second invocation.
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as probe:
        facts = os.fstat(probe.fileno())
        require(stat.S_ISREG(facts.st_mode) and facts.st_uid == os.getuid())
        require(stat.S_IMODE(facts.st_mode) == 0o500 and facts.st_nlink == 1)
        require(0 < facts.st_size <= 256 * 1024 * 1024)
        fd = os.memfd_create("linura-nm-passive", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            remaining = facts.st_size
            while remaining:
                chunk = probe.read(min(remaining, 1024 * 1024))
                require(bool(chunk) and os.write(fd, chunk) == len(chunk))
                remaining -= len(chunk)
            require(not probe.read(1))
            require(os.fstat(probe.fileno()).st_ctime_ns == facts.st_ctime_ns)
            os.fchmod(fd, 0o500)
            seals = (
                fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_WRITE
                | fcntl.F_SEAL_SEAL
            )
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals)
            os.lseek(fd, 0, os.SEEK_SET)
            with os.fdopen(os.dup(fd), "rb") as frozen:
                require(hashlib.file_digest(frozen, "sha256").hexdigest() == digest)
            yield fd
            require(os.fstat(probe.fileno()).st_ctime_ns == facts.st_ctime_ns)
        finally:
            os.close(fd)


def run(source: str, digest: str) -> dict[str, object]:
    require(os.getuid() == os.geteuid() != 0)
    require(bool(re.fullmatch("[a-f0-9]{40}", source)))
    require(bool(re.fullmatch("[a-f0-9]{64}", digest)))
    with sealed_probe(Path("probe"), digest) as fd:
        before = identity()
        started = time.monotonic_ns()
        for name in TESTS:
            result = subprocess.run(
                [f"/proc/self/fd/{fd}", "--exact", "--ignored", name],
                env=ENV,
                pass_fds=(fd,),
                capture_output=True,
                timeout=90,
                check=True,
            )
            check_result(name, result.stdout)
            require(identity() == before)
    return {
        "claim": "passive-guest-diagnostic-only",
        "expected_source": source,
        "probe_sha256": digest,
        "epoch_sha256": hashlib.sha256("\0".join(before).encode("ascii")).hexdigest(),
        "elapsed_ms": (time.monotonic_ns() - started) // 1_000_000,
        "passed": list(TESTS),
    }


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3)
        print(json.dumps(run(*sys.argv[1:]), sort_keys=True))
    except (Refused, OSError, UnicodeError, subprocess.SubprocessError):
        sys.exit("passive network diagnostic refused or failed")
