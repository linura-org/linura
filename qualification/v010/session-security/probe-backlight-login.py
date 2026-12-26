"""Synchronize a fixed read-only diagnostic from the real graphical login."""

import grp
import os
import socket
import struct
import subprocess
import sys
import time

WORKER = "/usr/lib/linura/linura-backlight-worker"


def check_entry_refusals() -> None:
    """Require each installed entry guard to reject at its own stage."""

    def rejected(expected, *, args=(), environment=None, inherited=(), cwd="/"):
        completed = subprocess.run(
            [WORKER, *args],
            cwd=cwd,
            env=environment or {},
            pass_fds=inherited,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
        if completed.returncode != expected:
            raise RuntimeError(
                f"worker entry expected refusal {expected}, got {completed.returncode}"
            )

    rejected(20, args=("--unexpected",))
    rejected(20, environment={"LINURA_ENTRY_FIXTURE": "1"})
    rejected(32, cwd="/tmp")
    with open(os.devnull, "rb") as extra:
        if extra.fileno() < 3:
            raise RuntimeError("missing standard descriptors in entry fixture")
        rejected(24, inherited=(extra.fileno(),))
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as occupied:
        occupied.bind(f"\0linura.backlight.identity.v4.{os.getuid()}")
        occupied.listen(1)
        rejected(25)


def check_foreign_peer() -> None:
    """An ordinary process of this same UID must never be treated as Control."""
    uid = os.getuid()
    group = grp.getgrnam("linura-backlight-entry")
    if uid == 0 or group.gr_gid == 0 or group.gr_mem or group.gr_gid in os.getgroups():
        raise RuntimeError("backlight entry group is not isolated")
    with subprocess.Popen(
        [WORKER],
        cwd="/",
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as worker:
        try:
            end = time.monotonic() + 2
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
                peer.settimeout(1)
                while True:
                    code = worker.poll()
                    if code is not None:
                        raise RuntimeError(
                            f"installed worker exited before listen (status {code})"
                        )
                    if time.monotonic() >= end:
                        raise RuntimeError("worker did not open a protected listener")
                    try:
                        peer.connect(f"\0linura.backlight.identity.v4.{uid}")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.005)
                pid, owner, gid = struct.unpack(
                    "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if (pid, owner, gid) != (worker.pid, uid, group.gr_gid):
                    raise RuntimeError(
                        "worker listener lacks original entry credentials"
                    )
                # No data is sent. Only an authenticated peer may reach
                # protocol parsing. Any timeout, signal or early exit fails.
                code = worker.wait(timeout=2)
                if code != 30:
                    raise RuntimeError(
                        f"expected a foreign-peer refusal (status {code})"
                    )
                if peer.recv(1) != b"":
                    raise RuntimeError("worker replied to untrusted same-UID peer")
        finally:
            if worker.poll() is None:
                worker.kill()


def fresh_worker() -> bool:
    result = subprocess.run(
        ["/usr/lib/linura/linura-backlight-probe"],
        cwd="/",
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
        check=False,
    )
    return result.returncode == 0


def without_worker() -> bool:
    missing = subprocess.run(
        [
            "/usr/bin/busctl",
            "--system",
            "call",
            "org.linura.Authority1",
            "/org/linura/Authority1",
            "org.linura.Authority1",
            "ProbeOwnBacklightAbsence",
        ],
        cwd="/",
        env={},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=2,
        check=False,
    )
    return missing.returncode == 1


def main() -> None:
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError("expected an ordinary login")
    if sys.argv[1:] == ["--entry-refusals"]:
        check_entry_refusals()
        check_foreign_peer()
        return
    if len(sys.argv) != 1:
        raise RuntimeError("unsupported diagnostic")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(60)
        try:
            peer.connect("/run/linura-backlight-check/start")
        except FileNotFoundError:
            # The later logout/reboot fixtures have no pending diagnostic.
            return
        _, uid, _ = struct.unpack(
            "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid != 0 or peer.recv(2) != b"?":
            raise RuntimeError("invalid guest bootstrap")
        # The installed launcher waits for the worker to exit. There must
        # be no observation without a live worker, including across restart.
        # The root observer requires each exact denial from the right PID.
        if not fresh_worker() or not without_worker():
            peer.sendall(b"-")
            return
        peer.sendall(b"+")
        if peer.recv(2) != b"R":
            raise RuntimeError("no supervised replacement authority")
        if not without_worker() or not fresh_worker():
            peer.sendall(b"-")
            return
        peer.sendall(b"+")
    # Keep the original PAM session. The root observer checks the installed
    # image, process and actual bus credentials before accepting any sample.
    if os.path.exists("/run/linura-s21-storage"):
        image = "/opt/s21-storage-observer"
        os.chdir("/")
        os.execve(image, [image], {})


if __name__ == "__main__":
    main()
