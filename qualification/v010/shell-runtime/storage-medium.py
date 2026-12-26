"""Private, read-only ext4 medium for the managed storage QEMU guest."""

import fcntl
import os
import subprocess
import sys


def disposable_medium() -> tuple[int, str]:
    # No host paths, loop devices or inherited block descriptors. Even a
    # reopened writable alias cannot modify the sealed backing contents.
    fd = os.memfd_create("linura-s21-ext4", os.MFD_ALLOW_SEALING)
    os.ftruncate(fd, 64 << 20)
    path = f"/proc/self/fd/{fd}"
    subprocess.run(
        ["mkfs.ext4", "-q", "-L", "LINURA261", path],
        pass_fds=(fd,),
        stdin=subprocess.DEVNULL,
        timeout=15,
        check=True,
    )
    seals = (
        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    )
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    if fcntl.fcntl(fd, fcntl.F_GET_SEALS) != seals:
        raise RuntimeError("storage backing file is mutable")
    return (
        fd,
        f"driver=raw,file.driver=file,file.filename={path},node-name=linura-s21-ext4,read-only=on",
    )


def launch() -> None:
    if sys.argv[1] != "qemu-system-x86_64":
        raise RuntimeError("unexpected managed storage launcher")
    fd, backend = disposable_medium()
    os.set_inheritable(fd, True)
    os.execvp(
        sys.argv[1],
        [
            *sys.argv[1:],
            "-blockdev",
            backend,
        ],
    )


if __name__ == "__main__":
    launch()
