"""Manual test. Run as root under unshare --mount --propagation private, with
PYTHONPATH=veritee-os. Uses only a temporary loop device in /dev/shm.

From the repo root on Linux with cryptsetup >= 2.8.1 and kernel dm-integrity support

    sudo unshare --mount --propagation private env PYTHONPATH=veritee-os \
        python3 -B tests/persist/loop_test.py

"""

import argparse
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import secrets
import signal
import subprocess
import tempfile

from fixture import TestVault
from persist.unlock import GENERATION, KEY, MARKER, Generation, Refused, unlocked
from persist.volume import Volume


def command(*args):
    return subprocess.check_output(args, text=True).strip()


@contextmanager
def temporary_device(folder):
    backing = folder / "test.raw"
    with backing.open("xb") as stream:
        stream.truncate(160 * 1024 * 1024)
    loop = command("losetup", "--find", "--show", "--nooverlap", backing)
    if not loop.startswith("/dev/loop") or command("losetup", "-nO", "BACK-FILE", loop) != str(backing):
        raise RuntimeError("Unexpected loop device")
    try:
        yield loop
    finally:
        subprocess.run(["losetup", "-d", loop], check=True)


def fill_filesystem(directory, mapper):
    if directory.stat().st_dev != mapper.stat().st_rdev:
        raise RuntimeError("Refusing to fill any other filesystem")
    with (directory / "fill").open("xb") as stream:
        for step in (1024 * 1024, 4096):
            while True:
                try:
                    os.posix_fallocate(stream.fileno(), stream.tell(), step)
                    stream.seek(step, os.SEEK_CUR)
                except OSError as exc:
                    if exc.errno != errno.ENOSPC:
                        raise
                    break
        os.fsync(stream.fileno())


def exercise(volume):
    session = TestVault()
    # Even an unrecognized disk with just its last sector in use must survive
    # a first boot with an empty Vault. Clear only our test byte afterwards.
    with volume.device.open("r+b", buffering=0) as disk:
        last = disk.seek(-1, os.SEEK_END)
        assert os.pwrite(disk.fileno(), b"x", last) == 1
        try:
            with unlocked(session, volume):
                raise AssertionError("Initialized a nonempty disk")
        except Refused as exc:
            assert "existing volume" in str(exc)
        assert not session.writes and os.pread(disk.fileno(), 1, last) == b"x"
        assert os.pwrite(disk.fileno(), b"\0", last) == 1
    print("Refused to format a nonempty disk without a Vault record", flush=True)

    with unlocked(session, volume) as path:
        marker = path / MARKER
        original = marker.stat()
        (path / "payload").write_bytes(b"retain across replacement")
        fill_filesystem(path, volume.mapper)
        assert not os.statvfs(path).f_bavail
    print("Initialized and filled a new protected ext4 volume", flush=True)

    # Simulate a Vault outage after the successor was flushed but before commit.
    session.timeout_before = len(session.writes) + 2
    try:
        with unlocked(session, volume):
            raise AssertionError("Application started before durable commit")
    except TimeoutError:
        pass
    assert not volume.mapper.exists() and not path.is_mount()
    with unlocked(session, volume) as path:
        assert Generation.parse(session.data[GENERATION])[0].number == 2
        assert marker.stat().st_ino == original.st_ino
        assert marker.stat().st_size == original.st_size
        assert (path / "payload").read_bytes() == b"retain across replacement"
        (path / "fill").unlink()
    print("Advanced on a full disk and recovered the pending commit in place", flush=True)

    correct = session.data[KEY]
    session.data[KEY] = correct[:32] + bytes(32)
    try:
        with unlocked(session, volume):
            raise AssertionError("Unverified header was accepted")
    except Refused as exc:
        assert "header digest mismatch" in str(exc)
    session.data[KEY] = correct
    with unlocked(session, volume) as path:
        assert (path / "payload").read_bytes() == b"retain across replacement"
    print("Rejected a mismatched header digest and reopened existing data", flush=True)

    reset_id = secrets.token_bytes(16)
    # Lose the guest between the reset intent and recording the last reset ID.
    # A replacement boot may no longer carry the original VM's request.
    session.timeout_before = len(session.writes) + 2
    try:
        with unlocked(session, volume, reset_id):
            raise AssertionError("Application started during an interrupted reset")
    except TimeoutError:
        pass
    with unlocked(session, volume) as path:
        assert not (path / "payload").exists()
        assert session.data[KEY] != correct
        (path / "new").write_bytes(b"written after recovery")
    with unlocked(session, volume, reset_id) as path:
        assert (path / "new").read_bytes() == b"written after recovery"
    print("Recovered an interrupted reset and retained data when its ID was retried", flush=True)

    # Inject a media fault into the disposable backing file while it is closed.
    backing = volume.directory.parent / "test.raw"
    with backing.open("r+b", buffering=0) as image:
        image.seek(backing.stat().st_size // 2)
        value = image.read(1)[0]
        image.seek(-1, os.SEEK_CUR)
        image.write(bytes([value ^ 1]))
        os.fsync(image.fileno())

    events = []
    def read_volume():
        events.append("ready")
        try:
            with volume.mapper.open("rb", buffering=0) as data:
                while data.read(1024 * 1024):
                    pass
        except OSError as exc:
            if exc.errno == errno.EIO:
                events.append("eio")
                return
            raise
        raise AssertionError("Corrupt sector went undetected")

    def timeout(*_):
        raise TimeoutError("Watcher missed a sector failure")

    signal.signal(signal.SIGALRM, timeout)
    try:
        with unlocked(session, volume):
            signal.alarm(15)
            volume.watch(ready=read_volume, stop_consumers=lambda: events.append("stop"))
    except Refused as exc:
        assert "integrity failure" in str(exc)
    finally:
        signal.alarm(0)
    assert events == ["ready", "eio", "stop"]
    assert not volume.mapper.exists() and not path.is_mount()
    print("Detected a sector error, stopped the test consumer and closed the disk", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cryptsetup", default="/usr/sbin/cryptsetup")
    args = parser.parse_args()
    if not __debug__ or os.geteuid() or os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt"):
        raise SystemExit("Use unshare --mount --propagation private and run as root with assertions")
    if command("stat", "-f", "-c", "%T", "/dev/shm") != "tmpfs":
        raise SystemExit("Expected tmpfs")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as temp, temporary_device(Path(temp)) as device:
        exercise(Volume(device, Path(temp) / "mount", "vt-test-" + secrets.token_hex(8), args.cryptsetup))
