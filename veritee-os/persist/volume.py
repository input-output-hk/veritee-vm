"""LUKS2 with keyed dm-integrity on the entire persist device."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import tempfile
import time

from .unlock import Refused


CIPHER = "aes-xts-plain64"
KEY_INPUT = ("--key-file=-", "--keyfile-size=32")


def run(*args, key=None):
    if key is not None and (not isinstance(key, bytes) or len(key) != 32):
        raise Refused("Expected a 32-byte persist key")
    # Binary stdin preserves NULs and newlines. Never log subprocess input or output.
    result = subprocess.run(args, input=key, capture_output=True, check=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    return result.stdout


def check_header(metadata):
    try:
        slots, segments = metadata["keyslots"], metadata["segments"]
        slot, segment = slots["0"], segments["0"]
        integrity = segment["integrity"]
        valid = (
            set(slots) == {"0"} and slot["type"] == "luks2"
            and slot["area"]["encryption"] == CIPHER and slot["area"]["type"] == "raw"
            and slot["kdf"]["type"] == "argon2id" and metadata["tokens"] == {}
            and set(segments) == {"0"} and segment["type"] == "crypt"
            and segment.get("flags", []) == [] and metadata["config"].get("flags", []) == []
            and segment["encryption"] == CIPHER and segment["sector_size"] == 4096
            and segment["size"] == "dynamic" and segment["iv_tweak"] == "0"
            and integrity["type"] == "hmac(sha256)" and integrity["key_size"] == 32
            # The LUKS2 keyslot stores the combined XTS and integrity key in bytes.
            and slot["key_size"] == 64 + integrity["key_size"]
        )
    except (KeyError, AttributeError, TypeError):
        valid = False
    if not valid:
        raise Refused("Unexpected persist LUKS2 header")


@contextmanager
def kernel_events():
    # With keyed tags, dm-crypt checks authenticity. Its AEAD failures can
    # leave the dm-integrity counter at zero. Subscribe before the first I/O.
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    try:
        os.lseek(fd, 0, os.SEEK_END)
        yield fd
    finally:
        os.close(fd)


def mapped_devices(mapper):
    # Cryptsetup chooses the private name of the lower dm-integrity target.
    device = mapper.stat().st_rdev
    crypt = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}").resolve(strict=True)
    targets = list((crypt / "slaves").iterdir())
    if len(targets) != 1 or not (targets[0] / "dm/name").is_file():
        raise Refused("Missing or ambiguous dm-integrity target")
    return crypt, targets[0]


def check_events(fd, mapper):
    while True:
        try:
            event = os.read(fd, 65536)
        except BlockingIOError:
            return
        except BrokenPipeError as error:
            raise Refused("Persist monitor lost kernel records") from error
        if not event:
            raise Refused("Persist monitor lost the kernel event stream")
        if b"INTEGRITY AEAD ERROR" in event:
            # /dev/kmsg is global. Ignore only errors attributed to a different
            # mapping. An unrecognized error format still stops the application.
            origin = re.search(rb"device-mapper: crypt: (dm-\d+): INTEGRITY AEAD ERROR", event)
            if origin and origin[1] not in {os.fsencode(d.name) for d in mapped_devices(mapper)}:
                continue
            raise Refused("Persist disk integrity failure")


class Volume:
    def __init__(self, device, directory=Path("/mnt/persist"), name="veritee-persist",
                 cryptsetup="/usr/sbin/cryptsetup"):
        self.device = Path(device).resolve(strict=True)
        if not stat.S_ISBLK(self.device.stat().st_mode):
            raise Refused("Expected a persist block device")
        if not re.fullmatch(r"[a-z0-9-]+", name):
            raise Refused("Invalid mapper name")
        self.name = name
        self.mapper = Path("/dev/mapper") / name
        self.directory = Path(directory)
        self.cryptsetup = cryptsetup
        version = re.match(rb"cryptsetup (\d+)\.(\d+)\.(\d+)", run(cryptsetup, "--version"))
        if not version or tuple(map(int, version.groups())) < (2, 8, 1):
            raise Refused("Persist disk requires cryptsetup 2.8.1 or later")

    def blank(self):
        # Only for first use. A failed isLuks probe could equally mean an I/O error
        # or a damaged header. Require a zero-filled disk before automatic format.
        size = int(run("blockdev", "--getsize64", self.device))
        if size <= 0 or size % 4096:
            raise Refused("Invalid persist disk size")
        chunk = bytes(4 * 1024 * 1024)
        with self.device.open("rb", buffering=0) as disk:
            while size:
                n = min(size, len(chunk))
                data = disk.read(n)
                if len(data) != n:
                    raise Refused("Short read probing persist disk")
                if data != chunk[:n]:
                    return False
                size -= n
        return True

    @contextmanager
    def header(self, expected):
        if run("stat", "-f", "-c", "%T", "/run").strip() != b"tmpfs":
            raise Refused("Persist header requires a memory-backed /run")
        with tempfile.TemporaryDirectory(dir="/run", prefix="veritee-header-") as tmp:
            copy = Path(tmp) / "header"
            run(self.cryptsetup, "luksHeaderBackup", self.device, "--header-backup-file", copy)
            copy.chmod(0o400)
            with copy.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").digest()
            if expected is not None and not hmac.compare_digest(digest, expected):
                raise Refused("Persist header digest mismatch")
            metadata = run(self.cryptsetup, "luksDump", "--dump-json-metadata", copy)
            check_header(json.loads(metadata))
            yield copy, digest

    def format(self, key):
        run(self.cryptsetup, "luksFormat", "--type", "luks2", "--batch-mode",
            "--cipher", CIPHER, "--key-size", "512", "--integrity", "hmac-sha256",
            "--integrity-key-size", "256", "--sector-size", "4096", "--pbkdf", "argon2id",
            *KEY_INPUT, self.device, key=key)
        with self.header(None) as (_, digest):
            return digest

    @contextmanager
    def mounted(self, key, digest, *, fresh):
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if (self.mapper.exists() or self.directory.is_symlink() or self.directory.is_mount()
                or any(self.directory.iterdir())):
            raise Refused("Persist mapper or mount point already in use")
        with kernel_events() as self.events:
            with self.opened(key, digest):
                self.check_integrity()
                if fresh:
                    run("mkfs.ext4", "-q", "-b", "4096", "-E", "nodiscard", self.mapper)
                run("mount", "-t", "ext4", "-o", "nodev,nosuid", self.mapper, self.directory)
                try:
                    check_events(self.events, self.mapper)
                    yield self.directory
                finally:
                    run("umount", self.directory)

    @contextmanager
    def opened(self, key, digest):
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise Refused("Expected a SHA-256 persist header digest")
        # Always open the exact RAM copy we checked, including after a fresh format.
        active = False
        try:
            with self.header(digest) as (copy, _):
                run(self.cryptsetup, "open", "--type", "luks2", "--header", copy,
                    *KEY_INPUT, self.device, self.name, key=key)
                active = True
            yield
        finally:
            if active:
                run(self.cryptsetup, "close", self.name)

    def check_integrity(self):
        check_events(self.events, self.mapper)
        _, target = mapped_devices(self.mapper)
        status = run("dmsetup", "status", (target / "dm/name").read_text().strip())
        # start, length, target, failed authentications, provided sectors, recalc position
        if not re.fullmatch(rb"0 [1-9]\d* integrity 0 [1-9]\d* -\s*", status):
            raise Refused("Persist disk integrity failure or unexpected target state")

    def watch(self, *, ready, stop_consumers):
        """Keep the mount context alive. Stop consumers before unwinding on any error."""
        try:
            self.check_integrity()
            poll = select.poll()
            poll.register(self.events, select.POLLIN)
            ready()
            deadline = time.monotonic() + 1
            while True:
                remaining = max(1, int((deadline - time.monotonic()) * 1000))
                if poll.poll(remaining):
                    check_events(self.events, self.mapper)
                if time.monotonic() >= deadline:
                    self.check_integrity()
                    deadline = time.monotonic() + 1
        finally:
            stop_consumers()
