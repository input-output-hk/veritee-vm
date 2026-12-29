"""Veritee persist disk protocol. The caller supplies one freshly admitted Vault session."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Protocol

KEY = "persist-key"
GENERATION = "persist-generation"
RESET = "persist-reset"
MARKER = ".veritee-generation"
BLOCK = 4096
MAX_GENERATION = (1 << 63) - 1
PAIR = rb"([1-9][0-9]{0,18}) ([a-f0-9]{32})"


class Refused(RuntimeError):
    """Stop startup. No application may use the volume."""


class Session(Protocol):
    """Fresh, authenticated session scoped by the signed verdict, never by a caller ID."""

    rollback: bool

    def get(self, label: str) -> bytes | None:
        """Only authenticated absence returns None. Raise on all other failures."""
        ...

    def put(self, label: str, value: bytes) -> bool:
        """Return True only after a durable, visible write."""
        ...


def store(session, label, value):
    if session.put(label, value) is not True:
        raise Refused(f"Vault did not confirm {label}")


@dataclass(frozen=True)
class Generation:
    number: int
    identifier: bytes

    def __post_init__(self):
        if not 1 <= self.number <= MAX_GENERATION or len(self.identifier) != 16:
            raise Refused("Invalid or exhausted persist generation")

    def pair(self):
        return f"{self.number} {self.identifier.hex()}".encode("ascii")

    def record(self, pending=None):
        suffix = pending.hex().encode("ascii") if pending is not None else b"-"
        return self.pair() + b" " + suffix

    @classmethod
    def parse(cls, record):
        match = re.fullmatch(PAIR + rb" (-|[a-f0-9]{32})", record)
        if not match:
            raise Refused("Malformed Vault generation")
        number, identifier, pending = match.groups()
        current = cls(int(number), bytes.fromhex(identifier.decode("ascii")))
        return current, None if pending == b"-" else bytes.fromhex(pending.decode("ascii"))

    @classmethod
    def read(cls, fd):
        data = os.pread(fd, BLOCK, 0)
        match = re.fullmatch(PAIR + rb"\0+", data)
        if len(data) != BLOCK or not match:
            raise Refused("Malformed persist generation file")
        return cls(int(match[1]), bytes.fromhex(match[2].decode("ascii")))

    def write(self, fd):
        if os.pwrite(fd, self.pair().ljust(BLOCK, b"\0"), 0) != BLOCK:
            raise Refused("Short persist generation write")
        os.fsync(fd)


@contextmanager
def marker(directory: Path, *, create=False):
    # Keep one descriptor across the read and in-place update, including on a full disk.
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(directory / MARKER, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != (0 if create else BLOCK):
            raise Refused("Invalid persist generation file")
        yield fd
    finally:
        os.close(fd)


def initialize(session, directory):
    first = Generation(1, secrets.token_bytes(16))
    with marker(directory, create=True) as fd:
        first.write(fd)
    parent = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    store(session, GENERATION, first.record())


def advance(session, directory, current, pending):
    with marker(directory) as fd:
        observed = Generation.read(fd)
        if observed == current:
            # Supersede any unflushed attempt. Its ID must never become valid again.
            successor = Generation(current.number + 1, secrets.token_bytes(16))
            store(session, GENERATION, current.record(successor.identifier))
            successor.write(fd)
        elif observed.number == current.number + 1 and pending == observed.identifier:
            # The prior attempt flushed this exact successor but did not commit it.
            successor = observed
        else:
            raise Refused("Persist disk does not match the Vault generation and unlock ID")
    store(session, GENERATION, successor.record())


@contextmanager
def unlocked(session: Session, volume, reset_id: bytes | None = None):
    """Yield the mounted volume only after the commit and initial integrity check.

    Keys are 32 raw bytes followed by a 32-byte header digest once formatted.
    Reset IDs are 16 raw bytes. The formatting sentinel is the single byte b'0'.
    """
    if session.rollback is not False:
        raise Refused("Vault rollback status is unsafe or unavailable")
    saved, generation, previous = (session.get(label) for label in (KEY, GENERATION, RESET))
    if session.rollback is not False:
        raise Refused("Vault rollback reported while reading persist state")
    if any(v is not None and type(v) is not bytes for v in (saved, generation, previous, reset_id)):
        raise Refused("Malformed persist record")
    if saved is not None and len(saved) not in (32, 64):
        raise Refused("Malformed persist key")
    if any(v is not None and len(v) != 16 for v in (previous, reset_id)):
        raise Refused("Malformed reset ID")
    if generation not in (None, b"0"):
        current, pending = Generation.parse(generation)

    if reset_id is not None and reset_id != previous:
        store(session, GENERATION, b"0")
        store(session, RESET, reset_id)
        generation = b"0"
    elif generation is None:
        if saved is not None or previous is not None or not volume.blank():
            raise Refused("Cannot initialize an existing volume without its Vault generation")
        store(session, GENERATION, b"0")
        generation = b"0"

    fresh = generation == b"0"
    if fresh:
        key = secrets.token_bytes(32)
        store(session, KEY, key)
        digest = volume.format(key)
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise Refused("Missing formatted header digest")
        store(session, KEY, key + digest)
    else:
        if saved is None or len(saved) != 64:
            raise Refused("Missing persist key or header digest")
        key, digest = saved[:32], saved[32:]

    with volume.mounted(key, digest, fresh=fresh) as directory:
        if fresh:
            initialize(session, directory)
        else:
            advance(session, directory, current, pending)
        volume.check_integrity()
        yield directory
