"""Simulate interruptions at each side of the Vault and filesystem writes."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from fixture import TestVault
from persist.unlock import (
    BLOCK, GENERATION, KEY, MARKER, MAX_GENERATION, RESET,
    Generation, Refused, marker, unlocked,
)


class TestVolume:
    __test__ = False

    def __init__(self, path):
        self.path = path
        self.header = None
        self.opens = self.formats = 0
        self.active = False

    def blank(self):
        return self.header is None

    def format(self, key):
        self.formats += 1
        self.header = hashlib.sha256(key).digest()
        (self.path / MARKER).unlink(missing_ok=True)
        return self.header

    @contextmanager
    def mounted(self, key, digest, *, fresh):
        self.opens += 1
        if digest != self.header or hashlib.sha256(key).digest() != self.header:
            raise Refused("Wrong volume")
        self.active = True
        try:
            yield self.path
        finally:
            self.active = False

    def check_integrity(self):
        if not self.active:
            raise AssertionError("Checked before mount")


class UnlockTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.volume = TestVolume(self.path)
        self.vault = TestVault()
        self.marker = self.path / MARKER

    def start(self, reset=None):
        with unlocked(self.vault, self.volume, reset) as path:
            self.assertTrue(self.volume.active)
            with marker(path) as fd:
                disk = Generation.read(fd)
            current, pending = Generation.parse(self.vault.data[GENERATION])
            self.assertEqual(disk, current)
            self.assertIsNone(pending)
        self.assertFalse(self.volume.active)
        return current

    def test_create_and_update_in_place(self):
        with mock.patch("persist.unlock.os.fsync", wraps=os.fsync) as sync:
            first = self.start()
            self.assertEqual(self.vault.writes, [GENERATION, KEY, KEY, GENERATION])
            self.assertEqual(sync.call_count, 2)
            self.assertEqual(first.number, 1)
            inode = self.marker.stat().st_ino
            second = self.start()
            self.assertEqual(sync.call_count, 3)
        self.assertEqual(self.marker.stat().st_ino, inode)
        self.assertEqual(self.marker.read_bytes(), second.pair().ljust(BLOCK, b"\0"))
        self.assertEqual(second.number, 2)
        self.assertNotEqual(first.identifier, second.identifier)
        self.assertEqual(self.volume.formats, 1)

    def test_rollback_and_unconfirmed_writes_precede_reset(self):
        for status in (True, None, "false", 0):
            self.vault.rollback = status
            with self.assertRaises(Refused):
                self.start(os.urandom(16))
        self.vault.rollback = False
        with mock.patch.object(self.vault, "get", side_effect=[None, None, TimeoutError()]):
            with self.assertRaises(TimeoutError):
                self.start(os.urandom(16))
        self.assertFalse(self.vault.writes)
        with mock.patch.object(self.vault, "put", return_value=None):
            with self.assertRaises(Refused):
                self.start(os.urandom(16))
        self.assertEqual(self.volume.formats + self.volume.opens, 0)

    def test_probe_errors_and_existing_volume_are_never_blank(self):
        with mock.patch.object(self.volume, "blank", side_effect=OSError()):
            with self.assertRaises(OSError):
                self.start()
        self.volume.header = os.urandom(32)
        with self.assertRaises(Refused):
            self.start()
        self.assertFalse(self.vault.writes)
        self.assertEqual(self.volume.formats, 0)

    def test_interrupted_format_restarts_with_a_fresh_key(self):
        self.vault.timeout_before = 4
        with self.assertRaises(TimeoutError):
            self.start()
        self.assertFalse(self.volume.active)
        self.assertEqual(self.vault.data[GENERATION], b"0")
        previous = self.vault.data[KEY]
        self.assertEqual(self.start().number, 1)
        self.assertNotEqual(previous, self.vault.data[KEY])
        self.assertEqual(self.volume.formats, 2)

    def test_recovery_without_reset_id_remembers_the_pending_request(self):
        self.start()
        reset = os.urandom(16)
        self.vault.timeout_before = len(self.vault.writes) + 2
        with self.assertRaises(TimeoutError):
            self.start(reset)
        self.assertNotIn(RESET, self.vault.data)
        self.assertEqual(self.start().number, 1)
        key = self.vault.data[KEY]
        self.assertEqual(self.start(reset).number, 2)
        self.assertEqual(self.vault.data[KEY], key)
        self.assertEqual(self.volume.formats, 2)
        self.assertEqual(self.vault.data[RESET], reset)

    def test_reset_retry_after_lost_ack_at_every_write(self):
        self.start()
        # Reset intent, reset ID, key, key with header digest, generation commit.
        for offset in range(1, 6):
            with self.subTest(offset=offset):
                reset = os.urandom(16)
                self.vault.timeout_after = len(self.vault.writes) + offset
                with self.assertRaises(TimeoutError):
                    self.start(reset)
                self.start()
                before = self.volume.formats
                self.start(reset)
                self.assertEqual(self.volume.formats, before)
                self.assertEqual(self.vault.data[RESET], reset)

    def test_rollback_report_during_reset_prevents_format(self):
        self.start()
        put = self.vault.put

        def rollback_after_write(label, value):
            self.vault.rollback = True
            return put(label, value)

        with mock.patch.object(self.vault, "put", side_effect=rollback_after_write):
            with self.assertRaises(Refused):
                self.start(os.urandom(16))
        self.assertEqual(self.volume.formats, 1)

    def test_pending_id_is_replaced_if_pair_did_not_advance(self):
        first = self.start()
        self.vault.timeout_after = len(self.vault.writes) + 1
        with self.assertRaises(TimeoutError):
            self.start()
        current, old_pending = Generation.parse(self.vault.data[GENERATION])
        self.assertEqual(current, first)
        self.assertIsNotNone(old_pending)
        second = self.start()
        self.assertNotEqual(second.identifier, old_pending)
        self.marker.write_bytes(Generation(2, old_pending).pair().ljust(BLOCK, b"\0"))
        with self.assertRaises(Refused):
            self.start()

    def test_interrupted_commit_recovers_only_the_pending_successor(self):
        self.start()
        self.vault.timeout_before = len(self.vault.writes) + 2
        with self.assertRaises(TimeoutError):
            self.start()
        data = self.marker.read_bytes()
        self.marker.write_bytes(Generation(2, os.urandom(16)).pair().ljust(BLOCK, b"\0"))
        with self.assertRaises(Refused):
            self.start()
        self.marker.write_bytes(data)
        with mock.patch("os.pwrite", side_effect=AssertionError("unexpected marker rewrite")):
            self.assertEqual(self.start().number, 2)

    def test_commit_reply_lost(self):
        self.start()
        self.vault.timeout_after = len(self.vault.writes) + 2
        with self.assertRaises(TimeoutError):
            self.start()
        self.assertFalse(self.volume.active)
        self.assertEqual(self.start().number, 3)

    def test_no_commit_after_a_short_write_or_failed_fsync(self):
        current = self.start()
        for call, effect in [("pwrite", dict(return_value=4)), ("fsync", dict(side_effect=OSError()))]:
            with mock.patch("os." + call, **effect), self.assertRaises((OSError, Refused)):
                self.start()
            self.assertEqual(Generation.parse(self.vault.data[GENERATION])[0], current)
            self.assertFalse(self.volume.active)

    def test_replay_and_missing_or_wrong_keys_refuse_without_format(self):
        self.start()
        early = self.marker.read_bytes()
        self.start()
        saved = self.vault.data[KEY]
        for invalid in [None, saved[:32], bytes(64), b"", "x", bytes(65)]:
            self.vault.data[KEY] = invalid
            with self.assertRaises(Refused):
                self.start()
        self.vault.data[KEY] = saved
        self.marker.write_bytes(early)
        with self.assertRaises(Refused):
            self.start()
        self.assertEqual(self.volume.formats, 1)

    def test_bad_marker_files_are_never_replaced(self):
        self.start()
        for pair in (b"0 ", b"01 ", b"9223372036854775808 ", b"-1 ", b"1\t"):
            self.marker.write_bytes((pair + b"a"*32).ljust(BLOCK, b"\0"))
            with self.assertRaises(Refused):
                self.start()
        for data in (b"", bytes(BLOCK + 1), b"1 " + b"a"*32, b"1 " + b"a"*32 + b"\n",
                     (b"1 " + b"A"*32).ljust(BLOCK, b"\0"), b"1 " + b"a"*32 + b"\0"*(BLOCK-35) + b"x"):
            self.marker.write_bytes(data)
            with self.assertRaises(Refused):
                self.start()
        self.marker.unlink()
        with self.assertRaises(FileNotFoundError):
            self.start()
        self.marker.symlink_to(self.path / "other")
        with self.assertRaises(OSError):
            self.start()
        self.assertEqual(self.volume.formats, 1)

    def test_malformed_vault_data_is_never_an_instruction_to_format(self):
        for invalid in (b"", b"00", b"01", b"0 ", b"0 " + b"a"*31, b"0 " + b"A"*32,
                        b"0 " + b"a"*33, bytes(32), b"1 " + b"a"*32, "0"):
            self.vault.data[GENERATION] = invalid
            with self.assertRaises(Refused):
                self.start()
        self.assertEqual(self.volume.formats, 0)
        self.assertEqual(self.vault.writes, [])

    def test_overflow_fails_before_pending_write(self):
        self.start()
        maximum = Generation(MAX_GENERATION, os.urandom(16))
        self.vault.data[GENERATION] = maximum.record()
        self.marker.write_bytes(maximum.pair().ljust(BLOCK, b"\0"))
        with self.assertRaises(Refused):
            self.start()
        self.assertEqual(self.vault.data[GENERATION], maximum.record())
