import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from persist.unlock import Refused
from persist.volume import CIPHER, Volume, check_events, check_header, run


class VolumeTests(unittest.TestCase):
    def test_validate_the_combined_key_size_and_the_integrity_key_size(self):
        metadata = {
            "keyslots": {"0": {"type": "luks2", "key_size": 96, "area": {"type": "raw", "encryption": CIPHER},
                               "kdf": {"type": "argon2id"}}},
            "segments": {"0": {"type": "crypt", "size": "dynamic", "iv_tweak": "0", "encryption": CIPHER,
                               "sector_size": 4096, "integrity": {"type": "hmac(sha256)", "key_size": 32}}},
            "tokens": {}, "config": {},
        }
        check_header(metadata)
        for path, value in (
            ("keyslots.1", {}), ("keyslots.0.key_size", 64), ("keyslots.0.type", "luks1"),
            ("keyslots.0.area.encryption", "cipher_null"), ("keyslots.0.kdf.type", "pbkdf2"),
            ("segments.0.encryption", "cipher_null"), ("segments.0.sector_size", 512),
            ("segments.0.integrity.key_size", 16), ("segments.0.integrity.type", "crc32c"),
            ("segments.0.flags", ["other"]), ("segments.1", {}), ("tokens.0", {}),
            ("config.flags", ["allow-discards"]), ("segments.0.integrity", None),
        ):
            data = copy.deepcopy(metadata)
            fields = path.split(".")
            dst = data
            for field in fields[:-1]:
                dst = dst[field]
            dst[fields[-1]] = value
            with self.subTest(path=path), self.assertRaises(Refused):
                check_header(data)

    def test_key_only_goes_to_binary_stdin(self):
        key = b"\n\0" + os.urandom(30)
        with mock.patch("subprocess.run") as execute:
            run("cryptsetup", "open", key=key)
            self.assertEqual(execute.call_args.args[0], ("cryptsetup", "open"))
            self.assertIs(execute.call_args.kwargs["input"], key)
            self.assertEqual(set(execute.call_args.kwargs["env"]), {"LC_ALL", "PATH"})
            with self.assertRaises(Refused):
                run("cryptsetup", "open", key=key[:-1])

    def test_refuse_non_block_device(self):
        with self.assertRaises(Refused):
            Volume(Path(__file__))

    def test_cryptsetup_minimum_version(self):
        with mock.patch.object(Path, "stat", return_value=mock.Mock(st_mode=0o60000)):
            for version in [b"cryptsetup 2.8.0", b"cryptsetup 2.7.5", b"unknown"]:
                with mock.patch("persist.volume.run", return_value=version), self.assertRaises(Refused):
                    Volume("/dev/null")

    def test_open_uses_the_checked_copy_and_cleans_up_on_mount_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            volume = Volume.__new__(Volume)
            volume.device, volume.directory, volume.mapper = root/"device", root/"mnt", root/"mapper"
            volume.cryptsetup, volume.name = "cryptsetup", "test"
            key, digest = os.urandom(32), os.urandom(32)
            with (mock.patch("persist.volume.kernel_events"),
                  mock.patch.object(volume, "header") as header, mock.patch.object(volume, "check_integrity"),
                  mock.patch("persist.volume.run", side_effect=[None, OSError(), None]) as command):
                header.return_value.__enter__.return_value = (root/"ram", digest)
                with self.assertRaises(OSError), volume.mounted(key, digest, fresh=False):
                    self.fail("mount failed")
                header.assert_called_once_with(digest)
                self.assertEqual(command.call_args_list, [
                    mock.call("cryptsetup", "open", "--type", "luks2", "--header", root/"ram",
                              "--key-file=-", "--keyfile-size=32", volume.device, "test", key=key),
                    mock.call("mount", "-t", "ext4", "-o", "nodev,nosuid", volume.mapper, volume.directory),
                    mock.call("cryptsetup", "close", "test"),
                ])

    def test_watcher_stops_consumers_on_first_failure(self):
        for failure in [Refused("bad sector"), OSError("no status")]:
            volume = Volume.__new__(Volume)
            events = []
            volume.events = 10
            with (mock.patch.object(volume, "check_integrity", side_effect=[None, failure]),
                  mock.patch("select.poll") as poll, mock.patch("time.monotonic", side_effect=[0, 0, 1]),
                  self.assertRaises(type(failure))):
                poll.return_value.poll.return_value = []
                volume.watch(ready=lambda: events.append("ready"), stop_consumers=lambda: events.append("stop"))
            self.assertEqual(events, ["ready", "stop"])

    def test_kernel_stream_ignores_only_identified_errors_on_other_disks(self):
        error = b"device-mapper: crypt: dm-%d: INTEGRITY AEAD ERROR, sector 5"
        mapper = Path("/dev/mapper/test")
        with mock.patch("persist.volume.mapped_devices", return_value=(Path("dm-1"), Path("dm-0"))):
            with mock.patch("os.read", side_effect=[error % 10, BlockingIOError()]):
                check_events(10, mapper)
            for device in (0, 1):
                with (mock.patch("os.read", side_effect=[error % 2, error % device, BlockingIOError()]),
                      self.assertRaises(Refused)):
                    check_events(10, mapper)

    def test_kernel_stream_refuses_unknown_authentication_failures_and_lost_records(self):
        for fault in (b"INTEGRITY AEAD ERROR", BrokenPipeError(), b""):
            with mock.patch("os.read", side_effect=[b"unrelated", fault]), self.assertRaises(Refused):
                check_events(10, Path("/dev/mapper/test"))
        with mock.patch("os.read", side_effect=[b"unrelated", BlockingIOError()]):
            check_events(10, Path("/dev/mapper/test"))
