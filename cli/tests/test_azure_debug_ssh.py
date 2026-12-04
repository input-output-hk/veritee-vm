import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from typer.testing import CliRunner

from veritee import cli, ssh_keys


ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / 'veritee-os/mkosi/rootfs/mkosi.debug/usr/lib/veritee/azure-debug-ssh.py'
SPEC = importlib.util.spec_from_file_location('azure_debug_ssh', PATH)
guest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest)


def key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


class AzureDebugSshTests(unittest.TestCase):
    def test_metadata_keys_replace_existing_access_with_private_permissions(self):
        first, second = key(), key()
        keys = guest.public_keys([{'keyData': first+' developer'},
                                  {'keyData': second}, {'keyData': first}])
        self.assertEqual(keys, [first, second])
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/'.ssh'
            target.mkdir()
            (target/'authorized_keys').write_text('old access\n')
            guest.install_keys(keys, target)
            self.assertEqual((target/'authorized_keys').read_text(), first+'\n'+second+'\n')
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            self.assertEqual((target/'authorized_keys').stat().st_mode & 0o777, 0o600)

    def test_empty_keys_options_and_invalid_keys_fail_closed(self):
        for value in ([], [{'keyData': 'command=whoami '+key()}],
                      [{'keyData': 'ssh-ed25519 invalid'}], [{'keyData': key()+'\n'+key()}]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                guest.public_keys(value)

    def test_both_clouds_require_an_explicit_single_source_address(self):
        self.assertEqual(ssh_keys.validate_source('192.0.2.1/32'), '192.0.2.1/32')
        for value in (None, '', '0.0.0.0/0', '192.0.2.0/24', '2001:db8::1/128'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ssh_keys.validate_source(value)

    def test_release_options_cannot_enable_debug_ssh(self):
        with mock.patch.object(cli, 'load_app_metadata') as load:
            response = CliRunner().invoke(cli.app, ['create-vm', '--azuresnp', '--ssh-key', key()])
        self.assertNotEqual(response.exit_code, 0)
        load.assert_not_called()


if __name__ == '__main__':
    unittest.main()
