from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from veritee.ssh_keys import collect_public_keys


def public_key():
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


class PublicKeyInputTests(unittest.TestCase):
    def test_multiple_keys_from_file_and_inline_are_validated_and_deduplicated(self):
        first, second, third = public_key(), public_key(), public_key()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'team.pub'
            path.write_text('# Team access\n\n' + first + ' laptop\r\n' + second + ' backup\n')
            result = collect_public_keys([str(path), first + ' repeated', third], interactive=False)
        self.assertEqual(result, [first, second, third])

    def test_interactive_input_uses_the_same_file_and_inline_parser(self):
        first, second = public_key(), public_key()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'team.pub';path.write_text(first + '\n')
            answers = iter([str(path), second, ''])
            result = collect_public_keys(interactive=True, prompt=lambda message: next(answers))
        self.assertEqual(result, [first, second])

    def test_private_keys_options_empty_and_invalid_values_are_rejected(self):
        for value in ['', 'ssh-ed25519 invalid', '-----BEGIN OPENSSH PRIVATE KEY-----']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                collect_public_keys([value], interactive=False)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            for contents in ['-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n',
                             'command="echo wrong" ' + public_key(), '# No keys\n']:
                path.write_text(contents)
                with self.subTest(contents=contents[:20]), self.assertRaises(ValueError):
                    collect_public_keys([str(path)], interactive=False)

    def test_noninteractive_missing_keys_fail_instead_of_prompting(self):
        with self.assertRaisesRegex(ValueError, '--ssh-key'):
            collect_public_keys(interactive=False)


if __name__ == '__main__':
    unittest.main()
