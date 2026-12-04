"""Collect explicit public SSH keys for debug deployments."""
from pathlib import Path
import ipaddress
import sys

from cryptography.hazmat.primitives import serialization


def validate_source(value):
    try:
        network = ipaddress.ip_network(value, strict=True)
    except (TypeError, ValueError) as error:
        raise ValueError('Debug SSH needs an explicit IPv4 /32 source') from error
    if network.version != 4 or network.prefixlen != 32:
        raise ValueError('Debug SSH needs an explicit IPv4 /32 source')
    return str(network)


def normalize_public_key(value):
    """Accept one OpenSSH public key, without authorized_keys options."""
    value = value.strip()
    if not value or '\n' in value or '\r' in value:
        raise ValueError('Supply one OpenSSH public key per value')
    fields = value.split()
    if len(fields) < 2 or fields[0] not in ('ssh-ed25519', 'ssh-rsa',
            'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
        raise ValueError('Expected an OpenSSH public key, not a private key or authorized_keys options')
    try:
        key = serialization.load_ssh_public_key((' '.join(fields[:2])).encode('ascii'))
    except (ValueError, TypeError, UnicodeError) as error:
        raise ValueError('Invalid OpenSSH public key') from error
    if fields[0] == 'ssh-rsa' and key.key_size < 2048:
        raise ValueError('RSA public keys must contain at least 2048 bits')
    return ' '.join(fields[:2])


def collect_public_keys(values=(), *, interactive=None, prompt=input):
    keys = []

    def add(value):
        key = normalize_public_key(value)
        if key not in keys:
            keys.append(key)

    def read_file(path):
        content = Path(path).expanduser().read_text(encoding='utf-8')
        if 'PRIVATE KEY' in content:
            raise ValueError('A public-key file is required; private keys must stay on your machine')
        for line in content.splitlines():
            if line.strip() and not line.lstrip().startswith('#'):
                add(line)

    def consume(value):
        value = str(value).strip()
        if not value:
            raise ValueError('SSH key values cannot be empty')
        if 'PRIVATE KEY' in value:
            raise ValueError('Supply a public SSH key, never a private key')
        if value.split(maxsplit=1)[0] in ('ssh-ed25519', 'ssh-rsa',
                'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
            add(value)
        else:
            read_file(value)

    for value in values:
        consume(value)
    if not keys and (sys.stdin.isatty() if interactive is None else interactive):
        while True:
            value = prompt('SSH public key or public-key file (Enter to finish): ').strip()
            if not value:
                break
            consume(value)
    if not keys:
        raise ValueError('Debug access needs --ssh-key with a public key or public-key file')
    return keys
