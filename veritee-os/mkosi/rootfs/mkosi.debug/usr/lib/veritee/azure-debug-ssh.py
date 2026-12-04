"""Install launch-time public keys in the Azure debug profile only."""
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile


def public_keys(metadata):
    if not isinstance(metadata, list) or not 1 <= len(metadata) <= 64:
        raise ValueError('Azure debug SSH requires 1-64 public keys')
    keys = []
    for entry in metadata:
        value = entry.get('keyData', '') if isinstance(entry, dict) else ''
        if not isinstance(value, str) or '\n' in value.strip() or '\r' in value:
            raise ValueError('Invalid public SSH key in Azure metadata')
        parts = value.split()
        if len(parts) < 2 or parts[0] not in ('ssh-ed25519', 'ssh-rsa',
                'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
            raise ValueError('Azure metadata must contain plain public SSH keys')
        key = ' '.join(parts[:2])
        result = subprocess.run(['ssh-keygen', '-lf', '/dev/stdin'], input=key+'\n',
                                text=True, capture_output=True)
        if result.returncode or (parts[0] == 'ssh-rsa' and int(result.stdout.split()[0]) < 2048):
            raise ValueError('Invalid public SSH key in Azure metadata')
        if key not in keys:
            keys.append(key)
    return keys


def install_keys(keys, directory=Path('/root/.ssh')):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    with tempfile.NamedTemporaryFile(mode='w', dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write('\n'.join(keys)+'\n')
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(directory/'authorized_keys')
        finally:
            temporary.unlink(missing_ok=True)


def main():
    connection = http.client.HTTPConnection('169.254.169.254', timeout=5)
    try:
        connection.request('GET', '/metadata/instance/compute/publicKeys?api-version=2021-02-01',
                           headers={'Metadata': 'true'})
        response = connection.getresponse()
        body = response.read(65537)
        if response.status != 200 or len(body) > 65536:
            raise ValueError('Azure public-key metadata unavailable or too large')
        install_keys(public_keys(json.loads(body)))
    finally:
        connection.close()


if __name__ == '__main__':
    main()
