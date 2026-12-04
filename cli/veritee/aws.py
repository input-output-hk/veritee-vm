"""Build records for the AWS bare-attestation prototype."""
from pathlib import Path
import json
import re
import shutil
import tempfile

from . import build, os_release


OUTPUT_DIR = Path('local-aws-snp')
DEBUG_OUTPUT_DIR = Path('local-aws-snp-debug')


def boot_measurements(directory):
    """Standard UEFI boot: the UKI and its external command line are checked."""
    data = json.loads((Path(directory) / 'aws-pcrs.json').read_text())['Measurements']
    if data['HashAlgorithm'] != 'SHA384':
        raise ValueError('AWS NitroTPM boot policy requires SHA384')
    pcrs = {index: data['PCR' + index] for index in ('4', '12')}
    if any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{96}', value)
           for value in pcrs.values()) or pcrs['12'] != '0' * 96:
        raise ValueError('Invalid AWS standard-boot PCR measurements')
    return {'profile': 'aws-uefi-uki-sha384-v1', 'bank': 'sha384',
            'secure_boot': False, 'pcrs': pcrs,
            'calculator': {'name': 'nitro-tpm-pcr-compute', 'version': '1.2.0',
                           'source_sha256': '6c53dff9d4d2062940b045d0400d4b332b74fec76c62746a6fa8090e10925ef3'}}


def _inputs(repository):
    files = [repository / path for path in (
        'build/Dockerfile', 'build/snp-os.sh', 'build/aws-snpguest-lock.patch',
        'build/python-build.lock',
        'services/attestation_server.service',
        'update_systemd.sh', 'veritee-os/config-aws.yaml', 'veritee-os/config-aws.debug.yaml',
        'veritee-os/bootstrap/ca-certificates_20250419_all.deb',
        'veritee-os/mkosi/rootfs/mkosi.extra/etc/fstab',
        'veritee-os/mkosi/rootfs/mkosi.extra/etc/systemd/system/var-lib-containerd.mount',
        'veritee-os/mkosi/rootfs/mkosi.extra/usr/lib/temenos/mount-persist',
        'veritee-os/mkosi/rootfs/mkosi.conf.j2',
        'veritee-os/mkosi/rootfs/mkosi.postinst.j2',
        'veritee-os/mkosi/rootfs/blacklist.conf',
    )]
    for directory in ('veritee-os/mkosi/aws', 'veritee-os/mkosi/initrd',
                      'veritee-os/mkosi/rootfs/mkosi.repart',
                      'veritee-os/render_template', 'veritee-os/docker-apt'):
        files.extend(p for p in (repository / directory).rglob('*')
                     if (p.is_file() or p.is_symlink()) and '__pycache__' not in p.parts and not p.name.endswith('.pyc'))
    for directory in ('server/attestation_server', 'server/akx'):
        files.extend(p for p in (repository / directory).rglob('*')
                     if p.is_file() and 'target' not in p.parts)
    # A /dev/null unit mask is a measured input even though its target is not a
    # regular file. Record link identity without following it outside the tree.
    return {str(p.relative_to(repository)): os_release.digest(
        b'symlink\0' + str(p.readlink()).encode() if p.is_symlink() else p.read_bytes())
        for p in sorted(files)}


def build_image(repository, *, verbose, run, debug=False):
    repository = Path(repository).resolve()
    output = repository / (DEBUG_OUTPUT_DIR if debug else OUTPUT_DIR)
    if any((output / name).exists() for name in ('pcrs.json', 'os-build.json', 'policy.json')):
        raise ValueError('AWS output contains Azure measurement/approval files; use a clean local-aws-snp directory')
    source = os_release.source_identity(repository)
    inputs = _inputs(repository)
    profile = 'config-aws.debug.yaml' if debug else 'config-aws.yaml'
    command = build.base_command(profile, 'raw-sev-snp', False, provider='aws')
    transcript = run(command, verbose=verbose, cwd=repository)
    if os_release.source_identity(repository) != source or _inputs(repository) != inputs:
        raise ValueError('Source changed during AWS image build')
    record = {
        'version': 1,
        'provider': 'aws',
        'purpose': 'bare_attestation_prototype',
        'source': source,
        'command': command,
        'attestation_mode': 'raw-sev-snp',
        'attestation_device': '/dev/sev-guest',
        'tpm_support': 'v2.0',
        'boot_measurements': boot_measurements(output),
        'vmpl': 0,
        'debug': debug,
        'inputs': inputs,
        'recipe': {
            'docker_target': 'aws-snp-os-builder',
            'dockerfile_sha256': os_release.digest((repository / 'build/Dockerfile').read_bytes()),
            'profile_sha256': os_release.digest((repository / 'veritee-os' / profile).read_bytes()),
        },
        'artifacts': [os_release.file_descriptor(output / name) for name in
                      ('disk.raw', 'disk.manifest', 'initrd_image.cpio.zst', 'initrd.manifest',
                       'boot.efi', 'aws-pcrs.json')],
    }
    # This is a build record, not an Azure OS approval or a live SNP measurement.
    (output / 'aws-build.json').write_text(os_release.canonical(record), encoding='utf-8')
    print(f'AWS bare-attestation image: {output / "disk.raw"}')
    print('Build record: ' + str(output / 'aws-build.json'))
    return transcript


def validate_project(source):
    """Reject configuration that this bare-SNP prototype cannot enforce."""
    from . import packaging_validation
    source = Path(source)
    metadata = json.loads((source / 'metadata.json').read_text())
    image = metadata['app_container_image']
    packaging_validation.require_pinned_image(image, 'app_container_image')
    if metadata.get('provider') != 'aws':
        raise ValueError('The AWS prototype requires an explicit "provider": "aws" in project metadata')
    if any(field in metadata for field in ('outbound', 'outbound_policy_version', 'platform_outbound', 'egress_profile')):
        raise ValueError('The AWS prototype does not enforce Azure egress policies')
    for name in ('run.d/main', 'run.d/docker-compose.yml', 'run.d/Caddyfile.template'):
        if not (source / name).is_file():
            raise ValueError(f'Missing AWS application runtime input: {name}')
    # An Azure evidence helper cannot provide raw SNP reports on this guest.
    if '/dev/tpm' in (source / 'run.d/docker-compose.yml').read_text():
        raise ValueError('AWS prototype projects must not request a TPM device')
    return metadata


def package_image(repository, *, app_dir, base_os_dir, debug, persist_size, verbose,
                  run, extract_root, registry='', token=''):
    """Reuse the application-disk recipe, without Azure/TPM registration files."""
    from . import aws_deploy, packaging_validation
    repository, source = Path(repository).resolve(), Path(app_dir).resolve()
    disk, parent = aws_deploy.validate_image(base_os_dir, debug)
    metadata = validate_project(source)
    image = metadata['app_container_image']
    before = packaging_validation.source_tree(source)
    output = repository / ('local-aws-app-debug' if debug else 'local-aws-app')
    staging_parent = repository / '.temenos/app-build'
    staging_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='aws-', dir=staging_parent) as directory:
        staged = Path(directory) / 'project'
        def exclude(parent_path, names):
            relative = Path(parent_path).relative_to(source)
            return {n for n in names if packaging_validation.excluded_path((relative / n).as_posix())}
        shutil.copytree(source, staged, ignore=exclude)
        command = build.application_command('extend', app_dir=str(staged), image=image,
            guest_image='', tls_mode='internal', persist_size=persist_size,
            provider='aws', os_dir=disk.parent, debug=debug)
        transcript = run(command, verbose=verbose, cwd=repository, registry=registry, acr_token=token)
    if packaging_validation.source_tree(source) != before:
        raise ValueError('Application source changed while packaging')
    aws_deploy.validate_image(disk.parent, debug)
    for name in ('boot.efi', 'aws-pcrs.json'):
        shutil.copyfile(disk.parent / name, output / name)
    record = {'version': 1, 'provider': 'aws', 'purpose': 'bare_attestation_prototype',
              'artifact_type': 'deployable_vm', 'attestation_mode': 'raw-sev-snp',
              'attestation_device': '/dev/sev-guest', 'vmpl': 0, 'debug': debug,
              'tpm_support': parent['tpm_support'],
              'boot_measurements': parent['boot_measurements'],
              'source': os_release.source_identity(repository), 'base_os': parent,
              'app_container_image': image, 'app_source': before,
              'application_root_hash': extract_root(output / 'disk.manifest', require_app_label=True),
              'egress_policy_enforced': False,
              'artifacts': [os_release.file_descriptor(output / name) for name in
                            ('disk.raw', 'disk.manifest', 'boot.efi', 'aws-pcrs.json')]}
    (output / 'aws-build.json').write_text(os_release.canonical(record))
    print('AWS application image: ' + str(output / 'disk.raw'))
    print('Application filesystem root: ' + record['application_root_hash'])
    return transcript
