import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from typer.testing import CliRunner

from veritee import aws, build, cli, os_release


ROOT = Path(__file__).resolve().parents[2]
SOURCE = {'commit': 'a' * 40, 'tree': 'b' * 40, 'modified': True}


class AwsBuildTests(unittest.TestCase):
    def test_build_inputs_bind_the_unit_mask_target_without_reading_it(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = self._repository(directory)
            link = repo / 'veritee-os/mkosi/aws/common/mkosi.extra/etc/systemd/system/systemd-pcrmachine.service'
            link.parent.mkdir(parents=True)
            link.symlink_to('/dev/null')
            name = link.relative_to(repo).as_posix()
            original = aws._inputs(repo)[name]
            self.assertEqual(original, os_release.digest(b'symlink\0/dev/null'))
            link.unlink()
            link.symlink_to('/different-target')
            self.assertNotEqual(aws._inputs(repo)[name], original)

    def test_aws_projects_require_an_explicit_provider(self):
        source = ROOT / 'examples/aws-proof-server'
        metadata = json.loads((source / 'metadata.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            for provider in (None, '', 'azure'):
                candidate = {**metadata, 'provider': provider}
                if provider is None:
                    candidate.pop('provider')
                (project / 'metadata.json').write_text(json.dumps(candidate))
                with self.subTest(provider=provider), self.assertRaisesRegex(ValueError, 'explicit.*provider'):
                    aws.validate_project(project)

    def test_deployment_default_image_comes_from_repository_not_current_directory(self):
        from veritee import aws_deploy, ssh_keys
        for debug in (False, True):
            with self.subTest(debug=debug), CliRunner().isolated_filesystem():
                repository = Path.cwd()
                (repository / 'subdirectory').mkdir()
                os.chdir(repository / 'subdirectory')
                flags = ['--debug', '--ssh-key', 'fixture'] if debug else []
                with mock.patch.object(cli, 'repo_root_from_cwd', return_value=repository), \
                     mock.patch.object(ssh_keys, 'collect_public_keys', return_value=['fixture']), \
                     mock.patch.object(aws_deploy, 'create', return_value={}) as create:
                    result = CliRunner().invoke(cli.app, ['create-aws-vm',
                        '--account-id', '222222222222', '--subnet-id', 'subnet-fixture', *flags])
                self.assertEqual(result.exit_code, 0, result.exception)
                self.assertEqual(create.call_args.args[0], repository)
                self.assertEqual(create.call_args.kwargs['image_dir'],
                    repository / ('local-aws-app-debug' if debug else 'local-aws-app'))

    def test_deployment_preserves_an_explicit_image_directory(self):
        from veritee import aws_deploy
        with mock.patch.object(aws_deploy, 'create', return_value={}) as create:
            result = CliRunner().invoke(cli.app, ['create-aws-vm', '--account-id', '222222222222',
                '--subnet-id', 'subnet-fixture', '--image-dir', 'my-image'])
        self.assertEqual(result.exit_code, 0, result.exception)
        self.assertEqual(create.call_args.kwargs['image_dir'], Path('my-image'))

    def test_bare_snp_project_rejects_unenforced_security_configuration(self):
        source = ROOT / 'examples/aws-proof-server'
        aws.validate_project(source)
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / 'run.d').mkdir()
            metadata = json.loads((source / 'metadata.json').read_text())
            for name in ('main', 'docker-compose.yml', 'Caddyfile.template'):
                (project / 'run.d' / name).write_bytes((source / 'run.d' / name).read_bytes())
            for field in ('outbound', 'outbound_policy_version', 'platform_outbound', 'egress_profile'):
                with self.subTest(field=field):
                    (project / 'metadata.json').write_text(json.dumps({**metadata, field: []}))
                    with self.assertRaisesRegex(ValueError, 'does not enforce'):
                        aws.validate_project(project)
            (project / 'metadata.json').write_text(json.dumps(metadata))
            (project / 'run.d/docker-compose.yml').write_text('services: {app: {devices: [/dev/tpm0]}}')
            with self.assertRaisesRegex(ValueError, 'TPM device'):
                aws.validate_project(project)

    def test_cli_routes_aws_without_generating_azure_measurements(self):
        with mock.patch.object(aws, 'build_image', return_value='built') as aws_build, \
                mock.patch.object(cli, 'write_pcr_measurements') as pcrs, \
                mock.patch.object(cli, 'write_os_security_files') as policy:
            result = CliRunner().invoke(cli.app, ['build-base-os-image', '--provider', 'aws'])
        self.assertEqual(result.exit_code, 0, result.exception)
        aws_build.assert_called_once_with(Path.cwd(), verbose=False, run=cli.run_native_build, debug=False)
        pcrs.assert_not_called()
        policy.assert_not_called()

    def test_incompatible_options_fail_before_starting_any_builder(self):
        for flags in (['--azuresnp'], ['--attestation-mode', 'maa'], ['--allow-unbound-attestation']):
            with self.subTest(flags=flags), mock.patch.object(aws, 'build_image') as aws_build, \
                    mock.patch.object(cli, 'run_native_build') as native:
                result = CliRunner().invoke(cli.app, ['build-base-os-image', '--provider', 'aws', *flags])
                self.assertNotEqual(result.exit_code, 0)
                aws_build.assert_not_called()
                native.assert_not_called()

    def test_backend_rejects_cross_provider_profiles_before_docker(self):
        cases = [('aws', 'config-azure.yaml', 'raw-sev-snp', False),
                 ('aws', 'config-aws.yaml', 'maa', False),
                 ('aws', 'config-aws.yaml', 'raw-sev-snp', True),
                 ('azure', 'config-aws.yaml', 'raw-sev-snp', False)]
        for provider, profile, mode, unbound in cases:
            with self.subTest(provider=provider, profile=profile, mode=mode, unbound=unbound), \
                    mock.patch.object(build, 'ensure_builder') as builder:
                command = build.base_command(profile, mode, unbound, provider=provider)
                with self.assertRaises(build.BuildError):
                    build.run(command, repo=ROOT)
                builder.assert_not_called()

    def _repository(self, directory):
        repo = Path(directory)
        for filename in ('build/Dockerfile', 'build/snp-os.sh', 'build/aws-snpguest-lock.patch',
                         'build/python-build.lock',
                         'services/attestation_server.service',
                         'update_systemd.sh', 'veritee-os/config-aws.yaml', 'veritee-os/config-aws.debug.yaml',
                         'veritee-os/bootstrap/ca-certificates_20250419_all.deb',
                         'veritee-os/mkosi/rootfs/mkosi.conf.j2',
                         'veritee-os/mkosi/rootfs/mkosi.postinst.j2',
                         'veritee-os/mkosi/rootfs/blacklist.conf'):
            p = repo / filename
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b'fixture\n')
        for phase in ('common', 'rootfs', 'initrd'):
            path = repo / f'veritee-os/mkosi/aws/{phase}/mkosi.extra/etc/build-input'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(phase.encode() + b'\n')
        for filename in ('server/attestation_server/Cargo.toml',
                         'server/attestation_server/Cargo.lock',
                         'server/attestation_server/src/aws.rs',
                         'server/akx/Cargo.toml', 'server/akx/src/lib.rs'):
            path = repo / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture\n')
        helper = repo / 'veritee-os/mkosi/rootfs/mkosi.extra/usr/lib/temenos/mount-persist'
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_bytes(b'fixture\n')
        for shared in ('veritee-os/mkosi/rootfs/mkosi.extra/etc/fstab',
                       'veritee-os/mkosi/rootfs/mkosi.extra/etc/systemd/system/var-lib-containerd.mount'):
            path = repo / shared
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / shared).read_bytes())
        partitions = repo / 'veritee-os/mkosi/rootfs/mkosi.repart'
        partitions.mkdir(parents=True)
        for name in ('00-esp.conf', '10-root.conf', '11-root-verity.conf'):
            (partitions / name).write_bytes((ROOT / 'veritee-os/mkosi/rootfs/mkosi.repart' / name).read_bytes())
        return repo

    def test_build_record_retains_actual_inputs_and_separate_aws_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = self._repository(directory)
            def execute(command, **kwargs):
                self.assertIn('aws-snp-base', command)
                self.assertIn('config-aws.yaml', command)
                output = repo / aws.OUTPUT_DIR
                output.mkdir()
                (output / 'disk.raw').write_bytes(b'AWS disk')
                (output / 'disk.manifest').write_text('{"packages": []}')
                (output / 'initrd_image.cpio.zst').write_bytes(b'initrd')
                (output / 'initrd.manifest').write_text('{"packages": []}')
                (output / 'boot.efi').write_bytes(b'UKI')
                (output / 'aws-pcrs.json').write_text(json.dumps({'Measurements': {
                    'HashAlgorithm': 'SHA384', 'PCR4': '04' * 48, 'PCR12': '00' * 48}}))
                return 'built'
            with mock.patch.object(os_release, 'source_identity', return_value=SOURCE):
                aws.build_image(repo, verbose=False, run=execute)
            output = repo / aws.OUTPUT_DIR
            record = json.loads((output / 'aws-build.json').read_text())
            self.assertEqual(record['provider'], 'aws')
            self.assertEqual(record['source'], SOURCE)
            self.assertEqual(record['attestation_device'], '/dev/sev-guest')
            self.assertEqual(record['tpm_support'], 'v2.0')
            self.assertEqual(record['boot_measurements']['bank'], 'sha384')
            self.assertEqual(record['boot_measurements']['pcrs'], {'4': '04' * 48, '12': '00' * 48})
            self.assertEqual(record['vmpl'], 0)
            self.assertEqual(record['inputs']['build/snp-os.sh'], os_release.digest(b'fixture\n'))
            shared_root = 'veritee-os/mkosi/rootfs/mkosi.repart/10-root.conf'
            self.assertEqual(record['inputs'][shared_root], os_release.digest((ROOT / shared_root).read_bytes()))
            for shared in ('veritee-os/mkosi/rootfs/mkosi.extra/etc/fstab',
                           'veritee-os/mkosi/rootfs/mkosi.extra/etc/systemd/system/var-lib-containerd.mount'):
                self.assertEqual(record['inputs'][shared], os_release.digest((ROOT / shared).read_bytes()))
            for phase in ('common', 'rootfs', 'initrd'):
                path = f'veritee-os/mkosi/aws/{phase}/mkosi.extra/etc/build-input'
                self.assertEqual(record['inputs'][path], os_release.digest(phase.encode() + b'\n'))
            self.assertEqual(record['artifacts'][0]['sha256'], os_release.digest(b'AWS disk'))
            self.assertFalse((output / 'pcrs.json').exists())
            self.assertFalse((output / 'os-build.json').exists())
            self.assertFalse((repo / 'local-base-os').exists())

    def test_boot_policy_rejects_another_bank_or_external_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'aws-pcrs.json'
            for algorithm, pcr4, pcr12 in (('SHA256', '04' * 32, '00' * 32),
                                          ('SHA384', '04' * 48, '12' * 48),
                                          ('SHA384', '04' * 32, '00' * 48),
                                          ('SHA384', 'AB' * 48, '00' * 48)):
                with self.subTest(algorithm=algorithm, pcr4=pcr4, pcr12=pcr12):
                    output.write_text(json.dumps({'Measurements': {
                        'HashAlgorithm': algorithm, 'PCR4': pcr4, 'PCR12': pcr12}}))
                    with self.assertRaises(ValueError):
                        aws.boot_measurements(directory)

    def test_aws_build_rejects_input_drift_even_when_git_was_already_dirty(self):
        for relative in ('veritee-os/config-aws.yaml',
                         'server/attestation_server/src/aws.rs',
                         'veritee-os/mkosi/rootfs/mkosi.extra/etc/fstab'):
            with self.subTest(input=relative), tempfile.TemporaryDirectory() as directory:
                repo = self._repository(directory)
                def change_source(*args, **kwargs):
                    (repo / relative).write_text('changed during build')
                with mock.patch.object(os_release, 'source_identity', return_value=SOURCE):
                    with self.assertRaisesRegex(ValueError, 'Source changed'):
                        aws.build_image(repo, verbose=False, run=change_source)

    def test_existing_azure_measurements_in_aws_output_fail_before_build(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            output = repo / aws.OUTPUT_DIR
            output.mkdir()
            (output / 'pcrs.json').write_text('{"measurements": {"4": "old Azure value"}}')
            run = mock.Mock()
            with self.assertRaisesRegex(ValueError, 'Azure measurement'):
                aws.build_image(repo, verbose=False, run=run)
            run.assert_not_called()

    def test_guest_collector_passes_exact_client_data_to_vmpl_zero_and_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / 'request.bin'
            request.write_bytes(bytes(range(64)))
            tool = root / 'snpguest'
            tool.write_text('''#!/usr/bin/env python3
import json, pathlib, sys
with pathlib.Path(__file__).with_name('calls.jsonl').open('a') as f:
    f.write(json.dumps(sys.argv[1:])+'\\n')
if sys.argv[1]=='report':
    pathlib.Path(sys.argv[2]).write_bytes(pathlib.Path(sys.argv[3]).read_bytes())
elif sys.argv[1]=='certificates':
    pathlib.Path(sys.argv[3]).mkdir()
else:
    print('fixture report')
''')
            tool.chmod(0o755)
            source = ROOT / 'veritee-os/mkosi/aws/rootfs/mkosi.extra/usr/local/bin/veritee-snp-report'
            # Substitute only the device check in this test; there is no SNP hardware here.
            collector = root / 'collector'
            collector.write_text(source.read_text().replace('/dev/sev-guest', '/dev/null'))
            env = {**os.environ, 'PATH': str(root) + ':' + os.environ['PATH']}
            output = root / 'evidence'
            result = subprocess.run(['bash', str(collector), str(request), str(output)], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((output / 'report-data.bin').read_bytes(), request.read_bytes())
            calls = [json.loads(line) for line in (root / 'calls.jsonl').read_text().splitlines()]
            self.assertEqual(calls[0], ['report', str(output / 'report.bin'), str(output / 'report-data.bin'), '--vmpl', '0'])
            self.assertNotIn('--random', sum(calls, []))
            self.assertNotIn('--platform', sum(calls, []))
            before = (output / 'report.bin').read_bytes()
            repeated = subprocess.run(['bash', str(collector), str(request), str(output)], env=env,
                                      capture_output=True, text=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual((output / 'report.bin').read_bytes(), before)
            for size in (63, 65):
                request.write_bytes(b'x' * size)
                invalid = subprocess.run(['bash', str(collector), str(request), str(root / str(size))],
                                         env=env, capture_output=True, text=True)
                self.assertNotEqual(invalid.returncode, 0)
                self.assertFalse((root / str(size)).exists())


if __name__ == '__main__':
    unittest.main()
