import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import yaml
from unittest import mock

from veritee import aws_deploy, os_release


class SnapshotClient:
    def __init__(self, corrupt=False):
        self.blocks = {}
        self.corrupt = corrupt
        self.completed = False

    def start_snapshot(self, **args):
        assert args['Encrypted'] is True
        return {'SnapshotId': 'snap-fixture', 'BlockSize': aws_deploy.BLOCK_SIZE}

    def put_snapshot_block(self, **args):
        data = args['BlockData']
        assert len(data) == aws_deploy.BLOCK_SIZE
        assert base64.b64encode(hashlib.sha256(data).digest()).decode() == args['Checksum']
        self.blocks[args['BlockIndex']] = data
        return {'Checksum': args['Checksum'], 'ChecksumAlgorithm': 'SHA256'}

    def complete_snapshot(self, **args):
        assert args['ChangedBlocksCount'] == len(self.blocks)
        self.completed = True

    def list_snapshot_blocks(self, **args):
        assert self.completed
        rows = [{'BlockIndex': i, 'BlockToken': str(i)} for i in self.blocks]
        if args.get('NextToken'):
            assert args['NextToken'] == 'next-page'
            return {'BlockSize': aws_deploy.BLOCK_SIZE, 'Blocks': rows[1:]}
        page = {'BlockSize': aws_deploy.BLOCK_SIZE, 'Blocks': rows[:1]}
        if len(rows) > 1:
            page['NextToken'] = 'next-page'
        return page

    def get_snapshot_block(self, **args):
        data = self.blocks[args['BlockIndex']]
        return {'BlockData': io.BytesIO(b'changed' if self.corrupt else data)}


class AwsDeploymentTests(unittest.TestCase):
    def test_application_https_is_public_and_ssh_is_scoped_only_in_debug(self):
        for debug, application in [(False, True), (True, True), (True, False), (False, False)]:
            with self.subTest(debug=debug, application=application), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.make_image(root)
                record = json.loads((root / 'aws-build.json').read_text())
                record['debug'] = debug
                if application:
                    record['application_root_hash'] = 'a' * 64
                (root / 'aws-build.json').write_text(json.dumps(record))
                sts, ec2, ebs, quotas, kms = [mock.Mock() for _ in range(5)]
                sts.get_caller_identity.return_value = {'Account': '222222222222'}
                ec2.describe_instance_types.return_value = {'InstanceTypes': [{
                    'ProcessorInfo': {'SupportedFeatures': ['amd-sev-snp']},
                    'SupportedBootModes': ['uefi'], 'VCpuInfo': {'DefaultVCpus': 2},
                    'NitroTpmSupport': 'supported', 'NitroTpmInfo': {'SupportedVersions': ['2.0']}}]}
                ec2.describe_subnets.return_value = {'Subnets': [{
                    'State': 'available', 'AvailabilityZone': 'eu-west-1a', 'VpcId': 'vpc-fixture'}]}
                ec2.describe_instance_type_offerings.return_value = {'InstanceTypeOfferings': [{}]}
                ec2.get_paginator.return_value.paginate.return_value = []
                quotas.get_service_quota.return_value = {'Quota': {'Value': 5}}
                ec2.get_ebs_default_kms_key_id.return_value = {'KmsKeyId': 'alias/aws/ebs'}
                kms.describe_key.return_value = {'KeyMetadata': {'KeyState': 'Enabled',
                    'KeyUsage': 'ENCRYPT_DECRYPT', 'KeySpec': 'SYMMETRIC_DEFAULT', 'Arn': 'key-arn'}}
                ec2.register_image.return_value = {'ImageId': 'ami-fixture'}
                ec2.create_security_group.return_value = {'GroupId': 'sg-fixture'}
                ec2.run_instances.return_value = {'Instances': [{'InstanceId': 'i-fixture'}]}
                ec2.describe_instances.return_value = {'Reservations': [{'Instances': [{
                    'CpuOptions': {'AmdSevSnp': 'enabled'}, 'BlockDeviceMappings': []}]}]}
                clients = {'sts': sts, 'ec2': ec2, 'ebs': ebs, 'service-quotas': quotas, 'kms': kms}
                with mock.patch.object(aws_deploy, 'session'), \
                     mock.patch.object(aws_deploy, 'client', side_effect=lambda sdk, name: clients[name]), \
                     mock.patch.object(aws_deploy, 'upload_snapshot', return_value='snap-fixture'), \
                     redirect_stdout(io.StringIO()):
                    aws_deploy.create(root, image_dir=root, profile='fixture', region='eu-west-1',
                        expected_account='222222222222', subnet_id='subnet-fixture', instance_type='m6a.large',
                        keys=['fixture'] if debug else [], ssh_cidr='192.0.2.1/32' if debug else None,
                        debug=debug, deployment_id='veritee-fixture')
                requests = ec2.authorize_security_group_ingress.call_args_list
                rules = [rule for call in requests for rule in call.kwargs['IpPermissions']]
                allowed = {rule['FromPort']: {r['CidrIp'] for r in rule['IpRanges']} for rule in rules}
                self.assertEqual(allowed.get(443, set()), {'0.0.0.0/0'} if application else set())
                self.assertEqual(allowed.get(22, set()), {'192.0.2.1/32'} if debug else set())
                self.assertEqual(set(allowed), ({443} if application else set()) | ({22} if debug else set()))
                network = ec2.run_instances.call_args.kwargs['NetworkInterfaces'][0]
                self.assertEqual(network['AssociatePublicIpAddress'], debug or application)
                self.assertEqual(ec2.register_image.call_args.kwargs['TpmSupport'], 'v2.0')
                saved = json.loads((root / '.temenos/deployments/aws/veritee-fixture/inventory.json').read_text())
                self.assertEqual(saved['tpm_support'], 'v2.0')

    def test_missing_nitrotpm_is_rejected_before_upload_or_launch(self):
        for tpm in [{}, {'NitroTpmSupport': 'unsupported'},
                    {'NitroTpmSupport': 'supported', 'NitroTpmInfo': {'SupportedVersions': ['1.2']}}]:
            with self.subTest(tpm=tpm), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.make_image(root)
                record = json.loads((root / 'aws-build.json').read_text())
                record['debug'] = False
                (root / 'aws-build.json').write_text(json.dumps(record))
                sts, ec2 = mock.Mock(), mock.Mock()
                sts.get_caller_identity.return_value = {'Account': '222222222222'}
                ec2.describe_instance_types.return_value = {'InstanceTypes': [{
                    'ProcessorInfo': {'SupportedFeatures': ['amd-sev-snp']},
                    'SupportedBootModes': ['uefi'], **tpm}]}
                with mock.patch.object(aws_deploy, 'session'), \
                     mock.patch.object(aws_deploy, 'client', side_effect=lambda sdk, name: {'sts': sts, 'ec2': ec2, 'ebs': mock.Mock()}[name]), \
                     mock.patch.object(aws_deploy, 'upload_snapshot') as upload, \
                     self.assertRaisesRegex(ValueError, 'NitroTPM 2.0'):
                    aws_deploy.create(root, image_dir=root, profile='fixture', region='eu-west-1',
                        expected_account='222222222222', subnet_id='subnet-fixture', instance_type='m6a.large',
                        keys=[], ssh_cidr=None, debug=False, deployment_id='veritee-fixture')
                upload.assert_not_called()
                ec2.register_image.assert_not_called()
                ec2.run_instances.assert_not_called()

    def test_debug_keys_are_attached_to_the_explicit_login_user(self):
        config = yaml.safe_load(aws_deploy.debug_user_data(['first-key', 'second-key']))
        self.assertEqual(config['users'][0]['name'], 'ubuntu')
        self.assertEqual(config['users'][0]['ssh_authorized_keys'], ['first-key', 'second-key'])
        self.assertFalse(config['ssh_pwauth'])
        self.assertTrue(config['users'][0]['lock_passwd'])

    def test_configured_encryption_key_is_resolved_before_snapshot_creation(self):
        kms = mock.Mock()
        kms.describe_key.return_value = {'KeyMetadata': {'KeyState': 'Enabled',
            'KeyUsage': 'ENCRYPT_DECRYPT', 'KeySpec': 'SYMMETRIC_DEFAULT', 'Arn': 'key-arn'}}
        self.assertEqual(aws_deploy.encryption_key(kms, 'alias/aws/ebs'), 'key-arn')
        kms.describe_key.assert_called_once_with(KeyId='alias/aws/ebs')

    def test_unusable_encryption_keys_are_rejected(self):
        for field,value in [('KeyState','Disabled'),('KeyUsage','SIGN_VERIFY'),('KeySpec','RSA_2048')]:
            key = {'KeyState':'Enabled','KeyUsage':'ENCRYPT_DECRYPT','KeySpec':'SYMMETRIC_DEFAULT'}
            key[field] = value
            kms = mock.Mock();kms.describe_key.return_value = {'KeyMetadata':key}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError,'not ready'):
                aws_deploy.encryption_key(kms, 'configured-key')

    def test_inventory_updates_remain_readable_private_and_leave_no_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'inventory.json'
            state = {'deployment_id': 'fixture'}
            aws_deploy.write_state(path, state, phase='uploading')
            self.assertEqual(json.loads(path.read_text())['phase'], 'uploading')
            aws_deploy.write_state(path, state, phase='instance-running', instance_id='i-fixture')
            saved = json.loads(path.read_text())
            self.assertEqual(saved['phase'], 'instance-running')
            self.assertEqual(saved['instance_id'], 'i-fixture')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual([p.name for p in Path(directory).iterdir()], ['inventory.json'])

    def test_upload_skips_zero_blocks_pads_tail_and_reads_back_exact_image_data(self):
        block = aws_deploy.BLOCK_SIZE
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'disk.raw'
            path.write_bytes(b'a'*block + bytes(block) + b'last bytes')
            ebs = SnapshotClient()
            updates = []
            result = aws_deploy.upload_snapshot(ebs, mock.Mock(), path,
                       name='fixture', tags=[], save=lambda **v: updates.append(v))
            self.assertEqual(result, 'snap-fixture')
            self.assertEqual(set(ebs.blocks), {0, 2})
            self.assertEqual(ebs.blocks[2], b'last bytes'.ljust(block, b'\0'))
            self.assertTrue(updates[-1]['snapshot_readback_verified'])

    def test_corrupt_snapshot_readback_fails_before_it_can_become_an_ami(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'disk.raw';path.write_bytes(b'fixture')
            with self.assertRaisesRegex(ValueError, 'read-back'):
                aws_deploy.upload_snapshot(SnapshotClient(corrupt=True), mock.Mock(), path,
                                          name='fixture', tags=[], save=lambda **v: None)

    def test_snapshot_index_lag_is_retried_before_readback(self):
        error = RuntimeError('snapshot index is not ready')
        error.response = {'Error': {'Code': 'ResourceNotFoundException'}}
        data = b'fixture'.ljust(aws_deploy.BLOCK_SIZE, b'\0')
        ebs = SnapshotClient()
        ebs.blocks = {0: data}
        ebs.list_snapshot_blocks = mock.Mock(side_effect=[error, {
            'BlockSize': aws_deploy.BLOCK_SIZE,
            'Blocks': [{'BlockIndex': 0, 'BlockToken': '0'}]}])
        updates = []
        with mock.patch.object(aws_deploy.time, 'sleep') as pause:
            aws_deploy.verify_snapshot(ebs, 'snap-fixture', [(0, hashlib.sha256(data).digest())],
                                      lambda **v: updates.append(v))
        pause.assert_called_once_with(5)
        self.assertEqual(ebs.list_snapshot_blocks.call_count, 2)
        self.assertEqual(updates[0]['phase'], 'waiting-for-snapshot-index')
        self.assertTrue(updates[-1]['snapshot_readback_verified'])

    def test_snapshot_index_wait_is_bounded_and_other_errors_are_not_retried(self):
        for code, attempts in [('ResourceNotFoundException', 60), ('AccessDeniedException', 1)]:
            error = RuntimeError('fixture error')
            error.response = {'Error': {'Code': code}}
            ebs = mock.Mock()
            ebs.list_snapshot_blocks.side_effect = error
            with self.subTest(code=code), mock.patch.object(aws_deploy.time, 'sleep') as pause:
                with self.assertRaises(RuntimeError):
                    aws_deploy.verify_snapshot(ebs, 'snap-fixture', [(0, bytes(32))], lambda **v: None)
                self.assertEqual(ebs.list_snapshot_blocks.call_count, attempts)
                self.assertEqual(pause.call_count, attempts - 1)
                ebs.get_snapshot_block.assert_not_called()

    def make_image(self, root):
        from veritee.aws import boot_measurements
        (root/'disk.raw').write_bytes(b'fixture disk')
        (root/'disk.manifest').write_text('{}')
        (root/'boot.efi').write_bytes(b'fixture UKI')
        (root/'aws-pcrs.json').write_text(json.dumps({'Measurements': {
            'HashAlgorithm': 'SHA384', 'PCR4': '04' * 48, 'PCR12': '00' * 48}}))
        record={'provider':'aws','purpose':'bare_attestation_prototype','debug':True,
                'attestation_mode':'raw-sev-snp',
                'tpm_support':'v2.0',
                'boot_measurements':boot_measurements(root),
                'artifacts':[os_release.file_descriptor(root/name) for name in
                             ['disk.raw','disk.manifest','boot.efi','aws-pcrs.json']]}
        (root/'aws-build.json').write_text(json.dumps(record))

    def test_image_drift_and_debug_mismatch_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);self.make_image(root)
            with self.assertRaisesRegex(ValueError, 'mode'):
                aws_deploy.validate_image(root, False)
            (root/'disk.raw').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'changed'):
                aws_deploy.validate_image(root, True)

    def test_boot_policy_and_retained_evidence_cannot_drift(self):
        for target in ('boot.efi', 'aws-pcrs.json', 'aws-build.json'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.make_image(root)
                if target == 'aws-build.json':
                    record = json.loads((root / target).read_text())
                    record['boot_measurements']['pcrs']['4'] = '00' * 48
                    (root / target).write_text(json.dumps(record))
                else:
                    (root / target).write_bytes(b'changed')
                with self.assertRaises(ValueError):
                    aws_deploy.validate_image(root, True)

    def test_snp_only_build_is_rejected_before_it_can_be_deployed_as_nitrotpm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_image(root)
            record = json.loads((root / 'aws-build.json').read_text())
            record.pop('tpm_support')
            (root / 'aws-build.json').write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, 'attestation mode'):
                aws_deploy.validate_image(root, True)

    def test_wrong_account_rejected_before_ec2_or_ebs_clients_are_created(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);self.make_image(root)
            sts=mock.Mock();sts.get_caller_identity.return_value={'Account':'111111111111'}
            with mock.patch.object(aws_deploy, 'session'), \
                 mock.patch.object(aws_deploy, 'client', return_value=sts) as factory:
                with self.assertRaisesRegex(ValueError, 'different account'):
                    aws_deploy.create(root, image_dir=root, profile='fixture', region='eu-west-1',
                        expected_account='222222222222', subnet_id='subnet-fixture',
                        instance_type='m6a.large', keys=['fixture'], ssh_cidr='192.0.2.1/32', debug=True)
                self.assertEqual([call.args[1] for call in factory.call_args_list], ['sts'])

    def test_ownership_guard_rejects_missing_or_unrelated_tags(self):
        for resource in [{}, {'Tags':[{'Key':aws_deploy.OWNER_TAG,'Value':'different'}]}]:
            with self.subTest(resource=resource), self.assertRaisesRegex(ValueError, 'ownership'):
                aws_deploy.require_owner(resource, 'fixture')

    def test_wide_ssh_ingress_and_unsupported_region_fail_before_sdk_access(self):
        for region, cidr in [('eu-west-1','0.0.0.0/0'), ('eu-north-1','192.0.2.1/32')]:
            with self.subTest(region=region), mock.patch.object(aws_deploy, 'session') as sdk:
                with self.assertRaises(ValueError):
                    aws_deploy.create('.', image_dir='missing', profile='fixture', region=region,
                        expected_account='222222222222', subnet_id='fixture', instance_type='m6a.large',
                        keys=['fixture'], ssh_cidr=cidr, debug=True)
                sdk.assert_not_called()


if __name__ == '__main__':
    unittest.main()
