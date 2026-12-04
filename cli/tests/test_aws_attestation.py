import copy
import unittest
from unittest import mock

try:
    import boto3
    from botocore.exceptions import ClientError, ReadTimeoutError
except ImportError:
    boto3 = None

from veritee import aws_attestation


INSTANCE = 'i-0123456789abcdef0'
MODULE = INSTANCE + '-tpm0123456789abcdef'
ACCOUNT = '123456789012'


class AwsAttestationTests(unittest.TestCase):
    def setUp(self):
        self.ec2 = mock.Mock()
        self.ec2.meta.region_name = 'eu-west-1'
        self.response = {'Reservations': [{'OwnerId': ACCOUNT, 'Instances': [{
            'InstanceId': INSTANCE, 'State': {'Name': 'running'},
            'CpuOptions': {'AmdSevSnp': 'enabled'}}]}]}
        self.ec2.describe_instances.return_value = self.response

    def check(self):
        return aws_attestation.lookup_snp_instance(self.ec2, MODULE, expected_account=ACCOUNT)

    def test_exact_signed_instance_is_queried_and_provider_scope_is_explicit(self):
        result = self.check()
        self.ec2.describe_instances.assert_called_once_with(InstanceIds=[INSTANCE])
        self.assertTrue(result['aws_confirmed_snp_enabled'])
        self.assertFalse(result['direct_snp_tpm_hardware_binding_proven'])
        self.assertEqual(result['account'], ACCOUNT)

    def test_missing_or_disabled_snp_is_rejected(self):
        instance = self.response['Reservations'][0]['Instances'][0]
        for value in (None, '', 'disabled', 'Enabled'):
            with self.subTest(value=value):
                instance['CpuOptions'] = {} if value is None else {'AmdSevSnp': value}
                with self.assertRaisesRegex(ValueError, 'confirmed SNP'):
                    self.check()

    def test_unrelated_instances_accounts_and_incomplete_responses_are_rejected(self):
        candidates = [{}, {'Reservations': []}, {'Reservations': [self.response['Reservations'][0]] * 2}]
        for field, value in (('OwnerId', '999999999999'), ('Instances', [])):
            changed = copy.deepcopy(self.response)
            changed['Reservations'][0][field] = value
            candidates.append(changed)
        for field, value in (('InstanceId', 'i-11111111111111111'), ('State', {'Name': 'stopped'})):
            changed = copy.deepcopy(self.response)
            changed['Reservations'][0]['Instances'][0][field] = value
            candidates.append(changed)
        for response in candidates:
            with self.subTest(response=response):
                self.ec2.describe_instances.return_value = response
                with self.assertRaises(ValueError):
                    self.check()

    @unittest.skipUnless(boto3, 'AWS CLI extra is not installed')
    def test_aws_denial_and_timeout_propagate_without_an_acceptance_fallback(self):
        for error in (ClientError({'Error': {'Code': 'UnauthorizedOperation', 'Message': 'denied'}},
                                  'DescribeInstances'), ReadTimeoutError(endpoint_url='https://ec2.eu-west-1.amazonaws.com')):
            with self.subTest(error=type(error).__name__):
                self.ec2.describe_instances.side_effect = error
                with self.assertRaises(type(error)):
                    self.check()

    def test_malformed_module_identity_is_rejected_before_an_aws_call(self):
        for module in ('', INSTANCE, MODULE + '-extra', '../' + MODULE, MODULE.upper()):
            with self.subTest(module=module), self.assertRaises(ValueError):
                aws_attestation.lookup_snp_instance(self.ec2, module, expected_account=ACCOUNT)
        self.ec2.describe_instances.assert_not_called()

    @unittest.skipUnless(boto3, 'AWS CLI extra is not installed')
    def test_credentials_cannot_select_another_account(self):
        with mock.patch('boto3.Session') as factory:
            sdk = factory.return_value
            sdk.client.return_value.get_caller_identity.return_value = {'Account': '999999999999'}
            with self.assertRaisesRegex(ValueError, 'different account'):
                aws_attestation.ec2_client(profile='test', region='eu-west-1', expected_account=ACCOUNT)
            self.assertEqual([call.args[0] for call in sdk.client.call_args_list], ['sts'])

    @unittest.skipUnless(boto3, 'AWS CLI extra is not installed')
    def test_client_uses_bounded_retries_and_ignores_environment_endpoint_overrides(self):
        with mock.patch('boto3.Session') as factory:
            sdk = factory.return_value
            sdk.client.return_value.get_caller_identity.return_value = {'Account': ACCOUNT}
            aws_attestation.ec2_client(profile='test', region='eu-west-1', expected_account=ACCOUNT)
            config = sdk.client.call_args.kwargs['config']
            self.assertTrue(config.ignore_configured_endpoint_urls)
            self.assertEqual(config.retries['total_max_attempts'], 2)
            self.assertEqual(config.read_timeout, 5)
