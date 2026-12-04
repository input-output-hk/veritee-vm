"""Online EC2 facts for an already authenticated NitroTPM identity.

This supplements signature, freshness, PCR, application and TLS verification.
It is not a verifier for the AMD report or proof of its hardware co-residence.
Credentials, expected account and region are verifier configuration, never
fields selected by an attestation request.
"""
import re


def instance_id(module_id):
    """The caller must obtain module_id from verified AWS-signed claims."""
    match = re.fullmatch(r'(i-(?:[0-9a-f]{17}|[0-9a-f]{8}))-tpm[0-9a-f]{16}', module_id)
    if not match:
        raise ValueError('Unsupported NitroTPM module identity')
    return match[1]


def ec2_client(*, profile, region, expected_account):
    """Create bounded authenticated clients for the configured deployment account."""
    import boto3
    from botocore.config import Config

    if not re.fullmatch(r'[0-9]{12}', expected_account):
        raise ValueError('A trusted AWS account ID is required')
    if region not in ('eu-west-1', 'us-east-2'):
        raise ValueError('Unsupported AWS shared-tenancy SNP region')
    config = Config(connect_timeout=3, read_timeout=5, signature_version='v4',
                    retries={'mode': 'standard', 'total_max_attempts': 2},
                    ignore_configured_endpoint_urls=True)
    sdk = boto3.Session(profile_name=profile, region_name=region)
    sts = sdk.client('sts', config=config)
    if sts.get_caller_identity()['Account'] != expected_account:
        raise ValueError('AWS credentials belong to a different account')
    return sdk.client('ec2', config=config)


def lookup_snp_instance(ec2, authenticated_module_id, *, expected_account):
    """Confirm provider facts; a successful lookup alone never authorizes a DApp.

    Only the instance ID from the authenticated module ID is queried. Missing
    fields, disabled SNP, stopped instances and all SDK errors fail this check.
    """
    identity = instance_id(authenticated_module_id)
    response = ec2.describe_instances(InstanceIds=[identity])
    reservations = response.get('Reservations', [])
    if len(reservations) != 1 or response.get('NextToken'):
        raise ValueError('AWS did not return exactly the requested instance')
    reservation = reservations[0]
    if reservation.get('OwnerId') != expected_account:
        raise ValueError('AWS instance belongs to a different account')
    instances = reservation.get('Instances', [])
    if len(instances) != 1 or instances[0].get('InstanceId') != identity:
        raise ValueError('AWS instance identity does not match the signed Nitro identity')
    instance = instances[0]
    if instance.get('CpuOptions', {}).get('AmdSevSnp') != 'enabled':
        raise ValueError('AWS has not confirmed SNP is enabled for this instance')
    if instance.get('State', {}).get('Name') != 'running':
        raise ValueError('AWS attesting instance is not running')
    return {'account': expected_account, 'region': ec2.meta.region_name,
            'instance_id': identity, 'module_id': authenticated_module_id,
            'aws_confirmed_snp_enabled': True,
            'direct_snp_tpm_hardware_binding_proven': False}
