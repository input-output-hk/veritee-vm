"""Experimental EC2 deployment of the locally built AWS SNP image."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import uuid

import yaml

from . import os_release, ssh_keys


BLOCK_SIZE = 524288
OWNER_TAG = 'veritee_deployment_id'
OWNERSHIP_TAG = 'veritee_deployment_token'
RAW_DIGEST_TAG = 'veritee_raw_sha256'
SUPPORTED_REGIONS = ('eu-west-1', 'us-east-2')


def session(profile, region):
    try:
        import boto3
    except ImportError as error:
        raise ValueError('Install the AWS CLI extra: pip install "./cli[aws]"') from error
    return boto3.Session(profile_name=profile, region_name=region)


def client(sdk, service):
    from botocore.config import Config
    return sdk.client(service, config=Config(connect_timeout=10, read_timeout=60,
                      max_pool_connections=8,
                      retries={'mode': 'standard', 'total_max_attempts': 5}))


def write_state(path, state, **updates):
    state.update(updates, updated_at=datetime.now(timezone.utc).isoformat())
    descriptor, name = tempfile.mkstemp(prefix='.inventory-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            json.dump(state, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def validate_image(directory, debug):
    directory = Path(directory).resolve()
    record = json.loads((directory / 'aws-build.json').read_text())
    if (record.get('provider') != 'aws' or record.get('purpose') != 'bare_attestation_prototype'
            or record.get('debug') is not debug or record.get('attestation_mode') != 'raw-sev-snp'
            or record.get('tpm_support') != 'v2.0'):
        raise ValueError('AWS image build record does not match the selected debug/attestation mode')
    descriptors = {item['name']: item for item in record['artifacts']}
    for name in ('disk.raw', 'disk.manifest', 'boot.efi', 'aws-pcrs.json'):
        expected = descriptors[name]
        actual = os_release.file_descriptor(directory / name)
        if actual != expected:
            raise ValueError(f'AWS build artifact changed: {name}')
    from .aws import boot_measurements
    if record.get('boot_measurements') != boot_measurements(directory):
        raise ValueError('AWS boot measurements do not match the retained calculator output')
    if any((directory / name).exists() for name in ('pcrs.json', 'policy.json', 'os-build.json')):
        raise ValueError('Azure policy or measurement files cannot be used for AWS deployment')
    return directory / 'disk.raw', record


def image_blocks(disk):
    """Retain offsets/checksums, not the image bytes, for bounded upload memory."""
    zero = bytes(BLOCK_SIZE)
    blocks = []
    with Path(disk).open('rb') as stream:
        index = 0
        while data := stream.read(BLOCK_SIZE):
            data = data.ljust(BLOCK_SIZE, b'\0')
            if data != zero:
                blocks.append((index, hashlib.sha256(data).digest()))
            index += 1
    if not blocks:
        raise ValueError('Refusing to upload an empty disk image')
    return blocks


def encryption_key(kms, key_id):
    # Describing a predefined AWS alias initializes its managed key on first use.
    key = kms.describe_key(KeyId=key_id)['KeyMetadata']
    if (key['KeyState'] != 'Enabled' or key['KeyUsage'] != 'ENCRYPT_DECRYPT'
            or key['KeySpec'] != 'SYMMETRIC_DEFAULT'):
        raise ValueError('The configured EBS encryption key is not ready for encryption')
    return key['Arn']


def upload_snapshot(ebs, ec2, disk, *, name, tags, save, kms_key_arn=None):
    fingerprint = (disk.stat().st_size, disk.stat().st_mtime_ns)
    blocks = image_blocks(disk)
    key = {'KmsKeyArn': kms_key_arn} if kms_key_arn else {}
    created = ebs.start_snapshot(VolumeSize=max(8, math.ceil(disk.stat().st_size / 2**30)),
                                 Encrypted=True, ClientToken=name, Description=name,
                                 Timeout=60, Tags=tags, **key)
    snapshot = created['SnapshotId']
    save(phase='uploading-snapshot', snapshot_id=snapshot, upload_block_count=len(blocks))
    if created['BlockSize'] != BLOCK_SIZE:
        raise ValueError('Unsupported EBS snapshot block size')
    fd = os.open(disk, os.O_RDONLY)
    try:
        def put(block):
            index, digest = block
            data = os.pread(fd, BLOCK_SIZE, index * BLOCK_SIZE).ljust(BLOCK_SIZE, b'\0')
            if hashlib.sha256(data).digest() != digest:
                raise ValueError('Disk changed during upload')
            checksum = base64.b64encode(digest).decode()
            result = ebs.put_snapshot_block(SnapshotId=snapshot, BlockIndex=index,
                        BlockData=data, DataLength=BLOCK_SIZE,
                        Checksum=checksum, ChecksumAlgorithm='SHA256')
            if result['Checksum'] != checksum or result['ChecksumAlgorithm'] != 'SHA256':
                raise ValueError('AWS returned a mismatching block checksum')

        with ThreadPoolExecutor(max_workers=8) as pool:
            for count, _ in enumerate(pool.map(put, blocks), 1):
                if count % 64 == 0:
                    save(uploaded_blocks=count)
    finally:
        os.close(fd)
    if (disk.stat().st_size, disk.stat().st_mtime_ns) != fingerprint:
        raise ValueError('Disk changed during upload')
    ebs.complete_snapshot(SnapshotId=snapshot, ChangedBlocksCount=len(blocks))
    save(phase='waiting-for-snapshot', uploaded_blocks=len(blocks))
    ec2.get_waiter('snapshot_completed').wait(SnapshotIds=[snapshot],
                              WaiterConfig={'Delay': 5, 'MaxAttempts': 120})
    verify_snapshot(ebs, snapshot, blocks, save)
    return snapshot


def verify_snapshot(ebs, snapshot, blocks, save):
    # Independently read the uploaded nonzero blocks back before registering
    # an AMI. A fresh snapshot has no parent from which other blocks can leak.
    expected = dict(blocks)
    listed = []
    token = None
    while True:
        attempts = 60
        for attempt in range(attempts):
            try:
                page = ebs.list_snapshot_blocks(SnapshotId=snapshot, **({'NextToken': token} if token else {}))
                break
            except Exception as error:
                # EBS's block index can lag EC2's completed-snapshot state.
                code = getattr(error, 'response', {}).get('Error', {}).get('Code')
                if code != 'ResourceNotFoundException' or attempt == attempts - 1:
                    raise
                if attempt == 0:
                    save(phase='waiting-for-snapshot-index')
                time.sleep(5)
        if page['BlockSize'] != BLOCK_SIZE:
            raise ValueError('Unexpected snapshot read-back block size')
        listed.extend(page['Blocks'])
        token = page.get('NextToken')
        if not token:
            break
    if {b['BlockIndex'] for b in listed} != set(expected) or len(listed) != len(expected):
        raise ValueError('Uploaded snapshot contains unexpected or missing blocks')

    def check(block):
        index = block['BlockIndex']
        response = ebs.get_snapshot_block(SnapshotId=snapshot, BlockIndex=index,
                                         BlockToken=block['BlockToken'])
        with response['BlockData'] as stream:
            data = stream.read()
        if len(data) != BLOCK_SIZE or hashlib.sha256(data).digest() != expected[index]:
            raise ValueError('Snapshot read-back does not match the packaged disk')

    save(phase='verifying-snapshot')
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(check, listed))
    save(snapshot_readback_verified=True)


def tags_for(name, digest, ownership_token=None):
    tags = [{'Key': OWNER_TAG, 'Value': name}, {'Key': 'Name', 'Value': name},
            {'Key': RAW_DIGEST_TAG, 'Value': digest}]
    if ownership_token is not None:
        tags.append({'Key': OWNERSHIP_TAG, 'Value': ownership_token})
    return tags


def require_owner(resource, deployment_id, *, ownership_token=None, raw_digest=None):
    tags = {item['Key']: item['Value'] for item in resource.get('Tags', [])}
    expected = {OWNER_TAG: deployment_id}
    if ownership_token is not None:
        expected.update({OWNERSHIP_TAG: ownership_token, RAW_DIGEST_TAG: raw_digest})
    if any(tags.get(key) != value for key, value in expected.items()):
        raise ValueError('Resource ownership does not match the deployment inventory')


def cleanup_resources(ec2, state):
    """Find tagged creations even if the process died before saving their IDs."""
    from botocore.exceptions import ClientError
    resources = {}
    token = state.get('ownership_token')
    if token is not None and not re.fullmatch(r'[0-9a-f]{32}', token):
        raise ValueError('Invalid ownership token in the deployment inventory')
    filters = [{'Name': 'tag:' + tag, 'Values': [value]} for tag, value in (
        (OWNER_TAG, state['deployment_id']), (OWNERSHIP_TAG, token),
        (RAW_DIGEST_TAG, state.get('raw_sha256')))]
    # Operation, result key, resource ID key, saved ID key and exact absent error.
    descriptions = (
        ('describe_instances', 'Reservations', 'InstanceId', 'instance_id', 'InvalidInstanceID.NotFound'),
        ('describe_images', 'Images', 'ImageId', 'image_id', 'InvalidAMIID.NotFound'),
        ('describe_snapshots', 'Snapshots', 'SnapshotId', 'snapshot_id', 'InvalidSnapshot.NotFound'),
        ('describe_security_groups', 'SecurityGroups', 'GroupId', 'security_group_id', 'InvalidGroup.NotFound'),
    )
    for operation, result_key, id_key, saved_key, absent in descriptions:
        # Images/snapshots can be shared across accounts; only ours are eligible.
        owners = {'Owners': ['self']} if result_key == 'Images' else (
                 {'OwnerIds': ['self']} if result_key == 'Snapshots' else {})
        found = {}

        def retain(page):
            items = page[result_key]
            if result_key == 'Reservations':
                items = [instance for reservation in items for instance in reservation['Instances']]
            for resource in items:
                require_owner(resource, state['deployment_id'], ownership_token=token,
                              raw_digest=state.get('raw_sha256'))
                found[resource[id_key]] = resource

        # Older inventories did not create an ownership token. Their saved IDs
        # remain usable, but an ID tag alone must never authorize an orphan sweep.
        if token is not None:
            for page in ec2.get_paginator(operation).paginate(Filters=filters, **owners):
                retain(page)
        saved = set(state.get('cleanup_resources', {}).get(operation, []))
        if state.get(saved_key):
            saved.add(state[saved_key])
        for resource_id in sorted(saved - found.keys()):
            try:
                retain(getattr(ec2, operation)(**{id_key + 's': [resource_id]}, **owners))
            except ClientError as error:
                # EC2 exposes these per-operation error codes through ClientError.
                if error.response['Error']['Code'] != absent:
                    raise
        resources[operation] = found
    return resources


def cleanup_call(ec2, operation, *, absent, retry=(), **parameters):
    """Treat only the exact missing-resource error as a successful retry."""
    from botocore.exceptions import ClientError
    for attempt in range(10):
        try:
            getattr(ec2, operation)(**parameters)
            return True
        except ClientError as error:
            code = error.response['Error']['Code']
            if code == absent:
                return False
            if code not in retry or attempt == 9:
                raise
            time.sleep(2)


def debug_user_data(keys):
    # Explicit user keys also work when the image has no cloud-init "default" user.
    return '#cloud-config\n' + yaml.safe_dump({'ssh_pwauth': False, 'users': [{
        'name': 'ubuntu', 'groups': ['adm', 'sudo'], 'shell': '/bin/bash',
        'sudo': ['ALL=(ALL) NOPASSWD:ALL'], 'lock_passwd': True,
        'ssh_authorized_keys': keys}]})


def create(repository, *, image_dir, profile, region, expected_account, subnet_id,
           instance_type, keys, ssh_cidr, debug, deployment_id=None, resume=False):
    if region not in SUPPORTED_REGIONS:
        raise ValueError('Shared SNP testing requires eu-west-1 or us-east-2')
    if not re.fullmatch(r'\d{12}', expected_account):
        raise ValueError('Expected AWS account must contain exactly 12 digits')
    if debug:
        ssh_cidr = ssh_keys.validate_source(ssh_cidr)
        if not keys:
            raise ValueError('Debug SSH requires public keys and one explicit IPv4 /32 source')
    elif keys or ssh_cidr:
        raise ValueError('SSH keys and SSH ingress require a debug image and --debug')
    disk, record = validate_image(image_dir, debug)
    sdk = session(profile, region)
    identity = client(sdk, 'sts').get_caller_identity()
    if identity['Account'] != expected_account:
        raise ValueError('AWS credentials target a different account than --account-id')
    ec2, ebs = client(sdk, 'ec2'), client(sdk, 'ebs')
    spec = ec2.describe_instance_types(InstanceTypes=[instance_type])['InstanceTypes'][0]
    if ('amd-sev-snp' not in spec['ProcessorInfo'].get('SupportedFeatures', [])
            or 'uefi' not in spec.get('SupportedBootModes', [])):
        raise ValueError('Instance type does not support SNP and UEFI')
    if (spec.get('NitroTpmSupport') != 'supported'
            or '2.0' not in spec.get('NitroTpmInfo', {}).get('SupportedVersions', [])):
        raise ValueError('Instance type does not support NitroTPM 2.0')
    subnet = ec2.describe_subnets(SubnetIds=[subnet_id])['Subnets'][0]
    offerings = ec2.describe_instance_type_offerings(LocationType='availability-zone', Filters=[
        {'Name': 'instance-type', 'Values': [instance_type]},
        {'Name': 'location', 'Values': [subnet['AvailabilityZone']]}])['InstanceTypeOfferings']
    if subnet['State'] != 'available' or not offerings:
        raise ValueError('Subnet or SNP instance type is not available in the selected zone')
    quota = client(sdk, 'service-quotas').get_service_quota(ServiceCode='ec2',
                                            QuotaCode='L-1216C47A')['Quota']['Value']
    running = []
    for page in ec2.get_paginator('describe_instances').paginate(Filters=[
            {'Name': 'instance-state-name', 'Values': ['pending', 'running']}]):
        running += [i for r in page['Reservations'] for i in r['Instances']]
    used = 0
    if running:
        types = ec2.describe_instance_types(InstanceTypes=sorted({i['InstanceType'] for i in running}))
        cpus = {i['InstanceType']: i['VCpuInfo']['DefaultVCpus'] for i in types['InstanceTypes']}
        used = sum(cpus[i['InstanceType']] for i in running if i.get('InstanceLifecycle') != 'spot')
    if used + spec['VCpuInfo']['DefaultVCpus'] > quota:
        raise ValueError('Insufficient regional on-demand vCPU quota')
    key_arn = encryption_key(client(sdk, 'kms'), ec2.get_ebs_default_kms_key_id()['KmsKeyId'])
    name = deployment_id or ('veritee-aws-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,62}', name):
        raise ValueError('Invalid deployment ID')
    directory = Path(repository).resolve() / '.temenos/deployments/aws' / name
    if not resume:
        directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    path = directory / 'inventory.json'
    raw_digest = next(item['sha256'] for item in record['artifacts'] if item['name'] == 'disk.raw')
    state = {'version': 1, 'provider': 'aws', 'deployment_id': name,
             'account': expected_account, 'profile': profile, 'region': region,
             'subnet_id': subnet_id, 'instance_type': instance_type,
             'image_dir': str(disk.parent), 'raw_sha256': raw_digest,
             'ownership_token': None if resume else uuid.uuid4().hex,
             'debug': debug, 'ssh_source_cidr': ssh_cidr,
             'tpm_support': 'v2.0',
             'kms_key_arn': key_arn,
             'phase': 'preflight-passed', 'created_at': datetime.now(timezone.utc).isoformat()}
    if resume:
        if not deployment_id:
            raise ValueError('Resuming requires the original --deployment-id')
        saved = json.loads(path.read_text())
        for field in ('account', 'region', 'subnet_id', 'instance_type', 'raw_sha256', 'debug', 'ssh_source_cidr', 'tpm_support'):
            if saved.get(field) != state[field]:
                raise ValueError('Resume inputs differ from the saved deployment: ' + field)
        if not saved.get('snapshot_id') or saved.get('phase') == 'deleted':
            raise ValueError('Resume requires a completed upload')
        snapshot = ec2.describe_snapshots(SnapshotIds=[saved['snapshot_id']])['Snapshots'][0]
        ownership = {'ownership_token': saved.get('ownership_token'), 'raw_digest': raw_digest}
        require_owner(snapshot, name, **ownership)
        if snapshot['State'] != 'completed':
            raise ValueError('The saved snapshot upload is not complete')
        if saved.get('image_id'):
            require_owner(ec2.describe_images(ImageIds=[saved['image_id']])['Images'][0], name, **ownership)
        if saved.get('security_group_id'):
            require_owner(ec2.describe_security_groups(GroupIds=[saved['security_group_id']])['SecurityGroups'][0], name, **ownership)
        if saved.get('instance_id'):
            raise ValueError('This deployment already has a VM; use a new deployment ID for changes')
        state = saved
        state.pop('error_type', None)
    tags = tags_for(name, raw_digest, state.get('ownership_token'))

    def save(**updates):
        write_state(path, state, **updates)
        if 'phase' in updates:
            print('AWS: ' + updates['phase'], flush=True)

    save(phase='resuming' if resume else 'preflight-passed')
    try:
        if resume:
            snapshot = state['snapshot_id']
            if not state.get('snapshot_readback_verified'):
                verify_snapshot(ebs, snapshot, image_blocks(disk), save)
        else:
            snapshot = upload_snapshot(ebs, ec2, disk, name=name, tags=tags, save=save, kms_key_arn=key_arn)
        ami = state.get('image_id') or ec2.register_image(Name=name, Architecture='x86_64', VirtualizationType='hvm',
            BootMode='uefi', TpmSupport='v2.0', EnaSupport=True, ImdsSupport='v2.0', RootDeviceName='/dev/sda1',
            BlockDeviceMappings=[{'DeviceName': '/dev/sda1', 'Ebs': {'SnapshotId': snapshot,
                'VolumeType': 'gp3', 'VolumeSize': max(8, math.ceil(disk.stat().st_size / 2**30)),
                'DeleteOnTermination': True}}],
            TagSpecifications=[{'ResourceType': 'image', 'Tags': tags}])['ImageId']
        save(phase='ami-registered', image_id=ami)
        ec2.get_waiter('image_available').wait(ImageIds=[ami],
                                  WaiterConfig={'Delay': 5, 'MaxAttempts': 120})
        group = state.get('security_group_id') or ec2.create_security_group(GroupName=name, Description='Veritee isolated SNP test',
                    VpcId=subnet['VpcId'], TagSpecifications=[{'ResourceType': 'security-group', 'Tags': tags}])['GroupId']
        new_group = not state.get('security_group_id')
        save(phase='network-created', security_group_id=group)
        application = bool(record.get('application_root_hash'))
        if new_group:
            ingress = []
            if application:
                ingress.append({'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0', 'Description': 'Public application HTTPS'}]})
            if debug:
                ingress.append({'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22,
                    'IpRanges': [{'CidrIp': ssh_cidr, 'Description': 'Debug SSH client'}]})
            if ingress:
                ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=ingress)
        options = dict(ImageId=ami, InstanceType=instance_type, MinCount=1, MaxCount=1,
            ClientToken=name, CpuOptions={'AmdSevSnp': 'enabled'},
            MetadataOptions={'HttpTokens': 'required', 'HttpEndpoint': 'enabled', 'HttpPutResponseHopLimit': 1},
            NetworkInterfaces=[{'DeviceIndex': 0, 'SubnetId': subnet_id, 'Groups': [group],
                                'AssociatePublicIpAddress': debug or application, 'DeleteOnTermination': True}],
            TagSpecifications=[{'ResourceType': kind, 'Tags': tags} for kind in ['instance', 'volume']])
        if debug:
            options['UserData'] = debug_user_data(keys)
        instance = ec2.run_instances(**options)['Instances'][0]['InstanceId']
        save(phase='instance-starting', instance_id=instance)
        ec2.get_waiter('instance_running').wait(InstanceIds=[instance],
                                  WaiterConfig={'Delay': 5, 'MaxAttempts': 120})
        live = ec2.describe_instances(InstanceIds=[instance])['Reservations'][0]['Instances'][0]
        if live['CpuOptions'].get('AmdSevSnp') != 'enabled':
            raise ValueError('Created VM does not report enabled SNP')
        save(phase='instance-running', public_ip=live.get('PublicIpAddress'),
             volume_ids=[b['Ebs']['VolumeId'] for b in live['BlockDeviceMappings']])
    except BaseException as error:
        save(phase='failed', error_type=type(error).__name__)
        raise
    print('AWS deployment inventory: ' + str(path))
    return state


def destroy(repository, *, deployment_id, profile, expected_account):
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,62}', deployment_id):
        raise ValueError('Invalid deployment ID')
    path = Path(repository).resolve() / '.temenos/deployments/aws' / deployment_id / 'inventory.json'
    state = json.loads(path.read_text())
    if state['account'] != expected_account or state['deployment_id'] != deployment_id:
        raise ValueError('Deployment inventory does not match the selected account/ID')
    sdk = session(profile, state['region'])
    if client(sdk, 'sts').get_caller_identity()['Account'] != expected_account:
        raise ValueError('AWS credentials target a different account')
    ec2 = client(sdk, 'ec2')
    from botocore.exceptions import BotoCoreError, ClientError
    try:
        # Authenticate all discovered/saved resources before the first deletion.
        resources = cleanup_resources(ec2, state)
        write_state(path, state, phase='deleting', cleanup_resources={
            operation: sorted(found) for operation, found in resources.items()})
        for instance_id, instance in resources['describe_instances'].items():
            if instance['State']['Name'] != 'terminated':
                terminated = cleanup_call(ec2, 'terminate_instances',
                    InstanceIds=[instance_id], absent='InvalidInstanceID.NotFound')
                if terminated:
                    ec2.get_waiter('instance_terminated').wait(InstanceIds=[instance_id],
                        WaiterConfig={'Delay': 5, 'MaxAttempts': 120})
        for image_id in resources['describe_images']:
            cleanup_call(ec2, 'deregister_image', ImageId=image_id, absent='InvalidAMIID.NotFound')
        for snapshot_id in resources['describe_snapshots']:
            cleanup_call(ec2, 'delete_snapshot', SnapshotId=snapshot_id,
                absent='InvalidSnapshot.NotFound', retry=('InvalidSnapshot.InUse',))
        for group_id in resources['describe_security_groups']:
            cleanup_call(ec2, 'delete_security_group', GroupId=group_id,
                absent='InvalidGroup.NotFound', retry=('DependencyViolation',))
    except (ClientError, BotoCoreError) as error:
        write_state(path, state, phase='cleanup-failed', error_type=type(error).__name__)
        raise ValueError(f'AWS cleanup incomplete; retry the same deployment: {error}') from error
    write_state(path, state, phase='deleted')
    return state
