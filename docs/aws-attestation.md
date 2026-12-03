# AWS bare SNP attestation

The experimental AWS profile builds an Ubuntu 24.04 EC2 disk with an AWS kernel,
ENA/NVMe support, cloud-init SSH provisioning and a pinned `snpguest` binary.
The tool and HTTP server collect reports directly from `/dev/sev-guest` at VMPL0.
The server's `aws-snp` backend does not include Azure HCL or TPM dependencies.

For a debug test with the proof-server example, install the CLI's AWS extra and
authenticate an AWS profile, then run from the repository root:

```sh
veritee build-base-os-image --provider aws --debug --verbose
veritee package-dapp-deployable-vm-image --provider aws --debug \
  --app-dir examples/aws-proof-server --persist-size 4G \
  --tls-mode internal --no-push

veritee create-aws-vm --profile your-profile --region eu-west-1 \
  --account-id "$AWS_ACCOUNT_ID" --subnet-id "$AWS_SUBNET_ID" \
  --instance-type m6a.large --debug \
  --ssh-key "$HOME/.ssh/id_ed25519.pub" \
  --ssh-source-cidr "$MY_PUBLIC_IPV4/32" \
  --deployment-id veritee-aws-proof-test
```

Debug outputs are `local-aws-snp-debug/` and `local-aws-app-debug/`; release
outputs omit `-debug`. Base builds retain the raw disk, rootfs/initrd package
inventories, the initrd and `aws-build.json` with source identity, build-input
hashes and artifact hashes. Packaged images also retain their partition inventory.
AWS needs neither Azure credentials nor ACR publication. The Azure default still
writes `local-base-os/`.

The CLI uploads the disk to an encrypted EBS snapshot, verifies its blocks by
reading them back, registers a UEFI AMI and launches with `AmdSevSnp=enabled`.
Inventory is retained under `.temenos/deployments/aws/<deployment-id>/`.
`--resume` continues an incomplete deployment using its saved resources. A
changed image or launch configuration uses a new deployment ID and a new VM.

Debug cloud-init installs the supplied public keys for `ubuntu`; root/password
SSH logins stay disabled. Repeat `--ssh-key` for more inputs. Each input can be
an inline public key or a file containing multiple public keys. Debug SSH is
limited to the supplied IPv4 `/32`. Packaged DApps get a public IPv4 address
and accept HTTPS on TCP 443 from all IPv4 addresses. Release images disable SSH.

Both providers use the same rootfs/initrd Jinja templates, boot hooks and
partition definitions: an ESP, a SquashFS OS root and its dm-verity hash tree,
extended with the app/app-verity and persistence partitions during packaging.
The UKI command line binds the OS verity root. The initrd reads the verified OS
filesystem into RAM, mounts it read-only and applies `systemd.volatile=overlay`
for temporary writes. Docker and containerd state stay in tmpfs, including
Caddy's named volumes. The internal CA is regenerated on each VM boot;
application state survives only when explicitly mounted under `/mnt/persist`.
The AWS example does not include the Azure TPM helper or enforce Azure's egress
policy. Packaging rejects those unsupported settings.

AWS overrides live under `veritee-os/mkosi/aws/`:

| Folder | Applies to |
| --- | --- |
| `common/` | Both rootfs and initrd, before phase-specific overrides |
| `rootfs/` | Rootfs only |
| `initrd/` | Initrd only |

Each folder follows the normal mkosi project layout. For example,
`rootfs/mkosi.extra/etc/example.conf` supplies `/etc/example.conf` in the OS,
while the equivalent file under `initrd/` goes into the initrd. Matching paths
replace shared defaults. Templates are rendered afterward: replace the matching
`.j2` template or use a `mkosi.conf.d/` drop-in to change generated configuration.
The app-disk recipe remains shared.

Direct OS packages have exact versions, and the APT preferences under
`veritee-os/mkosi/aws/common/mkosi.pkgmngr/` freeze the rootfs/initrd dependency closure
against the dated Ubuntu snapshot. Update both when changing a package.
`build/python-build.lock` fixes the native builder's Python wheels by version
and SHA-256; mkosi and renderer installation then run from that offline
wheelhouse. Container digests, mkosi source and the Rust toolchain/installer
and Cargo lock remain pinned.

The kernel image and modules are pinned to `6.14.0-1014-aws`, package version
`6.14.0-1014.14~24.04.1`. Module selection uses the pinned mkosi revision's
default list plus the explicit boot drivers. Installed module and built-in
identities are recorded in `/usr/share/veritee/kernel-modules.sha256`.

For a first shared-tenancy test, AWS documents `m6a.large` in Ireland
(`eu-west-1`). Shared instances return a VLEK, rather than a VCEK. See
[AWS requirements](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html)
and [report verification](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/snp-attestation.html).

## HTTP evidence

New AWS builds install the shared attestation server with the `aws-snp` Cargo
feature. The proof-server example exposes it through Caddy:

```text
GET https://proof.aws.example.test/tee_attestation?nonce=<client-nonce>&payload=<optional-string>
```

Generate a fresh unpredictable nonce on the client, for example 32 random bytes
encoded as hex. The nonce is required in both release and debug builds. Its
UTF-8 length is limited to 256 bytes; payload is limited to 16,384 bytes. Percent-
encode query values. Surrounding whitespace is trimmed from the nonce, and an
empty payload is treated as absent.

The response has a separate AWS evidence mode:

```json
{
  "version": "1",
  "attestation": {
    "mode": "aws_sev_snp",
    "evidence": {
      "report": "<base64 binary SNP report>",
      "certificates": [{ "kind": "vlek", "der": "<base64 DER certificate>" }],
      "request": { "nonce": "<client-nonce>", "payload": "<optional-string>" }
    }
  }
}
```

`report_data` is SHA-512 of `veritee-aws-snp-http-v1\0` followed by compact UTF-8
JSON with `nonce` first and `payload` second when present. For example, compute
the expected 64 bytes from the **original client values**:

```python
expected = hashlib.sha512(
    b"veritee-aws-snp-http-v1\0"
    + json.dumps({"nonce": nonce, "payload": payload},
                 ensure_ascii=False, separators=(",", ":")).encode("utf-8")
).digest()
```

Omit the payload field when absent. Check these bytes against the signed report,
then verify its signature, endorsement certificate/TCB, VMPL, debug policy and
expected launch measurement against independently configured trust. Certificates
returned by the host are evidence, not trust anchors. Shared tenancy normally
supplies a VLEK; the collector also accepts a supplied VCEK for a VCEK-signed
report, but does not fetch a missing certificate from KDS.

Host certificate tables are limited to a fixed 64-KiB buffer, with bounds,
terminator, duplicate-GUID and overlap checks before copying entries.
HTTP challenges use fresh reports. Collection is serialized, with no waiting
queue: concurrent requests receive 503 and can retry. A hardware failure or
ten-second timeout also returns 503; cancellation/timeout retains the hardware
gate until the blocking ioctl finishes. Requesting TPM boot-log evidence returns
400 because this backend does not provide it.

The shared epoch-key/session routes use the same AWS collector. Their presence
does not establish an authenticated software measurement: the SNP launch report
alone does not bind the running OS/app disk, PCRs or Caddy certificate. AWS boot
measurement/TPM binding, Warden and SDK verification, proxy policy installation
and attested TLS verification remain required integration work. The example's
internal-CA bootstrap still needs the diagnostic trust procedure below.

## Direct diagnostic collection

Create the challenge on the **client**. For example, bind a fresh 32-byte nonce
and a payload digest into the report's 64-byte `report_data`:

```python
import hashlib, secrets
from pathlib import Path

nonce = secrets.token_bytes(32)
payload = b"Veritee AWS attestation test"
report_data = hashlib.sha512(
    b"veritee-aws-probe-v1\0" + nonce + hashlib.sha256(payload).digest()
).digest()
Path("report-data.bin").write_bytes(report_data)
```

Send those bytes to the guest and collect the report into a new directory:

```sh
sudo veritee-snp-report report-data.bin evidence
```

Copy the evidence back to the client. Check its signature and certificate
chain against independently obtained AMD roots, compare `report_data` with the
original client bytes, and check VMPL, debug policy and TCB. Negative cases
must reject a different nonce or changed report. A guest-supplied root
certificate is not a trust anchor.

Live validation of the shared protected-root debug image on `m6a.large` passed
with proof server 9.0.0: CA- and
hostname-verified HTTPS `/version`, `/check` and `/prove`, plus an independently
verified nonce/payload-bound SNP report. Wrong nonces and tampered reports were
rejected. The example hostname is `proof.aws.example.test`; use the VM IP with
`curl --resolve` and trust the current boot's public internal CA certificate.
With debug SSH, retrieve it from the running container:

```sh
sudo docker compose --project-directory /root/run.d exec -T caddy \
  cat /data/caddy/pki/authorities/local/root.crt
```

Retrieve the new public CA after each VM reboot. This debug bootstrap is not
an attested TLS binding; that remains part of the AWS attestation work.

Two clean base-OS builds on the same machine produced byte-identical disks,
initrds and package inventories. Two fresh proof-server packaging builds also
produced byte-identical complete raw disks, including blank persistence. Repart
copies the pre-created `persist.img`, preserving its fixed UUID, directory hash
seed and timestamps. The OS/app protected partitions and app root are unchanged.
These comparisons used the same machine. A further package rebuilt its entire
packaging toolchain with `--no-cache --pull` in an initially empty Docker/BuildKit
instance, and its complete raw disk and partition manifest matched too. It used
the exact retained base-OS artifact; independent-machine reproduction remains
untested. The persistence fix passed a filesystem check
and has not been deployed to the running test VM.
Full OS/app verity checks, damaged-block rejection, UKI/root binding and installed
module hashes passed. Fresh EC2 boot and reboot confirmed the read-only verity
mapping, RAM-backed OS image, temporary overlay reset and preserved persistence.

A valid raw report authenticates the hardware report and supplied challenge.
It does not establish an approved Veritee OS/DApp measurement or bind the TLS
key. AWS emits no Azure PCR4/policy files and has no Warden registration path yet.

After reviewing its inventory, remove a test deployment with:

```sh
veritee destroy-aws-vm --profile your-profile --account-id "$AWS_ACCOUNT_ID" \
  --deployment-id veritee-aws-proof-test --yes
```

This deletes the owned VM, AMI, snapshot and security group, retaining the local
inventory.
