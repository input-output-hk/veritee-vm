# AWS SNP and NitroTPM attestation

The experimental AWS profile builds an Ubuntu 24.04 EC2 disk with an AWS kernel,
ENA/NVMe support, cloud-init SSH provisioning and a pinned `snpguest` binary.
The tool and HTTP server collect reports directly from `/dev/sev-guest` at VMPL0.
The server's `aws-snp` backend also collects a signed NitroTPM document through
AWS's pinned `nitro-tpm-attest` Rust library. Collection uses local devices;
it needs no EC2 API or KMS lookup. Azure HCL is not part of this backend.

**AWS Warden admission remains disabled.** The verifier authenticates AWS's
signature and PCRs; AMD signature/TCB validation is a separate required check.
Service-binding version 2 additionally measures the local SNP guest ID into
PCR15 before application setup, then checks it against the AMD-signed report.
This association relies on the approved measured startup code and the local
SNP guest-request channel. It is not an independent platform-certified binding
like Azure HCL's attestation-key binding. The prior version-3 HTTP flow passed
debug CVM boot and reboot tests; the new PCR15 profile needs its own live test.
Neither result enables Warden admission.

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
inventories, the initrd, `boot.efi`, `aws-pcrs.json` and `aws-build.json` with
source identity, build-input hashes and artifact hashes. The pinned official
`nitro-tpm-pcr-compute` 1.2.0 calculator derives SHA-384 PCR4 and PCR12 from the
built UKI for standard UEFI boot. Packaged images retain those base measurements
and their partition inventory; expected values never come from the live guest.
AWS needs neither Azure credentials nor ACR publication. The Azure default still
writes `local-base-os/`.

The CLI uploads the disk to an encrypted EBS snapshot, verifies its blocks by
reading them back, registers a UEFI AMI with NitroTPM 2.0 and launches with
`AmdSevSnp=enabled`. Instance types without either capability are rejected
before disk upload.
Inventory is retained under `.temenos/deployments/aws/<deployment-id>/`.
`--resume` continues an incomplete deployment using its saved resources. A
changed image or launch configuration uses a new deployment ID and a new VM.

Debug cloud-init installs the supplied public keys for `ubuntu`; root/password
SSH logins stay disabled. Repeat `--ssh-key` for more inputs. Each input can be
an inline public key or a file containing multiple public keys. Debug SSH is
limited to the supplied IPv4 `/32`. Packaged DApps get a public IPv4 address
and accept HTTPS on TCP 443 from all IPv4 addresses. Release images disable SSH
and cloud-init so EC2 user data cannot inject unmeasured root commands.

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
  "version": "3",
  "attestation": {
    "mode": "aws_sev_snp_nitro_tpm",
    "evidence": {
      "report": "<base64 binary SNP report>",
      "certificates": [{ "kind": "vlek", "der": "<base64 DER certificate>" }],
      "nitrotpm_document": "<base64 COSE_Sign1 document>",
      "service_binding": {
        "version": 2,
        "application_root_hash": "<64 lowercase hex characters>",
        "tls_spki_sha256": { "proof.aws.example.test": "<64 lowercase hex characters>" }
      },
      "request": { "nonce": "<client-nonce>", "payload": "<optional-string>" }
    }
  }
}
```

The collector obtains the signed NitroTPM document first, using a challenge
derived from the client's nonce and payload. It then places a commitment to
those client inputs and the SHA-256 of the exact Nitro document in SNP
`report_data`. There is no circular dependency between the documents.

For response version 3, compute both expected values from the **original client
values** and the received document's decoded COSE bytes:

```python
challenge = hashlib.sha512(
    b"veritee-aws-snp-http-v2\0"
    + json.dumps({"nonce": nonce, "payload": payload},
                 ensure_ascii=False, separators=(",", ":")).encode("utf-8")
).digest()
expected_report_data = hashlib.sha512(
    b"veritee-aws-snp-nitrotpm-binding-v1\0"
    + challenge
    + hashlib.sha256(nitrotpm_document).digest()
).digest()
```

The client-challenge encoding is retained from version 2; version 3 changes
the SNP commitment to include the Nitro document. Omit the payload field when
absent. Check `expected_report_data` against the signed report,
then verify its signature, endorsement certificate/TCB, VMPL, debug policy and
expected launch measurement against independently configured trust. Certificates
returned by the host are evidence, not trust anchors. Shared tenancy normally
supplies a VLEK; the collector also accepts a supplied VCEK for a VCEK-signed
report, but does not fetch a missing certificate from KDS.

The NitroTPM document carries `challenge` as its signed `nonce`. No SNP-report
hash is requested in `user_data`: the SNP report is collected afterwards and
binds the Nitro document instead. Hash its original bytes; do not reserialize
CBOR or strip an optional COSE tag. Reject substituted documents even when
their signatures and client nonces are individually valid. Version 2 used the
opposite ordering and is not accepted under this version's binding rules.
NitroTPM PCRs
are authenticated by AWS's COSE signature and certificate chain, verified
against the separately pinned AWS Nitro root. The supplied certificate bundle
cannot add another trust anchor. Certificate validity uses the verifier's clock;
the document must also be at most five minutes old, with five seconds of future
clock skew allowed.

The standalone example verifies the NitroTPM document without a TPM, AWS login
or network access. Save the decoded document, expected 64-byte client challenge and
SNP report as binary files. Supply expected PCR values from a trusted policy as
a JSON object, for example `{"4":"<expected PCR4 hex>","12":"<expected PCR12 hex>"}`;
do not copy them from the response being checked. AWS's standard-boot policy
needs both PCR4 and PCR12 to cover the boot binary and command line; this
comparison alone is still not full OS/app/TLS authorization:

```sh
cargo run --manifest-path server/attestation_server/Cargo.toml --locked \
  --no-default-features --features nitro-tpm-verification \
  --example verify_nitro_tpm -- \
  document.cbor expected-client-challenge.bin snp-report.bin expected-pcrs.json
```

Build the example once before disconnecting; its binary verifies evidence
offline. AMD signature/TCB validation and OS/app/TLS authorization remain
separate checks. The cross-reference and common challenge alone do not prove
that arbitrary SNP and TPM evidence came from the same VM. A caller-supplied
`public_key` in the NitroTPM document is not a certified TPM-owned AK. These
claims must not be inferred from the document's valid AWS signature. A separate
guest AK is not required to authenticate AWS's directly signed PCRs; its absence
is not the issue. The measured guest-ID association below adds a check with
different trust assumptions from a platform-certified SNP/TPM association. See
[AWS's validation rules](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html)
and the [official Rust collector](https://github.com/aws/NitroTPM-Tools).

A standalone EC2 experiment on 4 December 2026 verified two fresh evidence
pairs, including AWS and AMD signatures, nonce/payload binding, expected boot
PCRs, application root and the actual TLS peer. Swapped documents/reports,
changed nonces/payloads and tampered signatures were rejected. It reused the
existing debug HTTP collector and requested the new SNP commitment through the
installed device helper; it did not boot the version-3 HTTP implementation or
establish hardware co-residence. The test VM was stopped afterwards.

The integrated version-3 debug image was then packaged and deployed to a new
EC2 SNP/NitroTPM VM. Fresh HTTP evidence, both signatures, nonce/payload binding,
boot/app/TLS measurements and proof-server `/version`, `/check` and `/prove`
passed before and after reboot. Signature/binding verification also passed in
a network namespace without network access. The CA changed after reboot and
the old CA was rejected; Docker/Caddy state remained in RAM. The unchanged
application inputs reproduced their earlier application root.

The sequential HTTPS run returned 139 verified reports in 60.26 seconds
(about 138/minute, p95 449 ms), including collection, TLS and network latency;
independent verification ran outside the timed interval. Eight simultaneous
clients produced one verified response and seven bounded busy 503s. The VM was
confirmed stopped after testing. These are debug-image results, not release
isolation, attested-proxy or Warden admission validation.

For the service-profile comparison, the example also accepts a fifth file,
`SERVICE_INPUTS.json`, with `binding` copied from the response and independently
supplied `expected_application_root`, `peer_hostname` and
`peer_certificate_pem`. Capture the peer certificate from the same TLS connection
that returned the evidence; never copy an alleged peer key or expected root from
the response. Successful comparison reports `service_measurements_verified`;
it is not complete AMD verification or Warden admission.

The online enrollment prototype additionally derives the EC2 instance ID from
the authenticated Nitro `module_id`, then queries that exact instance through
the verifier's configured AWS credentials/account/region. The read-only helper
in `cli/veritee/aws_attestation.py` rejects a different account/instance, missing
or disabled SNP, non-running instances and API errors. It confirms AWS's SNP
configuration for Nitro's instance, not the physical origin of the separate AMD
report. Signature, freshness, approved PCRs, app-root and actual TLS-peer checks
remain required. An API lookup alone never authorizes a DApp. Warden integration
and production admission are not enabled by this helper.

Service-binding version 2 reserves SHA-384 PCR15 for the application, SNP guest
and TLS binding. Before starting application setup or containers, verified app
setup obtains the firmware-assigned `REPORT_ID` through `/dev/sev-guest`, using
a fresh local challenge. Starting from a zero PCR, it extends
`SHA384("veritee-aws-app-root-v1\0" || binary_app_root)`, then 48 zero bytes, then
`SHA384("veritee-aws-snp-guest-v1\0" || binary_report_id)`.
The ID stays stable for the SNP guest's lifetime; recreating that guest can
change it, as observed after reboot in the earlier tests. It is not a new
per-request ID and is never accepted from a caller or echoed JSON field.

The server uses Caddy's own configuration parser
to obtain exact endpoint hostnames and reads their serving public keys locally.
It then extends `SHA384("veritee-aws-tls-spki-v1\0" || compact_sorted_host_to_spki_json)`.
The labels end in a single NUL byte; SPKI values are lowercase SHA-256 hashes
of DER SubjectPublicKeyInfo. All event hashes and extensions use SHA-384.
systemd's machine/filesystem PCR15 writers are masked in both boot phases.

`ServiceBinding::verify` checks the AWS-authenticated PCR4/PCR12 against the
retained, independently trusted build policy and reconstructs PCR15 from the
expected app root, the associated report's `REPORT_ID` and supplied TLS evidence.
The report's AMD signature must be verified before trusting that ID. It also checks the actual TLS
peer's SPKI and expected hostname, supplied by the client independently of the
response. A changed root, key, PCR or malformed binding fails. A base image
without an app emits diagnostic evidence without `service_binding`; it cannot
pass this service check. A serving key change after measurement also fails
collection until the VM boots afresh.

These checks authenticate the AWS PCR profile and its declared service binding.
A report from another SNP guest cannot satisfy the measured ID without changing
PCR15. This is a startup-code binding, not independent hardware certification
of co-residence, and it does not supply AMD signature/TCB validation. Debug root
access also precludes release isolation guarantees. Service-binding version 1
is rejected rather than silently skipping the new guest-ID check.

Host certificate tables are limited to a fixed 16-KiB buffer, with bounds,
terminator, duplicate-GUID and overlap checks before copying entries.
HTTP challenges use fresh reports. Collection is serialized, with no waiting
queue: concurrent requests receive 503 and can retry. A hardware failure or
ten-second timeout also returns 503. Both collectors share the hardware gate;
failure of either returns no partial evidence or SNP-only fallback.
Cancellation/timeout retains the gate until collection finishes. Requesting binary boot-log evidence returns
400 because this backend does not provide it.

The shared epoch-key/session routes use the same AWS collector. Their presence
does not establish an authenticated software measurement: the SNP launch report
alone does not bind the running OS/app disk or Caddy certificate. The NitroTPM
document authenticates PCR values; the new guest-ID profile still needs a
fresh combined-device boot test. Warden and SDK verification, proxy policy installation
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
