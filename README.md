# Veritee VM

Veritee VM builds deterministic, attestable virtual machine images for running
applications inside a Trusted Execution Environment, and deploys them as Azure
Confidential VMs (AMD SEV-SNP). It is the VM layer of the Veritee protocol: the
base OS image, the in-guest attestation server and egress proxy, and the
`veritee` CLI that packages, deploys and registers DApps.

Copyright 2026 Input Output Global, Inc. Original Veritee contributions are
licensed under [Apache 2.0](LICENSE); third-party notices are in [NOTICE](NOTICE).

> **Disclaimer:** This software is experimental and has not been audited. It is
> provided "AS IS", without warranties or conditions of any kind, express or
> implied, and is not intended for production use. See sections 7 and 8 of the
> [license](LICENSE).

## The Veritee project

Veritee is split across several repositories:

| Repository | What it is |
|---|---|
| [veritee-vm](https://github.com/input-output-hk/veritee-vm) | This repository. Deterministic base OS image, in-guest attestation server, measured egress proxy, and the `veritee` CLI for packaging, deploying and registering DApps on Azure Confidential VMs. |
| [veritee-warden](https://github.com/input-output-hk/veritee-warden) | The Warden service. Reproduces registered DApp images, verifies their TEE attestations, and signs verified results in a form that Midnight smart contracts can check. |
| [veritee-smart-contracts](https://github.com/input-output-hk/veritee-smart-contracts) | Compact smart contracts on the Midnight blockchain that record DApp registrations and their attestation measurements. |
| [veritee-explorer](https://github.com/input-output-hk/veritee-explorer) | Web explorer and JSON API over the on-chain attestation records. |
| [veritee-attestation-verifier-ts](https://github.com/input-output-hk/veritee-attestation-verifier-ts) | TypeScript library for verifying Veritee TEE attestations in a client, as used by the Lace wallet. |
| [veritee-spec](https://github.com/input-output-hk/veritee-spec) | Protocol specification, trust boundaries and threat model. |

## How it works

1. **Base OS image.** `veritee-os/` is an mkosi project, built in a pinned Docker environment, that
   produces an immutable Ubuntu-based guest with a dm-verity protected root
   filesystem. The image includes the attestation server, the measured egress
   proxy and the measured-setup service. Builds are reproducible, so a third
   party can rebuild the image and derive the same PCR4 measurement.
2. **Packaging.** `veritee package-dapp-deployable-vm-image` takes a base OS
   image and an application container image from Azure Container Registry,
   embeds the application into a dm-verity partition, and records the
   application root hash and PCR4 as TEE metadata. Outbound network access is
   declared in the DApp metadata and enforced in the guest.
3. **Deployment.** `veritee create-vm` deploys the packaged image as an
   immutable Azure Confidential VM through Terraform and records it in a
   durable deployment inventory.
4. **Registration.** `veritee register-app` sends the measured DApp inputs to a
   Warden, which reproduces the application disk, verifies live attestation
   from the VM, and records the registration on the Midnight ledger.
5. **Verification.** Clients fetch a nonce-bound attestation from the running
   VM over HTTPS and verify it locally or through the Warden against the
   registered measurements.

## Repository layout

| Path | Contents |
|---|---|
| `cli/` | The `veritee` Python CLI, Azure deployment templates and CLI tests. |
| `veritee-os/` | mkosi project for the base OS image, plus the measured-setup service that runs in the guest. |
| `server/azure_attestation_server/` | Attestation server running inside the VM. |
| `server/egress_proxy/` | Measured-policy outbound CONNECT proxy for the guest. |
| `server/akx/` | Attested key-exchange crypto core for the attested channel. |
| `server/guest_attestation/` | Guest helper image that collects boot and TLS evidence for the DApp. |
| `services/` | systemd units installed into the base OS image. |
| `veritee-os/app-disk/` | Platform partition definitions and default setup/startup hooks. |
| `examples/` | Example applications; `examples/dapp` is the small default reference app. |
| `projects/` | DApp projects, including the preprod proof server. |
| `docs/` | Design notes and runbooks. |
| `build/Dockerfile` | Build environments, guest binary builds and their destinations in the mkosi project. |
| `build/app-images.conf` | Container references, loaded tags and archive names for app packaging. |

Select an example or a folder outside this checkout with `--app-dir <path>`.
Use the same path when validating, packaging and registering. See
[project configuration](docs/project-configuration.md) for the external-folder
workflow, app port, hostnames and internal proxy connection.

## Installing the CLI

Install the required system dependencies:

```bash
sudo apt update
sudo apt install qemu-utils python3-venv
```

Then install the CLI into a virtual environment:

```bash
python3 -m venv cli/env
source cli/env/bin/activate
python -m pip install --editable ./cli
```

The CLI package is in `cli/`; the command and the Python package are both
named `veritee`. Rerun the `pip install` command from the repository root to
refresh the installation.

`qemu-img` is required to produce Azure-compatible fixed VHD files. The CLI
patches the VHD footer timestamp, checksum and disk UUID deterministically.

You also need these tools on your `PATH`:

- Docker Engine with the Buildx plugin, for image builds and packaging
- the Azure CLI (`az`), for ACR and deployment workflows
- [Terraform](https://developer.hashicorp.com/terraform/install), for `create-vm`

## Quick start

Build or pull a base OS image, package a DApp, deploy it and register it:

First configure `examples/dapp/metadata.json` with actual digest-pinned image
references; its placeholders are not ready to package.

```bash
# 1. Base OS image (or `veritee pull-base-os-image` for an approved release)
veritee build-base-os-image --azuresnp

# 2. Package the DApp in examples/dapp into a deployable VM image
veritee package-dapp-deployable-vm-image

# Optional: publish the finished image to your ACR
export VERITEE_ACR_NAME=myregistry
veritee package-dapp-deployable-vm-image --push

# 3. Deploy an Azure Confidential VM
export ARM_SUBSCRIPTION_ID=<subscription-id>
veritee init-inventory --location <azure-region>   # once per subscription
veritee create-vm --azuresnp

# 4. Register the DApp with a Warden
export VERITEE_WARDEN_URL=https://warden.example.com
veritee register-app --app-dir examples/dapp --metadata-path local-azure-snp/metadata.json
```

Each step has options for attestation modes, TLS modes, outbound network
policy, OS release approval and deployment lifecycle. They are described in the
[operator guide](docs/operator-guide.md).

The Azure Terraform module requires `vhd_sha256`. `veritee create-vm` verifies
the VHD and supplies it automatically. Direct Terraform calls must supply the
64-character lowercase digest computed from the VHD; the module does not hash
the file again.

Packaging checks bundled registration limits and rebuild inputs locally before
pulling images. Replace the example metadata's placeholder image references with
digest pins, then run `veritee validate-dapp --app-dir examples/dapp` to check
them independently, without contacting Warden. Packages record input hashes
outside the measured disk and exclude generated `run.d/certs/`. Operator images
that will not be registered can use `--no-registration-preflight`.

### Publishing the application image with Skopeo

If your build produces a single-image `linux/amd64` Docker archive, you can
publish it with Skopeo. Run this outside the DApp source directory. Use a
repository that both the packager and Warden can pull from, then set
`app_container_image` in your DApp's `metadata.json` to the printed reference.

```bash
repo=myregistry.azurecr.io/dapp/example
skopeo copy --digestfile app.digest docker-archive:app.tar "docker://$repo:v1" &&
  printf '%s@%s\n' "$repo" "$(cat app.digest)"
```

Use `veritee package-dapp-deployable-vm-image` to build the measured disk.
Its [app-disk recipe](build/app-disk.sh) embeds archives produced by a pinned
version of Docker using `docker save`. Exporting the same registry image with
Skopeo's `docker-archive:` transport can produce different tar bytes. During
registration, Warden rebuilds the partition and compares its dm-verity root
with the `application_root_hash` Veritee recorded in `local-azure-snp/pcrs.json`.
Differences in archive bytes, file permissions, or startup scripts can make
that check fail even when the image digest matches.

### Native application preview

A native project contains `metadata.json` and `run.d/Caddyfile.template`. Copy the
[platform template](veritee-os/native/Caddyfile.template) and replace only
`{{ATTESTATION_HOST}}` and `{{API_HOST}}`. Keep the usual app name, description,
pinned base OS and network policy. Use `app_binary` in place of `app_container_image`.

```json
{
  "name": "Example App",
  "description": "Example HTTP service",
  "base_os_image": "myregistry.azurecr.io/base-os@sha256:<os-image-digest>",
  "app_binary": {
    "url": "https://releases.example.org/example-app/v1/server",
    "sha256": "<binary-digest>",
    "ports": [9000, 9001],
    "routes": {"/status": 9001},
    "env_aliases": {"SERVER_PORT": "PORT", "SERVER_CACHE": "XDG_CACHE_HOME"}
  },
  "outbound": [{"host": "api.example.org", "ports": [443]}],
  "proxy_allowed_paths": ["/status", "/echo"]
}
```

Replace each digest with 64 lowercase hex characters. Use a static Linux x86-64
ELF. The executable runs under systemd and receives `PORT` (the first port),
`PORTS` (the comma-separated list) and `XDG_CACHE_HOME` (a private 1 GiB
tmpfs at `/var/cache/app` that survives service restarts and clears on reboot).
The cache holds startup files together with the `k=20` and `k=21` parameters,
but `k=23` alone is about 1.6 GB and will not fit. Validate the complete workload
before choosing this recipe; the cache cap does not cover the process heap.

If the binary expects different variable names, `env_aliases` gives each of
those three values an optional additional name. Here `SERVER_PORT` receives
`9000` and `SERVER_CACHE` points to the same cache as `XDG_CACHE_HOME`. These
aliases are measured. Veritee supplies the proxy and CA settings. Use startup
secrets for sensitive values.

Bind to `0.0.0.0` inside the private namespace.
Caddy forwards exact `/status` requests to 9001, preserving the query string.
Other paths go to 9000. Return HTTP 200 on `GET /health` on the first port
once all listeners are ready. Veritee probes it once per start, retrying
until success or the 180-second startup timeout.
The attested proxy still requires `proxy_allowed_paths`. Caddy and guest
attestation stay in Docker.

```sh
veritee validate-dapp --app-dir ./example-app --tls-mode internal
export VERITEE_NATIVE_DOWNLOAD_HOSTS=releases.example.org
veritee build-app-disk --app-dir ./example-app --tls-mode internal
```

Validation is local. The disk build downloads and checks the executable.
Allow each redirect host explicitly in the comma-separated host list.
For a single-file ACR artifact,
replace `url` and `sha256` with `"artifact": "myregistry.azurecr.io/examples/native-app@sha256:<manifest-digest>"`
and set `VERITEE_NATIVE_ACR_REPOSITORIES=myregistry.azurecr.io/examples/native-app`.

Full deployment and registration need an approved OS with the native launcher
and a matching Warden. The CLI compares build inputs against the OS release's
Git tree, which must be available locally. Warden can also verify earlier
releases in its pinned VM history when the recipe files are identical.
Azure deployment tags record the binary or ACR manifest digest. The full
source stays in the measured metadata.

## Terminology

| Term | Meaning |
|------|---------|
| **base Veritee OS image** | Bootable VM image containing the Veritee platform |
| **application container image** | Docker/OCI image for the DApp workload |
| **deployable VM image** | Packaged output: extended VM image with embedded app, plus TEE metadata |

## Documentation

- [Operator guide](docs/operator-guide.md): building, packaging, deploying,
  registering and verifying, including runtime networking, environment
  variables and DApp TLS modes.
- [Project configuration](docs/project-configuration.md): app port, hostnames
  and the internal proxy connection of a DApp project.
- Load Azure Key Vault secrets before app startup with the
  [setup guide and example](docs/startup-secrets.md).
- [OS release approval](docs/os-release-approval.md): how approved base OS
  releases are published, signed and resolved.
- [VM inventory](docs/vm-inventory.md): the immutable deployment inventory
  behind `create-vm`, `list-deployments` and `destroy-vm`.
- [TLS channel binding](docs/tls-channel-binding.md) and the
  [attested channel implementation plan](docs/attested-channel-implementation-plan.md):
  design notes for binding a TLS session to the attested enclave.
- [Egress proxy](server/egress_proxy/README.md) and its
  [security notes](server/egress_proxy/SECURITY.md); the
  [guest attestation helper](server/guest_attestation/).
- Example projects: [Midnight proof server](docs/proof-server-preview.md) and
  [Midnight indexer](docs/indexer-standalone.md).

## Development

The CLI tests are offline unit tests. Run them from the repository root:

```bash
PYTHONPATH=cli python -m unittest discover -s cli/tests -v
```

Contributor conventions, including what must stay outside the measured
application disk, are in [AGENTS.md](AGENTS.md).

For a kernel-level egress integration test, bake
`scripts/test-proof-server-kernel-egress.sh` into a dedicated debug image and
run it inside the guest. Release images do not run the Azure VM Agent or expose
an administrative shell, so Azure Run Command cannot be used to inject it.
