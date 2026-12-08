# UmbraDB (Preview)

This is the Veritee project for [UmbraDB](https://github.com/midnightntwrk/umbradb), a Midnight indexer, following
Midnight preview: `projects/umbradb-preview`. The image is published by the umbradb repository from
`deploy/veritee/Dockerfile` and pinned by digest. Veritee does not rebuild or modify it. This document and the local
test in `scripts/umbradb-preview-local-test/` stay outside the measured disk.

The project uses the shared DApp template's file layout, including its unchanged `run.d/certs/README.md`, so the
registration protocol can reproduce it from the metadata, Caddyfile and Compose file. It may move back to the umbradb
repository once the deployment process is settled: `--app-dir` accepts a folder outside this checkout. Registration
must use the same `--app-dir` as packaging.

## What is measured where

- **The image** (digest in `metadata.json`) holds UmbraDB, PostgreSQL 18 and `/app/umbradb.config.ts`. The
  configuration fixes the modules, and with them what is stored.
- **The Compose file** sets the deployment's settings as `UMBRADB_*` variables in the `app` service's `environment`.
  The full list is at the top of `umbradb.config.ts` in the umbradb repository. Keep them in the Compose file, which
  is measured and sent at registration. Never read them from a file on the persistent disk.

## Services

- **`db`** runs PostgreSQL from the same image, because an application disk embeds one application image. It has no
  network and listens only on a socket in the `pg_socket` volume. Peer authentication maps the app's uid 10001 to the
  `umbradb` role (`LOGIN CREATEROLE`: UmbraDB creates its module roles). There is no password. On each start, the
  role and the `umbradb_preview` database are ensured on a private socket before the shared one exists.
- **`persist-init`** creates `/mnt/persist/umbradb/postgres`, owned by uid 70 (the image's `postgres`) with mode 0700.
- **`rpc-forwarder`** is the same adapter as the indexer project's, for `rpc.preview.midnight.network`. UmbraDB's
  WebSocket client does not use a proxy, so the forwarder answers for the node's name on the internal app network
  and tunnels through the measured egress proxy. TLS still ends at the node.
- **`app`** waits for PostgreSQL's socket, then runs `umbradb run` through the image's `start.sh`, which first exports
  the database's history so a new image continues the existing database. `depends_on` orders only `docker compose up`.
  After a reboot, Docker restarts `db` and `app` together, and UmbraDB refuses and stays refused (by design) when its
  database is not there yet.
- **`caddy`** serves the module API at `/`, with Swagger UI at `/docs`, and the admin endpoints (`/status`,
  `/health/*`) at `/admin/`. `/admin/config` answers 404, as on the umbradb team's own host. The attested proxy
  reaches the API through Caddy's loopback port 8080.
- **`confidential-token-rpc`** registrations (`POST /confidential-token-rpc/v1/registrations`) carry a holder's
  secret keys, so the public site answers them 404 and `proxy_allowed_paths` admits them through the
  attested proxy only. The MetaMask JSON-RPC URLs they hand out are served by the public site.
- **Holdings** (`/holdings-rest-api/v1/…`, the cft-client test token by default): opening a session
  (`POST /holdings-rest-api/v1/sessions/open`) carries a holder's secret keys, so it is proxy-only in the same way.
  The proxy also admits `sources`, `holdings` and `sessions/close`, which the public site serves too.

Both `db` and `app` have a 60-second stop grace period, so the height in progress can finish.

## Before packaging

1. Check the image digest in `metadata.json`. It is pinned to the image published from umbradb's `20cb806a`
   (tag `umbradb-veritee/test-4`, with the holdings modules); a newer publish run's summary gives the digest to replace it with. The image
   is public on GHCR.
2. Check the hostnames in `run.d/Caddyfile.template` and the API's in `UMBRADB_PUBLIC_URL` in
   `run.d/docker-compose.yml`. They are set to the staging deployment of 2026-12-03:
   `attestation.preview.umbradb-tee.zkdojo.com` (the first site, the attestation endpoint) and
   `preview.umbradb-tee.zkdojo.com` (the API). Both must resolve to the deployment's public IP. For `azure_vault` TLS, the certificate must cover both. These files are measured:
   changing a hostname changes the root hash and needs a new deployment and registration.
3. Check that the deployment's Warden trusts the pinned `base_os_image` release.
4. Run the local test with the published image:

   ```sh
   UMBRADB_BUILD=0 UMBRADB_IMAGE=ghcr.io/midnightntwrk/umbradb-veritee@sha256:<digest> \
     scripts/umbradb-preview-local-test/run.sh up
   scripts/umbradb-preview-local-test/run.sh check
   scripts/umbradb-preview-local-test/run.sh down
   ```

   The test replaces only what needs the VM:
   - a scratch directory stands in for the persistent disk;
   - `egress-proxy.py` stands in for the egress proxy and allows only the node;
   - Python stands in for the guest-attestation image under the forwarder;
   - guest-attestation itself does not run.

## Packaging

`metadata.json` sets `persist_size` to 16G. On 2026-12-01, the umbradb team's preview database, caught up at height
355,791 with the same modules, was 1.45 GB. One instance uses about 1 GB of memory for UmbraDB, plus PostgreSQL's,
so `Standard_DC4ads_v5` leaves ample room.

```sh
veritee package-dapp-deployable-vm-image --app-dir projects/umbradb-preview \
  --tls-mode azure_vault --tls-keyvault-name <vault>
```

## Readiness

`/admin/status` reports `state` (`syncing`, then `following`), `ready`, `cursor` and `head`. `/admin/health/ready`
answers 503 while UmbraDB is not ready. A responding API alone does not mean the indexer has caught up: check that
`cursor` keeps advancing toward `head`. A fresh sync starts at height 0.

## Persistent state and trust

The TEE attests the code, the module set and the settings. It does not attest the PostgreSQL data on the
unencrypted, unmeasured persistent disk. UmbraDB also trusts its upstream node for chain data. Do not describe the
served data as protected against persistent-disk tampering or a dishonest node.

## Not covered yet

- **Recovery at run time.** A refusal or halt leaves UmbraDB up and not processing, and the VM has no operator
  shell. The right response depends on the cause: a `root-mismatch` needs a backup restore, not a restart loop.
- **Backups.** None are configured. `pg_dump` is in the image.
- **IPIR+SP modules (`mod-dust`, `mod-shielded`) and GPUs.** The image does not build the native add-on. GPU support
  would also need NVIDIA drivers in the base OS, the device in the container, and GPU attestation.
