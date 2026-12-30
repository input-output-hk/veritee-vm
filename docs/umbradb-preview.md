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
- **`app`** first gives a new database the newest preview snapshot from the umbradb host, with the image's
  `restore-snapshot.mjs` (see "Starting from a snapshot" below). It then waits for PostgreSQL's socket and runs
  `umbradb run` through the image's `start.sh`, which first exports the database's history so a new image continues the
  existing database. `depends_on` orders only `docker compose up`. After a reboot, Docker restarts `db` and `app`
  together, and UmbraDB refuses and stays refused (by design) when its database is not there yet.
- **`caddy`** serves the module API at `/`, with Swagger UI at `/docs`, and the admin endpoints (`/status`,
  `/health/*`) at `/admin/`. `/admin/config` answers 404, as on the umbradb team's own host. The attested proxy
  reaches the API through Caddy's loopback port 8080.
- **Holdings** (`/holdings/…`, the cft-client test token by default, with the `oz-cft` and `passport`
  sources): opening a session (`POST /holdings/sessions/open`) carries a holder's secret keys (a
  Passport account's X25519 secrets among them). So the public site answers it 404, and `proxy_allowed_paths` admits
  it through the attested proxy only. The proxy also admits `sources`, `POST /holdings` and `sessions/close`, which the
  public site serves too.
- **The attested proxy** admits every route of the image's module API (its `/openapi.json`; 18 at UmbraDB 0.20.0):
  the chain, contracts, unshielded and token-metadata reads besides holdings and MetaMask, so a client that verified
  the attestation reads chain data over the same channel. It reaches only Caddy's `:8080` site, which serves no
  `/admin/` endpoint. A route with a parameter in its path cannot be listed, as `proxy_allowed_paths` matches whole
  paths. A new image's routes are listed again from its `/openapi.json`. The preprod project has the same list.
  The proxy returns only the status, `Content-Type` and body, so `GET /contracts/state` through it needs `format=json`:
  its default binary answer names its blocks in `X-Umbra-…` headers, which the proxy drops.
- **MetaMask** (`holdings-evm-rpc`): an open session's token binds it to an EVM address
  (`POST /evm-rpc/bind`) and lists its tokens (`POST /evm-rpc/tokens`). Both take the token
  in the body; the proxy admits them and the public site serves them. MetaMask then calls
  `POST /evm-rpc/rpc/<token>`, which `bind` answers under `UMBRADB_PUBLIC_URL`. A wallet takes only a URL,
  so this route is on the public site only: `proxy_allowed_paths` matches whole paths. The token is in the path,
  which Caddy does not log by default.

Both `db` and `app` have a 60-second stop grace period, so the height in progress can finish.

## Before packaging

1. Check the image digest in `metadata.json`. It must be an image published from umbradb's `deploy/veritee` (the
   `umbradb-veritee/*` tags; the publish run's summary gives the digest) that has `/app/restore-snapshot.mjs` and a
   configuration loading every module the current snapshots name. The image is public on GHCR.
2. Check the hostnames in `run.d/Caddyfile.template` and the API's in `UMBRADB_PUBLIC_URL` in
   `run.d/docker-compose.yml`. They are `attestation.preview-tee.umbradb.com` (the first site, the
   attestation endpoint) and `preview-tee.umbradb.com` (the API). Both must resolve to the deployment's public
   IP. For `azure_vault` TLS, the certificate must cover both. These files are measured: changing a hostname changes
   the root hash and needs a new deployment and registration.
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
   - `egress-proxy.py` stands in for the egress proxy and allows only `metadata.json`'s `outbound`. It is the only
     container with internet access: `app` and `rpc-forwarder` have no DNS or route out, as on the VM;
   - Python stands in for the guest-attestation image under the forwarder;
   - guest-attestation itself does not run.

## Packaging

`metadata.json` sets `persist_size` to 16G: preview's restored database is about 3 GB, and the decompressed
snapshot shares the disk during a restore. One instance uses about 1 GB of memory for UmbraDB, plus PostgreSQL's, so
`Standard_DC4ads_v5` leaves ample room.

```sh
veritee package-dapp-deployable-vm-image --app-dir projects/umbradb-preview \
  --tls-mode azure_vault --tls-keyvault-name <vault>
```

## Starting from a snapshot

A new deployment's database starts from the umbradb host's newest preview snapshot, not from height 0. The image's
`restore-snapshot.mjs` (documented in the umbradb repository's `deploy/veritee/README.md`) does the work:

1. `persist-init` creates `/mnt/persist/umbradb/snapshot`, owned by uid 10001.
2. `app` runs the script while `done` is not there. It leaves a database that is not empty as it is. Otherwise it reads
   `https://snapshots.umbradb.com/snapshots.json` and downloads the file through the measured egress proxy;
   the index's links are signed and expire, so the file is not pinned. It decompresses the file as it arrives, checks
   the download's SHA-256 against the index's, and runs `umbradb restore`. The restore checks the chain's identity, the
   block at the snapshot's height and the ledger state root against the node.
3. It writes `done` in that directory, whatever the outcome, and `app` goes on to `umbradb run`. Every outcome but
   `restored` leaves the database empty, so UmbraDB syncs from 0. A reboot or stop during the restore rolls the
   transaction back and leaves no `done` file, and the next start of `app` runs the script again.

The restore is part of `app`, not a service of its own, because the guest gives only `app` the egress proxy's settings.
`docker compose up -d` does not wait for it. The API and the admin endpoints answer 502 until it is done. The two
snapshot hosts are in `metadata.json`'s `outbound`.

The image must load every module the snapshot's history names. Snapshot and image versions are coupled through that
history: when the umbradb host adds a module, publish an image that loads it before the next deployment.

The local test runs this against the real snapshot; `run.sh restore` shows the outcome, the log and the disk use.
For preview, the download and decompression take about 20 s and the restore under 2 minutes; the database is about
3 GB, and `app` then resumes from the snapshot's height with every module continuing its revisions. A rerun with
`done` present does nothing; without `done`, on a database that is not empty, it writes `existing-database`.

Preprod's larger snapshot is measured in [umbradb-preprod.md](umbradb-preprod.md).

## Readiness

`/admin/status` reports `state` (`syncing`, then `following`), `ready`, `cursor` and `head`. `/admin/health/ready`
answers 503 while UmbraDB is not ready. A responding API alone does not mean the indexer has caught up: check that
`cursor` keeps advancing toward `head`. A fresh sync starts at height 0.

## Persistent state and trust

The TEE attests the code, the module set and the settings. It does not attest the PostgreSQL data on the
unencrypted, unmeasured persistent disk. UmbraDB also trusts its upstream node for chain data. A new database's
first state is the umbradb host's snapshot. The host is not attested, and the snapshot is checked only for the chain
and the ledger state root, so the other tables up to the snapshot's height are the host's. Restoring also runs the
snapshot's SQL with the `umbradb` role's rights. Which snapshot was restored is in `snapshot/done` on the persistent
disk, which is not attested either. Do not describe the served data as protected against persistent-disk tampering,
a dishonest node or a dishonest snapshot host.

## Not covered yet

- **Recovery at run time.** A refusal or halt leaves UmbraDB up and not processing, and the VM has no operator
  shell. The right response depends on the cause: a `root-mismatch` needs a backup restore, not a restart loop.
- **Backups.** None are configured. `pg_dump` is in the image.
- **IPIR+SP modules (`mod-dust`, `mod-shielded`) and GPUs.** The image does not build the native add-on. GPU support
  would also need NVIDIA drivers in the base OS, the device in the container, and GPU attestation.
