# UmbraDB (Preprod)

The Veritee project for UmbraDB on Midnight preprod: `projects/umbradb-preprod`. It is `projects/umbradb-preview` with
the network, node, hostnames, database name and disk size changed, and the node's URL from Key Vault. It runs the same
pinned image and base OS.
[umbradb-preview.md](umbradb-preview.md) describes the services, what is measured, the snapshot restore, readiness and
the trust limits; all of it applies here. This page covers only what differs. When one project's Compose file or
Caddyfile changes, change the other's too.

## The node's URL

Preprod's node, `rpc.midnight-preprod.blockfrost.io`, needs an API key in its URL. The Compose file is measured, sent at
registration and in a public repository, so the URL is not in it. It is a Veritee startup secret
([startup-secrets.md](startup-secrets.md)): `metadata.json` declares the Key Vault `umbradb-preprod-secrets` and the
secret `node-url`, which holds the whole URL, `wss://rpc.midnight-preprod.blockfrost.io/?project_id=...`.

- At boot the guest fetches the secret with the VM's managed identity and mounts it read-only at
  `/run/secrets/node-url` in `app`. Nothing starts if it cannot fetch it. `create-vm` grants the VM's identity
  `Key Vault Secrets User` on the secret (`--approve-startup-secrets` when not interactive); `destroy-vm` removes it.
- Before the restore, `app` checks that the URL is `wss://` on the measured host and that the node accepts a WebSocket
  with it. Otherwise it logs the reason (never the URL) and stops, and Docker starts it again in about 30 s. Without
  this, a wrong URL would make the restore fail, and UmbraDB would sync from 0.
- To change the key, put a new version of the secret in the vault and restart the VM. Another vault, secret name or
  provider host needs a new package, deployment and registration.

```sh
url_file=~/.config/veritee/umbradb-preprod-node-url   # the whole URL, mode 0600
az keyvault secret set --vault-name umbradb-preprod-secrets --name node-url \
  --file "$url_file" --encoding utf-8 --output none
```

The host is measured (`outbound` in `metadata.json`, the check in the Compose file, the forwarder's `DESTINATION` and
its network alias). The vault's host is added to the platform's egress at packaging; `app` cannot reach it.

## Measured on 2026-12-15

The local test, with the pinned image, the snapshot at height 3,847,562 and a development machine's CPU and network:

- **Restore:** 160 s to download and decompress (4.6 GB to 36.6 GB), 747 s to restore.
- **Disk:** 56 GiB at the peak, while the decompressed snapshot and the database share the disk; 23 GiB at the tip.
  `persist_size` is 100G.
- **Catch-up:** 10,372 blocks in about 18 minutes, on runtime 2.1.300 at the tip.
- **Node calls** (Blockfrost, 2026-12-16): at the tip, two calls a block (`chain_getBlock`, `state_getStorage`) in one
  WebSocket message: about 29,000 calls in 14,400 messages a day at one block every 6 s, plus the new-head notifications
  the node sends. Catching up 8,799 blocks took 13 minutes and 26,421 calls in about 2,350 messages.
- **Memory:** about 1 GB for UmbraDB and 0.7 GB for PostgreSQL.

## Local test

`scripts/umbradb-preprod-local-test/run.sh` has the preview test's commands. It uses its own Compose project and ports
(18444 and 18081), so both can run at once. It mounts the URL file above (`NODE_URL_FILE` overrides it) where the
guest mounts the secret. The scratch directory is in `/var/tmp` (`TMPDIR` overrides it) and needs
room for the decompressed snapshot and the database.

```sh
UMBRADB_BUILD=0 UMBRADB_IMAGE=ghcr.io/midnightntwrk/umbradb-veritee@sha256:<digest> \
  scripts/umbradb-preprod-local-test/run.sh up
scripts/umbradb-preprod-local-test/run.sh restore   # wait for "outcome":"restored"
scripts/umbradb-preprod-local-test/run.sh check
scripts/umbradb-preprod-local-test/run.sh down
```
