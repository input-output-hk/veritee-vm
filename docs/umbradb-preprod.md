# UmbraDB (Preprod)

The Veritee project for UmbraDB on Midnight preprod: `projects/umbradb-preprod`. It is `projects/umbradb-preview` with
the network, node, hostnames, database name and disk size changed. It runs the same pinned image and base OS.
[umbradb-preview.md](umbradb-preview.md) describes the services, what is measured, the snapshot restore, readiness and
the trust limits; all of it applies here. This page covers only what differs. When one project's Compose file or
Caddyfile changes, change the other's too.

## The node

Preprod's node is `wss://rpc.preprod.shielded.tools`. Its URL has no credentials, so it is in the measured Compose file
(`UMBRADB_NODE_URL`), as preview's is, and the project has no startup secrets. The host is also in `outbound` in
`metadata.json`, the forwarder's `DESTINATION` and its network alias: another host needs a new package, deployment and
registration.

## Measured on 2026-12-15

The local test, with the pinned image, the snapshot at height 3,847,562 and a development machine's CPU and network:

- **Restore:** 160 s to download and decompress (4.6 GB to 36.6 GB), 747 s to restore.
- **Disk:** 56 GiB at the peak, while the decompressed snapshot and the database share the disk; 23 GiB at the tip.
  `persist_size` is 100G.
- **Catch-up:** 10,372 blocks in about 18 minutes, on runtime 2.1.300 at the tip.
- **Node calls** (the former Blockfrost node, 2026-12-16): at the tip, two calls a block (`chain_getBlock`, `state_getStorage`) in one
  WebSocket message: about 29,000 calls in 14,400 messages a day at one block every 6 s, plus the new-head notifications
  the node sends. Catching up 8,799 blocks took 13 minutes and 26,421 calls in about 2,350 messages.
- **Memory:** about 1 GB for UmbraDB and 0.7 GB for PostgreSQL.

## Local test

`scripts/umbradb-preprod-local-test/run.sh` has the preview test's commands. It uses its own Compose project and ports
(18444 and 18081), so both can run at once. The scratch directory is in `/var/tmp` (`TMPDIR` overrides it) and needs
room for the decompressed snapshot and the database.

```sh
UMBRADB_BUILD=0 UMBRADB_IMAGE=ghcr.io/midnightntwrk/umbradb-veritee@sha256:<digest> \
  scripts/umbradb-preprod-local-test/run.sh up
scripts/umbradb-preprod-local-test/run.sh restore   # wait for "outcome":"restored"
scripts/umbradb-preprod-local-test/run.sh check
scripts/umbradb-preprod-local-test/run.sh down
```
